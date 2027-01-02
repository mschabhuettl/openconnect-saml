import base64
import re
import socket
import ssl
import sys
from urllib.parse import urljoin

import attr
import requests
import requests.adapters
import structlog
from lxml import etree, objectify

from openconnect_saml.host_scan import (
    HostScanError,
    named_host_scan,
    run_host_scan,
)
from openconnect_saml.saml_authenticator import authenticate_in_browser
from openconnect_saml.xml_utils import make_safe_parser

# Sentinel for headless mode
HEADLESS_MODE = "headless"
# Sentinel for chrome browser mode
CHROME_MODE = "chrome"
# The same without a window
CHROME_HIDDEN_MODE = "chrome-hidden"

logger = structlog.get_logger()

# --- Reported client platform ------------------------------------------
#
# Cisco grades a connecting client on two independent strings, and a DAP
# rule can key on either one:
#
#   * ``<device-id>`` in the ``config-auth`` XML -- the same vocabulary
#     openconnect exposes as ``--os``: linux, linux-64, win, mac-intel,
#     android, apple-ios.
#   * the ``User-Agent``, which a real AnyConnect / Secure Client builds
#     as ``AnyConnect <token> <version>`` -- and that token is *not* the
#     device-id string ("mac-intel" pairs with "Darwin_i386").
#
# They live in one table on purpose: claiming mac-intel in the XML while
# the User-Agent still says Linux_64 is a self-inconsistent client, which
# is exactly what a posture/DAP rule is built to notice.
#
# There is no arm64 token. Cisco's macOS client is a universal binary and
# identifies as mac-intel / Darwin_i386 on Apple Silicon too (see Cisco
# enhancement CSCvw38645), so ``platform.machine()`` is deliberately not
# consulted here.
CLIENT_PLATFORMS = {
    # device-id (== openconnect --os) : AnyConnect User-Agent token
    "linux-64": "Linux_64",
    "linux": "Linux",
    # A real Windows client sends "AnyConnect Windows <ver>"; "Win" is what
    # this program has always sent to openconnect on Windows.
    "win": "Win",
    "mac-intel": "Darwin_i386",
    "android": "Android",
    "apple-ios": "Apple-iOS",
}

DEFAULT_CLIENT_PLATFORM = "linux-64"


def default_client_platform():
    """AnyConnect platform token matching the host we are running on."""
    # Windows is not detected: its login has always reported Linux, and no
    # gateway was tested with anything else. ``--client-os win`` changes it.
    if sys.platform == "darwin":
        return "mac-intel"
    return DEFAULT_CLIENT_PLATFORM


def resolve_client_platform(client_os=None):
    """Normalise a caller-supplied platform token; fall back to autodetect."""
    token = (client_os or "").strip().lower()
    if not token or token == "auto":
        return default_client_platform()
    if token not in CLIENT_PLATFORMS:
        logger.warning(
            "Unknown client OS token, autodetecting instead",
            client_os=client_os,
            known=sorted(CLIENT_PLATFORMS),
        )
        return default_client_platform()
    return token


def client_user_agent(version, client_os=None):
    """``AnyConnect <token> <version>`` User-Agent for *client_os*."""
    return f"AnyConnect {CLIENT_PLATFORMS[resolve_client_platform(client_os)]} {version}"


class Authenticator:
    def __init__(
        self,
        host,
        proxy=None,
        credentials=None,
        version=None,
        ssl_legacy=False,
        timeout=30,
        window_width=800,
        window_height=600,
        verify_tls=True,
        allowed_hosts=None,
        auth_script=None,
        chrome_channel=None,
        chrome_executable=None,
        chrome_user_data_dir=None,
        client_os=None,
        strap=False,
        group_selector=None,
        trust_device=False,
        stay_signed_in=False,
        csd_wrapper=None,
    ):
        self.host = host
        self.csd_wrapper = csd_wrapper
        # The host scan a gateway's answer to an init request named, and
        # whether the script for it has run
        self._named_scan = None
        self._scanned = False
        # Optional callback ``(groups, selected, requested) -> str | None``
        # used when the gateway answers with a group-selection form and the
        # requested --authgroup is not one of the offered groups.
        self.group_selector = group_selector
        # Group actually sent in <group-select>; starts as the profile's
        # authgroup and may be replaced after a group-selection round-trip.
        self.auth_group = getattr(host, "name", "") or ""
        self.proxy = proxy
        self.chrome_channel = chrome_channel
        self.chrome_executable = chrome_executable
        self.chrome_user_data_dir = chrome_user_data_dir
        self.trust_device = trust_device
        self.stay_signed_in = stay_signed_in
        self.credentials = credentials
        self.version = version
        # Resolve once: the User-Agent and both config-auth bodies must
        # agree, or the client looks spoofed to the gateway.
        self.client_os = resolve_client_platform(client_os)
        self.timeout = timeout
        self.ssl_legacy = ssl_legacy
        self.window_width = window_width
        self.window_height = window_height
        self.verify_tls = verify_tls
        self.allowed_hosts = allowed_hosts
        self.auth_script = auth_script
        self.session = create_http_session(
            proxy,
            version,
            ssl_legacy=ssl_legacy,
            verify_tls=verify_tls,
            client_os=self.client_os,
        )
        self._strap_private_key = None
        if strap:
            self._strap_private_key, public_key, dh_public_key = generate_strap_keys()
            self.session.headers.update(
                {
                    "X-AnyConnect-STRAP-Pubkey": public_key,
                    "X-AnyConnect-STRAP-DH-Pubkey": dh_public_key,
                }
            )

    async def authenticate(self, display_mode):
        self._detect_authentication_target_url()

        try:
            response = self._request_login()
        except (AuthResponseError, AuthGroupSelectionError) as exc:
            # The gateway may hold the login back until it has the scan.
            if not self._scan_due():
                raise
            logger.debug("No login offered before the host scan", reason=str(exc))
            response = None
        host_scan_token = None
        if self._scan_due():
            scan = self._named_scan
            try:
                with create_probe_session(
                    self.proxy, ssl_legacy=self.ssl_legacy, verify_tls=self.verify_tls
                ) as probe:
                    await run_host_scan(
                        self.session,
                        self.host.vpn_url,
                        scan,
                        self.csd_wrapper,
                        probe,
                        group=self.auth_group,
                        timeout=self.timeout,
                    )
            except HostScanError as exc:
                raise HostScanFailed(str(exc)) from None
            self._scanned = True
            host_scan_token = scan.token
            # As openconnect does: ask again, to see what the gateway
            # offers now that it has the scan.
            response = self._request_login()

        if not isinstance(response, AuthRequestResponse):
            extra = {}
            if isinstance(response, UnexpectedResponse):
                extra["response_type"] = response.response_type
                extra["raw_preview"] = _preview(response.raw_content)
            logger.error(
                "Could not start authentication. Invalid response type in current state. "
                "If this happens after 2FA, your server may use an unsupported auth flow",
                response=response,
                **extra,
            )
            raise AuthenticationError(response)

        if response.auth_error:
            logger.error(
                "Could not start authentication. Response contains error",
                error=response.auth_error,
                response=response,
            )
            raise AuthenticationError(response)

        auth_request_response = response

        sso_token = await self._authenticate_in_browser(auth_request_response, display_mode)

        response = self._complete_authentication(auth_request_response, sso_token, host_scan_token)
        if not isinstance(response, AuthCompleteResponse):
            extra = {}
            if isinstance(response, UnexpectedResponse):
                extra["response_type"] = response.response_type
                extra["raw_preview"] = _preview(response.raw_content)
            logger.error(
                "Could not finish authentication. Invalid response type in current state. "
                "If this happens after 2FA, your server may use an unsupported auth flow",
                response=response,
                **extra,
            )
            raise AuthenticationError(response)

        if self._strap_private_key:
            # The form openconnect itself prints with --authenticate: it
            # reads the key back from the cookie and signs the tunnel request.
            response.session_token = (
                f"openconnect_strapkey={self._strap_private_key}; webvpn={response.session_token}"
            )
        return response

    def _scan_due(self):
        return bool(self._named_scan and self.csd_wrapper and not self._scanned)

    def _request_login(self):
        response = self._start_authentication()

        # Handle client-cert-request by retrying without cert (#164)
        no_cert = False
        if isinstance(response, CertRequestResponse):
            no_cert = True
            response = self._start_authentication(no_cert=True)

        return self._resolve_group_selection(response, no_cert=no_cert)

    def _detect_authentication_target_url(self):
        # Follow possible redirects in a GET request
        # Authentication will occur using a POST request on the final URL.
        # stream=True: only the final URL matters, never the body. Some
        # gateways (Meraki MX) answer GET / with headers and a body that
        # never ends, which would hang a full read until timeout.
        with create_probe_session(
            self.proxy, ssl_legacy=self.ssl_legacy, verify_tls=self.verify_tls
        ).get(
            self.host.vpn_url,
            timeout=self.timeout,
            stream=True,
        ) as response:
            response.raise_for_status()
            self.host.address = response.url
        logger.debug("Auth target url", url=self.host.vpn_url)

    def _resolve_group_selection(self, response, no_cert=False):
        """Handle a gateway that answers the init request with a group list.

        When the ``<group-select>`` we sent does not name a valid tunnel
        group (e.g. after the admins renamed the groups), the ASA falls back
        to its default group and returns a ``<select name="group_list">``
        form instead of an SSO login URL. Like openconnect, we pick the
        right group and redo the init request with it.
        """
        tried = set()
        while isinstance(response, GroupSelectResponse):
            same = self.auth_group and _match_group(self.auth_group, [response.selected])
            if response.form_login and (same or not self.auth_group):
                return response.form_login
            if self.auth_group and _match_group(self.auth_group, [response.selected]):
                # We asked for this exact group and the gateway still wants a
                # non-SSO form: the group exists but does not use SAML.
                raise AuthGroupSelectionError(
                    f"VPN group '{response.selected}' does not offer SAML/SSO login "
                    "(the gateway asked for a username/password form instead). "
                    f"Available groups: {_format_groups(response.groups)}. "
                    'Pick a different one with --authgroup "<group>".'
                )

            choice = _match_group(self.auth_group, response.groups) if self.auth_group else None
            if choice is None:
                if self.auth_group:
                    logger.warning(
                        "Requested VPN group is not offered by the gateway",
                        requested=self.auth_group,
                        available=response.groups,
                    )
                if self.group_selector is not None:
                    choice = self.group_selector(
                        response.groups, response.selected, self.auth_group
                    )
            if response.form_login and not choice:
                return response.form_login
            if not choice or choice in tried:
                raise AuthGroupSelectionError(
                    "The VPN gateway asks for a group selection and "
                    + (
                        f"'{self.auth_group}' is not one of the offered groups. "
                        if self.auth_group
                        else "no group was given. "
                    )
                    + f"Available groups: {_format_groups(response.groups)}. "
                    'Use --authgroup "<group>", or set "name" in the profile to the group.'
                )
            tried.add(choice)
            logger.info("Selecting VPN group", group=choice)
            self.auth_group = choice
            response = self._start_authentication(no_cert=no_cert)
            if isinstance(response, CertRequestResponse) and not no_cert:
                no_cert = True
                response = self._start_authentication(no_cert=True)
        return response

    def _start_authentication(self, no_cert=False):
        request = _create_auth_init_request(
            self.host,
            self.host.vpn_url,
            self.version,
            no_cert,
            group=self.auth_group,
            client_os=self.client_os,
        )
        # Never log raw auth bodies at DEBUG: the request/response envelopes
        # carry SAML/auth material and (in the finish step) the VPN session
        # token. Logging them verbatim at --log-level DEBUG would write
        # replayable secrets to stderr/log files.
        # Log only a non-sensitive breadcrumb instead.
        logger.debug("Sending auth init request", request_bytes=len(request))
        response = self.session.post(self.host.vpn_url, request, timeout=self.timeout)
        logger.debug(
            "Auth init response received",
            status=response.status_code,
            response_bytes=len(response.content),
        )
        named = named_host_scan(response.content)
        if named and not self._named_scan and not self.csd_wrapper:
            logger.info(
                "The gateway offers a host scan (Cisco Secure Desktop). If it refuses "
                "the login, give a script for the scan with --csd-wrapper."
            )
        self._named_scan = named or self._named_scan
        return parse_response(response)

    async def _authenticate_in_browser(self, auth_request_response, display_mode):
        if display_mode == HEADLESS_MODE:
            from openconnect_saml.headless import HeadlessAuthenticator

            headless = HeadlessAuthenticator(
                proxy=self.proxy,
                credentials=self.credentials,
                ssl_legacy=self.ssl_legacy,
                timeout=self.timeout,
                allowed_hosts=getattr(self, "allowed_hosts", None),
                verify_tls=getattr(self, "verify_tls", True),
                auth_script=getattr(self, "auth_script", None),
                trust_device=self.trust_device,
            )
            return await headless.authenticate(auth_request_response)

        if display_mode in (CHROME_MODE, CHROME_HIDDEN_MODE):
            from openconnect_saml.browser.chrome import ChromeBrowser

            async with ChromeBrowser(
                headless=display_mode == CHROME_HIDDEN_MODE,
                proxy=self.proxy,
                timeout=self.timeout * 1000,
                channel=self.chrome_channel,
                executable_path=self.chrome_executable,
                user_data_dir=self.chrome_user_data_dir,
                trust_device=self.trust_device,
                stay_signed_in=self.stay_signed_in,
            ) as browser:
                cookies = await browser.authenticate_at(
                    url=str(auth_request_response.login_url),
                    credentials=self.credentials,
                    final_url=str(auth_request_response.login_final_url),
                    token_cookie_name=str(auth_request_response.token_cookie_name),
                )
                token_name = str(auth_request_response.token_cookie_name)
                if token_name in cookies:
                    return cookies[token_name]
                raise LoginNotCompletedError(
                    f"SSO token cookie '{token_name}' not found after Chrome authentication"
                )

        return await authenticate_in_browser(
            self.proxy,
            auth_request_response,
            self.credentials,
            display_mode,
            window_width=self.window_width,
            window_height=self.window_height,
        )

    def _complete_authentication(self, auth_request_response, sso_token, host_scan_token=None):
        request = _create_auth_finish_request(
            self.host,
            auth_request_response,
            sso_token,
            self.version,
            client_os=self.client_os,
            host_scan_token=host_scan_token,
        )
        # The finish request embeds the SSO token and the finish response
        # carries the VPN *session token* - logging either verbatim at DEBUG
        # leaks a replayable credential. Breadcrumb only.
        logger.debug("Sending auth finish request", request_bytes=len(request))
        response = self.session.post(self.host.vpn_url, request, timeout=self.timeout)
        logger.debug(
            "Auth finish response received",
            status=response.status_code,
            response_bytes=len(response.content),
        )
        return parse_response(response)


class AuthenticationError(Exception):
    pass


class LoginNotCompletedError(AuthenticationError):
    """The login in the browser ended without a result."""


class AuthResponseError(AuthenticationError):
    pass


class HostScanFailed(AuthenticationError):
    """The host scan the gateway asked for did not go through."""


class AuthGroupSelectionError(AuthenticationError):
    """The gateway wants a group selection we could not satisfy."""


def generate_strap_keys():
    """Create the client keys for Cisco's STRAP session binding.

    Returns ``(private_key, public_key, dh_public_key)``, each Base64 of
    the DER encoding, in the formats openconnect uses: the gateway binds
    the session to ``public_key`` and openconnect proves possession of
    ``private_key`` when it opens the tunnel. The second key pair is only
    announced; it serves the external-browser flow, which is not used here.
    """
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    def public_b64(key):
        der = key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        return base64.b64encode(der).decode("ascii")

    key = ec.generate_private_key(ec.SECP256R1())
    private_der = key.private_bytes(
        serialization.Encoding.DER,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )
    dh_key = ec.generate_private_key(ec.SECP256R1())
    return base64.b64encode(private_der).decode("ascii"), public_b64(key), public_b64(dh_key)


class SSLLegacyAdapter(requests.adapters.HTTPAdapter):
    """HTTP adapter for old VPN appliances that current TLS defaults refuse.

    Allows unsafe legacy renegotiation (``OP_LEGACY_SERVER_CONNECT``) and
    the cipher suites Python leaves out by default: RSA key exchange and
    SHA-1 MACs, which is all some older gateways offer. Without them the
    handshake ends in ``SSLV3_ALERT_HANDSHAKE_FAILURE``.
    """

    def __init__(self, *args, verify_tls=True, **kwargs):
        self._verify_tls = verify_tls
        super().__init__(*args, **kwargs)

    def init_poolmanager(self, *args, **kwargs):
        ctx = ssl.create_default_context()
        if not self._verify_tls:
            # requests cannot switch verification off on a context that
            # still checks host names; it raises ValueError instead.
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        try:
            ctx.options |= ssl.OP_LEGACY_SERVER_CONNECT  # type: ignore[attr-defined]
        except AttributeError:
            # OP_LEGACY_SERVER_CONNECT not available on older Python/OpenSSL
            logger.warning("ssl.OP_LEGACY_SERVER_CONNECT not available, skipping")
        try:
            ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
        except ssl.SSLError:
            logger.warning("Legacy TLS cipher suites not available, skipping")
        kwargs["ssl_context"] = ctx
        return super().init_poolmanager(*args, **kwargs)


def create_http_session(proxy, version, ssl_legacy=False, verify_tls=True, client_os=None):
    session = requests.Session()
    session.proxies = {"http": proxy, "https": proxy}
    session.headers.update(
        {
            "User-Agent": client_user_agent(version, client_os),
            "Accept": "*/*",
            "Accept-Encoding": "identity",
            "X-Transcend-Version": "1",
            "X-Aggregate-Auth": "1",
            "X-Support-HTTP-Auth": "true",
            "Content-Type": "application/x-www-form-urlencoded",
            # I know, it is invalid but that's what Anyconnect sends
        }
    )
    session.verify = verify_tls
    if not verify_tls:
        # ``REQUESTS_CA_BUNDLE`` / ``CURL_CA_BUNDLE`` env vars override
        # ``session.verify=False`` unless we also opt out of env handling.
        # Without this the user's --no-cert-check has no effect on systems
        # that set those vars (which is the default on most Linux distros).
        session.trust_env = False
        # Suppress urllib3's noisy InsecureRequestWarning since we've made an
        # explicit, deliberate choice to skip cert validation. The user opted
        # in via --no-cert-check.
        try:
            import urllib3

            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        except Exception:  # noqa: BLE001
            pass
        logger.warning(
            "TLS certificate verification disabled - only do this for "
            "self-signed corporate gateways you trust."
        )
    if ssl_legacy:
        logger.info("Enabling SSL legacy renegotiation support")
        adapter = SSLLegacyAdapter(verify_tls=verify_tls)
        session.mount("https://", adapter)
    return session


def create_probe_session(proxy, ssl_legacy=False, verify_tls=True):
    """Create a redirect-probe session without AnyConnect-only headers."""
    session = requests.Session()
    session.proxies = {"http": proxy, "https": proxy}
    session.verify = verify_tls
    if not verify_tls:
        # See `create_http_session` for the rationale on trust_env.
        session.trust_env = False
    if ssl_legacy:
        logger.info("Enabling SSL legacy renegotiation support")
        adapter = SSLLegacyAdapter(verify_tls=verify_tls)
        session.mount("https://", adapter)
    return session


E = objectify.ElementMaker(annotate=False)


def _create_auth_init_request(host, url, version, no_cert=False, group=None, client_os=None):
    ConfigAuth = getattr(E, "config-auth")
    Version = E.version
    DeviceId = getattr(E, "device-id")
    GroupSelect = getattr(E, "group-select")
    GroupAccess = getattr(E, "group-access")
    Capabilities = E.capabilities
    AuthMethod = getattr(E, "auth-method")
    ClientCertFail = getattr(E, "client-cert-fail")

    root = ConfigAuth(
        {"client": "vpn", "type": "init", "aggregate-auth-version": "2"},
        Version({"who": "vpn"}, version),
        DeviceId(resolve_client_platform(client_os)),
        GroupSelect(host.name if group is None else group),
        GroupAccess(url),
        Capabilities(AuthMethod("single-sign-on-v2")),
    )
    if no_cert:
        root.append(ClientCertFail())

    return etree.tostring(root, pretty_print=True, xml_declaration=True, encoding="UTF-8")


def _preview(content):
    """The start of an answer for an error line, without a host scan in
    it: its ticket and token are secrets."""
    text = content[:500].decode("utf-8", errors="replace")
    return re.split(r"<[^\s<>]*host-scan", text, maxsplit=1)[0]


def parse_response(resp):
    resp.raise_for_status()
    try:
        xml = objectify.fromstring(resp.content, parser=make_safe_parser())
    except etree.XMLSyntaxError:
        # Fallback: use recovery parser for malformed XML (e.g. <br> tags) (#171)
        xml = objectify.fromstring(resp.content, parser=make_safe_parser(recover=True))
    t = xml.get("type")
    if t == "auth-request":
        return parse_auth_request_response(xml, response_url=getattr(resp, "url", None))
    elif t == "complete":
        return parse_auth_complete_response(xml)
    else:
        # #121: Better error for unexpected response types after 2FA
        raw_preview = _preview(resp.content)
        logger.error(
            "Unexpected response type from VPN server",
            response_type=t,
            raw_preview=raw_preview,
        )
        return UnexpectedResponse(response_type=t, raw_content=resp.content)


def _first_text_by_local_name(node, name):
    """Return the first text value for an XML child with *name*, ignoring namespaces."""
    matches = node.xpath(".//*[local-name()=$name]", name=name)
    for match in matches:
        text = getattr(match, "text", None)
        if text:
            return str(text)
    return None


def _first_form_action(auth_node, response_url=None):
    """Find a form action in newer Cisco/Duo auth-request responses (#20)."""
    forms = auth_node.xpath('.//*[local-name()="form"]')
    for form in forms:
        action = form.get("action")
        if action:
            return urljoin(response_url or "", action)
    return None


def _group_list(auth_node):
    """Return ``(options, selected)`` from a ``<select name="group_list">``.

    Cisco gateways send this when the requested ``<group-select>`` is not a
    valid group. Options may carry a ``value`` attribute; when they don't,
    the visible text is the value openconnect sends back.
    """
    selects = auth_node.xpath('.//*[local-name()="select"][@name="group_list"]')
    if not selects:
        return [], None
    options, selected = [], None
    for opt in selects[0].xpath('./*[local-name()="option"]'):
        value = (opt.get("value") or (opt.text or "")).strip()
        if not value or not value.isprintable():
            continue
        options.append(value)
        if (opt.get("selected") or "").lower() == "true":
            selected = value
    return options, selected


def _match_group(requested, groups):
    """Case-insensitive exact match of *requested* against *groups*."""
    want = (requested or "").strip().casefold()
    for group in groups:
        if group and group.strip().casefold() == want:
            return group
    return None


def _format_groups(groups):
    return ", ".join(f"'{g}'" for g in groups) or "(none)"


def _auth_field(auth_node, name):
    try:
        return auth_node[name]
    except (AttributeError, KeyError):
        return _first_text_by_local_name(auth_node, name)


def parse_auth_request_response(xml, response_url=None):
    # Handle client-cert-request responses (#164)
    if hasattr(xml, "client-cert-request"):
        logger.info("client-cert-request received")
        return CertRequestResponse()

    # Defensive check: ensure auth element exists (#5)
    if not hasattr(xml, "auth"):
        raise AuthResponseError("Response missing 'auth' element")

    if xml.auth.get("id") != "main":
        raise AuthResponseError(f"Expected auth id 'main', got '{xml.auth.get('id')}'")

    try:
        sso_url = _auth_field(xml.auth, "sso-v2-login")
        login_url = sso_url or _first_form_action(xml.auth, response_url)
        groups, selected = ([], None) if sso_url else _group_list(xml.auth)
        login_final_url = _auth_field(xml.auth, "sso-v2-login-final") or login_url
        token_cookie_name = _auth_field(xml.auth, "sso-v2-token-cookie-name") or "webvpn"
        if not login_url:
            if groups:
                logger.info("Gateway requested a group selection", groups=groups, selected=selected)
                return GroupSelectResponse(groups=groups, selected=selected)
            child_names = [etree.QName(child).localname for child in xml.auth.iterchildren()]
            raise AuthResponseError(
                "SAML auth-request is missing sso-v2-login and no form action fallback "
                f"was found. Available auth children: {', '.join(child_names) or '(none)'}"
            )
        resp = AuthRequestResponse(
            auth_id=xml.auth.get("id"),
            auth_title=getattr(xml.auth, "title", ""),
            auth_message=getattr(xml.auth, "message", ""),  # #161/#175: defensive getattr
            auth_error=getattr(xml.auth, "error", ""),
            opaque=xml.opaque,
            login_url=login_url,
            login_final_url=login_final_url,
            token_cookie_name=token_cookie_name,
            error_cookie_name=_auth_field(xml.auth, "sso-v2-error-cookie-name") or "",
        )
    except AttributeError as exc:
        raise AuthResponseError(
            "Required SAML auth attributes were not found in the VPN response. "
            "If this server uses Duo/Azure MFA, try --browser chrome and rerun with "
            "--log-level DEBUG for diagnostics."
        ) from exc

    logger.info(
        "Response received",
        id=resp.auth_id,
        title=resp.auth_title,
        message=resp.auth_message,
    )
    if groups:
        return GroupSelectResponse(groups=groups, selected=selected, form_login=resp)
    return resp


@attr.s
class AuthRequestResponse:
    auth_id = attr.ib(converter=str)
    auth_title = attr.ib(converter=str)
    auth_message = attr.ib(converter=str)
    auth_error = attr.ib(converter=str)
    login_url = attr.ib(converter=str)
    login_final_url = attr.ib(converter=str)
    token_cookie_name = attr.ib(converter=str)
    opaque = attr.ib()
    # The cookie by which the gateway says that it refused the login
    error_cookie_name = attr.ib(converter=str, default="")


@attr.s
class GroupSelectResponse:
    """Init response that offers a group list instead of an SSO login URL."""

    groups = attr.ib(factory=list)
    selected = attr.ib(default=None)
    # The form has an address of its own, at which the login may go on.
    form_login = attr.ib(default=None)


@attr.s
class CertRequestResponse:
    """Returned when server requests a client certificate."""

    pass


@attr.s
class UnexpectedResponse:
    """Returned when the server sends an unrecognised response type."""

    response_type = attr.ib(default=None)
    raw_content = attr.ib(default=b"", repr=False)


def parse_auth_complete_response(xml):
    if not hasattr(xml, "auth"):
        raise AuthResponseError("Response missing 'auth' element")
    if xml.auth.get("id") != "success":
        raise AuthResponseError(f"Expected auth id 'success', got '{xml.auth.get('id')}'")

    # #175: Some servers use banner instead of message
    if hasattr(xml.auth, "banner") and xml.auth.banner.text:
        auth_message = xml.auth.banner.text
    else:
        auth_message = getattr(xml.auth, "message", "")

    # The text as it stands: a hash of digits only must not be read as a number.
    cert_hash = (xml.config["vpn-base-config"]["server-cert-hash"].text or "").strip()
    # It goes on the command line of openconnect, on Windows through
    # PowerShell: nothing but the signs of a hash may pass.
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9+/=:-]{0,199}", cert_hash):
        raise AuthResponseError("The certificate hash in the gateway's answer is not a hash")

    resp = AuthCompleteResponse(
        auth_id=xml.auth.get("id"),
        auth_message=auth_message,
        session_token=xml["session-token"],
        server_cert_hash=cert_hash,
    )
    logger.info("Response received", id=resp.auth_id, message=resp.auth_message)
    return resp


@attr.s
class AuthCompleteResponse:
    auth_id = attr.ib(converter=str)
    auth_message = attr.ib(converter=str)
    # Not in the repr: error paths log and raise this object.
    session_token = attr.ib(converter=str, repr=False)
    server_cert_hash = attr.ib(converter=str)


def _create_auth_finish_request(
    host, auth_info, sso_token, version, client_os=None, host_scan_token=None
):
    hostname = socket.gethostname()

    ConfigAuth = getattr(E, "config-auth")
    Version = E.version
    DeviceId = getattr(E, "device-id")
    SessionToken = getattr(E, "session-token")
    SessionId = getattr(E, "session-id")
    Auth = E.auth
    SsoToken = getattr(E, "sso-token")

    root = ConfigAuth(
        {"client": "vpn", "type": "auth-reply", "aggregate-auth-version": "2"},
        Version({"who": "vpn"}, version),
        DeviceId({"computer-name": hostname}, resolve_client_platform(client_os)),
        SessionToken(),
        SessionId(),
        auth_info.opaque,
        Auth(SsoToken(sso_token)),
    )
    if host_scan_token:
        root.append(getattr(E, "host-scan-token")(host_scan_token))
    return etree.tostring(root, pretty_print=True, xml_declaration=True, encoding="UTF-8")
