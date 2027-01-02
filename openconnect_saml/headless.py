"""Headless SAML authenticator - no browser/display required.

Provides two strategies:
1. **Automatic**: Uses requests + lxml to submit SAML forms (username/password/TOTP)
   automatically. Works for standard Azure AD / Microsoft Online flows.
2. **Callback**: Starts a local HTTP server and prints the SAML URL for the user
   to open in their own browser. The server captures the auth callback.

Falls back from automatic → callback when the flow can't be automated
(e.g. CAPTCHA, unsupported MFA, JavaScript-heavy pages).
"""

from __future__ import annotations

import asyncio
import contextlib
import html
import re
import secrets
import subprocess
import sys
import threading
import time
from email.utils import parsedate_to_datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import TYPE_CHECKING
from urllib.parse import parse_qs, quote_plus, urljoin, urlparse

import requests
import structlog

from openconnect_saml import once
from openconnect_saml.host_scan import script_kind
from openconnect_saml.redact import path_for_log, url_for_log

if TYPE_CHECKING:
    pass

logger = structlog.get_logger()

# Default port for the local callback server
DEFAULT_CALLBACK_PORT = 29786
# Timeout for waiting on callback (seconds)
DEFAULT_CALLBACK_TIMEOUT = 300

# For HeadlessAuthenticator._asks(): what a user can act on in a page, by its
# tag and by what it says it is in its role attribute.
_CONTROLS = (
    "input",
    "button",
    "select",
    "textarea",
    "area",
    "iframe",
    "object",
    "embed",
    "summary",
)
# Ids in the frame of Keycloak's login pages, base theme and v2
_KEYCLOAK_FRAME = (
    "kc-locale",
    "login-select-toggle",
    "kc-attempted-username",
    "reset-login",
    "kc-select-try-another-way-form",
    "kc-switch-organization-form",
    "changeTheme",
)
# What one extension puts into the form of "Trust this device?" beside the
# two answers, by id, with the kinds of element it may be
_QUESTION_PARTS = {
    "trusted-device-name": {("input", "text")},
    "kcTrustedDeviceConfirmationCheck": {("input", "checkbox")},
    "registerWebAuthn": {("button", "submit"), ("button", ""), ("input", "submit")},
}
_ROLES = {
    "button",
    "link",
    "checkbox",
    "radio",
    "switch",
    "option",
    "menuitem",
    "menuitemcheckbox",
    "menuitemradio",
    "tab",
    "treeitem",
    "textbox",
    "combobox",
    "listbox",
    "slider",
    "spinbutton",
    "searchbox",
}


# Hosts that handle authentication for Microsoft Entra ID / Azure AD /
# Microsoft 365 SSO. The login flow is JavaScript-heavy (Conditional
# Access, FIDO2, push, hash-based redirects) and the pure ``requests``
# scripted path can't drive it reliably. Detect these hosts up-front so
# we can give a clearer error than "Max authentication steps exceeded".
_ENTRA_HOSTS = (
    "login.microsoftonline.com",
    "login.microsoftonline.us",
    "login.microsoftonline.de",
    "login.partner.microsoftonline.cn",
    "login.live.com",
    "login.windows.net",
)


def _is_ms_entra_idp(login_url: str) -> bool:
    try:
        host = (urlparse(login_url).hostname or "").lower()
    except (ValueError, AttributeError):
        return False
    return any(host == h or host.endswith("." + h) for h in _ENTRA_HOSTS)


_ENTRA_HEADLESS_HINT = (
    "Microsoft Entra ID / Azure AD detected as the IdP. The pure-HTTP "
    "headless backend can't drive its JavaScript-based login flow.\n"
    "Use ``--browser chrome`` instead. With ``--browser-display-mode hidden`` "
    "it needs no display and also works on servers and in containers.\n\n"
    "  pip install 'openconnect-saml[chrome]'\n"
    "  playwright install chromium\n"
    "  openconnect-saml connect <profile> --browser chrome --browser-display-mode hidden\n"
)


class HeadlessAuthError(Exception):
    """Raised when headless authentication fails."""


class EntraAuthError(HeadlessAuthError):
    """Raised when the scripted Microsoft Entra ID login fails."""


class LoginRefusedError(HeadlessAuthError):
    """The login page rejected the password or the one-time code."""


def _is_temporary(exc) -> bool:
    """A login page that cannot be reached or has a server error is no failed
    login: such errors are passed on as they are, so that the caller can try
    again later."""
    if isinstance(exc, requests.HTTPError):
        return exc.response is not None and exc.response.status_code >= 500
    return isinstance(exc, (requests.ConnectionError, requests.Timeout))


def _same_server(one, other) -> bool:
    """Whether two addresses are for one scheme, host and port. The host is
    compared as a server reads it: in any case, and with the port of the
    scheme whether it is written out or not."""
    ports = {"https": 443, "http": 80}
    try:
        a, b = urlparse(one), urlparse(other)
        return (a.scheme, a.hostname, a.port or ports.get(a.scheme)) == (
            b.scheme,
            b.hostname,
            b.port or ports.get(b.scheme),
        )
    except ValueError:  # a port that is no number
        return False


def _has_terminal() -> bool:
    return any(s is not None and s.isatty() for s in (sys.stdin, sys.stdout, sys.stderr))


class HeadlessAuthenticator:
    """Authenticate to a SAML SSO endpoint without a browser.

    Parameters
    ----------
    proxy : str or None
        HTTP(S) proxy URL.
    credentials : Credentials or None
        Username/password/TOTP credentials.
    ssl_legacy : bool
        Enable legacy SSL renegotiation.
    timeout : int
        HTTP request timeout in seconds.
    callback_port : int
        Port for the local callback server.
    callback_timeout : int
        Max seconds to wait for browser callback.
    """

    def __init__(
        self,
        proxy=None,
        credentials=None,
        ssl_legacy=False,
        timeout=30,
        callback_port=DEFAULT_CALLBACK_PORT,
        callback_timeout=DEFAULT_CALLBACK_TIMEOUT,
        allowed_hosts: list[str] | None = None,
        verify_tls: bool = True,
        auth_script: str | None = None,
        trust_device: bool = False,
    ):
        self.proxy = proxy
        self.credentials = credentials
        self.ssl_legacy = ssl_legacy
        self.timeout = timeout
        self.callback_port = callback_port
        self.callback_timeout = callback_timeout
        # Hostname whitelist for headless redirect chain (#11). When None,
        # the gateway and login_url hosts are auto-allowed. When a non-empty
        # list, every redirect target must match (exact hostname or
        # ``*.suffix`` glob).
        self.allowed_hosts: list[str] | None = list(allowed_hosts) if allowed_hosts else None
        self.verify_tls = verify_tls
        self.auth_script = auth_script
        self.trust_device = trust_device
        # The answers of this login, for the message about one that stops
        self._hops: list[str] = []
        self._token_name = None
        # The cookie by which the gateway says no, and whether it was set
        self._error_name = ""
        self._refused = False
        self._final_url = ""
        self._cookie_set_here = ""
        # The question whether to trust this device has had its answer
        self._answered = False
        # The one-time code of this login, once a page has asked for it
        self._code_asked = False
        self._code_value = None
        # The values that went into a request, by kind
        self._given: dict[str, set[str]] = {}
        self.session = self._create_session()

    def _secret(self, kind):
        """The password or the one-time code, noted for ``_count``."""
        value = getattr(self.credentials, kind)
        if value:
            self._given.setdefault(kind, set()).add(value)
        return value

    def _code(self):
        """The one-time code. Its source, which can be an app or a server, is
        asked when a page wants the code, and once in a login."""
        if not self._code_asked:
            self._code_asked = True
            self._code_value = self._secret("totp")
        return self._code_value

    def _count(self, request) -> None:
        """Called for every request, each step of a redirect included: the
        password and the code go out in one request of a login attempt, and
        the next one that would carry them is not sent."""
        for kind, values in self._given.items():
            sends = any(once.carries(request.url, request.body, value) for value in values)
            if sends and not once.take(kind):
                what = "one-time code" if kind == "totp" else kind
                raise LoginRefusedError(
                    f"The login would send the {what} a second time. That is not "
                    "done: check it and start the login again."
                )

    def _create_session(self):
        """Create a requests session with appropriate headers."""
        from openconnect_saml.authenticator import SSLLegacyAdapter

        session = requests.Session()
        send = session.send

        def send_once(request, **kwargs):
            self._count(request)
            return send(request, **kwargs)

        session.send = send_once  # type: ignore[method-assign]
        session.hooks["response"].append(self._note)
        if self.proxy:
            session.proxies = {"http": self.proxy, "https": self.proxy}
        session.headers.update(
            {
                "User-Agent": (
                    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
                    "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
                ),
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                "Accept-Language": "en-US,en;q=0.5",
            }
        )
        if self.ssl_legacy:
            from openconnect_saml.authenticator import SSLLegacyAdapter

            adapter = SSLLegacyAdapter(verify_tls=self.verify_tls)
            session.mount("https://", adapter)
        session.verify = self.verify_tls
        if not self.verify_tls:
            # ``REQUESTS_CA_BUNDLE`` env var would otherwise override
            # ``session.verify=False`` and silently re-enable verification.
            session.trust_env = False
        return session

    def _host_allowed(self, url: str) -> bool:
        """Check if ``url``'s hostname is on the whitelist.

        ``self.allowed_hosts == None`` means "no whitelist enforcement"
        (default behaviour). An empty list means "block everything"
        (probably never useful but explicit). Globs of the form
        ``*.example.com`` match any subdomain of ``example.com``.
        """
        if self.allowed_hosts is None:
            return True
        try:
            host = (urlparse(url).hostname or "").lower()
        except (ValueError, AttributeError):
            return False
        if not host:
            return False
        for entry in self.allowed_hosts:
            entry = entry.strip().lower()
            if not entry:
                continue
            if entry == host:
                return True
            if entry.startswith("*.") and host.endswith(entry[1:]):
                return True
        return False

    async def authenticate(self, auth_request_response):
        """Attempt headless authentication and return the SSO token.

        Strategy:
        1. If a script is provided, run that, otherwise...
        2. If we recognise the IdP as Microsoft Entra ID / Azure AD,
           run the ``_auto_authenticate_entra`` scripted flow. That
           speaks Microsoft's multi-step login protocol
           (GetCredentialType → password → MFA → KMSI → SAML form) and
           works for tenants that allow username + password + TOTP.
           Failure messages from this path are kept verbatim (they
           usually identify the cause: bad credentials, FIDO2-only
           tenant, federated tenant) and the ``--browser chrome``
           hint is appended as guidance.
        3. For non-Entra IdPs, run the generic ``_auto_authenticate``
           form scraper.
        4. If the scraper raises and we're on Entra, surface the same
           combined message - for non-Entra, fall through to the
           callback server (which prints a URL the user opens in a
           browser).
        """
        login_url = str(auth_request_response.login_url)
        login_final_url = str(auth_request_response.login_final_url)
        token_cookie_name = str(auth_request_response.token_cookie_name)
        self._error_name = str(getattr(auth_request_response, "error_cookie_name", "") or "")

        is_entra = _is_ms_entra_idp(login_url)
        failure = ""

        # Priority 1: External auth script
        if self.auth_script and self.credentials.username and self.credentials.password:
            logger.info("Using external auth script", script=self.auth_script)
            try:
                token = await asyncio.get_event_loop().run_in_executor(
                    None,
                    self._run_auth_script,
                    login_url,
                    login_final_url,
                    token_cookie_name,
                )
                if token:
                    return token
            except HeadlessAuthError as exc:
                logger.warning(
                    "Auth script failed, falling back to callback server",
                    error=str(exc),
                )
            except Exception as exc:
                logger.warning(
                    "Auth script failed unexpectedly, falling back to callback server",
                    error=str(exc),
                )

        # Priority 2: Automatic form-based auth
        if self.credentials and self.credentials.username:
            if is_entra:
                logger.info("Attempting scripted Microsoft Entra ID login")
                try:
                    token = await asyncio.get_event_loop().run_in_executor(
                        None,
                        self._auto_authenticate_entra,
                        login_url,
                        login_final_url,
                        token_cookie_name,
                    )
                    if token:
                        return token
                except Exception as exc:
                    if _is_temporary(exc):
                        raise
                    # Keep the actionable cause (wrong creds, FIDO2-only
                    # tenant, federated tenant, ...) and append the
                    # ``--browser chrome`` hint so users have both the
                    # diagnosis and the next step in one message.
                    raise EntraAuthError(f"{exc}\n\n{_ENTRA_HEADLESS_HINT}") from exc
            else:
                logger.info("Attempting automatic headless authentication")
                try:
                    token = await asyncio.get_event_loop().run_in_executor(
                        None,
                        self._auto_authenticate,
                        login_url,
                        login_final_url,
                        token_cookie_name,
                    )
                    if token:
                        return token
                except (EntraAuthError, LoginRefusedError):
                    raise
                except HeadlessAuthError as exc:
                    failure = str(exc)
                    logger.warning(
                        "Automatic headless auth failed, falling back to callback server",
                        error=str(exc),
                    )
                except Exception as exc:
                    if _is_temporary(exc):
                        raise
                    failure = str(exc)
                    logger.warning(
                        "Automatic headless auth failed unexpectedly, "
                        "falling back to callback server",
                        error=str(exc),
                    )

        # Fallback: callback server. It prints an address for a person to open
        # in a browser; without a terminal there is nobody to read it.
        if not _has_terminal():
            raise HeadlessAuthError(
                (failure.rstrip(".") or "The login without a browser is not possible")
                + ". There is no terminal to show the address for a login in a browser, "
                "so the program does not wait for one."
            )
        logger.info("Starting callback server for browser-based authentication")
        token = await asyncio.get_event_loop().run_in_executor(
            None,
            self._callback_authenticate,
            login_url,
            login_final_url,
            token_cookie_name,
        )
        return token

    def _auto_authenticate(self, login_url, login_final_url, token_cookie_name):
        """Automatic form-based authentication using requests + lxml."""
        self._token_name = token_cookie_name
        try:
            return self._follow_login(login_url, login_final_url, token_cookie_name)
        except Exception as exc:
            # However a login ends: which requests led there is said once.
            if self._hops and "The way there" not in str(exc):
                logger.warning(f"The login stopped. {self._way()}")
            raise

    def _follow_login(self, login_url, login_final_url, token_cookie_name):
        self._final_url = login_final_url
        from lxml import html as lxml_html

        # Auto-extend the whitelist (if any) with the obvious endpoints
        # so the user doesn't have to list the gateway + IdP themselves.
        if self.allowed_hosts is not None:
            for url in (login_url, login_final_url):
                host = urlparse(url).hostname
                if host and host.lower() not in (h.lower() for h in self.allowed_hosts):
                    self.allowed_hosts.append(host)

        if not self._host_allowed(login_url):
            raise HeadlessAuthError(
                f"Login URL host {urlparse(login_url).hostname!r} not in allowed_hosts"
            )

        resp = self.session.get(login_url, timeout=self.timeout, allow_redirects=True)
        resp.raise_for_status()

        # What went out in this login: "password", "code", or "nothing"
        # for a form that wants a password when none is saved
        sent: set[str] = set()
        went_on = False
        max_steps = 20
        for step in range(max_steps):
            current_url = resp.url
            logger.debug("Headless auth step", step=step, url=url_for_log(current_url))
            if not self._host_allowed(current_url):
                raise HeadlessAuthError(
                    f"Refusing to follow redirect to {urlparse(current_url).hostname!r} "
                    "(not in allowed_hosts whitelist)"
                )

            # Gateways usually give out a login URL of their own that redirects
            # to the IdP, so Entra ID may only become visible here.
            if (
                _is_ms_entra_idp(current_url)
                and "$Config" in resp.text
                and self.credentials.password
            ):
                try:
                    return self._auto_authenticate_entra(
                        current_url, login_final_url, token_cookie_name, resp=resp
                    )
                except Exception as exc:
                    if _is_temporary(exc):
                        raise
                    raise EntraAuthError(f"{exc}\n\n{_ENTRA_HEADLESS_HINT}") from exc

            # Check if we've reached the final URL
            if self._url_matches(current_url, login_final_url):
                token = self._extract_token(resp, token_cookie_name)
                if token:
                    logger.info("Headless authentication successful")
                    return token
            # Not for the first request: a gateway can set a placeholder there.
            token = step and self._token_on_the_way(resp, login_final_url, token_cookie_name)
            if token:
                logger.info("Headless authentication successful (on the way)")
                return token

            # Check for token in cookies
            token = self._check_cookies_for_token(token_cookie_name)
            if token:
                logger.info("Headless authentication successful (cookie)")
                return token

            # Parse the page
            content_type = resp.headers.get("content-type", "")
            if "html" not in content_type.lower() and "xml" not in content_type.lower():
                raise HeadlessAuthError(f"Unexpected content type: {content_type}")

            doc = lxml_html.fromstring(resp.content, base_url=current_url)
            # What the gateway's own pages are, for the message about a login
            # that stops at one of them or after one
            if _same_server(current_url, login_final_url):
                try:
                    self._hops.append(
                        f"[{path_for_log(current_url)}: {self._structure(doc)} "
                        f"{self._scripts(doc, login_final_url, token_cookie_name)}]"
                    )
                except Exception:  # A page that cannot be described ends no login.
                    self._hops.append(f"[{path_for_log(current_url)}: could not be described]")

            # Find forms
            forms = doc.forms
            if not forms:
                # Maybe a JavaScript redirect - check for meta refresh or common patterns
                meta_url = self._find_meta_refresh(doc, current_url)
                if meta_url:
                    resp = self.session.get(meta_url, timeout=self.timeout, allow_redirects=True)
                    resp.raise_for_status()
                    continue

                # Check for auto-submit forms via regex as fallback
                auto_url = self._find_auto_post_form(resp.text, current_url)
                if auto_url and not self._asks(None, doc):
                    resp = self.session.post(
                        auto_url[0],
                        data=auto_url[1],
                        timeout=self.timeout,
                        allow_redirects=True,
                    )
                    resp.raise_for_status()
                    continue

                # A script that sends the browser on to the address where the
                # login ends, on the server of that address: asked for once.
                final = urlparse(login_final_url)
                scripts = self._scripts(doc, login_final_url, token_cookie_name)
                if (
                    not went_on
                    # A gateway that names no such address of its own has none to go on to.
                    and not self._url_matches(login_url, login_final_url)
                    and self._url_matches(urljoin(current_url, final.path), login_final_url)
                    # named by its whole path or by its last part, in a script that goes on
                    and ("where the login ends: yes" in scripts or "that address: yes; " in scripts)
                    and "goes to another address: yes" in scripts
                    and not self._asks(None, doc)
                ):
                    went_on = True
                    logger.info("The page goes on by script to where the login ends. Following.")
                    self._hops.append("followed the script to where the login ends")
                    resp = self.session.get(
                        login_final_url, timeout=self.timeout, allow_redirects=True
                    )
                    resp.raise_for_status()
                    continue

                refused = (
                    "The gateway refused the login: it set the cookie by which it says so. "
                    if self._refused
                    else ""
                )
                raise HeadlessAuthError(
                    f"{refused}No forms found on page and no redirect detected, at "
                    f"{path_for_log(current_url)}. {self._structure(doc)} {scripts} {self._way()}"
                )

            # Process the first relevant form
            form = forms[0]
            action = form.action or current_url
            if not action.startswith("http"):
                action = urljoin(current_url, action)

            method = (form.method or "POST").upper()

            form_data = self._fields_to_send(form)

            # Fill in credentials
            before = dict(form_data)
            filled = self._fill_form(form, form_data, doc)

            # A page that asks for the password or the code after they went
            # out has rejected them. They are not sent a second time,
            # whatever the form looks like or where it is sent to.
            wanted = self._secrets_in(form, before, form_data)
            if wanted & sent - {"nothing"}:
                raise LoginRefusedError(
                    "The login page asks for the password or the one-time code again. "
                    "They are not sent a second time: check them and start the login again."
                )
            if wanted & sent:
                raise HeadlessAuthError("The login page asks for a password that is not saved.")
            sent |= wanted

            # A form with nothing to fill in is only sent if it leaves nothing
            # to choose, like the ones that pass a login on between servers.
            if not filled and "nothing" in wanted:
                raise HeadlessAuthError("The login page asks for a password that is not saved.")
            if filled and form.xpath(".//*[starts-with(@id, 'kc-trusted-device-')]"):
                raise HeadlessAuthError(
                    f"The login page at {path_for_log(current_url)} asks whether to trust "
                    "this device in the form for the password or the code. It is not sent. "
                    f"{self._structure(doc)}"
                )
            answer = None if filled else self._known_answer(form, doc)
            if answer is not None:
                if self._answered:
                    raise HeadlessAuthError(
                        f"The login page at {path_for_log(current_url)} asks again whether "
                        "to trust this device. It is not answered a second time."
                    )
                self._answered = True
                logger.info(
                    "The login page asks whether to trust this device. Answered: "
                    + ("yes" if self.trust_device else "no")
                )
                form_data = answer
            elif not filled and self._asks(form, doc):
                raise HeadlessAuthError(
                    f"The login page at {path_for_log(current_url)} has a form that asks "
                    "for something this program has no answer to. It is not sent. "
                    f"{self._structure(doc)} {self._way()}"
                )

            if not filled:
                # Check if this is a SAML response form (auto-submit)
                if "SAMLResponse" in form_data or "SAMLRequest" in form_data:
                    logger.debug("Auto-submitting SAML form")
                else:
                    logger.debug("No credential fields found to fill, submitting as-is")

            logger.debug(
                "Submitting form",
                action=url_for_log(action),
                method=method,
                fields=list(form_data.keys()),
            )

            self._cookie_of_the_gateway_page(form, doc, form_data, current_url, action)

            # What went out to the gateway, by name, for the message about a
            # login that stops after it: a browser may send other fields.
            if _same_server(action, login_final_url):
                names = [
                    # a name that could be a token is not shown, as with paths
                    (
                        "*"
                        if len(str(name)) > 24 or len(re.findall(r"\d", str(name))) > 2
                        else re.sub(r"[^A-Za-z0-9_.:-]", "?", str(name))
                    )
                    + ("" if form_data[name] else " (empty)")
                    for name in sorted(form_data, key=str)
                ]
                more = f" and {len(names) - 20} more" if len(names) > 20 else ""
                self._hops.append(f"sent the fields: {', '.join(names[:20]) or 'none'}{more}")

            if method == "GET":
                resp = self.session.get(
                    action, params=form_data, timeout=self.timeout, allow_redirects=True
                )
            else:
                resp = self.session.post(
                    action, data=form_data, timeout=self.timeout, allow_redirects=True
                )
            resp.raise_for_status()

        raise HeadlessAuthError("Max authentication steps exceeded")

    # -- Microsoft Entra ID / Azure AD / Microsoft 365 --------------------
    #
    # Microsoft's login UX is JS-driven, so the generic form scraper
    # ``_auto_authenticate`` can't follow it. The flow is well-documented
    # though: the initial HTML embeds a ``$Config`` JSON object that lists
    # the POST URL and CSRF/state tokens, and there's a small set of
    # endpoints we need to hit in order:
    #
    #   1. POST /common/GetCredentialType - username probe; tells us if
    #      the tenant is federated (redirect us to ADFS) or pure-cloud.
    #   2. POST $Config.urlPost - username + password.
    #   3. SAS / OneWaySMS / TOTP - MFA challenge if required, with the
    #      OTP from ``self.credentials.totp``.
    #   4. KMSI ("Stay signed in?") - auto-decline.
    #   5. The final response carries a ``<form action=ACS_URL>`` whose
    #      ``SAMLResponse`` field is the assertion the gateway expects;
    #      we POST it.
    #
    # This is what the user sees as the "I want everything in the console"
    # flow on issue #19. It's best-effort - Microsoft routinely changes
    # field names, MFA options, and conditional-access gates we can't
    # script (FIDO2, push, certificate auth). When something doesn't
    # match, we raise ``HeadlessAuthError`` so ``authenticate()`` can
    # surface the ``--browser chrome`` hint.
    def _auto_authenticate_entra(self, login_url, login_final_url, token_cookie_name, resp=None):
        from lxml import html as lxml_html

        # Auto-extend the whitelist with login_url / login_final_url /
        # the Entra hosts the flow will redirect through.
        if self.allowed_hosts is not None:
            for url in (login_url, login_final_url):
                host = urlparse(url).hostname
                if host and host.lower() not in (h.lower() for h in self.allowed_hosts):
                    self.allowed_hosts.append(host)
            for h in _ENTRA_HOSTS:
                if h not in (e.lower() for e in self.allowed_hosts):
                    self.allowed_hosts.append(h)

        username = self.credentials.username
        password = self._secret("password")
        if not username or not password:
            raise HeadlessAuthError(
                "Scripted Entra login needs both username AND password "
                "available before connect (no interactive prompt in "
                "this path)."
            )

        # 1. Initial GET - extract $Config{urlPost, sCtx, sFT, canary, ...}
        if resp is None:
            resp = self.session.get(login_url, timeout=self.timeout, allow_redirects=True)
        resp.raise_for_status()
        if not self._host_allowed(resp.url):
            raise HeadlessAuthError(
                f"Refusing to follow redirect to {urlparse(resp.url).hostname!r}"
            )
        cfg = self._parse_entra_config(resp.text)

        # 2. Probe credential type. If federated, the response carries a
        # ``FederationRedirectUrl`` we'd need to follow to ADFS / WS-Trust.
        # That branch isn't supported here yet; surface a clear error.
        gct_url = urljoin(resp.url, "/common/GetCredentialType")
        if not self._host_allowed(gct_url):
            raise HeadlessAuthError(
                f"Refusing to POST to {urlparse(gct_url).hostname!r} (not in allowed_hosts)"
            )
        gct_payload = {
            "username": username,
            "isOtherIdpSupported": True,
            "checkPhones": False,
            "isRemoteNGCSupported": True,
            "isCookieBannerShown": False,
            "isFidoSupported": True,
            "originalRequest": cfg.get("sCtx", ""),
            "country": cfg.get("country", ""),
            "forceotclogin": False,
            "isExternalFederationDisallowed": False,
            "isRemoteConnectSupported": False,
            "federationFlags": 0,
            "isSignup": False,
            "flowToken": cfg.get("sFT", ""),
        }
        gct_resp = self.session.post(
            gct_url,
            json=gct_payload,
            headers={"canary": cfg.get("canary", "")},
            timeout=self.timeout,
        )
        gct_resp.raise_for_status()
        gct = gct_resp.json()
        creds = gct.get("Credentials", {}) if isinstance(gct, dict) else {}
        if creds.get("FederationRedirectUrl"):
            # Federated tenant - route through ADFS / WS-Trust 2005.
            # Returns the response we should treat as if it had come
            # straight from the password POST (i.e. the next page in
            # the main flow). Experimental; logs a warning.
            logger.warning(
                "Federated MS Entra tenant detected - using experimental "
                "WS-Trust flow. If it fails, fall back to '--browser chrome'.",
                federation_redirect=creds["FederationRedirectUrl"],
            )
            resp = self._authenticate_via_ws_trust(
                username=username,
                password=password,
                user_realm_login=username,
            )
            # Hand off to the outer iteration loop - the wresult POST
            # to login.srf typically lands us on a SAMLResponse form.
            doc = lxml_html.fromstring(resp.content, base_url=resp.url)
            saml_token = self._submit_saml_response_form(doc, resp.url, token_cookie_name)
            if saml_token:
                return saml_token
            raise HeadlessAuthError(
                "WS-Trust flow completed but no SAMLResponse form was "
                "returned. The federated tenant may have additional "
                "MFA steps the scripted path can't drive."
            )
        # ``HasPassword=False`` typically means passwordless / FIDO2 only.
        if creds.get("HasPassword") is False:
            raise HeadlessAuthError(
                "Tenant doesn't accept username + password - likely passwordless / FIDO2 only."
            )
        flow_token = gct.get("FlowToken") or cfg.get("sFT", "")

        # 3. POST username + password to urlPost.
        url_post = cfg.get("urlPost") or urljoin(resp.url, "/common/login")
        if not url_post.startswith("http"):
            url_post = urljoin(resp.url, url_post)
        if not self._host_allowed(url_post):
            # ``urlPost`` is taken straight from a JSON blob in the page
            # body. A compromised / malformed page could point it at an
            # attacker-controlled host and exfiltrate the password we're
            # about to submit. Refuse to send credentials anywhere the
            # user's whitelist doesn't already cover.
            raise HeadlessAuthError(
                f"Refusing to POST credentials to "
                f"{urlparse(url_post).hostname!r} (not in allowed_hosts)"
            )
        login_payload = {
            "i13": "0",
            "login": username,
            "loginfmt": username,
            "type": "11",
            "LoginOptions": "3",
            "lrt": "",
            "lrtPartition": "",
            "hisRegion": "",
            "hisScaleUnit": "",
            "passwd": password,
            "ps": "2",
            "psRNGCDefaultType": "",
            "psRNGCEntropy": "",
            "psRNGCSLK": "",
            "canary": cfg.get("canary", ""),
            "ctx": cfg.get("sCtx", ""),
            "hpgrequestid": cfg.get("sessionId", ""),
            "flowToken": flow_token,
            "PPSX": "",
            "NewUser": "1",
            "FoundMSAs": "",
            "fspost": "0",
            "i21": "0",
            "CookieDisclosure": "0",
            "IsFidoSupported": "1",
            "isSignupPost": "0",
            "i19": "1",
        }
        resp = self.session.post(
            url_post,
            data=login_payload,
            timeout=self.timeout,
            allow_redirects=True,
        )
        resp.raise_for_status()

        # 4. Iterate: MFA / KMSI / SAML response form. Each step parses a
        # new $Config from the response and submits the next form.
        code_sent = False
        for step in range(8):
            # Did we already get a SAMLResponse form back to the gateway?
            doc = lxml_html.fromstring(resp.content, base_url=resp.url)
            saml_token = self._submit_saml_response_form(doc, resp.url, token_cookie_name)
            if saml_token:
                return saml_token

            # Wrong password? Microsoft signals via ``arrUserProofs`` /
            # ``urlMsaSignUp`` / a string in the page; cheapest test is
            # the page text.
            page_text = resp.text
            if (
                "Your account or password is incorrect" in page_text
                or "is not a valid email address" in page_text
                or '"sErrorCode":"50126"' in page_text
            ):
                raise HeadlessAuthError(
                    "Microsoft rejected the credentials (wrong username / password / locked out)."
                )

            # Each step of the flow can return a fresh ``urlPost``, and
            # each one needs the same whitelist check before we POST
            # session-bearing fields (TOTP, KMSI choice) to it. Also
            # validate ``resp.url`` after redirects landed us somewhere
            # - same threat model.
            if not self._host_allowed(resp.url):
                raise HeadlessAuthError(
                    f"Entra flow followed a redirect to "
                    f"{urlparse(resp.url).hostname!r} (not in allowed_hosts)"
                )
            cfg = self._parse_entra_config(page_text)
            url_post = cfg.get("urlPost") or resp.url
            if not url_post.startswith("http"):
                url_post = urljoin(resp.url, url_post)
            if not self._host_allowed(url_post):
                raise HeadlessAuthError(
                    f"Refusing to POST to {urlparse(url_post).hostname!r} (not in allowed_hosts)"
                )
            flow_token = cfg.get("sFT", flow_token)
            ctx = cfg.get("sCtx", "")

            # MFA - SAS endpoint expects an OTP code if we have one. The
            # sequence is BeginAuth → EndAuth → ProcessAuth, but for TOTP
            # the simplest working path is a direct POST to the same
            # urlPost with type=22 + otc=<code>.
            if (
                "/common/SAS/" in page_text
                or "OneWaySMS" in page_text
                or '"sPollingUrl"' in page_text
                or '"sasPostUrl"' in page_text
                or "idTxtBx_SAOTCC_OTC" in page_text
            ) and self._code():
                if code_sent:
                    raise LoginRefusedError(
                        "Microsoft asks for the one-time code again. It is not sent a second time."
                    )
                code_sent = True
                otc_payload = {
                    "type": "22",
                    "request": ctx,
                    "mfaAuthMethod": "PhoneAppOTP",
                    "otc": str(self._code()),
                    "login": username,
                    "flowToken": flow_token,
                    "hpgrequestid": cfg.get("sessionId", ""),
                    "canary": cfg.get("canary", ""),
                    "i19": "1",
                }
                resp = self.session.post(
                    url_post,
                    data=otc_payload,
                    timeout=self.timeout,
                    allow_redirects=True,
                )
                resp.raise_for_status()
                continue

            # KMSI - "Stay signed in?" page. Decline with LoginOptions=3.
            if "Kmsi" in page_text or "Stay signed in" in page_text:
                kmsi_payload = {
                    "LoginOptions": "3",
                    "type": "28",
                    "ctx": ctx,
                    "hpgrequestid": cfg.get("sessionId", ""),
                    "flowToken": flow_token,
                    "canary": cfg.get("canary", ""),
                    "i2": "1",
                    "i17": "",
                    "i18": "",
                    "i19": "1",
                }
                resp = self.session.post(
                    url_post,
                    data=kmsi_payload,
                    timeout=self.timeout,
                    allow_redirects=True,
                )
                resp.raise_for_status()
                continue

            # MFA challenge that we can't satisfy from CLI: FIDO2,
            # phone-call, push notification, "More information required".
            if "BeginAuth" in page_text and not self._code():
                raise HeadlessAuthError(
                    "Tenant requires MFA but no TOTP secret is "
                    "available. Enrol the account's authenticator app "
                    "and pass the secret via keyring / `--totp-source`."
                )
            if (
                "FIDO" in page_text
                or "passkey" in page_text.lower()
                or "phoneAppNotification" in page_text
                or "ConvergedProofUpRedirect" in page_text
            ):
                raise HeadlessAuthError(
                    "Tenant requires an interactive MFA method that "
                    "can't be scripted from a console (FIDO2 key / "
                    "phone push / 'More info required')."
                )

            raise HeadlessAuthError(
                f"Unexpected page in Entra flow at step {step}: "
                f"no SAMLResponse, no known challenge."
            )

        raise HeadlessAuthError("Entra flow exceeded its step budget without a SAMLResponse")

    # -- ADFS / WS-Trust 2005 path (federated MS Entra tenants) -----------
    #
    # When ``GetCredentialType`` reports a tenant is federated, login
    # ceremonies don't happen at login.microsoftonline.com - they happen
    # at the customer's ADFS instance, which exposes a WS-Trust 2005
    # SOAP endpoint that swaps username + password for a SAML 1.1
    # assertion. We POST that assertion back to MS at /login.srf with
    # the ``wresult`` parameter, and from there the flow rejoins the
    # normal post-password page (which carries a SAML auto-submit form
    # bound for the SP / Cisco gateway).
    #
    # Documented under MS-MWBF and the ``msal-python`` source.
    # Best-effort and untested against a real federated tenant - the
    # caller logs a clear "experimental" warning and we fall back to
    # ``--browser chrome`` if anything in here surprises us.
    _WS_TRUST_NS = {
        "s": "http://www.w3.org/2003/05/soap-envelope",
        "wst": "http://docs.oasis-open.org/ws-sx/ws-trust/200512",
        "saml": "urn:oasis:names:tc:SAML:1.0:assertion",
    }

    def _authenticate_via_ws_trust(self, *, username, password, user_realm_login):
        """Drive a federated MS Entra tenant through ADFS / WS-Trust.

        Returns the ``requests.Response`` from the final POST to
        ``login.microsoftonline.com/login.srf`` so the caller can
        continue the regular Entra flow.
        """
        # 1. Realm discovery - tells us where the WS-Trust endpoint
        # lives. Returns JSON with ``AuthURL`` (WS-Trust 2005),
        # ``federation_protocol``, etc. ``user_realm_login`` is
        # URL-encoded so a ``+`` in an email alias survives intact
        # (raw ``+`` would be decoded as space by the server).
        realm_url = (
            "https://login.microsoftonline.com/getuserrealm.srf?"
            f"login={quote_plus(user_realm_login)}&xml=0"
        )
        if not self._host_allowed(realm_url):
            raise HeadlessAuthError(
                "Refusing to query realm-discovery on "
                f"{urlparse(realm_url).hostname!r} (not in allowed_hosts)"
            )
        realm_resp = self.session.get(realm_url, timeout=self.timeout)
        realm_resp.raise_for_status()
        realm = realm_resp.json() if hasattr(realm_resp, "json") else {}
        ws_trust_url = realm.get("AuthURL") or realm.get("auth_url")
        if not ws_trust_url:
            raise HeadlessAuthError(
                "Realm-discovery did not return a WS-Trust AuthURL - "
                "tenant federation config may be unusual."
            )
        # Reject anything but HTTPS - credentials are about to leave
        # the process and we won't send them in cleartext even if the
        # IdP is misconfigured.
        if urlparse(ws_trust_url).scheme != "https":
            raise HeadlessAuthError(
                f"WS-Trust AuthURL {ws_trust_url!r} is not HTTPS; "
                "refusing to send credentials over an unencrypted channel."
            )
        if not self._host_allowed(ws_trust_url):
            raise HeadlessAuthError(
                f"WS-Trust endpoint host {urlparse(ws_trust_url).hostname!r} "
                "is not in allowed_hosts; refusing to send credentials "
                "to it."
            )

        # 2. Build + POST SOAP envelope. ADFS validates user/pwd and
        # returns a SAML 1.1 assertion wrapped in an RSTR. We disable
        # automatic redirect-following on this leg specifically: any
        # 30x response would re-POST the credentials to the redirect
        # target, and we don't want to authorise that destination
        # implicitly. If a redirect is required, the IdP needs to be
        # configured to point ``AuthURL`` at the final endpoint.
        soap_body = self._ws_trust_soap_envelope(
            username=username,
            password=password,
            ws_trust_url=ws_trust_url,
        )
        wst_resp = self.session.post(
            ws_trust_url,
            data=soap_body.encode("utf-8"),
            headers={
                "Content-Type": "application/soap+xml; charset=utf-8",
                "SOAPAction": ("http://docs.oasis-open.org/ws-sx/ws-trust/200512/RST/Issue"),
            },
            timeout=self.timeout,
            allow_redirects=False,
        )
        if 300 <= wst_resp.status_code < 400:
            raise HeadlessAuthError(
                f"WS-Trust endpoint returned a {wst_resp.status_code} redirect; "
                "refusing to follow because credentials were just POSTed."
            )
        wst_resp.raise_for_status()

        # 3. Extract the SAML 1.1 assertion (xml fragment).
        from lxml import etree as lxml_etree

        try:
            root = lxml_etree.fromstring(wst_resp.content)
        except lxml_etree.XMLSyntaxError as exc:
            raise HeadlessAuthError(f"WS-Trust response wasn't valid XML: {exc}") from exc
        assertions = root.findall(".//{urn:oasis:names:tc:SAML:1.0:assertion}Assertion")
        if not assertions:
            # Some ADFS error responses are well-formed SOAP faults -
            # surface the fault text if we can find one.
            faults = root.findall(".//{*}Reason") + root.findall(".//{*}Text")
            fault_text = next((f.text for f in faults if f.text), "no fault text")
            raise HeadlessAuthError(f"ADFS rejected the credentials: {fault_text}")
        assertion_xml = lxml_etree.tostring(assertions[0]).decode("utf-8")

        # 4. POST the assertion to login.srf as ``wresult``. Microsoft
        # then issues federated-auth cookies; the response is the
        # post-password page that the main flow expects.
        login_srf = "https://login.microsoftonline.com/login.srf"
        if not self._host_allowed(login_srf):
            raise HeadlessAuthError(
                "Refusing to POST WS-Trust assertion to "
                f"{urlparse(login_srf).hostname!r} (not in allowed_hosts)"
            )
        return self.session.post(
            login_srf,
            data={
                "wa": "wsignin1.0",
                "wresult": (
                    "<t:RequestSecurityTokenResponse "
                    'xmlns:t="http://schemas.xmlsoap.org/ws/2005/02/trust">'
                    f"{assertion_xml}"
                    "</t:RequestSecurityTokenResponse>"
                ),
                "wctx": "",
            },
            timeout=self.timeout,
            allow_redirects=True,
        )

    @classmethod
    def _ws_trust_soap_envelope(cls, *, username, password, ws_trust_url):
        """Build the WS-Trust 2005 RST envelope. Username + password
        go into a UsernameToken; the AppliesTo URI is fixed to MS's
        federation realm."""
        import html as html_mod
        import uuid

        msg_id = f"urn:uuid:{uuid.uuid4()}"
        u = html_mod.escape(username)
        p = html_mod.escape(password)
        # The realm-discovery response is server-controlled; XML-escape
        # it before splicing into ``<a:To>`` so a hostile / malformed
        # URL can't break out of the attribute or inject extra elements.
        addr_to = html_mod.escape(ws_trust_url, quote=True)
        return (
            '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" '
            'xmlns:a="http://www.w3.org/2005/08/addressing" '
            'xmlns:o="http://docs.oasis-open.org/wss/2004/01/'
            'oasis-200401-wss-wssecurity-secext-1.0.xsd">'
            "<s:Header>"
            '<a:Action s:mustUnderstand="1">'
            "http://docs.oasis-open.org/ws-sx/ws-trust/200512/RST/Issue"
            "</a:Action>"
            f"<a:MessageID>{msg_id}</a:MessageID>"
            "<a:ReplyTo><a:Address>http://www.w3.org/2005/08/addressing/anonymous"
            "</a:Address></a:ReplyTo>"
            f'<a:To s:mustUnderstand="1">{addr_to}</a:To>'
            '<o:Security s:mustUnderstand="1">'
            "<o:UsernameToken>"
            f"<o:Username>{u}</o:Username>"
            f"<o:Password>{p}</o:Password>"
            "</o:UsernameToken>"
            "</o:Security>"
            "</s:Header>"
            "<s:Body>"
            "<trust:RequestSecurityToken "
            'xmlns:trust="http://docs.oasis-open.org/ws-sx/ws-trust/200512">'
            '<wsp:AppliesTo xmlns:wsp="http://schemas.xmlsoap.org/ws/2004/09/policy">'
            "<wsa:EndpointReference "
            'xmlns:wsa="http://www.w3.org/2005/08/addressing">'
            "<wsa:Address>urn:federation:MicrosoftOnline</wsa:Address>"
            "</wsa:EndpointReference>"
            "</wsp:AppliesTo>"
            "<trust:KeyType>"
            "http://docs.oasis-open.org/ws-sx/ws-trust/200512/Bearer"
            "</trust:KeyType>"
            "<trust:RequestType>"
            "http://docs.oasis-open.org/ws-sx/ws-trust/200512/Issue"
            "</trust:RequestType>"
            "</trust:RequestSecurityToken>"
            "</s:Body>"
            "</s:Envelope>"
        )

    def _parse_entra_config(self, html_text):
        """Pull the embedded ``$Config = {...}`` JSON out of an Entra
        login page. Returns a dict with at least ``urlPost``, ``sCtx``,
        ``sFT``, ``canary`` if the page is a real Entra login page.
        Returns ``{}`` otherwise.
        """
        import json
        import re

        m = re.search(r"\$Config\s*=\s*(\{.+?\});", html_text, re.DOTALL)
        if not m:
            return {}
        try:
            return json.loads(m.group(1))
        except (json.JSONDecodeError, ValueError):
            return {}

    def _submit_saml_response_form(self, doc, base_url, token_cookie_name):
        """If ``doc`` carries a SAMLResponse auto-submit form, post it
        to its action URL, then read the SSO cookie back. Returns the
        token if found, ``None`` if no SAML form is present.
        """
        for form in doc.forms:
            fields = dict(form.fields) if hasattr(form.fields, "items") else {}
            if "SAMLResponse" not in fields:
                continue
            # Default the action to the page's own URL if the form
            # didn't set one (some IdPs emit ``<form action="">`` and
            # rely on the browser to use the current document URL).
            action = form.action or base_url
            if not action.startswith("http"):
                action = urljoin(base_url, action)
            # Same threat model as urlPost: never POST a SAML assertion
            # to a host the user's whitelist doesn't already cover.
            if not self._host_allowed(action):
                raise HeadlessAuthError(
                    f"Refusing to POST SAMLResponse to "
                    f"{urlparse(action).hostname!r} (not in allowed_hosts)"
                )
            resp = self.session.post(
                action,
                data=fields,
                timeout=self.timeout,
                allow_redirects=True,
            )
            resp.raise_for_status()
            return self._extract_token(resp, token_cookie_name) or self._check_cookies_for_token(
                token_cookie_name
            )
        return None

    def _known_answer(self, form, doc):
        """What to send for a page whose question is known, or None. That is
        Keycloak's "Trust this device?": two elements with ids of their own,
        of which the one that was chosen is sent, and nothing else to act on
        but what is known to stand beside them. A name for the device and a
        box to tick go out as the page has them, as from a browser in which
        only the answer is clicked."""
        chosen, other = (
            form.xpath(".//*[@id=$id]", id=f"kc-trusted-device-{answer}")
            for answer in (("yes", "no") if self.trust_device else ("no", "yes"))
        )
        if len(chosen) != 1 or len(other) != 1:
            return None
        beside = {}
        for key, kinds in _QUESTION_PARTS.items():
            found = form.xpath(".//*[@id=$id]", id=key)
            if len(found) > 1 or any(
                (el.tag, (el.get("type") or "").strip().lower()) not in kinds
                or el.get("formaction") is not None
                for el in found
            ):
                return None
            beside[key] = found
        # A plain link changes nothing in what the answer sends, in the form or beside it.
        links = [
            el for el in doc.iter("a") if not any(el.get(key) for key in ("id", "name", "role"))
        ]
        known = [*chosen, *other, *links, *self._keycloak_frame(doc)]
        if self._asks(form, doc, known + sum(beside.values(), [])):
            return None
        name = chosen[0].get("name")
        kind = (chosen[0].get("type") or "").strip().lower()
        if (
            (chosen[0].tag, kind) not in (("input", "submit"), ("button", ""), ("button", "submit"))
            or any(chosen[0].get(key) is not None for key in ("formaction", "formmethod", "form"))
            or not name
            or self._disabled(chosen[0])
        ):
            return None
        hidden = form.xpath(".//input[@name][translate(@type, 'HIDEN', 'hiden')='hidden']")
        ticked = [el for el in beside["kcTrustedDeviceConfirmationCheck"] if "checked" in el.attrib]
        # As a browser sends them: nothing that is switched off, nothing without a name.
        fields = [
            *((el, "") for el in hidden + beside["trusted-device-name"]),
            *((el, "on") for el in ticked),
        ]
        return {
            **{
                el.get("name"): el.get("value", default)
                for el, default in fields
                if el.get("name") and not self._disabled(el)
            },
            name: chosen[0].get("value", ""),
        }

    @staticmethod
    def _disabled(el) -> bool:
        return el.get("disabled") is not None or any(
            a.tag == "fieldset" and a.get("disabled") is not None for a in el.iterancestors()
        )

    @staticmethod
    def _keycloak_frame(doc) -> list:
        """What Keycloak's templates put around every page of a login: the
        language menu, the user name with the way back to the start, and
        the form for another way to log in. Each by its own id, outside any
        other form, and with nothing that a form sends but hidden fields:
        no name, no field of its own inside, none that belongs to a form
        elsewhere."""
        frame = []
        for name in _KEYCLOAK_FRAME:
            found = doc.xpath("//*[@id=$id]", id=name)
            if len(found) != 1 or any(a.tag == "form" for a in found[0].iterancestors()):
                continue
            part = [el for el in found[0].iter() if isinstance(el.tag, str)]

            def hidden(el):
                return el.tag == "input" and (el.get("type") or "").strip().lower() == "hidden"

            if not any(
                el.tag in ("textarea", "iframe", "object", "embed")
                or el.get("form") is not None
                or el.get("formaction") is not None
                or (el.get("name") is not None and not hidden(el))
                or el.get("contenteditable", "false").strip().lower() != "false"
                or (
                    el is not found[0]
                    and (el.tag in ("form", "select") or (el.tag == "input" and not hidden(el)))
                )
                # A form of the frame is sent by a link, and its one field shows the name.
                or (el.tag == "button" and found[0].tag == "form" and el.get("type") != "button")
                or (el.tag == "input" and not hidden(el) and el.get("readonly") is None)
                for el in part
            ):
                frame += part
        return frame

    @staticmethod
    def _asks(form, doc, known=()) -> bool:
        """True if the page has more than hidden fields and one element that
        sends a form: something to type, to tick, to click or to choose
        between, in a form or beside it. Only a form that carries a finished
        login back (``SAMLResponse``, ``wresult``) is looked at alone, and
        one that passes a login on (``SAMLRequest``) if it is the only form.
        ``form`` is None for a page of which no form is known. ``known`` are
        elements that the caller has an answer for."""
        names = set(form.fields) if form is not None else set()
        alone = {"SAMLResponse", "wresult"} & names or (
            "SAMLRequest" in names and len(doc.forms) == 1
        )
        if alone:
            own = form.get("id")
            elements = [*form.iter()]
            # With the fields that name this form as theirs from outside it.
            elements += [
                el
                for el in doc.iter()
                if own and el.get("form") == own and form not in el.iterancestors()
            ]
        else:
            elements = [*doc.iter()]
        senders = []
        for el in elements:
            if not isinstance(el.tag, str) or el in known:  # a comment
                continue
            kind = (el.get("type") or "").strip().lower()
            if el.tag == "input" and kind == "hidden":
                continue
            if (el.tag == "input" and kind in ("submit", "image")) or (
                el.tag == "button" and kind in ("", "submit")
            ):
                if el.get("formaction") is not None:
                    return True
                senders.append(el)
            elif (
                el.tag in _CONTROLS
                or (el.tag == "a" and (alone or any(a.tag == "form" for a in el.iterancestors())))
                or el.get("onclick") is not None
                or el.get("contenteditable", "false").strip().lower() != "false"
                or set((el.get("role") or "").lower().split()) & _ROLES
            ):
                return True
        # What a page offers without scripts stands in for what it does with them.
        with_scripts = [
            el for el in senders if not any(a.tag == "noscript" for a in el.iterancestors())
        ]
        # The known elements are the choice already: nothing else may send.
        return len(with_scripts or senders) > (0 if known else 1)

    @staticmethod
    def _structure(doc) -> str:
        """What is on a page, for the message about a login that stops there:
        tag, id, name and type, cut short and in plain characters, since
        all of it is the page's own wording. No values and no addresses."""
        found = []
        for el in doc.iter():
            if not isinstance(el.tag, str):
                continue
            if (
                el.tag not in ("form", *_CONTROLS)
                and el.get("onclick") is None
                and el.get("contenteditable") is None
                and not set((el.get("role") or "").lower().split()) & _ROLES
                and not (
                    el.tag == "a"
                    and (el.get("id") or any(a.tag == "form" for a in el.iterancestors()))
                )
            ):
                continue
            attrs = "".join(
                f' {key}="{re.sub(r"[^A-Za-z0-9_.:-]", "?", el.get(key))[:40]}"'
                for key in ("id", "name", "type", "role")
                if el.get(key)
            )
            found.append(f"<{el.tag}{attrs}>")
        # Hidden fields last: there can be many, and the list is cut.
        found.sort(key=lambda one: ' type="hidden"' in one)
        if not found:
            return "On the page: nothing to fill in or to click."
        more = f" and {len(found) - 40} more" if len(found) > 40 else ""
        return f"On the page: {' '.join(found[:40])}{more}."

    @classmethod
    def _fields_to_send(cls, form) -> dict:
        """The fields of a form as a browser sends them when the form is sent
        with the Enter key: no box or choice that is not ticked, and of the
        buttons only the first one that sends the form. A name that several
        fields have gets a list of their values.

        A page that is read without its scripts shows its fields as they are
        before a script switches them on. So a field that is switched off
        goes out all the same, but only the first of its name and not beside
        one that is switched on, and a button that is switched off can be
        the first."""
        found = []  # (name, values, switched off)
        buttons = []
        for el in form.iter("input", "button", "select", "textarea"):
            kind = (el.get("type") or "").strip().lower()
            if (el.tag == "input" and kind in ("submit", "image")) or (
                el.tag == "button" and kind in ("", "submit")
            ):
                buttons.append(el)
                continue
            name = el.get("name")
            if (
                not name
                or el.tag == "button"
                or (el.tag == "input" and kind in ("button", "reset"))
                or (
                    el.tag == "input"
                    and kind in ("checkbox", "radio")
                    and el.get("checked") is None
                )
            ):
                continue
            if el.tag == "input" and kind in ("checkbox", "radio"):
                values = [el.get("value", "on")]
            elif el.tag == "input":
                values = [el.get("value") or ""]
            else:
                value = el.value
                values = [value or ""] if value is None or isinstance(value, str) else list(value)
            found.append((name, values, cls._disabled(el)))
        # The first button outside a set that is switched off, or else the first.
        first = [
            b
            for b in buttons
            if not any(
                a.tag == "fieldset" and a.get("disabled") is not None for a in b.iterancestors()
            )
        ][:1]
        for button in first or buttons[:1]:
            if button.get("name"):
                found.append((button.get("name"), [button.get("value") or ""], False))
        on = {name for name, _values, off in found if not off}
        data: dict = {}
        for name, values, off in found:
            if off and (name in on or name in data):
                continue
            for value in values:
                if name not in data:
                    data[name] = value
                elif isinstance(data[name], list):
                    data[name].append(value)
                else:
                    data[name] = [data[name], value]
        return data

    def _fill_form(self, form, form_data, doc):
        """Fill form fields with credentials. Returns True if anything was filled."""
        if not self.credentials:
            return False

        filled = False
        username = self.credentials.username
        password = self._secret("password")

        # Strategy: look at input types and common field names
        for name, _value in list(form_data.items()):
            input_el = form.xpath(".//input[@name=$name]", name=name)
            if not input_el:
                continue
            el = input_el[0]
            input_type = (el.get("type") or "text").lower()
            name_lower = name.lower()

            # Username / email fields
            if input_type in ("email", "text") and self._is_username_field(name_lower, el):
                if username:
                    form_data[name] = username
                    filled = True
                    logger.debug("Filled username field", field=name)

            # Password fields
            elif input_type == "password":
                if password:
                    form_data[name] = password
                    filled = True
                    logger.debug("Filled password field", field=name)

            # TOTP fields: only one that a user would type the code into
            elif (
                input_type in ("text", "tel", "number")
                and not {"disabled", "readonly", "hidden"} & set(el.attrib)
                and self._is_totp_field(name_lower, el)
                and self._code()
            ):
                form_data[name] = self._code()
                filled = True
                logger.debug("Filled TOTP field", field=name)

        return filled

    def _secrets_in(self, form, before, after) -> set[str]:
        """What ``_fill_form`` put into the form: "password" and "code". "nothing"
        stands for a password field that stayed empty."""
        kinds = set()
        for el in form.xpath(".//input[@name]"):
            name = el.get("name")
            input_type = (el.get("type") or "text").lower()
            changed = after.get(name) != before.get(name)
            if input_type == "password":
                kinds.add("password" if changed else "nothing")
            elif changed and not self._is_username_field(name.lower(), el):
                kinds.add("code")
        return kinds

    @staticmethod
    def _is_username_field(name_lower, el):
        """Heuristic to detect username/email input fields."""
        username_hints = ("user", "email", "login", "loginfmt", "username", "account")
        if any(h in name_lower for h in username_hints):
            return True
        placeholder = (el.get("placeholder") or "").lower()
        if any(h in placeholder for h in username_hints):
            return True
        autocomplete = (el.get("autocomplete") or "").lower()
        return autocomplete in ("username", "email")

    @staticmethod
    def _is_totp_field(name_lower, el):
        """Heuristic to detect TOTP/OTC input fields."""
        totp_hints = ("otp", "otc", "totp", "verification", "code", "token", "mfa")
        if any(h in name_lower for h in totp_hints):
            return True
        placeholder = (el.get("placeholder") or "").lower()
        return any(h in placeholder for h in totp_hints)

    @staticmethod
    def _find_meta_refresh(doc, base_url):
        """Find meta http-equiv=refresh redirect URLs."""
        metas = doc.xpath('//meta[@http-equiv="refresh" or @http-equiv="Refresh"]')
        for meta in metas:
            content = meta.get("content", "")
            match = re.search(r"url\s*=\s*['\"]?([^'\";\s]+)", content, re.IGNORECASE)
            if match:
                url = match.group(1)
                if not url.startswith("http"):
                    url = urljoin(base_url, url)
                return url
        return None

    @staticmethod
    def _find_auto_post_form(html_text, base_url):
        """Detect JavaScript auto-submit forms (common in SAML flows)."""
        # Pattern: form with action + hidden inputs + document.forms[0].submit()
        form_match = re.search(
            r'<form[^>]*action\s*=\s*["\']([^"\']+)["\'][^>]*>(.*?)</form>',
            html_text,
            re.DOTALL | re.IGNORECASE,
        )
        if not form_match:
            return None

        if "submit()" not in html_text.lower():
            return None

        from lxml import html as lxml_html

        found = lxml_html.fromstring(form_match.group(0))
        if not found.forms or HeadlessAuthenticator._asks(None, found):
            return None

        action = html.unescape(form_match.group(1))
        if not action.startswith("http"):
            action = urljoin(base_url, action)

        body = form_match.group(2)
        data = {}
        for inp in re.finditer(
            r'<input[^>]*name\s*=\s*["\']([^"\']+)["\'][^>]*value\s*=\s*["\']([^"\']*)["\']',
            body,
            re.IGNORECASE,
        ):
            data[html.unescape(inp.group(1))] = html.unescape(inp.group(2))
        # Also catch reversed order (value before name)
        for inp in re.finditer(
            r'<input[^>]*value\s*=\s*["\']([^"\']*)["\'][^>]*name\s*=\s*["\']([^"\']+)["\']',
            body,
            re.IGNORECASE,
        ):
            key = html.unescape(inp.group(2))
            if key not in data:
                data[key] = html.unescape(inp.group(1))

        return (action, data)

    def _url_matches(self, current, target):
        """Check if current URL matches the target (ignoring query params)."""
        return _same_server(current, target) and urlparse(current).path == urlparse(target).path

    def _extract_token(self, resp, token_cookie_name):
        """Try to extract the SSO token from response cookies or session cookies."""
        # Check response cookies
        try:
            if token_cookie_name in resp.cookies:
                return resp.cookies[token_cookie_name]
        except requests.cookies.CookieConflictError:
            # One name under several paths: the first with a value.
            for cookie in resp.cookies:
                if cookie.name == token_cookie_name and cookie.value:
                    return cookie.value
        return self._check_cookies_for_token(token_cookie_name)

    @staticmethod
    def _cookies_set(resp) -> list:
        """What an answer does to cookies, in its own order: (name, value),
        with None for one that it takes back."""
        headers = getattr(resp.raw, "headers", None)
        if headers is None:  # an answer that did not come over the wire
            return [(cookie.name, cookie.value) for cookie in resp.cookies]
        found = []
        for line in headers.getlist("Set-Cookie"):
            first, _, attrs = line.partition(";")
            name, _, value = first.partition("=")
            gone = bool(re.search(r"(?i);\s*max-age\s*=\s*(-|0+\s*(;|$))", ";" + attrs))
            expires = re.search(r"(?i);\s*expires\s*=\s*([^;]+)", ";" + attrs)
            if expires and not gone:
                try:
                    when = parsedate_to_datetime(expires.group(1).strip()).timestamp()
                except (TypeError, ValueError, OverflowError):
                    when = None
                gone = when is not None and when <= time.time()
            found.append((name.strip(), None if gone else value.strip().strip('"')))
        return found

    def _token_on_the_way(self, resp, login_final_url, token_cookie_name):
        """The token as it is when a request reaches the final address. A
        browser client stops there; a gateway can send a browser on from
        there and take the token back, also in the answer of that address."""
        token = None
        for hop in [*resp.history, resp]:
            before, own = token, None
            for name, value in self._cookies_set(hop):
                if name == token_cookie_name:
                    token = value or None
                    own = value or own
            if (own or before) and self._url_matches(hop.url, login_final_url):
                return own or token or before
        return None

    def _note(self, resp, **_kwargs) -> None:
        """Called for every answer of this login, for ``_way``. Whatever an
        answer looks like, this does not end a login."""
        try:
            found = self._cookies_set(resp)
            # The cookie that is waited for is always among those named.
            shown = [one for one in found if one[0] == self._token_name]
            shown += [one for one in found if one[0] != self._token_name]
            # The gateway's last word counts: it empties this cookie at the start.
            if self._error_name and _same_server(resp.url, self._final_url):
                for name, value in found:
                    if name == self._error_name:
                        self._refused = bool(value)
            marks = []
            for name, value in dict.fromkeys(shown[:10]):
                name = re.sub(r"[^A-Za-z0-9_.:-]", "?", name)[:40]
                marks.append(
                    name if value else f"{name} emptied" if value == "" else f"{name} taken back"
                )
            if len(shown) > 10:
                marks.append(f"and {len(shown) - 10} more")
            cookies = f" (cookies: {', '.join(marks)})" if marks else ""
            self._hops.append(
                f"{resp.request.method} {path_for_log(resp.url)} {resp.status_code}{cookies}"
            )
        except Exception:  # nosec B110
            self._hops.append("an answer that could not be read")

    def _cookie_of_the_gateway_page(self, form, doc, form_data, current_url, action) -> None:
        """The gateway's page that passes a finished login on (form
        ``samlform`` with the field ``csrf_token``) is taken to put that value
        into the cookie ``CSRFtoken`` by script, since the gateway refuses the
        form without it. That one cookie is set here, for the gateway only, if
        the page's scripts write a cookie and name it, and the gateway has
        not set it itself. No script is run and none is read further."""
        name = "CSRFtoken"
        page = urlparse(current_url)
        value = form_data.get("csrf_token")
        if (
            not _same_server(current_url, self._final_url)
            or not _same_server(action, current_url)
            or form.get("id") != "samlform"
            or not value
            or name in (self._token_name, self._error_name)
        ):
            return
        scripts = " ".join(
            [el.text or "" for el in doc.iter("script")]
            + [
                handler
                for el in doc.iter()
                if isinstance(el.tag, str)
                for key, handler in el.attrib.items()
                if key.lower().startswith("on")
            ]
        )
        if not re.search(r"""cookie\s*(["']\s*\])?\s*=(?!=)""", scripts):
            return
        # The names it gives its cookies where they stand right at the write,
        # for the message only
        names = dict.fromkeys(
            "*" if len(one) > 24 or len(re.findall(r"\d", one)) > 2 else one
            for one in re.findall(
                r"""\.\s*cookie\s*=(?!=)\s*["'`]\s*([A-Za-z0-9_.-]{1,40})=""", scripts
            )
        )
        told = (
            f"the page's script writes cookies ({', '.join(list(names)[:5]) or 'names not read'}; "
            f"names the field csrf_token: {'yes' if 'csrf_token' in scripts else 'no'})"
        )
        request = requests.Request("POST", action).prepare()

        def going_out():
            sent = requests.cookies.get_cookie_header(self.session.cookies, request) or ""
            return [
                one.partition("=")[2].strip('"')
                for one in sent.split("; ")
                if one.partition("=")[0] == name
            ]

        # empty, or what an earlier page of this kind made this program set
        ours = ("", self._cookie_set_here)

        if name not in scripts:
            self._hops.append(f"{told}; none of the name {name}, nothing set here")
        elif any(one not in ours for one in going_out()):
            self._hops.append(f"{told}; the gateway has set {name} itself, it is left as it is")
        elif not re.fullmatch(r"[A-Za-z0-9_.~+/=%-]{1,512}", str(value)):
            self._hops.append(
                f"{told}; {name} not set here, the field's value is not one for a cookie"
            )
        else:
            # as the cookie jar spells a host: without the port, and one
            # without a dot with ".local"
            host = re.sub(r":\d+$", "", page.netloc.rpartition("@")[2]).lower()
            domain = host if "." in host else f"{host}.local"
            for cookie in list(self.session.cookies):
                if (
                    cookie.name == name
                    and cookie.domain.lstrip(".") in (host, domain)
                    and (cookie.value or "").strip('"') in ours
                ):
                    self.session.cookies.clear(cookie.domain, cookie.path, cookie.name)
            self.session.cookies.set(
                name, value, domain=domain, path="/", secure=page.scheme == "https"
            )
            self._cookie_set_here = value
            alone = "" if going_out() == [value] else ", but it does not go out alone"
            self._hops.append(f"{told}; set {name} from the field csrf_token{alone}")

    def _way(self) -> str:
        """The requests of this login, for the message about a login that
        stops at a page: method, path, status and the names of the cookies
        each answer set. No values, no servers."""
        if not self._hops:
            return ""
        earlier = f"{len(self._hops) - 30} earlier, then " if len(self._hops) > 30 else ""
        return f"The way there: {earlier}{', '.join(self._hops[-30:])}."

    @staticmethod
    def _scripts(doc, login_final_url, token_cookie_name) -> str:
        """What the scripts of a page do, for the message about a login that
        stops there: yes or no to fixed questions, and the paths of the
        gateway that they name. Nothing else of them."""
        inline = [el.text or "" for el in doc.iter("script")]
        handlers = [
            value
            for el in doc.iter()
            if isinstance(el.tag, str)
            for key, value in el.attrib.items()
            if key.lower().startswith("on")
        ]
        files = len(doc.xpath("//script[@src]"))
        scripts = " ".join(inline + handlers).replace("\\/", "/")
        if not scripts.strip() and not files:
            return "The page has no script."
        final = urlparse(login_final_url).path
        last = final.rpartition("/")[2]
        facts = {
            "names the address where the login ends": len(final) > 1
            and bool(re.search(re.escape(final) + r"""["'`?#]""", scripts)),
            # as the end of a text in quotes, not as part of a word
            "the last part of that address": bool(last)
            and bool(re.search(r"""["'/]""" + re.escape(last) + r"""["'?#]""", scripts)),
            "the cookie that is waited for": token_cookie_name in scripts,
            "goes to another address": bool(
                re.search(
                    r"\blocation\s*(=(?!=)|\.\s*(href\s*=(?!=)|(replace|assign|reload)\s*\())",
                    scripts,
                )
            ),
            "writes a cookie": bool(re.search(r"document\s*\.\s*cookie\s*=(?!=)", scripts)),
            "reads cookies": bool(re.search(r"document\s*\.\s*cookie\b(?!\s*=(?!=))", scripts)),
            "sends a form": bool(re.search(r"\.\s*(requestSubmit|submit)\s*\(", scripts)),
            "clicks": bool(re.search(r"\.\s*click\s*\(", scripts)),
            "sets a field's value": bool(re.search(r"\.\s*value\s*=(?!=)", scripts)),
        }

        # Paths as a Cisco gateway has them (/+CSCOE+/..., /+webvpn+/...), cut
        # at a question mark; a part that could be a token is not shown.
        def masked(found):
            paths = [
                "/".join(
                    "*" if len(part) > 24 or len(re.findall(r"\d", part)) > 2 else part
                    for part in path.split("/")
                )
                for path in dict.fromkeys(found)
            ]
            return paths[:5], f" and {len(paths) - 5} more" if len(paths) > 5 else ""

        paths, more = masked(re.findall(r"""["'](/\+[A-Za-z0-9_+./-]{1,80})["'?#]""", scripts))
        # files of this server only, by their path up to a question mark
        sources, more_sources = masked(
            src.partition("?")[0].partition("#")[0]
            for src in doc.xpath("//script/@src")
            if re.fullmatch(r"/\+[A-Za-z0-9_+./-]{1,80}([?#].*)?", src, re.S)
        )
        return (
            "A script on the page "
            + "; ".join(f"{what}: {'yes' if true else 'no'}" for what, true in facts.items())
            + f"; scripts from other files: {files}"
            + (f" ({' '.join(sources)}{more_sources})" if sources else "")
            + (f"; paths it names: {' '.join(paths)}{more}." if paths else ".")
        )

    def _check_cookies_for_token(self, token_cookie_name):
        """Check session cookies for the SSO token."""
        for cookie in self.session.cookies:
            if cookie.name == token_cookie_name:
                return cookie.value
        return None

    def _callback_authenticate(self, login_url, login_final_url, token_cookie_name):
        """Start a local HTTP server and wait for the user to authenticate in their browser."""
        result = {"token": None, "error": None}  # nosec
        server_ready = threading.Event()
        server = None
        # Any page in the user's browser can send a request to this port. Only
        # who read the address in the terminal knows this part of it.
        path = f"/{secrets.token_urlsafe(16)}/callback"

        class CallbackHandler(BaseHTTPRequestHandler):
            # A connection that sends nothing does not hold up the next one.
            timeout = 5

            def _is_ours(self):
                try:
                    asked = urlparse(self.path).path.encode()
                except ValueError:
                    asked = b""
                if secrets.compare_digest(asked, path.encode()):
                    return True
                self.send_error(404)
                # What was sent along is read, or the connection can end
                # before the sender has read the answer.
                length = self.headers.get("Content-Length", "")
                if length.isascii() and length.isdigit():
                    with contextlib.suppress(OSError, ValueError):
                        self.rfile.read(min(int(length), 65536))
                return False

            def do_GET(self):
                """Handle GET callback with token in query params or cookies."""
                if not self._is_ours():
                    return
                parsed = urlparse(self.path)
                params = parse_qs(parsed.query)

                # The value of the cookie as it was put into the address, with
                # every "+", "%" and "&" of it: all that follows its name.
                token = None
                if parsed.query.startswith(f"{token_cookie_name}="):
                    token = parsed.query[len(token_cookie_name) + 1 :]
                elif token_cookie_name in params:
                    token = params[token_cookie_name][0]

                # Check common parameter names
                for key in ("token", "session_token", "sso_token", "code"):
                    if key in params and not token:
                        token = params[key][0]

                if token == "VALUE":  # the address as printed, not filled in
                    self.send_error(400, "Put the value of the cookie in place of VALUE")
                elif token:
                    result["token"] = token
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.end_headers()
                    self.wfile.write(
                        b"<html><body><h1>Authentication successful!</h1>"
                        b"<p>You can close this window and return to the terminal.</p>"
                        b"</body></html>"
                    )
                else:
                    self.send_response(400)
                    self.send_header("Content-Type", "text/html")
                    self.end_headers()
                    self.wfile.write(
                        b"<html><body><h1>Missing token</h1>"
                        b"<p>Authentication callback received but no token found.</p>"
                        b"</body></html>"
                    )

            def do_POST(self):
                """Handle POST callback (some SAML flows POST the response)."""
                if not self._is_ours():
                    return
                content_length = int(self.headers.get("Content-Length", 0))
                body = self.rfile.read(content_length).decode("utf-8", errors="replace")
                params = parse_qs(body)

                token = None
                if token_cookie_name in params:
                    token = params[token_cookie_name][0]

                for key in ("token", "session_token", "sso_token", "SAMLResponse"):
                    if key in params and not token:
                        token = params[key][0]

                if token:
                    result["token"] = token

                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(
                    b"<html><body><h1>Authentication callback received.</h1>"
                    b"<p>You can close this window.</p></body></html>"
                )

            def log_message(self, format, *args):
                """Suppress default HTTP server logging. Not the request line:
                it holds the value that was handed over."""
                logger.debug("Callback server got a request")

        try:
            server = HTTPServer(("127.0.0.1", self.callback_port), CallbackHandler)
        except OSError:
            # Port in use - try random port
            server = HTTPServer(("127.0.0.1", 0), CallbackHandler)
        self.callback_port = server.server_address[1]

        server_ready.set()
        callback_url = f"http://127.0.0.1:{self.callback_port}{path}"

        # Show the URL on stderr, stdout may be read by a script (--authenticate)
        separator = "=" * 70
        print(f"\n{separator}", file=sys.stderr)
        print("LOGIN IN YOUR OWN BROWSER", file=sys.stderr)
        print(separator, file=sys.stderr)
        print(
            "\n  1. Open this address in a browser on this machine and log in:\n", file=sys.stderr
        )
        print(f"     {login_url}", file=sys.stderr)
        print(
            "\n  2. The gateway does not send the result here by itself. When the login\n"
            f"     is finished, look up the cookie named {token_cookie_name} that the\n"
            f"     browser now holds for {urlparse(login_final_url).hostname or 'the gateway'}\n"
            "     (developer tools, storage or application, cookies).",
            file=sys.stderr,
        )
        print(
            "\n  3. Open this address, with the value of the cookie in place of VALUE:\n",
            file=sys.stderr,
        )
        print(f"     {callback_url}?{token_cookie_name}=VALUE", file=sys.stderr)
        print(
            "\n  The value lets anybody use your VPN session: do not pass it on.\n"
            f"  Waiting for {self.callback_timeout} seconds.",
            file=sys.stderr,
        )
        print(f"{separator}\n", file=sys.stderr)

        # Run server with timeout
        server.timeout = 1  # Check every second
        deadline = time.monotonic() + self.callback_timeout

        try:
            while time.monotonic() < deadline and result["token"] is None:
                server.handle_request()
        finally:
            server.server_close()

        if result["token"]:
            logger.info("Authentication received via callback server")
            return result["token"]

        raise HeadlessAuthError(
            f"The wait for the value of the cookie {token_cookie_name} timed out after "
            f"{self.callback_timeout} seconds. A login in your own browser is not enough "
            "by itself: see the three steps above, or use --browser qt or --browser chrome."
        )

    def _run_auth_script(self, login_url, login_final_url, token_cookie_name):
        """Run the external auth script and return the SSO token from stdout.

        The script is invoked as:
            <script_path> <login_url> <token_cookie_name> <username>

        The password is fed to the script's stdin (one line, no trailing
        newline added). The script must print the SSO token to stdout.
        Stderr is captured for logging/debugging but not parsed.

        Environment is restricted to ``PATH`` and ``HOME`` only (on
        Windows also ``SYSTEMROOT``) - the
        script doesn't need to inherit our potentially-sensitive env
        (``REQUESTS_CA_BUNDLE``, AWS credentials, keyring tokens, …).
        Add what you need explicitly inside the script.

        Returns the token string, or raises HeadlessAuthError on failure.
        """
        import os as _os

        username = self.credentials.username
        script_path = self.auth_script
        if _os.name == "nt" and script_kind(script_path) in (".cmd", ".bat"):
            # cmd.exe reads the arguments of a batch file again and ends the
            # line at the first & of the address.
            raise HeadlessAuthError(
                f"A .cmd or .bat file cannot be used for --auth-script on Windows: {script_path!r}. "
                "The address of the login would be cut there. Use a program (.exe) instead."
            )
        cmd = [script_path, login_url, token_cookie_name, username]

        # Minimal env: PATH so common tools resolve, HOME for ssh / pass /
        # gnupg / gpg-agent that scripts often shell out to. Anything else
        # the script needs has to be set inside the script.
        env = {
            "PATH": _os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
            "HOME": _os.environ.get("HOME", ""),
        }
        if _os.name == "nt" and "SYSTEMROOT" in _os.environ:
            # Many programs do not start on Windows without it.
            env["SYSTEMROOT"] = _os.environ["SYSTEMROOT"]

        # Don't log the cmd at INFO - it contains the username (and the
        # path to the user's auth script which is itself a hint about
        # their setup). DEBUG is fine.
        logger.debug("Running auth script", script=script_path)

        try:
            result = subprocess.run(  # nosec - script is user-supplied, by design
                cmd,
                input=self._secret("password"),
                capture_output=True,
                text=True,
                timeout=self.timeout,
                env=env,
            )
        except FileNotFoundError:
            raise HeadlessAuthError(
                f"Auth script not found: {script_path!r}. "
                "Check the path and ensure the script is executable."
            ) from None
        except subprocess.TimeoutExpired:
            once.take("password")
            raise HeadlessAuthError(f"Auth script timed out after {self.timeout}s") from None
        # The script has the password now: no other way of logging in gets it.
        once.take("password")

        if result.returncode != 0:
            stderr = (result.stderr or "").strip()
            raise HeadlessAuthError(
                f"Auth script exited with code {result.returncode}: {stderr or 'no stderr output'}"
            )

        token = result.stdout.strip()
        if not token:
            raise HeadlessAuthError("Auth script produced empty stdout (no token)")

        logger.info(
            "Auth script returned token",
            script=script_path,
            token_length=len(token),
        )
        return token
