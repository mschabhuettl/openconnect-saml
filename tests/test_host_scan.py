"""The host scan (Cisco Secure Desktop) during the login.

A stand-in gateway over TLS asks for the scan the way openconnect's source
describes it, and gives no session without it. No real gateway and no real
scan program was tried.
"""

import asyncio
import base64
import datetime
import hashlib
import http.server
import json
import os
import ssl
import sys
import threading
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
import requests
import structlog
from lxml import etree

from openconnect_saml.authenticator import AuthenticationError, Authenticator, HostScanFailed
from openconnect_saml.host_scan import _cookie_domain, named_host_scan

x509 = pytest.importorskip("cryptography.x509")
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402

TICKET = "TICKET0123"
TOKEN = "TOKEN-do-not-log-4567"
WAIT = "/+CSCOE+/sdesktop/wait.html"

LOGIN = """<?xml version="1.0" encoding="UTF-8"?>
<config-auth client="vpn" type="auth-request" aggregate-auth-version="2">
<opaque is-for="sg"><tunnel-group>SAML</tunnel-group></opaque>
<auth id="main">
<title>Login</title>
<message>Please complete the authentication process.</message>
<sso-v2-login>https://idp.example.com/login</sso-v2-login>
<sso-v2-login-final>https://vpn.example.com/done</sso-v2-login-final>
<sso-v2-token-cookie-name>acSamlv2Token</sso-v2-token-cookie-name>
</auth>
%s</config-auth>
"""
HOST_SCAN = f"""<host-scan>
<host-scan-ticket>{TICKET}</host-scan-ticket>
<host-scan-token>{TOKEN}</host-scan-token>
<host-scan-base-uri>/CACHE</host-scan-base-uri>
<host-scan-wait-uri>%s</host-scan-wait-uri>
</host-scan>
"""
REFUSED = """<?xml version="1.0" encoding="UTF-8"?>
<config-auth client="vpn" type="auth-request" aggregate-auth-version="2">
<opaque is-for="sg"><tunnel-group>SAML</tunnel-group></opaque>
<auth id="main">
<error id="13">Unable to complete connection: Cisco Secure Desktop not installed on the client</error>
<form><select name="group_list" label="GROUP:"><option selected="true">SAML</option></select></form>
</auth>
</config-auth>
"""
BARE = """<?xml version="1.0" encoding="UTF-8"?>
<config-auth client="vpn" type="auth-request" aggregate-auth-version="2">
<opaque is-for="sg"><tunnel-group>SAML</tunnel-group></opaque>
<auth id="main"><title>Login</title><message>Checking this machine.</message></auth>
</config-auth>
"""
GROUPS = """<?xml version="1.0" encoding="UTF-8"?>
<config-auth client="vpn" type="auth-request" aggregate-auth-version="2">
<opaque is-for="sg"><tunnel-group>Default</tunnel-group></opaque>
<auth id="main">
<form><select name="group_list" label="GROUP:"><option selected="true">Other</option>
<option>Chosen</option></select></form>
</auth>
</config-auth>
"""
COMPLETE = """<?xml version="1.0" encoding="UTF-8"?>
<config-auth client="vpn" type="complete" aggregate-auth-version="2">
<session-token>SESSION</session-token>
<auth id="success"><message>ok</message></auth>
<config><vpn-base-config><server-cert-hash>HASH</server-cert-hash></vpn-base-config></config>
</config-auth>
"""
STILL_CHECKING = '<html><head><meta http-equiv="refresh" content="1"></head></html>'

# The script given with --csd-wrapper: writes down how it was called and
# hands a result to the gateway, as a script of openconnect would.
SCRIPT = """#!{python}
import json, os, ssl, sys, urllib.request
with open({record!r}, "w") as f:
    json.dump({{"argv": sys.argv[1:], "env": {{k: v for k, v in os.environ.items()
               if k.startswith("CSD_")}}}}, f)
print("a line on standard output")
request = urllib.request.Request(
    "https://" + os.environ["CSD_HOSTNAME"] + "/+CSCOE+/sdesktop/scan.xml?reusebrowser=1",
    data=b"endpoint.os.version=\\"test\\";",
    headers={{"Cookie": "sdesktop=" + os.environ["CSD_TOKEN"]}},
)
urllib.request.urlopen(request, context=ssl._create_unverified_context()).read()
{end}
"""


class Gateway:
    """Asks for a host scan if *wait* is set, and insists on it if *insists*."""

    def __init__(
        self,
        tmp_path,
        wait=WAIT,
        insists=True,
        checks=2,
        wait_answer=None,
        wait_status=200,
        redirects=False,
        closes=False,
        holds_back=False,
        first_error=False,
        bare=False,
        root_redirects=False,
        after_group=False,
        token=TOKEN,
        kind="auth-request",
    ):
        self.wait, self.insists, self.checks, self.wait_answer = wait, insists, checks, wait_answer
        self.wait_status, self.redirects, self.closes = wait_status, redirects, closes
        self.holds_back, self.first_error = holds_back, first_error
        self.bare, self.root_redirects, self.after_group = bare, root_redirects, after_group
        self.token, self.kind = token, kind
        self.seen = []  # (method, path, body, cookie)
        self.scanned = False
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "localhost")])
        now = datetime.datetime.now(datetime.timezone.utc)
        cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=1))
            .sign(key, hashes.SHA256())
        )
        self.certificate = cert.public_bytes(serialization.Encoding.DER)
        public = key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        self.pin = base64.b64encode(hashlib.sha256(public).digest()).decode()
        pem = tmp_path / "gateway.pem"
        pem.write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
            + cert.public_bytes(serialization.Encoding.PEM)
        )
        gateway = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):
                pass

            def _answer(self, body, kind="text/xml", status=200, to=None):
                data = body.encode()
                self.send_response(status)
                self.send_header("Content-Type", kind)
                self.send_header("Content-Length", str(len(data)))
                if to:
                    self.send_header("Location", to)
                if gateway.closes:
                    self.send_header("Connection", "close")
                    self.close_connection = True
                self.end_headers()
                self.wfile.write(data)

            def _note(self, body=b""):
                cookie = self.headers.get("Cookie", "")
                gateway.seen.append((self.command, self.path, body, cookie))
                return cookie

            def do_GET(self):
                cookie = self._note()
                if self.path == "/" and gateway.root_redirects:
                    return self._answer("moved", "text/html", 302, "/+webvpn+/index.html")
                if self.path != WAIT:
                    return self._answer("<html></html>", "text/html")
                if gateway.wait_answer is not None:
                    return self._answer(gateway.wait_answer, "text/html", gateway.wait_status)
                if gateway.redirects:
                    return self._answer("", "text/html", 302, f"https://{gateway.netloc}/elsewhere")
                if f"sdesktop={TOKEN}" in cookie and gateway.scanned and gateway.checks <= 0:
                    return self._answer(
                        '<?xml version="1.0"?><hostscan><status>ok</status></hostscan>'
                    )
                gateway.checks -= 1
                return self._answer(STILL_CHECKING, "text/html")

            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
                cookie = self._note(body)
                if self.path.startswith("/+CSCOE+/sdesktop/scan.xml"):
                    gateway.scanned = f"sdesktop={TOKEN}" in cookie
                    return self._answer("<hostscan/>")
                xml = etree.fromstring(body)
                if xml.get("type") == "init":
                    scan = HOST_SCAN % gateway.wait if gateway.wait else ""
                    scan = scan.replace(TOKEN, gateway.token)
                    if gateway.after_group and xml.findtext("group-select") != "Chosen":
                        return self._answer(GROUPS)
                    if gateway.bare and not gateway.scanned:
                        return self._answer(BARE.replace("</config-auth>", scan + "</config-auth>"))
                    if gateway.kind != "auth-request":
                        return self._answer((LOGIN % scan).replace("auth-request", gateway.kind))
                    if gateway.holds_back and not gateway.scanned:
                        return self._answer(
                            REFUSED.replace("</config-auth>", scan + "</config-auth>")
                        )
                    if gateway.first_error:
                        return self._answer(
                            (LOGIN % scan).replace("<title>", "<error>no</error><title>")
                        )
                    return self._answer(LOGIN % scan)
                passed = gateway.scanned and xml.findtext("host-scan-token") == TOKEN
                if gateway.insists and not passed:
                    return self._answer(REFUSED)
                return self._answer(COMPLETE)

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(pem)
        self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        self.netloc = f"localhost:{self.server.server_address[1]}"
        self.url = f"https://{self.netloc}/"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()

    def to_the_gateway(self):
        """The requests of the program itself, without those of the script."""
        return [s for s in self.seen if "scan.xml" not in s[1]]


@pytest.fixture
def gateway(tmp_path, request):
    made = Gateway(tmp_path, **getattr(request, "param", {}))
    yield made
    made.close()


@pytest.fixture
def script(tmp_path):
    if sys.platform == "win32":
        pytest.skip("the stand-in script cannot be started on Windows")

    def make(end="sys.exit(0)"):
        path = tmp_path / "csd-script"
        record = tmp_path / "called.json"
        path.write_text(SCRIPT.format(python=sys.executable, record=str(record), end=end))
        path.chmod(0o700)
        return str(path), record

    return make


@pytest.fixture(autouse=True)
def no_pause():
    with (
        patch("openconnect_saml.host_scan.PAUSE", 0),
        patch("openconnect_saml.host_scan.WAIT_SECONDS", 20),
    ):
        yield


def login(gateway, **kwargs):
    host = MagicMock()
    host.vpn_url = gateway.url
    host.name = "SAML"
    auth = Authenticator(host, version="4.7.00136", verify_tls=False, timeout=10, **kwargs)
    auth._detect_authentication_target_url = MagicMock()
    with patch.object(auth, "_authenticate_in_browser", AsyncMock(return_value="sso-token")):
        return asyncio.run(auth.authenticate("shown"))


def test_the_scan_runs_before_the_login_and_the_gateway_gives_a_session(gateway, script, capfd):
    path, record = script()
    with structlog.testing.capture_logs() as logs:
        response = login(gateway, csd_wrapper=path)
    assert response.session_token == "SESSION"

    # The order openconnect keeps: ask, scan, wait, ask again, then answer.
    steps = [(method, path.split("?")[0]) for method, path, _, _ in gateway.seen]
    posts = [i for i, step in enumerate(steps) if step == ("POST", "/")]
    scan = steps.index(("POST", "/+CSCOE+/sdesktop/scan.xml"))
    waits = [i for i, step in enumerate(steps) if step == ("GET", WAIT)]
    assert len(posts) == 3 and len(waits) == 3
    assert posts[0] < scan < waits[0] and waits[-1] < posts[1] < posts[2]
    kinds = [etree.fromstring(gateway.seen[i][2]).get("type") for i in posts]
    assert kinds == ["init", "init", "auth-reply"]
    # The cookie goes with every request after the scan, the token with the last.
    assert all(f"sdesktop={TOKEN}" in gateway.seen[i][3] for i in waits + posts[1:])
    assert etree.fromstring(gateway.seen[posts[2]][2]).findtext("host-scan-token") == TOKEN
    assert etree.fromstring(gateway.seen[posts[1]][2]).find("host-scan-token") is None

    # The script was called as openconnect calls it.
    called = json.loads(record.read_text())
    md5 = hashlib.md5(gateway.certificate).hexdigest().upper()
    assert called["argv"] == [
        "",
        "-ticket",
        f'"{TICKET}"',
        "-stub",
        '"0"',
        "-group",
        '"SAML"',
        "-certhash",
        f'"{md5}:"',
        "-url",
        f'"https://{gateway.netloc}/CACHE"',
        "-langselen",
    ]
    assert called["env"] == {
        "CSD_TOKEN": TOKEN,
        "CSD_HOSTNAME": gateway.netloc,
        "CSD_SHA256": gateway.pin,
    }

    # What the script prints does not reach standard output, and the token
    # is in no log line.
    out, err = capfd.readouterr()
    assert "a line on standard output" in err and "a line on standard output" not in out
    assert TOKEN not in repr(logs) and TOKEN not in out and TOKEN not in err
    named = named_host_scan((LOGIN % (HOST_SCAN % WAIT)).encode())
    assert TOKEN not in repr(named) and TICKET not in repr(named)


def test_a_script_that_ends_with_an_error_does_not_end_the_login(gateway, script):
    path, _ = script("sys.exit(3)")
    with structlog.testing.capture_logs() as logs:
        assert login(gateway, csd_wrapper=path).session_token == "SESSION"
    assert [line for line in logs if line.get("status") == 3 and line["log_level"] == "warning"]


@pytest.mark.parametrize("gateway", [{"insists": False}], indirect=True)
def test_without_the_option_the_login_is_as_before(gateway):
    with structlog.testing.capture_logs() as logs:
        assert login(gateway).session_token == "SESSION"
    assert [(m, p) for m, p, _, _ in gateway.seen] == [("POST", "/"), ("POST", "/")]
    assert all(cookie == "" for _, _, _, cookie in gateway.seen)
    assert b"host-scan" not in gateway.seen[1][2]
    assert any("--csd-wrapper" in line["event"] for line in logs)


def test_without_the_option_a_gateway_that_insists_refuses(gateway):
    with pytest.raises(AuthenticationError):
        login(gateway)
    assert [(m, p) for m, p, _, _ in gateway.seen] == [("POST", "/"), ("POST", "/")]


@pytest.mark.parametrize("gateway", [{"wait": "", "insists": False}], indirect=True)
def test_a_gateway_without_a_scan_never_runs_the_script(gateway, script):
    path, record = script()
    assert login(gateway, csd_wrapper=path).session_token == "SESSION"
    assert not record.exists()
    assert [(m, p) for m, p, _, _ in gateway.seen] == [("POST", "/"), ("POST", "/")]
    assert b"host-scan" not in gateway.seen[1][2]


@pytest.mark.parametrize(
    "gateway",
    [
        {"wait": "https://elsewhere.example/wait"},
        {"wait": "//elsewhere.example/wait"},
        {"wait": "wait.html"},
        {"wait": "/\\\\elsewhere.example/wait"},
    ],
    indirect=True,
)
def test_an_address_that_is_not_a_path_of_the_gateway_is_refused(gateway, script):
    path, record = script()
    with pytest.raises(AuthenticationError, match="not a path"):
        login(gateway, csd_wrapper=path)
    assert not record.exists()
    assert len(gateway.seen) == 1


def test_a_script_that_cannot_be_run_ends_the_login(gateway, tmp_path):
    with pytest.raises(AuthenticationError, match="Could not run the host scan script"):
        login(gateway, csd_wrapper=str(tmp_path / "missing"))
    assert not [s for s in gateway.seen if s[1] == WAIT]


@pytest.mark.parametrize("gateway", [{"wait_answer": "<html>no</html>"}], indirect=True)
def test_an_unknown_answer_while_waiting_ends_the_login(gateway, script):
    path, _ = script()
    with pytest.raises(AuthenticationError, match="unknown answer"):
        login(gateway, csd_wrapper=path)


@pytest.mark.parametrize("gateway", [{"wait_answer": STILL_CHECKING}], indirect=True)
def test_a_gateway_that_never_finishes_ends_the_login(gateway, script):
    path, _ = script()
    with (
        patch("openconnect_saml.host_scan.WAIT_SECONDS", 0),
        pytest.raises(AuthenticationError, match="did not finish"),
    ):
        login(gateway, csd_wrapper=path)


@pytest.mark.parametrize("gateway", [{"wait_answer": "", "wait_status": 500}], indirect=True)
def test_an_error_of_the_gateway_while_waiting_ends_the_login(gateway, script):
    path, _ = script()
    with pytest.raises(requests.HTTPError):
        login(gateway, csd_wrapper=path)


@pytest.mark.parametrize("gateway", [{"redirects": True}], indirect=True)
def test_a_redirect_while_waiting_is_not_followed_and_ends_the_wait(gateway, script):
    path, _ = script()
    assert login(gateway, csd_wrapper=path).session_token == "SESSION"
    assert [path for _, path, _, _ in gateway.seen].count(WAIT) == 1
    assert not [path for _, path, _, _ in gateway.seen if "elsewhere" in path]


@pytest.mark.parametrize("gateway", [{"closes": True}], indirect=True)
def test_the_certificate_is_read_from_a_gateway_that_closes_each_connection(gateway, script):
    path, record = script()
    assert login(gateway, csd_wrapper=path).session_token == "SESSION"
    assert json.loads(record.read_text())["env"]["CSD_SHA256"] == gateway.pin


@pytest.mark.parametrize("gateway", [{"holds_back": True}], indirect=True)
def test_the_scan_runs_when_the_first_answer_offers_no_login_yet(gateway, script):
    path, record = script()
    assert login(gateway, csd_wrapper=path).session_token == "SESSION"
    assert record.exists()


@pytest.mark.parametrize("gateway", [{"bare": True}], indirect=True)
def test_the_scan_runs_when_the_first_answer_has_nothing_but_the_scan(gateway, script):
    path, record = script()
    assert login(gateway, csd_wrapper=path).session_token == "SESSION"
    assert record.exists()


@pytest.mark.parametrize("gateway", [{"bare": True}], indirect=True)
def test_without_the_option_such_an_answer_fails_as_before_and_one_line_names_the_option(gateway):
    with structlog.testing.capture_logs() as logs, pytest.raises(AuthenticationError):
        login(gateway)
    assert len([line for line in logs if "--csd-wrapper" in line["event"]]) == 1
    assert [(m, p) for m, p, _, _ in gateway.seen] == [("POST", "/")]


@pytest.mark.parametrize("gateway", [{"after_group": True}], indirect=True)
def test_a_scan_named_after_the_choice_of_a_group_runs_once(gateway, script):
    path, record = script()
    response = login(gateway, csd_wrapper=path, group_selector=lambda *_: "Chosen")
    assert response.session_token == "SESSION"
    assert json.loads(record.read_text())["argv"][5:7] == ["-group", '"Chosen"']
    assert [path.split("?")[0] for _, path, _, _ in gateway.seen].count(
        "/+CSCOE+/sdesktop/scan.xml"
    ) == 1


@pytest.mark.parametrize("gateway", [{"root_redirects": True}], indirect=True)
def test_the_certificate_is_read_from_a_gateway_that_redirects(gateway, script):
    path, record = script()
    assert login(gateway, csd_wrapper=path).session_token == "SESSION"
    assert json.loads(record.read_text())["env"]["CSD_SHA256"] == gateway.pin
    assert not [path for _, path, _, _ in gateway.seen if "webvpn" in path]


@pytest.mark.parametrize("gateway", [{"kind": "something-else"}], indirect=True)
def test_an_answer_of_an_unknown_kind_is_shown_without_the_scan(gateway):
    with (
        structlog.testing.capture_logs() as logs,
        pytest.raises(AuthenticationError) as caught,
    ):
        login(gateway)
    assert "sso-v2-login" in repr(logs)
    for secret in (TICKET, TOKEN):
        assert secret not in repr(logs) and secret not in str(caught.value)


@pytest.mark.parametrize("gateway", [{"token": "TOK EN"}, {"token": "TOK&#10;EN"}], indirect=True)
def test_a_token_that_cannot_go_into_a_header_is_refused_before_the_script(gateway, script):
    path, record = script()
    with pytest.raises(HostScanFailed, match="not allowed") as caught:
        login(gateway, csd_wrapper=path)
    assert "TOK" not in str(caught.value) and not record.exists()


def test_the_preview_of_an_answer_ends_before_a_scan_with_a_prefix_as_well():
    from openconnect_saml.authenticator import _preview

    for tag in ("host-scan", "c:host-scan", "a.b-c:host-scan", "a\u00b7b:host-scan"):
        answer = f"<config-auth><auth/><{tag}><x>{TICKET}</x></{tag}></config-auth>"
        assert _preview(answer.encode()) == "<config-auth><auth/>"
    assert _preview(b"<config-auth><auth/></config-auth>") == "<config-auth><auth/></config-auth>"


def test_a_failed_scan_ends_with_one_line_and_exit_code_1():
    from openconnect_saml import app

    with (
        patch.object(app, "_login", side_effect=HostScanFailed("why")),
        structlog.testing.capture_logs() as logs,
    ):
        assert app._login_and_connect(MagicMock(), MagicMock(), None, lambda code: code) == 1
    assert [line["event"] for line in logs] == ["The host scan failed: why"]


@pytest.mark.parametrize("gateway", [{"first_error": True}], indirect=True)
def test_the_ticket_and_the_token_are_in_no_error(gateway):
    with structlog.testing.capture_logs() as logs, pytest.raises(AuthenticationError) as caught:
        login(gateway)
    for secret in (TICKET, TOKEN):
        assert secret not in repr(logs) and secret not in str(caught.value)


def test_a_script_that_runs_too_long_ends_the_login_without_naming_the_ticket(gateway, script):
    path, _ = script("import time; time.sleep(30)")
    with (
        patch("openconnect_saml.host_scan.SCRIPT_SECONDS", 2),
        pytest.raises(HostScanFailed, match="did not end within 2 seconds") as caught,
    ):
        login(gateway, csd_wrapper=path)
    assert caught.value.__cause__ is None and caught.value.__suppress_context__
    assert not [s for s in gateway.seen if s[1] == WAIT]


def test_a_script_stopped_by_a_signal_ends_the_login(gateway, script):
    path, _ = script("import signal; os.kill(os.getpid(), signal.SIGKILL)")
    with pytest.raises(HostScanFailed, match="stopped by a signal"):
        login(gateway, csd_wrapper=path)
    assert not [s for s in gateway.seen if s[1] == WAIT]


def test_a_script_named_without_a_directory_is_taken_from_the_current_one(
    gateway, script, monkeypatch
):
    path, record = script()
    monkeypatch.chdir(os.path.dirname(path))
    monkeypatch.setenv("PATH", "/nowhere")
    assert login(gateway, csd_wrapper=os.path.basename(path)).session_token == "SESSION"
    assert record.exists()


def test_without_the_package_for_it_the_script_gets_no_pin(gateway, script, monkeypatch):
    path, record = script()
    monkeypatch.setenv("CSD_SHA256", "left-over")
    with (
        patch.dict(sys.modules, {"cryptography": None}),
        structlog.testing.capture_logs() as logs,
    ):
        assert login(gateway, csd_wrapper=path).session_token == "SESSION"
    called = json.loads(record.read_text())
    assert "CSD_SHA256" not in called["env"]
    md5 = hashlib.md5(gateway.certificate).hexdigest().upper()
    assert f'"{md5}:"' in called["argv"]
    assert any("without CSD_SHA256" in line["event"] for line in logs)


@pytest.mark.parametrize(
    ("host", "sent_to", "not_sent_to"),
    [
        ("vpn.example.com", "https://vpn.example.com/w", "https://example.com/w"),
        ("vpn", "https://vpn:8443/w", "https://vpn2/w"),
        ("10.0.0.1", "https://10.0.0.1/w", "https://10.0.0.11/w"),
        ("2001:db8::1", "https://[2001:db8::1]/w", "https://[2001:db8::2]/w"),
    ],
)
def test_the_cookie_goes_to_the_gateway_only_and_never_without_tls(host, sent_to, not_sent_to):
    session = requests.Session()
    session.cookies.set("sdesktop", TOKEN, domain=_cookie_domain(host), path="/", secure=True)

    def cookie(url):
        return session.prepare_request(requests.Request("GET", url)).headers.get("Cookie")

    assert cookie(sent_to) == f"sdesktop={TOKEN}"
    assert cookie(not_sent_to) is None
    assert cookie(sent_to.replace("https://", "http://")) is None


@pytest.mark.parametrize("missing", ["ticket", "token", "base-uri", "wait-uri"])
def test_a_scan_with_a_part_missing_is_none(missing):
    scan = (HOST_SCAN % WAIT).replace(f"<host-scan-{missing}>", "<x>")
    scan = scan.replace(f"</host-scan-{missing}>", "</x>")
    assert named_host_scan((LOGIN % scan).encode()) is None
    assert named_host_scan((LOGIN % (HOST_SCAN % WAIT)).encode()).ticket == TICKET
    assert named_host_scan(b"not xml at all") is None
