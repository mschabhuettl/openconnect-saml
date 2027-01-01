"""An address in a log line or a history entry comes without its query."""

import http.server
import io
import json
import logging
import sys
import threading
import time
from unittest.mock import MagicMock, patch

import pytest
import requests
import structlog

from openconnect_saml import app, cli, history, redact
from openconnect_saml.headless import HeadlessAuthenticator
from openconnect_saml.redact import text_for_log

MARKER = "MARKER-not-for-a-log"
FORM = (
    b'<html><body><form method="post" action="/check;s='
    + MARKER.encode()
    + b"?state="
    + MARKER.encode()
    + b'"><input name="username"><input type="password" name="passwd">'
    b"</form></body></html>"
)


@pytest.mark.parametrize(
    "text",
    [
        "https://vpn.example.com/+CSCOE+/saml/sp/login",
        "Request error: 500 Server Error for url: https://idp.example.com:8443/realms/a/login",
        "took 3 s (http://127.0.0.1:8020/a_b-c.d/~e) and 'https://x.example/y'",
        'no address here: a?b=c; with url, "GET" and /a/path?that=stays',
    ],
)
def test_address_without_a_query_is_unchanged(text):
    assert text_for_log(text) == text


@pytest.mark.parametrize(
    ("text", "shown"),
    [
        (
            "500 Server Error: x for url: https://me:pw@idp.example.com/a/b;s=1?SAMLRequest=q#f",
            "500 Server Error: x for url: https://idp.example.com/a/b",
        ),
        (
            "Max retries exceeded with url: /a/b;s=1?code=123456 (Caused by X)",
            "Max retries exceeded with url: /a/b (Caused by X)",
        ),
        (
            'http://127.0.0.1:80 "GET /a/b?code=123456 HTTP/1.1" 200 0',
            'http://127.0.0.1:80 "GET /a/b HTTP/1.1" 200 0',
        ),
        (
            "error='HTTPS://IDP.example.com/a?b=c'\x1b[0m",
            "error='https://IDP.example.com/a'\x1b[0m",
        ),
        ("(see https://idp.example.com/a?b=c)", "(see https://idp.example.com/a)"),
        ("for url: http://h.example/a/(S(b))/c?d=e", "for url: http://h.example/a/(S(b))/c"),
        ("for url: http://h.example/a'b/c?d=e f", "for url: http://h.example/a'b/c f"),
        ("for url: http://h.example/a?b=it's&d=e", "for url: http://h.example/a"),
        ("with url: /a'b?c=d (Caused", "with url: /a'b (Caused"),
        ("adapters were found for 'myapp://back?code=1'", "adapters were found for 'myapp://back'"),
        ("from socks://me:pw@h.example:1080", "from socks://h.example:1080"),
        ("Invalid URL '/a?code=1': No scheme", "Invalid URL '/a' No scheme"),
        (
            "Request error: Failed to parse: 'me:s3cr' is not a valid host or port\x1b[0m [app]",
            "Request error: Failed to parse: (not shown)\x1b[0m [app]",
        ),
        (
            "ValueError: netloc 'me:s3cr\uff0f3t@h:1' contains invalid characters\nnext",
            "ValueError: netloc (not shown)\nnext",
        ),
        (
            "ValueError: 's3cr' does not appear to be an IPv4 or IPv6 address",
            "ValueError: (not shown) does not appear to be an IPv4 or IPv6 address",
        ),
        (
            "ValueError: Unable to determine SOCKS version from socks://me:12/s3cr@h:1\nnext",
            "ValueError: Unable to determine SOCKS version from (not shown)\nnext",
        ),
        (
            "Invalid network in --route: '10.0.0.0/33' does not appear to be an IPv4 or IPv6 network",
            "Invalid network in --route: '10.0.0.0/33' does not appear to be an IPv4 or IPv6 network",
        ),
        (
            """ValueError: "s3'cr" does not appear to be an IPv4 or IPv6 address""",
            "ValueError: (not shown) does not appear to be an IPv4 or IPv6 address",
        ),
        (
            """adapters were found for "myapp:call'back?code=1" x""",
            """adapters were found for "myapp:call'back" x""",
        ),
        (
            """Invalid URL "https:idp/a'b?code=1": No host""",
            """Invalid URL "https:idp/a'b": No host""",
        ),
        ("adapters were found for 'https:idp/x?code=1'", "adapters were found for 'https:idp/x'"),
        (
            "two: http://a.example/x?1 http://b.example/y?2",
            "two: http://a.example/x http://b.example/y",
        ),
    ],
)
def test_host_and_path_stay_and_the_rest_goes(text, shown):
    assert text_for_log(text) == shown


class _Page(http.server.BaseHTTPRequestHandler):
    status = 500

    def do_GET(self):
        body = FORM if self.path.startswith("/login") else b""
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.send_response(200 if body else self.status)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_POST = do_GET

    def log_message(self, *_):
        pass


def error_of_a_login(status):
    """What a login without a browser ends with at a form whose address has
    a query: the server answers with *status*, or with nothing at all for
    None."""
    server = http.server.HTTPServer(("127.0.0.1", 0), type("Page", (_Page,), {"status": status}))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    address = f"http://127.0.0.1:{server.server_port}"
    credentials = MagicMock(username="me", password="pw", totp=None)
    auth = HeadlessAuthenticator(credentials=credentials, timeout=5, callback_timeout=5)
    send = auth.session.post

    def post(url, **kwargs):
        if status is None:
            server.shutdown()
            server.server_close()
        return send(url, **kwargs)

    try:
        with (
            patch.object(auth.session, "post", post),
            pytest.raises(requests.RequestException) as end,
        ):
            auth._auto_authenticate(f"{address}/login", "https://vpn.example.com/final", "t")
    finally:
        if status is not None:
            server.shutdown()
            server.server_close()
    assert MARKER in str(end.value)  # or the tests below show nothing
    return end.value, address


@pytest.fixture
def log_lines():
    """Sets the log up as a run does; gives a function that returns what it wrote."""
    root = logging.getLogger()
    before, level = list(root.handlers), root.level
    root.handlers[:] = []  # as in a run: the handler of the program is the only one
    app.configure_logger(root, "DEBUG")
    written = io.StringIO()
    root.handlers[0].setStream(written)
    yield written.getvalue
    root.handlers[:] = before
    root.setLevel(level)
    cli._configure_default_logging()


@pytest.mark.parametrize("status", [500, 404, None])
def test_error_of_a_request_is_logged_without_what_its_address_carried(log_lines, status):
    exc, address = error_of_a_login(status)
    logger = structlog.get_logger()
    logger.error(f"Request error: {exc}")
    logger.warning("Automatic headless auth failed", error=str(exc))
    try:
        raise exc
    except requests.RequestException:
        logger.exception("with its traceback")
    written = log_lines()
    assert MARKER not in written
    assert written.count("/check") >= 3
    if status:
        assert written.count(f"{address}/check") >= 3


def test_lines_of_the_http_library_come_without_the_query(log_lines):
    error_of_a_login(500)
    written = log_lines()
    assert '"POST /check HTTP/1.1" 500' in written
    assert MARKER not in written


def test_line_before_the_log_is_set_up_comes_without_the_query(capsys):
    exc, address = error_of_a_login(500)
    cli._configure_default_logging()
    structlog.get_logger().error(f"Request error: {exc}", error=str(exc))
    written = capsys.readouterr().err
    assert written.count(f"{address}/check") >= 2
    assert MARKER not in written


def test_history_entry_comes_without_the_query(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
    exc, address = error_of_a_login(500)
    history.ConnectionTracker(server="https://vpn.example.com", profile="work", user="me").error(
        f"re-auth failed: {exc}"
    )
    written = history.history_path().read_text()
    assert f"{address}/check" in json.loads(written)["message"]
    assert MARKER not in written


def test_run_that_ends_with_such_an_error_shows_none_of_it(monkeypatch, capsys):
    exc, address = error_of_a_login(500)

    async def login(*_):
        raise exc

    monkeypatch.setattr(
        "sys.argv", ["openconnect-saml", "--server", "vpn.example.com", "--headless"]
    )
    root = logging.getLogger()
    before, level = list(root.handlers), root.level
    root.handlers[:] = []
    try:
        with patch.object(app, "_run", login):
            assert cli.main() == 4
    finally:
        root.handlers[:] = before
        root.setLevel(level)
        cli._configure_default_logging()
    written = capsys.readouterr()
    assert f"Request error: 500 Server Error: Internal Server Error for url: {address}/check" in (
        written.err
    )
    assert MARKER not in written.err + written.out


def test_run_with_a_proxy_of_the_environment_that_cannot_be_read(monkeypatch, capsys):
    for name in ("no_proxy", "NO_PROXY", "https_proxy"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("HTTPS_PROXY", f"http://me:{MARKER}/x@127.0.0.1:9")
    with pytest.raises(requests.RequestException) as failed:
        requests.get("https://127.0.0.1:1/", timeout=5)
    assert MARKER in str(failed.value)

    async def login(*_):
        raise failed.value

    monkeypatch.setattr(
        "sys.argv", ["openconnect-saml", "--server", "vpn.example.com", "--headless"]
    )
    root = logging.getLogger()
    before, level = list(root.handlers), root.level
    root.handlers[:] = []
    try:
        with patch.object(app, "_run", login):
            assert cli.main() == 4
    finally:
        root.handlers[:] = before
        root.setLevel(level)
        cli._configure_default_logging()
    written = capsys.readouterr()
    assert "Request error: Failed to parse: (not shown)" in written.err
    assert MARKER not in written.err + written.out


def test_history_entry_names_the_server_without_a_login(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
    history.log_event("connected", f"https://me:{MARKER}@vpn.example.com/group")
    written = history.history_path().read_text()
    assert json.loads(written)["server"] == "https://vpn.example.com/group"
    assert MARKER not in written


def test_traceback_of_a_line_from_elsewhere_shows_no_values(log_lines):
    def fails():
        local = MARKER  # noqa: F841
        raise RuntimeError("from a library")

    try:
        fails()
    except RuntimeError:
        logging.getLogger("elsewhere").exception("failed")
    written = log_lines()
    assert "RuntimeError: from a library" in written
    assert MARKER not in written


@pytest.mark.parametrize("error", [requests.exceptions.SSLError, requests.ConnectionError])
def test_doctor_shows_an_error_without_the_query(monkeypatch, error):
    from openconnect_saml import doctor

    def get(*_, **__):
        raise error(f"failed for url: https://vpn.example.com/a?b={MARKER}")

    monkeypatch.setattr(requests, "get", get)
    shown = doctor._check_saml_endpoint("vpn.example.com")
    assert "https://vpn.example.com/a" in repr(shown) and MARKER not in repr(shown)


def test_doctor_names_the_gateway_without_the_query_when_it_answers_oddly(monkeypatch):
    from openconnect_saml import doctor

    monkeypatch.setattr(requests, "get", lambda *_, **__: MagicMock(status_code=404, headers={}))
    shown = doctor._check_saml_endpoint(f"https://vpn.example.com/a?b={MARKER}")
    assert "from https://vpn.example.com/a" in repr(shown) and MARKER not in repr(shown)


def test_error_nobody_caught_is_shown_without_the_query(capsys):
    try:
        raise ValueError(f"No answer from socks5://me:{MARKER}@h.example")
    except ValueError:
        redact.show_uncaught(*sys.exc_info())
    written = capsys.readouterr().err
    assert "ValueError: No answer from socks5://h.example" in written
    assert "Traceback" in written and MARKER not in written


def test_run_shows_what_nobody_caught_that_way(monkeypatch):
    monkeypatch.setattr("sys.argv", ["openconnect-saml", "--version"])
    monkeypatch.setattr(sys, "excepthook", sys.excepthook)
    cli.main()
    assert sys.excepthook is redact.show_uncaught


def test_warning_that_quotes_the_headers_of_an_answer_is_not_logged(log_lines):
    logging.getLogger("urllib3.connection").warning(f"Failed to parse headers: {MARKER}")
    assert MARKER not in log_lines()


def test_long_text_is_read_quickly():
    started = time.monotonic()
    text_for_log("a" * 200_000 + " " + "http://h.example/" + "a?" * 100_000)
    assert time.monotonic() - started < 5


def test_doctor_shows_where_the_gateway_sends_on_without_the_query(monkeypatch):
    from openconnect_saml import doctor

    answer = MagicMock(
        status_code=302, headers={"Location": f"/idp;s={MARKER}?SAMLRequest={MARKER}"}
    )
    monkeypatch.setattr(requests, "get", lambda *_, **__: answer)
    shown = doctor._check_saml_endpoint(f"https://me:{MARKER}@vpn.example.com/a?b={MARKER}")
    assert MARKER not in repr(shown)
    assert "https://vpn.example.com/a" in repr(shown) and "/idp" in repr(shown)
