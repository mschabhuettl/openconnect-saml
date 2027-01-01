"""Tests for headless authentication module."""

from __future__ import annotations

import contextlib
import http.server
import re
import socket
import threading
import time
from unittest.mock import MagicMock, patch

import pytest
import requests

from openconnect_saml.headless import (
    DEFAULT_CALLBACK_PORT,
    HeadlessAuthenticator,
    HeadlessAuthError,
    LoginRefusedError,
)
from tests.keycloak_frames import in_keycloak_frame, question_as_asked


@pytest.fixture
def mock_credentials():
    creds = MagicMock()
    creds.username = "testuser@example.com"
    creds.password = "testpass123"
    creds.totp = "123456"
    return creds


@pytest.fixture
def mock_auth_response():
    resp = MagicMock()
    resp.login_url = "https://login.example.com/saml?SAMLRequest=abc123"
    resp.login_final_url = "https://vpn.example.com/SAML20/SP/ACS"
    resp.token_cookie_name = "sso-token"
    return resp


@pytest.fixture
def headless_auth(mock_credentials):
    return HeadlessAuthenticator(
        credentials=mock_credentials,
        timeout=5,
        callback_timeout=5,
    )


class TestHeadlessAuthenticatorInit:
    def test_default_values(self):
        auth = HeadlessAuthenticator()
        assert auth.proxy is None
        assert auth.credentials is None
        assert auth.ssl_legacy is False
        assert auth.timeout == 30
        assert auth.callback_port == DEFAULT_CALLBACK_PORT
        assert auth.callback_timeout == 300

    def test_custom_values(self, mock_credentials):
        auth = HeadlessAuthenticator(
            proxy="http://proxy:8080",
            credentials=mock_credentials,
            ssl_legacy=True,
            timeout=60,
            callback_port=12345,
            callback_timeout=120,
        )
        assert auth.proxy == "http://proxy:8080"
        assert auth.credentials == mock_credentials
        assert auth.ssl_legacy is True
        assert auth.timeout == 60
        assert auth.callback_port == 12345
        assert auth.callback_timeout == 120

    def test_session_created(self, headless_auth):
        assert headless_auth.session is not None
        assert "User-Agent" in headless_auth.session.headers


class TestFieldDetection:
    def test_username_field_by_name(self):
        el = MagicMock()
        el.get = MagicMock(return_value="")
        assert HeadlessAuthenticator._is_username_field("loginfmt", el) is True
        assert HeadlessAuthenticator._is_username_field("email", el) is True
        assert HeadlessAuthenticator._is_username_field("username", el) is True
        assert HeadlessAuthenticator._is_username_field("user_login", el) is True

    def test_username_field_by_placeholder(self):
        el = MagicMock()
        el.get = MagicMock(
            side_effect=lambda k, d="": "Enter your email" if k == "placeholder" else d
        )
        assert HeadlessAuthenticator._is_username_field("somefield", el) is True

    def test_username_field_by_autocomplete(self):
        el = MagicMock()
        el.get = MagicMock(side_effect=lambda k, d="": "username" if k == "autocomplete" else d)
        assert HeadlessAuthenticator._is_username_field("somefield", el) is True

    def test_not_username_field(self):
        el = MagicMock()
        el.get = MagicMock(return_value="")
        assert HeadlessAuthenticator._is_username_field("csrftoken", el) is False

    def test_totp_field_by_name(self):
        el = MagicMock()
        el.get = MagicMock(return_value="")
        assert HeadlessAuthenticator._is_totp_field("otc", el) is True
        assert HeadlessAuthenticator._is_totp_field("totp_code", el) is True
        assert HeadlessAuthenticator._is_totp_field("verificationCode", el) is True

    def test_totp_field_by_placeholder(self):
        el = MagicMock()
        el.get = MagicMock(
            side_effect=lambda k, d="": "Enter OTP code" if k == "placeholder" else d
        )
        assert HeadlessAuthenticator._is_totp_field("somefield", el) is True

    def test_not_totp_field(self):
        el = MagicMock()
        el.get = MagicMock(return_value="")
        assert HeadlessAuthenticator._is_totp_field("password", el) is False


class TestMetaRefresh:
    def test_find_meta_refresh(self):
        from lxml import html as lxml_html

        doc = lxml_html.fromstring(
            '<html><head><meta http-equiv="refresh" content="0;url=https://example.com/next">'
            "</head><body></body></html>"
        )
        url = HeadlessAuthenticator._find_meta_refresh(doc, "https://example.com")
        assert url == "https://example.com/next"

    def test_find_meta_refresh_relative(self):
        from lxml import html as lxml_html

        doc = lxml_html.fromstring(
            '<html><head><meta http-equiv="refresh" content="0;url=/next">'
            "</head><body></body></html>"
        )
        url = HeadlessAuthenticator._find_meta_refresh(doc, "https://example.com/page")
        assert url == "https://example.com/next"

    def test_no_meta_refresh(self):
        from lxml import html as lxml_html

        doc = lxml_html.fromstring("<html><head></head><body></body></html>")
        url = HeadlessAuthenticator._find_meta_refresh(doc, "https://example.com")
        assert url is None


class TestAutoPostForm:
    def test_detect_saml_auto_post(self):
        html_text = """
        <html><body>
        <form method="POST" action="https://vpn.example.com/SAML20/SP/ACS">
            <input type="hidden" name="SAMLResponse" value="base64response" />
            <input type="hidden" name="RelayState" value="relay123" />
        </form>
        <script>document.forms[0].submit();</script>
        </body></html>
        """
        result = HeadlessAuthenticator._find_auto_post_form(html_text, "https://login.example.com")
        assert result is not None
        action, data = result
        assert action == "https://vpn.example.com/SAML20/SP/ACS"
        assert data["SAMLResponse"] == "base64response"
        assert data["RelayState"] == "relay123"

    def test_no_auto_post_without_submit(self):
        html_text = """
        <html><body>
        <form method="POST" action="https://vpn.example.com/login">
            <input type="text" name="user" value="" />
        </form>
        </body></html>
        """
        result = HeadlessAuthenticator._find_auto_post_form(html_text, "https://login.example.com")
        assert result is None


class TestUrlMatching:
    def test_exact_match(self):
        auth = HeadlessAuthenticator()
        assert auth._url_matches(
            "https://vpn.example.com/path",
            "https://vpn.example.com/path",
        )

    def test_ignores_query_params(self):
        auth = HeadlessAuthenticator()
        assert auth._url_matches(
            "https://vpn.example.com/path?foo=bar",
            "https://vpn.example.com/path",
        )

    def test_different_path(self):
        auth = HeadlessAuthenticator()
        assert not auth._url_matches(
            "https://vpn.example.com/other",
            "https://vpn.example.com/path",
        )

    @pytest.mark.parametrize(
        "current",
        [
            "https://VPN.Example.com/path",
            "https://vpn.example.com:443/path",
            "HTTPS://vpn.example.com/path?a=b",
        ],
    )
    def test_same_server_written_another_way(self, current):
        assert HeadlessAuthenticator()._url_matches(current, "https://vpn.example.com:443/path")
        assert HeadlessAuthenticator()._url_matches(current, "https://vpn.example.com/path")

    @pytest.mark.parametrize(
        "current",
        [
            "http://vpn.example.com/path",
            "http://vpn.example.com:443/path",
            "https://vpn.example.com:8443/path",
            "https://vpn.example.com.other.example/path",
            "https://other.example/path#vpn.example.com/path",
            "https://vpn.example.com@other.example/path",
            "https://other.example/https://vpn.example.com/path",
            "https://vpn.example.com:x/path",
            "https://vpn.example.com/PATH",
            "/path",
            "",
        ],
    )
    def test_another_server_is_never_the_same(self, current):
        assert not HeadlessAuthenticator()._url_matches(current, "https://vpn.example.com/path")
        assert not HeadlessAuthenticator()._url_matches("https://vpn.example.com/path", current)


class TestHandingOverTheCookie:
    """The login in the user's own browser: the value of the cookie comes to
    a local address that only the terminal showed."""

    @pytest.fixture
    def waiting(self, mock_credentials, monkeypatch, capsys):
        """Starts the wait; gives the address without the part that is secret,
        that part, a function that returns what the wait ended with, the
        address it listens on and what the terminal showed."""
        import openconnect_saml.headless as headless

        bound = []

        class Server(headless.HTTPServer):
            def __init__(self, address, handler):
                bound.append(address[0])
                super().__init__(address, handler)

        monkeypatch.setattr(headless, "HTTPServer", Server)
        monkeypatch.setattr(headless.secrets, "token_urlsafe", lambda n: "only-in-the-terminal")
        auth = HeadlessAuthenticator(
            credentials=mock_credentials, timeout=5, callback_port=0, callback_timeout=10
        )
        result = []

        def wait():
            try:
                result.append(
                    auth._callback_authenticate(
                        "https://idp.example.com/login", "https://vpn.example.com/+end", "sso"
                    )
                )
            except HeadlessAuthError as exc:
                result.append(exc)

        thread = threading.Thread(target=wait)
        thread.start()
        shown = ""
        give_up = time.monotonic() + 10
        while "Waiting for" not in shown and time.monotonic() < give_up:
            time.sleep(0.05)
            shown += capsys.readouterr().err

        def end():
            thread.join(timeout=15)
            return result[0]

        address = f"http://127.0.0.1:{auth.callback_port}"
        yield address, "/only-in-the-terminal/callback", end, bound, shown
        with contextlib.suppress(OSError):  # ends a wait that is still going on
            socket.create_connection(("127.0.0.1", auth.callback_port), timeout=2).sendall(
                b"GET /only-in-the-terminal/callback?sso=over HTTP/1.0\r\n\r\n"
            )
        thread.join(timeout=15)

    def test_value_at_the_address_of_the_terminal_is_taken(self, waiting):
        import requests

        address, secret, end, bound, _ = waiting
        value = "ab+c/d%3D&e=f%2Bg"  # signs a cookie may hold, and none of them is changed
        assert requests.get(f"{address}{secret}?sso={value}", timeout=5).status_code == 200
        assert end() == value
        assert bound == ["127.0.0.1"]

    def test_after_one_value_nothing_listens_any_more(self, waiting):
        import requests

        address, secret, end, _, _ = waiting
        requests.get(f"{address}{secret}?sso=first", timeout=5)
        assert end() == "first"
        with pytest.raises(requests.ConnectionError):
            requests.get(f"{address}{secret}?sso=second", timeout=5)

    @pytest.mark.parametrize("method", ["get", "post"])
    def test_page_that_does_not_know_the_address_plants_nothing(self, waiting, method):
        """Any page in the browser can send requests to a local port."""
        import requests

        address, secret, end, _, _ = waiting
        for path in ("/callback", "/wrong/callback", "/"):
            sent = getattr(requests, method)(
                f"{address}{path}?sso=planted", data={"sso": "planted"}, timeout=5
            )
            assert sent.status_code == 404
        requests.get(f"{address}{secret}?sso=mine", timeout=5)
        assert end() == "mine"

    @pytest.mark.parametrize("method", [b"GET", b"POST"])
    def test_what_a_page_sends_along_to_a_wrong_address_is_read(self, waiting, method):
        """The connection is not ended while the page still sends: on Windows
        that loses the answer, and the page's request ends in an error."""
        import requests

        address, secret, end, _, _ = waiting
        port = int(address.rsplit(":", 1)[1])
        with socket.create_connection(("127.0.0.1", port), timeout=1) as sender:
            sender.sendall(method + b" /callback HTTP/1.0\r\nContent-Length: 11\r\n\r\n")
            answer = b""
            with pytest.raises(socket.timeout):  # still open: it waits for the rest
                while part := sender.recv(4096):
                    answer += part
            assert answer.startswith(b"HTTP/1.0 404")
            sender.sendall(b"sso=planted")
            while part := sender.recv(4096):
                answer += part
        assert answer.startswith(b"HTTP/1.0 404")
        requests.get(f"{address}{secret}?sso=mine", timeout=5)
        assert end() == "mine"

    def test_address_as_printed_is_not_taken_for_a_value(self, waiting):
        import requests

        address, secret, end, _, _ = waiting
        assert requests.get(f"{address}{secret}?sso=VALUE", timeout=5).status_code == 400
        requests.get(f"{address}{secret}?sso=mine", timeout=5)
        assert end() == "mine"

    def test_form_sent_to_the_address_is_taken(self, waiting):
        import requests

        address, secret, end, _, _ = waiting
        sent = requests.post(f"{address}{secret}", data={"sso": "post-token-value"}, timeout=5)
        assert sent.status_code == 200
        assert end() == "post-token-value"

    def test_connection_that_sends_nothing_does_not_hold_up_the_value(self, waiting):
        import requests

        address, secret, end, _, _ = waiting
        with socket.create_connection(("127.0.0.1", int(address.rsplit(":", 1)[1]))):
            assert requests.get(f"{address}{secret}?sso=mine", timeout=9).status_code == 200
        assert end() == "mine"

    def test_neither_the_value_nor_the_address_is_logged(self, waiting, monkeypatch):
        import requests

        import openconnect_saml.headless as headless

        logged = []
        for level in ("debug", "info", "warning", "error"):
            monkeypatch.setattr(
                headless.logger, level, lambda *a, **k: logged.append((a, k)), raising=False
            )
        address, secret, end, _, _ = waiting
        requests.get(f"{address}/callback?sso=mine", timeout=5)
        requests.get(f"{address}{secret}?sso=mine", timeout=5)
        end()
        assert logged and "mine" not in str(logged) and "only-in-the-terminal" not in str(logged)

    def test_part_of_the_address_is_new_for_each_wait(self, mock_credentials, capsys):
        shown = []
        for _ in range(2):
            auth = HeadlessAuthenticator(
                credentials=mock_credentials, timeout=5, callback_port=0, callback_timeout=0
            )
            with pytest.raises(HeadlessAuthError, match="timed out"):
                auth._callback_authenticate("https://idp.example.com/", "https://vpn/", "sso")
            shown.append(re.search(r"127\.0\.0\.1:\d+/(\S+)/callback", capsys.readouterr().err)[1])
        assert shown[0] != shown[1] and len(shown[0]) >= 20

    def test_instructions_name_the_cookie_and_the_address(self, waiting):
        address, secret, _, _, shown = waiting
        assert "cookie named sso" in shown and "vpn.example.com" in shown
        assert f"{address}{secret}?sso=VALUE" in shown


class TestCallbackServer:
    """Test the local callback HTTP server approach."""

    def test_callback_timeout(self, mock_credentials, mock_auth_response):
        """Test that the callback server times out properly."""
        auth = HeadlessAuthenticator(
            credentials=mock_credentials,
            timeout=5,
            callback_port=0,
            callback_timeout=2,  # Short timeout
        )

        with pytest.raises(HeadlessAuthError, match="timed out"):
            auth._callback_authenticate(
                str(mock_auth_response.login_url),
                str(mock_auth_response.login_final_url),
                str(mock_auth_response.token_cookie_name),
            )


class TestAutoAuthenticate:
    """Test the automatic form-based authentication."""

    def test_auto_auth_with_login_form(self, headless_auth, mock_auth_response):
        """Test auto-auth against a mock login form server."""
        # Create a simple mock server that serves a login form then redirects

        f"""
        <html><body>
        <form method="POST" action="{str(mock_auth_response.login_final_url)}">
            <input type="hidden" name="SAMLResponse" value="base64data" />
        </form>
        <script>document.forms[0].submit();</script>
        </body></html>
        """

        # This test uses responses mock - but if not available, skip
        pytest.importorskip("responses")

    def test_auto_auth_no_forms_raises(self, headless_auth):
        """Test that auto-auth raises when no forms are found."""
        with patch.object(headless_auth.session, "get") as mock_get:
            mock_resp = MagicMock()
            mock_resp.url = "https://login.example.com"
            mock_resp.content = b"<html><body>No forms here</body></html>"
            mock_resp.text = "<html><body>No forms here</body></html>"
            mock_resp.headers = {"content-type": "text/html"}
            mock_resp.raise_for_status = MagicMock()
            mock_get.return_value = mock_resp

            with pytest.raises(HeadlessAuthError, match="No forms found"):
                headless_auth._auto_authenticate(
                    "https://login.example.com",
                    "https://vpn.example.com/final",
                    "sso-token",
                )


def _http_error(status):
    response = requests.Response()
    response.status_code = status
    return requests.HTTPError(f"{status} for url", response=response)


def _page(url, body):
    resp = MagicMock()
    resp.url = url
    resp.content = body.encode()
    resp.text = body
    resp.headers = {"content-type": "text/html"}
    return resp


LOGIN_FORM = """<html><body><form method="POST" action="https://login.example.com/check">
<input type="text" name="username"><input type="password" name="passwd">
</form></body></html>"""
CODE_FORM = """<html><body><form method="POST" action="https://login.example.com/code">
<input type="text" name="otc"></form></body></html>"""


class TestOncePerLogin:
    """A form that comes back has rejected what it got. It gets nothing twice."""

    URL = "https://login.example.com/login"

    def _login(self, auth, pages):
        with (
            patch.object(auth.session, "get", return_value=_page(self.URL, LOGIN_FORM)),
            patch.object(auth.session, "post", side_effect=pages) as post,
        ):
            try:
                token = auth._auto_authenticate(self.URL, "https://vpn.example.com/final", "t")
            except HeadlessAuthError as exc:
                token = exc
        return token, post

    def test_rejected_password_is_sent_once(self, headless_auth):
        result, post = self._login(headless_auth, [_page(self.URL, LOGIN_FORM)] * 20)
        assert isinstance(result, LoginRefusedError)
        assert post.call_count == 1
        assert post.call_args.kwargs["data"]["passwd"] == "testpass123"

    def test_rejected_password_is_sent_once_to_a_form_that_changes(self, headless_auth):
        """Many login pages give the form another address each time, and other fields."""
        pages = [
            _page(
                self.URL,
                LOGIN_FORM.replace("/check", f"/check?execution=e1s{n}").replace(
                    "</form>", f'<input type="hidden" name="try{n}" value="1"></form>'
                ),
            )
            for n in range(20)
        ]
        result, post = self._login(headless_auth, pages)
        assert isinstance(result, LoginRefusedError)
        assert post.call_count == 1

    def test_rejected_code_is_sent_once(self, headless_auth):
        pages = [_page(self.URL, CODE_FORM)] * 20
        result, post = self._login(headless_auth, pages)
        assert isinstance(result, LoginRefusedError)
        assert [call.kwargs["data"].get("otc") for call in post.call_args_list] == [None, "123456"]

    def test_form_without_a_password_to_give_is_sent_once(self, headless_auth):
        headless_auth.credentials.password = None
        result, post = self._login(headless_auth, [_page(self.URL, LOGIN_FORM)] * 20)
        assert "not saved" in str(result)
        # Not a refusal: with a terminal the login in a browser is still offered.
        assert not isinstance(result, LoginRefusedError)
        assert post.call_count == 1

    @pytest.mark.parametrize(
        "field",
        [
            '<input type="hidden" name="csrf_token" value="abc">',
            '<input type="hidden" name="code" value="">',
            '<input type="text" name="code" value="abc" disabled>',
            '<input type="text" name="token" value="abc" readonly>',
            '<input type="text" name="otp" value="abc" hidden>',
            '<input type="submit" name="send_code" value="abc">',
        ],
    )
    def test_code_only_goes_into_a_field_for_typing(self, headless_auth, field):
        """A field named like a code that the user never types into keeps its value,
        and the code form after it is not taken for a second request."""
        first = _page(self.URL, LOGIN_FORM.replace("</form>", field + "</form>"))
        done = _page("https://vpn.example.com/final", "<html><body>done</body></html>")
        with (
            patch.object(headless_auth.session, "get", return_value=first),
            patch.object(
                headless_auth.session, "post", side_effect=[_page(self.URL, CODE_FORM), done]
            ) as post,
            patch.object(headless_auth, "_extract_token", return_value="token"),
        ):
            token = headless_auth._auto_authenticate(self.URL, "https://vpn.example.com/final", "t")
        assert token == "token"
        sent = [call.kwargs["data"] for call in post.call_args_list]
        assert "123456" not in sent[0].values()
        assert sent[1]["otc"] == "123456"

    def test_password_then_code_goes_through(self, headless_auth):
        done = _page("https://vpn.example.com/final", "<html><body>done</body></html>")
        with patch.object(headless_auth, "_extract_token", return_value="token"):
            result, post = self._login(headless_auth, [_page(self.URL, CODE_FORM), done])
        assert result == "token"
        assert post.call_count == 2


QUESTIONS = {
    "two submit inputs": '<input type="submit" id="yes" name="answer" value="yes">'
    '<input type="submit" id="no" name="answer" value="no">',
    "two submit inputs, the other way round": '<input type="submit" id="no" name="answer" '
    'value="no"><input type="submit" id="yes" name="answer" value="yes">',
    "two buttons": '<button id="yes" name="answer" value="yes">Yes</button>'
    '<button id="no" name="answer" value="no">No</button>',
    "button and submit input": '<input type="submit" name="a" value="1"><button>Other</button>',
    "image and submit input": '<input type="image" name="a"><input type="submit" name="b">',
    "radio": '<input type="radio" name="answer" value="yes"><input type="submit">',
    "checkbox": '<input type="checkbox" name="remember"><input type="submit">',
    "select": '<select name="method"><option>a</option><option>b</option></select>'
    '<input type="submit">',
    "text field it has nothing for": '<input type="text" name="captcha"><input type="submit">',
    "field without a type": '<input name="captcha"><input type="submit">',
    "textarea": '<textarea name="reason"></textarea><input type="submit">',
    "link": '<a href="/other">Use another way</a><input type="submit">',
    "button that is no submit": '<button type="button">Other</button><input type="submit">',
    "reset button": '<button type="reset">Other</button><input type="submit">',
    "button with an address of its own": '<button formaction="/other">Go</button>',
    "element that acts as a button": '<div role="button">No</div><input type="submit">',
    "element with a click of its own": '<span onclick="no()">No</span><input type="submit">',
    "text to edit": '<div contenteditable="true"></div><input type="submit">',
    "area of an image": '<map><area href="/no"></map><input type="submit">',
    "object": '<object data="/prompt"></object><input type="submit">',
    "button outside every form": "<button>Yes</button></form><button>No</button><form>",
    "form inside the form": "<div><form><button>A</button></form></div><button>B</button>",
    "element that acts as a button, in capitals": '<div role="Button link">No</div><button>Y</button>',
    "two input buttons beside the form": '</form><input type="button" value="Accept" '
    'onclick="y()"><input type="button" value="Decline" onclick="n()"><form>',
    "two elements that act as buttons beside the form": '</form><div role="button">A</div>'
    '<div role="button">B</div><form>',
    "checkbox beside the form": '</form><input type="checkbox"><form>',
    "field of another form on the page": '</form><input name="q" form="search"><form>',
    "text to edit, said the short way": "<div contenteditable></div><input type=submit>",
    "two buttons for without scripts": "<noscript><button>A</button><button>B</button></noscript>",
    "element that acts as a switch": '<span role="switch"></span><input type="submit">',
    "plug-in": '<embed src="/x"><input type="submit">',
    "part to open": "<details><summary>More</summary></details><input type=submit>",
    "frame": '<iframe src="/prompt"></iframe><input type="submit">',
    "two forms with a button each": "<button>Yes</button></form>"
    '<form action="/no"><button>No</button>',
    "second form with a checkbox": '</form><form action="/q"><input type="checkbox" name="a">'
    "<button>OK</button>",
    "button outside that belongs to it": '<input type="submit"></form>'
    '<button form="f" name="answer" value="no">No</button><form>',
    "field outside that belongs to it": '</form><input name="captcha" form="f"><form>',
}
REDIRECTS = {
    "hidden fields only": "",
    "sign that it is working": '<div class="spinner" role="status"></div>'
    '<table role="presentation"></table>',
    "button that says it is one": '<button role="button" onclick="this.disabled=true">'
    "Continue</button>",
    "types in capitals": '<input TYPE="HIDDEN" name="h" value="1"><input TYPE="SUBMIT">',
    "one image to click": '<input type="image" src="/go.png">',
    "button that names its own form": '<button form="f">Continue</button>',
    "second form with hidden fields only": '</form><form action="/x">'
    '<input type="hidden" name="y" value="1">',
    "button for with scripts and one for without": '<input type="submit" id="go">'
    '<noscript><button type="submit">Yes, continue</button></noscript>',
    "form inside the form with the one button": "<div><form><button>Go</button></form></div>",
    "link beside the form": '</form><a href="/help">Help</a><form>',
    "hidden fields and one submit input": '<noscript><input type="submit" value="Continue">'
    "</noscript>",
    "hidden fields and one button": "<button>Continue</button>",
}


def _form(inside):
    return (
        '<html><body><form id="f" method="POST" action="https://login.example.com/next">'
        f'<input type="hidden" name="state" value="s3cr3t-state">{inside}</form></body></html>'
    )


class TestWhatAFormSends:
    """A form goes out as a browser sends it when the Enter key sends it."""

    URL = "https://login.example.com/login"
    DONE = _page("https://vpn.example.com/final", "<html><body>done</body></html>")

    def _sent(self, auth, inside):
        form = LOGIN_FORM.replace("</form>", inside + "</form>")
        with (
            patch.object(auth.session, "get", return_value=_page(self.URL, form)),
            patch.object(auth.session, "post", side_effect=[self.DONE]) as post,
            patch.object(auth, "_extract_token", return_value="token"),
        ):
            assert (
                auth._auto_authenticate(self.URL, "https://vpn.example.com/final", "t") == "token"
            )
        sent = dict(post.call_args.kwargs["data"])
        assert sent.pop("username") == "testuser@example.com"
        assert sent.pop("passwd") == "testpass123"
        return sent

    @pytest.mark.parametrize(
        ("inside", "sent"),
        [
            pytest.param('<input type="submit" value="Login">', {}, id="button without a name"),
            pytest.param(
                '<input type="checkbox" name="rememberMe" value="on">',
                {},
                id="box that is not ticked",
            ),
            pytest.param(
                '<input type="checkbox" name="rememberMe" value="on" checked>',
                {"rememberMe": "on"},
                id="box that is ticked",
            ),
            pytest.param(
                '<input type="radio" name="r" value="a"><input type="radio" name="r" value="b">',
                {},
                id="choice with nothing chosen",
            ),
            pytest.param(
                '<input type="radio" name="r" value="a"><input type="radio" name="r" value="b" checked>',
                {"r": "b"},
                id="choice with one chosen",
            ),
            pytest.param(
                '<input type="submit" name="login" value="Login">',
                {"login": "Login"},
                id="one button with a name",
            ),
            pytest.param(
                '<input type="submit" name="login" value="Login">'
                '<input type="submit" name="cancel" value="Cancel">',
                {"login": "Login"},
                id="two buttons: the first",
            ),
            pytest.param(
                '<button name="login" value="go">Login</button>'
                '<button type="submit" name="cancel" value="c">Cancel</button>',
                {"login": "go"},
                id="two button elements: the first",
            ),
            pytest.param(
                '<button type="button" name="help" value="h">?</button>'
                '<input type="submit" name="login" value="Login">',
                {"login": "Login"},
                id="a button that does not send is not the first",
            ),
            pytest.param(
                '<input type="submit" name="login" value="Login" disabled>'
                '<input type="submit" name="cancel" value="Cancel">',
                {"login": "Login"},
                id="a first button that a script switches on is still the first",
            ),
            pytest.param(
                '<fieldset disabled><button name="cancel" value="1" disabled>C</button></fieldset>'
                '<button name="login" value="1">L</button>',
                {"login": "1"},
                id="a button in a set that is switched off is not the first",
            ),
            pytest.param(
                '<input type="submit" name="login" value="Login">'
                '<input type="button" name="cancel" value="c"><input type="reset" name="clear">'
                '<button type="button" name="b" value="1">b</button>'
                '<button type="reset" name="r" value="1">r</button>',
                {"login": "Login"},
                id="buttons that do not send a form never go out",
            ),
            pytest.param(
                '<input type="hidden" name="action" value="login">'
                '<button name="action" value="go">Go</button>',
                {"action": ["login", "go"]},
                id="a button and a field with one name both go out",
            ),
            pytest.param(
                '<input type="image" name="go" value="1" src="x.png">'
                '<input type="submit" name="cancel" value="Cancel">',
                {"go": "1"},
                id="a picture that sends the form counts as a button",
            ),
            pytest.param(
                '<input type="submit" value="Login"><input type="submit" name="cancel" value="Cancel">',
                {},
                id="first button without a name: none",
            ),
            pytest.param(
                '<input type="text" name="dis" value="d" disabled>'
                '<select name="sel" disabled><option value="1">1</option></select>',
                {"dis": "d", "sel": "1"},
                id="fields that a script switches on go out as before",
            ),
            pytest.param(
                '<input type="hidden" name="domain" value="CORP">'
                '<select name="domain" disabled><option value="LOCAL">L</option></select>'
                '<input type="hidden" name="terms" value="1">'
                '<input type="checkbox" name="terms" value="1" checked disabled>'
                '<fieldset disabled><input name="org" value="shown"></fieldset>'
                '<input type="hidden" name="org" value="sent">',
                {"domain": "CORP", "terms": "1", "org": "sent"},
                id="a field switched off beside one of its name that is not",
            ),
            pytest.param(
                '<select name="realm" disabled><option value="staff">s</option></select>'
                '<select name="realm" disabled><option value="guest">g</option></select>',
                {"realm": "staff"},
                id="of fields with one name that are all switched off, the first",
            ),
            pytest.param(
                '<fieldset disabled><input name="org" value="o">'
                '<input type="submit" name="login" value="Login"></fieldset>',
                {"org": "o", "login": "Login"},
                id="a form that is switched off as a whole keeps its button",
            ),
            pytest.param(
                '<input type="hidden" name="h" value="1"><input type="hidden" name="h" value="2">'
                '<input type="hidden" name="h" value="3">'
                '<input type="checkbox" name="empty" value="" checked>'
                '<input type=" Submit " name="login" value="Login">',
                {"h": ["1", "2", "3"], "empty": "", "login": "Login"},
                id="three fields with one name, a box with an empty value",
            ),
            pytest.param(
                '<input type="checkbox" name="c" value="true">'
                '<input type="hidden" name="c" value="false">',
                {"c": "false"},
                id="box not ticked, with a hidden field of its name",
            ),
            pytest.param(
                '<input type="hidden" name="c" value="false">'
                '<input type="checkbox" name="c" value="true" checked>',
                {"c": ["false", "true"]},
                id="box ticked, with a hidden field of its name",
            ),
            pytest.param(
                '<input type="checkbox" name="c" value="1" checked>'
                '<input type="checkbox" name="c" value="2">'
                '<input type="checkbox" name="c" value="3" checked>'
                '<input type="checkbox" name="plain" checked>',
                {"c": ["1", "3"], "plain": "on"},
                id="several boxes with one name, and one without a value",
            ),
            pytest.param(
                '<select name="m" multiple><option value="1" selected>1</option>'
                '<option value="2">2</option><option value="3" selected>3</option></select>'
                '<select name="none"></select><input name="">',
                {"m": ["1", "3"], "none": ""},
                id="lists with several choices and with none",
            ),
            pytest.param(
                '<input type="hidden" name="state" value="s"><select name="s">'
                '<option value="1">1</option><option value="2" selected>2</option></select>'
                '<textarea name="t">text</textarea>',
                {"state": "s", "s": "2", "t": "text"},
                id="hidden field, list and text stay",
            ),
            pytest.param(
                """<input type="hidden" name='we"ird' value="q">"""
                """<input type="hidden" name="a'b&quot;c" value="r">""",
                {'we"ird': "q", "a'b\"c": "r"},
                id="names with quotes in them",
            ),
            pytest.param(
                """<input type="hidden" name='x" or @type="password' value="s">""",
                {'x" or @type="password': "s"},
                id="a name written to find another field gets no password",
            ),
            pytest.param(
                """<input type="password" name='p"w'>""",
                {'p"w': "testpass123"},
                id="a password field with a quote in its name is filled",
            ),
        ],
    )
    def test_fields(self, headless_auth, inside, sent):
        assert self._sent(headless_auth, inside) == sent


class TestFormsThatAsk:
    """A form that asks something the program has no answer for is not sent."""

    URL = "https://login.example.com/login"
    DONE = _page("https://vpn.example.com/final", "<html><body>done</body></html>")

    def _login(self, auth, pages):
        with (
            patch.object(auth.session, "get", return_value=_page(self.URL, LOGIN_FORM)),
            patch.object(auth.session, "post", side_effect=pages) as post,
            patch.object(auth, "_extract_token", return_value="token"),
        ):
            try:
                result = auth._auto_authenticate(self.URL, "https://vpn.example.com/final", "t")
            except HeadlessAuthError as exc:
                result = exc
        return result, post

    @pytest.mark.parametrize("inside", QUESTIONS.values(), ids=QUESTIONS.keys())
    def test_question_is_not_answered(self, headless_auth, inside):
        result, post = self._login(headless_auth, [_page(self.URL, _form(inside)), self.DONE])
        assert isinstance(result, HeadlessAuthError), result
        assert not isinstance(result, LoginRefusedError)
        assert post.call_count == 1  # the password, and nothing after it
        assert "is not sent" in str(result)

    @pytest.mark.parametrize("inside", REDIRECTS.values(), ids=REDIRECTS.keys())
    def test_form_without_a_choice_goes_on(self, headless_auth, inside):
        result, post = self._login(headless_auth, [_page(self.URL, _form(inside)), self.DONE])
        assert result == "token"
        assert post.call_count == 2
        assert post.call_args.kwargs["data"]["state"] == "s3cr3t-state"

    def test_message_says_what_is_on_the_page_without_its_values(self, headless_auth):
        page = _page(
            "https://login.example.com/ask?session=s3cr3t-query", _form(QUESTIONS["two buttons"])
        )
        result, _post = self._login(headless_auth, [page, self.DONE])
        message = str(result)
        assert "The login page at /ask has a form" in message
        assert "login.example.com" not in message  # which server it is stays out
        for part in ('<form id="f">', '<input name="state" type="hidden">', '<button id="yes"'):
            assert part in message, message
        assert "s3cr3t" not in message
        assert "/next" not in message

    def test_what_the_page_calls_its_fields_cannot_write_into_the_message(self, headless_auth):
        inside = (
            '<button id="a\x1b[31m&#10;b">Yes</button><button id="' + "x" * 200 + '">No</button>'
        )
        result, _post = self._login(headless_auth, [_page(self.URL, _form(inside)), self.DONE])
        message = str(result)
        assert "is not sent" in message
        assert "\x1b" not in message and "\n" not in message
        assert "x" * 60 not in message

    def test_long_page_is_cut(self, headless_auth):
        inside = '<input type="checkbox" name="c">' * 500
        result, _post = self._login(headless_auth, [_page(self.URL, _form(inside)), self.DONE])
        assert len(str(result)) < 3000
        assert "more" in str(result)

    @pytest.mark.parametrize("field", ["SAMLResponse", "wresult"])
    def test_form_that_passes_a_login_on_goes_beside_another_form(self, headless_auth, field):
        page = (
            _form("")
            .replace('name="state"', f'name="{field}"')
            .replace(
                "</body>",
                '<form action="/search"><input name="q"><button>Find</button></form></body>',
            )
        )
        result, post = self._login(headless_auth, [_page(self.URL, page), self.DONE])
        assert result == "token"
        assert post.call_count == 2

    def test_password_page_without_a_saved_password_says_so(self, headless_auth):
        headless_auth.credentials.password = None
        page = '<html><body><form action="/p"><input type="password" name="p"></form></body></html>'
        with (
            patch.object(headless_auth.session, "get", return_value=_page(self.URL, page)),
            patch.object(headless_auth.session, "post") as post,
            pytest.raises(HeadlessAuthError, match="not saved"),
        ):
            headless_auth._auto_authenticate(self.URL, "https://vpn.example.com/final", "t")
        post.assert_not_called()

    @pytest.mark.parametrize("field", ["SAMLRequest", "state"])
    def test_two_forms_to_choose_between_are_a_question(self, headless_auth, field):
        one = f'<form action="/{{}}"><input type="hidden" name="{field}" value="x"><button>Go</button></form>'
        page = f"<html><body>{one.format('a')}{one.format('b')}</body></html>"
        result, post = self._login(headless_auth, [_page(self.URL, page), self.DONE])
        assert "is not sent" in str(result)
        assert post.call_count == 1

    @pytest.mark.parametrize(
        "text",
        [
            # A form that a script writes, on a page with something to choose.
            "<button onclick='go()'>Accept</button><button>Decline</button><script>function go()"
            """{d.innerHTML='<form action="/n"><input type="hidden" name="a" value="1"></form>'}"""
            "</script>",
            '<!-- <form action="/x"><input type="checkbox" name="agree" value="1"></form> -->',
            '<!-- <formset action="/n"><input type="hidden" name="a" value="1"></form> -->',
            """<script>var t = '<formset action="/n"><input type="hidden" name="a"></form>'</script>""",
        ],
    )
    def test_text_that_only_looks_like_a_form_is_no_form(self, headless_auth, text):
        page = f"<html><body>{text}<script>f.submit()</script></body></html>"
        result, post = self._login(headless_auth, [_page(self.URL, page), self.DONE])
        assert "No forms found" in str(result)
        assert post.call_count == 1

    def test_form_that_a_script_writes_goes_on(self, headless_auth):
        page = (
            '<html><body><script><!--\ndocument.write(\'<form action="/n">'
            '<input type="hidden" name="a" value="1"></form>\'); document.forms[0].submit()'
            "\n//--></script></body></html>"
        )
        result, post = self._login(headless_auth, [_page(self.URL, page), self.DONE])
        assert result == "token"
        assert post.call_args.kwargs["data"] == {"a": "1"}

    @pytest.mark.parametrize(
        "inside",
        [
            '<input type="checkbox" name="consent">',
            '<a href="/other">Other account</a>',
            '</form><input type="checkbox" form="f"><form>',
        ],
    )
    def test_form_that_passes_a_login_on_can_ask_too(self, headless_auth, inside):
        page = _form(inside + "<button>Go</button>").replace('name="state"', 'name="SAMLResponse"')
        result, post = self._login(headless_auth, [_page(self.URL, page), self.DONE])
        assert "is not sent" in str(result)
        assert post.call_count == 1

    def test_only_form_that_passes_a_login_on_goes_beside_a_menu(self, headless_auth):
        page = (
            _form('<noscript><input type="submit" value="Continue"></noscript>')
            .replace('name="state"', 'name="SAMLRequest"')
            .replace(
                "<body>", "<body><select id=lang><option>en</option><option>de</option></select>"
            )
        )
        result, post = self._login(headless_auth, [_page(self.URL, page), self.DONE])
        assert result == "token"
        assert post.call_count == 2

    def test_message_names_what_asks_before_the_hidden_fields(self, headless_auth):
        hidden = '<input type="hidden" name="h">' * 100
        page = _form(hidden + "<button>Go</button>").replace(
            "</body>", '<a role="button">Decline</a></body>'
        )
        result, _post = self._login(headless_auth, [_page(self.URL, page), self.DONE])
        assert '<a role="button">' in str(result)
        assert "more" in str(result)

    def test_page_without_a_form_is_described_too(self, headless_auth):
        page = _page(
            self.URL,
            '<html><body><p id="msg">Sorry</p><a id="back" href="/x">Back</a></body></html>',
        )
        result, _post = self._login(headless_auth, [page])
        assert "No forms found" in str(result)
        assert '<a id="back">' in str(result)


def _trust_page(first, second, tag):
    """The question of Keycloak whether to trust this device, as a stand-in."""

    def element(answer):
        if tag == "input":
            return f'<input type="submit" id="kc-trusted-device-{answer}" name="trusted-device" value="{answer}">'
        return f'<button type="submit" id="kc-trusted-device-{answer}" name="trusted-device" value="{answer}">{answer}</button>'

    return (
        '<html><body><form id="kc-trusted-device-form" method="post" '
        'action="https://login.example.com/required-action">'
        f'<input type="hidden" name="state" value="s1">{element(first)}{element(second)}'
        "</form></body></html>"
    )


class TestTrustThisDevice:
    """The page of Keycloak that asks whether to trust this device is answered
    with its own buttons: no, unless the user has said yes."""

    URL = "https://login.example.com/login"
    DONE = _page("https://vpn.example.com/final", "<html><body>done</body></html>")

    def _login(self, auth, question):
        with (
            patch.object(auth.session, "get", return_value=_page(self.URL, LOGIN_FORM)),
            patch.object(
                auth.session, "post", side_effect=[_page(self.URL, question), self.DONE]
            ) as post,
            patch.object(auth, "_extract_token", return_value="token"),
        ):
            try:
                result = auth._auto_authenticate(self.URL, "https://vpn.example.com/final", "t")
            except HeadlessAuthError as exc:
                result = exc
        return result, post

    @pytest.mark.parametrize("tag", ["input", "button"])
    @pytest.mark.parametrize("order", [("yes", "no"), ("no", "yes")])
    @pytest.mark.parametrize("trust", [False, True])
    def test_answer_is_the_one_asked_for(self, mock_credentials, order, tag, trust):
        auth = HeadlessAuthenticator(credentials=mock_credentials, timeout=5, trust_device=trust)
        result, post = self._login(auth, _trust_page(*order, tag))
        assert result == "token"
        assert post.call_args.kwargs["data"] == {
            "state": "s1",
            "trusted-device": "yes" if trust else "no",
        }
        assert post.call_args.args[0] == "https://login.example.com/required-action"

    @pytest.mark.parametrize(
        "change",
        [
            (
                'name="trusted-device" value="no"',
                'formaction="/skip" name="trusted-device" value="no"',
            ),
            ('type="submit" id="kc-trusted-device-no"', 'type="button" id="kc-trusted-device-no"'),
        ],
    )
    def test_answer_that_would_go_another_way_is_not_sent(self, headless_auth, change):
        question = _trust_page("yes", "no", "button").replace(*change)
        assert question != _trust_page("yes", "no", "button")
        result, post = self._login(headless_auth, question)
        assert "is not sent" in str(result)
        assert post.call_count == 1

    def test_question_in_the_form_for_the_code_is_not_answered(self, headless_auth):
        question = _trust_page("yes", "no", "input").replace(
            "</form>", '<input type="text" name="otc"></form>'
        )
        result, post = self._login(headless_auth, question)
        assert "in the form for the password or the code" in str(result)
        assert post.call_count == 1

    @pytest.mark.parametrize("theme", ["base", "v2"])
    @pytest.mark.parametrize("trust", [False, True])
    def test_question_inside_what_keycloak_puts_around_every_page(
        self, mock_credentials, theme, trust
    ):
        auth = HeadlessAuthenticator(credentials=mock_credentials, timeout=5, trust_device=trust)
        result, post = self._login(
            auth, in_keycloak_frame(_trust_page("yes", "no", "input"), theme)
        )
        assert result == "token"
        assert post.call_args.kwargs["data"] == {
            "state": "s1",
            "trusted-device": "yes" if trust else "no",
        }

    @pytest.mark.parametrize("theme", ["base", "v2"])
    @pytest.mark.parametrize(
        "more",
        [
            '<button id="something-else">Other</button>',
            '<form action="/other" method="post"><input type="submit" value="Other"></form>',
            '<div id="kc-locale"><form action="/other" method="post"><input type="submit"></form></div>',
            '<div id="kc-switch-organization-form"><select><option>a</option></select></div>',
            '<div id="kc-switch-organization-form"><button form="kc-trusted-device-form">x</button></div>',
            '<div id="kc-switch-organization-form"><button name="delete">x</button></div>',
            '<input id="kc-switch-organization-form" type="checkbox" form="kc-trusted-device-form">',
            '<input id="kc-switch-organization-form" type="submit" formaction="/other">',
            '<iframe id="kc-switch-organization-form"></iframe>',
            '<form id="kc-switch-organization-form" action="/x" method="post"><button>Accept</button></form>',
            '<input id="kc-switch-organization-form" type="checkbox">',
            '<div id="kc-switch-organization-form"><form action="/other"><a href="#" id="go">x</a></form></div>',
            '<div id="kc-switch-organization-form"><input type="checkbox"></div>',
            '<div id="kc-switch-organization-form"><p contenteditable>x</p></div>',
        ],
        ids=[
            "a button",
            "a form",
            "a form in the language menu",
            "a choice under a known id",
            "a button for the form of the question under a known id",
            "a button with a name under a known id",
            "a field for the form of the question with a known id",
            "a button that sends elsewhere with a known id",
            "another page with a known id",
            "a form with a button under a known id",
            "a box to tick with a known id",
            "a form inside a known id",
            "a box to tick inside a known id",
            "text to edit inside a known id",
        ],
    )
    def test_anything_else_beside_the_question_still_stops(self, headless_auth, theme, more):
        question = in_keycloak_frame(_trust_page("yes", "no", "input"), theme)
        result, post = self._login(headless_auth, question.replace("</body>", f"{more}</body>"))
        assert "is not sent" in str(result)
        assert post.call_count == 1

    @pytest.mark.parametrize(
        "change",
        [
            lambda page: page.replace(
                'name="state" value="s1">',
                'name="state" value="s1"><button id="reset-login" type="button">Restart</button>',
            ),
            lambda page: page.replace(
                "</body>",
                '<button id="reset-login">a</button><button id="reset-login">b</button></body>',
            ),
        ],
        ids=["a known id inside the form of the question", "a known id twice"],
    )
    def test_known_id_in_the_wrong_place_still_stops(self, headless_auth, change):
        result, post = self._login(headless_auth, change(_trust_page("yes", "no", "input")))
        assert "is not sent" in str(result)
        assert post.call_count == 1

    def test_form_to_switch_the_organization_does_not_stop_the_answer(self, headless_auth):
        question = _trust_page("yes", "no", "input").replace(
            "</body>",
            '<form id="kc-switch-organization-form" action="/x" method="post"><input type="hidden"'
            ' name="switch" value="on"><a href="#" onclick="return false">Switch</a></form></body>',
        )
        result, post = self._login(headless_auth, question)
        assert result == "token"
        assert post.call_args.args[0] == "https://login.example.com/required-action"
        assert post.call_args.kwargs["data"] == {"state": "s1", "trusted-device": "no"}

    @pytest.mark.parametrize("trust", [False, True])
    @pytest.mark.parametrize(
        "page, sent",
        [
            (question_as_asked(), {"trusted-device-name": ""}),
            (question_as_asked("My laptop"), {"trusted-device-name": "My laptop"}),
            (question_as_asked(ticked=True), {"trusted-device-name": "", "trusted-check": "on"}),
            (
                question_as_asked(ticked=True).replace(" checked", ' checked value="v"'),
                {"trusted-device-name": "", "trusted-check": "v"},
            ),
            (
                question_as_asked("x", ticked=True)
                .replace(' type="text"', ' type="text" disabled')
                .replace(" checked", " checked disabled"),
                {},
            ),
            (
                question_as_asked() + '<a href="#" onclick="help()">What is this?</a>',
                {"trusted-device-name": ""},
            ),
            (
                question_as_asked() + '<form action="/x"><a href="/y">Elsewhere</a></form>',
                {"trusted-device-name": ""},
            ),
            (
                question_as_asked(more='<input type="hidden" name="h" value="1" disabled>'),
                {"trusted-device-name": ""},
            ),
        ],
        ids=[
            "as it comes",
            "with a name filled in by the page",
            "with the box ticked by the page",
            "with a box that has a value of its own",
            "with the name and the box switched off",
            "with a link that runs a script beside the form",
            "with a link in a form of its own",
            "with a hidden field that is switched off",
        ],
    )
    def test_question_as_it_is_asked_gets_only_its_answer(
        self, mock_credentials, trust, page, sent
    ):
        """The name and the box go out as the page has them, as from a browser
        in which only the answer is clicked."""
        auth = HeadlessAuthenticator(credentials=mock_credentials, timeout=5, trust_device=trust)
        result, post = self._login(auth, f"<html><body>{page}</body></html>")
        assert result == "token"
        assert post.call_args.kwargs["data"] == {**sent, "trusted-device": "y1" if trust else "n0"}

    @pytest.mark.parametrize(
        "page",
        [
            question_as_asked(more='<button name="trusted-device" value="x">Other</button>'),
            question_as_asked(more='<input type="checkbox" name="more">'),
            question_as_asked(more='<input type="text" name="more">'),
            question_as_asked(
                more='<button id="registerWebAuthn" name="b" type="submit">x</button>'
            ),
            question_as_asked().replace('type="text"', 'type="number"'),
            question_as_asked().replace('type="checkbox"', 'type="radio"'),
            question_as_asked().replace(
                'id="registerWebAuthn"', 'id="registerWebAuthn" formaction="/other"'
            ),
            question_as_asked() + '<button id="other">Other</button>',
            question_as_asked() + '<a href="#" id="accept" onclick="go()">Other</a>',
            question_as_asked() + '<a href="#" role="button">Other</a>',
            question_as_asked(more='<a href="#" name="other">Other</a>'),
            question_as_asked().replace(
                'id="kc-trusted-device-no"', 'id="kc-trusted-device-no" formmethod="get"'
            ),
            question_as_asked().replace(
                'id="kc-trusted-device-no"', 'id="kc-trusted-device-no" form="other"'
            ),
            question_as_asked() + '<input id="trusted-device-name" name="n" type="text">',
            question_as_asked().replace(">Passkey<", '><input type="checkbox" name="c">Passkey<'),
            question_as_asked(more='<a href="/x"><input type="checkbox" name="c"></a>'),
            question_as_asked().replace(
                'id="kc-trusted-device-no"', 'id="kc-trusted-device-no" disabled'
            ),
            question_as_asked()
            .replace(
                '<button id="kc-trusted-device-yes"',
                '<fieldset disabled><button id="kc-trusted-device-yes"',
            )
            .replace("<a href", "</fieldset><a href"),
        ],
        ids=[
            "a fourth button",
            "a second box",
            "a second field",
            "a known id twice",
            "the name as a number",
            "the box as a choice",
            "a button that sends elsewhere",
            "a button beside the form",
            "a link with an id beside the form",
            "a link that stands for a button beside the form",
            "a link with a name in the form",
            "the answer sent another way",
            "the answer for another form",
            "a known field beside the form",
            "a box inside a known button",
            "a box inside a link",
            "the answer switched off",
            "the answers in a part that is switched off",
        ],
    )
    def test_question_with_anything_more_still_stops(self, headless_auth, page):
        result, post = self._login(headless_auth, f"<html><body>{page}</body></html>")
        assert "is not sent" in str(result)
        assert post.call_count == 1

    @pytest.mark.parametrize("trust", [False, True])
    def test_yes_that_is_switched_off_is_not_sent_and_no_still_is(self, mock_credentials, trust):
        page = question_as_asked().replace(
            'id="kc-trusted-device-yes"', 'id="kc-trusted-device-yes" disabled'
        )
        auth = HeadlessAuthenticator(credentials=mock_credentials, timeout=5, trust_device=trust)
        result, post = self._login(auth, f"<html><body>{page}</body></html>")
        if trust:
            assert "is not sent" in str(result) and post.call_count == 1
        else:
            assert result == "token"
            assert post.call_args.kwargs["data"]["trusted-device"] == "n0"

    def test_question_that_comes_back_is_not_answered_twice(self, headless_auth):
        page = _page(self.URL, f"<html><body>{question_as_asked()}</body></html>")
        with (
            patch.object(headless_auth.session, "get", return_value=_page(self.URL, LOGIN_FORM)),
            patch.object(headless_auth.session, "post", return_value=page) as post,
            pytest.raises(HeadlessAuthError, match="not answered a second time") as stopped,
        ):
            headless_auth._auto_authenticate(self.URL, "https://vpn.example.com/final", "t")
        assert post.call_count == 2  # the password, and the answer once
        assert "login.example.com" not in str(stopped.value)

    def test_default_is_no(self, headless_auth):
        result, post = self._login(headless_auth, _trust_page("yes", "no", "input"))
        assert post.call_args.kwargs["data"]["trusted-device"] == "no"

    @pytest.mark.parametrize(
        "change",
        [
            ('name="trusted-device" value="no"', 'value="no"'),  # nothing to send for it
            ('id="kc-trusted-device-yes"', 'id="other"'),  # not the page that is known
            ("</form>", '<input type="checkbox" name="days"></form>'),  # asks more than that
            ("</form>", '</form><form action="/x"><button>Other</button></form>'),
        ],
    )
    def test_page_that_differs_is_not_answered(self, headless_auth, change):
        question = _trust_page("yes", "no", "input").replace(*change)
        assert question != _trust_page("yes", "no", "input")
        result, post = self._login(headless_auth, question)
        assert "is not sent" in str(result)
        assert post.call_count == 1


class _CountingCredentials:
    username = "user@example.com"
    password = "testpass123"

    def __init__(self):
        self.asked = 0

    @property
    def totp(self):
        self.asked += 1
        return "123456"


class TestCodeIsAskedForOnce:
    """The source of the one-time code (an app, a server) is asked when a
    page has a field for the code, and once in a login."""

    URL = "https://login.example.com/login"
    DONE = _page("https://vpn.example.com/final", "<html><body>done</body></html>")
    PASS_ON = _page(URL, _form(""))

    @pytest.mark.parametrize(
        "pages, asked",
        [
            ([DONE], 0),
            ([PASS_ON, PASS_ON, DONE], 0),
            ([_page(URL, CODE_FORM), DONE], 1),
            ([PASS_ON, _page(URL, CODE_FORM), PASS_ON, PASS_ON, DONE], 1),
        ],
        ids=["no code page", "pages that pass on", "code page", "code page among others"],
    )
    def test_asked_as_often_as_there_is_a_field_for_it(self, pages, asked):
        credentials = _CountingCredentials()
        auth = HeadlessAuthenticator(credentials=credentials, timeout=5)
        with (
            patch.object(auth.session, "get", return_value=_page(self.URL, LOGIN_FORM)),
            patch.object(auth.session, "post", side_effect=pages) as post,
            patch.object(auth, "_extract_token", return_value="token"),
        ):
            assert (
                auth._auto_authenticate(self.URL, "https://vpn.example.com/final", "t") == "token"
            )
        assert credentials.asked == asked
        assert post.call_count == len(pages)

    def test_code_page_that_comes_back_does_not_ask_again(self):
        credentials = _CountingCredentials()
        auth = HeadlessAuthenticator(credentials=credentials, timeout=5)
        with (
            patch.object(auth.session, "get", return_value=_page(self.URL, LOGIN_FORM)),
            patch.object(auth.session, "post", return_value=_page(self.URL, CODE_FORM)),
            pytest.raises(LoginRefusedError),
        ):
            auth._auto_authenticate(self.URL, "https://vpn.example.com/final", "t")
        assert credentials.asked == 1


class _Gateway(http.server.BaseHTTPRequestHandler):
    """A login that ends at the gateway, which sends the browser on from the
    page the client waits for to a page of its own, and takes the token back."""

    pages: dict = {}

    def answer(self):
        page = self.pages[self.command, self.path]
        if callable(page):
            page = page(sorted("; ".join(self.headers.get_all("Cookie") or []).split("; ")))
        status, headers, body = page
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self.send_response(status)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body.encode())

    do_GET = do_POST = answer

    def log_message(self, *args):
        pass


class TestTokenOnTheWayBack:
    PASS_ON = (
        '<html><body><form method="post" action="/acs">'
        '<input type="hidden" name="SAMLResponse" value="r"></form></body></html>'
    )

    def _login(
        self, pages, start="/login", error=HeadlessAuthError, error_name="", host="127.0.0.1"
    ):
        handler = type("Handler", (_Gateway,), {"pages": pages})
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        at = f"http://{host}:{server.server_port}"
        credentials = MagicMock(username="user", password="testpass123", totp="123456")
        auth = HeadlessAuthenticator(credentials=credentials, timeout=5)
        auth._error_name = error_name
        try:
            return auth._auto_authenticate(f"{at}{start}", f"{at}/final", "token")
        except error as exc:
            return exc
        finally:
            server.shutdown()
            server.server_close()

    def test_token_that_the_next_page_takes_back_is_read_at_the_final_page(self):
        result = self._login(
            {
                ("GET", "/login"): (200, [], self.PASS_ON),
                ("POST", "/acs"): (
                    302,
                    [("Location", "/final"), ("Set-Cookie", "token=t0k3n; Path=/")],
                    "",
                ),
                ("GET", "/final"): (302, [("Location", "/portal")], ""),
                ("GET", "/portal"): (
                    200,
                    [("Set-Cookie", "token=; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT")],
                    "<html><body>Portal</body></html>",
                ),
            }
        )
        assert result == "t0k3n"

    @pytest.mark.parametrize(
        "taken_back", ["token=; Path=/; Max-Age=0", "token=; Path=/", "token=x; Max-Age=0"]
    )
    def test_token_that_is_taken_back_before_the_final_page_is_not_taken(self, taken_back):
        result = self._login(
            {
                ("GET", "/login"): (200, [], self.PASS_ON),
                ("POST", "/acs"): (
                    302,
                    [("Location", "/between"), ("Set-Cookie", "token=t0k3n; Path=/")],
                    "",
                ),
                ("GET", "/between"): (
                    302,
                    [("Location", "/final"), ("Set-Cookie", taken_back)],
                    "",
                ),
                ("GET", "/final"): (302, [("Location", "/portal")], ""),
                ("GET", "/portal"): (
                    200,
                    [("Set-Cookie", "token=; Path=/; Max-Age=0")],
                    "<html><body>Portal</body></html>",
                ),
            }
        )
        assert isinstance(result, HeadlessAuthError)

    def test_token_under_two_paths_in_one_answer_is_read(self):
        result = self._login(
            {
                ("GET", "/login"): (200, [], self.PASS_ON),
                ("POST", "/acs"): (
                    302,
                    [
                        ("Location", "/final"),
                        ("Set-Cookie", "token=; Path=/acs"),
                        ("Set-Cookie", "token=t0k3n; Path=/"),
                    ],
                    "",
                ),
                ("GET", "/final"): (302, [("Location", "/portal")], ""),
                ("GET", "/portal"): (
                    200,
                    [("Set-Cookie", "token=; Path=/; Max-Age=0")],
                    "<html><body>Portal</body></html>",
                ),
            }
        )
        assert result == "t0k3n"

    def test_placeholder_of_the_first_request_is_not_the_token(self):
        """Without a final address of its own the gateway's login address
        stands in for it, and the first answer can set the cookie empty-handed."""
        handler_pages = {
            ("GET", "/final"): (
                302,
                [("Location", "/idp"), ("Set-Cookie", "token=placeholder; Path=/")],
                "",
            ),
            ("GET", "/idp"): (
                200,
                [("Set-Cookie", "token=; Path=/; Max-Age=0")],
                self.PASS_ON,
            ),
            ("POST", "/acs"): (
                302,
                [("Location", "/final2"), ("Set-Cookie", "token=t0k3n; Path=/")],
                "",
            ),
            ("GET", "/final2"): (200, [], "<html><body>done</body></html>"),
        }
        assert self._login(handler_pages, start="/final") == "t0k3n"

    def test_script_that_goes_on_to_the_final_page_is_followed_once(self):
        result = self._login(
            {
                ("GET", "/login"): (200, [], self.PASS_ON),
                ("POST", "/acs"): (
                    200,
                    [],
                    "<html><body><script>document.location.replace('/final');</script></body></html>",
                ),
                ("GET", "/final"): (
                    200,
                    [("Set-Cookie", "token=t0k3n; Path=/")],
                    "<html><body>done</body></html>",
                ),
            }
        )
        assert result == "t0k3n"

    def test_script_that_goes_on_in_circles_ends_with_a_message(self):
        page = "<html><body><script>document.location.replace('/final');</script></body></html>"
        result = self._login(
            {
                ("GET", "/login"): (200, [], self.PASS_ON),
                ("POST", "/acs"): (200, [], page),
                ("GET", "/final"): (
                    200,
                    [],
                    page.replace("</script>", "var c = 'token';</script>"),
                ),
            }
        )
        message = str(result)
        assert (
            "names the address where the login ends: yes; the last part of that address: yes; "
            "the cookie that is waited for: yes" in message
        )
        assert message.count("GET /final 200") == 1
        assert "POST /acs 200, [/acs: On the page: nothing to fill in or to click. " in message
        assert "followed the script to where the login ends, GET /final 200" in message

    def test_script_that_names_only_the_last_part_and_goes_on_is_followed(self):
        result = self._login(
            {
                ("GET", "/login"): (200, [], self.PASS_ON),
                ("POST", "/acs"): (
                    200,
                    [],
                    "<html><body><script>window.location.href = 'final';</script></body></html>",
                ),
                ("GET", "/final"): (
                    200,
                    [("Set-Cookie", "token=t0k3n; Path=/")],
                    "<html><body>done</body></html>",
                ),
            }
        )
        assert result == "t0k3n"

    @pytest.mark.parametrize(
        "script",
        [
            "var finally_ = 1; location.href = '/logout.html';",
            "var page = 'final'; if (location.href == page) { stay(); }",
            "var page = 'final';",
            "location.href = '/finally/x';",
            "if (location.pathname == '/final') { stay(); }",
        ],
        ids=[
            "part of another word",
            "an address that is only read",
            "no going on",
            "whole path as part of another",
            "whole path only compared",
        ],
    )
    def test_script_that_does_not_go_on_to_the_final_page_is_not_followed(self, script):
        result = self._login(
            {
                ("GET", "/login"): (200, [], self.PASS_ON),
                ("POST", "/acs"): (200, [], f"<html><body><script>{script}</script></body></html>"),
            }
        )
        assert "No forms found on page and no redirect detected, at /acs." in str(result)
        assert "GET /final" not in str(result)

    def test_gateway_without_a_final_address_of_its_own_is_not_asked_again(self):
        page = "<html><body><script>location.replace('/final');</script></body></html>"
        result = self._login(
            {("GET", "/final"): (200, [], self.PASS_ON), ("POST", "/acs"): (200, [], page)},
            start="/final",
        )
        assert str(result).count("GET /final 200") == 1

    def test_way_names_the_fields_that_went_to_the_gateway_and_which_were_empty(self):
        form = (
            '<html><body><form method="post" action="/index">'
            '<input type="hidden" name="csrf" value=""><input type="hidden" name="tgroup" value="x">'
            '<input type="hidden" name="s3cr3t&lt;" value="s3cr3t-value">'
            '<input type="hidden" name="9f86d081884c7d65" value="1">'
            '</form><script src="/+x+/go.js?v=s3cr3t"></script>'
            '<script src="https://other.example/+x+/other.js"></script>'
            '<script src="/+x+/t0k3n-s3cr3t-0123456789/a.js"></script>'
            "<script>f.csrf.value = document.cookie; f.submit();</script></body></html>"
        )
        result = self._login(
            {
                ("GET", "/login"): (200, [], self.PASS_ON),
                ("POST", "/acs"): (200, [], form),
                ("POST", "/index"): (200, [], "<html><body>No</body></html>"),
            }
        )
        message = str(result)
        assert "sent the fields: *, csrf (empty), s3cr3t?, tgroup, POST /index 200" in message
        assert (
            "reads cookies: yes; sends a form: yes; clicks: no; sets a field's value: yes; "
            "scripts from other files: 3 (/+x+/go.js /+x+/*/a.js)" in message
        )
        assert "t0k3n" not in message
        assert "s3cr3t-value" not in message and "v=s3cr3t" not in message

    @pytest.mark.parametrize("src", ["//[x", "http://[vpn/a.js"])
    def test_script_address_that_cannot_be_read_ends_no_login(self, src):
        result = self._login(
            {
                ("GET", "/login"): (
                    200,
                    [],
                    self.PASS_ON.replace("</body>", f'<script src="{src}"></script></body>'),
                ),
                ("POST", "/acs"): (
                    302,
                    [("Location", "/final"), ("Set-Cookie", "token=t0k3n; Path=/")],
                    "",
                ),
                ("GET", "/final"): (200, [], "<html><body>Done</body></html>"),
            }
        )
        assert result == "t0k3n"

    def test_script_that_goes_on_with_a_backtick_address_is_followed(self):
        page = "<html><body><script>location.href = `/final`;</script></body></html>"
        result = self._login(
            {
                ("GET", "/login"): (200, [], self.PASS_ON),
                ("POST", "/acs"): (200, [], page),
                ("GET", "/final"): (200, [], "<html><body>x</body></html>"),
            }
        )
        assert "followed the script to where the login ends" in str(result)

    def test_fields_sent_to_another_server_are_not_named(self, headless_auth):
        with (
            patch.object(
                headless_auth.session,
                "get",
                return_value=_page("https://idp.example.com/x", LOGIN_FORM),
            ),
            patch.object(
                headless_auth.session,
                "post",
                return_value=_page("https://idp.example.com/y", "<html><body>x</body></html>"),
            ),
            pytest.raises(HeadlessAuthError, match="No forms found") as stopped,
        ):
            headless_auth._auto_authenticate(
                "https://idp.example.com/x", "https://vpn.example.com/final", "t"
            )
        assert "sent the fields" not in str(stopped.value)

    def test_pages_of_another_server_are_not_described_on_the_way(self):
        credentials = MagicMock(username="user", password="testpass123", totp="123456")
        auth = HeadlessAuthenticator(credentials=credentials, timeout=5)
        with (
            patch.object(
                auth.session,
                "get",
                return_value=_page("https://idp.example.com/x", "<html><body>x</body></html>"),
            ),
            pytest.raises(HeadlessAuthError, match="No forms found") as stopped,
        ):
            auth._auto_authenticate(
                "https://idp.example.com/x", "https://vpn.example.com/final", "t"
            )
        assert "[" not in str(stopped.value)

    def test_message_says_what_a_script_does_and_nothing_of_its_values(self):
        script = (
            "var s3cr3t = 'v4lue'; document.cookie = 'other=' + s3cr3t;"
            "document.forms[0].submit(); location.replace('/+x+/next.html?code=s3cr3t');"
            "var a = '/callback/s3cr3t'; var b = '/+x+/t0k3n-s3cr3t-0123456789/page';"
            "var c = '/+x+/" + "s3cr3t" * 5 + "';"
        )
        result = self._login(
            {
                ("GET", "/login"): (200, [], self.PASS_ON),
                ("POST", "/acs"): (200, [], f"<html><body><script>{script}</script></body></html>"),
            }
        )
        message = str(result)
        assert (
            "A script on the page names the address where the login ends: no; "
            "the last part of that address: no; the cookie that is waited for: no; "
            "goes to another address: yes; writes a cookie: yes; reads cookies: no; "
            "sends a form: yes; clicks: no; sets a field's value: no; "
            "scripts from other files: 0; paths it names: /+x+/next.html /+x+/*/page /+x+/*."
        ) in message
        assert "s3cr3t" not in message and "v4lue" not in message

    def test_handler_that_goes_on_to_the_final_page_is_followed(self):
        result = self._login(
            {
                ("GET", "/login"): (200, [], self.PASS_ON),
                ("POST", "/acs"): (
                    200,
                    [],
                    "<html><body onload=\"document.location.replace('/final')\"></body></html>",
                ),
                ("GET", "/final"): (
                    200,
                    [
                        ("Set-Cookie", "token=t0k3n; Path=/"),
                        ("Set-Cookie", "token=t0k3n; Path=/final"),
                    ],
                    "<html><body>done</body></html>",
                ),
            }
        )
        assert result == "t0k3n"

    def test_script_of_another_server_is_not_followed(self):
        page = "<html><body><script>document.location.replace('/final');</script></body></html>"
        credentials = MagicMock(username="user", password="testpass123", totp="123456")
        auth = HeadlessAuthenticator(credentials=credentials, timeout=5)
        with (
            patch.object(
                auth.session, "get", return_value=_page("https://idp.example.com/x", page)
            ) as get,
            pytest.raises(HeadlessAuthError, match="No forms found"),
        ):
            auth._auto_authenticate(
                "https://idp.example.com/x", "https://vpn.example.com/final", "t"
            )
        assert get.call_count == 1

    def test_page_with_a_script_in_another_file_is_said_to_have_one(self):
        result = self._login(
            {
                ("GET", "/login"): (200, [], self.PASS_ON),
                ("POST", "/acs"): (
                    200,
                    [("Set-Cookie", f"c{n}=1") for n in range(12)]
                    + [("Set-Cookie", "token=; Max-Age=0"), ("Set-Cookie", "e=; Path=/")],
                    '<html><head><script src="/go.js"></script></head><body></body></html>',
                ),
            }
        )
        message = str(result)
        assert "scripts from other files: 1" in message
        assert "POST /acs 200 (cookies: token taken back, c0, " in message
        assert "c8, and 4 more)" in message  # 14 cookies, 10 of them named

    def test_login_that_ends_another_way_still_says_the_way(self):
        with patch("openconnect_saml.headless.logger") as log:
            result = self._login(
                {
                    ("GET", "/login"): (200, [], self.PASS_ON),
                    ("POST", "/acs"): (200, [("Set-Cookie", "other=1")], ""),
                },
                error=Exception,
            )
        assert not isinstance(result, HeadlessAuthError)
        log.warning.assert_called_once_with(
            "The login stopped. The way there: GET /login 200, "
            '[/login: On the page: <form> <input name="SAMLResponse" type="hidden">. '
            "The page has no script.], sent the fields: SAMLResponse, POST /acs 200 (cookies: other)."
        )

    def test_final_page_that_sets_the_token_and_empties_another_gives_the_new_one(self):
        result = self._login(
            {
                ("GET", "/login"): (200, [], self.PASS_ON),
                ("POST", "/acs"): (302, [("Location", "/final"), ("Set-Cookie", "token=old")], ""),
                ("GET", "/final"): (
                    302,
                    [
                        ("Location", "/portal"),
                        ("Set-Cookie", "token=t0k3n; Path=/"),
                        ("Set-Cookie", "token=; Path=/x; Max-Age=0"),
                    ],
                    "",
                ),
                ("GET", "/portal"): (
                    200,
                    [("Set-Cookie", "token=; Path=/; Max-Age=0")],
                    "<html><body>Portal</body></html>",
                ),
            }
        )
        assert result == "t0k3n"

    def test_token_set_at_the_final_page_itself_is_read_there(self):
        result = self._login(
            {
                ("GET", "/login"): (200, [], self.PASS_ON),
                ("POST", "/acs"): (302, [("Location", "/final")], ""),
                ("GET", "/final"): (
                    302,
                    [("Location", "/portal"), ("Set-Cookie", "token=t0k3n; Path=/final")],
                    "",
                ),
                ("GET", "/portal"): (
                    200,
                    [("Set-Cookie", "token=; Path=/final; Max-Age=0")],
                    "<html><body>Portal</body></html>",
                ),
            }
        )
        assert result == "t0k3n"

    def test_token_of_a_way_that_never_reached_the_final_page_is_not_taken(self):
        result = self._login(
            {
                ("GET", "/login"): (200, [], self.PASS_ON),
                ("POST", "/acs"): (
                    302,
                    [("Location", "/elsewhere"), ("Set-Cookie", "token=t0k3n; Path=/")],
                    "",
                ),
                ("GET", "/elsewhere"): (
                    302,
                    [("Location", "/portal"), ("Set-Cookie", "token=; Path=/; Max-Age=0")],
                    "",
                ),
                ("GET", "/portal"): (200, [], "<html><body>Portal</body></html>"),
            }
        )
        assert isinstance(result, HeadlessAuthError)

    def test_message_names_the_way_to_the_page_without_any_value(self):
        result = self._login(
            {
                ("GET", "/login"): (200, [], self.PASS_ON),
                ("POST", "/acs"): (
                    302,
                    [("Location", "/final?code=s3cr3t"), ("Set-Cookie", "other=s3cr3t; Path=/")],
                    "",
                ),
                ("GET", "/final?code=s3cr3t"): (302, [("Location", "/portal")], ""),
                ("GET", "/portal"): (200, [], "<html><body>Portal</body></html>"),
            }
        )
        message = str(result)
        assert (
            "The page has no script. The way there: GET /login 200, "
            '[/login: On the page: <form> <input name="SAMLResponse" type="hidden">. '
            "The page has no script.], sent the fields: SAMLResponse, "
            "POST /acs 302 (cookies: other), GET /final 302, GET /portal 200, "
            "[/portal: On the page: nothing to fill in or to click. The page has no script.]."
        ) in message
        assert "s3cr3t" not in message and "127.0.0.1" not in message


class TestGatewayPageThatWritesACookie:
    """The gateway's page after the login puts a value of its form into a
    cookie by script, and refuses the form without that cookie."""

    PASS_ON = TestTokenOnTheWayBack.PASS_ON
    _login = TestTokenOnTheWayBack._login

    # Nobody has seen the page's script: however it writes the cookie
    WRITES = {
        "put together": 'document.cookie = "CSRFtoken=" + f.csrf_token.value + "; path=/; secure";',
        "written out": 'document.cookie = "CSRFtoken=c5rf-v4lue; path=/";',
        "from elsewhere": "var t = v(); document.cookie = 'CSRFtoken=' + t;",
        "after another on the line": 'document.cookie = "webvpnlogin=1; path=/; secure"; '
        'document.cookie = "CSRFtoken=" + f.csrf_token.value + "; path=/; secure";',
        "in a text with a place for it": "document.cookie = `CSRFtoken=${f.csrf_token.value}`;",
        "by a way round": 'var c = "CSRFtoken=" + t; document.cookie = c;',
        "over several lines": 'document.cookie = "CSRFtoken="\n + f.csrf_token.value\n + "; path=/";',
        "beside one that is read": 'document.cookie = "lang=de"; var c = "CSRFtoken=" + t; '
        "document['cookie'] = c;",
    }

    def _pages(self, script, value="c5rf-v4lue", form_id="samlform", seen=None):
        acs = (
            f'<html><body><form id="{form_id}" method="post" action="/index">'
            '<input type="submit" name="Login" value="Login">'
            f'<input type="hidden" name="csrf_token" value="{value}">'
            '<input type="hidden" name="SAMLResponse" value="r"></form>'
            f"<script>{script}</script></body></html>"
        )

        def index(cookies):
            if seen is not None:
                seen.extend(cookies)
            if [one for one in cookies if one.startswith("CSRFtoken=")] == ["CSRFtoken=c5rf-v4lue"]:
                return (302, [("Location", "/final"), ("Set-Cookie", "token=t0k3n; Path=/")], "")
            return (
                200,
                [("Set-Cookie", "acError=1; Path=/")],
                "<html><body><script>location.href = '/logon.html';</script></body></html>",
            )

        return {
            ("GET", "/login"): (
                200,
                [("Set-Cookie", "CSRFtoken=; Path=/"), ("Set-Cookie", "acError=; Path=/")],
                self.PASS_ON,
            ),
            ("POST", "/acs"): (200, [], acs),
            ("POST", "/index"): index,
            ("GET", "/final"): (200, [], "<html><body>Done</body></html>"),
        }

    @pytest.mark.parametrize("spelling", WRITES)
    def test_form_is_sent_with_the_cookie_that_the_page_writes(self, spelling):
        seen = []
        result = self._login(self._pages(self.WRITES[spelling], seen=seen), error_name="acError")
        assert result == "t0k3n"
        assert seen == ["CSRFtoken=c5rf-v4lue", "acError="]

    def test_form_is_sent_with_the_cookie_that_a_handler_writes(self):
        seen = []
        pages = self._pages("var a = 1;", seen=seen)
        acs = pages["POST", "/acs"][2].replace(
            "<body>", "<body onload=\"document.cookie = 'CSRFtoken=' + t\">"
        )
        pages["POST", "/acs"] = (200, [], acs)
        assert self._login(pages, error_name="acError") == "t0k3n"

    @pytest.mark.parametrize(
        "pages, told",
        [
            ({"script": "var a = 1;"}, "sets a field's value: no"),
            ({"script": WRITES["put together"], "form_id": "other"}, "[/acs: "),
            (
                {"script": "document.cookie = 'other=' + f.csrf_token.value;"},
                "the page's script writes cookies (other; names the field csrf_token: yes); "
                "none of the name CSRFtoken, nothing set here",
            ),
            (
                {"script": "if (document.cookie.indexOf('CSRFtoken') == -1) { a = 1; }"},
                "writes a cookie: no",
            ),
            (
                {"script": WRITES["put together"], "value": "a b;c"},
                "CSRFtoken not set here, the field's value is not one for a cookie",
            ),
            (
                {
                    "script": "document.cookie = 's9f86d081884c7d65=0th3r'; // CSRFtoken",
                    "value": "",
                },
                "writes a cookie: yes",
            ),
        ],
        ids=[
            "no cookie written",
            "another form",
            "another cookie",
            "the cookie only read",
            "a value that is none for a cookie",
            "no value in the field",
        ],
    )
    def test_nothing_is_set_for_any_other_page_and_the_message_says_what_was_seen(
        self, pages, told
    ):
        seen = []
        result = self._login(self._pages(seen=seen, **pages), error_name="acError")
        message = str(result)
        assert seen == ["CSRFtoken=", "acError="]
        assert message.startswith(
            "The gateway refused the login: it set the cookie by which it says so. No forms found"
        )
        assert told in message
        assert "set CSRFtoken from" not in message
        assert "c5rf" not in message
        assert "0th3r" not in message

    @pytest.mark.parametrize("name", ["token", "error"])
    def test_cookie_that_the_gateway_waits_for_or_says_no_by_is_never_set(self, name):
        seen = []
        pages = self._pages(self.WRITES["put together"], seen=seen)
        handler = type("Handler", (_Gateway,), {"pages": pages})
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        at = f"http://127.0.0.1:{server.server_port}"
        credentials = MagicMock(username="user", password="testpass123", totp="123456")
        auth = HeadlessAuthenticator(credentials=credentials, timeout=5)
        auth._error_name = "CSRFtoken" if name == "error" else ""
        try:
            with pytest.raises(HeadlessAuthError):
                auth._auto_authenticate(
                    f"{at}/login", f"{at}/final", "CSRFtoken" if name == "token" else "token"
                )
        finally:
            server.shutdown()
            server.server_close()
        assert seen == ["CSRFtoken=", "acError="]

    def test_cookie_that_the_gateway_set_itself_is_left_as_it_is(self):
        seen = []
        pages = self._pages(self.WRITES["from elsewhere"], value="0th3r", seen=seen)
        pages["GET", "/login"] = (
            200,
            [("Set-Cookie", "CSRFtoken=c5rf-v4lue; Path=/")],
            self.PASS_ON,
        )
        assert self._login(pages) == "t0k3n"
        assert seen == ["CSRFtoken=c5rf-v4lue"]

    def test_cookie_of_the_gateway_under_another_path_is_not_taken_away(self):
        seen = []
        pages = self._pages(self.WRITES["put together"])
        pages["GET", "/login"] = (200, [("Set-Cookie", "CSRFtoken=0wn; Path=/w")], self.PASS_ON)
        pages["POST", "/index"] = (302, [("Location", "/w/x")], "")
        pages["GET", "/w/x"] = lambda cookies: (seen.extend(cookies), (200, [], "<html/>"))[1]
        self._login(pages)
        assert "CSRFtoken=0wn" in seen

    def test_second_page_of_the_kind_gets_its_own_value(self):
        seen = []
        pages = self._pages(self.WRITES["put together"], value="f1rst")
        second = self._pages(self.WRITES["put together"], seen=seen)
        pages["POST", "/index"] = (200, [], second["POST", "/acs"][2].replace("/index", "/two"))
        pages["POST", "/two"] = second["POST", "/index"]
        assert self._login(pages) == "t0k3n"
        assert seen == ["CSRFtoken=c5rf-v4lue", "acError="]

    @pytest.mark.parametrize("emptied", ['CSRFtoken=""; Path=/', "CSRFtoken; Path=/"])
    def test_cookie_that_the_gateway_emptied_in_another_spelling_counts_as_empty(self, emptied):
        pages = self._pages(self.WRITES["put together"])
        pages["GET", "/login"] = (200, [("Set-Cookie", emptied)], self.PASS_ON)
        assert self._login(pages) == "t0k3n"

    def test_variable_named_cookie_is_not_named_in_the_way(self):
        script = "var cookie = 'c2VjcmV0=1';" + self.WRITES["put together"]
        pages = self._pages(script)
        pages["POST", "/index"] = (200, [], "<html><body>No</body></html>")
        message = str(self._login(pages))
        assert "the page's script writes cookies (CSRFtoken; " in message
        assert "c2Vj" not in message

    def test_way_says_what_the_script_writes_and_what_was_set(self):
        seen = []
        script = "document.cookie = 's9f86d081884c7d65=0th3r';" + self.WRITES["put together"]
        pages = self._pages(script, seen=seen)
        pages["POST", "/index"] = (200, [], "<html><body>No</body></html>")
        message = str(self._login(pages, error_name="acError"))
        assert (
            "the page's script writes cookies (*, CSRFtoken; names the field csrf_token: yes); "
            "set CSRFtoken from the field csrf_token, "
            "sent the fields: Login, SAMLResponse, csrf_token, POST /index 200"
        ) in message
        assert not message.startswith("The gateway refused")
        assert "c5rf" not in message and "0th3r" not in message and "9f86" not in message

    def test_empty_cookie_of_the_same_name_under_another_path_does_not_go_out_too(self):
        seen = []
        pages = self._pages(self.WRITES["put together"], seen=seen)
        pages["GET", "/login"] = (200, [("Set-Cookie", "CSRFtoken=; Path=/i")], self.PASS_ON)
        pages["POST", "/acs"] = (200, [], pages["POST", "/acs"][2].replace("/index", "/i/ndex"))
        pages["POST", "/i/ndex"] = pages.pop(("POST", "/index"))
        assert self._login(pages) == "t0k3n"
        assert seen == ["CSRFtoken=c5rf-v4lue"]

    def test_cookie_goes_out_to_a_host_without_a_dot(self):
        seen = []
        result = self._login(self._pages(self.WRITES["put together"], seen=seen), host="localhost")
        assert result == "t0k3n"
        assert seen == ["CSRFtoken=c5rf-v4lue", "acError="]

    def test_gateway_that_names_no_cookie_for_a_refusal_is_not_said_to_refuse(self):
        pages = self._pages("var a = 1;")
        pages["POST", "/index"] = (200, [("Set-Cookie", "=1; Path=/")], "<html></html>")
        assert str(self._login(pages)).startswith("No forms found")

    def test_refusal_that_the_gateway_takes_back_is_none(self):
        pages = self._pages("var a = 1;")
        pages["POST", "/index"] = (
            302,
            [("Location", "/on"), ("Set-Cookie", "acError=1; Path=/")],
            "",
        )
        pages["GET", "/on"] = (200, [("Set-Cookie", "acError=; Path=/")], "<html></html>")
        assert str(self._login(pages, error_name="acError")).startswith("No forms found")

    @pytest.mark.parametrize(
        "at, action, final",
        [
            ("https://idp.example.com/a", "https://vpn.example.com/x", "https://vpn.example.com/f"),
            ("https://idp.example.com/a", "https://idp.example.com/x", "https://vpn.example.com/f"),
            ("http://vpn.example.com/a", "http://vpn.example.com/x", "https://vpn.example.com/f"),
            ("https://vpn.example.com/a", "https://vpn.example.com/x", "https://vpn.example.com/f"),
        ],
        ids=["page of another server", "all at another server", "without TLS", "the gateway"],
    )
    def test_cookie_is_set_for_the_gateways_own_page_only(self, headless_auth, at, action, final):
        acs = (
            f'<html><body><form id="samlform" method="post" action="{action}">'
            '<input type="hidden" name="csrf_token" value="c5rf-v4lue"></form>'
            f"<script>{self.WRITES['put together']}</script></body></html>"
        )
        headless_auth.allowed_hosts = None
        with (
            patch.object(headless_auth.session, "get", return_value=_page(at, acs)),
            patch.object(
                headless_auth.session,
                "post",
                return_value=_page(action, "<html><body>x</body></html>"),
            ),
            pytest.raises(HeadlessAuthError),
        ):
            headless_auth._auto_authenticate(at, final, "t")
        cookies = [
            (c.name, c.value, c.domain, c.path, c.secure) for c in headless_auth.session.cookies
        ]
        assert cookies == (
            [("CSRFtoken", "c5rf-v4lue", "vpn.example.com", "/", True)]
            if at.startswith("https://vpn")
            else []
        )

    @pytest.mark.asyncio
    async def test_name_of_the_cookie_for_a_refusal_comes_from_the_gateway(self, headless_auth):
        response = MagicMock(
            login_url="https://vpn.example.com/a",
            login_final_url="https://vpn.example.com/f",
            token_cookie_name="t",
            error_cookie_name="acError",
        )
        with patch.object(headless_auth, "_auto_authenticate", return_value="token"):
            await headless_auth.authenticate(response)
        assert headless_auth._error_name == "acError"

    def test_cookie_is_not_set_for_a_form_that_goes_to_another_server(self, headless_auth):
        acs = (
            '<html><body><form id="samlform" method="post" action="https://other.example/x">'
            '<input type="hidden" name="csrf_token" value="c5rf-v4lue"></form>'
            f"<script>{self.WRITES['put together']}</script></body></html>"
        )
        headless_auth.allowed_hosts = None
        with (
            patch.object(
                headless_auth.session, "get", return_value=_page("https://vpn.example.com/a", acs)
            ),
            patch.object(
                headless_auth.session,
                "post",
                return_value=_page("https://other.example/x", "<html><body>x</body></html>"),
            ),
            pytest.raises(HeadlessAuthError),
        ):
            headless_auth._auto_authenticate(
                "https://vpn.example.com/a", "https://vpn.example.com/final", "t"
            )
        assert not [c for c in headless_auth.session.cookies if c.name == "CSRFtoken"]


class TestAsyncAuthenticate:
    """Test the main async authenticate method."""

    @pytest.mark.asyncio
    async def test_no_wait_for_a_browser_without_a_terminal(
        self, mock_credentials, mock_auth_response
    ):
        auth = HeadlessAuthenticator(credentials=mock_credentials, timeout=5)
        with (
            patch.object(auth, "_auto_authenticate", side_effect=HeadlessAuthError("nope")),
            patch.object(auth, "_callback_authenticate") as callback,
            pytest.raises(HeadlessAuthError, match="nope. There is no terminal"),
        ):
            await auth.authenticate(mock_auth_response)
        callback.assert_not_called()

    @pytest.mark.asyncio
    @pytest.mark.parametrize("at_a_terminal", [False, True])
    async def test_page_that_asks_ends_the_login_by_itself(
        self, mock_credentials, mock_auth_response, at_a_terminal
    ):
        """Without a terminal that is the end. With one, the login in the
        user's own browser is offered, as after every page it cannot do."""
        auth = HeadlessAuthenticator(credentials=mock_credentials, timeout=5)
        url = str(mock_auth_response.login_url)
        with (
            patch.object(auth.session, "get", return_value=_page(url, LOGIN_FORM)),
            patch.object(
                auth.session, "post", return_value=_page(url, _form(QUESTIONS["two buttons"]))
            ) as post,
            patch.object(auth, "_callback_authenticate", return_value="by hand") as callback,
            patch("openconnect_saml.headless._has_terminal", return_value=at_a_terminal),
        ):
            if at_a_terminal:
                assert await auth.authenticate(mock_auth_response) == "by hand"
            else:
                with pytest.raises(HeadlessAuthError, match='is not sent.*<button id="yes"'):
                    await auth.authenticate(mock_auth_response)
        assert post.call_count == 1
        assert callback.call_count == at_a_terminal

    @pytest.mark.asyncio
    async def test_refused_login_is_not_handed_to_a_browser(
        self, mock_credentials, mock_auth_response, terminal
    ):
        auth = HeadlessAuthenticator(credentials=mock_credentials, timeout=5)
        with (
            patch.object(auth, "_auto_authenticate", side_effect=LoginRefusedError("again")),
            patch.object(auth, "_callback_authenticate") as callback,
            pytest.raises(LoginRefusedError),
        ):
            await auth.authenticate(mock_auth_response)
        callback.assert_not_called()

    @pytest.mark.asyncio
    async def test_page_that_refuses_the_request_is_a_failed_login(
        self, mock_credentials, mock_auth_response
    ):
        auth = HeadlessAuthenticator(credentials=mock_credentials, timeout=5)
        with (
            patch.object(auth, "_auto_authenticate", side_effect=_http_error(401)),
            pytest.raises(HeadlessAuthError),
        ):
            await auth.authenticate(mock_auth_response)

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "error",
        [requests.ConnectionError("down"), requests.Timeout("slow"), _http_error(503)],
        ids=["no connection", "timeout", "server error"],
    )
    async def test_unreachable_login_page_is_no_failed_login(
        self, mock_credentials, mock_auth_response, terminal, error
    ):
        auth = HeadlessAuthenticator(credentials=mock_credentials, timeout=5)
        with (
            patch.object(auth, "_auto_authenticate", side_effect=error),
            patch.object(auth, "_callback_authenticate") as callback,
            pytest.raises(type(error)),
        ):
            await auth.authenticate(mock_auth_response)
        callback.assert_not_called()

    @pytest.mark.asyncio
    async def test_server_error_at_a_microsoft_login_is_no_failed_login(
        self, mock_credentials, mock_auth_response
    ):
        mock_auth_response.login_url = "https://login.microsoftonline.com/x/saml2"
        auth = HeadlessAuthenticator(credentials=mock_credentials, timeout=5)
        with (
            patch.object(auth, "_auto_authenticate_entra", side_effect=_http_error(503)),
            pytest.raises(requests.HTTPError),
        ):
            await auth.authenticate(mock_auth_response)

    @pytest.mark.asyncio
    async def test_falls_back_to_callback_on_auto_failure(
        self, mock_credentials, mock_auth_response, terminal
    ):
        """Test that authenticate falls back to callback when auto-auth fails."""
        auth = HeadlessAuthenticator(
            credentials=mock_credentials,
            timeout=5,
            callback_timeout=2,
        )

        with (
            patch.object(auth, "_auto_authenticate", side_effect=HeadlessAuthError("nope")),
            patch.object(auth, "_callback_authenticate", return_value="callback-token"),
        ):
            token = await auth.authenticate(mock_auth_response)
            assert token == "callback-token"

    @pytest.mark.asyncio
    async def test_auto_auth_success_skips_callback(self, mock_credentials, mock_auth_response):
        """Test that successful auto-auth doesn't start callback server."""
        auth = HeadlessAuthenticator(
            credentials=mock_credentials,
            timeout=5,
        )

        with (
            patch.object(auth, "_auto_authenticate", return_value="auto-token"),
            patch.object(auth, "_callback_authenticate") as mock_callback,
        ):
            token = await auth.authenticate(mock_auth_response)
            assert token == "auto-token"
            mock_callback.assert_not_called()

    @pytest.mark.asyncio
    async def test_no_credentials_goes_to_callback(self, mock_auth_response, terminal):
        """Test that without credentials, goes straight to callback."""
        auth = HeadlessAuthenticator(
            credentials=None,
            timeout=5,
            callback_timeout=2,
        )

        with (
            patch.object(auth, "_callback_authenticate", return_value="cb-token"),
            patch.object(auth, "_auto_authenticate") as mock_auto,
        ):
            token = await auth.authenticate(mock_auth_response)
            assert token == "cb-token"
            mock_auto.assert_not_called()


class TestCLIFlags:
    """Test that --headless CLI flag works correctly."""

    def test_headless_flag(self):
        from openconnect_saml.cli import create_legacy_argparser as create_argparser

        parser = create_argparser()
        args = parser.parse_args(["-s", "vpn.example.com", "--headless"])
        assert args.headless is True

    def test_headless_default_false(self):
        from openconnect_saml.cli import create_legacy_argparser as create_argparser

        parser = create_argparser()
        args = parser.parse_args(["-s", "vpn.example.com"])
        assert args.headless is False

    def test_headless_with_user(self):
        from openconnect_saml.cli import create_legacy_argparser as create_argparser

        parser = create_argparser()
        args = parser.parse_args(
            [
                "-s",
                "vpn.example.com",
                "--headless",
                "-u",
                "testuser",
            ]
        )
        assert args.headless is True
        assert args.user == "testuser"


class TestHeadlessModeIntegration:
    """Test that headless mode is properly wired into the authenticator."""

    def test_headless_mode_sentinel(self):
        from openconnect_saml.authenticator import HEADLESS_MODE

        assert HEADLESS_MODE == "headless"

    @pytest.mark.asyncio
    async def test_authenticator_uses_headless(self):
        """Test that Authenticator dispatches to HeadlessAuthenticator."""
        from openconnect_saml.authenticator import HEADLESS_MODE, Authenticator
        from openconnect_saml.config import HostProfile

        host = HostProfile("vpn.example.com", "", "test")

        auth = Authenticator(host, version="4.7.00136")

        mock_request = MagicMock()
        mock_request.login_url = "https://login.example.com/saml"
        mock_request.login_final_url = "https://vpn.example.com/final"
        mock_request.token_cookie_name = "sso-token"

        with patch("openconnect_saml.headless.HeadlessAuthenticator") as MockHeadless:
            mock_instance = MagicMock()

            async def fake_authenticate(auth_resp):
                return "test-token"

            mock_instance.authenticate = fake_authenticate
            MockHeadless.return_value = mock_instance

            token = await auth._authenticate_in_browser(mock_request, HEADLESS_MODE)
            MockHeadless.assert_called_once()
            assert token == "test-token"


class TestEntraDetection:
    def test_login_microsoftonline_is_entra(self):
        from openconnect_saml.headless import _is_ms_entra_idp

        assert _is_ms_entra_idp("https://login.microsoftonline.com/common/oauth2/authorize")
        assert _is_ms_entra_idp("https://login.microsoftonline.us/foo/saml2?id=1")
        assert _is_ms_entra_idp("https://login.live.com/login.srf")

    def test_unrelated_hosts_are_not_entra(self):
        from openconnect_saml.headless import _is_ms_entra_idp

        assert not _is_ms_entra_idp("https://idp.example.com/saml")
        assert not _is_ms_entra_idp("https://accounts.google.com/o/oauth2/v2/auth")
        assert not _is_ms_entra_idp("not-a-url")
        assert not _is_ms_entra_idp("")


class TestEntraConfigParser:
    """The Entra login page embeds a ``$Config = {...};`` JSON block -
    make sure we extract its ``urlPost`` / ``sCtx`` / ``sFT`` / ``canary``
    fields when present and degrade cleanly when not.
    """

    def _make_authenticator(self):
        from openconnect_saml.headless import HeadlessAuthenticator

        return HeadlessAuthenticator()

    def test_extracts_known_fields(self):
        page = """
        <html><head><script>//<![CDATA[
            $Config = {"urlPost":"https://login.microsoftonline.com/common/login",
                       "sCtx":"CtxToken123",
                       "sFT":"FlowToken456",
                       "canary":"CanaryValue",
                       "sessionId":"session-789"};
        //]]></script></head><body></body></html>
        """
        cfg = self._make_authenticator()._parse_entra_config(page)
        assert cfg["urlPost"].endswith("/common/login")
        assert cfg["sCtx"] == "CtxToken123"
        assert cfg["sFT"] == "FlowToken456"
        assert cfg["canary"] == "CanaryValue"
        assert cfg["sessionId"] == "session-789"

    def test_returns_empty_dict_when_no_config_block(self):
        cfg = self._make_authenticator()._parse_entra_config("<html></html>")
        assert cfg == {}

    def test_returns_empty_dict_on_malformed_json(self):
        cfg = self._make_authenticator()._parse_entra_config(
            "<script>$Config = {not json at all};</script>"
        )
        assert cfg == {}


class TestEntraRoutingHints:
    """The user-facing message when scripted Entra auth fails should
    point at ``--browser chrome``; the hint string is asserted to keep
    that wording stable for users searching for it.
    """

    def test_hint_mentions_browser_chrome_and_install_steps(self):
        from openconnect_saml.headless import _ENTRA_HEADLESS_HINT

        assert "--browser chrome" in _ENTRA_HEADLESS_HINT
        assert "playwright install chromium" in _ENTRA_HEADLESS_HINT
        # And it should explicitly say no display is required, since
        # that's the user's whole concern.
        assert "DISPLAY" in _ENTRA_HEADLESS_HINT or "headless" in _ENTRA_HEADLESS_HINT


class TestRunAuthScriptMissingBinary:
    """_run_auth_script must raise HeadlessAuthError (not FileNotFoundError)
    when the script path does not exist on the filesystem."""

    def _make_auth(self):
        creds = MagicMock()
        creds.username = "user@example.com"
        creds.password = "secret"
        creds.totp = None
        return HeadlessAuthenticator(
            credentials=creds,
            auth_script="/nonexistent/path/to/auth-script.sh",
            timeout=5,
        )

    def test_missing_script_raises_headless_auth_error(self):
        """FileNotFoundError from subprocess.run must be caught and re-raised
        as HeadlessAuthError with a clear message."""
        auth = self._make_auth()
        with (
            patch(
                "openconnect_saml.headless.subprocess.run",
                side_effect=FileNotFoundError(
                    2, "No such file or directory", "/nonexistent/path/to/auth-script.sh"
                ),
            ),
            pytest.raises(HeadlessAuthError, match="Auth script not found"),
        ):
            auth._run_auth_script(
                "https://login.example.com/saml",
                "https://vpn.example.com/acs",
                "sso-token",
            )

    def test_missing_script_error_not_file_not_found_error(self):
        """The raised exception must NOT be FileNotFoundError - callers expect
        HeadlessAuthError from _run_auth_script."""
        auth = self._make_auth()
        with patch(
            "openconnect_saml.headless.subprocess.run",
            side_effect=FileNotFoundError("gone"),
        ):
            try:
                auth._run_auth_script("https://x.example.com", "https://y.example.com", "tok")
            except FileNotFoundError:
                pytest.fail("FileNotFoundError leaked out of _run_auth_script")
            except HeadlessAuthError:
                pass  # correct
