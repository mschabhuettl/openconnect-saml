"""Tests for the login sequence, response parsing and request XML."""

from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock, MagicMock, patch

import pytest


class TestAuthenticatorAsyncPaths:
    """Cover async authenticate() branches in Authenticator."""

    def _make_auth(self):
        from openconnect_saml.authenticator import Authenticator

        with patch("openconnect_saml.authenticator.create_http_session"):
            auth = Authenticator(
                host=MagicMock(vpn_url="https://vpn.example.com", address=None, name="test"),
                version="4.10.07054",
            )
        return auth

    def test_authenticate_cert_request_retry(self):
        """authenticate() retries with no_cert=True on CertRequestResponse."""
        from openconnect_saml.authenticator import (
            AuthCompleteResponse,
            AuthRequestResponse,
            CertRequestResponse,
        )

        auth = self._make_auth()

        cert_resp = CertRequestResponse()
        auth_req_resp = MagicMock(spec=AuthRequestResponse)
        auth_req_resp.auth_error = ""
        auth_req_resp.login_url = "https://login.example.com/sso"
        auth_req_resp.login_final_url = "https://login.example.com/final"
        auth_req_resp.token_cookie_name = "webvpn"

        complete_resp = MagicMock(spec=AuthCompleteResponse)

        call_count = [0]

        def side_effect(no_cert=False):
            call_count[0] += 1
            if call_count[0] == 1:
                return cert_resp
            return auth_req_resp

        auth._detect_authentication_target_url = MagicMock()
        auth._start_authentication = MagicMock(side_effect=side_effect)
        auth._authenticate_in_browser = AsyncMock(return_value="sso-token-123")
        auth._complete_authentication = MagicMock(return_value=complete_resp)

        result = asyncio.run(auth.authenticate("qt"))

        assert result is complete_resp
        assert call_count[0] == 2  # called twice (first returned CertRequest)

    def test_authenticate_raises_on_unexpected_response(self):
        """authenticate() raises AuthenticationError for UnexpectedResponse."""
        from openconnect_saml.authenticator import AuthenticationError, UnexpectedResponse

        auth = self._make_auth()
        auth._detect_authentication_target_url = MagicMock()
        auth._start_authentication = MagicMock(
            return_value=UnexpectedResponse(response_type="unknown-type", raw_content=b"<bad/>")
        )

        with pytest.raises(AuthenticationError):
            asyncio.run(auth.authenticate("qt"))

    def test_authenticate_raises_on_auth_error_field(self):
        """authenticate() raises AuthenticationError when response.auth_error is set."""
        from openconnect_saml.authenticator import AuthenticationError, AuthRequestResponse

        auth = self._make_auth()
        auth._detect_authentication_target_url = MagicMock()

        bad_resp = MagicMock(spec=AuthRequestResponse)
        bad_resp.auth_error = "Invalid credentials"
        auth._start_authentication = MagicMock(return_value=bad_resp)

        with pytest.raises(AuthenticationError):
            asyncio.run(auth.authenticate("qt"))

    def test_authenticate_raises_when_complete_unexpected(self):
        """authenticate() raises when _complete_authentication returns UnexpectedResponse."""
        from openconnect_saml.authenticator import (
            AuthenticationError,
            AuthRequestResponse,
            UnexpectedResponse,
        )

        auth = self._make_auth()
        auth._detect_authentication_target_url = MagicMock()

        good_req = MagicMock(spec=AuthRequestResponse)
        good_req.auth_error = ""
        auth._start_authentication = MagicMock(return_value=good_req)
        auth._authenticate_in_browser = AsyncMock(return_value="token")
        auth._complete_authentication = MagicMock(
            return_value=UnexpectedResponse(response_type="weird", raw_content=b"<weird/>")
        )

        with pytest.raises(AuthenticationError):
            asyncio.run(auth.authenticate("qt"))

    def test_authenticate_in_browser_headless_mode(self):
        """_authenticate_in_browser dispatches to HeadlessAuthenticator in headless mode."""
        from openconnect_saml.authenticator import HEADLESS_MODE

        auth = self._make_auth()
        mock_headless = MagicMock()
        mock_headless.authenticate = AsyncMock(return_value="headless-token")
        mock_headless_cls = MagicMock(return_value=mock_headless)

        auth_req = MagicMock()

        with (
            patch(
                "openconnect_saml.authenticator.HeadlessAuthenticator",
                mock_headless_cls,
                create=True,
            ),
            patch.dict(
                "sys.modules",
                {"openconnect_saml.headless": MagicMock(HeadlessAuthenticator=mock_headless_cls)},
            ),
        ):
            result = asyncio.run(auth._authenticate_in_browser(auth_req, HEADLESS_MODE))

        assert result == "headless-token"

    @pytest.mark.parametrize(("mode", "hidden"), [("chrome", False), ("chrome-hidden", True)])
    def test_authenticate_in_browser_chrome_mode(self, mode, hidden):
        """_authenticate_in_browser dispatches to ChromeBrowser in chrome mode."""
        auth = self._make_auth()
        auth.stay_signed_in = hidden  # once the one, once the other
        auth_req = MagicMock()
        auth_req.login_url = "https://login.example.com/sso"
        auth_req.login_final_url = "https://login.example.com/final"
        auth_req.token_cookie_name = "webvpn"

        mock_browser = AsyncMock()
        mock_browser.authenticate_at = AsyncMock(return_value={"webvpn": "chrome-token"})
        mock_browser.__aenter__ = AsyncMock(return_value=mock_browser)
        mock_browser.__aexit__ = AsyncMock(return_value=False)

        mock_browser_cls = MagicMock(return_value=mock_browser)

        with patch.dict(
            "sys.modules",
            {"openconnect_saml.browser.chrome": MagicMock(ChromeBrowser=mock_browser_cls)},
        ):
            result = asyncio.run(auth._authenticate_in_browser(auth_req, mode))

        assert result == "chrome-token"
        assert mock_browser_cls.call_args.kwargs["headless"] is hidden
        assert mock_browser_cls.call_args.kwargs["stay_signed_in"] is hidden

    def test_authenticate_in_browser_chrome_missing_cookie(self):
        """_authenticate_in_browser raises AuthenticationError when SSO cookie missing."""
        from openconnect_saml.authenticator import CHROME_MODE, AuthenticationError

        auth = self._make_auth()
        auth_req = MagicMock()
        auth_req.login_url = "https://login.example.com/sso"
        auth_req.login_final_url = "https://login.example.com/final"
        auth_req.token_cookie_name = "webvpn"

        mock_browser = AsyncMock()
        mock_browser.authenticate_at = AsyncMock(return_value={})  # no cookie
        mock_browser.__aenter__ = AsyncMock(return_value=mock_browser)
        mock_browser.__aexit__ = AsyncMock(return_value=False)

        with (
            patch.dict(
                "sys.modules",
                {
                    "openconnect_saml.browser.chrome": MagicMock(
                        ChromeBrowser=MagicMock(return_value=mock_browser)
                    )
                },
            ),
            pytest.raises(AuthenticationError, match="SSO token cookie"),
        ):
            asyncio.run(auth._authenticate_in_browser(auth_req, CHROME_MODE))


class TestAuthenticatorHTTPSession:
    """Cover create_http_session edge cases."""

    def test_ssl_legacy_session_mounts_adapter(self):
        """create_http_session with ssl_legacy=True mounts SSLLegacyAdapter."""
        from openconnect_saml.authenticator import SSLLegacyAdapter, create_http_session

        session = create_http_session(proxy=None, version="4.10", ssl_legacy=True)
        adapter = session.get_adapter("https://example.com")
        assert isinstance(adapter, SSLLegacyAdapter)

    def test_no_verify_disables_trust_env(self):
        """create_http_session with verify_tls=False sets trust_env=False."""
        from openconnect_saml.authenticator import create_http_session

        session = create_http_session(proxy=None, version="4.10", verify_tls=False)
        assert session.verify is False
        assert session.trust_env is False

    def test_ssl_legacy_adapter_handles_missing_option(self):
        """SSLLegacyAdapter.init_poolmanager survives missing OP_LEGACY_SERVER_CONNECT."""
        import ssl

        from openconnect_saml.authenticator import SSLLegacyAdapter

        adapter = SSLLegacyAdapter()

        with patch.object(ssl, "OP_LEGACY_SERVER_CONNECT", None, create=True):
            # We just need to ensure no exception propagates
            pass

        # Directly test by removing the attribute temporarily
        original = getattr(ssl, "OP_LEGACY_SERVER_CONNECT", "MISSING")
        try:
            if hasattr(ssl, "OP_LEGACY_SERVER_CONNECT"):
                delattr(ssl, "OP_LEGACY_SERVER_CONNECT")
            # Call init_poolmanager via a MagicMock super chain
            with patch("requests.adapters.HTTPAdapter.init_poolmanager", return_value=None):
                adapter.init_poolmanager(10, 10)
        except Exception as exc:  # noqa: BLE001
            # Should not raise AttributeError from missing constant
            assert not isinstance(exc, AttributeError), f"Should handle missing attribute: {exc}"
        finally:
            if original != "MISSING":
                ssl.OP_LEGACY_SERVER_CONNECT = original  # type: ignore[attr-defined]


class TestParseAuthResponse:
    """Cover parse_auth_request_response and parse_auth_complete_response branches."""

    def _xml_from_string(self, xml_str: str):
        from lxml import objectify

        from openconnect_saml.xml_utils import make_safe_parser

        return objectify.fromstring(xml_str.encode(), parser=make_safe_parser())

    def test_parse_cert_request(self):
        """parse_auth_request_response returns CertRequestResponse for client-cert-request."""
        from openconnect_saml.authenticator import CertRequestResponse, parse_auth_request_response

        xml = self._xml_from_string(
            '<config-auth type="auth-request"><client-cert-request/></config-auth>'
        )
        result = parse_auth_request_response(xml)
        assert isinstance(result, CertRequestResponse)

    def test_parse_missing_auth_element(self):
        """parse_auth_request_response raises AuthResponseError when auth is missing."""
        from openconnect_saml.authenticator import AuthResponseError, parse_auth_request_response

        xml = self._xml_from_string('<config-auth type="auth-request"><opaque/></config-auth>')
        with pytest.raises(AuthResponseError, match="missing 'auth' element"):
            parse_auth_request_response(xml)

    def test_parse_wrong_auth_id(self):
        """parse_auth_request_response raises when auth id != 'main'."""
        from openconnect_saml.authenticator import AuthResponseError, parse_auth_request_response

        xml = self._xml_from_string(
            '<config-auth type="auth-request">'
            '<auth id="other"><sso-v2-login>https://x.com</sso-v2-login></auth>'
            "</config-auth>"
        )
        with pytest.raises(AuthResponseError, match="Expected auth id 'main'"):
            parse_auth_request_response(xml)

    def test_parse_complete_success(self):
        """parse_auth_complete_response parses a well-formed success response."""
        from openconnect_saml.authenticator import (
            AuthCompleteResponse,
            parse_auth_complete_response,
        )

        xml = self._xml_from_string(
            '<config-auth type="complete">'
            '<auth id="success"><message>Welcome</message></auth>'
            "<session-token>SESS123</session-token>"
            "<config><vpn-base-config><server-cert-hash>abc123</server-cert-hash></vpn-base-config></config>"
            "</config-auth>"
        )
        result = parse_auth_complete_response(xml)
        assert isinstance(result, AuthCompleteResponse)
        assert result.session_token == "SESS123"
        assert result.server_cert_hash == "abc123"
        assert result.auth_message == "Welcome"

    @pytest.mark.parametrize(
        "value",
        [
            "abc123",
            "0123456789ABCDEF0123456789ABCDEF01234567",
            "sha256:0123abcd",
            "pin-sha256:ab+/cd==",
            "sha1:0123456789abcdef0123456789abcdef01234567",
            "sha256:" + "0123456789abcdef" * 4,
            ":".join(["AB"] * 32),
            "0123456789012345678901234567890123456789",
            "12345678901234567890E1234567890123456789",
        ],
    )
    def test_parse_complete_takes_a_certificate_hash(self, value):
        from openconnect_saml.authenticator import parse_auth_complete_response

        xml = self._xml_from_string(
            '<config-auth type="complete"><auth id="success"><message>m</message></auth>'
            "<session-token>S</session-token><config><vpn-base-config>"
            f"<server-cert-hash>{value}</server-cert-hash>"
            "</vpn-base-config></config></config-auth>"
        )
        assert parse_auth_complete_response(xml).server_cert_hash == value

    def test_parse_complete_takes_a_certificate_hash_on_a_line_of_its_own(self):
        from openconnect_saml.authenticator import parse_auth_complete_response

        xml = self._xml_from_string(
            '<config-auth type="complete"><auth id="success"><message>m</message></auth>'
            "<session-token>S</session-token><config><vpn-base-config>"
            "<server-cert-hash>\n  ABC123\n</server-cert-hash>"
            "</vpn-base-config></config></config-auth>"
        )
        assert parse_auth_complete_response(xml).server_cert_hash == "ABC123"

    @pytest.mark.parametrize(
        "value",
        [
            "x';calc.exe;'",
            "x\u2019;calc.exe;\u2018",
            "abc 123",
            "abc\n123",
            "a$(b)",
            "a`b",
            "a&amp;b",
            "a|b",
            'a"b',
            "--script=x",
            "",
            "a" * 201,
        ],
    )
    def test_parse_complete_refuses_what_is_not_a_certificate_hash(self, value):
        """The value goes on the command line of openconnect, on Windows
        through PowerShell, so nothing but the signs of a hash may pass."""
        from openconnect_saml.authenticator import (
            AuthResponseError,
            parse_auth_complete_response,
        )

        xml = self._xml_from_string(
            '<config-auth type="complete"><auth id="success"><message>m</message></auth>'
            "<session-token>S</session-token><config><vpn-base-config>"
            f"<server-cert-hash>{value}</server-cert-hash>"
            "</vpn-base-config></config></config-auth>"
        )
        with pytest.raises(AuthResponseError) as caught:
            parse_auth_complete_response(xml)
        assert "calc" not in str(caught.value)

    def test_parse_complete_banner(self):
        """parse_auth_complete_response uses banner when message absent."""
        from openconnect_saml.authenticator import (
            parse_auth_complete_response,
        )

        xml = self._xml_from_string(
            '<config-auth type="complete">'
            '<auth id="success"><banner>Welcome banner</banner></auth>'
            "<session-token>SESSXYZ</session-token>"
            "<config><vpn-base-config><server-cert-hash>hash1</server-cert-hash></vpn-base-config></config>"
            "</config-auth>"
        )
        result = parse_auth_complete_response(xml)
        assert result.auth_message == "Welcome banner"

    def test_parse_complete_missing_auth(self):
        """parse_auth_complete_response raises when auth element missing."""
        from openconnect_saml.authenticator import AuthResponseError, parse_auth_complete_response

        xml = self._xml_from_string(
            '<config-auth type="complete"><session-token>x</session-token></config-auth>'
        )
        with pytest.raises(AuthResponseError, match="missing 'auth' element"):
            parse_auth_complete_response(xml)

    def test_parse_complete_wrong_auth_id(self):
        """parse_auth_complete_response raises when auth id != 'success'."""
        from openconnect_saml.authenticator import AuthResponseError, parse_auth_complete_response

        xml = self._xml_from_string(
            '<config-auth type="complete"><auth id="pending"/></config-auth>'
        )
        with pytest.raises(AuthResponseError, match="Expected auth id 'success'"):
            parse_auth_complete_response(xml)

    def test_parse_unexpected_response_type(self):
        """parse_response returns UnexpectedResponse for unknown type."""
        from openconnect_saml.authenticator import UnexpectedResponse, parse_response

        resp = MagicMock()
        resp.raise_for_status = MagicMock()
        resp.content = b'<config-auth type="weird-type"><auth id="x"/></config-auth>'
        resp.url = "https://vpn.example.com"

        result = parse_response(resp)
        assert isinstance(result, UnexpectedResponse)
        assert result.response_type == "weird-type"


class TestAuthXMLBuilders:
    """Cover _create_auth_init_request and _create_auth_finish_request."""

    def test_create_auth_init_request_no_cert(self):
        """_create_auth_init_request includes client-cert-fail when no_cert=True."""
        from lxml import etree

        from openconnect_saml.authenticator import _create_auth_init_request

        host = MagicMock()
        host.name = "GroupA"
        xml_bytes = _create_auth_init_request(host, "https://vpn.example.com", "4.10", no_cert=True)
        tree = etree.fromstring(xml_bytes)
        assert tree.find("client-cert-fail") is not None

    def test_create_auth_init_request_with_cert(self):
        """_create_auth_init_request does NOT include client-cert-fail by default."""
        from lxml import etree

        from openconnect_saml.authenticator import _create_auth_init_request

        host = MagicMock()
        host.name = "GroupB"
        xml_bytes = _create_auth_init_request(
            host, "https://vpn.example.com", "4.10", no_cert=False
        )
        tree = etree.fromstring(xml_bytes)
        assert tree.find("client-cert-fail") is None

    def test_create_auth_finish_request(self):
        """_create_auth_finish_request embeds the sso_token."""
        from lxml import etree, objectify

        from openconnect_saml.authenticator import _create_auth_finish_request

        E = objectify.ElementMaker(annotate=False)
        opaque = E.opaque()

        host = MagicMock()
        host.name = "GroupA"
        auth_info = MagicMock()
        auth_info.opaque = opaque

        xml_bytes = _create_auth_finish_request(host, auth_info, "MY-SSO-TOKEN", "4.10")
        tree = etree.fromstring(xml_bytes)
        sso = tree.find(".//sso-token")
        assert sso is not None
        assert sso.text == "MY-SSO-TOKEN"
