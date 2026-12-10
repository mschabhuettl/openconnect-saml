"""Cookie values and session tokens must not end up in logs or error messages."""

import pytest


def test_session_token_is_not_in_the_repr_of_the_auth_response():
    from openconnect_saml.authenticator import AuthCompleteResponse

    response = AuthCompleteResponse(
        auth_id="success",
        auth_message="",
        session_token="value-that-must-stay-private",
        server_cert_hash="hash",
    )
    assert response.session_token == "value-that-must-stay-private"
    assert "value-that-must-stay-private" not in repr(response)


def test_cookie_value_is_not_in_the_logged_form():
    pytest.importorskip("PyQt6.QtWebEngineWidgets", exc_type=ImportError)
    from openconnect_saml.browser.webengine_process import SetCookie

    cookie = SetCookie("acSamlv2Token", "value-that-must-stay-private")
    assert cookie.value == "value-that-must-stay-private"
    assert "acSamlv2Token" in repr(cookie)
    assert "value-that-must-stay-private" not in repr(cookie)
    assert "value-that-must-stay-private" not in str(cookie)
