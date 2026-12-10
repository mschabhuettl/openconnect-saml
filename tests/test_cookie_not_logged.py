"""Cookie values from the Qt browser must not end up in the DEBUG log."""

import pytest

pytest.importorskip("PyQt6.QtWebEngineWidgets", exc_type=ImportError)


def test_cookie_value_is_not_in_the_logged_form():
    from openconnect_saml.browser.webengine_process import SetCookie

    cookie = SetCookie("acSamlv2Token", "value-that-must-stay-private")
    assert cookie.value == "value-that-must-stay-private"
    assert "acSamlv2Token" in repr(cookie)
    assert "value-that-must-stay-private" not in repr(cookie)
    assert "value-that-must-stay-private" not in str(cookie)
