"""The Qt autofill script must not write a missing credential into a field."""

from types import SimpleNamespace

import pytest

pytest.importorskip("PyQt6.QtWebEngineWidgets", exc_type=ImportError)

from openconnect_saml.browser.webengine_process import can_give_code, get_selectors  # noqa: E402
from openconnect_saml.config import AutoFillRule, Credentials  # noqa: E402

SECRET = "JBSWY3DPEHPK3PXP"


class _Provider:
    asked = 0

    def get_totp(self):
        self.asked += 1
        return "123456"


@pytest.mark.parametrize("source", ["local", "none"])
@pytest.mark.parametrize("saved", [SECRET, None])
def test_saved_secret_counts_whatever_the_saved_setting_says(source, saved, monkeypatch):
    monkeypatch.setattr("keyring.get_password", lambda *args: saved)
    credentials = Credentials("user")
    credentials.totp_source = source
    assert can_give_code(credentials) is bool(saved)


def test_source_that_is_an_app_or_a_server_is_not_asked_whether_it_has_a_code():
    credentials = Credentials("user")
    credentials.totp_source = "2fauth"
    provider = _Provider()
    credentials.set_totp_provider(provider)
    assert can_give_code(credentials)
    assert provider.asked == 0


def _script(totp):
    rules = [AutoFillRule(selector="input[name=otc]", fill="totp")]
    return get_selectors(rules, SimpleNamespace(totp=totp))


@pytest.mark.parametrize("missing", [None, ""])
def test_no_code_available_leaves_the_field_alone(missing):
    """Without a code there is nothing to report the field for: it is the
    user's, and it does not keep the script from clicking."""
    assert 'secret("input[name=otc]"' not in _script(missing)


def test_available_code_is_left_to_the_window():
    """The script only reports the field. The code itself is not part of it."""
    script = _script("123456")
    assert 'secret("input[name=otc]", "totp");' in script
    assert "123456" not in script
