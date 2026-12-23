"""The Qt autofill script must not write a missing credential into a field."""

from types import SimpleNamespace

import pytest

pytest.importorskip("PyQt6.QtWebEngineWidgets", exc_type=ImportError)

from openconnect_saml.browser.webengine_process import get_selectors  # noqa: E402
from openconnect_saml.config import AutoFillRule  # noqa: E402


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
