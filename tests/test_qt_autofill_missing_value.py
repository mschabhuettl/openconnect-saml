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
    """``elem.value = null`` empties the field every time the script runs,
    so a code could not be typed by hand either."""
    assert "elem.value" not in _script(missing)


def test_available_code_is_filled():
    assert 'elem.value = "123456"' in _script("123456")
