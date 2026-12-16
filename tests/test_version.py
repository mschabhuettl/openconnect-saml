"""Tests for the version module and the update check."""

from __future__ import annotations

import builtins
import sys
from unittest.mock import MagicMock, patch


class TestVersionModule:
    def test_version_constant_is_a_string(self):
        from openconnect_saml import version as v

        assert isinstance(v.__version__, str)
        assert v.__version__  # non-empty

    def test_package_exposes_version_from_metadata(self):
        # The runtime ``openconnect_saml.__version__`` comes from package
        # metadata, not from ``openconnect_saml.version`` (which is a stale
        # backup constant). Just assert both look like a dotted-numeric
        # version string.
        import re

        import openconnect_saml as pkg
        from openconnect_saml import version as v

        version_re = re.compile(r"^\d+\.\d+(\.\d+)?")
        assert version_re.match(pkg.__version__)
        assert version_re.match(v.__version__)


class TestVersionCheckExtras:
    def test_returns_none_when_requests_missing(self):
        """Lines 59-60: ImportError on `import requests` → returns None."""
        from openconnect_saml import version_check as vc

        real_import = builtins.__import__

        def fake_import(name, *args, **kwargs):
            if name == "requests":
                raise ImportError("simulated missing requests")
            return real_import(name, *args, **kwargs)

        # Force re-import inside the function by removing any cached requests
        with patch.object(builtins, "__import__", side_effect=fake_import):
            sys.modules.pop("requests", None)
            assert vc.get_latest_pypi_version() is None

    def test_returns_none_when_info_field_not_dict(self):
        """Line 69: malformed PyPI payload where `info` isn't a dict."""
        from openconnect_saml import version_check as vc

        fake_response = MagicMock()
        fake_response.json.return_value = {"info": "not a dict"}
        fake_response.raise_for_status.return_value = None
        with patch("requests.get", return_value=fake_response):
            assert vc.get_latest_pypi_version() is None

    def test_returns_none_when_payload_not_dict(self):
        """Line 67-69: top-level payload that isn't even a dict."""
        from openconnect_saml import version_check as vc

        fake_response = MagicMock()
        fake_response.json.return_value = ["not", "a", "dict"]
        fake_response.raise_for_status.return_value = None
        with patch("requests.get", return_value=fake_response):
            assert vc.get_latest_pypi_version() is None

    def test_returns_none_when_version_field_not_string(self):
        from openconnect_saml import version_check as vc

        fake_response = MagicMock()
        fake_response.json.return_value = {"info": {"version": 123}}
        fake_response.raise_for_status.return_value = None
        with patch("requests.get", return_value=fake_response):
            assert vc.get_latest_pypi_version() is None
