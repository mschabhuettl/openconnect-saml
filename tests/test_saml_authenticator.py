"""Tests for the browser login wrapper."""

from __future__ import annotations

import asyncio
from unittest.mock import MagicMock, patch

import pytest


class TestSamlAuthenticator:
    def test_raises_importerror_when_browser_unavailable(self):
        """Lines 11-15: helpful ImportError when PyQt6 isn't installed."""
        from openconnect_saml import saml_authenticator as sa

        with patch.object(sa, "Browser", None), pytest.raises(ImportError, match="PyQt6"):
            asyncio.run(
                sa.authenticate_in_browser(
                    proxy=None,
                    auth_info=MagicMock(),
                    credentials=MagicMock(),
                    display_mode="SHOWN",
                )
            )

    def test_happy_path_returns_token_cookie(self):
        """Lines 17-26: drives the async loop with a fake Browser."""
        from openconnect_saml import saml_authenticator as sa

        auth_info = MagicMock()
        auth_info.login_url = "https://idp.example.com/login"
        auth_info.login_final_url = "https://vpn.example.com/+CSCOE+/done"
        auth_info.token_cookie_name = "webvpn"

        # Fake Browser used as `async with Browser(...) as browser`
        class FakeBrowser:
            def __init__(self, *a, **kw):
                self.url = None
                self.cookies = {"webvpn": "TOKEN-VALUE"}
                self._steps = iter(["https://idp.example.com/step1", auth_info.login_final_url])

            async def __aenter__(self):
                return self

            async def __aexit__(self, *exc):
                return False

            async def authenticate_at(self, url, credentials):
                assert url == auth_info.login_url

            async def page_loaded(self):
                self.url = next(self._steps)

        with patch.object(sa, "Browser", FakeBrowser):
            token = asyncio.run(
                sa.authenticate_in_browser(
                    proxy=None,
                    auth_info=auth_info,
                    credentials=MagicMock(),
                    display_mode="SHOWN",
                    window_width=1024,
                    window_height=768,
                )
            )

        assert token == "TOKEN-VALUE"


class TestBrowserPackage:
    def test_terminated_is_exception_subclass(self):
        from openconnect_saml.browser import Terminated

        assert issubclass(Terminated, Exception)

    def test_terminated_can_be_raised_and_caught(self):
        from openconnect_saml.browser import Terminated

        with pytest.raises(Terminated):
            raise Terminated("browser closed")
