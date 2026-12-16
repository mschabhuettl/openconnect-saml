"""Tests for notification fallbacks."""

from __future__ import annotations

import subprocess
from unittest.mock import MagicMock, patch


class TestNotifyExtras:
    @patch("openconnect_saml.notify.shutil.which", return_value="/usr/bin/osascript")
    @patch(
        "openconnect_saml.notify.subprocess.run",
        side_effect=subprocess.TimeoutExpired(cmd="osascript", timeout=5),
    )
    def test_macos_handles_timeout(self, mock_run, mock_which):
        """Lines 76-77: osascript subprocess timeout returns False."""
        from openconnect_saml.notify import _notify_macos

        assert _notify_macos("Test", "Hello") is False

    @patch("openconnect_saml.notify.shutil.which", return_value="/usr/bin/osascript")
    @patch("openconnect_saml.notify.subprocess.run", side_effect=OSError("no permission"))
    def test_macos_handles_oserror(self, mock_run, mock_which):
        from openconnect_saml.notify import _notify_macos

        assert _notify_macos("Test", "Hello") is False

    @patch("openconnect_saml.notify.shutil.which", return_value="/usr/bin/osascript")
    @patch("openconnect_saml.notify.subprocess.run")
    def test_macos_escapes_quotes_and_backslashes(self, mock_run, mock_which):
        from openconnect_saml.notify import _notify_macos

        mock_run.return_value = MagicMock(returncode=0)
        assert _notify_macos('Hello "World"', "Back\\slash") is True
        # Inspect the AppleScript built — must escape both characters
        script = mock_run.call_args[0][0][2]
        assert '\\"World\\"' in script
        assert "Back\\\\slash" in script

    @patch("openconnect_saml.notify.send_notification")
    def test_notify_disconnected_with_profile(self, mock_send):
        """Line 134: profile-name branch in notify_disconnected."""
        from openconnect_saml.notify import notify_disconnected

        notify_disconnected("vpn.example.com", "work")
        msg = mock_send.call_args[0][1]
        assert "work" in msg
        assert "vpn.example.com" in msg
