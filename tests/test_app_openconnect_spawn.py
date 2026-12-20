"""Tests for run_openconnect() degrading cleanly when the VPN binary is absent.

Spawning a missing ``openconnect`` binary raises FileNotFoundError; the
wrapper must turn that into a clear message + exit code 20 rather than an
unhandled traceback. Mirrors the FileNotFoundError handling already present
in handle_connect / handle_disconnect / handle_error.
"""

from unittest.mock import MagicMock, patch

import pytest


def _auth_and_host():
    auth_info = MagicMock()
    auth_info.session_token = "test-cookie"
    auth_info.server_cert_hash = "sha256:abc"
    host = MagicMock()
    host.vpn_url = "https://vpn.example.com"
    return auth_info, host


class TestRunOpenconnectMissingBinary:
    @patch("openconnect_saml.app.shutil.which", return_value="/usr/bin/sudo")
    @patch("openconnect_saml.app.subprocess.Popen", side_effect=FileNotFoundError("openconnect"))
    def test_plain_path_returns_20_when_binary_missing(self, mock_popen, mock_which):
        from openconnect_saml.app import run_openconnect

        auth_info, host = _auth_and_host()
        rc = run_openconnect(auth_info, host, None, "4.7.00136", [])
        assert rc == 20

    @patch("openconnect_saml.app._elevates_without_terminal", return_value=True)
    @patch("openconnect_saml.app.shutil.which", return_value="/usr/bin/sudo")
    @patch("openconnect_saml.app.subprocess.Popen", side_effect=FileNotFoundError("openconnect"))
    def test_detach_path_returns_20_when_binary_missing(self, mock_popen, mock_which, mock_probe):
        from openconnect_saml.app import run_openconnect

        auth_info, host = _auth_and_host()
        rc = run_openconnect(auth_info, host, None, "4.7.00136", [], detach=True)
        assert rc == 20

    @patch("openconnect_saml.app.shutil.which", return_value="/usr/bin/sudo")
    @patch("openconnect_saml.app.subprocess.Popen")
    def test_does_not_interfere_with_normal_run(self, mock_popen, mock_which):
        """A present binary (mocked subprocess) still returns its real code."""
        from openconnect_saml.app import run_openconnect

        mock_popen.return_value.wait.return_value = 0
        auth_info, host = _auth_and_host()
        rc = run_openconnect(auth_info, host, None, "4.7.00136", [])
        assert rc == 0

    @pytest.mark.parametrize("error", [BrokenPipeError(), OSError(22, "Invalid argument")])
    @patch("openconnect_saml.app.shutil.which", return_value="/usr/bin/sudo")
    @patch("openconnect_saml.app.subprocess.Popen")
    def test_exit_code_is_returned_if_openconnect_ends_at_once(self, mock_popen, mock_which, error):
        from openconnect_saml.app import run_openconnect

        mock_popen.return_value.stdin.write.side_effect = error
        mock_popen.return_value.wait.return_value = 1
        auth_info, host = _auth_and_host()
        assert run_openconnect(auth_info, host, None, "4.7.00136", []) == 1
