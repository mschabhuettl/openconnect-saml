"""Tests for error handling in the local and KeePassXC TOTP providers."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest


class TestLocalTotpProviderEdgeCases:
    """LocalTotpProvider error paths."""

    def test_returns_empty_on_keyring_error(self):
        """get_totp() returns '' when keyring is unavailable."""
        import keyring.errors

        from openconnect_saml.totp_providers import LocalTotpProvider

        provider = LocalTotpProvider(username="alice")
        with patch("keyring.get_password", side_effect=keyring.errors.KeyringError("unavailable")):
            result = provider.get_totp()
        assert result == ""  # consistent contract: "" = keyring unavailable

    def test_returns_none_when_no_secret(self):
        """get_totp() returns None when no secret in memory or keyring."""
        from openconnect_saml.totp_providers import LocalTotpProvider

        provider = LocalTotpProvider(username="alice")
        with patch("keyring.get_password", return_value=None):
            result = provider.get_totp()
        assert result is None

    def test_returns_none_on_corrupt_secret(self):
        """get_totp() returns None and clears secret when base32 is invalid."""
        from openconnect_saml.totp_providers import LocalTotpProvider

        provider = LocalTotpProvider(username="alice", totp_secret="NOT-VALID-BASE32!!!")
        result = provider.get_totp()
        assert result is None
        assert provider._totp_secret is None

    def test_in_memory_secret_takes_priority(self):
        """get_totp() uses in-memory secret over keyring."""
        import pyotp

        from openconnect_saml.totp_providers import LocalTotpProvider

        secret = pyotp.random_base32()
        provider = LocalTotpProvider(username="alice", totp_secret=secret)
        expected = pyotp.TOTP(secret).now()
        with patch("keyring.get_password", side_effect=Exception("should not be called")):
            result = provider.get_totp()
        assert result == expected


class TestKeePassXCProviderEdgeCases:
    """KeePassXCProvider branches that need coverage."""

    @pytest.fixture
    def provider(self):
        from openconnect_saml.totp_providers import KeePassXCProvider

        return KeePassXCProvider(database="/tmp/test.kdbx", entry="VPN/Work")

    def test_returns_none_when_cli_missing(self, provider, capsys):
        with patch("shutil.which", return_value=None):
            result = provider.get_totp()
        assert result is None

    def test_returns_none_on_timeout(self, provider):
        import subprocess

        with (
            patch("shutil.which", return_value="/usr/bin/keepassxc-cli"),
            patch(
                "subprocess.run",
                side_effect=subprocess.TimeoutExpired(cmd="keepassxc-cli", timeout=15),
            ),
        ):
            result = provider.get_totp()
        assert result is None

    def test_returns_none_on_filenotfound(self, provider):
        with (
            patch("shutil.which", return_value="/usr/bin/keepassxc-cli"),
            patch("subprocess.run", side_effect=FileNotFoundError),
        ):
            result = provider.get_totp()
        assert result is None

    def test_returns_none_on_oserror(self, provider):
        with (
            patch("shutil.which", return_value="/usr/bin/keepassxc-cli"),
            patch("subprocess.run", side_effect=OSError("permission denied")),
        ):
            result = provider.get_totp()
        assert result is None

    def test_entry_not_found_error(self, provider):
        with (
            patch("shutil.which", return_value="/usr/bin/keepassxc-cli"),
            patch(
                "subprocess.run",
                return_value=MagicMock(
                    returncode=1,
                    stdout="",
                    stderr="could not find entry VPN/Work",
                ),
            ),
        ):
            result = provider.get_totp()
        assert result is None

    def test_wrong_key_error(self, provider):
        with (
            patch("shutil.which", return_value="/usr/bin/keepassxc-cli"),
            patch(
                "subprocess.run",
                return_value=MagicMock(
                    returncode=1,
                    stdout="",
                    stderr="Wrong key or database file",
                ),
            ),
        ):
            result = provider.get_totp()
        assert result is None

    def test_no_totp_configured(self, provider):
        with (
            patch("shutil.which", return_value="/usr/bin/keepassxc-cli"),
            patch(
                "subprocess.run",
                return_value=MagicMock(
                    returncode=1,
                    stdout="",
                    stderr="No TOTP configured for this entry",
                ),
            ),
        ):
            result = provider.get_totp()
        assert result is None

    def test_empty_output_returns_none(self, provider):
        with (
            patch("shutil.which", return_value="/usr/bin/keepassxc-cli"),
            patch(
                "subprocess.run",
                return_value=MagicMock(returncode=0, stdout="", stderr=""),
            ),
        ):
            result = provider.get_totp()
        assert result is None

    def test_success_returns_last_line(self, provider):
        with (
            patch("shutil.which", return_value="/usr/bin/keepassxc-cli"),
            patch(
                "subprocess.run",
                return_value=MagicMock(returncode=0, stdout="  123456\n", stderr=""),
            ),
        ):
            result = provider.get_totp()
        assert result == "123456"

    def test_get_db_password_from_env(self, provider, monkeypatch):
        """_get_db_password() prefers KEEPASSXC_DB_PASSWORD env var."""
        monkeypatch.setenv("KEEPASSXC_DB_PASSWORD", "secret123")
        pwd = provider._get_db_password()
        assert pwd == "secret123"

    def test_get_db_password_empty_when_no_tty(self, provider, monkeypatch):
        """_get_db_password() returns '' when not a TTY and no env var."""
        monkeypatch.delenv("KEEPASSXC_DB_PASSWORD", raising=False)
        with patch("sys.stdin") as mock_stdin:
            mock_stdin.isatty.return_value = False
            pwd = provider._get_db_password()
        assert pwd == ""

    def test_keyfile_added_to_command(self, tmp_path):
        """KeePassXCProvider adds --key-file to command when keyfile is set."""
        from openconnect_saml.totp_providers import KeePassXCProvider

        kf = str(tmp_path / "test.keyx")
        provider = KeePassXCProvider(database="/tmp/x.kdbx", entry="Test", keyfile=kf)

        captured_cmd = []

        def fake_run(cmd, **kw):
            captured_cmd.extend(cmd)
            return MagicMock(returncode=0, stdout="654321", stderr="")

        with (
            patch("shutil.which", return_value="/usr/bin/keepassxc-cli"),
            patch("subprocess.run", side_effect=fake_run),
        ):
            provider.get_totp()

        assert "--key-file" in captured_cmd
        assert kf in captured_cmd
