"""Tests for error handling of encrypted backups."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

import pytest


class TestEncryptedBackupExtras:
    def test_decrypt_rejects_wrong_magic(self):
        """Line 72: file with valid layout but wrong magic header."""
        from openconnect_saml import encrypted_backup as eb

        bad = b"WRONG_MAGIC\nv1\nAAAA\nXXXX\n"
        with pytest.raises(ValueError, match="Not an openconnect-saml backup"):
            eb.decrypt(bad, "any")

    def test_export_to_stdout(self, capfd):
        """Lines 110-111: target=None writes raw bytes to fd 1."""
        from openconnect_saml import encrypted_backup as eb

        rc = eb.export_encrypted({"x": 1}, target=None, passphrase="pw")
        assert rc == 0
        out, _ = capfd.readouterr()
        assert out.startswith(eb.MAGIC)

    def test_export_to_dash_writes_stdout(self, capfd):
        from openconnect_saml import encrypted_backup as eb

        rc = eb.export_encrypted({"x": 1}, target=Path("-"), passphrase="pw")
        assert rc == 0
        out, _ = capfd.readouterr()
        assert eb.MAGIC in out

    def test_export_handles_write_error(self, tmp_path, capsys):
        """Lines 118-120: OSError while writing the target returns 1."""
        from openconnect_saml import encrypted_backup as eb

        target = tmp_path / "sub" / "backup.enc"  # parent doesn't exist

        with patch.object(Path, "write_bytes", side_effect=OSError("disk full")):
            rc = eb.export_encrypted({"x": 1}, target=target, passphrase="pw")

        assert rc == 1
        err = capsys.readouterr().err
        assert "disk full" in err

    def test_prompt_passphrase_empty_exits(self):
        """Lines 86-88: empty passphrase aborts with sys.exit(1)."""
        from openconnect_saml import encrypted_backup as eb

        with patch("getpass.getpass", return_value=""), pytest.raises(SystemExit) as excinfo:
            eb._prompt_passphrase()
        assert excinfo.value.code == 1

    def test_prompt_passphrase_mismatch_exits(self):
        """Lines 90-93: confirm step that doesn't match aborts."""
        from openconnect_saml import encrypted_backup as eb

        # First call returns "a", second (confirm) returns "b"
        with (
            patch("getpass.getpass", side_effect=["a", "b"]),
            pytest.raises(SystemExit) as excinfo,
        ):
            eb._prompt_passphrase(confirm=True)
        assert excinfo.value.code == 1

    def test_prompt_passphrase_success(self):
        from openconnect_saml import encrypted_backup as eb

        with patch("getpass.getpass", side_effect=["secret", "secret"]):
            assert eb._prompt_passphrase(confirm=True) == "secret"

    def test_export_uses_prompt_when_no_passphrase(self, tmp_path):
        """Line 106: passphrase=None falls back to the interactive prompt."""
        from openconnect_saml import encrypted_backup as eb

        target = tmp_path / "b.enc"
        with patch.object(eb, "_prompt_passphrase", return_value="pw") as p:
            rc = eb.export_encrypted({"x": 1}, target=target)
        assert rc == 0
        p.assert_called_once_with(confirm=True)
        # Round trip
        assert eb.import_encrypted(target, passphrase="pw") == {"x": 1}

    def test_import_uses_prompt_when_no_passphrase(self, tmp_path):
        """Line 128: passphrase=None on import → interactive prompt without confirm."""
        from openconnect_saml import encrypted_backup as eb

        target = tmp_path / "b.enc"
        eb.export_encrypted({"y": 2}, target=target, passphrase="pw")

        with patch.object(eb, "_prompt_passphrase", return_value="pw") as p:
            payload = eb.import_encrypted(target)
        p.assert_called_once_with(confirm=False)
        assert payload == {"y": 2}
