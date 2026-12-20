"""Tests for exporting and importing profiles."""

from __future__ import annotations

import json
from types import SimpleNamespace
from unittest.mock import patch


def _make_args(**kwargs):
    """Build a SimpleNamespace to simulate argparse Namespace."""
    return SimpleNamespace(**kwargs)


class TestProfileNMConnectionExport:
    """Verify username sanitisation in NM connection file output."""

    def _make_profile(self, server, username="", user_group=""):
        from openconnect_saml.config import ProfileConfig

        if username:
            return ProfileConfig.from_dict(
                {
                    "server": server,
                    "user_group": user_group,
                    "name": "test",
                    "credentials": {"username": username},
                }
            )
        return ProfileConfig.from_dict({"server": server, "user_group": user_group, "name": "test"})

    def test_normal_username(self):
        """Normal username is written verbatim."""
        from openconnect_saml.profiles import _profile_to_nmconnection

        prof = self._make_profile("vpn.example.com", username="alice@corp.com")
        output = _profile_to_nmconnection("test", prof)
        assert "form:main:username=alice@corp.com" in output

    def test_username_with_newline_stripped(self):
        """Newline in username is stripped to prevent NM file injection."""
        from openconnect_saml.profiles import _profile_to_nmconnection

        malicious = "alice\n[connection]\nid=injected"
        prof = self._make_profile("vpn.example.com", username=malicious)
        output = _profile_to_nmconnection("test", prof)
        # The injected section header must not appear
        assert "[connection]\nid=injected" not in output
        assert "\n[connection]" not in output

    def test_user_group_with_newline_stripped(self):
        """Newline in user_group is stripped."""
        from openconnect_saml.profiles import _profile_to_nmconnection

        prof = self._make_profile("vpn.example.com", user_group="GroupA\nfoo=bar")
        output = _profile_to_nmconnection("test", prof)
        assert "\nfoo=bar" not in output

    def test_no_credentials(self):
        """Profile without credentials doesn't include vpn-secrets section."""
        from openconnect_saml.config import ProfileConfig
        from openconnect_saml.profiles import _profile_to_nmconnection

        prof = ProfileConfig.from_dict({"server": "vpn.example.com"})
        output = _profile_to_nmconnection("work", prof)
        assert "[vpn-secrets]" not in output
        assert "[connection]" in output
        assert "gateway=vpn.example.com" in output


class TestProfileExportImport:
    """Tests for profiles export/import using config.load mock pattern."""

    def _make_cfg(self, *profile_defs):
        """Create a Config with given (name, server) profile pairs."""
        from openconnect_saml.config import Config, ProfileConfig

        cfg = Config()
        for name, server in profile_defs:
            cfg.profiles[name] = ProfileConfig.from_dict({"server": server})
        return cfg

    def test_export_nmconnection_stdout(self, capsys):
        """Export a single NM connection to stdout."""
        from openconnect_saml import profiles

        cfg = self._make_cfg(("work", "vpn.example.com"))
        args = _make_args(
            profiles_action="export",
            profile_name="work",
            file="-",
            format="nmconnection",
        )
        with patch("openconnect_saml.profiles.config.load", return_value=cfg):
            rc = profiles.handle_profiles_command(args)
        assert rc == 0
        out = capsys.readouterr()
        assert "[connection]" in out.out
        assert "gateway=vpn.example.com" in out.out

    def test_export_nmconnection_to_file(self, tmp_path):
        """Export NM connection to a file path."""
        from openconnect_saml import profiles

        cfg = self._make_cfg(("work", "vpn.example.com"))
        out_file = tmp_path / "work.nmconnection"
        args = _make_args(
            profiles_action="export",
            profile_name="work",
            file=str(out_file),
            format="nmconnection",
        )
        with patch("openconnect_saml.profiles.config.load", return_value=cfg):
            rc = profiles.handle_profiles_command(args)
        assert rc == 0
        assert out_file.exists()
        content = out_file.read_text()
        assert "[vpn]" in content

    def test_export_nmconnection_multiple_to_dir(self, tmp_path):
        """Export multiple profiles as NM files into a directory."""
        from openconnect_saml import profiles

        cfg = self._make_cfg(("work", "work.example.com"), ("lab", "lab.example.com"))
        out_dir = tmp_path / "nm_exports"
        args = _make_args(
            profiles_action="export",
            profile_name=None,
            file=str(out_dir),
            format="nmconnection",
        )
        with patch("openconnect_saml.profiles.config.load", return_value=cfg):
            rc = profiles.handle_profiles_command(args)
        assert rc == 0
        nm_files = list(out_dir.glob("*.nmconnection"))
        assert len(nm_files) == 2

    def test_export_nmconnection_multiple_to_stdout_fails(self, capsys):
        """Exporting multiple profiles to stdout returns error."""
        from openconnect_saml import profiles

        cfg = self._make_cfg(("a", "a.example.com"), ("b", "b.example.com"))
        args = _make_args(
            profiles_action="export",
            profile_name=None,
            file="-",
            format="nmconnection",
        )
        with patch("openconnect_saml.profiles.config.load", return_value=cfg):
            rc = profiles.handle_profiles_command(args)
        assert rc == 1
        out = capsys.readouterr()
        assert "directory" in out.err.lower() or "multiple" in out.err.lower()

    def test_copy_profile_prevents_overwrite_without_force(self, capsys):
        """profiles copy refuses to overwrite without --force."""
        from openconnect_saml import profiles

        cfg = self._make_cfg(("src", "src.example.com"), ("dst", "dst.example.com"))
        args = _make_args(
            profiles_action="copy",
            source="src",
            dest="dst",
            force=False,
        )
        with patch("openconnect_saml.profiles.config.load", return_value=cfg):
            rc = profiles.handle_profiles_command(args)
        assert rc == 1
        out = capsys.readouterr()
        assert "already exists" in out.err

    def test_copy_profile_force_overwrites(self, tmp_path, monkeypatch):
        """profiles copy --force overwrites an existing profile."""
        from openconnect_saml import profiles

        cfg = self._make_cfg(("src", "src.example.com"), ("dst", "dst.example.com"))
        args = _make_args(
            profiles_action="copy",
            source="src",
            dest="dst",
            force=True,
        )
        with (
            patch("openconnect_saml.profiles.config.load", return_value=cfg),
            patch("openconnect_saml.profiles.config.save"),
        ):
            rc = profiles.handle_profiles_command(args)
        assert rc == 0

    def test_copy_missing_source(self, capsys):
        """profiles copy returns 1 when source profile doesn't exist."""
        from openconnect_saml import profiles

        cfg = self._make_cfg(("work", "work.example.com"))
        args = _make_args(
            profiles_action="copy",
            source="nonexistent",
            dest="newprofile",
            force=False,
        )
        with patch("openconnect_saml.profiles.config.load", return_value=cfg):
            rc = profiles.handle_profiles_command(args)
        assert rc == 1
        out = capsys.readouterr()
        assert "not found" in out.err

    def test_rename_missing_new_name(self, capsys):
        """profiles rename returns 1 when new name is missing."""
        from openconnect_saml import profiles

        cfg = self._make_cfg(("work", "vpn.example.com"))
        args = _make_args(
            profiles_action="rename",
            profile_name="work",
            new_name=None,
        )
        with patch("openconnect_saml.profiles.config.load", return_value=cfg):
            rc = profiles.handle_profiles_command(args)
        assert rc == 1

    def test_rename_conflicts_with_existing(self, capsys):
        """profiles rename refuses when target name already exists."""
        from openconnect_saml import profiles

        cfg = self._make_cfg(("a", "a.example.com"), ("b", "b.example.com"))
        args = _make_args(
            profiles_action="rename",
            profile_name="a",
            new_name="b",
        )
        with patch("openconnect_saml.profiles.config.load", return_value=cfg):
            rc = profiles.handle_profiles_command(args)
        assert rc == 1

    def test_import_encrypted_bad_passphrase(self, tmp_path, capsys):
        """_import_profile with wrong passphrase returns 1 and prints error."""
        from openconnect_saml import encrypted_backup, profiles

        # Create an encrypted backup
        payload = {"version": 1, "profiles": {"work": {"server": "vpn.example.com"}}}
        backup_bytes = encrypted_backup.encrypt(json.dumps(payload).encode(), "correct-passphrase")
        backup_file = tmp_path / "backup.enc"
        backup_file.write_bytes(backup_bytes)

        args = _make_args(
            profiles_action="import",
            file=str(backup_file),
            as_name=None,
            force=False,
        )
        with patch(
            "openconnect_saml.profiles._prompt_for_decrypt_passphrase",
            return_value="wrong-passphrase",
        ):
            rc = profiles.handle_profiles_command(args)
        assert rc == 1
        out = capsys.readouterr()
        assert (
            "decrypt" in out.err.lower()
            or "passphrase" in out.err.lower()
            or "corrupted" in out.err.lower()
            or "cannot" in out.err.lower()
        )
