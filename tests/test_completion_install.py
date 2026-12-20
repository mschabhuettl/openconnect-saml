"""Tests for completion scripts and their installation."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock, patch


class TestCompletionExtras:
    def test_get_group_names_with_groups(self):
        from openconnect_saml import completion

        cfg = MagicMock()
        cfg.profile_groups = {"prod": ["work"], "lab": ["dev"]}
        with patch.object(completion.config, "load", return_value=cfg):
            names = completion._get_group_names()
        assert sorted(names) == ["lab", "prod"]

    def test_get_group_names_handles_load_error(self):
        from openconnect_saml import completion

        with patch.object(completion.config, "load", side_effect=RuntimeError("nope")):
            assert completion._get_group_names() == []

    def test_get_session_names(self):
        from openconnect_saml import completion

        fake = [MagicMock(profile="work"), MagicMock(profile="lab")]
        with patch("openconnect_saml.sessions.list_active", return_value=fake):
            assert completion._get_session_names() == ["work", "lab"]

    def test_get_session_names_swallows_errors(self):
        from openconnect_saml import completion

        with patch("openconnect_saml.sessions.list_active", side_effect=OSError("no state")):
            assert completion._get_session_names() == []

    def test_handle_completion_groups_branch(self, capsys):
        from openconnect_saml import completion

        args = MagicMock()
        args.shell_type = "_groups"
        with patch.object(completion, "_get_group_names", return_value=["prod", "lab"]):
            assert completion.handle_completion_command(args) == 0
        out = capsys.readouterr().out.split()
        assert out == ["prod", "lab"]

    def test_handle_completion_sessions_branch(self, capsys):
        from openconnect_saml import completion

        args = MagicMock()
        args.shell_type = "_sessions"
        with patch.object(completion, "_get_session_names", return_value=["work"]):
            assert completion.handle_completion_command(args) == 0
        assert capsys.readouterr().out.strip() == "work"

    def test_install_writes_completion_files(self, tmp_path, monkeypatch, capsys):
        """Exercise _install_completions end-to-end against a fake $HOME."""
        from openconnect_saml import completion

        monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path))
        args = MagicMock()
        args.shell_type = "install"

        rc = completion.handle_completion_command(args)
        assert rc == 0

        assert (
            tmp_path / ".local" / "share" / "bash-completion" / "completions" / "openconnect-saml"
        ).exists()
        assert (tmp_path / ".zsh" / "completions" / "_openconnect-saml").exists()
        assert (tmp_path / ".config" / "fish" / "completions" / "openconnect-saml.fish").exists()

        out = capsys.readouterr().out
        assert "Installed shell completions" in out
