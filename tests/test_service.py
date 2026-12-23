"""Tests for systemd service management."""

from __future__ import annotations

import argparse
from unittest.mock import MagicMock, patch

import pytest

from openconnect_saml.service import (
    UNIT_PREFIX,
    ServiceNotAvailableError,
    _ensure_systemd_available,
    _find_executable,
    _unit_name,
    generate_unit,
    handle_service_command,
)


class TestUnitName:
    def test_simple_server(self):
        name = _unit_name("vpn.example.com")
        assert name == f"{UNIT_PREFIX}@vpn.example.com.service"

    def test_server_with_https(self):
        name = _unit_name("https://vpn.example.com")
        assert name == f"{UNIT_PREFIX}@vpn.example.com.service"

    def test_server_with_path(self):
        name = _unit_name("vpn.example.com/usergroup")
        assert name == f"{UNIT_PREFIX}@vpn.example.com-usergroup.service"

    def test_server_with_port(self):
        name = _unit_name("vpn.example.com:8443")
        assert name == f"{UNIT_PREFIX}@vpn.example.com-8443.service"


class TestGenerateUnit:
    def test_basic_unit(self):
        unit = generate_unit("vpn.example.com")
        assert "[Unit]" in unit
        assert "[Service]" in unit
        assert "[Install]" in unit
        assert "vpn.example.com" in unit
        assert "--headless" in unit
        assert "--reconnect" in unit
        assert "Restart=on-failure" in unit
        assert "RestartSec=30" in unit

    def test_unit_with_user(self):
        unit = generate_unit("vpn.example.com", user="user@domain.com")
        assert "--user" in unit
        assert "user@domain.com" in unit

    def test_unit_with_chrome_browser(self):
        unit = generate_unit("vpn.example.com", browser="chrome")
        assert "--browser chrome" in unit
        assert "--headless" not in unit

    def test_unit_with_max_retries(self):
        unit = generate_unit("vpn.example.com", max_retries=5)
        assert "--max-retries 5" in unit

    def test_unit_with_unlimited_retries(self):
        unit = generate_unit("vpn.example.com", max_retries=None)
        assert "--max-retries" not in unit

    def test_unit_has_network_dependency(self):
        unit = generate_unit("vpn.example.com")
        assert "After=network-online.target" in unit
        assert "Wants=network-online.target" in unit

    def test_unit_has_no_watchdog(self):
        """systemd ends a unit that does not report to its watchdog, and this program does not."""
        unit = generate_unit("vpn.example.com")
        assert "Watchdog" not in unit

    def test_unit_multi_user_target(self):
        unit = generate_unit("vpn.example.com")
        assert "WantedBy=multi-user.target" in unit


def test_unit_does_not_restart_after_a_failed_login():
    from openconnect_saml.service import generate_unit

    lines = generate_unit("vpn.example.com").splitlines()
    assert "Restart=on-failure" in lines
    assert "RestartPreventExitStatus=27" in lines


class TestFindExecutable:
    @patch("shutil.which", return_value="/usr/local/bin/openconnect-saml")
    def test_finds_in_path(self, mock_which):
        result = _find_executable()
        assert result == "/usr/local/bin/openconnect-saml"

    @patch("shutil.which", return_value=None)
    def test_fallback_to_python(self, mock_which):
        result = _find_executable()
        assert "openconnect_saml.cli" in result


class TestInstall:
    @patch("openconnect_saml.service._ensure_systemd_available")
    @patch("subprocess.run")
    @patch("pathlib.Path.write_text")
    @patch("pathlib.Path.chmod")
    def test_install_creates_unit(self, mock_chmod, mock_write, mock_run, mock_ensure):
        from openconnect_saml.service import install

        mock_run.return_value = MagicMock(returncode=0)

        result = install("vpn.example.com", user="user@domain.com")
        assert result == 0
        mock_write.assert_called_once()
        written_content = mock_write.call_args[0][0]
        assert "vpn.example.com" in written_content
        assert "--user" in written_content

    @patch("openconnect_saml.service._ensure_systemd_available")
    @patch("subprocess.run")
    @patch("pathlib.Path.write_text", side_effect=PermissionError("denied"))
    def test_install_permission_error(self, mock_write, mock_run, mock_ensure):
        from openconnect_saml.service import install

        result = install("vpn.example.com")
        assert result == 1


class TestSystemctlFails:
    """No Python error when systemctl fails; its own message is enough."""

    @pytest.mark.parametrize("failing", ["daemon-reload", "enable"])
    def test_install(self, failing, tmp_path, capsys):
        from openconnect_saml import service

        def run(command, **kwargs):
            return MagicMock(returncode=1 if failing in command else 0)

        with (
            patch("openconnect_saml.service._ensure_systemd_available"),
            patch("openconnect_saml.service._unit_dir", return_value=tmp_path),
            patch("subprocess.run", side_effect=run),
        ):
            assert service.install("vpn.example.com", user_mode=True) == 1
        assert (tmp_path / service._unit_name("vpn.example.com")).exists()
        assert "installed" not in capsys.readouterr().out

    def test_uninstall(self, tmp_path):
        from openconnect_saml import service

        unit = tmp_path / service._unit_name("vpn.example.com")
        unit.write_text("")

        def run(command, **kwargs):
            return MagicMock(returncode=1 if "daemon-reload" in command else 0)

        with (
            patch("openconnect_saml.service._ensure_systemd_available"),
            patch("openconnect_saml.service._unit_dir", return_value=tmp_path),
            patch("subprocess.run", side_effect=run),
        ):
            assert service.uninstall("vpn.example.com", user_mode=True) == 1
        assert not unit.exists()


class TestUninstall:
    @patch("openconnect_saml.service._ensure_systemd_available")
    @patch("subprocess.run")
    @patch("pathlib.Path.exists", return_value=True)
    @patch("pathlib.Path.unlink")
    def test_uninstall_removes_unit(self, mock_unlink, mock_exists, mock_run, mock_ensure):
        from openconnect_saml.service import uninstall

        mock_run.return_value = MagicMock(returncode=0)

        result = uninstall("vpn.example.com")
        assert result == 0
        mock_unlink.assert_called_once()

    @patch("pathlib.Path.exists", return_value=False)
    def test_uninstall_nonexistent(self, mock_exists):
        # Returns 1 before reaching _ensure_systemd_available() - no patch needed.
        from openconnect_saml.service import uninstall

        result = uninstall("vpn.example.com")
        assert result == 1


class TestHandleServiceCommand:
    def _make_args(self, **kwargs):
        defaults = {
            "service_action": "status",
            "server": None,
            "user": None,
            "browser": "headless",
            "max_retries": None,
            "follow": False,
        }
        defaults.update(kwargs)
        return argparse.Namespace(**defaults)

    @patch("openconnect_saml.service.status", return_value=0)
    def test_status_command(self, mock_status):
        args = self._make_args(service_action="status")
        result = handle_service_command(args)
        assert result == 0

    @patch("openconnect_saml.service.install", return_value=0)
    def test_install_command(self, mock_install):
        args = self._make_args(service_action="install", server="vpn.example.com")
        result = handle_service_command(args)
        assert result == 0
        mock_install.assert_called_once()

    def test_install_without_server(self):
        args = self._make_args(service_action="install", server=None)
        result = handle_service_command(args)
        assert result == 1

    @patch("openconnect_saml.service.logs", return_value=0)
    def test_logs_command(self, mock_logs):
        args = self._make_args(service_action="logs", follow=True)
        result = handle_service_command(args)
        assert result == 0
        mock_logs.assert_called_once_with(server=None, follow=True, user_mode=False)


class TestEnsureSystemdAvailable:
    """_ensure_systemd_available() must raise ServiceNotAvailableError when
    systemctl is absent - this covers the missing-binary case on Windows and
    on minimal containers."""

    @patch("openconnect_saml.service.shutil.which", return_value=None)
    def test_raises_when_systemctl_missing(self, mock_which):
        with pytest.raises(ServiceNotAvailableError, match="systemctl not found"):
            _ensure_systemd_available()
        mock_which.assert_called_once_with("systemctl")

    @patch("openconnect_saml.service.shutil.which", return_value="/usr/bin/systemctl")
    def test_passes_when_systemctl_present(self, mock_which):
        # Must not raise.
        _ensure_systemd_available()


class TestSystemdMissingBinaryDegradation:
    """Public functions must degrade gracefully (ServiceNotAvailableError, not
    FileNotFoundError) when systemctl is absent."""

    def _make_args(self, **kwargs):
        defaults = {
            "service_action": "status",
            "server": "vpn.example.com",
            "user": None,
            "browser": "headless",
            "max_retries": None,
            "follow": False,
            "user_mode": False,
        }
        defaults.update(kwargs)
        return argparse.Namespace(**defaults)

    @patch("openconnect_saml.service.shutil.which", return_value=None)
    def test_install_raises_service_not_available(self, mock_which):
        from openconnect_saml.service import install

        with pytest.raises(ServiceNotAvailableError):
            install("vpn.example.com")

    @patch("openconnect_saml.service.shutil.which", return_value=None)
    def test_start_raises_service_not_available(self, mock_which):
        from openconnect_saml.service import start

        with pytest.raises(ServiceNotAvailableError):
            start("vpn.example.com")

    @patch("openconnect_saml.service.shutil.which", return_value=None)
    def test_stop_raises_service_not_available(self, mock_which):
        from openconnect_saml.service import stop

        with pytest.raises(ServiceNotAvailableError):
            stop("vpn.example.com")

    @patch("openconnect_saml.service.shutil.which", return_value=None)
    def test_status_raises_service_not_available(self, mock_which):
        from openconnect_saml.service import status

        with pytest.raises(ServiceNotAvailableError):
            status("vpn.example.com")

    @patch("openconnect_saml.service.shutil.which", return_value=None)
    def test_logs_raises_service_not_available(self, mock_which):
        from openconnect_saml.service import logs

        with pytest.raises(ServiceNotAvailableError):
            logs("vpn.example.com")

    @patch("openconnect_saml.service.shutil.which", return_value=None)
    def test_handle_service_command_returns_2_when_no_systemd(self, mock_which, capsys):
        """handle_service_command must return 2 (not crash) when systemd is absent."""
        args = self._make_args(service_action="status", server="vpn.example.com")
        rc = handle_service_command(args)
        assert rc == 2
        out = capsys.readouterr().out
        assert "systemctl" in out.lower() or "systemd" in out.lower()


class TestLocalMode:
    """``service install --socks/--forward``: a unit for the VPN without root."""

    def _installed_unit(self, *options):
        from openconnect_saml.cli import create_service_argparser

        args = create_service_argparser().parse_args(
            ["install", "--user", "-s", "vpn.example.com", *options]
        )
        with (
            patch("openconnect_saml.service._ensure_systemd_available"),
            patch("subprocess.run", return_value=MagicMock(returncode=0)),
            patch("pathlib.Path.mkdir"),
            patch("pathlib.Path.chmod"),
            patch("pathlib.Path.write_text") as write,
        ):
            code = handle_service_command(args)
        return code, write

    def test_the_program_understands_the_command_of_the_unit(self):
        import shlex

        from openconnect_saml.cli import create_legacy_argparser

        code, write = self._installed_unit(
            "--socks",
            "1080",
            "--forward",
            "5432:db.example.com:5432",
            "--forward",
            "8443:10.0.0.5:443",
        )
        assert code == 0
        (line,) = [x for x in write.call_args[0][0].splitlines() if x.startswith("ExecStart=")]
        command = shlex.split(line.removeprefix("ExecStart="))
        start = command.index("--server")
        args, unknown = create_legacy_argparser().parse_known_args(command[start:])
        assert unknown == []
        assert args.socks == "1080"
        assert args.forwards == ["5432:db.example.com:5432", "8443:10.0.0.5:443"]
        assert args.reconnect

    def test_without_the_options_the_unit_is_as_before(self):
        unit = generate_unit("vpn.example.com")
        assert "--socks" not in unit and "--forward" not in unit

    @pytest.mark.parametrize(
        "options",
        [
            ["--socks", "auto"],
            ["--socks", "0"],
            ["--socks", "1080; rm -rf /"],
            ["--forward", "auto:db.example.com:5432"],
            ["--forward", "5432:db.example.com"],
            ["--forward", "5432:$(id):5432"],
        ],
    )
    def test_invalid_port_installs_nothing(self, options, capsys):
        code, write = self._installed_unit(*options)
        assert code == 2
        write.assert_not_called()
        assert options[0] in capsys.readouterr().out
