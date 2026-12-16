"""``--detach`` when sudo needs a password (#62).

Started in a new session, sudo has no terminal to ask on, and with its
output discarded the connection failed without a word.
"""

import subprocess
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from openconnect_saml import app, sessions
from openconnect_saml.app import run_openconnect

posix_only = pytest.mark.skipif(sys.platform == "win32", reason="sudo/doas are POSIX only")


def _auth_and_host():
    auth_info = MagicMock()
    auth_info.session_token = "test-cookie"
    auth_info.server_cert_hash = "sha256:abc"
    host = MagicMock()
    host.vpn_url = "https://vpn.example.com"
    return auth_info, host


class FakeOpenconnect:
    """Stands in for ``sudo openconnect --background --pid-file F``."""

    def __init__(self, returncode, daemon_pid=4242):
        self.returncode = returncode
        self.daemon_pid = daemon_pid
        self.calls = []

    def __call__(self, command_line, **kwargs):
        self.calls.append((command_line, kwargs))
        proc = MagicMock()
        proc.pid = 111  # the short-lived foreground process, not the daemon

        def wait():
            if self.returncode == 0:
                pid_file = command_line[command_line.index("--pid-file") + 1]
                Path(pid_file).write_text(f"{self.daemon_pid}\n")
            return self.returncode

        proc.wait.side_effect = wait
        return proc


@posix_only
class TestDetachWithPasswordPrompt:
    def _run(self, fake, elevates, **kwargs):
        auth_info, host = _auth_and_host()
        with (
            patch.object(app.shutil, "which", return_value="/usr/bin/sudo"),
            patch.object(app, "_elevates_without_terminal", return_value=elevates) as probe,
            patch.object(app.subprocess, "Popen", side_effect=fake),
        ):
            rc = run_openconnect(auth_info, host, None, "4.7.00136", [], detach=True, **kwargs)
        return rc, probe

    def test_password_needed_starts_attached_and_lets_openconnect_background_itself(self):
        fake = FakeOpenconnect(returncode=0)
        pids = []
        rc, _ = self._run(fake, elevates=False, on_pid=pids.append)
        assert rc == 0
        command_line, kwargs = fake.calls[0]
        assert command_line[1] == "openconnect"
        assert "--background" in command_line and "--syslog" in command_line
        # sudo must keep the terminal to be able to ask for the password,
        # and its messages must not be thrown away.
        assert "start_new_session" not in kwargs
        assert "stdout" not in kwargs and "stderr" not in kwargs
        assert kwargs["stdin"] == subprocess.PIPE
        assert pids == [4242]

    def test_failed_start_is_reported_and_nothing_is_recorded(self):
        fake = FakeOpenconnect(returncode=1)
        pids = []
        with patch.object(app, "handle_connect") as on_connect:
            rc, _ = self._run(fake, elevates=False, on_pid=pids.append, on_connect="true")
        assert rc == 1
        assert pids == []
        on_connect.assert_not_called()

    def test_no_password_needed_keeps_the_new_session_start(self):
        fake = FakeOpenconnect(returncode=0)
        rc, _ = self._run(fake, elevates=True)
        assert rc == 0
        command_line, kwargs = fake.calls[0]
        assert "--background" not in command_line
        assert kwargs["start_new_session"] is True

    def test_no_sudo_is_not_probed(self):
        fake = FakeOpenconnect(returncode=0)
        rc, probe = self._run(fake, elevates=False, no_sudo=True)
        assert rc == 0
        probe.assert_not_called()
        assert "--background" not in fake.calls[0][0]

    def test_probe_asks_without_a_terminal_and_never_prompts(self):
        with patch.object(app.subprocess, "run", return_value=MagicMock(returncode=1)) as run:
            assert app._elevates_without_terminal("sudo") is False
        argv, kwargs = run.call_args
        assert argv[0] == ["sudo", "-n", "openconnect", "--version"]
        assert kwargs["start_new_session"] is True
        assert kwargs["stdin"] == subprocess.DEVNULL


class TestDisconnectWithoutPermission:
    @pytest.fixture(autouse=True)
    def _state(self, tmp_path, monkeypatch):
        monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
        # A process that runs, on every system.
        monkeypatch.setattr(sessions, "_identity", lambda pid: "start")

    def test_record_is_kept_when_the_process_cannot_be_signalled(self, monkeypatch):
        sessions.record(sessions.Session(profile="work", server="vpn.example.com", pid=4242))

        def deny(pid, sig):
            raise PermissionError("root's process")

        monkeypatch.setattr(sessions.os, "kill", deny)
        assert sessions.kill("work") is False
        assert sessions.session_file("work").exists()

    def test_disconnect_says_it_is_still_connected(self, monkeypatch, capsys):
        from openconnect_saml import cli

        sessions.record(sessions.Session(profile="work", server="vpn.example.com", pid=4242))

        def deny(pid, sig):
            raise PermissionError("root's process")

        monkeypatch.setattr(sessions.os, "kill", deny)
        rc = cli._handle_disconnect_command(MagicMock(profile_name="work", all=False))
        assert rc == 1
        out = capsys.readouterr().out
        assert "still connected" in out
        assert "No active session" not in out
