"""A recorded process number may belong to another program by now."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from types import SimpleNamespace

import pytest

from openconnect_saml import app, sessions

posix = pytest.mark.skipif(os.name == "nt", reason="needs a POSIX system")


@pytest.fixture(autouse=True)
def state(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))


@pytest.fixture
def stranger():
    with subprocess.Popen([sys.executable, "-c", "input()"], stdin=subprocess.PIPE) as proc:
        yield proc
        proc.kill()


def _record(pid, **changes):
    path = sessions.record(sessions.Session(profile="work", server="s", pid=pid))
    data = json.loads(path.read_text())
    path.write_text(json.dumps({**data, **changes}))
    return path


def test_process_with_a_reused_number_is_not_touched(stranger):
    path = _record(stranger.pid, identity="an earlier process")
    assert sessions.kill("work") is False
    assert stranger.poll() is None
    assert sessions.list_active() == []
    assert not path.exists()


def test_own_process_is_ended(stranger):
    _record(stranger.pid)
    assert [s.pid for s in sessions.list_active()] == [stranger.pid]
    assert sessions.kill("work", timeout=0.5) is True
    assert stranger.wait(5) != 0


def test_identity_differs_between_processes_and_ends_with_them(stranger):
    own, other = sessions._identity(os.getpid()), sessions._identity(stranger.pid)
    assert own and other and own == sessions._identity(os.getpid())
    assert sessions._identity(stranger.pid) == other
    stranger.kill()
    stranger.wait()
    assert sessions._identity(stranger.pid) == ""


@posix
def test_record_of_an_older_version(stranger, tmp_path):
    """Without an identity only a process that is an openconnect counts."""
    path = _record(stranger.pid)
    data = json.loads(path.read_text())
    del data["identity"]
    path.write_text(json.dumps(data))
    assert sessions.kill("work") is False
    assert stranger.poll() is None

    program = tmp_path / "openconnect"
    program.write_text("#!/bin/sh\nread line\n")
    program.chmod(0o755)
    with subprocess.Popen([program, "vpn.example.com"], stdin=subprocess.PIPE) as proc:
        path.write_text(json.dumps({**data, "pid": proc.pid}))
        assert sessions.kill("work", timeout=0.5) is True


@posix
def test_process_of_another_user_that_cannot_be_inspected(monkeypatch):
    """As with /proc mounted with hidepid: the VPN of root is still listed."""

    def denied(pid, sig):
        raise PermissionError

    _record(4242, identity="")
    monkeypatch.setattr(sessions, "_identity", lambda pid: "")
    monkeypatch.setattr(os, "kill", denied)
    assert [s.pid for s in sessions.list_active()] == [4242]
    assert sessions.kill("work") is False


@pytest.mark.parametrize(
    ("profile", "recorded", "server", "refused"),
    [
        ("work", "work", "other.example.com", True),
        ("home", "work", "vpn.example.com", False),
        (None, "default", "vpn.example.com/group", True),
        (None, "default", "other.example.com", False),
        (None, "default", None, False),
    ],
)
def test_second_start_does_not_take_over_the_record(
    stranger, monkeypatch, tmp_path, profile, recorded, server, refused
):
    monkeypatch.setenv("OPENCONNECT_SAML_CONFIG", str(tmp_path / "config.toml"))
    url = "https://vpn.example.com/group"
    sessions.record(sessions.Session(profile=recorded, server=url, pid=stranger.pid))

    class LoginStarted(Exception):
        pass

    def login(*_):
        raise LoginStarted

    monkeypatch.setattr(app, "_run", login)
    args = SimpleNamespace(
        log_level="INFO",
        on_error="",
        authenticate=False,
        reset_credentials=False,
        profile_name=profile,
        server=server,
    )
    if refused:
        assert app.run(args) == 1
    else:
        with pytest.raises(LoginStarted):
            app.run(args)
    assert sessions.load(recorded).pid == stranger.pid

    args.reset_credentials = True
    with pytest.raises(LoginStarted):
        app.run(args)
