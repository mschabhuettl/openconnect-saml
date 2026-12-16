"""Local mode: option parsing, ports and the command line for openconnect.

The VPN itself is tested in local_gateway/.
"""

from __future__ import annotations

import contextlib
import os
import socket
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
import toml

from openconnect_saml import app, cli, config, local_mode
from openconnect_saml.local_mode import (
    LocalMode,
    LocalModeError,
    check_openconnect_args,
    open_port,
    parse_forward,
    parse_port,
    script_line,
)

posix = pytest.mark.skipif(os.name == "nt", reason="local mode does not exist on Windows")

HOSTILE = [
    "",
    " ",
    "-g",
    "--help",
    "a b",
    "a;touch x",
    "$(touch x)",
    "`touch x`",
    "a'b",
    'a"b',
    "a\nb",
    "a\n",
    "a|b",
    "a&b",
    "a\\b",
    "a/b",
    "a..b",
    ".a",
    "a.",
    "1.2.3",
    "1.2.3.256",
    "bücher.example",
    "a" * 64,
    "a." * 127 + "a",
]


@pytest.mark.parametrize("host", HOSTILE)
def test_hostile_hosts_are_refused(host):
    with pytest.raises(LocalModeError) as exc:
        parse_forward(f"8000:{host}:80")
    assert exc.value.code == 2


@pytest.mark.parametrize("port", ["", "0", "-1", "65536", "80 ", "٣", "0x50", "80\n", "any", "1e3"])
def test_bad_ports_are_refused(port):
    with pytest.raises(LocalModeError):
        parse_port(port, "--socks")
    with pytest.raises(LocalModeError):
        parse_forward(f"{port}:host:80")
    with pytest.raises(LocalModeError):
        parse_forward(f"80:host:{port}")


def test_forward():
    assert parse_forward("8443:intra-net.example.com:443") == (8443, "intra-net.example.com", 443)
    assert parse_forward("auto:10.0.0.1:22") == (0, "10.0.0.1", 22)
    with pytest.raises(LocalModeError, match="cannot be auto"):
        parse_forward("1:host:auto")
    with pytest.raises(LocalModeError, match="PORT:HOST:PORT"):
        parse_forward("host:80")


@pytest.mark.parametrize("value", ["80:[fd00::1]:80", "80:fd00::1:80", "80:::1:80"])
def test_ipv6_targets_are_refused_by_name(value):
    with pytest.raises(LocalModeError, match="IPv6"):
        parse_forward(value)


@pytest.mark.parametrize(
    "args",
    [
        ["--script", "x"],
        ["--script=x"],
        ["--scri", "x"],
        ["-s", "x"],
        ["-sx"],
        ["-vs", "x"],
        ["-lb"],
        ["-db"],
        ["-S"],
        ["--script-tun"],
        ["-b"],
        ["--background"],
        ["-i", "tun5"],
        ["--interface=tun5"],
    ],
)
def test_conflicting_openconnect_options(args):
    with pytest.raises(LocalModeError, match="cannot be combined"):
        check_openconnect_args(["--no-dtls", *args])


def test_other_openconnect_options_pass():
    check_openconnect_args(
        ["--no-dtls", "-v", "--os=win", "--servercert", "x", "--no-proxy", "-ubob"]
    )


@posix
def test_shell_only_sees_the_helper_and_a_quoted_path(tmp_path):
    folder = tmp_path / "a b;$(touch hit)`touch hit`'\"\n-x"
    folder.mkdir()
    line = script_line(str(folder / "helper"))
    assert line.startswith("exec ") and "--forward" not in line
    show = line.replace("exec ", "printf '%s\\0' ", 1)
    words = subprocess.run(["sh", "-c", show], capture_output=True, text=True, cwd=tmp_path).stdout
    helper = os.path.join(os.path.dirname(local_mode.__file__), "local_helper.py")
    assert words.split("\0")[:-1] == [sys.executable, "-I", helper, str(folder / "helper")]
    assert not (tmp_path / "hit").exists()


@posix
def test_helper_does_not_import_from_the_current_folder(tmp_path):
    (tmp_path / "json.py").write_text("open('hit', 'w')")
    result = subprocess.run(
        ["sh", "-c", script_line("/nonexistent")],
        capture_output=True,
        text=True,
        cwd=tmp_path,
        env={"PYTHONPATH": str(tmp_path)},
    )
    assert "started by openconnect" in result.stderr
    assert not (tmp_path / "hit").exists()


@pytest.fixture
def ocproxy(monkeypatch):
    monkeypatch.setattr(local_mode.shutil, "which", lambda name: f"/usr/bin/{name}")


@posix
def test_ports_are_held_and_released(ocproxy):
    mode = LocalMode("auto", ["auto:host:80"])
    described = mode.describe()
    ports = [described["socks"], described["forwards"][0]["port"]]
    assert described["forwards"][0]["target"] == "host:80"
    assert len(set(ports)) == 2
    for port in ports:
        with pytest.raises(LocalModeError) as exc:
            open_port(port)
        assert exc.value.code == 26
    mode.close()
    for port in ports:
        for sock in open_port(port)[1]:
            sock.close()


@posix
def test_same_port_twice_is_refused_and_nothing_stays_open(ocproxy):
    with socket.create_server(("127.0.0.1", 0)) as sock:
        port = sock.getsockname()[1]
    with pytest.raises(LocalModeError, match="in use"):
        LocalMode(port, [f"{port}:host:80"])
    for sock in open_port(port)[1]:
        sock.close()


@posix
def test_missing_ocproxy(monkeypatch):
    monkeypatch.setattr(local_mode.shutil, "which", lambda name: None)
    with pytest.raises(LocalModeError, match="ocproxy") as exc:
        LocalMode("auto", [])
    assert exc.value.code == 20


def _args(*argv):
    return cli.create_argparser().parse_args(["connect", "work", *argv])


def _config(**profile):
    return config.Config.from_dict({"profiles": {"work": {"server": "vpn.example.com", **profile}}})


@pytest.mark.parametrize(
    ("argv", "profile"),
    [
        (["--route", "10.0.0.0/8"], {}),
        (["--no-route", "10.0.0.0/8"], {}),
        (["--kill-switch"], {}),
        ([], {"routes": ["10.0.0.0/8"]}),
        ([], {"kill_switch": {"enabled": True}}),
    ],
)
def test_refused_combinations(argv, profile):
    with pytest.raises(LocalModeError, match="cannot be combined"):
        app._open_local_mode(_args("--socks", "auto", *argv), _config(**profile))


def test_without_the_options_nothing_changes():
    assert app._open_local_mode(_args("--route", "10.0.0.0/8"), _config()) is None
    with pytest.raises(LocalModeError, match="--json needs"):
        app._open_local_mode(_args("--json"), _config())


@posix
def test_profile_values_are_used_and_checked(ocproxy):
    mode = app._open_local_mode(_args(), _config(socks="auto", forwards=["auto:host:80"]))
    assert mode.socks and len(mode.describe()["forwards"]) == 1
    mode.close()
    with pytest.raises(LocalModeError):
        app._open_local_mode(_args(), _config(forwards=["1:$(x):80"]))


def test_profile_without_the_settings_is_saved_as_before():
    assert "socks" not in toml.dumps(_config().as_dict())
    assert "forwards" not in toml.dumps(_config().as_dict())
    profile = _config(socks=1080, forwards=["1:h:2"]).as_dict()["profiles"]["work"]
    assert (profile["socks"], profile["forwards"]) == ("1080", ["1:h:2"])


def test_login_does_not_start_if_a_port_is_taken(monkeypatch, tmp_path):
    monkeypatch.setenv("OPENCONNECT_SAML_CONFIG", str(tmp_path / "config.toml"))

    def refuse(*_):
        raise LocalModeError("Cannot open port 1080: is in use", 26)

    monkeypatch.setattr(app, "_open_local_mode", refuse)
    monkeypatch.setattr(app, "_run", lambda *_: pytest.fail("login was started"))
    args = SimpleNamespace(log_level="INFO", on_error="", authenticate=False)
    assert app.run(args) == 26


def test_status_shows_the_ports(capsys):
    from openconnect_saml import tui

    local = {"mode": "local", "socks": 1080, "forwards": [{"port": 81, "target": "host:80"}]}
    status = tui._collect_status_for_pid(os.getpid(), "https://vpn.example.com", local=local)
    assert status["interface"] == "N/A" and status["socks"] == 1080
    tui._print_status_plain(status)
    out = capsys.readouterr().out
    assert "127.0.0.1:1080" in out and "127.0.0.1:81 -> host:80" in out


# openconnect starts the helper and has ended before it runs.
ENDED_OPENCONNECT = """
import os, socket, subprocess, sys
ours, vpn = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
late = "import os, sys, time; time.sleep(0.5); os.execv(sys.executable, sys.argv[1:])"
env = {**os.environ, "VPNFD": str(vpn.fileno())}
helper = [sys.executable, "-I", *sys.argv[1:]]
subprocess.Popen([sys.executable, "-c", late, *helper], pass_fds=[vpn.fileno()], env=env)
"""
# The new parent of the helper, such as "systemd --user".
STRANGER = """
import ctypes, os, signal, subprocess, sys
ctypes.CDLL(None).prctl(36, 1)  # PR_SET_CHILD_SUBREAPER
signal.signal(signal.SIGTERM, lambda *_: sys.exit("got a signal"))
subprocess.run([sys.executable, "-c", *sys.argv[1:]])
os.wait()
"""


@pytest.mark.skipif(sys.platform != "linux", reason="uses a Linux subreaper")
def test_helper_does_not_signal_a_stranger(tmp_path):
    helper = Path(local_mode.__file__).with_name("local_helper.py")
    command = [sys.executable, "-c", STRANGER, ENDED_OPENCONNECT, str(helper)]
    result = subprocess.run([*command, str(tmp_path / "gone")], capture_output=True, text=True)
    assert (result.returncode, result.stderr) == (0, "")


@posix
def test_json_states_are_alone_on_stdout(ocproxy, capfd):
    local = LocalMode("auto", [], as_json=True)
    subprocess.run(["echo", "from a hook"], check=True)
    local.report("disconnected", exit_code=0)
    local.close()
    subprocess.run(["echo", "after"], check=True)
    out, err = capfd.readouterr()
    assert out == '{"state": "disconnected", "exit_code": 0}\nafter\n'
    assert "from a hook" in err


@posix
def test_waiting_connections_are_closed_if_the_vpn_does_not_start(ocproxy):
    local = LocalMode("auto", [])
    local._start_relay()
    clients = [socket.create_connection(("127.0.0.1", local.socks), timeout=5) for _ in range(5)]
    deadline = time.monotonic() + 5
    while len(local._writers) < 5 and time.monotonic() < deadline:
        time.sleep(0.01)
    assert len(local._writers) == 5
    local._vpn_down()
    for client in clients:
        with client, contextlib.suppress(ConnectionResetError):
            assert client.recv(1) == b""
    while local._writers and time.monotonic() < deadline:
        time.sleep(0.01)
    assert not local._writers
    local.close()
