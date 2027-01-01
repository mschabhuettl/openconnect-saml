"""Edges of the command line: options after ``--`` and Ctrl-C before the tunnel."""

from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
from structlog.testing import capture_logs

from openconnect_saml import app, cli


def parsed(monkeypatch, *argv):
    """The arguments as ``main()`` hands them to the connect step."""
    seen = []
    monkeypatch.setattr("sys.argv", ["openconnect-saml", *argv])
    with patch.object(app, "run", lambda args: seen.append(args) or 0):
        assert cli.main() == 0
    return seen[0]


@pytest.mark.parametrize("wait", [["--wait", "30"], ["--wait=30"]])
@pytest.mark.parametrize("start", [["connect", "work"], []])
def test_wait_after_the_separator_is_the_wait_itself(monkeypatch, tmp_path, capsys, start, wait):
    file = tmp_path / "config.toml"
    file.write_text('[profiles.work]\nserver = "vpn.example.com"\n')
    monkeypatch.setenv("OPENCONNECT_SAML_CONFIG", str(file))
    server = [] if start else ["--server", "vpn.example.com"]
    args = parsed(monkeypatch, *start, *server, "--detach", "--", *wait, "--no-dtls")
    assert args.wait_seconds == 30
    assert args.openconnect_args == ["--no-dtls"]
    assert "--wait" in capsys.readouterr().err


def test_wait_before_the_separator_is_unchanged(monkeypatch):
    args = parsed(monkeypatch, "--server", "vpn.example.com", "--detach", "--wait", "30")
    assert args.wait_seconds == 30
    assert args.openconnect_args == []


@pytest.mark.parametrize(
    "wait", [["--wait", "soon"], ["--wait=30s"], ["--wait="], ["--wait", "\u00b2"], ["--wait"]]
)
def test_wait_without_a_number_after_the_separator_is_an_error(monkeypatch, capsys, wait):
    monkeypatch.setattr(
        "sys.argv", ["openconnect-saml", "--server", "vpn.example.com", "--", *wait]
    )
    with patch.object(app, "run") as run, pytest.raises(SystemExit) as end:
        cli.main()
    assert end.value.code == 2
    assert not run.called
    assert "--wait needs a number" in capsys.readouterr().err


@pytest.mark.parametrize("reconnect", [[], ["--reconnect"]])
def test_ctrl_c_while_the_kill_switch_is_removed_still_ends_the_run(
    monkeypatch, tmp_path, reconnect
):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
    args = cli.create_legacy_argparser().parse_args(
        ["--server", "vpn.example.com", "--kill-switch", "--no-history", *reconnect]
    )
    args.openconnect_args = []
    args.profile_name = None
    login = (SimpleNamespace(session_token="t", server_cert_hash="h"), SimpleNamespace(vpn_url="x"))
    switch = MagicMock()
    switch.disable.side_effect = KeyboardInterrupt
    with (
        patch.object(app, "_login", return_value=login),
        patch.object(app.config, "save"),
        patch.object(app, "_setup_killswitch", return_value=switch),
        patch.object(app, "run_openconnect", return_value=0),
        patch.object(app, "handle_disconnect") as hook,
        capture_logs() as logs,
    ):
        assert app._login_and_connect(args, app.config.Config(), None, lambda rc: rc) == 0
    assert switch.disable.called
    assert hook.called
    assert any("killswitch disable" in line["event"] for line in logs)


def test_ctrl_c_while_the_kill_switch_is_set_up_ends_without_a_traceback():
    args = cli.create_legacy_argparser().parse_args(
        ["--server", "vpn.example.com", "--kill-switch"]
    )
    args.openconnect_args = []
    args.profile_name = None
    cfg = app.config.Config()
    login = (SimpleNamespace(session_token="t", server_cert_hash="h"), SimpleNamespace(vpn_url="x"))
    bailed = []

    def bail(rc):
        bailed.append(rc)
        return rc

    def interrupted(*_):
        raise KeyboardInterrupt

    with (
        patch.object(app, "_login", return_value=login),
        patch.object(app.config, "save"),
        patch.object(app, "_setup_killswitch", interrupted),
        patch.object(app, "run_openconnect") as tunnel,
        capture_logs() as logs,
    ):
        assert app._login_and_connect(args, cfg, None, bail) == 130
    assert bailed == [130]
    assert not tunnel.called
    assert "killswitch disable" in logs[-1]["event"]


@pytest.mark.parametrize(
    "proxy",
    [
        "http://me:S3CR/3T@proxy.example.com:3128",
        "http://me:S3CR\\3T@proxy.example.com:3128",
        "http://CORP\\me:S3CR3T@proxy.example.com:3128",
        "http://me%3AS3CR3T%40proxy.example.com:3128",
        "http://me%3aS3CR3T%40proxy.example.com",
        "me%3AS3CR3T%40proxy.example.com:3128",
        "http://me:12/S3CR%40proxy.example.com",
        "http://me:a@S3CR/3T%40proxy.example.com:3128",
        "http://S3/CR:3T%40proxy.example.com:3128",
        "http://me:S3CR#3T@proxy.example.com:3128",
        "http://me:S3CR?3T@proxy.example.com:3128",
        "http://me:S3CR3T@proxy.example.com:port",
        "socks://me:S3CR3T@proxy.example.com:1080",
        "socks6://me:S3CR3T@proxy.example.com:1080",
        "http://me:12/S3CR@proxy.example.com:3128",
        "http://me:12#S3CR@proxy.example.com:3128",
        "http://me:a@S3CR/3T@proxy.example.com:3128",
        "http://me:/S3CR@proxy.example.com:3128",
        "socks5://me:S3CR\uff0f3T@proxy.example.com:1080",
        "http://me:S3CR\u20ac@proxy.example.com:3128",
        "http://me:S3CR[3T@proxy.example.com:3128",
        "http://me:S3CR3T@",
        "http://me:S3CR3T@proxy.example.com:99999",
    ],
)
def test_proxy_that_cannot_be_read_ends_before_anything_is_sent(monkeypatch, capsys, proxy):
    monkeypatch.setattr(
        "sys.argv", ["openconnect-saml", "--server", "vpn.example.com", "--proxy", proxy]
    )
    with patch.object(app, "run", MagicMock()) as run, pytest.raises(SystemExit) as end:
        cli.main()
    assert end.value.code == 2 and not run.called
    shown = capsys.readouterr()
    assert "--proxy" in shown.err and "S3CR" not in shown.err + shown.out


@pytest.mark.parametrize(
    "proxy",
    [
        "http://me:S3CR3T@proxy.example.com:3128",
        "http://me:S3CR%2F3T@proxy.example.com:3128",
        "http://me:S3CR@3T@proxy.example.com:3128",
        "HTTP://proxy.example.com:3128/",
        "socks4a://proxy.example.com:1080",
        "http://[fe80::1%25eth0]:3128",
        "http://me:S3CR%403T@[fe80::1%25eth0]:3128",
        "proxy.example.com:3128",
        "http://[::1]:3128",
        "socks5://me:S3CR3T@proxy.example.com:1080",
        "socks5h://proxy.example.com",
    ],
)
def test_proxy_that_can_be_read_goes_on_as_it_is(monkeypatch, proxy):
    assert parsed(monkeypatch, "--server", "vpn.example.com", "--proxy", proxy).proxy == proxy


def test_error_of_a_library_is_shown_as_it_is():
    with (
        patch.object(app, "_login", side_effect=ValueError("from a library")),
        pytest.raises(ValueError, match="^from a library$"),
    ):
        app._login_and_connect(MagicMock(), MagicMock(), None, lambda code: code)


def test_error_of_the_program_ends_with_its_exit_code():
    with patch.object(app, "_login", side_effect=ValueError("No profile found", 17)):
        assert app._login_and_connect(MagicMock(), MagicMock(), None, lambda code: code) == 17
