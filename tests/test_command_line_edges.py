"""Edges of the command line: options after ``--`` and Ctrl-C before the tunnel."""

from types import SimpleNamespace
from unittest.mock import patch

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


@pytest.mark.parametrize("wait", [["--wait", "soon"], ["--wait=soon"], ["--wait"]])
def test_wait_without_a_number_after_the_separator_is_left_alone(monkeypatch, wait):
    args = parsed(monkeypatch, "--server", "vpn.example.com", "--", *wait)
    assert args.wait_seconds == 0
    assert args.openconnect_args == wait


def test_ctrl_c_while_the_kill_switch_is_set_up_ends_without_a_traceback(monkeypatch):
    monkeypatch.setattr("sys.argv", ["openconnect-saml", "--server", "vpn.example.com"])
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
