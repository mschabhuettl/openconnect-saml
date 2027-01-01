"""``connect`` with a kill switch: without it there is no connection."""

from unittest.mock import MagicMock, patch

import pytest
from structlog.testing import capture_logs

from openconnect_saml import app, cli, doctor, service
from openconnect_saml.config import Config
from openconnect_saml.killswitch import KillSwitchError, KillSwitchNotSupported

BACK = "not today. The rules that were there before are back and block as before."
ON = {"enabled": True}


def _connect(*argv, config=None, enable=None, openconnect=(0,)):
    """Run ``connect work`` up to the kill switch and openconnect, which are
    stand-ins. Returns the exit code, what happened in turn, and the log."""
    cfg = Config.from_dict({"profiles": {"work": {"server": "vpn.example.com"}}, **(config or {})})
    args = cli.create_argparser().parse_args(["connect", "work", "--no-history", *argv])
    args.openconnect_args = []
    args.server = "vpn.example.com"
    happened = []
    ends = iter(openconnect)

    def step(name, result=lambda: None):
        def run(*_, **__):
            happened.append(name)
            return result()

        return run

    def switched_on(self):
        happened.append("enable")
        if enable:
            raise enable

    async def login(args, cfg):
        return MagicMock(), MagicMock(vpn_url="https://vpn.example.com")

    with (
        patch.object(app.config, "load", return_value=cfg),
        patch.object(app.config, "save"),
        patch.object(app, "configure_logger"),
        patch.object(app, "_run", login),
        patch.object(app, "run_openconnect", step("openconnect", lambda: next(ends))),
        patch.object(app, "handle_error") as on_error,
        patch("time.sleep", step("pause")),
        patch("openconnect_saml.killswitch.KillSwitch.enable", switched_on),
        patch("openconnect_saml.killswitch.KillSwitch.disable", step("disable")),
        capture_logs() as logs,
    ):
        args.on_error = "hook"
        code = app.run(args)
    return code, happened, logs, on_error


@pytest.mark.parametrize("how", [[], ["--detach"], ["--reconnect"]])
@pytest.mark.parametrize(
    ("argv", "config"),
    [
        (["--kill-switch"], {}),
        ([], {"kill_switch": ON}),
        ([], {"profiles": {"work": {"server": "vpn.example.com", "kill_switch": ON}}}),
    ],
    ids=["option", "config file", "profile"],
)
@pytest.mark.parametrize("error", [KillSwitchError, KillSwitchNotSupported, OSError])
def test_no_connection_without_the_kill_switch(how, argv, config, error):
    code, happened, logs, on_error = _connect(*how, *argv, config=config, enable=error(BACK))
    assert code == 29
    assert happened == ["enable"]
    on_error.assert_called_once_with("hook", 29)
    message = logs[-1]["event"]
    assert logs[-1]["log_level"] == "error"
    for part in (BACK, "no connection was made", "--ks-no-ipv6", "ipv6 = false", "--kill-switch"):
        assert part in message


def test_a_tool_that_is_not_there_makes_no_connection():
    code, happened, logs, _ = _connect("--kill-switch", "--ks-sudo", "no-such-tool")
    assert (code, happened) == (29, [])
    assert "no-such-tool" in logs[-1]["event"]


def test_it_connects_when_the_kill_switch_is_on():
    assert _connect("--kill-switch")[:2] == (0, ["enable", "openconnect", "disable"])


def test_the_kill_switch_stays_between_two_attempts():
    code, happened, _, _ = _connect("--kill-switch", "--reconnect", openconnect=(1, 1, 0))
    assert code == 0
    assert happened == [
        *("enable", "openconnect", "pause", "openconnect", "pause", "openconnect", "disable")
    ]


@pytest.mark.parametrize("where", ["top", "profile"])
def test_ipv6_can_be_left_out_in_the_config_file(where):
    settings = {"kill_switch": {"enabled": True, "ipv6": False}}
    config = settings
    if where == "profile":
        config = {"profiles": {"work": {"server": "vpn.example.com", **settings}}}
    cfg = Config.from_dict(config)
    args = cli.create_argparser().parse_args(["connect", "work"])
    with patch("openconnect_saml.killswitch.KillSwitch.enable"):
        switch = app._setup_killswitch(args, cfg, MagicMock(vpn_url="https://vpn.example.com"))
    assert switch.config.ipv6 is False


# A unit: each start would log in again.


@pytest.fixture
def units(tmp_path, monkeypatch):
    monkeypatch.setattr(service, "UNIT_DIR", tmp_path / "missing")
    monkeypatch.setattr(service, "USER_UNIT_DIR", tmp_path)
    return tmp_path


def _config(**settings):
    return patch("openconnect_saml.config.load", return_value=Config.from_dict(settings))


def test_a_unit_with_a_kill_switch_is_not_started_again():
    with _config(kill_switch=ON):
        assert "RestartPreventExitStatus=29" in service.generate_unit("vpn").splitlines()
    with _config():
        unit = service.generate_unit("vpn", extra_args="--kill-switch --ks-no-ipv6")
        assert "RestartPreventExitStatus=29" in unit.splitlines()
        assert "RestartPreventExitStatus=29" not in service.generate_unit("vpn")


def test_doctor_reports_an_older_unit_only_with_a_kill_switch(units):
    with _config():
        (units / "openconnect-saml@old.service").write_text(service.generate_unit("vpn"))
        assert doctor._check_old_units() == []
    with _config(kill_switch=ON):
        (result,) = doctor._check_old_units()
    assert result.status == doctor.STATUS_WARN
    assert "kill switch" in result.message
    assert "service install" in result.hint


def test_doctor_reports_a_unit_that_stopped_without_its_kill_switch(units):
    (units / "openconnect-saml@work.service").write_text(service.generate_unit("vpn"))
    with patch("openconnect_saml.doctor.subprocess.run") as run:
        run.return_value.stdout = "ActiveState=failed\nExecMainStatus=29\n"
        (result,) = doctor._check_stopped_units()
    assert result.status == doctor.STATUS_WARN
    assert "kill switch" in result.message
    assert "password" not in result.message
