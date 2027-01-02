"""``connect`` with a kill switch: without it there is no connection."""

import contextlib
import os
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from structlog.testing import capture_logs

from openconnect_saml import app, cli, doctor, service
from openconnect_saml import config as config_module
from openconnect_saml.config import Config
from openconnect_saml.killswitch import KillSwitchError, KillSwitchNotSupported

BACK = "not today. The rules that were there before are back, and in use."
ON = {"enabled": True}


def _connect(*argv, config=None, enable=None, openconnect=(0,), later=None):
    """Run ``connect work`` up to the kill switch and openconnect, which are
    stand-ins. Returns the exit code, what happened in turn, and the log.
    ``later`` can also be a state. ``enable`` is the error of the first time the kill switch is switched on,
    or a list with one for each time. ``later`` is what the kill switch says
    about itself after that: an error, or whether it is on."""
    cfg = Config.from_dict({"profiles": {"work": {"server": "vpn.example.com"}}, **(config or {})})
    args = cli.create_argparser().parse_args(["connect", "work", "--no-history", *argv])
    args.openconnect_args = []
    args.server = "vpn.example.com"
    happened = []
    ends = iter(openconnect)
    errors = iter(enable if isinstance(enable, list) else [enable])

    def step(name, result=lambda: None):
        def run(*_, **__):
            happened.append(name)
            return result()

        return run

    def switched_on(self):
        happened.append("enable")
        if error := next(errors, None):
            raise error

    def status(self):
        if isinstance(later, Exception):
            raise later
        state = later if isinstance(later, str) else "off" if later is False else "on"
        return {"state": state, "active": state in ("on", "ipv4")}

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
        patch("openconnect_saml.killswitch.KillSwitch.status", status),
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


@pytest.mark.parametrize("later", [False, KillSwitchError("cannot tell"), OSError("no sudo")])
def test_a_kill_switch_that_is_gone_is_set_up_again_before_the_next_attempt(later):
    code, happened, _, _ = _connect("--kill-switch", "--reconnect", openconnect=(1, 0), later=later)
    assert code == 0
    assert happened == ["enable", "openconnect", "pause", "enable", "openconnect", "disable"]


@pytest.mark.parametrize("asked", [True, False])
def test_rules_for_ipv6_that_are_gone_are_set_up_again_if_asked_for(asked):
    argv = ["--kill-switch", "--reconnect", *([] if asked else ["--ks-no-ipv6"])]
    code, happened, _, _ = _connect(*argv, openconnect=(1, 0), later="ipv4")
    assert code == 0
    assert happened.count("enable") == (2 if asked else 1)


@pytest.mark.parametrize("error", [KillSwitchError("not today"), OSError("not today")])
def test_no_further_attempt_without_the_kill_switch(error):
    code, happened, logs, _ = _connect(
        "--kill-switch", "--reconnect", openconnect=(1, 0), later=False, enable=[None, error]
    )
    assert code == 29
    assert happened == ["enable", "openconnect", "pause", "enable", "disable"]
    assert any("not today" in entry["event"] for entry in logs)


def test_ctrl_c_while_it_is_set_up_again():
    code, happened, _, _ = _connect(
        "--kill-switch",
        "--reconnect",
        openconnect=(1, 0),
        later=False,
        enable=[None, KeyboardInterrupt()],
    )
    assert code == 0
    assert happened == ["enable", "openconnect", "pause", "enable", "disable"]


def _profile(**settings):
    return {"profiles": {"work": {"server": "vpn.example.com", "kill_switch": settings}}}


@pytest.mark.parametrize("how", [[], ["--reconnect"]])
@pytest.mark.parametrize(
    ("config", "stays"),
    [
        ({}, False),
        (_profile(enabled=True), True),
        ({"kill_switch": ON}, True),
        ({"kill_switch": ON, **_profile(enabled=False)}, False),
    ],
    ids=["option only", "profile", "config file", "off in the profile"],
)
def test_one_that_the_config_file_asks_for_stays_at_the_end(how, config, stays):
    _, happened, _, _ = _connect("--kill-switch", *how, config=config)
    assert ("disable" not in happened) is stays


@pytest.mark.parametrize(
    ("argv", "config", "expected"),
    [
        ([], _profile(dns_servers=["192.0.2.1"], allow_lan=True), (["192.0.2.1"], True, True)),
        ([], _profile(enabled=True), ([], False, True)),
        ([], {}, (["192.0.2.9"], True, False)),
        (["--ks-allow-dns", "192.0.2.5"], _profile(ipv6=False), (["192.0.2.5"], False, False)),
        (["--ks-allow-lan", "--ks-no-ipv6"], _profile(enabled=True), ([], True, False)),
    ],
)
def test_all_settings_come_from_the_section_that_switches_it_on(argv, config, expected):
    top = {"enabled": True, "dns_servers": ["192.0.2.9"], "allow_lan": True, "ipv6": False}
    plain = {"profiles": {"work": {"server": "vpn.example.com"}}}
    cfg = Config.from_dict({"kill_switch": top, **plain, **config})
    args = cli.create_argparser().parse_args(["connect", "work", *argv])
    with patch("openconnect_saml.killswitch.KillSwitch.enable"):
        switch = app._setup_killswitch(args, cfg, MagicMock(vpn_url="https://vpn.example.com"))
    assert (switch.config.dns_servers, switch.config.allow_lan, switch.config.ipv6) == expected


@pytest.fixture
def command_line(tmp_path, monkeypatch):
    """Run the program with these arguments and this config file."""

    def run(text, *argv, save=False, mode=0o600):
        file = tmp_path / "config.toml"
        file.write_text(text)
        file.chmod(mode)
        monkeypatch.setenv("OPENCONNECT_SAML_CONFIG", str(file))
        monkeypatch.setattr(config_module, "_unreadable_path", None)
        monkeypatch.setattr("sys.argv", ["openconnect-saml", *argv])
        answer = MagicMock(session_token="cookie", server_cert_hash="hash")
        login = AsyncMock(return_value=(answer, MagicMock(vpn_url="https://192.0.2.1")))
        with (
            patch.object(app, "_run", login),
            patch.object(app, "configure_logger"),
            patch.object(app, "run_openconnect", return_value=0) as openconnect,
            contextlib.nullcontext() if save else patch.object(app.config, "save"),
        ):
            code = cli.main()
        return code, login.called or openconnect.called

    return run


CONNECT = ("connect", "--server", "vpn.example.com", "--no-history")


@pytest.mark.parametrize(
    "text",
    [
        "[kill_switch]\nenabled = true\nnot_known = 1\n",
        "[kill_switch]\nenabled = true\nthis is not TOML\n",
        "[profiles.a]\nserver = 1\nnot_known = 1\n[profiles.a.kill_switch]\nenabled = true\n",
    ],
)
def test_no_connection_when_the_file_that_may_ask_for_it_cannot_be_read(command_line, capfd, text):
    code, connected = command_line(text, *CONNECT)
    assert code == 29
    assert not connected
    message = capfd.readouterr().err.splitlines()[-1]
    for part in ("could not be read", "config.toml", "kill switch", "no connection was made"):
        assert part in message


def test_another_file_that_cannot_be_read_is_left_out_as_before(command_line):
    code, connected = command_line("this is not TOML", *CONNECT)
    assert (code, connected) == (0, True)


UNREADABLE = "[kill_switch]\nenabled = true\nnot_known = 1\n"


@pytest.mark.parametrize(
    "argv",
    [
        [*CONNECT, "--authenticate", "json"],
        ["profiles", "add", "lab", "--server", "lab.example.com"],
        ["setup"],
    ],
)
def test_no_command_replaces_a_file_that_may_ask_for_a_kill_switch(
    command_line, tmp_path, capfd, monkeypatch, argv
):
    """Else the next connection would find a file without the kill switch."""
    monkeypatch.setattr("builtins.input", lambda *_: pytest.fail("asked for an answer"))
    code, logged_in = command_line(UNREADABLE, *argv, save=True)
    assert code == (29 if argv[0] == "connect" else 1)
    assert not logged_in
    assert "config validate" in capfd.readouterr().err.splitlines()[-1]
    assert (tmp_path / "config.toml").read_text() == UNREADABLE
    assert not (tmp_path / "config.toml.unreadable").exists()
    assert command_line(UNREADABLE, *CONNECT)[0] == 29


@pytest.mark.parametrize("name", ["kill-switch", "Kill_Switch", "killswitch", "kill switch"])
def test_a_section_with_a_misspelled_name_may_ask_for_a_kill_switch(command_line, name):
    text = f"[{name}]\nenabled = true\n"
    assert command_line(text, *CONNECT) == (29, False)


@pytest.mark.skipif(os.name != "posix" or os.geteuid() == 0, reason="needs file modes")
def test_a_file_without_the_right_to_read_it_may_ask_for_a_kill_switch(
    command_line, tmp_path, capfd
):
    (tmp_path / "config.toml").touch()
    code, connected = command_line(UNREADABLE, *CONNECT, mode=0o200)
    assert (code, connected) == (29, False)
    err = capfd.readouterr().err
    assert "Permission denied" in err
    assert "Traceback" not in err


@pytest.mark.parametrize(("ipv6", "system"), [(True, "Linux"), (False, "Linux"), (False, "Darwin")])
def test_the_log_says_what_is_blocked(ipv6, system):
    args = cli.create_argparser().parse_args(["connect", *([] if ipv6 else ["--ks-no-ipv6"])])
    with (
        patch("openconnect_saml.killswitch.KillSwitch.enable"),
        patch("openconnect_saml.killswitch.platform.system", return_value=system),
        capture_logs() as logs,
    ):
        app._setup_killswitch(args, Config(), MagicMock(vpn_url="https://192.0.2.1"))
    all_of_it = ipv6 or system == "Darwin"
    assert ("IPv6 is not blocked" in logs[-1]["event"]) is not all_of_it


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
