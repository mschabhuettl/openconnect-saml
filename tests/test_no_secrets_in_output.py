"""Secrets must not show up in error messages or log output."""

from __future__ import annotations

import json
import logging
from unittest.mock import MagicMock

import pytest
import requests
import toml

from openconnect_saml import app, cli, config, totp_providers
from openconnect_saml.redact import command_for_log, path_for_log, url_for_log

TOP_TOKEN = "canary-top-2fauth"
PROFILE_TOKEN = "canary-profile-2fauth"
PASSWORD = "canary-password"
TOTP_SECRET = "canary-totp-secret"
SECRETS = (TOP_TOKEN, PROFILE_TOKEN, PASSWORD, TOTP_SECRET)

VALID = f"""
[credentials]
username = "user"
totp_source = "2fauth"

[2fauth]
url = "https://2fauth.example.com"
token = "{TOP_TOKEN}"
account_id = 1

[profiles.work]
server = "vpn.example.com"

[profiles.work.credentials]
username = "user"

[profiles.work.2fauth]
url = "https://2fauth.example.com"
token = "{PROFILE_TOKEN}"
account_id = 1
"""

BROKEN = {
    "unknown key": f'bogus = 1\npassword = "{PASSWORD}"\ntotp_secret = "{TOTP_SECRET}"\n' + VALID,
    "unknown key in credentials": VALID.replace(
        '[credentials]\nusername = "user"\n',
        f'[credentials]\nusername = "user"\npassword = "{PASSWORD}"\n',
        1,
    ),
    "wrong type": VALID.replace("account_id = 1", 'account_id = "x"'),
    "secret in a number field": VALID.replace("account_id = 1", f'account_id = "{TOP_TOKEN}"'),
    "syntax error": VALID + "\n[broken\n",
    # toml quotes the value in its message when it looks like a number
    "token without quotes": VALID.replace(f'"{TOP_TOKEN}"', f"1{TOP_TOKEN}"),
}

COMMANDS = [
    ["profiles", "list"],
    ["profiles", "show", "work"],
    ["profiles", "migrate"],
    ["profiles", "add", "new", "--server", "vpn.example.com", "--user", "user"],
    ["status", "--json"],
    ["groups", "list"],
    ["config", "validate"],
    ["config", "show"],
    ["config", "diff", "OTHER"],
    ["config", "import", "OTHER"],
    ["doctor", "--json"],
    ["connect", "work"],
    ["--server", "127.0.0.1:1", "--user", "user", "--authenticate", "json"],
]


@pytest.fixture
def home(tmp_path, monkeypatch):
    path = tmp_path / "config.toml"
    monkeypatch.setattr(config, "_unreadable_path", None)
    monkeypatch.setenv("OPENCONNECT_SAML_CONFIG", str(path))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setattr("openconnect_saml.config.keyring.get_password", lambda *_: PASSWORD)
    # A VPN may be running on the computer.
    monkeypatch.setattr("openconnect_saml.tui._find_vpn_process", lambda: None)
    root = logging.getLogger()
    handlers, level = root.handlers[:], root.level
    yield tmp_path
    root.handlers[:] = handlers
    root.setLevel(level)


def _run(monkeypatch, argv):
    monkeypatch.setattr("sys.argv", ["openconnect-saml", *argv])
    try:
        return cli.main()
    except SystemExit as exc:
        return exc.code
    except requests.ConnectionError:  # nothing listens on the test address
        return 1


def _assert_clean(home, captured):
    text = captured.out + captured.err
    for log in (home / "state").rglob("*"):
        if log.is_file():
            text += log.read_text()
    assert [s for s in SECRETS if s in text] == [], text


@pytest.mark.parametrize("problem", BROKEN)
@pytest.mark.parametrize("argv", COMMANDS, ids=" ".join)
def test_broken_config(home, monkeypatch, capfd, problem, argv):
    if argv == ["config", "show"] and problem == "secret in a number field":
        pytest.skip("account_id is not a secret setting and is shown")
    pytest.importorskip("rich")  # structlog prints local variables when rich is installed
    (home / "config.toml").write_text(BROKEN[problem])
    other = home / "other.toml"
    other.write_text(BROKEN[problem])
    _run(monkeypatch, [str(other) if a == "OTHER" else a for a in argv])
    _assert_clean(home, capfd.readouterr())


def test_load_error_goes_to_stderr_and_names_the_key(home, monkeypatch, capsys):
    (home / "config.toml").write_text(BROKEN["unknown key"])
    _run(monkeypatch, ["status", "--json"])
    captured = capsys.readouterr()
    assert json.loads(captured.out) == {"connected": False}
    assert "Could not load configuration file" in captured.err
    assert "bogus" in captured.err


def test_save_error(home, monkeypatch, capfd):
    pytest.importorskip("rich")
    (home / "config.toml").write_text(VALID)

    def fail(*_):
        raise OSError("disk full")

    monkeypatch.setattr("openconnect_saml.config.os.replace", fail)
    _run(monkeypatch, ["profiles", "add", "new", "--server", "vpn.example.com", "--user", "u"])
    captured = capfd.readouterr()
    assert "disk full" in captured.err
    _assert_clean(home, captured)


def test_repr_of_config_objects():
    cfg = config.Config.from_dict(config._rename_toml_to_py(toml.loads(VALID)))
    cfg.credentials.password = PASSWORD
    cfg.credentials.totp = TOTP_SECRET
    assert [s for s in SECRETS if s in repr(cfg)] == []


def test_url_for_log():
    url = "https://user:pw@idp.example.com/login?code=abc&SAMLRequest=def#state"
    assert url_for_log(url) == "https://idp.example.com/login"
    url = "https://idp.example.com/profile/SSO;jsessionid=s3cr3t/next;x=1?a=b"
    assert url_for_log(url) == "https://idp.example.com/profile/SSO/next"
    assert path_for_log(url) == "/profile/SSO/next"
    assert path_for_log("https://idp.example.com?code=abc") == "/"


def test_command_for_log():
    command = ["openconnect", "--key-password", "one", "--token-secret=two", "vpn.example.com"]
    proxies = ["--proxy", "http://user:three@proxy:8080", "--proxy=user:four@proxy:8080"]
    assert command_for_log(command + proxies) == [
        "openconnect",
        "--key-password",
        "***",
        "--token-secret=***",
        "vpn.example.com",
        "--proxy",
        "***@proxy:8080",
        "--proxy=***@proxy:8080",
    ]


@pytest.mark.parametrize("command", [f"missing-hook --token {PASSWORD}", f"x {PASSWORD}; y"])
def test_hook_arguments_are_not_logged(capfd, command):
    app.handle_connect(command)
    app.handle_disconnect(command)
    app.handle_error(command, 1)
    out, err = capfd.readouterr()
    assert command.split()[0] in out + err
    assert PASSWORD not in out + err


def test_hook_with_unbalanced_quote_gives_an_error():
    assert app.handle_connect("hook 'x") == 1


@pytest.mark.parametrize(
    "provider",
    [
        totp_providers.BitwardenProvider("item"),
        totp_providers.OnePasswordProvider("item"),
        totp_providers.PassProvider("entry"),
        totp_providers.KeePassXCProvider("db.kdbx", "entry"),
    ],
    ids=lambda provider: type(provider).__name__,
)
def test_password_manager_errors_are_not_passed_on(capfd, monkeypatch, provider):
    result = MagicMock(returncode=1, stdout="", stderr=f"unexpected: {TOTP_SECRET}")
    monkeypatch.setattr(totp_providers.shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(totp_providers.subprocess, "run", lambda *a, **k: result)
    monkeypatch.setattr("getpass.getpass", lambda *a, **k: "x")
    assert provider.get_totp() is None
    out, err = capfd.readouterr()
    assert "to see it" in out + err
    assert TOTP_SECRET not in out + err
