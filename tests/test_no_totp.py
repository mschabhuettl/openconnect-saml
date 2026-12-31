"""`--no-totp` and `--totp-source none` given for a run: no one-time code is
given to a login, whatever is stored. The saved setting "none" by itself
keeps its meaning: a secret that is stored still counts."""

import pickle
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from openconnect_saml import app
from openconnect_saml.config import Credentials

SECRET = "JBSWY3DPEHPK3PXP"


@pytest.fixture
def stored():
    """A secret in the keyring, as an earlier login left it."""
    with patch("openconnect_saml.config.keyring.get_password", return_value=SECRET) as get:
        yield get


def configured(saved="local", **args):
    credentials = Credentials("me", totp_source=saved)
    app.configure_totp_provider(SimpleNamespace(**args), SimpleNamespace(), credentials)
    return credentials


def is_a_code(value):
    return bool(value) and len(value) == 6 and value.isdigit()


@pytest.mark.parametrize("args", [{"no_totp": True}, {"totp_source": "none"}])
@pytest.mark.parametrize("saved", ["local", "none"])
def test_the_option_gives_no_code_from_a_stored_secret(stored, args, saved):
    credentials = configured(saved, **args)
    assert credentials.totp is None
    assert credentials.totp_source == "none"
    stored.assert_not_called()


def test_the_option_wins_over_a_source_named_with_it(stored):
    assert configured(no_totp=True, totp_source="local").totp is None


def test_no_code_from_a_secret_entered_or_a_provider_set_in_this_run(stored):
    credentials = configured(no_totp=True)
    credentials.totp = SECRET
    assert credentials.totp is None
    credentials.set_totp_provider(SimpleNamespace(get_totp=lambda: "123456"))
    assert credentials.totp is None


def test_without_the_option_a_stored_secret_gives_a_code(stored):
    assert is_a_code(configured().totp)


def test_the_saved_setting_alone_still_gives_a_code_from_a_stored_secret(stored):
    assert is_a_code(configured("none").totp)
    # A profile's saved setting reaches the arguments marked as saved.
    assert is_a_code(configured("none", totp_source="none", totp_source_is_saved=True).totp)


@pytest.mark.parametrize(
    ("argv", "code"),
    [
        (["connect", "work"], True),
        (["connect", "work", "--no-totp"], False),
        (["connect", "work", "--totp-source", "none"], False),
    ],
)
def test_a_profile_with_the_saved_setting_through_the_command_line(stored, argv, code):
    """The way from the arguments to the credentials, with a profile that
    has the setting saved: only the option of this run stops the code."""
    from openconnect_saml import cli

    credentials = Credentials("me", totp_source="none")
    profile = SimpleNamespace(
        server="vpn.example.com", user_group="", name="", credentials=credentials
    )
    cfg = SimpleNamespace(get_profile=lambda name: profile, default_profile=None)
    parser = cli.create_argparser()
    args = parser.parse_args(argv)
    seen = []

    def run(args):
        app.configure_totp_provider(args, SimpleNamespace(), credentials)
        seen.append(credentials.totp)

    with patch.object(cli.config, "load", return_value=cfg), patch.object(cli.app, "run", run):
        cli._handle_connect(args, parser)
    assert is_a_code(seen[0]) is code


def test_the_login_without_a_browser_gets_no_code(stored):
    from openconnect_saml.headless import HeadlessAuthenticator

    assert HeadlessAuthenticator(credentials=configured(no_totp=True))._code() is None


def test_the_choice_reaches_the_browser_process(stored):
    copy = pickle.loads(pickle.dumps(configured(no_totp=True)))
    assert copy.totp is None


def test_the_choice_is_not_written_to_the_config_file(stored):
    assert configured(no_totp=True).as_dict() == {"username": "me", "totp_source": "none"}


def logins(tmp_path, monkeypatch, argv, secret_at):
    """Two logins of one run, as with --reconnect, through the command
    line. *secret_at* says for each whether the keyring holds a secret; the
    question for a secret is answered with nothing. Returns whether each
    login had a code to give."""
    from openconnect_saml import cli, config

    file = tmp_path / "config.toml"
    # Another user is saved, so each login builds its own credentials.
    file.write_text('[credentials]\nusername = "other"\n')
    monkeypatch.setenv("OPENCONNECT_SAML_CONFIG", str(file))
    held = {"secret": None}
    had_code = []

    def get(_app, key):
        return held["secret"] if key.startswith("totp/") else "password"

    async def login(_profile, _proxy, credentials, *_, **__):
        had_code.append(is_a_code(credentials.totp))
        return SimpleNamespace(session_token="t", server_cert_hash="h")

    def run(args):
        cfg = config.load()
        for there in secret_at:
            held["secret"] = SECRET if there else None
            app._login(args, cfg)

    with (
        patch("openconnect_saml.config.keyring.get_password", get),
        patch("openconnect_saml.config.keyring.set_password"),
        patch.object(app, "authenticate_to", login),
        patch.object(app, "_read_password", lambda prompt: ""),
        patch.object(app, "run", run),
        patch(
            "sys.argv", ["openconnect-saml", "--server", "vpn.example.com", "--user", "me", *argv]
        ),
    ):
        cli.main()
    return had_code


def test_an_empty_answer_to_the_question_is_not_the_option(tmp_path, monkeypatch):
    """No secret at the first login and nothing entered; by the second login
    of the run a secret is stored: it gives a code, as before."""
    assert logins(tmp_path, monkeypatch, [], [False, True]) == [False, True]


def test_the_option_holds_for_every_login_of_a_run(tmp_path, monkeypatch):
    assert logins(tmp_path, monkeypatch, ["--no-totp"], [True, True]) == [False, False]
    assert logins(tmp_path, monkeypatch, ["--totp-source", "none"], [False, True]) == [False, False]
