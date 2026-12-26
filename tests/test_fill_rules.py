"""The built-in rules of ``--browser qt`` and the configuration file."""

import pytest
import toml

from openconnect_saml import config
from openconnect_saml.config import AutoFillRule, Config

# What every version up to 0.30.1 wrote into the file at the first save.
EARLIER = [
    {"selector": "div[id=passwordError]", "action": "stop"},
    {"selector": "input[type=email]", "fill": "username"},
    {"selector": "input[name=passwd]", "fill": "password"},
    {"selector": "input[data-report-event=Signin_Submit]", "action": "click"},
    {"selector": "div[data-value=PhoneAppOTP]", "action": "click"},
    {"selector": "a[id=signInAnotherWay]", "action": "click"},
    {"selector": "input[id=idTxtBx_SAOTCC_OTC]", "fill": "totp"},
    {"selector": "div[data-value=PhoneAppNotification]", "action": "click"},
    {"selector": "input[id=KmsiCheckboxField]", "action": "click"},
    {"selector": "input[id=idSIButton9]", "action": "click"},
]


@pytest.fixture
def cfg_file(tmp_path, monkeypatch):
    path = tmp_path / "config.toml"
    monkeypatch.setenv(config.CONFIG_ENV_VAR, str(path))
    monkeypatch.setattr(config, "_unreadable_path", None)
    return path


def _selectors(rules):
    return [rule.selector for rule in rules["https://*"]]


def test_new_file_does_not_hold_the_built_in_rules(cfg_file):
    config.save(config.load())
    assert "auto_fill_rules" not in toml.load(cfg_file)
    assert "trust_device" not in toml.load(cfg_file)
    assert "stay_signed_in" not in toml.load(cfg_file)


def test_file_of_an_earlier_version_gets_the_rules_of_this_one(cfg_file):
    cfg_file.write_text(
        toml.dumps({"schema_version": 2, "auto_fill_rules": {"https://*": EARLIER}})
    )
    cfg = config.load()
    assert any(s.endswith(" [id=kc-login]") for s in _selectors(cfg.fill_rules()))
    # The main button, but not on "Stay signed in?": that is answered with no.
    selectors = _selectors(cfg.fill_rules())
    assert "input[id=idSIButton9]" not in selectors
    assert any(s.endswith(") input[id=idSIButton9]") for s in selectors)
    assert any(s.endswith(" input[id=idBtn_Back]") for s in selectors)
    assert cfg.answers_stay_signed_in
    config.save(cfg)
    assert "auto_fill_rules" not in toml.load(cfg_file)


def test_stay_signed_in_set_gives_the_rules_of_earlier_versions(cfg_file):
    cfg_file.write_text("schema_version = 2\nstay_signed_in = true\n")
    cfg = config.load()
    assert _selectors(cfg.fill_rules())[: len(EARLIER)] == [rule["selector"] for rule in EARLIER]
    assert not cfg.answers_stay_signed_in
    config.save(cfg)
    assert toml.load(cfg_file)["stay_signed_in"] is True
    assert "auto_fill_rules" not in toml.load(cfg_file)


@pytest.mark.parametrize("set_to_yes", [False, True])
def test_setting_reaches_the_login(set_to_yes):
    """From the configuration to what logs in."""
    import asyncio
    from types import SimpleNamespace
    from unittest.mock import MagicMock, patch

    from openconnect_saml import app

    args = SimpleNamespace(
        reset_credentials=False,
        user=None,
        profile_name=None,
        server="vpn.example.com",
        usergroup="",
        authgroup="",
        use_profile_selector=False,
        profile_path=None,
        browser="chrome",
        proxy=None,
        ac_version="4.7.00136",
        on_connect="",
        on_disconnect="",
    )
    with (
        patch.object(app, "Authenticator") as authenticator,
        patch.object(app, "authenticate_to", wraps=app.authenticate_to) as authenticate_to,
    ):
        authenticator.return_value.authenticate = MagicMock(side_effect=RuntimeError("far enough"))
        with pytest.raises(RuntimeError, match="far enough"):
            asyncio.run(app._run(args, Config(stay_signed_in=set_to_yes)))
    assert authenticate_to.call_args.kwargs["stay_signed_in"] is set_to_yes
    assert authenticator.call_args.kwargs["stay_signed_in"] is set_to_yes
    from openconnect_saml.authenticator import Authenticator

    with patch("openconnect_saml.authenticator.create_http_session"):
        made = Authenticator(host=MagicMock(), stay_signed_in=set_to_yes)
    assert made.stay_signed_in is set_to_yes


@pytest.mark.parametrize("value", ['"no"', '"true"', "1", '"yes"'])
def test_only_a_plain_true_means_stay_signed_in(cfg_file, value):
    cfg_file.write_text(f"schema_version = 2\nstay_signed_in = {value}\n")
    assert config.load().stay_signed_in is False


@pytest.mark.parametrize(
    "own",
    [
        {"https://*": [*EARLIER, {"selector": "#mine", "action": "click"}]},
        {"https://*": EARLIER[1:]},
        {"https://login.example.com/*": EARLIER},
        {"https://*": [{"selector": "input[type=submit]", "action": "click"}]},
        {"https://*": []},
    ],
)
def test_rules_of_the_user_stay_as_they_are(cfg_file, own):
    cfg_file.write_text(toml.dumps({"schema_version": 2, "auto_fill_rules": own}))
    cfg = config.load()
    expected = {name: [AutoFillRule(**rule) for rule in rules] for name, rules in own.items()}
    assert cfg.fill_rules() == expected
    cfg.trust_device = True
    assert cfg.fill_rules() == expected
    assert not cfg.answers_stay_signed_in  # nothing is said about rules of the user
    config.save(cfg)
    written = toml.load(cfg_file)["auto_fill_rules"]
    assert {
        name: [{k: v for k, v in rule.items() if v is not None} for rule in rules]
        for name, rules in written.items()
    } == own


@pytest.mark.parametrize("value", ['"no"', '"false"', '"true"', "1", "0", '"yes"'])
def test_only_a_plain_true_means_yes(cfg_file, value):
    cfg_file.write_text(f"schema_version = 2\ntrust_device = {value}\n")
    assert config.load().trust_device is False


def test_list_with_the_yes_answer_written_by_the_user_stays(cfg_file):
    own = config.get_default_auto_fill_rules(trust_device=True)
    cfg_file.write_text(toml.dumps({"schema_version": 2, "auto_fill_rules": own}))
    cfg = config.load()
    assert "[id=kc-trusted-device-yes]" in _selectors(cfg.fill_rules())
    config.save(cfg)
    assert "auto_fill_rules" in toml.load(cfg_file)


def test_answer_to_trust_this_device_is_no_unless_the_file_says_yes(cfg_file):
    assert "[id=kc-trusted-device-no]" in _selectors(Config().fill_rules())
    assert "[id=kc-trusted-device-yes]" not in _selectors(Config().fill_rules())
    cfg_file.write_text("schema_version = 2\ntrust_device = true\n")
    cfg = config.load()
    assert cfg.trust_device is True
    assert "[id=kc-trusted-device-yes]" in _selectors(cfg.fill_rules())
    assert "[id=kc-trusted-device-no]" not in _selectors(cfg.fill_rules())
    config.save(cfg)
    assert toml.load(cfg_file)["trust_device"] is True
    assert "auto_fill_rules" not in toml.load(cfg_file)
