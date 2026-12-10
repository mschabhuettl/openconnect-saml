"""``--user`` and a profile's own username beat the top-level ``[credentials]``."""

from openconnect_saml.app import _select_credentials
from openconnect_saml.config import Config, Credentials


def _cfg(top_level_user=None):
    cfg = Config()
    if top_level_user:
        cfg.credentials = Credentials(top_level_user)
    return cfg


def test_other_user_does_not_get_the_top_level_account():
    cfg = _cfg("alice@corp-a.example")
    credentials = _select_credentials(cfg, "bob@corp-b.example")
    assert credentials.username == "bob@corp-b.example"
    assert credentials is not cfg.credentials


def test_same_user_keeps_the_top_level_settings():
    cfg = _cfg("alice@corp-a.example")
    assert _select_credentials(cfg, "alice@corp-a.example") is cfg.credentials


def test_no_user_given_uses_the_top_level_account():
    cfg = _cfg("alice@corp-a.example")
    assert _select_credentials(cfg, None) is cfg.credentials
    assert _select_credentials(cfg, "") is cfg.credentials


def test_no_top_level_account():
    assert _select_credentials(_cfg(), "bob@corp-b.example").username == "bob@corp-b.example"
    assert _select_credentials(_cfg(), None) is None


class _Keyring:
    def __init__(self):
        self.data = {}

    def get_password(self, service, key):
        return self.data.get(key)

    def set_password(self, service, key, value):
        self.data[key] = value


def _connect(monkeypatch, cfg, profile_name, prompts):
    import asyncio
    from types import SimpleNamespace
    from unittest.mock import MagicMock

    from openconnect_saml import app

    args = SimpleNamespace(
        reset_credentials=False,
        user="bob@corp-b.example",
        profile_name=profile_name,
        server="vpn.corp-b.example",
        usergroup="",
        authgroup="",
        use_profile_selector=False,
        profile_path=None,
        browser="headless",
        proxy=None,
        ac_version="4.7.00136",
        on_connect="",
        on_disconnect="",
    )

    def ask(prompt):
        prompts.append(prompt)
        return "pw" if prompt.startswith("Password") else ""

    async def authenticate_to(*a, **kw):
        return MagicMock()

    monkeypatch.setattr(app, "_read_password", ask)
    monkeypatch.setattr(app, "authenticate_to", authenticate_to)
    for _ in range(3):  # what --reconnect does in one process
        asyncio.run(app._run(args, cfg))


def test_blank_totp_answer_is_asked_once_for_a_profile(monkeypatch):
    from openconnect_saml import config

    monkeypatch.setattr(config, "keyring", _Keyring())
    cfg = _cfg("alice@corp-a.example")
    prompts = []
    _connect(monkeypatch, cfg, "b", prompts)
    assert len([p for p in prompts if p.startswith("TOTP")]) == 1
    assert "bob@corp-b.example" in prompts[-1]
    assert cfg.credentials.username == "alice@corp-a.example"


def test_blank_totp_answer_is_remembered_when_there_is_no_top_level_account(monkeypatch):
    from openconnect_saml import config

    monkeypatch.setattr(config, "keyring", _Keyring())
    cfg = _cfg()
    _connect(monkeypatch, cfg, "b", [])
    assert cfg.credentials.username == "bob@corp-b.example"
    assert cfg.credentials.totp_source == "none"


def test_first_profile_connect_with_user_is_remembered_as_before(monkeypatch):
    """``connect work --user bob`` once, then ``connect work`` keeps working."""
    from openconnect_saml import config

    monkeypatch.setattr(config, "keyring", _Keyring())
    cfg = _cfg()
    prompts = []
    _connect(monkeypatch, cfg, "b", prompts)
    assert prompts[0].startswith("Password (bob@corp-b.example)")
    assert _select_credentials(cfg, None).username == "bob@corp-b.example"
