"""A stored TOTP secret is never deleted because a code could not be computed (#70)."""

from unittest.mock import patch

import keyring.errors
import pytest

from openconnect_saml import app, config
from openconnect_saml.config import APP_NAME, Credentials
from openconnect_saml.totp import totp_now
from openconnect_saml.totp_providers import LocalTotpProvider

USER = "user@example.test"
# 16 Base32 characters = 80 bits, the length Microsoft Entra ID hands out.
SECRET_80_BIT = "JBSWY3DPEHPK3PXP"


class FakeKeyring:
    """Dict-backed stand-in for the ``keyring`` module used by ``config``."""

    errors = keyring.errors

    def __init__(self, **entries):
        self.store = dict(entries)
        self.deleted = []

    def get_password(self, service, name):
        assert service == APP_NAME
        return self.store.get(name)

    def set_password(self, service, name, value):
        self.store[name] = value

    def delete_password(self, service, name):
        self.deleted.append(name)
        self.store.pop(name, None)


@pytest.fixture
def stored_secret():
    fake = FakeKeyring(**{"totp/" + USER: SECRET_80_BIT})
    with patch.object(config, "keyring", fake):
        yield fake


class TestTotpNow:
    def test_rfc6238_sha1_vector(self):
        # RFC 6238 appendix B: ASCII key "12345678901234567890", T = 59 s.
        with patch("openconnect_saml.totp.time.time", return_value=59):
            assert totp_now("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", digits=8) == "94287082"
            assert totp_now("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ") == "287082"

    @pytest.mark.parametrize("secret", [SECRET_80_BIT, "MFRGGZDF", "jbsw y3dp ehpk 3pxp"])
    def test_short_lowercase_and_spaced_secrets_work(self, secret):
        code = totp_now(secret)
        assert len(code) == 6 and code.isdigit()

    @pytest.mark.parametrize("secret", ["", "   ", "NOT-VALID-BASE32!!!"])
    def test_unusable_secret_raises_value_error(self, secret):
        with pytest.raises(ValueError):
            totp_now(secret)

    def test_matches_pyotp(self):
        pyotp = pytest.importorskip("pyotp")
        secret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
        with patch("time.time", return_value=1_700_000_000):
            expected = pyotp.TOTP(secret).at(1_700_000_000)
            assert totp_now(secret) == expected


class TestStoredSecretSurvives:
    def test_80_bit_secret_gives_a_code_and_stays(self, stored_secret):
        code = Credentials(USER).totp
        assert code is not None and len(code) == 6 and code.isdigit()
        assert stored_secret.deleted == []
        assert stored_secret.store["totp/" + USER] == SECRET_80_BIT

    def test_rejected_secret_is_not_deleted(self, stored_secret):
        error = ValueError("Secrets must be at least 112 bits after decoding")
        with patch.object(config, "totp_now", side_effect=error):
            assert Credentials(USER).totp is None
        assert stored_secret.deleted == []
        assert stored_secret.store["totp/" + USER] == SECRET_80_BIT

    def test_undecodable_secret_is_not_deleted(self):
        fake = FakeKeyring(**{"totp/" + USER: "NOT-VALID-BASE32!!!"})
        with patch.object(config, "keyring", fake):
            assert Credentials(USER).totp is None
        assert fake.deleted == []
        assert "totp/" + USER in fake.store

    def test_local_provider_does_not_touch_keyring_entry(self):
        fake = FakeKeyring(**{"totp/" + USER: "NOT-VALID-BASE32!!!"})
        with patch("openconnect_saml.totp_providers.keyring", fake):
            assert LocalTotpProvider(USER).get_totp() is None
        assert fake.deleted == []


class TestEnsureTotpSecret:
    """The prompt that follows a missing code must not destroy anything."""

    def test_unusable_stored_secret_is_kept_and_no_opt_out(self, stored_secret):
        creds = Credentials(USER)
        error = ValueError("Secrets must be at least 112 bits after decoding")
        with (
            patch.object(config, "totp_now", side_effect=error),
            patch.object(app, "_read_password", return_value="") as prompt,
        ):
            changed = app._ensure_totp_secret(creds, "local", USER)
        assert changed is False
        prompt.assert_not_called()
        assert creds.totp_source == "local"
        assert stored_secret.deleted == []
        assert stored_secret.store["totp/" + USER] == SECRET_80_BIT

    def test_empty_input_opts_out_without_deleting(self):
        fake = FakeKeyring()
        creds = Credentials(USER)
        with (
            patch.object(config, "keyring", fake),
            patch.object(app, "_read_password", return_value="\n"),
        ):
            changed = app._ensure_totp_secret(creds, "local", USER)
        assert changed is True
        assert creds.totp_source == "none"
        assert fake.deleted == []

    def test_entered_secret_is_used(self):
        fake = FakeKeyring()
        creds = Credentials(USER)
        with (
            patch.object(config, "keyring", fake),
            patch.object(app, "_read_password", return_value=f" {SECRET_80_BIT}\n"),
        ):
            assert app._ensure_totp_secret(creds, "local", USER) is True
            assert creds.totp_source == "local"
            assert len(creds.totp) == 6

    @pytest.mark.parametrize("source", ["none", "prompt", "bitwarden", "2fauth"])
    def test_other_sources_never_prompt(self, source):
        with patch.object(app, "_read_password") as prompt:
            assert app._ensure_totp_secret(Credentials(USER), source, USER) is False
        prompt.assert_not_called()
