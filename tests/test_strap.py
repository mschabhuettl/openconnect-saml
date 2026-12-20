"""Opt-in STRAP session binding (#71)."""

import base64
from unittest.mock import MagicMock, patch

import pytest

pytest.importorskip("cryptography")

from cryptography.hazmat.primitives import serialization  # noqa: E402

from openconnect_saml import app  # noqa: E402
from openconnect_saml.authenticator import (  # noqa: E402
    AuthCompleteResponse,
    Authenticator,
    generate_strap_keys,
)


def _host():
    host = MagicMock()
    host.vpn_url = "https://vpn.example.com"
    return host


def test_keys_are_p256_in_the_formats_openconnect_reads():
    private_b64, public_b64, dh_public_b64 = generate_strap_keys()
    private = serialization.load_der_private_key(base64.b64decode(private_b64), password=None)
    assert private.curve.name == "secp256r1"
    # ECPrivateKey (RFC 5915), as in the cookie openconnect prints itself.
    assert base64.b64decode(private_b64)[:1] == b"\x30"
    expected_public = private.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    assert base64.b64decode(public_b64) == expected_public
    assert dh_public_b64 != public_b64
    serialization.load_der_public_key(base64.b64decode(dh_public_b64))


def test_without_strap_nothing_is_announced():
    auth = Authenticator(_host(), version="4.7.00136")
    assert not any("STRAP" in name for name in auth.session.headers)
    assert auth._strap_private_key is None


def test_strap_announces_the_public_keys_on_auth_requests():
    auth = Authenticator(_host(), version="4.7.00136", strap=True)
    private = serialization.load_der_private_key(
        base64.b64decode(auth._strap_private_key), password=None
    )
    public = private.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    assert auth.session.headers["X-AnyConnect-STRAP-Pubkey"] == base64.b64encode(public).decode()
    assert auth.session.headers["X-AnyConnect-STRAP-DH-Pubkey"]


@pytest.mark.asyncio
async def test_session_token_carries_the_key_for_openconnect():
    auth = Authenticator(_host(), version="4.7.00136", strap=True)
    done = AuthCompleteResponse(
        auth_id="success", auth_message="", session_token="TOKEN", server_cert_hash="HASH"
    )
    request = MagicMock(auth_error=None)
    request.__class__ = __import__(
        "openconnect_saml.authenticator", fromlist=["AuthRequestResponse"]
    ).AuthRequestResponse

    async def browser(*args):
        return "sso"

    with (
        patch.object(auth, "_detect_authentication_target_url"),
        patch.object(auth, "_start_authentication", return_value=request),
        patch.object(auth, "_authenticate_in_browser", side_effect=browser),
        patch.object(auth, "_complete_authentication", return_value=done),
    ):
        response = await auth.authenticate(display_mode=None)
    assert response.session_token == f"openconnect_strapkey={auth._strap_private_key}; webvpn=TOKEN"


@pytest.mark.asyncio
async def test_missing_cryptography_is_a_clear_error():
    args = MagicMock(strap=True, reset_credentials=False, user=None, server="vpn.example.com")
    args.use_profile_selector = False
    args.profile_path = None
    args.usergroup = ""
    cfg = MagicMock(credentials=None, default_profile=None)
    with (
        patch.object(app.importlib.util, "find_spec", return_value=None),
        pytest.raises(ValueError, match="cryptography") as excinfo,
    ):
        await app._run(args, cfg)
    assert excinfo.value.args[1] == 21
