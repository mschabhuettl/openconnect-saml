"""Tests for FIDO2Authenticator.authenticate and its base64 handling."""

from __future__ import annotations

import base64
from unittest.mock import MagicMock, patch

import pytest


class TestFIDO2AuthenticatorAuthenticate:
    """Tests for the FIDO2Authenticator.authenticate() method (59% coverage)."""

    def _make_fido2_mocks(self):
        """Return (mock_client_cls, mock_interaction_cls, mock_result)."""
        mock_assertion = MagicMock()
        mock_assertion.authenticator_data = b"\x01\x02"
        mock_assertion.client_data = b"\x03\x04"
        mock_assertion.signature = b"\x05\x06"
        mock_assertion.credential_id = b"\x07\x08"

        mock_result = MagicMock()
        mock_result.get_response.return_value = mock_assertion

        mock_client = MagicMock()
        mock_client.get_assertion.return_value = mock_result

        return mock_client, mock_result, mock_assertion

    def test_authenticate_raises_when_no_device(self):
        """authenticate() raises FIDO2AuthError when no device is present.

        The fido2 modules are mocked via sys.modules so this test runs in CI
        where the [fido2] extra is not installed.
        """
        from openconnect_saml.fido2_auth import FIDO2Authenticator, FIDO2AuthError

        auth = FIDO2Authenticator()
        # detect_device is patched to return False; fido2 modules are stubbed
        # so the import inside authenticate() succeeds in all environments.
        with (
            patch.dict(
                "sys.modules",
                {
                    "fido2.client": MagicMock(Fido2Client=MagicMock(), UserInteraction=object),
                    "fido2.webauthn": MagicMock(
                        PublicKeyCredentialDescriptor=MagicMock(),
                        PublicKeyCredentialType=MagicMock(PUBLIC_KEY="public-key"),
                    ),
                },
            ),
            patch.object(auth, "detect_device", return_value=False),
            pytest.raises(FIDO2AuthError, match="No FIDO2 security key detected"),
        ):
            auth.authenticate(challenge=b"test", rp_id="example.com")

    def test_authenticate_raises_on_import_error(self):
        """authenticate() raises FIDO2AuthError when fido2 library missing."""
        import builtins

        from openconnect_saml.fido2_auth import FIDO2Authenticator, FIDO2AuthError

        auth = FIDO2Authenticator()
        auth._device = MagicMock()  # pretend we have a device

        real_import = builtins.__import__

        def fake_import(name, *args, **kwargs):
            if name == "fido2" or name.startswith("fido2."):
                raise ImportError(f"No module named '{name}'")
            return real_import(name, *args, **kwargs)

        with (
            patch.object(builtins, "__import__", side_effect=fake_import),
            pytest.raises(FIDO2AuthError, match="not installed"),
        ):
            auth.authenticate(challenge=b"test", rp_id="example.com")

    def test_authenticate_success_path(self):
        """authenticate() succeeds with mocked fido2 client."""
        from openconnect_saml.fido2_auth import FIDO2Authenticator

        mock_client, mock_result, mock_assertion = self._make_fido2_mocks()
        auth = FIDO2Authenticator(timeout=10)
        auth._device = MagicMock()

        mock_client_cls = MagicMock(return_value=mock_client)
        mock_descriptor_cls = MagicMock(side_effect=lambda **kw: kw)
        mock_pk_type = MagicMock()
        mock_pk_type.PUBLIC_KEY = "public-key"

        with (
            patch.dict(
                "sys.modules",
                {
                    "fido2.client": MagicMock(
                        Fido2Client=mock_client_cls,
                        UserInteraction=object,
                    ),
                    "fido2.webauthn": MagicMock(
                        PublicKeyCredentialDescriptor=mock_descriptor_cls,
                        PublicKeyCredentialType=mock_pk_type,
                    ),
                },
            ),
        ):
            result = auth.authenticate(
                challenge=b"test-challenge",
                rp_id="example.com",
                credential_ids=[b"\xaa\xbb"],
                user_verification="required",
            )

        assert "authenticatorData" in result
        assert result["authenticatorData"] == b"\x01\x02"
        assert result["clientDataJSON"] == b"\x03\x04"
        assert result["signature"] == b"\x05\x06"
        assert result["credentialId"] == b"\x07\x08"

    def test_authenticate_generic_exception_wrapped(self):
        """authenticate() wraps unexpected exceptions as FIDO2AuthError."""
        from openconnect_saml.fido2_auth import FIDO2Authenticator, FIDO2AuthError

        auth = FIDO2Authenticator()
        auth._device = MagicMock()

        mock_client = MagicMock()
        mock_client.get_assertion.side_effect = RuntimeError("device disconnected")

        with (
            patch.dict(
                "sys.modules",
                {
                    "fido2.client": MagicMock(
                        Fido2Client=MagicMock(return_value=mock_client),
                        UserInteraction=object,
                    ),
                    "fido2.webauthn": MagicMock(
                        PublicKeyCredentialDescriptor=MagicMock(),
                        PublicKeyCredentialType=MagicMock(PUBLIC_KEY="public-key"),
                    ),
                },
            ),
            pytest.raises(FIDO2AuthError, match="FIDO2 authentication failed"),
        ):
            auth.authenticate(challenge=b"test", rp_id="example.com")

    def test_authenticate_no_credential_ids(self):
        """authenticate() works when credential_ids is None (no allow_list)."""
        from openconnect_saml.fido2_auth import FIDO2Authenticator

        mock_client, _, _ = self._make_fido2_mocks()
        auth = FIDO2Authenticator()
        auth._device = MagicMock()

        with patch.dict(
            "sys.modules",
            {
                "fido2.client": MagicMock(
                    Fido2Client=MagicMock(return_value=mock_client),
                    UserInteraction=object,
                ),
                "fido2.webauthn": MagicMock(
                    PublicKeyCredentialDescriptor=MagicMock(),
                    PublicKeyCredentialType=MagicMock(PUBLIC_KEY="public-key"),
                ),
            },
        ):
            result = auth.authenticate(challenge=b"c", rp_id="example.com", credential_ids=None)

        assert "signature" in result
        # Verify allowCredentials not in options call
        options_arg = mock_client.get_assertion.call_args[0][0]
        assert "allowCredentials" not in options_arg

    def test_authenticate_auto_detects_device(self):
        """authenticate() calls detect_device() when _device is None.

        The fido2 modules are mocked via sys.modules so this test runs in CI
        where the [fido2] extra is not installed.
        """
        from openconnect_saml.fido2_auth import FIDO2Authenticator, FIDO2AuthError

        auth = FIDO2Authenticator()
        assert auth._device is None  # no device pre-set → detect_device() must be called

        with (
            patch.dict(
                "sys.modules",
                {
                    "fido2.client": MagicMock(Fido2Client=MagicMock(), UserInteraction=object),
                    "fido2.webauthn": MagicMock(
                        PublicKeyCredentialDescriptor=MagicMock(),
                        PublicKeyCredentialType=MagicMock(PUBLIC_KEY="public-key"),
                    ),
                },
            ),
            patch.object(auth, "detect_device", return_value=False),
            pytest.raises(FIDO2AuthError, match="No FIDO2 security key"),
        ):
            auth.authenticate(challenge=b"x", rp_id="example.com")


class TestFIDO2Base64Padding:
    """Verify the corrected base64 URL-safe decoding in handle_fido2_challenge_headless."""

    @pytest.mark.parametrize(
        "raw_bytes",
        [
            b"A",  # 1 byte -> 2 base64 chars, 2 padding needed
            b"AB",  # 2 bytes -> 3 base64 chars, 1 padding needed
            b"ABC",  # 3 bytes -> 4 chars, no padding
            b"ABCD",  # 4 bytes -> no padding, % 4 == 0
            b"\xff\xfe\xfd",
        ],
    )
    @patch("openconnect_saml.fido2_auth.FIDO2Authenticator.authenticate")
    def test_all_residue_classes(self, mock_auth, raw_bytes):
        """All base64url lengths (mod 4 in 0..3) decode correctly."""
        from openconnect_saml.fido2_auth import handle_fido2_challenge_headless

        mock_auth.return_value = {
            "authenticatorData": b"\x01",
            "clientDataJSON": b"\x02",
            "signature": b"\x03",
            "credentialId": b"\x04",
        }

        # Unpadded base64url
        unpadded = base64.urlsafe_b64encode(raw_bytes).decode().rstrip("=")
        challenge_data = {
            "challenge": unpadded,
            "rpId": "example.com",
            "allowCredentials": [{"type": "public-key", "id": unpadded}],
        }

        from openconnect_saml.fido2_auth import FIDO2Authenticator

        auth = FIDO2Authenticator()
        # Should not raise
        result = handle_fido2_challenge_headless(auth, challenge_data)
        assert "signature" in result

        # Verify the challenge bytes were decoded correctly
        call_kwargs = mock_auth.call_args[1]
        assert call_kwargs["challenge"] == raw_bytes
