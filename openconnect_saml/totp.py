"""Time-based one-time passwords (RFC 6238) from a Base32 secret.

Computed with the standard library only. The secret and its length are
chosen by the identity provider, so no minimum length is enforced here.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import struct
import time


def totp_now(secret: str, digits: int = 6, interval: int = 30) -> str:
    """Return the current TOTP code for a Base32 ``secret``.

    Raises ``ValueError`` if the secret is empty or not valid Base32.
    """
    normalized = secret.strip().replace(" ", "").upper()
    if not normalized:
        raise ValueError("TOTP secret is empty")
    normalized += "=" * (-len(normalized) % 8)
    key = base64.b32decode(normalized)  # binascii.Error is a ValueError
    counter = struct.pack(">Q", int(time.time()) // interval)
    digest = hmac.new(key, counter, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(code % 10**digits).zfill(digits)
