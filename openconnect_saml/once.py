"""Each secret leaves the program once in a login attempt.

The count is kept here, outside every login page: nothing a page does
resets it. ``start()`` begins an attempt.
"""

from __future__ import annotations

import json
from urllib.parse import parse_qsl, urlsplit
from xml.sax.saxutils import escape

_released: set[str] = set()


def start() -> None:
    _released.clear()


def take(kind: str) -> bool:
    """True the first time ``kind`` ("password", "totp") is asked for in this attempt."""
    if kind in _released:
        return False
    _released.add(kind)
    return True


def released() -> bool:
    """True if this attempt has given out anything."""
    return bool(_released)


def carries(url: str, body, value: str) -> bool:
    """True if a request holds ``value``: as a form field, in the query, in XML or in JSON."""
    if not value:
        return False
    if isinstance(body, bytes):
        body = body.decode("utf-8", errors="replace")
    body = body or ""
    fields = parse_qsl(urlsplit(url).query, keep_blank_values=True)
    fields += parse_qsl(body, keep_blank_values=True)
    return (
        any(value == field for _name, field in fields)
        or f">{escape(value)}<" in body
        or json.dumps(value) in body
    )
