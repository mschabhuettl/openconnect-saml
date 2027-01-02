"""Keep secrets out of error messages and log lines."""

from __future__ import annotations

import logging
import re
import sys
import traceback
from urllib.parse import urlsplit, urlunsplit

import structlog
import toml

# openconnect options that carry a secret as their value.
_SECRET_OPTIONS = (
    "-C",
    "--cookie",
    "-p",
    "--key-password",
    "--mca-key-password",
    "--token-secret",
    "-F",
    "--form-entry",
)


def describe_config_error(exc: Exception) -> str:
    """Describe why configuration data was rejected without quoting its values.

    The messages of ``toml`` and of failed conversions contain the offending
    value, which can be a token that is missing its quotes.
    """
    if isinstance(exc, toml.TomlDecodeError):
        return f"not valid TOML, see line {exc.lineno}"
    if isinstance(exc, UnicodeDecodeError):
        line = exc.object[: exc.start].count(b"\n") + 1
        return f"not UTF-8 text, see line {line}"
    if isinstance(exc, (TypeError, OSError)):
        return str(exc)
    return f"a setting has an invalid value ({type(exc).__name__})"


def url_for_log(url: str) -> str:
    """Return ``url`` without credentials, query, fragment and path parameters.

    During a login the query can contain one-time codes and SAML messages,
    and a path can carry a session (``;jsessionid=...``).
    """
    try:
        parts = urlsplit(str(url))
    except ValueError:
        return "<invalid URL>"
    host = parts.netloc.rpartition("@")[2]
    return urlunsplit((parts.scheme, host, re.sub(r";[^/]*", "", parts.path), "", ""))


# An address in running text: a scheme of any kind, then all that is no
# blank, double quote, angle bracket or the escape sign that starts a colour.
# Its last sign is none that can end a sentence or close a quotation.
_ADDRESS = re.compile(
    r"[a-z][a-z0-9+.-]{0,30}://[^\s\"<>\x1b]*[^\s\"<>\x1b'(),.\\\]}]", re.IGNORECASE
)
# How the HTTP library names a request or an address without a scheme: in
# its errors ("... with url: /path?query", "Invalid URL '...'", "No
# connection adapters were found for '...'") and in its own DEBUG lines
# ('"GET /path?query HTTP/1.1"').
_REQUEST = re.compile(
    r"(with url: |adapters were found for \\?['\"]|Invalid URL \\?['\"]|\"[A-Z]+ )([^\s\"\x1b]*)"
)

# An error about an address that could not be read quotes a part of it,
# which can be a part of the login in it.
_UNREAD = re.compile(r"(Failed to parse: |netloc |SOCKS version from )[^\n\x1b]*")
_NO_HOST = " does not appear to be an IPv4 or IPv6 address"
_UNREAD_HOST = re.compile(rf"['\"][^\n\x1b]*['\"](?={_NO_HOST})")


def text_for_log(text: str) -> str:
    """``text`` with every address in it as ``url_for_log`` gives it.

    An error of the HTTP library names the address of its request in full.
    """

    def without_query(found):
        start, address = found.groups()
        shown = re.split(r"[?;#]", address, maxsplit=1)[0]
        # the quotation mark that was cut off with the query
        return start + shown + ("'" if start.endswith("'") and shown != address else "")

    text = _UNREAD.sub(lambda found: found.group(1) + "(not shown)", text)
    if _NO_HOST in text:
        text = _UNREAD_HOST.sub("(not shown)", text)
    text = _ADDRESS.sub(lambda found: url_for_log(found.group()), text)
    return _REQUEST.sub(without_query, text)


def quiet_libraries() -> None:
    """The HTTP library quotes the headers of an answer it cannot read in a
    warning. Headers are not logged."""
    logging.getLogger("urllib3.connection").setLevel(logging.ERROR)


def show_uncaught(kind, exc, trace) -> None:
    """``sys.excepthook``: the traceback of an error nobody caught, with its
    addresses as in every other line."""
    sys.stderr.write(text_for_log("".join(traceback.format_exception(kind, exc, trace))))


class RedactingFormatter(structlog.stdlib.ProcessorFormatter):
    """Writes no line with the query of an address in it, whoever logged it."""

    def format(self, record):
        return text_for_log(super().format(record))


def path_for_log(url: str) -> str:
    """Only the path of ``url_for_log``, for a message that ends up in a
    report: which server a login runs at is nobody else's business."""
    return urlsplit(url_for_log(url)).path or "/"


def _proxy_for_log(proxy: str) -> str:
    _, has_login, host = proxy.rpartition("@")
    return f"***@{host}" if has_login else proxy


def command_for_log(args: list[str]) -> list[str]:
    """Return an openconnect command line with the values of secret options masked."""
    result = []
    previous = ""
    for arg in args:
        name, has_value, value = arg.partition("=")
        if previous in _SECRET_OPTIONS:
            result.append("***")
        elif has_value and name in _SECRET_OPTIONS:
            result.append(f"{name}=***")
        elif previous in ("-P", "--proxy"):
            result.append(_proxy_for_log(arg))
        elif has_value and name == "--proxy":
            result.append(f"{name}={_proxy_for_log(value)}")
        else:
            result.append(arg)
        previous = arg
    return result
