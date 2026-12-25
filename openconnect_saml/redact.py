"""Keep secrets out of error messages and log lines."""

from __future__ import annotations

import re
from urllib.parse import urlsplit, urlunsplit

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
