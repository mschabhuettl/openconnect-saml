"""The host scan (Cisco Secure Desktop) some gateways demand during the login.

The gateway names a ticket, a token and two addresses in its first answer.
openconnect then runs the script given with ``--csd-wrapper``, asks the
wait address until the gateway has taken the result, and asks for the
login again. This module does the same, with the same arguments and
variables for the script, so that a script written for openconnect works.
"""

import asyncio
import base64
import contextlib
import hashlib
import os
import re
import shutil
import subprocess
import sys
import time
from urllib.parse import urlsplit

import attr
import structlog
from lxml import objectify

from openconnect_saml.xml_utils import make_safe_parser

logger = structlog.get_logger()

# How long the script may run, and how long the gateway may take after it
SCRIPT_SECONDS = 300
WAIT_SECONDS = 300
# Between two questions to the gateway
PAUSE = 1

# For a batch file cmd.exe reads the values of the gateway as a part of its
# own command line, and the file puts them into its lines. With other signs
# than these a gateway could have a command of its own run.
BATCH_VALUE = re.compile(r"[A-Za-z0-9 ._:/+=\[\]-]*")
BATCH_PATH = re.compile(r'[^%&^!"<>|\x00-\x1f]*')
# The longest line cmd.exe takes
CMD_LINE = 8191


class HostScanError(Exception):
    pass


@attr.s
class HostScan:
    # Neither in the repr: the ticket is enough to fetch the token.
    ticket: str = attr.ib(converter=str, repr=False)
    token: str = attr.ib(converter=str, repr=False)
    base_uri: str = attr.ib(converter=str)
    wait_uri: str = attr.ib(converter=str)


def named_host_scan(content):
    """The ``<host-scan>`` in a gateway's answer, or None if the answer has
    none, or one without all of its four parts."""
    try:
        xml = objectify.fromstring(content, parser=make_safe_parser(recover=True))
        nodes = xml.xpath('./*[local-name()="host-scan"]')
        if not nodes:
            return None
        parts = []
        for name in ("ticket", "token", "base-uri", "wait-uri"):
            found = nodes[0].xpath("./*[local-name()=$name]", name=f"host-scan-{name}")
            text = (found[0].text or "").strip() if found else ""
            if not text:
                return None
            parts.append(text)
        return HostScan(*parts)
    except Exception:  # noqa: BLE001 - an answer that cannot be read names no scan
        return None


def _address(vpn_url, path):
    """The gateway's own address with *path*. The gateway names paths; an
    answer that names another host is refused."""
    if not path.startswith("/") or path.startswith("//") or "\\" in path:
        raise HostScanError("The gateway named an address for the host scan that is not a path.")
    return f"https://{urlsplit(vpn_url).netloc}{path}"


def _cookie_domain(hostname):
    """The domain under which the cookie store sends a cookie to *hostname*
    and its own names only: it keeps a name without a dot with ".local"."""
    if ":" in hostname:
        return f"[{hostname}].local"
    return hostname if "." in hostname else f"{hostname}.local"


def server_certificate(session, vpn_url, timeout):
    """The gateway's certificate (DER) as *session* sees it, or None."""
    found = []

    def read(response, **_):
        # Here the answer still holds its connection, whatever it is: a
        # redirect is read to its end and closed right after this.
        try:
            raw = response.raw
            connection = getattr(raw, "connection", None) or getattr(raw, "_connection", None)
            sock = getattr(connection, "sock", None)
            if sock is None:
                # The gateway closes the connection after its answer; the
                # answer still holds the socket it came through.
                sock = raw._fp.fp.raw._sock
            found.append(sock.getpeercert(binary_form=True))
        except Exception:  # noqa: BLE001 - the script then runs without it
            pass

    with contextlib.suppress(Exception):  # the script then runs without it
        session.get(
            vpn_url,
            stream=True,
            timeout=timeout,
            allow_redirects=False,
            hooks={"response": read},
        ).close()
    return found[0] if found and found[0] else None


def _public_key_pin(certificate):
    """The SHA-256 of the certificate's public key in Base64, as openconnect
    gives it to the script, or None if it cannot be made."""
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import serialization

        key = x509.load_der_x509_certificate(certificate).public_key()
        public = key.public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    except Exception:  # noqa: BLE001 - package missing, or a certificate it cannot read
        return None
    return base64.b64encode(hashlib.sha256(public).digest()).decode("ascii")


def script_kind(script):
    """``.ps1``, ``.cmd`` or ``.bat`` if Windows takes *script* for such a
    file, or an empty text. Windows leaves out dots and spaces at the end of
    a name, a name may be nothing but the ending, and ``x.cmd\\.`` is
    ``x.cmd``."""
    name = os.path.abspath(script).lower().rstrip(". ")
    return next((kind for kind in (".ps1", ".cmd", ".bat") if name.endswith(kind)), "")


def _to_start(argv, env):
    """What starts the script *argv* begins with: *argv* itself, but Windows
    starts only programs, and needs PowerShell or cmd.exe for a script."""
    script = argv[0]
    kind = script_kind(script)
    if sys.platform != "win32" or not kind:
        return argv
    failed = f"Could not run the host scan script {script}"
    if not os.path.isfile(script):
        # The interpreter would start, and only end with an error code.
        raise HostScanError(f"{failed}: there is no such file.")
    # Not by name: Windows looks for that in the current directory as well.
    system = os.path.join(os.environ.get("SYSTEMROOT") or "C:\\Windows", "System32")
    if kind == ".ps1":
        powershell = os.path.join(system, "WindowsPowerShell", "v1.0", "powershell.exe")
        if not os.path.isfile(powershell):
            # It may find a batch file of that name, which is not PowerShell itself.
            powershell = shutil.which("pwsh.exe") or ""
            if not powershell.lower().endswith(".exe") or not os.path.isabs(powershell):
                raise HostScanError(f"{failed}: PowerShell was not found.")
        return [powershell, "-NoProfile", "-NonInteractive", "-File", *argv]

    cmd = os.path.join(system, "cmd.exe")
    if not os.path.isfile(cmd):
        raise HostScanError(f"{failed}: cmd.exe was not found.")
    if not BATCH_PATH.fullmatch(script):
        raise HostScanError(
            f"{failed}: the path of a batch file must not have any of the signs "
            '% & ^ ! " < > | or a line break.'
        )
    # The value after each option, without the quotes around it
    values = {name: value[1:-1] for name, value in zip(argv[2::2], argv[3::2], strict=False)}
    for name in ("CSD_TOKEN", "CSD_HOSTNAME"):
        values[name] = env[name]
    for name, value in values.items():
        if not BATCH_VALUE.fullmatch(value):
            raise HostScanError(
                f"{failed}: it is a batch file, and the value for {name} has signs that "
                "cmd.exe could take for a command. Use a .ps1 file or a program instead."
            )
    # One string, as cmd.exe does not know the \" that a list would be given:
    # the quotes of the values are the quotes it needs. With /s it takes away
    # the outer pair only; /d and /v:off keep settings of the user out of it.
    line = " ".join([f'"{script}"', '""', *argv[2:]])
    line = f'"{cmd}" /d /e:on /v:off /s /c "{line}"'
    if len(line) > CMD_LINE:
        raise HostScanError(
            f"{failed}: it is a batch file, and the values of the gateway are too long "
            "for cmd.exe. Use a .ps1 file or a program instead."
        )
    return line


async def run_host_scan(session, vpn_url, scan, script, probe, group="", timeout=30):
    """Run *script* for *scan* and wait until the gateway has the result.

    Leaves the cookie ``sdesktop`` in *session*, which the gateway expects
    in the requests after the scan. *probe* is a session of its own, by
    which the gateway's certificate is read for the script.
    """
    netloc = urlsplit(vpn_url).netloc
    for secret in (scan.ticket, scan.token):
        # Both go into an argument, a variable or a header as they are.
        if not secret.isascii() or not secret.isprintable() or " " in secret or '"' in secret:
            raise HostScanError(
                "The gateway named a host scan whose ticket or token has signs that are not allowed."
            )
    start_url = _address(vpn_url, scan.base_uri)
    wait_url = _address(vpn_url, scan.wait_uri)

    env = dict(os.environ, CSD_TOKEN=scan.token, CSD_HOSTNAME=netloc)
    md5 = ""
    pin = None
    certificate = server_certificate(probe, vpn_url, timeout)
    if certificate:
        md5 = hashlib.md5(certificate, usedforsecurity=False).hexdigest().upper()
        pin = _public_key_pin(certificate)
    if pin:
        env["CSD_SHA256"] = pin
    else:
        # A script of openconnect then checks the certificate the usual way.
        env.pop("CSD_SHA256", None)
        logger.warning(
            "The host scan script runs without CSD_SHA256: the gateway's certificate "
            "could not be read, or the 'cryptography' package is not installed."
        )
    # As openconnect calls it: the script, an empty name where a program
    # downloaded from the gateway would stand, then the options, in quotes.
    # A name without a directory is taken from the current one, not from PATH.
    argv = [
        os.path.abspath(script),
        "",
        "-ticket",
        f'"{scan.ticket}"',
        "-stub",
        '"0"',
        "-group",
        f'"{group}"',
        "-certhash",
        f'"{md5}:"',
        "-url",
        f'"{start_url}"',
        "-langselen",
    ]
    command = _to_start(argv, env)
    logger.info("The gateway asks for a host scan. Running the script for it.", script=script)
    try:
        # What it prints goes to standard error: our standard output may be
        # read by a program (--authenticate).
        done = subprocess.run(
            command, env=env, stdin=subprocess.DEVNULL, stdout=sys.stderr, timeout=SCRIPT_SECONDS
        )
    except subprocess.TimeoutExpired:
        # Not chained: the error it comes from holds the ticket.
        raise HostScanError(
            f"The host scan script {script} did not end within {SCRIPT_SECONDS} seconds."
        ) from None
    except OSError as exc:
        raise HostScanError(
            f"Could not run the host scan script {script}: {exc.strerror or exc}"
        ) from None
    if done.returncode < 0:
        raise HostScanError(f"The host scan script {script} was stopped by a signal.")
    if done.returncode:
        # openconnect goes on as well: some scripts end like this and work.
        logger.warning(
            "The host scan script ended with an error. The login may fail.",
            script=script,
            status=done.returncode,
        )

    session.cookies.set(
        "sdesktop",
        scan.token,
        domain=_cookie_domain(urlsplit(vpn_url).hostname or ""),
        path="/",
        secure=True,
    )
    deadline = time.monotonic() + WAIT_SECONDS
    while True:
        # Not followed anywhere: the answer of the gateway itself counts.
        response = session.get(wait_url, timeout=timeout, allow_redirects=False)
        response.raise_for_status()
        # openconnect takes a redirect here for the end of the wait as well.
        if response.is_redirect or response.text.startswith("<?xml"):
            return
        if 'http-equiv="refresh"' not in response.text.lower():
            raise HostScanError(
                "The gateway gave an unknown answer while it checked the host scan."
            )
        if time.monotonic() >= deadline:
            raise HostScanError(
                f"The gateway did not finish checking the host scan within {WAIT_SECONDS} seconds."
            )
        await asyncio.sleep(PAUSE)
