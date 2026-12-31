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
    logger.info("The gateway asks for a host scan. Running the script for it.", script=script)
    try:
        # What it prints goes to standard error: our standard output may be
        # read by a program (--authenticate).
        done = subprocess.run(
            argv, env=env, stdin=subprocess.DEVNULL, stdout=sys.stderr, timeout=SCRIPT_SECONDS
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
