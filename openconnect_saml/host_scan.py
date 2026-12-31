"""The host scan (Cisco Secure Desktop) some gateways demand during the login.

The gateway names a ticket, a token and two addresses in its first answer.
openconnect then runs the script given with ``--csd-wrapper``, asks the
wait address until the gateway has taken the result, and asks for the
login again. This module does the same, with the same arguments and
variables for the script, so that a script written for openconnect works.
"""

import base64
import hashlib
import os
import subprocess
import sys
import time
from urllib.parse import urlsplit

import attr
import structlog

logger = structlog.get_logger()

# How long the script may run, and how long the gateway may take after it
SCRIPT_SECONDS = 300
WAIT_SECONDS = 300


class HostScanError(Exception):
    pass


@attr.s
class HostScan:
    ticket: str = attr.ib(converter=str)
    # Not in the repr: error paths log the answer this is part of.
    token: str = attr.ib(converter=str, repr=False)
    base_uri: str = attr.ib(converter=str)
    wait_uri: str = attr.ib(converter=str)


def parse_host_scan(xml):
    """The ``<host-scan>`` of a gateway's answer, or None if it has none
    or lacks one of the four parts (openconnect wants all four as well)."""
    nodes = xml.xpath('./*[local-name()="host-scan"]')
    if not nodes:
        return None
    parts = {}
    for name in ("ticket", "token", "base-uri", "wait-uri"):
        found = nodes[0].xpath("./*[local-name()=$name]", name=f"host-scan-{name}")
        text = (found[0].text or "").strip() if found else ""
        if not text:
            return None
        parts[name] = text
    return HostScan(parts["ticket"], parts["token"], parts["base-uri"], parts["wait-uri"])


def _address(vpn_url, path):
    """The gateway's own address with *path*. The gateway names paths; an
    answer that names another host is refused."""
    if not path.startswith("/") or path.startswith("//") or "\\" in path:
        raise HostScanError("The gateway named an address for the host scan that is not a path.")
    return f"https://{urlsplit(vpn_url).netloc}{path}"


def _server_certificate(session, vpn_url, timeout):
    """The gateway's certificate (DER) as this session sees it, or None."""
    try:
        with session.get(vpn_url, stream=True, timeout=timeout) as response:
            raw = response.raw
            connection = getattr(raw, "connection", None) or getattr(raw, "_connection", None)
            return connection.sock.getpeercert(binary_form=True)
    except Exception:
        return None


def _public_key_pin(certificate):
    """The SHA-256 of the certificate's public key in Base64, as openconnect
    gives it to the script, or None without the package that can read it."""
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import serialization
    except ImportError:
        return None
    key = x509.load_der_x509_certificate(certificate).public_key()
    public = key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return base64.b64encode(hashlib.sha256(public).digest()).decode("ascii")


def run_host_scan(session, vpn_url, scan, script, group="", timeout=30):
    """Run *script* for *scan* and wait until the gateway has the result.

    Leaves the cookie ``sdesktop`` in *session*, which the gateway expects
    in the requests after the scan.
    """
    netloc = urlsplit(vpn_url).netloc
    start_url = _address(vpn_url, scan.base_uri)
    wait_url = _address(vpn_url, scan.wait_uri)

    env = dict(os.environ, CSD_TOKEN=scan.token, CSD_HOSTNAME=netloc)
    md5 = ""
    certificate = _server_certificate(session, vpn_url, timeout)
    pin = _public_key_pin(certificate) if certificate else None
    if certificate:
        md5 = hashlib.md5(certificate, usedforsecurity=False).hexdigest().upper()
    if pin:
        env["CSD_SHA256"] = pin
    else:
        # A script of openconnect then checks the certificate the usual way.
        env.pop("CSD_SHA256", None)
        logger.warning(
            "The host scan script runs without CSD_SHA256: "
            + (
                "the 'cryptography' package is not installed."
                if certificate
                else "the gateway's certificate could not be read."
            )
        )
    # As openconnect calls it: the script, an empty name where a program
    # downloaded from the gateway would stand, then the options, in quotes.
    argv = [
        script,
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
    except subprocess.TimeoutExpired as exc:
        raise HostScanError(
            f"The host scan script {script} did not end within {SCRIPT_SECONDS} seconds."
        ) from exc
    except OSError as exc:
        raise HostScanError(
            f"Could not run the host scan script {script}: {exc.strerror or exc}"
        ) from exc
    if done.returncode:
        # openconnect goes on as well: some scripts end like this and work.
        logger.warning(
            "The host scan script ended with an error. The login may fail.",
            script=script,
            status=done.returncode,
        )

    hostname = urlsplit(vpn_url).hostname or ""
    # A name without a dot is kept by the cookie store with ".local" added.
    domain = hostname if "." in hostname or ":" in hostname else f"{hostname}.local"
    session.cookies.set("sdesktop", scan.token, domain=domain, path="/")
    deadline = time.monotonic() + WAIT_SECONDS
    while True:
        response = session.get(wait_url, timeout=timeout)
        response.raise_for_status()
        body = response.text
        if body.startswith("<?xml"):
            return
        if 'http-equiv="refresh"' not in body.lower():
            raise HostScanError(
                "The gateway gave an unknown answer while it checked the host scan."
            )
        if time.monotonic() >= deadline:
            raise HostScanError(
                f"The gateway did not finish checking the host scan within {WAIT_SECONDS} seconds."
            )
        time.sleep(1)
