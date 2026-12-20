"""Ctrl-C on a terminal while openconnect runs in the foreground."""

from __future__ import annotations

import os
import sys
import time

import pytest

pytestmark = pytest.mark.skipif(os.name == "nt", reason="needs a POSIX terminal")

# Like openconnect, it needs a moment to restore routes and DNS.
OPENCONNECT = """#!/bin/sh
read token
trap 'sleep 1; echo "routes restored"; exit 0' INT
echo "ready"
while :; do sleep 0.1; done
"""

PROGRAM = """
from types import SimpleNamespace
from openconnect_saml import app

auth = SimpleNamespace(session_token="token", server_cert_hash="pin-sha256:x")
host = SimpleNamespace(vpn_url="https://vpn.example.com/", name="")
args = SimpleNamespace(proxy=None, ac_version="4.7", openconnect_args=[], no_sudo=True)
cfg = SimpleNamespace(on_connect="", on_disconnect="echo disconnect hook")
app._run_with_reconnect(args, cfg, auth, host)
"""


def test_openconnect_can_clean_up_before_the_reconnect_loop_ends(tmp_path):
    import pty

    fake = tmp_path / "openconnect"
    fake.write_text(OPENCONNECT)
    fake.chmod(0o755)
    pid, terminal = pty.fork()
    if pid == 0:
        os.environ["PATH"] = f"{tmp_path}:{os.environ['PATH']}"
        os.execv(sys.executable, [sys.executable, "-c", PROGRAM])
    output = b""
    deadline = time.monotonic() + 30
    pressed = False
    while time.monotonic() < deadline:
        try:
            data = os.read(terminal, 4096)
        except OSError:  # the program has ended
            break
        if not data:
            break
        output += data
        if b"ready" in output and not pressed:
            pressed = True
            os.write(terminal, b"\x03")
    os.close(terminal)
    assert os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]) == 0, output.decode()
    assert b"routes restored" in output, output.decode()
    assert output.index(b"routes restored") < output.index(b"disconnect hook")
