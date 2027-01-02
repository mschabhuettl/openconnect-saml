"""Keeps the programs that a test starts away from the real firewall."""

from __future__ import annotations

import atexit
import os
import shutil
import tempfile
from functools import cache
from pathlib import Path

NAMES = ("sudo", "doas", "iptables", "ip6tables", "pfctl")


@cache
def _stand_ins() -> str:
    """A folder with tools of these names that only fail."""
    folder = Path(tempfile.mkdtemp(prefix="no-firewall-"))
    atexit.register(shutil.rmtree, folder, ignore_errors=True)
    for name in NAMES:
        script = folder / name
        script.write_text('#!/bin/sh\necho "$0: kept from the real firewall" >&2\nexit 1\n')
        script.chmod(0o755)
    return str(folder)


def environment() -> dict[str, str]:
    """The environment for such a program: the stand-ins come first."""
    return {**os.environ, "PATH": os.pathsep.join([_stand_ins(), os.environ.get("PATH", "")])}
