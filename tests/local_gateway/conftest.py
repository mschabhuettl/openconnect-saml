"""Only collected inside the container of the test gateway."""

import os

import pytest

collect_ignore_glob = [] if os.path.exists("/usr/sbin/ocserv") and os.getuid() == 0 else ["*"]


@pytest.fixture(autouse=True)
def _no_real_firewall():
    """In the place of the one in ``tests/conftest.py``: the container's own rules."""
