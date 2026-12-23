"""The unit of ``service install`` under a real systemd.

The unit text comes from ``generate_unit``; it runs in the systemd of the
user, against the mock gateway. Skipped where there is no such systemd; with
``OPENCONNECT_SAML_NEED_SYSTEMD=1`` that is a failure.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import time
import uuid
from pathlib import Path

import pytest

from openconnect_saml.service import generate_unit

from .mock_saml_gateway import MockGateway

PASSWORD = "dummy-password"
REPO = Path(__file__).resolve().parents[2]
# Not set in every shell, for example not under cron or in CI.
RUNTIME_DIR = os.environ.get("XDG_RUNTIME_DIR") or f"/run/user/{os.getuid()}"
ENVIRONMENT = {**os.environ, "XDG_RUNTIME_DIR": RUNTIME_DIR}


def _systemctl(*args):
    return subprocess.run(
        ["systemctl", "--user", *args], capture_output=True, text=True, env=ENVIRONMENT
    )


@pytest.fixture(scope="module", autouse=True)
def systemd():
    usable = (
        sys.platform == "linux"
        and shutil.which("systemctl")
        and _systemctl("show-environment").returncode == 0
    )
    if usable:
        return
    if os.environ.get("OPENCONNECT_SAML_NEED_SYSTEMD"):
        pytest.fail("No systemd of the user to run the unit in")
    pytest.skip("No systemd of the user to run the unit in")


class Unit:
    """A generated unit, installed for this run only and with the test's environment."""

    def __init__(self, tmp_path, gateway, *options, edit=lambda text: text):
        self.name = f"openconnect-saml-test-{uuid.uuid4().hex[:12]}.service"
        self.dir = Path(RUNTIME_DIR) / "systemd" / "user"
        self.gateway = gateway
        text = generate_unit(
            gateway.url,
            user="alice@example.com",
            user_mode=True,
            extra_args=" ".join(["--no-totp", "--no-cert-check", "--no-history", *options]),
        )

        # The password comes from a keyring, as in a real unit: here a fixed one.
        (tmp_path / "fixed_keyring.py").write_text(
            "from keyring.backend import KeyringBackend\n\n\n"
            "class Keyring(KeyringBackend):\n"
            "    priority = 1\n\n"
            "    def get_password(self, service, username):\n"
            f"        return {PASSWORD!r}\n\n"
            "    def set_password(self, service, username, password):\n"
            "        pass\n"
        )
        # An ``openconnect`` whose tunnel is lost at once.
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        (bin_dir / "openconnect").write_text("#!/bin/sh\nexit 1\n")
        (bin_dir / "openconnect").chmod(0o755)

        environment = {
            "PATH": f"{bin_dir}:/usr/bin:/bin",
            "PYTHONPATH": f"{REPO}:{tmp_path}",
            "PYTHON_KEYRING_BACKEND": "fixed_keyring.Keyring",
            "XDG_CONFIG_HOME": tmp_path / "config",
            "XDG_STATE_HOME": tmp_path / "state",
            "XDG_CACHE_HOME": tmp_path / "cache",
        }
        drop_in = self.dir / f"{self.name}.d"
        drop_in.mkdir(parents=True)
        (self.dir / self.name).write_text(edit(text))
        (drop_in / "test.conf").write_text(
            "[Service]\nRestartSec=1\n"
            + "".join(f"Environment={key}={value}\n" for key, value in environment.items())
        )
        _systemctl("daemon-reload")

    def start(self):
        result = _systemctl("start", self.name)
        assert result.returncode == 0, result.stderr

    def show(self) -> dict[str, str]:
        properties = "ActiveState,SubState,NRestarts,ExecMainStatus"
        lines = _systemctl("show", self.name, "-p", properties).stdout.splitlines()
        return dict(line.split("=", 1) for line in lines)

    def wait_for(self, condition, seconds=60):
        """Wait until ``condition`` holds for the state of the unit, and return it."""
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            state = self.show()
            if condition(state):
                return state
            time.sleep(0.2)
        log = subprocess.run(
            ["journalctl", "--user", "-u", self.name, "-n", "30", "--no-pager"],
            capture_output=True,
            text=True,
            env=ENVIRONMENT,
        ).stdout
        pytest.fail(f"The unit did not get there: {self.show()}\n{log}")

    def password_posts(self) -> int:
        sent = f"passwd={PASSWORD}".encode()
        return sum(sent in request["body"] for request in self.gateway.request_log)

    def remove(self):
        _systemctl("stop", self.name)
        _systemctl("reset-failed", self.name)
        shutil.rmtree(self.dir / f"{self.name}.d")
        (self.dir / self.name).unlink()
        _systemctl("daemon-reload")


@pytest.fixture
def unit(tmp_path):
    units = []

    def make(gateway, *options, **kwargs):
        units.append(Unit(tmp_path, gateway, *options, **kwargs))
        return units[-1]

    yield make
    for made in units:
        made.remove()


def _without_the_rule(text):
    lines = [line for line in text.splitlines() if "RestartPreventExitStatus" not in line]
    assert len(lines) < len(text.splitlines())
    return "\n".join(lines) + "\n"


@pytest.mark.integration
def test_refused_login_is_tried_once(unit):
    with MockGateway(refuse_login=True) as gateway:
        refused = unit(gateway)
        refused.start()
        state = refused.wait_for(lambda s: s["ActiveState"] == "failed")
        assert state == {
            "ActiveState": "failed",
            "SubState": "failed",
            "NRestarts": "0",
            "ExecMainStatus": "27",
        }
        assert refused.password_posts() == 1


@pytest.mark.integration
def test_without_the_rule_systemd_would_try_again(unit):
    """The test above is worth something: the same unit without the new line."""
    with MockGateway(refuse_login=True) as gateway:
        old = unit(gateway, edit=_without_the_rule)
        old.start()
        old.wait_for(lambda s: int(s["NRestarts"]) >= 1 and old.password_posts() >= 2)


@pytest.mark.integration
def test_lost_tunnel_starts_the_unit_again(unit):
    with MockGateway() as gateway:
        lost = unit(gateway, "--no-sudo", "--max-retries", "1")
        lost.start()
        lost.wait_for(lambda s: int(s["NRestarts"]) >= 1 and lost.password_posts() >= 2)
