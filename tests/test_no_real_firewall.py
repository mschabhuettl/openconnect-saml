"""The tests must not reach the firewall of the machine that runs them."""

from __future__ import annotations

import subprocess
import sys

import pytest

posix = pytest.mark.skipif(sys.platform == "win32", reason="Scripts for a shell")


@pytest.mark.parametrize(
    "command",
    [
        ["iptables", "-S"],
        ["/usr/sbin/iptables", "-S"],
        ["sudo", "iptables", "-S"],
        ["sudo", "-n", "iptables", "-S"],
        ["/usr/bin/sudo", "-n", "/usr/sbin/ip6tables", "-S"],
        ["doas", "-n", "pfctl", "-sr"],
        "sudo -n iptables -S",
    ],
)
def test_a_question_to_the_real_one_is_refused(command):
    with pytest.raises(FileNotFoundError, match="kept from the real firewall"):
        subprocess.run(command, shell=isinstance(command, str))


@posix
def test_a_stand_in_of_the_test_is_run(monkeypatch, tmp_path):
    script = tmp_path / "iptables"
    script.write_text("#!/bin/sh\necho stand-in\n")
    script.chmod(0o755)
    monkeypatch.setenv("PATH", str(tmp_path))
    assert subprocess.run(["iptables"], capture_output=True, text=True).stdout == "stand-in\n"


@posix
def test_the_real_sudo_does_not_get_a_stand_in(monkeypatch, tmp_path):
    script = tmp_path / "iptables"
    script.write_text("#!/bin/sh\n")
    script.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}:/usr/bin:/bin")
    with pytest.raises(FileNotFoundError):
        subprocess.run(["sudo", "-n", "iptables", "-S"])


@posix
def test_a_program_that_a_test_starts_finds_only_stand_ins():
    from tests.integration.no_firewall import NAMES, environment

    for name in NAMES:
        # Through the shell, so that the fixture does not see the name.
        result = subprocess.run(
            ["/bin/sh", "-c", 'exec "$NAME" -S'],
            env={**environment(), "NAME": name},
            capture_output=True,
            text=True,
        )
        assert result.returncode == 1
        assert "kept from the real firewall" in result.stderr


@posix
def test_doctor_as_a_program_of_its_own_asks_the_stand_in(tmp_path):
    from tests.integration.no_firewall import environment

    result = subprocess.run(
        [sys.executable, "-m", "openconnect_saml.cli", "doctor"],
        env={**environment(), "OPENCONNECT_SAML_CONFIG": str(tmp_path / "config.toml")},
        capture_output=True,
        text=True,
    )
    line = next(line for line in result.stdout.splitlines() if "Kill-switch state" in line)
    assert any(text in line for text in ("kept from", "not installed", "Linux and macOS only")), (
        line
    )
