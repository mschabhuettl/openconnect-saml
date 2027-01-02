"""Shared pytest fixtures for openconnect-saml tests."""

from __future__ import annotations

import os
import shutil
import subprocess

import pytest
import xdg.BaseDirectory

from openconnect_saml import once

os.environ["COVERAGE_PROCESS_START"] = ".coveragerc"


@pytest.fixture(autouse=False)
def _reset_structlog_context():
    """Placeholder for structlog context reset if ever needed."""
    yield


@pytest.fixture(autouse=True)
def _no_real_config(tmp_path_factory, monkeypatch):
    """Keep the tests away from the configuration of the person who runs them.

    pyxdg reads ``XDG_CONFIG_HOME`` when it is imported, so setting the variable in
    a test comes too late: an existing ``~/.config/openconnect-saml`` would be used.
    """
    directory = str(tmp_path_factory.mktemp("config"))
    monkeypatch.setattr(xdg.BaseDirectory, "xdg_config_home", directory)
    monkeypatch.setattr(xdg.BaseDirectory, "xdg_config_dirs", [directory])


@pytest.fixture(autouse=True)
def _no_real_state(tmp_path_factory, monkeypatch):
    """Keep the tests away from the sessions and the history of the person
    who runs them: a tunnel that is up must not change a result, and a test
    must not remove its record."""
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path_factory.mktemp("state")))


@pytest.fixture(autouse=True)
def _new_login_attempt():
    """Each test is a login attempt of its own: nothing was given out before it."""
    once.start()


@pytest.fixture
def terminal(monkeypatch):
    """A person at a terminal, who can open the address of a login in a browser."""
    monkeypatch.setattr("openconnect_saml.headless._has_terminal", lambda: True)


FIREWALL = ("iptables", "ip6tables", "pfctl")


def _name(word):
    return os.path.basename(word)


@pytest.fixture(autouse=True)
def _no_real_firewall(monkeypatch):
    """Keep the tests away from the firewall of the machine that runs them:
    a test that does not put its own answer in the place of ``iptables`` or
    ``pfctl`` must not ask the real one, with or without ``sudo``: for such a
    test the tool is not installed, on every machine. A stand-in script of
    that name in a folder of the test is not the real one, unless the real
    ``sudo`` would look for it: that one has a PATH of its own. Programs that
    a test starts are kept away by ``tests/integration/no_firewall.py``. The
    tests with real rules put their own fixture in the place of this one."""
    real = subprocess.run
    system = ("/usr/", "/sbin/", "/bin/", "/opt/")

    def run(command, *args, **kwargs):
        listed = isinstance(command, (list, tuple))
        words = [str(word) for word in command] if listed else str(command).split()
        path = (kwargs.get("env") or os.environ).get("PATH")

        def is_real(names):
            found = [shutil.which(word, path=path) for word in words if _name(word) in names]
            return any(not file or os.path.realpath(file).startswith(system) for file in found)

        asks = any(_name(word) in FIREWALL for word in words)
        if asks and (is_real(FIREWALL) or is_real(("sudo", "doas"))):
            raise FileNotFoundError(f"kept from the real firewall: {words}")
        return real(command, *args, **kwargs)

    monkeypatch.setattr(subprocess, "run", run)
