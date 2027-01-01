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


@pytest.fixture(autouse=True)
def _no_real_firewall(monkeypatch):
    """Keep the tests away from the firewall of the machine that runs them:
    a test that does not put its own answer in the place of ``iptables`` or
    ``pfctl`` must not ask the real one, with or without ``sudo``: for such a
    test the tool is not installed, on every machine. A stand-in script of
    that name in a folder of the test is not the real one. The tests with
    real rules run in a network namespace of their own and say so."""
    if os.environ.get("OPENCONNECT_SAML_NETNS"):
        return
    real = subprocess.run
    system = ("/usr/", "/sbin/", "/bin/", "/opt/")

    def run(command, *args, **kwargs):
        words = [str(word) for word in command] if isinstance(command, (list, tuple)) else []
        path = (kwargs.get("env") or os.environ).get("PATH")
        found = [shutil.which(word, path=path) or "" for word in words[:2]]
        asks = any(
            os.path.basename(word) in ("iptables", "ip6tables", "pfctl") for word in words[:2]
        )
        if asks and found and os.path.realpath(found[0]).startswith(system):
            raise FileNotFoundError(f"kept from the real firewall: {words}")
        return real(command, *args, **kwargs)

    monkeypatch.setattr(subprocess, "run", run)
