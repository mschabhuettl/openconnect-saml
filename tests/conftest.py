"""Shared pytest fixtures for openconnect-saml tests."""

from __future__ import annotations

import os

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
