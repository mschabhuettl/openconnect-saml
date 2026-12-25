"""The Qt window logs at the level of the program that started it."""

import logging
import subprocess
import sys

import pytest

pytest.importorskip("PyQt6.QtWebEngineWidgets", exc_type=ImportError)

from openconnect_saml.browser import webengine_process  # noqa: E402

CHILD = """
import logging, sys
from openconnect_saml.browser import webengine_process
webengine_process.configure_webengine_logger(int(sys.argv[1]))
logging.getLogger("urllib3.connectionpool").debug("Starting new HTTPS connection (1): host:443")
webengine_process.logger.debug("URL changed")
webengine_process.logger.info("Page loaded")
"""


@pytest.mark.parametrize("level", [logging.WARNING, logging.INFO, logging.DEBUG])
def test_window_takes_the_level_of_the_program(monkeypatch, level):
    monkeypatch.setattr(logging.getLogger(), "level", level)
    assert webengine_process.Process(None, "shown").log_level == level


@pytest.mark.parametrize(
    "level, shown",
    [
        (logging.INFO, ["Page loaded"]),
        (logging.DEBUG, ["Starting new HTTPS connection", "URL changed", "Page loaded"]),
        (logging.WARNING, []),
    ],
)
def test_window_says_no_more_than_was_asked_for(level, shown):
    result = subprocess.run(
        [sys.executable, "-c", CHILD, str(level)], capture_output=True, text=True, timeout=60
    )
    assert result.returncode == 0, result.stderr
    said = [
        line
        for line in ("Starting new HTTPS connection", "URL changed", "Page loaded")
        if line in result.stderr
    ]
    assert said == shown
