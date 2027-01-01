"""The Qt window logs at the level of the program that started it."""

import logging
import subprocess
import sys
from unittest.mock import MagicMock

import pytest
import structlog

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


def test_level_reaches_the_window(monkeypatch):
    class Reached(Exception):
        pass

    def configure(level):
        raise Reached(level)

    monkeypatch.setattr(logging.getLogger(), "level", logging.ERROR)
    monkeypatch.setattr(webengine_process, "configure_webengine_logger", configure)
    with pytest.raises(Reached, match=str(logging.ERROR)):
        webengine_process.Process(None, "shown").run()


def test_first_lines_of_the_window_leave_out_what_follows_the_question_mark(monkeypatch):
    for name in ("configure_webengine_logger", "QApplication", "QWebEngineProfile", "QTimer"):
        monkeypatch.setattr(webengine_process, name, MagicMock())
    monkeypatch.setattr(webengine_process, "WebBrowser", MagicMock())
    monkeypatch.setattr(webengine_process.signal, "signal", MagicMock())
    monkeypatch.setattr(webengine_process.config, "load", MagicMock())
    monkeypatch.setattr(webengine_process.sys, "exit", MagicMock())
    window = webengine_process.Process(None, "shown")
    window._commands = MagicMock()
    window._commands.get.return_value = webengine_process.StartupInfo(
        "https://gw.example/login?SAMLRequest=s3cr3t", None
    )
    with structlog.testing.capture_logs() as lines:
        window.run()
    assert {
        "event": "Loading page",
        "url": "https://gw.example/login",
        "log_level": "info",
    } in lines
    assert "s3cr3t" not in str(lines)


def test_console_line_leaves_out_what_follows_the_question_mark():
    with structlog.testing.capture_logs() as lines:
        webengine_process.WebBrowser._log_js_console(
            1, "msg", 3, "https://idp.example/sso?SAMLRequest=s3cr3t"
        )
    assert lines[0]["source"] == "https://idp.example/sso"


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


def test_lines_of_the_window_show_no_query_whoever_wrote_them():
    child = CHILD + (
        "webengine_process.logger.error('failed', error='for url: https://idp.example/a?b=s3cr3t')\n"
        "logging.getLogger('urllib3.connectionpool').error('\"GET /a?b=s3cr3t HTTP/1.1\" 500 0')\n"
    )
    result = subprocess.run(
        [sys.executable, "-c", child, str(logging.INFO)], capture_output=True, text=True, timeout=60
    )
    assert result.returncode == 0, result.stderr
    assert "https://idp.example/a" in result.stderr and '"GET /a HTTP/1.1"' in result.stderr
    assert "s3cr3t" not in result.stderr


def test_error_nobody_caught_ends_the_window_and_shows_no_query():
    child = (
        "from openconnect_saml.browser import webengine_process\n"
        "import sys\n"
        "try:\n"
        "    raise ValueError('https://idp.example/a?b=s3cr3t')\n"
        "except ValueError:\n"
        "    webengine_process._show_and_end(*sys.exc_info())\n"
    )
    result = subprocess.run(
        [sys.executable, "-c", child], capture_output=True, text=True, timeout=60
    )
    assert result.returncode == -6
    assert "ValueError: https://idp.example/a" in result.stderr and "s3cr3t" not in result.stderr


def test_window_sets_that_end(monkeypatch):
    for name in ("configure_webengine_logger", "QApplication", "QWebEngineProfile", "QTimer"):
        monkeypatch.setattr(webengine_process, name, MagicMock())
    monkeypatch.setattr(webengine_process, "WebBrowser", MagicMock())
    monkeypatch.setattr(webengine_process.signal, "signal", MagicMock())
    monkeypatch.setattr(webengine_process.config, "load", MagicMock())
    monkeypatch.setattr(webengine_process.sys, "exit", MagicMock())
    monkeypatch.setattr(sys, "excepthook", sys.excepthook)
    window = webengine_process.Process(None, "shown")
    window._commands = MagicMock()
    window._commands.get.return_value = webengine_process.StartupInfo("https://gw.example/", None)
    window.run()
    assert sys.excepthook is webengine_process._show_and_end
