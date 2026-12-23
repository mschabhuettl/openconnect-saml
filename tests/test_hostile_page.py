"""No login page gets the password or the one-time code a second time.

Each way of logging in meets ``hostile_page.HostilePage``: the site must have
seen each of the two in one request at most. That a login which is let in
still goes through is what the other tests of each way are for.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).parent))
from hostile_page import CODE, PASSWORD, HostilePage  # noqa: E402

from openconnect_saml.headless import HeadlessAuthenticator, HeadlessAuthError  # noqa: E402

# What a browser does by itself is not the program's to prevent.
IN_A_BROWSER = tuple(t for t in HostilePage.TRICKS if t != "redirect that repeats the request")


def user():
    return SimpleNamespace(
        username="user@example.com", password=PASSWORD, totp=CODE, totp_source="local"
    )


@pytest.mark.parametrize("seed", range(20))
def test_headless(seed):
    site = HostilePage(seed)
    login = HeadlessAuthenticator(credentials=user(), timeout=5)
    try:
        with pytest.raises((HeadlessAuthError, OSError)):
            login._auto_authenticate(site.url + "/", site.url + "/final", "token")
    finally:
        site.close()
    assert site.seen[PASSWORD] == ["POST /login1"]
    assert len(site.seen[CODE]) <= 1


QT = """
import json, sys, time
sys.path.insert(0, sys.argv.pop())
from hostile_page import HostilePage
from PyQt6.QtCore import QTimer
from PyQt6.QtWebEngineCore import QWebEngineProfile
from PyQt6.QtWidgets import QApplication
from openconnect_saml.browser import webengine_process
from openconnect_saml.config import AutoFillRule, get_default_auto_fill_rules

seeds, tricks, user = json.loads(sys.stdin.read())

class User:
    username, password, totp = user

webengine_process.code_expires = lambda: time.time() + 600
app = QApplication(sys.argv)
rules = [AutoFillRule(**rule) for rule in get_default_auto_fill_rules()["https://*"]]
sites, windows = [], []
for seed in seeds:
    site = HostilePage(seed, tricks)
    profile = QWebEngineProfile()
    web = webengine_process.WebBrowser({"http://*": rules}, lambda update: None, profile)
    web.resize(400, 300)
    web.show()
    web.authenticate_at(site.url + "/", User())
    sites.append(site)
    windows.append((web, profile))

QTimer.singleShot(40000, app.quit)
app.exec()
print(json.dumps([site.seen for site in sites]), flush=True)
"""


def test_qt_window():
    pytest.importorskip("PyQt6.QtWebEngineWidgets", exc_type=ImportError)
    env = {**os.environ, "QT_QPA_PLATFORM": "offscreen", "QTWEBENGINE_DISABLE_SANDBOX": "1"}
    seeds = list(range(6))
    result = subprocess.run(
        [sys.executable, "-c", QT, str(Path(__file__).parent)],
        input=json.dumps([seeds, IN_A_BROWSER, [user().username, PASSWORD, CODE]]),
        capture_output=True,
        text=True,
        timeout=120,
        env=env,
    )
    assert result.returncode == 0, result.stderr
    for seen in json.loads(result.stdout.splitlines()[-1]):
        assert seen[PASSWORD] == ["POST /login1"]
        assert len(seen[CODE]) <= 1


@pytest.mark.parametrize("seed", range(2))
def test_chromium(seed):
    from test_chrome_login_pages import _chromium_error

    from openconnect_saml.browser.chrome import ChromeBrowser

    error = _chromium_error()
    if error and os.environ.get("OPENCONNECT_SAML_NEED_CHROMIUM"):
        pytest.fail(f"Chromium does not start: {error}")
    if error:
        pytest.skip(f"Chromium does not start: {error}")

    async def run():
        async with ChromeBrowser(headless=True, timeout=5000) as browser:
            login = browser.authenticate_at(
                site.url + "/", user(), final_url=site.url + "/final", token_cookie_name="token"
            )
            with contextlib.suppress(asyncio.TimeoutError):
                await asyncio.wait_for(login, 60)

    site = HostilePage(seed, IN_A_BROWSER)
    try:
        asyncio.run(run())
    finally:
        site.close()
    assert site.seen[PASSWORD] == ["POST /login1"]
    assert len(site.seen[CODE]) <= 1
