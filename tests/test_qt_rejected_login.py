"""The window of ``--browser qt`` against local login pages that reject what they get."""

from __future__ import annotations

import json
import os
import subprocess
import sys

import pytest

pytest.importorskip("PyQt6.QtWebEngineWidgets", exc_type=ImportError)

BUTTON = '<input type=submit id=idSIButton9 value="Sign in">'
OFF_SCREEN = "position: fixed; bottom: 0; right: 0; height: 0; width: 0; opacity: 0"


def microsoft_like(hidden):
    """User name and password on one page, then "Stay signed in?" on the next.
    Both have a password field that nobody sees."""
    return [
        f"<input type=email name=loginfmt><input type=password name=passwd style='{hidden}'>"
        f"{BUTTON}<script>var [user, password, button] = document.querySelectorAll('input');"
        "button.onclick = () => { if (user.type == 'hidden') { return true; }"
        " user.type = 'hidden'; password.style = ''; return false; };</script>",
        f"<p>Stay signed in?</p><input type=password name=passwd style='{hidden}'>"
        f"<input type=checkbox id=KmsiCheckboxField name=kmsi>{BUTTON}",
        "<p>Welcome</p>",
    ]


GOOD_LOGINS = {
    "field without a size": microsoft_like(OFF_SCREEN),
    "field moved off the screen": microsoft_like("position: absolute; left: -5000px"),
}
GOOD = [["pw-123"], ["on"]]

# For each login the pages it shows, one after the other; the last one again and again.
LOGINS = {
    "rejected password": [
        f"<input type=email name=loginfmt><input type=password name=passwd>{BUTTON}"
    ],
    "rejected one-time code": [f"<input name=otc id=idTxtBx_SAOTCC_OTC>{BUTTON}"],
    # As at Microsoft: the page for the user name has a password field nobody sees.
    "user name, then password": [
        f"<input type=email name=loginfmt><input type=password name=passwd style='{OFF_SCREEN}'>"
        f"{BUTTON}",
        f"<input type=password name=passwd>{BUTTON}",
        "<p>Welcome</p>",
    ],
    # The window asks several times before the page gets to answer once.
    "page that is busy": [
        f"<input type=email name=loginfmt><input type=password name=passwd>{BUTTON}<script>"
        "document.querySelector('input').addEventListener('input', () => {"
        " var t = performance.now(); while (performance.now() - t < 900); });</script>",
        "<p>Welcome</p>",
    ],
}

PROGRAM = """
import json, sys, threading, time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from PyQt6.QtCore import QTimer
from PyQt6.QtWebEngineCore import QWebEngineProfile
from PyQt6.QtWidgets import QApplication
from openconnect_saml.browser import webengine_process
from openconnect_saml.config import AutoFillRule, get_default_auto_fill_rules

logins = json.loads(sys.stdin.read())
posts = {name: [] for name in logins}
names = list(logins)

class Handler(BaseHTTPRequestHandler):
    def answer(self):
        name = names[int(self.path.strip("/"))]
        page = logins[name][min(len(posts[name]), len(logins[name]) - 1)]
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(f"<form method=post>{page}</form>".encode())

    do_GET = answer

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode())
        name = names[int(self.path.strip("/"))]
        posts[name].append(sorted(form.get("passwd", []) + form.get("otc", []) + form.get("kmsi", [])))
        self.answer()

    def log_message(self, *args):
        pass

class User:
    username = "user@example.com"
    password = "pw-123"
    totp = "123456"

webengine_process.code_expires = lambda: time.time() + 600
app = QApplication(sys.argv)
rules = [AutoFillRule(**rule) for rule in get_default_auto_fill_rules()["https://*"]]
windows = []
for number, name in enumerate(names):
    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    profile = QWebEngineProfile()
    web = webengine_process.WebBrowser({"http://127.0.0.1*": rules}, lambda update: None, profile)
    web.resize(400, 300)
    web.show()
    web.authenticate_at(f"http://127.0.0.1:{server.server_port}/{number}", User())
    windows.append((web, profile, server))

give_up = time.monotonic() + 60

def wait():
    # A login is over when the window refused the page, or when the last page is shown.
    over = all(
        web._refused or len(posts[name]) >= len(logins[name]) - 1 > 0
        for name, (web, _profile, _server) in zip(names, windows)
    )
    if over or time.monotonic() > give_up:
        # Time for what the pages would still send.
        QTimer.singleShot(4000, finish)
    else:
        QTimer.singleShot(200, wait)

def finish():
    finished.append(True)
    app.quit()

finished = []
wait()
app.exec()
refused = {name: sorted(kind for kind, _host in web._refused)
           for name, (web, _profile, _server) in zip(names, windows)}
print(json.dumps([posts, refused, bool(finished)]), flush=True)
"""


def run(logins, *options):
    env = {**os.environ, "QT_QPA_PLATFORM": "offscreen", "QTWEBENGINE_DISABLE_SANDBOX": "1"}
    result = subprocess.run(
        [sys.executable, "-c", PROGRAM, *options],
        input=json.dumps(logins),
        capture_output=True,
        text=True,
        timeout=120,
        env=env,
    )
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout.splitlines()[-1])


def test_password_and_code_go_to_a_host_once():
    posts, refused, _ = run({**LOGINS, **GOOD_LOGINS})
    # Every request with a form is here, also one without the password.
    assert posts == {
        "rejected password": [["pw-123"]],
        "rejected one-time code": [["123456"]],
        "user name, then password": [[], ["pw-123"]],
        "page that is busy": [["pw-123"]],
        **dict.fromkeys(GOOD_LOGINS, GOOD),
    }
    assert refused == {
        "rejected password": ["password"],
        "rejected one-time code": ["totp"],
        "user name, then password": [],
        "page that is busy": [],
        **dict.fromkeys(GOOD_LOGINS, []),
    }


def test_hidden_window_ends_the_login_when_the_page_asks_again():
    """With ``--browser-display-mode hidden`` nobody could enter the password."""
    name = "rejected password"
    posts, refused, waited_to_the_end = run({name: LOGINS[name]}, "-platform", "minimal")
    assert posts == {name: [["pw-123"]]}
    assert refused == {name: ["password"]}
    assert not waited_to_the_end


def test_hidden_window_goes_through_a_login_with_fields_nobody_sees():
    posts, refused, waited_to_the_end = run(GOOD_LOGINS, "-platform", "minimal")
    assert posts == dict.fromkeys(GOOD_LOGINS, GOOD)
    assert refused == dict.fromkeys(GOOD_LOGINS, [])
    assert waited_to_the_end
