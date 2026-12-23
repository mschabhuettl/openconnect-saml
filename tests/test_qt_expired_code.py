"""The Qt browser gets a new one-time code if the one from the start has expired."""

from __future__ import annotations

import json
import os
import subprocess
import sys

import pytest

pytest.importorskip("PyQt6.QtWebEngineWidgets", exc_type=ImportError)

PROGRAM = """
import json, sys, threading, time
from http.server import BaseHTTPRequestHandler, HTTPServer
from types import SimpleNamespace
from PyQt6.QtCore import QTimer
from PyQt6.QtWebEngineCore import QWebEngineProfile
from PyQt6.QtWidgets import QApplication
from openconnect_saml.browser import webengine_process
from openconnect_saml.config import AutoFillRule, get_default_auto_fill_rules

code_expires = webengine_process.code_expires
codes = json.loads(sys.argv[1])
last_code = codes[-1]
asked = []
# Five seconds before a code expires: time enough for the click. And ahead
# of the clock in the page.
now = [time.time() // 30 * 30 + 3625]

class User:
    username = "user"
    password = "secret"

    @property
    def totp(self):
        asked.append(1)
        code = codes.pop(0)
        if code == "slow":
            now[0] += 6  # The code expires before it arrives.
        return code

PAGE = b'''<input id=idTxtBx_SAOTCC_OTC><input type=submit id=idSIButton9><script>
var [code, button] = document.querySelectorAll("input");
button.onclick = () => { document.title += code.value + ";"; return false; };
</script>'''

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(PAGE)

    def log_message(self, *args):
        pass

server = HTTPServer(("127.0.0.1", 0), Handler)
threading.Thread(target=server.serve_forever, daemon=True).start()

app = QApplication(sys.argv[:1])
profile = QWebEngineProfile()
rules = [AutoFillRule(**rule) for rule in get_default_auto_fill_rules()["https://*"]]
web = webengine_process.WebBrowser({"http://127.0.0.1*": rules}, lambda update: None, profile)
web.resize(400, 300)
web.show()
webengine_process.code_expires = lambda: 0  # The code from the start is old.
web.authenticate_at(f"http://127.0.0.1:{server.server_port}/", User())
webengine_process.code_expires = code_expires
webengine_process.time = SimpleNamespace(time=lambda: now[0])

give_up = time.monotonic() + 45

def wait():
    # All codes are fetched. Give the page time to use the last one.
    if codes and time.monotonic() < give_up:
        QTimer.singleShot(200, wait)
    else:
        QTimer.singleShot(2500, collect)

def collect():
    web.page().runJavaScript("document.title + '|' + code.value", done)

def done(result):
    if last_code and not result.startswith(last_code) and time.monotonic() < give_up:
        QTimer.singleShot(200, collect)
        return
    print(json.dumps([result, len(asked)]), flush=True)
    app.quit()

wait()
app.exec()
"""


@pytest.mark.parametrize(
    "codes, expected",
    [
        (["111111", "222222"], ["222222;|222222", 2]),
        (["111111", "slow", "333333"], ["333333;|333333", 3]),
        # Without a new code, the field is left to the user and nothing is submitted.
        (["111111", None], ["|", 2]),
    ],
)
def test_expired_code(codes, expected):
    env = {**os.environ, "QT_QPA_PLATFORM": "offscreen", "QTWEBENGINE_DISABLE_SANDBOX": "1"}
    result = subprocess.run(
        [sys.executable, "-c", PROGRAM, json.dumps(codes)],
        capture_output=True,
        text=True,
        timeout=90,
        env=env,
    )
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout.splitlines()[-1]) == expected
