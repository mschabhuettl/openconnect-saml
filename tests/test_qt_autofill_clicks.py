"""The autofill script of the Qt browser, run by Qt itself on copies of login pages."""

from __future__ import annotations

import json
import os
import subprocess
import sys

import pytest

pytest.importorskip("PyQt6.QtWebEngineWidgets", exc_type=ImportError)

BUTTON = '<input type=submit id=idSIButton9 data-report-event=Signin_Submit value="Next">'

# Each page collects what was submitted in "log".
PAGES = {
    # Entra draws the button again while it works on the first click.
    "button drawn again": f"""<input type=email><span id=b></span><script>
        var last = -Infinity;
        function draw() {{
            b.innerHTML = '{BUTTON}';
            b.firstChild.onclick = () => {{
                var now = performance.now();
                log.push(now - last > 4900 ? "click" : "too early");
                last = now;
                if (log.length < 2) {{ draw(); }} else {{ b.remove(); }}
                return false;
            }};
        }}
        draw();</script>""",
    "one button for two steps": f"""<input type=email><input name=passwd style="display: none">
        {BUTTON}<script>
        var [email, password, button] = document.querySelectorAll("input");
        button.onclick = () => {{
            if (email.isConnected) {{
                log.push(email.value); email.remove(); password.style.display = "";
            }} else if (password.isConnected) {{ log.push(password.value); password.remove(); }}
            return false;
        }};</script>""",
    "stay signed in": """<input type=checkbox id=KmsiCheckboxField>
        <input type=submit id=idSIButton9><script>
        var [box, button] = document.querySelectorAll("input");
        button.onclick = () => { log.push(box.checked); button.remove(); return false; };
        </script>""",
    "one-time code": f"""<input id=idTxtBx_SAOTCC_OTC>{BUTTON}<script>
        var [code, button] = document.querySelectorAll("input");
        button.onclick = () => {{ log.push(code.value); button.remove(); return false; }};
        </script>""",
    "button drawn again after input": f"""<input id=idTxtBx_SAOTCC_OTC><span id=b></span><script>
        var code = document.querySelector("input");
        function draw() {{
            b.innerHTML = '{BUTTON}';
            b.firstChild.onclick = () => {{ log.push(code.value); b.remove(); return false; }};
        }}
        draw(); code.oninput = draw;</script>""",
    "wrong password": f"""<div id=passwordError></div><input name=passwd>{BUTTON}<script>
        document.querySelectorAll("input")[1].onclick = () => {{ log.push("click"); return false; }};
        </script>""",
}

PROGRAM = """
import json, sys, time
from types import SimpleNamespace
from PyQt6.QtCore import QTimer
from PyQt6.QtWebEngineWidgets import QWebEngineView
from PyQt6.QtWidgets import QApplication
from openconnect_saml.browser import webengine_process
from openconnect_saml.browser.webengine_process import get_selectors
from openconnect_saml.config import AutoFillRule, get_default_auto_fill_rules

rules = [AutoFillRule(**rule) for rule in get_default_auto_fill_rules()["https://*"]]
webengine_process.code_expires = lambda: time.time() + 60
user = SimpleNamespace(username="user", password="secret", totp="123456")
# The window lets the page have the password and the code, see test_qt_rejected_login.
released = "window.autoFillState = {last: -Infinity, released: {password: true, totp: true}};"
script = released + "function fill() {" + get_selectors(rules, user) + "} fill(); setInterval(fill, 1000);"
app = QApplication(sys.argv)
views, result = [], {}
pages, expected = json.loads(sys.stdin.read())
give_up = time.monotonic() + 45
for name, html in pages.items():
    view = QWebEngineView()
    views.append(view)
    view.resize(400, 300)
    view.show()
    view.loadFinished.connect(lambda ok, view=view: view.page().runJavaScript(script))
    view.setHtml("<script>var log = [];</script>" + html)

LOG = "JSON.stringify(window.log ?? [])"  # nothing while the page still loads

def collect():
    result.clear()
    for name, view in zip(pages, views):
        view.page().runJavaScript(LOG, lambda log, name=name: done(name, log))

def done(name, log):
    result[name] = json.loads(log)
    if len(result) < len(pages):
        return
    waiting = any(len(result[name]) < len(expected[name]) for name in pages)
    if waiting and time.monotonic() < give_up:
        QTimer.singleShot(500, collect)
    else:
        print(json.dumps(result), flush=True)
        app.quit()

QTimer.singleShot(3000, collect)
app.exec()
"""


def test_clicks_on_login_pages():
    expected = {
        "button drawn again": ["click", "click"],
        "one button for two steps": ["user", "secret"],
        "stay signed in": [True],
        "one-time code": ["123456"],
        "button drawn again after input": ["123456"],
        "wrong password": [],
    }
    env = {**os.environ, "QT_QPA_PLATFORM": "offscreen", "QTWEBENGINE_DISABLE_SANDBOX": "1"}
    result = subprocess.run(
        [sys.executable, "-c", PROGRAM],
        input=json.dumps([PAGES, expected]),
        capture_output=True,
        text=True,
        timeout=90,
        env=env,
    )
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout.splitlines()[-1]) == expected
