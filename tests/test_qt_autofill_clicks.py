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
QUESTION = """<input type=checkbox id=KmsiCheckboxField name=DontShowAgain>
        <input type=button id=idBtn_Back value=No>
        <input type=submit id=idSIButton9 data-report-event=Signin_Submit value=Yes><script>
        var [box, no, yes] = document.querySelectorAll("input");
        no.onclick = () => { log.push("no", box.checked); no.remove(); yes.remove(); };
        yes.onclick = () => { log.push("yes", box.checked); no.remove(); yes.remove();
            return false; };
        </script>"""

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
    # As Microsoft asks it: "Don't show this again", No, Yes.
    "stay signed in, as asked": QUESTION,
    "set: stay signed in, as asked": QUESTION,
    # The page takes its button for no away while it works on the answer.
    "stay signed in, no goes away": """<input type=checkbox id=KmsiCheckboxField name=DontShowAgain>
        <input type=button id=idBtn_Back value=No>
        <input type=submit id=idSIButton9 data-report-event=Signin_Submit value=Yes><script>
        var [box, no, yes] = document.querySelectorAll("input");
        no.onclick = () => { log.push("no", box.checked); no.remove(); };
        yes.onclick = () => { log.push("yes", box.checked); return false; };
        </script>""",
    # The page is busy for longer than a permit to click lasts.
    "stay signed in, busy page": """<input type=checkbox id=KmsiCheckboxField name=DontShowAgain>
        <input type=button id=idBtn_Back value=No>
        <input type=submit id=idSIButton9 data-report-event=Signin_Submit value=Yes><script>
        var [box, no, yes] = document.querySelectorAll("input");
        no.onclick = () => { log.push("no", box.checked); no.remove(); yes.remove(); };
        yes.onclick = () => { log.push("yes", box.checked); no.remove(); yes.remove();
            return false; };
        setTimeout(() => { var end = Date.now() + 2500; while (Date.now() < end) {} }, 600);
        </script>""",
    # A login form with that box and a button to go back is sent as before.
    "form with the box and back": f"""<input type=password name=passwd>
        <input type=checkbox id=KmsiCheckboxField><input type=button id=idBtn_Back value=Back>
        {BUTTON}<script>
        var [password, box, back, button] = document.querySelectorAll("input");
        back.onclick = () => {{ log.push("back"); }};
        button.onclick = () => {{ log.push(password.value); button.remove(); return false; }};
        </script>""",
    # A password field that is not of the type password.
    "form with the box and back, plain field": f"""<input name=passwd>
        <input type=checkbox id=KmsiCheckboxField><input type=button id=idBtn_Back value=Back>
        {BUTTON}<script>
        var [password, box, back, button] = document.querySelectorAll("input");
        back.onclick = () => {{ log.push("back"); }};
        button.onclick = () => {{ log.push(password.value); button.remove(); return false; }};
        </script>""",
    # A field for the code that the rules do not fill in: the user does.
    "form with the box and back, other field": f"""<input name=otc type=tel>
        <input type=checkbox id=KmsiCheckboxField><input type=button id=idBtn_Back value=Back>
        {BUTTON}<script>
        var [code, box, back, button] = document.querySelectorAll("input");
        back.onclick = () => {{ log.push("back"); }};
        button.onclick = () => {{ log.push("sent"); button.remove(); return false; }};
        </script>""",
    # Keycloak's field for the user name.
    "form with the box and back, of keycloak": """<form onsubmit="return false">
        <input id=username><input type=checkbox id=KmsiCheckboxField>
        <input type=button id=idBtn_Back value=Back><input type=submit id=kc-login></form><script>
        var [user, box, back, button] = document.querySelectorAll("input");
        back.onclick = () => { log.push("back"); };
        button.onclick = () => { log.push(user.value); button.remove(); };
        </script>""",
    # The id of No is that of "Back" on other screens of that login.
    "back on another screen": f"""<input type=email><input type=button id=idBtn_Back value=Back>
        {BUTTON}<script>
        var [email, back, button] = document.querySelectorAll("input");
        back.onclick = () => {{ log.push("back"); }};
        button.onclick = () => {{ log.push(email.value); button.remove(); return false; }};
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
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from PyQt6.QtCore import QTimer
from PyQt6.QtWebEngineCore import QWebEngineProfile
from PyQt6.QtWidgets import QApplication
from openconnect_saml.browser import webengine_process
from openconnect_saml.config import Config

# As the program takes them from the configuration.
without, set_to_yes = Config(), Config(stay_signed_in=True)
webengine_process.code_expires = lambda: time.time() + 60
user = SimpleNamespace(username="user", password="secret", totp="123456")
pages, expected = json.loads(sys.stdin.read())

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        html = list(pages.values())[int(self.path.strip("/"))]
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(("<script>var log = [];</script>" + html).encode())

    def log_message(self, *args):
        pass

server = HTTPServer(("127.0.0.1", 0), Handler)
threading.Thread(target=server.serve_forever, daemon=True).start()
app = QApplication(sys.argv)
views, profiles, result = [], [], {}
give_up = time.monotonic() + 45
EXTRA = 8000  # ms: longer than the pause between two clicks on a page
for number, name in enumerate(pages):
    # Each page in a window of the program, which fills it in and clicks.
    profiles.append(QWebEngineProfile())
    cfg = set_to_yes if name.startswith("set: ") else without
    view = webengine_process.WebBrowser(
        {"http://127.0.0.1*": cfg.fill_rules()["https://*"]},
        lambda update: None,
        profiles[-1],
        cfg.answers_stay_signed_in,
    )
    views.append(view)
    view.resize(400, 300)
    view.show()
    view.authenticate_at(f"http://127.0.0.1:{server.server_port}/{number}", user)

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
        QTimer.singleShot(EXTRA, lambda: (collect_last(), None))

def collect_last():
    # Once more after a while: what a page got that should have got nothing more.
    global done
    def done(name, log):
        result[name] = json.loads(log)
        if len(result) == len(pages):
            print(json.dumps(result), flush=True)
            app.quit()
    collect()

QTimer.singleShot(3000, collect)
app.exec()
"""


def test_clicks_on_login_pages():
    expected = {
        "button drawn again": ["click", "click"],
        "one button for two steps": ["user", "secret"],
        "stay signed in": [True],
        "stay signed in, as asked": ["no", False],
        "set: stay signed in, as asked": ["yes", False],
        "stay signed in, no goes away": ["no", False],
        "stay signed in, busy page": ["no", False],
        "form with the box and back": ["secret"],
        "form with the box and back, plain field": ["secret"],
        "form with the box and back, other field": ["sent"],
        "form with the box and back, of keycloak": ["user"],
        "back on another screen": ["user"],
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
    # How "Stay signed in?" was answered is said once for each page that asks.
    said = result.stdout + result.stderr
    assert said.count("stay signed in. The answer is no.") == 3
    assert said.count("its button for no was not found") == 1
    assert said.count("and also a field of the login") == 4
