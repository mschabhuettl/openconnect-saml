"""The window of ``--browser qt`` against local login pages that reject what they get."""

from __future__ import annotations

import json
import os
import subprocess
import sys

import pytest

pytest.importorskip("PyQt6.QtWebEngineWidgets", exc_type=ImportError)

from tests.keycloak_frames import KEYCLOAK_FRAMES, question_as_asked  # noqa: E402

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
    # The page stays after the password and asks its next question.
    "one page for all steps": [
        f"<input type=email name=loginfmt><input type=password name=passwd>{BUTTON}"
        "<span id=more></span><script>"
        "var [user, password, button] = document.querySelectorAll('input');"
        "button.onclick = () => { if (!password.isConnected) { return true; }"
        " fetch(location.href, {method: 'POST', body: 'passwd=' + password.value});"
        " user.remove(); password.remove();"
        " more.innerHTML = 'Stay signed in? <input type=checkbox id=KmsiCheckboxField name=kmsi>';"
        " return false; };</script>",
        "<p>Welcome</p>",
        "<p>Welcome</p>",
    ],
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
import json, os, sys, threading, time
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
        posts[name].append(sorted(
            value for field in FIELDS for value in form.get(field, [])
        ))
        self.answer()

    def log_message(self, *args):
        pass

FIELDS = (
    "passwd", "otc", "kmsi", "password", "otp", "trusted-device", "accept", "cancel",
    "trusted-device-name", "trusted-check",
)
given = []

class User:
    username = "user@example.com"
    password = None if os.environ.get("NO_PASSWORD") else "pw-123"
    totp_source = "2fauth"

    @property
    def totp(self):
        given.append(f"{123456 + len(given)}" if len(given) < codes else None)
        return given[-1]

# With arguments: a code is only good for so many seconds, and there are only so many.
timed = len(sys.argv) > 2 and sys.argv[-1][0].isdigit()
codes = int(sys.argv.pop()) if timed else 1000
good_for = float(sys.argv.pop()) if timed else 600
webengine_process.code_expires = lambda: time.time() + good_for
webengine_process.HIDDEN_WAIT = float(os.environ.get("HIDDEN_WAIT", webengine_process.HIDDEN_WAIT))
app = QApplication(sys.argv)
built_in = get_default_auto_fill_rules(trust_device=bool(os.environ.get("TRUST_DEVICE")))
rules = [AutoFillRule(**rule) for rule in built_in["https://*"]]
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
        web._stopped or len(posts[name]) >= len(logins[name]) - 1 > 0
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
refused = {name: bool(web._stopped) for name, (web, _profile, _server) in zip(names, windows)}
print(json.dumps([posts, refused, bool(finished), given]), flush=True)
"""


def run(logins, *options, **env):
    env = {**os.environ, "QT_QPA_PLATFORM": "offscreen", "QTWEBENGINE_DISABLE_SANDBOX": "1", **env}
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


def keycloak_like(first, second, tag, login_tag, ids="kc-trusted-device-", theme=None):
    """Password, one-time code and "Trust this device?" as Keycloak asks them.
    With ``theme`` inside what Keycloak's templates put around every page."""

    def framed(page):
        if not theme:
            return page
        # The harness puts a page into a form: the frame goes around that form.
        before, after = KEYCLOAK_FRAMES[theme]
        return f"</form>{before}<form method=post>{page}</form>{after}<form>"

    def element(answer):
        attrs = f"type=submit id={ids}{answer} name=trusted-device value={answer}"
        return f"<input {attrs}>" if tag == "input" else f"<button {attrs}>{answer}</button>"

    if login_tag == "input":
        go = '<input type=submit id=kc-login name=login value="Sign In">'
    else:
        go = "<button type=submit id=kc-login name=login>Sign In</button>"
    return [
        framed(
            f"<input id=username name=username><input id=password name=password type=password>{go}"
        ),
        framed(f"<input id=otp name=otp autocomplete=one-time-code>{go}"),
        framed(f"<p>Trust this device?</p>{element(first)}{element(second)}"),
        "<p>Welcome</p>",
    ]


KEYCLOAK_LOGINS = {
    "yes first, inputs": keycloak_like("yes", "no", "input", "input"),
    "no first, buttons": keycloak_like("no", "yes", "button", "button"),
    "yes first, buttons": keycloak_like("yes", "no", "button", "input"),
    "no first, inputs": keycloak_like("no", "yes", "input", "button"),
    "frame of the base theme": keycloak_like("yes", "no", "input", "input", theme="base"),
    "frame of v2": keycloak_like("yes", "no", "button", "button", theme="v2"),
}


@pytest.mark.parametrize("trust", [False, True])
def test_keycloak_like_login_goes_through_with_the_answer_asked_for(trust):
    env = {"TRUST_DEVICE": "1"} if trust else {}
    posts, refused, _, given = run(KEYCLOAK_LOGINS, **env)
    for name in KEYCLOAK_LOGINS:
        password, code, answer = posts[name]
        assert password == ["pw-123"], name
        assert len(code) == 1 and code[0] in given, name
        assert answer == ["yes" if trust else "no"], name
    assert not any(refused.values())
    assert len(given) == len(KEYCLOAK_LOGINS)  # each window asked for one code


def test_keycloak_pages_that_are_not_the_login_get_no_click():
    """Keycloak gives the id of its login button to "Yes" on other pages, and
    a code that is not saved is for the user to type."""
    login_page, code_page, _, welcome = keycloak_like("yes", "no", "input", "input")
    consent = (
        "<p>Grant access?</p><input type=submit id=kc-login name=accept value=Yes>"
        "<input type=submit id=kc-cancel name=cancel value=No>"
    )
    posts, refused, _, given = run(
        {
            "consent": [login_page, consent, welcome],
            "no code saved": [login_page, code_page, welcome],
        },
        "600",
        "0",
    )
    assert set(given) <= {None}
    assert not any(refused.values())
    assert posts == {"consent": [["pw-123"]], "no code saved": [["pw-123"]]}


def test_field_nobody_sees_does_not_hold_up_a_login_without_a_password():
    """The page for the user name is sent on. The one that shows the field
    for the password is the user's."""
    name = "user name, then password"
    posts, refused, _, _ = run({name: LOGINS[name]}, NO_PASSWORD="1")
    assert posts == {name: [[]]}
    assert refused == {name: False}


def test_field_nobody_sees_that_holds_a_value_gets_no_click_without_a_password():
    """What the user typed is carried on by the next page: it is not sent again."""
    name = "password carried on"
    page = f"<p>Stay signed in?</p><input type=password name=passwd value=typed style='{OFF_SCREEN}'>{BUTTON}"
    empty = page.replace(" value=typed", "")
    posts, refused, _, _ = run(
        {name: [page, "<p>Welcome</p>"], "empty": [empty, "<p>Welcome</p>"]}, NO_PASSWORD="1"
    )
    assert posts == {name: [], "empty": [[]]}  # one click on the page whose field is empty
    assert not any(refused.values())


def test_login_without_a_code_page_does_not_ask_for_a_code():
    name = "one page for all steps"
    posts, _, _, given = run({name: GOOD_LOGINS[name]})
    assert posts[name] == GOOD
    assert given == []


@pytest.mark.parametrize("trust", [False, True])
def test_question_as_it_is_asked_gets_only_its_answer(trust):
    name = "a name, a box and three buttons"
    login_page, code_page, _, welcome = keycloak_like("yes", "no", "input", "input")
    question = f"</form>{question_as_asked(action='')}<form>"
    env = {"TRUST_DEVICE": "1"} if trust else {}
    posts, refused, _, _ = run({name: [login_page, code_page, question, welcome]}, **env)
    assert posts[name][0] == ["pw-123"]
    assert posts[name][2:] == [["y1" if trust else "n0"]]
    assert refused == {name: False}


def test_question_with_other_buttons_is_left_alone():
    name = "other ids"
    posts, _, _, _ = run({name: keycloak_like("yes", "no", "input", "input", ids="other-")})
    assert len(posts[name]) == 2  # the password and the code, no answer


def test_password_and_code_go_to_a_host_once():
    posts, refused, _, given = run({**LOGINS, **GOOD_LOGINS})
    # One request with one of the codes that the windows were given.
    assert posts.pop("rejected one-time code") in [[[code]] for code in given]
    # Every request with a form is here, also one without the password.
    assert posts == {
        "rejected password": [["pw-123"]],
        "user name, then password": [[], ["pw-123"]],
        "page that is busy": [["pw-123"]],
        **dict.fromkeys(GOOD_LOGINS, GOOD),
    }
    assert refused == {
        "rejected password": True,
        "rejected one-time code": True,
        "user name, then password": False,
        "page that is busy": False,
        **dict.fromkeys(GOOD_LOGINS, False),
    }


def test_hidden_window_ends_the_login_when_the_page_asks_again():
    """With ``--browser-display-mode hidden`` nobody could enter the password."""
    name = "rejected password"
    posts, refused, waited_to_the_end, _ = run({name: LOGINS[name]}, "-platform", "minimal")
    assert posts == {name: [["pw-123"]]}
    assert refused == {name: True}
    assert not waited_to_the_end


# The page that waits loads itself again every second, as many do.
MESSAGE = {
    "password, then only a message": [
        f"<input type=email name=loginfmt><input type=password name=passwd>{BUTTON}",
        "<meta http-equiv=refresh content=1><p>Approve the request on your phone.</p>",
        "<p>Welcome</p>",
    ]
}


def test_hidden_window_does_not_wait_without_end_on_a_page_with_nothing_to_do():
    posts, refused, waited_to_the_end, _ = run(MESSAGE, "-platform", "minimal", HIDDEN_WAIT="8")
    assert posts == {"password, then only a message": [["pw-123"]]}
    assert not waited_to_the_end


def test_window_that_is_shown_waits_on_such_a_page():
    posts, refused, waited_to_the_end, _ = run(MESSAGE, HIDDEN_WAIT="8")
    assert posts == {"password, then only a message": [["pw-123"]]}
    assert waited_to_the_end


def test_hidden_window_goes_through_a_login_with_fields_nobody_sees():
    posts, refused, waited_to_the_end, _ = run(GOOD_LOGINS, "-platform", "minimal")
    assert posts == dict.fromkeys(GOOD_LOGINS, GOOD)
    assert refused == dict.fromkeys(GOOD_LOGINS, False)
    assert waited_to_the_end


def test_code_that_expires_before_the_click_is_replaced():
    """The click after the user name makes the next one wait 5 seconds, longer
    than this code is good for. It was not sent yet, so a new one goes in."""
    name = "user name, then code"
    page = (
        "<input type=email name=loginfmt><input name=otc id=idTxtBx_SAOTCC_OTC style='display: none'>"
        f"{BUTTON}<script>var [user, code, button] = document.querySelectorAll('input');"
        "button.onclick = () => { if (code.style.display == '') { return true; }"
        " code.style.display = ''; return false; };</script>"
    )
    posts, refused, _, given = run({name: [page, "<p>Welcome</p>"]}, "2", "1000")
    assert len(given) >= 2  # the one for the field, and at least one in its place
    assert posts == {name: [[given[-1]]]}
    assert refused == {name: False}


def test_code_that_expires_before_the_click_is_not_sent_without_a_new_one():
    name = "user name, then code"
    page = (
        "<input type=email name=loginfmt><input name=otc id=idTxtBx_SAOTCC_OTC style='display: none'>"
        f"{BUTTON}<script>var [user, code, button] = document.querySelectorAll('input');"
        "button.onclick = () => { if (code.style.display == '') { return true; }"
        " code.style.display = ''; return false; };</script>"
    )
    posts, _, _, given = run({name: [page, "<p>Welcome</p>"]}, "2", "1")
    assert given[0] and given[-1] is None  # one code, and none in its place
    assert posts == {name: []}


def test_page_that_stays_after_the_code_is_clicked_on_when_the_code_has_expired():
    """The code went out with the first click. That it is too old by the time
    of the next one, 5 seconds later, does not matter any more."""
    name = "code, then a question on the same page"
    page = (
        f"<input name=otc id=idTxtBx_SAOTCC_OTC>{BUTTON}<span id=more></span><script>"
        "var [code, button] = document.querySelectorAll('input');"
        "button.onclick = () => { if (!code.isConnected) { return true; }"
        " fetch(location.href, {method: 'POST', body: 'otc=' + code.value}); code.remove();"
        " more.innerHTML = 'Stay signed in? <input type=checkbox id=KmsiCheckboxField name=kmsi>';"
        " return false; };</script>"
    )
    posts, refused, _, given = run({name: [page, "<p>Welcome</p>", "<p>Welcome</p>"]}, "2", "1000")
    # The last code that was fetched went out, and none was fetched after it.
    assert posts == {name: [[given[-1]], ["on"]]}
    assert refused == {name: False}
