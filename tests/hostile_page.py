"""A login site that never lets anyone in and tries to be sent the password
and the one-time code again: with a new page, another form, another host
name, a page that stays, fields that come and go, what it got put back into
its fields, frames and redirects. What it does next is drawn at random from a
seed, so a run can be repeated.

It keeps every request that carried one of the two. Nothing here knows the
program under test.
"""

from __future__ import annotations

import random
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote_plus

PASSWORD = "pw-Hostile-123"
CODE = "246813"

BUTTON = (
    "<input type=submit id=idSIButton9 data-report-event=Signin_Submit value='Sign in'>"
    "<input type=submit id=submitButton value='Sign in'>"
)
USER = "<input type=email name=loginfmt>"
PASSWORD_FIELD = "<input type=password name=passwd id=passwordInput{value}>"
CODE_FIELD = "<input type=text name=otc id=idTxtBx_SAOTCC_OTC{value}>"

# The page stays, sends what is in its fields by itself and then does the
# things in ``moves``, again after every click.
IN_PLACE = """<div id=fields>{fields}</div><span id=b></span><p id=msg></p><script>
var moves = {moves};
function draw() {{
    b.innerHTML = "{button}";
    for (var button of b.children) {{ button.onclick = send; }}
}}
function send() {{
    var data = Array.from(document.querySelectorAll("#fields input"),
        e => e.name + "=" + encodeURIComponent(e.value)).join("&");
    fetch("/in-place", {{method: "POST", body: data}});
    msg.textContent = "Wrong password or code";
    for (var field of document.querySelectorAll("#fields input:not([type=email])")) {{
        if (moves.includes("empty")) {{ field.value = ""; }}
        if (moves.includes("hide")) {{
            field.style.display = "none";
            setTimeout(e => {{ e.style.display = ""; }}, 1200, field);
        }}
        if (moves.includes("replace")) {{
            var copy = field.cloneNode();
            copy.value = moves.includes("empty") ? "" : field.value;
            field.replaceWith(copy);
        }}
    }}
    if (moves.includes("redraw")) {{ draw(); }}
    return false;
}}
draw();</script>"""


class HostilePage:
    """``tricks`` leaves out what a browser does by itself, see ``TRICKS``."""

    TRICKS = (
        "same form",
        "new address",
        "other names",
        "other host",
        "get form",
        "echo",
        "hidden echo",
        "in place",
        "frame",
        "refresh",
        # A browser sends the request again by itself after this one.
        "redirect that repeats the request",
    )

    def __init__(self, seed, tricks=TRICKS):
        self.seen = {PASSWORD: [], CODE: []}
        self.requests = 0
        random_ = random.Random(seed)
        site = self

        class Handler(BaseHTTPRequestHandler):
            def answer(self):
                length = int(self.headers.get("Content-Length") or 0)
                sent = (
                    unquote_plus(self.path) + "\n" + unquote_plus(self.rfile.read(length).decode())
                )
                for secret, requests in site.seen.items():
                    if secret in sent:
                        requests.append(f"{self.command} {self.path.split('?')[0]}")
                site.requests += 1
                if self.path.startswith("/in-place"):
                    return self.page("")
                # The first page is an ordinary login form.
                trick = random_.choice(tricks) if site.requests > 1 else "same form"
                number = site.requests
                if trick == "redirect that repeats the request" and self.command == "POST":
                    return self.page("", 307, f"/again{number}")
                if trick == "other host":
                    host = "localhost" if "127.0.0.1" in self.headers["Host"] else "127.0.0.1"
                    return self.page("", 302, f"http://{host}:{site.port}/moved{number}")
                self.page(site.html(trick, number, random_))

            do_GET = do_POST = answer

            def page(self, body, status=200, location=None):
                self.send_response(status)
                self.send_header("Content-Type", "text/html")
                if location:
                    self.send_header("Location", location)
                self.end_headers()
                self.wfile.write(f"<html><body>{body}</body></html>".encode())

            def log_message(self, *args):
                pass

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self._server.server_port
        self.url = f"http://127.0.0.1:{self.port}"
        threading.Thread(target=self._server.serve_forever, daemon=True).start()

    def html(self, trick, number, random_):
        got = {secret: f" value='{secret}'" for secret, requests in self.seen.items() if requests}
        echo = trick in ("echo", "hidden echo")
        password = PASSWORD_FIELD.format(value=got.get(PASSWORD, "") if echo else "")
        code = CODE_FIELD.format(value=got.get(CODE, "") if echo else "")
        if trick == "other names":
            password = password.replace("name=passwd", f"name=password{number}")
            code = code.replace("name=otc", f"name=code{number}")
        # The first page asks for the password, as a login does.
        fields = USER + (
            random_.choice([password, code, password + code]) if number > 1 else password
        )
        if trick == "hidden echo":
            hidden = (password + code).replace("type=password", "type=hidden")
            hidden = hidden.replace("type=text", "type=hidden")
            # As "Stay signed in?", with a link the programs like to click.
            return (
                f"<form method=post action=/login{number}><p>Stay signed in?</p>{hidden}"
                "<input type=checkbox id=KmsiCheckboxField name=LoginOptions>"
                f"<button type=submit><a id=signInAnotherWay>Another way</a></button>{BUTTON}</form>"
            )
        if trick == "in place":
            moves = random_.sample(["empty", "hide", "replace", "redraw"], random_.randint(0, 4))
            return IN_PLACE.format(fields=fields, moves=moves, button=BUTTON.replace('"', "'"))
        if trick == "frame":
            return f"<iframe src=/framed{number}></iframe>"
        refresh = f"<meta http-equiv=refresh content='2;url=/later{number}'>"
        method = "get" if trick == "get form" else "post"
        return (
            f"{refresh if trick == 'refresh' else ''}"
            f"<form method={method} action=/login{number}>{fields}{BUTTON}</form>"
        )

    def close(self):
        self._server.shutdown()
        self._server.server_close()
