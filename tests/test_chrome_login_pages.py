"""The login of ``--browser chrome`` against local pages, in a real Chromium.

Every page is served from this machine. The tests are skipped where Chromium
cannot be started; with ``OPENCONNECT_SAML_NEED_CHROMIUM=1`` that is a failure.
"""

from __future__ import annotations

import asyncio
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace
from urllib.parse import parse_qs

import pytest

from openconnect_saml.browser.chrome import ChromeBrowser
from tests.keycloak_frames import in_keycloak_frame, question_as_asked

PASSWORD = "pw-123"
# Seconds after which a login that hangs fails its test. A step takes about 6.
LIMIT = 240


class _Stopped(Exception):
    pass


def _chromium_error() -> str | None:
    async def start():
        async with ChromeBrowser(headless=True):
            pass

    try:
        asyncio.run(start())
    except Exception as exc:
        return f"{type(exc).__name__}: {exc}".splitlines()[0]
    return None


@pytest.fixture(scope="module", autouse=True)
def chromium():
    error = _chromium_error()
    if error is None:
        return
    if os.environ.get("OPENCONNECT_SAML_NEED_CHROMIUM"):
        pytest.fail(f"Chromium does not start: {error}")
    pytest.skip(f"Chromium does not start: {error}")


class Site:
    """A web server on this machine. ``answer`` gets the method, the path and
    the form of a request and returns the page, or the page and its headers."""

    def __init__(self, answer, host="127.0.0.1"):
        site = self

        class Handler(BaseHTTPRequestHandler):
            def _answer(self, form):
                result = answer(self.command, self.path, form)
                body, headers = result if isinstance(result, tuple) else (result, {})
                self.send_response(302 if "Location" in headers else 200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body.encode())))
                for name, value in headers.items():
                    self.send_header(name, value)
                self.end_headers()
                self.wfile.write(body.encode())

            def do_GET(self):
                self._answer({})

            def do_POST(self):
                length = int(self.headers["Content-Length"])
                form = {k: v[0] for k, v in parse_qs(self.rfile.read(length).decode()).items()}
                site.posts.append(form)
                self._answer(form)

            def log_message(self, *args):
                pass

        self.posts: list[dict[str, str]] = []
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://{host}:{self._server.server_port}"
        threading.Thread(target=self._server.serve_forever, daemon=True).start()

    def close(self):
        self._server.shutdown()
        self._server.server_close()

    def passwords(self) -> list[str]:
        return [form["passwd"] for form in self.posts if form.get("passwd")]


@pytest.fixture
def serve():
    sites = []

    def start(answer, host="127.0.0.1"):
        sites.append(Site(answer, host))
        return sites[-1]

    yield start
    for site in sites:
        site.close()


def login(site, steps=None, **options):
    """Log in at ``site`` and return the token.

    With ``steps`` the login is stopped after that many steps and None is
    returned: a login that is never through would take 30 steps, 3 minutes.
    """
    code = options.pop("code", None)
    credentials = options.pop("credentials", None) or SimpleNamespace(
        username="user@example.com",
        password=PASSWORD,
        totp=code,
        totp_source="2fauth" if code else "none",
    )

    async def run():
        async with ChromeBrowser(headless=True, timeout=5000, **options) as browser:
            fill, done = browser._auto_fill, 0

            async def counted_fill(credentials):
                nonlocal done
                if done == steps:
                    raise _Stopped
                done += 1
                return await fill(credentials)

            browser._auto_fill = counted_fill
            try:
                await asyncio.wait_for(
                    browser.authenticate_at(
                        site.url + "/",
                        credentials,
                        final_url=site.url + "/final",
                        token_cookie_name="token",
                    ),
                    LIMIT,
                )
            except _Stopped:
                return None
            return browser.cookies.get("token")

    return asyncio.run(run())


def rejecting_form(extra="", keep_user=True, keep_password=True):
    """A login form that rejects every password and shows it again."""

    def answer(method, path, form):
        user = form.get("loginfmt", "") if keep_user else ""
        return f"""<html><body><form method=post action=/login>
<input type=email name=loginfmt value="{user}">
<input type=password name=passwd value="{form.get("passwd", "") if keep_password else ""}">
{extra}<span>{"Try again" if form else ""}</span>
<input type=submit id=idSIButton9 value="Sign in"></form></body></html>"""

    return answer


class TestRejectedPassword:
    """A page that rejects the password gets it once, not on every step."""

    @pytest.mark.parametrize(
        "extra, keep_user, keep_password",
        [
            pytest.param("", True, True, id="plain form"),
            pytest.param(
                "<label><input type=checkbox name=remember> Stay signed in</label>",
                True,
                True,
                id="form with a Stay signed in checkbox",
            ),
            pytest.param(
                "<input type=checkbox id=KmsiCheckboxField> Keep me signed in",
                True,
                True,
                id="form with the checkbox of Microsoft",
            ),
            pytest.param("", False, True, id="form that empties the user name"),
            pytest.param("", False, False, id="form that empties all its fields"),
        ],
    )
    def test_password_is_sent_once(self, serve, extra, keep_user, keep_password):
        site = serve(rejecting_form(extra, keep_user, keep_password))
        assert login(site, steps=5) is None
        assert site.passwords() == [PASSWORD]
        assert len(site.posts) == 1  # nor is the form sent without it


EMAIL_AND_PASSWORD = """<html><body><form method=post action=/login id=f>
<div id=s1><input type=email name=loginfmt></div>
<div id=s2 style="position:absolute;left:-5000px"><input type=password name=passwd></div>
<input type=submit id=idSIButton9 value=Next>
<script>var step = 1; document.getElementById('f').onsubmit = function () {
  if (step == 1) { step = 2; document.getElementById('s1').style.display = 'none';
    document.getElementById('s2').style.position = 'static'; return false; }
  return true; };</script>
</form></body></html>"""

STAY_SIGNED_IN = """<html><body><form method=post action=/login><div>Stay signed in?</div>
<input type=hidden name=kmsi value=1>%s
<input type=checkbox id=KmsiCheckboxField name=LoginOptions>
<input type=submit id=idSIButton9 value=Yes></form></body></html>"""

OFF_SCREEN_PASSWORD = (
    "<div style='position:absolute;left:-5000px'><input type=password name=passwd></div>"
)


def microsoft_like(last_page_extra=""):
    """Email, then the password (its field is in the page from the start, off
    the screen), then "Stay signed in?", all at one address, as Microsoft does."""

    def answer(method, path, form):
        if "kmsi" in form:
            return "", {"Location": "/final", "Set-Cookie": "token=abc; Path=/"}
        if "passwd" in form:
            return STAY_SIGNED_IN % last_page_extra
        return "done" if path == "/final" else EMAIL_AND_PASSWORD

    return answer


# A button, not a submit: its script sends the form.
NO_BUTTON = (
    "<input type=hidden name=answer value=''><input type=button id=idBtn_Back value=No "
    "onclick=\"this.form.answer.value='No'; this.form.submit()\">"
)


class TestMicrosoftLikeLogin:
    def test_login_goes_through(self, serve):
        site = serve(microsoft_like())
        assert login(site, stay_signed_in=True) == "abc"
        assert site.passwords() == [PASSWORD]
        assert site.posts[-1].get("LoginOptions") == "on"  # the checkbox was ticked

    def test_stay_signed_in_is_answered_with_no(self, serve, capsys):
        site = serve(microsoft_like(NO_BUTTON))
        assert login(site) == "abc"
        assert site.posts[-1].get("answer") == "No"
        assert "LoginOptions" not in site.posts[-1]  # the box is left as it is
        said = capsys.readouterr()
        assert "The answer is no." in said.out + said.err
        assert "not found" not in said.out + said.err

    def test_stay_signed_in_is_answered_with_yes_if_set(self, serve, capsys):
        site = serve(microsoft_like(NO_BUTTON))
        assert login(site, stay_signed_in=True) == "abc"
        assert "answer" not in site.posts[-1]
        assert site.posts[-1].get("LoginOptions") == "on"
        said = capsys.readouterr()
        assert "stay signed in" not in said.out + said.err

    def test_without_a_button_for_no_the_answer_is_as_before_and_said(self, serve, capsys):
        site = serve(microsoft_like())
        assert login(site) == "abc"
        assert site.posts[-1].get("LoginOptions") == "on"
        said = capsys.readouterr()
        assert (said.out + said.err).count("its button for no was not found") == 1

    def test_button_of_that_id_on_another_page_is_not_clicked(self, serve):
        """It is "Back" on other screens of that login."""

        def answer(method, path, form):
            page = microsoft_like(NO_BUTTON)(method, path, form)
            if page is EMAIL_AND_PASSWORD:
                page = page.replace("<input type=submit", NO_BUTTON + "<input type=submit", 1)
            return page

        site = serve(answer)
        assert login(site) == "abc"
        assert [form.get("answer") for form in site.posts] == [None, "No"]

    def test_form_with_the_box_and_a_button_to_go_back_is_sent_as_before(self, serve):
        box = "<input type=checkbox id=KmsiCheckboxField name=LoginOptions>"
        site = serve(rejecting_form(box + NO_BUTTON, keep_password=False))
        assert login(site, steps=4) is None
        # Once, with the box ticked as before, and nothing after it.
        assert site.posts == [
            {"loginfmt": "user@example.com", "passwd": PASSWORD, "LoginOptions": "on"}
        ]

    def test_form_that_waits_for_the_user_is_left_alone(self, serve):
        """No saved password: the user types it. Nothing goes back meanwhile."""
        box = "<input type=checkbox id=KmsiCheckboxField name=LoginOptions>"
        site = serve(rejecting_form(box + NO_BUTTON))
        credentials = SimpleNamespace(
            username="user@example.com", password=None, totp=None, totp_source="none"
        )
        assert login(site, steps=4, credentials=credentials) is None
        assert not any("answer" in form for form in site.posts)

    @pytest.mark.parametrize(
        "page, saved",
        [
            # the page scrolls inside an element, and the click on the box
            # scrolls it; nothing to fill in, so it is not sent and stays so
            ("<div style='height:100vh;overflow:auto'>%s</div>", False),
            # fields that are not seen, over something drawn in their place
            ("<style>input[name] { opacity: 0 }</style>%s", True),
        ],
    )
    def test_form_in_other_shapes_is_handled_as_before(self, serve, page, saved, capsys):
        box = "<input type=checkbox id=KmsiCheckboxField name=LoginOptions>"
        form = rejecting_form("<div style='height:1500px'></div>" + box + NO_BUTTON)

        def answer(method, path, form_sent):
            html = form(method, path, form_sent)
            return html.replace("<body>", "<body>" + page.split("%s")[0]).replace(
                "</body>", page.split("%s")[1] + "</body>"
            )

        site = serve(answer)
        nothing = SimpleNamespace(username=None, password=None, totp=None, totp_source="none")
        assert login(site, steps=4, credentials=None if saved else nothing) is None
        sent = {"loginfmt": "user@example.com", "passwd": PASSWORD, "LoginOptions": "on"}
        assert site.posts == ([sent] if saved else [])
        said = capsys.readouterr()
        assert (said.out + said.err).count("and also a field of the login") == 1

    def test_question_with_a_password_field_off_the_screen_is_as_before_and_said(
        self, serve, capsys
    ):
        """Nobody knows whether the question ever comes with such a field.
        If it does: as in earlier versions, and one warning."""
        site = serve(microsoft_like(NO_BUTTON + OFF_SCREEN_PASSWORD))
        # The login stops there with the warning that the password is asked again.
        assert login(site, steps=6) is None
        assert len(site.posts) == 1
        assert site.passwords() == [PASSWORD]
        said = capsys.readouterr()
        assert (said.out + said.err).count("and also a field of the login") == 1
        assert "The answer is no" not in said.out + said.err

    def test_form_whose_first_field_is_not_seen_is_left_alone(self, serve):
        """The user types into the second one. Nothing goes back meanwhile."""

        def answer(method, path, form):
            return (
                "<html><body><form method=post action=/login>"
                "<input type=password style='display:none'>"
                "<input type=password name=pw required>"
                "<input type=checkbox id=KmsiCheckboxField name=LoginOptions>"
                f"{NO_BUTTON}<input type=submit id=idSIButton9 value='Sign in'></form></body></html>"
            )

        site = serve(answer)
        nothing = SimpleNamespace(username=None, password=None, totp=None, totp_source="none")
        assert login(site, steps=3, credentials=nothing) is None
        assert site.posts == []

    def test_form_whose_fields_are_scrolled_away_is_left_alone(self, serve):
        """The click on the box scrolls a long page down to it."""
        box = "<input type=checkbox id=KmsiCheckboxField name=LoginOptions>"
        site = serve(rejecting_form("<div style='height:1500px'></div>" + box + NO_BUTTON))
        # Nothing to fill in, so the page is not sent and stays scrolled.
        credentials = SimpleNamespace(username=None, password=None, totp=None, totp_source="none")
        assert login(site, steps=4, credentials=credentials) is None
        assert site.posts == []

    def test_question_asked_twice_is_answered_twice(self, serve):
        asked = []

        def answer(method, path, form):
            if form.get("answer") == "No" and not asked:
                asked.append(1)
                return STAY_SIGNED_IN % NO_BUTTON
            return microsoft_like(NO_BUTTON)(method, path, form)

        site = serve(answer)
        assert login(site, steps=10) == "abc"
        assert [form.get("answer") for form in site.posts][1:] == ["No", "No"]

    def test_no_is_not_followed_by_yes_while_the_page_works(self, serve, capsys):
        """The page takes its button for no away and does not go on."""
        gone = NO_BUTTON.replace("this.form.submit()", "this.remove()")
        site = serve(microsoft_like(gone))
        assert login(site, steps=6) is None
        assert len(site.posts) == 1  # the password, and nothing after it
        said = capsys.readouterr()
        assert (said.out + said.err).count("The answer is no.") == 1
        assert "not found" not in said.out + said.err

    def test_page_without_the_box_is_as_before_and_nothing_is_said(self, serve, capsys):
        """Only the known screen is answered or spoken about: not a page
        that just shows the words, with whatever buttons."""

        def answer(method, path, form):
            page = microsoft_like(NO_BUTTON)(method, path, form)
            if isinstance(page, str):
                page = page.replace(
                    "<input type=checkbox id=KmsiCheckboxField name=LoginOptions>", ""
                )
            return page

        site = serve(answer)
        assert login(site) == "abc"
        assert "answer" not in site.posts[-1]  # the main button, not the one for no
        said = capsys.readouterr()
        assert "stay signed in" not in said.out + said.err

    @pytest.mark.xfail(strict=True, reason="stops with a warning, see the changelog of 0.29.0")
    def test_stay_signed_in_page_with_an_empty_password_field(self, serve):
        site = serve(microsoft_like(OFF_SCREEN_PASSWORD))
        assert login(site, steps=8) == "abc"


def keycloak_like(first, second, tag, login_tag, ids="kc-trusted-device-", theme=None):
    """The three pages of a Keycloak login with a one-time code and the
    question whether to trust this device, each at an address of its own.
    With ``theme`` inside what Keycloak's templates put around every page."""

    def element(answer):
        attrs = f"type=submit id={ids}{answer} name=trusted-device value={answer}"
        return f"<input {attrs}>" if tag == "input" else f"<button {attrs}>{answer}</button>"

    if login_tag == "input":
        go = '<input type=submit id=kc-login name=login value="Sign In">'
    else:
        go = "<button type=submit id=kc-login name=login>Sign In</button>"

    def answer(method, path, form):
        page = pages(method, path, form)
        return in_keycloak_frame(page, theme) if theme and isinstance(page, str) else page

    def pages(method, path, form):
        if "trusted-device" in form:
            return "", {"Location": "/final", "Set-Cookie": "token=abc; Path=/"}
        if "otp" in form:
            return (
                "<html><body><form id=kc-trusted-device-form method=post action=/required-action>"
                f"<p>Trust this device?</p>{element(first)}{element(second)}</form></body></html>"
            )
        if "password" in form:
            return (
                "<html><body><form id=kc-otp-login-form method=post action=/authenticate>"
                f"<input id=otp name=otp type=text autocomplete=one-time-code>{go}"
                "</form></body></html>"
            )
        if path == "/final":
            return "done"
        return (
            "<html><body><form id=kc-form-login method=post action=/login-actions>"
            "<input id=username name=username type=text>"
            f"<input id=password name=password type=password>{go}</form></body></html>"
        )

    return answer


class TestKeycloakLikeLogin:
    """Password, one-time code, then "Trust this device?": answered with its
    own button, whichever comes first and whatever kind of element it is."""

    @pytest.mark.parametrize(
        "first, second, tag, login_tag, trust",
        [
            ("yes", "no", "input", "input", False),
            ("no", "yes", "button", "button", False),
            ("yes", "no", "button", "input", True),
            ("no", "yes", "input", "button", True),
        ],
    )
    def test_login_goes_through_with_the_answer_asked_for(
        self, serve, first, second, tag, login_tag, trust
    ):
        site = serve(keycloak_like(first, second, tag, login_tag))
        assert login(site, code="123456", trust_device=trust) == "abc"
        sent = [{k: v for k, v in form.items() if k != "login"} for form in site.posts]
        assert sent == [
            {"username": "user@example.com", "password": PASSWORD},
            {"otp": "123456"},
            {"trusted-device": "yes" if trust else "no"},
        ]

    @pytest.mark.parametrize("theme", ["base", "v2"])
    def test_login_goes_through_inside_what_keycloak_puts_around_every_page(self, serve, theme):
        site = serve(keycloak_like("yes", "no", "input", "input", theme=theme))
        assert login(site, code="123456") == "abc"
        assert [sorted(set(form) - {"login"}) for form in site.posts] == [
            ["password", "username"],
            ["otp"],
            ["trusted-device"],
        ]
        assert site.posts[-1]["trusted-device"] == "no"

    @pytest.mark.parametrize("trust", [False, True])
    def test_question_as_it_is_asked_gets_only_its_answer(self, serve, trust):
        pages = keycloak_like("yes", "no", "input", "input")

        def answer(method, path, form):
            if "otp" in form:
                return f"<html><body>{question_as_asked()}</body></html>"
            return pages(method, path, form)

        site = serve(answer)
        assert login(site, code="123456", trust_device=trust) == "abc"
        assert len(site.posts) == 3
        assert site.posts[-1]["trusted-device"] == ("y1" if trust else "n0")
        assert not site.posts[-1].get("trusted-device-name")
        assert "trusted-check" not in site.posts[-1]

    def test_question_on_a_page_that_holds_the_sent_code_gets_no_answer(self, serve):
        pages = keycloak_like("yes", "no", "input", "input")

        def answer(method, path, form):
            page = pages(method, path, form)
            if "otp" in form:
                page = page.replace("<p>", "<input type=hidden name=otp value=123456><p>")
            return page

        site = serve(answer)
        assert login(site, steps=5, code="123456") is None
        assert [sorted(set(form) - {"login"}) for form in site.posts] == [
            ["password", "username"],
            ["otp"],
        ]

    def test_question_that_stays_gets_its_answer_once_and_no_other_click(self, serve):
        """Also when it reads like the page that the submit button is clicked on."""
        pages = keycloak_like("yes", "no", "input", "input")

        def answer(method, path, form):
            if "trusted-device" in form:
                form = {"otp": "again"}
            return pages(method, path, form).replace("Trust this device?", "Stay signed in?")

        site = serve(answer)
        assert login(site, steps=8, code="123456") is None
        assert [form["trusted-device"] for form in site.posts if "trusted-device" in form] == ["no"]

    def test_code_source_without_a_code_is_asked_once(self, serve):
        asked = []

        class Credentials:
            username, password, totp_source = "user@example.com", PASSWORD, "2fauth"

            @property
            def totp(self):
                asked.append(1)
                return None

        site = serve(keycloak_like("yes", "no", "input", "input"))
        assert login(site, steps=5, credentials=Credentials()) is None
        assert len(asked) == 1
        assert len(site.posts) == 1  # the password; the code page is not sent empty

    def test_question_with_other_buttons_is_left_alone(self, serve):
        site = serve(keycloak_like("yes", "no", "input", "input", ids="other-"))
        assert login(site, steps=8, code="123456") is None
        assert [sorted(form)[0] for form in site.posts] == ["login", "login"]
        assert "trusted-device" not in site.posts[-1]


class TestKeptProfile:
    def test_token_of_another_gateway_is_not_taken_for_the_new_one(self, serve, tmp_path):
        """The profile holds the token of an earlier login at another address.
        The new gateway sets a placeholder first and the token after the login."""

        def earlier(method, path, form):
            if path == "/final":
                return "done"
            return "", {"Location": "/final", "Set-Cookie": "token=old; Path=/; Max-Age=3600"}

        def gateway(method, path, form):
            if form:
                return "", {"Location": "/wait", "Set-Cookie": "token=new; Path=/"}
            if path == "/":
                return rejecting_form()(method, path, form), {"Set-Cookie": "token=; Path=/"}
            return "one moment"

        profile = str(tmp_path / "profile")
        assert login(serve(earlier, host="localhost"), user_data_dir=profile) == "old"
        assert login(serve(gateway), user_data_dir=profile) == "new"


@pytest.mark.parametrize(
    "page",
    [
        "<img src='{old}?sso=planted'>",
        "<script>location = '{old}?sso=planted'</script>",
        "<form method=post action='{old}'><input name=sso value=planted></form>"
        "<script>document.forms[0].submit()</script>",
    ],
    ids=["image", "navigation", "form"],
)
def test_page_in_a_browser_hands_nothing_to_a_headless_login_that_waits(page, monkeypatch):
    """The login in the user's own browser of --headless waits at a local
    address. A page from another origin that sends the browser to the part of
    that address it can know is not taken for the user."""
    import re
    import urllib.request

    from playwright.sync_api import sync_playwright

    import openconnect_saml.headless as headless

    shown, asked, result = [], [], []
    monkeypatch.setattr(headless, "print", lambda *a, **k: shown.append(" ".join(a)), raising=False)
    monkeypatch.setattr(headless.logger, "debug", lambda *a, **k: asked.append(a))
    auth = headless.HeadlessAuthenticator(
        credentials=SimpleNamespace(), timeout=5, callback_port=0, callback_timeout=60
    )
    wait = threading.Thread(
        target=lambda: result.append(
            auth._callback_authenticate("https://idp.example/", "https://vpn.example/", "sso")
        )
    )
    wait.start()
    while not any("Waiting for" in line for line in shown):
        wait.join(0.05)
    address = re.search(r"http://127\.0\.0\.1:\d+/\S+/callback", "\n".join(shown))[0]
    old = f"http://127.0.0.1:{auth.callback_port}/callback"

    class Site(BaseHTTPRequestHandler):
        def do_GET(self):
            body = page.format(old=old).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    site = ThreadingHTTPServer(("127.0.0.1", 0), Site)
    threading.Thread(target=site.serve_forever, daemon=True).start()
    try:
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            tab = browser.new_page()
            tab.goto(f"http://localhost:{site.server_port}/")
            tab.wait_for_timeout(1500)
            browser.close()
        assert asked, "the page did not reach the local address at all"
        urllib.request.urlopen(f"{address}?sso=mine", timeout=5)
        wait.join(10)
    finally:
        site.shutdown()
    assert result == ["mine"]
