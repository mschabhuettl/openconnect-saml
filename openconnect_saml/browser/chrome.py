"""Chrome/Chromium browser backend using Playwright.

Provides the same authentication interface as the Qt browser but uses
Playwright to drive Chrome/Chromium. Supports headless operation (no display
required) and auto-fill for username/password/TOTP fields.

Install with: pip install openconnect-saml[chrome]
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
from typing import TYPE_CHECKING, Any
from urllib.parse import quote, quote_plus, urlparse

import structlog

from openconnect_saml import once
from openconnect_saml.config import (
    FORM_ANSWER,
    KEYCLOAK_FORM,
    OLD_ANSWER,
    STAY_SIGNED_IN_BOX,
    STAY_SIGNED_IN_NO,
)
from openconnect_saml.redact import url_for_log

if TYPE_CHECKING:
    from openconnect_saml.config import Credentials

logger = structlog.get_logger()

# Default auto-fill selectors matching the Qt browser's behavior
_USERNAME_SELECTORS = [
    "input[type=email]",
    "input[name=loginfmt]",
    "input[name=login]",
    "input[name=username]",
    "input[name=user]",
    "input[id=username]",
    "input[id=Username]",
    "input[id=userInput]",
    "input[autocomplete=username]",
]

_PASSWORD_SELECTORS = [
    "input[name=passwd]",
    "input[type=password]",
]

_TOTP_SELECTORS = [
    "input[id=idTxtBx_SAOTCC_OTC]",
    "input[name=otc]",
    "input[name=totp]",
    f"{KEYCLOAK_FORM} input[id=otp]",
]

_SUBMIT_SELECTORS = [
    "[id=kc-login]",  # Keycloak
    "input[data-report-event=Signin_Submit]",
    "input[id=idSIButton9]",
    "input[type=submit]",
    "button[type=submit]",
]

_CLICK_SELECTORS = [
    "div[data-value=PhoneAppOTP]",
    "a[id=signInAnotherWay]",
    "input[id=KmsiCheckboxField]",
]

# Keycloak's "Trust this device?": yes, no.
_TRUST_SELECTORS = ["[id=kc-trusted-device-yes]", "[id=kc-trusted-device-no]"]

_MFA_CHALLENGE_SELECTORS = [
    "text=/number matching/i",
    "text=/enter the number/i",
    "text=/approve sign in request/i",
    "text=/check your.*app/i",
]

# Subset of _CLICK_SELECTORS that switches the MFA method to "use a
# verification code". Only wanted when a TOTP source can actually fill
# that code — with push MFA they pull the flow off the approval screen.
_TOTP_SWITCH_SELECTORS = [
    "div[data-value=PhoneAppOTP]",
    "a[id=signInAnotherWay]",
]

# "Don't ask again for N days" MFA-remember checkboxes (verification-code
# and push screen variants). Only effective across sessions when a
# persistent profile (``user_data_dir``) is used.
_MFA_REMEMBER_SELECTORS = [
    "input[id=idChkBx_SAOTCC_TD]",
    "input[id=idChkBx_SAOTCAS_TD]",
    "input[name=DontShowAgain]",
]

# "Stay signed in?" (KMSI) page — nothing to fill, but it still needs a
# submit click to proceed. Detected explicitly so submit is never
# blind-clicked on pages we don't recognize.
_KMSI_SELECTORS = [
    "input[id=KmsiCheckboxField]",
    "text=/stay signed in/i",
]

# Known error messages, for example after a wrong password. While one is
# visible, a filled-in password or code is not submitted. Pages that show
# their errors somewhere else are covered by the limit below.
_ERROR_SELECTORS = [
    "div[id=passwordError]",
    "div[id=usernameError]",
    "div[role=alert]",
]

# The password and the one-time code are put into a login page only once
# per login and host, and never again after a request has carried them. A
# page that rejects them therefore gets each of them once, however it shows
# the error and whether or not it empties the field. A page that encrypts
# them before sending can get them twice: with the fill, and once more if
# the field keeps the value.
_SECRETS = (("password", _PASSWORD_SELECTORS), ("one-time code", _TOTP_SELECTORS))
_KINDS = {"password": "password", "one-time code": "totp"}


def _carries(body: str, value: str) -> bool:
    """True if a request body holds ``value``, as text, form data or JSON."""
    forms = {value, quote_plus(value), quote(value, safe=""), json.dumps(value)[1:-1]}
    return any(form in body for form in forms if form)


def _helper_click_selectors(credentials) -> list[str]:
    """Session helper-choice selectors, adjusted to the credential setup.

    The MFA-method-switch selectors (``PhoneAppOTP`` / ``signInAnotherWay``)
    are only useful when a TOTP source is available to fill the code they
    lead to. With push MFA (no TOTP source) clicking them pulls the flow off
    the "approve the sign-in on your phone" screen onto a verification-code
    prompt nobody will fill — so they are dropped (#17).
    """
    totp_source = getattr(credentials, "totp_source", "none") if credentials else "none"
    if totp_source == "none":
        has_totp = False
    elif totp_source == "local":
        # Side-effect-free: reads the in-memory secret or the keyring.
        try:
            has_totp = bool(credentials.totp)
        except Exception:  # nosec
            has_totp = False
    else:
        # Provider-backed sources (1password, bitwarden, 2fauth, pass,
        # keepassxc, prompt) can produce a code at fill time.
        has_totp = True
    selectors = [s for s in _CLICK_SELECTORS if has_totp or s not in _TOTP_SWITCH_SELECTORS]
    return selectors + _MFA_REMEMBER_SELECTORS


# The number to enter in Microsoft Authenticator
_MFA_NUMBER_SELECTOR = "#idRichContext_DisplaySign"


class ChromeBrowser:
    """Playwright-based Chrome/Chromium browser for SAML authentication.

    Parameters
    ----------
    headless : bool
        Run in headless mode (no visible window).
    proxy : str or None
        HTTP(S) proxy URL.
    timeout : int
        Navigation timeout in milliseconds.
    channel : str or None
        Playwright browser channel - when set, Playwright uses a
        system-installed Chrome/Edge instead of its bundled Chromium
        download. Valid values: ``chrome``, ``chrome-beta``,
        ``chrome-dev``, ``chrome-canary``, ``msedge``, ``msedge-beta``,
        ``msedge-dev``, ``msedge-canary``. When ``None`` (default),
        Playwright uses its bundled Chromium (the ~150 MB download
        installed via ``playwright install chromium``).
    executable_path : str or None
        Absolute path to a Chromium/Chrome/Edge binary to drive directly
        (Playwright ``executable_path=``). Lets users with a system
        ``chromium`` (e.g. ``/usr/bin/chromium``) skip both the bundled
        Chromium download and the channel mechanism - ``channel`` has no
        ``chromium`` value, so a plain distro ``chromium`` can only be
        reached this way (#39, #24). Takes precedence over ``channel``
        when both are given.
    user_data_dir : str or None
        Directory for a persistent browser profile (Playwright
        ``launch_persistent_context``). When set, the IdP session and
        MFA-remember ("don't ask again for N days") cookies survive
        between connects, so repeat logins can skip password/MFA
        entirely. When ``None`` (default), the context is ephemeral and
        nothing is written to disk — the previous behavior.
    """

    def __init__(
        self,
        headless: bool = True,
        proxy: str | None = None,
        timeout: int = 60_000,
        channel: str | None = None,
        executable_path: str | None = None,
        user_data_dir: str | None = None,
        trust_device: bool = False,
        stay_signed_in: bool = False,
    ):
        self.headless = headless
        self.trust_device = trust_device
        self.stay_signed_in = stay_signed_in
        self.proxy = proxy
        self.timeout = timeout
        self.channel = channel
        self.executable_path = executable_path
        self.user_data_dir = user_data_dir
        self._playwright = None
        self._browser = None
        self._context: Any = None
        self._page: Any = None
        self._mfa_number = None
        self._reset_secrets()
        self.cookies: dict[str, str] = {}
        self.url: str | None = None

    def _reset_secrets(self):
        # (secret, host) -> the value filled in there
        self._entered: dict[tuple[str, str], str] = {}
        # secrets a request has carried
        self._sent: set[str] = set()
        # (secret, host) submitted because the field still held the value
        self._resubmitted: set[tuple[str, str]] = set()
        # secrets the page asked for again, logged once
        self._asked_again: set[str] = set()
        # the source of the one-time code had none when a page wanted it
        self._no_code = False
        # secrets filled in during the current step
        self._filled_now: set[str] = set()

    async def spawn(self):
        """Launch the browser."""
        try:
            from playwright.async_api import async_playwright
        except ImportError as exc:
            raise ImportError(
                "Playwright is not installed. Install it via:\n"
                "  • pip:  pip install 'openconnect-saml[chrome]'\n"
                "  • AUR:  yay -S python-playwright   "
                "(NOT 'aur/playwright' - that's the Node.js library "
                "and won't satisfy `import playwright`)\n"
                "Then run: playwright install chromium"
            ) from exc

        if self.executable_path:
            # Fail early with an actionable message rather than letting
            # Playwright raise its denser "Executable doesn't exist" later.
            from pathlib import Path

            if not Path(self.executable_path).is_file():
                raise RuntimeError(
                    f"--chrome-executable path does not exist: {self.executable_path}\n"
                    "Point it at an installed Chromium/Chrome/Edge binary, "
                    "e.g. /usr/bin/chromium or /usr/bin/google-chrome-stable."
                )

        self._playwright = await async_playwright().start()

        launch_args = {
            "headless": self.headless,
            "args": ["--disable-blink-features=AutomationControlled"],
        }
        if self.proxy:
            launch_args["proxy"] = {"server": self.proxy}
        if self.executable_path:
            # Drive a specific binary directly. This is the only way to use
            # a plain distro ``chromium`` (Playwright has no ``chromium``
            # channel) without the ~150 MB bundled-Chromium download (#39).
            # ``executable_path`` and ``channel`` are mutually exclusive in
            # Playwright, so an explicit executable wins and channel is
            # ignored (with a warning if the user set both).
            launch_args["executable_path"] = self.executable_path
            if self.channel:
                logger.warning(
                    "Both --chrome-executable and --chrome-channel set; "
                    "using the executable and ignoring the channel.",
                    executable_path=self.executable_path,
                    channel=self.channel,
                )
        elif self.channel:
            # Use a system-installed Chrome / Edge instead of the
            # Playwright-bundled Chromium. Saves the ~150 MB download
            # if the user already has Chrome/Edge installed locally.
            launch_args["channel"] = self.channel

        user_agent = (
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
        )
        try:
            if self.user_data_dir:
                # Persistent profile: keeps the IdP session and MFA-remember
                # cookies between connects. 0o700 — the profile stores live
                # session cookies.
                profile_dir = os.path.expanduser(self.user_data_dir)
                os.makedirs(profile_dir, mode=0o700, exist_ok=True)
                self._context = await self._playwright.chromium.launch_persistent_context(
                    profile_dir, user_agent=user_agent, **launch_args
                )
            else:
                self._browser = await self._playwright.chromium.launch(**launch_args)
        except Exception as exc:
            # ``async_playwright().start()`` already spawned the driver
            # process. If launch raises, ``__aexit__`` will never run
            # (because ``__aenter__`` aborted), so stop the driver here
            # to avoid leaking node subprocesses + sockets. Swallow
            # cleanup errors - they shouldn't mask the real failure.
            try:
                if self._playwright:
                    await self._playwright.stop()
            except Exception:
                pass
            self._playwright = None
            # Most common cause: ``pip install ...[chrome]`` ran but
            # ``playwright install chromium`` didn't, so the Chromium
            # binary is missing. Playwright's own message is dense, so
            # we wrap it with the actionable next step.
            msg = str(exc).lower()
            if "xserver" in msg or "missing x server" in msg:
                raise RuntimeError(
                    "There is no display to open the browser on. "
                    "Use --browser-display-mode hidden to run it without a window."
                ) from exc
            if "executable" in msg or "browsertype" in msg or "doesn't exist" in msg:
                raise RuntimeError(
                    "Chromium isn't available to Playwright. Either:\n"
                    "  • run `playwright install chromium` (one-off; downloads the "
                    "~150 MB bundle into your virtualenv), or\n"
                    "  • point at an already-installed browser with "
                    "`--chrome-executable /path/to/chromium` (e.g. /usr/bin/chromium), or\n"
                    "  • use `--chrome-channel chrome|msedge` if you have Google "
                    "Chrome / Microsoft Edge installed."
                ) from exc
            raise
        if self._context is None:
            self._context = await self._browser.new_context(user_agent=user_agent)
        # launch_persistent_context opens with an initial blank page.
        pages = self._context.pages
        self._page = pages[0] if pages else await self._context.new_page()
        self._page.set_default_timeout(self.timeout)
        self._context.on("request", self._note_request)

    async def authenticate_at(
        self,
        url: str,
        credentials: Credentials | None = None,
        final_url: str | None = None,
        token_cookie_name: str | None = None,
    ) -> dict[str, str]:
        """Navigate to the login URL and auto-fill credentials.

        Parameters
        ----------
        url : str
            The SAML login URL.
        credentials : Credentials or None
            Username/password/TOTP credentials for auto-fill.
        final_url : str or None
            The URL that indicates authentication is complete.
        token_cookie_name : str or None
            The cookie name containing the SSO token.

        Returns
        -------
        dict[str, str]
            Cookies from the browser context after authentication.
        """
        if not self._page:
            raise RuntimeError("Browser not started. Call spawn() first.")

        self._reset_secrets()
        if self.user_data_dir and token_cookie_name:
            # The kept profile can hold the token of an earlier login, which
            # would be taken for the result of this one.
            await self._context.clear_cookies(name=token_cookie_name)
        logger.info("Chrome: navigating to login URL", url=url_for_log(url))
        await self._page.goto(url, wait_until="domcontentloaded")

        # Some gateways set the cookie to a placeholder on the login page already.
        placeholder = None
        if not self._is_back(self._page.url, url, final_url):
            placeholder = await self._cookie(token_cookie_name)

        max_steps = 30
        clicked_selectors: set[str] = set()
        helper_selectors = _helper_click_selectors(credentials)
        for step in range(max_steps):
            current_url = self._page.url
            logger.debug("Chrome: auth step", step=step, url=url_for_log(current_url))

            # Check if we reached the final URL
            if final_url and self._url_matches(current_url, final_url):
                logger.info("Chrome: reached final URL")
                break

            # Check cookies for token
            if token_cookie_name:
                cookies = await self._context.cookies()
                for cookie in cookies:
                    if cookie["name"] == token_cookie_name and cookie["value"] != placeholder:
                        logger.info("Chrome: found SSO token cookie")
                        self.cookies = {c["name"]: c["value"] for c in cookies}
                        self.url = current_url
                        return self.cookies

            # Auto-fill credentials and report MFA prompts without repeatedly refreshing the page.
            filled_any = False
            if credentials:
                filled_any = await self._auto_fill(credentials)
            await self._detect_mfa_challenge()

            # Wait for navigation or page change
            try:
                await self._page.wait_for_load_state("domcontentloaded", timeout=5000)
                # Small delay for JavaScript to update the DOM
                await asyncio.sleep(1)
            except Exception:  # nosec
                pass

            # Check if URL changed (navigation happened)
            new_url = self._page.url
            if new_url == current_url:
                # No navigation - click helper choices once per session, and
                # submit when something was filled in, when a filled-in
                # password or code was not submitted yet, or on "Stay signed
                # in?". ``filled_any`` alone is not enough: Microsoft's login
                # page keeps its address from the email to the password to
                # the "Stay signed in?" screen, and shows the password field
                # while the email screen is still displayed, so the password
                # is filled in one step before its screen needs the click.
                # A click there could send it a second time.
                if await self._visible(_TRUST_SELECTORS):
                    # Keycloak's "Trust this device?": its own button for the
                    # answer, once, and no other click on that page. Not on a
                    # page that also has to do with the password or the code.
                    secrets = [sel for _what, selectors in _SECRETS for sel in selectors]
                    if not await self._holds_sent() and not await self._visible(secrets):
                        answer = _TRUST_SELECTORS[0 if self.trust_device else 1]
                        await self._try_click_selectors([answer], clicked_selectors)
                elif not await self._holds_sent():
                    answers_no = await self._answers_no()
                    if answers_no is None:
                        pass
                    elif answers_no:
                        # Its own button, once, and no other click on that screen.
                        if not await self._said_no():
                            await self._said_no(True)
                            # Only on a page with the box, also if it changed meanwhile.
                            button = f":root:has({STAY_SIGNED_IN_BOX}) {STAY_SIGNED_IN_NO}"
                            if await self._try_click_selectors([button], set()):
                                logger.info(
                                    "The login page asks whether to stay signed in. The answer is no."
                                )
                            else:
                                await self._said_no(False)
                    else:
                        await self._try_click_selectors(helper_selectors, clicked_selectors)
                        if await self._submit_wanted(filled_any):
                            await self._try_click_selectors(_SUBMIT_SELECTORS, set())
                with contextlib.suppress(Exception):
                    await self._page.wait_for_url(
                        lambda u: u != current_url,  # noqa: B023
                        timeout=5000,
                    )

        # Collect all cookies
        cookies = await self._context.cookies()
        self.cookies = {c["name"]: c["value"] for c in cookies}
        self.url = self._page.url
        return self.cookies

    async def _visible(self, selectors) -> bool:
        for sel in selectors:
            try:
                if await self._page.locator(sel).first.is_visible(timeout=100):
                    return True
            except Exception:  # nosec
                continue
        return False

    async def _cookie(self, name):
        for cookie in await self._context.cookies() if name else []:
            if cookie["name"] == name:
                return cookie["value"]
        return None

    @staticmethod
    def _is_back(current, login, final):
        """True if the page is at the gateway again, after the login page."""
        from urllib.parse import urlparse

        current, login, final = urlparse(current), urlparse(login), urlparse(final or login)
        return current.netloc == final.netloc and current.path != login.path

    async def _auto_fill(self, credentials: Credentials) -> bool:
        """Auto-fill form fields with credentials. Returns True if a field changed."""
        filled_any = False
        self._filled_now = set()
        if credentials.username:
            filled_any |= await self._fill(
                "username", _USERNAME_SELECTORS, lambda: credentials.username
            )
        filled_any |= await self._fill(
            "password", _PASSWORD_SELECTORS, lambda: credentials.password
        )
        filled_any |= await self._fill(
            "one-time code", _TOTP_SELECTORS, lambda: self._code(credentials)
        )
        return filled_any

    def _code(self, credentials):
        """The one-time code, for a field that is about to be filled. A
        field is filled once at a host, so a source that gives a code is
        asked once there; one that gives none is not asked again in this
        login."""
        if self._no_code:
            return None
        code = credentials.totp
        self._no_code = not code
        return code

    async def _fill(self, what, selectors, value_of) -> bool:
        """Fill the first visible, empty field of ``selectors``.

        ``value_of`` is only called when there is a field for the value, so a
        password manager is asked for the one-time code when the page wants
        it, not on every step.
        """
        for sel in selectors:
            try:
                el = self._page.locator(sel).first
                if not await el.is_visible(timeout=500) or await el.input_value():
                    continue
            except Exception:  # nosec
                continue
            host = self._host()
            if what != "username" and (what in self._sent or (what, host) in self._entered):
                return False
            value = value_of()
            if not value:
                return False
            try:
                await el.fill(value)
            except Exception:  # nosec
                continue
            if what != "username":
                self._entered[(what, host)] = value
                self._filled_now.add(what)
            logger.debug(f"Chrome: filled {what}", selector=sel)
            return True
        return False

    def _host(self) -> str:
        return urlparse(getattr(self._page, "url", "") or "").netloc

    def _note_request(self, request) -> None:
        """Remember a filled-in password or code once a request carries it."""
        if not self._entered or request.method != "POST":
            return
        try:
            body = request.post_data or ""
        except Exception:  # nosec - a body that is not text
            return
        for (what, _host), value in self._entered.items():
            if what not in self._sent and _carries(body, value):
                self._sent.add(what)
                once.take(_KINDS[what])  # for the whole login attempt
                logger.debug(f"Chrome: the login page sent the {what}")

    async def _detect_mfa_challenge(self):
        """Log a clear hint when the page is waiting for push/number MFA (#17)."""
        with contextlib.suppress(Exception):
            element = self._page.locator(_MFA_NUMBER_SELECTOR).first
            if await element.is_visible(timeout=200):
                number = (await element.inner_text()).strip()
                if number.isdecimal() and number != self._mfa_number:
                    self._mfa_number = number
                    logger.info(f"Enter {number} in the authenticator app")
                return True
        for sel in _MFA_CHALLENGE_SELECTORS:
            try:
                if await self._page.locator(sel).first.is_visible(timeout=200):
                    logger.info(
                        "Chrome: MFA challenge detected; approve it in your authenticator/security-key flow"
                    )
                    return True
            except Exception:  # nosec
                continue
        return False

    async def _pending_secret(self) -> str | None:
        """The password or code that was filled in here and not submitted yet.

        Microsoft's login page shows the password field while the email
        screen is still displayed, so ``_auto_fill`` fills it one step before
        the password screen needs its click. Only a value this program filled
        in counts, never one typed by hand. This submits it once per host and
        not at all after a request has carried it, also when the page shows
        its error in an element that ``_ERROR_SELECTORS`` does not know.
        """
        for sel in _ERROR_SELECTORS:
            try:
                if await self._page.locator(sel).first.is_visible(timeout=100):
                    return None
            except Exception:  # nosec
                continue
        host = self._host()
        for what, selectors in _SECRETS:
            value = self._entered.get((what, host))
            if value is None or what in self._sent or (what, host) in self._resubmitted:
                continue
            for sel in selectors:
                try:
                    el = self._page.locator(sel).first
                    if await el.is_visible(timeout=200) and await el.input_value() == value:
                        return what
                except Exception:  # nosec
                    continue
        return None

    async def _submit_wanted(self, filled_any: bool) -> bool:
        """Whether to click the submit button of the page in this step.

        Yes if something was filled in, if a filled-in password or code was
        not submitted yet, or on "Stay signed in?". But a password or code
        from an earlier step goes out with the page only once more, as the
        pending one: not because another field was filled in again.
        """
        pending = await self._pending_secret()
        if pending in self._filled_now:
            pending = None
        if await self._asks_again():  # first, so that it is logged
            return False
        host = self._host()
        for what, selectors in _SECRETS:
            value = self._entered.get((what, host))
            if value is None or what == pending or what in self._filled_now:
                continue
            for sel in selectors:
                try:
                    el = self._page.locator(sel).first
                    if await el.is_visible(timeout=100) and await el.input_value() == value:
                        return False
                except Exception:  # nosec
                    continue
        if not (filled_any or pending or await self._is_kmsi_page()):
            return False
        if pending:
            self._resubmitted.add((pending, host))
        # The click sends what was filled in, also where no request shows it.
        for what in self._filled_now | ({pending} if pending else set()):
            once.take(_KINDS[what])
        return True

    async def _holds_sent(self) -> bool:
        """The page has a password or code in some field, seen or not, that
        already went out with a request. Nothing is clicked there."""
        sent = {value for (what, _host), value in self._entered.items() if what in self._sent}
        if not sent:
            return False
        try:
            values = await self._page.evaluate(
                "Array.from(document.querySelectorAll('input, textarea'), e => e.value)"
            )
        except Exception:  # nosec - the page is on its way to another one
            return False
        if not sent & set(values):
            return False
        if "held" not in self._asked_again:
            self._asked_again.add("held")
            logger.warning(
                "The login page holds the password or the code again. Nothing is clicked "
                "there: go on yourself, or check them and start the login again."
            )
        return True

    async def _asks_again(self) -> bool:
        """The page wants a password or code again that was already filled in.

        That happens after a wrong password or an expired code, often with
        the field emptied. It is not filled in again, so nothing is submitted:
        the user enters it, or the login ends.
        """
        host = self._host()
        for what, selectors in _SECRETS:
            if what not in self._sent and (what, host) not in self._entered:
                continue
            for sel in selectors:
                try:
                    el = self._page.locator(sel).first
                    if await el.is_visible(timeout=200) and not await el.input_value():
                        if what not in self._asked_again:
                            self._asked_again.add(what)
                            logger.warning(
                                f"The login page asks for the {what} again. It is not "
                                "sent a second time: enter it yourself, or check it "
                                "and start the login again."
                            )
                        return True
                except Exception:  # nosec
                    continue
        return False

    async def _is_kmsi_page(self) -> bool:
        """Detect the "Stay signed in?" (KMSI) page so it can be submitted.

        A page that also shows a field for the password or the code is a login
        form with such a checkbox, not that page. Submitting it on every step
        would send a rejected password again and again.
        """
        for _what, selectors in _SECRETS:
            for sel in selectors:
                try:
                    if await self._page.locator(sel).first.is_visible(timeout=100):
                        return False
                except Exception:  # nosec
                    continue
        for sel in _KMSI_SELECTORS:
            try:
                if await self._page.locator(sel).first.is_visible(timeout=200):
                    return True
            except Exception:  # nosec
                continue
        return False

    async def _said_no(self, mark: bool | None = None) -> bool:
        """Whether the document shown now got the answer no. Kept in the
        document, so that the same question in a new one is answered again."""
        script = "window.saidNoToStaySignedIn" + ("" if mark is None else f" = {json.dumps(mark)}")
        try:
            return await self._page.evaluate(script) is True
        except Exception:  # nosec - the page is on its way to another one
            return False

    async def _answers_no(self) -> bool | None:
        """Whether this is Microsoft's "Stay signed in?" with its button for
        no, to be answered with it and with nothing else: the screen has the
        box "Don't show this again" and that button. It stays that screen
        after the answer for as long as the box is there, also if the page
        takes its buttons away while it works.

        Not a page with a field for the user name, the password or the
        code that this program would fill in: a form with that box and a
        button to go back is handled as before.

        Where the page has the box but not the button, it gets the answer of
        earlier versions, and that is said once.

        None if looking at the page failed, as it can while the page goes
        to another one: nothing is clicked in this step."""
        if self.stay_signed_in:
            return False

        async def seen(selector):
            return await self._page.locator(selector).first.is_visible()

        try:
            if not await seen(STAY_SIGNED_IN_BOX):
                return False
            # Any of them that is seen, not only the first in the page.
            fields = ", ".join(_USERNAME_SELECTORS + _PASSWORD_SELECTORS + _TOTP_SELECTORS)
            if await self._page.locator(f"{fields} >> visible=true").count():
                if "stay" not in self._asked_again and await seen(STAY_SIGNED_IN_NO):
                    self._asked_again.add("stay")
                    logger.warning(FORM_ANSWER)
                return False
            if await self._page.evaluate("window.saidNoToStaySignedIn") is True:
                return True
            if await seen(STAY_SIGNED_IN_NO):
                return True
        except Exception:  # nosec
            return None
        if "stay" not in self._asked_again and await self._is_kmsi_page():
            self._asked_again.add("stay")
            logger.warning(OLD_ANSWER)
        return False

    async def _try_click_selectors(self, selectors: list[str], clicked: set[str] | None = None):
        """Try to click elements matching the given selectors.

        Checkboxes that are already checked are skipped instead of clicked,
        so a helper checkbox (KMSI / MFA-remember) is never toggled back off.
        """
        clicked = clicked if clicked is not None else set()
        for sel in selectors:
            if sel in clicked:
                continue
            try:
                el = self._page.locator(sel).first
                if await el.is_visible(timeout=300):
                    try:
                        el_type = (await el.get_attribute("type") or "").lower()
                        if el_type == "checkbox" and await el.is_checked():
                            clicked.add(sel)
                            continue
                    except Exception:  # nosec
                        pass
                    await el.click()
                    clicked.add(sel)
                    logger.debug("Chrome: clicked element", selector=sel)
                    return True
            except Exception:  # nosec
                continue
        return False

    @staticmethod
    def _url_matches(current: str, target: str) -> bool:
        """Check if current URL matches the target (ignoring query params)."""
        from urllib.parse import urlparse

        c = urlparse(current)
        t = urlparse(target)
        return c.scheme == t.scheme and c.netloc == t.netloc and c.path == t.path

    async def close(self):
        """Close the browser and clean up."""
        if self._context and not self._browser:
            # launch_persistent_context has no separate Browser object —
            # closing the context shuts Chromium down and flushes the
            # persistent profile to disk.
            await self._context.close()
        self._context = None
        if self._browser:
            await self._browser.close()
            self._browser = None
        if self._playwright:
            await self._playwright.stop()
            self._playwright = None

    async def __aenter__(self):
        await self.spawn()
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb):
        await self.close()
