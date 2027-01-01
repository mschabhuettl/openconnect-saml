import asyncio
import contextlib
import json
import logging
import multiprocessing
import os
import signal
import sys
import time
from importlib import resources
from types import SimpleNamespace
from urllib.parse import urlparse

import attr
import structlog
from PyQt6.QtCore import Qt, QTimer, QUrl, pyqtSlot
from PyQt6.QtNetwork import QNetworkCookie, QNetworkProxy
from PyQt6.QtWebEngineCore import QWebEnginePage, QWebEngineProfile, QWebEngineScript
from PyQt6.QtWebEngineWidgets import QWebEngineView
from PyQt6.QtWidgets import (
    QApplication,
    QInputDialog,
    QLineEdit,
    QMessageBox,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

# WebAuthn UX support arrived in QtWebEngine 6.7. Older versions don't expose
# QWebEngineWebAuthUxRequest, so we feature-detect and fall back gracefully (#24).
try:
    from PyQt6.QtWebEngineCore import QWebEngineWebAuthUxRequest

    _HAS_WEBAUTHN_UX = True
except ImportError:  # pragma: no cover - depends on Qt build
    QWebEngineWebAuthUxRequest = None  # type: ignore[assignment,misc]
    _HAS_WEBAUTHN_UX = False

from openconnect_saml import config
from openconnect_saml.redact import (
    RedactingFormatter,
    quiet_libraries,
    show_uncaught,
    url_for_log,
)

app = None
profile = None
logger = structlog.get_logger("webengine")


def _show_and_end(kind, exc, trace):
    """An error nobody caught ends the window, as it does with no hook set:
    shown like every other line, and then the end PyQt gives it."""
    try:
        show_uncaught(kind, exc, trace)
    finally:
        os.abort()


def configure_webengine_logger(level):
    """Configure structlog for the webengine subprocess to use stderr, at the
    level of the program that started it."""
    structlog.configure(
        processors=[
            structlog.stdlib.add_log_level,
            structlog.stdlib.add_logger_name,
            structlog.processors.format_exc_info,
            structlog.stdlib.ProcessorFormatter.wrap_for_formatter,
        ],
        logger_factory=structlog.stdlib.LoggerFactory(),
    )
    formatter = RedactingFormatter(
        processor=structlog.dev.ConsoleRenderer(exception_formatter=structlog.dev.plain_traceback)
    )
    quiet_libraries()
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(formatter)
    root_logger = logging.getLogger()
    root_logger.handlers.clear()
    root_logger.addHandler(handler)
    root_logger.setLevel(level)


@attr.s
class Url:
    url = attr.ib()


@attr.s
class Credentials:
    credentials = attr.ib()


@attr.s
class StartupInfo:
    url = attr.ib()
    credentials = attr.ib()


@attr.s
class Released:
    """The password or the one-time code was written into the login page."""

    kind = attr.ib()


@attr.s
class SetCookie:
    name = attr.ib()
    # Messages from the browser process are logged at DEBUG; the value may
    # be the SSO token.
    value = attr.ib(repr=False)


class Process(multiprocessing.Process):
    def __init__(self, proxy, display_mode, window_width=800, window_height=600):
        super().__init__()

        self._commands = multiprocessing.Queue()
        self._states = multiprocessing.Queue()
        # What the program logs, the window logs: read here, in the program.
        self.log_level = logging.getLogger().getEffectiveLevel()
        self.proxy = proxy
        self.display_mode = display_mode
        self.window_width = window_width
        self.window_height = window_height

    def authenticate_at(self, url, credentials):
        self._commands.put(StartupInfo(url, credentials))

    async def get_state_async(self):
        while self.is_alive():
            try:
                return self._states.get_nowait()
            except multiprocessing.queues.Empty:
                await asyncio.sleep(0.01)
        if not self.is_alive():
            raise EOFError()

    def run(self):
        # To work around funky GC conflicts with C++ code by ensuring QApplication terminates last
        global app
        global profile

        # Redirect all logging to stderr to avoid polluting stdout
        configure_webengine_logger(self.log_level)
        sys.excepthook = _show_and_end

        signal.signal(signal.SIGTERM, on_sigterm)
        signal.signal(signal.SIGINT, signal.SIG_DFL)

        cfg = config.load()

        argv = sys.argv.copy()
        if self.display_mode == config.DisplayMode.HIDDEN:
            argv += ["-platform", "minimal"]
            # Nothing is drawn, but Chromium still tries GPU compositing
            # against the minimal platform and logs D3D/Skia errors per frame.
            os.environ["QTWEBENGINE_CHROMIUM_FLAGS"] = (
                os.environ.get("QTWEBENGINE_CHROMIUM_FLAGS", "") + " --disable-gpu"
            ).strip()
        app = QApplication(argv)
        profile = QWebEngineProfile("openconnect-saml")

        if self.proxy:
            parsed = urlparse(self.proxy)
            if parsed.scheme.startswith("socks5"):
                proxy_type = QNetworkProxy.ProxyType.Socks5Proxy
            elif parsed.scheme.startswith("http"):
                proxy_type = QNetworkProxy.ProxyType.HttpProxy
            else:
                raise ValueError("Unsupported proxy type", parsed.scheme)
            proxy = QNetworkProxy(proxy_type, parsed.hostname, parsed.port)

            QNetworkProxy.setApplicationProxy(proxy)

        # In order to make Python able to handle signals
        force_python_execution = QTimer()
        force_python_execution.start(200)

        def ignore():
            pass

        force_python_execution.timeout.connect(ignore)
        web = WebBrowser(cfg.fill_rules(), self._states.put, profile, cfg.answers_stay_signed_in)
        web.resize(self.window_width, self.window_height)

        startup_info = self._commands.get()
        logger.info("Browser started")

        logger.info("Loading page", url=url_for_log(startup_info.url))

        web.authenticate_at(QUrl(startup_info.url), startup_info.credentials)

        web.show()
        rc = app.exec()

        logger.info("Exiting browser")
        return rc

    async def wait(self):
        while self.is_alive():
            await asyncio.sleep(0.01)
        self.join()


def on_sigterm(signum, frame):
    global profile
    logger.info("Terminate requested.")
    # Force flush cookieStore to disk. Without this hack the cookieStore may
    # not be synced at all if the browser lives only for a short amount of
    # time. Something is off with the call order of destructors as there is no
    # such issue in C++.

    # See: https://github.com/qutebrowser/qutebrowser/commit/8d55d093f29008b268569cdec28b700a8c42d761
    cookie = QNetworkCookie()
    profile.cookieStore().deleteCookie(cookie)

    # Give some time to actually save cookies
    exit_timer = QTimer(app)
    exit_timer.timeout.connect(QApplication.quit)
    exit_timer.start(1000)  # ms


class WebBrowser(QWebEngineView):
    def __init__(self, auto_fill_rules, on_update, profile, answers_stay_signed_in=False):
        super().__init__()
        self._on_update = on_update
        self._auto_fill_rules = auto_fill_rules
        # The built-in rules answer "Stay signed in?" with no: said once,
        # and a page that got this answer gets no other click on that screen
        self._answers_no = answers_stay_signed_in
        self._says_no = self._says_old_answer = answers_stay_signed_in
        self._webauthn_request = None
        # What was written into a page in this login, the clicks left for
        # the page that got it, and the pages that get nothing more
        self._written = {}
        self._clicks_left = {}
        self._clicks_after = 0
        self._code_page = None
        self._stopped = set()
        self._asking = False
        self._waiting = QTimer(self)
        self._waiting.setSingleShot(True)
        self._waiting.timeout.connect(self._waited_too_long)
        page = QWebEnginePage(profile, self)
        self.setPage(page)
        cookie_store = self.page().profile().cookieStore()
        cookie_store.cookieAdded.connect(self._on_cookie_added)
        self.page().loadFinished.connect(self._on_load_finished)
        self._wire_diagnostics(page)
        self._wire_webauthn(page)

    def _wire_webauthn(self, page):
        """Connect the QtWebEngine WebAuthn UX signal so hardware tokens work (#24).

        Without this handler QtWebEngine silently drops WebAuthn challenges,
        so Yubikey/Nitrokey LEDs never light up when DUO/Cisco asks for a
        security key. Requires Qt 6.7+; older versions degrade to the previous
        broken behavior with a logged warning instead of crashing.
        """
        if not _HAS_WEBAUTHN_UX:
            logger.warning(
                "QtWebEngine < 6.7 detected - hardware security keys (FIDO2/WebAuthn) "
                "are not supported in qt mode. Use --browser chrome instead."
            )
            return
        signal_name = (
            "webAuthUxRequested"
            if hasattr(page, "webAuthUxRequested")
            else "webAuthnUxRequested"
            if hasattr(page, "webAuthnUxRequested")
            else None
        )
        if signal_name is None:
            logger.warning(
                "QtWebEngine has QWebEngineWebAuthUxRequest but no UX signal - "
                "hardware security keys may not work."
            )
            return
        getattr(page, signal_name).connect(self._on_webauthn_ux_requested)
        logger.debug("WebAuthn UX handler connected", signal=signal_name)

    def _wire_diagnostics(self, page):
        """Verbose tracing for the WebAuthn-not-firing follow-up on #24.

        QtWebEngine doesn't reliably surface "DUO asked for a security
        key but the OS-level WebAuthn API was unreachable" - the
        ``webAuthUxRequested`` signal simply never fires. Without the
        usual JS console + permission-request hooks the user sees
        nothing in ``--log-level DEBUG`` either.

        This method routes the relevant signals to our logger so the
        next debug round shows:

        - every ``console.log/warn/error`` from the IdP page (DUO is
          chatty about WebAuthn capability detection);
        - every ``featurePermissionRequested`` (Geolocation, Mic,
          Camera, Notifications) - gives a hint when DUO probes for
          capabilities the IdP needs;
        - libfido2 availability on the host. QtWebEngine on Linux
          delegates the actual hardware-key ceremony to libfido2; if
          it's missing or its udev rules aren't in place the security
          key won't blink even when the JS-side WebAuthn API is
          available.
        """
        # JavaScript console messages - re-route through our logger.
        # ``QWebEnginePage.javaScriptConsoleMessage`` is normally a
        # virtual we'd subclass, but assigning a callable on the
        # instance also works and keeps the diagnostic local.
        page.javaScriptConsoleMessage = self._log_js_console
        # ``featurePermissionRequested`` / ``selectClientCertificate``
        # fire when JS asks for capabilities QtWebEngine gates. WebHID
        # / WebUSB are *not* available in QtWebEngine 6.x at all -
        # if DUO falls back to the WebUSB path on key-detection, that
        # explains the no-blink behaviour.
        if hasattr(page, "featurePermissionRequested"):
            page.featurePermissionRequested.connect(
                lambda url, feat: logger.debug(
                    "Feature permission probed by IdP",
                    url=url_for_log(url.toString()),
                    feature=int(feat),
                )
            )
        if hasattr(page, "selectClientCertificate"):
            page.selectClientCertificate.connect(
                lambda selection: logger.debug(
                    "Client certificate selector requested by IdP",
                    count=len(getattr(selection, "certificates", lambda: [])()),
                )
            )
        # ``loadStarted`` / ``urlChanged`` are noisy but useful when
        # the WebAuthn redirect happens via a hash fragment that
        # ``loadFinished`` alone misses.
        if hasattr(page, "urlChanged"):
            page.urlChanged.connect(
                lambda url: logger.debug("URL changed", url=url_for_log(url.toString()))
            )

        self._log_libfido2_availability()

    @staticmethod
    def _log_js_console(level, message, line, source_id):
        """Forward IdP page's ``console.log`` calls to our logger.

        Levels: 0=Info, 1=Warning, 2=Error.
        """
        levels = {0: "info", 1: "warning", 2: "error"}
        logger.debug(
            "JS console",
            level=levels.get(level, str(level)),
            message=message,
            line=line,
            source=url_for_log(source_id),
        )

    @staticmethod
    def _log_libfido2_availability():
        """Log whether the host has the libfido2 library QtWebEngine
        needs to drive USB security keys on Linux. Missing libfido2 is
        a common silent reason WebAuthn never reaches the key.
        """
        import ctypes.util

        path = ctypes.util.find_library("fido2")
        if path:
            logger.debug("libfido2 detected", path=path)
        else:
            logger.warning(
                "libfido2 NOT found on this host. QtWebEngine uses libfido2 "
                "to drive USB security keys on Linux; without it FIDO2 / "
                "WebAuthn requests will silently fail. Install your distro's "
                "libfido2 package (e.g. ``libfido2-1`` on Debian/Ubuntu, "
                "``libfido2`` on Arch, ``libfido2`` on Fedora) and ensure the "
                "udev rules grant your user access to /dev/hidraw* devices."
            )

    # No @pyqtSlot decorator: the signal is
    # ``webAuthUxRequested(QWebEngineWebAuthUxRequest*)`` and PyQt6 6.11+
    # rejects ``@pyqtSlot(object)`` as incompatible (#24, regression
    # introduced in v0.8.2). An undecorated slot accepts the request
    # object directly without requiring us to import the C++ type at
    # decorator-evaluation time (which would also fail on Qt < 6.7).
    def _on_webauthn_ux_requested(self, request):
        """Driver for the WebAuthn UX state machine (#24)."""
        self._webauthn_request = request
        with contextlib.suppress(AttributeError, TypeError):
            request.stateChanged.connect(lambda s, r=request: self._handle_webauthn_state(r))
        self._handle_webauthn_state(request)

    def _handle_webauthn_state(self, request):
        if QWebEngineWebAuthUxRequest is None:
            return
        states = QWebEngineWebAuthUxRequest.WebAuthUxState
        try:
            state = request.state()
        except (AttributeError, TypeError):
            return

        if state == states.SelectAccount:
            # userNames may be a property, a callable, or absent depending on
            # the QtWebEngine build. Try the callable form first, then fall
            # back to property access.
            raw = getattr(request, "userNames", None)
            try:
                names = list(raw() or []) if callable(raw) else list(raw or [])
            except (AttributeError, TypeError):
                names = []
            if not names:
                request.cancel()
                return
            choice, ok = QInputDialog.getItem(
                self, "Select security key account", "Account:", names, 0, False
            )
            if ok and choice:
                request.setSelectedAccount(choice)
            else:
                request.cancel()

        elif state == states.CollectPin:
            pin, ok = QInputDialog.getText(
                self,
                "Security key PIN",
                "Enter your security key PIN:",
                QLineEdit.EchoMode.Password,
            )
            if ok and pin:
                request.setPin(pin)
            else:
                request.cancel()

        elif state == states.FinishTokenCollection:
            QMessageBox.information(
                self,
                "Touch your security key",
                "Touch your security key (Yubikey, Nitrokey, …) to continue.",
            )

        elif state == states.RequestFailed:
            QMessageBox.critical(
                self,
                "Security key error",
                "WebAuthn request failed. Try --browser chrome if this persists.",
            )
            request.cancel()

    def createWindow(self, type):
        if type == QWebEnginePage.WebWindowType.WebDialog:
            self._popupWindow = WebPopupWindow(self.page().profile())
            return self._popupWindow.view()

    def authenticate_at(self, url, credentials):
        script_source = resources.read_text(__package__, "user.js", encoding="utf-8")
        script = QWebEngineScript()
        script.setInjectionPoint(QWebEngineScript.InjectionPoint.DocumentCreation)
        script.setWorldId(QWebEngineScript.ScriptWorldId.ApplicationWorld)
        script.setSourceCode(script_source)
        self.page().scripts().insert(script)

        if credentials:
            logger.info("Initiating autologin", user=getattr(credentials, "username", "<unknown>"))
            # The password and the code stay in this process and are not part
            # of the script that runs in the page. The code is asked for when
            # a page has a field for it: until then only whether there is one.
            fills = {rule.fill for rules in self._auto_fill_rules.values() for rule in rules}
            self._credentials = credentials
            self._code_asked = False
            self._values = SimpleNamespace(
                **{
                    kind: getattr(credentials, kind, None)
                    for kind in FILLS
                    if kind in fills and kind != "totp"
                },
                totp=None,
            )
            available = SimpleNamespace(
                **{**vars(self._values), "totp": can_give_code(credentials)}
            )
            for url_pattern, rules in self._auto_fill_rules.items():
                script = QWebEngineScript()
                script.setInjectionPoint(QWebEngineScript.InjectionPoint.DocumentReady)
                script.setWorldId(QWebEngineScript.ScriptWorldId.ApplicationWorld)
                script.setSourceCode(
                    f"""
// ==UserScript==
// @include {url_pattern}
// ==/UserScript==

function autoFill() {{
    {get_selectors(rules, available)}
    setTimeout(autoFill, 1000);
}}
autoFill();
"""
                )
                self.page().scripts().insert(script)

            self._poll_timer = QTimer(self)
            self._poll_timer.timeout.connect(self._poll)
            self._poll_timer.start(300)

        if QApplication.platformName() == "minimal":
            self._waiting.start(int(HIDDEN_WAIT * 1000))
        self.load(QUrl(url))

    def _waited_too_long(self):
        logger.error(
            f"The hidden window has not finished the login in {HIDDEN_WAIT} seconds. "
            "It ends here: run it without --browser-display-mode hidden to see what "
            "the page says.",
            url=url_for_log(self.page().url().toString()),
        )
        QApplication.quit()

    def _poll(self):
        # One question at a time: a second answer to the same report of a
        # page would be taken for the page asking again.
        if self._asking:
            return
        self._asking = True
        self.page().runJavaScript(
            REPORT, QWebEngineScript.ScriptWorldId.ApplicationWorld.value, self._decide
        )

    def _decide(self, report):
        """Answer what the script in the page reports. It fills in and clicks
        nothing that has to do with the password or the code by itself.

        Each of the two is written once in a login, into one field, and the
        page it went to gets one click for it. A page that wants it again,
        or that holds it in some field, gets nothing more: the user goes on.
        """
        report = json.loads(report or "null")
        answer = self._answer(report) if report else None
        if not answer:
            self._asking = False
            return
        self.page().runJavaScript(
            f"{{ let state = window.autoFillState; if (state?.id === {json.dumps(report['id'])}) "
            f"{{ {answer} }} }}",
            QWebEngineScript.ScriptWorldId.ApplicationWorld.value,
            lambda _result: setattr(self, "_asking", False),
        )

    def _answer(self, report):
        page = report["id"]
        if page in self._stopped:
            return None
        # A code that expires before its click is replaced. Nothing was sent yet.
        if (
            page == self._code_page
            and self._clicks_left[page]
            and (time.time() >= self._code_expires)
        ):
            value = self._value("totp")
            if not value:
                if not self._values.totp:
                    self._clicks_left[page] = 0  # the old one is not sent: the user's turn
                return None
            self._written["totp"] = value
            return f"state.rewrite('totp', {json.dumps(value)}); {self._good_until()}"
        for kind, how in report["wants"].items():
            if kind in self._written:
                return self._stop(page, f"The login page asks for the {WHAT[kind]} again.")
            if how == "empty":
                value = self._value(kind)
                if value:
                    self._written[kind] = value
                    self._clicks_left[page] = self._clicks_left.get(page, 0) + 1
                    self._on_update(Released(kind))
                    answer = f"state.write({json.dumps(kind)}, {json.dumps(value)});"
                    if kind == "totp":
                        self._code_page = page
                        answer += self._good_until()
                    return answer
            return None  # nothing is clicked while the field is there
        if report["late"] and page == self._code_page:
            # The code expired before the click that was allowed: it was not made.
            self._clicks_left[page] += 1
            return "state.late = false;"
        if report["stop"] and self._written:
            return self._stop(page, "The login page has rejected the login.")
        if not report["asks"]:
            return None
        asked = self._answers_no and report.get("question") is not None
        if asked and report["saidNo"]:
            return None  # also if the page takes its buttons away while it works
        if self._clicks_left.get(page):
            # The page that was given the password or the code: one click for each.
            self._clicks_left[page] -= 1
        elif self._written:
            if set(self._written.values()) & set(report["values"]):
                if page in self._clicks_left:
                    return None  # still in the field it was written to
                return self._stop(page, "The login page holds the password or the code again.")
            if self._clicks_after >= CLICKS_AFTER:
                return self._stop(page, "The login does not come to an end.")
            self._clicks_after += 1
        if asked and report["question"] == "known" and self._says_no:
            # Said with the permit: the page is mostly gone after the click.
            self._says_no = False
            logger.info("The login page asks whether to stay signed in. The answer is no.")
        if asked and report["question"] != "known" and self._says_old_answer:
            self._says_old_answer = False
            form = report["question"] == "form"
            logger.warning(config.FORM_ANSWER if form else config.OLD_ANSWER)
        return "state.asks = false; state.permit = performance.now() + 2000;"

    def _good_until(self):
        """Tells the page until when its code may be clicked on, in its own clock."""
        left = int((self._code_expires - time.time()) * 1000)
        return f"state.until = Date.now() + {left};"

    def _stop(self, page, why):
        self._stopped.add(page)
        logger.warning(
            f"{why} Nothing is filled in or clicked there any more: go on yourself, "
            "or close the window and check the saved password."
        )
        if QApplication.platformName() == "minimal":
            logger.error("Nobody can do that in a hidden window: the login ends here.")
            QApplication.quit()
        return "state.stopped = true;"

    def _value(self, kind):
        """The password, or a one-time code that is still valid."""
        if kind != "totp":
            return getattr(self._values, kind, None)
        if not self._code_asked or (self._values.totp and time.time() >= self._code_expires):
            self._code_asked = True
            expires = code_expires()  # Before the call, which can take seconds.
            self._values.totp = self._credentials.totp
            if not self._values.totp:
                logger.warning("No one-time code available, please enter it yourself")
                return None
            self._code_expires = expires
            if time.time() >= expires:
                return None  # Too old already, the next round gets another one.
        return self._values.totp

    def _on_cookie_added(self, cookie):
        logger.debug("Cookie set", name=to_str(cookie.name()))
        self._on_update(SetCookie(to_str(cookie.name()), to_str(cookie.value())))

    def _on_load_finished(self, success):
        url = self.page().url().toString()
        logger.debug("Page loaded", url=url_for_log(url))

        self._on_update(Url(url))


class WebPopupWindow(QWidget):
    def __init__(self, profile):
        super().__init__()
        self._view = QWebEngineView(self)

        super().setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        super().setSizePolicy(QSizePolicy.Policy.Minimum, QSizePolicy.Policy.Minimum)

        layout = QVBoxLayout()
        super().setLayout(layout)
        layout.addWidget(self._view)

        self._view.setPage(QWebEnginePage(profile, self._view))

        self._view.titleChanged.connect(super().setWindowTitle)
        self._view.page().geometryChangeRequested.connect(self.handleGeometryChangeRequested)
        self._view.page().windowCloseRequested.connect(super().close)

    def view(self):
        return self._view

    @pyqtSlot("const QRect")
    def handleGeometryChangeRequested(self, newGeometry):
        self._view.setMinimumSize(newGeometry.width(), newGeometry.height())
        super().move(newGeometry.topLeft() - self._view.pos())
        super().resize(0, 0)
        super().show()


def to_str(qval):
    return bytes(qval).decode()


def can_give_code(credentials) -> bool:
    """Whether there is a source for one-time codes, without asking one that
    is an app or a server."""
    if getattr(credentials, "_totp_provider", None) is not None:
        return True
    if getattr(credentials, "totp_source", "local") not in ("local", "none"):
        return True
    # A saved secret, also one that a setting has switched off since the
    # option can switch it on again: the code is computed here, nobody is asked.
    return bool(getattr(credentials, "totp", None))


def code_expires():
    """The time when a one-time code from now expires."""
    return (int(time.time()) // 30 + 1) * 30


FILLS = ("username", "password", "totp")
WHAT = {"password": "password", "totp": "one-time code"}
# Clicks in a login after the password or the code went out, on other pages
# than the one that got it: choosing a method, "Stay signed in?".
CLICKS_AFTER = 10
# A hidden window that has not finished a login after this many seconds is
# waiting for somebody who cannot see it. Counted from the start, so that
# no page can put it off, for example by loading itself again.
HIDDEN_WAIT = 180

# What WebBrowser._decide() gets to know about the page.
REPORT = (
    """(() => {
    var state = window.autoFillState;
    return state ? JSON.stringify({
        id: state.id, wants: state.wants ?? {}, asks: !!state.asks, stop: !!state.stop,
        late: !!state.late,
        question: !document.querySelector(BOX) ? null : document.querySelector(QUESTION)
            ? "known" : document.querySelector(NO) ? "form"
            : document.querySelector(FIELDS) ? null : "no button",
        saidNo: !!state.saidNo,
        values: Array.from(document.querySelectorAll("input, textarea"), e => e.value)
            .filter(Boolean),
    }) : null;
})()""".replace("BOX", json.dumps(config.STAY_SIGNED_IN_BOX))
    .replace("NO", json.dumps(config.STAY_SIGNED_IN_NO))
    .replace("QUESTION", json.dumps(config.QUESTION))
    .replace("FIELDS", json.dumps(config.FIELDS))
)

# Runs once a second. A click ends the round, and the next one has to wait: a
# second click while the page still works on the first breaks logins at Entra.
# The same element gets another one if other fields are visible now, or much
# later, and three at most.
#
# The script does not know the password or the code. It reports a field for
# them, and that it would click, and WebBrowser._decide() answers: by writing
# the value into the field once, by allowing one click, or not at all.
CLICK_SCRIPT = """
var state = window.autoFillState ??= {
    last: -Infinity, id: crypto.randomUUID(), seen: new WeakMap(), written: new WeakSet(),
};
if (state.stopped) { return; }
var clicks = [], visible = [], waiting = false;
state.wants = {};
state.target = {};
state.asks = false;
function shown(elem) {
    var box = elem.getBoundingClientRect();
    return box.width > 0 && box.height > 0 && box.right > 0 && box.bottom > 0
        && elem.checkVisibility({checkOpacity: true, checkVisibilityCSS: true,
                                 opacityProperty: true, visibilityProperty: true});
}
state.write = (kind, value) => {
    var elem = state.target[kind];
    delete state.wants[kind];
    if (!elem || !elem.isConnected || elem.value !== "") { return; }
    state.written.add(elem);
    (state.wrote ??= {})[kind] = elem;
    state.set(elem, value);
};
state.rewrite = (kind, value) => {
    var elem = state.wrote?.[kind];
    if (elem?.isConnected && elem.value !== "") { state.set(elem, value); }
};
state.set = (elem, value) => {
    elem.dispatchEvent(new Event("focus"));
    elem.value = value;
    elem.dispatchEvent(new Event("change", {bubbles: true}));
    elem.dispatchEvent(new Event("input", {bubbles: true}));
    elem.dispatchEvent(new Event("blur"));
};
// A field for the password or the code: one that can be seen, or that has
// something in it. Nothing is clicked while there is one that was not
// written by state.write(), or that is empty again.
function secret(selector, kind) {
    var first = document.querySelector(selector);
    if (first?.getClientRects().length) { visible.push(selector); }
    for (var elem of document.querySelectorAll(selector)) {
        var empty = elem.value === "", on = shown(elem);
        if (state.written.has(elem) ? !empty : empty && !on) { continue; }
        waiting = true;
        // Not in the first round: a field that only passes by gets nothing.
        var rounds = (state.seen.get(elem) ?? 0) + 1;
        state.seen.set(elem, rounds);
        if (rounds < 2) { continue; }
        if (empty && on && !state.target[kind]) {
            state.target[kind] = elem;
            state.wants[kind] = "empty";
        }
        state.wants[kind] ??= "filled";
    }
}
function clickOne() {
    var now = performance.now();
    if (visible.join() !== state.visible) {
        state.visible = visible.join();
        state.clicked = new WeakMap();
    }
    if (waiting || now - state.last < 5000) { return; }
    // Only now, because filling a field can make the page draw its buttons again.
    var elem = clicks.map(selector => document.querySelector(selector)).find(e => {
        var [last, times] = (e && state.clicked.get(e)) ?? [-Infinity, 0];
        return e && now - last >= 15000 && times < 3;
    });
    if (!elem) { return; }
    if (!(state.permit > now)) { state.asks = true; return; }
    state.permit = 0;
    // A code that has just expired is not sent: the window brings a new one.
    var code = state.wrote?.totp;
    if (code?.isConnected && code.value && Date.now() >= state.until) { state.late = true; return; }
    state.until = Infinity;  // this click sends it
    state.last = now;
    state.clicked.set(elem, [now, (state.clicked.get(elem)?.[1] ?? 0) + 1]);
    // "Stay signed in?" got its no: known from the click itself, not from
    // the permit, which the page may not have used in time.
    if (elem.matches(NO) && document.querySelector(BOX)) { state.saidNo = true; }
    elem.dispatchEvent(new Event("focus"));
    elem.click();
}
""".replace("BOX", json.dumps(config.STAY_SIGNED_IN_BOX)).replace(
    "NO", json.dumps(config.STAY_SIGNED_IN_NO)
)


def get_selectors(rules, credentials):
    statements = [CLICK_SCRIPT]
    for rule in rules:
        selector = json.dumps(rule.selector)
        if rule.action == "stop":
            statements.append(
                f"""var elem = document.querySelector({selector}); if (elem) {{ state.stop = true; return; }}"""
            )
        elif rule.fill:
            if rule.fill not in FILLS:
                logger.warning("Unknown value to fill in", type=rule.fill, possibilities=FILLS)
            elif not getattr(credentials, rule.fill, None):
                logger.warning("Credential info not available", type=rule.fill)
                if rule.fill != "username":
                    # The user types it: nothing is clicked while the field is
                    # there, or while one that nobody sees holds a value.
                    statements.append(
                        f"if (Array.from(document.querySelectorAll({selector}))"
                        '.some((el) => shown(el) || el.value !== ""))'
                        " { waiting = true; }"
                    )
            elif rule.fill == "username":
                value = json.dumps(credentials.username)
                statements.append(
                    f"""var elem = document.querySelector({selector}); if (elem) {{ if (elem.getClientRects().length) {{ visible.push({selector}); }} elem.dispatchEvent(new Event("focus")); elem.value = {value}; elem.dispatchEvent(new Event("change", {{bubbles: true}})); elem.dispatchEvent(new Event("input", {{bubbles: true}})); elem.dispatchEvent(new Event("blur")); }}"""
                )
            else:
                statements.append(f"secret({selector}, {json.dumps(rule.fill)});")
        elif rule.action == "click":
            statements.append(
                f"""var elem = document.querySelector({selector}); if (elem) {{ clicks.push({selector}); }}"""
            )
    statements.append("clickOne();")
    return "\n".join(statements)
