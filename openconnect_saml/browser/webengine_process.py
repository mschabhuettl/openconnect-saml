import asyncio
import contextlib
import json
import multiprocessing
import os
import signal
import sys
import time
from importlib import resources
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
from openconnect_saml.redact import url_for_log

app = None
profile = None
logger = structlog.get_logger("webengine")


def configure_webengine_logger():
    """Configure structlog for the webengine subprocess to use stderr."""
    import logging as _logging

    structlog.configure(
        processors=[
            structlog.stdlib.add_log_level,
            structlog.stdlib.add_logger_name,
            structlog.processors.format_exc_info,
            structlog.stdlib.ProcessorFormatter.wrap_for_formatter,
        ],
        logger_factory=structlog.stdlib.LoggerFactory(),
    )
    formatter = structlog.stdlib.ProcessorFormatter(processor=structlog.dev.ConsoleRenderer())
    handler = _logging.StreamHandler(sys.stderr)
    handler.setFormatter(formatter)
    root_logger = _logging.getLogger()
    root_logger.handlers.clear()
    root_logger.addHandler(handler)
    root_logger.setLevel(_logging.DEBUG)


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
        configure_webengine_logger()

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
        web = WebBrowser(cfg.auto_fill_rules, self._states.put, profile)
        web.resize(self.window_width, self.window_height)

        startup_info = self._commands.get()
        logger.info("Browser started", startup_info=startup_info)

        logger.info("Loading page", url=startup_info.url)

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
    def __init__(self, auto_fill_rules, on_update, profile):
        super().__init__()
        self._on_update = on_update
        self._auto_fill_rules = auto_fill_rules
        self._webauthn_request = None
        # The hosts that were let have the password or the code in this login
        self._released = set()
        self._refused = set()
        self._asking = False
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
            source=source_id,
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
    {get_selectors(rules, credentials)}
    setTimeout(autoFill, 1000);
}}
autoFill();
"""
                )
                self.page().scripts().insert(script)

            self._credentials = credentials
            self._code = None
            self._code_expires = 0
            self._code_timer = QTimer(self)
            self._code_timer.timeout.connect(self._check_code)
            self._code_timer.start(500)
            self._wants_timer = QTimer(self)
            self._wants_timer.timeout.connect(self._check_wants)
            self._wants_timer.start(300)

        self.load(QUrl(url))

    def _check_wants(self):
        # One question at a time: a second answer to the same request of a
        # page would be taken for the page asking again.
        if self._asking:
            return
        self._asking = True
        self.page().runJavaScript(
            "JSON.stringify([location.host, Object.keys(window.autoFillState?.wants ?? {})])",
            QWebEngineScript.ScriptWorldId.ApplicationWorld.value,
            self._release,
        )

    def _release(self, wants):
        """Let the page that shows a field for it have the password or the code.

        Once for each host in a login. A host that asks again, on another
        page, has rejected what it got: nothing is filled in or clicked there
        any more, and the user goes on.
        """
        host, kinds = json.loads(wants or '["", []]')
        if not kinds:
            self._asking = False
            return
        asked = {(kind, host) for kind in kinds}
        if asked & self._released:
            answer = "state.refused = true;"
            for kind, _host in sorted(asked & self._released - self._refused):
                what = "one-time code" if kind == "totp" else kind
                logger.warning(
                    f"The login page asks for the {what} again. It is not filled in a "
                    "second time: enter it yourself, or close the window and check it."
                )
            self._refused |= asked
            if QApplication.platformName() == "minimal":
                logger.error("Nobody can enter it in a hidden window: the login ends here.")
                QApplication.quit()
        else:
            self._released |= asked
            answer = (
                f"Object.assign(state.released ??= {{}}, {json.dumps(dict.fromkeys(kinds, True))});"
            )
        self.page().runJavaScript(
            f"{{ let state = window.autoFillState; if (state && location.host === {json.dumps(host)}) "
            f"{{ state.wants = {{}}; {answer} }} }}",
            QWebEngineScript.ScriptWorldId.ApplicationWorld.value,
            lambda _result: setattr(self, "_asking", False),
        )

    def _check_code(self):
        self.page().runJavaScript(
            "window.autoFillState?.codeExpired",
            QWebEngineScript.ScriptWorldId.ApplicationWorld.value,
            self._renew_code,
        )

    def _renew_code(self, expired):
        """Give the page a new one-time code if it shows the field and the old code expired."""
        if not expired or not self._code_timer.isActive():
            return
        if time.time() >= self._code_expires:
            # Getting a code can open a dialog, do not ask for another one meanwhile.
            self._code_timer.stop()
            expires = code_expires()  # Before the call, which can take seconds.
            self._code = self._credentials.totp
            if not self._code:
                logger.warning("No new one-time code available, please enter it yourself")
                return
            self._code_expires = expires
            self._code_timer.start()
            if time.time() >= expires:
                return  # Too old already, the next round gets another one.
        self.page().runJavaScript(
            f"Object.assign(window.autoFillState ?? {{}}, {{code: {json.dumps(self._code)}, "
            f"codeExpires: {self._code_expires * 1000}, codeExpired: false}})",
            QWebEngineScript.ScriptWorldId.ApplicationWorld.value,
        )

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


def code_expires():
    """The time when a one-time code from now expires."""
    return (int(time.time()) // 30 + 1) * 30


# Runs once a second. A click ends the round, and the next one has to wait: a
# second click while the page still works on the first breaks logins at Entra.
# The same element gets another one if other fields are visible now, or much
# later, and three at most.
#
# The password and the one-time code go into a field that the user can see,
# and only after WebBrowser._release() said so for this page. Until then, and
# after it said no, nothing is clicked either.
CLICK_SCRIPT = """
var state = window.autoFillState ??= {last: -Infinity};
if (state.refused) { return; }
var clicks = [], visible = [], waiting = false;
function shown(elem) {
    var box = elem.getBoundingClientRect();
    return box.width > 0 && box.height > 0 && box.right > 0 && box.bottom > 0
        && elem.checkVisibility({checkOpacity: true, checkVisibilityCSS: true,
                                 opacityProperty: true, visibilityProperty: true});
}
function released(elem, kind) {
    if (!shown(elem)) { return false; }
    if (state.released?.[kind]) { return true; }
    (state.wants ??= {})[kind] = true;
    waiting = true;
    return false;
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
    state.last = now;
    state.clicked.set(elem, [now, (state.clicked.get(elem)?.[1] ?? 0) + 1]);
    elem.dispatchEvent(new Event("focus"));
    elem.click();
}
"""


def get_selectors(rules, credentials):
    statements = [CLICK_SCRIPT]
    for rule in rules:
        selector = json.dumps(rule.selector)
        if rule.action == "stop":
            statements.append(
                f"""var elem = document.querySelector({selector}); if (elem) {{ clickOne(); return; }}"""
            )
        elif rule.fill:
            expires = code_expires()
            value = getattr(credentials, rule.fill, None)
            if value:
                value = json.dumps(value)
                expired = renewed = ""
                # The user name goes into any field, the rest waits for the window.
                found = "elem"
                if rule.fill != "username":
                    found = f"elem && released(elem, {json.dumps(rule.fill)})"
                if rule.fill == "totp":
                    # Without a valid code, wait for WebBrowser._renew_code().
                    expired = f"if (elem.getClientRects().length && Date.now() >= (state.codeExpires ?? {expires * 1000})) {{ state.codeExpired = true; setTimeout(autoFill, 1000); return; }}"
                    renewed = "if (state.code) { elem.value = state.code; }"
                statements.append(
                    f"""var elem = document.querySelector({selector}); if ({found}) {{ {expired} if (elem.getClientRects().length) {{ visible.push({selector}); }} elem.dispatchEvent(new Event("focus")); elem.value = {value}; {renewed} elem.dispatchEvent(new Event("change", {{bubbles: true}})); elem.dispatchEvent(new Event("input", {{bubbles: true}})); elem.dispatchEvent(new Event("blur")); }}"""
                )
            else:
                logger.warning(
                    "Credential info not available",
                    type=rule.fill,
                    possibilities=dir(credentials),
                )
        elif rule.action == "click":
            statements.append(
                f"""var elem = document.querySelector({selector}); if (elem) {{ clicks.push({selector}); }}"""
            )
    statements.append("clickOne();")
    return "\n".join(statements)
