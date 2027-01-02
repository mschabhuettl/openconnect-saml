import asyncio
import contextlib
import getpass
import importlib.util
import ipaddress
import json
import logging
import os
import shlex
import shutil
import signal
import subprocess  # nosec
import sys
import tempfile
import threading
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlparse

import structlog
from prompt_toolkit import HTML
from prompt_toolkit.shortcuts import radiolist_dialog
from requests.exceptions import RequestException, SSLError

from openconnect_saml import config, once
from openconnect_saml.authenticator import (
    CHROME_HIDDEN_MODE,
    CHROME_MODE,
    HEADLESS_MODE,
    Authenticator,
    AuthGroupSelectionError,
    AuthResponseError,
    HostScanFailed,
    LoginNotCompletedError,
    client_user_agent,
)
from openconnect_saml.browser import Terminated
from openconnect_saml.config import (
    BitwardenConfig,
    Credentials,
    KeePassXCConfig,
    OnePasswordConfig,
    PassConfig,
    TwoFAuthConfig,
)
from openconnect_saml.headless import HeadlessAuthError
from openconnect_saml.history import ConnectionTracker
from openconnect_saml.killswitch import EXIT_NO_KILL_SWITCH, KillSwitchError
from openconnect_saml.local_mode import (
    EXIT_LOGIN_FAILED,
    LocalMode,
    LocalModeError,
    check_openconnect_args,
)
from openconnect_saml.profile import get_profiles
from openconnect_saml.redact import RedactingFormatter, command_for_log, quiet_libraries
from openconnect_saml.totp_providers import (
    BitwardenProvider,
    KeePassXCProvider,
    OnePasswordProvider,
    PassProvider,
    PromptTotpProvider,
    TwoFAuthProvider,
)

logger = structlog.get_logger()


def _read_password(prompt: str) -> str:
    """Prompt for a secret without echo when stdin is a TTY; read a
    plain line from stdin otherwise.

    ``getpass.getpass`` on Windows reads directly from the console
    (``msvcrt.getwch``) and ignores ``sys.stdin``. When the wrapper
    runs as a subprocess with piped stdin (CI, scripts, ``run`` mode)
    that means it blocks forever waiting for console input that will
    never arrive. Detecting a non-TTY stdin here and falling back to
    ``sys.stdin.readline`` keeps the wrapper drivable from a pipe on
    every platform.
    """
    if sys.stdin.isatty():
        return getpass.getpass(prompt=prompt)
    sys.stderr.write(prompt)
    sys.stderr.flush()
    line = sys.stdin.readline()
    if not line:
        return ""
    return line.rstrip("\r\n")


def _tls_error_message(exc, ssl_legacy: bool) -> str:
    """Explain a TLS failure of the SAML auth phase and name the option that helps."""
    if "CERTIFICATE_VERIFY_FAILED" in str(exc):
        # Most users hit this with self-signed corporate gateways. Point
        # them at the wrapper-only flag rather than letting the bare
        # SSLError trail off into "unable to get local issuer certificate".
        return (
            "TLS verification failed against the gateway during the SAML "
            "auth phase. If the gateway uses a self-signed or "
            "internal-CA certificate, retry with `--no-cert-check` "
            "(BEFORE any `--` separator). The cert hash is still pinned "
            "via openconnect's `--servercert` so the bypass only affects "
            "the requests-side SAML handshake."
        )
    if ssl_legacy:
        return (
            "The TLS handshake with the gateway failed during the SAML auth "
            "phase, even with `--ssl-legacy`. This is not a certificate "
            "problem, so `--no-cert-check` will not help. Run `openssl "
            "s_client -connect HOST:443` to see which protocol versions and "
            "ciphers the gateway offers."
        )
    return (
        "The TLS handshake with the gateway failed during the SAML auth "
        "phase. This is not a certificate problem, so `--no-cert-check` "
        "will not help. The gateway probably only offers ciphers or "
        "renegotiation that Python refuses by default: retry with "
        "`--ssl-legacy` (BEFORE any `--` separator)."
    )


def _running_session(args):
    """The running VPN whose record this connection would overwrite."""
    from openconnect_saml.sessions import load

    name = getattr(args, "profile_name", None)
    session = load(name or "default")
    # Without a profile, connections to different servers share one record.
    if session and not name and urlparse(session.server).hostname != _hostname(args.server):
        return None
    return session


def _hostname(server):
    server = server or ""
    return urlparse(server if "://" in server else f"https://{server}").hostname


def run(args):
    configure_logger(logging.getLogger(), args.log_level)

    cfg = config.load()

    on_error_cmd = getattr(args, "on_error", "") or ""

    def _bail(rc: int) -> int:
        if on_error_cmd:
            handle_error(on_error_cmd, rc)
        return rc

    try:
        # Also for a login alone: it would save the settings in the end.
        config.check_replaceable()
    except config.UnreadableConfigError as exc:
        logger.error(f"No login was started and no connection was made. {exc}")
        return _bail(EXIT_NO_KILL_SWITCH)

    connects = not (args.authenticate or getattr(args, "reset_credentials", False))
    if connects and (running := _running_session(args)):
        logger.error(
            f"'{running.profile}' is already connected (process {running.pid}). End it first "
            f"with: openconnect-saml disconnect {shlex.quote(running.profile)}"
        )
        return _bail(1)

    try:
        # Before the login, so that a port in use is reported right away.
        local = None if args.authenticate else _open_local_mode(args, cfg)
    except LocalModeError as exc:
        logger.error(str(exc))
        return _bail(exc.code)

    try:
        rc = _login_and_connect(args, cfg, local, _bail)
        if local:
            local.report("disconnected", exit_code=rc)
        return rc
    finally:
        if local:
            from openconnect_saml.sessions import remove

            if getattr(args, "reconnect", False):
                remove(getattr(args, "profile_name", None) or "default")
            local.close()


def _kill_switch_section(args, cfg):
    """The section with all settings of the kill switch for this connection:
    that of the profile if it has one, or that of the whole file."""
    profile = cfg.get_profile(getattr(args, "profile_name", None) or "")
    return profile.kill_switch if profile and profile.kill_switch else cfg.kill_switch


def _open_local_mode(args, cfg):
    """Open the ports of --socks and --forward, or return None without them."""
    profile = cfg.get_profile(getattr(args, "profile_name", None) or "")
    socks = getattr(args, "socks", None) or (profile.socks if profile else None)
    forwards = getattr(args, "forwards", None) or (profile.forwards if profile else None) or []
    as_json = getattr(args, "json", False)
    if not socks and not forwards:
        if as_json:
            raise LocalModeError("--json needs --socks or --forward", 2)
        return None

    ks_cfg = _kill_switch_section(args, cfg)
    for option, used in {
        "--route": getattr(args, "routes", None) or (profile and profile.routes),
        "--no-route": getattr(args, "no_routes", None) or (profile and profile.no_routes),
        "--kill-switch": getattr(args, "kill_switch", False) or (ks_cfg and ks_cfg.enabled),
    }.items():
        if used:
            raise LocalModeError(f"{option} cannot be combined with --socks or --forward", 2)
    check_openconnect_args(args.openconnect_args or [])
    return LocalMode(socks, forwards, as_json=as_json)


def _login(args, cfg):
    """One login attempt. Once the password or the one-time code went out,
    every end but a completed login is ``LoginNotCompletedError``: the next
    attempt would send them again, so there is none."""
    once.start()
    try:
        return asyncio.run(_run(args, cfg))
    except Exception as exc:
        if not once.released() or isinstance(exc, LOGIN_FAILURES):
            raise
        reason = str(exc) or type(exc).__name__
        # systemd sets the variable for what it starts
        again = "start the unit" if os.environ.get("INVOCATION_ID") else "start"
        raise LoginNotCompletedError(
            f"It was not completed after the password was sent ({reason}). It is not "
            f"tried again, because that would send the password again: check it, then {again} again."
        ) from exc


def _login_and_connect(args, cfg, local, _bail):
    try:
        auth_response, selected_profile = _login(args, cfg)
    except KeyboardInterrupt:
        logger.warning("CTRL-C pressed, exiting")
        return _bail(130)
    # Before ValueError: an invalid URL raises an exception that is both.
    except SSLError as exc:
        logger.error(_tls_error_message(exc, getattr(args, "ssl_legacy", False)), error=str(exc))
        return _bail(4)
    except RequestException as exc:
        logger.error(f"Request error: {exc}")
        return _bail(4)
    except ValueError as e:
        # The program's own ones carry a message and an exit code.
        if len(e.args) != 2:
            raise
        msg, retval = e.args
        logger.error(msg)
        return _bail(retval)
    except Terminated:
        logger.warning("Browser window terminated, exiting")
        return _bail(2)
    except AuthGroupSelectionError as exc:
        logger.error(str(exc))
        return _bail(3)
    except HostScanFailed as exc:
        logger.error(f"The host scan failed: {exc}")
        return _bail(1)
    except AuthResponseError as exc:
        logger.error(
            f'Required attributes not found in response ("{exc}", '
            "does this endpoint do SSO?), exiting"
        )
        return _bail(3)
    except LOGIN_FAILURES as exc:
        logger.error(f"The login failed: {exc}")
        return _bail(EXIT_LOGIN_FAILED)

    config.save(cfg)

    if args.authenticate:
        logger.warning("Exiting after login, as requested")
        details = {
            "host": selected_profile.vpn_url,
            "cookie": auth_response.session_token,
            "fingerprint": auth_response.server_cert_hash,
        }
        if args.authenticate == "json":
            print(json.dumps(details, indent=4))
        elif args.authenticate == "shell":
            print("\n".join(f"{k.upper()}={shlex.quote(v)}" for k, v in details.items()))
        return 0

    reconnect = getattr(args, "reconnect", False)
    max_retries = getattr(args, "max_retries", None)

    profile_name = getattr(args, "profile_name", None)
    profile = cfg.get_profile(profile_name) if profile_name else None

    # Resolution order for any setting: CLI > per-profile > top-level config.
    notify = getattr(args, "notify", False)
    if not notify and profile is not None and profile.notify is not None:
        notify = profile.notify
    if not notify:
        notify = cfg.notifications

    # Resolve routes: CLI > profile config
    routes = getattr(args, "routes", None) or []
    no_routes = getattr(args, "no_routes", None) or []

    if profile is not None:
        if not routes and profile.routes:
            routes = profile.routes
        if not no_routes and profile.no_routes:
            no_routes = profile.no_routes

    # Kill-switch - resolve CLI > per-profile > top-level config
    ks_cli_enabled = getattr(args, "kill_switch", False)
    ks_cfg = _kill_switch_section(args, cfg)
    ks_persisted = ks_cfg.enabled if ks_cfg else False
    killswitch_enabled = ks_cli_enabled or ks_persisted
    killswitch = None
    if killswitch_enabled:
        try:
            killswitch = _setup_killswitch(args, cfg, selected_profile)
        except KeyboardInterrupt:
            logger.warning(
                "CTRL-C pressed, exiting. The kill switch may be set up in part: "
                "remove it with 'openconnect-saml killswitch disable'"
            )
            return _bail(130)
        except (KillSwitchError, OSError) as exc:
            # It was asked for, so there is no connection without it.
            logger.error(
                f"The kill switch could not be set up, so no connection was made: {exc} "
                "To connect without rules for IPv6 on Linux, use --ks-no-ipv6 or set ipv6 = false "
                "in [kill_switch]. To connect without a kill switch, leave out --kill-switch or "
                "its enabled = true in the config file."
            )
            return _bail(EXIT_NO_KILL_SWITCH)

    # History tracker
    history_enabled = cfg.connection_history and not getattr(args, "no_history", False)
    tracker = None
    if history_enabled:
        username = args.user or (cfg.credentials.username if cfg.credentials else "")
        tracker = ConnectionTracker(
            server=selected_profile.vpn_url,
            profile=profile_name or "default",
            user=username,
        )

    cert = getattr(args, "cert", None)
    cert_key = getattr(args, "cert_key", None)
    if profile is not None:
        cert = cert or profile.cert
        cert_key = cert_key or profile.cert_key

    session_username = args.user or (cfg.credentials.username if cfg.credentials else "")
    session_profile_name = profile_name or "default"

    def _record_pid(pid):
        from openconnect_saml.sessions import Session, record

        record(
            Session(
                profile=session_profile_name,
                server=selected_profile.vpn_url,
                user=session_username,
                pid=pid,
                parent_pid=os.getpid(),
                local=local.describe() if local else {},
            )
        )

    if reconnect:
        return _run_with_reconnect(
            args,
            cfg,
            auth_response,
            selected_profile,
            max_retries=max_retries,
            notify=notify,
            routes=routes,
            no_routes=no_routes,
            killswitch=killswitch,
            tracker=tracker,
            cert=cert,
            cert_key=cert_key,
            local=local,
            on_pid=_record_pid if local else None,
        )

    if notify:
        from openconnect_saml.notify import notify_connected

        notify_connected(selected_profile.vpn_url)

    if tracker:
        tracker.start()

    detach = getattr(args, "detach", False)
    detached = False
    try:
        rc = run_openconnect(
            auth_response,
            selected_profile,
            args.proxy,
            args.ac_version,
            args.openconnect_args,
            no_sudo=getattr(args, "no_sudo", False),
            csd_wrapper=getattr(args, "csd_wrapper", None),
            on_connect=cfg.on_connect,
            routes=routes,
            no_routes=no_routes,
            useragent=getattr(args, "useragent", None),
            detach=detach,
            on_pid=_record_pid,
            cert=cert,
            cert_key=cert_key,
            wait_seconds=getattr(args, "wait_seconds", 0),
            no_cert_check=getattr(args, "no_cert_check", False),
            client_os=getattr(args, "client_os", None),
            local=local,
        )
        detached = detach and rc == 0
        return rc
    except KeyboardInterrupt:
        logger.warning("CTRL-C pressed, exiting")
        return 0
    finally:
        # A detached VPN is still up when we return: its kill switch,
        # history entry and disconnect hook must not be ended here.
        if not detached:
            if notify:
                from openconnect_saml.notify import notify_disconnected

                notify_disconnected(selected_profile.vpn_url)
            if tracker:
                tracker.stop()
            if not detach:
                # In foreground mode, remove the session record on exit so
                # status / sessions list stay accurate. Detached sessions are
                # cleaned up by `disconnect` or the next `sessions list` (which
                # prunes stale records).
                from openconnect_saml.sessions import remove

                remove(session_profile_name)
            # Only auto-disable kill-switch if it was a CLI-session enablement.
            # If the user persisted it in config, keep it active.
            if killswitch and ks_cli_enabled and not ks_persisted:
                try:
                    killswitch.disable()
                except (Exception, KeyboardInterrupt) as exc:
                    logger.warning(
                        "Could not disable kill-switch on exit: remove it with "
                        "'openconnect-saml killswitch disable'",
                        error=str(exc) or type(exc).__name__,
                    )
            handle_disconnect(cfg.on_disconnect)


def _setup_killswitch(args, cfg, selected_profile):
    """Build a KillSwitch instance and enable it. Raises if that fails."""
    from openconnect_saml.killswitch import KillSwitch, KillSwitchConfig, _backend_name

    section = _kill_switch_section(args, cfg)
    dns_servers: list[str] = list(getattr(args, "ks_allow_dns", None) or [])
    if section and not dns_servers:
        dns_servers = list(section.dns_servers)
    allow_lan = getattr(args, "ks_allow_lan", False) or (section.allow_lan if section else False)
    ipv6 = not getattr(args, "ks_no_ipv6", False) and (section.ipv6 if section else True)

    ks_config = KillSwitchConfig(
        server_host=selected_profile.vpn_url,
        server_port=getattr(args, "ks_port", 443) or 443,
        dns_servers=dns_servers,
        allow_lan=allow_lan,
        ipv6=ipv6,
        sudo=getattr(args, "ks_sudo", None),
    )

    ks = KillSwitch(ks_config)
    ks.enable()
    if ipv6 or _backend_name() == "pf":
        logger.info("Kill-switch active - traffic locked to VPN")
    else:
        logger.info("Kill-switch active - IPv4 traffic locked to VPN, IPv6 is not blocked")
    return ks


def _keep_killswitch(killswitch) -> str | None:
    """Before another attempt: set the kill switch up again if it is not on
    any more, or if that is not known. Returns the reason if it fails."""
    try:
        # Without rules for IPv6 it is on only if none were asked for.
        if killswitch.status()["state"] in ("on", None if killswitch.config.ipv6 else "ipv4"):
            return None
        logger.warning("The kill switch is not on any more, setting it up again")
    except (KillSwitchError, OSError) as exc:
        logger.warning(f"It is set up again, because its state is not known: {exc}")
    try:
        killswitch.enable()
    except (KillSwitchError, OSError) as exc:
        return str(exc)
    return None


# Backoff schedule for reconnection (seconds)
RECONNECT_BACKOFF = [30, 60, 120, 300]
# openconnect that ends this soon after a login had no tunnel worth the
# name, and after this many times in a row another login changes nothing.
# With --local the program knows whether the tunnel was up, and goes by that.
# The time includes an on-connect hook and a wait for the sudo password: one
# of 30 seconds or more reads as a tunnel that was up, and it goes on as before.
TUNNEL_UP_SECONDS = 30
ROUNDS_WITHOUT_TUNNEL = 3

# The login page did not let the user in. An odd answer of the gateway
# itself is not among them: nothing was refused then.
LOGIN_FAILURES = (LoginNotCompletedError, HeadlessAuthError)


def _run_with_reconnect(
    args,
    cfg,
    auth_response,
    selected_profile,
    max_retries=None,
    notify=False,
    routes=None,
    no_routes=None,
    killswitch=None,
    tracker=None,
    cert=None,
    cert_key=None,
    local=None,
    on_pid=None,
):
    """Run openconnect with automatic reconnection on failure."""
    import time

    if notify:
        from openconnect_saml.notify import (
            notify_connected,
            notify_disconnected,
            notify_error,
            notify_reconnecting,
        )

        notify_connected(selected_profile.vpn_url)

    if tracker:
        tracker.start()

    attempt = 0
    without_tunnel = 0
    fresh_login = True
    try:
        while True:
            started = time.monotonic()
            if local:
                local.was_up = False
            try:
                if attempt and killswitch and (reason := _keep_killswitch(killswitch)):
                    logger.error(
                        "The kill switch could not be set up again, so there is no further "
                        f"connection: {reason}"
                    )
                    if notify:
                        notify_error(selected_profile.vpn_url, "The kill switch is not on")
                    if tracker:
                        tracker.error("kill switch could not be set up again")
                    handle_disconnect(cfg.on_disconnect)
                    return EXIT_NO_KILL_SWITCH
                rc = run_openconnect(
                    auth_response,
                    selected_profile,
                    args.proxy,
                    args.ac_version,
                    args.openconnect_args,
                    no_sudo=getattr(args, "no_sudo", False),
                    csd_wrapper=getattr(args, "csd_wrapper", None),
                    on_connect=cfg.on_connect,
                    routes=routes,
                    no_routes=no_routes,
                    useragent=getattr(args, "useragent", None),
                    client_os=getattr(args, "client_os", None),
                    cert=cert,
                    cert_key=cert_key,
                    no_cert_check=getattr(args, "no_cert_check", False),
                    local=local,
                    on_pid=on_pid,
                )
            except KeyboardInterrupt:
                logger.warning("CTRL-C pressed, stopping reconnect loop")
                if notify:
                    notify_disconnected(selected_profile.vpn_url)
                if tracker:
                    tracker.stop("user interrupted")
                handle_disconnect(cfg.on_disconnect)
                return 0

            if rc == 0:
                if notify:
                    notify_disconnected(selected_profile.vpn_url)
                if tracker:
                    tracker.stop("clean exit")
                handle_disconnect(cfg.on_disconnect)
                return 0

            attempt += 1
            if max_retries is not None and attempt >= max_retries:
                logger.error(
                    "Max reconnection retries reached",
                    attempts=attempt,
                    max_retries=max_retries,
                )
                if notify:
                    notify_error(selected_profile.vpn_url, f"Max retries ({max_retries}) reached")
                if tracker:
                    tracker.error(f"max retries ({max_retries}) reached")
                handle_disconnect(cfg.on_disconnect)
                return rc

            if time.monotonic() - started >= TUNNEL_UP_SECONDS or (local and local.was_up):
                without_tunnel = 0
            elif fresh_login:  # with the answer of an older login it says nothing
                without_tunnel += 1
            if without_tunnel >= ROUNDS_WITHOUT_TUNNEL:
                # A unit would be started again at once, with the short pauses
                # of a new run: there the pause below, which grows, is the limit.
                # A terminal that systemd started hands the variable on, so a
                # terminal on stdin means a start by hand. When in doubt it goes on.
                try:
                    by_hand = sys.stdin.isatty()
                except (AttributeError, ValueError):  # no stdin, or a closed one
                    by_hand = False
                in_unit = bool(os.environ.get("INVOCATION_ID")) and not by_hand
            if without_tunnel >= ROUNDS_WITHOUT_TUNNEL and fresh_login:
                logger.error(
                    f"The login works, but openconnect ended {without_tunnel} times in a row "
                    "right after it"
                    + (
                        ". Trying again more slowly: see its messages above."
                        if in_unit
                        else ". Not logging in again: see its messages above."
                    )
                )
            if without_tunnel >= ROUNDS_WITHOUT_TUNNEL and not in_unit:
                if notify:
                    notify_error(selected_profile.vpn_url, "openconnect does not stay up")
                if tracker:
                    tracker.error("openconnect does not stay up")
                handle_disconnect(cfg.on_disconnect)
                return rc

            backoff_idx = min(attempt - 1, len(RECONNECT_BACKOFF) - 1)
            delay = RECONNECT_BACKOFF[backoff_idx]
            if local:
                local.report("reconnecting")
            logger.warning(
                "VPN connection dropped, reconnecting",
                attempt=attempt,
                delay=delay,
                exit_code=rc,
            )

            if notify:
                notify_reconnecting(selected_profile.vpn_url, attempt, delay)
            if tracker:
                tracker.reconnecting(attempt, delay)

            try:
                time.sleep(delay)
            except KeyboardInterrupt:
                logger.warning("CTRL-C pressed during backoff, exiting")
                if tracker:
                    tracker.stop("user interrupted during backoff")
                handle_disconnect(cfg.on_disconnect)
                return 0

            fresh_login = False
            try:
                auth_response, selected_profile = _login(args, cfg)
                fresh_login = True
            except KeyboardInterrupt:
                logger.warning("CTRL-C pressed during re-authentication, exiting")
                if tracker:
                    tracker.stop("user interrupted during re-auth")
                handle_disconnect(cfg.on_disconnect)
                return 0
            except Terminated:
                logger.warning("Browser window terminated, not connecting again")
                if tracker:
                    tracker.stop("browser window closed during re-auth")
                handle_disconnect(cfg.on_disconnect)
                return 2
            except LOGIN_FAILURES as exc:
                # A refused login is not tried again and again: each try
                # would send the password once more.
                logger.error(f"The login failed: {exc} Not connecting again.")
                if tracker:
                    tracker.error("login failed on reconnect")
                handle_disconnect(cfg.on_disconnect)
                return EXIT_LOGIN_FAILED
            except Exception as exc:
                logger.error("Re-authentication failed", error=str(exc))
                if tracker:
                    tracker.error(f"re-auth failed: {exc}")
                continue
    finally:
        # Only clear transient kill-switch - persistent ones stay.
        if (
            killswitch
            and getattr(args, "kill_switch", False)
            and not ((section := _kill_switch_section(args, cfg)) and section.enabled)
        ):
            try:
                killswitch.disable()
            except (Exception, KeyboardInterrupt) as exc:
                logger.warning(
                    "Could not disable kill-switch on exit: remove it with "
                    "'openconnect-saml killswitch disable'",
                    error=str(exc) or type(exc).__name__,
                )


def configure_logger(logger, level):
    structlog.configure(
        processors=[
            structlog.stdlib.add_log_level,
            structlog.stdlib.add_logger_name,
            structlog.processors.format_exc_info,
            structlog.stdlib.ProcessorFormatter.wrap_for_formatter,
        ],
        logger_factory=structlog.stdlib.LoggerFactory(),
    )

    # Plain tracebacks, as in the lines before this is set up.
    formatter = RedactingFormatter(
        processor=structlog.dev.ConsoleRenderer(exception_formatter=structlog.dev.plain_traceback)
    )
    quiet_libraries()

    handler = logging.StreamHandler()
    handler.setFormatter(formatter)
    logger.addHandler(handler)
    logger.setLevel(level)


def resolve_totp_source(args, credentials) -> str:
    """Return the effective TOTP source name from CLI flags + saved credentials.

    Precedence: ``--no-totp`` > ``--totp-source`` > saved-credentials default
    > ``"local"``. Pure function - no side effects, no logging.
    """
    if getattr(args, "no_totp", False):
        return "none"
    return getattr(args, "totp_source", None) or (
        credentials.totp_source if credentials else "local"
    )


def configure_totp_provider(args, cfg, credentials) -> None:
    """Wire up the chosen TOTP provider (mutates ``credentials`` and ``cfg``).

    Raises ``ValueError(msg, exit_code)`` if a provider is selected but the
    required configuration (CLI flag or config section) is missing. ``"none"``
    and ``"local"`` are no-ops here; the caller may still prompt for a local
    secret when needed.
    """
    if not credentials:
        return
    source = resolve_totp_source(args, credentials)

    if source == "none":
        asked = getattr(args, "totp_source", None) == "none" and not getattr(
            args, "totp_source_is_saved", False
        )
        if getattr(args, "no_totp", False) or asked:
            # Asked for in this run, not only saved at some time: a secret
            # that is stored is not used either.
            credentials.give_no_code()
        credentials.totp_source = "none"
        logger.debug("TOTP prompt disabled (totp_source=none)")
        return

    if source == "prompt":
        # Don't store anything; ask the user for a fresh 6-digit code
        # at auth time. Nothing in the keyring, nothing in the config.
        credentials.totp_source = "prompt"
        credentials.set_totp_provider(PromptTotpProvider())
        logger.info("Using interactive TOTP prompt (no secret stored)")
        return

    if source == "bitwarden":
        bw_item_id = getattr(args, "bw_item_id", None)
        if cfg.bitwarden:
            bw_item_id = bw_item_id or cfg.bitwarden.item_id
        if not bw_item_id:
            logger.error(
                "Bitwarden TOTP source requires --bw-item-id (or [bitwarden] config section)"
            )
            raise ValueError("Missing Bitwarden configuration", 22)
        credentials.totp_source = "bitwarden"
        credentials.set_totp_provider(BitwardenProvider(item_id=bw_item_id))
        cfg.bitwarden = BitwardenConfig(item_id=bw_item_id)
        logger.info("Using Bitwarden TOTP provider")
        return

    if source == "1password":
        op_item = getattr(args, "op_item", None)
        op_vault = getattr(args, "op_vault", None)
        op_account = getattr(args, "op_account", None)
        if cfg.onepassword:
            op_item = op_item or cfg.onepassword.item
            op_vault = op_vault or cfg.onepassword.vault or None
            op_account = op_account or cfg.onepassword.account or None
        if not op_item:
            logger.error(
                "1Password TOTP source requires --1password-item (or [1password] config section)"
            )
            raise ValueError("Missing 1Password configuration", 23)
        credentials.totp_source = "1password"
        credentials.set_totp_provider(
            OnePasswordProvider(item=op_item, vault=op_vault, account=op_account)
        )
        cfg.onepassword = OnePasswordConfig(
            item=op_item, vault=op_vault or "", account=op_account or ""
        )
        logger.info("Using 1Password TOTP provider")
        return

    if source == "pass":
        pass_entry = getattr(args, "pass_entry", None)
        if cfg.pass_:
            pass_entry = pass_entry or cfg.pass_.entry
        if not pass_entry:
            logger.error("pass TOTP source requires --pass-entry (or [pass] config section)")
            raise ValueError("Missing pass configuration", 24)
        credentials.totp_source = "pass"
        credentials.set_totp_provider(PassProvider(entry=pass_entry))
        cfg.pass_ = PassConfig(entry=pass_entry)
        logger.info("Using pass TOTP provider")
        return

    if source == "keepassxc":
        kp_db = getattr(args, "keepassxc_db", None)
        kp_entry = getattr(args, "keepassxc_entry", None)
        kp_keyfile = getattr(args, "keepassxc_keyfile", None)
        if cfg.keepassxc:
            kp_db = kp_db or cfg.keepassxc.database
            kp_entry = kp_entry or cfg.keepassxc.entry
            kp_keyfile = kp_keyfile or (cfg.keepassxc.keyfile or None)
        if not kp_db or not kp_entry:
            logger.error(
                "keepassxc TOTP source requires --keepassxc-db AND --keepassxc-entry "
                "(or [keepassxc] config section)"
            )
            raise ValueError("Missing keepassxc configuration", 25)
        credentials.totp_source = "keepassxc"
        credentials.set_totp_provider(
            KeePassXCProvider(database=kp_db, entry=kp_entry, keyfile=kp_keyfile)
        )
        cfg.keepassxc = KeePassXCConfig(database=kp_db, entry=kp_entry, keyfile=kp_keyfile or "")
        logger.info("Using KeePassXC TOTP provider")
        return

    if source == "2fauth":
        twofauth_url: Any = getattr(args, "twofauth_url", None)
        twofauth_token: Any = getattr(args, "twofauth_token", None)
        twofauth_account_id: Any = getattr(args, "twofauth_account_id", None)
        if cfg.twofauth:
            twofauth_url = twofauth_url or cfg.twofauth.url
            twofauth_token = twofauth_token or cfg.twofauth.token
            twofauth_account_id = (
                twofauth_account_id if twofauth_account_id is not None else cfg.twofauth.account_id
            )
        if not all([twofauth_url, twofauth_token, twofauth_account_id]):
            logger.error(
                "2FAuth TOTP source requires --2fauth-url, --2fauth-token, "
                "and --2fauth-account-id (or [2fauth] config section)"
            )
            raise ValueError("Missing 2FAuth configuration", 21)
        credentials.totp_source = "2fauth"
        credentials.set_totp_provider(
            TwoFAuthProvider(
                url=twofauth_url,
                token=twofauth_token,
                account_id=twofauth_account_id,
            )
        )
        cfg.twofauth = TwoFAuthConfig(
            url=twofauth_url, token=twofauth_token, account_id=twofauth_account_id
        )
        logger.info("Using 2FAuth TOTP provider")


def _select_credentials(cfg, user):
    """The account to log in with: ``user`` (``--user`` or the profile's own
    username) if given, else the top-level ``[credentials]``."""
    if cfg.credentials and user in (None, "", cfg.credentials.username):
        return cfg.credentials
    return Credentials(user) if user else None


def _ensure_totp_secret(credentials, totp_source, user) -> bool:
    """Ask for a TOTP secret when the local source has none on file.

    Empty input is remembered as an opt-out (``totp_source = "none"``) so
    reconnects and later runs do not ask again. A secret that is stored but
    cannot be used is never deleted or replaced here. Returns True if the
    credentials were changed.
    """
    if (
        not credentials
        or totp_source
        in ("none", "bitwarden", "1password", "pass", "2fauth", "keepassxc", "prompt")
        or credentials.totp
    ):
        return False
    if credentials.has_stored_totp_secret():
        logger.error("Continuing without a TOTP code because the stored secret could not be used.")
        return False
    entered = _read_password(prompt=f"TOTP secret (leave blank if not required) ({user}): ")
    if entered.strip():
        credentials.totp = entered.strip()
    else:
        logger.info(
            "Empty TOTP entered, disabling TOTP prompts for this account "
            "(set --totp-source local manually to re-enable)."
        )
        credentials.totp_source = "none"
    return True


async def _run(args, cfg):
    # Handle --reset-credentials
    if getattr(args, "reset_credentials", False):
        if args.user:
            logger.info("Resetting stored credentials", user=args.user)
            cred = Credentials(args.user)
            del cred.password
            del cred.totp
        else:
            logger.error("--reset-credentials requires --user")
        raise ValueError("Credentials reset complete", 0)

    credentials = _select_credentials(cfg, args.user)

    if credentials and not credentials.password:
        credentials.password = _read_password(prompt=f"Password ({credentials.username}): ")
        # A profile connect must not replace another account's top-level section.
        if not getattr(args, "profile_name", None) or cfg.credentials is None:
            cfg.credentials = credentials

    configure_totp_provider(args, cfg, credentials)
    totp_source = resolve_totp_source(args, credentials)

    if _ensure_totp_secret(credentials, totp_source, credentials and credentials.username):
        if credentials.totp_source == "none":
            args.totp_source = "none"  # do not ask again when reconnecting
            # An empty answer is not the option: a secret that is stored
            # by the next login gives codes, as the saved setting does.
            args.totp_source_is_saved = True
        if not getattr(args, "profile_name", None) or cfg.credentials is None:
            cfg.credentials = credentials

    if cfg.default_profile and not (args.use_profile_selector or args.server):
        selected_profile = cfg.default_profile
    elif args.use_profile_selector or args.profile_path:
        profiles = get_profiles(Path(args.profile_path))
        if not profiles:
            raise ValueError("No profile found", 17)
        selected_profile = await select_profile(profiles)
        if not selected_profile:
            raise ValueError("No profile selected", 18)
    elif args.server:
        selected_profile = config.HostProfile(args.server, args.usergroup, args.authgroup)
    else:
        raise ValueError("Cannot determine server address. Invalid arguments specified.", 19)

    cfg.default_profile = config.HostProfile(
        selected_profile.address, selected_profile.user_group, selected_profile.name
    )

    # Browser backend: CLI > per-profile > Qt default
    browser_backend = getattr(args, "browser", None)
    profile_for_browser = (
        cfg.get_profile(getattr(args, "profile_name", None))
        if getattr(args, "profile_name", None)
        else None
    )
    if not browser_backend and profile_for_browser and profile_for_browser.browser:
        browser_backend = profile_for_browser.browser
        if browser_backend == "headless":
            args.headless = True

    if browser_backend == "chrome":
        hidden = getattr(args, "browser_display_mode", None) == "hidden"
        display_mode = CHROME_HIDDEN_MODE if hidden else CHROME_MODE
    elif getattr(args, "headless", False) or browser_backend == "headless":
        display_mode = HEADLESS_MODE
    else:
        display_mode = config.DisplayMode[args.browser_display_mode.upper()]

    timeout = getattr(args, "timeout", None) or cfg.timeout or 30

    window_size = getattr(args, "window_size", None)
    if window_size:
        try:
            w, h = window_size.split("x")
            cfg.window_width = int(w)
            cfg.window_height = int(h)
        except (ValueError, AttributeError):
            logger.warning("Invalid --window-size format, using defaults", value=window_size)

    ssl_legacy = getattr(args, "ssl_legacy", False)
    no_cert_check = getattr(args, "no_cert_check", False)
    allowed_hosts_raw = getattr(args, "allowed_hosts", None)
    allowed_hosts: list[str] | None = None
    if allowed_hosts_raw:
        allowed_hosts = [h.strip() for h in allowed_hosts_raw.split(",") if h.strip()]

    # Resolve auth_script: CLI > profile > None (use auto-auth).
    #
    # Loud warning when the path comes from a profile rather than the
    # CLI: anyone who can write to ``~/.config/openconnect-saml/config.toml``
    # could otherwise plant an ``auth_script`` pointing at an arbitrary
    # binary that we'd then execute under sudo. The warning gives the
    # operator a chance to notice. CLI-supplied paths skip the warning
    # because they're an explicit one-shot opt-in by the user.
    auth_script = getattr(args, "auth_script", None)
    if auth_script is None and selected_profile is not None:
        # ``selected_profile`` is a ``HostProfile`` (parsed from the
        # AnyConnect XML profile), not a ``ProfileConfig`` - only the
        # latter exposes ``auth_script``. The CLI / setup-wizard ones
        # are ``ProfileConfig``, which is why ``getattr`` is the safe
        # access pattern here.
        auth_script = getattr(selected_profile, "auth_script", None)
        if auth_script:
            logger.warning(
                "Profile-defined auth_script will be executed; if your "
                "profile config is shared / writable by others, this is "
                "a code-execution surface. Pass --auth-script on the "
                "command line to suppress this warning.",
                script=auth_script,
                profile=getattr(args, "profile_name", None),
            )

    strap = getattr(args, "strap", False)
    if strap and importlib.util.find_spec("cryptography") is None:
        raise ValueError(
            "--strap needs the 'cryptography' package: pip install 'openconnect-saml[strap]'", 21
        )

    auth_response = await authenticate_to(
        selected_profile,
        args.proxy,
        credentials,
        display_mode,
        args.ac_version,
        ssl_legacy=ssl_legacy,
        timeout=timeout,
        window_width=cfg.window_width,
        window_height=cfg.window_height,
        verify_tls=not no_cert_check,
        allowed_hosts=allowed_hosts,
        auth_script=auth_script,
        chrome_channel=getattr(args, "chrome_channel", None),
        chrome_executable=getattr(args, "chrome_executable", None),
        chrome_user_data_dir=getattr(args, "chrome_user_data_dir", None),
        client_os=getattr(args, "client_os", None),
        strap=strap,
        trust_device=cfg.trust_device,
        stay_signed_in=cfg.stay_signed_in,
        csd_wrapper=getattr(args, "csd_wrapper", None),
    )

    if credentials:
        credentials.save()

    # on_connect / on_disconnect: CLI > per-profile > top-level config.
    profile_for_hooks = profile_for_browser
    if args.on_disconnect:
        cfg.on_disconnect = args.on_disconnect
    elif profile_for_hooks and profile_for_hooks.on_disconnect:
        cfg.on_disconnect = profile_for_hooks.on_disconnect

    on_connect = getattr(args, "on_connect", "")
    if on_connect:
        cfg.on_connect = on_connect
    elif profile_for_hooks and profile_for_hooks.on_connect:
        cfg.on_connect = profile_for_hooks.on_connect

    return auth_response, selected_profile


async def select_profile(profile_list):
    selection = await radiolist_dialog(
        title="Select AnyConnect profile",
        text=HTML(
            "The following AnyConnect profiles are detected.\n"
            "The selection will be <b>saved</b> and not asked again unless the "
            "<pre>--profile-selector</pre> command line option is used"
        ),
        values=[(p, p.name) for i, p in enumerate(profile_list)],
    ).run_async()
    if hasattr(signal, "SIGWINCH"):
        asyncio.get_running_loop().remove_signal_handler(signal.SIGWINCH)
    if not selection:
        return selection
    logger.info("Selected profile", profile=selection.name)
    return selection


def _prompt_for_vpn_group(groups, selected, requested):
    """Ask the user to pick a VPN group when the gateway offers a list.

    Returns ``None`` (→ clear error listing the groups) when stdin is not a
    terminal, so headless/service runs never block on input.
    """
    if not groups or not sys.stdin.isatty():
        return None
    out = sys.stderr
    if requested:
        out.write(f"\nVPN group '{requested}' is not offered by the gateway.\n")
    out.write("The gateway offers these groups:\n")
    for i, group in enumerate(groups, 1):
        marker = " (default)" if group == selected else ""
        out.write(f"  {i}) {group}{marker}\n")
    out.flush()
    while True:
        try:
            # Not as the prompt of input(), which would go to stdout.
            out.write(f"Select group [1-{len(groups)}]: ")
            out.flush()
            answer = input().strip()
        except EOFError:
            return None
        if not answer and selected:
            choice = selected
        elif answer.isdigit() and 1 <= int(answer) <= len(groups):
            choice = groups[int(answer) - 1]
        else:
            out.write("Invalid selection.\n")
            continue
        out.write(
            f'Tip: pass --authgroup "{choice}" (or set the profile\'s name to it) '
            "to skip this prompt next time.\n"
        )
        return choice


def authenticate_to(
    host,
    proxy,
    credentials,
    display_mode,
    version,
    ssl_legacy=False,
    timeout=30,
    window_width=800,
    window_height=600,
    verify_tls=True,
    allowed_hosts=None,
    auth_script=None,
    chrome_channel=None,
    chrome_executable=None,
    chrome_user_data_dir=None,
    client_os=None,
    strap=False,
    trust_device=False,
    stay_signed_in=False,
    csd_wrapper=None,
):
    logger.info("Authenticating to VPN endpoint", name=host.name, address=host.address)
    return Authenticator(
        host,
        proxy,
        credentials,
        version,
        ssl_legacy=ssl_legacy,
        timeout=timeout,
        window_width=window_width,
        window_height=window_height,
        verify_tls=verify_tls,
        allowed_hosts=allowed_hosts,
        auth_script=auth_script,
        chrome_channel=chrome_channel,
        chrome_executable=chrome_executable,
        chrome_user_data_dir=chrome_user_data_dir,
        client_os=client_os,
        strap=strap,
        trust_device=trust_device,
        stay_signed_in=stay_signed_in,
        csd_wrapper=csd_wrapper,
        group_selector=_prompt_for_vpn_group,
    ).authenticate(display_mode)


def _wait_for_tunnel(deadline_seconds: float) -> bool:
    """Block until a ``tun*``/``utun*`` interface appears, or timeout.

    Uses ``ip link show`` (Linux) or ``ifconfig`` (macOS) - best-effort,
    failure is silent. Returns True if a tunnel was observed.
    """
    import time as _time

    end = _time.monotonic() + deadline_seconds
    while _time.monotonic() < end:
        try:
            from openconnect_saml.tui import _get_vpn_interface

            iface = _get_vpn_interface()
            if iface:
                logger.info("Tunnel up", interface=iface)
                return True
        except Exception:  # noqa: BLE001
            pass
        _time.sleep(0.5)
    logger.warning(
        "--wait timeout: tunnel interface didn't appear in time",
        deadline_seconds=deadline_seconds,
    )
    return False


# Where distributions install the vpnc-script that openconnect runs by default.
_VPNC_SCRIPT_PATHS = (
    "/usr/share/vpnc-scripts/vpnc-script",
    "/etc/vpnc/vpnc-script",
    "/usr/libexec/vpnc-scripts/vpnc-script",
    "/usr/local/share/vpnc-scripts/vpnc-script",
    "/usr/local/etc/vpnc/vpnc-script",
    "/usr/local/etc/vpnc-script",
    "/opt/homebrew/etc/vpnc/vpnc-script",
    "/opt/homebrew/etc/vpnc-script",
)


def _locate_vpnc_script() -> str | None:
    for path in _VPNC_SCRIPT_PATHS:
        if os.path.isfile(path):
            return path
    return shutil.which("vpnc-script")


def _split_route_env(routes, no_routes) -> list[str]:
    """Translate CIDRs into the variables a vpnc-script reads its split routes from."""
    env = []
    for kind, cidrs in (("INC", routes or []), ("EXC", no_routes or [])):
        nets = []
        for cidr in cidrs:
            try:
                net = ipaddress.ip_network(cidr, strict=False)
            except ValueError as exc:
                raise ValueError(f"Invalid network in --route/--no-route: {exc}") from None
            # The values end up in a shell command line. A scope id
            # ("fe80::%eth0") is free text, so it is not accepted.
            if getattr(net.network_address, "scope_id", None):
                raise ValueError(f"Invalid network in --route/--no-route: {cidr!r} has a scope id")
            nets.append(net)
        v4 = [n for n in nets if n.version == 4]
        v6 = [n for n in nets if n.version == 6]
        # With include routes, both families get a count, also when it is 0:
        # a family without one would keep its default route through the VPN.
        if v4 or (kind == "INC" and v6):
            env.append(f"CISCO_SPLIT_{kind}={len(v4)}")
        for i, net in enumerate(v4):
            env.append(f"CISCO_SPLIT_{kind}_{i}_ADDR={net.network_address}")
            env.append(f"CISCO_SPLIT_{kind}_{i}_MASK={net.netmask}")
            env.append(f"CISCO_SPLIT_{kind}_{i}_MASKLEN={net.prefixlen}")
        if v6 or (kind == "INC" and v4):
            env.append(f"CISCO_IPV6_SPLIT_{kind}={len(v6)}")
        for i, net in enumerate(v6):
            env.append(f"CISCO_IPV6_SPLIT_{kind}_{i}_ADDR={net.network_address}")
            env.append(f"CISCO_IPV6_SPLIT_{kind}_{i}_MASKLEN={net.prefixlen}")
    return env


def _apply_split_routes(openconnect_args, routes, no_routes) -> list[str]:
    """Return ``openconnect_args`` with ``--route`` / ``--no-route`` applied.

    openconnect has no route options of its own: routes are set up by the
    vpnc-script, which reads them from ``CISCO_SPLIT_*`` variables. Its
    ``--script`` value is a shell command line, so the variables are put in
    front of the script there. They replace the lists the gateway pushed.
    A ``--script`` the user passed is kept and gets the same variables.
    """
    env = _split_route_env(routes, no_routes)
    args = list(openconnect_args)
    script = None
    for i, arg in enumerate(args):
        if arg in ("--script", "-s") and i + 1 < len(args):
            script = args[i + 1]
            del args[i : i + 2]
            break
        if arg.startswith("--script="):
            script = arg.split("=", 1)[1]
            del args[i]
            break
    if script is None:
        located = _locate_vpnc_script()
        if not located:
            raise ValueError(
                "--route/--no-route need the vpnc-script, which was not found. Install "
                "the vpnc-scripts package or pass its location after `--` as "
                "`--script /path/to/vpnc-script`."
            )
        script = shlex.quote(located)
    assignments = [
        f"{name}={shlex.quote(value)}" for name, _, value in (e.partition("=") for e in env)
    ]
    return [*args, "--script", " ".join([*assignments, script])]


def _elevates_without_terminal(superuser_cmd: str) -> bool:
    """True if sudo/doas runs openconnect without asking for a password.

    Asked from a new session, because that is where a detached openconnect
    is started: with sudo's default ``tty_tickets`` a password typed in the
    user's terminal does not count there.
    """
    probe = subprocess.run(  # nosec
        [superuser_cmd, "-n", "openconnect", "--version"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    return probe.returncode == 0


def _run_detached_after_prompt(superuser_cmd, command_line, session_token, on_pid, on_connect):
    """Detach when sudo/doas has to ask for a password first.

    openconnect is started attached to the terminal, so the password prompt
    and any startup error are visible, and goes to the background by itself
    (``--background``) once the tunnel is up. Its exit status therefore says
    whether the connection was established.
    """
    logger.info(
        f"{superuser_cmd} needs a password to start openconnect; "
        "it will ask on this terminal before the VPN goes to the background"
    )
    with tempfile.TemporaryDirectory(prefix="openconnect-saml-") as tmp:
        pid_file = Path(tmp) / "pid"
        proc = subprocess.Popen(  # nosec
            [*command_line, "--background", "--pid-file", str(pid_file), "--syslog"],
            stdin=subprocess.PIPE,
        )
        try:
            proc.stdin.write(session_token)
            proc.stdin.close()
        except BrokenPipeError:
            pass
        rc = proc.wait()
        if rc != 0:
            logger.error("openconnect did not start, no VPN connection was made", exit_code=rc)
            return rc
        try:
            pid = int(pid_file.read_text().strip())
        except (OSError, ValueError):
            pid = None
    if pid is None:
        logger.warning("openconnect is running in the background, but its PID is unknown")
    elif on_pid:
        try:
            on_pid(pid)
        except Exception as exc:
            logger.warning("on_pid callback raised", error=str(exc))
    if on_connect:
        handle_connect(on_connect)
    logger.info("openconnect detached", pid=pid)
    return 0


def run_openconnect(
    auth_info,
    host,
    proxy,
    version,
    args,
    no_sudo=False,
    csd_wrapper=None,
    on_connect="",
    routes=None,
    no_routes=None,
    useragent=None,
    detach=False,
    on_pid=None,
    cert=None,
    cert_key=None,
    wait_seconds=0,
    no_cert_check=False,
    client_os=None,
    local=None,
):
    """Spawn the openconnect process.

    Parameters
    ----------
    detach
        If True, return as soon as openconnect is launched (the process
        keeps running in its own session). Useful with the ``--detach``
        CLI flag and ``openconnect-saml disconnect``.
    on_pid
        Optional callback invoked with the openconnect process PID right
        after spawn (and before any blocking wait). Used to register the
        session in ``sessions.py`` so other commands can find it.
    local
        Optional ``LocalMode``: use the VPN through its ports, without root.
    """
    superuser_cmd = None

    if os.name == "nt":
        import ctypes

        if not ctypes.windll.shell32.IsUserAnAdmin():
            logger.error("OpenConnect must be run as Administrator on Windows, exiting")
            return 20
    elif not no_sudo and not local:
        superuser_cmd = next((prog for prog in ("doas", "sudo") if shutil.which(prog)), None)
        if not superuser_cmd:
            logger.error(
                "Cannot find suitable program to execute as superuser (doas/sudo), exiting"
            )
            return 20

    user_agent = useragent
    if not user_agent:
        # On Windows without --client-os, as before: the login reports Linux
        # and openconnect reports Windows.
        windows = os.name == "nt" and (client_os or "auto") == "auto"
        user_agent = client_user_agent(version, "win" if windows else client_os)
    vpn_url = host.vpn_url
    if os.name == "nt":
        # The line below goes through PowerShell, and the address may come
        # from a redirect of the gateway or from a profile file: a quote in
        # it would end the argument there. Everything that is not plain is
        # written as %XX; the host is ASCII already, because requests
        # encodes it.
        vpn_url = quote(vpn_url, safe=":/?#[]@&+=%._~-")
    openconnect_args = [
        "openconnect",
        "--useragent",
        user_agent,
        "--version-string",
        version,
        "--cookie-on-stdin",
        "--servercert",
        auth_info.server_cert_hash,
        *args,
        vpn_url,
    ]
    if proxy:
        openconnect_args.extend(["--proxy", proxy])
    if csd_wrapper and os.name != "nt":
        # openconnect for Windows does not know the option. The script has run
        # during the login if the gateway asked for it.
        openconnect_args.extend(["--csd-wrapper", csd_wrapper])
    if cert:
        openconnect_args.extend(["--certificate", os.path.expanduser(cert)])
    if cert_key:
        openconnect_args.extend(["--sslkey", os.path.expanduser(cert_key)])
    if no_cert_check:
        # Ask openconnect itself to skip cert validation. Note: --servercert
        # is still pinned via the SAML auth response, which is what we want
        # for self-signed gateways: the hash binds to the actual certificate.
        openconnect_args.extend(["--no-system-trust"])

    if routes or no_routes:
        if os.name == "nt":
            logger.warning("--route/--no-route are not supported on Windows, ignoring them")
        else:
            try:
                openconnect_args = _apply_split_routes(openconnect_args, routes, no_routes)
            except ValueError as exc:
                logger.error(str(exc))
                return 20

    if os.name == "nt":
        command_line = ["powershell.exe", "-Command", shlex.join(openconnect_args)]
    elif superuser_cmd:
        command_line = [superuser_cmd, *openconnect_args]
    else:
        command_line = openconnect_args

    session_token = auth_info.session_token.encode("utf-8")
    logger.debug("Starting OpenConnect", command_line=command_for_log(openconnect_args))

    # Spawning a missing ``openconnect`` (or doas/sudo) binary raises an
    # unhandled FileNotFoundError. Catch it once for all spawn paths below
    # and degrade to a clear, actionable message + exit code 20 (same code
    # used above for "no superuser program found"). Mocked subprocess in
    # tests never raises this, so behaviour there is unchanged.
    try:
        if local:
            local.server = host.vpn_url

            def on_up():
                # The process that holds the ports, not openconnect.
                if on_pid:
                    on_pid(os.getpid())
                if on_connect:
                    threading.Thread(target=handle_connect, args=(on_connect,)).start()

            if detach:
                return local.run_detached(command_line, session_token, on_up, wait_seconds)
            return local.run(command_line, session_token, on_up)

        if detach and superuser_cmd and not _elevates_without_terminal(superuser_cmd):
            return _run_detached_after_prompt(
                superuser_cmd, command_line, session_token, on_pid, on_connect
            )
        if detach:
            # Detach from the controlling terminal so the openconnect process
            # survives when openconnect-saml exits.
            popen_kwargs: dict = {
                "stdin": subprocess.PIPE,
                "stdout": subprocess.DEVNULL,
                "stderr": subprocess.DEVNULL,
            }
            if os.name != "nt":
                popen_kwargs["start_new_session"] = True
            proc = subprocess.Popen(command_line, **popen_kwargs)  # nosec
            try:
                proc.stdin.write(session_token)
                proc.stdin.close()
            except BrokenPipeError:
                pass
            if on_pid:
                try:
                    on_pid(proc.pid)
                except Exception as exc:
                    logger.warning("on_pid callback raised", error=str(exc))
            if on_connect:
                handle_connect(on_connect)
            if wait_seconds and wait_seconds > 0:
                _wait_for_tunnel(wait_seconds)
            logger.info("openconnect detached", pid=proc.pid)
            return 0

        if on_connect:
            proc = subprocess.Popen(command_line, stdin=subprocess.PIPE)  # nosec
            proc.stdin.write(session_token)
            proc.stdin.close()
            if on_pid:
                try:
                    on_pid(proc.pid)
                except Exception as exc:
                    logger.warning("on_pid callback raised", error=str(exc))
            handle_connect(on_connect)
            return _wait_for_openconnect(proc)

        proc = subprocess.Popen(command_line, stdin=subprocess.PIPE)  # nosec
        # It has ended already. Windows reports that as EINVAL.
        with contextlib.suppress(OSError):
            proc.stdin.write(session_token)
            proc.stdin.close()
        if on_pid:
            try:
                on_pid(proc.pid)
            except Exception as exc:
                logger.warning("on_pid callback raised", error=str(exc))
        return _wait_for_openconnect(proc)
    except FileNotFoundError:
        logger.error(
            "Could not execute the VPN client - binary not found. Install "
            "OpenConnect and ensure it is on your PATH (e.g. 'apt install "
            "openconnect', 'brew install openconnect', 'pacman -S openconnect').",
            command=command_line[0] if command_line else "openconnect",
        )
        return 20


def _wait_for_openconnect(proc):
    """Return its exit code. After Ctrl-C, let it restore routes and DNS first."""
    try:
        return proc.wait()
    except KeyboardInterrupt:
        # It got the Ctrl-C from the terminal as well. A second one stops the wait.
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            with contextlib.suppress(OSError):
                proc.terminate()
        raise


def _hook_name(command):
    """The program of a hook for the log. Its arguments may contain secrets."""
    return command.split(maxsplit=1)[0] if command.strip() else ""


def _validate_hook_command(command):
    """Basic validation for on-connect/on-disconnect hook commands."""
    if not command:
        return True
    suspicious = ["`", "$(", "${", "||", "&&", ";", "\n", "|"]
    for pattern in suspicious:
        if pattern in command:
            logger.warning(
                "Hook command contains suspicious shell metacharacter",
                command=_hook_name(command),
                pattern=pattern,
            )
            return False
    return True


def handle_connect(command):
    if command:
        if not _validate_hook_command(command):
            logger.error(
                "Refusing to run on-connect command with suspicious content",
                command=_hook_name(command),
            )
            return 1
        logger.info("Running on-connect command", command=_hook_name(command))
        try:
            return subprocess.run(shlex.split(command), timeout=30, shell=False).returncode  # nosec
        except subprocess.TimeoutExpired:
            logger.warning("On-connect command timed out after 30s", command=_hook_name(command))
            return 1
        except (OSError, ValueError) as exc:
            logger.error("On-connect command failed", command=_hook_name(command), error=str(exc))
            return 1


def handle_disconnect(command):
    if command:
        if not _validate_hook_command(command):
            logger.error(
                "Refusing to run on-disconnect command with suspicious content",
                command=_hook_name(command),
            )
            return 1
        logger.info("Running command on disconnect", command=_hook_name(command))
        try:
            return subprocess.run(shlex.split(command), timeout=5, shell=False).returncode  # nosec
        except subprocess.TimeoutExpired:
            logger.warning("On-disconnect command timed out after 5s", command=_hook_name(command))
            return 1
        except (OSError, ValueError) as exc:
            logger.error(
                "On-disconnect command failed", command=_hook_name(command), error=str(exc)
            )
            return 1


def handle_error(command, exit_code: int):
    """Run an on-error hook (with $RC set to the exit code) if one is configured."""
    if not command:
        return
    if not _validate_hook_command(command):
        logger.error(
            "Refusing to run on-error command with suspicious content",
            command=_hook_name(command),
        )
        return
    env = dict(os.environ)
    env["RC"] = str(exit_code)
    logger.info("Running on-error command", command=_hook_name(command), exit_code=exit_code)
    try:
        subprocess.run(  # nosec
            shlex.split(command), timeout=10, shell=False, env=env, check=False
        )
    except subprocess.TimeoutExpired:
        logger.warning("On-error command timed out after 10s", command=_hook_name(command))
    except (OSError, ValueError) as exc:
        logger.error("On-error command failed", command=_hook_name(command), error=str(exc))
