import asyncio
import getpass
import json
import logging
import os
import shlex
import shutil
import signal
import subprocess  # nosec
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace

import structlog
from prompt_toolkit import HTML
from prompt_toolkit.shortcuts import radiolist_dialog
from requests.exceptions import HTTPError, SSLError

from openconnect_saml import config, token_cache
from openconnect_saml.authenticator import (
    CHROME_MODE,
    HEADLESS_MODE,
    Authenticator,
    AuthResponseError,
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
from openconnect_saml.history import ConnectionTracker
from openconnect_saml.profile import get_profiles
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


def run(args):
    configure_logger(logging.getLogger(), args.log_level)

    cfg = config.load()

    on_error_cmd = getattr(args, "on_error", "") or ""

    def _bail(rc: int) -> int:
        if on_error_cmd:
            handle_error(on_error_cmd, rc)
        return rc

    try:
        auth_response, selected_profile = asyncio.run(_run(args, cfg))
    except KeyboardInterrupt:
        logger.warning("CTRL-C pressed, exiting")
        return _bail(130)
    except ValueError as e:
        msg, retval = e.args
        logger.error(msg)
        return _bail(retval)
    except Terminated:
        logger.warning("Browser closed without a completed SSO login, exiting")
        return _bail(2)
    except AuthResponseError as exc:
        logger.error(
            f'Required attributes not found in response ("{exc}", '
            "does this endpoint do SSO?), exiting"
        )
        return _bail(3)
    except SSLError as exc:
        # Most users hit this with self-signed corporate gateways. Point
        # them at the wrapper-only flag rather than letting the bare
        # SSLError trail off into "unable to get local issuer certificate".
        logger.error(
            "TLS verification failed against the gateway during the SAML "
            "auth phase. If the gateway uses a self-signed or "
            "internal-CA certificate, retry with `--no-cert-check` "
            "(BEFORE any `--` separator). The cert hash is still pinned "
            "via openconnect's `--servercert` so the bypass only affects "
            "the requests-side SAML handshake.",
            error=str(exc),
        )
        return _bail(4)
    except HTTPError as exc:
        logger.error(f"Request error: {exc}")
        return _bail(4)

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

    # Kill-switch — resolve CLI > per-profile > top-level config
    ks_cli_enabled = getattr(args, "kill_switch", False)
    ks_cfg = profile.kill_switch if profile and profile.kill_switch else cfg.kill_switch
    ks_persisted = ks_cfg.enabled if ks_cfg else False
    if getattr(args, "detach", False) and ks_cli_enabled and not ks_persisted:
        logger.error(
            "A temporary --kill-switch requires foreground mode; use a persistent config policy with --detach"
        )
        return _bail(20)
    killswitch_enabled = ks_cli_enabled or ks_persisted
    killswitch = None
    if killswitch_enabled:
        killswitch = _setup_killswitch(args, cfg, selected_profile)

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
        )

    if notify:
        from openconnect_saml.notify import notify_connected

        notify_connected(selected_profile.vpn_url)

    if tracker:
        tracker.start()

    detach = getattr(args, "detach", False)

    cert = getattr(args, "cert", None)
    cert_key = getattr(args, "cert_key", None)
    if profile is not None:
        cert = cert or profile.cert
        cert_key = cert_key or profile.cert_key

    detached_started = False
    try:
        rc = _connect_with_token_refresh(
            args,
            cfg,
            auth_response,
            selected_profile,
            no_sudo=getattr(args, "no_sudo", False),
            csd_wrapper=getattr(args, "csd_wrapper", None),
            on_connect=cfg.on_connect,
            routes=routes,
            no_routes=no_routes,
            useragent=getattr(args, "useragent", None),
            detach=detach,
            cert=cert,
            cert_key=cert_key,
            wait_seconds=getattr(args, "wait_seconds", 0),
            no_cert_check=getattr(args, "no_cert_check", False),
        )
        detached_started = detach and rc == 0
        return rc
    except KeyboardInterrupt:
        logger.warning("CTRL-C pressed, exiting")
        return 0
    finally:
        if notify and not detached_started:
            from openconnect_saml.notify import notify_disconnected

            notify_disconnected(selected_profile.vpn_url)
        if tracker:
            tracker.stop("detached" if detached_started else "")
        if not detach:
            # In foreground mode, remove the session record on exit so
            # status / sessions list stay accurate. Detached sessions are
            # cleaned up by `disconnect` or the next `sessions list` (which
            # prunes stale records).
            _clear_recorded_session(args)
        # Only auto-disable kill-switch if it was a CLI-session enablement.
        # If the user persisted it in config, keep it active.
        if killswitch and ks_cli_enabled and not ks_persisted:
            try:
                killswitch.disable()
            except Exception as exc:
                logger.warning("Could not disable kill-switch on exit", error=str(exc))
        if not detached_started:
            handle_disconnect(cfg.on_disconnect)


def _connect_with_token_refresh(args, cfg, auth_response, selected_profile, **kwargs):
    certificate_mismatch = False
    refresh_certificate = bool(getattr(args, "_using_cached_token", False)) and not (
        getattr(args, "no_cert_check", False) or kwargs.get("no_cert_check", False)
    )

    def certificate_changed():
        nonlocal certificate_mismatch
        certificate_mismatch = True
        return refresh_certificate

    def connect(response, host):
        nonlocal certificate_mismatch
        certificate_mismatch = False
        options = dict(kwargs)
        profile_name = getattr(args, "profile_name", None)
        profile = cfg.get_profile(profile_name) if profile_name else None
        extra_args = [
            *(profile.openconnect_args if profile else []),
            *(args.openconnect_args or []),
        ]
        options.setdefault(
            "reuse_session", cfg.token_cache and not getattr(args, "no_token_cache", False)
        )
        controlled = (
            os.name == "posix" and options["reuse_session"] and not options.get("detach", False)
        )
        elevation = ""
        if options.get("detach") and os.name == "posix" and not options.get("no_sudo"):
            elevation = next((prog for prog in ("doas", "sudo") if shutil.which(prog)), "")
        if options.get("detach") and os.name == "posix":
            options["on_certificate_mismatch"] = certificate_changed
        options.setdefault(
            "on_pid",
            lambda pid: _record_session(
                args,
                cfg,
                host,
                pid,
                controlled=controlled,
                elevation=elevation,
                reusable=bool(options["reuse_session"]),
            ),
        )
        return run_openconnect(response, host, args.proxy, args.ac_version, extra_args, **options)

    rc = connect(auth_response, selected_profile)
    # OpenConnect maps -EPERM (cookie rejected by server) to exit status 2.
    # A known pin mismatch can also refresh through TLS-verified SSO. Generic
    # I/O failures must not trigger a login, and the reported pin is never trusted.
    if rc != 2 and not (certificate_mismatch and refresh_certificate):
        return rc
    key = getattr(args, "_token_cache_key", None)
    if key and rc == 2:
        token_cache.delete(key)
    if not getattr(args, "_using_cached_token", False):
        return rc
    logger.info(
        "Saved certificate pin rejected; refreshing SSO with TLS verification"
        if certificate_mismatch
        else "Saved VPN session rejected; refreshing SSO authentication"
    )
    try:
        response, host = asyncio.run(
            _run(args, cfg, force_auth=True, profile_override=getattr(args, "_auth_profile", None))
        )
        config.save(cfg)
    except KeyboardInterrupt:
        raise
    except Exception as exc:
        logger.error("Could not refresh VPN authentication", error=type(exc).__name__)
        return rc
    refresh_certificate = False
    rc = connect(response, host)
    if (rc == 2 or certificate_mismatch) and getattr(args, "_token_cache_key", None):
        token_cache.delete(args._token_cache_key)
    return rc


def _record_session(args, cfg, host, pid, *, controlled=False, elevation="", reusable=False):
    from openconnect_saml.sessions import Session, record

    profile_name = getattr(args, "profile_name", None)
    session = Session(
        profile=profile_name or "default",
        server=host.vpn_url,
        user=getattr(args, "user", None) or (cfg.credentials.username if cfg.credentials else ""),
        pid=pid,
        parent_pid=os.getpid(),
        controlled=controlled,
        elevation=elevation,
        reusable=reusable,
    )
    record(session)
    args._recorded_session = session


def _clear_recorded_session(args):
    from openconnect_saml.sessions import load, remove

    owned = vars(args).pop("_recorded_session", None)
    if owned is not None:
        current = load(owned.profile)
        if current and (current.pid, current.parent_pid) == (owned.pid, owned.parent_pid):
            remove(owned.profile)


def _setup_killswitch(args, cfg, selected_profile):
    """Build a KillSwitch instance and enable it. Returns the instance or None."""
    try:
        from openconnect_saml.killswitch import (
            KillSwitch,
            KillSwitchConfig,
            KillSwitchError,
            KillSwitchNotSupported,
        )
    except ImportError as exc:
        logger.error("Cannot import kill-switch module", error=str(exc))
        return None

    dns_servers: list[str] = list(getattr(args, "ks_allow_dns", None) or [])
    if cfg.kill_switch and not dns_servers:
        dns_servers = list(cfg.kill_switch.dns_servers)
    allow_lan = getattr(args, "ks_allow_lan", False) or (
        cfg.kill_switch.allow_lan if cfg.kill_switch else False
    )
    ipv6 = not getattr(args, "ks_no_ipv6", False)
    if cfg.kill_switch:
        ipv6 = ipv6 and cfg.kill_switch.ipv6

    ks_config = KillSwitchConfig(
        server_host=selected_profile.vpn_url,
        server_port=getattr(args, "ks_port", 443) or 443,
        dns_servers=dns_servers,
        allow_lan=allow_lan,
        ipv6=ipv6,
        sudo=getattr(args, "ks_sudo", None),
    )

    try:
        ks = KillSwitch(ks_config)
        ks.enable()
        logger.info("Kill-switch active — traffic locked to VPN")
        return ks
    except KillSwitchNotSupported as exc:
        logger.warning("Kill-switch not supported on this platform", error=str(exc))
        return None
    except KillSwitchError as exc:
        logger.error("Kill-switch setup failed", error=str(exc))
        return None


# Backoff schedule for reconnection (seconds)
RECONNECT_BACKOFF = [30, 60, 120, 300]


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
    try:
        while True:
            try:
                rc = _connect_with_token_refresh(
                    args,
                    cfg,
                    auth_response,
                    selected_profile,
                    no_sudo=getattr(args, "no_sudo", False),
                    csd_wrapper=getattr(args, "csd_wrapper", None),
                    on_connect=cfg.on_connect,
                    routes=routes,
                    no_routes=no_routes,
                    useragent=getattr(args, "useragent", None),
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

            backoff_idx = min(attempt - 1, len(RECONNECT_BACKOFF) - 1)
            delay = RECONNECT_BACKOFF[backoff_idx]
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

            try:
                auth_response, selected_profile = asyncio.run(_run(args, cfg))
            except KeyboardInterrupt:
                logger.warning("CTRL-C pressed during re-authentication, exiting")
                if tracker:
                    tracker.stop("user interrupted during re-auth")
                handle_disconnect(cfg.on_disconnect)
                return 0
            except Exception as exc:
                logger.error("Re-authentication failed", error=str(exc))
                if tracker:
                    tracker.error(f"re-auth failed: {exc}")
                continue
    finally:
        _clear_recorded_session(args)
        # Only clear transient kill-switch — persistent ones stay.
        if (
            killswitch
            and getattr(args, "kill_switch", False)
            and not (cfg.kill_switch and cfg.kill_switch.enabled)
        ):
            try:
                killswitch.disable()
            except Exception as exc:
                logger.warning("Could not disable kill-switch on exit", error=str(exc))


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

    formatter = structlog.stdlib.ProcessorFormatter(processor=structlog.dev.ConsoleRenderer())

    handler = logging.StreamHandler()
    handler.setFormatter(formatter)
    logger.addHandler(handler)
    logger.setLevel(level)


def resolve_totp_source(args, credentials) -> str:
    """Return the effective TOTP source name from CLI flags + saved credentials.

    Precedence: ``--no-totp`` > ``--totp-source`` > saved-credentials default
    > ``"local"``. Pure function — no side effects, no logging.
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
        twofauth_url = getattr(args, "twofauth_url", None)
        twofauth_token = getattr(args, "twofauth_token", None)
        twofauth_account_id = getattr(args, "twofauth_account_id", None)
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


async def _run(args, cfg, *, force_auth=False, profile_override=None):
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

    credentials = None
    profile_name = getattr(args, "profile_name", None)
    profile_config = cfg.get_profile(profile_name) if profile_name else None
    profile_credentials = profile_config.credentials if profile_config else None
    username_only = getattr(args, "username_only", False) or cfg.get_setting(
        "username_only", getattr(args, "profile_name", None)
    )
    if profile_credentials and (not args.user or args.user == profile_credentials.username):
        credentials = profile_credentials
    elif args.user and (not cfg.credentials or args.user != cfg.credentials.username):
        credentials = Credentials(args.user)
    elif cfg.credentials:
        credentials = cfg.credentials

    if profile_override is not None:
        selected_profile = config.HostProfile(
            profile_override.address, profile_override.user_group, profile_override.name
        )
    elif cfg.default_profile and not (args.use_profile_selector or args.server):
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
    args._auth_profile = cfg.default_profile

    # Browser backend: CLI > per-profile > Qt default
    browser_backend = getattr(args, "browser", None)
    profile_for_browser = profile_config
    if not browser_backend and profile_for_browser and profile_for_browser.browser:
        browser_backend = profile_for_browser.browser
        if browser_backend == "headless":
            args.headless = True

    if browser_backend == "chrome":
        display_mode = CHROME_MODE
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
        # AnyConnect XML profile), not a ``ProfileConfig`` — only the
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

    if credentials:
        cfg.credentials = credentials
    key = token_cache.cache_key(
        selected_profile,
        credentials.username if credentials else "",
        getattr(args, "profile_name", None),
    )
    cache_enabled = cfg.token_cache and not getattr(args, "no_token_cache", False)
    args._token_cache_key = key if cache_enabled else None
    if getattr(args, "forget_token", False):
        token_cache.delete(key)
    ks_config = (
        profile_for_browser.kill_switch if profile_for_browser else None
    ) or cfg.kill_switch
    killswitch_enabled = getattr(args, "kill_switch", False) or (
        ks_config is not None and ks_config.enabled
    )
    # Auth-only must return a freshly authenticated cookie.
    # A kill-switch would block the IdP/Duo during a later SSO refresh, so
    # complete fresh authentication before the firewall is installed.
    reuse = cache_enabled and not (
        force_auth
        or getattr(args, "forget_token", False)
        or getattr(args, "authenticate", False)
        or (getattr(args, "detach", False) and os.name != "posix")
        or killswitch_enabled
    )
    saved_session = token_cache.load(key) if reuse else None
    args._using_cached_token = saved_session is not None
    if saved_session is not None:
        auth_response = saved_session.response
        selected_profile = config.HostProfile(saved_session.vpn_url, "", "")
        logger.info("Trying saved VPN session")
    else:
        if credentials and not username_only and not credentials.password:
            credentials.password = _read_password(prompt=f"Password ({args.user}): ")
            cfg.credentials = credentials

        if not username_only:
            configure_totp_provider(args, cfg, credentials)
        totp_source = resolve_totp_source(args, credentials)

        # Catch-all: if no provider was configured and no TOTP secret is on file,
        # ask for one (unless the user explicitly opted out via "none"). When the
        # user responds with empty input, treat that as opting out so we don't
        # prompt again on every reconnect / next run (#TOTP-loop).
        if (
            credentials
            and not username_only
            and totp_source
            not in ("none", "bitwarden", "1password", "pass", "2fauth", "keepassxc", "prompt")
            and not credentials.totp
        ):
            entered = _read_password(
                prompt=f"TOTP secret (leave blank if not required) ({args.user}): "
            )
            if entered.strip():
                credentials.totp = entered.strip()
            else:
                # Persist the opt-out so subsequent runs / reconnect cycles don't
                # re-ask. Also clear any stale / corrupt secret previously stored
                # in the keyring.
                logger.info(
                    "Empty TOTP entered — disabling TOTP prompts for this account "
                    "(set --totp-source local manually to re-enable)."
                )
                try:
                    del credentials.totp
                except Exception as exc:  # noqa: BLE001
                    logger.debug("Could not clear stale TOTP from keyring", error=str(exc))
                credentials.totp_source = "none"
            cfg.credentials = credentials

        browser_credentials = credentials
        if username_only:
            browser_credentials = SimpleNamespace(
                username=credentials.username if credentials else None,
                password=None,
                totp=None,
                username_only=True,
            )
        auth_response = await authenticate_to(
            selected_profile,
            args.proxy,
            browser_credentials,
            display_mode,
            args.ac_version,
            ssl_legacy=ssl_legacy,
            timeout=timeout,
            window_width=cfg.window_width,
            window_height=cfg.window_height,
            verify_tls=not no_cert_check,
            allowed_hosts=allowed_hosts,
            auth_script=auth_script,
            chrome_channel=getattr(args, "chrome_channel", None) or cfg.chrome_channel,
            chrome_executable=getattr(args, "chrome_executable", None),
            chrome_user_data_dir=getattr(args, "chrome_user_data_dir", None)
            or cfg.chrome_user_data_dir,
        )

        if credentials and not username_only:
            credentials.save()

        if cache_enabled:
            token_cache.save(key, auth_response, selected_profile)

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
    ).authenticate(display_mode)


def _wait_for_tunnel(deadline_seconds: float) -> bool:
    """Block until a ``tun*``/``utun*`` interface appears, or timeout.

    Uses ``ip link show`` (Linux) or ``ifconfig`` (macOS) — best-effort,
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


def _run_detached_openconnect(
    command,
    cookie,
    *,
    on_pid=None,
    on_connect="",
    wait_seconds=0,
    elevation="",
    on_certificate_mismatch=None,
):
    """Let OpenConnect background itself only after the tunnel is established.

    Sudo stays attached during authorization. Startup diagnostics are retained;
    after connecting, OpenConnect writes subsequent messages to the system log.
    """
    with tempfile.TemporaryDirectory(prefix="openconnect-saml-") as folder:
        pid_file = Path(folder) / "pid"
        pid_file.touch(mode=0o600)
        with tempfile.TemporaryFile() as output:
            proc = subprocess.Popen(  # nosec
                [*command, "--background", "--pid-file", str(pid_file), "--syslog"],
                stdin=subprocess.PIPE,
                stdout=output,
                stderr=output,
            )
            try:
                proc.communicate(input=cookie, timeout=wait_seconds or None)
            except (subprocess.TimeoutExpired, KeyboardInterrupt) as exc:
                from openconnect_saml.sessions import Session, _signal_session

                for sig in (signal.SIGTERM, signal.SIGKILL):
                    if proc.poll() is not None:
                        break
                    try:
                        stopped = _signal_session(
                            Session("default", "", pid=proc.pid, elevation=elevation),
                            sig,
                            interactive=False,
                        )
                    except ProcessLookupError:
                        stopped = True
                    if not stopped:
                        if on_pid:
                            on_pid(proc.pid)
                        logger.error(
                            "Cannot cancel privileged startup; use disconnect", pid=proc.pid
                        )
                        break
                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        continue
                # Startup may have completed just as the wait was interrupted.
                try:
                    pid = int(pid_file.read_text())
                except ValueError:
                    pid = 0
                if pid > 0:
                    try:
                        stopped = _signal_session(
                            Session("default", "", pid=pid, elevation=elevation),
                            signal.SIGTERM,
                            interactive=False,
                        )
                    except ProcessLookupError:
                        stopped = True
                    if not stopped:
                        if on_pid:
                            on_pid(pid)
                        logger.error("Could not stop interrupted startup; use disconnect", pid=pid)
                if isinstance(exc, KeyboardInterrupt):
                    raise
                logger.error("Detached VPN startup timed out", timeout=wait_seconds)
                return 1
            if proc.returncode:
                output.seek(0)
                diagnostic = output.read().decode(errors="replace").strip()
                retrying_certificate = (
                    proc.returncode == 1
                    and "fingerprint(s) specified via --servercert match server's certificate:"
                    in diagnostic
                    and on_certificate_mismatch is not None
                    and on_certificate_mismatch()
                )
                log = logger.debug if retrying_certificate else logger.error
                log(
                    "Detached VPN startup failed",
                    exit_code=proc.returncode,
                    diagnostic=diagnostic,
                )
                return proc.returncode if proc.returncode > 0 else 1
        try:
            pid = int(pid_file.read_text())
            if pid <= 0:
                raise ValueError
            os.kill(pid, 0)
        except PermissionError:
            pass  # The authenticated tunnel may run as root.
        except (ValueError, ProcessLookupError):
            logger.error("OpenConnect returned without a live detached VPN process")
            return 1
    if on_pid:
        try:
            on_pid(pid)
        except Exception as exc:
            logger.warning("Could not record detached VPN session", pid=pid, error=str(exc))
    if on_connect:
        handle_connect(on_connect)
    logger.info("VPN connected in background", pid=pid)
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
    reuse_session=False,
    on_certificate_mismatch=None,
):
    """Spawn the openconnect process.

    Parameters
    ----------
    detach
        On POSIX, use native background startup and return after confirmation.
        On Windows, launch a background process without readiness confirmation.
        Stop the recorded tunnel with ``openconnect-saml disconnect``.
    on_pid
        Optional callback invoked with the openconnect process PID right
        after spawn (and before any blocking wait). Used to register the
        session in ``sessions.py`` so other commands can find it.
    """
    superuser_cmd = None
    if os.name == "nt":
        import ctypes

        if not ctypes.windll.shell32.IsUserAnAdmin():
            logger.error("OpenConnect must be run as Administrator on Windows, exiting")
            return 20
    elif not no_sudo:
        superuser_cmd = next((prog for prog in ("doas", "sudo") if shutil.which(prog)), None)
        if not superuser_cmd:
            logger.error(
                "Cannot find suitable program to execute as superuser (doas/sudo), exiting"
            )
            return 20

    user_agent = useragent
    if not user_agent:
        user_agent = (
            f"AnyConnect Win {version}" if os.name == "nt" else f"AnyConnect Linux_64 {version}"
        )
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
        host.vpn_url,
    ]
    if proxy:
        openconnect_args.extend(["--proxy", proxy])
    if csd_wrapper:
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

    if routes:
        for route in routes:
            openconnect_args.extend(["--route", route])
    if no_routes:
        for no_route in no_routes:
            openconnect_args.extend(["--no-route", no_route])

    if os.name == "nt":
        command_line = ["powershell.exe", "-Command", shlex.join(openconnect_args)]
    elif superuser_cmd:
        command_line = [superuser_cmd, *openconnect_args]
        if superuser_cmd == "sudo":
            command_line[1:1] = [
                "-p",
                "[sudo] Local system password for %u (not the VPN password): ",
            ]
    else:
        command_line = openconnect_args

    session_token = auth_info.session_token.encode("utf-8")
    logger.debug("Starting OpenConnect", command_line=command_line)

    # Spawning a missing ``openconnect`` (or doas/sudo) binary raises an
    # unhandled FileNotFoundError. Catch it once for all spawn paths below
    # and degrade to a clear, actionable message + exit code 20 (same code
    # used above for "no superuser program found"). Mocked subprocess in
    # tests never raises this, so behaviour there is unchanged.
    try:
        if detach and os.name == "posix":
            return _run_detached_openconnect(
                command_line,
                session_token,
                on_pid=on_pid,
                on_connect=on_connect,
                wait_seconds=wait_seconds,
                elevation=superuser_cmd or "",
                on_certificate_mismatch=on_certificate_mismatch,
            )
        if reuse_session and os.name == "posix" and not detach:
            from openconnect_saml.tunnel import run as run_tunnel

            return run_tunnel(
                openconnect_args,
                session_token,
                elevation=command_line[: -len(openconnect_args)] if superuser_cmd else (),
                on_pid=on_pid,
                on_connect=(lambda: handle_connect(on_connect)) if on_connect else None,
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
            return proc.wait()

        if on_pid:
            proc = subprocess.Popen(command_line, stdin=subprocess.PIPE)  # nosec
            proc.stdin.write(session_token)
            proc.stdin.close()
            try:
                on_pid(proc.pid)
            except Exception as exc:
                logger.warning("on_pid callback raised", error=str(exc))
            return proc.wait()
        return subprocess.run(command_line, input=session_token).returncode  # nosec
    except FileNotFoundError:
        logger.error(
            "Could not execute the VPN client — binary not found. Install "
            "OpenConnect and ensure it is on your PATH (e.g. 'apt install "
            "openconnect', 'brew install openconnect', 'pacman -S openconnect').",
            command=command_line[0] if command_line else "openconnect",
        )
        return 20


def _validate_hook_command(command):
    """Basic validation for on-connect/on-disconnect hook commands."""
    if not command:
        return True
    suspicious = ["`", "$(", "${", "||", "&&", ";", "\n", "|"]
    for pattern in suspicious:
        if pattern in command:
            logger.warning(
                "Hook command contains suspicious shell metacharacter",
                command=command,
                pattern=pattern,
            )
            return False
    return True


def handle_connect(command):
    if command:
        if not _validate_hook_command(command):
            logger.error(
                "Refusing to run on-connect command with suspicious content",
                command_line=command,
            )
            return 1
        logger.info("Running on-connect command", command_line=command)
        try:
            return subprocess.run(shlex.split(command), timeout=30, shell=False).returncode  # nosec
        except subprocess.TimeoutExpired:
            logger.warning("On-connect command timed out after 30s", command_line=command)
            return 1
        except (FileNotFoundError, OSError) as exc:
            logger.error("On-connect command failed", command_line=command, error=str(exc))
            return 1


def handle_disconnect(command):
    if command:
        if not _validate_hook_command(command):
            logger.error(
                "Refusing to run on-disconnect command with suspicious content",
                command_line=command,
            )
            return 1
        logger.info("Running command on disconnect", command_line=command)
        try:
            return subprocess.run(shlex.split(command), timeout=5, shell=False).returncode  # nosec
        except subprocess.TimeoutExpired:
            logger.warning("On-disconnect command timed out after 5s", command_line=command)
            return 1
        except (FileNotFoundError, OSError) as exc:
            logger.error("On-disconnect command failed", command_line=command, error=str(exc))
            return 1


def handle_error(command, exit_code: int):
    """Run an on-error hook (with $RC set to the exit code) if one is configured."""
    if not command:
        return
    if not _validate_hook_command(command):
        logger.error(
            "Refusing to run on-error command with suspicious content",
            command_line=command,
        )
        return
    env = dict(os.environ)
    env["RC"] = str(exit_code)
    logger.info("Running on-error command", command_line=command, exit_code=exit_code)
    try:
        subprocess.run(  # nosec
            shlex.split(command), timeout=10, shell=False, env=env, check=False
        )
    except subprocess.TimeoutExpired:
        logger.warning("On-error command timed out after 10s", command_line=command)
    except (FileNotFoundError, OSError) as exc:
        logger.error("On-error command failed", command_line=command, error=str(exc))
