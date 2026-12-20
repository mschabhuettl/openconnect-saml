"""Multi-session tracking for openconnect-saml.

Records which `openconnect` processes were started by us, keyed by
profile name. Lets ``openconnect-saml status`` enumerate every active
tunnel and ``openconnect-saml disconnect <profile>`` find and stop a
specific one without grepping the process list.

State lives in ``$XDG_STATE_HOME/openconnect-saml/sessions/<profile>.json``,
mode 0600. Each file contains:

- ``profile`` - profile name (or ``"default"``)
- ``server`` - VPN gateway URL / host
- ``user`` - username (no secrets ever)
- ``pid`` - pid of the openconnect process
- ``identity`` - start of that process, because its pid can be reused later
- ``started_at`` - ISO 8601 UTC timestamp
- ``interface`` - tunnel interface name when known (filled in best-effort)
- ``parent_pid`` - pid of the openconnect-saml supervisor (if detached)

Stale records (pid no longer running) are pruned on read.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import signal
import subprocess  # nosec
import sys
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

import structlog

logger = structlog.get_logger()

APP_NAME = "openconnect-saml"


def _state_dir() -> Path:
    base = os.environ.get("XDG_STATE_HOME") or str(Path.home() / ".local" / "state")
    return Path(base) / APP_NAME / "sessions"


def _safe_name(profile: str) -> str:
    """Turn a profile name into a safe filename component."""
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", profile or "default")
    return cleaned or "default"


def session_file(profile: str) -> Path:
    return _state_dir() / f"{_safe_name(profile)}.json"


@dataclass
class Session:
    profile: str
    server: str
    user: str = ""
    pid: int = 0
    identity: str = ""
    parent_pid: int = 0
    interface: str = ""
    started_at: str = field(default_factory=lambda: datetime.now(tz=timezone.utc).isoformat())
    # Local mode: {"mode": "local", "socks": port, "forwards": [...]}
    local: dict = field(default_factory=dict)

    @classmethod
    def from_dict(cls, d: dict) -> Session:
        return cls(
            profile=str(d.get("profile", "default")),
            server=str(d.get("server", "")),
            user=str(d.get("user", "")),
            pid=int(d.get("pid", 0)),
            identity=str(d.get("identity", "")),
            parent_pid=int(d.get("parent_pid", 0)),
            interface=str(d.get("interface", "")),
            started_at=str(d.get("started_at", "")),
            local=d.get("local") or {},
        )


def _identity(pid: int) -> str:
    """When the process started, or "" if it is gone or cannot be inspected."""
    if os.name == "nt":
        return _windows_start_time(pid)
    if sys.platform == "linux":
        try:
            stat = Path(f"/proc/{pid}/stat").read_text()
            boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        except OSError:
            return ""
        # The name in parentheses may contain spaces. State and start follow it.
        fields = stat.rpartition(")")[2].split()
        return "" if fields[0] in "ZX" else f"{boot}:{fields[19]}"
    return _ps(pid, "lstart=")


def _ps(pid: int, column: str) -> str:
    try:
        return subprocess.run(  # nosec
            ["ps", "-o", column, "-p", str(pid)],
            capture_output=True,
            text=True,
            timeout=5,
            env={**os.environ, "LC_ALL": "C", "TZ": "UTC"},
        ).stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        return ""


def _windows_start_time(pid: int) -> str:
    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32")  # type: ignore[attr-defined]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    process = kernel32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
    if not process:
        return ""
    handle = wintypes.HANDLE(process)
    try:
        code = wintypes.DWORD()
        times = [wintypes.FILETIME() for _ in range(4)]
        kernel32.GetExitCodeProcess(handle, ctypes.byref(code))
        known = kernel32.GetProcessTimes(handle, *(ctypes.byref(t) for t in times))
        if not known or code.value != 259:  # STILL_ACTIVE
            return ""
        return f"{times[0].dwHighDateTime}:{times[0].dwLowDateTime}"
    finally:
        kernel32.CloseHandle(handle)


def _is_running(session: Session) -> bool:
    """True if the recorded process still runs, not just one with the same pid."""
    now = _identity(session.pid) if session.pid > 0 else ""
    if now and session.identity:
        return now == session.identity
    if os.name == "nt":
        return False
    if now:
        # Recorded by a version before 0.27.0.
        command = _ps(session.pid, "args=").split()[:4]
        return any(os.path.basename(word) == "openconnect" for word in command)
    # Gone, or a process of root that this user may not inspect nor signal.
    try:
        os.kill(session.pid, 0)
    except PermissionError:
        return session.pid > 0
    except OSError:
        pass
    return False


def record(session: Session) -> Path:
    """Persist a session record. Creates the state directory if needed."""
    session.identity = _identity(session.pid)
    state_dir = _state_dir()
    state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    path = session_file(session.profile)
    try:
        path.write_text(json.dumps(asdict(session), separators=(",", ":")))
        with contextlib.suppress(OSError):
            os.chmod(path, 0o600)
    except OSError as exc:
        logger.warning("Cannot persist session record", profile=session.profile, error=str(exc))
    return path


def load(profile: str) -> Session | None:
    """Load a single session record by profile, or None if stale / missing."""
    path = session_file(profile)
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError):
        return None
    sess = Session.from_dict(data)
    if not _is_running(sess):
        # Stale - clean up
        with contextlib.suppress(OSError):
            path.unlink()
        return None
    return sess


def list_active() -> list[Session]:
    """Return every live session, pruning stale records on the way."""
    state_dir = _state_dir()
    if not state_dir.exists():
        return []
    sessions: list[Session] = []
    for path in sorted(state_dir.glob("*.json")):
        try:
            data = json.loads(path.read_text())
        except (OSError, json.JSONDecodeError):
            continue
        sess = Session.from_dict(data)
        if _is_running(sess):
            sessions.append(sess)
        else:
            with contextlib.suppress(OSError):
                path.unlink()
    return sessions


def remove(profile: str) -> bool:
    """Delete a session record (regardless of pid liveness). Returns True if existed."""
    path = session_file(profile)
    if path.exists():
        with contextlib.suppress(OSError):
            path.unlink()
        return True
    return False


def kill(profile: str, *, timeout: float = 10.0) -> bool:
    """Send SIGTERM to the recorded openconnect process for ``profile``.

    Waits up to ``timeout`` seconds for it to exit (then SIGKILL). Returns
    True if a process was found and signalled, False if no live record.
    """
    sess = load(profile)
    if not sess:
        return False
    try:
        os.kill(sess.pid, signal.SIGTERM)
    except ProcessLookupError:
        remove(profile)
        return False
    except PermissionError:
        # The process belongs to root (openconnect that went to the
        # background by itself). Keep the record: the VPN is still up.
        logger.error(
            f"Not allowed to stop the VPN process of '{profile}'. "
            f"Stop it with: sudo kill {sess.pid}"
        )
        return False

    deadline = time.monotonic() + timeout
    while _is_running(sess) and time.monotonic() < deadline:
        time.sleep(0.1)

    if _is_running(sess):
        # Still alive - escalate to SIGKILL on POSIX. On Windows ``signal``
        # has no ``SIGKILL`` and ``os.kill(pid, SIGTERM)`` is already an
        # unconditional ``TerminateProcess``, so the escalation step is a
        # no-op there. We just skip it instead of crashing on the missing
        # attribute.
        sigkill = getattr(signal, "SIGKILL", None)
        if sigkill is not None:
            with contextlib.suppress(ProcessLookupError, PermissionError):
                os.kill(sess.pid, sigkill)

    remove(profile)
    return True
