"""Local mode: use the VPN through ports on this computer, without root.

``--socks`` and ``--forward`` open ports on 127.0.0.1 and ::1. This process binds
them before the login and keeps them until it ends, also while it reconnects, so
that no other program can take them over. Behind them it passes the connections on
to ocproxy, which ``local_helper`` runs as the ``--script-tun`` program of
openconnect. No network interface, route or DNS setting is changed.
"""

from __future__ import annotations

import asyncio
import contextlib
import errno
import ipaddress
import json
import os
import re
import select
import shlex
import shutil
import signal
import socket
import subprocess  # nosec
import sys
import tempfile
import threading
import time
from pathlib import Path

import structlog

logger = structlog.get_logger()

EXIT_MISSING = 20
EXIT_PORT = 26
# The login was refused or cannot be done. Not a code that ``openconnect``
# returns, so a systemd unit can tell it from a lost tunnel.
EXIT_LOGIN_FAILED = 27
START_TIMEOUT = 60
_LABEL = r"[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?"
_HOST = re.compile(rf"{_LABEL}(?:\.{_LABEL})*")
# openconnect accepts abbreviated long options and grouped short ones. The first
# group are its short options without a value.
_OWN_OPTIONS = ("--script", "--script-tun", "--background", "--interface")
_OWN_SHORT = re.compile(r"-[VhlvqdD]*[sSbi]")


class LocalModeError(Exception):
    def __init__(self, message, code):
        super().__init__(message)
        self.code = code


def parse_port(value, option):
    """Return the port number, or 0 for "auto"."""
    text = str(value)
    if text == "auto":
        return 0
    if re.fullmatch(r"[0-9]{1,5}", text) and 1 <= int(text) <= 65535:
        return int(text)
    raise LocalModeError(f"{option}: {text!r} is not a port (1 to 65535, or auto)", 2)


def parse_forward(value):
    """Split ``PORT:HOST:PORT`` into (local port, host, target port)."""
    option = "--forward"
    text = str(value)
    parts = text.split(":")
    if len(parts) > 3 or "[" in text:
        raise LocalModeError(
            f"{option}: {text!r}: IPv6 addresses inside the VPN are not supported", 2
        )
    if len(parts) != 3:
        raise LocalModeError(f"{option}: {text!r} does not have the form PORT:HOST:PORT", 2)
    port, host, target = parts
    valid = len(host) <= 253 and _HOST.fullmatch(host)
    if valid and re.fullmatch(r"[0-9.]+", host):
        try:
            ipaddress.IPv4Address(host)
        except ValueError:
            valid = False
    if not valid:
        raise LocalModeError(f"{option}: {host!r} is not a host name or IPv4 address", 2)
    target_port = parse_port(target, option)
    if not target_port:
        raise LocalModeError(f"{option}: the port of the target cannot be auto", 2)
    return parse_port(port, option), host, target_port


def _listen(family, host, port):
    sock = socket.socket(family)
    try:
        if family == socket.AF_INET6:
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((host, port))
        # Right away: only a listening port is safe from other programs.
        sock.listen(128)
    except OSError:
        sock.close()
        raise
    return sock


def open_port(port):
    """Listen on 127.0.0.1 and ::1. Returns the port and its sockets."""
    for _ in range(20):
        v4 = None
        try:
            v4 = _listen(socket.AF_INET, "127.0.0.1", port)
            chosen = v4.getsockname()[1]
            return chosen, [v4, _listen(socket.AF_INET6, "::1", chosen)]
        except OSError as exc:
            if v4 and exc.errno in (errno.EADDRNOTAVAIL, errno.EAFNOSUPPORT):
                logger.debug("No IPv6 on this computer, using 127.0.0.1 only")
                return chosen, [v4]
            if v4:
                v4.close()
            if port or exc.errno != errno.EADDRINUSE:
                reason = "is in use" if exc.errno == errno.EADDRINUSE else exc.strerror
                raise LocalModeError(
                    f"Cannot open port {port or 'auto'}: {reason}", EXIT_PORT
                ) from exc
    raise LocalModeError("Cannot find a free port", EXIT_PORT)


def check_openconnect_args(args):
    for arg in args:
        name = arg.split("=", 1)[0]
        if _OWN_SHORT.match(arg) or (
            len(name) > 3 and any(option.startswith(name) for option in _OWN_OPTIONS)
        ):
            raise LocalModeError(f"{name} cannot be combined with --socks or --forward", 2)


def script_line(path):
    """The command openconnect hands to a shell. Contains nothing the user typed."""
    helper = Path(__file__).with_name("local_helper.py")
    return "exec " + shlex.join([sys.executable, "-I", str(helper), path])


def _is_own_port(port, pid, client):
    """False unless ocproxy (process ``pid``) has the connection client -> port.

    ocproxy holds its ports as long as it runs. If it has just ended, another
    program may have taken one of them.
    """
    if sys.platform != "linux":
        return _lsof_finds(port, pid)
    localhost = "0100007F" if sys.byteorder == "little" else "7F000001"
    own = listens = False
    with open("/proc/net/tcp") as table:
        for line in table:
            _, here, there, state, *_, uid, _, inode = line.split()[:10]
            if here != f"{localhost}:{port:04X}":
                continue
            mine = uid == str(os.getuid())
            if state == "0A":  # listening
                listens = mine
            elif state == "01" and there == f"{localhost}:{client:04X}":  # connected
                # Without an inode it still waits for the program that listens.
                own = mine or inode == "0"
    return own and listens


def _lsof_finds(port, pid):
    lsof = shutil.which("lsof", path="/usr/sbin:/usr/bin:/sbin:/bin") or "lsof"
    where = ["-a", "-p", str(pid), f"-iTCP@127.0.0.1:{port}", "-sTCP:LISTEN"]
    try:
        result = subprocess.run(  # nosec
            [lsof, "-nP", "-t", *where], capture_output=True, text=True, timeout=3
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        logger.error("Cannot check the owner of a port, connection closed", error=str(exc))
        return False
    return result.stdout.split() == [str(pid)]


class LocalMode:
    """The open ports, and the VPN behind them."""

    def __init__(self, socks, forwards, *, as_json=False):
        """``socks`` and ``forwards`` as typed. Opens the ports."""
        if os.name == "nt":
            raise LocalModeError("--socks and --forward do not work on Windows", EXIT_MISSING)
        wanted = [parse_port(socks, "--socks")] if socks else []
        self.targets = [parse_forward(forward) for forward in forwards]
        self.ocproxy = shutil.which("ocproxy")
        if not self.ocproxy:
            raise LocalModeError(
                "--socks and --forward need the program ocproxy, which was not found. Install "
                "the package ocproxy.",
                EXIT_MISSING,
            )
        self.server = ""
        self.as_json = as_json
        self.was_up = False  # the ports could be used, in this run of openconnect
        self._stdout = None
        self._listeners = []
        self._ports = []
        try:
            for port in [*wanted, *(target[0] for target in self.targets)]:
                chosen, sockets = open_port(port)
                self._ports.append(chosen)
                self._listeners.append(sockets)
        except LocalModeError:
            self.close()
            raise
        self.socks = self._ports[0] if socks else None
        self._internal = None  # (ports, pid) of ocproxy while the VPN is up
        self._started = asyncio.Event()  # the first attempt is over
        self._writers = set()
        self._loop = None
        if as_json:
            # Only report() writes to stdout. Everything else, also of openconnect
            # and the hooks, goes to stderr.
            sys.stdout.flush()
            self._stdout = os.dup(1)
            os.dup2(2, 1)

    def close(self):
        if self._stdout is not None:
            sys.stdout.flush()
            os.dup2(self._stdout, 1)
            os.close(self._stdout)
            self._stdout = None
        self._close_ports()

    def _close_ports(self):
        for sockets in self._listeners:
            for sock in sockets:
                sock.close()

    def describe(self):
        ports = self._ports[1:] if self.socks else self._ports
        return {
            "mode": "local",
            "socks": self.socks,
            "forwards": [
                {"port": port, "target": f"{host}:{target}"}
                for port, (_, host, target) in zip(ports, self.targets, strict=True)
            ],
        }

    def report(self, state, **extra):
        """With --json: one line on stdout per change of the state."""
        if self.as_json:
            # The VPN goes on if nobody reads this any more.
            with contextlib.suppress(OSError):
                os.write(self._stdout, json.dumps({"state": state, **extra}).encode() + b"\n")

    def _report_up(self, pid):
        self.was_up = True
        self.report("connected", pid=pid, server=self.server, **self.describe())

    # Passing connections on. Runs in a thread with its own event loop.

    def _start_relay(self):
        if self._loop:
            return
        self._loop = asyncio.new_event_loop()
        for index, sockets in enumerate(self._listeners):
            for sock in sockets:
                self._loop.run_until_complete(
                    asyncio.start_server(
                        lambda reader, writer, index=index: self._relay(index, reader, writer),
                        sock=sock,
                    )
                )
        threading.Thread(target=self._loop.run_forever, daemon=True).start()

    async def _relay(self, index, reader, writer):
        remote = None
        self._writers.add(writer)
        try:
            # Opened during the login. After that, a lost VPN closes it at once.
            await self._started.wait()
            internal = self._internal
            if internal is None:
                return
            ports, pid = internal
            remote_reader, remote = await asyncio.open_connection("127.0.0.1", ports[index])
            self._writers.add(remote)

            client = remote.get_extra_info("sockname")[1]

            def check():
                # Many checks can be waiting. Skip them once the VPN is down.
                return self._internal is internal and _is_own_port(ports[index], pid, client)

            if not await asyncio.to_thread(check) or self._internal is not internal:
                return
            await asyncio.gather(_copy(reader, remote), _copy(remote_reader, writer))
        except OSError:
            pass
        finally:
            for end in (writer, remote):
                if end:
                    self._writers.discard(end)
                    end.close()

    def _vpn_up(self, internal):
        def change():
            self._internal = internal
            self._started.set()

        self._loop.call_soon_threadsafe(change)

    def _vpn_down(self):
        def change():
            self._internal = None
            self._started.set()
            for writer in list(self._writers):
                writer.transport.abort()
            done.set()

        if self._loop:
            done = threading.Event()
            self._loop.call_soon_threadsafe(change)
            done.wait(1)

    # The VPN

    def run(self, command, token, on_up):
        """Run openconnect until the VPN ends and return the exit code.

        ``on_up`` is called when the ports can be used.
        """
        self._start_relay()
        previous = signal.signal(signal.SIGTERM, _interrupt)
        # The path of a unix socket can only have about 100 characters.
        base = "/tmp" if len(os.fsencode(tempfile.gettempdir())) > 60 else None  # nosec
        directory = tempfile.mkdtemp(prefix="openconnect-saml-", dir=base)
        proc = None
        try:
            path = os.path.join(directory, "helper")
            with socket.socket(socket.AF_UNIX) as server:
                server.bind(path)
                server.listen(1)
                proc = subprocess.Popen(  # nosec
                    [*command, "--script-tun", "--script", script_line(path)],
                    stdin=subprocess.PIPE,
                )
                with contextlib.suppress(BrokenPipeError):
                    proc.stdin.write(token)
                    proc.stdin.close()
                while not select.select([server], [], [], 0.2)[0]:
                    if proc.poll() is not None:
                        return proc.returncode
                channel, _ = server.accept()
            shutil.rmtree(directory, ignore_errors=True)
            with channel:
                return self._watch(proc, channel, on_up)
        finally:
            self._vpn_down()
            if proc:
                _end(proc)
            shutil.rmtree(directory, ignore_errors=True)
            signal.signal(signal.SIGTERM, previous)

    def _watch(self, proc, channel, on_up):
        settings = {
            "ocproxy": self.ocproxy,
            "socks": bool(self.socks),
            "forwards": [(host, target) for _, host, target in self.targets],
        }
        lost = False
        with contextlib.suppress(OSError), channel.makefile("rb") as messages:
            channel.sendall(json.dumps(settings).encode() + b"\n")
            for line in messages:
                message = json.loads(line)
                if "error" in message:
                    logger.error(message["error"])
                    lost = True
                    continue
                socks = [message["socks"]] if self.socks else []
                self._vpn_up(([*socks, *message["forwards"]], message["pid"]))
                logger.info("VPN ready", **self.describe())
                on_up()
                self._report_up(os.getpid())
        # The helper is gone: usually because openconnect ended.
        self._vpn_down()
        with contextlib.suppress(OSError):
            channel.shutdown(socket.SHUT_RDWR)  # now it may end ocproxy
        try:
            code = proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            logger.error("The helper of openconnect ended unexpectedly.")
            lost = True
            _end(proc)
            code = proc.returncode
        return 1 if lost else code

    def run_detached(self, command, token, on_up, wait_seconds):
        """Like ``run`` in a process of its own. Returns when the VPN is up."""
        result, notify = os.pipe()
        pid = os.fork()
        if pid == 0:
            os.close(result)
            code = 1
            try:
                os.setsid()
                null = os.open(os.devnull, os.O_RDWR)
                for fd in (0, 1, 2):
                    os.dup2(null, fd)
                if self._stdout is not None:
                    os.close(self._stdout)  # its reader waits for the end
                self.as_json = False

                def ready():
                    on_up()
                    os.write(notify, b"1")

                code = self.run(command, token, ready)
            except KeyboardInterrupt:
                code = 0
            finally:
                os._exit(code & 0xFF)
        os.close(notify)
        self._close_ports()
        up = False
        try:
            if select.select([result], [], [], wait_seconds or START_TIMEOUT)[0]:
                up = os.read(result, 1) == b"1"
                if up:
                    self._report_up(pid)
                    self.as_json = False  # the VPN goes on without this process
                else:
                    logger.error("The VPN did not start. Try again without --detach.")
            else:
                logger.error("The VPN was not ready in time")
            return 0 if up else 1
        finally:
            os.close(result)
            if not up:
                with contextlib.suppress(ProcessLookupError):
                    os.kill(pid, signal.SIGTERM)
                os.waitpid(pid, 0)


async def _copy(reader, writer):
    while data := await reader.read(65536):
        writer.write(data)
        await writer.drain()
    if writer.can_write_eof():
        writer.write_eof()


def _interrupt(*_):
    raise KeyboardInterrupt


def _end(proc):
    """End openconnect. It says goodbye to the gateway on SIGTERM."""
    if proc.poll() is None:
        proc.terminate()
        deadline = time.monotonic() + 5
        while proc.poll() is None and time.monotonic() < deadline:
            time.sleep(0.05)
        if proc.poll() is None:
            proc.kill()
        proc.wait()
