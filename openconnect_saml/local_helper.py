"""Runs ocproxy for openconnect in local mode.

openconnect starts this file as its ``--script-tun`` program and hands over the
VPN traffic on the descriptor named in ``VPNFD``. The only argument is the path
of a unix socket, on which ``local_mode`` sends the settings as one JSON line.
The connection stays open: when one side ends, the other one notices.

The file runs on its own with ``python -I``, so it only uses the standard
library and nothing from this package.
"""

from __future__ import annotations

import contextlib
import ctypes
import ipaddress
import json
import os
import select
import signal
import socket
import subprocess  # nosec
import sys
import time

# Seconds between keepalive packets on idle connections inside the VPN. Firewalls
# and NAT commonly forget idle connections after 5 minutes or more.
KEEPALIVE = 60
START_TIMEOUT = 10


class HelperError(Exception):
    """Reported to local_mode as text."""


def _die_with_parent(sig):
    """Linux: let the kernel send ``sig`` to this process when its parent ends."""
    if sys.platform == "linux":
        ctypes.CDLL(None).prctl(1, sig)  # PR_SET_PDEATHSIG


def _openconnect_pid():
    """The process that created VPNFD, if it still is the parent, otherwise 0.

    When openconnect has ended already, the parent is another program, which must
    not get a signal.
    """
    parent = os.getppid()
    if sys.platform != "linux":
        return parent if parent != 1 else 0
    with socket.socket(fileno=os.dup(int(os.environ["VPNFD"]))) as vpn:
        creator = vpn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
    return parent if parent == int.from_bytes(creator[:4], sys.byteorder) else 0


def _ocproxy_env(needs_names):
    env = dict(os.environ)
    if not env.get("INTERNAL_IP4_ADDRESS"):
        raise HelperError("The gateway assigned no IPv4 address, which ocproxy needs.")
    servers = []
    for item in env.get("INTERNAL_IP4_DNS", "").split():
        with contextlib.suppress(ValueError):
            servers.append(str(ipaddress.IPv4Address(item)))
    if not servers and needs_names:
        raise HelperError(
            "The gateway names no IPv4 DNS server, so host names cannot be resolved inside "
            "the VPN. Use an IP address in --forward."
        )
    # Without a server ocproxy would ask a public one. Packets to this address end
    # at the gateway. (ocproxy ignores 0.0.0.0.)
    env["INTERNAL_IP4_DNS"] = servers[0] if servers else "127.0.0.1"
    return env


def _is_ipv4(host):
    try:
        ipaddress.IPv4Address(host)
    except ValueError:
        return False
    return True


def _free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _listening_ports(pid):
    """Linux: the TCP ports on which the process ``pid`` itself listens."""
    inodes = set()
    for fd in os.listdir(f"/proc/{pid}/fd"):
        with contextlib.suppress(OSError):
            inodes.add(os.readlink(f"/proc/{pid}/fd/{fd}"))
    ports = set()
    with open("/proc/net/tcp") as table:
        next(table)
        for line in table:
            fields = line.split()
            if fields[3] == "0A" and f"socket:[{fields[9]}]" in inodes:
                ports.add(int(fields[1].split(":")[1], 16))
    return ports


def _answers(port):
    try:
        socket.create_connection(("127.0.0.1", port), timeout=1).close()
    except OSError:
        return False
    return True


def _wait_until_listening(proc, ports):
    """True if ocproxy listens on all ports, False if it ended (port taken)."""
    deadline = time.monotonic() + START_TIMEOUT
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            return False
        if sys.platform == "linux":
            # Not just "something answers": that could be another program.
            with contextlib.suppress(OSError):
                if ports <= _listening_ports(proc.pid):
                    return True
        elif all(_answers(port) for port in ports):
            time.sleep(0.3)
            return proc.poll() is None
        time.sleep(0.05)
    raise HelperError("ocproxy did not open its ports.")


def _start_ocproxy(settings):
    forwards = settings["forwards"]
    env = _ocproxy_env(any(not _is_ipv4(host) for host, _ in forwards))
    for _ in range(5):
        ports = []
        while len(ports) < len(forwards) + 1:
            port = _free_port()
            if port not in ports:
                ports.append(port)
        socks = ports.pop() if settings["socks"] else None
        ports = ports[: len(forwards)]
        command = [settings["ocproxy"], "-k", str(KEEPALIVE)]
        if socks:
            command += ["-D", str(socks)]
        for port, (host, target) in zip(ports, forwards, strict=True):
            command += ["-L", f"{port}:{host}:{target}"]
        proc = subprocess.Popen(  # nosec
            command,
            stdin=subprocess.DEVNULL,
            env=env,
            pass_fds=[int(env["VPNFD"])],
            preexec_fn=lambda: _die_with_parent(signal.SIGKILL),
        )
        try:
            if _wait_until_listening(proc, {*ports, *([socks] if socks else [])}):
                return proc, {"ready": True, "pid": proc.pid, "socks": socks, "forwards": ports}
        except BaseException:
            proc.kill()
            raise
    raise HelperError("ocproxy could not be started, see its message above.")


def _send(channel, message):
    channel.sendall(json.dumps(message).encode() + b"\n")


def _serve(channel, parent, wakeup):
    settings = json.loads(channel.makefile("rb").readline())
    try:
        proc, message = _start_ocproxy(settings)
    except (HelperError, OSError) as exc:
        _send(channel, {"error": str(exc)})
        return
    try:
        _send(channel, message)
        while True:
            # Wakes up when local_mode ends, or on a signal such as SIGCHLD.
            readable, _, _ = select.select([channel, wakeup], [], [], 1)
            if wakeup in readable:
                wakeup.recv(64)
            if proc.poll() is not None:
                _send(channel, {"error": "ocproxy ended unexpectedly."})
                return
            if channel in readable or os.getppid() != parent:
                return
    finally:
        for sig in (signal.SIGTERM, signal.SIGHUP):
            signal.signal(sig, signal.SIG_IGN)
        # local_mode must stop using the ports before they are free for others.
        with contextlib.suppress(OSError):
            channel.shutdown(socket.SHUT_WR)
            channel.settimeout(1)
            channel.recv(1)
        proc.kill()
        proc.wait()


def _stop(*_):
    raise SystemExit(0)


def main(path):
    parent = _openconnect_pid()
    wakeup, notify = socket.socketpair()
    notify.setblocking(False)
    signal.set_wakeup_fd(notify.fileno(), warn_on_full_buffer=False)
    signal.signal(signal.SIGCHLD, lambda *_: None)
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    for sig in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, _stop)
    _die_with_parent(signal.SIGTERM)
    try:
        with socket.socket(socket.AF_UNIX) as channel:
            try:
                channel.connect(path)
            except OSError:
                # local_mode was killed and could not remove it.
                with contextlib.suppress(OSError):
                    os.unlink(path)
                    os.rmdir(os.path.dirname(path))
                return
            with contextlib.suppress(OSError, ValueError):
                _serve(channel, parent, wakeup)
    finally:
        # openconnect does not notice by itself that its program is gone.
        if parent and os.getppid() == parent:
            os.kill(parent, signal.SIGTERM)


if __name__ == "__main__":
    if "VPNFD" not in os.environ or len(sys.argv) != 2:
        sys.exit("This program is started by openconnect.")
    main(sys.argv[1])
