"""Local mode against a real ocserv, openconnect and ocproxy.

Everything runs in one container, see the Dockerfile. The services "inside the
VPN" listen on the gateway's tunnel address, which only exists behind the tunnel.
"""

import base64
import contextlib
import hashlib
import json
import os
import pwd
import signal
import socket
import ssl
import struct
import subprocess
import threading
import time
from pathlib import Path

import pytest

INSIDE = "10.77.0.1"
GATEWAY = "127.0.0.1:4443"
PROGRAMS = ("openconnect", "ocproxy", "local_helper.py", "client.py")
USER = pwd.getpwnam("vpn")


def wait_for(check, seconds=15):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if result := check():
            return result
        time.sleep(0.1)
    return check()


def pids(program):
    found = []
    for entry in Path("/proc").iterdir():
        with contextlib.suppress(OSError):
            if entry.name.isdigit():
                argv = (entry / "cmdline").read_bytes().split(b"\0")
                names = {os.path.basename(arg.decode(errors="replace")) for arg in argv[:4]}
                if program in names and (entry / "stat").read_text().split(") ")[1][0] != "Z":
                    found.append(int(entry.name))
    return found


def leftovers():
    return {name: found for name in PROGRAMS if (found := pids(name))}


def is_open(port, host="127.0.0.1"):
    try:
        socket.create_connection((host, port), timeout=2).close()
    except OSError:
        return False
    return True


def is_closed(port):
    """True if the port closes within half a second.

    An exiting process has no command line any more, so pids() misses it, but it can
    still hold its port. Measured with local_helper.py killed: open in 5 of 25 runs,
    at most 3.6 ms, always held by the exiting client.
    """
    return wait_for(lambda: not is_open(port), 0.5)


def pin():
    pem = Path("/cert.pem").read_text()
    key = subprocess.run(
        "openssl x509 -pubkey -noout | openssl pkey -pubin -outform der",
        shell=True,
        input=pem.encode(),
        capture_output=True,
    ).stdout
    assert ssl.PEM_cert_to_DER_cert(pem) and key
    return "pin-sha256:" + base64.b64encode(hashlib.sha256(key).digest()).decode()


class Echo:
    """Answers every line, prefixed with "inside:"."""

    def __init__(self, port):
        self.server = socket.create_server((INSIDE, port))
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        while True:
            conn, _ = self.server.accept()
            threading.Thread(target=self._answer, args=(conn,), daemon=True).start()

    @staticmethod
    def _answer(conn):
        with conn, conn.makefile("rwb") as stream, contextlib.suppress(OSError):
            for line in stream:
                stream.write(b"inside:" + line)
                stream.flush()


class Dns:
    """A name server that keeps the questions. Knows web (A) and six (AAAA)."""

    def __init__(self, address, knows=True):
        self.questions = []
        self.knows = knows
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((address, 53))
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        while True:
            query, client = self.sock.recvfrom(512)
            labels, at = [], 12
            while query[at]:
                labels.append(query[at + 1 : at + 1 + query[at]].decode())
                at += query[at] + 1
            kind = struct.unpack(">H", query[at + 1 : at + 3])[0]
            name = ".".join(labels)
            self.questions.append(name)
            data = b""
            if self.knows and (name, kind) == ("web.corp.test", 1):
                data = socket.inet_aton(INSIDE)
            elif self.knows and (name, kind) == ("six.corp.test", 28):
                data = socket.inet_pton(socket.AF_INET6, "fd00::1")
            known = self.knows and name in ("web.corp.test", "six.corp.test")
            flags = 0x8180 if known else 0x8183
            reply = query[:2] + struct.pack(">HHHHH", flags, 1, bool(data), 0, 0)
            reply += query[12 : at + 5]
            if data:
                reply += b"\xc0\x0c" + struct.pack(">HHIH", kind, 1, 1, len(data)) + data
            self.sock.sendto(reply, client)


def ask(sock, text=b"hello\n"):
    sock.sendall(text)
    return sock.makefile("rb").readline()


def through(port, host="127.0.0.1"):
    """One request over a forwarded port, or None if the connection fails."""
    try:
        with socket.create_connection((host, port), timeout=20) as sock:
            return ask(sock) or None
    except OSError:
        return None


def socks(port, host, target, kind=3):
    """Returns the SOCKS reply code and the connected socket."""
    sock = socket.create_connection(("127.0.0.1", port), timeout=20)
    sock.sendall(b"\x05\x01\x00")
    assert sock.recv(2) == b"\x05\x00"
    address = bytes([len(host)]) + host.encode() if kind == 3 else socket.inet_pton(10, host)
    sock.sendall(bytes([5, 1, 0, kind]) + address + struct.pack(">H", target))
    reply = sock.recv(10)
    return (reply[1] if reply else None), sock


@pytest.fixture(scope="session")
def gateway(tmp_path_factory):
    folder = tmp_path_factory.mktemp("gateway")
    base = Path(__file__).with_name("ocserv.conf").read_text()
    # A second gateway tells its clients no DNS server.
    other = base.replace("4443", "4444").replace("10.77.", "10.78.").replace("vpns", "vpnt")
    other = other.replace("ocserv.sock", "ocserv2.sock").replace("ocserv.pid", "ocserv2.pid")
    (folder / "a.conf").write_text(base + f"dns = {INSIDE}\n")
    (folder / "b.conf").write_text(other)
    # The address inside the VPN has to exist before a client connects.
    subprocess.run(f"ip link add inside type dummy; ip addr add {INSIDE}/32 dev inside;"
                   "ip link set inside up", shell=True, check=True)  # fmt: skip
    servers = [
        subprocess.Popen(["ocserv", "-f", "-c", folder / name], stderr=subprocess.DEVNULL)
        for name in ("a.conf", "b.conf")
    ]
    assert wait_for(lambda: is_open(4443) and is_open(4444))
    Echo(8000)
    yield
    for server in servers:
        server.terminate()


@pytest.fixture(scope="session")
def dns(gateway):
    Path("/etc/resolv.conf").write_text("nameserver 127.0.0.1\noptions timeout:1 attempts:1\n")
    return {"vpn": Dns(INSIDE), "computer": Dns("127.0.0.1", knows=False)}


class Client:
    def __init__(self, home):
        self.home = home
        self.env = {
            "HOME": str(home), "PATH": os.environ["PATH"], "PIN": pin(), "XDG_RUNTIME_DIR": str(home),
            "XDG_CONFIG_HOME": f"{home}/config", "XDG_STATE_HOME": f"{home}/state",
            "PYTHON_KEYRING_BACKEND": "keyring.backends.null.Keyring", "TMPDIR": str(home / "tmp $x"),
            "PYTHONDONTWRITEBYTECODE": "1",
        }  # fmt: skip
        self.started = []

    def command(self, *args):
        return ["python3", "-I", "/src/tests/local_gateway/client.py", *args]

    def start(self, *args, server=GATEWAY, **env):
        with open(self.home / "log", "ab") as log:
            proc = subprocess.Popen(
                self.command("--server", server, "--user", "test", "--json", *args),
                stdout=subprocess.PIPE, stderr=log, stdin=subprocess.DEVNULL,
                env=self.env | env, user=USER.pw_uid, group=USER.pw_gid, cwd=self.home,
            )  # fmt: skip
        self.started.append(proc)
        return proc

    def up(self, *args, **kwargs):
        proc = self.start(*args, **kwargs)
        line = proc.stdout.readline()
        assert line, self.log()
        state = json.loads(line)
        assert state["state"] == "connected", self.log()
        return proc, state

    def call(self, *args):
        return subprocess.run(
            self.command(*args), capture_output=True, text=True, env=self.env,
            user=USER.pw_uid, group=USER.pw_gid, cwd=self.home,
        )  # fmt: skip

    def log(self):
        return (self.home / "log").read_text()


@pytest.fixture
def client(dns, tmp_path):
    os.chmod(tmp_path.parent.parent, 0o755)
    os.chmod(tmp_path.parent, 0o755)
    (tmp_path / "tmp $x").mkdir()
    for path in (tmp_path, tmp_path / "tmp $x"):
        os.chown(path, USER.pw_uid, USER.pw_gid)
    result = Client(tmp_path)
    yield result
    for program in ("client.py", "openconnect", "local_helper.py", "ocproxy"):
        for pid in pids(program):
            with contextlib.suppress(ProcessLookupError):
                os.kill(pid, signal.SIGKILL)
    wait_for(lambda: not leftovers())


def test_ports_and_state(client):
    proc, state = client.up("--socks", "1080", "--forward", "auto:web.corp.test:8000")
    assert state["mode"] == "local" and state["socks"] == 1080 and state["pid"] == proc.pid
    port = state["forwards"][0]["port"]
    assert state["forwards"] == [{"port": port, "target": "web.corp.test:8000"}]
    for host in ("127.0.0.1", "::1"):
        assert through(port, host) == b"inside:hello\n"
    code, sock = socks(1080, "web.corp.test", 8000)
    assert code == 0 and ask(sock) == b"inside:hello\n"
    # An IPv6 address inside the VPN: "address type not supported".
    assert socks(1080, "fd00::1", 8000, kind=4)[0] == 8

    status = json.loads(client.call("status", "--json").stdout)
    assert {key: status[key] for key in ("mode", "socks", "forwards", "pid")} == {
        key: state[key] for key in ("mode", "socks", "forwards", "pid")
    }
    # No interface, no listener outside of this computer.
    assert "tun" not in subprocess.run(["ip", "link"], capture_output=True, text=True).stdout
    listeners = subprocess.run(["ss", "-Hltn"], capture_output=True, text=True).stdout
    for line in listeners.splitlines():
        if line.split()[3].endswith((":1080", f":{port}")):
            assert line.split()[3].startswith(("127.0.0.1:", "[::1]:"))

    proc.send_signal(signal.SIGTERM)
    assert json.loads(proc.stdout.readline())["state"] == "disconnected"
    assert proc.wait(15) == 0
    assert wait_for(lambda: not leftovers()), leftovers()
    assert not is_open(port)
    assert list((client.home / "tmp $x").iterdir()) == []
    assert json.loads(client.call("status", "--json").stdout) == {"connected": False}


def test_forward_alone_opens_no_proxy(client):
    _, state = client.up("--forward", f"auto:{INSIDE}:8000")
    assert state["socks"] is None
    assert through(state["forwards"][0]["port"]) == b"inside:hello\n"
    command = Path(f"/proc/{pids('ocproxy')[0]}/cmdline").read_bytes().split(b"\0")
    assert b"-D" not in command


def test_detach_and_disconnect(client):
    proc = client.start("--socks", "auto", "--detach")
    state = json.loads(proc.stdout.read())  # exactly one line
    assert proc.wait(20) == 0
    assert socks(state["socks"], "web.corp.test", 8000)[0] == 0
    assert json.loads(client.call("status", "--json").stdout)["pid"] == state["pid"]
    assert client.call("disconnect").returncode == 0
    assert wait_for(lambda: not leftovers()), leftovers()
    assert is_closed(state["socks"])


@pytest.mark.parametrize("detach", [False, True], ids=["foreground", "detached"])
@pytest.mark.parametrize("victim", ["openconnect", "ocproxy", "local_helper.py", "client.py"])
def test_nothing_is_left_when_one_process_is_killed(client, victim, detach):
    proc, state = client.up("--socks", "auto", *(["--detach"] if detach else []))
    if detach:
        assert proc.wait(20) == 0
    found = pids(victim)
    assert len(found) == 1
    os.kill(found[0], signal.SIGKILL)
    if not detach:
        assert proc.wait(20) != 0
        if victim != "client.py":
            last = json.loads(proc.stdout.readlines()[-1])
            assert last["state"] == "disconnected" and last["exit_code"] != 0
    assert wait_for(lambda: not leftovers()), leftovers()
    assert is_closed(state["socks"])
    assert list((client.home / "tmp $x").iterdir()) == []


def grab(port):
    """Try to take the port the way a hostile local program would."""
    for family, host in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
        with socket.socket(family) as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                sock.bind((host, port))
                sock.listen()
            except OSError:
                continue
            return True
    return False


def test_port_cannot_be_taken_during_login_and_reconnect(client):
    proc = client.start("--forward", f"2500:{INSIDE}:8000", "--reconnect", LOGIN_SECONDS="2")
    assert wait_for(lambda: is_open(2500))
    taken = []
    stop = threading.Event()

    def squat():
        while not stop.is_set():
            taken.append(grab(2500))
            time.sleep(0.002)

    thread = threading.Thread(target=squat)
    thread.start()
    try:
        assert json.loads(proc.stdout.readline())["state"] == "connected"
        assert through(2500) == b"inside:hello\n"
        for victim in ("openconnect", "ocproxy"):
            os.kill(pids(victim)[0], signal.SIGKILL)
            assert json.loads(proc.stdout.readline())["state"] == "reconnecting"
            assert json.loads(proc.stdout.readline())["state"] == "connected"
            assert through(2500) == b"inside:hello\n"
    finally:
        stop.set()
        thread.join()
    assert len(taken) > 1000 and not any(taken)


def test_port_in_use(client):
    with socket.create_server(("::1", 2501), family=socket.AF_INET6):
        proc = client.start("--socks", "2501", LOGIN_SECONDS="30")
        assert proc.wait(10) == 26
    assert "Cannot open port 2501: is in use" in client.log()


def test_names_are_only_resolved_inside_the_vpn(client, dns):
    _, state = client.up("--socks", "auto", "--forward", "auto:six.corp.test:8000")
    for server in dns.values():
        server.questions.clear()
    assert socks(state["socks"], "web.corp.test", 8000)[0] == 0
    # Only an IPv6 address, and no address at all.
    assert socks(state["socks"], "six.corp.test", 8000)[0] == 4
    assert socks(state["socks"], "missing.corp.test", 8000)[0] == 4
    assert through(state["forwards"][0]["port"]) is None
    assert {"web.corp.test", "six.corp.test", "missing.corp.test"} <= set(dns["vpn"].questions)
    assert dns["computer"].questions == []


def test_gateway_without_dns_server(client, dns):
    proc = client.start("--forward", "auto:web.corp.test:8000", server="127.0.0.1:4444")
    assert proc.wait(20) == 1
    assert "names no IPv4 DNS server" in client.log()

    subprocess.run(["iptables", "-I", "FORWARD", "-p", "udp", "--dport", "53"], check=True)
    _, state = client.up("--socks", "auto", server="127.0.0.1:4444")
    for server in dns.values():
        server.questions.clear()
    assert socks(state["socks"], "web.corp.test", 8000)[0] == 4
    assert dns["vpn"].questions == dns["computer"].questions == []
    # Nothing was sent to the public server built into ocproxy either.
    rules = subprocess.run(["iptables", "-nvxL", "FORWARD"], capture_output=True, text=True).stdout
    assert rules.splitlines()[2].split()[0] == "0"


@pytest.mark.parametrize("keepalive", [True, False])
def test_idle_connection_survives_a_firewall(client, keepalive, tmp_path):
    """The firewall forgets idle connections and then drops their packets."""
    timeout = int(os.environ.get("FIREWALL_TIMEOUT", "75"))
    Path("/proc/sys/net/netfilter/nf_conntrack_tcp_timeout_established").write_text(str(timeout))
    Path("/proc/sys/net/netfilter/nf_conntrack_tcp_loose").write_text("0")
    rule = ["INPUT", "-i", "vpns+", "-p", "tcp", "!", "--syn", "-m", "conntrack",
            "--ctstate", "NEW,INVALID", "-j", "DROP"]  # fmt: skip
    subprocess.run(["iptables", "-I", *rule], check=True)
    wrapper = tmp_path / "ocproxy"
    if not keepalive:
        wrapper.write_text('#!/bin/sh\n[ "$1" = -k ] && shift 2\nexec /usr/bin/ocproxy "$@"\n')
        wrapper.chmod(0o755)
        client.env["PATH"] = f"{tmp_path}:{client.env['PATH']}"
    try:
        _, state = client.up("--forward", f"auto:{INSIDE}:8000")
        with socket.create_connection(("127.0.0.1", state["forwards"][0]["port"])) as sock:
            assert ask(sock) == b"inside:hello\n"
            time.sleep(timeout + 20)
            sock.settimeout(10)
            if keepalive:
                assert ask(sock) == b"inside:hello\n"
            else:
                with pytest.raises(TimeoutError):
                    ask(sock)
    finally:
        subprocess.run(["iptables", "-D", *rule], check=True)


def test_own_script_still_works(client):
    """The way to use ocproxy before --socks existed (#41)."""
    proc = subprocess.Popen(
        client.command("--server", GATEWAY, "--user", "test", "--no-sudo", "--",
                       "--script-tun", "--script", f"ocproxy -L 2600:{INSIDE}:8000"),
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        env=client.env, user=USER.pw_uid, group=USER.pw_gid, cwd=client.home,
    )  # fmt: skip
    assert wait_for(lambda: is_open(2600))
    assert through(2600) == b"inside:hello\n"
    proc.send_signal(signal.SIGINT)
    # A tunnel stopped as with Ctrl-C ends with 0 (docs/diagnostics.md).
    assert proc.wait(30) == 0


def test_connection_during_the_login_waits_for_the_vpn(client):
    proc = client.start("--forward", f"2600:{INSIDE}:8000", LOGIN_SECONDS="3")
    assert wait_for(lambda: is_open(2600))
    with socket.create_connection(("127.0.0.1", 2600), timeout=30) as sock:
        assert ask(sock) == b"inside:hello\n"
    assert json.loads(proc.stdout.readline())["state"] == "connected"


def test_output_of_hooks_is_not_mixed_with_the_states(client):
    folder = client.home / "config" / "openconnect-saml"
    folder.mkdir(parents=True)
    (folder / "config.toml").write_text('on_connect = "echo from the hook"\n')
    subprocess.run(["chown", "-R", USER.pw_name, client.home / "config"], check=True)
    proc, _ = client.up("--socks", "auto")
    assert wait_for(lambda: "from the hook" in client.log())
    proc.send_signal(signal.SIGTERM)
    rest = proc.stdout.read().splitlines()
    assert [json.loads(line)["state"] for line in rest] == ["disconnected"]


def test_vpn_survives_the_end_of_the_reader(client):
    proc, state = client.up("--socks", "auto", "--reconnect")
    proc.stdout.close()
    os.kill(pids("openconnect")[0], signal.SIGKILL)
    assert wait_for(lambda: not pids("openconnect"))
    assert wait_for(lambda: pids("ocproxy"), 30)

    def works():
        with contextlib.suppress(OSError, AssertionError):
            return socks(state["socks"], "web.corp.test", 8000)[0] == 0

    assert wait_for(works, 20)


def test_long_tmpdir(client):
    folder = client.home / ("long" * 30)
    folder.mkdir()
    os.chown(folder, USER.pw_uid, USER.pw_gid)
    client.up("--socks", "auto", TMPDIR=str(folder))


THIEF = """
import socket, sys, time
port, end, got = int(sys.argv[1]), time.monotonic() + 2.5, 0
while time.monotonic() < end:
    with socket.socket() as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind(("127.0.0.1", port))
        except OSError:
            continue
        sock.listen()
        sock.settimeout(0.2)
        while time.monotonic() < end:
            try:
                conn, _ = sock.accept()
                conn.settimeout(0.2)
                got += len(conn.recv(100))
                conn.close()
            except OSError:
                pass
print(got)
"""


@pytest.mark.parametrize("victim", ["openconnect", "ocproxy"])
def test_other_user_receives_nothing_when_the_vpn_drops(client, victim):
    """The thief waits for the internal port between this program and ocproxy."""
    proc, _ = client.up("--forward", f"2800:{INSIDE}:8000", "--reconnect")
    stop = threading.Event()

    def connect():
        while not stop.is_set():
            with (
                contextlib.suppress(OSError),
                socket.create_connection(("127.0.0.1", 2800), timeout=1) as sock,
            ):
                sock.sendall(b"secret\n")

    threads = [threading.Thread(target=connect) for _ in range(4)]
    for thread in threads:
        thread.start()
    received = []
    try:
        for _ in range(int(os.environ.get("ROUNDS", "8"))):
            command = Path(f"/proc/{pids('ocproxy')[0]}/cmdline").read_bytes().split(b"\0")
            internal = command[command.index(b"-L") + 1].split(b":")[0].decode()
            thief = subprocess.Popen(
                ["python3", "-I", "-c", THIEF, internal], user=65534, group=65534,
                stdout=subprocess.PIPE, text=True,
            )  # fmt: skip
            time.sleep(0.3)
            os.kill(pids(victim)[0], signal.SIGKILL)
            received.append(int(thief.communicate()[0]))
            assert json.loads(proc.stdout.readline())["state"] == "reconnecting"
            assert json.loads(proc.stdout.readline())["state"] == "connected"
    finally:
        stop.set()
        for thread in threads:
            thread.join()
    assert received == [0] * len(received)
