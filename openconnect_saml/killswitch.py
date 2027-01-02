"""Kill-switch - blocks all non-VPN traffic.

Two platform-specific backends share a common ``KillSwitch`` API:

- **Linux (iptables)** - production-quality. Creates a dedicated
  ``OPENCONNECT_SAML_KILLSWITCH`` chain jumped to from ``OUTPUT``,
  with optional ip6tables mirror.
- **macOS (pf)** - *experimental*. Loads its rules into a pf anchor
  (``openconnect-saml-killswitch``) and puts a reference to it into the
  main rule set that is loaded: without one, pf does not use an anchor.
  Doesn't touch ``/etc/pf.conf``; disable takes both out again.

Other platforms still raise ``KillSwitchNotSupported``.

Design goals:

- **Idempotent**: enable() twice is safe; disable() when nothing is
  installed is a no-op.
- **Explicit**: nothing happens unless the user asks.
- **Recoverable**: ``openconnect-saml killswitch disable`` always
  works, even if the VPN process crashed.
- **Least privilege**: uses ``sudo``/``doas`` only when needed.
"""

from __future__ import annotations

import ipaddress
import os
import platform
import re
import shlex
import shutil
import socket
import subprocess  # nosec
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse

import structlog

logger = structlog.get_logger()

CHAIN_NAME = "OPENCONNECT_SAML_KILLSWITCH"
# What iptables says when the chain, or the whole table, is not there.
_NO_CHAIN = ("No chain", "Table does not exist", "Address family not supported")
# Where iptables and ip6tables are. A normal user's PATH may not have these.
_SBIN = "/usr/local/sbin:/usr/sbin:/sbin"
PF_ANCHOR_NAME = "openconnect-saml-killswitch"
# What pfctl says when the anchor is not there.
_NO_ANCHOR = ("does not exist", "DIOCGETRULES: Invalid argument")
# What pfctl says on macOS with every call, and with every load.
_PF_NOISE = (
    "No ALTQ support in kernel",
    "ALTQ related functions disabled",
    "pfctl: Use of -f option, could result in flushing of rules",
    "present in the main ruleset added by the system at startup.",
    "See /etc/pf.conf for further details.",
)
# How the main rule set refers to our anchor, as ``pfctl -sr`` shows it.
PF_REFERENCE = f'anchor "{PF_ANCHOR_NAME}" all'
# The exit code of ``killswitch status`` when it could not find out.
EXIT_UNKNOWN = 28
# The exit code of a connection that was asked for with a kill switch, when
# that one could not be set up.
EXIT_NO_KILL_SWITCH = 29
# ``killswitch status`` when rules are there, but not all of the traffic is blocked.
EXIT_NOT_BLOCKING = 30
DEFAULT_VPN_PORT = 443
DEFAULT_VPN_INTERFACES = ("tun+", "utun+", "ppp+")
# pf interface globs - pf doesn't allow the iptables-style ``+`` wildcard,
# so we enumerate plausible tunnel device names explicitly.
# macOS has some utun devices of its own, and the VPN gets the next number.
DEFAULT_PF_TUNNEL_INTERFACES = tuple(f"utun{number}" for number in range(16))
# What to do when the kill switch cannot be removed. Uses none of its steps.
_PF_WAY_OUT = (
    "To open the network at once: sudo pfctl -d, then sudo pfctl -f /etc/pf.conf. "
    "A restart of the Mac does it as well."
)
# The same when only the reference is left. pf can stay on for others then.
_PF_REFERENCE_LEFT = (
    "Traffic is not blocked any more, but the line that refers to the rules is still in pf's "
    "main rule set. To remove it as well: sudo pfctl -f /etc/pf.conf, then openconnect-saml "
    "killswitch disable again"
)


class KillSwitchError(Exception):
    """Raised when a kill-switch operation fails."""


class KillSwitchNotSupported(KillSwitchError):
    """Raised when the kill-switch feature is unavailable on this platform."""


@dataclass
class KillSwitchConfig:
    """Configuration for the kill-switch.

    Attributes
    ----------
    server_host : str or None
        The VPN server host or URL. Resolved to an IP and allowlisted.
    server_port : int
        The VPN server port (default 443).
    dns_servers : list[str]
        Resolver IPs allowlisted so name resolution keeps working before
        the VPN is up. If empty, assumes the VPN provides DNS.
    allow_lan : bool
        Allow RFC1918 LAN traffic on non-tun interfaces.
    ipv6 : bool
        Whether to also manage ip6tables rules. Default True.
    sudo : str or None
        Privilege escalation binary to prefix commands with. If ``None``,
        autodetects doas/sudo. Set to empty string to run without sudo.
    prompt : bool
        Whether sudo or doas may ask for a password. Not for a question that
        is asked in the background.
    """

    server_host: str | None = None
    server_port: int = DEFAULT_VPN_PORT
    dns_servers: list[str] | None = None
    allow_lan: bool = False
    ipv6: bool = True
    sudo: str | None = None
    prompt: bool = True

    def __post_init__(self):
        if self.dns_servers is None:
            self.dns_servers = []


def _platform_check() -> None:
    if platform.system() not in ("Linux", "Darwin"):
        raise KillSwitchNotSupported(
            f"Kill-switch is only supported on Linux (iptables) and macOS (pf); "
            f"detected: {platform.system()}"
        )


def _backend_name() -> str:
    """Return the kill-switch backend identifier for the current platform."""
    return "pf" if platform.system() == "Darwin" else "iptables"


def _find_privilege_tool(explicit: str | None) -> str | None:
    """Resolve the sudo/doas binary to use (or empty → no escalation)."""
    if explicit == "":
        return None
    if explicit:
        path = shutil.which(explicit)
        if not path:
            raise KillSwitchError(f"Requested privilege tool '{explicit}' not found in PATH")
        return path
    # Autodetect: prefer doas (lighter), then sudo
    for candidate in ("doas", "sudo"):
        path = shutil.which(candidate)
        if path:
            return path
    return None


def _tool_path() -> str:
    """The PATH to look for iptables and ip6tables in, and to run them with."""
    return f"{os.environ.get('PATH') or os.defpath}:{_SBIN}"


def _find_tool(tool: str) -> str | None:
    return shutil.which(tool, path=_tool_path())


def _pf_token_file() -> Path:
    """Where the token is kept that gives back what ``pfctl -E`` switched on."""
    base = os.environ.get("XDG_STATE_HOME") or str(Path.home() / ".local" / "state")
    return Path(base) / "openconnect-saml" / "pf-token"


def _read_pf_token() -> str | None:
    try:
        token = _pf_token_file().read_text().strip()
    except (OSError, ValueError):
        return None
    return token if re.fullmatch(r"[0-9]+", token) else None


def _write_pf_token(token: str | None) -> None:
    file = _pf_token_file()
    try:
        _replace_pf_token(file, token)
    except OSError as exc:
        raise KillSwitchError(f"The file {file} could not be changed: {exc}") from exc


def _replace_pf_token(file: Path, token: str | None) -> None:
    if token is None:
        file.unlink(missing_ok=True)
        return
    new = [path for path in (file, *file.parents) if not path.exists()]
    file.parent.mkdir(parents=True, exist_ok=True)
    with open(os.open(file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as out:
        out.write(f"{token}\n")
    if new and os.name == "posix" and os.geteuid() == 0:
        # sudo can keep the home of the user, who must still be able to write there.
        owner = new[-1].parent.stat()
        for path in new:
            os.chown(path, owner.st_uid, owner.st_gid)


def _said(stderr: str) -> str:
    """The error text of a command, without what pfctl says every time."""
    lines = [line for line in stderr.splitlines() if line.strip() not in _PF_NOISE]
    return "\n".join(lines).strip()


def _without_options(rules: str) -> str:
    """The rules for pf without the lines for an option. An option may count
    for all of pf, and ``disable`` would not take it back."""
    return "\n".join(line for line in rules.splitlines() if not line.startswith("set "))


def _pf_says_error(stderr: str) -> bool:
    """pfctl also ends with 0 after an error."""
    return any(line.startswith("pfctl:") for line in _said(stderr).splitlines())


def _resolve_server_ips(host: str) -> list[str]:
    """Resolve a server address (URL or bare host) to one or more IPs.

    Returns a list of unique IP strings (both v4 and v6 when available).
    """
    hostname = host
    try:
        hostname = urlparse(host if "://" in host else f"https://{host}").hostname or host
        infos = socket.getaddrinfo(hostname, None)
    except (OSError, ValueError) as exc:  # ValueError: a malformed name
        raise KillSwitchError(
            f"Cannot resolve VPN server '{hostname}': {exc}. "
            "Configure --ks-allow-dns to permit DNS before enabling."
        ) from exc
    ips = sorted({str(info[4][0]) for info in infos})
    return ips


def _is_ipv6(ip: str) -> bool:
    try:
        return isinstance(ipaddress.ip_address(ip), ipaddress.IPv6Address)
    except ValueError:
        return False


class KillSwitch:
    """iptables-based kill-switch controller."""

    def __init__(self, config: KillSwitchConfig):
        self.config = config
        self._sudo = _find_privilege_tool(config.sudo)

    # Public API

    def enable(self) -> None:
        """Install kill-switch rules. Idempotent."""
        _platform_check()
        if _backend_name() == "pf":
            return self._pf_enable()
        return self._iptables_enable()

    def disable(self, silent: bool = False) -> None:
        """Remove kill-switch rules. Idempotent."""
        _platform_check()
        if _backend_name() == "pf":
            return self._pf_disable(silent=silent)
        return self._iptables_disable(silent=silent)

    def is_active(self) -> bool:
        """Check whether the kill-switch is currently installed. Raises
        ``KillSwitchError`` when that could not be found out. Whether the
        rules are also in use is in ``status``."""
        _platform_check()
        if _backend_name() == "pf":
            return self._pf_is_active()
        return self._chain_exists("iptables", strict=True)

    def status(self) -> dict:
        """Return a dict describing the current kill-switch state. Raises
        ``KillSwitchError`` when that could not be found out.

        ``state`` is ``on``, ``ipv4`` (on, without rules for IPv6, as with
        ``--ks-no-ipv6``), ``off``, ``unused`` (rules are there, but block
        nothing) or ``partly`` (only one of IPv4 and IPv6 is blocked in any
        other way)."""
        _platform_check()
        if _backend_name() == "pf":
            return self._pf_status()
        ipv4, rules = self._chain_state("iptables")
        ipv6 = "off"
        if self.config.ipv6:
            try:
                ipv6, _ = self._chain_state("ip6tables")
            except KillSwitchError as exc:
                if ipv4 == "off":
                    raise
                if ipv4 == "on":
                    raise KillSwitchError(f"IPv4 traffic is blocked. For IPv6: {exc}") from exc
                ipv6 = "unknown"
        if (ipv4, ipv6) == ("on", "off"):
            state = "ipv4"
        elif "on" in (ipv4, ipv6):
            state = "on" if ipv4 == ipv6 else "partly"
        else:
            state = "unused" if "unused" in (ipv4, ipv6) else "off"
        status = {
            "backend": "iptables",
            "state": state,
            "active": state in ("on", "ipv4"),
            "ipv4_chain": ipv4,
            "ipv6_chain": ipv6,
        }
        if ipv4 != "off":
            status["rules"] = rules
        return status

    # iptables backend (Linux)

    def _iptables_enable(self) -> None:
        self._ensure_iptables_available()
        if self.config.ipv6 and not _find_tool("ip6tables"):
            raise KillSwitchError(
                "ip6tables command not found, no rules were changed. Install it "
                "(mostly in the package 'iptables'), or use --ks-no-ipv6: IPv6 "
                "traffic is then not blocked."
            )

        # The rules that are there, to put them back if a step fails.
        tools = ["iptables", "ip6tables"] if self.config.ipv6 else ["iptables"]
        before = {}
        for tool in tools:
            rules = self._chain_rules(tool, strict=True)
            if rules is not None:
                before[tool] = rules

        # Before the first change: a refresh leaves the rules in place while
        # the name is looked up, and if that fails.
        try:
            server_ips = self._server_ips()
        except KillSwitchError as exc:
            state = self._undo_enable(tools, before, changed=False)
            raise KillSwitchError(f"{str(exc).rstrip('.')}. {state}") from exc

        try:
            if before:
                logger.info("Kill-switch already active - refreshing rules")
                self._iptables_disable(silent=True)
            self._iptables_install(server_ips)
        except KeyboardInterrupt:
            logger.warning(f"CTRL-C pressed. {self._undo_enable(tools, before)}")
            raise
        except (KillSwitchError, OSError) as exc:
            state = self._undo_enable(tools, before)
            raise KillSwitchError(f"{str(exc).rstrip('.')}. {state}") from exc

        logger.info("Kill-switch enabled", chain=CHAIN_NAME)

    def _server_ips(self) -> list[str]:
        server_ips: list[str] = []
        if self.config.server_host:
            try:
                server_ips = _resolve_server_ips(self.config.server_host)
                logger.info(
                    "Resolved VPN server for kill-switch",
                    host=self.config.server_host,
                    ips=server_ips,
                )
            except KillSwitchError as exc:
                logger.error("Cannot resolve VPN server for kill-switch", error=str(exc))
                raise
        return server_ips

    def _iptables_install(self, server_ips: list[str]) -> None:
        self._install_chain("iptables", server_ips=[ip for ip in server_ips if not _is_ipv6(ip)])
        if self.config.ipv6:
            self._install_chain("ip6tables", server_ips=[ip for ip in server_ips if _is_ipv6(ip)])

    def _undo_enable(
        self, tools: list[str], before: dict[str, list[str]], changed: bool = True
    ) -> str:
        """After an ``enable`` that failed: put the rules back that were there
        before it, remove the others, and say how things are now."""
        failed = []
        states = []
        for tool in tools:
            try:
                if tool in before:
                    if changed:
                        self._restore_chain(tool, before[tool])
                    states.append(self._chain_state(tool)[0])
                elif changed and self._chain_exists(tool, strict=True):
                    self._remove_chain(tool)
            except (KillSwitchError, OSError) as exc:
                failed.append(str(exc))
        return self._state_after_undo(failed, bool(before), "unused" not in states)

    def _state_after_undo(self, failed: list[str], before: bool, in_use: bool) -> str:
        reasons = "; ".join(failed)
        if failed and before:
            return (
                "The rules that were there before could not all be put back: "
                f"{reasons}. Traffic outside the VPN may not be blocked now."
            )
        if failed:
            return (
                f"Some rules could not be removed again: {reasons}. Traffic may be "
                "blocked now: remove them with 'openconnect-saml killswitch disable'."
            )
        if before:
            if not in_use:
                return (
                    "The rules that were there before are back, but not all of the "
                    "traffic is blocked."
                )
            return "The rules that were there before are back, and in use."
        return "No rules were left behind."

    def _iptables_disable(self, silent: bool = False) -> None:
        self._ensure_iptables_available()

        removed = False
        failed = []
        for tool in ("iptables", "ip6tables" if self.config.ipv6 else None):
            if not tool:
                continue
            # Where ip6tables is not installed, there is nothing of it to
            # remove.
            if not _find_tool(tool):
                continue
            # A refresh goes on to put the rules back whatever the answer.
            if self._chain_exists(tool, strict=not silent):
                try:
                    self._remove_chain(tool)
                except KillSwitchError as exc:
                    failed.append(str(exc))
                removed = True

        if failed and not silent:
            raise KillSwitchError("; ".join(failed))
        if removed and not silent:
            logger.info("Kill-switch disabled")
        elif not removed and not silent:
            logger.info("Kill-switch was not active")

    # Internal helpers

    def _ensure_iptables_available(self) -> None:
        if not _find_tool("iptables"):
            raise KillSwitchError(
                "iptables command not found. Install iptables "
                "(package: 'iptables' on Debian/Ubuntu/Arch/Fedora)."
            )

    def _full_command(self, cmd: list[str]) -> list[str]:
        if not self._sudo:
            return cmd
        quiet = not self.config.prompt and os.path.basename(self._sudo) in ("sudo", "doas")
        return [self._sudo, *(["-n"] if quiet else []), *cmd]

    def _cannot_tell(self, cmd: list[str], result: subprocess.CompletedProcess) -> KillSwitchError:
        said = _said(result.stderr) or "no message"
        if not self.config.prompt and said.startswith(("sudo:", "doas:")):
            said += (
                " (not asked for a password here, and one may be needed: "
                "'openconnect-saml killswitch status' asks for it)"
            )
        return KillSwitchError(
            f"Could not find out whether the kill switch is on: {' '.join(cmd)} "
            f"failed (exit {result.returncode}): {said}"
        )

    def _run(
        self,
        cmd: list[str],
        check: bool = True,
        stdin: str | None = None,
        question: bool = False,
    ) -> subprocess.CompletedProcess:
        full_cmd = self._full_command(cmd)
        if not question:
            logger.debug("Kill-switch running command", cmd=full_cmd)
        result = subprocess.run(  # nosec
            full_cmd,
            input=stdin,
            capture_output=True,
            text=True,
            check=False,
            env={**os.environ, "PATH": _tool_path()},
        )
        if check and result.returncode != 0:
            raise KillSwitchError(
                f"Command {' '.join(full_cmd)} failed "
                f"(exit {result.returncode}): {_said(result.stderr)}"
            )
        return result

    def _chain_exists(self, tool: str, strict: bool = False) -> bool:
        return self._chain_rules(tool, strict) is not None

    def _chain_rules(self, tool: str, strict: bool = False) -> list[str] | None:
        """The rules of the chain, or None without it. With ``strict`` an
        answer that is neither "yes" nor "no such chain" is an error and not
        a "no". Exit code 1 without a text is a "no", and a tool that is not
        installed has no chain."""
        cmd = [tool, "-S", CHAIN_NAME]
        try:
            result = self._run(cmd, check=False, question=True)
        except FileNotFoundError:
            # iptables / ip6tables not installed on this system
            return None
        said = result.stderr.strip()
        no_chain = any(no in said for no in _NO_CHAIN) or (result.returncode == 1 and not said)
        if strict and result.returncode != 0 and not no_chain and _find_tool(tool):
            raise self._cannot_tell(self._full_command(cmd), result)
        return result.stdout.splitlines() if result.returncode == 0 else None

    def _chain_state(self, tool: str) -> tuple[str, list[str]]:
        """``off`` without the chain, ``on`` when it blocks, and ``unused``
        when nothing comes to it or nothing in it blocks, and its rules."""
        rules = self._chain_rules(tool, strict=True)
        if rules is None:
            return "off", []
        try:
            output = self._run([tool, "-S", "OUTPUT"], question=True).stdout.splitlines()
        except KillSwitchError as exc:
            raise KillSwitchError(
                f"Could not find out whether the kill switch is on: {exc}"
            ) from exc
        blocks = any("-j REJECT" in rule or "-j DROP" in rule for rule in rules)
        return "on" if blocks and f"-A OUTPUT -j {CHAIN_NAME}" in output else "unused", rules

    def _install_chain(self, tool: str, server_ips: list[str]) -> None:
        """Create the kill-switch chain and install rules."""
        # Create the chain (idempotent via -N; error is fine if already exists)
        self._run([tool, "-N", CHAIN_NAME], check=False)
        self._run([tool, "-F", CHAIN_NAME])  # Flush in case of partial state

        # Allow established/related (so replies to outbound connections work)
        self._run(
            [
                tool,
                "-A",
                CHAIN_NAME,
                "-m",
                "conntrack",
                "--ctstate",
                "ESTABLISHED,RELATED",
                "-j",
                "ACCEPT",
            ]
        )

        # Allow loopback
        self._run([tool, "-A", CHAIN_NAME, "-o", "lo", "-j", "ACCEPT"])

        # Allow output via tun/utun/ppp interfaces
        for iface in DEFAULT_VPN_INTERFACES:
            self._run([tool, "-A", CHAIN_NAME, "-o", iface, "-j", "ACCEPT"])

        # Allow DNS to configured resolvers
        for dns in self.config.dns_servers or []:
            if (_is_ipv6(dns) and tool == "ip6tables") or (
                not _is_ipv6(dns) and tool == "iptables"
            ):
                for proto in ("udp", "tcp"):
                    self._run(
                        [
                            tool,
                            "-A",
                            CHAIN_NAME,
                            "-p",
                            proto,
                            "-d",
                            dns,
                            "--dport",
                            "53",
                            "-j",
                            "ACCEPT",
                        ]
                    )

        # Allow traffic to the VPN server
        for ip in server_ips:
            self._run(
                [
                    tool,
                    "-A",
                    CHAIN_NAME,
                    "-p",
                    "tcp",
                    "-d",
                    ip,
                    "--dport",
                    str(self.config.server_port),
                    "-j",
                    "ACCEPT",
                ]
            )
            # Also UDP for DTLS / OpenConnect keepalives
            self._run(
                [
                    tool,
                    "-A",
                    CHAIN_NAME,
                    "-p",
                    "udp",
                    "-d",
                    ip,
                    "--dport",
                    str(self.config.server_port),
                    "-j",
                    "ACCEPT",
                ]
            )

        # Allow LAN traffic if requested (RFC1918 for v4, link-local for v6)
        if self.config.allow_lan:
            if tool == "iptables":
                for lan in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"):
                    self._run([tool, "-A", CHAIN_NAME, "-d", lan, "-j", "ACCEPT"])
            else:
                for lan in ("fc00::/7", "fe80::/10"):
                    self._run([tool, "-A", CHAIN_NAME, "-d", lan, "-j", "ACCEPT"])

        # REJECT everything else (use icmp-host-unreachable for clearer failure mode)
        reject_opt = "icmp-host-unreachable" if tool == "iptables" else "icmp6-adm-prohibited"
        self._run(
            [
                tool,
                "-A",
                CHAIN_NAME,
                "-j",
                "REJECT",
                "--reject-with",
                reject_opt,
            ]
        )

        # Insert jump from OUTPUT to our chain (at top so it runs first).
        # Check if already present; if not, insert at position 1.
        self._run([tool, "-D", "OUTPUT", "-j", CHAIN_NAME], check=False)
        self._run([tool, "-I", "OUTPUT", "1", "-j", CHAIN_NAME])

    def _restore_chain(self, tool: str, rules: list[str]) -> None:
        """Put back a chain from what ``-S`` said about it."""
        self._run([tool, "-N", CHAIN_NAME], check=False)
        self._run([tool, "-F", CHAIN_NAME])
        for rule in rules:
            if rule.startswith("-A "):
                self._run([tool, *shlex.split(rule)])
        self._run([tool, "-D", "OUTPUT", "-j", CHAIN_NAME], check=False)
        self._run([tool, "-I", "OUTPUT", "1", "-j", CHAIN_NAME])

    def _remove_chain(self, tool: str) -> None:
        """Delete the jump from OUTPUT, flush and delete the chain. An error
        if the chain is still there after that."""
        # Remove the jump until there is none: two runs at the same time can
        # have put in one each. It fails when there is none; that's fine.
        for _ in range(10):
            if self._run([tool, "-D", "OUTPUT", "-j", CHAIN_NAME], check=False).returncode != 0:
                break
        # Flush and drop the chain
        self._run([tool, "-F", CHAIN_NAME], check=False)
        result = self._run([tool, "-X", CHAIN_NAME], check=False)
        if result.returncode != 0 and self._chain_exists(tool, strict=True):
            raise KillSwitchError(
                f"The kill switch could not be removed: {tool} -X {CHAIN_NAME} "
                f"failed (exit {result.returncode}): {result.stderr.strip()}"
            )

    # pf backend (macOS) - experimental

    def _ensure_pfctl_available(self) -> None:
        if not _find_tool("pfctl"):
            raise KillSwitchError(
                "pfctl command not found. macOS ships pf by default - check your "
                "PATH or run /sbin/pfctl directly."
            )

    def _pf_render_rules(self, server_ips: list[str]) -> str:
        """Render the pf anchor ruleset as text suitable for ``pfctl -f -``."""
        lines: list[str] = [
            "# openconnect-saml kill-switch (auto-generated)",
            "set skip on lo0",
            # Every packet, and not only the first of a connection, which is what
            # pf takes without these words: the answer of a local server and a
            # connection that is there already would else meet the block below.
            "pass out quick on lo0 all flags any no state",
        ]
        for iface in DEFAULT_PF_TUNNEL_INTERFACES:
            lines.append(f"pass out quick on {iface} all flags any no state")
        # DNS allow-list
        for dns in self.config.dns_servers or []:
            if _is_ipv6(dns):
                continue  # pf rules below default to v4; v6 needs separate
            lines.append(f"pass out quick proto {{ udp tcp }} to {dns} port 53 flags any no state")
        # VPN server allow-list
        for ip in server_ips:
            if _is_ipv6(ip):
                continue  # macOS-only IPv6 still served by separate stanza
            lines.append(
                f"pass out quick proto {{ tcp udp }} to {ip} "
                f"port {self.config.server_port} flags any no state"
            )
        # LAN allow-list
        if self.config.allow_lan:
            for lan in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"):
                lines.append(f"pass out quick to {lan} flags any no state")
        # Default-deny. With "quick", so that no rule after our anchor decides.
        lines.append("block return-icmp out all")
        lines.append("block return-icmp out quick all")
        return "\n".join(lines) + "\n"

    def _pf_enable(self) -> None:
        self._ensure_pfctl_available()

        server_ips = self._server_ips()
        if self.config.server_host and all(_is_ipv6(ip) for ip in server_ips):
            raise KillSwitchError(
                f"The VPN server {self.config.server_host} has no IPv4 address. On macOS the "
                "kill switch blocks all IPv6 traffic outside the VPN, also that to the "
                "server. Nothing was changed."
            )

        rules = self._pf_render_rules(server_ips=server_ips)

        # What is there, to put it back if a step fails. All that is loaded
        # below is checked first: until then nothing is changed.
        main_before = self._pf_main_rules()
        rules_before = self._pf_rules()
        was_on = self._pf_is_on()
        token_before = _read_pf_token()
        main = self._pf_with_reference(main_before)
        try:
            self._pf_check_anchor(rules)
            self._pf_way_to_load_main(main)
            if rules_before:
                self._pf_check_anchor("\n".join(rules_before))
        except KillSwitchError as exc:
            raise KillSwitchError(
                f"pf would not take the rules. Nothing was changed. {exc}"
            ) from exc

        token = None
        try:
            self._pf_load_anchor(rules)
            if main != main_before:
                self._pf_load_main(main)
            token = self._pf_switch_on()
            _write_pf_token(token)
            state, _ = self._pf_state()
            if state != "on":
                raise KillSwitchError("pf does not use the rules that were loaded")
        except KeyboardInterrupt:
            undone = self._pf_undo_enable(main_before, rules_before, was_on, token, token_before)
            logger.warning(f"CTRL-C pressed. {undone}")
            raise
        except (KillSwitchError, OSError) as exc:
            undone = self._pf_undo_enable(main_before, rules_before, was_on, token, token_before)
            raise KillSwitchError(f"{str(exc).rstrip('.')}. {undone}") from exc
        if token_before and token_before != token:
            # That of the refreshed kill switch. Only now, so that pf stays on.
            self._run(["pfctl", "-X", token_before], check=False)

        logger.info("Kill-switch enabled", anchor=PF_ANCHOR_NAME, backend="pf")

    def _pf_undo_enable(
        self,
        main: list[str],
        rules: list[str],
        was_on: bool,
        token: str | None,
        token_before: str | None,
    ) -> str:
        """As ``_undo_enable``, for pf."""

        def load_main():
            if self._pf_main_rules() != main:
                self._pf_load_main(main)

        def load_rules():
            if self._pf_rules() == rules:
                return
            if rules:
                self._pf_load_anchor("\n".join(rules))
            else:
                self._run(["pfctl", "-a", PF_ANCHOR_NAME, "-F", "rules"])

        def switch_off():
            if token and token != token_before:
                self._run(["pfctl", "-X", token])
            elif not was_on and self._pf_is_on():
                self._run(["pfctl", "-d"])

        failed = []
        for step in (load_main, load_rules, switch_off):
            try:
                step()
            except (KillSwitchError, OSError) as exc:
                failed.append(str(exc))
        try:
            _write_pf_token(token_before)
        except KillSwitchError as exc:
            # Not about a rule: disable then leaves pf on, and says so.
            logger.warning(str(exc))
        before = bool(rules) or PF_REFERENCE in main
        in_use = self._pf_in_use(main, rules) and was_on
        state = self._state_after_undo(failed, before, in_use)
        return f"{state} {_PF_WAY_OUT}" if failed else state

    def _pf_switch_on(self) -> str:
        """Switch pf on and return the token that gives this back. pf stays on
        for others that asked for it, before or after."""
        result = self._run(["pfctl", "-E"])
        found = re.search(r"Token\s*:\s*([0-9]+)", f"{result.stdout}\n{result.stderr}")
        if not found:
            said = _said(f"{result.stdout}\n{result.stderr}") or "no message"
            raise KillSwitchError(f"pfctl -E showed no token to switch pf off again with: {said}")
        return found.group(1)

    def _pf_disable(self, silent: bool = False) -> None:
        self._ensure_pfctl_available()
        try:
            self._pf_remove()
        except KillSwitchError as exc:
            if silent:
                return
            if _PF_REFERENCE_LEFT in str(exc):
                raise
            raise KillSwitchError(f"{str(exc).rstrip('.')}. {_PF_WAY_OUT}") from exc

    def _pf_remove(self) -> None:
        token = _read_pf_token()
        main = self._pf_main_rules()
        if not self._pf_rules() and PF_REFERENCE not in main and not token:
            logger.info("Kill-switch was not active")
            return

        failed = []
        if PF_REFERENCE in main:
            main = [line for line in main if line != PF_REFERENCE]
            try:
                self._pf_load_main(main)
            except KillSwitchError as exc:
                failed.append(str(exc))
        # Leaves the empty anchor behind, which is harmless.
        result = self._run(["pfctl", "-a", PF_ANCHOR_NAME, "-F", "rules"], check=False)
        if result.returncode != 0:
            failed.append(f"pfctl -F rules: {_said(result.stderr)}")
        blocks = bool(self._pf_rules())
        if blocks or PF_REFERENCE in self._pf_main_rules():
            reasons = "; ".join(failed) or "pfctl reported no error"
            text = f"The kill switch could not be removed: {reasons}"
            if not blocks:
                text = f"{text.rstrip('.')}. {_PF_REFERENCE_LEFT}"
            raise KillSwitchError(text)
        if failed:
            logger.warning(
                "The kill switch is off, but other rules of pf may be lost: "
                f"{'; '.join(failed).rstrip('.')}. To load them again: sudo pfctl -f /etc/pf.conf"
            )

        given_back = token and self._run(["pfctl", "-X", token], check=False).returncode == 0
        try:
            _write_pf_token(None)
        except KillSwitchError as exc:
            logger.warning(str(exc))
        if not given_back and self._pf_is_on():
            logger.warning(
                "pf was left on: it is not known whether it was on before the kill switch. "
                "To switch it off: sudo pfctl -d"
            )
        logger.info("Kill-switch disabled", anchor=PF_ANCHOR_NAME)

    def _pf_is_active(self) -> bool:
        return self._pf_state()[0] == "on"

    def _pf_state(self) -> tuple[str, list[str]]:
        """``on``, ``off`` or ``unused`` as in ``_chain_state``, and our rules."""
        rules = self._pf_rules()
        main = self._pf_main_rules()
        if not rules and PF_REFERENCE not in main:
            return "off", rules
        return "on" if self._pf_in_use(main, rules) and self._pf_is_on() else "unused", rules

    def _pf_in_use(self, main: list[str], rules: list[str]) -> bool:
        return PF_REFERENCE in main and any(rule.startswith("block ") for rule in rules)

    def _pf_ask(self, *question: str) -> subprocess.CompletedProcess:
        """Ask pfctl. An error also if it says one and ends with 0."""
        cmd = ["pfctl", *question]
        result = self._run(cmd, check=False, question=True)
        if result.returncode != 0 or _pf_says_error(result.stderr):
            raise self._cannot_tell(self._full_command(cmd), result)
        return result

    def _pf_is_on(self) -> bool:
        result = self._pf_ask("-si")
        found = re.search(r"^Status: (Enabled|Disabled)", result.stdout, re.MULTILINE)
        if not found:
            raise self._cannot_tell(self._full_command(["pfctl", "-si"]), result)
        return found.group(1) == "Enabled"

    def _pf_rules(self) -> list[str]:
        """The rules in our anchor."""
        try:
            return self._pf_ask("-a", PF_ANCHOR_NAME, "-sr").stdout.splitlines()
        except KillSwitchError as exc:
            if any(no in str(exc) for no in _NO_ANCHOR):
                return []
            raise

    def _pf_main_rules(self) -> list[str]:
        """The filter rules of the main rule set, and those for scrub."""
        lines = self._pf_ask("-sr").stdout.splitlines()
        return [PF_REFERENCE if line == PF_REFERENCE[: -len(" all")] else line for line in lines]

    def _pf_with_reference(self, main: list[str]) -> list[str]:
        """The reference goes before all other filter rules: a "quick" rule in
        the anchor of the system or of another program would decide before
        ours. Rules for scrub must come first in pf."""
        rest = [line for line in main if line != PF_REFERENCE]
        scrubs = 0
        while scrubs < len(rest) and rest[scrubs].startswith(("scrub", "no scrub")):
            scrubs += 1
        return [*rest[:scrubs], PF_REFERENCE, *rest[scrubs:]]

    def _pf_load(self, rules: str, *options: str) -> None:
        """Load rules from a text. With ``-R`` pfctl leaves everything but the
        filter rules alone: the translation rules and the options."""
        cmd = ["pfctl", *options, "-f", "-"]
        result = self._run(cmd, stdin=f"{rules}\n")
        if _pf_says_error(result.stderr):
            raise KillSwitchError(
                f"Command {' '.join(self._full_command(cmd))} said: {_said(result.stderr)}"
            )

    def _pf_check_anchor(self, rules: str) -> None:
        """Whether pf can read the rules. Only the exit code counts here: what
        pfctl says with it is about one way to load them."""
        cmd = ["pfctl", "-a", PF_ANCHOR_NAME, "-n", "-R", "-f", "-"]
        self._run(cmd, stdin=f"{_without_options(rules)}\n")

    def _pf_load_anchor(self, rules: str) -> None:
        """Load our anchor, and make sure that the rules are there. With ``-R``
        alone they may not be: pfctl wants to put like rules into a table, and
        ``-R`` keeps it from loading one. So it is told not to, and if it
        cannot do that, it gets the rules without ``-R``."""
        rules = _without_options(rules)
        needed = "block " if re.search("^block ", rules, re.MULTILINE) else ""
        failed = []
        for options in (["-o", "none", "-R"], []):
            try:
                self._pf_load(rules, "-a", PF_ANCHOR_NAME, *options)
                if any(line.startswith(needed) for line in self._pf_rules()):
                    return
                failed.append(
                    f"pfctl {' '.join([*options, '-f', '-'])}: the rules are not there afterwards"
                )
            except KillSwitchError as exc:
                failed.append(str(exc).rstrip("."))
        raise KillSwitchError(f"pf does not use the rules that were loaded: {'; '.join(failed)}")

    def _pf_way_to_load_main(self, rules: list[str]) -> list[str]:
        """The options that pf takes the main rule set with. Nothing is loaded.
        This must come first: with ``-R`` alone and like rules, see above, all
        filter rules of the main rule set would be gone."""
        failed = []
        for options in (["-o", "none", "-R"], ["-R"]):
            try:
                self._pf_load("\n".join(rules), "-n", *options)
                return options
            except KillSwitchError as exc:
                failed.append(str(exc).rstrip("."))
        raise KillSwitchError("; ".join(failed))

    def _pf_load_main(self, rules: list[str]) -> None:
        """Load the main rule set, and make sure that nothing else changed."""
        options = self._pf_way_to_load_main(rules)
        translation = self._pf_ask("-sn").stdout
        self._pf_load("\n".join(rules), *options)
        if self._pf_ask("-sn").stdout != translation:
            self._run(["pfctl", "-N", "-f", "-"], stdin=translation)
            raise KillSwitchError("pf lost its translation rules. They were loaded again")
        if self._pf_main_rules() != rules:
            raise KillSwitchError("pf did not take the main rule set as it was given")

    def _pf_status(self) -> dict:
        state, rules = self._pf_state()
        return {
            "backend": "pf",
            "state": state,
            "active": state == "on",
            "anchor": PF_ANCHOR_NAME,
            "rules": rules,
        }


# CLI handlers

ONLY_IPV4 = "ACTIVE for IPv4, IPv6 is not blocked"
_HEADLINES = {
    "on": "ACTIVE",
    "ipv4": ONLY_IPV4,
    "partly": "PARTLY ON",
    "unused": "NOT IN USE",
    "off": "inactive",
}
_CHAIN = {"on": "yes", "off": "no", "unused": "there, but not in use", "unknown": "unknown"}
# What is wrong in the two states between on and off, for all that show it.
NOT_BLOCKING = {
    "partly": "only partly on: some of the traffic is NOT blocked",
    "unused": "rules there, but not in use: traffic is NOT blocked",
}


def handle_killswitch_command(args) -> int:
    """Dispatch the ``killswitch`` subcommand."""
    action = getattr(args, "killswitch_action", None)

    dns_servers = getattr(args, "ks_allow_dns", None) or []
    config = KillSwitchConfig(
        server_host=getattr(args, "server", None),
        server_port=getattr(args, "ks_port", DEFAULT_VPN_PORT) or DEFAULT_VPN_PORT,
        dns_servers=list(dns_servers),
        allow_lan=getattr(args, "ks_allow_lan", False),
        ipv6=not getattr(args, "ks_no_ipv6", False),
        sudo=getattr(args, "ks_sudo", None),
    )

    try:
        ks = KillSwitch(config)
    except KillSwitchNotSupported as exc:
        print(f"Error: {exc}")
        return 2
    except KillSwitchError as exc:
        print(f"Error: {exc}")
        return 1

    try:
        if action == "enable":
            if not config.server_host:
                print(
                    "Error: --server is required for 'killswitch enable' so we can "
                    "allowlist the VPN endpoint."
                )
                return 1
            ks.enable()
            print("✓ Kill-switch enabled.")
            if config.ipv6 or _backend_name() == "pf":
                print("  All non-VPN traffic will be blocked until the tunnel is up.")
            else:
                print("  Non-VPN traffic over IPv4 will be blocked until the tunnel is up.")
                print("  IPv6 traffic is not blocked (--ks-no-ipv6).")
            print("  Disable with: openconnect-saml killswitch disable")
            return 0
        elif action == "disable":
            ks.disable()
            print("✓ Kill-switch disabled.")
            return 0
        elif action == "status":
            try:
                state = ks.status()
            except KillSwitchNotSupported:
                raise
            except KillSwitchError as exc:
                print(f"Kill-switch: unknown  ({_backend_name()})")
                print(f"  {exc}")
                return EXIT_UNKNOWN
            backend = state.get("backend", "iptables")
            print(f"Kill-switch: {_HEADLINES[state['state']]}  ({backend})")
            if state["state"] in NOT_BLOCKING:
                print(f"  {NOT_BLOCKING[state['state']]}")
                print("  Run 'openconnect-saml killswitch disable', then enable it again.")
            if state["state"] != "off":
                if backend == "iptables":
                    print(f"  IPv4 chain: {_CHAIN[state['ipv4_chain']]}")
                    print(f"  IPv6 chain: {_CHAIN[state['ipv6_chain']]}")
                else:
                    print(f"  pf anchor: {state.get('anchor', PF_ANCHOR_NAME)}")
                if state.get("rules"):
                    print("  Rules:")
                    for rule in state["rules"]:
                        print(f"    {rule}")
            return EXIT_NOT_BLOCKING if state["state"] in NOT_BLOCKING else 0
        else:
            print(f"Unknown killswitch action: {action}")
            return 1
    except KillSwitchNotSupported as exc:
        print(f"Error: {exc}")
        return 2
    except KillSwitchError as exc:
        print(f"Error: {exc}")
        return 1
