"""Tests for the iptables kill-switch."""

from __future__ import annotations

import os
import platform
import socket
import subprocess
from unittest.mock import MagicMock, patch

import pytest
from structlog.testing import capture_logs

from openconnect_saml import killswitch
from openconnect_saml.killswitch import (
    CHAIN_NAME,
    KillSwitch,
    KillSwitchConfig,
    KillSwitchError,
    KillSwitchNotSupported,
    _is_ipv6,
    _resolve_server_ips,
    handle_killswitch_command,
)


def _mk(returncode=0, stdout="", stderr=""):
    r = MagicMock(spec=subprocess.CompletedProcess)
    r.returncode = returncode
    r.stdout = stdout
    r.stderr = stderr
    return r


class TestHelpers:
    def test_is_ipv6(self):
        assert _is_ipv6("2001:db8::1") is True
        assert _is_ipv6("1.2.3.4") is False
        assert _is_ipv6("not-an-ip") is False

    def test_resolve_server_ips_valid(self):
        fake_info = [(2, 1, 6, "", ("93.184.216.34", 0))]
        with patch("openconnect_saml.killswitch.socket.getaddrinfo", return_value=fake_info):
            ips = _resolve_server_ips("example.com")
            assert ips == ["93.184.216.34"]

    def test_resolve_server_ips_url(self):
        fake_info = [(2, 1, 6, "", ("93.184.216.34", 0))]
        with patch("openconnect_saml.killswitch.socket.getaddrinfo", return_value=fake_info):
            ips = _resolve_server_ips("https://example.com/usergroup")
            assert ips == ["93.184.216.34"]

    def test_resolve_server_ips_failure(self):
        import socket

        with (
            patch(
                "openconnect_saml.killswitch.socket.getaddrinfo",
                side_effect=socket.gaierror("bad host"),
            ),
            pytest.raises(KillSwitchError),
        ):
            _resolve_server_ips("does-not-exist.invalid")


class TestPlatformCheck:
    def test_not_supported_on_windows(self):
        with patch("openconnect_saml.killswitch.platform.system", return_value="Windows"):
            ks = KillSwitch(KillSwitchConfig())
            with pytest.raises(KillSwitchNotSupported):
                ks.is_active()

    def test_supported_on_darwin_via_pf(self):
        """macOS uses the pf backend; is_active should not raise."""
        with (
            patch("openconnect_saml.killswitch.platform.system", return_value="Darwin"),
            patch(
                "openconnect_saml.killswitch.subprocess.run",
                return_value=_mk(0, "", ""),
            ),
        ):
            ks = KillSwitch(KillSwitchConfig(sudo=""))
            # No rules → not active, but also not raising
            assert ks.is_active() is False


@pytest.mark.skipif(platform.system() != "Linux", reason="Linux only")
class TestKillSwitchLinux:
    def test_not_active_when_chain_missing(self):
        with (
            patch(
                "openconnect_saml.killswitch.subprocess.run",
                return_value=_mk(1, "", "No chain/target/match"),
            ),
            patch("openconnect_saml.killswitch.shutil.which", return_value="/sbin/iptables"),
        ):
            ks = KillSwitch(KillSwitchConfig(sudo=""))
            assert ks.is_active() is False

    def test_active_when_chain_present(self):
        with (
            patch("openconnect_saml.killswitch.subprocess.run", return_value=_mk(0, "", "")),
            patch("openconnect_saml.killswitch.shutil.which", return_value="/sbin/iptables"),
        ):
            ks = KillSwitch(KillSwitchConfig(sudo=""))
            assert ks.is_active() is True

    def test_disable_is_idempotent(self):
        with (
            patch(
                "openconnect_saml.killswitch.subprocess.run", return_value=_mk(1, "", "")
            ) as mock_run,
            patch("openconnect_saml.killswitch.shutil.which", return_value="/sbin/iptables"),
        ):
            ks = KillSwitch(KillSwitchConfig(sudo="", ipv6=False))
            ks.disable(silent=True)
            assert mock_run.called

    def test_enable_requires_server_resolution(self):
        fake_info = [(2, 1, 6, "", ("10.0.0.1", 0))]
        calls = []

        def fake_run(cmd, **kwargs):
            calls.append(cmd)
            # -nL to list chain: return 1 (not exists) first time, then OK
            if "-nL" in cmd:
                return _mk(1, "", "No chain")
            return _mk(0, "", "")

        with (
            patch("openconnect_saml.killswitch.socket.getaddrinfo", return_value=fake_info),
            patch("openconnect_saml.killswitch.subprocess.run", side_effect=fake_run),
            patch(
                "openconnect_saml.killswitch.shutil.which",
                side_effect=lambda x, path=None: "/sbin/iptables" if x == "iptables" else None,
            ),
        ):
            ks = KillSwitch(
                KillSwitchConfig(
                    server_host="vpn.example.com",
                    sudo="",
                    ipv6=False,
                )
            )
            ks.enable()
            # Check that at least one rule was added with the resolved IP
            added = [c for c in calls if "-A" in c and "10.0.0.1" in c]
            assert added, f"No rule was added with the server IP; calls: {calls}"


class TestKillSwitchCLI:
    def test_enable_requires_server(self, capsys):
        class Args:
            killswitch_action = "enable"
            server = None

        with (
            patch("openconnect_saml.killswitch.platform.system", return_value="Linux"),
            patch("openconnect_saml.killswitch.shutil.which", return_value="/sbin/iptables"),
        ):
            rc = handle_killswitch_command(Args())
            assert rc == 1
            captured = capsys.readouterr()
            assert "--server" in captured.out

    def test_status_not_supported(self, capsys):
        class Args:
            killswitch_action = "status"
            server = None

        with patch("openconnect_saml.killswitch.platform.system", return_value="Windows"):
            rc = handle_killswitch_command(Args())
            assert rc == 2
            captured = capsys.readouterr()
            assert "only supported on linux" in captured.out.lower()


class TestPfBackend:
    """Tests for the macOS pf-based kill-switch backend."""

    def test_render_rules_minimal(self):
        with patch("openconnect_saml.killswitch.platform.system", return_value="Darwin"):
            ks = KillSwitch(KillSwitchConfig(sudo=""))
            rules = ks._pf_render_rules(server_ips=[])
        # Always-present anchors
        assert "set skip on lo0" in rules
        assert "block return-icmp out all" in rules
        assert "pass out quick on utun0" in rules

    def test_render_rules_with_server_and_dns(self):
        cfg = KillSwitchConfig(
            server_host="vpn.example.com",
            dns_servers=["1.1.1.1", "9.9.9.9"],
            sudo="",
        )
        with patch("openconnect_saml.killswitch.platform.system", return_value="Darwin"):
            ks = KillSwitch(cfg)
            rules = ks._pf_render_rules(server_ips=["203.0.113.42"])
        assert "to 203.0.113.42 port 443" in rules
        assert "to 1.1.1.1 port 53" in rules
        assert "to 9.9.9.9 port 53" in rules

    def test_render_rules_with_lan(self):
        cfg = KillSwitchConfig(allow_lan=True, sudo="")
        with patch("openconnect_saml.killswitch.platform.system", return_value="Darwin"):
            ks = KillSwitch(cfg)
            rules = ks._pf_render_rules(server_ips=[])
        assert "to 10.0.0.0/8" in rules
        assert "to 192.168.0.0/16" in rules

    def test_status_reports_pf_backend(self):
        with (
            patch("openconnect_saml.killswitch.platform.system", return_value="Darwin"),
            patch(
                "openconnect_saml.killswitch.subprocess.run",
                return_value=_mk(0, "", ""),
            ),
        ):
            ks = KillSwitch(KillSwitchConfig(sudo=""))
            state = ks.status()
        assert state["backend"] == "pf"
        assert state["active"] is False
        assert state["anchor"] == "openconnect-saml-killswitch"


class TestChainExistsMissingBinary:
    """_chain_exists() must return False (not raise) when iptables/ip6tables
    is not installed - simulating a minimal container or Windows path."""

    @patch("openconnect_saml.killswitch.platform.system", return_value="Linux")
    def test_chain_exists_returns_false_on_file_not_found(self, mock_sys):
        with patch(
            "openconnect_saml.killswitch.subprocess.run",
            side_effect=FileNotFoundError("iptables: command not found"),
        ):
            ks = KillSwitch(KillSwitchConfig(sudo=""))
            # Must not raise FileNotFoundError - must return False gracefully
            assert ks._chain_exists("iptables") is False

    @patch("openconnect_saml.killswitch.platform.system", return_value="Linux")
    def test_is_active_returns_false_when_iptables_missing(self, mock_sys):
        """is_active() on Linux must degrade gracefully when iptables is absent."""
        with patch(
            "openconnect_saml.killswitch.subprocess.run",
            side_effect=FileNotFoundError("iptables: command not found"),
        ):
            ks = KillSwitch(KillSwitchConfig(sudo=""))
            # is_active() calls _chain_exists(); should not crash
            assert ks.is_active() is False


class TestDisableThatCouldNotAsk:
    """``disable`` must not say the kill switch is off when it could not
    find out whether it is on."""

    def _answer(self, returncode, stderr):
        return patch(
            "openconnect_saml.killswitch.subprocess.run",
            return_value=MagicMock(returncode=returncode, stdout="", stderr=stderr),
        )

    @patch("openconnect_saml.killswitch.shutil.which", return_value="/usr/sbin/iptables")
    @patch("openconnect_saml.killswitch.platform.system", return_value="Linux")
    @pytest.mark.parametrize(
        "stderr",
        [
            "sudo: a password is required",
            "iptables v1.8.11 (nf_tables): Could not fetch rule set generation id: "
            "Permission denied (you must be root)",
        ],
    )
    def test_disable_fails_when_the_question_fails(self, _system, _which, stderr):
        with self._answer(1, stderr), pytest.raises(KillSwitchError, match="find out"):
            KillSwitch(KillSwitchConfig(sudo="sudo")).disable()

    @patch("openconnect_saml.killswitch.platform.system", return_value="Linux")
    def test_disable_goes_on_without_ip6tables(self, _system):
        asked = []

        def run(command, **_):
            asked.append(command[1])
            return MagicMock(returncode=0, stdout="", stderr="")

        def which(tool, path=None):
            return None if tool == "ip6tables" else f"/usr/sbin/{tool}"

        with (
            patch("openconnect_saml.killswitch.subprocess.run", run),
            patch("openconnect_saml.killswitch.shutil.which", which),
        ):
            KillSwitch(KillSwitchConfig(sudo="sudo")).disable()
        assert asked and set(asked) == {"iptables"}

    @patch("openconnect_saml.killswitch.shutil.which", return_value="/usr/sbin/iptables")
    @patch("openconnect_saml.killswitch.platform.system", return_value="Linux")
    @pytest.mark.parametrize(
        "stderr",
        [
            "ip6tables v1.8.11 (legacy): can't initialize ip6tables table `filter': "
            "Table does not exist (do you need to insmod?)",
            "ip6tables: Address family not supported by protocol",
        ],
    )
    def test_disable_takes_a_missing_table_for_no_chain(self, _system, _which, stderr):
        with self._answer(1, stderr):
            KillSwitch(KillSwitchConfig(sudo="sudo")).disable()

    @patch("openconnect_saml.killswitch.platform.system", return_value="Linux")
    def test_ip6tables_is_looked_for_where_sudo_finds_it(self, _system, monkeypatch, tmp_path):
        monkeypatch.setenv("PATH", str(tmp_path))
        looked = {}

        def which(tool, path=None):
            looked[tool] = path
            return f"/usr/sbin/{tool}"

        with (
            self._answer(1, "iptables: No chain/target/match by that name."),
            patch("openconnect_saml.killswitch.shutil.which", which),
        ):
            KillSwitch(KillSwitchConfig(sudo="sudo")).disable()
        assert "/usr/sbin" in looked["ip6tables"].split(":")

    @patch("openconnect_saml.killswitch.shutil.which", return_value="/usr/sbin/iptables")
    @patch("openconnect_saml.killswitch.platform.system", return_value="Linux")
    def test_refresh_goes_on_when_the_question_fails(self, _system, _which):
        with self._answer(1, "sudo: a password is required"):
            KillSwitch(KillSwitchConfig(sudo="sudo")).disable(silent=True)

    @patch("openconnect_saml.killswitch.shutil.which", return_value="/usr/sbin/iptables")
    @patch("openconnect_saml.killswitch.platform.system", return_value="Linux")
    def test_disable_is_quiet_when_there_is_no_chain(self, _system, _which):
        with self._answer(1, "iptables: No chain/target/match by that name."):
            KillSwitch(KillSwitchConfig(sudo="sudo")).disable()


@pytest.mark.skipif(platform.system() != "Linux", reason="Linux only")
class TestToolsOutsideThePathOfTheUser:
    """A normal user's PATH may have no sbin folder, where the tools are."""

    @pytest.fixture
    def sbin(self, monkeypatch, tmp_path):
        """A folder with both tools that is searched, but is not on the PATH.
        Each of them writes down how it was called."""
        folder = tmp_path / "sbin"
        folder.mkdir()
        for tool in ("iptables", "ip6tables"):
            script = folder / tool
            script.write_text(f'#!/bin/sh\necho "{tool} $*" >> {tmp_path}/calls\n')
            script.chmod(0o755)
        monkeypatch.setenv("PATH", "/nowhere")
        monkeypatch.setattr("openconnect_saml.killswitch._SBIN", str(folder))
        return tmp_path

    def test_enable_finds_and_runs_them_without_sudo(self, sbin):
        KillSwitch(KillSwitchConfig(server_host="192.0.2.1", sudo="")).enable()
        calls = (sbin / "calls").read_text()
        assert "\niptables -I OUTPUT 1" in calls
        assert "\nip6tables -I OUTPUT 1" in calls

    def test_sudo_is_given_the_name_and_not_the_path(self, sbin):
        sudo = sbin / "sudo"
        sudo.write_text(f'#!/bin/sh\necho "$1" >> {sbin}/calls\n')
        sudo.chmod(0o755)
        KillSwitch(KillSwitchConfig(server_host="192.0.2.1", sudo=str(sudo))).enable()
        assert set((sbin / "calls").read_text().split()) == {"iptables", "ip6tables"}

    def test_enable_still_says_when_iptables_is_nowhere(self, monkeypatch):
        monkeypatch.setenv("PATH", "/nowhere")
        monkeypatch.setattr("openconnect_saml.killswitch._SBIN", "/nowhere-else")
        with pytest.raises(KillSwitchError, match="iptables command not found"):
            KillSwitch(KillSwitchConfig(server_host="192.0.2.1", sudo="")).enable()


class FakeTables:
    """Answers like iptables and ip6tables, and keeps the chains and the
    jumps from OUTPUT to them."""

    def __init__(self):
        self.rules = {"iptables": None, "ip6tables": None}
        self.jumps = {"iptables": 0, "ip6tables": 0}
        self.calls = []
        # Called with each command. What it returns, if anything, is the answer.
        self.refuse = lambda command: None

    def run(self, command, **_):
        command = command[min(command.index(tool) for tool in self.rules if tool in command) :]
        self.calls.append(command)
        return self.refuse(command) or self._answer(*command)

    def _answer(self, tool, what, *rest):
        rules = self.rules[tool]
        if what == "-N":
            if rules is not None:
                return _mk(1, "", f"{tool}: Chain already exists.")
            self.rules[tool] = []
        elif what == "-I":
            self.jumps[tool] += 1
        elif what == "-D":
            if not self.jumps[tool]:
                return _mk(1, "", f"{tool}: Bad rule (does a matching rule exist?).")
            self.jumps[tool] -= 1
        elif what == "-S" and rest == ("OUTPUT",):
            jumps = [f"-A OUTPUT -j {CHAIN_NAME}"] * self.jumps[tool]
            return _mk(0, "\n".join(["-P OUTPUT ACCEPT", *jumps]) + "\n")
        elif rules is None:
            return _mk(1, "", f"{tool}: No chain/target/match by that name.")
        elif what == "-F":
            rules.clear()
        elif what == "-A":
            rules.append(" ".join(rest[1:]))
        elif what == "-X":
            if rules or self.jumps[tool]:
                return _mk(4, "", f"{tool}: CHAIN_DEL failed (Device or resource busy)")
            self.rules[tool] = None
        elif what == "-S":
            lines = [f"-N {rest[0]}", *(f"-A {rest[0]} {rule}" for rule in rules)]
            return _mk(0, "\n".join(lines) + "\n")
        return _mk(0)


@pytest.fixture
def tables():
    fake = FakeTables()
    with (
        patch("openconnect_saml.killswitch.platform.system", return_value="Linux"),
        patch("openconnect_saml.killswitch.shutil.which", lambda tool, path=None: tool),
        patch("openconnect_saml.killswitch.subprocess.run", fake.run),
    ):
        yield fake


def _switch(**settings):
    return KillSwitch(KillSwitchConfig(**{"server_host": "192.0.2.1", "sudo": "sudo", **settings}))


class TestDisableThatCouldNotRemove:
    """``disable`` must not say the kill switch is off when it is still there."""

    def test_disable_removes_both_chains(self, tables):
        _switch().enable()
        assert tables.jumps == {"iptables": 1, "ip6tables": 1}
        _switch().disable()
        assert tables.jumps == {"iptables": 0, "ip6tables": 0}
        assert tables.rules == {"iptables": None, "ip6tables": None}

    def test_a_chain_that_stays_is_an_error_with_the_reason(self, tables):
        _switch().enable()
        tables.refuse = lambda command: (
            _mk(4, "", "CHAIN_DEL failed (Device or resource busy)")
            if command[:2] == ["iptables", "-X"]
            else None
        )
        with pytest.raises(KillSwitchError, match="iptables -X .*resource busy"):
            _switch().disable()
        # The other one is removed all the same.
        assert tables.rules["ip6tables"] is None

    def test_the_command_ends_with_an_error(self, tables, capsys):
        _switch().enable()
        tables.refuse = lambda command: _mk(4, "", "busy") if "-X" in command else None
        args = MagicMock(killswitch_action="disable", ks_sudo="sudo", ks_no_ipv6=False)
        assert handle_killswitch_command(args) == 1
        out = capsys.readouterr().out
        assert "could not be removed" in out
        assert "disabled" not in out

    def test_a_second_jump_is_removed_too(self, tables):
        _switch().enable()
        tables.jumps["iptables"] += 1
        _switch().disable()
        assert tables.jumps["iptables"] == 0
        assert tables.rules["iptables"] is None

    def test_a_chain_without_a_jump_is_removed(self, tables):
        _switch().enable()
        tables.jumps["iptables"] = 0
        _switch().disable()
        assert tables.rules["iptables"] is None

    def test_a_chain_that_something_else_removed_is_no_error(self, tables):
        _switch().enable()

        def removed_meanwhile(command):
            if command[1] == "-F":
                tables.rules[command[0]] = None

        tables.refuse = removed_meanwhile
        _switch().disable()

    def test_a_refresh_goes_on_when_the_chain_stays(self, tables):
        _switch().enable()
        tables.refuse = lambda command: _mk(4, "", "busy") if "-X" in command else None
        _switch().enable()
        assert tables.jumps == {"iptables": 1, "ip6tables": 1}
        assert tables.rules["iptables"][-1].startswith("-j REJECT")


NO_PASSWORD = "sudo: a password is required"


class TestStatusThatCouldNotAsk:
    """ "Could not find out" is not "off"."""

    def _status(self, capsys, **settings):
        args = MagicMock(killswitch_action="status", ks_sudo="sudo", ks_no_ipv6=False, **settings)
        return handle_killswitch_command(args), capsys.readouterr().out

    def test_status_has_its_own_text_and_exit_code(self, tables, capsys):
        tables.refuse = lambda command: _mk(1, "", NO_PASSWORD)
        code, out = self._status(capsys)
        assert code == 28
        assert "Kill-switch: unknown" in out
        assert NO_PASSWORD in out
        assert "inactive" not in out

    def test_status_is_inactive_when_there_is_no_chain(self, tables, capsys):
        code, out = self._status(capsys)
        assert code == 0
        assert "Kill-switch: inactive" in out

    def test_is_active_raises(self, tables):
        tables.refuse = lambda command: _mk(1, "", NO_PASSWORD)
        with pytest.raises(KillSwitchError, match="find out"):
            _switch().is_active()

    def test_only_the_question_about_ipv6_fails(self, tables, capsys):
        _switch().enable()
        tables.refuse = lambda command: (
            _mk(1, "", NO_PASSWORD) if command[0] == "ip6tables" else None
        )
        code, out = self._status(capsys)
        # Whether IPv6 traffic is blocked is not known, so it is not "ACTIVE".
        assert code == 28
        assert "Kill-switch: unknown" in out
        assert "ACTIVE" not in out
        assert "IPv4 traffic is blocked" in out
        assert NO_PASSWORD in out

    def test_no_ipv4_chain_and_no_answer_about_ipv6_is_unknown(self, tables, capsys):
        tables.refuse = lambda command: (
            _mk(1, "", NO_PASSWORD) if command[0] == "ip6tables" else None
        )
        code, out = self._status(capsys)
        assert code == 28
        assert "Kill-switch: unknown" in out

    def test_a_tool_that_is_not_installed_has_no_chain(self, tables, capsys):
        tables.refuse = lambda command: (
            _mk(1, "", "sudo: ip6tables: command not found") if command[0] == "ip6tables" else None
        )
        with patch(
            "openconnect_saml.killswitch.shutil.which",
            lambda tool, path=None: None if tool == "ip6tables" else tool,
        ):
            code, out = self._status(capsys)
        assert code == 0
        assert "Kill-switch: inactive" in out


def _changes(tables):
    """The commands that were more than a question."""
    return [command for command in tables.calls if command[1] not in ("-nL", "-S")]


class TestEnableThatFails:
    """A failed ``enable`` leaves the rules as they were before it."""

    def _without_ip6tables(self):
        return patch(
            "openconnect_saml.killswitch.shutil.which",
            lambda tool, path=None: None if tool == "ip6tables" else tool,
        )

    def _refuse(self, tool, word):
        return lambda command: (
            _mk(4, "", "not today") if command[0] == tool and word in command else None
        )

    def test_without_ip6tables_it_fails_before_the_first_rule(self, tables):
        with (
            self._without_ip6tables(),
            pytest.raises(KillSwitchError, match="ip6tables command not found.*--ks-no-ipv6"),
        ):
            _switch().enable()
        assert _changes(tables) == []

    def test_without_ip6tables_a_kill_switch_that_is_on_stays(self, tables):
        _switch(ipv6=False).enable()
        tables.calls.clear()
        with self._without_ip6tables(), pytest.raises(KillSwitchError):
            _switch().enable()
        assert _changes(tables) == []

    def test_without_ip6tables_and_without_ipv6_it_works(self, tables):
        with self._without_ip6tables():
            _switch(ipv6=False).enable()
        assert tables.jumps == {"iptables": 1, "ip6tables": 0}

    def test_it_fails_before_the_first_rule_when_it_cannot_ask(self, tables):
        tables.refuse = lambda command: _mk(1, "", NO_PASSWORD)
        with pytest.raises(KillSwitchError, match=NO_PASSWORD):
            _switch().enable()
        assert _changes(tables) == []

    @pytest.mark.parametrize("word", ["-F", "conntrack", "REJECT", "-I"])
    def test_a_step_that_fails_leaves_no_rules(self, tables, word):
        refused = []

        def once(command):
            if command[0] == "ip6tables" and word in command and not refused:
                refused.append(command)
                return _mk(4, "", "not today")
            return None

        tables.refuse = once
        with pytest.raises(KillSwitchError, match="not today.*No rules were left behind"):
            _switch().enable()
        assert tables.rules == {"iptables": None, "ip6tables": None}
        assert tables.jumps == {"iptables": 0, "ip6tables": 0}

    def test_it_says_when_the_rules_could_not_be_removed_again(self, tables):
        def refuse(command):
            if command[0] == "ip6tables" and "REJECT" in command:
                return _mk(4, "", "not today")
            return _mk(4, "", "busy") if command[:2] == ["iptables", "-X"] else None

        tables.refuse = refuse
        with pytest.raises(KillSwitchError, match="not today.*busy.*killswitch disable"):
            _switch().enable()
        # The other one is removed all the same.
        assert tables.rules["ip6tables"] is None

    @pytest.mark.parametrize("tool", ["iptables", "ip6tables"])
    def test_a_refresh_that_fails_puts_the_old_rules_back(self, tables, tool):
        _switch(dns_servers=["192.0.2.53", "2001:db8::53"]).enable()
        before = {name: list(rules) for name, rules in tables.rules.items()}
        # Only a rule for the new resolver is refused, so the old ones go in again.
        tables.refuse = self._refuse(tool, "2001:db8::54" if tool == "ip6tables" else "192.0.2.54")
        with pytest.raises(KillSwitchError, match="not today.*were there before are back"):
            _switch(dns_servers=["192.0.2.54", "2001:db8::54"]).enable()
        assert tables.rules == before
        assert tables.jumps == {"iptables": 1, "ip6tables": 1}

    def test_a_refresh_without_the_address_of_the_server_puts_the_old_rules_back(self, tables):
        _switch().enable()
        before = {name: list(rules) for name, rules in tables.rules.items()}
        with (
            patch(
                "openconnect_saml.killswitch.socket.getaddrinfo",
                side_effect=socket.gaierror("no such name"),
            ),
            pytest.raises(KillSwitchError, match="Cannot resolve.*were there before are back"),
        ):
            _switch(server_host="vpn.example.com").enable()
        assert tables.rules == before
        assert tables.jumps == {"iptables": 1, "ip6tables": 1}

    @pytest.mark.parametrize("emptied", [False, True])
    def test_it_says_whether_the_old_rules_block(self, tables, emptied):
        _switch().enable()
        if emptied:
            tables.rules["iptables"].clear()
        with (
            patch(
                "openconnect_saml.killswitch.socket.getaddrinfo",
                side_effect=socket.gaierror("no such name"),
            ),
            pytest.raises(KillSwitchError) as error,
        ):
            _switch(server_host="vpn.example.com").enable()
        state = "but not all of the traffic is blocked" if emptied else "and in use"
        assert str(error.value).endswith(f"were there before are back, {state}.")

    def test_it_says_when_the_old_rules_could_not_be_put_back(self, tables):
        _switch().enable()
        tables.refuse = lambda command: _mk(4, "", "not today") if "REJECT" in command else None
        with pytest.raises(KillSwitchError, match="may not be blocked now"):
            _switch().enable()

    def test_a_refresh_keeps_what_was_only_there_for_ipv6(self, tables):
        _switch().enable()
        tables.rules["iptables"], tables.jumps["iptables"] = None, 0
        before = list(tables.rules["ip6tables"])
        with (
            patch(
                "openconnect_saml.killswitch.socket.getaddrinfo",
                side_effect=socket.gaierror("no such name"),
            ),
            pytest.raises(KillSwitchError, match="The rules that were there before are back"),
        ):
            _switch(server_host="vpn.example.com").enable()
        assert tables.rules == {"iptables": None, "ip6tables": before}


PF_NOISE = "No ALTQ support in kernel\nALTQ related functions disabled\n"
# With every -f, also with -n and for an anchor.
PF_NOISE_LOAD = (
    "pfctl: Use of -f option, could result in flushing of rules\n"
    "present in the main ruleset added by the system at startup.\n"
    "See /etc/pf.conf for further details.\n\n"
)
ANCHOR = ["-a", "openconnect-saml-killswitch"]
PF_OPTIMIZER = "pfctl: Must enable table loading for optimizations\n"
PF_REFERENCE = 'anchor "openconnect-saml-killswitch" all'
# What a Mac has loaded: main rule set and translation rules.
PF_MAIN = ['scrub-anchor "com.apple/*" all fragment reassemble', 'anchor "com.apple/*" all']
PF_NAT = ['nat-anchor "com.apple/*" all', 'rdr-anchor "com.apple/*" all']


class FakePf:
    """Answers like pfctl, and keeps the loaded rules, whether pf is on, and
    who asked for that. How pfctl behaves is taken from its manual and from
    what was seen on macOS: see tests/integration/killswitch_macos.sh."""

    def __init__(self):
        self.main = list(PF_MAIN)
        self.nat = list(PF_NAT)
        self.anchor = []
        self.on_by_hand = False
        self.tokens = []
        self.given = 1000
        self.calls = []
        # Whether -o none is known, and whether a load without -R works.
        self.knows_o = True
        self.loads_all = True
        # Called with each command. What it returns, if anything, is the answer.
        self.refuse = lambda command: None

    @property
    def on(self):
        return self.on_by_hand or bool(self.tokens)

    def everything(self):
        return list(self.main), list(self.nat), list(self.anchor), self.on

    def changes(self):
        """The commands that were more than a question or a check."""
        asks = ("-sr", "-sn", "-si", "-n")
        return [command for command in self.calls if not any(ask in command for ask in asks)]

    def run(self, command, input=None, **_):
        command = command[command.index("pfctl") + 1 :]
        self.calls.append(command)
        answer = self.refuse(command) or self._answer(list(command), input)
        noise = PF_NOISE_LOAD + PF_NOISE if "-f" in command else PF_NOISE
        answer.stderr = noise + answer.stderr
        return answer

    def _answer(self, command, text):
        anchor = command[:2] == ["-a", "openconnect-saml-killswitch"]
        if anchor:
            command = command[2:]
        if command == ["-si"]:
            state = "Enabled" if self.on else "Disabled"
            return _mk(0, f"Status: {state} for 0 days 00:00:01      Debug: Urgent\n")
        if command == ["-sr"]:
            return _mk(0, "".join(f"{line}\n" for line in (self.anchor if anchor else self.main)))
        if command == ["-sn"]:
            return _mk(0, "".join(f"{line}\n" for line in self.nat))
        if command == ["-E"]:
            self.given += 1
            self.tokens.append(str(self.given))
            return _mk(0, "", f"pf enabled\nToken : {self.given}\n")
        if command[0] == "-X":
            if command[1] not in self.tokens:
                return _mk(1, "", "pfctl: pf not enabled or token invalid")
            self.tokens.remove(command[1])
            return _mk(0, "", "disable request successful")
        if anchor and command == ["-F", "rules"]:
            self.anchor = []
            return _mk(0, "", "rules cleared")
        if command[-2:] == ["-f", "-"]:
            return self._load(command[:-2], text, anchor)
        raise AssertionError(f"not known to the stand-in: pfctl {command}")

    def _load(self, options, text, anchor):
        if "-o" in options and not self.knows_o:
            return _mk(1, "", "usage: pfctl [-AdeghmNnOqRrvz] [-a anchor] ...")
        lines = [line for line in text.splitlines() if line and not line.startswith("#")]
        known = ("scrub", "nat", "rdr", "anchor", "pass", "block", "set")
        for number, line in enumerate(lines, 1):
            if not line.startswith(known):
                return _mk(1, "", f"stdin:{number}: syntax error")
        # Without "-o none" pfctl makes one rule of several like ones, and needs
        # a table for that. With -R alone it must not load one. Then the filter
        # rules that were there are gone, only those for scrub are loaded, and
        # it still ends with 0.
        pairs = zip(lines, lines[1:], strict=False)
        alike = "{" in text or any(a[:4] == b[:4] == "pass" for a, b in pairs)
        if "-R" in options and "-o" not in options and alike:
            if anchor and "-n" not in options:
                self.anchor = []
            elif "-n" not in options:
                self.main = [line for line in lines if line.startswith("scrub")]
            return _mk(0, "", PF_OPTIMIZER)
        if "-n" in options:
            return _mk(0)
        if options == [] and anchor and not self.loads_all:
            return _mk(0)
        rules = [line for line in lines if not line.startswith(("nat", "rdr", "set"))]
        if anchor:
            self.anchor = rules
            return _mk(0)
        # Without -R or -N, everything that is not in the text is gone.
        if "-R" not in options:
            self.nat = [line for line in lines if line.startswith(("nat", "rdr"))]
        if "-N" not in options:
            self.main = rules
        return _mk(0)


@pytest.fixture
def pf():
    fake = FakePf()
    with (
        patch("openconnect_saml.killswitch.platform.system", return_value="Darwin"),
        patch("openconnect_saml.killswitch.shutil.which", lambda tool, path=None: tool),
        patch("openconnect_saml.killswitch.subprocess.run", fake.run),
    ):
        yield fake


def _loads_main(command):
    return command[-2:] == ["-f", "-"] and not {"-a", "-n", "-N"} & set(command)


def _pf_command(action, capsys):
    """The exit code, and what was printed and logged. Where a log line is
    printed depends on the tests before: ``main()`` sends them to stderr."""
    args = MagicMock(
        killswitch_action=action, server="192.0.2.1", ks_sudo="sudo", ks_allow_dns=[], ks_port=443
    )
    capsys.readouterr()
    with capture_logs() as logs:
        code = handle_killswitch_command(args)
    return code, "\n".join([capsys.readouterr().out, *(entry["event"] for entry in logs)])


class TestPfQuestions:
    """What is said about pf. The answers are made up here."""

    def test_status_is_unknown_when_the_question_fails(self, pf, capsys):
        pf.refuse = lambda command: _mk(1, "", "pfctl: /dev/pf: Permission denied")
        code, out = _pf_command("status", capsys)
        assert code == 28
        assert "Kill-switch: unknown  (pf)" in out
        assert "Permission denied" in out
        assert "ALTQ" not in out

    def test_is_active_raises_when_the_question_fails(self, pf):
        pf.refuse = lambda command: _mk(1, "", "sudo: a password is required")
        with pytest.raises(KillSwitchError, match="find out"):
            _switch().is_active()

    @pytest.mark.parametrize("code", [1, 2, -9])
    def test_a_failure_without_a_text_is_not_off(self, pf, code):
        # The two lines about ALTQ come with every answer and say nothing.
        pf.refuse = lambda command: _mk(code)
        with pytest.raises(KillSwitchError, match=f"exit {code}.*no message"):
            _switch().status()

    @pytest.mark.parametrize("question", ["-sr", "-si"])
    def test_one_question_that_fails_is_enough(self, pf, question):
        _switch().enable()
        pf.refuse = lambda command: _mk(1, "", "pfctl: not today") if question in command else None
        with pytest.raises(KillSwitchError, match="find out.*not today"):
            _switch().status()

    def test_an_error_with_exit_code_0_is_not_an_empty_rule_set(self, pf):
        pf.refuse = lambda command: _mk(0, "", "pfctl: DIOCGETRULES: Device busy")
        with pytest.raises(KillSwitchError, match="Device busy"):
            _switch().status()

    def test_a_status_line_that_is_not_known_is_unknown(self, pf):
        _switch().enable()
        pf.refuse = lambda command: _mk(0, "what?") if "-si" in command else None
        with pytest.raises(KillSwitchError, match="find out"):
            _switch().status()

    @pytest.mark.parametrize("code", [0, 1])
    def test_no_anchor_is_inactive(self, pf, code):
        pf.refuse = lambda command: (
            _mk(code, "", "pfctl: Anchor or Ruleset does not exist.") if "-a" in command else None
        )
        assert _switch().is_active() is False
        assert _switch().status()["state"] == "off"
        _switch().disable()

    def test_disable_fails_when_the_question_fails(self, pf):
        pf.refuse = lambda command: _mk(1, "", "sudo: a password is required")
        with pytest.raises(KillSwitchError, match="find out"):
            _switch().disable()
        _switch().disable(silent=True)

    def test_doctor_asks_pf(self, pf):
        from openconnect_saml import doctor

        with patch("openconnect_saml.doctor.platform.system", return_value="Darwin"):
            assert doctor._check_killswitch_state().message == "inactive"
            _switch().enable()
            assert "ACTIVE" in doctor._check_killswitch_state().message
            pf.main = list(PF_MAIN)
            assert "NOT blocked" in doctor._check_killswitch_state().message

    def test_the_status_command_asks_pf(self, pf):
        from openconnect_saml import tui

        assert tui._killswitch_state() == "off"
        _switch().enable()
        assert tui._killswitch_state() == "on"
        pf.main = list(PF_MAIN)
        assert tui._killswitch_state() == "unused"
        pf.refuse = lambda command: _mk(1, "", "pfctl: not today")
        assert tui._killswitch_state() == "unknown"


class TestPfInUse:
    """pf uses an anchor only when the main rule set refers to it."""

    def test_enable_puts_the_rules_in_use(self, pf, capsys):
        code, _ = _pf_command("enable", capsys)
        assert code == 0
        # Before the anchor of the system: a rule there could let traffic through.
        assert pf.main == [PF_MAIN[0], PF_REFERENCE, PF_MAIN[1]]
        assert pf.nat == PF_NAT
        assert pf.on
        assert "block return-icmp out quick all" in pf.anchor
        assert _switch().is_active() is True
        code, out = _pf_command("status", capsys)
        assert code == 0
        assert "Kill-switch: ACTIVE  (pf)" in out

    def test_rules_that_let_through_do_so_for_every_packet(self, pf):
        # pf would else take only the first packet of a connection: answers
        # over lo0 and connections that are there already would be blocked.
        _switch(dns_servers=["192.0.2.53"], allow_lan=True).enable()
        passing = [rule for rule in pf.anchor if rule.startswith("pass")]
        assert len(passing) == 1 + 16 + 1 + 1 + 3
        assert all(rule.endswith(" flags any no state") for rule in passing)

    def test_sixteen_tunnels_are_let_through(self, pf):
        _switch().enable()
        for number in range(16):
            assert any(rule.startswith(f"pass out quick on utun{number} ") for rule in pf.anchor)

    def test_nothing_is_in_use_before_all_of_it_is_there(self, pf):
        _switch().enable()
        loads = [command for command in pf.changes() if command[-2:] == ["-f", "-"]]
        assert ["-a" in command for command in loads] == [True, False]
        assert pf.changes()[-1] == ["-E"]

    @pytest.mark.parametrize("knows_o", [True, False])
    def test_the_rules_are_there_however_pf_takes_them(self, pf, knows_o):
        pf.knows_o = knows_o
        _switch().enable()
        ways = [command[2:-2] for command in pf.changes() if command[0] == "-a"]
        assert ways == ([["-o", "none", "-R"]] if knows_o else [["-o", "none", "-R"], []])
        assert any("to 192.0.2.1 port 443" in rule for rule in pf.anchor)
        _switch(server_host="192.0.2.9").enable()
        assert any("to 192.0.2.9 port 443" in rule for rule in pf.anchor)
        assert not any("192.0.2.1 " in rule for rule in pf.anchor)

    def test_no_option_is_loaded(self, pf):
        sent = []

        def run(command, input=None, **_):
            sent.append(input or "")
            return pf.run(command, input=input)

        with patch("openconnect_saml.killswitch.subprocess.run", run):
            _switch().enable()
        assert any("pass out quick on lo0" in text for text in sent)
        # "disable" would not take it back, and it counts for all of pf.
        assert not any("set skip" in text for text in sent)

    def test_an_empty_main_rule_set(self, pf):
        pf.main, pf.nat = [], []
        _switch().enable()
        assert pf.main == [PF_REFERENCE]
        _switch().disable()
        assert pf.main == []

    def test_a_rule_of_another_program_does_not_come_first(self, pf):
        pf.main = [PF_MAIN[0], "pass out quick all flags S/SA keep state"]
        _switch().enable()
        assert pf.main.index(PF_REFERENCE) == 1

    @pytest.mark.parametrize("broken", ["no reference", "pf is off", "no rule that blocks"])
    def test_rules_that_are_not_in_use(self, pf, capsys, broken):
        _switch().enable()
        if broken == "no reference":
            pf.main = list(PF_MAIN)
        elif broken == "pf is off":
            pf.tokens = []
        else:
            pf.anchor = ["pass out quick on lo0 all flags S/SA keep state"]
        assert _switch().is_active() is False
        code, out = _pf_command("status", capsys)
        assert code == 30
        assert "Kill-switch: NOT IN USE  (pf)" in out
        assert "traffic is NOT blocked" in out

    @pytest.mark.parametrize("on_before", [False, True])
    def test_disable_brings_everything_back(self, pf, capsys, on_before):
        pf.on_by_hand = on_before
        before = pf.everything()
        _switch().enable()
        code, out = _pf_command("disable", capsys)
        assert code == 0
        assert pf.everything() == before
        assert pf.tokens == []
        assert "left on" not in out
        assert _switch().status()["state"] == "off"

    def test_disable_keeps_what_others_changed_meanwhile(self, pf):
        _switch().enable()
        pf.main.append("block drop in proto tcp from any to any port = 23")
        pf.tokens.append("7")
        _switch().disable()
        assert pf.main == [*PF_MAIN, "block drop in proto tcp from any to any port = 23"]
        assert pf.on

    def test_disable_when_the_state_before_is_not_known(self, pf, capsys):
        _switch().enable()
        killswitch._pf_token_file().unlink()
        code, out = _pf_command("disable", capsys)
        assert code == 0
        assert pf.on
        assert "left on" in out
        assert pf.main == PF_MAIN
        assert pf.anchor == []

    def test_the_command_line_shows_that_pf_was_left_on(self, pf, capsys, monkeypatch):
        from openconnect_saml import cli

        _switch().enable()
        killswitch._pf_token_file().unlink()
        monkeypatch.setattr("sys.argv", ["openconnect-saml", "killswitch", "disable"])
        assert cli.main() == 0
        assert "pf was left on" in capsys.readouterr().err

    def test_disable_after_an_older_version(self, pf, capsys):
        # Rules in the anchor, no reference, and pf switched on for good.
        pf.anchor, pf.on_by_hand = ["block return-icmp out all"], True
        code, out = _pf_command("disable", capsys)
        assert code == 0
        assert pf.anchor == []
        assert "left on" in out

    def test_disable_after_a_restart(self, pf, capsys):
        _switch().enable()
        pf.main, pf.anchor, pf.tokens = list(PF_MAIN), [], []
        code, out = _pf_command("disable", capsys)
        assert code == 0
        assert "left on" not in out
        assert not killswitch._pf_token_file().exists()

    def test_disable_twice(self, pf):
        _switch().enable()
        _switch().disable()
        pf.calls.clear()
        _switch().disable()
        assert pf.changes() == []

    @pytest.mark.parametrize("part", ["reference", "anchor"])
    def test_disable_fails_when_something_stays(self, pf, part):
        _switch().enable()
        pf.refuse = lambda command: (
            _mk(1, "", "pfctl: Operation not permitted")
            if command[-2:] == (["-f", "-"] if part == "reference" else ["-F", "rules"])
            else None
        )
        with pytest.raises(KillSwitchError, match="could not be removed.*not permitted") as error:
            _switch().disable()
        # The other part is removed all the same, so traffic is not blocked.
        assert not pf.anchor if part == "reference" else pf.main == PF_MAIN
        assert _switch().status()["state"] == "unused"
        assert ("Traffic is not blocked any more" in str(error.value)) is (part == "reference")
        # Nothing is blocked then, so pf, which others may use, can stay on.
        assert ("sudo pfctl -d" in str(error.value)) is (part == "anchor")
        if part == "reference":
            assert "sudo pfctl -f /etc/pf.conf, then openconnect-saml" in str(error.value)
            pf.refuse = lambda command: None
            pf.main = list(PF_MAIN)
            _switch().disable()
            assert not pf.on

    def test_disable_fails_when_it_only_looked_as_if_it_worked(self, pf):
        _switch().enable()
        pf.refuse = lambda command: _mk(0) if "-F" in command else None
        with pytest.raises(KillSwitchError, match="could not be removed"):
            _switch().disable()

    @pytest.mark.parametrize("lost", ["filter", "translation"])
    def test_disable_says_when_other_rules_may_be_lost(self, pf, capsys, lost):
        _switch().enable()

        def lose(command):
            if _loads_main(command):
                if lost == "translation":
                    pf.nat = []
                    return None
                pf.main = PF_MAIN[:1]
                return _mk(0, "", PF_OPTIMIZER)
            return None

        pf.refuse = lose
        code, out = _pf_command("disable", capsys)
        assert code == 0  # the kill switch is off
        assert ("Must enable table" if lost == "filter" else "translation rules") in out
        assert "sudo pfctl -f /etc/pf.conf" in out
        assert "sudo pfctl -d" not in out

    def test_disable_says_nothing_more_when_all_went_well(self, pf, capsys):
        _switch().enable()
        assert "pf.conf" not in _pf_command("disable", capsys)[1]

    @pytest.mark.parametrize("meanwhile", [False, True])
    def test_a_main_rule_set_with_like_rules(self, pf, meanwhile):
        like = ["pass out on en0 all", "pass out on en1 all"]
        if meanwhile:
            _switch().enable()
        pf.main += like
        if not meanwhile:
            _switch().enable()
        assert _switch().status()["state"] == "on"
        _switch().disable()
        assert pf.main == [*PF_MAIN, *like]
        assert not pf.on

    def test_disable_does_not_load_what_pf_would_not_take(self, pf):
        _switch().enable()
        pf.knows_o = False
        pf.main += ["pass out on en0 all", "pass out on en1 all"]
        before = list(pf.main)
        with pytest.raises(KillSwitchError, match="could not be removed.*Must enable table"):
            _switch().disable()
        assert pf.main == before
        assert pf.anchor == []

    def test_a_refresh_keeps_one_token_and_one_reference(self, pf):
        before = pf.everything()
        _switch().enable()
        _switch(server_host="192.0.2.2").enable()
        assert pf.main.count(PF_REFERENCE) == 1
        assert len(pf.tokens) == 1
        assert any("192.0.2.2" in rule for rule in pf.anchor)
        assert not any("192.0.2.1 " in rule for rule in pf.anchor)
        _switch().disable()
        assert pf.everything() == before

    def test_a_refresh_repairs_what_is_not_in_use(self, pf):
        _switch().enable()
        pf.main, pf.tokens = list(PF_MAIN), []
        _switch().enable()
        assert _switch().status()["state"] == "on"


class TestPfEnableThatFails:
    def _fails(self, pf, text, **settings):
        before = pf.everything()
        with pytest.raises(KillSwitchError, match=text) as error:
            _switch(**settings).enable()
        assert pf.everything() == before
        return str(error.value)

    def test_a_rule_set_that_cannot_be_read(self, pf):
        pf.refuse = lambda command: _mk(1, "", "pfctl: not today") if command == ["-sr"] else None
        self._fails(pf, "not today")
        assert pf.changes() == []

    def test_a_rule_set_that_cannot_be_loaded_again(self, pf):
        pf.main.append("something that -sr shows and -f does not take")
        self._fails(pf, "Nothing was changed.*syntax error")
        assert pf.changes() == []

    def test_a_name_that_is_not_found(self, pf):
        with patch(
            "openconnect_saml.killswitch.socket.getaddrinfo",
            side_effect=socket.gaierror("no such name"),
        ):
            self._fails(pf, "Cannot resolve", server_host="vpn.example.com")
        assert pf.changes() == []

    @pytest.mark.parametrize("refresh", [False, True])
    @pytest.mark.parametrize("step", ["anchor", "main", "switch on"])
    def test_a_step_that_fails(self, pf, step, refresh):
        if refresh:
            _switch(server_host="192.0.2.9").enable()
            pf.main = list(PF_MAIN)
        failed = []

        def once(command):
            wanted = {
                "anchor": command[0] == "-a" and command[-1] == "-" and "-n" not in command,
                "main": _loads_main(command),
                "switch on": command == ["-E"],
            }[step]
            # The anchor is loaded in a second way when the first one fails.
            if wanted and len(failed) < (2 if step == "anchor" else 1):
                failed.append(command)
                return _mk(1, "", "pfctl: not today")
            return None

        pf.refuse = once
        tokens = list(pf.tokens)
        text = self._fails(pf, "not today")
        assert failed
        assert pf.tokens == tokens
        assert "Use of -f" not in text and "/etc/pf.conf for" not in text
        assert ("No rules were left behind" in text) is not refresh
        assert ("there before are back" in text) is refresh

    @pytest.mark.parametrize("refresh", [False, True])
    def test_rules_that_pf_takes_in_no_way(self, pf, refresh):
        if refresh:
            _switch(server_host="192.0.2.9").enable()
        pf.knows_o = pf.loads_all = False
        if refresh:  # the old rules are still there, so only the text tells
            pf.refuse = lambda command: (
                _mk(0, "", PF_OPTIMIZER) if command == [*ANCHOR, "-f", "-"] else None
            )
        text = self._fails(pf, "pf does not use the rules")
        # What each way said, to find out why.
        assert "-o none -R -f -" in text and "usage: pfctl" in text
        assert (
            "Must enable table loading" if refresh else "rules are not there afterwards"
        ) in text
        assert ("there before are back" if refresh else "No rules were left behind") in text

    def test_a_main_rule_set_that_pf_would_not_load(self, pf):
        # Two like rules in it are enough, and the whole rule set would be gone.
        pf.knows_o = False
        pf.main += ["pass out on en0 all", "pass out on en1 all"]
        self._fails(pf, "Nothing was changed.*Must enable table loading")
        assert pf.changes() == []

    def test_a_token_that_is_not_shown(self, pf):
        def no_token(command):
            if command == ["-E"]:
                pf.on_by_hand = True
                return _mk(0, "", "pf enabled")
            if command == ["-d"]:
                pf.on_by_hand = False
                return _mk(0)
            return None

        pf.refuse = no_token
        self._fails(pf, "no token.*pf enabled")

    def test_rules_that_come_back_changed(self, pf):
        def lose_one(command):
            if _loads_main(command) and not pf.refused:
                pf.refused = True
                pf.main = [PF_REFERENCE]
                return _mk(0)
            return None

        pf.refused = False
        pf.refuse = lose_one
        self._fails(pf, "main rule set")

    def test_translation_rules_that_are_gone_are_put_back(self, pf):
        def lose_them(command):
            if _loads_main(command):
                pf.nat = []
            return None

        pf.refuse = lose_them
        self._fails(pf, "translation")

    def test_it_says_when_the_rules_could_not_be_removed_again(self, pf):
        pf.refuse = lambda command: (
            _mk(1, "", "pfctl: not today") if command == ["-E"] or "-F" in command else None
        )
        with pytest.raises(KillSwitchError, match="could not be removed again"):
            _switch().enable()

    @pytest.mark.parametrize("number", range(1, 4))
    @pytest.mark.parametrize("refresh", [False, True])
    def test_ctrl_c(self, pf, number, refresh):
        if refresh:
            _switch(server_host="192.0.2.9").enable()
            pf.main = list(PF_MAIN)
        before = pf.everything(), list(pf.tokens)
        pf.calls.clear()

        def stop(command):
            if len(pf.changes()) == number and pf.changes()[-1] is command:
                raise KeyboardInterrupt

        pf.refuse = stop
        with pytest.raises(KeyboardInterrupt):
            _switch().enable()
        assert (pf.everything(), pf.tokens) == before

    def test_connect_makes_no_connection_then(self, pf):
        from openconnect_saml import app
        from openconnect_saml.config import Config

        pf.refuse = lambda command: _mk(1, "", "pfctl: not today") if command == ["-E"] else None
        args = MagicMock(
            profile_name=None, ks_allow_dns=[], ks_port=443, ks_sudo="sudo", kill_switch=True
        )
        host = MagicMock(vpn_url="https://192.0.2.1")
        bailed = []
        with (
            patch.object(app, "_login", return_value=(MagicMock(), host)),
            patch.object(app.config, "save"),
            patch.object(app, "run_openconnect") as tunnel,
        ):
            args.authenticate = None
            app._login_and_connect(args, Config(), None, bailed.append)
        assert bailed == [29]
        assert not tunnel.called
        assert pf.main == PF_MAIN

    def test_pf_that_stays_off(self, pf):
        pf.refuse = lambda command: {
            "-E": _mk(0, "", "pf enabled\nToken : 5"),
            "-X": _mk(0),
        }.get(command[0])
        self._fails(pf, "pf does not use the rules.*No rules were left behind")

    def test_a_server_without_an_ipv4_address(self, pf):
        found = [(socket.AF_INET6, None, None, "", ("2001:db8::1", 0, 0, 0))]
        with patch("openconnect_saml.killswitch.socket.getaddrinfo", return_value=found):
            self._fails(pf, "vpn.example.com.*no IPv4 address", server_host="vpn.example.com")
        assert pf.changes() == []

    @pytest.mark.parametrize("action", ["enable", "disable"])
    def test_an_error_names_a_way_out_that_needs_none_of_the_failed_steps(self, pf, capsys, action):
        if action == "disable":
            _switch().enable()
        pf.refuse = lambda command: (
            _mk(1, "", "pfctl: not today") if command == ["-E"] or "-F" in command else None
        )
        code, out = _pf_command(action, capsys)
        assert code == 1
        assert "sudo pfctl -d, then sudo pfctl -f /etc/pf.conf" in out

    def test_no_way_out_is_named_when_nothing_was_left_behind(self, pf):
        pf.refuse = lambda command: _mk(1, "", "pfctl: not today") if command == ["-E"] else None
        assert "pf.conf" not in self._fails(pf, "not today")


class TestPfToken:
    def test_a_file_that_cannot_be_written_is_not_a_rule_that_stayed(self, pf, tmp_path):
        before = pf.everything()
        (tmp_path / "file").touch()
        file = tmp_path / "file" / "pf-token"
        with (
            patch("openconnect_saml.killswitch._pf_token_file", return_value=file),
            pytest.raises(KillSwitchError, match="pf-token.*No rules were left behind") as error,
        ):
            _switch().enable()
        assert "removed again" not in str(error.value)
        assert pf.everything() == before

    def test_a_file_that_cannot_be_deleted_does_not_stop_disable(self, pf, capsys):
        _switch().enable()
        file = killswitch._pf_token_file()
        file.unlink()
        file.mkdir()
        code, out = _pf_command("disable", capsys)
        assert code == 0
        assert pf.main == PF_MAIN
        assert "pf-token" in out

    def test_a_refresh_does_not_give_back_the_token_it_has_just_got(self, pf):
        _switch().enable()
        (token,) = pf.tokens
        pf.refuse = lambda command: _mk(0, "", f"Token : {token}") if command == ["-E"] else None
        _switch().enable()
        assert pf.on

    def test_it_is_for_the_user_only(self, pf):
        _switch().enable()
        file = killswitch._pf_token_file()
        assert file.read_text().strip() == pf.tokens[0]
        if os.name == "posix":
            assert file.stat().st_mode & 0o777 == 0o600

    def test_a_file_with_something_else_is_not_used(self, pf, capsys):
        _switch().enable()
        killswitch._pf_token_file().write_text("-d")
        code, out = _pf_command("disable", capsys)
        assert code == 0
        assert ["-X", "-d"] not in pf.calls
        assert "left on" in out

    @pytest.mark.skipif(os.name != "posix", reason="Owners of files")
    def test_with_sudo_the_folder_stays_the_users(self, pf, tmp_path, monkeypatch):
        monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "a" / "b"))
        owner = (tmp_path.stat().st_uid, tmp_path.stat().st_gid)
        given = {}
        with (
            patch("openconnect_saml.killswitch.os.geteuid", return_value=0),
            patch(
                "openconnect_saml.killswitch.os.chown",
                lambda path, user, group: given.update({str(path): (user, group)}),
            ),
        ):
            _switch().enable()
        file = killswitch._pf_token_file()
        assert given == {
            str(path): owner for path in (tmp_path / "a", tmp_path / "a" / "b", file.parent, file)
        }


class TestChainThatBlocksNothing:
    """A chain that is there is not yet a kill switch that is on."""

    def _status(self, capsys):
        args = MagicMock(killswitch_action="status", ks_sudo="sudo", ks_no_ipv6=False)
        return handle_killswitch_command(args), capsys.readouterr().out

    def test_on(self, tables, capsys):
        _switch().enable()
        assert _switch().status()["state"] == "on"
        code, out = self._status(capsys)
        assert code == 0
        assert "Kill-switch: ACTIVE" in out

    def test_without_the_jump(self, tables, capsys):
        _switch().enable()
        tables.jumps = {"iptables": 0, "ip6tables": 0}
        assert _switch().status()["active"] is False
        code, out = self._status(capsys)
        assert code == 30
        assert "traffic is NOT blocked" in out
        assert "ACTIVE" not in out
        assert "killswitch disable" in out

    def test_without_a_rule_that_blocks(self, tables, capsys):
        _switch().enable()
        for rules in tables.rules.values():
            rules.clear()
        code, out = self._status(capsys)
        assert code == 30
        assert "traffic is NOT blocked" in out

    def test_disable_still_removes_such_a_chain(self, tables):
        _switch().enable()
        tables.jumps = {"iptables": 0, "ip6tables": 0}
        _switch().disable()
        assert tables.rules == {"iptables": None, "ip6tables": None}

    @pytest.mark.parametrize("gone", ["chain", "jump"])
    @pytest.mark.parametrize("tool", ["iptables", "ip6tables"])
    def test_only_one_of_the_two_blocks(self, tables, capsys, tool, gone):
        _switch().enable()
        tables.jumps[tool] = 0
        if gone == "chain":
            tables.rules[tool] = None
        code, out = self._status(capsys)
        if (tool, gone) == ("ip6tables", "chain"):
            # As with --ks-no-ipv6, which is asked for.
            assert code == 0
            assert "Kill-switch: ACTIVE" in out
            assert "IPv6 chain: no" in out
            return
        assert code == 30
        assert "Kill-switch: PARTLY ON" in out
        assert "ACTIVE" not in out
        here, other = ("IPv4", "IPv6") if tool == "iptables" else ("IPv6", "IPv4")
        shown = {"chain": "no", "jump": "there, but not in use"}[gone]
        assert f"{here} chain: {shown}\n" in out
        assert f"{other} chain: yes\n" in out

    def test_a_question_about_output_that_fails_is_unknown(self, tables, capsys):
        _switch().enable()
        tables.refuse = lambda command: _mk(4, "", "not today") if "OUTPUT" in command else None
        code, out = self._status(capsys)
        assert code == 28
        assert "not today" in out


class TestOnlyIPv4:
    """Without rules for IPv6 it is on, as asked for, and says what is open."""

    def test_status_says_so(self, tables, capsys):
        _switch(ipv6=False).enable()
        status = _switch().status()
        assert (status["state"], status["active"]) == ("ipv4", True)
        args = MagicMock(killswitch_action="status", ks_sudo="sudo", ks_no_ipv6=False)
        assert handle_killswitch_command(args) == 0
        assert "ACTIVE for IPv4, IPv6 is not blocked" in capsys.readouterr().out

    def test_the_others_say_so(self, tables):
        from openconnect_saml import doctor, tui

        _switch(ipv6=False).enable()
        assert "ACTIVE for IPv4, IPv6 is not blocked" in doctor._check_killswitch_state().message
        state = tui._killswitch_state()
        assert tui._check_killswitch_active(state) is True
        text = tui._killswitch_text({"kill_switch": True, "kill_switch_state": state})
        assert text == "ACTIVE for IPv4, IPv6 is not blocked"

    @pytest.mark.parametrize("no_ipv6", [True, False])
    def test_enable_says_so(self, tables, capsys, no_ipv6):
        args = MagicMock(
            killswitch_action="enable",
            server="192.0.2.1",
            ks_port=443,
            ks_sudo="sudo",
            ks_allow_dns=[],
            ks_no_ipv6=no_ipv6,
        )
        assert handle_killswitch_command(args) == 0
        out = capsys.readouterr().out
        assert ("All non-VPN traffic will be blocked" in out) is not no_ipv6
        assert ("IPv6 traffic is not blocked" in out) is no_ipv6

    def test_on_macos_ipv6_is_blocked_all_the_same(self, pf, capsys):
        args = MagicMock(
            killswitch_action="enable",
            server="192.0.2.1",
            ks_port=443,
            ks_sudo="sudo",
            ks_allow_dns=[],
            ks_no_ipv6=True,
        )
        assert handle_killswitch_command(args) == 0
        assert "All non-VPN traffic will be blocked" in capsys.readouterr().out
        assert _switch().status()["state"] == "on"


class TestNameOfTheServer:
    """The name is looked up before anything is changed."""

    BAD = pytest.mark.parametrize("server", ["vpn..example.com", "https://[::1"])

    @BAD
    def test_a_malformed_name_is_an_error_with_a_message(self, tables, capsys, server):
        args = MagicMock(
            killswitch_action="enable",
            server=server,
            ks_port=443,
            ks_sudo="sudo",
            ks_allow_dns=[],
            ks_no_ipv6=False,
        )
        assert handle_killswitch_command(args) == 1
        out = capsys.readouterr().out
        assert "Error: Cannot resolve VPN server" in out
        assert server in out

    @BAD
    def test_a_refresh_with_one_changes_nothing(self, tables, server):
        _switch().enable()
        tables.calls.clear()
        with pytest.raises(KillSwitchError, match="were there before are back, and in use"):
            _switch(server_host=server).enable()
        assert _changes(tables) == []

    @BAD
    def test_the_same_for_pf(self, pf, server):
        _switch().enable()
        pf.calls.clear()
        with pytest.raises(KillSwitchError, match="Cannot resolve"):
            _switch(server_host=server).enable()
        assert pf.changes() == []

    @pytest.mark.parametrize("error", [socket.gaierror("no such name"), KeyboardInterrupt])
    def test_the_rules_stay_while_the_name_is_looked_up(self, tables, error):
        _switch().enable()
        tables.calls.clear()
        with (
            patch("openconnect_saml.killswitch.socket.getaddrinfo", side_effect=error),
            pytest.raises((KillSwitchError, KeyboardInterrupt)),
        ):
            _switch(server_host="vpn.example.com").enable()
        assert _changes(tables) == []


class TestQuestions:
    """Questions are asked often, as by ``status --watch``."""

    def test_they_are_few(self, tables):
        _switch().status()
        assert len(tables.calls) == 2
        _switch().enable()
        tables.calls.clear()
        assert _switch().status()["rules"]
        assert len(tables.calls) == 4

    @pytest.mark.parametrize("system", ["tables", "pf"])
    def test_they_are_not_in_the_log(self, system, request):
        request.getfixturevalue(system)
        _switch().enable()
        with capture_logs() as logs:
            _switch().status()
        assert logs == []

    def test_changes_are_in_the_log(self, tables):
        with capture_logs() as logs:
            _switch().enable()
        assert ["sudo", "iptables", "-N", CHAIN_NAME] in [entry.get("cmd") for entry in logs]


class TestFailureWithoutText:
    """Only exit code 1 without a text is what iptables says for "no chain"."""

    @pytest.mark.parametrize("code", [2, 4, 127, -9])
    def test_it_is_not_off(self, tables, code):
        tables.refuse = lambda command: _mk(code)
        with pytest.raises(KillSwitchError, match=f"exit {code}"):
            _switch().status()
        with pytest.raises(KillSwitchError, match="find out"):
            _switch().disable()

    def test_exit_code_1_is_no_chain(self, tables):
        tables.refuse = lambda command: _mk(1)
        assert _switch().status()["state"] == "off"


class TestCtrlCWhileItIsSetUp:
    """Ctrl-C at any step leaves the rules as they were."""

    def _stop_at(self, number):
        """Ctrl-C at the command with this number that changes something."""
        seen = []

        def refuse(command):
            if command[1] not in ("-nL", "-S"):
                seen.append(command)
                if len(seen) == number:
                    raise KeyboardInterrupt
            return None

        return refuse

    @pytest.mark.parametrize("number", range(1, 35))
    def test_a_refresh(self, tables, number):
        _switch().enable()
        before = {name: list(rules) for name, rules in tables.rules.items()}
        tables.refuse = self._stop_at(number)
        with pytest.raises(KeyboardInterrupt):
            _switch(dns_servers=["192.0.2.53", "2001:db8::53"]).enable()
        assert tables.rules == before
        assert tables.jumps == {"iptables": 1, "ip6tables": 1}

    @pytest.mark.parametrize("number", range(1, 20))
    def test_the_first_time(self, tables, number):
        tables.refuse = self._stop_at(number)
        with pytest.raises(KeyboardInterrupt):
            _switch().enable()
        assert tables.rules == {"iptables": None, "ip6tables": None}
        assert tables.jumps == {"iptables": 0, "ip6tables": 0}


class TestQuestionsThatMustNotPrompt:
    """doctor and the status lines ask in the background: no password prompt."""

    def _asked(self, tool, **settings):
        asked = []

        def run(command, **_):
            asked.append(command)
            return _mk(1, "", f"{tool}: a password is required")

        with (
            patch("openconnect_saml.killswitch.platform.system", return_value="Linux"),
            patch(
                "openconnect_saml.killswitch.shutil.which",
                lambda name, path=None: f"/usr/bin/{name}",
            ),
            patch("openconnect_saml.killswitch.subprocess.run", run),
            pytest.raises(KillSwitchError) as error,
        ):
            _switch(sudo=tool, **settings).status()
        return asked, str(error.value)

    @pytest.mark.parametrize("tool", ["sudo", "doas"])
    def test_sudo_and_doas_get_n(self, tool):
        asked, error = self._asked(tool, prompt=False)
        assert asked[0][:3] == [f"/usr/bin/{tool}", "-n", "iptables"]
        assert "password" in error.split("is required")[1]

    def test_another_tool_gets_no_option(self):
        asked, _ = self._asked("run0", prompt=False)
        assert asked[0][:2] == ["/usr/bin/run0", "iptables"]

    def test_a_command_of_the_user_may_prompt(self):
        asked, _ = self._asked("sudo")
        assert asked[0][:2] == ["/usr/bin/sudo", "iptables"]

    def test_doctor_and_the_status_do_not_prompt(self):
        from openconnect_saml import doctor, tui

        made = []

        def switch(config):
            made.append(config)
            return MagicMock(status=lambda: {"state": "off"})

        with (
            patch("openconnect_saml.killswitch.KillSwitch", switch),
            patch("openconnect_saml.doctor.platform.system", return_value="Linux"),
            patch("openconnect_saml.doctor.shutil.which", lambda tool, path=None: tool),
        ):
            doctor._check_killswitch_state()
            tui._killswitch_state()
        assert [config.prompt for config in made] == [False, False]


@pytest.mark.parametrize("action", ["enable", "disable", "status"])
def test_a_sudo_tool_that_is_not_there_ends_with_a_message(capsys, action):
    args = MagicMock(killswitch_action=action, server="192.0.2.1", ks_sudo="no-such-tool")
    assert handle_killswitch_command(args) == 1
    assert "'no-such-tool' not found" in capsys.readouterr().out
