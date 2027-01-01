"""Tests for the iptables kill-switch."""

from __future__ import annotations

import platform
import socket
import subprocess
from unittest.mock import MagicMock, patch

import pytest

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
        command = command[command.index("sudo") + 1 :] if "sudo" in command else command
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
        assert code == 0
        assert "Kill-switch: ACTIVE" in out
        assert "IPv4 chain: yes" in out
        assert "IPv6 chain: unknown" in out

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


class TestPfThatFails:
    """The same for pf. Only with answers made up here: not tried on a Mac."""

    @pytest.fixture
    def pf(self):
        """Gives the answers in turn, the last one again and again."""
        answers, calls = [], []

        def run(command, **_):
            calls.append(command)
            return answers.pop(0) if len(answers) > 1 else answers[0]

        with (
            patch("openconnect_saml.killswitch.platform.system", return_value="Darwin"),
            patch("openconnect_saml.killswitch.shutil.which", lambda tool, path=None: tool),
            patch("openconnect_saml.killswitch.subprocess.run", run),
        ):
            yield MagicMock(answers=answers, calls=calls)

    def test_status_is_unknown_when_the_question_fails(self, pf, capsys):
        pf.answers.append(_mk(1, "", "pfctl: /dev/pf: Permission denied"))
        args = MagicMock(killswitch_action="status", ks_sudo="sudo", ks_no_ipv6=False)
        assert handle_killswitch_command(args) == 28
        out = capsys.readouterr().out
        assert "Kill-switch: unknown  (pf)" in out
        assert "Permission denied" in out

    def test_is_active_raises_when_the_question_fails(self, pf):
        pf.answers.append(_mk(1, "", "sudo: a password is required"))
        with pytest.raises(KillSwitchError, match="find out"):
            _switch().is_active()

    @pytest.mark.parametrize("code", [1, 2, -9])
    def test_a_failure_without_a_text_is_not_off(self, pf, code):
        pf.answers.append(_mk(code))
        with pytest.raises(KillSwitchError, match=f"exit {code}"):
            _switch().status()

    def test_no_anchor_is_inactive(self, pf):
        pf.answers.append(_mk(1, "", "pfctl: Anchor or Ruleset does not exist."))
        assert _switch().is_active() is False
        assert _switch().status()["active"] is False
        _switch().disable()

    def test_disable_fails_when_the_question_fails(self, pf):
        pf.answers.append(_mk(1, "", "sudo: a password is required"))
        with pytest.raises(KillSwitchError, match="find out"):
            _switch().disable()
        _switch().disable(silent=True)

    def test_disable_fails_when_the_rules_stay(self, pf):
        rules = _mk(0, "block return-icmp out all\n")
        pf.answers.extend([rules, _mk(1, "", "pfctl: Operation not permitted"), rules])
        with pytest.raises(KillSwitchError, match="could not be removed.*not permitted"):
            _switch().disable()

    def test_disable_checks_that_the_rules_are_gone(self, pf):
        pf.answers.extend([_mk(0, "block return-icmp out all\n"), _mk(0), _mk(0)])
        _switch().disable()
        assert [command[-2:] for command in pf.calls] == [
            ["openconnect-saml-killswitch", "-sr"],
            ["-F", "all"],
            ["openconnect-saml-killswitch", "-sr"],
        ]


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
