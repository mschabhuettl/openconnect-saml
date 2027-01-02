"""The kill switch with real ``iptables`` and ``ip6tables``.

Only for a private network namespace, where the rules reach nothing else, and
only as root. Skipped without ``OPENCONNECT_SAML_NETNS=1``; with it, anything
else than that is a failure. To run it:

    sudo unshare -n env OPENCONNECT_SAML_NETNS=1 "PATH=$PATH:/usr/sbin:/sbin" \\
        "$(command -v python)" -B -m pytest -p no:cacheprovider \\
        tests/integration/test_killswitch_real_rules.py
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys

import pytest

from openconnect_saml import app, killswitch
from openconnect_saml.killswitch import CHAIN_NAME, KillSwitch, KillSwitchConfig, KillSwitchError

TOOLS = ("iptables", "ip6tables")
JUMP = f"-A OUTPUT -j {CHAIN_NAME}"
# For documentation (RFC 5737 and RFC 3849): no name is looked up.
SERVER = "192.0.2.1"


def _tool(name, *args):
    path = shutil.which(name, path="/usr/local/sbin:/usr/sbin:/sbin:/usr/bin")
    return subprocess.run([path, *args], capture_output=True, text=True, check=True).stdout


def _rules():
    return {name: _tool(name, "-S").splitlines() for name in TOOLS}


@pytest.fixture(scope="module", autouse=True)
def namespace():
    """The variable alone is not enough: this must not be the host's network."""
    if not os.environ.get("OPENCONNECT_SAML_NETNS"):
        pytest.skip("Only with OPENCONNECT_SAML_NETNS=1 in a private network namespace")
    if sys.platform != "linux" or os.geteuid() != 0:
        pytest.fail("Not root on Linux")
    if os.readlink("/proc/self/ns/net") == os.readlink("/proc/1/ns/net"):
        pytest.fail("Not in a network namespace of its own")


@pytest.fixture(autouse=True)
def _no_real_firewall():
    """In the place of the one in ``tests/conftest.py``: here it is the real one."""


@pytest.fixture(autouse=True)
def empty(namespace):
    """The rules of the namespace. There must be none before a test, so that
    nothing but what the test put in is removed after it."""
    rules = _rules()
    if any(not line.startswith("-P ") for lines in rules.values() for line in lines):
        pytest.fail(f"There are rules already: {rules}")
    yield rules
    for name in TOOLS:
        _tool(name, "-F")
        _tool(name, "-X")


def _switch(**settings):
    return KillSwitch(KillSwitchConfig(**{"server_host": SERVER, "sudo": "", **settings}))


def _command(action, sudo=""):
    return killswitch.handle_killswitch_command(
        argparse.Namespace(killswitch_action=action, server=SERVER, ks_sudo=sudo)
    )


def _script(path, text):
    path.write_text(f"#!/bin/sh\n{text}\n")
    path.chmod(0o755)
    return str(path)


@pytest.fixture
def own_tools(monkeypatch, tmp_path):
    """A folder that is the only one where the program finds its tools."""
    folder = tmp_path / "tools"
    folder.mkdir()
    (folder / "iptables").symlink_to(shutil.which("iptables", path="/usr/sbin:/sbin"))
    monkeypatch.setenv("PATH", str(folder))
    monkeypatch.setattr(killswitch, "_SBIN", str(folder))
    return folder


def _ip6tables_that_refuses(folder, word):
    real = shutil.which("ip6tables", path="/usr/sbin:/sbin")
    _script(
        folder / "ip6tables",
        f'case "$*" in *{word}*) echo "not today" >&2; exit 4;; esac\nexec {real} "$@"',
    )


def test_on_and_off(empty, capsys):
    assert _command("status") == 0
    assert "Kill-switch: inactive" in capsys.readouterr().out

    assert _command("enable") == 0
    for lines in _rules().values():
        assert f"-N {CHAIN_NAME}" in lines
        assert lines.count(JUMP) == 1
        assert [line for line in lines if line.startswith(f"-A {CHAIN_NAME} -j REJECT")]
    assert (
        f"-A {CHAIN_NAME} -d {SERVER}/32 -p tcp -m tcp --dport 443 -j ACCEPT"
        in (_rules()["iptables"])
    )
    capsys.readouterr()
    assert _command("status") == 0
    out = capsys.readouterr().out
    assert "Kill-switch: ACTIVE" in out
    assert "IPv4 chain: yes" in out
    assert "IPv6 chain: yes" in out

    assert _command("disable") == 0
    assert _rules() == empty
    capsys.readouterr()
    assert _command("status") == 0
    assert "Kill-switch: inactive" in capsys.readouterr().out

    # Once more, with nothing there.
    assert _command("disable") == 0
    assert _rules() == empty


def test_a_refresh_gives_the_same_rules():
    _switch().enable()
    before = _rules()
    _switch().enable()
    assert _rules() == before


def test_the_tools_are_found_without_sbin_on_the_path(monkeypatch, empty):
    monkeypatch.setenv("PATH", "/usr/bin:/bin")
    _switch().enable()
    assert _switch().is_active() is True
    _switch().disable()
    assert _rules() == empty


def test_a_jump_that_is_there_twice_is_removed(empty):
    _switch().enable()
    _tool("iptables", "-I", "OUTPUT", "1", "-j", CHAIN_NAME)
    _switch().disable()
    assert _rules() == empty


def test_disable_fails_when_the_chain_stays(capsys):
    _switch().enable()
    # iptables does not delete a chain that another one still jumps to.
    _tool("iptables", "-N", "OTHER")
    _tool("iptables", "-A", "OTHER", "-j", CHAIN_NAME)
    assert _command("disable") == 1
    out = capsys.readouterr().out
    assert "could not be removed" in out
    assert "Kill-switch disabled" not in out
    assert f"-N {CHAIN_NAME}" in _rules()["iptables"]
    assert f"-N {CHAIN_NAME}" not in _rules()["ip6tables"]


def test_status_is_unknown_when_it_cannot_ask(tmp_path, capsys):
    _switch().enable()
    sudo = _script(tmp_path / "sudo", 'echo "sudo: a password is required" >&2\nexit 1')
    assert _command("status", sudo=sudo) == killswitch.EXIT_UNKNOWN
    out = capsys.readouterr().out
    assert "Kill-switch: unknown" in out
    assert "a password is required" in out
    with pytest.raises(KillSwitchError, match="find out"):
        _switch(sudo=sudo).is_active()


def test_enable_without_ip6tables_changes_nothing(own_tools, empty):
    with pytest.raises(KillSwitchError, match="--ks-no-ipv6"):
        _switch().enable()
    assert _rules() == empty

    _switch(ipv6=False).enable()
    before = _rules()
    assert JUMP in before["iptables"]
    with pytest.raises(KillSwitchError, match="--ks-no-ipv6"):
        _switch().enable()
    assert _rules() == before


def test_enable_that_fails_half_way_leaves_no_rules(own_tools, empty):
    _ip6tables_that_refuses(own_tools, "REJECT")
    with pytest.raises(KillSwitchError, match="not today.*No rules were left behind"):
        _switch().enable()
    assert _rules() == empty


def test_a_refresh_that_fails_half_way_puts_the_old_rules_back(own_tools):
    _ip6tables_that_refuses(own_tools, "2001:db8::54")
    _switch(dns_servers=["192.0.2.53", "2001:db8::53"], allow_lan=True).enable()
    before = _rules()
    with pytest.raises(KillSwitchError, match="not today.*were there before are back"):
        _switch(dns_servers=["192.0.2.54", "2001:db8::54"]).enable()
    assert _rules() == before


def _status(capsys):
    capsys.readouterr()
    code = _command("status")
    return code, capsys.readouterr().out


@pytest.mark.parametrize(
    "broken",
    [
        [("-F",)],  # what another program does that flushes the firewall
        [("-D", "OUTPUT", "-j", CHAIN_NAME)],
        [("-F", CHAIN_NAME)],
    ],
    ids=["all flushed", "no jump", "empty chain"],
)
def test_rules_that_block_nothing_are_not_active(capsys, empty, broken):
    _switch().enable()
    for name in TOOLS:
        for command in broken:
            _tool(name, *command)
    code, out = _status(capsys)
    assert code == killswitch.EXIT_NOT_BLOCKING
    assert "Kill-switch: NOT IN USE" in out
    assert "ACTIVE" not in out
    _switch().disable()
    assert _rules() == empty


def test_only_the_rules_for_ipv4_are_there(capsys):
    _switch(ipv6=False).enable()
    code, out = _status(capsys)
    assert code == 0
    assert "Kill-switch: ACTIVE for IPv4, IPv6 is not blocked" in out


def test_rules_for_ipv6_that_are_gone_are_set_up_again_before_the_next_attempt():
    switch = _switch()
    switch.enable()
    before = _rules()
    for command in (("-D", "OUTPUT", "-j", CHAIN_NAME), ("-F", CHAIN_NAME), ("-X", CHAIN_NAME)):
        _tool("ip6tables", *command)
    assert app._keep_killswitch(switch) is None
    assert _rules() == before


def test_only_the_rules_for_ipv6_are_left(capsys):
    _switch().enable()
    _switch(ipv6=False).disable()
    code, out = _status(capsys)
    assert code == killswitch.EXIT_NOT_BLOCKING
    assert "Kill-switch: PARTLY ON" in out
    assert "IPv4 chain: no" in out
    assert "IPv6 chain: yes" in out


def test_ctrl_c_during_a_refresh_puts_the_old_rules_back(monkeypatch):
    _switch(dns_servers=["192.0.2.53"]).enable()
    before = _rules()
    install = KillSwitch._install_chain

    def stopped(self, tool, server_ips):
        if tool == "ip6tables":
            raise KeyboardInterrupt
        install(self, tool, server_ips)

    monkeypatch.setattr(KillSwitch, "_install_chain", stopped)
    with pytest.raises(KeyboardInterrupt):
        _switch(dns_servers=["192.0.2.54"]).enable()
    assert _rules() == before
