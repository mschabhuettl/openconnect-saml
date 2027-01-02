"""The host scan script on Windows, which starts only programs by itself.

What is given to ``subprocess`` is checked everywhere. What a script then
receives is checked with real scripts, on Windows only.
"""

import json
import ntpath
import os
import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
import requests
import structlog

from openconnect_saml import host_scan
from openconnect_saml.host_scan import HostScan, HostScanError, run_host_scan

windows_only = pytest.mark.skipif(sys.platform != "win32", reason="starts scripts of Windows")

TICKET = "TICKET0123"
TOKEN = "TOKEN-do-not-log-4567"
PIN = "q+/0Zm9vYmFyYmF6cXV4cXV1eGNvcmdlZ3JhdWx0Zz0="
# What the script receives, as test_host_scan.py checks it for a direct start
ARGUMENTS = [
    "",
    "-ticket",
    f'"{TICKET}"',
    "-stub",
    '"0"',
    "-group",
    '"Some group"',
    "-certhash",
    '"900150983CD24FB0D6963F7D28E17F72:"',
    "-url",
    '"https://vpn.example.com:8443/CACHE"',
    "-langselen",
]
SECRETS = (TICKET, TOKEN)


def scan(script, ticket=TICKET, token=TOKEN, group="Some group", base="/CACHE"):
    """Run *script* for a scan. The gateway has the result at the first question."""
    session = MagicMock(cookies=requests.Session().cookies)
    session.get.return_value.is_redirect = True
    with (
        patch.object(host_scan, "server_certificate", return_value=b"abc"),
        patch.object(host_scan, "_public_key_pin", return_value=PIN),
        pytest.raises(StopIteration),
    ):
        # Without an event loop: Windows needs the real SystemRoot for one,
        # and there is no wait here.
        run_host_scan(
            session,
            "https://vpn.example.com:8443/",
            HostScan(ticket, token, base, "/wait"),
            str(script),
            MagicMock(),
            group=group,
        ).send(None)


@pytest.fixture
def system32(tmp_path, monkeypatch):
    """A Windows with its two interpreters, and without PowerShell 7."""
    system = tmp_path / "Windows" / "System32"
    powershell = system / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    powershell.parent.mkdir(parents=True)
    powershell.touch()
    (system / "cmd.exe").touch()
    monkeypatch.setenv("SYSTEMROOT", str(tmp_path / "Windows"))
    monkeypatch.setattr(host_scan, "sys", SimpleNamespace(platform="win32", stderr=sys.stderr))
    monkeypatch.setattr(host_scan.shutil, "which", lambda name: None)
    return system


def made(tmp_path, name):
    script = tmp_path / name
    script.touch()
    return str(script)


def started(script, arguments=ARGUMENTS, token=TOKEN, host="vpn.example.com"):
    return host_scan._to_start(
        [str(script), *arguments], {"CSD_TOKEN": token, "CSD_HOSTNAME": host}
    )


def with_value(option, value):
    arguments = list(ARGUMENTS)
    arguments[arguments.index(option) + 1] = f'"{value}"'
    return arguments


@pytest.mark.parametrize("name", ["scan.ps1", "SCAN.PS1", "with space.Ps1"])
def test_a_ps1_file_goes_through_powershell(system32, tmp_path, name):
    script = made(tmp_path, name)
    powershell = str(system32 / "WindowsPowerShell" / "v1.0" / "powershell.exe")
    assert started(script) == [
        powershell,
        "-NoProfile",
        "-NonInteractive",
        "-File",
        script,
        *ARGUMENTS,
    ]


@pytest.mark.parametrize("name", ["scan.cmd", "scan.bat", "scan.Cmd", "SCAN.BAT", "a (b) c.cmd"])
def test_a_batch_file_goes_through_cmd_with_the_values_in_quotes(system32, tmp_path, name):
    script = made(tmp_path, name)
    assert started(script) == (
        f'"{system32 / "cmd.exe"}" /d /e:on /v:off /s /c ""{script}" "" '
        f'-ticket "{TICKET}" -stub "0" -group "Some group" '
        '-certhash "900150983CD24FB0D6963F7D28E17F72:" '
        '-url "https://vpn.example.com:8443/CACHE" -langselen"'
    )


# Windows takes each of these for a batch file, and Python finds no such ending.
@pytest.mark.parametrize(
    "name", [".cmd", ".CMD", ".bat", "..bat", "x.cmd.", "x.cmd ", "x.cmd. .", "X.BAT .."]
)
def test_a_batch_file_with_an_unusual_name_goes_through_cmd_as_well(system32, tmp_path, name):
    script = made(tmp_path, name)
    line = f'"{system32 / "cmd.exe"}" /d /e:on /v:off /s /c ""{script}" "" -ticket '
    assert isinstance(started(script), str) and started(script).startswith(line)
    with pytest.raises(HostScanError, match="batch file.*-group"):
        started(script, with_value("-group", "a&b"))


@pytest.mark.parametrize(
    ("name", "kind"),
    [
        ("x.cmd/.", ".cmd"),
        ("x.cmd\\.", ".cmd"),
        ("x.BAT\\.\\", ".bat"),
        ("x.cmd\\sub\\..", ".cmd"),
        ("C:\\a\\x.ps1/sub/..", ".ps1"),
        ("x.cmd\\scan.exe", ""),
    ],
)
def test_the_kind_is_that_of_the_file_the_path_ends_at(name, kind):
    with patch.object(host_scan.os, "path", ntpath):
        assert host_scan.script_kind(name) == kind


@pytest.mark.parametrize(
    "name", ["scan.exe", "scan", "scan.ps1.exe", "scan.py", "cmd", "a.cmd.exe"]
)
def test_any_other_file_is_started_directly_on_windows(system32, tmp_path, name):
    script = made(tmp_path, name)
    assert started(script) == [script, *ARGUMENTS]


@pytest.mark.parametrize("platform", ["linux", "darwin"])
@pytest.mark.parametrize("name", ["scan.ps1", "scan.cmd", "scan.bat"])
def test_elsewhere_every_file_is_started_directly(system32, tmp_path, platform, name):
    script = made(tmp_path, name)
    with patch.object(host_scan.sys, "platform", platform):
        assert started(script, with_value("-group", "a&b%c%")) == [
            script,
            *with_value("-group", "a&b%c%"),
        ]


@pytest.mark.parametrize("name", ["pwsh.exe", "pwsh.EXE"])
def test_powershell_7_is_taken_only_if_there_is_no_windows_powershell(
    system32, tmp_path, monkeypatch, name
):
    script = made(tmp_path, "scan.ps1")
    pwsh = str(tmp_path / name)
    monkeypatch.setattr(host_scan.shutil, "which", {"pwsh.exe": pwsh}.get)
    assert started(script)[0].endswith("powershell.exe")
    (system32 / "WindowsPowerShell" / "v1.0" / "powershell.exe").unlink()
    assert started(script)[:5] == [pwsh, "-NoProfile", "-NonInteractive", "-File", script]


@pytest.mark.parametrize(
    "found",
    [
        None,
        os.path.join(".", "pwsh.EXE"),
        os.path.abspath("pwsh.cmd"),
        os.path.abspath("pwsh.exe.cmd"),
    ],
    ids=["none", "current directory", "pwsh.cmd", "pwsh.exe.cmd"],
)
def test_without_powershell_the_scan_ends(system32, tmp_path, monkeypatch, found):
    # A pwsh in the current directory is not the installed one, and a batch
    # file of that name would hand the values to cmd.exe.
    monkeypatch.setattr(host_scan.shutil, "which", lambda name: found)
    (system32 / "WindowsPowerShell" / "v1.0" / "powershell.exe").unlink()
    with pytest.raises(HostScanError, match="PowerShell was not found"):
        started(made(tmp_path, "scan.ps1"))


def test_without_cmd_the_scan_ends(system32, tmp_path):
    (system32 / "cmd.exe").unlink()
    with pytest.raises(HostScanError, match="cmd.exe was not found"):
        started(made(tmp_path, "scan.cmd"))


@pytest.mark.parametrize(
    ("name", "program"), [("scan.ps1", "powershell.exe"), ("scan.cmd", "cmd.exe")]
)
def test_an_empty_systemroot_counts_as_none(system32, monkeypatch, name, program):
    monkeypatch.setenv("SYSTEMROOT", "")
    with patch.object(host_scan.os.path, "isfile", return_value=True):
        command = started(f"/scripts/{name}")
    first = command[0] if isinstance(command, list) else command.split('"')[1]
    assert first.startswith(os.path.join("C:\\Windows", "System32")) and first.endswith(program)


@pytest.mark.parametrize("name", ["missing.ps1", "missing.cmd"])
def test_a_script_that_is_not_there_ends_the_scan(system32, tmp_path, name):
    # The interpreter would start and end with a code of its own.
    with pytest.raises(HostScanError, match="Could not run the host scan script .*no such file"):
        started(tmp_path / name)


REFUSED = list("&|<>^%!()\"'`*?;,@#$~\\{}") + ["\n", "\r", "\t", "\0", "\x1a", "\u00fc", "\uff02"]


@pytest.mark.parametrize("sign", REFUSED, ids=ascii)
def test_a_batch_file_gets_no_value_with_a_sign_cmd_may_act_on(system32, tmp_path, sign):
    script = made(tmp_path, "scan.cmd")
    for option in ("-ticket", "-group", "-certhash", "-url"):
        for value in (f"SEC{sign}RET", f"{sign}SECRET", f"SECRET{sign}"):
            with pytest.raises(HostScanError, match=f"batch file.*{option}") as caught:
                started(script, with_value(option, value))
            assert "SEC" not in str(caught.value) and TICKET not in str(caught.value)
    # A batch file puts these into its own lines with %CSD_TOKEN%.
    for given, name in (("token", "CSD_TOKEN"), ("host", "CSD_HOSTNAME")):
        for value in (f"SEC{sign}RET", f"{sign}SECRET{sign}"):
            with pytest.raises(HostScanError, match=f"batch file.*{name}") as caught:
                started(script, **{given: value})
            assert "SEC" not in str(caught.value)


@pytest.mark.parametrize("sign", list("&|<>^%!()\"'") + ["\n"], ids=ascii)
def test_powershell_gets_such_a_value_as_it_is(system32, tmp_path, sign):
    arguments = with_value("-group", f"a{sign}b")
    assert started(made(tmp_path, "scan.ps1"), arguments)[5:] == arguments


@pytest.mark.parametrize(
    ("option", "value"),
    [
        ("-ticket", "4C1A8A7C0B2D"),
        ("-ticket", "ab+/cd=="),
        ("-group", ""),
        ("-group", "Staff_VPN-2.0 test"),
        ("-certhash", ":"),
        ("-url", "https://[2001:db8::1]:8443/+CSCOE+/sdesktop"),
    ],
)
def test_a_batch_file_gets_the_usual_values(system32, tmp_path, option, value):
    line = started(made(tmp_path, "scan.bat"), with_value(option, value))
    assert f' {option} "{value}" ' in line


@pytest.mark.parametrize("sign", list('%&^!"<>|') + ["\n", "\r"], ids=ascii)
def test_a_path_with_a_sign_cmd_may_act_on_is_refused_for_a_batch_file(system32, sign):
    path = f"/scripts{sign}x/scan.cmd"
    with (
        patch.object(host_scan.os.path, "isfile", return_value=True),
        pytest.raises(HostScanError, match="path"),
    ):
        started(path)


def test_a_batch_file_gets_no_line_that_is_too_long_for_cmd(system32, tmp_path):
    script = made(tmp_path, "scan.cmd")
    room = 8191 - len(started(script, with_value("-ticket", "")))
    assert len(started(script, with_value("-ticket", "A" * room))) == 8191
    with pytest.raises(HostScanError, match="batch file.*too long") as caught:
        started(script, with_value("-ticket", "A" * (room + 1)))
    assert "AAA" not in str(caught.value)


def test_the_scan_starts_what_was_made_for_the_script(system32, tmp_path):
    script = made(tmp_path, "scan.cmd")
    with patch.object(host_scan.subprocess, "run") as run:
        run.return_value.returncode = 0
        scan(script)
    assert run.call_args.args == (started(script),)
    assert not run.call_args.kwargs.get("shell")
    env = run.call_args.kwargs["env"]
    assert env["CSD_TOKEN"] == TOKEN
    assert env["CSD_HOSTNAME"] == "vpn.example.com:8443"
    assert env["CSD_SHA256"] == PIN


@pytest.mark.parametrize("name", ["scan.ps1", "scan.cmd"])
@pytest.mark.parametrize(
    "error",
    [
        subprocess.TimeoutExpired(["x", TICKET], 1),
        OSError(8, "not a program", TICKET),
    ],
    ids=["too long", "cannot start"],
)
def test_no_error_of_an_interpreter_names_the_ticket(system32, tmp_path, name, error):
    script = made(tmp_path, name)
    with (
        structlog.testing.capture_logs() as logs,
        patch.object(host_scan.subprocess, "run", side_effect=error),
        pytest.raises(HostScanError) as caught,
    ):
        scan(script)
    assert caught.value.__cause__ is None and caught.value.__suppress_context__
    for secret in SECRETS:
        assert secret not in str(caught.value) and secret not in repr(logs)


# From here on real scripts. Each writes its arguments and the variables into
# files beside itself, one in a line, and ends with the code 3.

PS1 = """\
[IO.File]::WriteAllLines("$PSScriptRoot\\arguments.txt", [string[]]$args)
$found = @($env:CSD_TOKEN, $env:CSD_HOSTNAME, $env:CSD_SHA256)
[IO.File]::WriteAllLines("$PSScriptRoot\\variables.txt", [string[]]$found)
exit 3
"""
# One argument more than there should be, to see that the line ends there.
BATCH = (
    '@echo off\nset "here=%~dp0"\n'
    + '>>"%here%arguments.txt" echo [%1]\nshift\n' * (len(ARGUMENTS) + 1)
    + """\
>>"%here%variables.txt" echo %CSD_TOKEN%
>>"%here%variables.txt" echo %CSD_HOSTNAME%
>>"%here%variables.txt" echo %CSD_SHA256%
exit /b 3
"""
)


def written(folder, name):
    script = folder / name
    text = PS1 if name.endswith(".ps1") else BATCH
    script.write_text(text, encoding="ascii", newline="\r\n")
    return script


@windows_only
def test_a_program_gets_these_arguments_from_a_direct_start():
    code = "import json, sys; print(json.dumps(sys.argv[1:]))"
    done = subprocess.run([sys.executable, "-c", code, *ARGUMENTS], capture_output=True, text=True)
    assert json.loads(done.stdout) == ARGUMENTS


@windows_only
@pytest.mark.parametrize("name", ["scan.ps1", "scan.cmd", "scan.bat"])
def test_a_real_script_gets_the_arguments_and_the_variables(tmp_path, name, capfd):
    folder = tmp_path / "scan scripts (test)"
    folder.mkdir()
    with structlog.testing.capture_logs() as logs:
        scan(written(folder, name))
    arguments = folder / "arguments.txt"
    # PowerShell says here if the execution policy of this machine blocks it.
    assert arguments.exists(), f"the script did not run: {capfd.readouterr().err} {logs}"
    expected = ARGUMENTS
    if not name.endswith(".ps1"):
        # A batch file sees an empty argument as its two quotes.
        expected = [f"[{argument}]" for argument in ['""', *ARGUMENTS[1:], ""]]
    assert arguments.read_text("utf-8").splitlines() == expected
    variables = (folder / "variables.txt").read_text("utf-8").splitlines()
    assert variables == [TOKEN, "vpn.example.com:8443", PIN]
    assert [line["status"] for line in logs if "status" in line] == [3]


@windows_only
@pytest.mark.parametrize(
    "hostile",
    [
        {"ticket": "a&echo.pwned>pwned.txt"},
        {"token": "a&echo.pwned>pwned.txt"},
        {"group": 'a" & echo pwned>pwned.txt & "'},
        {"base": '/a"&echo.pwned>pwned.txt&"'},
    ],
    ids=lambda hostile: next(iter(hostile)),
)
def test_a_hostile_value_runs_nothing_in_a_real_batch_file(tmp_path, monkeypatch, hostile):
    monkeypatch.chdir(tmp_path)
    script = written(tmp_path, "scan.cmd")
    with pytest.raises(HostScanError, match="batch file"):
        scan(script, **hostile)
    assert [path.name for path in tmp_path.iterdir()] == ["scan.cmd"]


@windows_only
def test_powershell_gives_a_hostile_value_to_a_real_script_as_it_is(tmp_path, monkeypatch, capfd):
    monkeypatch.chdir(tmp_path)
    group = """a" & echo b>pwned.txt; $(1+1) 'c' %TEMP% ^| `d"""
    scan(written(tmp_path, "scan.ps1"), group=group)
    arguments = tmp_path / "arguments.txt"
    assert arguments.exists(), f"the script did not run: {capfd.readouterr().err}"
    assert arguments.read_text("utf-8").splitlines() == with_value("-group", group)
    assert not (tmp_path / "pwned.txt").exists()
