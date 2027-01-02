import platform
import re
import shlex
import subprocess
import sys
from unittest.mock import MagicMock, patch

import pytest

from openconnect_saml.app import run_openconnect
from openconnect_saml.config import HostProfile


@patch("subprocess.Popen")
@patch("os.name", "nt")
def test_run_openconnect_windows(mock_popen):
    auth_info = MagicMock()
    auth_info.session_token = "session_token"
    auth_info.server_cert_hash = "server_cert_hash"
    host = HostProfile("server", "group", "name")
    proxy = None
    version = "4.7.00136"
    args = []

    # Mock ctypes.windll for non-Windows platforms
    mock_ctypes = MagicMock()
    mock_ctypes.windll.shell32.IsUserAnAdmin.return_value = True
    with patch.dict(sys.modules, {"ctypes": mock_ctypes}):
        run_openconnect(auth_info, host, proxy, version, args)

    openconnect_args = [
        "openconnect",
        "--useragent",
        f"AnyConnect Win {version}",
        "--version-string",
        version,
        "--cookie-on-stdin",
        "--servercert",
        auth_info.server_cert_hash,
        *args,
        host.vpn_url,
    ]
    expected_command = ["powershell.exe", "-Command", shlex.join(openconnect_args)]
    mock_popen.assert_called_once_with(expected_command, stdin=subprocess.PIPE)
    mock_popen.return_value.stdin.write.assert_called_once_with(b"session_token")


def _line_for_powershell(address, group="", **options):
    auth_info = MagicMock()
    auth_info.session_token = "session_token"
    auth_info.server_cert_hash = "ABCDEF"
    mock_ctypes = MagicMock()
    mock_ctypes.windll.shell32.IsUserAnAdmin.return_value = True
    with (
        patch("subprocess.Popen") as popen,
        patch("os.name", "nt"),
        patch.dict(sys.modules, {"ctypes": mock_ctypes}),
    ):
        run_openconnect(
            auth_info, HostProfile(address, group, "name"), None, "4.7.00136", [], **options
        )
    return popen.call_args[0][0][2]


@pytest.mark.parametrize(
    "address, group",
    [
        ("https://192.0.2.1/x'--script=//192.0.2.1/s/a.js", ""),
        ("https://u'--script=a.js'@192.0.2.1/", "g"),
        ("https://192.0.2.1/x,--script=a.js", ""),
        ("https://192.0.2.1/", "g\u2019;calc.exe;\u2018"),
        ("https://192.0.2.1/", 'g" --script=a.js "'),
        ("https://192.0.2.1/", "g --script=a.js"),
        ("https://192.0.2.1/", "g`n--script=a.js"),
        ("https://192.0.2.1/", "g;calc.exe"),
        ("https://192.0.2.1/", "$(calc.exe)"),
    ],
)
def test_the_address_cannot_add_to_the_line_for_powershell(address, group):
    """On Windows the line goes through PowerShell: an address from a
    redirect or a group from a profile file must stay one argument."""
    line = _line_for_powershell(address, group)
    rest = line.split(" --servercert ABCDEF ", 1)[1]
    # One bare word, of signs that mean nothing to PowerShell or to the
    # way Windows splits a command line.
    assert re.fullmatch(r"[A-Za-z0-9:/@+=%._-]+|'[A-Za-z0-9:/?#\[\]@&+=%._~-]+'", rest)


def test_an_ordinary_address_stays_as_it_is_in_the_line_for_powershell():
    line = _line_for_powershell("https://vpn.example.com:8443/+webvpn+/index.html?a=1&b=2")
    assert line.endswith(" https://vpn.example.com:8443/+webvpn+/index.html")
    assert _line_for_powershell("https://192.0.2.1/", "a&b~c").endswith(
        " 'https://192.0.2.1/a&b~c'"
    )
    assert _line_for_powershell("vpn.example.com", "group").endswith(
        " https://vpn.example.com/group"
    )
    assert _line_for_powershell("https://[2001:db8::1]/g%20h").endswith(
        " 'https://[2001:db8::1]/g%20h'"
    )


@patch("subprocess.Popen")
@patch("openconnect_saml.app.shutil.which", return_value="/usr/bin/sudo")
@pytest.mark.skipif(platform.system() == "Windows", reason="Linux-specific test")
def test_run_openconnect_linux_with_sudo(mock_which, mock_popen):
    """Test normal Linux execution with sudo."""
    auth_info = MagicMock()
    auth_info.session_token = "session_token"
    auth_info.server_cert_hash = "server_cert_hash"
    host = HostProfile("server", "group", "name")

    run_openconnect(auth_info, host, None, "4.7.00136", [])

    cmd = mock_popen.call_args[0][0]
    # First found superuser tool (doas checked before sudo, but we mocked which to always return)
    assert cmd[0] in ("sudo", "doas")
    assert "openconnect" in cmd


@patch("subprocess.Popen")
@pytest.mark.skipif(platform.system() == "Windows", reason="Linux-specific test")
def test_run_openconnect_linux_no_sudo(mock_popen):
    """Test --no-sudo flag skips privilege escalation."""
    auth_info = MagicMock()
    auth_info.session_token = "session_token"
    auth_info.server_cert_hash = "server_cert_hash"
    host = HostProfile("server", "group", "name")

    run_openconnect(auth_info, host, None, "4.7.00136", [], no_sudo=True)

    cmd = mock_popen.call_args[0][0]
    assert cmd[0] == "openconnect"


@patch("subprocess.Popen")
@pytest.mark.skipif(platform.system() == "Windows", reason="Linux-specific test")
def test_run_openconnect_with_csd_wrapper(mock_popen):
    """Test --csd-wrapper passthrough."""
    auth_info = MagicMock()
    auth_info.session_token = "session_token"
    auth_info.server_cert_hash = "server_cert_hash"
    host = HostProfile("server", "group", "name")

    run_openconnect(
        auth_info, host, None, "4.7.00136", [], no_sudo=True, csd_wrapper="/path/to/csd.sh"
    )

    cmd = mock_popen.call_args[0][0]
    assert "--csd-wrapper" in cmd
    assert "/path/to/csd.sh" in cmd


def test_csd_wrapper_is_not_passed_on_on_windows():
    """openconnect for Windows does not know the option and would not start."""
    line = _line_for_powershell("vpn.example.com", csd_wrapper="C:\\scan\\csd.ps1")
    assert line == _line_for_powershell("vpn.example.com")
    assert "csd" not in line
