"""Tests for split-tunnel routing feature."""

import os
import subprocess
import sys
from unittest.mock import MagicMock, patch

import pytest

from openconnect_saml import app
from openconnect_saml.app import _apply_split_routes, _split_route_env, run_openconnect
from openconnect_saml.config import ProfileConfig


class TestProfileRoutes:
    def test_profile_with_routes(self):
        prof = ProfileConfig(
            server="vpn.example.com",
            routes=["10.0.0.0/8", "172.16.0.0/12"],
            no_routes=["192.168.0.0/16"],
        )
        assert prof.routes == ["10.0.0.0/8", "172.16.0.0/12"]
        assert prof.no_routes == ["192.168.0.0/16"]

    def test_profile_no_routes_default(self):
        prof = ProfileConfig(server="vpn.example.com")
        assert prof.routes == []
        assert prof.no_routes == []

    def test_profile_routes_serialization(self):
        prof = ProfileConfig(
            server="vpn.example.com",
            routes=["10.0.0.0/8"],
            no_routes=["192.168.0.0/16"],
        )
        d = prof.as_dict()
        assert d["routes"] == ["10.0.0.0/8"]
        assert d["no_routes"] == ["192.168.0.0/16"]

    def test_profile_routes_from_dict(self):
        prof = ProfileConfig.from_dict(
            {
                "server": "vpn.example.com",
                "routes": ["10.0.0.0/8"],
                "no_routes": ["192.168.0.0/16"],
            }
        )
        assert prof.routes == ["10.0.0.0/8"]
        assert prof.no_routes == ["192.168.0.0/16"]

    def test_profile_routes_none_default(self):
        prof = ProfileConfig.from_dict(
            {
                "server": "vpn.example.com",
            }
        )
        assert prof.routes == []
        assert prof.no_routes == []


class TestRoutesCLI:
    def test_route_args_parsed(self):
        from openconnect_saml.cli import create_argparser

        parser = create_argparser()
        args = parser.parse_args(
            [
                "connect",
                "--server",
                "vpn.example.com",
                "--route",
                "10.0.0.0/8",
                "--route",
                "172.16.0.0/12",
                "--no-route",
                "192.168.0.0/16",
            ]
        )
        assert args.routes == ["10.0.0.0/8", "172.16.0.0/12"]
        assert args.no_routes == ["192.168.0.0/16"]

    def test_no_route_args_default(self):
        from openconnect_saml.cli import create_argparser

        parser = create_argparser()
        args = parser.parse_args(["connect", "--server", "vpn.example.com"])
        assert args.routes is None
        assert args.no_routes is None


def _auth_info():
    auth_info = MagicMock()
    auth_info.session_token = "test-cookie"
    auth_info.server_cert_hash = "sha256:abc"
    return auth_info


def _host():
    host = MagicMock()
    host.vpn_url = "https://vpn.example.com"
    return host


class TestSplitRouteEnv:
    def test_ipv4_include_and_exclude(self):
        env = _split_route_env(["10.1.2.3/8", "172.16.0.0/12"], ["192.168.0.0/16"])
        assert env == [
            "CISCO_SPLIT_INC=2",
            "CISCO_SPLIT_INC_0_ADDR=10.0.0.0",
            "CISCO_SPLIT_INC_0_MASK=255.0.0.0",
            "CISCO_SPLIT_INC_0_MASKLEN=8",
            "CISCO_SPLIT_INC_1_ADDR=172.16.0.0",
            "CISCO_SPLIT_INC_1_MASK=255.240.0.0",
            "CISCO_SPLIT_INC_1_MASKLEN=12",
            "CISCO_IPV6_SPLIT_INC=0",
            "CISCO_SPLIT_EXC=1",
            "CISCO_SPLIT_EXC_0_ADDR=192.168.0.0",
            "CISCO_SPLIT_EXC_0_MASK=255.255.0.0",
            "CISCO_SPLIT_EXC_0_MASKLEN=16",
        ]

    def test_ipv6_uses_its_own_variables(self):
        assert _split_route_env(["fd00::/8", "10.0.0.0/8"], None) == [
            "CISCO_SPLIT_INC=1",
            "CISCO_SPLIT_INC_0_ADDR=10.0.0.0",
            "CISCO_SPLIT_INC_0_MASK=255.0.0.0",
            "CISCO_SPLIT_INC_0_MASKLEN=8",
            "CISCO_IPV6_SPLIT_INC=1",
            "CISCO_IPV6_SPLIT_INC_0_ADDR=fd00::",
            "CISCO_IPV6_SPLIT_INC_0_MASKLEN=8",
        ]

    def test_include_routes_of_one_family_leave_no_default_route_for_the_other(self):
        """A vpnc-script sets a default route for a family without a count."""
        assert "CISCO_IPV6_SPLIT_INC=0" in _split_route_env(["10.0.0.0/8"], None)
        assert "CISCO_SPLIT_INC=0" in _split_route_env(["fd00::/8"], None)

    def test_exclude_routes_alone_keep_the_default_routes(self):
        env = _split_route_env(None, ["192.168.0.0/16"])
        assert not any("_INC" in var for var in env)

    @pytest.mark.parametrize(
        "bad",
        [
            "not-a-network",
            "10.0.0.0/33",
            "10.0.0.0/8; reboot",
            "",
            "fe80::%a;touch${IFS}pwned;#/128",
            "fe80::%$(id)/64",
            "fe80::%`id`/64",
            "fe80::%eth0/64",
        ],
    )
    def test_anything_but_a_network_is_rejected(self, bad):
        with pytest.raises(ValueError, match="Invalid network"):
            _split_route_env([bad], None)


class TestApplySplitRoutes:
    def test_default_vpnc_script_is_wrapped(self):
        with patch.object(app, "_locate_vpnc_script", return_value="/usr/share/vpnc scripts/x"):
            args = _apply_split_routes(["openconnect", "https://vpn"], ["10.0.0.0/8"], None)
        assert args[:2] == ["openconnect", "https://vpn"]
        assert args[2] == "--script"
        assert args[3] == (
            "CISCO_SPLIT_INC=1 CISCO_SPLIT_INC_0_ADDR=10.0.0.0 "
            "CISCO_SPLIT_INC_0_MASK=255.0.0.0 CISCO_SPLIT_INC_0_MASKLEN=8 "
            "CISCO_IPV6_SPLIT_INC=0 '/usr/share/vpnc scripts/x'"
        )

    @pytest.mark.parametrize(
        "user_args",
        [
            ["--script", "/my/script --flag"],
            ["-s", "/my/script --flag"],
            ["--script=/my/script --flag"],
        ],
    )
    def test_user_script_is_kept_and_gets_the_routes(self, user_args):
        with patch.object(app, "_locate_vpnc_script") as locate:
            args = _apply_split_routes(
                ["openconnect", *user_args, "https://vpn"], None, ["10.9.0.0/16"]
            )
        locate.assert_not_called()
        assert args[:2] == ["openconnect", "https://vpn"]
        assert args[2] == "--script"
        assert args[3].startswith("CISCO_SPLIT_EXC=1 ")
        assert args[3].endswith(" /my/script --flag")
        assert args.count("--script") == 1 and "-s" not in args

    def test_missing_vpnc_script_is_an_error(self):
        with (
            patch.object(app, "_locate_vpnc_script", return_value=None),
            pytest.raises(ValueError, match="vpnc-script"),
        ):
            _apply_split_routes(["openconnect"], ["10.0.0.0/8"], None)

    @pytest.mark.skipif(sys.platform == "win32", reason="needs /bin/sh")
    def test_script_command_line_delivers_the_variables(self, tmp_path):
        """openconnect runs the --script value with ``/bin/sh -c``; do the same."""
        out = tmp_path / "env.txt"
        stub = tmp_path / "vpnc script"
        stub.write_text(f"#!/bin/sh\nenv | grep CISCO_ | sort > '{out}'\n")
        stub.chmod(0o755)
        with patch.object(app, "_locate_vpnc_script", return_value=str(stub)):
            args = _apply_split_routes(["openconnect"], ["10.0.0.0/8"], ["fd00:1::/32"])
        # openconnect exports the lists pushed by the gateway; ours must win.
        env = {
            "PATH": os.environ["PATH"],
            "CISCO_SPLIT_INC": "7",
            "CISCO_SPLIT_INC_0_ADDR": "1.1.1.1",
        }
        subprocess.run(["/bin/sh", "-c", args[-1]], check=True, env=env)
        assert out.read_text().splitlines() == [
            "CISCO_IPV6_SPLIT_EXC=1",
            "CISCO_IPV6_SPLIT_EXC_0_ADDR=fd00:1::",
            "CISCO_IPV6_SPLIT_EXC_0_MASKLEN=32",
            "CISCO_IPV6_SPLIT_INC=0",
            "CISCO_SPLIT_INC=1",
            "CISCO_SPLIT_INC_0_ADDR=10.0.0.0",
            "CISCO_SPLIT_INC_0_MASK=255.0.0.0",
            "CISCO_SPLIT_INC_0_MASKLEN=8",
        ]


@pytest.mark.skipif(sys.platform == "win32", reason="routes are ignored on Windows")
class TestRunOpenconnectRoutes:
    @patch(
        "openconnect_saml.app._locate_vpnc_script",
        return_value="/usr/share/vpnc-scripts/vpnc-script",
    )
    @patch("openconnect_saml.app.shutil.which", return_value="/usr/bin/sudo")
    @patch("openconnect_saml.app.subprocess.Popen")
    def test_routes_reach_openconnect_through_script(self, mock_popen, mock_which, mock_locate):
        """openconnect has no --route / --no-route options (#59)."""
        mock_popen.return_value.wait.return_value = 0

        run_openconnect(
            _auth_info(),
            _host(),
            None,
            "4.7.00136",
            [],
            routes=["10.0.0.0/8", "172.16.0.0/12"],
            no_routes=["192.168.0.0/16"],
        )

        cmd = mock_popen.call_args[0][0]
        assert "--route" not in cmd
        assert "--no-route" not in cmd
        script = cmd[cmd.index("--script") + 1]
        assert "CISCO_SPLIT_INC=2 " in script
        assert "CISCO_SPLIT_INC_1_ADDR=172.16.0.0 " in script
        assert "CISCO_SPLIT_EXC_0_ADDR=192.168.0.0 " in script
        assert script.endswith(" /usr/share/vpnc-scripts/vpnc-script")

    @patch("openconnect_saml.app.shutil.which", return_value="/usr/bin/sudo")
    @patch("openconnect_saml.app.subprocess.Popen")
    def test_invalid_route_does_not_start_openconnect(self, mock_popen, mock_which):
        rc = run_openconnect(_auth_info(), _host(), None, "4.7.00136", [], routes=["10.0.0.0/99"])
        assert rc == 20
        mock_popen.assert_not_called()

    @patch("openconnect_saml.app.shutil.which", return_value="/usr/bin/sudo")
    @patch("openconnect_saml.app.subprocess.Popen")
    def test_no_routes_omitted(self, mock_popen, mock_which):
        mock_popen.return_value.wait.return_value = 0

        run_openconnect(_auth_info(), _host(), None, "4.7.00136", [])

        cmd = mock_popen.call_args[0][0]
        assert "--route" not in cmd
        assert "--no-route" not in cmd
        assert "--script" not in cmd
