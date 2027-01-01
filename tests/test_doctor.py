"""Tests for the doctor diagnostic command."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest

from openconnect_saml import doctor


class TestCheckResult:
    def test_symbol_ok_unicode(self):
        with patch("openconnect_saml.doctor._plain_output", return_value=False):
            cr = doctor.CheckResult(name="x", status=doctor.STATUS_OK)
            assert cr.symbol == "✓"

    def test_symbol_warn_unicode(self):
        with patch("openconnect_saml.doctor._plain_output", return_value=False):
            cr = doctor.CheckResult(name="x", status=doctor.STATUS_WARN)
            assert cr.symbol == "!"

    def test_symbol_fail_unicode(self):
        with patch("openconnect_saml.doctor._plain_output", return_value=False):
            cr = doctor.CheckResult(name="x", status=doctor.STATUS_FAIL)
            assert cr.symbol == "✗"

    def test_symbol_skip_unicode(self):
        with patch("openconnect_saml.doctor._plain_output", return_value=False):
            cr = doctor.CheckResult(name="x", status=doctor.STATUS_SKIP)
            assert cr.symbol == "~"

    def test_symbol_falls_back_to_ascii_when_no_color(self):
        with patch("openconnect_saml.doctor._plain_output", return_value=True):
            cr = doctor.CheckResult(name="x", status=doctor.STATUS_OK)
            assert cr.symbol == "OK"
            cr = doctor.CheckResult(name="x", status=doctor.STATUS_FAIL)
            assert cr.symbol == "FAIL"

    def test_no_color_env_triggers_ascii(self, monkeypatch):
        monkeypatch.setenv("NO_COLOR", "1")
        # _plain_output reads NO_COLOR directly, so this should kick in
        cr = doctor.CheckResult(name="x", status=doctor.STATUS_OK)
        assert cr.symbol == "OK"


class TestPythonVersion:
    def test_current_python_is_ok(self):
        r = doctor._check_python_version()
        assert r.status == doctor.STATUS_OK


class TestOpenconnect:
    def test_missing_openconnect(self):
        with patch("openconnect_saml.doctor.shutil.which", return_value=None):
            r = doctor._check_openconnect()
            assert r.status == doctor.STATUS_FAIL
            assert "not found" in r.message.lower()

    def test_found_openconnect(self):
        fake_result = MagicMock()
        fake_result.stdout = "OpenConnect version v9.10\n"
        fake_result.stderr = ""
        fake_result.returncode = 0
        with (
            patch("openconnect_saml.doctor.shutil.which", return_value="/usr/bin/openconnect"),
            patch("openconnect_saml.doctor.subprocess.run", return_value=fake_result),
        ):
            r = doctor._check_openconnect()
            assert r.status == doctor.STATUS_OK


class TestSudoCheck:
    def test_sudo_available(self):
        with patch(
            "openconnect_saml.doctor.shutil.which",
            side_effect=lambda x: "/usr/bin/sudo" if x == "sudo" else None,
        ):
            r = doctor._check_sudo()
            assert r.status == doctor.STATUS_OK

    def test_doas_preferred_over_sudo(self):
        with patch(
            "openconnect_saml.doctor.shutil.which",
            side_effect=lambda x: "/usr/bin/doas" if x in ("doas", "sudo") else None,
        ):
            r = doctor._check_sudo()
            assert r.status == doctor.STATUS_OK
            assert "doas" in r.message

    def test_windows_is_skipped(self):
        with (
            patch("openconnect_saml.doctor.shutil.which", return_value=None),
            patch("openconnect_saml.doctor.platform.system", return_value="Windows"),
        ):
            r = doctor._check_sudo()
            assert r.status == doctor.STATUS_SKIP

    def test_missing_both_on_linux_is_warn(self):
        with (
            patch("openconnect_saml.doctor.shutil.which", return_value=None),
            patch("openconnect_saml.doctor.platform.system", return_value="Linux"),
        ):
            r = doctor._check_sudo()
            assert r.status == doctor.STATUS_WARN


class TestPythonDeps:
    def test_all_core_deps_present(self):
        results = doctor._check_python_deps()
        # Every entry should have a valid status
        for r in results:
            assert r.status in (doctor.STATUS_OK, doctor.STATUS_FAIL)

    def test_missing_dep_reports_fail(self):
        def fake_import(name):
            if name == "attrs":
                raise ImportError(f"no module named {name}")
            import importlib as _il

            return _il.import_module(name)

        with patch("openconnect_saml.doctor.importlib.import_module", side_effect=fake_import):
            results = doctor._check_python_deps()
            attrs_check = next(r for r in results if "attrs" in r.name)
            assert attrs_check.status == doctor.STATUS_FAIL


class TestDNSResolution:
    def test_no_server_skipped(self):
        r = doctor._check_dns_resolution(None)
        assert r.status == doctor.STATUS_SKIP

    def test_successful_resolution(self):
        fake_info = [(2, 1, 6, "", ("93.184.216.34", 0))]
        with patch("openconnect_saml.doctor.socket.getaddrinfo", return_value=fake_info):
            r = doctor._check_dns_resolution("example.com")
            assert r.status == doctor.STATUS_OK
            assert "93.184.216.34" in r.message

    def test_failure(self):
        import socket

        with patch(
            "openconnect_saml.doctor.socket.getaddrinfo", side_effect=socket.gaierror("nope")
        ):
            r = doctor._check_dns_resolution("does-not-exist.invalid")
            assert r.status == doctor.STATUS_FAIL


class TestServerReachable:
    def test_no_server_skipped(self):
        r = doctor._check_server_reachable(None)
        assert r.status == doctor.STATUS_SKIP

    def test_uses_url_port(self):
        with patch("openconnect_saml.doctor.socket.create_connection", return_value=MagicMock()):
            r = doctor._check_server_reachable("https://vpn.example.com:8443")
            assert r.status == doctor.STATUS_OK
            assert "8443" in r.name


class TestKillSwitchState:
    def test_linux_only_check(self):
        with patch("openconnect_saml.doctor.platform.system", return_value="Darwin"):
            r = doctor._check_killswitch_state()
            assert r.status == doctor.STATUS_SKIP

    def test_no_iptables(self):
        with (
            patch("openconnect_saml.doctor.platform.system", return_value="Linux"),
            patch("openconnect_saml.doctor.shutil.which", return_value=None),
        ):
            r = doctor._check_killswitch_state()
            assert r.status == doctor.STATUS_SKIP

    ON = (
        "-A OUTPUT -j OPENCONNECT_SAML_KILLSWITCH\n"
        "-A OPENCONNECT_SAML_KILLSWITCH -j REJECT --reject-with icmp-host-unreachable\n"
    )

    def _asked(
        self, returncode, stderr, which=lambda tool, path=None: f"/usr/sbin/{tool}", stdout=""
    ):
        answer = MagicMock(returncode=returncode, stdout=stdout, stderr=stderr)
        with (
            patch("openconnect_saml.doctor.platform.system", return_value="Linux"),
            patch("openconnect_saml.doctor.shutil.which", which),
            patch("openconnect_saml.killswitch.subprocess.run", return_value=answer),
        ):
            return doctor._check_killswitch_state()

    def test_no_chain_is_inactive(self):
        r = self._asked(1, "iptables: No chain/target/match by that name.")
        assert (r.status, r.message) == (doctor.STATUS_OK, "inactive")

    def test_a_question_that_failed_is_a_warning_with_the_reason(self):
        r = self._asked(1, "sudo: a password is required")
        assert r.status == doctor.STATUS_WARN
        assert "sudo: a password is required" in r.message
        assert "inactive" not in r.message

    def test_iptables_outside_the_path_of_the_user_is_asked(self):
        def which(tool, path=None):
            return f"/usr/sbin/{tool}" if path and "/usr/sbin" in path.split(":") else None

        r = self._asked(0, "", which, stdout=self.ON)
        assert r.status == doctor.STATUS_WARN
        assert "ACTIVE" in r.message

    def test_a_chain_that_blocks_nothing_is_not_active(self):
        r = self._asked(0, "", stdout="-P OUTPUT ACCEPT\n")
        assert r.status == doctor.STATUS_WARN
        assert "traffic is NOT blocked" in r.message
        assert "ACTIVE" not in r.message
        assert "killswitch disable" in r.hint and "enable" in r.hint

    def test_partly_on(self):
        state = {"state": "partly"}
        with patch("openconnect_saml.killswitch.KillSwitch.status", return_value=state):
            r = self._asked(0, "")
        assert r.status == doctor.STATUS_WARN
        assert "only partly on" in r.message


class TestCheckSystemBrowser:
    def test_found_chromium(self):
        with patch(
            "openconnect_saml.doctor.shutil.which",
            side_effect=lambda x: "/usr/bin/chromium" if x == "chromium" else None,
        ):
            r = doctor._check_system_browser()
            assert r.status == doctor.STATUS_OK
            assert "/usr/bin/chromium" in r.message
            assert "--chrome-executable" in r.hint

    def test_not_found_returns_skip(self):
        with (
            patch("openconnect_saml.doctor.shutil.which", return_value=None),
            patch("openconnect_saml.doctor.Path") as mock_path,
        ):
            mock_path.return_value.exists.return_value = False
            r = doctor._check_system_browser()
            assert r.status == doctor.STATUS_SKIP

    def test_hint_mentions_chrome_executable(self):
        with patch("openconnect_saml.doctor.shutil.which", return_value=None):
            r = doctor._check_system_browser()
            assert "--chrome-executable" in r.hint


class TestHandleDoctor:
    def test_run_returns_int(self, capsys):
        class Args:
            server = None

        rc = doctor.handle_doctor_command(Args())
        assert rc in (0, 1, 2)
        captured = capsys.readouterr()
        assert "openconnect-saml diagnostics" in captured.out
        assert "Summary:" in captured.out

    def test_exit_code_on_fails(self, capsys):
        # If openconnect is missing, we expect exit 1
        with patch("openconnect_saml.doctor._check_openconnect") as mock_oc:
            mock_oc.return_value = doctor.CheckResult(
                "openconnect binary", doctor.STATUS_FAIL, "not found"
            )

            class Args:
                server = None

            rc = doctor.handle_doctor_command(Args())
            assert rc == 1


def test_unit_with_watchdog_is_reported(tmp_path, monkeypatch):
    from openconnect_saml import service

    monkeypatch.setattr(service, "UNIT_DIR", tmp_path / "missing")
    monkeypatch.setattr(service, "USER_UNIT_DIR", tmp_path)
    unit = service.generate_unit("vpn.example.com")
    (tmp_path / "openconnect-saml@new.service").write_text(unit)
    (tmp_path / "openconnect-saml@off.service").write_text(
        unit.replace("RestartSec=30\n", "RestartSec=30\n#WatchdogSec=300\nWatchdogSec=0\n")
    )
    assert doctor._check_old_units() == []

    old = tmp_path / "openconnect-saml@old.service"
    old.write_text(unit.replace("RestartSec=30\n", "RestartSec=30\nWatchdogSec=300\n"))
    (result,) = doctor._check_old_units()
    assert result.status == doctor.STATUS_WARN
    assert str(old) in result.message
    assert "service install" in result.hint


def test_unit_that_restarts_after_a_failed_login_is_reported(tmp_path, monkeypatch):
    from openconnect_saml import service

    monkeypatch.setattr(service, "UNIT_DIR", tmp_path / "missing")
    monkeypatch.setattr(service, "USER_UNIT_DIR", tmp_path)
    unit = service.generate_unit("vpn.example.com")
    old = tmp_path / "openconnect-saml@old.service"
    old.write_text(unit.replace("RestartPreventExitStatus=27\n", ""))
    assert "RestartPreventExitStatus" not in old.read_text()
    (result,) = doctor._check_old_units()
    assert result.status == doctor.STATUS_WARN
    assert "failed login" in result.message
    assert "service install" in result.hint


@pytest.mark.parametrize(
    "state, reported",
    [
        ("ActiveState=failed\nExecMainStatus=27\n", True),
        ("ActiveState=failed\nExecMainStatus=1\n", False),
        ("ActiveState=active\nExecMainStatus=0\n", False),
    ],
)
def test_unit_that_stopped_after_a_login_that_was_not_completed(
    tmp_path, monkeypatch, state, reported
):
    from openconnect_saml import service

    monkeypatch.setattr(service, "UNIT_DIR", tmp_path / "missing")
    monkeypatch.setattr(service, "USER_UNIT_DIR", tmp_path)
    (tmp_path / "openconnect-saml@work.service").write_text(service.generate_unit("vpn"))
    with patch("openconnect_saml.doctor.subprocess.run") as run:
        run.return_value.stdout = state
        results = doctor._check_stopped_units()
    assert run.call_args.args[0][:4] == [
        "systemctl",
        "--user",
        "show",
        "openconnect-saml@work.service",
    ]
    assert [result.status for result in results] == [doctor.STATUS_WARN] * reported
    if reported:
        assert "service start" in results[0].hint
