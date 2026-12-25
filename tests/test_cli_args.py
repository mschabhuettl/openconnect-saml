"""Tests for CLI argument parsing - all flags including new ones."""

import pytest

from openconnect_saml.cli import create_argparser as _create_argparser
from openconnect_saml.cli import create_legacy_argparser as create_argparser


@pytest.fixture
def parser():
    return create_argparser()


@pytest.fixture
def main_parser():
    return _create_argparser()


class TestChromeFlags:
    def test_chrome_executable_default_none(self, parser):
        args = parser.parse_args(["-s", "vpn.example.com"])
        assert args.chrome_executable is None

    def test_chrome_executable_parsed(self, parser):
        args = parser.parse_args(
            ["-s", "vpn.example.com", "--chrome-executable", "/usr/bin/chromium"]
        )
        assert args.chrome_executable == "/usr/bin/chromium"

    def test_chrome_channel_parsed(self, parser):
        args = parser.parse_args(["-s", "vpn.example.com", "--chrome-channel", "msedge"])
        assert args.chrome_channel == "msedge"

    def test_chrome_executable_on_connect_subcommand(self, main_parser):
        args = main_parser.parse_args(
            ["connect", "-s", "vpn.example.com", "--chrome-executable", "/opt/chromium"]
        )
        assert args.chrome_executable == "/opt/chromium"

    def test_chrome_user_data_dir_default_none(self, parser):
        args = parser.parse_args(["-s", "vpn.example.com"])
        assert args.chrome_user_data_dir is None

    def test_chrome_user_data_dir_parsed(self, parser):
        args = parser.parse_args(
            ["-s", "vpn.example.com", "--chrome-user-data-dir", "/home/u/.config/ocs/profile"]
        )
        assert args.chrome_user_data_dir == "/home/u/.config/ocs/profile"

    def test_chrome_user_data_dir_on_connect_subcommand(self, main_parser):
        args = main_parser.parse_args(
            ["connect", "-s", "vpn.example.com", "--chrome-user-data-dir", "/tmp/profile"]
        )
        assert args.chrome_user_data_dir == "/tmp/profile"


class TestTotpFlags:
    def test_totp_source_none_accepted(self, parser):
        args = parser.parse_args(["-s", "vpn.example.com", "--totp-source", "none"])
        assert args.totp_source == "none"

    def test_no_totp_flag(self, parser):
        args = parser.parse_args(["-s", "vpn.example.com", "--no-totp"])
        assert args.no_totp is True

    def test_no_totp_default(self, parser):
        args = parser.parse_args(["-s", "vpn.example.com"])
        assert args.no_totp is False

    def test_profiles_add_totp_none(self, main_parser):
        args = main_parser.parse_args(
            ["profiles", "add", "work", "--server", "vpn.example.com", "--totp-source", "none"]
        )
        assert args.totp_source == "none"


class TestConfigOverride:
    def test_global_config_flag(self, parser):
        args = parser.parse_args(["-s", "vpn.example.com", "--config", "/tmp/x.toml"])
        assert args.config_file == "/tmp/x.toml"

    def test_main_parser_config_flag(self, main_parser):
        args = main_parser.parse_args(["--config", "/tmp/x.toml", "status"])
        assert args.config_file == "/tmp/x.toml"


class TestStatusJson:
    def test_status_json_flag(self, main_parser):
        args = main_parser.parse_args(["status", "--json"])
        assert args.json is True

    def test_status_json_default(self, main_parser):
        args = main_parser.parse_args(["status"])
        assert args.json is False


class TestHistoryStats:
    def test_history_stats_subcommand(self, main_parser):
        args = main_parser.parse_args(["history", "stats"])
        assert args.history_action == "stats"

    def test_history_stats_json(self, main_parser):
        args = main_parser.parse_args(["history", "stats", "--json"])
        assert args.json is True


class TestDoctorJson:
    def test_doctor_json_flag(self, main_parser):
        args = main_parser.parse_args(["doctor", "--json"])
        assert args.json is True


class TestProfilesMigrate:
    def test_migrate_subcommand(self, main_parser):
        args = main_parser.parse_args(["profiles", "migrate"])
        assert args.profiles_action == "migrate"
        assert args.apply is False

    def test_migrate_apply(self, main_parser):
        args = main_parser.parse_args(["profiles", "migrate", "--apply"])
        assert args.apply is True


class TestTuiSubcommand:
    def test_tui_subcommand_recognized(self, main_parser):
        args = main_parser.parse_args(["tui"])
        assert args.command == "tui"


class TestDetachFlag:
    def test_detach_default_false(self, parser):
        args = parser.parse_args(["-s", "vpn.example.com"])
        assert args.detach is False

    def test_detach_flag(self, parser):
        args = parser.parse_args(["-s", "vpn.example.com", "--detach"])
        assert args.detach is True

    def test_background_alias(self, parser):
        args = parser.parse_args(["-s", "vpn.example.com", "--background"])
        assert args.detach is True

    def test_wait_default(self, parser):
        args = parser.parse_args(["-s", "vpn.example.com"])
        assert args.wait_seconds == 0

    def test_wait_value(self, parser):
        args = parser.parse_args(["-s", "vpn.example.com", "--wait", "10"])
        assert args.wait_seconds == 10

    def test_detach_on_connect_subcommand(self, main_parser):
        # --detach before the profile name is consumed by argparse directly.
        args = main_parser.parse_args(
            ["connect", "--detach", "work", "--server", "vpn.example.com"]
        )
        assert args.detach is True

    def test_detach_after_profile_recovered_by_main(self):
        # --detach swallowed into argparse.REMAINDER after `connect PROFILE`
        # is recovered by _recover_connect_options_from_remainder.
        from types import SimpleNamespace

        from openconnect_saml.cli import _recover_connect_options_from_remainder

        args = SimpleNamespace(
            openconnect_args=["--server", "vpn.example.com", "--detach"],
            detach=False,
            browser=None,
            headless=False,
        )
        _recover_connect_options_from_remainder(args)
        assert args.detach is True

    def test_no_cert_check_after_dash_dash_is_hoisted(self, capsys):
        """`connect work -- --no-cert-check` shouldn't silently forward
        a wrapper-only flag to openconnect. Hoist + warn (issue #19).
        """
        from types import SimpleNamespace

        from openconnect_saml.cli import _recover_connect_options_from_remainder

        args = SimpleNamespace(
            openconnect_args=["--no-cert-check"],
            no_cert_check=False,
            ssl_legacy=False,
            reconnect=False,
            detach=False,
            browser=None,
            headless=False,
        )
        _recover_connect_options_from_remainder(args)
        assert args.no_cert_check is True
        assert "--no-cert-check" not in args.openconnect_args
        warn = capsys.readouterr().err
        assert "wrapper-only" in warn
        assert "--no-cert-check" in warn

    def test_value_flag_after_dash_dash_is_hoisted(self):
        """``--allowed-hosts foo`` after ``--`` is hoisted with its value."""
        from types import SimpleNamespace

        from openconnect_saml.cli import _recover_connect_options_from_remainder

        args = SimpleNamespace(
            openconnect_args=["--allowed-hosts", "*.example.com"],
            no_cert_check=False,
            ssl_legacy=False,
            reconnect=False,
            allowed_hosts=None,
            detach=False,
            browser=None,
            headless=False,
        )
        _recover_connect_options_from_remainder(args)
        assert args.allowed_hosts == "*.example.com"
        assert args.openconnect_args == []

    def test_unknown_flag_still_passes_to_openconnect(self):
        """Genuinely-openconnect flags after ``--`` are not hoisted."""
        from types import SimpleNamespace

        from openconnect_saml.cli import _recover_connect_options_from_remainder

        args = SimpleNamespace(
            openconnect_args=["--no-dtls", "--script", "/etc/vpnc/script"],
            no_cert_check=False,
            ssl_legacy=False,
            reconnect=False,
            detach=False,
            browser=None,
            headless=False,
        )
        _recover_connect_options_from_remainder(args)
        assert args.openconnect_args == ["--no-dtls", "--script", "/etc/vpnc/script"]
        assert "--detach" not in args.openconnect_args


class TestDisconnectSubcommand:
    def test_disconnect_no_profile(self, main_parser):
        args = main_parser.parse_args(["disconnect"])
        assert args.command == "disconnect"
        assert args.profile_name is None

    def test_disconnect_with_profile(self, main_parser):
        args = main_parser.parse_args(["disconnect", "work"])
        assert args.profile_name == "work"

    def test_disconnect_all(self, main_parser):
        args = main_parser.parse_args(["disconnect", "--all"])
        assert args.all is True


class TestSessionsSubcommand:
    def test_sessions_default_action(self, main_parser):
        args = main_parser.parse_args(["sessions"])
        assert args.command == "sessions"

    def test_sessions_list(self, main_parser):
        args = main_parser.parse_args(["sessions", "list"])
        assert args.sessions_action == "list"

    def test_sessions_list_json(self, main_parser):
        args = main_parser.parse_args(["sessions", "list", "--json"])
        assert args.json is True


class TestQuietFlag:
    def test_quiet_short(self, parser):
        args = parser.parse_args(["-s", "vpn.example.com", "-q"])
        assert args.quiet is True

    def test_quiet_long(self, parser):
        args = parser.parse_args(["-s", "vpn.example.com", "--quiet"])
        assert args.quiet is True

    def test_quiet_default(self, parser):
        args = parser.parse_args(["-s", "vpn.example.com"])
        assert args.quiet is False

    def test_quiet_main_parser(self, main_parser):
        args = main_parser.parse_args(["--quiet", "status"])
        assert args.quiet is True

    def test_apply_quiet_flag_raises_log_level(self):
        from types import SimpleNamespace

        from openconnect_saml.cli import LogLevel, _apply_quiet_flag

        args = SimpleNamespace(quiet=True, log_level=LogLevel.INFO)
        _apply_quiet_flag(args)
        assert args.log_level == LogLevel.WARNING

    def test_apply_quiet_keeps_explicit_higher_level(self):
        from types import SimpleNamespace

        from openconnect_saml.cli import LogLevel, _apply_quiet_flag

        args = SimpleNamespace(quiet=True, log_level=LogLevel.ERROR)
        _apply_quiet_flag(args)
        # ERROR is higher than WARNING - quiet shouldn't downgrade it
        assert args.log_level == LogLevel.ERROR


class TestGroupsSubcommand:
    def test_groups_default(self, main_parser):
        args = main_parser.parse_args(["groups"])
        assert args.command == "groups"

    def test_groups_add(self, main_parser):
        args = main_parser.parse_args(["groups", "add", "work", "vpn-eu", "vpn-us"])
        assert args.groups_action == "add"
        assert args.group_name == "work"
        assert args.members == ["vpn-eu", "vpn-us"]

    def test_groups_connect(self, main_parser):
        args = main_parser.parse_args(["groups", "connect", "work"])
        assert args.groups_action == "connect"
        assert args.group_name == "work"


class TestProfilesImportXml:
    def test_import_xml_subcommand(self, main_parser):
        args = main_parser.parse_args(["profiles", "import-xml", "/tmp/foo.xml"])
        assert args.profiles_action == "import-xml"
        assert args.file == "/tmp/foo.xml"
        assert args.prefix == ""
        assert args.force is False

    def test_import_xml_with_prefix_and_force(self, main_parser):
        args = main_parser.parse_args(
            ["profiles", "import-xml", "/tmp/x.xml", "--prefix", "cisco-", "--force"]
        )
        assert args.prefix == "cisco-"
        assert args.force is True


class TestCertFlags:
    def test_cert_flag(self, parser):
        args = parser.parse_args(["-s", "vpn.example.com", "--cert", "/etc/ssl/vpn.pem"])
        assert args.cert == "/etc/ssl/vpn.pem"

    def test_cert_key_flag(self, parser):
        args = parser.parse_args(["-s", "vpn.example.com", "--cert-key", "/etc/ssl/vpn.key"])
        assert args.cert_key == "/etc/ssl/vpn.key"

    def test_cert_default_none(self, parser):
        args = parser.parse_args(["-s", "vpn.example.com"])
        assert args.cert is None
        assert args.cert_key is None


class TestAuthOnlyFlag:
    def test_auth_only_default(self, parser):
        args = parser.parse_args(["-s", "vpn.example.com"])
        assert args.auth_only is False

    def test_auth_only_set(self, parser):
        args = parser.parse_args(["-s", "vpn.example.com", "--auth-only"])
        assert args.auth_only is True


class TestConfigDiffSubcommand:
    def test_diff_action(self, main_parser):
        args = main_parser.parse_args(["config", "diff", "/tmp/other.toml"])
        assert args.config_action == "diff"
        assert args.other_file == "/tmp/other.toml"


class TestRunSubcommand:
    def test_run_basic(self, main_parser):
        args = main_parser.parse_args(["run", "work", "--", "echo", "hi"])
        assert args.command == "run"
        assert args.profile_name == "work"
        assert args.command_argv  # argparse.REMAINDER keeps the leading --

    def test_run_with_wait(self, main_parser):
        args = main_parser.parse_args(["run", "--wait", "30", "work", "--", "true"])
        assert args.run_wait == 30


class TestHistoryExportSubcommand:
    def test_history_export(self, main_parser):
        args = main_parser.parse_args(["history", "export"])
        assert args.history_action == "export"
        assert args.format == "csv"

    def test_history_export_json(self, main_parser):
        args = main_parser.parse_args(
            ["history", "export", "--format", "json", "-o", "/tmp/h.json"]
        )
        assert args.format == "json"
        assert args.file == "/tmp/h.json"


class TestSetupAdvanced:
    def test_setup_advanced_flag(self, main_parser):
        args = main_parser.parse_args(["setup", "--advanced"])
        assert args.advanced is True

    def test_setup_default_not_advanced(self, main_parser):
        args = main_parser.parse_args(["setup"])
        assert args.advanced is False


class TestNoCertCheckFlag:
    def test_no_cert_check_default(self, parser):
        args = parser.parse_args(["-s", "vpn.example.com"])
        assert args.no_cert_check is False

    def test_no_cert_check_set(self, parser):
        args = parser.parse_args(["-s", "vpn.example.com", "--no-cert-check"])
        assert args.no_cert_check is True


class TestAllowedHostsFlag:
    def test_default_none(self, parser):
        args = parser.parse_args(["-s", "vpn.example.com"])
        assert args.allowed_hosts is None

    def test_single_host(self, parser):
        args = parser.parse_args(["-s", "vpn.example.com", "--allowed-hosts", "idp.example.com"])
        assert args.allowed_hosts == "idp.example.com"

    def test_multiple_hosts(self, parser):
        args = parser.parse_args(
            ["-s", "vpn.example.com", "--allowed-hosts", "idp.x,*.duosecurity.com"]
        )
        assert args.allowed_hosts == "idp.x,*.duosecurity.com"


class TestProfilesCopySubcommand:
    def test_copy(self, main_parser):
        args = main_parser.parse_args(["profiles", "copy", "work", "work-copy"])
        assert args.profiles_action == "copy"
        assert args.source == "work"
        assert args.dest == "work-copy"
        assert args.force is False

    def test_copy_force(self, main_parser):
        args = main_parser.parse_args(["profiles", "copy", "work", "x", "--force"])
        assert args.force is True


class TestConfigImportSubcommand:
    def test_import_default(self, main_parser):
        args = main_parser.parse_args(["config", "import", "/tmp/x.toml"])
        assert args.config_action == "import"
        assert args.other_file == "/tmp/x.toml"
        assert args.force is False

    def test_import_force(self, main_parser):
        args = main_parser.parse_args(["config", "import", "/tmp/x.toml", "--force"])
        assert args.force is True


class TestOnErrorFlag:
    def test_default_empty(self, parser):
        args = parser.parse_args(["-s", "vpn.example.com"])
        assert args.on_error == ""

    def test_set(self, parser):
        args = parser.parse_args(["-s", "vpn.example.com", "--on-error", "/usr/bin/notify-error"])
        assert args.on_error == "/usr/bin/notify-error"


class TestGroupsRenameSubcommand:
    def test_groups_rename(self, main_parser):
        args = main_parser.parse_args(["groups", "rename", "work", "office"])
        assert args.groups_action == "rename"
        assert args.old_name == "work"
        assert args.new_name == "office"


class TestServiceUserMode:
    def test_install_user_mode(self):
        from openconnect_saml.cli import create_service_argparser

        p = create_service_argparser()
        args = p.parse_args(["install", "-s", "vpn.example.com", "--user"])
        assert args.user_mode is True

    def test_install_default_system_mode(self):
        from openconnect_saml.cli import create_service_argparser

        p = create_service_argparser()
        args = p.parse_args(["install", "-s", "vpn.example.com"])
        assert args.user_mode is False


class TestVersionFlag:
    def test_version_default_false(self, parser):
        args = parser.parse_args(["-s", "vpn.example.com"])
        assert args.version is False

    def test_version_set(self, parser):
        args = parser.parse_args(["--version"])
        assert args.version is True

    def test_check_set(self, parser):
        args = parser.parse_args(["--version", "--check"])
        assert args.check is True


class TestExportEncrypted:
    def test_format_encrypted_accepted(self, main_parser):
        args = main_parser.parse_args(["profiles", "export", "work", "--format", "encrypted"])
        assert args.format == "encrypted"


class TestExportFormatFlag:
    def test_export_format_default_json(self, main_parser):
        args = main_parser.parse_args(["profiles", "export", "work"])
        assert args.format == "json"

    def test_export_format_nmconnection(self, main_parser):
        args = main_parser.parse_args(["profiles", "export", "work", "--format", "nmconnection"])
        assert args.format == "nmconnection"

    def test_export_format_short_flag(self, main_parser):
        args = main_parser.parse_args(["profiles", "export", "work", "-f", "nmconnection"])
        assert args.format == "nmconnection"

    def test_export_format_invalid(self, main_parser):
        with pytest.raises(SystemExit):
            main_parser.parse_args(["profiles", "export", "work", "--format", "yaml"])


class TestBasicArgs:
    def test_server_arg(self, parser):
        args = parser.parse_args(["--server", "vpn.example.com"])
        assert args.server == "vpn.example.com"

    def test_server_short(self, parser):
        args = parser.parse_args(["-s", "vpn.example.com"])
        assert args.server == "vpn.example.com"

    def test_user_arg(self, parser):
        args = parser.parse_args(["-s", "vpn.example.com", "--user", "testuser"])
        assert args.user == "testuser"

    def test_user_short(self, parser):
        args = parser.parse_args(["-s", "vpn.example.com", "-u", "testuser"])
        assert args.user == "testuser"

    def test_proxy_arg(self, parser):
        args = parser.parse_args(["-s", "vpn.example.com", "--proxy", "http://proxy:8080"])
        assert args.proxy == "http://proxy:8080"


class TestNewFlags:
    def test_no_sudo(self, parser):
        args = parser.parse_args(["-s", "vpn.example.com", "--no-sudo"])
        assert args.no_sudo is True

    def test_no_sudo_default(self, parser):
        args = parser.parse_args(["-s", "vpn.example.com"])
        assert args.no_sudo is False

    def test_csd_wrapper(self, parser):
        args = parser.parse_args(["-s", "vpn.example.com", "--csd-wrapper", "/path/to/csd.sh"])
        assert args.csd_wrapper == "/path/to/csd.sh"

    def test_csd_wrapper_default(self, parser):
        args = parser.parse_args(["-s", "vpn.example.com"])
        assert args.csd_wrapper is None

    def test_ssl_legacy(self, parser):
        args = parser.parse_args(["-s", "vpn.example.com", "--ssl-legacy"])
        assert args.ssl_legacy is True

    def test_ssl_legacy_default(self, parser):
        args = parser.parse_args(["-s", "vpn.example.com"])
        assert args.ssl_legacy is False

    def test_timeout(self, parser):
        args = parser.parse_args(["-s", "vpn.example.com", "--timeout", "60"])
        assert args.timeout == 60

    def test_timeout_default(self, parser):
        args = parser.parse_args(["-s", "vpn.example.com"])
        assert args.timeout is None

    def test_window_size(self, parser):
        args = parser.parse_args(["-s", "vpn.example.com", "--window-size", "1024x768"])
        assert args.window_size == "1024x768"

    def test_window_size_default(self, parser):
        args = parser.parse_args(["-s", "vpn.example.com"])
        assert args.window_size is None

    def test_on_connect(self, parser):
        args = parser.parse_args(["-s", "vpn.example.com", "--on-connect", "/usr/bin/script.sh"])
        assert args.on_connect == "/usr/bin/script.sh"

    def test_on_disconnect(self, parser):
        args = parser.parse_args(["-s", "vpn.example.com", "--on-disconnect", "/usr/bin/down.sh"])
        assert args.on_disconnect == "/usr/bin/down.sh"

    def test_reset_credentials(self, parser):
        args = parser.parse_args(["-s", "vpn.example.com", "--reset-credentials"])
        assert args.reset_credentials is True


class TestAuthenticateFlag:
    def test_authenticate_json(self, parser):
        args = parser.parse_args(["-s", "vpn.example.com", "--authenticate", "json"])
        assert args.authenticate == "json"

    def test_authenticate_shell(self, parser):
        args = parser.parse_args(["-s", "vpn.example.com", "--authenticate", "shell"])
        assert args.authenticate == "shell"

    def test_authenticate_default_is_shell(self, parser):
        args = parser.parse_args(["-s", "vpn.example.com", "--authenticate"])
        assert args.authenticate == "shell"

    def test_no_authenticate(self, parser):
        args = parser.parse_args(["-s", "vpn.example.com"])
        assert args.authenticate is False


class TestBrowserDisplayMode:
    def test_shown(self, parser):
        args = parser.parse_args(["-s", "vpn.example.com", "--browser-display-mode", "shown"])
        assert args.browser_display_mode == "shown"

    def test_hidden(self, parser):
        args = parser.parse_args(["-s", "vpn.example.com", "--browser-display-mode", "hidden"])
        assert args.browser_display_mode == "hidden"

    def test_default_shown(self, parser):
        args = parser.parse_args(["-s", "vpn.example.com"])
        assert args.browser_display_mode == "shown"


class TestChromeChannel:
    def test_default_none(self, parser):
        args = parser.parse_args(["-s", "vpn.example.com"])
        assert args.chrome_channel is None

    def test_chrome(self, parser):
        args = parser.parse_args(
            ["-s", "vpn.example.com", "--browser", "chrome", "--chrome-channel", "chrome"]
        )
        assert args.chrome_channel == "chrome"

    def test_msedge(self, parser):
        args = parser.parse_args(["-s", "vpn.example.com", "--chrome-channel", "msedge"])
        assert args.chrome_channel == "msedge"


class TestLogLevel:
    def test_debug(self, parser):
        args = parser.parse_args(["-s", "vpn.example.com", "-l", "DEBUG"])
        assert args.log_level == 10

    def test_error(self, parser):
        args = parser.parse_args(["-s", "vpn.example.com", "-l", "ERROR"])
        assert args.log_level == 40

    def test_default_info(self, parser):
        args = parser.parse_args(["-s", "vpn.example.com"])
        assert args.log_level == 20


class TestOpenConnectArgs:
    def test_passthrough_args(self, parser):
        # parse_known_args collects unknown flags as openconnect passthrough.
        # main() strips a leading "--" separator before storing.
        args, unknown = parser.parse_known_args(
            ["-s", "vpn.example.com", "--", "--protocol", "anyconnect"]
        )
        if unknown and unknown[0] == "--":
            unknown = unknown[1:]
        assert unknown == ["--protocol", "anyconnect"]

    def test_no_passthrough(self, parser):
        args = parser.parse_args(["-s", "vpn.example.com"])
        assert args.openconnect_args == []

    def test_known_flag_not_forwarded(self, parser):
        # Regression: --reconnect after `connect PROFILE` was being passed
        # to openconnect via REMAINDER → openconnect prefix-matched it to
        # --reconnect-timeout and ate the server URL ("No server specified").
        # parse_known_args now consumes it on our side.
        args, unknown = parser.parse_known_args(["-s", "vpn.example.com", "--reconnect"])
        assert args.reconnect is True
        assert unknown == []

    def test_unknown_flag_goes_through(self, parser):
        args, unknown = parser.parse_known_args(["-s", "vpn.example.com", "--no-dtls"])
        assert unknown == ["--no-dtls"]


@pytest.mark.parametrize(
    ("argv", "expected"),
    [
        (["--no-totp", "connect", "work"], ["connect", "--no-totp", "work"]),
        (
            ["--no-totp", "connect", "work", "--", "--no-dtls"],
            ["connect", "--no-totp", "work", "--", "--no-dtls"],
        ),
        # The last one wins, so the order stays.
        (
            ["--user", "a", "connect", "work", "--user", "b"],
            ["connect", "--user", "a", "work", "--user", "b"],
        ),
        (
            ["--no-totp", "--config", "c", "-q", "connect", "work"],
            ["--config", "c", "-q", "connect", "--no-totp", "work"],
        ),
        (["--no-totp", "--config=c", "connect"], ["--config=c", "connect", "--no-totp"]),
        # The name of an option value is not a subcommand.
        (["--server", "x", "--user", "status"], None),
        (["--user", "connect", "connect", "work"], ["connect", "--user", "connect", "work"]),
        # Nor is an option of openconnect that this program does not know.
        (["--server", "x", "--script", "run"], None),
        (["--server", "x", "--", "status"], None),
        (["connect", "work", "--no-totp"], None),
        (["--quiet", "status"], None),
        ([], None),
    ],
)
def test_options_before_connect(argv, expected):
    from openconnect_saml import cli

    assert cli._subcommand_first(argv) == (argv if expected is None else expected)


def test_options_before_another_subcommand_are_refused(capsys):
    from openconnect_saml import cli

    with pytest.raises(SystemExit) as exc:
        cli._subcommand_first(["-l", "INFO", "status", "--json"])
    assert exc.value.code == 2
    assert "'status' must come before its options" in capsys.readouterr().err


@pytest.mark.parametrize(
    "argv",
    [
        ["connect", "work", "--detach", "--reconnect"],
        ["connect", "work", "--reconnect", "--background"],
        ["--server", "vpn.example.com", "--reconnect", "--detach"],
        ["connect", "work", "--reconnect", "--", "--detach"],
    ],
)
def test_detach_with_reconnect_is_refused(argv, capsys, monkeypatch):
    """Before, --detach was ignored without a word and the program stayed in
    the foreground."""
    from unittest.mock import patch

    from openconnect_saml import cli

    monkeypatch.setattr("sys.argv", ["openconnect-saml", *argv])
    with patch("openconnect_saml.app.run") as run, pytest.raises(SystemExit) as exc:
        cli.main()
    assert exc.value.code == 2
    assert not run.called
    assert "--detach and --reconnect cannot be combined" in capsys.readouterr().err
