"""Tests for auto-reconnect logic."""

from __future__ import annotations

import argparse
import os
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
import requests

from openconnect_saml import once
from openconnect_saml.app import RECONNECT_BACKOFF, _run_with_reconnect
from openconnect_saml.authenticator import (
    AuthenticationError,
    AuthResponseError,
    LoginNotCompletedError,
)
from openconnect_saml.browser import Terminated
from openconnect_saml.headless import HeadlessAuthError


class TestReconnectBackoff:
    def test_backoff_schedule(self):
        """Verify backoff schedule: 30s, 60s, 120s, 300s."""
        assert RECONNECT_BACKOFF == [30, 60, 120, 300]

    def test_backoff_last_value_repeats(self):
        """After exhausting the schedule, the last value (300s) should be used."""
        for i in range(10):
            idx = min(i, len(RECONNECT_BACKOFF) - 1)
            assert RECONNECT_BACKOFF[idx] == RECONNECT_BACKOFF[min(i, 3)]


class TestRunWithReconnect:
    def _make_args(self, **kwargs):
        defaults = {
            "proxy": None,
            "ac_version": "4.7.00136",
            "openconnect_args": [],
            "no_sudo": True,
            "csd_wrapper": None,
            "reconnect": True,
            "max_retries": None,
            "headless": True,
            "browser": None,
            "browser_display_mode": "shown",
            "server": "vpn.example.com",
            "user": None,
            "usergroup": "",
            "authgroup": "",
            "profile_path": None,
            "use_profile_selector": False,
            "authenticate": False,
            "on_connect": "",
            "on_disconnect": "",
            "reset_credentials": False,
            "timeout": 30,
            "window_size": None,
            "ssl_legacy": False,
        }
        defaults.update(kwargs)
        return argparse.Namespace(**defaults)

    def _make_cfg(self):
        cfg = MagicMock()
        cfg.on_connect = ""
        cfg.on_disconnect = ""
        return cfg

    @patch("openconnect_saml.app.run_openconnect", return_value=0)
    @patch("openconnect_saml.app.handle_disconnect")
    def test_clean_exit_no_retry(self, mock_disconnect, mock_run):
        """Clean exit (rc=0) should not retry."""
        args = self._make_args()
        cfg = self._make_cfg()
        auth_response = MagicMock()
        profile = MagicMock()

        result = _run_with_reconnect(args, cfg, auth_response, profile)
        assert result == 0
        mock_run.assert_called_once()
        mock_disconnect.assert_called_once()

    @patch("openconnect_saml.app._run", new_callable=AsyncMock)
    @patch("openconnect_saml.app.run_openconnect")
    @patch("openconnect_saml.app.handle_disconnect")
    @patch("time.sleep")
    def test_retry_then_success(self, mock_sleep, mock_disconnect, mock_run, mock_reauth):
        """Should retry on failure, then succeed."""
        # First call fails, second succeeds
        mock_run.side_effect = [1, 0]
        mock_reauth.return_value = (MagicMock(), MagicMock())

        args = self._make_args()
        cfg = self._make_cfg()

        result = _run_with_reconnect(args, cfg, MagicMock(), MagicMock())
        assert result == 0
        assert mock_run.call_count == 2
        mock_sleep.assert_called_once_with(30)  # First backoff

    @patch("openconnect_saml.app._run", new_callable=AsyncMock)
    @patch("openconnect_saml.app.run_openconnect", return_value=1)
    @patch("openconnect_saml.app.handle_disconnect")
    @patch("time.sleep")
    def test_max_retries_reached(self, mock_sleep, mock_disconnect, mock_run, mock_reauth):
        """Should stop after max_retries.

        With max_retries=2: initial run (fails) → attempt=1 (retry, fails) → attempt=2 (stop).
        So run_openconnect is called twice (initial + 1 retry before hitting limit).
        """
        mock_reauth.return_value = (MagicMock(), MagicMock())

        args = self._make_args(max_retries=2)
        cfg = self._make_cfg()

        result = _run_with_reconnect(args, cfg, MagicMock(), MagicMock(), max_retries=2)
        assert result == 1
        assert mock_run.call_count == 2  # Initial + 1 retry before hitting max
        mock_disconnect.assert_called_once()

    @patch("openconnect_saml.app._run", new_callable=AsyncMock)
    @patch("openconnect_saml.app.run_openconnect", return_value=1)
    @patch("openconnect_saml.app.handle_disconnect")
    @patch("time.sleep")
    @patch("openconnect_saml.app.TUNNEL_UP_SECONDS", 0)  # each time the tunnel was up
    def test_backoff_increases(self, mock_sleep, mock_disconnect, mock_run, mock_reauth):
        """Backoff should increase per schedule."""
        mock_reauth.return_value = (MagicMock(), MagicMock())

        args = self._make_args(max_retries=5)
        cfg = self._make_cfg()

        result = _run_with_reconnect(args, cfg, MagicMock(), MagicMock(), max_retries=5)
        assert result == 1
        sleep_calls = [c[0][0] for c in mock_sleep.call_args_list]
        assert sleep_calls == [30, 60, 120, 300]

    @patch("openconnect_saml.app.run_openconnect", side_effect=KeyboardInterrupt)
    @patch("openconnect_saml.app.handle_disconnect")
    def test_keyboard_interrupt(self, mock_disconnect, mock_run):
        """CTRL-C during openconnect should exit cleanly."""
        args = self._make_args()
        cfg = self._make_cfg()

        result = _run_with_reconnect(args, cfg, MagicMock(), MagicMock())
        assert result == 0
        mock_disconnect.assert_called_once()

    @patch("openconnect_saml.app._run", new_callable=AsyncMock)
    @patch("openconnect_saml.app.run_openconnect", return_value=1)
    @patch("openconnect_saml.app.handle_disconnect")
    @patch("time.sleep")
    def test_reauth_failure_continues(self, mock_sleep, mock_disconnect, mock_run, mock_reauth):
        """Re-authentication failure should continue retrying."""
        mock_reauth.side_effect = [Exception("auth failed"), (MagicMock(), MagicMock())]
        mock_run.side_effect = [1, 1, 0]

        args = self._make_args(max_retries=3)
        cfg = self._make_cfg()

        _run_with_reconnect(args, cfg, MagicMock(), MagicMock(), max_retries=3)
        # After first failure + reauth failure, continues to try again
        assert mock_sleep.call_count >= 1


class TestLoginFailsOnReconnect:
    """After a lost tunnel a refused login ends the run; other errors are tried again."""

    def _run(self, error):
        with (
            patch("openconnect_saml.app._run", new_callable=AsyncMock) as login,
            patch("openconnect_saml.app.run_openconnect", return_value=1) as connect,
            patch("openconnect_saml.app.handle_disconnect"),
            patch("time.sleep"),
        ):
            login.side_effect = [error, (MagicMock(), MagicMock())]
            rc = _run_with_reconnect(
                MagicMock(), MagicMock(), MagicMock(), MagicMock(), max_retries=3
            )
        return rc, login.call_count, connect.call_count

    @pytest.mark.parametrize(
        "error", [HeadlessAuthError("asks again"), LoginNotCompletedError("no token")]
    )
    def test_refused_login_is_not_tried_again(self, error):
        assert self._run(error) == (27, 1, 1)

    def test_closed_browser_window_ends_the_run_as_at_the_first_login(self):
        assert self._run(Terminated()) == (2, 1, 1)

    @pytest.mark.parametrize(
        "error",
        [
            requests.ConnectionError("down"),
            AuthResponseError("odd answer"),
            AuthenticationError("odd answer of the gateway"),
            OSError("x"),
        ],
    )
    def test_other_errors_are_tried_again(self, error):
        rc, logins, connects = self._run(error)
        assert rc == 1  # of openconnect, when the retries are used up
        assert logins == 2 and connects == 3


class TestOpenconnectDoesNotStayUp:
    """A login that works does not help when openconnect ends at once."""

    def _run(self, seconds, unit=False, stdin="not a terminal"):
        """``seconds``: how long openconnect ran each time before it ended with 1.

        After the last of them it is interrupted, as by the end of a unit."""
        clock = [0.0]
        runs = iter(seconds)

        def openconnect(*args, **kwargs):
            try:
                clock[0] += next(runs)
            except StopIteration:
                raise KeyboardInterrupt from None
            return 1

        def sleep(seconds):
            clock[0] += seconds
            if clock[0] >= 3600:
                raise KeyboardInterrupt

        with (
            patch("openconnect_saml.app._run", new_callable=AsyncMock) as login,
            patch("openconnect_saml.app.run_openconnect", side_effect=openconnect) as connect,
            patch("openconnect_saml.app.handle_disconnect"),
            patch("time.sleep", side_effect=sleep),
            patch("time.monotonic", side_effect=lambda: clock[0]),
            patch.dict("os.environ", {"INVOCATION_ID": "1"} if unit else {}),
            patch("sys.stdin", None if stdin is None else MagicMock()) as input_,
        ):
            if stdin is not None:
                input_.isatty.return_value = stdin == "terminal"
            if not unit:
                os.environ.pop("INVOCATION_ID", None)
            login.return_value = (MagicMock(), MagicMock())
            rc = _run_with_reconnect(MagicMock(), MagicMock(), MagicMock(), MagicMock())
        return rc, connect.call_count, login.call_count

    def test_three_times_in_a_row_ends_the_run(self):
        assert self._run([2, 2, 2]) == (1, 3, 2)

    def test_a_tunnel_that_was_up_starts_the_count_again(self):
        assert self._run([2, 2, 600, 2, 2, 2]) == (1, 6, 5)

    def test_a_login_that_cannot_be_reached_does_not_count(self):
        """While the login page cannot be reached, openconnect ends at once with
        the old answer. That is an outage, and it is waited out as before."""
        logins = iter([OSError("no network")] * 5 + [(MagicMock(), MagicMock())] * 9)
        with (
            patch("openconnect_saml.app._run", new_callable=AsyncMock, side_effect=logins),
            patch("openconnect_saml.app.run_openconnect", return_value=1) as connect,
            patch("openconnect_saml.app.handle_disconnect"),
            patch("time.sleep"),
            patch.dict("os.environ"),
        ):
            os.environ.pop("INVOCATION_ID", None)
            rc = _run_with_reconnect(MagicMock(), MagicMock(), MagicMock(), MagicMock())
        # The first one, five with the old answer that do not count, then two
        # more after a login that worked: three in all that count.
        assert (rc, connect.call_count) == (1, 1 + 5 + 2)

    @pytest.mark.parametrize(("up_in_rounds", "rounds"), [(range(6), 6), ([0], 4)])
    def test_a_tunnel_that_the_local_mode_saw_up_does_not_count(self, up_in_rounds, rounds):
        """``up_in_rounds``: in which runs of openconnect the ports could be used.
        What one run saw does not hold for the next."""
        local = MagicMock()
        ran = iter(range(6))

        def openconnect(*args, **kwargs):
            if next(ran) in up_in_rounds:
                local.was_up = True
            return 1

        with (
            patch("openconnect_saml.app._run", new_callable=AsyncMock) as login,
            patch("openconnect_saml.app.run_openconnect", side_effect=openconnect) as connect,
            patch("openconnect_saml.app.handle_disconnect"),
            patch("time.sleep"),
            patch.dict("os.environ"),
        ):
            os.environ.pop("INVOCATION_ID", None)
            login.return_value = (MagicMock(), MagicMock())
            _run_with_reconnect(
                MagicMock(), MagicMock(), MagicMock(), MagicMock(), max_retries=6, local=local
            )
        assert connect.call_count == rounds

    def test_started_by_hand_in_a_terminal_that_systemd_started_it_ends(self):
        """Such a terminal hands on the variable that marks a unit."""
        assert self._run([2, 2, 2], unit=True, stdin="terminal") == (1, 3, 2)

    def test_in_a_unit_without_stdin_it_goes_on(self):
        assert self._run([2] * 100, unit=True, stdin=None)[0] == 0

    def test_a_tunnel_with_the_answer_of_an_older_login_starts_the_count_again(self):
        ran = iter([2, 2, 600, 2, 2, 2])
        clock = [0.0]

        def openconnect(*args, **kwargs):
            clock[0] += next(ran)
            return 1

        logins = iter([(MagicMock(), MagicMock()), OSError("no network")])
        with (
            patch(
                "openconnect_saml.app._run",
                new_callable=AsyncMock,
                side_effect=lambda *a: next(logins, (MagicMock(), MagicMock())),
            ),
            patch("openconnect_saml.app.run_openconnect", side_effect=openconnect) as connect,
            patch("openconnect_saml.app.handle_disconnect"),
            patch("time.sleep"),
            patch("time.monotonic", side_effect=lambda: clock[0]),
            patch.dict("os.environ"),
        ):
            os.environ.pop("INVOCATION_ID", None)
            rc = _run_with_reconnect(MagicMock(), MagicMock(), MagicMock(), MagicMock())
        # Two short ones, the long one after a login that failed, three short ones.
        assert (rc, connect.call_count) == (1, 6)

    def test_in_a_unit_it_goes_on_and_no_faster_than_before(self):
        """Ending there would mean a new start 30 seconds later, with the short
        pauses of a new run. In an hour: pauses of 30, 60 and 120 seconds, then
        one login every 5 minutes, which is what 0.30.0 did."""
        rc, connects, logins = self._run([2] * 100, unit=True)
        assert rc == 0  # interrupted when the hour was over, not ended by itself
        assert logins == 14
        with patch("openconnect_saml.app.ROUNDS_WITHOUT_TUNNEL", 10**9):  # as in 0.30.0
            assert self._run([2] * 100)[2] == 14


class TestAfterThePasswordWentOut:
    """Whatever ends a login after that, there is no second attempt."""

    def _run(self, gives_out, error):
        async def login(args, cfg):
            if gives_out:
                once.take("password")
            raise error

        with (
            patch("openconnect_saml.app._run", side_effect=login) as attempts,
            patch("openconnect_saml.app.run_openconnect", return_value=1),
            patch("openconnect_saml.app.handle_disconnect"),
            patch("time.sleep"),
        ):
            rc = _run_with_reconnect(
                MagicMock(), MagicMock(), MagicMock(), MagicMock(), max_retries=3
            )
        return rc, attempts.call_count

    @pytest.mark.parametrize(
        "error",
        [requests.ConnectionError("down"), KeyError("token"), Terminated(), OSError("x")],
    )
    def test_every_error_ends_the_run_as_a_failed_login(self, error):
        assert self._run(True, error) == (27, 1)

    def test_the_same_error_before_it_is_tried_again(self):
        rc, attempts = self._run(False, requests.ConnectionError("down"))
        assert rc == 1 and attempts == 2  # as often as openconnect ended

    def test_message_says_what_to_do(self, monkeypatch):
        from openconnect_saml.app import _login

        async def login(args, cfg):
            once.take("password")
            raise requests.ConnectionError("down")

        monkeypatch.setenv("INVOCATION_ID", "1")
        with (
            patch("openconnect_saml.app._run", side_effect=login),
            pytest.raises(LoginNotCompletedError, match="check it, then start the unit again"),
        ):
            _login(MagicMock(), MagicMock())

    def test_message_names_a_window_that_ended(self):
        """As a hidden window does that has waited too long."""
        pytest.importorskip("PyQt6.QtWebEngineWidgets")
        from openconnect_saml.app import _login
        from openconnect_saml.browser.browser import Browser

        async def login(args, cfg):
            once.take("password")
            browser = Browser.__new__(Browser)
            browser._urls = MagicMock(get=AsyncMock())
            browser.running = False
            await browser.page_loaded()

        with (
            patch("openconnect_saml.app._run", side_effect=login),
            pytest.raises(LoginNotCompletedError, match=r"\(the browser window ended\)"),
        ):
            _login(MagicMock(), MagicMock())


class TestReconnectKeepsConnectionOptions:
    @patch("openconnect_saml.app.handle_disconnect")
    @patch("openconnect_saml.app.run_openconnect", return_value=0)
    def test_client_certificate_and_cert_check_are_passed_on(self, mock_run, mock_disconnect):
        args = MagicMock(no_cert_check=True)
        cfg = MagicMock()
        _run_with_reconnect(
            args, cfg, MagicMock(), MagicMock(), cert="/c/client.pem", cert_key="/c/client.key"
        )
        kwargs = mock_run.call_args.kwargs
        assert kwargs["cert"] == "/c/client.pem"
        assert kwargs["cert_key"] == "/c/client.key"
        assert kwargs["no_cert_check"] is True
