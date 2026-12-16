"""Tests for damaged session records and signalling errors."""

from __future__ import annotations

import os

import pytest


class TestSessionsExtras:
    @pytest.fixture(autouse=True)
    def _state(self, tmp_path, monkeypatch):
        monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
        self.tmp = tmp_path

    def test_pid_alive_rejects_non_positive(self):
        from openconnect_saml import sessions

        assert sessions._pid_alive(0) is False
        assert sessions._pid_alive(-1) is False

    def test_pid_alive_treats_permissionerror_as_alive(self, monkeypatch):
        from openconnect_saml import sessions

        def raise_perm(pid, sig):
            raise PermissionError("not your process")

        monkeypatch.setattr(sessions.os, "kill", raise_perm)
        assert sessions._pid_alive(12345) is True

    def test_record_swallows_oserror(self, monkeypatch):
        from openconnect_saml import sessions

        # Make write_text raise OSError. record() should log a warning and
        # still return the (would-be) path rather than re-raising.
        def boom(self, *a, **kw):
            raise OSError("disk full")

        monkeypatch.setattr("pathlib.Path.write_text", boom)
        sess = sessions.Session(profile="work", server="vpn.example.com", pid=os.getpid())
        path = sessions.record(sess)
        assert path == sessions.session_file("work")
        assert not path.exists()

    def test_load_returns_none_on_corrupt_json(self):
        from openconnect_saml import sessions

        path = sessions.session_file("corrupt")
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        path.write_text("{ this is not json")
        assert sessions.load("corrupt") is None

    def test_list_active_skips_corrupt_files(self):
        from openconnect_saml import sessions

        # One good live record + one corrupt JSON file in the dir
        sessions.record(sessions.Session(profile="alive", server="s", pid=os.getpid()))
        bad = sessions._state_dir() / "broken.json"
        bad.write_text("{ not json")
        active = sessions.list_active()
        assert [s.profile for s in active] == ["alive"]
        # Corrupt file should be left in place (we can't tell what to do
        # with it); the real cleanup is for stale-but-valid records.
        assert bad.exists()

    def test_kill_returns_false_on_processlookuperror(self, monkeypatch):
        from openconnect_saml import sessions

        sessions.record(sessions.Session(profile="ghost", server="s", pid=os.getpid()))

        def raise_lookup(pid, sig):
            if sig == 0:
                # liveness probe - pretend it's alive so load() succeeds
                return
            raise ProcessLookupError

        monkeypatch.setattr(sessions.os, "kill", raise_lookup)
        assert sessions.kill("ghost", timeout=0.1) is False
        assert not sessions.session_file("ghost").exists()

    @pytest.mark.skipif(
        not hasattr(__import__("signal"), "SIGKILL"),
        reason="SIGKILL is POSIX-only; Windows SIGTERM is already TerminateProcess",
    )
    def test_kill_escalates_to_sigkill_when_term_ignored(self, monkeypatch):
        """If SIGTERM doesn't kill the process within the timeout, kill()
        sends SIGKILL and removes the record."""
        import signal as _signal

        from openconnect_saml import sessions

        sessions.record(sessions.Session(profile="zombie", server="s", pid=os.getpid()))
        sent = []

        def fake_kill(pid, sig):
            sent.append(sig)
            # Liveness probes always report alive, so SIGTERM polling
            # times out and we escalate.
            return

        monkeypatch.setattr(sessions.os, "kill", fake_kill)
        # tiny timeout so the test is fast
        assert sessions.kill("zombie", timeout=0.05) is True
        assert _signal.SIGTERM in sent
        assert _signal.SIGKILL in sent
        assert not sessions.session_file("zombie").exists()
