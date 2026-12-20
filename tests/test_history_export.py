"""Tests for history export, statistics and the connection tracker."""

from __future__ import annotations

import json
from types import SimpleNamespace
from unittest.mock import patch

import pytest


def _make_args(**kwargs):
    """Build a SimpleNamespace to simulate argparse Namespace."""
    return SimpleNamespace(**kwargs)


class TestHistoryExport:
    """_export_history handles OSError gracefully."""

    def _make_history_path(self, tmp_path, entries=None):
        hp = tmp_path / "history.jsonl"
        if entries:
            with hp.open("w") as f:
                for e in entries:
                    f.write(json.dumps(e) + "\n")
        return hp

    @pytest.fixture
    def tmp_history(self, tmp_path, monkeypatch):
        monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
        state_dir = tmp_path / "openconnect-saml"
        state_dir.mkdir()
        return state_dir

    def test_export_json_ioerror_returns_1(self, tmp_history, capsys):
        """JSON export returns 1 when file write fails."""
        from openconnect_saml import history

        hp = tmp_history / "history.jsonl"
        hp.write_text(json.dumps({"event": "connected", "server": "s", "profile": "p"}) + "\n")

        args = _make_args(format="json", file="/nonexistent/dir/out.json")
        with patch(
            "openconnect_saml.history.history_path",
            return_value=hp,
        ):
            rc = history._export_history(args)

        assert rc == 1
        out = capsys.readouterr()
        assert "Error" in out.err

    def test_export_csv_ioerror_returns_1(self, tmp_history, capsys):
        """CSV export returns 1 when file write fails."""
        from openconnect_saml import history

        hp = tmp_history / "history.jsonl"
        hp.write_text(json.dumps({"event": "connected", "server": "s", "profile": "p"}) + "\n")

        args = _make_args(format="csv", file="/nonexistent/dir/out.csv")
        with patch(
            "openconnect_saml.history.history_path",
            return_value=hp,
        ):
            rc = history._export_history(args)

        assert rc == 1
        out = capsys.readouterr()
        assert "Error" in out.err

    def test_export_json_to_file_success(self, tmp_history, tmp_path, capsys):
        """JSON export to writable path returns 0 and writes the file."""
        from openconnect_saml import history

        hp = tmp_history / "history.jsonl"
        hp.write_text(json.dumps({"event": "connected", "server": "s", "profile": "p"}) + "\n")
        out_file = tmp_path / "export.json"

        args = _make_args(format="json", file=str(out_file))
        with patch("openconnect_saml.history.history_path", return_value=hp):
            rc = history._export_history(args)

        assert rc == 0
        assert out_file.exists()
        data = json.loads(out_file.read_text())
        assert len(data) == 1

    def test_export_csv_to_file_success(self, tmp_history, tmp_path, capsys):
        """CSV export to writable path returns 0 and writes the file."""
        from openconnect_saml import history

        hp = tmp_history / "history.jsonl"
        hp.write_text(
            json.dumps(
                {
                    "event": "connected",
                    "server": "s",
                    "profile": "p",
                    "user": "u",
                    "timestamp": "2026-01-01T00:00:00+00:00",
                    "duration_seconds": None,
                    "message": "",
                }
            )
            + "\n"
        )
        out_file = tmp_path / "export.csv"

        args = _make_args(format="csv", file=str(out_file))
        with patch("openconnect_saml.history.history_path", return_value=hp):
            rc = history._export_history(args)

        assert rc == 0
        assert out_file.exists()
        content = out_file.read_text()
        assert "timestamp" in content
        assert "event" in content

    def test_export_invalid_format_returns_1(self, tmp_history, capsys):
        """Unsupported format string returns 1."""
        from openconnect_saml import history

        args = _make_args(format="xml", file=None)
        rc = history._export_history(args)
        assert rc == 1
        out = capsys.readouterr()
        assert "unsupported format" in out.err.lower()


class TestParseSince:
    """Test _parse_since with all supported formats."""

    def test_minutes_ago(self):
        from openconnect_saml.history import _parse_since

        dt = _parse_since("5 minutes ago")
        assert dt is not None

    def test_hours_ago(self):
        from openconnect_saml.history import _parse_since

        dt = _parse_since("2 hours ago")
        assert dt is not None

    def test_days_ago(self):
        from openconnect_saml.history import _parse_since

        dt = _parse_since("1 day ago")
        assert dt is not None

    def test_weeks_ago(self):
        from openconnect_saml.history import _parse_since

        dt = _parse_since("1 week ago")
        assert dt is not None

    def test_seconds_ago(self):
        from openconnect_saml.history import _parse_since

        dt = _parse_since("30 seconds ago")
        assert dt is not None

    def test_iso_with_tz(self):
        from openconnect_saml.history import _parse_since

        dt = _parse_since("2026-01-01T12:00:00+00:00")
        assert dt is not None
        assert dt.tzinfo is not None

    def test_iso_without_tz_gets_utc(self):
        from datetime import timezone

        from openconnect_saml.history import _parse_since

        dt = _parse_since("2026-01-01T12:00:00")
        assert dt is not None
        assert dt.tzinfo == timezone.utc

    def test_invalid_returns_none(self):
        from openconnect_saml.history import _parse_since

        assert _parse_since("not a date") is None

    def test_unknown_unit_returns_none(self):
        from openconnect_saml.history import _parse_since

        assert _parse_since("5 fortnights ago") is None

    def test_non_numeric_n_returns_none(self):
        from openconnect_saml.history import _parse_since

        assert _parse_since("many days ago") is None


class TestComputeStats:
    """Test compute_stats edge cases."""

    def test_empty_entries(self):
        from openconnect_saml.history import compute_stats

        stats = compute_stats([])
        assert stats["total_connections"] == 0
        assert stats["total_seconds"] == 0.0
        assert stats["avg_seconds"] == 0.0
        assert stats["error_count"] == 0
        assert stats["most_used_profile"] is None
        assert stats["first_seen"] is None
        assert stats["last_seen"] is None

    def test_single_connection(self):
        from openconnect_saml.history import compute_stats

        entries = [
            {
                "event": "connected",
                "server": "s",
                "profile": "work",
                "timestamp": "2026-01-01T00:00:00+00:00",
            },
            {
                "event": "disconnected",
                "server": "s",
                "profile": "work",
                "duration_seconds": 120.0,
                "timestamp": "2026-01-01T00:02:00+00:00",
            },
        ]
        stats = compute_stats(entries)
        assert stats["total_connections"] == 1
        assert stats["total_seconds"] == 120.0
        assert stats["avg_seconds"] == 120.0
        assert stats["most_used_profile"] == "work"

    def test_multiple_profiles(self):
        from openconnect_saml.history import compute_stats

        entries = [
            {"event": "connected", "profile": "work", "server": "s", "timestamp": "t1"},
            {"event": "connected", "profile": "work", "server": "s", "timestamp": "t2"},
            {"event": "connected", "profile": "lab", "server": "s", "timestamp": "t3"},
            {"event": "error", "profile": "work", "server": "s", "timestamp": "t4"},
        ]
        stats = compute_stats(entries)
        assert stats["total_connections"] == 3
        assert stats["error_count"] == 1
        assert stats["most_used_profile"] == "work"


class TestConnectionTracker:
    """Test ConnectionTracker full lifecycle."""

    def test_start_and_stop(self, tmp_path, monkeypatch):
        """ConnectionTracker.start() and stop() log events."""
        monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
        (tmp_path / "openconnect-saml").mkdir(parents=True, exist_ok=True)

        from openconnect_saml.history import ConnectionTracker

        tracker = ConnectionTracker("vpn.example.com", "work", "alice")
        tracker.start()
        tracker.stop("user disconnected")

        from openconnect_saml.history import read_history

        entries = read_history()
        events = [e["event"] for e in entries]
        assert "connected" in events
        assert "disconnected" in events

    def test_reconnecting(self, tmp_path, monkeypatch):
        """ConnectionTracker.reconnecting() logs a reconnecting event."""
        monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
        (tmp_path / "openconnect-saml").mkdir(parents=True, exist_ok=True)

        from openconnect_saml.history import ConnectionTracker

        tracker = ConnectionTracker("vpn.example.com", "work")
        tracker.reconnecting(attempt=1, delay=5)

        from openconnect_saml.history import read_history

        entries = read_history()
        assert any(e["event"] == "reconnecting" for e in entries)

    def test_error(self, tmp_path, monkeypatch):
        """ConnectionTracker.error() logs an error event."""
        monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
        (tmp_path / "openconnect-saml").mkdir(parents=True, exist_ok=True)

        from openconnect_saml.history import ConnectionTracker

        tracker = ConnectionTracker("vpn.example.com")
        tracker.error("TLS handshake failed")

        from openconnect_saml.history import read_history

        entries = read_history()
        assert any(e["event"] == "error" for e in entries)

    def test_stop_without_start(self, tmp_path, monkeypatch):
        """ConnectionTracker.stop() without start() doesn't crash."""
        monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
        (tmp_path / "openconnect-saml").mkdir(parents=True, exist_ok=True)

        from openconnect_saml.history import ConnectionTracker

        tracker = ConnectionTracker("vpn.example.com")
        tracker.stop("reason")  # _start is None → duration should be None
