"""Tests for the file names of session records."""

from __future__ import annotations


class TestSessionsSafeName:
    def test_normal_name(self):
        from openconnect_saml.sessions import _safe_name

        assert _safe_name("work") == "work"

    def test_name_with_spaces(self):
        from openconnect_saml.sessions import _safe_name

        result = _safe_name("my profile")
        assert " " not in result

    def test_name_with_path_traversal(self):
        from openconnect_saml.sessions import _safe_name

        result = _safe_name("../../etc/passwd")
        # Forward slashes are replaced, preventing directory traversal
        assert "/" not in result
        # The result is used as a filename component; the containing dir is 0o700
        # so path traversal to parent dirs is blocked at the OS level even if
        # dots remain in the sanitised name.
        assert "passwd" in result  # basename preserved for debugging

    def test_empty_name_becomes_default(self):
        from openconnect_saml.sessions import _safe_name

        assert _safe_name("") == "default"
        assert _safe_name(None) == "default"  # type: ignore[arg-type]

    def test_special_chars_replaced(self):
        from openconnect_saml.sessions import _safe_name

        result = _safe_name("my@profile!")
        assert "@" not in result
        assert "!" not in result
