"""Tests for malformed AnyConnect profiles."""

from __future__ import annotations

from unittest.mock import patch


class TestProfileMalformedEntry:
    def test_malformed_host_entry_skipped(self, tmp_path):
        """An entry that raises during HostProfile construction is skipped,
        not propagated, and the rest of the file still parses."""
        profile = tmp_path / "mixed.xml"
        # The first entry has a HostName subtree (lxml.objectify returns
        # an ObjectifiedElement, not str) which makes ``str(...)`` work
        # fine, so to actually trigger the AttributeError/TypeError
        # branch we patch HostProfile to raise on the first call.
        profile.write_text("""<?xml version="1.0" encoding="UTF-8"?>
<AnyConnectProfile xmlns="http://schemas.xmlsoap.org/encoding/">
  <ServerList>
    <HostEntry>
      <HostName>Bad</HostName>
      <HostAddress>bad.example.com</HostAddress>
      <UserGroup>g</UserGroup>
    </HostEntry>
    <HostEntry>
      <HostName>Good</HostName>
      <HostAddress>good.example.com</HostAddress>
      <UserGroup>g</UserGroup>
    </HostEntry>
  </ServerList>
</AnyConnectProfile>""")

        from openconnect_saml import profile as profile_mod

        real = profile_mod.HostProfile
        calls = {"n": 0}

        def flaky(**kwargs):
            calls["n"] += 1
            if calls["n"] == 1:
                raise AttributeError("simulated bad HostEntry")
            return real(**kwargs)

        with patch.object(profile_mod, "HostProfile", side_effect=flaky):
            result = profile_mod._get_profiles_from_one_file(profile)

        assert len(result) == 1
        assert result[0].name == "Good"
