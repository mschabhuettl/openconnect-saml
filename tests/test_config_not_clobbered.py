"""A configuration file that cannot be read or written must not be lost."""

import sys

import pytest
import toml

from openconnect_saml import config
from openconnect_saml.config import Config, ProfileConfig

GOOD = """\
schema_version = 2

[profiles.work]
server = "vpn.example.com"
"""


@pytest.fixture
def cfg_file(tmp_path, monkeypatch):
    path = tmp_path / "config.toml"
    monkeypatch.setenv(config.CONFIG_ENV_VAR, str(path))
    monkeypatch.setattr(config, "_unreadable_path", None)
    return path


def test_unknown_key_does_not_wipe_the_profiles_on_next_save(cfg_file):
    """E.g. a config written by a newer version, read after a downgrade."""
    cfg_file.write_text(GOOD + '\n[brand_new_section]\nkey = "value"\n')
    original = cfg_file.read_text()

    cfg = config.load()
    assert cfg.profiles == {}  # could not be read, defaults are used
    config.save(cfg)  # what every successful login does

    backup = cfg_file.with_name("config.toml.unreadable")
    assert backup.read_text() == original
    assert toml.load(cfg_file)["profiles"] == {}


def test_syntax_error_keeps_the_file_as_backup(cfg_file):
    cfg_file.write_text("this is not valid toml {{{{")
    config.save(config.load())
    assert cfg_file.with_name("config.toml.unreadable").read_text().startswith("this is not")


def test_readable_config_gets_no_backup(cfg_file):
    cfg_file.write_text(GOOD)
    cfg = config.load()
    cfg.add_profile("lab", ProfileConfig(server="lab.example.com"))
    config.save(cfg)
    assert not cfg_file.with_name("config.toml.unreadable").exists()
    assert set(toml.load(cfg_file)["profiles"]) == {"work", "lab"}
    assert not cfg_file.with_name("config.toml.tmp").exists()


def test_failed_write_leaves_the_old_file_intact(cfg_file, monkeypatch):
    cfg_file.write_text(GOOD)
    cfg = config.load()

    def boom(_):
        raise ValueError("cannot serialise")

    monkeypatch.setattr(config.toml, "dumps", boom)
    config.save(cfg)
    assert cfg_file.read_text() == GOOD
    assert not cfg_file.with_name("config.toml.tmp").exists()


def test_failed_replace_leaves_the_old_file_intact(cfg_file, monkeypatch):
    cfg_file.write_text(GOOD)
    cfg = config.load()
    cfg.add_profile("lab", ProfileConfig(server="lab.example.com"))

    def boom(src, dst):
        raise OSError("disk full")

    monkeypatch.setattr(config.os, "replace", boom)
    config.save(cfg)
    assert cfg_file.read_text() == GOOD
    assert not cfg_file.with_name("config.toml.tmp").exists()


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX file modes and symlinks")
def test_new_file_is_private_and_symlink_is_kept(tmp_path, monkeypatch):
    real = tmp_path / "dotfiles" / "config.toml"
    real.parent.mkdir()
    real.write_text(GOOD)
    link = tmp_path / "config.toml"
    link.symlink_to(real)
    monkeypatch.setenv(config.CONFIG_ENV_VAR, str(link))
    monkeypatch.setattr(config, "_unreadable_path", None)

    config.save(Config())
    assert link.is_symlink()
    assert real.stat().st_mode & 0o777 == 0o600
    assert "schema_version" in real.read_text()


def test_file_repaired_in_the_meantime_is_not_moved_aside(cfg_file):
    cfg_file.write_text("this is not valid toml {{{{")
    config.load()
    cfg_file.write_text(GOOD)
    config.save(config.load())
    assert not cfg_file.with_name("config.toml.unreadable").exists()
    assert "work" in toml.load(cfg_file)["profiles"]
