"""The commands, options and settings shown in the documentation must exist."""

from __future__ import annotations

import argparse
import re
import shlex
from pathlib import Path

import pytest
import toml

from openconnect_saml import cli
from openconnect_saml.config import Config

ROOT = Path(__file__).parent.parent
PAGES = [ROOT / "README.md", *sorted((ROOT / "docs").glob("*.md"))]
REFERENCE = (ROOT / "docs" / "cli-reference.md").read_text(encoding="utf-8")


def _blocks(language):
    found = []
    for page in PAGES:
        for block in re.findall(rf"```{language}\n(.*?)```", page.read_text("utf-8"), re.S):
            found.append((page.name, block))
    return found


def _commands():
    found = []
    for page, block in _blocks("bash"):
        for line in block.replace("\\\n", " ").splitlines():
            match = re.search(r"(?:^|\()(?:sudo )?openconnect-saml (.+)", line.strip())
            if match:
                command = match.group(1).split(')"')[0]
                found.append(pytest.param(command, id=f"{page}: {command}"))
    return found


@pytest.mark.parametrize("command", _commands())
def test_shown_command_parses(command):
    argv = shlex.split(command, comments=True)
    argv = argv[: argv.index(">")] if ">" in argv else argv
    if argv[0] == "service":
        cli.create_service_argparser().parse_args(argv[1:])
        return
    legacy = cli._is_legacy_invocation(argv)
    parser = cli.create_legacy_argparser() if legacy else cli.create_argparser()
    _, unknown = parser.parse_known_args(argv)
    assert unknown == [] or unknown[0] == "--" or "--" in argv


@pytest.mark.parametrize(("page", "block"), _blocks("toml"))
def test_shown_config_loads(page, block):
    Config.from_dict(toml.loads(block))


def test_reference_lists_every_option_of_connect():
    parser = cli.create_legacy_argparser()
    options = {o for a in parser._actions for o in a.option_strings if o.startswith("--")}
    assert sorted(o for o in options - {"--help"} if f"`{o}" not in REFERENCE) == []


def test_reference_lists_every_command():
    parser = cli.create_argparser()
    sub = next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction))
    assert sorted(c for c in sub.choices if f"`{c}" not in REFERENCE) == []
