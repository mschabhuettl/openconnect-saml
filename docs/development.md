# Development

## Setup

```bash
git clone https://github.com/mschabhuettl/openconnect-saml
cd openconnect-saml
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
```

Add the extras you work on, for example `".[dev,gui,chrome]"`. With
[uv](https://docs.astral.sh/uv/), `uv sync --extra dev` does the same.

## Tests and style

```bash
pytest
ruff check .
ruff format --check .
mypy
```

`make test`, `make lint` and `make format` run the same through uv. The
tests need no VPN gateway: those in `tests/integration` run the program
against a small fake gateway.

CI runs them on Linux with Python 3.10 to 3.15 and on Windows with 3.12.
Coverage must stay at 73 % or more.

`tests/integration/test_killswitch_real_rules.py` puts in and removes real
iptables rules. It runs only as root in a network namespace of its own and
is skipped everywhere else. The command is at the top of the file; CI runs
it in the workflow "Integration Test".

`tests/test_chrome_login_pages.py` runs the login of `--browser chrome` in
a real Chromium against pages served from your machine. It needs the
`chrome` extra and `playwright install chromium`, takes about three
minutes and is skipped where Chromium does not start. CI runs it in the
job for Python 3.12.

Once a week the workflow "Upstream watch" runs all tests with the newest
Python, Playwright, Chromium and Qt, and the gateway tests with the
`openconnect` and `ocserv` of Debian unstable. It is no check of a pull
request: a failure there means something outside the repository changed.

`pre-commit install` runs ruff and a few file checks on every commit.

### Windows

- Import `termios`, `tty`, `fcntl`, `pwd`, `grp` and `pty` only where they
  are used; they do not exist on Windows.
- Commands such as `pgrep`, `ip`, `iptables` and `pfctl` and paths such as
  `/proc` are missing. Handle `FileNotFoundError` and `OSError`.
- There is no `SIGKILL` or `SIGUSR1`. Use `SIGTERM`.
- File modes are ignored. Skip tests that check them.

## Layout

| Path | Content |
|---|---|
| `cli.py` | Arguments and commands |
| `app.py` | A connection from start to end: login, openconnect, reconnect, hooks |
| `authenticator.py` | XML protocol between client and gateway |
| `browser/`, `saml_authenticator.py` | Login in Qt or Chromium |
| `headless.py` | Login without a browser |
| `totp.py`, `totp_providers.py` | One-time codes |
| `config.py`, `config_cmd.py`, `profiles.py`, `setup_wizard.py` | Configuration |
| `sessions.py`, `service.py`, `history.py`, `tui.py` | Background sessions, systemd, history, status |
| `killswitch.py` | iptables and pf rules |
| `redact.py` | Keeps secrets out of messages and logs |
| `gui.py`, `interactive_tui.py` | Graphical and terminal interface |

## Kill-switch on macOS

`tests/integration/killswitch_macos.sh` tries the kill-switch with the real pf
of a Mac. It is for a machine that can be thrown away: it may cut the network
for a minute. The workflow `.github/workflows/killswitch-macos.yml` runs it for
pull requests that change `killswitch.py`, and by hand.

## Releases

1. On a branch, set the version in `pyproject.toml` and
   `openconnect_saml/version.py` and move the changelog entries under the
   new version. Merge it through a pull request.
2. Tag the merge commit with `vX.Y.Z` and push the tag.

The tag starts the test matrix again, then the GitHub release, the upload
to PyPI and the update of the AUR package.
