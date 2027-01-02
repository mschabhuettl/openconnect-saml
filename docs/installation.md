# Installation

## Requirements

- Python 3.10 or newer
- `openconnect`: package `openconnect` in Debian, Ubuntu, Fedora, Arch
  Linux and Homebrew

systemd units need Linux. The kill-switch needs Linux (iptables); there is
an experimental version for macOS (pf), which
[changes the loaded pf rules](networking.md#kill-switch-on-macos) while it is
on.

## pip

The base package logs in without a browser. Extras add the rest:

| Extra | Adds |
|---|---|
| `gui` | Login in a Qt window (`--browser qt`) |
| `chrome` | Login in Chromium (`--browser chrome`) |
| `tui` | Interactive terminal interface (`tui`), nicer `status` output |
| `strap` | `cryptography`, for `--strap` |

```bash
pip install openconnect-saml
pip install "openconnect-saml[gui,tui]"

pip install "openconnect-saml[chrome]"
playwright install chromium     # not needed if you use an installed browser
```

See [Browsers](browsers.md#using-an-installed-browser) for using a Chrome,
Edge or Chromium that is already installed.

## pipx or uv

[pipx](https://pipx.pypa.io/) and [uv](https://docs.astral.sh/uv/) give the
program an environment of its own, apart from your other Python packages,
and put `openconnect-saml` on your `PATH`. The extras are the same:

```bash
pipx install "openconnect-saml[gui,tui]"
uv tool install "openconnect-saml[gui,tui]"
```

`pipx upgrade openconnect-saml` or `uv tool upgrade openconnect-saml`
updates it.

For `--browser chrome`, Chromium is downloaded once with the `playwright`
command. Neither tool puts that command on your `PATH` unless you ask:

```bash
pipx install "openconnect-saml[chrome]"
pipx inject --include-apps --force openconnect-saml playwright
```

```bash
uv tool install "openconnect-saml[chrome]" --with-executables-from playwright
```

Then, as with pip:

```bash
playwright install chromium     # not needed if you use an installed browser
```

## Arch Linux

```bash
yay -S openconnect-saml
```

The package includes the Qt browser. Optional packages:

| Package | For |
|---|---|
| `python-rich` | `tui`, nicer `status` output |
| `python-playwright` (AUR) | `--browser chrome`. Not `playwright`, which is the Node.js version. |
| `bitwarden-cli`, `1password-cli`, `keepassxc`, `pass` with `pass-otp` | The matching `--totp-source` |

## Docker

```dockerfile
FROM python:3.12-slim
RUN apt-get update && apt-get install -y openconnect \
 && rm -rf /var/lib/apt/lists/* \
 && pip install openconnect-saml
ENTRYPOINT ["openconnect-saml"]
```

```bash
docker build -t vpn-client .
docker run -it --rm --cap-add=NET_ADMIN --device=/dev/net/tun \
  vpn-client --headless --server vpn.example.com --user user@example.com
```

There is no keyring in the container, so the password is asked for each
time.

## Check the installation

```bash
openconnect-saml doctor
```

See [Diagnostics](diagnostics.md). To install from source, see
[Development](development.md).
