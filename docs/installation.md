# Installation

## Requirements

- Python 3.10 or newer
- `openconnect`: package `openconnect` in Debian, Ubuntu, Fedora, Arch
  Linux and Homebrew

systemd units need Linux. The kill-switch needs Linux (iptables); there is
an experimental version for macOS (pf).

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
