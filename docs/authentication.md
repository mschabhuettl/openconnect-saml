# Authentication

`openconnect-saml` supports several credential / second-factor flows.

## Username + password

The username comes from `--user`, the saved profile, or the
`[credentials]` config section. The password is requested interactively
on first connect and stored in the system keyring afterward (Linux:
Secret Service / GNOME Keyring / KWallet, macOS: Keychain, Windows:
Credential Manager).

```bash
openconnect-saml --server vpn.example.com --user alice@example.com
# → prompted for password once, then cached
```

To clear cached credentials:

```bash
openconnect-saml --user alice@example.com --reset-credentials
```

## TOTP providers

Supported providers (selected via `--totp-source` or the
`totp_source` profile field):

| Provider | Setup |
|---|---|
| `local` *(default)* | Secret stored in the system keyring; prompted on first use |
| `prompt` | Type the 6-digit code from your phone every connect, nothing stored |
| `2fauth` | Self-hosted [2FAuth](https://docs.2fauth.app/) instance |
| `bitwarden` | Bitwarden vault item via the `bw` CLI |
| `1password` | 1Password item via the `op` CLI |
| `pass` | `pass-otp` extension on top of [`pass`](https://www.passwordstore.org) |
| `keepassxc` | KeePassXC `.kdbx` via the `keepassxc-cli` |
| `none` | Skip the TOTP prompt entirely |

> **What gets stored where:** TOTP is **time-based** —
> `local`/`bitwarden`/`1password`/`pass`/`keepassxc` all store the
> *secret* (the base32 string from the QR-code setup) and recompute
> the 6-digit code on every connect. The 6-digit code itself is
> never stored anywhere; it's regenerated from `secret + current_time`
> per [RFC 6238](https://www.rfc-editor.org/rfc/rfc6238). Same model
> as Google Authenticator / Authy on your phone.

### `local`

The default. On first connect you're asked for the TOTP secret
(base32 string from the QR/setup screen). It's saved to the keyring
under `totp/<username>` and used automatically thereafter.

To suppress the prompt for accounts that don't use TOTP:

```bash
openconnect-saml --server vpn.example.com --no-totp
# or persistently:
openconnect-saml profiles add work --server vpn.example.com --totp-source none
```

### `prompt` (type the code by hand every connect)

When you'd rather type the 6-digit code from your phone authenticator
app every time than persist a TOTP secret in the keyring:

```bash
openconnect-saml connect work --totp-source prompt
# → Username/Password from saved credentials, then:
# → TOTP code (6 digits): ▮
# (you read 492173 off your phone, type it, hit enter; SAML auth runs)
```

Nothing is written to the keyring or to the config file. Each
connect produces a fresh prompt. Useful when:

- You can't or don't want to copy the TOTP secret out of your phone
  (some MDM-managed authenticator apps refuse to export).
- You're on a shared / less-trusted machine and don't want a
  long-lived TOTP secret cached anywhere on it.
- You're a "type it yourself" purist.

Persistent form:

```bash
openconnect-saml profiles add work --server vpn.example.com --totp-source prompt
# Now `openconnect-saml connect work` always asks; nothing in keyring.
```

If stdin isn't a TTY (e.g. piped, CI), the prompt reads one line
from the pipe — useful for scripted runs that pipe a one-shot code in.

> ⚠️ With `--browser headless` you only have the wrapper's prompt
> as the entry point. With `--browser qt` or `--browser chrome` an
> arguably simpler alternative is `--no-totp` plus typing the code
> directly into the IdP's TOTP input field — the wrapper never
> sees it that way at all.

### 2FAuth

```bash
openconnect-saml --server vpn.example.com --headless \
  --totp-source 2fauth \
  --2fauth-url https://2fauth.example.com \
  --2fauth-token YOUR_PERSONAL_ACCESS_TOKEN \
  --2fauth-account-id 42
```

Or in `config.toml`:

```toml
[2fauth]
url = "https://2fauth.example.com"
token = "eyJ0eXAiOiJKV1QiLC..."
account_id = 42

[credentials]
username = "user@example.com"
totp_source = "2fauth"
```

**Setup**

1. Install [2FAuth](https://docs.2fauth.app/) and add your VPN TOTP
   account.
2. Create a Personal Access Token (Settings → OAuth → Personal Access
   Tokens).
3. Note the account ID (URL when editing the account, or via the API).

> ⚠️ Use HTTPS. HTTP endpoints will trigger a warning.

### Bitwarden

```bash
openconnect-saml --server vpn.example.com --headless \
  --totp-source bitwarden \
  --bw-item-id YOUR_VAULT_ITEM_UUID
```

```toml
[bitwarden]
item_id = "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"

[credentials]
username = "user@example.com"
totp_source = "bitwarden"
```

**Setup**

1. Install the [Bitwarden CLI](https://bitwarden.com/help/cli/) (`bw`).
2. `bw login` and `bw unlock` → export `BW_SESSION`.
3. `bw list items --search "VPN"` → note the `id` field.

### 1Password

Delegates to the `op` CLI. Sign in once (biometric / system
integration / `op signin`):

```bash
openconnect-saml connect work \
  --totp-source 1password \
  --1password-item "vpn-work-mfa" \
  --1password-vault "Engineering"
```

```toml
[1password]
item = "vpn-work-mfa"           # UUID, name, or share URL
vault = "Engineering"           # optional
account = "acme.1password.com"  # optional, multi-account

[profiles.work.credentials]
totp_source = "1password"
```

### pass (`pass-otp`)

Uses the [`pass-otp`](https://github.com/tadfisher/pass-otp) extension.
The password entry must contain an `otpauth://` or `totp://` URI.

```bash
openconnect-saml connect work \
  --totp-source pass \
  --pass-entry "vpn/work-totp"
```

```toml
[pass]
entry = "vpn/work-totp"

[profiles.work.credentials]
totp_source = "pass"
```

Requires: `pass`, `pass-otp`, an unlocked GPG agent.

## FIDO2 hardware security keys

Hardware-key support for WebAuthn challenges (Yubikey, Nitrokey,
SoloKey, etc.):

- **Headless mode** uses the `python-fido2` library directly via USB
  HID. Install with `pip install "openconnect-saml[fido2]"`.
- **Chrome browser** uses Chromium's built-in WebAuthn — works out of
  the box. **This is the recommended path for hardware-key MFA.**
- **Qt browser** wires `webAuthUxRequested` (Qt-WebEngine ≥ 6.7), but
  see the warning below for a known limitation on PyPI installations.

A WebAuthn challenge during SAML auth surfaces as either a terminal
prompt (`Touch your security key…`) or a Qt / Chrome dialog depending
on the backend.

> **⚠️ `--browser qt` cannot drive hardware keys on PyPI installations.**
> The PyPI [`PyQt6-WebEngine`](https://pypi.org/project/PyQt6-WebEngine/)
> wheel ships Chromium with `WebUSB` compiled out of the build entirely
> (`disable-features=...,WebUSB`). Without that transport, Chromium
> can't enumerate USB security keys, so `navigator.credentials.get()`
> for FIDO2 is silently rejected at the C++ layer and Qt's
> `webAuthUxRequested` signal never fires — the Yubikey / Nitrokey
> LED never blinks. Documented in #24. There's no runtime workaround
> (`--enable-features=WebUSB` doesn't re-enable a feature stripped at
> build time); the fix would require a Qt rebuild with WebUSB linked
> in, which is out of scope for a Python wrapper. **Use `--browser
> chrome` for hardware-key MFA on PyPI installations**, or wire your
> own browser via `--auth-script`.

> **❓ Distro Qt builds (Arch, Debian, Fedora, …) are unverified.**
> Distro `qt6-webengine` packages are typically compiled from
> upstream Qt sources rather than the PyPI wheel, and Qt's defaults
> may include `WebUSB` — but we haven't tested this end-to-end on a
> live tenant. If you're on a distro install (e.g. via the AUR
> package, `apt install python3-pyqt6.qtwebengine`, or a system
> package manager), please **try `--browser qt` first and report
> back on #24** so we can update this doc with confirmed results.
> If your hardware key blinks at the WebAuthn prompt, you have a
> working stack and we should document that as the recommended
> path for distro users.

### Saving the ~150 MB Chromium download

`--browser chrome` defaults to a Playwright-bundled Chromium installed
via `playwright install chromium`. If you already have Chrome / Edge
installed system-wide, point Playwright at it with `--chrome-channel`:

```sh
openconnect-saml connect <profile> --browser chrome --chrome-channel chrome
```

Valid channels: `chrome`, `chrome-beta`, `chrome-dev`, `chrome-canary`,
`msedge`, `msedge-beta`, `msedge-dev`, `msedge-canary`. Skips the
Playwright-bundled Chromium download entirely.

> **Caveat for plain Chromium installs (e.g. Arch's `pacman -S
> chromium`):** Playwright doesn't expose a `chromium` channel — only
> Google Chrome and Microsoft Edge are recognised. So `--chrome-channel`
> can't select a stock distro `chromium`. For that case use
> `--chrome-executable` instead (below).

### Driving a specific browser binary with `--chrome-executable`

When you have a browser installed that `--chrome-channel` can't reach —
most commonly a distro `chromium` (`/usr/bin/chromium`) — point
Playwright straight at the binary:

```sh
openconnect-saml connect <profile> --browser chrome --chrome-executable /usr/bin/chromium
```

This skips the ~150 MB Playwright-bundled Chromium download entirely and
works with any Chromium/Chrome/Edge build on disk. It's also the
recommended path for **FIDO2 / hardware-key MFA** on systems where
`--browser qt` can't drive WebUSB (see #24): a real system Chromium ships
WebUSB enabled, so the security key blinks at the DUO prompt.

`--chrome-executable` takes precedence over `--chrome-channel` if both are
given. The path is checked up front, so a typo fails fast with a clear
message instead of a dense Playwright traceback.

> **Which to use:**
>
> - Have Google Chrome / Edge? → `--chrome-channel chrome` (or `msedge`).
> - Have a distro `chromium` or any other Chromium build? →
>   `--chrome-executable /usr/bin/chromium`.
> - Have neither and don't mind the one-off download? → plain
>   `--browser chrome` (runs `playwright install chromium`, caches under
>   `~/.cache/ms-playwright/`, never re-downloads).

## Skipping prompts

| Goal | Flag |
|---|---|
| Don't ask for TOTP | `--no-totp` *or* `--totp-source none` |
| Don't ask for password | Pre-populate the keyring or set `password` in the env-bound credential helper |
| Reset everything | `--reset-credentials` |
| Auth-only run (print cookie, exit) | `--auth-only` (alias for `--authenticate shell`) |

`--auth-only` is the most common use of `--authenticate` — it auths
the user, prints the cookie + cert hash on stdout, and exits without
spawning openconnect. Useful for CI / scripts:

```bash
eval "$(openconnect-saml --server vpn.example.com --user me --auth-only)"
echo "$COOKIE"
```

For the JSON variant, use the original `--authenticate json` form.

## Client certificates

For VPNs that require a client certificate in addition to (or instead
of) SAML authentication:

```bash
openconnect-saml --server vpn.example.com \
  --cert ~/certs/work.pem \
  --cert-key ~/certs/work.key
```

Both paths support `~` tilde expansion. Internally the values are
forwarded to openconnect as `--certificate` / `--sslkey`.

Per-profile equivalent:

```toml
[profiles.work]
server = "vpn.company.com"
cert = "~/certs/work.pem"
cert_key = "~/certs/work.key"
```

Resolution order: CLI flag > per-profile field. If you have multiple
VPNs each with its own client cert, the per-profile fields are the
clean way to manage that.

## External authentication script

When the built-in auto-flow can't drive your IdP — typically tenants
with bespoke MFA flows, ADFS / WS-Trust federation that the
experimental `_authenticate_via_ws_trust` doesn't reach, or
in-house SSO gateways — you can hand off the SAML phase to your
own script via `--auth-script PATH` (or the per-profile
`auth_script` field).

```bash
openconnect-saml connect work --auth-script /usr/local/bin/my-saml.sh
# or persistently:
openconnect-saml profiles set work auth_script /usr/local/bin/my-saml.sh
```

**Contract.** The wrapper runs your script as:

```
<script> <login_url> <token_cookie_name> <username>
```

with the password fed to **stdin** (one line, no trailing newline
added). Your script must print **the SSO token** to **stdout** and
exit 0; anything on stderr is captured for logging only. A non-zero
exit, an empty stdout, or exceeding the wrapper's `--timeout`
(default 30s) all fall back to the localhost callback server.

**Environment is restricted** to `PATH` and `HOME` only — the script
does not inherit `REQUESTS_CA_BUNDLE`, AWS credentials, keyring
tokens, or anything else from the wrapper's environment. Set what
you need explicitly inside the script.

**Security.** When `auth_script` is read from a profile config (rather
than passed on the CLI) the wrapper logs a `WARNING` at startup.
Anyone with write access to your config file could otherwise plant a
script that runs under `sudo` during connect — the warning gives you
a chance to notice. CLI-supplied paths skip the warning since they're
an explicit one-shot opt-in.

## STRAP session binding (experimental): `--strap`

Some gateways, Cisco Meraki MX among them, bind the VPN session to a key
the client presents during login (Cisco calls this STRAP). Without it
the login succeeds, but opening the tunnel fails:

```
Got inappropriate HTTP CONNECT response: HTTP/1.1 401 Unauthorized
Cookie was rejected by server; exiting.
```

With `--strap`, openconnect-saml creates a fresh P-256 key for each
login, announces its public half to the gateway during authentication
and hands the private half to `openconnect` together with the session
token (on stdin, never on the command line). `openconnect` then signs
the tunnel request with it.

With `--authenticate`, the printed cookie has the form
`openconnect_strapkey=...; webvpn=...` and so contains that private key.
Treat it like the session token.

```bash
pip install 'openconnect-saml[strap]'     # adds the cryptography package
openconnect-saml --server vpn.example.com --strap
```

Requirements: `openconnect` 9.0 or newer, built with HPKE support (the
distribution packages are). The option is off by default and marked
experimental because it has only been tested against `openconnect`
itself, not against a gateway that enforces STRAP. Reports are welcome.
