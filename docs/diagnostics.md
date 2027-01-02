# Diagnostics

```bash
openconnect-saml doctor
openconnect-saml doctor --server vpn.example.com
openconnect-saml doctor --json
```

`doctor` checks Python and its packages, `openconnect`, `sudo` or `doas`,
the tunnel device, browsers, the keyring, the config file, running sessions
and the kill-switch. With `--server` it also checks whether the gateway can
be reached. It exits with 0 if all is well, 1 if a check failed and 2 if
there are only warnings. It is also a warning if `doctor` could not find out
whether the kill-switch is on.

`--log-level DEBUG` shows what happens during a connection.

## Common problems

**"Required attributes not found in response"**
: The server offers no SAML login at this address. Often the group is
  missing: try `https://vpn.example.com/group`, or `--usergroup` and
  `--authgroup`.

**Security key does not blink**
: Use `--browser chrome`. See
  [Security keys](authentication.md#security-keys-fido2).

**"SSLV3_ALERT_HANDSHAKE_FAILURE"**
: See [Old gateways](networking.md#old-gateways-ssl-legacy).

**"CERTIFICATE_VERIFY_FAILED"**
: See [Own certificates](networking.md#own-certificates-no-cert-check).

**"Cookie was rejected by server" after a successful login**
: Try [`--strap`](authentication.md#session-key-binding-strap).

**The password is asked for every time**
: No keyring is available, which is normal on servers and in containers. On
  a desktop install GNOME Keyring or KWallet.

**"Failed to bind local tun device"**
: `/dev/net/tun` is missing. Run `sudo modprobe tun`. Containers need
  `--cap-add=NET_ADMIN --device=/dev/net/tun`.

**No network after a crash**
: Run `sudo openconnect-saml killswitch disable`.

## Login with `--browser chrome`

`--log-level DEBUG` shows each step of the login and what was filled in or
clicked, without the values.

**"The login page asks for the password again. It is not sent a second time"**
: The same message exists for the one-time code. The page showed the field
  again after it was filled in once, which mostly means that the saved
  password is wrong or the code has expired. It is sent only once per
  login, so that a wrong password cannot lock your account. Enter it in
  the browser window, or start the login again. `--reset-credentials`
  deletes a saved password that is wrong.

**The login stops at "Stay signed in?" with that message**
: Answer the question in the window. This can happen if the page holds an empty
  password field. It has not been seen with a real Microsoft login so far:
  please [report it](#report-a-problem) if you see it.

**The login stops and there is no window**
: With `--browser-display-mode hidden` there is nothing to click or to
  type into. Run the login once without it to see where it stops. A login
  that needs more than user name, password and one-time code does not work
  hidden.

**"Chromium isn't available to Playwright"**
: Run `playwright install chromium`, or use a browser that is installed:
  `--chrome-channel chrome`, or `--chrome-executable /usr/bin/chromium`.
  With pipx or uv see [Installation](installation.md#pipx-or-uv).

**The second factor is asked for on every connect**
: Keep the browser profile with
  [`--chrome-user-data-dir`](browsers.md#keeping-the-login-between-connects).

**On macOS the gateway refuses the connection or asks for a host scan since 0.29.0**
: The program reports macOS since then. `--client-os linux-64` reports
  Linux as before.

## Exit codes

| Code | Meaning |
|---:|---|
| 0 | Success |
| 1 | Error |
| 2 | Wrong arguments, or the browser window was closed before the password was sent |
| 3 | The gateway's answer contains no SAML login |
| 4 | Request during the login failed |
| 17, 18 | No AnyConnect profile found, or none chosen |
| 19 | No server given |
| 20 | `openconnect`, `ocproxy`, `sudo` or `doas` is missing, or wrong `--route` |
| 21 | 2FAuth is not configured, or `--strap` without `cryptography` |
| 22, 23, 24, 25 | Bitwarden, 1Password, pass or KeePassXC is not configured |
| 26 | A port for `--socks` or `--forward` cannot be opened |
| 27 | The login was refused, or it was not completed after the password was sent |
| 28 | `killswitch status` could not find out whether the kill-switch is on |
| 29 | The kill-switch could not be set up, or the config file that may ask for it could not be read, so no connection was made |
| 30 | `killswitch status`: the rules are there, but not all of the traffic is blocked |
| 130 | Stopped with Ctrl-C during the first login |

Once the tunnel has started, the exit code of `openconnect` is returned.
A tunnel that you stop with Ctrl-C ends with 0, and so does `--reconnect`
that you stop while it waits or logs in again.

## Report a problem

Read a log before you post it. It names the gateway and your user name, and
can name the identity provider and the source of the one-time code. With
`--log-level DEBUG` it names more of them, and it can hold what a login
page wrote to the browser's console. Take out what is not for others to see.
From 0.34.1 an address in a log line, in the connection history and in the
output of `doctor` comes without its query; a log of an earlier version
can hold one, and with it what a login carried there.

Open an [issue](https://github.com/mschabhuettl/openconnect-saml/issues)
with the command, its output with `--log-level DEBUG` and the output of
`doctor`. Look through it first and remove what should not be public.
`openconnect-saml --version --check` shows whether there is a newer version.
