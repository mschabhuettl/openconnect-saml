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
there are only warnings.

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

## Exit codes

| Code | Meaning |
|---:|---|
| 0 | Success |
| 1 | Error |
| 2 | Wrong arguments, or the browser window was closed |
| 3 | The gateway's answer contains no SAML login |
| 4 | Request during the login failed |
| 17, 18 | No AnyConnect profile found, or none chosen |
| 19 | No server given |
| 20 | `openconnect`, `ocproxy`, `sudo` or `doas` is missing, or wrong `--route` |
| 21 | 2FAuth is not configured, or `--strap` without `cryptography` |
| 22, 23, 24, 25 | Bitwarden, 1Password, pass or KeePassXC is not configured |
| 26 | A port for `--socks` or `--forward` cannot be opened |
| 130 | Stopped with Ctrl-C |

Once the tunnel has started, the exit code of `openconnect` is returned.

## Report a problem

Open an [issue](https://github.com/mschabhuettl/openconnect-saml/issues)
with the command, its output with `--log-level DEBUG` and the output of
`doctor`. Look through it first and remove what should not be public.
`openconnect-saml --version --check` shows whether there is a newer version.
