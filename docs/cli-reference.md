# CLI reference

`openconnect-saml COMMAND --help` shows the options of a command.

## Commands

| Command | Purpose |
|---|---|
| `connect [PROFILE]` | Log in and connect |
| `disconnect [PROFILE]` | Stop a background session, or all of them with `--all` or without a name |
| `sessions list` | Show background sessions |
| `run PROFILE -- COMMAND` | Connect, run a command, disconnect |
| `status` | Show the connection. Options: `--watch`, `--json` |
| `profiles` | `list`, `add`, `show`, `set`, `copy`, `rename`, `remove`, `export`, `import`, `import-xml`, `migrate`. See [Profiles](profiles.md). |
| `groups` | `list`, `add`, `rename`, `remove`, `connect`, `disconnect`. See [Groups](profiles.md#groups). |
| `setup` | Create a profile step by step. `--advanced` asks for more. |
| `config` | `path`, `show`, `validate`, `edit`, `diff`, `import`. See [Configuration](configuration.md). |
| `history` | `show`, `stats`, `export`, `clear`, `path`. See [History](operations.md#history). |
| `service` | `install`, `uninstall`, `start`, `stop`, `status`, `logs`. See [systemd](operations.md#systemd). |
| `killswitch` | `enable`, `disable`, `status`. See [Kill-switch](networking.md#kill-switch). |
| `doctor` | Check the installation. Options: `--server`, `--json` |
| `gui`, `tui` | Graphical and terminal interface |
| `completion` | Print a completion script for `bash`, `zsh` or `fish`, or `install` it |

Without a command the program connects:
`openconnect-saml --server vpn.example.com`.

Options before the command:

| Option | Meaning |
|---|---|
| `-V`, `--version` | Show the version. `--check` also looks for a newer one on PyPI. |
| `--config FILE` | Use this config file |
| `-q`, `--quiet` | Print only warnings and errors |

## Options of `connect`

They also work without a command.

### Server

| Option | Meaning |
|---|---|
| `-s`, `--server SERVER` | Address of the gateway |
| `-g`, `--usergroup GROUP` | Group in the address (`https://server/group`) |
| `--authgroup GROUP` | Login group to select |
| `-p`, `--profile PATH` | Read servers from an AnyConnect profile file or directory |
| `-P`, `--profile-selector` | Always ask which server of that file to use |
| `--proxy URL` | [Proxy](networking.md#proxy) |

### Login

| Option | Meaning |
|---|---|
| `-u`, `--user USER` | User name |
| `--reset-credentials` | Remove the saved password and TOTP secret of `--user` and exit |
| `--browser BROWSER` | `qt`, `chrome` or `headless`. See [Browsers](browsers.md). |
| `--headless` | Same as `--browser headless` |
| `--browser-display-mode MODE` | `shown` or `hidden`, for Qt and Chrome |
| `--window-size WxH` | Qt: size of the window |
| `--chrome-channel CHANNEL` | Use an installed Chrome or Edge |
| `--chrome-executable PATH` | Use this Chromium, Chrome or Edge |
| `--chrome-user-data-dir DIR` | [Keep the browser profile](browsers.md#keeping-the-login-between-connects) in this directory |
| `--authenticate [FORMAT]` | [Only log in](authentication.md#only-log-in) and print the session as `shell` or `json` |
| `--auth-only` | Same as `--authenticate shell` |
| `--auth-script PATH` | [Own login script](authentication.md#own-login-script) |
| `--allowed-hosts HOSTS` | [Limit the hosts](networking.md#limit-the-hosts-of-a-login) of a login with `--headless` |
| `--timeout SECONDS` | Time limit for requests, default 30 |
| `--cert FILE`, `--cert-key FILE` | [Client certificate](authentication.md#client-certificates) and its key |
| `--no-cert-check` | [Do not check the certificate](networking.md#own-certificates-no-cert-check) of the gateway |
| `--ssl-legacy` | [Allow old TLS settings](networking.md#old-gateways-ssl-legacy) |
| `--strap` | [Session key binding](authentication.md#session-key-binding-strap), experimental |
| `--ac-version VERSION` | AnyConnect version to report, default 4.7.00136 |
| `--client-os PLATFORM` | Platform to report to the gateway: `auto` (default, from the system), `linux`, `linux-64`, `win`, `mac-intel`, `android` or `apple-ios`. Also `$OPENCONNECT_SAML_CLIENT_OS`. |

### One-time codes

See [One-time codes](authentication.md#one-time-codes-totp).

| Option | Meaning |
|---|---|
| `--totp-source SOURCE` | `local`, `prompt`, `2fauth`, `bitwarden`, `1password`, `pass`, `keepassxc` or `none` |
| `--no-totp` | Same as `--totp-source none` |
| `--2fauth-url`, `--2fauth-token`, `--2fauth-account-id` | 2FAuth |
| `--bw-item-id` | Bitwarden |
| `--1password-item`, `--1password-vault`, `--1password-account` | 1Password |
| `--pass-entry` | pass |
| `--keepassxc-db`, `--keepassxc-entry`, `--keepassxc-keyfile` | KeePassXC |

### Connection

| Option | Meaning |
|---|---|
| `--detach`, `--background` | Run in the [background](operations.md#background-sessions) |
| `--wait SECONDS` | With `--detach`: wait until the tunnel is up |
| `--reconnect` | [Reconnect](operations.md#reconnect) if the connection drops |
| `--max-retries N` | Give up after this many attempts |
| `--route NETWORK`, `--no-route NETWORK` | [Split tunnelling](networking.md#split-tunnelling). Can be repeated. |
| `--kill-switch` | [Kill-switch](networking.md#kill-switch), with `--ks-allow-dns`, `--ks-allow-lan`, `--ks-no-ipv6`, `--ks-port` and `--ks-sudo` |
| `--no-sudo` | Start `openconnect` without `sudo` or `doas`, for example with its `--script-tun` |
| `--csd-wrapper PATH` | Script for the [host scan](authentication.md#host-scan-cisco-secure-desktop) some gateways demand: run during the login if the gateway asks for it there, and passed to `openconnect`, but not on Windows |
| `--useragent TEXT` | User agent `openconnect` sends. The login does not use it. |

### Local mode

See [VPN without root](local-mode.md).

| Option | Meaning |
|---|---|
| `--socks PORT` | Open a SOCKS5 proxy into the VPN on this computer |
| `--forward PORT:HOST:PORT` | Forward a port of this computer to a server in the VPN. Can be repeated. |
| `--json` | Report ports and state as JSON |

`auto` as the first port picks a free one.

### Messages and hooks

| Option | Meaning |
|---|---|
| `--notify` | Desktop notifications |
| `--on-connect`, `--on-disconnect`, `--on-error` | [Hooks](operations.md#hooks) |
| `--no-history` | Do not record this connection |
| `-l`, `--log-level LEVEL` | `ERROR`, `WARNING`, `INFO` (default) or `DEBUG` |

## Options for openconnect

Options after `--` are passed to `openconnect`:

```bash
openconnect-saml connect work -- --no-dtls
```
