# Operations

## Background sessions

```bash
openconnect-saml connect work --detach
openconnect-saml connect lab --detach --wait 20
openconnect-saml sessions list
openconnect-saml disconnect lab
openconnect-saml disconnect --all
```

`--wait` waits up to that many seconds until the tunnel is up.

If `sudo` or `doas` needs a password, you are asked for it first, and
`connect` returns once the VPN is up. The VPN then belongs to root, so
`disconnect` cannot stop it and prints the `sudo kill` command to use
instead. Messages of such a session go to the system log
(`journalctl -t openconnect`).

## Run one command with the VPN

```bash
openconnect-saml run work -- curl https://intranet.example.com
```

Connects, runs the command and disconnects, also if the command fails.
`--wait` (before the profile name) sets how long to wait for the tunnel,
15 seconds by default.

## Reconnect

```bash
openconnect-saml connect work --reconnect --max-retries 5
```

Logs in again if the connection drops, after 30, 60, 120 and then every 300
seconds. Without `--max-retries` it does not give up. For this to work
unattended, the login must not need your input.

## systemd

A unit keeps the connection up and logs in without a browser. Units for
your own account can use your keyring:

```bash
openconnect-saml service install --user --server vpn.example.com -u alice@example.com
openconnect-saml service start --user --server vpn.example.com
openconnect-saml service status
openconnect-saml service logs --server vpn.example.com -f
openconnect-saml service uninstall --server vpn.example.com
```

- `-u` is the VPN user. `--user` means a unit for your account, as with
  `systemctl --user`.
- Log in once by hand first, so that the password is in the keyring.
- `openconnect` needs root, so `sudo` must be able to start it without a
  password.
- Without `loginctl enable-linger` the unit stops when you log out.

With `--socks` or `--forward` the unit runs the
[VPN without root](local-mode.md), so it needs no `sudo`:

```bash
openconnect-saml service install --user --server vpn.example.com -u alice@example.com --forward 5432:db.example.com:5432
```

The ports must be fixed numbers, not `auto`.

Without `--user` the unit is installed for the whole system; run `install`,
`start`, `stop` and `uninstall` with `sudo` then. It runs as root and needs
a keyring that root can use without a login session.

## Status

```bash
openconnect-saml status
openconnect-saml status --watch
openconnect-saml status --json
```

If no VPN is up, the JSON output is `{"connected": false}`. Otherwise it
contains `server`, `profile`, `user`, `interface`, `ip`, `uptime`, `tx` and
`rx` (bytes), `reconnects` and `pid`. In [local mode](local-mode.md) there are also
`mode`, `socks` and `forwards`.

## Graphical and terminal interface

`openconnect-saml gui` opens a window with profiles, status and history. It
needs Tk (package `python3-tk` in Debian and Ubuntu, `tk` in Arch Linux).

`openconnect-saml tui` does the same in a terminal and needs the `tui`
extra. Keys: arrows or `j` and `k` to select, `Enter` to connect, `d` to
disconnect, `s` for status, `h` for history, `r` to reload, `q` to quit. A
running VPN stays up.

## Notifications

`--notify`, `notify = true` in a profile or `notifications = true` in the
config file show desktop notifications.

## Hooks

```bash
openconnect-saml connect work \
  --on-connect /usr/local/bin/vpn-up \
  --on-disconnect /usr/local/bin/vpn-down \
  --on-error /usr/local/bin/vpn-failed
```

| Hook | Stopped after |
|---|---|
| `--on-connect` | 30 seconds |
| `--on-disconnect` | 5 seconds |
| `--on-error` | 10 seconds. `RC` contains the [exit code](diagnostics.md#exit-codes). |

Hooks are commands, not shell lines: `;`, `|`, `&&` and the like are
refused. Put more complex things into a script. The log shows only the
name of the program, but other users of the computer can see the whole
command line while it runs, so do not put passwords or tokens into it.

## History

Connections, reconnects and errors are recorded in
`~/.local/state/openconnect-saml/history.jsonl`: time, server, profile, user
and duration.

```bash
openconnect-saml history show --limit 20
openconnect-saml history show --filter work --since "2 days ago"
openconnect-saml history show --event error --json
openconnect-saml history stats
openconnect-saml history export --format csv --file history.csv
openconnect-saml history clear
```

`--no-history` leaves out one connection, `connection_history = false` in
the config file turns the history off.
