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

`--detach` cannot be combined with `--reconnect`: nothing watches a VPN in
the background. For a VPN that is kept up, use a [unit](#systemd).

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
seconds. Without `--max-retries` it does not give up while the gateway
cannot be reached. For this to work unattended, the login must not need
your input.

From 0.31.0: if the login works but openconnect ends
within 30 seconds, three times in a row, the program ends with the exit code of openconnect: another login
would change nothing. The messages of openconnect say what is wrong, for
example a missing right to set up the tunnel. With `--socks` or
`--forward` a tunnel whose ports could be used does not count, however
short it lived.
The 30 seconds include an `on_connect` hook and the wait for the sudo
password: with one that takes that long, the program goes on as before.

A unit from `service install` does not end there, because systemd would
start it again at once. It keeps trying with a pause that grows to 5
minutes and says so in each round: `journalctl -u <unit>` (with `--user`
for a user unit) shows that line and what openconnect said, and
`openconnect-saml doctor` checks the usual causes.
A unit you wrote yourself that puts a terminal on standard input
(`StandardInput=tty`) is taken for a start by hand and ends instead.

If the new login is refused, for example because the password has changed,
it is not tried again: the program ends with exit code 27. The same
holds for every other end of a login after the password went out, such as
a server error of the login page: another try would send it again. With
`--browser qt` the window stays open for you instead, and closing it ends
the program, with exit code 27 once the password went out.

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
- The unit logs in [without a browser](browsers.md#without-a-browser), with
  nobody to ask. It needs the password in the keyring (log in once by hand
  first) and, if the login wants a one-time code, a
  [configured source for it](authentication.md#one-time-codes-totp). A login that needs an
  approval on your phone, a security key or a browser window does not work
  in a unit. Try it first:
  `openconnect-saml connect --server vpn.example.com -u alice@example.com --headless --authenticate >/dev/null`
- After a failed login the unit stays stopped (exit code 27) until you
  start it again, so that a wrong password is not sent again and again.
  `openconnect-saml doctor` shows such a unit.
  If the gateway cannot be reached or the connection drops, it starts
  again after 30 seconds as before. Units installed with a version before
  0.29.2 do not have this: run the same `service install` command again,
  then `service stop` and `service start`. `doctor` shows such units.
- If the [kill-switch](networking.md#kill-switch) is on in the config file and
  cannot be set up, the unit also stays stopped (exit code 29). This needs a
  unit that was installed with the kill-switch on: if you turn it on later, or
  installed the unit with an older version, run `service install` again as
  above.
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
