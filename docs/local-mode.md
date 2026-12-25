# VPN without root

With `--socks` or `--forward` the VPN is not set up for the whole computer.
It is only reachable through ports on your computer. This needs no root, and
network interfaces, routes and DNS settings stay as they are.

```bash
openconnect-saml connect work --socks 1080
openconnect-saml connect work --forward 8443:intranet.example.com:443
```

It needs the program [ocproxy](https://github.com/cernekee/ocproxy) (package
`ocproxy` in Debian, Ubuntu, Fedora, Homebrew and the AUR). It is tested on
Linux with a test gateway. On macOS the ports and `ocproxy` are tested, but not
with a VPN. Windows does not work.

## Use one program through the VPN

**A proxy for programs that support SOCKS5**, such as browsers and `curl`:

```bash
openconnect-saml connect work --socks 1080
curl --proxy socks5h://127.0.0.1:1080 https://intranet.example.com/
```

Let the proxy resolve the names: `socks5h` in `curl`, "Proxy DNS when using
SOCKS v5" in Firefox. Otherwise the program asks your normal DNS server for
the names inside the VPN.

**A forwarded port for everything else**, such as a mail or database
program:

```bash
openconnect-saml connect work --forward 5432:db.example.com:5432
```

Now enter `127.0.0.1` (or `localhost`) as the server and `5432` as the port in
your program. `--forward` can be repeated. If the program checks a TLS
certificate, it will notice that `localhost` is not the name in it. Set the
expected name in the program if it has such a setting, or use `--socks`.

Both options can be saved in a profile:

```toml
[profiles.work]
server = "vpn.example.com"
socks = "1080"
forwards = ["5432:db.example.com:5432"]
```

## Good to know

- The ports listen on `127.0.0.1` and `::1` only. Still, **every user of
  your computer can use them**, and there is no password. On a shared
  computer prefer `--forward`, which only leads to one server.
- The ports are opened before the login and stay reserved until the program
  ends. If one is in use, the program stops with exit code 26. Connections
  opened during the login wait for the VPN; during a reconnect they are
  closed at once.
- Names are resolved by the DNS server of the VPN. If the VPN has none, only IP
  addresses work.
- Only IPv4 works inside the VPN. A name that only has an IPv6 address cannot
  be reached.
- A reconnect ends the open connections.
- Idle connections are kept alive with a packet every 60 seconds.
- `--route`, `--no-route`, `--kill-switch` and an own `--script` for
  `openconnect` cannot be combined with it.

## For scripts and programs

`auto` picks a free port, and `--json` reports it on standard output:

```bash
openconnect-saml connect work --socks auto --forward auto:db.example.com:5432 --json
```

```json
{"state": "connected", "pid": 4242, "server": "https://vpn.example.com", "mode": "local", "socks": 40123, "forwards": [{"port": 40124, "target": "db.example.com:5432"}]}
```

Each line is one object:

| `state` | Meaning |
|---|---|
| `connected` | The ports can be used. |
| `reconnecting` | The connection is lost and `--reconnect` is trying again. The ports stay the same. |
| `disconnected` | The end, with `exit_code`. |

To stop it from a script, send the program SIGTERM (`kill PID`) once it has
reported `connected`: it ends the VPN as Ctrl-C does, reports
`disconnected` and exits with 0. During the login or the pause before a
reconnect, SIGTERM just ends the program, without that line. With
`--detach`, end the VPN later with `openconnect-saml disconnect`; no
`disconnected` is reported then.

Do not use SIGINT for this in a shell script. A command that a script
starts with `&` normally ignores SIGINT: sent to the program alone, the
signal does nothing, and sent to its whole process group, it ends only
`openconnect`. The program then returns that program's exit code, which
was 0 at a test gateway and 1 at a real one; if it is not 0, `--reconnect`
logs in again.

If the output ends without `disconnected`, the program was killed, and the VPN
has ended too. With `--detach` the command prints only the first line and exits
when the VPN is up, or fails after 60 seconds (`--wait` sets another limit).
After that `openconnect-saml sessions list --json` shows the running VPNs with
their ports under `local`. A VPN that has ended is no longer in the list; one that
is just reconnecting still is. Messages and the output of hooks go to standard
error.
