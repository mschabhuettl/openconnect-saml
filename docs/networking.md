# Networking

## Split tunnelling

```bash
# Only these networks go through the VPN
openconnect-saml connect work --route 10.0.0.0/8 --route 172.16.0.0/12

# Everything the gateway sends through the VPN, except this network
openconnect-saml connect work --no-route 192.168.0.0/16
```

In a profile the settings are called `routes` and `no_routes`.

- `--route` replaces the list of networks sent by the gateway, and
  `--no-route` its list of exceptions. IPv4 and IPv6 both work. If you give
  only IPv4 networks with `--route`, IPv6 does not use the VPN, and the
  other way round.
- `openconnect` sets routes with a script called `vpnc-script`, which must
  be installed (package `vpnc-scripts` or `vpnc-script`). To use another
  one, add `-- --script /path/to/script`.
- Not available on Windows.

## Kill-switch

Blocks traffic that would leave the machine outside the VPN, until it is
switched off. Linux uses iptables. macOS uses pf and is experimental, see
[below](#kill-switch-on-macos).

```bash
# For one connection
openconnect-saml connect work --kill-switch --ks-allow-dns 192.0.2.53

# Until you disable it
sudo openconnect-saml killswitch enable --server vpn.example.com
sudo openconnect-saml killswitch status
sudo openconnect-saml killswitch disable
```

| Option | Effect |
|---|---|
| `--ks-allow-dns IP` | Allow this DNS server. Can be repeated. |
| `--ks-allow-lan` | Allow private networks (RFC 1918) |
| `--ks-no-ipv6` | Do not add rules for IPv6. IPv6 traffic is then not blocked. |
| `--ks-port PORT` | Port of the VPN server, default 443 |
| `--ks-sudo TOOL` | Use this instead of `sudo` or `doas` |

To switch it on for every connection:

```toml
[kill_switch]
enabled = true
allow_lan = false
ipv6 = true
dns_servers = ["192.0.2.53"]
```

If the kill-switch was asked for and cannot be set up, the program does not
connect. It ends with exit code 29 and says why. This also holds for
`--detach`, `--reconnect` and systemd units, and on a system that has no
kill-switch. Between two attempts of `--reconnect` the kill-switch stays on.

If the network is still blocked after a crash, run
`sudo openconnect-saml killswitch disable`. It ends with an error if the
rules could not be removed.

Without `ip6tables`, or on a system without IPv6, the kill-switch needs
`--ks-no-ipv6`, or `ipv6 = false` in the config file. If it cannot be
switched on, the rules that were put in are removed again, or the old ones
are put back if it was on before. The error says so, and also if that failed.

`killswitch status` says "unknown" and ends with exit code 28 if it could
not find out whether the kill switch is on, for example without the rights
to ask. It says "NOT IN USE" or "PARTLY ON" and ends with exit code 30 if
rules are there but do not block all of the traffic, for example because
another program flushed the firewall. Disable it then and enable it again.

### Kill-switch on macOS

While it is on, the kill-switch changes the rules that pf has loaded. It puts
its own rules into the anchor `openconnect-saml-killswitch`, adds a line that
refers to this anchor to the main rule set, before the other filter rules, and
switches pf on. `/etc/pf.conf` is never changed. `killswitch disable` takes
both out again and gives back what was switched on, so pf is off again if
nothing else needs it. If it is not known any more whether pf was on before,
it stays on, and the program says so.

- `sudo pfctl -f /etc/pf.conf`, or another program that loads the main rule
  set, removes the line. Traffic is then not blocked any more, and
  `killswitch status` says "NOT IN USE". Enable the kill-switch again.
- After a restart of the Mac the kill-switch is off.
- Traffic is let through on `utun0` to `utun5` only. The VPN server must have
  an IPv4 address.

## Proxy

```bash
openconnect-saml --server vpn.example.com --proxy http://proxy.example.com:8080
```

`socks5://` works too. The proxy is used for the login and for
`openconnect`.

A proxy that asks for a login takes it in the address:
`http://user:password@proxy.example.com:8080`. Write a `/`, `\`, `#`, `?`,
`@`, `[` or `]` in the user name or password encoded (`%2F`, `%5C`, `%23`,
`%3F`, `%40`, `%5B`, `%5D`), here and in a proxy variable of the
environment such as `HTTPS_PROXY`. From 0.34.2 an address given with `--proxy` that
cannot be read ends the program with exit code 2 before anything is sent.

## Old gateways: `--ssl-legacy`

If the login fails with `SSLV3_ALERT_HANDSHAKE_FAILURE`, the gateway
probably offers only TLS settings that Python refuses. `--ssl-legacy` allows
them for the login; certificates are still checked. If the tunnel needs the
same, add `-- --allow-insecure-crypto` for `openconnect`.

## Own certificates: `--no-cert-check`

For a gateway whose certificate your system does not trust:

```bash
openconnect-saml --server vpn.example.com --no-cert-check
```

This turns off the certificate check for the login, so someone between you
and the gateway could read the password. Use it only on a network you trust;
installing the gateway's CA certificate on your system is better. The tunnel
is still tied to the certificate reported during the login.

## Limit the hosts of a login

```bash
openconnect-saml --server vpn.example.com --headless \
  --allowed-hosts "login.microsoftonline.com,*.duosecurity.com"
```

With `--headless`, the login then stops if it is sent to any other host.
The gateway and the host of its login page are always allowed.
`*.example.com` covers subdomains, not `example.com` itself. Without the
option there is no limit.
