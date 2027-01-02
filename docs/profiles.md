# Profiles

A profile is a saved connection. Profiles are kept in the
[config file](configuration.md) and contain no passwords.

## Manage profiles

```bash
openconnect-saml profiles add work --server vpn.example.com --user user@example.com
openconnect-saml profiles list
openconnect-saml profiles show work
openconnect-saml profiles set work browser chrome
openconnect-saml profiles copy work test
openconnect-saml profiles rename work office
openconnect-saml profiles remove test
```

`profiles set NAME FIELD VALUE` changes one setting: `server`,
`user_group`, `name`, `browser`, `notify`, `on_connect`, `on_disconnect`,
`cert`, `cert_key`, `username`, `totp_source` or `auth_script`. An empty
value (`""`) clears an optional setting.

## Connect

```bash
openconnect-saml connect work
openconnect-saml connect work --browser chrome
```

Options on the command line win over the profile, and the profile wins over
the general settings in the config file.

## In the config file

```toml
[profiles.work]
server = "vpn.example.com"
user_group = "employees"             # optional, as are all lines below
name = "Work VPN"                    # also the login group (--authgroup)
browser = "chrome"                   # qt, chrome or headless
notify = true
routes = ["10.0.0.0/8"]
no_routes = ["10.0.99.0/24"]
on_connect = "/usr/local/bin/vpn-up"
on_disconnect = "/usr/local/bin/vpn-down"
cert = "~/certs/work.pem"
cert_key = "~/certs/work.key"
auth_script = "/usr/local/bin/my-login"

[profiles.work.credentials]
username = "user@example.com"
totp_source = "1password"

[profiles.work.kill_switch]
enabled = true
dns_servers = ["192.0.2.53"]
```

A `[profiles.NAME.kill_switch]` section replaces the `[kill_switch]` section
of the file for this profile, with all of its settings. What it does not name
has the default value, also `enabled`, which is off.

The sections for [one-time codes](authentication.md#one-time-codes-totp)
can also be set per profile, for example `[profiles.work.2fauth]`.

## Groups

A group connects several profiles at once:

```bash
openconnect-saml groups add office vpn-eu vpn-us
openconnect-saml groups connect office
openconnect-saml groups disconnect office
openconnect-saml groups list
openconnect-saml groups rename office sites
openconnect-saml groups remove sites
```

The connections run in the [background](operations.md#background-sessions).

## Export and import

```bash
openconnect-saml profiles export work --file work.json
openconnect-saml profiles export > all.json
openconnect-saml profiles import work.json --as office
```

The export leaves out secrets. An existing profile is only replaced with
`--force`.

`--format encrypted` writes a backup protected by a passphrase. It needs the
`cryptography` package, which comes with the `strap` extra.

### NetworkManager

```bash
openconnect-saml profiles export work --format nmconnection --file work.nmconnection
sudo install -m 600 work.nmconnection /etc/NetworkManager/system-connections/
sudo nmcli connection reload
```

NetworkManager needs its openconnect plugin, which then does the login
itself. Without a name, all profiles are written to the directory given with
`--file`.

### AnyConnect profiles

```bash
openconnect-saml profiles import-xml MyVpn.xml --prefix cisco-
```

Each host in the file becomes a profile. `--prefix` avoids name clashes.
