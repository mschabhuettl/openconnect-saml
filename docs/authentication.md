# Authentication

## User name and password

The user name comes from `--user`, the profile or the `[credentials]`
section of the [config file](configuration.md). The password is asked for
once and then kept in the system keyring (Secret Service or KWallet on
Linux, Keychain on macOS, Credential Manager on Windows).

```bash
openconnect-saml --server vpn.example.com --user alice@example.com
```

To remove the saved password and TOTP secret of a user:

```bash
openconnect-saml --user alice@example.com --reset-credentials
```

## One-time codes (TOTP)

Choose the source with `--totp-source`, or `totp_source` in a profile:

| Source | Where the code comes from |
|---|---|
| `local` | A secret in the system keyring (default). You are asked for it on first use. |
| `prompt` | You type the code at every login. Nothing is stored. |
| `2fauth` | A [2FAuth](https://docs.2fauth.app/) server |
| `bitwarden` | Bitwarden, with its `bw` command |
| `1password` | 1Password, with its `op` command |
| `pass` | [pass](https://www.passwordstore.org) with the `pass-otp` extension |
| `keepassxc` | A KeePassXC database, with `keepassxc-cli` |
| `none` | No code. `--no-totp` does the same. |

Given on the command line, `none` and `--no-totp` give no code even if a
secret is stored in the keyring. Saved in the config file or in a profile,
`none` stops the question for a secret, and `--browser chrome` then does
not switch a login page to the code method by itself. A secret that is
stored still gives a code if the page asks for one. If the login is for
the user in `[credentials]`, `none` given on the command line (or
`--no-totp`) is saved there, also with a profile.

From 0.31.0: the source is asked when a login page has
a field for the code, and once in a login. The Qt window asks a second
time only if the code expired before it was sent; Chrome asks again if a
field could not be filled, or if a second host shows a field for a code
that was not seen going out.

`local` needs the secret behind the QR code (a base32 text), not a 6-digit
code.

If the code expires before the Qt browser has sent it, it gets a new one.
A password manager can then ask you to unlock it again. If the page asks
for a code again after one was sent, the program fills in nothing more: go
on yourself. A hidden window ends the login there instead.

With the Qt and Chromium browsers you can also use `none` and type the code
into the login page.

### prompt

```bash
openconnect-saml connect work --totp-source prompt
```

If the input is not a terminal, one line is read from it, so a script can
pass the code in.

### 2FAuth

Create a personal access token in 2FAuth and look up the account's ID,
which is in the address when you edit the account. Put both into the config
file:

```toml
[2fauth]
url = "https://2fauth.example.com"
token = "YOUR_TOKEN"
account_id = 42

[credentials]
username = "user@example.com"
totp_source = "2fauth"
```

On the command line: `--2fauth-url`, `--2fauth-token`,
`--2fauth-account-id`. Other users of the machine can see command lines, so
prefer the config file for the token. Use HTTPS: the token is sent with
every request.

### Bitwarden

Log in and unlock the vault with `bw login` and `bw unlock`, and export
`BW_SESSION`. `bw list items --search VPN` shows the item's `id`.

```toml
[bitwarden]
item_id = "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
```

On the command line: `--bw-item-id`.

### 1Password

Sign in with `op signin` or the desktop app.

```toml
[1password]
item = "vpn-work"               # name or ID
vault = "Engineering"           # optional
account = "acme.1password.com"  # optional
```

On the command line: `--1password-item`, `--1password-vault`,
`--1password-account`.

### pass

The entry must contain an `otpauth://` address.

```toml
[pass]
entry = "vpn/work-totp"
```

On the command line: `--pass-entry`.

### KeePassXC

```toml
[keepassxc]
database = "~/secrets.kdbx"
entry = "VPN/Work"
keyfile = ""                    # optional
```

The database password is taken from `KEEPASSXC_DB_PASSWORD` or asked for.
On the command line: `--keepassxc-db`, `--keepassxc-entry`,
`--keepassxc-keyfile`.

## Security keys (FIDO2)

Use the Chromium browser:

```bash
openconnect-saml connect work --browser chrome
```

- The Qt browser installed with pip cannot use USB security keys, because
  that Qt build leaves the needed part out
  ([#24](https://github.com/mschabhuettl/openconnect-saml/issues/24)).
  Qt packages of a distribution may work; this has not been tested.
- Login without a browser (`--headless`) does not support security keys.

## Client certificates

```bash
openconnect-saml --server vpn.example.com --cert ~/work.pem --cert-key ~/work.key
```

The files are passed to `openconnect`. In a profile the settings are called
`cert` and `cert_key`.

## Host scan (Cisco Secure Desktop)

Some gateways give no session before a program has reported on the
machine. From 0.33.0 the script you give with `--csd-wrapper` runs for
that during the login, as it does under `openconnect`:

```bash
openconnect-saml --server vpn.example.com --csd-wrapper ~/bin/csd-post.sh
```

- When the gateway's answer to the first request names a host scan, the
  script runs before the login page opens, also if that answer offers no
  login yet. If the gateway asks for a choice of group first, the script
  runs after it, also if no group could be chosen. It runs once in a
  login. Then the program asks the
  gateway until it has taken the result (at most 5 minutes), sends the
  first request again, and goes on as usual.
- The script is called as `openconnect` calls it: an empty first
  argument, then `-ticket`, `-stub`, `-group`, `-certhash`, `-url` and
  `-langselen`, with `CSD_TOKEN`, `CSD_HOSTNAME` and `CSD_SHA256` in its
  environment. The scripts that come with `openconnect` (`csd-post.sh`,
  `csd-wrapper.sh`) are written for this. What the script reports to the
  gateway is its own business.
- `CSD_HOSTNAME` is the gateway the login ends up at after redirects,
  with the port if its address has one. The second half of `-certhash`, for a client certificate,
  stays empty.
- The script runs as the user the program runs as, with the whole
  environment of the program, and may take 5 minutes. A name without a
  directory is taken from the current directory. What it prints goes to
  standard error.
- If the script ends with an error, a warning says so and the login goes
  on, as with `openconnect`. If it cannot be started, takes too long or is
  stopped by a signal, or the gateway does not take the result in time
  or gives an answer that is not known, the login ends with exit code 1.
  If the gateway answers with an HTTP error or cannot be reached while
  the program waits, the exit code is 4.
  With `--reconnect`, a later login that ends this way is tried again
  like any other.
- `CSD_SHA256` is only set if the `cryptography` package is installed
  (`pip install 'openconnect-saml[strap]'`) and the certificate of the
  gateway could be read; a warning says when it is missing. The scripts of
  `openconnect` then check the certificate of the gateway the usual way,
  which fails for a certificate your system does not trust.
- On Windows see [below](#host-scan-scripts-on-windows).
- Without `--csd-wrapper` nothing runs. If the gateway names a host scan,
  one line says so.
- The ticket and the token of the scan are secrets and are left out of
  what the program prints.

This was only tried against a stand-in gateway built from the source of
`openconnect`, with a stand-in script: not at a real gateway and not with
Cisco's scan program.

### Host scan scripts on Windows

The ending of the file given with `--csd-wrapper` decides how it is
started:

- `.ps1`: with Windows PowerShell (`powershell.exe -NoProfile
  -NonInteractive -File`), or with PowerShell 7 (`pwsh`) if only that is
  installed. Take the arguments from `$args`, not from a `param` block:
  the first one is empty and `-langselen` has no value. The values arrive
  with their quotes: `$args[2]` is `"TICKET"`, and `$args[2].Trim('"')` is
  the ticket without them.
- `.cmd` and `.bat`: with `cmd.exe`. The empty first argument arrives as
  `""`, and `%~3` is the ticket without its quotes.
- Everything else, such as an `.exe`, is started directly. A `.py` or
  `.vbs` file does not start that way on Windows.

The execution policy of PowerShell applies and is not bypassed. If it
blocks scripts, sign yours, or allow local scripts for your user with
`Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`; a downloaded script
may also need `Unblock-File`. For a blocked script PowerShell prints its own
error and ends with an error code, so the login goes on with the warning
named above, and probably fails later.

`cmd.exe` reads the arguments of a batch file again and could take a part of
them for a command, so the login ends before a batch file is started if the
ticket, the token, the group, the address or another value has anything but
the letters `A` to `Z`, digits, spaces and `. _ : / + = - [ ]`. A group with
an umlaut is refused as well. The path of a batch file must not have any of
`% & ^ ! " < > |`, and the whole line for `cmd.exe` must not be longer than
8191 characters. A `.ps1` file or a program has none of these limits.

The values given to a `.ps1` file are not checked. One that hands them on to
`cmd /c`, to a batch file or to `Invoke-Expression` lets the gateway run
commands again.

Inside a batch file `cmd.exe` puts the value of `%CSD_TOKEN%`,
`%CSD_HOSTNAME%` or `%CSD_SHA256%` into the line before it reads the line.
How the file uses these variables is up to its author.

The script runs during the login only. `openconnect` for Windows has no
option `--csd-wrapper`, so the option is not passed on to it there.

This was only tried on one Windows machine with Windows PowerShell 5.1, with
stand-in scripts: not at a real gateway and not with Cisco's scan program.

## Microsoft Entra ID without a browser

With `--headless`, user name, password and a one-time code from an
authenticator app are supported. Logins that need a push confirmation or a
security key are not; use a [browser](browsers.md) for those. Accounts
that are redirected to a company's own ADFS server are supported
experimentally.

## Other login pages without a browser

With other login pages `--headless` fills in the user name, the password
and the one-time code where it finds fields for them, and follows the
pages that only pass the login on. From 0.31.0: the
login pages of Keycloak are known, with its question whether to
[trust this device](configuration.md#trust-this-device). At a
page that asks for anything else, such as a choice between two buttons, it
stops and says what is on the page. At a terminal it then offers the
login in your own browser. Use a [browser](browsers.md) or a login script
for such a login.

## Own login script

If `--headless` cannot handle your login page, a script can do the login:

```bash
openconnect-saml connect work --headless --auth-script /usr/local/bin/my-login
```

The script is called with the login address, the name of the token cookie and
the user name. It reads the password from standard input and prints the
token to standard output. Only `PATH` and `HOME` are set in its
environment, on Windows also `SYSTEMROOT`.

On Windows it must be a program (`.exe`). A `.cmd` or `.bat` file is not
started, because `cmd.exe` would cut the login address at its first `&`, and
Windows does not start a `.ps1` or `.py` file by itself.

If it fails, prints nothing or takes longer than `--timeout` (30 seconds),
the program falls back to
[finishing the login in another browser](browsers.md#without-a-browser).

In a profile the setting is called `auth_script`. The program then prints a
warning at each login, because anyone who can change the config file can
make it run a program.

## Only log in

`--authenticate` prints the session instead of starting `openconnect`, as
`shell` or `json`. `--auth-only` is short for `--authenticate shell`.

```bash
eval "$(openconnect-saml --server vpn.example.com --user me --auth-only)"
echo "$COOKIE" | sudo openconnect --cookie-on-stdin \
  --servercert "$FINGERPRINT" "$HOST"
```

The cookie gives access to the VPN. Keep it out of logs.

## Tried at a real gateway

The tests of this program run against stand-in gateways and stand-in
login pages. The code of version 0.31.0 was in addition tried at one real
gateway before its release: a Cisco gateway whose login runs through Keycloak,
with user name and password, a one-time code from a 2FAuth server, and
the question whether to trust this device, answered with no. The login
went through in all three ways:

| Way | What was tried |
|---|---|
| `--headless` | The login, without a tunnel after it. |
| `--browser chrome` | The login with a hidden window, then a tunnel with `--socks` and a connection through it. |
| `--browser qt` | The login with a shown window (on a virtual display) and with a hidden one, without a tunnel after it. |

The two browsers were tried on a state of the code a few changes before
the one `--headless` was tried on, and all of them before the release,
not with the released package.

The code of version 0.32.0, which changed how the two browsers handle
pages, was tried there again before its release: `--browser chrome` with
a hidden window and a tunnel with `--socks`, and `--browser qt` with a
hidden window, without a tunnel. Both logins went through. That gateway's
login has no "Stay signed in?", so the new answer to it was not tried.

The code of version 0.33.0, which added the host scan, was tried there
before its release: `--headless` and `--browser qt` with a hidden window,
both without `--csd-wrapper`, and `--headless` with `--csd-wrapper`, all
without a tunnel. All three logins went through, and the script was not
run. That gateway names no host scan, so the scan itself was not tried.
The released package of 0.33.0 was tried there afterwards with
`--headless`, without a tunnel, and the login went through.

The code of version 0.34.0 was tried there before its release, without a
tunnel: `--headless` went through as before, and `--headless --no-totp`
ended with exit code 27 at a form the program has no answer to, without
asking the source of the code. No secret is stored on that machine, so a
stored secret that `--no-totp` leaves unused was only tried in the tests.

The security fix of version 0.34.1 was tried there before its release,
without a tunnel: one login with `--headless` and `--log-level DEBUG`
went through as before, and no address in its log had a query. The
released package of 0.34.1 was tried there afterwards with `--headless`,
without a tunnel, and the login went through.

Not tried at a real gateway:

- a login page of Microsoft, in any of the three ways
- a host scan (Cisco Secure Desktop)
- a tunnel without `--socks`, and a tunnel after a login with `--headless`
  or `--browser qt`
- `--browser chrome` with a shown window
- stopping a tunnel with SIGTERM
- the answer yes to the question whether to trust this device
- the login in your own browser, with the value of the cookie handed
  over by hand

About `--headless` at that gateway: the page by which the gateway passes
the finished login on was not seen, nor its script. The program is built
to set one cookie there, which the page is taken to set by script. The
gateway refused the login before the program had this change and accepted
it after. That the cookie made the difference is concluded from this; the
program printed nothing about it.

One corner is left as it is, because no gateway is known to do this: if a
gateway showed two such pages in one login and had itself set a cookie of
that name under another path, with the very value the first page made the
program set, the program would take that cookie for its own and remove it
before the form of the second page goes out.

## Session key binding (STRAP)

Some gateways, Cisco Meraki MX among them, accept the login and then refuse
the tunnel:

```
Got inappropriate HTTP CONNECT response: HTTP/1.1 401 Unauthorized
Cookie was rejected by server; exiting.
```

They expect the client to prove that it holds a key it announced at login.
`--strap` does that:

```bash
pip install "openconnect-saml[strap]"
openconnect-saml --server vpn.example.com --strap
```

It needs `openconnect` 9.0 or newer. If the gateway uses TLS 1.3, use 9.20
or newer, which fixed a problem with STRAP there. Users have reported that
it works with Meraki MX
([#71](https://github.com/mschabhuettl/openconnect-saml/issues/71)). The
option is still marked experimental.

With `--authenticate`, the printed cookie also contains the private key.
