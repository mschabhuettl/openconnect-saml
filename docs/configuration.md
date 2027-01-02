# Configuration

The settings are in `~/.config/openconnect-saml/config.toml`, or below
`$XDG_CONFIG_HOME` if that is set. Use another file with `--config FILE` or
the environment variable `OPENCONNECT_SAML_CONFIG`.

`openconnect-saml setup` creates a profile step by step. `--advanced` also
asks for client certificate, hooks and kill-switch. If it finds AnyConnect
profiles it offers to import them.

## Commands

```bash
openconnect-saml config path
openconnect-saml config show                  # secrets replaced by ***
openconnect-saml config validate
openconnect-saml config edit
openconnect-saml config diff other.toml       # secrets replaced by ***
openconnect-saml config import other.toml
```

`config import` merges another file into yours and keeps your values. With
`--force` the values of the other file win.

`config validate` finds syntax errors, unknown settings, profiles without a
server, readable-by-others file permissions and missing password manager
commands.

## Example

```toml
notifications = false
connection_history = true
timeout = 30                  # seconds, for requests during the login
window_width = 800            # Qt browser
window_height = 600
on_connect = ""
on_disconnect = ""

# Used when neither a profile nor --server is given
[default_profile]
address = "vpn.example.com"
user_group = ""
name = ""

[credentials]
username = "user@example.com"
totp_source = "local"

[profiles.work]
server = "vpn.example.com"

[profiles.work.credentials]
username = "user@example.com"
totp_source = "prompt"

[profile_groups]
office = ["work"]

[kill_switch]
enabled = false
```

Settings without a section must come first, as TOML requires.

More settings: [profiles](profiles.md#in-the-config-file),
[one-time codes](authentication.md#one-time-codes-totp),
[kill-switch](networking.md#kill-switch).

If the file contains an error or an unknown setting, the program reports it
and continues without the file. If the file mentions `kill_switch`, also with
another spelling such as `kill-switch`, or may not be read at all, there is no
login and no connection: `--server` ends with exit code 29, and `connect NAME`
does not find the profile and ends with 1.
Commands that save settings then end with an error and do not replace the file.
Correct it first: `openconnect-saml config validate` shows the error.

## Auto-fill rules

These rules tell the Qt browser what to do with the fields of a login page.
The key is the address they apply to:

```toml
[[auto_fill_rules."https://*"]]
selector = "input[type=email]"
fill = "username"             # username, password or totp

[[auto_fill_rules."https://*"]]
selector = "input[type=submit]"
action = "click"              # click, or stop to leave the page to you
```

The browser goes through the rules once a second. It fills in all fields
first, then clicks the first button that matches and waits at least 5
seconds before the next click. `stop` ends this for the page.

Your rules replace the built-in ones, which are made for the login pages
of Microsoft and, from 0.31.0, of Keycloak.

From 0.31.0: the built-in rules are no longer written
into the file. A file that holds the built-in rules of an earlier version
unchanged gets the ones of the version you run; rules you wrote or changed
stay as they are.

## Trust this device?

New in 0.31.0. Some login pages ask after the one-time
code whether to trust this device, so that the code is not asked for a
while. The program knows this page of Keycloak and answers no; a name for
the device and a box to tick on that page stay as the page has them. To answer
yes, put this at the top of the file, before the first section:

```toml
trust_device = true
```

Only a plain `true` means yes. A version before 0.31.0 does not know this
setting and runs without the whole file if it finds it.

This holds for all three ways to log in. With `--browser qt` it has no
effect when you use rules of your own. The answer only lasts where the
browser keeps its data between logins; with `--headless` it never does.

## Stay signed in?

New in 0.32.0. Microsoft's login asks at the end "Stay signed in?". The
program answers no, in all three ways to log in. Up to 0.31.0,
`--browser chrome` and `--browser qt` answered yes; `--headless` answers
no in its own way for Microsoft's pages, since 0.22.4. A yes matters where the browser keeps its data between
logins: `--browser qt` does, `--browser chrome` only with
[`--chrome-user-data-dir`](browsers.md#keeping-the-login-between-connects).
The session it leaves there lets later logins pass without the password. To have the answer yes again in the two
browsers, put this at the top of the file, before the first section:

```toml
stay_signed_in = true
```

Only a plain `true` means yes. A version before 0.32.0 does not know this
setting and runs without the whole file if it finds it.

`--headless` does not read the setting: its own way for Microsoft's pages
answers no. With `--browser qt`
the setting has no effect when you use rules of your own: a rule of yours
that clicks `input[id=idSIButton9]` or `input[type=submit]` answers yes.

The program knows the question by the box "Don't show this again"
(`input[id=KmsiCheckboxField]`) together with the button that other
programs for this page use for no (`input[id=idBtn_Back]`), and clicks
that button, once, and nothing else on that screen. This was tried at
stand-in pages only, not at Microsoft's. If a page has the box but not
that button, the answer in the two browsers is yes as before, and one
warning says so, unless the page has a login field as well. A page without the box is handled as before. So is a
page that has both next to a field for the user name, the password or the
code, also one that the page keeps off the screen: a login form is sent
as before, and if it is the question after all, the answer is yes, or
the login stops there and you answer it yourself. In most cases one
warning says that the page was handled as before; where `--browser qt`
stops at such a page, it can be without one. One difference: `--browser qt` no longer
ticks the box on such a page.

## Old files

`openconnect-saml profiles migrate` shows what should change in a file
written by an old version: the default connection becomes a profile, and
sections for password managers that no profile uses are removed. `--apply`
makes the changes.
