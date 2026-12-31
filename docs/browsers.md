# Browsers

The login can run in three ways. Choose with `--browser`, or `browser` in a
profile.

| Option | Use it for |
|---|---|
| `--browser qt` | Desktop. Needs the `gui` extra. |
| `--browser chrome` | Security keys and logins that do not work in Qt. Needs the `chrome` extra. |
| `--browser headless` or `--headless` | Servers, containers, scripts |

Without the option Qt is used.

## Qt

Opens a window with the login page and fills in user name, password and
one-time code. See [auto-fill rules](configuration.md#auto-fill-rules) to
adapt that to a login page.

The built-in rules know the login pages of Microsoft and, from 0.31.0,
of Keycloak: user name, password, one-time code and its question whether to
[trust this device](configuration.md#trust-this-device). The same holds
for `--browser chrome`. Microsoft's question whether to
[stay signed in](configuration.md#stay-signed-in) is answered with no
from 0.32.0. The Keycloak pages were
[tried at one real gateway](authentication.md#tried-at-a-real-gateway);
a real Microsoft login was not tried with this version.

- `--window-size 1024x768` sets the size of the window.
- `--browser-display-mode hidden` does not show it.

The password and the one-time code are each written once in a login, into
an empty field that can be seen, and the page gets one click for it. If a
page asks for one of them again, or holds it in a field, it has rejected
it: nothing is filled in or clicked there any more. Go on yourself, or
close the window and check the saved password. A hidden window ends the
login instead.

From 0.31.0: a hidden window also ends the login when
it is not finished 3 minutes after its start, for example because the page shows a message or waits
for your phone. Run it without `--browser-display-mode hidden` to see
what the page says. If the password had gone out by then, the login
counts as failed (exit code 27) and a unit is not started again by itself.

## Chromium

Uses [Playwright](https://playwright.dev/python/).

```bash
pip install "openconnect-saml[chrome]"
playwright install chromium      # about 150 MB, once
openconnect-saml connect work --browser chrome
```

### Using an installed browser

With an installed Chrome, Edge or Chromium the download is not needed:

```bash
openconnect-saml connect work --browser chrome --chrome-channel chrome
openconnect-saml connect work --browser chrome --chrome-executable /usr/bin/chromium
```

`--chrome-channel` accepts `chrome` and `msedge`, each also with `-beta`,
`-dev` or `-canary`. For a Chromium package of your distribution use
`--chrome-executable`, which wins if both are given.

### Keeping the login between connects

The browser forgets everything when the login is done, so the login page
asks for the password and the second factor every time. With
`--chrome-user-data-dir` the browser keeps its profile in a directory, as
a normal browser does:

```bash
openconnect-saml connect work --browser chrome --chrome-user-data-dir ~/.config/openconnect-saml/chrome-profile
```

The directory is created if it is missing, readable only by you. As long
as the session of the login page is valid, or the page was told to
remember the second factor ("Don't ask again for … days", which is ticked
when the page shows it), the next login can skip these steps. Microsoft's
"Stay signed in?" is answered with no unless you set
[`stay_signed_in`](configuration.md#stay-signed-in).

The directory holds the session cookies of the login page. Anyone who can
read it can log in as you while they are valid. Delete it to start over.

### On a server or in a container

Without a display, hide the window. User name, password and one-time code
are then filled in from the saved data; a login that needs anything else
does not work this way.

```bash
openconnect-saml connect work --browser chrome --browser-display-mode hidden
```

If the login stops somewhere, see
[Diagnostics](diagnostics.md#login-with-browser-chrome).

## Without a browser

`--headless` sends the login forms itself:

```bash
openconnect-saml --server vpn.example.com --user user@example.com --headless
```

The password and the one-time code are each sent in one request of a
login. If a page asks for one of them again, or would be sent it again by
a redirect, the login ends there.

From 0.34.0 a form goes out as a browser sends it when you press Enter in
it: without boxes and choices that are not ticked, without fields the page
has switched off, and with the first of its buttons only.

If the login page needs something it cannot do, you can log in in your
own browser and hand the result over by hand. The program prints three
steps and waits 5 minutes:

1. Open the address of the login page in a browser on the same machine
   and log in.
2. No gateway sends the result to the program by itself. Look up the
   cookie that the program names, which the browser holds for the gateway
   after the login: developer tools, storage or application, cookies.
3. Open the local address that the program prints, with the value of the
   cookie in place of `VALUE`.

The local address listens on this machine only, has a part that only the
terminal shows, and takes one value. The value is a login secret for as
long as the session lasts, and it stays in the history of your browser:
remove it there. A value with a `#`, a blank, `"`, `'`, `<`, `>` or a
sign outside ASCII in it cannot be handed over, because a browser cuts
the address off there or changes these signs. This way is not verified with a real
gateway; if the value is not accepted, use one of the browsers above.

A Microsoft login with a user name set does not come to this: it ends
with a message, and one of the browsers above is the way.

Without a terminal, as in a systemd unit or a cron job, there is nobody
to do this: the program does not wait and ends with exit code 27.

`--allowed-hosts` limits
[which hosts the login may visit](networking.md#limit-the-hosts-of-a-login).
