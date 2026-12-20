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

- `--window-size 1024x768` sets the size of the window.
- `--browser-display-mode hidden` does not show it.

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

### On a server or in a container

Without a display, hide the window. User name, password and one-time code
are then filled in from the saved data; a login that needs anything else
does not work this way.

```bash
openconnect-saml connect work --browser chrome --browser-display-mode hidden
```

## Without a browser

`--headless` sends the login forms itself:

```bash
openconnect-saml --server vpn.example.com --user user@example.com --headless
```

If the login page needs something it cannot do, the program prints an
address to open in a browser on the same machine and waits for the result
at a local address. This only works if the gateway sends the browser back to
that local address. If the program stops with a timeout, use one of the
browsers above.

`--allowed-hosts` limits
[which hosts the login may visit](networking.md#limit-the-hosts-of-a-login).
