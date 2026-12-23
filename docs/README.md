# openconnect-saml

Connect to Cisco AnyConnect VPNs that use SAML single sign-on.
openconnect-saml does the login and hands the session to `openconnect`.

| Page | Content |
|---|---|
| [Installation](installation.md) | pip, pipx, uv, AUR, Docker, from source |
| [Authentication](authentication.md) | Passwords, one-time codes, security keys, certificates, own login script |
| [Browsers](browsers.md) | Login with Qt, with Chromium or without a browser |
| [Profiles](profiles.md) | Saved connections, groups, import and export |
| [Networking](networking.md) | Split tunnelling, kill-switch, proxy, TLS options |
| [VPN without root](local-mode.md) | SOCKS proxy and forwarded ports for single programs |
| [Operations](operations.md) | Background sessions, reconnect, systemd, status, history, hooks |
| [Configuration](configuration.md) | The config file and the commands for it |
| [Diagnostics](diagnostics.md) | `doctor`, common problems, exit codes |
| [CLI reference](cli-reference.md) | All commands and options |
| [Migration](migration.md) | Coming from openconnect-sso or openconnect-lite |
| [Development](development.md) | Working on the project |

First steps: [install](installation.md), then run
`openconnect-saml setup` and `openconnect-saml connect NAME`.
