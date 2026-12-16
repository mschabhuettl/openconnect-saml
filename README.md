# openconnect-saml

[![CI](https://img.shields.io/github/actions/workflow/status/mschabhuettl/openconnect-saml/test.yml?branch=main&label=CI)](https://github.com/mschabhuettl/openconnect-saml/actions/workflows/test.yml)
[![PyPI](https://img.shields.io/pypi/v/openconnect-saml)](https://pypi.org/project/openconnect-saml/)
[![AUR](https://img.shields.io/aur/version/openconnect-saml)](https://aur.archlinux.org/packages/openconnect-saml)

Connect to Cisco AnyConnect VPNs that use SAML single sign-on, for
example with Microsoft Entra ID (Azure AD). openconnect-saml does the
login and hands the session to
[`openconnect`](https://www.infradead.org/openconnect/), which runs the
tunnel.

It is a fork of [`openconnect-sso`](https://github.com/vlaci/openconnect-sso)
with changes from [`openconnect-lite`](https://github.com/kowyo/openconnect-lite).

## Install

Needs Python 3.10 or newer and `openconnect`.

```bash
pip install openconnect-saml               # login without a browser
pip install "openconnect-saml[gui]"        # with the Qt browser
pip install "openconnect-saml[chrome]"     # with Chromium (Playwright)
```

Arch Linux: `yay -S openconnect-saml`. More in
[Installation](https://mschabhuettl.github.io/openconnect-saml/installation/).

## Use

```bash
# Create a profile step by step, then connect to it
openconnect-saml setup
openconnect-saml connect work

# Or without a profile
openconnect-saml --server vpn.example.com --user user@example.com

# On a machine without a display
openconnect-saml --server vpn.example.com --user user@example.com --headless
```

## Features

- Login in a Qt window, in Chromium, or without a browser. Security keys
  (FIDO2) need Chromium.
- One-time codes from the system keyring, 2FAuth, Bitwarden, 1Password,
  pass or KeePassXC, or typed in by hand.
- Named profiles, with import from AnyConnect XML files and export to
  NetworkManager.
- Automatic reconnect, background sessions, systemd units, status and
  connection history.
- Split tunnelling and a kill-switch.
- VPN for single programs through a SOCKS proxy or forwarded ports, without
  root.

## Documentation

<https://mschabhuettl.github.io/openconnect-saml/>, or the
[docs](https://github.com/mschabhuettl/openconnect-saml/tree/main/docs)
directory. If something does not work, start with `openconnect-saml doctor`
and [Diagnostics](https://mschabhuettl.github.io/openconnect-saml/diagnostics/).

Changes are listed in the
[changelog](https://github.com/mschabhuettl/openconnect-saml/blob/main/CHANGELOG.md).

## Credits

László Vaskó ([@vlaci](https://github.com/vlaci)) wrote
`openconnect-sso`, [@kowyo](https://github.com/kowyo) `openconnect-lite`.
Thanks to [@derkarnold](https://github.com/derkarnold) for
`--auth-script`, and to [@salty-flower](https://github.com/salty-flower),
[@kobuki](https://github.com/kobuki),
[@OmarHawk](https://github.com/OmarHawk),
[@BBKmsZrd](https://github.com/BBKmsZrd),
[@cnekmp](https://github.com/cnekmp) and
[@mdesantis](https://github.com/mdesantis) for reports and ideas that
shaped the project.

[Buy me a coffee](https://www.buymeacoffee.com/mschabhuettl)

## License

[GPL-3.0-or-later](https://github.com/mschabhuettl/openconnect-saml/blob/main/LICENSE)
