# Migration

## From openconnect-sso or openconnect-lite

```bash
pip uninstall openconnect-sso        # or openconnect-lite
pip install "openconnect-saml[gui]"
mv ~/.config/openconnect-sso ~/.config/openconnect-saml
openconnect-saml config validate
```

The old command line still works with the new name, for example
`openconnect-saml --server vpn.example.com`. The old config file can be
used as it is. `openconnect-saml profiles migrate` shows what it would
change to turn the default connection into a named
[profile](profiles.md); add `--apply` to do it.

Saved passwords are stored in the keyring under the program's name, so you
are asked for the password once more.

## From Cisco Secure Client (AnyConnect)

Install `openconnect` and openconnect-saml, then either run
`openconnect-saml setup`, which offers to import the AnyConnect profiles it
finds, or import a file yourself:

```bash
openconnect-saml profiles import-xml /opt/cisco/anyconnect/profile/MyVpn.xml
```
