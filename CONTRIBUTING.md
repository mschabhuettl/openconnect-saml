# Contributing

Bug reports and pull requests are welcome.

## Issues

Please include:

- the command you ran
- what happened and what you expected
- the output with `--log-level DEBUG`
- the output of `openconnect-saml doctor`, your system and how you
  installed the program

Remove passwords, cookies, tokens and host names you do not want to share.

Please do not report security problems in a public issue. See
[SECURITY.md](SECURITY.md).

## Pull requests

- Start from `main` and keep it to one topic.
- Add a test for changed behaviour.
- Run `pytest`, `ruff check .`, `ruff format .` and `mypy`.
- Describe changes users notice under `## [Unreleased]` in
  `CHANGELOG.md`.
- Leave the version number alone.
- Allow edits by maintainers, so that small things can be fixed directly.

[docs/development.md](docs/development.md) explains the setup, the layout
of the code and how releases are made. The
[Code of Conduct](CODE_OF_CONDUCT.md) applies.
