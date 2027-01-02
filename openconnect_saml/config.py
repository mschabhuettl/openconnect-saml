from __future__ import annotations

import enum
import os
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any
from urllib.parse import urlparse, urlunparse

import attr
import keyring
import keyring.errors
import structlog
import toml
import xdg.BaseDirectory

from openconnect_saml.redact import describe_config_error
from openconnect_saml.totp import totp_now

logger = structlog.get_logger()

APP_NAME = "openconnect-saml"
# Environment variable to override the default XDG config location. CLI flag
# ``--config FILE`` writes here so all subsequent ``config.load`` / ``config.save``
# calls honor the override without threading an explicit path through every call.
CONFIG_ENV_VAR = "OPENCONNECT_SAML_CONFIG"


def _override_path() -> Path | None:
    override = os.environ.get(CONFIG_ENV_VAR)
    return Path(override) if override else None


def _read_path() -> Path | None:
    """Return the path ``load`` will read from, or ``None`` if no config exists."""
    if (override := _override_path()) is not None:
        return override
    base = xdg.BaseDirectory.load_first_config(APP_NAME)
    if not base:
        return None
    return Path(base) / "config.toml"


def _write_path() -> Path:
    """Return the path ``save`` will write to, creating the parent dir if needed."""
    if (override := _override_path()) is not None:
        override.parent.mkdir(parents=True, exist_ok=True)
        return override
    base = xdg.BaseDirectory.save_config_path(APP_NAME)
    return Path(base) / "config.toml"


def config_path() -> Path:
    """Path the CLI / docs should display.

    Resolves to: ``$OPENCONNECT_SAML_CONFIG`` if set, otherwise the existing
    XDG config file if present, otherwise the path where ``save`` would create
    one (without actually creating it).
    """
    if (override := _override_path()) is not None:
        return override
    base = xdg.BaseDirectory.load_first_config(APP_NAME)
    if base:
        return Path(base) / "config.toml"
    fallback = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(fallback) / APP_NAME / "config.toml"


# Set by ``load`` when the config file exists but could not be read, so that
# ``save`` keeps it as a backup instead of silently replacing it.
_unreadable_path: Path | None = None
# Whether that file may ask for a kill switch: it is then not replaced at all.
_unreadable_kill_switch = False


class UnreadableConfigError(Exception):
    """Raised instead of replacing a file that may ask for a kill switch."""


def load():
    global _unreadable_path, _unreadable_kill_switch
    path = _read_path()
    if path is None or not path.exists():
        _unreadable_path = None
        return Config()
    text = None
    try:
        with path.open() as config_file:
            text = config_file.read()
        loaded = Config.from_dict(toml.loads(text))
        _unreadable_path = None
        return loaded
    except Exception as exc:
        _unreadable_path = path
        _unreadable_kill_switch = _mentions_kill_switch(path, text)
        reason = describe_config_error(exc)
    # Outside the except block, so that the original error, which can quote
    # values from the file, is not attached to the log record.
    logger.error(
        "Could not load configuration file, continuing without it. The file is left untouched"
        + (
            ""
            if _unreadable_kill_switch
            else "; if new settings are saved it is kept next to them with the suffix .unreadable"
        ),
        path=str(path),
        error=reason,
    )
    return Config()


def _mentions_kill_switch(path: Path, text: str | None) -> bool:
    if text is None:  # wrong encoding, or no right to read it
        try:
            text = path.read_text(errors="replace")
        except OSError:
            return True
    return bool(re.search("kill.?switch", text, re.IGNORECASE))


def check_replaceable() -> None:
    """Raise if the last ``load`` could not read a file that may ask for a
    kill switch. The next connection would find a new file without it."""
    if _unreadable_path and _unreadable_kill_switch:
        raise UnreadableConfigError(
            f"The configuration file {_unreadable_path} could not be read, and it may ask for a "
            "kill switch. Correct it first: 'openconnect-saml config validate' shows what is wrong"
        )


def save(config):
    """Write the configuration file, replacing it in one step.

    The new content goes to a temporary file first, so a failure while
    writing never leaves a truncated configuration behind.
    """
    global _unreadable_path
    check_replaceable()
    path = Path(os.path.realpath(_write_path()))  # keep a symlinked config a symlink
    tmp = path.with_name(path.name + ".tmp")
    try:
        content = toml.dumps(config.as_dict())
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0), 0o600)
        with os.fdopen(fd, "w") as config_file:
            config_file.write(content)
        tmp.chmod(0o600)
        if _unreadable_path is not None and path.exists() and path.samefile(_unreadable_path):
            backup = path.with_name(path.name + ".unreadable")
            os.replace(path, backup)
            logger.warning("Kept the unreadable configuration file", backup=str(backup))
        os.replace(tmp, path)
        _unreadable_path = None
    except Exception as exc:
        logger.error(
            "Could not save configuration file",
            path=str(path),
            error=describe_config_error(exc),
        )
        tmp.unlink(missing_ok=True)


@attr.s
class ConfigNode:
    @classmethod
    def from_dict(cls, d):
        if d is None:
            return None
        return cls(**d)

    def as_dict(self):
        return attr.asdict(self, filter=lambda a, v: a.init)


@attr.s
class HostProfile(ConfigNode):
    address = attr.ib(converter=str)
    user_group = attr.ib(converter=str)
    name = attr.ib(converter=str)

    @property
    def vpn_url(self):
        parts = urlparse(self.address)
        group = self.user_group or parts.path
        if parts.path == self.address and not self.user_group:
            group = ""
        return urlunparse(
            (parts.scheme or "https", parts.netloc or self.address, group, "", "", "")
        )


@attr.s
class AutoFillRule(ConfigNode):
    selector = attr.ib()
    fill = attr.ib(default=None)
    action = attr.ib(default=None)


# Microsoft's "Stay signed in?": the box "Don't show this again" marks the
# screen, as it always did here. Its buttons: yes has the id that the main
# button has on every screen of that login, no the one that is "Back" or
# "Cancel" on other screens. So no is only clicked on a page with the box,
# and yes there only if the page has no such button for no.
# The ids are not documented by Microsoft. They are the ones its own tests
# use (KmsiTestUtils.ts in microsoft-authentication-library-for-js: "#idBtn_Back",
# 'the ESTS "Stay signed in?" back button'; AzureADLoginPage.java in
# microsoft-authentication-library-for-java), and other programs that fill
# in this page (aws-azure-login, the Cypress guide for Azure AD). Read there
# in December 2026; never tried at Microsoft's page by this project.
STAY_SIGNED_IN_BOX = "input[id=KmsiCheckboxField]"
STAY_SIGNED_IN_NO = "input[id=idBtn_Back]"
# The same page with a field of the login: nobody knows whether Microsoft's
# question ever comes like that, so it is said.
FORM_ANSWER = (
    'The login page has the box and the button for no of "Stay signed in?", and also '
    "a field of the login. It is handled as before: if this is the question, it is "
    "answered with yes, or the login stops there and you answer it yourself. To "
    "choose yes yourself, set stay_signed_in = true in the configuration file."
)
OLD_ANSWER = (
    "The login page asks whether to stay signed in, and its button for no was not "
    "found. Answered with yes, as before. To choose yes yourself, set "
    "stay_signed_in = true in the configuration file."
)

# The built-in rules of 0.30.1 and earlier, as those versions wrote them
# into the configuration file. Not to be changed.
_EARLIER_RULES = [
    {"selector": "div[id=passwordError]", "action": "stop"},
    {"selector": "input[type=email]", "fill": "username"},
    {"selector": "input[name=passwd]", "fill": "password"},
    {"selector": "input[data-report-event=Signin_Submit]", "action": "click"},
    {"selector": "div[data-value=PhoneAppOTP]", "action": "click"},
    {"selector": "a[id=signInAnotherWay]", "action": "click"},
    {"selector": "input[id=idTxtBx_SAOTCC_OTC]", "fill": "totp"},
    {"selector": "div[data-value=PhoneAppNotification]", "action": "click"},
    {"selector": "input[id=KmsiCheckboxField]", "action": "click"},
    {"selector": "input[id=idSIButton9]", "action": "click"},
]


def _microsoft_rules(stay_signed_in):
    """With yes to "Stay signed in?", the rules of 0.31.0 and earlier. With
    no, the two that click the main button leave it alone on that screen,
    and the box is only ticked where the page has no button for no."""
    if stay_signed_in:
        return _EARLIER_RULES
    rules = []
    for rule in _EARLIER_RULES:
        if rule["selector"] == STAY_SIGNED_IN_BOX:
            rules.append({"selector": f"{QUESTION} {STAY_SIGNED_IN_NO}", "action": "click"})
            selector = f":root:not(:has({STAY_SIGNED_IN_NO})) {STAY_SIGNED_IN_BOX}"
        elif rule.get("action") == "click" and rule["selector"].startswith("input["):
            selector = f":root:not({QUESTION}) {rule['selector']}"
        else:
            selector = rule["selector"]
        rules.append({**rule, "selector": selector})
    return rules


# Keycloak: the form with its login button, for the user name, the password
# and the one-time code. The button is only clicked in a form with one of
# these fields: other pages of Keycloak give the same id to "Yes". "Trust
# this device?" is added with its answer.
KEYCLOAK_FORM = "form:has([id=kc-login])"
_KEYCLOAK_FIELDS = "input[id=username], input[id=password], input[id=otp]"
_KEYCLOAK_RULES = [
    {"selector": f"{KEYCLOAK_FORM} input[id=username]", "fill": "username"},
    {"selector": f"{KEYCLOAK_FORM} input[id=password]", "fill": "password"},
    {"selector": f"{KEYCLOAK_FORM} input[id=otp]", "fill": "totp"},
    {"selector": f"form:has({_KEYCLOAK_FIELDS}) [id=kc-login]", "action": "click"},
]


# Not a page with a field of the login: a form with that box and a button
# to go back is sent as before. The fields that the rules fill in, and the
# other names by which ``--browser chrome`` knows such a field.
FIELDS = ", ".join(
    f"{selector}:not([type=hidden])"
    for selector in [
        *(rule["selector"] for rule in _EARLIER_RULES if "fill" in rule),
        "input[type=password]",
        *(f"input[name={name}]" for name in ("loginfmt", "login", "username", "user")),
        # with Keycloak's three; not by its rules, a :has() cannot hold another
        *(f"input[id={name}]" for name in ("username", "password", "otp")),
        *(f"input[id={name}]" for name in ("Username", "userInput")),
        "input[autocomplete=username]",
        "input[name=otc]",
        "input[name=totp]",
    ]
)
QUESTION = f":root:has({STAY_SIGNED_IN_BOX}):has({STAY_SIGNED_IN_NO}):not(:has({FIELDS}))"


def get_default_auto_fill_rules(trust_device=False, stay_signed_in=False):
    """The built-in rules for ``--browser qt``. ``trust_device`` is the
    answer to a login page that asks whether to trust this device,
    ``stay_signed_in`` the one to Microsoft's "Stay signed in?"."""
    answer = "yes" if trust_device else "no"
    return {
        "https://*": [
            AutoFillRule(**rule).as_dict()
            for rule in (
                *_microsoft_rules(stay_signed_in),
                *_KEYCLOAK_RULES,
                {"selector": f"[id=kc-trusted-device-{answer}]", "action": "click"},
            )
        ]
    }


def _is_built_in(rules) -> bool:
    """True for the built-in rules of this or an earlier version. Earlier
    versions wrote them into the configuration file."""
    plain = {name: [attr.asdict(rule) for rule in found] for name, found in rules.items()}
    earlier = {"https://*": [AutoFillRule(**rule).as_dict() for rule in _EARLIER_RULES]}
    return plain in (earlier, get_default_auto_fill_rules())


@attr.s
class TwoFAuthConfig(ConfigNode):
    """Configuration for a remote 2FAuth TOTP provider."""

    url = attr.ib(default="")
    token = attr.ib(default="", repr=False)
    account_id = attr.ib(default=0, converter=int)


@attr.s
class BitwardenConfig(ConfigNode):
    """Configuration for the Bitwarden TOTP provider."""

    item_id = attr.ib(default="")


@attr.s
class OnePasswordConfig(ConfigNode):
    """Configuration for the 1Password TOTP provider."""

    item = attr.ib(default="")
    vault = attr.ib(default="")
    account = attr.ib(default="")


@attr.s
class PassConfig(ConfigNode):
    """Configuration for the pass/password-store TOTP provider."""

    entry = attr.ib(default="")


@attr.s
class KeePassXCConfig(ConfigNode):
    """Configuration for the KeePassXC TOTP provider."""

    database = attr.ib(default="")
    entry = attr.ib(default="")
    keyfile = attr.ib(default="")


@attr.s
class KillSwitchSettings(ConfigNode):
    """Persisted kill-switch settings (loaded via ``[kill_switch]`` section)."""

    enabled = attr.ib(default=False, converter=bool)
    allow_lan = attr.ib(default=False, converter=bool)
    ipv6 = attr.ib(default=True, converter=bool)

    @staticmethod
    def _convert_dns_servers(val):
        if val is None:
            return []
        return [str(v) for v in val]

    dns_servers = attr.ib(factory=list, converter=_convert_dns_servers)


@attr.s
class Credentials(ConfigNode):
    username = attr.ib()
    totp_source = attr.ib(default="local")  # local, 2fauth, bitwarden, 1password, pass
    _totp_secret = attr.ib(default=None, init=False, repr=False)
    _password = attr.ib(default=None, init=False, repr=False)
    _totp_provider = attr.ib(default=None, init=False, repr=False)
    # Set for a run with --no-totp or --totp-source none: no code is given,
    # whatever is stored. The saved setting "none" alone does not set it.
    _no_code = attr.ib(default=False, init=False, repr=False)

    @property
    def password(self):
        if self._password:
            return self._password

        try:
            return keyring.get_password(APP_NAME, self.username)
        except keyring.errors.KeyringError:
            logger.info("Cannot retrieve saved password from keyring.")
            return ""

    @password.setter
    def password(self, value):
        self._password = value

    @password.deleter
    def password(self):
        try:
            keyring.delete_password(APP_NAME, self.username)
        except keyring.errors.KeyringError:
            logger.info("Cannot delete saved password from keyring.")

    @property
    def totp(self):
        if self._no_code:
            return None
        if self._totp_provider is not None:
            return self._totp_provider.get_totp()

        if self._totp_secret:
            try:
                return totp_now(self._totp_secret)
            except ValueError as exc:
                logger.warning(
                    "Invalid TOTP secret entered, ignoring. You will be prompted to re-enter it.",
                    error=str(exc),
                )
                self._totp_secret = None
                return None

        try:
            totpsecret = keyring.get_password(APP_NAME, "totp/" + self.username)
        except keyring.errors.KeyringError:
            logger.info("Cannot retrieve saved totp info from keyring.")
            return ""
        if not totpsecret:
            return None
        try:
            return totp_now(totpsecret)
        except ValueError as exc:
            # Never delete the stored secret here: a secret that cannot be
            # used right now is still the user's only copy.
            logger.error(
                "The TOTP secret stored in the keyring could not be used and was "
                "left in place. Replace it with `--reset-credentials` followed by "
                "a new login, or pick another `--totp-source`.",
                error=str(exc),
            )
            return None

    @totp.setter
    def totp(self, value):
        self._totp_secret = value

    @totp.deleter
    def totp(self):
        try:
            keyring.delete_password(APP_NAME, "totp/" + self.username)
        except keyring.errors.KeyringError:
            logger.info("Cannot delete saved totp secret from keyring.")

    def give_no_code(self):
        """For this run, give no one-time code to a login."""
        self._no_code = True

    def has_stored_totp_secret(self):
        """True if a non-empty TOTP secret is stored in the keyring."""
        try:
            return bool(keyring.get_password(APP_NAME, "totp/" + self.username))
        except keyring.errors.KeyringError:
            return False

    def set_totp_provider(self, provider):
        """Attach a custom :class:`TotpProvider` (e.g. 2FAuth, 1Password, pass)."""
        self._totp_provider = provider

    def save(self):
        if self._password:
            try:
                keyring.set_password(APP_NAME, self.username, self._password)
            except keyring.errors.KeyringError:
                logger.info("Cannot save password to keyring.")

        if self._totp_secret:
            try:
                keyring.set_password(APP_NAME, "totp/" + self.username, self._totp_secret)
            except keyring.errors.KeyringError:
                logger.info("Cannot save totp secret to keyring.")


def _node_converter(cls: type[ConfigNode]) -> Callable[[Any], Any]:
    """Return an attrs converter that turns ``None`` / dict / instance into ``cls``."""

    def _convert(val: Any) -> Any:
        if val is None:
            return None
        if isinstance(val, cls):
            return val
        return cls.from_dict(val)

    _convert.__name__ = f"_convert_{cls.__name__.lower()}"
    return _convert


_convert_twofauth = _node_converter(TwoFAuthConfig)
_convert_bitwarden = _node_converter(BitwardenConfig)
_convert_onepassword = _node_converter(OnePasswordConfig)
_convert_pass = _node_converter(PassConfig)
_convert_keepassxc = _node_converter(KeePassXCConfig)
_convert_killswitch = _node_converter(KillSwitchSettings)


def _convert_str_list(val):
    if val is None:
        return []
    if isinstance(val, list):
        return [str(v) for v in val]
    return val


# Aliases used in TOML to map cleanly onto Python identifiers (digits + reserved
# words can't appear at the start of a variable name).
_TOML_KEY_ALIASES: tuple[tuple[str, str], ...] = (
    ("2fauth", "twofauth"),
    ("1password", "onepassword"),
    ("pass", "pass_"),
)


def _rename_toml_to_py(d: dict) -> dict:
    """Translate TOML-style section names to attrs field names."""
    d = dict(d)
    for toml_key, py_key in _TOML_KEY_ALIASES:
        if toml_key in d:
            d[py_key] = d.pop(toml_key)
    return d


def _rename_py_to_toml(d: dict) -> dict:
    """Translate attrs field names back to TOML-style section names."""
    for toml_key, py_key in _TOML_KEY_ALIASES:
        if py_key in d:
            val = d.pop(py_key)
            if val is not None:
                d[toml_key] = val
    return d


def _convert_optional_str(val):
    if val is None:
        return None
    return str(val)


def _convert_optional_bool(val):
    if val is None:
        return None
    return bool(val)


@attr.s
class ProfileConfig(ConfigNode):
    """A named VPN profile with server, credentials, and optional settings.

    Per-profile overrides for ``browser``, ``notify``, ``on_connect``,
    ``on_disconnect``, and ``kill_switch`` were introduced in v0.11.0.
    They take precedence over the top-level config values when set.
    """

    server = attr.ib(converter=str)
    user_group = attr.ib(converter=str, default="")
    name = attr.ib(converter=str, default="")
    credentials = attr.ib(default=None, converter=Credentials.from_dict)
    twofauth = attr.ib(default=None, converter=_convert_twofauth)
    bitwarden = attr.ib(default=None, converter=_convert_bitwarden)
    onepassword = attr.ib(default=None, converter=_convert_onepassword)
    pass_ = attr.ib(default=None, converter=_convert_pass)
    keepassxc = attr.ib(default=None, converter=_convert_keepassxc)
    routes = attr.ib(factory=list, converter=_convert_str_list)
    no_routes = attr.ib(factory=list, converter=_convert_str_list)

    # Per-profile overrides (v0.11.0+). All optional; ``None`` means
    # "fall back to the top-level config / CLI default".
    browser = attr.ib(default=None, converter=_convert_optional_str)
    notify = attr.ib(default=None, converter=_convert_optional_bool)
    on_connect = attr.ib(default=None, converter=_convert_optional_str)
    on_disconnect = attr.ib(default=None, converter=_convert_optional_str)
    kill_switch = attr.ib(default=None, converter=_convert_killswitch)
    # Client-cert auth (v0.14.0+). Both files are passed to openconnect
    # as --certificate / --sslkey - tilde expansion happens at use time.
    cert = attr.ib(default=None, converter=_convert_optional_str)
    cert_key = attr.ib(default=None, converter=_convert_optional_str)
    # External authentication script (v0.23.0+). When set, runs instead of
    # _auto_authenticate; receives [login_url, token_cookie_name, username]
    # and must print the SSO token to stdout.
    auth_script = attr.ib(default=None, converter=_convert_optional_str)
    # Local mode: ports on this computer instead of a network interface.
    socks = attr.ib(default=None, converter=_convert_optional_str)
    # None and not [], so that older versions can still read a saved profile.
    forwards = attr.ib(default=None, converter=lambda value: _convert_str_list(value) or None)

    @classmethod
    def from_dict(cls, d):
        if d is None:
            return None
        return cls(**_rename_toml_to_py(d))

    def as_dict(self):
        d = attr.asdict(self, filter=lambda a, v: a.init)
        # Drop optional overrides that are explicitly None to keep TOML clean
        for key in (
            "browser",
            "notify",
            "on_connect",
            "on_disconnect",
            "kill_switch",
            "cert",
            "cert_key",
            "auth_script",
            "socks",
            "forwards",
        ):
            if d.get(key) is None:
                d.pop(key, None)
        return _rename_py_to_toml(d)

    def to_host_profile(self):
        """Convert to a HostProfile for authentication."""
        return HostProfile(self.server, self.user_group, self.name)


def _convert_profiles(val):
    if val is None:
        return {}
    if isinstance(val, dict):
        result = {}
        for k, v in val.items():
            if isinstance(v, ProfileConfig):
                result[k] = v
            elif isinstance(v, dict):
                result[k] = ProfileConfig.from_dict(v)
            else:
                result[k] = v
        return result
    return val


SCHEMA_VERSION = 2


def _convert_profile_groups(val):
    """Coerce profile_groups into ``dict[str, list[str]]``."""
    if val is None:
        return {}
    if not isinstance(val, dict):
        return {}
    return {str(k): [str(m) for m in (v or [])] for k, v in val.items()}


@attr.s
class Config(ConfigNode):
    schema_version = attr.ib(default=SCHEMA_VERSION, converter=int)
    default_profile = attr.ib(default=None, converter=HostProfile.from_dict)
    credentials = attr.ib(default=None, converter=Credentials.from_dict)
    twofauth = attr.ib(default=None, converter=_convert_twofauth)
    bitwarden = attr.ib(default=None, converter=_convert_bitwarden)
    onepassword = attr.ib(default=None, converter=_convert_onepassword)
    pass_ = attr.ib(default=None, converter=_convert_pass)
    keepassxc = attr.ib(default=None, converter=_convert_keepassxc)
    profiles = attr.ib(factory=dict, converter=_convert_profiles)
    profile_groups = attr.ib(factory=dict, converter=_convert_profile_groups)
    active_profile = attr.ib(default=None)
    notifications = attr.ib(default=False, converter=bool)
    connection_history = attr.ib(default=True, converter=bool)
    kill_switch = attr.ib(default=None, converter=_convert_killswitch)

    @classmethod
    def from_dict(cls, d):
        if d is None:
            return None
        return cls(**_rename_toml_to_py(d))

    def as_dict(self):
        d = attr.asdict(self, filter=lambda a, v: a.init)
        # Only what the user set: the built-in rules change between versions,
        # and an earlier version does not know the answer below.
        if _is_built_in(self.auto_fill_rules):
            del d["auto_fill_rules"]
        if not self.trust_device:
            del d["trust_device"]
        if not self.stay_signed_in:
            del d["stay_signed_in"]
        return _rename_py_to_toml(d)

    def fill_rules(self):
        """The rules for ``--browser qt``: the user's own, or the built-in ones."""
        if _is_built_in(self.auto_fill_rules):
            return Config(
                auto_fill_rules=get_default_auto_fill_rules(self.trust_device, self.stay_signed_in)
            ).auto_fill_rules
        return self.auto_fill_rules

    @property
    def answers_stay_signed_in(self):
        """Whether the built-in rules answer "Stay signed in?" with no."""
        return _is_built_in(self.auto_fill_rules) and not self.stay_signed_in

    def get_profile(self, name):
        """Get a named profile, or None."""
        return self.profiles.get(name)

    def add_profile(self, name, profile):
        """Add or update a named profile."""
        if isinstance(profile, dict):
            profile = ProfileConfig.from_dict(profile)
        self.profiles[name] = profile

    def remove_profile(self, name):
        """Remove a named profile. Returns True if it existed."""
        if name in self.profiles:
            del self.profiles[name]
            return True
        return False

    def list_profiles(self):
        """Return list of (name, ProfileConfig) tuples."""
        return list(self.profiles.items())

    auto_fill_rules = attr.ib(
        factory=get_default_auto_fill_rules,
        converter=lambda rules: {
            n: [AutoFillRule.from_dict(r) for r in rule] for n, rule in rules.items()
        },
    )
    # The answer to a login page that asks whether to trust this device.
    trust_device = attr.ib(converter=lambda value: value is True, default=False)
    # The answer to Microsoft's "Stay signed in?", in a browser.
    stay_signed_in = attr.ib(converter=lambda value: value is True, default=False)
    on_disconnect = attr.ib(converter=str, default="")
    on_connect = attr.ib(converter=str, default="")
    timeout = attr.ib(converter=lambda v: int(v) if v is not None else 30, default=30)
    window_width = attr.ib(converter=lambda v: int(v) if v is not None else 800, default=800)
    window_height = attr.ib(converter=lambda v: int(v) if v is not None else 600, default=600)


class DisplayMode(enum.Enum):
    HIDDEN = 0
    SHOWN = 1


# Supported TOTP source names (used for CLI validation and setup wizard)
TOTP_SOURCES = ("local", "2fauth", "bitwarden", "1password", "pass")
