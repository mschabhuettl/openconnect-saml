"""Stand-ins for the frame of Keycloak's login pages."""

# What Keycloak's own templates put around every page of a login: the
# language menu, the user name with the way back to the start, and the
# form for another way to log in. Once as in the base theme, once as in v2.
_ACTION = "https://login.example.com/realms/r/login-actions/authenticate?execution=e"
KEYCLOAK_FRAMES = {
    "base": (
        '<div id="kc-locale"><div id="kc-locale-wrapper"><div id="kc-locale-dropdown">'
        '<button tabindex="1" id="kc-current-locale-link" aria-haspopup="true">English</button>'
        '<ul role="menu" id="language-switch1">'
        '<li role="none"><a role="menuitem" id="language-1" href="?kc_locale=de">Deutsch</a></li>'
        '<li role="none"><a role="menuitem" id="language-2" href="?kc_locale=en">English</a></li>'
        "</ul></div></div></div>"
        '<div id="kc-username"><label id="kc-attempted-username">user</label>'
        '<a id="reset-login" href="/realms/r/login-actions/restart"><span>Restart login</span></a>'
        "</div>",
        f'<form id="kc-select-try-another-way-form" action="{_ACTION}" method="post">'
        '<input type="hidden" name="tryAnotherWay" value="on"/>'
        '<a href="#" id="try-another-way" onclick="document.forms['
        "'kc-select-try-another-way-form'].submit();return false;\">Try Another Way</a></form>",
    ),
    "v2": (
        '<select aria-label="languages" id="login-select-toggle"'
        ' onchange="if (this.value) window.location.href=this.value">'
        '<option value="?kc_locale=de">Deutsch</option>'
        '<option value="?kc_locale=en" selected>English</option></select>'
        '<input id="kc-attempted-username" value="user" readonly>'
        '<button id="reset-login" type="button" onclick="location.href=\'/restart\'">'
        "<span>Restart login</span></button>",
        f'<form id="kc-select-try-another-way-form" action="{_ACTION}" method="post">'
        '<input type="hidden" name="tryAnotherWay" value="on"/><a id="try-another-way" href="'
        "javascript:document.forms['kc-select-try-another-way-form'].submit()\">Try Another Way</a>"
        "</form>",
    ),
}


def in_keycloak_frame(page, theme):
    before, after = KEYCLOAK_FRAMES[theme]
    return page.replace("<body>", f"<body>{before}").replace("</body>", f"{after}</body>")


def question_as_asked(name_value="", ticked=False, more="", action="/required-action"):
    """The question whether to trust this device as one extension of Keycloak
    asks it: a name for the device, a box to tick, three buttons with one
    name and a link, and a button for the theme beside the form."""
    value = f' value="{name_value}"' if name_value else ""
    return (
        '<button id="changeTheme" type="button">Theme</button>'
        f'<form id="kc-form-trusted-device" method="post" action="{action}">'
        f'<input id="trusted-device-name" name="trusted-device-name" type="text"{value}>'
        '<input id="kcTrustedDeviceConfirmationCheck" name="trusted-check" type="checkbox"'
        f"{' checked' if ticked else ''}>"
        '<button id="kc-trusted-device-yes" name="trusted-device" type="submit" value="y1">Yes</button>'
        '<button id="kc-trusted-device-no" name="trusted-device" type="submit" value="n0">No</button>'
        '<button id="registerWebAuthn" name="trusted-device" type="submit" value="w2">Passkey</button>'
        f'<a href="/help">What is this?</a>{more}</form>'
    )
