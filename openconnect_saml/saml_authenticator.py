import structlog

from openconnect_saml.browser import Browser
from openconnect_saml.redact import url_for_log

log = structlog.get_logger()


async def authenticate_in_browser(
    proxy, auth_info, credentials, display_mode, window_width=800, window_height=600
):
    if Browser is None:
        raise ImportError(
            "PyQt6 is not installed. Install with: pip install openconnect-saml[gui]\n"
            "Or use --headless mode for browser-free authentication."
        )

    async with Browser(
        proxy, display_mode, window_width=window_width, window_height=window_height
    ) as browser:
        await browser.authenticate_at(auth_info.login_url, credentials)

        while browser.url != auth_info.login_final_url:
            await browser.page_loaded()
            log.debug("Browser loaded page", url=url_for_log(browser.url))

    return browser.cookies[auth_info.token_cookie_name]
