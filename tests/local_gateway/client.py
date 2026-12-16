"""openconnect-saml with a login at the test gateway instead of a browser."""

import os
import subprocess
import sys
import time

sys.path.insert(0, "/src")

from openconnect_saml import app, cli  # noqa: E402
from openconnect_saml.authenticator import AuthCompleteResponse  # noqa: E402
from openconnect_saml.config import HostProfile  # noqa: E402


async def login(args, cfg):
    time.sleep(float(os.environ.get("LOGIN_SECONDS", "0")))
    gateway = args.server
    result = subprocess.run(
        ["openconnect", "--authenticate", "--servercert", os.environ["PIN"], "-u", "test"]
        + ["--passwd-on-stdin", "--non-inter", f"https://{gateway}"],
        input="pw",
        capture_output=True,
        text=True,
    )
    values = dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)
    if "COOKIE" not in values:
        raise ValueError("login failed: " + result.stderr, 4)
    response = AuthCompleteResponse(
        auth_id="success",
        auth_message="",
        session_token=values["COOKIE"].strip("'"),
        server_cert_hash=values["FINGERPRINT"].strip("'"),
    )
    return response, HostProfile(gateway, "", "")


app._run = login
app.RECONNECT_BACKOFF = [1]
sys.exit(cli.main())
