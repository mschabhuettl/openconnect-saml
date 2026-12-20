"""``connect --detach`` must not tear down what belongs to the running VPN."""

from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from openconnect_saml import app
from openconnect_saml.config import Config


@pytest.fixture(autouse=True)
def _state(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))


def _run(detach, rc):
    args = SimpleNamespace(
        log_level=20,
        authenticate=None,
        detach=detach,
        kill_switch=True,
        user="u",
        proxy=None,
        ac_version="4.7.00136",
        openconnect_args=[],
        no_history=True,
    )
    cfg = Config()
    cfg.on_disconnect = "true"
    killswitch = MagicMock()
    auth = MagicMock()
    host = MagicMock(vpn_url="https://vpn.example.com")

    async def fake_run(args, cfg):
        return auth, host

    with (
        patch.object(app.config, "load", return_value=cfg),
        patch.object(app.config, "save"),
        patch.object(app, "configure_logger"),
        patch.object(app, "_run", fake_run),
        patch.object(app, "_setup_killswitch", return_value=killswitch),
        patch.object(app, "run_openconnect", return_value=rc),
        patch.object(app, "handle_disconnect") as on_disconnect,
    ):
        assert app.run(args) == rc
    return killswitch, on_disconnect


def test_detached_vpn_keeps_its_kill_switch_and_runs_no_disconnect_hook():
    killswitch, on_disconnect = _run(detach=True, rc=0)
    killswitch.disable.assert_not_called()
    on_disconnect.assert_not_called()


@pytest.mark.parametrize(("detach", "rc"), [(False, 0), (False, 1), (True, 1)])
def test_ended_or_failed_vpn_is_torn_down(detach, rc):
    killswitch, on_disconnect = _run(detach=detach, rc=rc)
    killswitch.disable.assert_called_once()
    on_disconnect.assert_called_once_with("true")
