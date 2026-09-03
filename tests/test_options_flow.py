"""Tests for Xiaomi Miot options flow."""
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

from custom_components.xiaomi_miot.config_flow import OptionsFlowHandler
from custom_components.xiaomi_miot.core.xiaomi_cloud import CloudSid


def _fake_show_form(*args, **kwargs):
    return {"type": "form", **kwargs}


async def test_options_cloud_schema_has_no_micoapi_verify():
    flow = OptionsFlowHandler.__new__(OptionsFlowHandler)
    entry = SimpleNamespace(
        data={
            "username": "u",
            "password": "p",
            "server_country": "cn",
        },
        options={},
    )
    flow.hass = SimpleNamespace(
        config_entries=SimpleNamespace(
            async_get_known_entry=lambda entry_id: entry,
        ),
    )
    flow.handler = "eid"
    flow.context = {}
    with patch.object(
        OptionsFlowHandler,
        "async_show_form",
        MagicMock(side_effect=_fake_show_form),
    ):
        result = await flow.async_step_cloud()

    schema_keys = {key.schema for key in result["data_schema"].schema}
    assert "micoapi_verify" not in schema_keys


async def test_options_cloud_persists_completed_auth(hass):
    flow = OptionsFlowHandler.__new__(OptionsFlowHandler)
    flow.context = {}
    flow.cloud = None
    flow.get_cloud = AsyncMock()
    cloud = SimpleNamespace(
        sid=CloudSid.XIAOMIIO,
        pass_token="pass",
        async_get_devices=AsyncMock(return_value=[{"did": "device"}]),
        async_stored_auth=AsyncMock(
            side_effect=[
                {"service_token": "service", "pass_token": "pass"},
                {"service_token": "service", "pass_token": "pass"},
            ],
        ),
    )
    flow.get_cloud.return_value = cloud
    errors = {}

    with patch(
        "custom_components.xiaomi_miot.config_flow.persistent_notification.dismiss",
    ):
        await flow.check_xiaomi_account({}, errors)

    assert errors == {}
    assert flow.devices == [{"did": "device"}]
    cloud.async_stored_auth.assert_any_await(save=True)
    cloud.async_stored_auth.assert_any_await(save=False)


def test_options_step_micoapi_is_removed():
    assert not hasattr(OptionsFlowHandler, "async_step_micoapi")
