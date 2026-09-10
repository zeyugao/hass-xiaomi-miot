"""Tests for xiaomiio passToken refresh and entry-level auth monitoring."""
import asyncio
import json
import logging
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

import pytest
import requests

from custom_components.xiaomi_miot import init_integration_data
from custom_components.xiaomi_miot.core.const import CONF_PASS_TOKEN
from custom_components.xiaomi_miot.core.hass_entry import AUTH_CHECK_INTERVAL, HassEntry
from custom_components.xiaomi_miot.core.xiaomi_cloud import (
    CloudSid,
    MiCloudAuthenticationError,
    MiotCloud,
)


class _CookieJar(dict):
    """Small cookie jar supporting both dict and requests-jar access patterns."""

    def get_dict(self):
        return dict(self)

    def __iter__(self):
        return iter(
            SimpleNamespace(name=name, value=value)
            for name, value in dict.items(self)
        )


class _Response:
    def __init__(self, text='', cookies=None, status_code=200, headers=None, history=None):
        self.text = text
        self.cookies = _CookieJar(cookies or {})
        self.status_code = status_code
        self.reason = 'OK'
        self.url = ''
        self.headers = headers or {}
        self.history = history or []


class _Session:
    def __init__(self, responses):
        self.headers = {}
        self.cookies = _CookieJar()
        self.responses = list(responses)
        self.calls = []
        self.closed = False

    def get(self, url, **kwargs):
        self.calls.append((url, kwargs))
        response = self.responses.pop(0)
        self.cookies.update(response.cookies.get_dict())
        return response

    def close(self):
        self.closed = True


def _cloud(hass, sid=CloudSid.XIAOMIIO):
    cloud = MiotCloud(hass, 'u', 'password', 'cn', sid)
    cloud.user_id = '123'
    cloud.client_id = 'DEVICE'
    cloud.useragent = 'test-agent'
    return cloud


async def test_refresh_updates_all_fields_and_reads_cookie_pass_token(hass):
    init_integration_data(hass)
    cloud = _cloud(hass)
    cloud.pass_token = 'old-pass'
    cloud.service_token = 'old-service'
    cloud.ssecurity = 'old-security'
    cloud.cookies = {'passToken': 'old-pass'}
    session = _Session([
        _Response(
            '&&&START&&&' + json.dumps({
                'code': 0,
                'userId': '123',
                'ssecurity': 'new-security',
                'location': 'https://sts.example.test/session',
            }),
            # The cookie intentionally represents a non-default domain.
            {'passToken': 'cookie-pass'},
        ),
        _Response('', {'serviceToken': 'new-service', 'userId': '123'}),
    ])

    with patch(
        'custom_components.xiaomi_miot.core.xiaomi_cloud.requests.Session',
        return_value=session,
    ):
        result = await hass.async_add_executor_job(cloud._refresh_with_pass_token)

    assert result is True
    assert cloud.pass_token == 'cookie-pass'
    assert cloud.service_token == 'new-service'
    assert cloud.ssecurity == 'new-security'
    assert cloud.user_id == '123'
    assert cloud.session is session
    assert session.calls[0][1]['params'] == {'sid': 'xiaomiio', '_json': 'true'}
    assert session.calls[0][1]['cookies'] == {
        'sdkVersion': '3.8.6',
        'deviceId': 'DEVICE',
        'userId': '123',
        'passToken': 'old-pass',
    }
    assert session.calls[1][1]['allow_redirects'] is True
    assert session.closed is False


@pytest.mark.parametrize(
    ('auth', 'sts_cookies'),
    [
        ({'code': 0, 'ssecurity': 'new'}, {}),
        ({'code': 0, 'location': 'https://sts.example.test/session'}, {}),
        ({
            'code': 0,
            'ssecurity': 'new',
            'location': 'https://sts.example.test/session',
        }, {}),
    ],
)
async def test_refresh_missing_required_fields_preserves_old_state(hass, auth, sts_cookies):
    init_integration_data(hass)
    cloud = _cloud(hass)
    cloud.pass_token = 'old-pass'
    cloud.service_token = 'old-service'
    cloud.ssecurity = 'old-security'
    cloud.cookies = {'passToken': 'old-pass'}
    session = _Session([
        _Response('&&&START&&&' + json.dumps(auth)),
        _Response('', sts_cookies),
    ])

    with patch(
        'custom_components.xiaomi_miot.core.xiaomi_cloud.requests.Session',
        return_value=session,
    ):
        result = await hass.async_add_executor_job(cloud._refresh_with_pass_token)

    assert result is None
    assert (cloud.pass_token, cloud.service_token, cloud.ssecurity) == (
        'old-pass',
        'old-service',
        'old-security',
    )
    assert cloud.cookies == {'passToken': 'old-pass'}
    assert session.closed is True


async def test_refresh_transport_failure_is_temporary_and_closes_session(hass):
    init_integration_data(hass)
    cloud = _cloud(hass)
    cloud.pass_token = 'old-pass'
    session = _Session([])

    def _raise(*args, **kwargs):
        import requests
        raise requests.exceptions.Timeout('temporary')

    session.get = _raise
    with patch(
        'custom_components.xiaomi_miot.core.xiaomi_cloud.requests.Session',
        return_value=session,
    ):
        result = await hass.async_add_executor_job(cloud._refresh_with_pass_token)

    assert result is None
    assert session.closed is True


async def test_micoapi_refresh_uses_sid_client_sign_and_updates_session(hass):
    init_integration_data(hass)
    cloud = _cloud(hass, sid=CloudSid.MICOAPI)
    cloud.pass_token = 'mico-pass'
    cloud.service_token = 'old-service'
    cloud.ssecurity = 'old-security'
    session = _Session([
        _Response(
            '&&&START&&&' + json.dumps({
                'code': 0,
                'userId': '123',
                'ssecurity': 'new-security',
                'nonce': '123456',
                'location': 'https://sts.example.test/mico',
            }),
            {'passToken': 'mico-pass'},
        ),
        _Response('', {'serviceToken': 'new-service', 'userId': '123'}),
    ])

    with patch(
        'custom_components.xiaomi_miot.core.xiaomi_cloud.requests.Session',
        return_value=session,
    ):
        result = await hass.async_add_executor_job(
            cloud._refresh_micoapi_with_pass_token,
        )

    assert result is True
    assert cloud.service_token == 'new-service'
    assert cloud.ssecurity == 'new-security'
    assert cloud.pass_token == 'mico-pass'
    assert session.calls[0][1]['params'] == {'sid': 'micoapi', '_json': 'true'}
    assert 'clientSign=' in session.calls[1][0]
    assert session.calls[1][1]['allow_redirects'] is True


async def test_micoapi_refresh_rejected_pass_token_is_explicit_failure(hass):
    init_integration_data(hass)
    cloud = _cloud(hass, sid=CloudSid.MICOAPI)
    cloud.pass_token = 'mico-pass'
    session = _Session([
        _Response('&&&START&&&' + json.dumps({'code': 70016})),
    ])

    with patch(
        'custom_components.xiaomi_miot.core.xiaomi_cloud.requests.Session',
        return_value=session,
    ):
        result = await hass.async_add_executor_job(
            cloud._refresh_micoapi_with_pass_token,
        )

    assert result is False
    assert session.closed is True


@pytest.mark.parametrize(
    'auth',
    [
        {'code': 70016},
        {'code': 0, 'notificationUrl': 'https://account.example.test/verify'},
        {'code': 0, 'captchaUrl': 'https://account.example.test/captcha'},
    ],
)
async def test_refresh_explicit_auth_challenge_is_rejected(hass, auth):
    init_integration_data(hass)
    cloud = _cloud(hass)
    cloud.pass_token = 'old-pass'
    session = _Session([_Response('&&&START&&&' + json.dumps(auth))])

    with patch(
        'custom_components.xiaomi_miot.core.xiaomi_cloud.requests.Session',
        return_value=session,
    ):
        result = await hass.async_add_executor_job(cloud._refresh_with_pass_token)

    assert result is False
    assert session.closed is True


async def test_pass_token_capture_scans_cookie_domains(hass):
    init_integration_data(hass)
    cloud = _cloud(hass)
    jar = requests.cookies.RequestsCookieJar()
    jar.set('passToken', 'domain-pass', domain='account.xiaomi.com', path='/')

    assert cloud._capture_pass_token(cookies=jar) == 'domain-pass'


async def test_account_post_captures_json_pass_token_without_cookie(hass):
    init_integration_data(hass)
    cloud = _cloud(hass)

    class _AccountSession:
        def request(self, method, url, **kwargs):
            return _Response(
                json.dumps({
                    'code': 0,
                    'passToken': 'json-pass',
                    'serviceToken': 'service',
                }),
                {'serviceToken': 'service'},
            )

    cloud.session = _AccountSession()

    cloud.account_post('/identity/auth/verifyEmail')

    assert cloud.pass_token == 'json-pass'


async def test_account_response_result_text_is_not_a_pass_token(hass):
    init_integration_data(hass)
    cloud = _cloud(hass)

    cloud._capture_pass_token(value={
        'code': 0,
        'result': 'ok',
        'message': 'success',
    })

    assert cloud.pass_token is None


async def test_finalize_login_response_captures_json_pass_token(hass):
    init_integration_data(hass)
    cloud = _cloud(hass)
    response = _Response(
        json.dumps({
            'passToken': 'json-pass',
            'serviceToken': 'service',
            'userId': '123',
        }),
        {'serviceToken': 'service'},
    )

    assert cloud._finalize_login_response(response) is True
    assert cloud.pass_token == 'json-pass'
    assert cloud.service_token == 'service'


async def test_finalize_login_response_reads_session_cookies(hass):
    init_integration_data(hass)
    cloud = _cloud(hass)
    cloud.session = SimpleNamespace(
        cookies=_CookieJar({
            'serviceToken': 'session-service',
            'passToken': 'session-pass',
        }),
    )
    response = _Response('', {})

    assert cloud._finalize_login_response(response) is True
    assert cloud.service_token == 'session-service'
    assert cloud.pass_token == 'session-pass'


async def test_finalize_login_response_reads_redirect_history(hass):
    init_integration_data(hass)
    cloud = _cloud(hass)
    history = _Response(
        cookies={'passToken': 'history-pass'},
        headers={
            'extension-pragma': json.dumps({'ssecurity': 'history-security'}),
        },
    )
    response = _Response(
        cookies={'serviceToken': 'history-service'},
        history=[history],
    )

    assert cloud._finalize_login_response(response) is True
    assert cloud.pass_token == 'history-pass'
    assert cloud.ssecurity == 'history-security'


async def test_verified_login_follows_embedded_sts_url(hass):
    init_integration_data(hass)
    cloud = _cloud(hass)
    cloud.session = SimpleNamespace(cookies=_CookieJar({'passToken': 'session-pass'}))
    response = _Response(
        '<html>https://sts.api.io.mi.com/sts?sid=xiaomiio</html>',
    )
    sts_response = _Response(cookies={'serviceToken': 'session-service'})
    calls = []

    def _account_get(url, **kwargs):
        calls.append((url, kwargs))
        return sts_response

    cloud.account_get = _account_get

    assert cloud._complete_verified_login(response) is True
    assert cloud.service_token == 'session-service'
    assert cloud.pass_token == 'session-pass'
    assert calls == [
        (
            'https://sts.api.io.mi.com/sts?sid=xiaomiio',
            {'allow_redirects': True, 'response': True},
        ),
    ]


async def test_logout_clears_service_cookies_but_keeps_pass_token(hass):
    init_integration_data(hass)
    cloud = _cloud(hass)
    cloud.service_token = 'service'
    cloud.pass_token = 'pass'
    cloud.cookies = {
        'serviceToken': 'service',
        'yetAnotherServiceToken': 'service',
        'passToken': 'pass',
    }

    cloud._logout()

    assert cloud.service_token is None
    assert cloud.cookies == {'passToken': 'pass'}
    assert cloud.pass_token == 'pass'


async def test_async_refresh_is_single_flight_for_concurrent_requests(hass):
    init_integration_data(hass)
    cloud = _cloud(hass)
    cloud.pass_token = 'pass'
    cloud.service_token = 'old'
    calls = 0

    def _refresh():
        nonlocal calls
        calls += 1
        time.sleep(0.05)
        cloud.service_token = 'new'
        return True

    cloud._refresh_with_pass_token = _refresh
    cloud.async_stored_auth = AsyncMock(return_value={})
    first, second = await asyncio.gather(
        cloud.async_refresh_with_pass_token(observed_token='old'),
        cloud.async_refresh_with_pass_token(observed_token='old'),
    )

    assert first is True
    assert second is True
    assert calls == 1
    cloud.async_stored_auth.assert_awaited_once_with(save=True)


async def test_api_expiry_refreshes_and_retries_once(hass):
    init_integration_data(hass)
    cloud = _cloud(hass)
    cloud.service_token = 'old'
    cloud.ssecurity = 'security'
    cloud.async_request_rc4_api = AsyncMock(side_effect=[
        json.dumps({'code': 3, 'message': 'SERVICETOKEN_EXPIRED'}),
        json.dumps({'code': 0, 'result': {'ok': True}}),
    ])
    cloud.async_refresh_with_pass_token = AsyncMock(return_value=True)

    result = await cloud.async_request_api('test/api', {'x': 1})

    assert result == {'code': 0, 'result': {'ok': True}}
    assert cloud.async_request_rc4_api.await_count == 2
    cloud.async_refresh_with_pass_token.assert_awaited_once_with(observed_token='old')


async def test_api_expiry_transport_failure_keeps_existing_token(hass):
    init_integration_data(hass)
    cloud = _cloud(hass)
    cloud.service_token = 'old'
    cloud.ssecurity = 'security'
    cloud.async_request_rc4_api = AsyncMock(
        return_value=json.dumps({'code': 3, 'message': 'SERVICETOKEN_EXPIRED'})
    )
    cloud.async_refresh_with_pass_token = AsyncMock(return_value=None)

    result = await cloud.async_request_api('test/api', {})

    assert result['code'] == 3
    assert cloud.service_token == 'old'
    cloud.async_refresh_with_pass_token.assert_awaited_once_with(observed_token='old')


async def test_direct_api_auth_failure_enters_existing_reauth_path(hass):
    init_integration_data(hass)
    cloud = _cloud(hass)
    cloud.service_token = 'old'
    cloud.ssecurity = 'security'
    cloud.async_request_rc4_api = AsyncMock(
        return_value=json.dumps({'code': 3, 'message': 'SERVICETOKEN_EXPIRED'})
    )
    cloud.async_refresh_with_pass_token = AsyncMock(return_value=False)
    cloud.async_check_auth = AsyncMock(return_value=False)

    result = await cloud.async_request_api('message/list', {})

    assert result['code'] == 3
    cloud.async_check_auth.assert_awaited_once_with(
        notify=True,
        force=True,
        allow_refresh=False,
        observed_token='old',
    )


async def test_second_api_response_auth_failure_does_not_retry_recursively(hass):
    init_integration_data(hass)
    cloud = _cloud(hass)
    cloud.service_token = 'old'
    cloud.ssecurity = 'security'
    cloud.async_request_rc4_api = AsyncMock(
        side_effect=[
            json.dumps({'code': 3, 'message': 'SERVICETOKEN_EXPIRED'}),
            json.dumps({'code': 3, 'message': 'SERVICETOKEN_EXPIRED'}),
        ]
    )
    cloud.async_refresh_with_pass_token = AsyncMock(return_value=True)
    cloud.async_check_auth = AsyncMock(return_value=False)
    cloud._logout = Mock(side_effect=lambda: setattr(cloud, 'service_token', None))

    result = await cloud.async_request_api('message/list', {})

    assert result['code'] == 3
    assert cloud.async_request_rc4_api.await_count == 2
    cloud.async_refresh_with_pass_token.assert_awaited_once_with(observed_token='old')
    cloud.async_check_auth.assert_awaited_once_with(
        notify=True,
        force=True,
        allow_refresh=False,
        observed_token='old',
    )
    assert cloud.service_token is None


async def test_micoapi_api_auth_error_uses_micoapi_pass_token_refresh(hass):
    init_integration_data(hass)
    cloud = _cloud(hass, sid=CloudSid.MICOAPI)
    cloud.service_token = 'old'
    cloud.ssecurity = 'security'
    cloud.async_request_rc4_api = AsyncMock(
        return_value=json.dumps({'code': 3, 'message': 'SERVICETOKEN_EXPIRED'})
    )
    cloud.async_refresh_micoapi_with_pass_token = AsyncMock(return_value=False)
    cloud.async_check_micoapi_auth = AsyncMock(return_value=False)

    result = await cloud.async_request_api('audio/list', {}, raw=False)

    assert result['code'] == 3
    cloud.async_refresh_micoapi_with_pass_token.assert_awaited_once_with(
        observed_token='old',
    )
    assert cloud.service_token is None


async def test_micoapi_api_expiry_refreshes_and_retries_once(hass):
    init_integration_data(hass)
    cloud = _cloud(hass, sid=CloudSid.MICOAPI)
    cloud.service_token = 'old'
    cloud.ssecurity = 'security'
    cloud.async_request_rc4_api = AsyncMock(side_effect=[
        json.dumps({'code': 3, 'message': 'SERVICETOKEN_EXPIRED'}),
        json.dumps({'code': 0, 'result': {'ok': True}}),
    ])
    cloud.async_refresh_micoapi_with_pass_token = AsyncMock(return_value=True)

    result = await cloud.async_request_api('audio/list', {}, raw=False)

    assert result == {'code': 0, 'result': {'ok': True}}
    cloud.async_refresh_micoapi_with_pass_token.assert_awaited_once_with(
        observed_token='old',
    )
    assert cloud.async_request_rc4_api.await_count == 2


async def test_auth_probe_uses_pass_token_before_password_login(hass):
    init_integration_data(hass)
    cloud = _cloud(hass)
    cloud.service_token = 'old'
    cloud.async_request_api = AsyncMock(return_value={'code': 3})
    cloud.async_refresh_with_pass_token = AsyncMock(return_value=True)
    cloud.async_relogin = AsyncMock()

    assert await cloud.async_check_auth(notify=False) is True
    cloud.async_refresh_with_pass_token.assert_awaited_once_with(observed_token='old')
    cloud.async_relogin.assert_not_awaited()


async def test_auth_probe_reuses_token_updated_by_another_request(hass):
    init_integration_data(hass)
    cloud = _cloud(hass)
    cloud.service_token = 'new'
    cloud.async_request_api = AsyncMock()

    assert await cloud.async_check_auth(
        notify=True,
        force=True,
        allow_refresh=False,
        observed_token='old',
    ) is True
    cloud.async_request_api.assert_not_awaited()


async def test_auth_probe_transport_failure_does_not_start_reauth(hass):
    init_integration_data(hass)
    cloud = _cloud(hass)
    cloud.service_token = 'old'
    cloud.async_request_api = AsyncMock(return_value={'code': 3})
    cloud.async_refresh_with_pass_token = AsyncMock(return_value=None)
    cloud.async_relogin = AsyncMock()

    assert await cloud.async_check_auth(notify=False) is None
    cloud.async_relogin.assert_not_awaited()


async def test_runtime_password_rejection_starts_native_reauth(hass):
    init_integration_data(hass)
    owner = SimpleNamespace(async_auth_failed=AsyncMock())
    cloud = _cloud(hass)
    cloud.hass_entry = owner
    cloud.service_token = None
    cloud.async_refresh_with_pass_token = AsyncMock(return_value=False)
    cloud.async_relogin = AsyncMock(side_effect=MiCloudAuthenticationError('rejected'))

    assert await cloud.async_check_auth(notify=True) is False
    owner.async_auth_failed.assert_awaited_once_with(CloudSid.XIAOMIIO)


class _MemoryStore:
    data = {}

    def __init__(self, hass, version, key):
        self.key = key

    async def async_load(self):
        return dict(self.data)

    async def async_save(self, value):
        type(self).data = dict(value)

    async def async_remove(self):
        type(self).data = {}


async def test_store_persists_pass_token_without_password(hass):
    init_integration_data(hass)
    _MemoryStore.data = {}
    cloud = _cloud(hass)
    cloud.pass_token = 'pass'
    cloud.service_token = 'service'
    cloud.ssecurity = 'security'

    with patch('custom_components.xiaomi_miot.core.xiaomi_cloud.Store', _MemoryStore):
        saved = await cloud.async_stored_auth(save=True)

    assert saved[CONF_PASS_TOKEN] == 'pass'
    assert 'password' not in saved
    assert saved['service_token'] == 'service'


async def test_micoapi_store_persists_and_restores_pass_token(hass):
    init_integration_data(hass)
    _MemoryStore.data = {}
    cloud = _cloud(hass, sid=CloudSid.MICOAPI)
    cloud.user_id = '123'
    cloud.pass_token = 'mico-pass'
    cloud.service_token = 'mico-service'
    cloud.ssecurity = 'mico-security'

    with patch('custom_components.xiaomi_miot.core.xiaomi_cloud.Store', _MemoryStore):
        saved = await cloud.async_stored_auth(save=True)
        assert saved[CONF_PASS_TOKEN] == 'mico-pass'

        async def _stored(self, *args, **kwargs):
            return dict(_MemoryStore.data)

        with patch.object(MiotCloud, 'async_stored_auth', _stored):
            restored = await MiotCloud.from_token(
                hass,
                {
                    'username': 'u',
                    'password': 'password',
                    'server_country': 'cn',
                    'sid': CloudSid.MICOAPI,
                    'user_id': '123',
                    'service_token': 'config-service',
                },
                login=False,
            )
    assert restored.pass_token == 'mico-pass'


async def test_config_representation_does_not_include_pass_token(hass):
    init_integration_data(hass)
    cloud = _cloud(hass)
    cloud.pass_token = 'pass'

    assert CONF_PASS_TOKEN not in cloud.to_config()
    assert cloud.to_auth_config()[CONF_PASS_TOKEN] == 'pass'


async def test_store_save_preserves_existing_pass_token_when_response_omits_it(hass):
    init_integration_data(hass)
    _MemoryStore.data = {
        'service_token': 'service',
        CONF_PASS_TOKEN: 'old-pass',
        'update_at': 'old-time',
    }
    cloud = _cloud(hass)
    cloud.pass_token = None
    cloud.service_token = 'service'

    with patch('custom_components.xiaomi_miot.core.xiaomi_cloud.Store', _MemoryStore):
        saved = await cloud.async_stored_auth(save=True)

    assert saved[CONF_PASS_TOKEN] == 'old-pass'
    assert saved['update_at'] == 'old-time'


async def test_from_token_merges_store_even_when_config_has_service_token(hass):
    init_integration_data(hass)
    stored = {
        'user_id': '123',
        'service_token': 'stored-service',
        'ssecurity': 'stored-security',
        CONF_PASS_TOKEN: 'stored-pass',
        'device_id': 'STORED_DEVICE',
    }

    async def _stored(self, *args, **kwargs):
        return dict(stored)

    config = {
        'username': 'u',
        'password': 'password',
        'server_country': 'cn',
        'sid': 'xiaomiio',
        'user_id': '123',
        'service_token': 'config-service',
        'ssecurity': 'config-security',
    }
    with patch.object(MiotCloud, 'async_stored_auth', _stored):
        cloud = await MiotCloud.from_token(hass, config, login=False)

    assert cloud.service_token == 'stored-service'
    assert cloud.ssecurity == 'stored-security'
    assert cloud.pass_token == 'stored-pass'
    assert cloud.client_id == 'STORED_DEVICE'
    assert CONF_PASS_TOKEN not in config


async def test_from_token_accepts_legacy_store_without_pass_token(hass):
    init_integration_data(hass)

    async def _stored(self, *args, **kwargs):
        return {
            'user_id': '123',
            'service_token': 'stored-service',
            'ssecurity': 'stored-security',
        }

    config = {
        'username': 'u',
        'password': 'password',
        'server_country': 'cn',
        'sid': 'xiaomiio',
        'user_id': '123',
    }
    with patch.object(MiotCloud, 'async_stored_auth', _stored):
        cloud = await MiotCloud.from_token(hass, config, login=False)

    assert cloud.service_token == 'stored-service'
    assert cloud.ssecurity == 'stored-security'
    assert cloud.pass_token is None


async def test_entry_auth_monitor_has_one_daily_timer_and_can_stop(hass):
    init_integration_data(hass)
    entry = SimpleNamespace(
        entry_id='entry',
        data={'username': 'u', 'password': 'password', 'server_country': 'cn'},
        options={},
    )
    hass_entry = HassEntry(hass, entry)
    cloud = _cloud(hass)
    hass_entry.clouds[CloudSid.XIAOMIIO] = cloud
    unsubscribe = Mock()

    with patch(
        'custom_components.xiaomi_miot.core.hass_entry.async_track_time_interval',
        return_value=unsubscribe,
    ) as track:
        await hass_entry.async_start_auth_monitor()
        await hass_entry.async_start_auth_monitor()

    track.assert_called_once()
    assert track.call_args.args[2] == AUTH_CHECK_INTERVAL
    hass_entry.stop_auth_monitor()
    unsubscribe.assert_called_once_with()
    hass_entry.stop_auth_monitor()
    assert unsubscribe.call_count == 1


async def test_entry_auth_monitor_probes_xiaomiio(hass):
    init_integration_data(hass)
    entry = SimpleNamespace(
        entry_id='entry',
        data={'username': 'u', 'password': 'password', 'server_country': 'cn'},
        options={},
    )
    hass_entry = HassEntry(hass, entry)
    cloud = _cloud(hass)
    cloud.async_check_auth = AsyncMock(return_value=True)
    hass_entry.clouds[CloudSid.XIAOMIIO] = cloud

    await hass_entry._async_auth_check(None)

    cloud.async_check_auth.assert_awaited_once_with(notify=False)


async def test_account_logs_do_not_include_credentials(hass, caplog):
    init_integration_data(hass)
    cloud = _cloud(hass)

    class _AccountSession:
        def request(self, method, url, **kwargs):
            return _Response(
                json.dumps({'code': 0, 'passToken': 'pass-secret'}),
                {'passToken': 'pass-secret', 'serviceToken': 'service-secret'},
            )

    cloud.session = _AccountSession()
    with caplog.at_level(logging.INFO):
        cloud.account_post('/pass/serviceLogin', data={'password': 'password-secret'})

    assert 'pass-secret' not in caplog.text
    assert 'service-secret' not in caplog.text
    assert 'password-secret' not in caplog.text
