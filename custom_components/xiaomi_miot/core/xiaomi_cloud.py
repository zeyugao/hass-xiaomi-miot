import logging
from enum import StrEnum
import aiohttp
import asyncio
import json
import time
import string
import random
import base64
import locale
import hashlib
import re
import micloud
import requests
from copy import copy
from datetime import datetime
from functools import partial
from html import unescape
from typing import Optional
from urllib import parse

from homeassistant.const import (
    CONF_PASSWORD,
    CONF_USERNAME,
)
from homeassistant.helpers.storage import Store
from homeassistant.helpers.aiohttp_client import async_create_clientsession
from homeassistant.components import persistent_notification

from .const import DOMAIN, CONF_PASS_TOKEN, CONF_XIAOMI_CLOUD
from .utils import RC4, aiohttp_retry, local_zone, logger_filter
from micloud import miutils
from micloud.micloudexception import MiCloudException

try:
    from micloud.micloudexception import MiCloudAccessDenied
except (ModuleNotFoundError, ImportError):
    class MiCloudAccessDenied(MiCloudException):
        """ micloud==0.4 """


class CloudSid(StrEnum):
    XIAOMIIO = 'xiaomiio'
    MICOAPI = 'micoapi'
    I_MI_COM = 'i.mi.com'


REAUTH_SIDS = frozenset({CloudSid.XIAOMIIO, CloudSid.MICOAPI})


class MiCloudAuthenticationError(MiCloudAccessDenied):
    """Typed outcome: credentials/captcha/STS token are no longer valid."""


class MiCloudVerificationError(MiCloudAccessDenied):
    """Typed outcome: the verify_ticket attempt was rejected."""


class MiCloudStsUnauthorized(MiCloudAccessDenied):
    """Typed outcome: micoapi STS endpoint returned 401 after completed login."""

_LOGGER = logging.getLogger(__name__)
_LOGGER.addFilter(logger_filter)

ACCOUNT_BASE = 'https://account.xiaomi.com'
UA = "Android-7.1.1-1.0.0-ONEPLUS A3010-136-%s APP/xiaomi.smarthome APPV/62830"


class MiotCloud(micloud.MiCloud):
    user_id = None
    cuser_id = None
    ssecurity = None
    pass_token = None
    service_token = None
    failed_logins = 0
    session = None
    async_session: Optional[aiohttp.ClientSession] = None

    def __init__(self, hass, username, password, country=None, sid=None, hass_entry=None):
        try:
            super().__init__(username, password)
            timezone = datetime.now(local_zone(hass)).strftime('%z')
            self.timezone = 'GMT{0}:{1}'.format(timezone[:-2], timezone[-2:])
            self.locale = locale.getlocale()[0]
        except Exception:
            self.timezone = 'GMT+08:00'
            self.locale = 'zh_CN'

        self.hass = hass
        self.username = username
        self.password = password
        self.default_server = country or 'cn'
        self.sid = sid or 'xiaomiio'
        self.agent_id = self.get_random_string(16)
        self.client_id = self.agent_id
        self.useragent = UA % self.client_id
        self.http_timeout = int(hass.data[DOMAIN].get('config', {}).get('http_timeout') or 10)
        self.login_times = 0
        self.cookies = {}
        self.attrs = {}
        self.hass_entry = hass_entry
        self._auth_lock = asyncio.Lock()
        self._refresh_lock = asyncio.Lock()
        self._last_refresh_at = 0
        self._last_refresh_result = None
        self._last_refresh_persisted = False

    @property
    def unique_id(self):
        uid = self.user_id or self.username
        return f'{uid}-{self.default_server}-{self.sid}'

    @staticmethod
    def _cookie_value(cookies, name):
        """Return a cookie value without assuming its domain."""
        if not cookies:
            return None
        try:
            value = cookies.get(name)
            value = getattr(value, 'value', value)
            if value:
                return value
        except Exception:
            pass
        try:
            for cookie_name, cookie in cookies.items():
                if cookie_name == name:
                    value = getattr(cookie, 'value', cookie)
                    if value:
                        return value
        except Exception:
            pass
        try:
            for cookie in cookies:
                cookie_name = getattr(cookie, 'name', None) or getattr(cookie, 'key', None)
                if cookie_name == name:
                    value = getattr(cookie, 'value', None)
                    if value:
                        return value
        except Exception:
            pass
        return None

    @staticmethod
    def _cookie_dict(cookies):
        """Copy cookie values without relying on one cookie domain."""
        if not cookies:
            return {}
        values = {}
        try:
            values.update(cookies.get_dict())
        except Exception:
            pass
        if isinstance(cookies, dict):
            values.update({k: v for k, v in cookies.items() if v})
        try:
            for name, cookie in cookies.items():
                value = getattr(cookie, 'value', cookie)
                if name and value:
                    values[name] = value
        except Exception:
            pass
        try:
            for cookie in cookies:
                name = getattr(cookie, 'name', None) or getattr(cookie, 'key', None)
                value = getattr(cookie, 'value', None)
                if name and value:
                    values[name] = value
        except Exception:
            pass
        return values

    @staticmethod
    def _pass_token_from_value(value):
        """Extract a passToken from an account response without logging it."""
        if isinstance(value, dict):
            for key in ('passToken', 'pass_token'):
                token = value.get(key)
                if isinstance(token, str) and token.strip():
                    return token.strip()
            for key in ('data', 'result'):
                nested = value.get(key)
                if isinstance(nested, (dict, list)):
                    token = MiotCloud._pass_token_from_value(nested)
                    if token:
                        return token
        elif isinstance(value, list):
            for item in value:
                if isinstance(item, (dict, list)):
                    token = MiotCloud._pass_token_from_value(item)
                    if token:
                        return token
        return None

    @staticmethod
    def _response_chain(response):
        """Return redirect responses followed by the final response."""
        if not response:
            return ()
        history = getattr(response, 'history', None) or ()
        return (*history, response)

    def _response_data(self, response):
        """Decode a response body when it contains an account JSON object."""
        try:
            data = self.json_decode(getattr(response, 'text', '') or '') or {}
        except (TypeError, ValueError):
            return {}
        return data if isinstance(data, dict) else {}

    def _response_urls(self, response):
        """Extract the small set of Xiaomi auth URLs used after 2FA."""
        urls = []
        data = self._response_data(response)
        for value in (
            data.get('location'),
            data.get('url'),
            data.get('redirect'),
            data.get('next'),
        ):
            if isinstance(value, str) and value.strip():
                urls.append(value.strip())
        location = self._response_header(response, 'location')
        if location:
            urls.append(location.strip())
        body = unescape(str(getattr(response, 'text', '') or ''))
        urls.extend(
            re.findall(
                r"https?://(?:account\.xiaomi\.com|sts\.api\.io\.mi\.com)"
                r"/(?:identity/result/check|pass2/confirmPhone|sts)"
                r"(?:\?[^\"'<>\s]*)?",
                body,
            )
        )
        return urls

    def _auth_url(self, value):
        """Normalize and constrain a URL returned by Xiaomi's auth flow."""
        if not isinstance(value, str) or not value.strip():
            return None
        value = unescape(value.strip()).replace('\\/', '/')
        url = self._absolutize(value)
        parsed = parse.urlparse(url)
        if parsed.scheme not in ('http', 'https'):
            return None
        if parsed.hostname == 'account.xiaomi.com':
            paths = (
                '/identity/result/check',
                '/pass2/confirmPhone',
                '/pass/serviceLoginAuth2/end',
            )
            if not parsed.path.startswith(paths):
                return None
        elif parsed.hostname != 'sts.api.io.mi.com' or parsed.path != '/sts':
            return None
        return url

    def _complete_verified_login(self, response):
        """Follow Xiaomi's post-2FA chain until the STS cookie is available."""
        current = response
        visited = set()
        for _ in range(6):
            if self._finalize_login_response(current):
                return True
            candidates = []
            if skip_url := self._extract_confirm_phone_skip_url(current):
                candidates.append(skip_url)
            candidates.extend(self._response_urls(current))
            next_url = None
            for candidate in candidates:
                candidate = self._auth_url(candidate)
                if candidate and candidate not in visited:
                    next_url = candidate
                    break
            if not next_url:
                return False
            visited.add(next_url)
            is_sts = parse.urlparse(next_url).hostname == 'sts.api.io.mi.com'
            current = self.account_get(
                next_url,
                allow_redirects=is_sts,
                response=True,
            )
        return False

    @staticmethod
    def _response_header(response, name):
        headers = getattr(response, 'headers', None) or {}
        try:
            value = headers.get(name)
            if value:
                return value
            for key, value in headers.items():
                if str(key).lower() == name.lower() and value:
                    return value
        except Exception:
            pass
        return None

    def _response_cookie_value(self, response, name):
        """Find an auth cookie across redirects and all cookie domains."""
        value = self._cookie_value(getattr(response, 'cookies', None), name)
        if value:
            return value
        value = self._cookie_value(
            getattr(getattr(self, 'session', None), 'cookies', None),
            name,
        )
        if value:
            return value
        history = ()
        if response:
            history = getattr(response, 'history', None) or ()
        for item in reversed(history):
            value = self._cookie_value(getattr(item, 'cookies', None), name)
            if value:
                return value
        return None

    def _capture_response_auth(self, response):
        """Capture passToken and ssecurity from a complete redirect chain."""
        data = self._response_data(response)
        ssecurity = data.get('ssecurity')
        for item in self._response_chain(response):
            item_data = self._response_data(item)
            self._capture_pass_token(
                value=item_data,
                cookies=getattr(item, 'cookies', None),
            )
            if not ssecurity:
                ssecurity = item_data.get('ssecurity')
            if not ssecurity:
                header = self._response_header(item, 'extension-pragma')
                if header:
                    try:
                        header_data = self.json_decode(header) or {}
                    except (TypeError, ValueError):
                        header_data = {}
                    if isinstance(header_data, dict):
                        self._capture_pass_token(value=header_data)
                        ssecurity = header_data.get('ssecurity')
        self._capture_pass_token(
            cookies=getattr(getattr(self, 'session', None), 'cookies', None),
        )
        return data, ssecurity

    @staticmethod
    def _safe_path(value):
        """Return a URL/API path without query parameters or credentials."""
        text = str(value)
        parsed = parse.urlparse(text)
        return parsed.path or text.split('?', 1)[0]

    def _capture_pass_token(self, value=None, cookies=None):
        """Keep the account passToken when Xiaomi returns it in either place."""
        value = self._pass_token_from_value(value)
        if not value:
            value = self._cookie_value(cookies, 'passToken')
        if not value:
            session = getattr(self, 'session', None)
            value = self._cookie_value(getattr(session, 'cookies', None), 'passToken')
        if not value:
            value = self._cookie_value(getattr(self, 'cookies', None), 'passToken')
        if isinstance(value, str) and value.strip():
            self.pass_token = value.strip()
        return self.pass_token

    def _login_lock(self):
        """Serialize login attempts for one Xiaomi account and SID."""
        data = self.hass.data.setdefault(DOMAIN, {})
        locks = data.setdefault('auth_locks', {})
        key = f'{self.username}|{self.default_server}|{self.sid}'
        lock = locks.get(key)
        if lock is None:
            lock = locks[key] = asyncio.Lock()
        return lock

    async def _async_save_auth(self):
        """Save rotating auth state while holding the account lock."""
        async with self._login_lock():
            return await self.async_stored_auth(save=True)

    async def async_get_properties_for_mapping(self, did, mapping: dict):
        pms = []
        rmp = {}
        for k, v in mapping.items():
            if not isinstance(v, dict):
                continue
            s = v.get('siid')
            p = v.get('piid')
            pms.append({'did': str(did), 'siid': s, 'piid': p})
            rmp[f'prop.{s}.{p}'] = k
        rls = await self.async_get_props(pms)
        if not rls:
            return None
        dls = []
        for v in rls:
            s = v.get('siid')
            p = v.get('piid')
            k = rmp.get(f'prop.{s}.{p}')
            if not k:
                continue
            v['prop'] = k
            dls.append(v)
        return dls

    async def async_get_props(self, params=None):
        return await self.async_request_miot_spec('prop/get', params)

    @aiohttp_retry(3, logger=_LOGGER)
    async def async_set_props(self, params=None):
        return await self.async_request_miot_spec('prop/set', params, timeout=5, raise_timeout=True)

    async def async_do_action(self, params=None):
        return await self.async_request_miot_spec('action', params)

    async def async_request_miot_spec(self, api, params=None, **kwargs):
        resp = await self.async_request_api('miotspec/' + api, {
            'params': params or [],
        }, **kwargs) or {}
        result = resp.get('result')
        if not result and self.is_token_expired(resp):
            now = int(time.time())
            tim = self.attrs.get('last_relogin_time', 0)
            if now - tim > 600:
                self.attrs['last_relogin_time'] = now
                if await self.async_check_auth(notify=True):
                    return await self.async_request_miot_spec(api, params, **kwargs)
            raise MiCloudException(json.dumps(resp, ensure_ascii=False))
        if not result and resp.get('code'):
            raise MiCloudException(json.dumps(resp, ensure_ascii=False))
        return result

    async def async_get_user_device_data(self, did, key, typ='prop', raw=False, **kwargs):
        now = int(time.time())
        timeout = kwargs.pop('timeout', self.http_timeout)
        params = {
            'did': did,
            'key': key,
            'type': typ,
            'time_start': now - 86400 * 7,
            'time_end': now + 60,
            'limit': 5,
            **kwargs,
        }
        rdt = await self.async_request_api('user/get_user_device_data', params, timeout=timeout) or {}
        return rdt if raw else rdt.get('result')

    async def async_get_last_device_data(self, did, key, typ='prop', **kwargs):
        kwargs['raw'] = False
        kwargs['limit'] = 1
        rls = await self.async_get_user_device_data(did, key, typ, **kwargs) or [None]
        rdt = rls.pop(0) or {}
        if kwargs.get('not_value'):
            return rdt
        val = rdt.get('value')
        if val is None:
            return None
        try:
            vls = json.loads(val)
        except (TypeError, ValueError):
            vls = [val]
        return vls.pop(0)

    async def async_check_auth(
        self,
        *,
        notify: bool = True,
        force: bool = False,
        allow_refresh: bool = True,
        observed_token=None,
    ):
        lock = getattr(self, '_auth_lock', None)
        if lock is None:
            lock = self._auth_lock = asyncio.Lock()
        async with lock:
            if (
                observed_token
                and self.service_token
                and self.service_token != observed_token
            ):
                return True
            observed_token = self.service_token
            if self.service_token and not force:
                api = 'v2/message/v2/check_new_msg'
                dat = {'begin_at': int(time.time()) - 60}
                try:
                    rdt = await self.async_request_api(
                        api,
                        dat,
                        method='POST',
                        _auth_retry=False,
                    )
                except (
                    requests.exceptions.RequestException,
                    aiohttp.ClientError,
                    asyncio.TimeoutError,
                ):
                    return None
                if rdt is None or not isinstance(rdt, dict):
                    return None
                if not self.is_token_expired(rdt):
                    return True
                _LOGGER.debug('Xiaomi auth probe reported an expired session')

            # A passToken refresh is deliberately attempted before submitting
            # the password. ``None`` means transport trouble and must not turn
            # into a reauth prompt; ``False`` is an explicit credential failure.
            refresh_result = False
            if allow_refresh and self.sid == CloudSid.XIAOMIIO:
                try:
                    refresh_result = await self.async_refresh_with_pass_token(
                        observed_token=observed_token,
                    )
                except (
                    requests.exceptions.RequestException,
                    aiohttp.ClientError,
                    asyncio.TimeoutError,
                    OSError,
                ):
                    return None
                except Exception:
                    _LOGGER.debug('Xiaomi passToken refresh raised unexpectedly', exc_info=True)
                    return None
            if refresh_result is True:
                self.attrs.pop('last_relogin_time', None)
                if self.hass_entry is None:
                    nid = f'xiaomi-miot-auth-warning-{self.user_id}'
                    persistent_notification.dismiss(self.hass, nid)
                return True
            if refresh_result is None:
                return None

            cb = None
            if self.hass_entry is not None and hasattr(self.hass_entry, 'async_auth_failed'):
                cb = self.hass_entry.async_auth_failed

            nid = f'xiaomi-miot-auth-warning-{self.user_id}'
            need_verify = None
            auth_error = None
            now = int(time.time())
            last_relogin = self.attrs.get('last_relogin_time', 0)
            if now - last_relogin > 600:
                self.attrs['last_relogin_time'] = now
                try:
                    if await self.async_relogin():
                        self.attrs.pop('last_relogin_time', None)
                        if cb is not None:
                            return True
                        persistent_notification.dismiss(self.hass, nid)
                        return True
                except MiCloudNeedVerify as exc:
                    need_verify = exc
                except MiCloudAuthenticationError as exc:
                    if not notify:
                        raise
                    auth_error = exc
                except (
                    requests.exceptions.RequestException,
                    aiohttp.ClientError,
                    asyncio.TimeoutError,
                ):
                    self.attrs.pop('last_relogin_time', None)
                    return None
            else:
                _LOGGER.debug('Xiaomi auth recovery suppressed for 600 seconds')

            if cb is not None:
                await cb(CloudSid.XIAOMIIO if self.sid == 'xiaomiio' else CloudSid.MICOAPI)
                return False

            if notify:
                lnk = f'/config/integrations/integration/{DOMAIN}'
                persistent_notification.create(
                    self.hass,
                    f'Xiaomi account: {self.user_id} auth failed, '
                    f'Your Xiaomi account login status has expired, Please login again through [integrated configuration]({lnk}).\n'
                    f'你的小米账号登陆状态已失效，但本次需要手动验证，请通过[集成配置]({lnk})重新登陆。',
                    'Xiaomi Miot Warning',
                    nid,
                )
            elif need_verify:
                raise need_verify
            else:
                _LOGGER.warning(
                    'Retry login xiaomi account failed: %s (%s)',
                    self.username,
                    type(auth_error).__name__ if auth_error else 'rejected',
                )
            return False

    async def async_check_micoapi_auth(self) -> bool | None:
        if self.sid != CloudSid.MICOAPI:
            raise MiCloudException('async_check_micoapi_auth requires micoapi')
        cb = None
        if self.hass_entry is not None and hasattr(self.hass_entry, 'async_auth_failed'):
            cb = self.hass_entry.async_auth_failed

        async def _invoke_callback_or_none(outcome: bool | None):
            if cb is not None and outcome is False:
                await cb(CloudSid.MICOAPI)
            return outcome

        async def _typed_login_via_attempt():
            # Outcome precedence:
            #   1. Successful relogin (True)
            #   2. Complete captcha challenge ready → typed auth outcome (False + callback)
            #   3. Typed auth/challenge exception → False + callback
            #   4. Network/timeout/parse/unknown → None (no callback)
            try:
                ok = await self.async_relogin()
            except (MiCloudAuthenticationError, MiCloudNeedVerify):
                return await _invoke_callback_or_none(False)
            except (requests.exceptions.ConnectionError, requests.exceptions.Timeout):
                return None
            except MiCloudException:
                # Fresh captcha URL triggered this; step2 populated attrs before
                # raising MiCloudException("Xiaomi login requires captcha").
                if self._has_complete_captcha():
                    return await _invoke_callback_or_none(False)
                return None
            except Exception:
                return None
            if ok:
                return True
            # async_login returned False without raising — only happens if captcha
            # state was kept. Per spec, treat that as a typed auth outcome.
            if self._has_complete_captcha():
                return await _invoke_callback_or_none(False)
            return False

        if not self.service_token:
            refresh_result = await self.async_refresh_micoapi_with_pass_token()
            if refresh_result is True:
                return True
            if refresh_result is None:
                return None
            return await _typed_login_via_attempt()

        try:
            session = self.async_session
            if not session or getattr(session, 'closed', False):
                session = async_create_clientsession(
                    self.hass,
                    headers=self.api_headers(),
                    cookies=self.api_cookies(),
                )
                self.async_session = session
            resp = await session.get(
                'https://api2.mina.mi.com/admin/v2/device_list',
                timeout=aiohttp.ClientTimeout(total=self.http_timeout),
            )
        except (requests.exceptions.ConnectionError, requests.exceptions.Timeout):
            return None
        except aiohttp.ClientError:
            return None

        if resp.status == 200:
            try:
                payload = await resp.json()
            except Exception:
                return None
            if isinstance(payload, dict) and ('result' in payload or 'code' in payload):
                return True
            return None

        if resp.status != 401:
            return None

        # HTTP 401 synchronously clears in-memory credentials per spec — same six
        # fields cleared by reauth_verify's STS retry.
        observed_token = self.service_token
        self.service_token = None
        self.ssecurity = None
        self.async_session = None
        for k in ('identity_session', 'verify_url', 'login_data'):
            self.attrs.pop(k, None)
        refresh_result = await self.async_refresh_micoapi_with_pass_token(
            observed_token=observed_token,
        )
        if refresh_result is True:
            return True
        if refresh_result is None:
            return None
        return await _typed_login_via_attempt()

    def is_token_expired(self, data: dict):
        if not isinstance(data, dict):
            return False
        eno = data.get('code', 0)
        msg = data.get('message', '')
        if str(eno) in ('2', '3'):
            return True
        msg = str(msg)
        if 'auth err' in msg.lower():
            return True
        if msg.lower() in ['invalid signature', 'servicetoken_expired']:
            return True
        return False

    async def async_request_api(self, api, data, method='POST', crypt=True, debug=True, **kwargs):
        auth_retry = kwargs.pop('_auth_retry', True)
        auth_reauth = kwargs.pop('_auth_reauth', auth_retry)
        auth_retry_count = kwargs.pop('_auth_retry_count', 0)
        observed_token = self.service_token
        if not self.service_token:
            if not auth_retry:
                return None
            if self.sid == CloudSid.XIAOMIIO:
                try:
                    refresh_result = await self.async_refresh_with_pass_token()
                except (
                    requests.exceptions.RequestException,
                    aiohttp.ClientError,
                    asyncio.TimeoutError,
                    OSError,
                ):
                    return None
                except Exception:
                    _LOGGER.debug(
                        'Xiaomi passToken refresh failed before API request',
                        exc_info=True,
                    )
                    return None
            elif self.sid == CloudSid.MICOAPI:
                try:
                    refresh_result = await self.async_refresh_micoapi_with_pass_token()
                except (
                    requests.exceptions.RequestException,
                    aiohttp.ClientError,
                    asyncio.TimeoutError,
                    OSError,
                ):
                    return None
                except Exception:
                    _LOGGER.debug(
                        'Xiaomi micoapi passToken refresh failed before API request',
                        exc_info=True,
                    )
                    return None
            else:
                refresh_result = False
            if refresh_result is None:
                return None
            if refresh_result is not True:
                if self.sid == CloudSid.MICOAPI:
                    if not await self.async_check_micoapi_auth():
                        return None
                elif not await self.async_login():
                    return None

        params = {}
        if data is not None:
            params['data'] = self.json_encode(data)
        raise_timeout = kwargs.pop('raise_timeout', None)
        raw = kwargs.pop('raw', self.sid != 'xiaomiio')
        rsp = err = None
        try:
            if raw:
                rsp = await self.hass.async_add_executor_job(
                    partial(self.request_raw, api, data, method, **kwargs)
                )
            elif crypt:
                rsp = await self.async_request_rc4_api(api, params, method, **kwargs)
            else:
                rsp = await self.hass.async_add_executor_job(
                    partial(self.request, self.get_api_url(api), params, **kwargs)
                )
            rdt = json.loads(rsp)
            if debug:
                _LOGGER.debug(
                    'Request miot api path=%s code=%s',
                    self._safe_path(api),
                    rdt.get('code') if isinstance(rdt, dict) else None,
                )
            self.attrs['timeouts'] = 0
        except asyncio.TimeoutError as exc:
            if raise_timeout:
                raise exc
            self.attrs.setdefault('timeouts', 0)
            self.attrs['timeouts'] += 1
            if 5 < self.attrs['timeouts'] <= 10:
                _LOGGER.error(
                    'Request xiaomi api path=%s timed out: %s',
                    self._safe_path(api),
                    type(exc).__name__,
                )
            elif self.attrs['timeouts'] <= 5:
                _LOGGER.warning(
                    'Request xiaomi api path=%s timeout (%s times)',
                    self._safe_path(api),
                    self.attrs['timeouts'],
                )
            return None
        except (aiohttp.ClientError, requests.exceptions.RequestException, OSError) as exc:
            _LOGGER.debug(
                'Request xiaomi api path=%s failed due to transport error: %s',
                self._safe_path(api),
                type(exc).__name__,
            )
            return None
        except (TypeError, ValueError) as exc:
            rdt = None
            err = exc
        code = rdt.get('code') if isinstance(rdt, dict) else None

        if auth_retry and self.sid in (CloudSid.XIAOMIIO, CloudSid.MICOAPI) and self.is_token_expired(rdt):
            try:
                if self.sid == CloudSid.MICOAPI:
                    refresh_result = await self.async_refresh_micoapi_with_pass_token(
                        observed_token=observed_token,
                    )
                else:
                    refresh_result = await self.async_refresh_with_pass_token(
                        observed_token=observed_token,
                    )
            except (
                requests.exceptions.RequestException,
                aiohttp.ClientError,
                asyncio.TimeoutError,
                OSError,
            ):
                refresh_result = None
            except Exception:
                _LOGGER.debug('Xiaomi passToken refresh failed during API retry', exc_info=True)
                refresh_result = None
            if refresh_result is True:
                return await self.async_request_api(
                    api,
                    data,
                    method=method,
                    crypt=crypt,
                    debug=debug,
                    _auth_retry=False,
                    _auth_reauth=True,
                    _auth_retry_count=auth_retry_count + 1,
                    raise_timeout=raise_timeout,
                    raw=raw,
                    **kwargs,
                )
            if refresh_result is None:
                # A transient account/network failure must not discard a
                # session which may still be usable.
                return rdt
            if refresh_result is False and self.sid == CloudSid.MICOAPI:
                # An explicit passToken rejection is an authentication failure,
                # so force the micoapi-only reauth path below.
                self._logout()

        message = str(rdt.get('message', '')).lower() if isinstance(rdt, dict) else ''
        auth_error = (
            str(code) in ('2', '3')
            or 'auth err' in message
            or message in ('invalid signature', 'servicetoken_expired')
        )
        if auth_error:
            if auth_reauth and self.sid == CloudSid.XIAOMIIO:
                try:
                    recovered = await self.async_check_auth(
                        notify=True,
                        force=True,
                        allow_refresh=False,
                        observed_token=observed_token,
                    )
                except (
                    requests.exceptions.RequestException,
                    aiohttp.ClientError,
                    asyncio.TimeoutError,
                ):
                    recovered = None
                if recovered is True and auth_retry_count == 0:
                    return await self.async_request_api(
                        api,
                        data,
                        method=method,
                        crypt=crypt,
                        debug=debug,
                        _auth_retry=False,
                        _auth_reauth=False,
                        _auth_retry_count=auth_retry_count + 1,
                        raise_timeout=raise_timeout,
                        raw=raw,
                        **kwargs,
                    )
                if recovered is None:
                    return rdt
            elif auth_reauth and self.sid == CloudSid.MICOAPI:
                try:
                    recovered = await self.async_check_micoapi_auth()
                except (
                    requests.exceptions.RequestException,
                    aiohttp.ClientError,
                    asyncio.TimeoutError,
                ):
                    recovered = None
                if recovered is True and auth_retry_count == 0:
                    return await self.async_request_api(
                        api,
                        data,
                        method=method,
                        crypt=crypt,
                        debug=debug,
                        _auth_retry=False,
                        _auth_reauth=False,
                        _auth_retry_count=auth_retry_count + 1,
                        raise_timeout=raise_timeout,
                        raw=raw,
                        **kwargs,
                    )
                if recovered is None:
                    return rdt
            if self.sid != CloudSid.XIAOMIIO and str(code) == '3':
                self._logout()
                _LOGGER.warning(
                    'Unauthorized while request to %s; logged out.',
                    self._safe_path(api),
                )
            elif self.sid == CloudSid.XIAOMIIO and (
                auth_reauth or auth_retry_count > 0
            ):
                self._logout()
                _LOGGER.warning(
                    'Unauthorized while request to %s; logged out.',
                    self._safe_path(api),
                )
            return rdt
        elif code or not rdt:
            fun = _LOGGER.info if rdt else _LOGGER.warning
            fun(
                'Request xiaomi api path=%s failed (code=%s)',
                self._safe_path(api),
                code,
                exc_info=err,
            )
        return rdt

    async def async_get_device(self, mac=None, host=None):
        dvs = await self.async_get_devices() or []
        for d in dvs:
            if not isinstance(d, dict):
                continue
            if mac and mac == d.get('mac'):
                return d
            if host and host == d.get('localip'):
                return d
        return None

    async def get_device_list(self):
        rdt = await self.async_request_api('home/device_list', {
            'getVirtualModel': True,
            'getHuamiDevices': 1,
            'get_split_device': False,
            'support_smart_home': True,
        }, debug=False, timeout=60) or {}
        result = rdt.get('result')
        if result:
            return result['list']
        _LOGGER.warning(
            'Got xiaomi devices for %s failed (code=%s)',
            self.username,
            rdt.get('code') if isinstance(rdt, dict) else None,
        )
        return None

    async def get_all_devices(self, homes=None):
        devices = {
            d['did']: d
            for d in await self.get_device_list() or []
        }
        if not isinstance(homes, list):
            return await self.get_device_list() or []
        for home in homes:
            hid = int(home.get('id', 0))
            uid = int(home.get('uid', 0))
            start_did = ''
            has_more = True
            while has_more:
                rdt = await self.async_request_api('v2/home/home_device_list', {
                    'home_owner': uid,
                    'home_id': hid,
                    'limit': 300,
                    'start_did': start_did,
                    'get_split_device': False,
                    'support_smart_home': True,
                    'get_cariot_device': True,
                    'get_third_device': True,
                }, debug=False, timeout=20) or {}
                result = rdt.get('result') or {}
                if not result:
                    _LOGGER.warning(
                        'Got xiaomi devices for %s failed (code=%s)',
                        self.username,
                        rdt.get('code') if isinstance(rdt, dict) else None,
                    )
                for d in result.get('device_info') or []:
                    did = d.get('did')
                    devices.setdefault(did, {}).update(d)
                start_did = result.get('max_did') or ''
                has_more = result.get('has_more') and start_did
        return list(devices.values())

    async def get_home_devices(self):
        rdt = await self.async_request_api('v2/homeroom/gethome_merged', {
            'fg': True,
            'fetch_share': True,
            'fetch_share_dev': True,
            'fetch_cariot': True,
            'limit': 300,
            'app_ver': 7,
            'plat_form': 0,
        }, debug=False, timeout=60) or {}
        result = rdt.get('result') or {}
        if not result:
            _LOGGER.warning(
                'Got xiaomi home devices for %s failed (code=%s)',
                self.username,
                rdt.get('code') if isinstance(rdt, dict) else None,
            )
        devices = result.setdefault('devices', {})
        for h in result.get('homelist', []):
            for r in h.get('roomlist', []):
                for did in r.get('dids', []):
                    devices[did] = {
                        'home_id': h.get('id'),
                        'room_id': r.get('id'),
                        'home_name': h.get('name'),
                        'room_name': r.get('name'),
                    }
        return result

    async def async_get_devices(self, renew=False, return_all=False):
        if not self.user_id:
            return None
        fnm = f'xiaomi_miot/devices-{self.user_id}-{self.default_server}.json'
        store = Store(self.hass, 1, fnm)
        now = time.time()
        cds = []
        dvs = []
        try:
            dat = await store.async_load() or {}
        except ValueError:
            await store.async_remove()
            dat = {}
        if isinstance(dat, dict):
            cds = dat.get('devices') or []
            if not renew and dat.get('update_time', 0) > (now - 86400):
                dvs = cds
        if not dvs:
            try:
                hls = await self.get_home_devices()
                dvs = await self.get_all_devices(hls.get('homelist', []))
                if dvs:
                    if hls:
                        hds = hls.get('devices') or {}
                        dvs = [
                            {**d, **(hds.get(d.get('did')) or {})}
                            for d in dvs
                        ]
                    dat = {
                        'update_time': now,
                        'devices': dvs,
                        'homes': hls.get('homelist', []),
                    }
                    await store.async_save(dat)
                    _LOGGER.info('Got %s devices from xiaomi cloud', len(dvs))
            except requests.exceptions.ConnectionError as exc:
                if not cds:
                    raise exc
                dvs = cds
                _LOGGER.warning(
                    'Get xiaomi devices failed (%s), use cached %s devices.',
                    type(exc).__name__,
                    len(cds),
                )
        if return_all:
            return dat
        return dvs

    async def async_renew_devices(self):
        return await self.async_get_devices(renew=True)

    async def async_get_devices_by_key(self, key, renew=False, filters=None):
        dat = {}
        if filters is None:
            filters = {}
        fls = ['ssid', 'bssid', 'home_id', 'model', 'did']
        dvs = await self.async_get_devices(renew=renew) or []
        if not dvs:
            _LOGGER.warning('No devices returned by Xiaomi cloud for %s (%s)', self.username, self.default_server)
        for d in dvs:
            if not isinstance(d, dict):
                continue
            if self.is_hide(d):
                continue
            if not d.get('mac'):
                d['mac'] = d.get('did')
            k = d.get(key)
            for f in fls:
                ft = filters.get(f'filter_{f}')
                if not ft:
                    continue
                ex = ft != 'include'
                fl = filters.get(f'{f}_list') or {}
                fv = d.get(f)
                if ex:
                    ok = fv not in fl
                else:
                    ok = fv in fl
                if not ok:
                    k = None
            if k:
                dat[k] = d
        return dat

    async def async_get_homerooms(self, renew=False):
        dat = await self.async_get_devices(renew=renew, return_all=True) or {}
        return dat.get('homes') or []

    async def async_get_beaconkey(self, did):
        dat = {'did': did, 'pdid': 1}
        rdt = await self.async_request_api('v2/device/blt_get_beaconkey', dat) or {}
        return rdt.get('result', rdt)

    @staticmethod
    def is_hide(d):
        did = d.get('did', '')
        pid = d.get('pid', '')
        if pid == '21':
            prt = d.get('parent_id')
            if prt and prt in did:
                # issues/263
                return True
        return False

    async def async_login_attempt(self, login_data=None):
        # A config-flow login and a background request can use different
        # MiotCloud instances for the same account. Keep their Store writes
        # and session transitions ordered, and never delete a valid Store just
        # because an older instance has exhausted its retry budget.
        async with self._login_lock():
            if self.login_times > 10:
                raise MiCloudException(
                    'Too many failures when login to Xiaomi, '
                    'please reload/config xiaomi_miot component.'
                )
            self.login_times += 1
            ret = await self.hass.async_add_executor_job(self._login_request, login_data)
            if ret:
                await self.async_stored_auth(save=True)
                self.login_times = 0
                self.attrs.pop('last_relogin_time', None)
                self._last_refresh_at = 0
                self._last_refresh_result = None
                self._last_refresh_persisted = False
            return ret

    async def async_login(self, login_data=None):
        ret = await self.async_login_attempt(login_data)
        if ret and self.hass_entry is None:
            self.hass.data[DOMAIN]['sessions'][self.unique_id] = self
        return ret

    async def async_relogin(self):
        self._logout()
        return await self.async_login()

    @staticmethod
    def _remove_cookie(cookies, name):
        if not cookies:
            return
        if isinstance(cookies, dict):
            cookies.pop(name, None)
        try:
            for cookie in list(cookies):
                cookie_name = getattr(cookie, 'name', None) or getattr(cookie, 'key', None)
                if cookie_name != name:
                    continue
                try:
                    cookies.clear(cookie.domain, cookie.path, cookie_name)
                except Exception:
                    pass
        except Exception:
            pass

    def _logout(self):
        self.service_token = None
        self.async_session = None
        self._remove_cookie(self.cookies, 'serviceToken')
        self._remove_cookie(self.cookies, 'yetAnotherServiceToken')
        self._remove_cookie(
            getattr(getattr(self, 'session', None), 'cookies', None),
            'serviceToken',
        )
        self._remove_cookie(
            getattr(getattr(self, 'session', None), 'cookies', None),
            'yetAnotherServiceToken',
        )

    def _login_request(self, login_data=None):
        self._init_session(not login_data)
        location = ''
        auth = self.attrs.pop('login_data', {})
        if not login_data:
            pass
        elif ticket := login_data.get('verify_ticket'):
            try:
                resp = self.verify_ticket(ticket)
            except (MiCloudVerificationError, MiCloudException):
                raise
            location = resp.get('location', '')
            if not location:
                raise MiCloudAuthenticationError('Xiaomi verify did not return location')
            response = self.account_get(location, allow_redirects=True, response=True)
            # The redirect chain after verification can carry the service token
            # without `ssecurity`; return early only once both are known, else
            # continue through `_login_step1()` (the only other place that
            # fetches `ssecurity`) so api.io.mi.com requests are signed.
            if self._complete_verified_login(response) and self.ssecurity:
                return True
            auth = self._login_step1()
            location = auth.get('location', '')
            # After identity verify, serviceLogin often returns ssecurity with no
            # redirect location. service_token is already set by finalize; calling
            # `_login_step2()` would re-submit the password and can re-trigger
            # verification. Treat this as a completed login.
            if self.ssecurity and self.service_token and not location:
                return True
        elif auth:
            auth.update(login_data)
        else:
            auth = self._login_step1()
            auth.update(login_data)
        if not location:
            location = self._login_step2(**auth)
        response = self._login_step3(location)
        http_code = response.status_code
        if http_code == 200:
            return True
        elif http_code == 403:
            raise MiCloudAccessDenied(f'Xiaomi login returned HTTP {http_code}')
        else:
            _LOGGER.error('Xiaomi login request returned status %s', http_code)
            raise MiCloudException(f'Xiaomi login returned HTTP {http_code}')

    def _login_step1(self):
        self.cookies.update({'sdkVersion': '3.8.6', 'deviceId': self.client_id})
        try:
            auth = self.account_get(
                '/pass/serviceLogin',
                params={'sid': self.sid, '_json': 'true'},
                headers={'User-Agent': self.useragent},
            )
        except (requests.exceptions.ConnectionError, requests.exceptions.Timeout):
            raise
        except Exception as exc:
            raise MiCloudException('Xiaomi login sign request failed') from exc
        if auth.get('code') == 0:
            self.user_id = auth.get('userId', self.user_id)
            self.cuser_id = auth.get('cUserId', self.cuser_id)
            self.ssecurity = auth.get('ssecurity', self.ssecurity)
            self._capture_pass_token(value=auth)
            self.async_session = None
        return auth

    def _login_step2(self, captcha=None, **kwargs):
        if not self.password:
            raise MiCloudAuthenticationError('Xiaomi login password missing')
        url = '/pass/serviceLoginAuth2'
        post = {
            'user': self.username,
            'hash': hashlib.md5(self.password.encode()).hexdigest().upper(),
            'callback': kwargs.get('callback') or '',
            'sid': kwargs.get('sid') or self.sid,
            'qs': kwargs.get('qs') or '',
            '_sign': kwargs.get('_sign') or '',
        }
        params = {'_json': 'true'}
        cookies = {}
        if captcha:
            post['captCode'] = captcha
            params['_dc'] = int(time.time() * 1000)
            cookies['ick'] = self.attrs.pop('captchaIck', '')
        response = self.account_post(
            url, data=post, params=params, cookies=cookies, response=True,
        )
        try:
            auth = self.json_decode(response.text) or {}
        except Exception as exc:
            raise MiCloudException('Xiaomi login step2 failed') from exc
        code = auth.get('code')
        location = auth.get('location')

        if location:
            self.user_id = str(auth.get('userId', ''))
            self.cuser_id = auth.get('cUserId')
            self.ssecurity = auth.get('ssecurity')
            self._capture_pass_token(value=auth, cookies=response.cookies)
            if self.sid != 'xiaomiio':
                sign = f'nonce={auth.get("nonce")}&{auth.get("ssecurity")}'
                sign = hashlib.sha1(sign.encode()).digest()
                sign = base64.b64encode(sign).decode()
                location += '&clientSign=' + parse.quote(sign)
            _LOGGER.debug('Xiaomi serviceLoginAuth2 completed')
            return location

        if ntf := auth.get('notificationUrl'):
            ntf = self._absolutize(ntf)
            if self.attrs.get('verify_url') != ntf:
                self._clear_identity_challenge()
            self.attrs['verify_url'] = ntf
            raise MiCloudNeedVerify('need_verify').with_url(ntf)

        cap = auth.get('captchaUrl')
        if cap:
            self.attrs['login_data'] = kwargs
            cap = self._absolutize(cap)
            needs_complete_refresh = (
                code == 87001
                or not self._has_complete_captcha()
            )
            self.attrs['captcha_url'] = cap
            if needs_complete_refresh:
                try:
                    self._get_captcha(cap)
                except (requests.exceptions.ConnectionError, requests.exceptions.Timeout) as exc:
                    self._clear_captcha_attrs()
                    raise MiCloudException('Xiaomi captcha fetch failed') from exc
                if not self._has_complete_captcha():
                    self._clear_captcha_attrs()
                    raise MiCloudException('Xiaomi captcha challenge incomplete')
                if code == 87001:
                    raise MiCloudAuthenticationError('Xiaomi captcha rejected')
                raise MiCloudException('Xiaomi login requires captcha')
            raise MiCloudException('Xiaomi login requires captcha')

        self._clear_captcha_attrs()
        if code in (20003, 70002):
            raise MiCloudAuthenticationError('Xiaomi rejected credentials')
        if code == 70016:
            raise MiCloudAuthenticationError('Xiaomi rejected credentials, please check your password')
        if code == 81003:
            raise MiCloudNeedVerify('need_verify').with_url(
                self.attrs.get('verify_url', '')
            )
        raise MiCloudException('Xiaomi login step2 failed')

    def _clear_captcha_attrs(self):
        for k in ('captcha_url', 'captchaImg', 'captchaIck', 'login_data'):
            self.attrs.pop(k, None)

    def _has_complete_captcha(self):
        return all(self.attrs.get(k) for k in ('captcha_url', 'captchaImg', 'captchaIck'))

    def _absolutize(self, url: str) -> str:
        return url if url[:4] == 'http' else f'{ACCOUNT_BASE}{url}'

    def _finalize_login_response(self, response):
        if not response:
            return False
        data, ssecurity = self._capture_response_auth(response)
        service_token = (
            self._response_cookie_value(response, 'serviceToken')
            or data.get('serviceToken')
        )
        if not isinstance(service_token, str) or not service_token.strip():
            return False
        self.service_token = service_token.strip()
        self.user_id = (
            data.get('userId')
            or self._response_cookie_value(response, 'userId')
            or self.user_id
        )
        self.cuser_id = (
            data.get('cUserId')
            or self._response_cookie_value(response, 'cUserId')
            or self.cuser_id
        )
        self.ssecurity = ssecurity or self.ssecurity
        self.async_session = None
        return True

    def _extract_confirm_phone_skip_url(self, response):
        if not response:
            return None
        url = str(getattr(response, 'url', '') or '')
        parsed = parse.urlparse(url)
        if not parsed.path.startswith('/fe/'):
            return None
        query = parse.parse_qs(parsed.query)
        if skip_url := (query.get('skipUrl') or [None])[0]:
            return self._absolutize(skip_url)
        return None

    _STS_HOST = 'api2.mina.mi.com'

    def _login_step3(self, location):
        self.session.headers.update({'content-type': 'application/x-www-form-urlencoded'})
        response = self.account_get(location, response=True)
        data, ssecurity = self._capture_response_auth(response)
        service_token = (
            self._response_cookie_value(response, 'serviceToken')
            or data.get('serviceToken')
        )
        if isinstance(service_token, str) and service_token.strip():
            self.service_token = service_token.strip()
            self.user_id = (
                data.get('userId')
                or self._response_cookie_value(response, 'userId')
                or self.user_id
            )
            self.cuser_id = (
                data.get('cUserId')
                or self._response_cookie_value(response, 'cUserId')
                or self.cuser_id
            )
            self.ssecurity = ssecurity or self.ssecurity
            self.async_session = None
            return response
        is_sts = (
            self.sid == CloudSid.MICOAPI
            and self._STS_HOST in location
            and response.status_code == 401
        )
        if is_sts:
            raise MiCloudStsUnauthorized('Xiaomi STS rejected completed login')
        raise MiCloudAuthenticationError('Xiaomi login step3 missing service token')

    def _get_captcha(self, url):
        response = self.session.get(url, timeout=self.http_timeout)
        if ick := response.cookies.get('ick'):
            self.attrs['captchaIck'] = ick
            self.attrs['captchaImg'] = base64.b64encode(response.content).decode()
        return ick

    def check_identity_list(self, url, path='fe/service/identity/authStart'):
        parsed = parse.urlsplit(url)
        if parsed.scheme != 'https' or parsed.hostname != 'account.xiaomi.com':
            raise MiCloudException('Xiaomi identity URL invalid')
        if not parsed.path.endswith('/identity/authStart'):
            raise MiCloudException('Xiaomi identity URL unsupported')
        list_url = parse.urlunsplit(parsed._replace(path='/identity/list'))
        resp = self.account_get(list_url, response=True)
        identity_session = resp.cookies.get('identity_session')
        if not identity_session:
            raise MiCloudException('Xiaomi identity session missing')
        try:
            data = self.json_decode(resp.text)
        except (TypeError, ValueError):
            raise MiCloudException('Xiaomi identity response unparseable') from None
        if not isinstance(data, dict):
            raise MiCloudException('Xiaomi identity response unparseable')
        flag = data.get('flag')
        options = data.get('options', [flag])
        if not isinstance(options, list):
            raise MiCloudException('Xiaomi identity options unparseable')
        options = [option for option in options if type(option) is int]
        self.attrs['identity_session'] = identity_session
        self.attrs['identity_options'] = options
        self.attrs['identity_preferred_flag'] = flag
        return options or False

    def send_verify_ticket(self, captcha=None):
        """Request a code in the same identity session that will verify it."""
        url = self.attrs.get('verify_url')
        if not url:
            raise MiCloudException('Xiaomi verify URL missing')
        if self.attrs.get('identity_ticket_sent') and not captcha:
            return
        options = self.attrs.get('identity_options')
        if not (options and self.attrs.get('identity_session')):
            try:
                options = self.check_identity_list(url) or []
            except requests.exceptions.RequestException as exc:
                raise MiCloudException('Xiaomi identity list request failed') from exc
        preferred = self.attrs.get('identity_preferred_flag')
        supported = [flag for flag in options if flag in (4, 8)]
        if not supported:
            raise MiCloudException('Xiaomi verify no supported method')
        flag = preferred if preferred in supported else supported[0]
        self.attrs['identity_verify_flag'] = flag
        channel = 'Phone' if flag == 4 else 'Email'
        try:
            # Select the delivery channel inside the identity session before sending.
            probe = self.account_get(
                f'/identity/auth/verify{channel}',
                params={'_flag': flag, '_json': 'true'},
                cookies={'identity_session': self.attrs['identity_session']},
            )
        except requests.exceptions.RequestException as exc:
            raise MiCloudException('Xiaomi verification channel request failed') from exc
        if not isinstance(probe, dict) or probe.get('code') != 0:
            raise MiCloudException('Xiaomi verification channel unavailable')
        api = f'/identity/auth/send{channel}Ticket'
        try:
            data = self.account_post(
                api,
                params={'_dc': int(time.time() * 1000)},
                data={'_flag': flag, 'retry': 0, '_json': 'true', 'icode': captcha or ''},
                cookies={
                    'identity_session': self.attrs['identity_session'],
                    'ick': self.attrs.get('captchaIck', ''),
                },
            )
        except Exception as exc:
            raise MiCloudException('Xiaomi verification code request failed') from exc
        if not isinstance(data, dict):
            self.attrs.pop('identity_send_captcha', None)
            self._clear_captcha_attrs()
            raise MiCloudException('Xiaomi verification code response unparseable')
        if type(data.get('code')) is int and data['code'] == 0:
            self.attrs['identity_ticket_sent'] = True
            self.attrs.pop('identity_send_captcha', None)
            self._clear_captcha_attrs()
            return
        # A failed attempt consumes any captcha challenge shown for it.
        self.attrs.pop('identity_send_captcha', None)
        self._clear_captcha_attrs()
        if data.get('code') == 87001 and data.get('captchaUrl'):
            cap = self._absolutize(data['captchaUrl'])
            if parse.urlsplit(cap).scheme != 'https' or parse.urlsplit(cap).hostname != 'account.xiaomi.com':
                raise MiCloudException('Xiaomi captcha URL invalid')
            self.attrs['identity_send_captcha'] = True
            self.attrs['captcha_url'] = cap
            try:
                self._get_captcha(cap)
            except Exception:
                self.attrs.pop('identity_send_captcha', None)
                self._clear_captcha_attrs()
                raise MiCloudException('Xiaomi captcha download failed') from None
            if not self._has_complete_captcha():
                self.attrs.pop('identity_send_captcha', None)
                self._clear_captcha_attrs()
                raise MiCloudException('Xiaomi captcha challenge incomplete')
            raise MiCloudException('Xiaomi identity code requires captcha')
        code = data.get('code')
        code = code if type(code) is int else 'unknown'
        raise MiCloudException(f'Xiaomi verification code request failed (code={code})')

    def _clear_identity_challenge(self):
        """Discard only the completed or replaced identity challenge."""
        if self.attrs.get('identity_send_captcha'):
            self._clear_captcha_attrs()
        for key in ('verify_url', 'identity_session', 'identity_options',
                    'identity_verify_flag', 'identity_preferred_flag',
                    'identity_ticket_sent', 'identity_send_captcha'):
            self.attrs.pop(key, None)

    def verify_ticket(self, ticket):
        url = self.attrs.get('verify_url')
        if not url:
            raise MiCloudException('Xiaomi verify URL missing')
        options = self.attrs.get('identity_options')
        if not (options and self.attrs.get('identity_session')):
            raise MiCloudException('Xiaomi verification session expired; restart login')
        if not self.attrs.get('identity_ticket_sent'):
            raise MiCloudException('Request a Xiaomi verification code before submitting it')
        if flag := self.attrs.get('identity_verify_flag'):
            options = [flag]
        if not options:
            raise MiCloudException('Xiaomi verify no supported method')
        last = None
        for flag in options:
            api = {
                4: '/identity/auth/verifyPhone',
                8: '/identity/auth/verifyEmail',
            }.get(flag)
            if not api:
                continue
            try:
                data = self.account_post(
                    api,
                    params={'_dc': int(time.time() * 1000)},
                    data={
                        '_flag': flag,
                        'ticket': ticket,
                        'trust': 'false',
                        '_json': 'true',
                    },
                    cookies={
                        'identity_session': self.attrs.get('identity_session'),
                    },
                )
            except Exception as exc:
                raise MiCloudException('Xiaomi verify request failed') from exc
            if not isinstance(data, dict):
                raise MiCloudException('Xiaomi verify response unparseable')
            self._capture_pass_token(value=data)
            last = data
            if type(data.get('code')) is int and data['code'] == 0:
                if not data.get('location'):
                    raise MiCloudException('Xiaomi verify did not return location')
                self._clear_identity_challenge()
                return data
        if last and last.get('code') != 0:
            raise MiCloudVerificationError('Xiaomi verification ticket rejected')
        raise MiCloudException('Xiaomi verify no supported method')

    def account_get(self, url, method='GET', **kwargs):
        return self.account_post(url, method, **kwargs)

    def account_post(self, url, method='POST', **kwargs):
        if url[:4] != 'http':
            url = f'{ACCOUNT_BASE}{url}'
        kwargs['cookies'] = {
            **self.cookies,
            **kwargs.get('cookies', {}),
        }
        kwargs.setdefault('headers', {'User-Agent': self.useragent})
        kwargs.setdefault('timeout', (min(5, self.http_timeout), self.http_timeout))
        response = kwargs.pop('response', None)
        resp = self.session.request(method, url, **kwargs)
        try:
            data = self.json_decode(resp.text) or {}
        except Exception:
            data = {
                'code': resp.status_code,
                'response': resp.text,
            }
        cookies = self._cookie_dict(resp.cookies)
        self.cookies.update(cookies)
        self._capture_pass_token(value=data, cookies=resp.cookies)
        _LOGGER.debug('Xiaomi account request %s %s: code=%s',
                      method, parse.urlsplit(url).path, data.get('code'))
        if response:
            return resp
        return data

    def json_decode(self, text):
        return json.loads(text.replace('&&&START&&&', ''))

    def to_config(self):
        return {
            CONF_USERNAME: self.username,
            CONF_PASSWORD: self.password,
            'server_country': self.default_server,
            'user_id': self.user_id,
            'service_token': self.service_token,
            'ssecurity': self.ssecurity,
            'sid': self.sid,
            'device_id': self.client_id,
        }

    def to_auth_config(self):
        """Return the persisted authentication state, including passToken."""
        config = self.to_config()
        if self.sid in (CloudSid.XIAOMIIO, CloudSid.MICOAPI) and self.pass_token:
            config[CONF_PASS_TOKEN] = self.pass_token
        return config

    def _refresh_with_pass_token(self):
        """Renew the xiaomiio service session without submitting a password.

        The return value distinguishes a temporary transport failure (``None``)
        from a rejected or unavailable passToken (``False``).
        """
        if self.sid != CloudSid.XIAOMIIO:
            return False
        if not self.user_id or not self.pass_token:
            return False

        session = requests.Session()
        committed = False
        try:
            session.headers.update({
                'User-Agent': self.useragent,
                'content-type': 'application/x-www-form-urlencoded',
            })
            initial_cookies = {
                'sdkVersion': '3.8.6',
                'deviceId': self.client_id,
            }
            login_cookies = {
                **initial_cookies,
                'userId': str(self.user_id),
                'passToken': self.pass_token,
            }
            try:
                response = session.get(
                    f'{ACCOUNT_BASE}/pass/serviceLogin',
                    params={'sid': CloudSid.XIAOMIIO.value, '_json': 'true'},
                    headers={'User-Agent': self.useragent},
                    cookies=login_cookies,
                    timeout=self.http_timeout,
                )
            except (requests.exceptions.ConnectionError, requests.exceptions.Timeout):
                return None
            except requests.exceptions.RequestException:
                return None

            if response.status_code >= 500 or response.status_code == 429:
                return None
            if response.status_code != 200:
                return False if response.status_code in (401, 403) else None
            try:
                auth = self.json_decode(response.text) or {}
            except (TypeError, ValueError):
                return None
            if not isinstance(auth, dict):
                return None
            if auth.get('code', 0) not in (0, None, '0'):
                return False
            if auth.get('notificationUrl') or auth.get('captchaUrl'):
                return False

            ssecurity = auth.get('ssecurity')
            location = auth.get('location')
            if not isinstance(ssecurity, str) or not ssecurity.strip():
                return None
            if not isinstance(location, str) or not location.strip():
                return None
            ssecurity = ssecurity.strip()
            location = location.strip()

            pass_token = (
                auth.get('passToken')
                or self._cookie_value(response.cookies, 'passToken')
                or self._cookie_value(session.cookies, 'passToken')
                or self.pass_token
            )
            if not isinstance(pass_token, str) or not pass_token.strip():
                return None
            pass_token = pass_token.strip()

            # A refreshed passToken may be returned in JSON rather than as a
            # Set-Cookie header. Make it available to the location request too.
            if hasattr(session.cookies, 'set'):
                for name, value in {
                    **initial_cookies,
                    'userId': str(self.user_id),
                    'passToken': pass_token,
                }.items():
                    session.cookies.set(name, value, domain='xiaomi.com')
            else:
                session.cookies.update({
                    'userId': str(self.user_id),
                    'passToken': pass_token,
                })

            location = self._absolutize(location)
            try:
                sts_response = session.get(
                    location,
                    headers={'User-Agent': self.useragent},
                    allow_redirects=True,
                    timeout=self.http_timeout,
                )
            except (requests.exceptions.ConnectionError, requests.exceptions.Timeout):
                return None
            except requests.exceptions.RequestException:
                return None

            if sts_response.status_code >= 500 or sts_response.status_code == 429:
                return None
            if sts_response.status_code != 200:
                return False if sts_response.status_code in (401, 403) else None

            service_token = (
                self._cookie_value(response.cookies, 'serviceToken')
                or self._cookie_value(sts_response.cookies, 'serviceToken')
                or self._cookie_value(session.cookies, 'serviceToken')
            )
            if not isinstance(service_token, str) or not service_token.strip():
                return None
            service_token = service_token.strip()

            user_id = (
                auth.get('userId')
                or self._cookie_value(response.cookies, 'userId')
                or self._cookie_value(sts_response.cookies, 'userId')
                or self._cookie_value(session.cookies, 'userId')
                or self.user_id
            )
            if user_id is not None and str(user_id) != str(self.user_id):
                return False

            cuser_id = (
                auth.get('cUserId')
                or self._cookie_value(response.cookies, 'cUserId')
                or self._cookie_value(sts_response.cookies, 'cUserId')
                or self._cookie_value(session.cookies, 'cUserId')
                or self.cuser_id
            )

            # Commit only after the complete candidate session is valid.
            previous_session = getattr(self, 'session', None)
            cookie_updates = {}
            for source in (response.cookies, sts_response.cookies, session.cookies):
                cookie_updates.update(self._cookie_dict(source))
            self.session = session
            self.cookies.update(cookie_updates)
            self.user_id = str(user_id)
            self.cuser_id = cuser_id
            self.ssecurity = ssecurity
            self.pass_token = pass_token
            self.service_token = service_token
            self.async_session = None
            committed = True
            if previous_session is not session:
                try:
                    previous_session.close()
                except Exception:
                    pass
            return True
        except Exception:
            _LOGGER.debug('Xiaomi passToken refresh failed unexpectedly', exc_info=True)
            return False
        finally:
            if not committed:
                try:
                    session.close()
                except Exception:
                    pass

    async def async_refresh_with_pass_token(self, observed_token=None, force=False):
        """Try to renew xiaomiio credentials using the stored passToken."""
        if self.sid != CloudSid.XIAOMIIO:
            return False

        lock = getattr(self, '_refresh_lock', None)
        if lock is None:
            lock = self._refresh_lock = asyncio.Lock()
        async with lock:
            if (
                observed_token
                and self.service_token
                and self.service_token != observed_token
            ):
                return True

            now = time.monotonic()
            last_refresh_at = getattr(self, '_last_refresh_at', 0)
            last_refresh_result = getattr(self, '_last_refresh_result', None)
            last_refresh_persisted = getattr(self, '_last_refresh_persisted', False)
            if (
                not force
                and last_refresh_at
                and now - last_refresh_at < 600
            ):
                if last_refresh_result is True and not last_refresh_persisted:
                    try:
                        await self._async_save_auth()
                        self._last_refresh_persisted = True
                    except Exception:
                        _LOGGER.debug(
                            'Failed to persist refreshed Xiaomi auth state',
                            exc_info=True,
                        )
                return last_refresh_result

            self._last_refresh_at = now
            self._last_refresh_persisted = False
            previous_async_session = self.async_session
            result = await self.hass.async_add_executor_job(
                self._refresh_with_pass_token,
            )
            self._last_refresh_result = result
            if result is True:
                if previous_async_session is not None and not getattr(
                    previous_async_session, 'closed', True
                ):
                    try:
                        await previous_async_session.close()
                    except Exception:
                        _LOGGER.debug('Failed to close expired Xiaomi API session', exc_info=True)
                try:
                    await self._async_save_auth()
                    self._last_refresh_persisted = True
                except Exception:
                    # The live session is still usable; the next successful
                    # auth check will retry persistence.
                    _LOGGER.warning('Failed to persist refreshed Xiaomi auth state')
            return result

    def _refresh_micoapi_with_pass_token(self):
        """Renew the micoapi service session using its own passToken."""
        if self.sid != CloudSid.MICOAPI:
            return False
        if not self.user_id or not self.pass_token:
            return False

        session = requests.Session()
        committed = False
        try:
            session.headers.update({
                'User-Agent': self.useragent,
                'content-type': 'application/x-www-form-urlencoded',
            })
            login_cookies = {
                'sdkVersion': '3.8.6',
                'deviceId': self.client_id,
                'userId': str(self.user_id),
                'passToken': self.pass_token,
            }
            try:
                response = session.get(
                    f'{ACCOUNT_BASE}/pass/serviceLogin',
                    params={'sid': CloudSid.MICOAPI.value, '_json': 'true'},
                    headers={'User-Agent': self.useragent},
                    cookies=login_cookies,
                    timeout=self.http_timeout,
                )
            except (requests.exceptions.ConnectionError, requests.exceptions.Timeout):
                return None
            except requests.exceptions.RequestException:
                return None

            if response.status_code >= 500 or response.status_code == 429:
                return None
            if response.status_code != 200:
                return False if response.status_code in (401, 403) else None
            try:
                auth = self.json_decode(response.text) or {}
            except (TypeError, ValueError):
                return None
            if not isinstance(auth, dict):
                return None
            if auth.get('code', 0) not in (0, None, '0'):
                return False
            if auth.get('notificationUrl') or auth.get('captchaUrl'):
                return False

            ssecurity = auth.get('ssecurity')
            nonce = auth.get('nonce')
            location = auth.get('location')
            if not all(isinstance(v, str) and v.strip() for v in (ssecurity, nonce, location)):
                return None
            ssecurity = ssecurity.strip()
            nonce = nonce.strip()
            location = self._absolutize(location.strip())
            client_sign = base64.b64encode(
                hashlib.sha1(f'nonce={nonce}&{ssecurity}'.encode()).digest()
            ).decode()
            separator = '&' if '?' in location else '?'
            location = f'{location}{separator}clientSign={parse.quote(client_sign)}'

            try:
                sts_response = session.get(
                    location,
                    headers={'User-Agent': self.useragent},
                    allow_redirects=True,
                    timeout=self.http_timeout,
                )
            except (requests.exceptions.ConnectionError, requests.exceptions.Timeout):
                return None
            except requests.exceptions.RequestException:
                return None
            if sts_response.status_code >= 500 or sts_response.status_code == 429:
                return None
            if sts_response.status_code != 200:
                return False if sts_response.status_code in (401, 403) else None

            service_token = (
                self._cookie_value(sts_response.cookies, 'serviceToken')
                or self._cookie_value(session.cookies, 'serviceToken')
                or self._cookie_value(response.cookies, 'serviceToken')
            )
            if not isinstance(service_token, str) or not service_token.strip():
                return None
            service_token = service_token.strip()
            user_id = (
                auth.get('userId')
                or self._cookie_value(sts_response.cookies, 'userId')
                or self._cookie_value(session.cookies, 'userId')
                or self._cookie_value(response.cookies, 'userId')
                or self.user_id
            )
            if user_id is not None and str(user_id) != str(self.user_id):
                return False
            cuser_id = (
                auth.get('cUserId')
                or self._cookie_value(sts_response.cookies, 'cUserId')
                or self._cookie_value(session.cookies, 'cUserId')
                or self.cuser_id
            )
            pass_token = (
                self._pass_token_from_value(auth)
                or self._cookie_value(response.cookies, 'passToken')
                or self._cookie_value(sts_response.cookies, 'passToken')
                or self._cookie_value(session.cookies, 'passToken')
                or self.pass_token
            )
            if not isinstance(pass_token, str) or not pass_token.strip():
                return None
            cookie_updates = {}
            for source in (response.cookies, sts_response.cookies, session.cookies):
                cookie_updates.update(self._cookie_dict(source))
            previous_session = getattr(self, 'session', None)
            self.session = session
            self.cookies.update(cookie_updates)
            self.user_id = str(user_id)
            self.cuser_id = cuser_id
            self.ssecurity = ssecurity
            self.pass_token = pass_token.strip()
            self.service_token = service_token
            self.async_session = None
            committed = True
            if previous_session is not session:
                try:
                    previous_session.close()
                except Exception:
                    pass
            return True
        except Exception:
            _LOGGER.debug('Xiaomi micoapi passToken refresh failed unexpectedly', exc_info=True)
            return False
        finally:
            if not committed:
                try:
                    session.close()
                except Exception:
                    pass

    async def async_refresh_micoapi_with_pass_token(self, observed_token=None, force=False):
        """Try to renew micoapi credentials and persist only its Store."""
        if self.sid != CloudSid.MICOAPI:
            return False
        lock = getattr(self, '_refresh_lock', None)
        if lock is None:
            lock = self._refresh_lock = asyncio.Lock()
        async with lock:
            if (
                observed_token
                and self.service_token
                and self.service_token != observed_token
            ):
                return True
            now = time.monotonic()
            last_refresh_at = getattr(self, '_last_refresh_at', 0)
            last_refresh_result = getattr(self, '_last_refresh_result', None)
            last_refresh_persisted = getattr(self, '_last_refresh_persisted', False)
            if (
                not force
                and last_refresh_at
                and now - last_refresh_at < 600
                and (last_refresh_result is not True or self.service_token)
            ):
                if last_refresh_result is True and not last_refresh_persisted:
                    try:
                        await self._async_save_auth()
                        self._last_refresh_persisted = True
                    except Exception:
                        _LOGGER.debug('Failed to persist refreshed micoapi auth state', exc_info=True)
                return last_refresh_result
            self._last_refresh_at = now
            self._last_refresh_persisted = False
            previous_async_session = self.async_session
            result = await self.hass.async_add_executor_job(
                self._refresh_micoapi_with_pass_token,
            )
            self._last_refresh_result = result
            if result is True:
                if previous_async_session is not None and not getattr(previous_async_session, 'closed', True):
                    try:
                        await previous_async_session.close()
                    except Exception:
                        _LOGGER.debug('Failed to close expired micoapi API session', exc_info=True)
                try:
                    await self._async_save_auth()
                    self._last_refresh_persisted = True
                except Exception:
                    _LOGGER.warning('Failed to persist refreshed micoapi auth state')
            return result

    @staticmethod
    async def from_token(hass, config: dict, login=None, *, hass_entry=None):
        mic = await hass.async_add_executor_job(
            MiotCloud,
            hass,
            config.get(CONF_USERNAME),
            config.get(CONF_PASSWORD),
            config.get('server_country'),
            config.get('sid'),
            hass_entry,
        )
        mic.user_id = str(config.get('user_id') or '')
        credentials_changed = False
        if a := hass.data[DOMAIN].get('sessions', {}).get(mic.unique_id):
            mic = copy(a)
            # A client's challenge and response cookies must not mutate its cache owner.
            mic.attrs = copy(a.attrs)
            mic.cookies = copy(a.cookies)
            if hass_entry is not None:
                mic.hass_entry = hass_entry
            old_username = mic.username
            old_password = mic.password
            mic.merger_config(config)
            credentials_changed = (
                old_username != mic.username or old_password != mic.password
            )

        # Store is the source of truth for rotating authentication fields. Do
        # not mutate the ConfigEntry-derived dictionary: passToken must never
        # be written back as an entry option and old callers may reuse it.
        stored = await mic.async_stored_auth(save=False)
        if not isinstance(stored, dict):
            stored = {}
        auth = dict(config)
        if not credentials_changed:
            for key in (
                'user_id',
                'service_token',
                'ssecurity',
                'device_id',
            ):
                value = stored.get(key)
                if value not in (None, ''):
                    auth[key] = value
            if mic.sid in (CloudSid.XIAOMIIO, CloudSid.MICOAPI):
                value = stored.get(CONF_PASS_TOKEN) or stored.get('passToken')
                if value not in (None, ''):
                    auth[CONF_PASS_TOKEN] = value

        user_id = auth.get('user_id')
        if user_id not in (None, ''):
            mic.user_id = str(user_id)
        previous_service_token = mic.service_token
        previous_ssecurity = mic.ssecurity
        service_token = auth.get('service_token')
        if credentials_changed:
            mic.service_token = service_token or None
        elif service_token not in (None, ''):
            mic.service_token = service_token
        ssecurity = auth.get('ssecurity')
        if credentials_changed:
            mic.ssecurity = ssecurity or None
        elif ssecurity not in (None, ''):
            mic.ssecurity = ssecurity
        if (
            previous_service_token != mic.service_token
            or previous_ssecurity != mic.ssecurity
        ):
            mic.async_session = None
        if mic.sid in (CloudSid.XIAOMIIO, CloudSid.MICOAPI):
            pass_token = auth.get(CONF_PASS_TOKEN) or auth.get('passToken')
            if pass_token not in (None, ''):
                mic.pass_token = pass_token
        did = auth.get('device_id') or ''
        if did and len(did) <= 32:
            mic.client_id = did
            mic.useragent = UA % did
        if login is None:
            if not mic.service_token:
                login = True
        if login:
            await mic.async_login()
        elif mic.hass_entry is None:
            hass.data[DOMAIN]['sessions'][mic.unique_id] = mic
        return mic

    def merger_config(self, config: dict, changed=None):
        if self.username != config.get(CONF_USERNAME):
            self.username = config.get(CONF_USERNAME)
            changed = True
        if self.password != config.get(CONF_PASSWORD):
            self.password = config.get(CONF_PASSWORD)
            changed = True
        if changed:
            self.async_session = None
            self.service_token = None
            self.ssecurity = None
            self.pass_token = None
            self.cookies = {}
            self.attrs = {}
            self._last_refresh_at = 0
            self._last_refresh_result = None
            self._last_refresh_persisted = False
        return self

    async def async_change_sid(self, sid: str, login=None):
        config = {
            **self.to_config(),
            'sid': sid,
            'service_token': None,
            'ssecurity': None,
        }
        mic = await self.from_token(
            self.hass, config, login, hass_entry=self.hass_entry,
        )
        return mic

    async def async_stored_auth(self, uid=None, save=False, remove=False):
        if not uid:
            uid = self.user_id or self.username
        fnm = f'xiaomi_miot/auth-{uid}-{self.default_server}.json'
        if self.sid != 'xiaomiio':
            fnm = fnm.replace('.json', f'-{self.sid}.json')
        store = Store(self.hass, 1, fnm)
        if remove:
            await store.async_remove()
        try:
            old = await store.async_load() or {}
        except ValueError:
            if not remove:
                await store.async_remove()
            old = {}
        if save:
            if self.sid in (CloudSid.XIAOMIIO, CloudSid.MICOAPI):
                self._capture_pass_token(cookies=self.cookies)
            cfg = self.to_auth_config()
            cfg.pop(CONF_PASSWORD, None)
            if (
                self.sid in (CloudSid.XIAOMIIO, CloudSid.MICOAPI)
                and not cfg.get(CONF_PASS_TOKEN)
                and (old.get(CONF_PASS_TOKEN) or old.get('passToken'))
            ):
                cfg[CONF_PASS_TOKEN] = old.get(CONF_PASS_TOKEN) or old.get('passToken')
            if cfg.get('service_token') == old.get('service_token'):
                cfg['update_at'] = old.get('update_at')
            else:
                cfg['update_at'] = f'{datetime.fromtimestamp(int(time.time()))}'
            await store.async_save(cfg)
            _LOGGER.debug(
                'Xiaomi auth Store saved sid=%s pass_token_present=%s',
                self.sid,
                bool(cfg.get(CONF_PASS_TOKEN) or cfg.get('passToken')),
            )
            return cfg
        return old

    def api_session(self, **kwargs):
        if not self.service_token or not self.user_id:
            raise MiCloudException('Cannot execute request. service token or userId missing. Make sure to login.')

        if kwargs.get('async'):
            session = self.async_session
            if not session or session.closed:
                session = async_create_clientsession(
                    self.hass,
                    headers=self.api_headers(),
                    cookies=self.api_cookies(),
                )
                self.async_session = session
        else:
            session = requests.Session()
            session.headers.update(self.api_headers())
            session.cookies.update(self.api_cookies())
        return session

    def api_headers(self):
        return {
            'X-XIAOMI-PROTOCAL-FLAG-CLI': 'PROTOCAL-HTTP2',
            'Content-Type': 'application/x-www-form-urlencoded',
            'User-Agent': self.useragent,
        }

    def api_cookies(self):
        return {
            'userId': str(self.user_id),
            'yetAnotherServiceToken': self.service_token,
            'serviceToken': self.service_token,
            'locale': str(self.locale),
            'timezone': str(self.timezone),
            'is_daylight': str(time.daylight),
            'dst_offset': str(time.localtime().tm_isdst * 60 * 60 * 1000),
            'channel': 'MI_APP_STORE',
        }

    def request(self, url, params, **kwargs):
        self.session = self.api_session()
        timeout = kwargs.get('timeout', self.http_timeout)
        try:
            nonce = miutils.gen_nonce()
            signed_nonce = self.signed_nonce(nonce)
            signature = miutils.gen_signature(url.replace('/app/', '/'), signed_nonce, nonce, params)
            post_data = {
                'signature': signature,
                '_nonce': nonce,
                'data': params['data'],
            }
            response = self.session.post(url, data=post_data, timeout=timeout)
            if response.status_code == 401 and self.sid in (CloudSid.XIAOMIIO, CloudSid.MICOAPI):
                return json.dumps({
                    'code': 3,
                    'message': 'SERVICETOKEN_EXPIRED',
                })
            if response.status_code >= 500 or response.status_code == 429:
                return None
            return response.text
        except requests.exceptions.HTTPError as exc:
            _LOGGER.error(
                'Error while executing request to %s: %s',
                self._safe_path(url),
                type(exc).__name__,
            )
        except MiCloudException as exc:
            _LOGGER.error(
                'Error while decrypting response of request to %s: %s',
                self._safe_path(url),
                type(exc).__name__,
            )

    async def async_request_rc4_api(self, api, params: dict, method='POST', **kwargs):
        url = self.get_api_url(api)
        session = self.api_session(**{'async': True})
        timeout = aiohttp.ClientTimeout(total=kwargs.get('timeout', self.http_timeout))
        headers = {
            'MIOT-ENCRYPT-ALGORITHM': 'ENCRYPT-RC4',
            'Accept-Encoding': 'identity',
        }
        params = self.rc4_params(method, url, params)
        if method == 'GET':
            response = await session.get(url, params=params, timeout=timeout, headers=headers)
        else:
            response = await session.post(url, data=params, timeout=timeout, headers=headers)
        rsp = await response.text()
        response_status = getattr(response, 'status', None)
        if response_status == 401 and self.sid in (CloudSid.XIAOMIIO, CloudSid.MICOAPI):
            return json.dumps({
                'code': 3,
                'message': 'SERVICETOKEN_EXPIRED',
            })
        if response_status == 429 or (
            isinstance(response_status, int) and response_status >= 500
        ):
            return None
        if not rsp or 'error' in rsp or 'invalid' in rsp:
            _LOGGER.warning(
                'Error while executing request to %s (status=%s)',
                self._safe_path(url),
                getattr(response, 'status', None),
            )
        elif 'message' not in rsp:
            try:
                signed_nonce = self.signed_nonce(params['_nonce'])
                rsp = MiotCloud.decrypt_data(signed_nonce, rsp)
            except ValueError:
                _LOGGER.warning('Error while decrypting response of request to %s', self._safe_path(url))
        return rsp

    def request_raw(self, url, data=None, method='GET', **kwargs):
        self.session = self.api_session()
        url = self.get_api_url(url)
        kwargs.setdefault('params' if method == 'GET' else 'data', data)
        kwargs.setdefault('timeout', self.http_timeout)
        try:
            response = self.session.request(method, url, **kwargs)
            if response.status_code == 401:
                if self.sid in (CloudSid.XIAOMIIO, CloudSid.MICOAPI):
                    return json.dumps({
                        'code': 3,
                        'message': 'SERVICETOKEN_EXPIRED',
                    })
                self._logout()
                _LOGGER.warning('Unauthorized while executing request to %s, logged out.', self._safe_path(url))
            if response.status_code >= 500 or response.status_code == 429:
                return None
            rsp = response.text
            if not rsp or 'error' in rsp or 'invalid' in rsp:
                log = _LOGGER.info if 'remote/ubus' in url else _LOGGER.warning
                log(
                    'Error while executing request to %s (status=%s)',
                    self._safe_path(url),
                    response.status_code,
                )
            return rsp
        except requests.exceptions.RequestException as exc:
            _LOGGER.warning(
                'Error while executing request to %s: %s',
                self._safe_path(url),
                type(exc).__name__,
            )
        return None

    def get_api_by_host(self, host, api=''):
        srv = self.default_server.lower()
        if srv and srv != 'cn':
            host = f'{srv}.{host}'
        api = str(api).lstrip('/')
        return f'https://{host}/{api}'

    def get_api_url(self, api):
        if api[:6] == 'https:' or api[:5] == 'http:':
            url = api
        else:
            api = str(api).lstrip('/')
            url = self._get_api_url(self.default_server) + '/' + api
        return url

    def rc4_params(self, method, url, params: dict):
        nonce = miutils.gen_nonce()
        signed_nonce = self.signed_nonce(nonce)
        params['rc4_hash__'] = MiotCloud.sha1_sign(method, url, params, signed_nonce)
        for k, v in params.items():
            params[k] = MiotCloud.encrypt_data(signed_nonce, v)
        params.update({
            'signature': MiotCloud.sha1_sign(method, url, params, signed_nonce),
            'ssecurity': self.ssecurity,
            '_nonce': nonce,
        })
        return params

    def signed_nonce(self, nonce):
        return miutils.signed_nonce(str(self.ssecurity), nonce)

    @staticmethod
    def json_encode(data):
        return json.dumps(data, separators=(',', ':'))

    @staticmethod
    def sha1_sign(method, url, dat: dict, nonce):
        path = parse.urlparse(url).path
        if path[:5] == '/app/':
            path = path[4:]
        arr = [str(method).upper(), path]
        for k, v in dat.items():
            arr.append(f'{k}={v}')
        arr.append(nonce)
        raw = hashlib.sha1('&'.join(arr).encode('utf-8')).digest()
        return base64.b64encode(raw).decode()

    @staticmethod
    def encrypt_data(pwd, data):
        return base64.b64encode(RC4(base64.b64decode(pwd)).init1024().crypt(data)).decode()

    @staticmethod
    def decrypt_data(pwd, data):
        return RC4(base64.b64decode(pwd)).init1024().crypt(base64.b64decode(data))

    @staticmethod
    def all_clouds(hass):
        cls = {}
        for k, v in hass.data[DOMAIN].items():
            if isinstance(v, dict):
                v = v.get(CONF_XIAOMI_CLOUD)
            if isinstance(v, MiotCloud):
                cls[v.unique_id] = v
        return list(cls.values())

    @staticmethod
    def get_random_string(length):
        seq = string.ascii_uppercase + string.digits
        return ''.join((random.choice(seq) for _ in range(length)))


class MiCloudNeedVerify(MiCloudException):
    url = None

    def with_url(self, url):
        self.url = url
        return self
