"""The versioned, Home Assistant-facing JSON client. No provider dependency."""

import json
import math
import re
import ssl
from dataclasses import dataclass, field
from time import time

import aiohttp
from yarl import URL

VERSION = 1
MAX_AGE = 90
ALIAS = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")
TOKEN = re.compile(r"[A-Za-z0-9_-]{43,128}")
ALARM_STATES = ("DISARMED", "ARMED_AWAY", "ARMED_HOME")
MAX_REPLY = 256 * 1024
NUMERIC_SENSOR_KINDS = ("temperature", "humidity", "camera-capture")
BINARY_SENSOR_KINDS = ("door", "window", "opening", "unlocked", "connectivity", "camera-configured")
DEVICE_KEY = re.compile(r"[a-f0-9]{24}")
REASONS = {
    "unauthorized": "local_denied",
    "unknown_route": "local_denied",
    "policy_denied": "local_denied",
    "arm_pin_required": "local_denied",
    "policy_changed": "local_denied",
    "awaiting_reconciliation": "unconfirmed",
    "provider_rejected": "provider_denied",
    "verisure_rejected": "provider_denied",
    "alarm_not_disarmed": "local_denied",
    "plug_write_safety_unverified": "safety_veto",
    "plug_identity_unverified": "safety_veto",
    "plug_write_not_ready": "safety_veto",
    "busy": "busy",
    "arm_cooldown": "cooldown",
    "plug_cooldown": "cooldown",
    "verisure_backoff": "unavailable",
    "verisure_unavailable": "unavailable",
    "verisure_enrollment_required": "unavailable",
    "verisure_authentication_failed": "unavailable",
    "command_state_unavailable": "unavailable",
    "incomplete_request": "unavailable",
    "internal_error": "unavailable",
    "plug_unavailable": "unavailable",
    "plug_state_unknown": "unavailable",
    "alarm_state_unknown": "unavailable",
    "verisure_response_invalid": "unavailable",
    "verisure_response_too_large": "unavailable",
    "verisure_http_error": "unavailable",
    "command_unconfirmed": "unconfirmed",
    "arm_command_unconfirmed": "unconfirmed",
    "plug_command_unconfirmed": "unconfirmed",
    "observation_required": "unavailable",
    "connection_failed": "unavailable",
    "certificate_invalid": "unavailable",
    "protocol_mismatch": "unavailable",
    "unexpected_response": "unavailable",
}


class ShimError(Exception):
    def __init__(self, reason, retry_after=None, *, before_write=False):
        self.reason = reason
        self.category = REASONS[reason]
        self.retry_after = retry_after
        self.before_write = before_write
        super().__init__(reason)


def origin(value):
    try:
        url = URL(value)
        if (
            url.scheme != "https"
            or not url.host
            or url.raw_user is not None
            or url.raw_password is not None
            or url.raw_path not in ("", "/")
            or url.query_string
            or url.fragment
            or "?" in value
            or "#" in value
        ):
            raise ValueError
        return str(url.origin())
    except (ValueError, TypeError):
        raise ValueError("An HTTPS origin is required") from None


def tls_context(certificate):
    return ssl.create_default_context(cadata=certificate or None)


@dataclass(frozen=True)
class Plug:
    on: bool
    off: bool


@dataclass(frozen=True)
class Capabilities:
    arm_mode: str | None
    plugs: dict[str, Plug]
    revision: str | None = None
    arm_pin_required: bool = False
    cached_state: bool = False

    def allows(self, alias, action):
        if alias is None:
            return action == "arm" and self.arm_mode is not None
        policy = self.plugs.get(alias)
        return policy is not None and (
            action == "on" and policy.on or action == "off" and policy.off
        )


@dataclass(frozen=True)
class Observation:
    availability: str
    state: str | bool | None
    observed_at: float | None
    write_ready: bool

    @property
    def fresh(self):
        return (
            self.observed_at is not None and -5 <= time() - self.observed_at <= MAX_AGE
        )


@dataclass(frozen=True)
class SensorReading:
    kind: str
    device: str
    name: str
    value: float | bool | None
    observed_at: float | None
    reported_at: float | None

    @property
    def fresh(self):
        return self.observed_at is not None and -5 <= time() - self.observed_at <= MAX_AGE


@dataclass(frozen=True)
class Snapshot:
    alarm: Observation
    plugs: dict[str, Observation]
    retry_after: int | None
    sensors: dict[str, SensorReading] = field(default_factory=dict)

    def observation(self, alias):
        return self.alarm if alias is None else self.plugs.get(alias)


def _version(data):
    if (
        not isinstance(data, dict)
        or type(data.get("version")) is not int
        or data["version"] != VERSION
    ):
        raise ShimError("protocol_mismatch")


def parse_capabilities(data):
    _version(data)
    alarm, plugs = data.get("alarm"), data.get("plugs")
    if (
        not isinstance(alarm, dict)
        or alarm.get("state_type") != "arm_state"
        or "arm_mode" not in alarm
        or alarm["arm_mode"] not in (None, "home", "away")
        or type(alarm.get("pin_required", False)) is not bool
        or (alarm.get("pin_required") and alarm["arm_mode"] is None)
        or not isinstance(plugs, dict)
        or type(data.get("cached_state", False)) is not bool
    ):
        raise ShimError("protocol_mismatch")
    policies = {}
    for alias, item in plugs.items():
        if (
            not ALIAS.fullmatch(alias)
            or not isinstance(item, dict)
            or item.get("state_type") != "boolean"
            or type(item.get("on")) is not bool
            or type(item.get("off")) is not bool
        ):
            raise ShimError("protocol_mismatch")
        policies[alias] = Plug(item["on"], item["off"])
    revision = data.get("policy_revision")
    if revision is not None and (not isinstance(revision, str) or not re.fullmatch(r"[a-f0-9]{64}", revision)):
        raise ShimError("protocol_mismatch")
    return Capabilities(
        alarm["arm_mode"], policies, revision, alarm.get("pin_required", False),
        data.get("cached_state", False),
    )


def _observation(data, alarm=False):
    if (
        not isinstance(data, dict)
        or not {"availability", "state", "observed_at", "write_ready"} <= data.keys()
    ):
        raise ShimError("protocol_mismatch")
    availability, state, stamp, ready = (
        data[key] for key in ("availability", "state", "observed_at", "write_ready")
    )
    if (
        availability not in ("available", "unknown", "unavailable")
        or type(ready) is not bool
    ):
        raise ShimError("protocol_mismatch")
    if availability == "unavailable":
        valid = state is None and stamp is None and not ready
    else:
        valid = (
            type(stamp) in (float, int) and 0 < stamp < 1e12 and math.isfinite(stamp)
        )
        if availability == "available":
            valid = valid and (state in ALARM_STATES if alarm else type(state) is bool)
        else:
            valid = valid and state is None and not ready
    if not valid:
        raise ShimError("protocol_mismatch")
    return Observation(availability, state, stamp, ready)


def _sensor_readings(items):
    if not isinstance(items, dict):
        return {}
    result = {}
    for key, row in items.items():
        if not isinstance(row, dict):
            continue
        kind, device, name = (row.get(field) for field in ("kind", "device", "name"))
        if (
            not isinstance(device, str) or not DEVICE_KEY.fullmatch(device)
            or not isinstance(name, str) or not 1 <= len(name) <= 80
            or key != f"{kind}-{device}"
            or kind not in NUMERIC_SENSOR_KINDS + BINARY_SENSOR_KINDS
        ):
            continue
        value, observed, reported = (
            row.get(field) for field in ("value", "observed_at", "reported_at")
        )
        stamps = (observed, reported)
        if any(stamp is not None and (
            type(stamp) not in (int, float) or not 0 < stamp < 253402300800
        ) for stamp in stamps):
            continue
        if value is not None and (
            (kind in BINARY_SENSOR_KINDS and type(value) is not bool)
            or (kind in NUMERIC_SENSOR_KINDS and (
                type(value) not in (int, float) or not -100 <= value < 253402300800
            ))
        ):
            continue
        if kind == "camera-capture" and value is not None and value <= 0:
            continue
        result[key] = SensorReading(kind, device, name, value, observed, reported)
    return result


def parse_snapshot(data, capabilities):
    _version(data)
    plugs = data.get("plugs")
    if not isinstance(plugs, dict) or plugs.keys() != capabilities.plugs.keys():
        raise ShimError("protocol_mismatch")
    retry = data.get("retry_after")
    if retry is not None and (type(retry) is not int or not 1 <= retry <= 3600):
        raise ShimError("protocol_mismatch")
    return Snapshot(
        _observation(data.get("alarm"), alarm=True),
        {alias: _observation(item) for alias, item in plugs.items()},
        retry,
        _sensor_readings(data.get("sensors", {})),
    )


def _retry_after(value):
    return (
        min(int(value), 3600)
        if value and value.isascii() and value.isdecimal() and len(value) < 10
        else None
    )


class ShimClient:
    def __init__(self, session, url, token, tls):
        self._session = session
        self._origin = origin(url)
        if not isinstance(token, str) or not TOKEN.fullmatch(token):
            raise ValueError("Invalid shim token")
        self._token = token
        self._tls = tls

    async def _request(self, method, path, *, revision=None, pin=None):
        writing = method == "POST"
        headers = {"Authorization": f"Bearer {self._token}"}
        if revision is not None:
            headers["If-Match"] = f'"{revision}"'
        if pin is not None:
            headers["X-Verisure-Arm-Pin"] = pin
        try:
            async with self._session.request(
                method,
                self._origin + path,
                headers=headers,
                ssl=self._tls,
                allow_redirects=False,
                timeout=aiohttp.ClientTimeout(total=50 if writing else 30),
            ) as response:
                delay = _retry_after(response.headers.get("Retry-After"))
                if 300 <= response.status < 400:
                    raise ShimError(
                        "command_unconfirmed" if writing else "protocol_mismatch"
                    )
                body = bytearray()
                async for chunk in response.content.iter_chunked(8192):
                    body.extend(chunk)
                    if len(body) > MAX_REPLY:
                        raise ShimError(
                            "command_unconfirmed" if writing else "unexpected_response",
                            delay,
                        )
                try:
                    payload = json.loads(body)
                except (ValueError, UnicodeError, RecursionError):
                    payload = None
                if response.status == 200 and isinstance(payload, dict):
                    return payload
                reason = payload.get("error") if isinstance(payload, dict) else None
                if response.status == 401:
                    raise ShimError("unauthorized")
                if response.status == 404:
                    raise ShimError("unknown_route" if writing else "protocol_mismatch")
                if isinstance(reason, str) and reason in REASONS:
                    before_write = writing and payload.get("before_write") is True
                    # Older shims also used verisure_backoff for throttling
                    # after submission. Do not retain the old switch state.
                    if writing and not before_write and reason in (
                        "verisure_backoff", "incomplete_request", "internal_error",
                    ):
                        raise ShimError("command_unconfirmed", delay)
                    raise ShimError(reason, delay, before_write=before_write)
                if response.status in (429, 503) and not writing:
                    raise ShimError("busy", delay or 30)
                raise ShimError(
                    "command_unconfirmed" if writing else "unexpected_response", delay
                )
        except aiohttp.ClientSSLError:
            raise ShimError("certificate_invalid") from None
        except aiohttp.ClientConnectorError:
            raise ShimError("connection_failed") from None
        except (aiohttp.ClientError, TimeoutError):
            raise ShimError(
                "command_unconfirmed" if writing else "connection_failed"
            ) from None

    async def capabilities(self):
        return parse_capabilities(await self._request("GET", "/v1/capabilities"))

    async def snapshot(self, capabilities):
        return parse_snapshot(await self._request("GET", "/v1/state"), capabilities)

    async def command(self, capabilities, alias, action, *, pin=None):
        if not capabilities.allows(alias, action):
            raise ShimError("policy_denied")
        path = "/v1/alarm/arm" if alias is None else f"/v1/plugs/{alias}/{action}"
        if capabilities.revision is None:
            raise ShimError("policy_changed")
        if alias is None and capabilities.arm_pin_required:
            if not isinstance(pin, str) or not re.fullmatch(r"[0-9]{4,8}", pin):
                raise ShimError("arm_pin_required")
        elif pin is not None:
            raise ShimError("policy_denied")
        payload = await self._request("POST", path, revision=capabilities.revision, pin=pin)
        if alias is None:
            target = f"ARMED_{capabilities.arm_mode.upper()}"
            confirmed = payload.get("state") == target
        else:
            confirmed = payload.get("on") is (action == "on")
        if not confirmed or type(payload.get("changed")) is not bool:
            raise ShimError("command_unconfirmed")
        return payload["state"] if alias is None else payload["on"]
