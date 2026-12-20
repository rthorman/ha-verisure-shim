"""Verisure operations exposed through the shim."""

import json
import logging
import os
import tempfile
import secrets
from contextlib import contextmanager
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from hashlib import scrypt
from hmac import compare_digest
from http.cookiejar import Cookie
from pathlib import Path
from time import monotonic, sleep, time

import requests
from urllib3.util import Timeout
from urllib3.exceptions import HTTPError, ReadTimeoutError
from verisure import AuthenticationError, Error, LoginError, RateLimitError, Session
from verisure.session import _response_signals_rate_limit

from .state import save_json

# The SDK logs raw cloud replies from child loggers such as verisure.session.
# Stop that whole namespace before it reaches the root handlers.
_sdk_logger = logging.getLogger("verisure")
_sdk_logger.addHandler(logging.NullHandler())
_sdk_logger.propagate = False
DISARMED = "DISARMED"
OBSERVATION_MAX_AGE = 90
SNAPSHOT_BUDGET = 25
SNAPSHOT_READ_TIMEOUT = 15
SNAPSHOT_MAX_REPLY = 256 * 1024
PLUG_COOLDOWN_SECONDS = 15
ARM_TARGETS = {
    "away": ("ARMED_AWAY", "armStateArmAway"),
    "home": ("ARMED_HOME", "armStateArmHome"),
}


class CommandError(Exception):
    """A safe error code to share with Home Assistant."""

    def __init__(self, status, code, retry_after=None):
        super().__init__(code)
        self.status = status
        self.code = code
        self.retry_after = retry_after


def retry_after(value):
    if not value:
        return None
    if value.isascii() and value.isdecimal() and len(value) <= 9:
        return int(value)
    try:
        delay = parsedate_to_datetime(value) - datetime.now(timezone.utc)
    except (TypeError, ValueError, OverflowError):
        return None
    return max(0, int(delay.total_seconds()) + 1)


def data_from(response):
    """Accept the single-operation response forms used by vsure."""
    if isinstance(response, list) and len(response) == 1:
        response = response[0]
    if not isinstance(response, dict) or response.get("errors"):
        raise CommandError(502, "verisure_rejected")
    data = response.get("data")
    if not isinstance(data, dict):
        raise CommandError(502, "verisure_response_invalid")
    return data


def record(parent, key):
    value = parent.get(key) if isinstance(parent, dict) else None
    if not isinstance(value, dict):
        raise CommandError(502, "verisure_response_invalid")
    return value


def field_from(parent, key):
    value = parent.get(key) if isinstance(parent, dict) else None
    if not isinstance(value, str) or not value:
        raise CommandError(502, "verisure_response_invalid")
    return value


class CloudSession(Session):
    """Pin mutations to a single attempt using the active vsure session."""

    @staticmethod
    def _send(method, url, **kwargs):
        # The vsure cookie jar remains the sole session state used across requests.
        with requests.Session() as transport:
            transport.trust_env = False
            kwargs["allow_redirects"] = False
            return transport.request(method, url, **kwargs)

    def _wrap_request(self, function):
        # Use the same TLS policy for enrollment, reads and session refresh.
        method = function.__name__.upper()

        def send(url, **kwargs):
            return self._send(method, url, **kwargs)

        return super()._wrap_request(send)

    def _load_cookie_file_into_memory(self):
        # The pinned SDK writes a scratch pickle while authenticating. Our
        # only restore path is a validated, account-bound JSON cookie jar.
        enrolled = getattr(self, "_enrolled_cookies", None)
        if enrolled is None:
            raise LoginError("No enrolled session")
        self._cookies = enrolled.copy()

    def read_snapshot(self, *operations):
        """Fetch one site's read-only batch with bounded failover and response size."""
        deadline = monotonic() + SNAPSHOT_BUDGET
        failure = CommandError(502, "verisure_unavailable")
        for origin in tuple(self._base_urls):
            remaining = deadline - monotonic()
            if remaining <= 0:
                break
            try:
                with self._send(
                    "POST", origin + "/graphql",
                    headers={"APPLICATION_ID": "PS_PYTHON", "Accept": "application/json",
                             "Accept-Encoding": "identity"},
                    cookies=self._cookies, data=json.dumps(operations), stream=True,
                    timeout=Timeout(total=remaining, connect=5, read=SNAPSHOT_READ_TIMEOUT),
                ) as response:
                    delay = retry_after(response.headers.get("Retry-After"))
                    if response.status_code == 429 or (response.status_code == 503 and delay is not None):
                        raise CommandError(503, "verisure_backoff", delay)
                    if response.status_code < 400 and response.status_code != 200:
                        raise CommandError(502, "verisure_http_error")
                    if response.headers.get("Content-Encoding", "identity").lower() != "identity":
                        raise CommandError(502, "verisure_response_invalid")
                    body = bytearray()
                    # Check the shared deadline between reads, including for a
                    # response that trickles in without hitting the idle timeout.
                    while monotonic() < deadline:
                        chunk = response.raw.read1(8192, decode_content=False)
                        if not chunk:
                            break
                        if len(body) + len(chunk) > SNAPSHOT_MAX_REPLY:
                            raise CommandError(502, "verisure_response_too_large")
                        body.extend(chunk)
                    if monotonic() >= deadline:
                        raise CommandError(502, "verisure_read_timeout")
                    if response.status_code != 200:
                        if _response_signals_rate_limit(body.decode(errors="replace")):
                            raise CommandError(503, "verisure_backoff", delay)
                        if response.status_code in (401, 403):
                            raise CommandError(503, "verisure_authentication_failed")
                        if response.status_code >= 500:
                            failure = CommandError(502, "verisure_http_5xx")
                            continue
                        raise CommandError(502, "verisure_http_error")
                    try:
                        reply = json.loads(body)
                    except (ValueError, UnicodeError, RecursionError):
                        raise CommandError(502, "verisure_response_invalid") from None
            except (requests.Timeout, TimeoutError, ReadTimeoutError):
                failure = CommandError(502, "verisure_read_timeout")
                continue
            except (requests.RequestException, HTTPError, OSError):
                failure = CommandError(502, "verisure_transport_error")
                continue
            except CommandError as error:
                if error.code == "verisure_read_timeout":
                    failure = error
                    continue
                raise
            if not isinstance(reply, list) or len(reply) != len(operations):
                raise CommandError(502, "verisure_response_invalid")
            if all(isinstance(item, dict) and item.get("errors") and "SYS_00004" in json.dumps(item["errors"])
                   for item in reply):
                failure = CommandError(502, "verisure_unavailable")
                continue
            self._base_urls.remove(origin)
            self._base_urls.insert(0, origin)
            return reply, delay
        raise failure

    def mutate_once(self, operation):
        # vsure 2.10.2 retries requests on transport errors and 5xx. Keep its
        # failover for reads, but never resend an ambiguous mutation.
        url = self._base_urls[0] + "/graphql"
        arming = operation.get("operationName") in ("armAway", "armHome")
        timeout = (2, 12) if arming else self._request_timeout
        try:
            response = self._send(
                "POST", url,
                headers={"APPLICATION_ID": "PS_PYTHON", "Accept": "application/json"},
                cookies=self._cookies,
                data=json.dumps([operation]),
                timeout=timeout,
            )
        except requests.RequestException:
            raise CommandError(502, "command_unconfirmed") from None
        if response.status_code == 429:
            raise RateLimitError("Verisure throttled the command")
        if response.status_code in (401, 403):
            raise CommandError(403, "provider_rejected")
        if response.status_code != 200:
            raise CommandError(502, "command_unconfirmed")
        try:
            reply = response.json()
        except ValueError:
            raise CommandError(502, "command_unconfirmed") from None
        envelope = reply[0] if isinstance(reply, list) and len(reply) == 1 else reply
        if arming and isinstance(envelope, dict) and isinstance(data := envelope.get("data"), dict):
            key = "armStateArmAway" if operation["operationName"] == "armAway" else "armStateArmHome"
            if isinstance(data.get(key), str) and data[key]:
                # The transaction can be read back even if this response has warnings.
                return data
        # GraphQL errors can be emitted after a resolver has acted. An error
        # envelope alone does not establish that the write was rejected.
        try:
            return data_from(reply)
        except CommandError:
            raise CommandError(502, "command_unconfirmed") from None


class VerisureAccount:
    """Own the trusted-device session and cloud backoff for one account."""

    def __init__(self, config, cookie_path, session=None):
        self.config = config
        self.cookie_path = cookie_path
        self.session = (
            session
            if session is not None
            else CloudSession(
                config.username,
                config.password,
                cookie_file_name=str(cookie_path),
                request_timeout=(2, 4),
            )
        )
        self.last_refresh = None
        self.backoff_until = 0.0
        self._snapshot_backoff = 60

    def defer_snapshot(self, error):
        if error.code not in ("verisure_backoff", "verisure_authentication_failed"):
            return
        if error.code == "verisure_authentication_failed":
            self.last_refresh = None
        self.backoff_until = max(
            self.backoff_until, monotonic() + max(error.retry_after or 0, self._snapshot_backoff)
        )
        self._snapshot_backoff = min(self._snapshot_backoff * 2, 900)

    def reset_snapshot_backoff(self):
        self._snapshot_backoff = 60

    def _credential_binding(self, salt):
        identity = json.dumps([self.config.username, self.config.password]).encode()
        return scrypt(identity, salt=salt, n=2**14, r=8, p=1).hex()

    def _load_session(self):
        try:
            if self.cookie_path.stat().st_size > 65536:
                raise ValueError
            record = json.loads(self.cookie_path.read_text())
            salt = bytes.fromhex(record["salt"])
            if len(salt) != 16 or not compare_digest(
                record["account"], self._credential_binding(salt)
            ):
                raise ValueError
            cookies = requests.cookies.RequestsCookieJar()
            for item in record["cookies"]:
                cookies.set_cookie(Cookie(**item))
            return salt, cookies
        except (OSError, KeyError, TypeError, ValueError):
            raise CommandError(503, "verisure_enrollment_required") from None

    @contextmanager
    def stage_session(self, *, enrolling=False):
        if enrolling:
            salt, cookies = secrets.token_bytes(16), None
        else:
            salt, cookies = self._load_session()
        previous = self.session._cookies
        self.session._enrolled_cookies = cookies
        self.session._cookies = cookies.copy() if cookies is not None else None
        with tempfile.TemporaryDirectory(dir=self.cookie_path.parent) as stage:
            self.session._cookie_file_name = str(Path(stage) / "scratch")
            try:
                yield
                cookies = []
                for cookie in self.session._cookies:
                    item = dict(vars(cookie))
                    item["rest"] = item.pop("_rest")
                    cookies.append(item)
                save_json(self.cookie_path, {
                    "salt": salt.hex(), "account": self._credential_binding(salt),
                    "cookies": cookies,
                })
            except BaseException:
                self.session._cookies = previous
                raise
            finally:
                self.session._enrolled_cookies = None
                self.session._cookie_file_name = str(self.cookie_path)

    def enroll(self, read_code):
        with self.stage_session(enrolling=True):
            try:
                reply = self.session.login()
            except LoginError as error:
                if "Multifactor authentication enabled" not in str(error):
                    raise
                self.session.request_mfa()
                reply = self.session.validate_mfa(read_code())
            installations = self.installations(reply)
        self.last_refresh = monotonic()
        return installations

    @staticmethod
    def installations(reply):
        entries = record(data_from(reply), "account").get("installations")
        if not isinstance(entries, list):
            raise CommandError(502, "verisure_response_invalid")
        return [
            {"id": field_from(item, "giid"), "name": item.get("alias")}
            for item in entries
        ]

    def _refresh(self):
        # Refresh only on demand. A trusted-device login can recover a session
        # after a long idle period. Never start an MFA prompt over HTTP.
        if not self.cookie_path.is_file():
            raise CommandError(503, "verisure_enrollment_required")
        self.last_refresh = None
        try:
            with self.stage_session():
                self.session.update_cookie(attempts=1)
        except AuthenticationError:
            with self.stage_session():
                self.installations(self.session.login_cookie())
        self.last_refresh = monotonic()

    def run(self, action):
        """Run one complete operation under the HTTP service's single-flight lock."""
        now = monotonic()
        if now < self.backoff_until:
            raise CommandError(503, "verisure_backoff")
        try:
            if self.last_refresh is None or now - self.last_refresh > 480:
                self._refresh()
            return action()
        except RateLimitError:
            self.backoff_until = monotonic() + 30
            raise CommandError(503, "verisure_backoff") from None
        except LoginError:
            self.last_refresh = None
            self.backoff_until = monotonic() + 30
            raise CommandError(503, "verisure_authentication_failed") from None
        except (Error, OSError, ValueError):
            raise CommandError(502, "verisure_unavailable") from None

class Verisure:
    """Apply one installation's policy using the shared account session."""

    def __init__(self, config, cookie_path=None, session=None, *, account=None, state_directory=None):
        self.config = config
        self.account = account if account is not None else VerisureAccount(
            config, cookie_path, session
        )
        self.session = self.account.session
        self.next_arm = 0.0
        self.next_plug_write = {}
        self.approved = {}
        self.pending_path = state_directory / "pending-writes.json" if state_directory else None
        self.pending = {}
        if self.pending_path and self.pending_path.exists():
            pending = json.loads(self.pending_path.read_text())
            if not isinstance(pending, dict) or any(
                type(deadline) not in (int, float) or not 0 < deadline < 253402300800
                for deadline in pending.values()
            ):
                raise ValueError("Invalid pending writes state")
            self.pending = pending
        from .telemetry import Telemetry

        self.telemetry = Telemetry(config.installation)

    def run(self, action):
        return self.account.run(action)

    def _read(self, operation):
        return record(data_from(self.session.request(operation)), "installation")

    @staticmethod
    def alarm_state(reply):
        state = record(reply, "armState").get("statusType")
        if state not in (DISARMED, "ARMED_AWAY", "ARMED_HOME"):
            raise CommandError(502, "alarm_state_unknown")
        return state

    def alarm(self):
        return {"state": self.alarm_state(self._read(self.session.arm_state(self.config.installation)))}

    def _persist_pending(self, pending):
        if self.pending_path is not None:
            save_json(self.pending_path, pending)
        self.pending = pending

    def _reconcile(self, key):
        # Called only after an authoritative state read. Leave time for a
        # previously submitted provider command to finish before accepting a new one.
        if key in self.pending:
            if time() < self.pending[key]:
                raise CommandError(409, "awaiting_reconciliation")
            self._clear_pending(key)

    def _clear_pending(self, key):
        if key in self.pending:
            self._persist_pending({name: deadline for name, deadline in self.pending.items()
                                   if name != key})

    def _submit(self, key, operation):
        if self.pending_path is not None:
            self._persist_pending({**self.pending, key: time() + 120})
        try:
            return self.session.mutate_once(operation)
        except CommandError as error:
            if error.code == "provider_rejected":
                self._clear_pending(key)
            raise

    def arm(self, pin=None):
        target, result_key = ARM_TARGETS[self.config.arm_mode]
        state = self.alarm()["state"]
        self._reconcile("alarm")
        if state == target:
            return {"state": target, "changed": False}
        if state != DISARMED:
            raise CommandError(409, "alarm_not_disarmed")
        now = monotonic()
        if now < self.next_arm:
            raise CommandError(429, "arm_cooldown")
        self.next_arm = now + 60
        operation = (
            self.session.arm_away
            if self.config.arm_mode == "away"
            else self.session.arm_home
        )
        response = self._submit(
            "alarm", operation(pin if pin is not None else self.config.arm_pin,
                               self.config.installation, force_arm=False)
        )
        transaction = response.get(result_key)
        if not isinstance(transaction, str) or not transaction:
            raise CommandError(502, "arm_command_unconfirmed")

        deadline = monotonic() + 18
        while monotonic() < deadline:
            sleep(1)
            reply = self._confirm(self._read, self.session.poll_arm_state(
                transaction, target, self.config.installation
            ))
            result = reply.get("armStateChangePollResult")
            if (
                result is None
                or isinstance(result, dict)
                and result.get("result") is None
            ):
                continue
            if isinstance(result, dict) and result.get("result") == "OK":
                if self._confirm(self.alarm)["state"] == target:
                    self._clear_pending("alarm")
                    return {"state": target, "changed": True}
                break
            elif isinstance(result, dict) and result.get("result") in ("DENIED", "REJECTED"):
                self._clear_pending("alarm")
                raise CommandError(403, "provider_rejected")
            break
        raise CommandError(502, "arm_command_unconfirmed")

    def _confirm(self, read, *args):
        """A failed read after submission cannot establish the outcome."""
        try:
            return read(*args)
        except RateLimitError:
            self.account.backoff_until = monotonic() + 30
            raise CommandError(503, "command_unconfirmed") from None
        except (CommandError, Error, OSError, ValueError):
            raise CommandError(502, "command_unconfirmed") from None

    def _identity_matches(self, label, device):
        approved = self.approved.get(label)
        return bool(
            approved and approved.get("hazardous") is False
            and isinstance(approved.get("kind"), str) and approved["kind"]
            and device.get("__typename") == approved["kind"]
            and "location" in approved and device.get("area") == approved["location"]
        )

    def _plug_record(self, label):
        reply = self._read(self.session.smartplug(label, self.config.installation))
        plugs = reply.get("smartplugs")
        if not isinstance(plugs, list) or len(plugs) != 1:
            raise CommandError(502, "plug_unavailable")
        plug = plugs[0]
        if record(plug, "device").get("deviceLabel") != label:
            raise CommandError(502, "plug_unavailable")
        state = plug.get("currentState")
        if state not in ("ON", "OFF"):
            raise CommandError(502, "plug_state_unknown")
        return plug

    def plug(self, label):
        return {"on": self._plug_record(label)["currentState"] == "ON"}

    def set_plug(self, label, on):
        plug = self._plug_record(label)
        if plug.get("isHazardous") is not False:
            raise CommandError(403, "plug_write_safety_unverified")
        if not self._identity_matches(label, plug["device"]):
            raise CommandError(403, "plug_identity_unverified")
        self._reconcile(label)
        if (plug["currentState"] == "ON") == on:
            return {"on": on, "changed": False}
        now = monotonic()
        if now < self.next_plug_write.get(label, 0):
            raise CommandError(429, "plug_cooldown")
        self.next_plug_write[label] = now + PLUG_COOLDOWN_SECONDS
        result = self._submit(
            label, self.session.set_smartplug(label, on, self.config.installation)
        )
        if result.get("SmartPlugSetState") is False:
            self._clear_pending(label)
            raise CommandError(403, "provider_rejected")
        if "SmartPlugSetState" not in result:
            raise CommandError(502, "plug_command_unconfirmed")
        for _ in range(4):
            sleep(1)
            if self._confirm(self.plug, label)["on"] == on:
                self._clear_pending(label)
                return {"on": on, "changed": True}
        raise CommandError(502, "plug_command_unconfirmed")

    def inventory(self):
        return self.parse_inventory(self._read(self.session.smartplugs(self.config.installation)))

    @staticmethod
    def parse_inventory(reply):
        plugs = reply.get("smartplugs")
        if not isinstance(plugs, list):
            raise CommandError(502, "verisure_response_invalid")
        inventory = {}
        for plug in plugs:
            device = record(plug, "device")
            label = field_from(device, "deviceLabel")
            if label in inventory:
                raise CommandError(502, "verisure_response_invalid")
            hazardous, state = plug.get("isHazardous"), plug.get("currentState")
            location, kind = device.get("area"), device.get("__typename")
            inventory[label] = {
                "id": label,
                "location": location if isinstance(location, str) else None,
                "kind": kind if isinstance(kind, str) else None,
                "hazardous": hazardous if type(hazardous) is bool else None,
                "state": None if state not in ("ON", "OFF") else state == "ON",
            }
        return list(inventory.values())

    def snapshot(self):
        """Read one site's batch and project the two feeds independently."""
        status = {"alarm": unavailable(), "plugs": {alias: unavailable() for alias in self.config.plugs}}
        if monotonic() < self.account.backoff_until:
            return status, {"batch": "verisure_backoff"}
        operations = [self.session.arm_state(self.config.installation)]
        if self.config.plugs:
            operations.append(self.session.smartplugs(self.config.installation))
        errors = {}
        try:
            reply, delay = self.run(lambda: self.session.read_snapshot(*operations))
        except CommandError as error:
            self.account.defer_snapshot(error)
            errors["batch"] = error.code
            return status, errors

        observed_at = time()
        fields = {}
        for feed, envelope in zip(("alarm", "plugs"), reply):
            try:
                if isinstance(envelope, dict) and envelope.get("errors") and _response_signals_rate_limit(
                    json.dumps(envelope["errors"])
                ):
                    raise CommandError(503, "verisure_backoff")
                fields[feed] = record(data_from(envelope), "installation")
            except CommandError as error:
                errors[feed] = error.code
        if "verisure_backoff" in errors.values():
            self.account.defer_snapshot(CommandError(503, "verisure_backoff", delay))
        else:
            self.account.reset_snapshot_backoff()
        if "alarm" in fields:
            try:
                state = self.alarm_state(fields["alarm"])
                status["alarm"] = observation(
                    state, observed_at, self.config.allow_arm and observed_at >= self.pending.get("alarm", 0),
                )
            except CommandError as error:
                errors["alarm"] = error.code
                if error.code == "alarm_state_unknown":
                    status["alarm"] = observation(None, observed_at)
        if "plugs" in fields:
            try:
                inventory = {item["id"]: item for item in self.parse_inventory(fields["plugs"])}
            except CommandError as error:
                errors["plugs"] = error.code
            else:
                for alias, policy in self.config.plugs.items():
                    label = policy.device_id
                    if (item := inventory.get(label)) is not None:
                        ready = (
                            (policy.allow_on or policy.allow_off)
                            and item["hazardous"] is False
                            and self._identity_matches(label, {
                                "__typename": item["kind"], "area": item["location"],
                            })
                            and observed_at >= self.pending.get(label, 0)
                        )
                        status["plugs"][alias] = observation(item["state"], observed_at, ready)
        return status, errors


def unavailable():
    return {"availability": "unavailable", "state": None, "observed_at": None, "write_ready": False}


def observation(state, timestamp, write_ready=True):
    return {"availability": "unknown" if state is None else "available", "state": state,
            "observed_at": timestamp, "write_ready": state is not None and write_ready}
