"""Bounded provider reads and single-attempt writes over verified HTTPS."""

import json
import logging
import re
from collections import Counter
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from threading import Lock
from time import monotonic, perf_counter
from urllib.parse import urlsplit

import requests
from urllib3.exceptions import HTTPError, ReadTimeoutError
from urllib3.util import Timeout
from verisure import LoginError, Session
from verisure.session import _response_signals_rate_limit

from .diagnostics import activity

# The SDK logs raw cloud replies from child loggers such as verisure.session.
# Stop that whole namespace before it reaches the root handlers.
_sdk_logger = logging.getLogger("verisure")
_sdk_logger.addHandler(logging.NullHandler())
_sdk_logger.propagate = False

SNAPSHOT_BUDGET = 25
LOG = logging.getLogger("shim")
SNAPSHOT_READ_TIMEOUT = 15
MAX_REPLY = 256 * 1024
QUERY_BUDGET = 10
REQUEST_HEADERS = {"APPLICATION_ID": "PS_PYTHON", "Accept": "application/json", "Accept-Encoding": "identity"}
GRAPHQL_QUERY = re.compile(r"^\s*query\s+([_A-Za-z][_0-9A-Za-z]*)(?=[\s({])")
TRANSIENT_READ_ERRORS = {
    "verisure_http_5xx", "verisure_read_timeout",
    "verisure_transport_error", "verisure_unavailable",
}


class CommandError(Exception):
    """A safe error code to share with Home Assistant."""

    def __init__(self, status, code, retry_after=None, *, stage=None, before_write=False):
        super().__init__(code)
        self.status = status
        self.code = code
        self.retry_after = retry_after
        self.stage = stage
        self.before_write = before_write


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


def read_body(response, deadline):
    if response.headers.get("Content-Encoding", "identity").lower() != "identity":
        raise CommandError(502, "verisure_response_invalid")
    body = bytearray()
    # Check elapsed time between reads even if the peer keeps sending bytes.
    while monotonic() < deadline:
        chunk = response.raw.read1(8192, decode_content=False)
        if not chunk:
            break
        if len(body) + len(chunk) > MAX_REPLY:
            raise CommandError(502, "verisure_response_too_large")
        body.extend(chunk)
    if monotonic() >= deadline:
        raise CommandError(502, "verisure_read_timeout", stage="batch_body")
    return body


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


def read_error(envelope):
    if isinstance(envelope, dict) and (errors := envelope.get("errors")):
        provider_error = json.dumps(errors)
        if _response_signals_rate_limit(provider_error):
            return "verisure_backoff"
        if "SYS_00004" in provider_error:
            return "verisure_unavailable"
    return None


def installation_from_read(envelope, delay):
    error = read_error(envelope)
    if error == "verisure_backoff":
        raise CommandError(503, error, delay)
    if error == "verisure_unavailable":
        raise CommandError(502, error, stage="provider_sys_00004")
    return record(data_from(envelope), "installation")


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


def log_read_result(origin, started, outcome):
    site, operation, poll_id = activity.get()
    LOG.info("provider_read site=%s operation=%s poll_id=%s origin=%s outcome=%s elapsed_ms=%d attempts=1",
             site, operation, poll_id, urlsplit(origin).hostname, outcome,
             (perf_counter() - started) * 1000)


class CloudSession(Session):
    """Pin mutations to a single attempt using the active vsure session."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._http_counts = Counter()
        self._http_lock = Lock()

    @property
    def http_attempts(self):
        return sum(self.http_attempts_by_operation().values())

    def http_attempts_by_operation(self):
        with self._http_lock:
            return self._http_counts.copy()

    def _send(self, method, url, **kwargs):
        site, operation, poll_id = activity.get()
        with self._http_lock:
            self._http_counts[operation] += 1
        started = perf_counter()
        outcome = "transport_error"
        try:
            # The vsure cookie jar remains the sole session state used across requests.
            with requests.Session() as transport:
                transport.trust_env = False
                kwargs["allow_redirects"] = False
                response = transport.request(method, url, **kwargs)
                outcome = response.status_code
                return response
        finally:
            LOG.info("provider_http site=%s operation=%s poll_id=%s origin=%s outcome=%s elapsed_ms=%d attempts=1",
                     site, operation, poll_id, urlsplit(url).hostname, outcome,
                     (perf_counter() - started) * 1000)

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

    def read_operations(self, *operations, budget=SNAPSHOT_BUDGET):
        """Fetch read-only operations with bounded failover and response size."""
        for operation in operations:
            query = operation.get("query")
            declaration = GRAPHQL_QUERY.match(query) if isinstance(query, str) else None
            if declaration is None or operation.get("operationName") != declaration.group(1):
                raise ValueError("Read failover requires a named GraphQL query")
        if not operations:
            raise ValueError("At least one GraphQL query is required")
        payload = json.dumps(operations)
        deadline = monotonic() + budget
        failure = CommandError(502, "verisure_read_timeout", stage="batch_deadline")
        origins = tuple(self._base_urls)
        for index, origin in enumerate(origins):
            started = monotonic()
            remaining = deadline - started
            if remaining <= 0:
                break
            if index < len(origins) - 1:
                # Leave time for the alternate origin when the primary stalls.
                remaining = min(remaining, budget - min(5, budget / 2))
            attempt_deadline = started + remaining
            diagnostic_start = perf_counter()
            try:
                with self._send(
                    "POST", origin + "/graphql", headers=REQUEST_HEADERS,
                    cookies=self._cookies, data=payload, stream=True,
                    timeout=Timeout(total=remaining, connect=min(5, remaining),
                                    read=min(SNAPSHOT_READ_TIMEOUT, remaining)),
                ) as response:
                    delay = retry_after(response.headers.get("Retry-After"))
                    if response.status_code == 429 or (response.status_code == 503 and delay is not None):
                        raise CommandError(503, "verisure_backoff", delay)
                    if response.status_code < 400 and response.status_code != 200:
                        raise CommandError(502, "verisure_http_error")
                    body = read_body(response, attempt_deadline)
                    if response.status_code != 200:
                        if _response_signals_rate_limit(body.decode(errors="replace")):
                            raise CommandError(503, "verisure_backoff", delay)
                        if response.status_code in (401, 403):
                            raise CommandError(503, "verisure_authentication_failed")
                        if response.status_code >= 500:
                            raise CommandError(502, "verisure_http_5xx", stage="batch_http")
                        raise CommandError(502, "verisure_http_error")
                    try:
                        reply = json.loads(body)
                    except (ValueError, UnicodeError, RecursionError):
                        raise CommandError(502, "verisure_response_invalid") from None
            except requests.ConnectTimeout:
                failure = CommandError(502, "verisure_transport_error", stage="batch_connect_timeout")
                log_read_result(origin, diagnostic_start, failure.stage)
                continue
            except (requests.Timeout, TimeoutError, ReadTimeoutError):
                failure = CommandError(502, "verisure_read_timeout", stage="batch_read_timeout")
                log_read_result(origin, diagnostic_start, failure.stage)
                continue
            except (requests.RequestException, HTTPError, OSError):
                failure = CommandError(502, "verisure_transport_error", stage="batch_transport")
                log_read_result(origin, diagnostic_start, failure.stage)
                continue
            except CommandError as error:
                log_read_result(origin, diagnostic_start, error.stage or error.code)
                if error.code in ("verisure_read_timeout", "verisure_http_5xx"):
                    failure = error
                    continue
                raise
            if isinstance(reply, dict) and len(operations) == 1:
                reply = [reply]
            if not isinstance(reply, list) or len(reply) != len(operations):
                log_read_result(origin, diagnostic_start, "verisure_response_invalid")
                raise CommandError(502, "verisure_response_invalid")
            if all(read_error(item) == "verisure_unavailable" for item in reply):
                failure = CommandError(502, "verisure_unavailable", stage="batch_provider_sys_00004")
                log_read_result(origin, diagnostic_start, failure.stage)
                continue
            outcome = "reply_with_errors" if any(isinstance(item, dict) and item.get("errors")
                                                 for item in reply) else "ok"
            log_read_result(origin, diagnostic_start, outcome)
            self._base_urls.remove(origin)
            self._base_urls.insert(0, origin)
            return reply, delay
        raise failure

    def mutate_once(self, operation):
        # Send once over the preferred origin. Any interruption after this
        # point may leave a provider write in progress.
        url = self._base_urls[0] + "/graphql"
        arming = operation.get("operationName") in ("armAway", "armHome")
        timeout = (2, 12) if arming else self._request_timeout
        deadline = monotonic() + sum(timeout)
        try:
            with self._send(
                "POST", url, headers=REQUEST_HEADERS,
                cookies=self._cookies,
                data=json.dumps([operation]), timeout=timeout, stream=True,
            ) as response:
                if response.status_code == 429:
                    delay = retry_after(response.headers.get("Retry-After"))
                    raise CommandError(503, "verisure_backoff", delay, stage="mutation_response")
                if response.status_code in (401, 403):
                    raise CommandError(403, "provider_rejected", stage="mutation_response")
                if response.status_code != 200:
                    raise CommandError(502, "command_unconfirmed", stage="mutation_response")
                try:
                    reply = json.loads(read_body(response, deadline))
                except (CommandError, ValueError, UnicodeError, RecursionError):
                    raise CommandError(502, "command_unconfirmed", stage="mutation_body") from None
        except (requests.RequestException, HTTPError, OSError):
            raise CommandError(502, "command_unconfirmed", stage="mutation_transport") from None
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
