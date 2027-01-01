"""Serve the scoped API, cache observations, and schedule account work."""

import asyncio
import hmac
import json
import logging
import re
import socket
import ssl
from collections import Counter
from contextlib import AsyncExitStack, ExitStack
from functools import partial
from hashlib import sha256
from http.client import HTTPSConnection
from threading import Lock
from time import monotonic, time

import uvicorn

from . import __version__
from .account import SESSION_REFRESH_INTERVAL
from .cloud import TRANSIENT_READ_ERRORS, CommandError
from .command import WriteWindow
from .diagnostics import activity, poll_ids, provider_activity
from .operator import InventoryReview, serve_review
from .state import site_directory
from .upstream import OBSERVATION_MAX_AGE, Verisure, observation, unavailable

LOG = logging.getLogger("shim")
SNAPSHOT_INTERVAL = 60
SNAPSHOT_RETRY_DELAY = 4
SNAPSHOT_RETRY_BUDGET = 8
COMMAND_WAIT_SECONDS = 8
TRANSIENT_POLL_ERRORS = TRANSIENT_READ_ERRORS | {"verisure_backoff"}


class App:
    def __init__(self, backend, config, *, lock=None, write_lock=None, site=None, shared=False,
                 lock_activity=None):
        self.backend = backend
        self.authorization = b"Bearer " + config.token.encode("ascii")
        self.lock = Lock() if lock is None else lock
        self.write_lock = Lock() if write_lock is None else write_lock
        self.lock_activity = {} if lock_activity is None else lock_activity
        self.site = site if site is not None else "default"
        self.shared = shared
        self.config = config
        self._state = {"alarm": unavailable(), "plugs": {alias: unavailable() for alias in config.plugs}}
        self._last_observed = {}
        self._poll_failures = 0
        self.poll_counts = Counter()
        self.arm_pin_from_request = getattr(config, "arm_pin_from_request", False)
        policy = [
            config.installation, config.allow_arm, config.arm_mode,
            sorted((alias, plug.device_id, plug.allow_on, plug.allow_off)
                   for alias, plug in config.plugs.items()),
        ]
        if self.arm_pin_from_request:
            policy.append("arm_pin_from_request")
        serialized = json.dumps(policy, separators=(",", ":")).encode()
        self.policy_revision = hmac.new(self.authorization, serialized, sha256).hexdigest()
        self.routes = {("GET", "/v1/alarm"): backend.alarm}
        if config.allow_arm:
            self.routes["POST", "/v1/alarm/arm"] = backend.arm
        for alias, policy in config.plugs.items():
            path = f"/v1/plugs/{alias}"
            self.routes["GET", path] = partial(backend.plug, policy.device_id)
            if policy.allow_on:
                self.routes["POST", f"{path}/on"] = partial(backend.set_plug, policy.device_id, True)
            if policy.allow_off:
                self.routes["POST", f"{path}/off"] = partial(backend.set_plug, policy.device_id, False)

    def capabilities(self):
        """Project only permissions that are backed by registered routes."""
        return {
            "version": 1,
            "server_version": __version__,
            "cached_state": True,
            "policy_revision": self.policy_revision,
            "alarm": {
                "state_type": "arm_state",
                "arm_mode": self.config.arm_mode if ("POST", "/v1/alarm/arm") in self.routes else None,
                **({"pin_required": True} if self.arm_pin_from_request else {}),
            },
            "plugs": {
                alias: {
                    "state_type": "boolean",
                    "on": ("POST", f"/v1/plugs/{alias}/on") in self.routes,
                    "off": ("POST", f"/v1/plugs/{alias}/off") in self.routes,
                }
                for alias in self.config.plugs
            },
        }

    def cached_state(self):
        status = self._state
        now = time()
        provider_wait = monotonic() < self.backend.account.backoff_until

        def fresh(item):
            stamp = item["observed_at"]
            if stamp is None or not -5 <= now - stamp <= OBSERVATION_MAX_AGE:
                return unavailable()
            return {**item, "write_ready": False} if provider_wait else item

        return {"version": 1, "alarm": fresh(status["alarm"]),
                "plugs": {alias: fresh(item) for alias, item in status["plugs"].items()},
                "retry_after": None, "sensors": self.backend.telemetry.current()}

    def poll_snapshot(self, *, budget=None):
        """Publish a complete cache replacement while holding the account lock."""
        start = monotonic()
        attempt = "scheduled" if budget is None else "retry"
        _, operation, poll_id = activity.get()
        if poll_id != "-":
            self.poll_counts[f"poll_{operation}"] += 1
            LOG.info("poll_start site=%s operation=%s poll_id=%s", self.site, operation, poll_id)
        initial_calls = self.backend.session.http_attempts
        status, errors = self.backend.snapshot(budget=budget, site=self.site)
        self.poll_counts["http_attempts"] += self.backend.session.http_attempts - initial_calls
        self.poll_counts[attempt] += 1
        self.poll_counts["failed" if errors else "ok"] += 1
        previous = self._state
        batch_failed = errors.get("batch") in TRANSIENT_POLL_ERRORS
        if batch_failed or errors.get("alarm") in TRANSIENT_POLL_ERRORS:
            status["alarm"] = {**previous["alarm"], "write_ready": False}
        if batch_failed or errors.get("plugs") in TRANSIENT_POLL_ERRORS:
            status["plugs"] = {
                alias: {**item, "write_ready": False} for alias, item in previous["plugs"].items()
            }
        self._state = status
        now = time()
        feeds = {"alarm": [status["alarm"]], "plugs": status["plugs"].values()}
        for feed, items in feeds.items():
            observed = [item["observed_at"] for item in items if item["availability"] == "available"]
            if observed:
                self._last_observed[feed] = max(observed)
        ages = {name: round(now - stamp, 1) for name, stamp in self._last_observed.items()}
        if self.backend.poll_stage:
            self.poll_counts[self.backend.poll_stage] += 1
        for feed, code in errors.items():
            self.poll_counts[code] += 1
            if self._poll_failures:
                continue
            LOG.warning("poll site=%s feed=%s error=%s elapsed_ms=%d observation_age_s=%s attempt=%s stage=%s",
                        self.site, feed, code, (monotonic() - start) * 1000,
                        ages if feed == "batch" else ages.get(feed), attempt, self.backend.poll_stage or "poll")
        if errors:
            self._poll_failures += 1
        elif self._poll_failures:
            LOG.info("poll site=%s result=recovered failed_polls=%d elapsed_ms=%d attempt=%s",
                     self.site, self._poll_failures, (monotonic() - start) * 1000, attempt)
            self._poll_failures = 0
        else:
            LOG.debug("poll site=%s result=ok elapsed_ms=%d", self.site, (monotonic() - start) * 1000)
        if poll_id != "-":
            LOG.info("poll_result site=%s operation=%s poll_id=%s result=%s elapsed_ms=%d "
                     "observation_age_s=%s errors=%s",
                     self.site, operation, poll_id, "failed" if errors else "ok",
                     (monotonic() - start) * 1000, ages, errors)
        return errors.get("batch") or next((code for code in errors.values() if code in TRANSIENT_READ_ERRORS), None)

    def retry_delay(self):
        if not self._last_observed:
            return SNAPSHOT_RETRY_DELAY
        expires_in = min(self._last_observed.values()) + OBSERVATION_MAX_AGE - time()
        return max(0, min(SNAPSHOT_RETRY_DELAY, expires_in - SNAPSHOT_RETRY_BUDGET))

    def _record_write(self, path, result=None, *, preserve=False):
        status = self._state
        alias = path.split("/")[3] if path.startswith("/v1/plugs/") else None
        if result is not None:
            item = observation(result["on" if alias is not None else "state"], time(), True)
        elif preserve:
            previous = status["alarm"] if alias is None else status["plugs"][alias]
            item = {**previous, "write_ready": False}
        else:
            item = unavailable()
        if alias is None:
            self._state = {**status, "alarm": item}
        else:
            self._state = {**status, "plugs": {**status["plugs"], alias: item}}

    async def __call__(self, scope, receive, send):
        retry = None
        try:
            data = await self.dispatch(scope, receive)
            status = 200
        except CommandError as error:
            status = error.status
            data = {"error": "verisure_unavailable" if error.code in TRANSIENT_READ_ERRORS else error.code}
            if error.before_write and scope.get("method") == "POST":
                data["before_write"] = True
            retry = error.retry_after
        except Exception as error:  # noqa: BLE001 - Keep backend details off the wire.
            LOG.error("Unhandled request error (%s)", type(error).__name__)
            status = 500
            data = {"error": "internal_error"}
        body = json.dumps(data, separators=(",", ":")).encode()
        headers = [
            (b"content-type", b"application/json"),
            (b"content-length", str(len(body)).encode()),
            (b"cache-control", b"no-store"),
            (b"connection", b"close"),
        ]
        if status == 401:
            headers.append((b"www-authenticate", b"Bearer"))
        if status in (429, 503) and data.get("error") != "busy":
            if retry is None:
                retry = 60 if data.get("error") == "arm_cooldown" else 30
            headers.append((b"retry-after", str(retry).encode()))
        await send(
            {"type": "http.response.start", "status": status, "headers": headers}
        )
        await send({"type": "http.response.body", "body": body})

    async def dispatch(self, scope, receive):
        started = monotonic()
        if scope["scheme"] != "https":
            raise CommandError(400, "https_required")
        auth = [value for name, value in scope["headers"] if name == b"authorization"]
        if len(auth) != 1 or not hmac.compare_digest(auth[0], self.authorization):
            raise CommandError(401, "unauthorized")
        path = scope["path"]
        method = scope["method"]
        capabilities = method == "GET" and path == "/v1/capabilities"
        snapshot = method == "GET" and path == "/v1/state"
        action = self.routes.get((method, path))
        if not (action or capabilities or snapshot) or scope.get("raw_path") != path.encode("utf-8"):
            raise CommandError(404, "unknown_route")
        if scope["query_string"] or any(
            name == b"transfer-encoding"
            or (name == b"content-length" and value != b"0")
            for name, value in scope["headers"]
        ):
            raise CommandError(400, "request_must_have_no_parameters")
        try:
            message = await asyncio.wait_for(receive(), 2)
        except TimeoutError:
            raise CommandError(400, "incomplete_request") from None
        if (
            message["type"] != "http.request"
            or message.get("body")
            or message.get("more_body")
        ):
            raise CommandError(400, "request_must_have_no_parameters")
        if capabilities:
            return self.capabilities()
        if method == "POST":
            revisions = [value for name, value in scope["headers"] if name == b"if-match"]
            if revisions != [f'"{self.policy_revision}"'.encode("ascii")]:
                raise CommandError(412, "policy_changed")
        pins = [value for name, value in scope["headers"] if name == b"x-verisure-arm-pin"]
        if method == "POST" and path == "/v1/alarm/arm" and self.arm_pin_from_request:
            if len(pins) != 1 or not re.fullmatch(rb"[0-9]{4,8}", pins[0]):
                raise CommandError(400, "arm_pin_required")
            action = partial(action, pins[0].decode("ascii"))
        elif pins:
            raise CommandError(400, "request_must_have_no_parameters")
        if snapshot:
            return self.cached_state()
        write_path = path if method == "POST" else None
        window = None
        if write_path:
            window = WriteWindow(started, arming=path == "/v1/alarm/arm")
            action = partial(action, window=window)
        return await self.single_flight(
            partial(self.backend.run, action), write_path,
            wait_when_busy=bool(write_path and (self.shared or path.startswith("/v1/plugs/"))),
            receive=receive, window=window,
        )

    async def _wait_for_account(self, receive):
        try:
            async with asyncio.timeout(COMMAND_WAIT_SECONDS):
                while True:
                    if receive is None:
                        await asyncio.sleep(0.1)
                    else:
                        try:
                            await asyncio.wait_for(receive(), 0.1)
                        except TimeoutError:
                            pass
                        else:
                            raise CommandError(400, "incomplete_request")
                    if self.lock.acquire(blocking=False):
                        return
        except TimeoutError:
            raise CommandError(503, "busy") from None

    async def single_flight(self, action, write_path=None, *, wait_when_busy=False, receive=None,
                            window=None):
        # Reserve one write across sites while a cloud read finishes. Other
        # requests cannot start a second write or a new cloud read in the gap.
        _, operation, poll_id = activity.get()
        operation = "command" if write_path else operation
        if operation == "other":
            operation = "interactive_read"
        requested = monotonic()
        holder = self.lock_activity.get("holder", "-")

        def log_lock(result):
            LOG.info("account_lock site=%s operation=%s poll_id=%s result=%s holder=%s wait_ms=%d",
                     self.site, operation, poll_id, result, holder,
                     int((monotonic() - requested) * 1000))

        if write_path:
            if not self.write_lock.acquire(blocking=False):
                log_lock("write_reserved")
                raise CommandError(503, "busy")
        elif self.write_lock.locked():
            log_lock("write_reserved")
            raise CommandError(503, "busy")
        try:
            if not self.lock.acquire(blocking=False):
                if not wait_when_busy:
                    raise CommandError(503, "busy")
                await self._wait_for_account(receive)
        except BaseException:
            if write_path:
                self.write_lock.release()
            log_lock("not_acquired")
            raise
        self.lock_activity["holder"] = operation

        def run():
            admitted = monotonic()

            def timings():
                return window.timings(admitted) if window is not None else ""

            try:
                if write_path:
                    prior = self._state
                    if window is not None:
                        window.remaining()
                    self._record_write(write_path, preserve=True)
                with provider_activity(operation, site=self.site):
                    result = action()
                if write_path:
                    self._record_write(write_path, result)
                    LOG.info("write site=%s path=%s result=%s %s", self.site, write_path,
                             "changed" if result.get("changed") else "unchanged", timings())
                return result
            except CommandError as error:
                if write_path:
                    if error.code in ("provider_rejected", "arm_cooldown", "plug_cooldown", "incomplete_request"):
                        self._state = prior
                    elif not error.before_write:
                        self._record_write(write_path)
                    LOG.info("write site=%s path=%s result=%s stage=%s %s", self.site,
                             write_path, error.code, error.stage or "command", timings())
                raise
            except Exception:
                if write_path:
                    self._record_write(write_path)
                    LOG.error("write site=%s path=%s result=internal_error", self.site, write_path)
                raise
            finally:
                self.lock_activity.pop("holder", None)
                self.lock.release()
                if write_path:
                    self.write_lock.release()

        if poll_id != "-" or operation in ("command", "telemetry"):
            log_lock("acquired")
        if window is None:
            return await asyncio.shield(asyncio.to_thread(run))

        async def watch_disconnect():
            # The entire request body was consumed during validation.
            try:
                await receive()
            except Exception:  # Treat a failed receive channel as a disconnect.
                pass
            window.cancel()

        watcher = asyncio.create_task(watch_disconnect())
        worker = asyncio.create_task(asyncio.to_thread(run))
        try:
            return await asyncio.shield(worker)
        except asyncio.CancelledError:
            # Keep the account locked until the worker has either stopped
            # before submission or finished checking an in-flight write.
            window.cancel()
            worker.add_done_callback(lambda task: None if task.cancelled() else task.exception())
            raise
        finally:
            watcher.cancel()
            await asyncio.gather(watcher, return_exceptions=True)


class SiteRouter:
    def __init__(self, configs, account, directory):
        lock = Lock()
        write_lock = Lock()
        lock_activity = {}
        self.listeners = {}
        for alias, config in configs.items():
            state = site_directory(directory, alias)
            state.mkdir(mode=0o700, parents=True, exist_ok=True)
            backend = Verisure(config, account=account, state_directory=state)
            app = App(backend, config, lock=lock, write_lock=write_lock,
                      site=alias, shared=len(configs) > 1, lock_activity=lock_activity)
            self.listeners[config.port] = (app, InventoryReview(backend, config, state))

    async def refresh_status(self):
        """Stagger site batches and skip missed turns rather than catching up."""
        apps = [app for app, _ in self.listeners.values()]
        start = monotonic()
        phases = {app: index * SNAPSHOT_INTERVAL / len(apps) for index, app in enumerate(apps)}
        due = {app: start + phase for app, phase in phases.items()}
        account = apps[0].backend.account
        retries = {}
        failures = Counter()
        while True:
            app = min(due, key=due.get)
            scheduled = due[app]
            retry_site = min(retries, key=retries.get) if retries else None
            early = retry_site is not None and retries[retry_site] < scheduled
            if early:
                app = retry_site
                scheduled = retries.pop(app)
            scheduled_delay = max(0, scheduled - monotonic())
            await asyncio.sleep(scheduled_delay)
            now = monotonic()
            operation = "quick_retry" if early else ("recovery_probe" if failures[app] else "scheduled")
            poll_id = next(poll_ids)
            LOG.info("poll_due site=%s operation=%s poll_id=%s scheduled_delay_ms=%d start_delay_ms=%d "
                     "observation_age_s=%s", app.site, operation, poll_id,
                     scheduled_delay * 1000, max(0, now - scheduled) * 1000,
                     {feed: round(time() - stamp, 1) for feed, stamp in app._last_observed.items()})

            def deferred(reason):
                LOG.info("poll_deferred site=%s operation=%s poll_id=%s reason=%s",
                         app.site, operation, poll_id, reason)

            if now < account.backoff_until:
                deferred("account_backoff")
                retries.clear()
                for site in apps:
                    due[site] = max(due[site], account.backoff_until + phases[site])
                continue
            budget = None
            if early:
                slot = min(due.values()) - now
                if slot < 3:
                    deferred("peer_slot")
                    app.poll_counts["deferred_site"] += 1
                    if min(due.values()) < due[app]:
                        retries[app] = min(due.values()) + 1
                    continue
                budget = min(SNAPSHOT_RETRY_BUDGET, slot - 1)
                if account.last_refresh is None or now + budget >= account.last_refresh + SESSION_REFRESH_INTERVAL:
                    deferred("session_refresh")
                    app.poll_counts["deferred_session"] += 1
                    continue
            else:
                retries.pop(app, None)
                if failures[app]:
                    # A slowed site can drift close to a healthy site's slot.
                    # Give the due peer first turn, or limit this recovery probe.
                    healthy_slots = (ts for peer, ts in due.items() if not failures[peer])
                    peer_due = min(healthy_slots, default=float("inf"))
                    if peer_due - now < 3:
                        deferred("peer_slot")
                        due[app] = max(now, peer_due) + 1
                        app.poll_counts["deferred_site"] += 1
                        continue
                    budget = min(SNAPSHOT_RETRY_BUDGET, peer_due - now - 1)
            action = partial(app.poll_snapshot, budget=budget) if budget is not None else app.poll_snapshot
            try:
                with provider_activity(operation, poll_id=poll_id):
                    error_code = await app.single_flight(action)
            except CommandError as error:
                if error.code != "busy":
                    raise
                deferred("account_busy")
                app.poll_counts["deferred_busy"] += 1
                if early:
                    if now + 2 < due[app]:
                        retries[app] = now + 2
                else:
                    due[app] = now + 2
                continue
            except Exception as error:
                LOG.error("poll site=%s unexpected_error=%s", app.site, type(error).__name__)
                error_code = "internal_error"
            finished = monotonic()
            if not early:
                due[app] = now + SNAPSHOT_INTERVAL
                if due[app] <= finished:
                    due[app] = finished + SNAPSHOT_INTERVAL
            if error_code not in TRANSIENT_READ_ERRORS:
                failures[app] = 0
                continue
            failures[app] += 1
            if failures[app] == 1:
                retries[app] = finished + app.retry_delay()
            else:
                delay = SNAPSHOT_INTERVAL * 2 ** min(failures[app] - 2, 2)
                due[app] = max(due[app], finished + delay)
                app.poll_counts["site_backoff"] += 1

    async def report_polls(self):
        """Report per-site poll costs and all account HTTP attempts once per hour."""
        apps = [app for app, _ in self.listeners.values()]
        session = apps[0].backend.session
        previous = {app: Counter() for app in apps}
        previous_calls = Counter()
        while True:
            await asyncio.sleep(3600)
            calls = session.http_attempts_by_operation()
            delta_calls = calls - previous_calls
            LOG.info("poll hour account_http_attempts=%d scheduled=%d quick_retry=%d recovery_probe=%d "
                     "telemetry=%d session=%d command=%d interactive_read=%d other=%d",
                     sum(delta_calls.values()), *(delta_calls[name] for name in
                     ("scheduled", "quick_retry", "recovery_probe", "telemetry", "session",
                      "command", "interactive_read", "other")))
            previous_calls = calls
            for app in apps:
                totals = app.poll_counts.copy()
                delta = totals - previous[app]
                previous[app] = totals
                LOG.info("poll hour site=%s %s", app.site,
                         " ".join(f"{key}={value}" for key, value in sorted(delta.items())) or "scheduled=0")

    async def refresh_telemetry(self):
        while True:
            for app, _ in self.listeners.values():
                feed = app.backend.telemetry
                if app.config.telemetry and monotonic() >= feed.next_poll:
                    try:
                        with provider_activity("telemetry"):
                            await app.single_flight(partial(feed.refresh, app.backend.account))
                    except CommandError as error:
                        if error.code != "busy":
                            raise
                await asyncio.sleep(2)

    async def __call__(self, scope, receive, send):
        if scope["type"] == "lifespan":
            await receive()
            async with AsyncExitStack() as stack:
                for app, operator in self.listeners.values():
                    await stack.enter_async_context(serve_review(app, operator))
                maintenance = [asyncio.create_task(task()) for task in (self.refresh_status, self.refresh_telemetry, self.report_polls)]
                try:
                    await send({"type": "lifespan.startup.complete"})
                    await receive()
                finally:
                    for task in maintenance:
                        task.cancel()
                    await asyncio.gather(*maintenance, return_exceptions=True)
            await send({"type": "lifespan.shutdown.complete"})
            return
        server = scope.get("server")
        listener = self.listeners.get(server[1]) if server else None
        if listener is None:
            await send({"type": "http.response.start", "status": 404, "headers": []})
            await send({"type": "http.response.body", "body": b""})
            return
        app, _ = listener
        await app(scope, receive, send)


async def serve(configs, account, directory):
    config = next(iter(configs.values()))
    application = SiteRouter(configs, account, directory)
    server = uvicorn.Server(uvicorn.Config(
        application,
        host=config.host,
        port=config.port,
        workers=1,
        loop="asyncio",
        http="h11",
        h11_max_incomplete_event_size=8192,
        ws="none",
        interface="asgi3",
        lifespan="on",
        proxy_headers=False,
        server_header=False,
        access_log=False,
        limit_concurrency=8,
        backlog=16,
        timeout_keep_alive=2,
        timeout_graceful_shutdown=60,
        ssl_version=ssl.PROTOCOL_TLS_SERVER,
        ssl_certfile=str(config.certificate),
        ssl_keyfile=str(config.private_key),
    ))
    if len(configs) == 1:
        await server.serve()
        return

    # All listeners share the TLS identity and session. The kernel's local
    # port selects the site, independent of Host or forwarding headers.
    with ExitStack() as stack:
        listeners = []
        for site in configs.values():
            family, _, _, _, address = socket.getaddrinfo(
                site.host, site.port, type=socket.SOCK_STREAM
            )[0]
            listener = stack.enter_context(socket.socket(family, socket.SOCK_STREAM))
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind(address)
            listener.listen(16)
            listeners.append(listener)
        await server.serve(sockets=listeners)


def health(configs):
    for config in configs.values():
        context = ssl.create_default_context()
        context.load_verify_locations(cafile=str(config.certificate))
        connection = HTTPSConnection(config.host, config.port, timeout=3, context=context)
        try:
            connection.request("GET", "/v1/capabilities",
                               headers={"Authorization": f"Bearer {config.token}"})
            response = connection.getresponse()
            if response.status != 200 or not json.loads(response.read(262144)).get("policy_revision"):
                raise ValueError("running listener did not report a policy revision")
        finally:
            connection.close()
