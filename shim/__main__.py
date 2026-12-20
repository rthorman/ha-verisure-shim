"""Load private settings and run the restricted HTTPS service."""

import argparse
import asyncio
import fcntl
import hmac
from hashlib import sha256
import json
import logging
import os
import re
import secrets
import socket
import ssl
import stat
import tomllib
from time import monotonic, time
from contextlib import AsyncExitStack, ExitStack, contextmanager
from dataclasses import dataclass, field
from functools import partial
from getpass import getpass
from ipaddress import ip_address
from pathlib import Path
from threading import Lock
from http.client import HTTPSConnection

import uvicorn
from verisure import Error

from .operator import InventoryReview, request_review, serve_review
from .upstream import ARM_TARGETS, OBSERVATION_MAX_AGE, CommandError, Verisure, VerisureAccount, observation, unavailable

LOG = logging.getLogger("shim")
ALIAS = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")
IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9:_.-]{0,127}")
PRINTED_PLUG_LABEL = re.compile(r"[A-Za-z0-9]{4} [A-Za-z0-9]{4}")
TOKEN = re.compile(r"[A-Za-z0-9_-]{43,128}")
DEFAULT_STATE = Path("/var/lib/verisure-shim")
SNAPSHOT_INTERVAL = 60
TRANSIENT_POLL_ERRORS = {
    "verisure_backoff", "verisure_http_5xx", "verisure_read_timeout",
    "verisure_transport_error", "verisure_unavailable",
}


@dataclass(frozen=True)
class PlugPolicy:
    device_id: str
    allow_on: bool = False
    allow_off: bool = False


@dataclass(frozen=True)
class Config:
    host: str
    port: int
    certificate: Path
    private_key: Path
    installation: str
    username: str
    password: str = field(repr=False)
    arm_pin: str = field(repr=False)
    token: str = field(repr=False)
    arm_mode: str
    plugs: dict[str, PlugPolicy]
    allow_arm: bool = False
    arm_pin_from_request: bool = False
    telemetry: bool = False

    @classmethod
    def load(cls, path):
        return cls.from_settings(read_settings(path))

    @classmethod
    def from_settings(cls, settings):
        settings = settings.copy()
        expected = set(cls.__dataclass_fields__)
        settings.setdefault("allow_arm", False)
        settings.setdefault("arm_pin", "")
        settings.setdefault("arm_pin_from_request", False)
        settings.setdefault("telemetry", False)
        if set(settings) != expected:
            raise ValueError("configuration keys must match deploy/config.example.toml")
        flags = {"allow_arm", "arm_pin_from_request", "telemetry"}
        if any(type(settings[key]) is not bool for key in flags):
            raise ValueError("policy flags must be true or false")
        for key in expected - flags - {"plugs", "port", "arm_pin"}:
            if not isinstance(settings[key], str) or not settings[key].strip():
                raise ValueError(f"{key} must be a non-empty string")
        host = settings["host"]
        try:
            address = ip_address(host)
        except ValueError:
            address = None  # The HTTPS server can also bind to a host name.
        mapped = getattr(address, "ipv4_mapped", None)
        if host == "*" or address and (address.is_unspecified or mapped and mapped.is_unspecified):
            raise ValueError("host must bind to the intended service address, not a wildcard")
        if type(settings["port"]) is not int or not 1024 <= settings["port"] <= 65535:
            raise ValueError("port must be between 1024 and 65535")
        if settings["arm_mode"] not in ARM_TARGETS:
            raise ValueError("arm_mode must be home or away")
        if not IDENTIFIER.fullmatch(settings["installation"]):
            raise ValueError("installation must be the Verisure installation ID")
        if not isinstance(settings["arm_pin"], str):
            raise ValueError("arm_pin must be a quoted string")
        if settings["arm_pin_from_request"]:
            if not settings["allow_arm"] or settings["arm_pin"] != "":
                raise ValueError("request PIN mode requires arming permission and no stored PIN")
        elif (settings["allow_arm"] or settings["arm_pin"]) and not re.fullmatch(r"[0-9]{4,8}", settings["arm_pin"]):
            raise ValueError("arm_pin must be a quoted numeric PIN")
        if not TOKEN.fullmatch(settings["token"]):
            raise ValueError("generate a token with 'python -m shim token'")
        plugs = settings["plugs"]
        if not isinstance(plugs, dict) or any(not ALIAS.fullmatch(alias) for alias in plugs):
            raise ValueError("plugs must be a table with lowercase aliases")
        policies = {}
        legacy = False
        for alias, entry in plugs.items():
            if isinstance(entry, str):
                # Older configurations keep read access until explicit write grants are set.
                policy = PlugPolicy(entry)
                legacy = True
            elif (
                isinstance(entry, dict)
                and set(entry) == {"device_id", "allow_on", "allow_off"}
                and type(entry["allow_on"]) is bool
                and type(entry["allow_off"]) is bool
            ):
                policy = PlugPolicy(**entry)
            else:
                raise ValueError("plug entries require device_id, allow_on and allow_off")
            if not isinstance(policy.device_id, str) or not (
                IDENTIFIER.fullmatch(policy.device_id)
                or PRINTED_PLUG_LABEL.fullmatch(policy.device_id)
            ):
                raise ValueError("plug device_id must be a Verisure device ID")
            policies[alias] = policy
        if len({policy.device_id for policy in policies.values()}) != len(policies):
            raise ValueError("each Verisure plug ID must have a single alias")
        if legacy:
            LOG.warning("Legacy plug entries grant status only. Configure explicit write directions.")
        settings["plugs"] = policies
        for key in ("certificate", "private_key"):
            settings[key] = Path(settings[key])
            if not settings[key].is_absolute():
                raise ValueError(f"{key} must be an absolute path")
        return cls(**settings)


def read_settings(path):
    with path.open("rb") as file:
        metadata = os.fstat(file.fileno())
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_mode & 0o077:
            raise ValueError("configuration must be a private regular file (mode 0600 or 0400)")
        return tomllib.load(file)


def load_sites(path):
    settings = read_settings(path)
    if "sites" not in settings:
        return {None: Config.from_settings(settings)}

    sites = settings.pop("sites")
    common = {"host", "certificate", "private_key", "username", "password"}
    if set(settings) != common or not isinstance(sites, dict) or not sites:
        raise ValueError("multi-site configuration requires shared account settings and a sites table")

    result = {}
    for alias, site in sites.items():
        if not ALIAS.fullmatch(alias) or not isinstance(site, dict) or common & site.keys():
            raise ValueError("each site needs a lowercase alias and installation-specific settings")
        result[alias] = Config.from_settings(
            {**settings, "plugs": {}, **site}
        )
    for attribute in ("installation", "port", "token"):
        if len({getattr(site, attribute) for site in result.values()}) != len(result):
            raise ValueError(f"each site must have a unique {attribute}")
    return result


def site_directory(directory, alias):
    return directory if alias is None else directory / "sites" / alias


@contextmanager
def lock_state(directory):
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    metadata = directory.lstat()
    if (
        not stat.S_ISDIR(metadata.st_mode)
        or metadata.st_uid != os.geteuid()
        or metadata.st_mode & 0o077
    ):
        raise ValueError(
            "state directory must be owned by the service user with mode 0700"
        )
    with (directory / "service.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError(
                "another service or enrollment already owns the state directory"
            ) from None
        cookie = directory / "session.json"
        if cookie.exists() or cookie.is_symlink():
            metadata = cookie.lstat()
            if (
                not stat.S_ISREG(metadata.st_mode)
                or metadata.st_uid != os.geteuid()
                or metadata.st_mode & 0o077
            ):
                raise ValueError(
                    "session file must be owned by the service user with mode 0600"
                )
        yield cookie


class App:
    def __init__(self, backend, config, *, lock=None, site=None, shared=False):
        self.backend = backend
        self.authorization = b"Bearer " + config.token.encode("ascii")
        self.lock = Lock() if lock is None else lock
        self.site = site if site is not None else "default"
        self.shared = shared
        self.config = config
        self._state = {"alarm": unavailable(), "plugs": {alias: unavailable() for alias in config.plugs}}
        self._last_observed = {}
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

        def fresh(item):
            stamp = item["observed_at"]
            if stamp is None or not -5 <= now - stamp <= OBSERVATION_MAX_AGE:
                return unavailable()
            return item

        return {"version": 1, "alarm": fresh(status["alarm"]),
                "plugs": {alias: fresh(item) for alias, item in status["plugs"].items()},
                "retry_after": None, "sensors": self.backend.telemetry.current()}

    def poll_snapshot(self):
        """Publish a complete cache replacement while holding the account lock."""
        start = monotonic()
        status, errors = self.backend.snapshot()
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
        for feed, code in errors.items():
            LOG.warning("poll site=%s feed=%s error=%s elapsed_ms=%d observation_age_s=%s",
                        self.site, feed, code, (monotonic() - start) * 1000,
                        ages if feed == "batch" else ages.get(feed))
        if not errors:
            LOG.debug("poll site=%s result=ok elapsed_ms=%d", self.site, (monotonic() - start) * 1000)

    def _record_write(self, path, result=None):
        """Never serve the pre-write reading after a possibly dispatched write."""
        status = self._state
        alias = path.split("/")[3] if path.startswith("/v1/plugs/") else None
        item = unavailable() if result is None else observation(
            result["on" if alias is not None else "state"], time(), True,
        )
        if alias is None:
            self._state = {**status, "alarm": item}
        else:
            self._state = {**status, "plugs": {**status["plugs"], alias: item}}

    async def __call__(self, scope, receive, send):
        try:
            data = await self.dispatch(scope, receive)
            status = 200
        except CommandError as error:
            status = error.status
            data = {"error": error.code}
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
        if status in (429, 503):
            delay = 60 if data.get("error") == "arm_cooldown" else 30
            headers.append((b"retry-after", str(delay).encode()))
        await send(
            {"type": "http.response.start", "status": status, "headers": headers}
        )
        await send({"type": "http.response.body", "body": body})

    async def dispatch(self, scope, receive):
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
        return await self.single_flight(
            partial(self.backend.run, action), path if method == "POST" else None,
            wait_when_busy=self.shared and method == "POST" and path == "/v1/alarm/arm",
        )

    async def single_flight(self, action, write_path=None, *, wait_when_busy=False):
        if wait_when_busy:
            # A status poll can briefly hold the shared account. Arming checks
            # the live alarm state only after this lock is acquired.
            try:
                async with asyncio.timeout(8):
                    while not self.lock.acquire(blocking=False):
                        await asyncio.sleep(0.1)
            except TimeoutError:
                raise CommandError(503, "busy") from None
        elif not self.lock.acquire(blocking=False):
            raise CommandError(503, "busy")

        def run():
            try:
                if write_path:
                    prior = self._state
                    self._record_write(write_path)
                result = action()
                if write_path:
                    self._record_write(write_path, result)
                    LOG.info("write site=%s path=%s result=%s", self.site, write_path,
                             "changed" if result.get("changed") else "unchanged")
                return result
            except CommandError as error:
                if write_path:
                    if error.code in ("provider_rejected", "arm_cooldown", "plug_cooldown"):
                        self._state = prior
                    LOG.info("write site=%s path=%s result=%s", self.site, write_path, error.code)
                raise
            except Exception:
                if write_path:
                    LOG.error("write site=%s path=%s result=internal_error", self.site, write_path)
                raise
            finally:
                self.lock.release()

        # Keep the backend lock until the worker finishes, even if HA disconnects.
        return await asyncio.shield(asyncio.to_thread(run))


class SiteRouter:
    def __init__(self, configs, account, directory):
        lock = Lock()
        self.listeners = {}
        for alias, config in configs.items():
            state = site_directory(directory, alias)
            state.mkdir(mode=0o700, parents=True, exist_ok=True)
            backend = Verisure(config, account=account, state_directory=state)
            app = App(backend, config, lock=lock, site=alias, shared=len(configs) > 1)
            self.listeners[config.port] = (app, InventoryReview(backend, config, state))

    async def refresh_status(self):
        """Stagger site batches and skip missed turns rather than catching up."""
        apps = [app for app, _ in self.listeners.values()]
        start = monotonic()
        phases = {app: index * SNAPSHOT_INTERVAL / len(apps) for index, app in enumerate(apps)}
        due = {app: start + phase for app, phase in phases.items()}
        while True:
            app = min(due, key=due.get)
            await asyncio.sleep(max(0, due[app] - monotonic()))
            now = monotonic()
            backoff = app.backend.account.backoff_until
            if now < backoff:
                due[app] = backoff + phases[app]
                continue
            try:
                await app.single_flight(app.poll_snapshot)
            except CommandError as error:
                if error.code != "busy":
                    raise
                due[app] = now + 2
                continue
            except Exception as error:  # noqa: BLE001 - Log only the type of unexpected failures.
                LOG.error("poll site=%s unexpected_error=%s", app.site, type(error).__name__)
            finished = monotonic()
            due[app] = now + SNAPSHOT_INTERVAL
            if due[app] <= finished:
                due[app] = finished + SNAPSHOT_INTERVAL

    async def refresh_telemetry(self):
        while True:
            for app, _ in self.listeners.values():
                feed = app.backend.telemetry
                if app.config.telemetry and monotonic() >= feed.next_poll:
                    try:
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
                maintenance = [asyncio.create_task(task()) for task in (self.refresh_status, self.refresh_telemetry)]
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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["serve", "enroll", "inventory", "inventory-review",
                                            "inventory-approve", "token", "check-config", "health"])
    parser.add_argument("--revision", help="Reviewed inventory revision to acknowledge")
    parser.add_argument("--site", help="Site alias for multi-site inventory commands")
    parser.add_argument(
        "--config", type=Path, default=Path("/etc/verisure-shim/config.toml")
    )
    parser.add_argument("--state-dir", type=Path, default=DEFAULT_STATE)
    args = parser.parse_args()
    if args.command == "token":
        print(secrets.token_urlsafe(32))
        return 0
    os.umask(0o077)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    try:
        # Legacy local review clients selected the socket using --state-dir.
        # With --site, verify the alias against the selected configuration.
        if args.command in ("inventory-review", "inventory-approve"):
            if args.command == "inventory-approve" and not args.revision:
                raise ValueError("inventory-approve requires --revision from inventory-review")
            if args.site is not None and args.site not in load_sites(args.config):
                raise ValueError("unknown site alias")
            state = site_directory(args.state_dir, args.site)
            result = asyncio.run(request_review(state, args.revision))
            print(json.dumps(result, indent=2))
            return 0 if result.get("ok") else 1

        configs = load_sites(args.config)
        first = next(iter(configs.values()))
        if args.command == "health":
            health(configs)
            return 0
        if args.command == "check-config":
            account = VerisureAccount(first, args.state_dir / "session.json")
            account._load_session()
            print("Configuration and account-bound session are valid")
            return 0
        if args.command == "inventory" and args.site not in configs:
            raise ValueError("choose a configured site with --site")
        with lock_state(args.state_dir) as cookie:
            account = VerisureAccount(first, cookie)
            if args.command == "serve":
                asyncio.run(serve(configs, account, args.state_dir))
            else:
                if args.command == "enroll":
                    result = account.enroll(
                        lambda: getpass("Verisure verification code: ")
                    )
                else:
                    backend = Verisure(configs[args.site], account=account)
                    result = backend.run(backend.inventory)
                print(json.dumps(result, indent=2))
    except CommandError as error:
        LOG.error("%s", error.code)
        return 1
    except Error as error:
        LOG.error("Verisure enrollment failed (%s)", type(error).__name__)
        return 1
    except (OSError, ValueError) as error:
        # TOML parser errors can contain fragments of a private configuration.
        if isinstance(error, tomllib.TOMLDecodeError):
            LOG.error("Invalid TOML configuration")
        else:
            LOG.error("%s", error)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
