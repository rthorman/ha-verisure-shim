"""Own one trusted-device session and the shared Verisure account backoff."""

import json
import secrets
import tempfile
from contextlib import contextmanager
from hashlib import scrypt
from hmac import compare_digest
from http.cookiejar import Cookie
from math import ceil
from pathlib import Path
from time import monotonic

import requests
from verisure import AuthenticationError, Error, LoginError, RateLimitError

from .cloud import (
    QUERY_BUDGET, CloudSession, CommandError, data_from, field_from, installation_from_read, record,
)
from .diagnostics import provider_activity
from .state import save_json

SESSION_REFRESH_INTERVAL = 480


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

    def read_installation(self, operation, *, budget=QUERY_BUDGET):
        try:
            replies, delay = self.session.read_operations(operation, budget=budget)
            return installation_from_read(replies[0], delay)
        except CommandError as error:
            self.defer_snapshot(error)
            raise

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
            raise CommandError(503, "verisure_backoff", ceil(self.backoff_until - now), before_write=True)
        stage = "session_refresh"
        try:
            if self.last_refresh is None or now - self.last_refresh > SESSION_REFRESH_INTERVAL:
                with provider_activity("session"):
                    self._refresh()
            stage = "request"
            return action()
        except CommandError as error:
            if stage == "session_refresh":
                error.before_write = True
            raise
        except RateLimitError:
            self.backoff_until = monotonic() + 30
            raise CommandError(503, "verisure_backoff", stage=stage,
                               before_write=stage == "session_refresh") from None
        except LoginError:
            self.last_refresh = None
            self.backoff_until = monotonic() + 30
            raise CommandError(503, "verisure_authentication_failed", stage=stage,
                               before_write=stage == "session_refresh") from None
        except (Error, OSError, ValueError):
            if stage != "session_refresh":
                raise
            raise CommandError(502, "verisure_unavailable", stage=stage,
                               before_write=True) from None
