"""Coordinate status, permission changes and explicit command outcomes."""

import asyncio
import logging
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from time import monotonic, time

from homeassistant.config_entries import ConfigEntryState
from homeassistant.exceptions import ConfigEntryAuthFailed, HomeAssistantError
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator, UpdateFailed

from .api import MAX_AGE, Capabilities, Observation, ShimError, Snapshot

LOGGER = logging.getLogger(__name__)
EVENT = "verisure_shim_command_failed"
MESSAGES = {
    "local_denied": "The shim policy or current alarm state blocked this action.",
    "provider_denied": "Verisure rejected this action.",
    "safety_veto": "The shim could not verify that this plug is safe to operate.",
    "busy": "The shim is busy. Check the current state before trying again.",
    "cooldown": "The shim is waiting for the safety cooldown to finish.",
    "unavailable": "The shim or a current observation is unavailable.",
    "unconfirmed": "The command may have been sent. Its outcome is unconfirmed.",
}


@dataclass(frozen=True)
class Data:
    capabilities: Capabilities
    snapshot: Snapshot
    checked_at: float


class Coordinator(DataUpdateCoordinator[Data]):
    def __init__(self, hass, entry, client):
        super().__init__(
            hass,
            LOGGER,
            config_entry=entry,
            name="Verisure shim",
            update_interval=timedelta(seconds=30),
        )
        self.client = client
        self.entry = entry
        self._lock = asyncio.Lock()
        self._blocked_until = 0.0
        self._cooldown_until: dict[str | None, float] = {}
        self._poll_failures = 0
        self._needs_observation = set()
        self.failures = {}

    def _defer(self, delay):
        self._blocked_until = max(self._blocked_until, monotonic() + delay)

    async def _async_update_data(self):
        async with self._lock:
            if (remaining := self._blocked_until - monotonic()) > 0:
                raise UpdateFailed(
                    "Waiting for the shim's retry interval", retry_after=remaining
                )
            try:
                capabilities = await self.client.capabilities()
                snapshot = await self.client.snapshot(capabilities)
            except ShimError as error:
                if error.reason == "unauthorized":
                    raise ConfigEntryAuthFailed("The shim token was rejected") from None
                self._poll_failures = min(self._poll_failures + 1, 4)
                retry = max(
                    error.retry_after or 0,
                    min(30 * 2 ** (self._poll_failures - 1), 300),
                )
                self._defer(retry)
                raise UpdateFailed(
                    f"Shim read failed ({error.reason})", retry_after=retry
                ) from None
            self._poll_failures = 0
            self.update_interval = timedelta(seconds=10 if capabilities.cached_state else 30)
            if snapshot.retry_after:
                self._defer(snapshot.retry_after)
            self._needs_observation = {
                alias
                for alias in self._needs_observation
                if (item := snapshot.observation(alias)) is None
                or not item.fresh
                or item.availability != "available"
            }
            return Data(capabilities, snapshot, monotonic())

    @property
    def policy_current(self):
        return (
            self.last_update_success
            and self.data is not None
            and monotonic() - self.data.checked_at <= MAX_AGE
        )

    def observed(self, alias):
        if not self.policy_current:
            return None
        item = self.data.snapshot.observation(alias)
        return item if item and item.fresh else None

    def control_granted(self, alias, action, control):
        # HA skips unavailable entities before dispatching service calls.
        # Keep granted controls callable so run_command can report refusals.
        if self.data is None:
            return False
        caps = self.data.capabilities
        if not caps.allows(alias, action):
            return False
        if alias is None:
            return control != "button" or not caps.arm_pin_required
        if control is None:
            return True
        both = caps.allows(alias, "on") and caps.allows(alias, "off")
        return both if control == "switch" else not both

    def control_block(self, alias, action, control=None):
        if not self.policy_current:
            return "observation_required"
        if not self.control_granted(alias, action, control):
            return "policy_denied"
        if self.data.capabilities.revision is None:
            return "policy_changed"
        now = monotonic()
        if now < self._cooldown_until.get(alias, 0):
            return "arm_cooldown" if alias is None else "plug_cooldown"
        item = self.observed(alias)
        if (
            now < self._blocked_until
            or alias in self._needs_observation
            or item is None
            or item.availability != "available"
        ):
            return "observation_required"
        if not item.write_ready:
            return "observation_required" if alias is None else "plug_write_not_ready"
        caps = self.data.capabilities
        if alias is None and item.state not in (
            "DISARMED",
            f"ARMED_{caps.arm_mode.upper()}",
        ):
            return "alarm_not_disarmed"
        return None

    def _fail(self, alias, action, error, context):
        details = {
            "target": "alarm" if alias is None else "plug",
            "alias": "alarm" if alias is None else alias,
            "direction": action,
            "site": self.entry.title,
            "entry_id": self.entry.entry_id,
            "category": error.category,
            "reason": error.reason,
            "timestamp": datetime.now(UTC).isoformat(),
        }
        self.failures[alias] = details
        self.hass.bus.async_fire(EVENT, details, context=context)
        self.async_update_listeners()

    async def run_command(self, alias, action, context=None, *, control=None, pin=None):
        async with self._lock:
            dispatched = False
            try:
                if (
                    self.entry.state is not ConfigEntryState.LOADED
                    or getattr(self.entry, "runtime_data", None) is not self
                ):
                    raise ShimError("observation_required")
                if reason := self.control_block(alias, action, control):
                    raise ShimError(reason)
                caps = self.data.capabilities
                dispatched = True
                confirmed = await self.client.command(caps, alias, action, pin=pin)
            except asyncio.CancelledError:
                if dispatched:
                    self._needs_observation.add(alias)
                    self._fail(alias, action, ShimError("command_unconfirmed"), context)
                    self.hass.async_create_task(self.async_request_refresh())
                raise
            except ShimError as error:
                if error.retry_after:
                    if error.category == "cooldown":
                        self._cooldown_until[alias] = monotonic() + error.retry_after
                    else:
                        self._defer(error.retry_after)
                if error.category == "unconfirmed":
                    self._needs_observation.add(alias)
                if error.reason in (
                    "unknown_route",
                    "unauthorized",
                    "protocol_mismatch",
                    "policy_changed",
                ):
                    self.async_set_update_error(
                        UpdateFailed("Shim policy must be refreshed")
                    )
                self._fail(alias, action, error, context)
                # The coordinator debounces this read. Never retry a write.
                self.hass.async_create_task(self.async_request_refresh())
                raise HomeAssistantError(MESSAGES[error.category]) from None
            current = self.data.snapshot
            # A reported write success includes a server read-back. The policy
            # freshness deadline is independent and remains unchanged.
            item = Observation("available", confirmed, time(), True)
            if alias is None:
                current = replace(current, alarm=item)
            else:
                current = replace(current, plugs={**current.plugs, alias: item})
            self.async_set_updated_data(replace(self.data, snapshot=current))
            self.hass.async_create_task(self.async_request_refresh())
