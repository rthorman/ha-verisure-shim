"""Read and control one Verisure installation under its local policy."""

import json
import logging
from math import ceil
from time import monotonic, sleep, time

from verisure import Error, RateLimitError

from .account import VerisureAccount
from .cloud import (
    QUERY_BUDGET, TRANSIENT_READ_ERRORS, CommandError, field_from, installation_from_read, record,
)
from .state import save_json
from .telemetry import Telemetry

LOG = logging.getLogger("shim.upstream")
DISARMED = "DISARMED"
OBSERVATION_MAX_AGE = 90
PLUG_PREFLIGHT_BUDGET = 22
PLUG_CONFIRM_BUDGET = 12
PLUG_COOLDOWN_SECONDS = 15
ARM_TARGETS = {
    "away": ("ARMED_AWAY", "armStateArmAway"),
    "home": ("ARMED_HOME", "armStateArmHome"),
}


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
        self.poll_stage = None
        self.telemetry = Telemetry(config.installation)

    def run(self, action):
        return self.account.run(action)

    def _read(self, operation, *, budget=QUERY_BUDGET):
        return self.account.read_installation(operation, budget=budget)

    @staticmethod
    def alarm_state(reply):
        state = record(reply, "armState").get("statusType")
        if state not in (DISARMED, "ARMED_AWAY", "ARMED_HOME"):
            raise CommandError(502, "alarm_state_unknown")
        return state

    def alarm(self, *, budget=QUERY_BUDGET):
        response = self._read(self.session.arm_state(self.config.installation), budget=budget)
        return {"state": self.alarm_state(response)}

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
            try:
                self._persist_pending({name: deadline for name, deadline in self.pending.items()
                                       if name != key})
            except OSError:
                # The verified outcome stays valid. Until storage returns, the
                # existing marker still gates subsequent commands.
                LOG.error("Could not clear pending write journal")

    def _submit(self, key, operation, *, window=None, arming=False):
        if window is not None:
            window.remaining()
        if self.pending_path is not None:
            try:
                self._persist_pending({**self.pending, key: time() + 120})
            except OSError:
                raise CommandError(503, "command_state_unavailable", stage="pending_journal",
                                   before_write=True) from None
        if window is not None:
            try:
                window.submit()
            except CommandError:
                # The client left or the deadline expired during fsync.
                self._clear_pending(key)
                raise
        if arming:
            self.next_arm = monotonic() + 60
        else:
            self.next_plug_write[key] = monotonic() + PLUG_COOLDOWN_SECONDS
        try:
            return self.session.mutate_once(operation)
        except CommandError as error:
            if error.code == "provider_rejected":
                self._clear_pending(key)
            elif error.code == "verisure_backoff":
                self.account.defer_snapshot(error)
            raise
        finally:
            if window is not None:
                window.responded = monotonic()

    def arm(self, pin=None, *, window=None):
        target, result_key = ARM_TARGETS[self.config.arm_mode]
        budget = min(QUERY_BUDGET, window.remaining()) if window is not None else QUERY_BUDGET
        try:
            state = self.alarm(budget=budget)["state"]
        except CommandError as error:
            if error.code not in TRANSIENT_READ_ERRORS:
                raise
            raise CommandError(error.status, error.code, error.retry_after,
                               stage=error.stage or "arm_read", before_write=True) from None
        if window is not None:
            window.remaining()
        self._reconcile("alarm")
        if state == target:
            return {"state": target, "changed": False}
        if state != DISARMED:
            raise CommandError(409, "alarm_not_disarmed")
        now = monotonic()
        if now < self.next_arm:
            raise CommandError(429, "arm_cooldown")
        operation = (
            self.session.arm_away
            if self.config.arm_mode == "away"
            else self.session.arm_home
        )
        response = self._submit(
            "alarm", operation(pin if pin is not None else self.config.arm_pin,
                               self.config.installation, force_arm=False),
            window=window, arming=True,
        )
        transaction = response.get(result_key)
        if not isinstance(transaction, str) or not transaction:
            raise CommandError(502, "arm_command_unconfirmed")

        deadline = monotonic() + 18
        while monotonic() < deadline:
            sleep(1)
            remaining = deadline - monotonic()
            if remaining <= 0:
                break
            poll = self.session.poll_arm_state(transaction, target, self.config.installation)
            reply = self._confirm(self._read, poll, budget=min(QUERY_BUDGET, remaining))
            result = reply.get("armStateChangePollResult")
            if (
                result is None
                or isinstance(result, dict)
                and result.get("result") is None
            ):
                continue
            if isinstance(result, dict) and result.get("result") == "OK":
                remaining = deadline - monotonic()
                if remaining <= 0:
                    break
                if self._confirm(self.alarm, budget=min(QUERY_BUDGET, remaining))["state"] == target:
                    self._clear_pending("alarm")
                    return {"state": target, "changed": True}
                break
            elif isinstance(result, dict) and result.get("result") in ("DENIED", "REJECTED"):
                self._clear_pending("alarm")
                raise CommandError(403, "provider_rejected")
            break
        raise CommandError(502, "arm_command_unconfirmed")

    def _confirm(self, read, *args, **kwargs):
        """A failed read after submission cannot establish the outcome."""
        try:
            return read(*args, **kwargs)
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

    def _plug_record(self, label, *, budget=QUERY_BUDGET, recover=False, window=None):
        deadline = monotonic() + budget
        if window is not None:
            deadline = min(deadline, window.deadline)
        installation = self.config.installation
        inventory = self.session.smartplugs(installation)
        attempts = [(0, inventory)]
        if recover:
            attempts.extend(((1, self.session.smartplug(label, installation)), (2, inventory)))
        for attempt, (delay, operation) in enumerate(attempts, start=1):
            if monotonic() + delay >= deadline:
                break
            if delay:
                if window is not None:
                    window.remaining()
                sleep(delay)
            if window is not None:
                window.remaining()
            started = monotonic()
            remaining = deadline - started
            if remaining <= 0:
                break
            try:
                plugs = self._read(operation, budget=min(remaining, QUERY_BUDGET)).get("smartplugs")
            except CommandError as error:
                if error.code not in TRANSIENT_READ_ERRORS:
                    raise
                LOG.warning("plug read stage=%s error=%s attempt=%d query=%s elapsed_ms=%d",
                            error.stage or "inventory", error.code, attempt,
                            "inventory" if operation is inventory else "target", (monotonic() - started) * 1000)
                continue
            if window is not None:
                window.remaining()
            if monotonic() >= deadline:
                break
            return self._matching_plug(plugs, label)
        raise CommandError(502, "verisure_unavailable", stage="plug_read")

    @staticmethod
    def _matching_plug(plugs, label):
        if not isinstance(plugs, list):
            raise CommandError(502, "verisure_response_invalid")
        matching = [plug for plug in plugs if record(plug, "device").get("deviceLabel") == label]
        if len(matching) != 1:
            raise CommandError(502, "plug_unavailable")
        plug = matching[0]
        state = plug.get("currentState")
        if state not in ("ON", "OFF"):
            raise CommandError(502, "plug_state_unknown")
        return plug

    def plug(self, label):
        return {"on": self._plug_record(label)["currentState"] == "ON"}

    def set_plug(self, label, on, *, window=None):
        try:
            plug = self._plug_record(label, budget=PLUG_PREFLIGHT_BUDGET, recover=True, window=window)
        except CommandError as error:
            raise CommandError(error.status, error.code, error.retry_after,
                               stage=error.stage or "plug_read", before_write=True) from None
        if plug.get("isHazardous") is not False:
            raise CommandError(403, "plug_write_safety_unverified", before_write=True)
        if not self._identity_matches(label, plug["device"]):
            raise CommandError(403, "plug_identity_unverified", before_write=True)
        self._reconcile(label)
        if (plug["currentState"] == "ON") == on:
            return {"on": on, "changed": False}
        now = monotonic()
        if (remaining := self.next_plug_write.get(label, 0) - now) > 0:
            raise CommandError(429, "plug_cooldown", ceil(remaining))
        result = self._submit(
            label, self.session.set_smartplug(label, on, self.config.installation), window=window,
        )
        if result.get("SmartPlugSetState") is False:
            self._clear_pending(label)
            raise CommandError(403, "provider_rejected")
        if "SmartPlugSetState" not in result:
            raise CommandError(502, "plug_command_unconfirmed")
        deadline = monotonic() + PLUG_CONFIRM_BUDGET
        for _ in range(4):
            sleep(1)
            remaining = deadline - monotonic()
            if remaining <= 0:
                break
            try:
                confirmed = self._plug_record(label, budget=remaining)
            except CommandError as error:
                if error.code == "verisure_unavailable":
                    continue
                raise CommandError(502, "plug_command_unconfirmed", stage="plug_confirm") from None
            if confirmed.get("isHazardous") is not False or not self._identity_matches(label, confirmed["device"]):
                raise CommandError(502, "plug_command_unconfirmed", stage="plug_confirm_identity")
            if (confirmed["currentState"] == "ON") == on:
                self._clear_pending(label)
                return {"on": on, "changed": True}
        raise CommandError(502, "plug_command_unconfirmed", stage="plug_confirm")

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

    def snapshot(self, *, budget=None, site=None):
        """Read one site's batch and project the two feeds independently."""
        status = {"alarm": unavailable(), "plugs": {alias: unavailable() for alias in self.config.plugs}}
        self.poll_stage = None
        if monotonic() < self.account.backoff_until:
            return status, {"batch": "verisure_backoff"}
        operations = [self.session.arm_state(self.config.installation)]
        if self.config.plugs:
            operations.append(self.session.smartplugs(self.config.installation))
        errors = {}
        try:
            read_options = {} if budget is None else {"budget": budget}
            reply, delay = self.run(lambda: self.session.read_operations(*operations, **read_options))
        except CommandError as error:
            self.account.defer_snapshot(error)
            self.poll_stage = error.stage
            errors["batch"] = error.code
            return status, errors

        observed_at = time()
        fields = {}
        for feed, envelope in zip(("alarm", "plugs"), reply):
            try:
                fields[feed] = installation_from_read(envelope, delay)
            except CommandError as error:
                errors[feed] = error.code
                self.poll_stage = error.stage or self.poll_stage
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
