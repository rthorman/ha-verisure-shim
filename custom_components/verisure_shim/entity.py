"""Shared entity identity and discovery based on scoped capabilities."""

from datetime import UTC, datetime
from time import time

from homeassistant.core import callback
from homeassistant.helpers.device_registry import DeviceEntryType, DeviceInfo
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from . import DOMAIN


class ShimEntity(CoordinatorEntity):
    _attr_has_entity_name = True

    def __init__(self, entry, alias, suffix):
        super().__init__(entry.runtime_data)
        self.alias = alias
        key = "alarm" if alias is None else f"plug:{alias}"
        self._attr_unique_id = f"{entry.entry_id}:{key}:{suffix}"
        name = "Verisure alarm" if alias is None else alias.replace("-", " ").capitalize()
        if label := entry.data.get("name", "").strip():
            name = f"{label} {name.lower()}"
        self._attr_device_info = DeviceInfo(
            identifiers={(DOMAIN, f"{entry.entry_id}:{key}")},
            name=name,
            entry_type=DeviceEntryType.SERVICE,
        )

    @property
    def observed(self):
        return self.coordinator.observed(self.alias)

    @property
    def available(self):
        return self.observed is not None

    @property
    def extra_state_attributes(self):
        item = self.observed
        if item is None:
            return None
        return {
            "observation": item.availability,
            "observed_at": datetime.fromtimestamp(item.observed_at, UTC).isoformat(),
        }


class TelemetryEntity(CoordinatorEntity):
    """One read-only measurement on a stable, room-assignable device."""

    _attr_has_entity_name = True

    def __init__(self, entry, key, reading):
        super().__init__(entry.runtime_data)
        self.key = key
        self._attr_unique_id = f"{entry.entry_id}:telemetry:{key}"
        label = entry.data.get("name", "").strip()
        name = f"{label} {reading.name}" if label else reading.name
        self._attr_device_info = DeviceInfo(
            identifiers={(DOMAIN, f"{entry.entry_id}:telemetry:{reading.device}")},
            name=name,
        )

    @property
    def reading(self):
        if not self.coordinator.policy_current:
            return None
        return self.coordinator.data.snapshot.sensors.get(self.key)

    @property
    def available(self):
        item = self.reading
        if not item or not item.fresh:
            return False
        if item.kind in ("temperature", "humidity") and item.reported_at is not None:
            return -5 <= time() - item.reported_at <= 90 * 60
        return True

    @property
    def extra_state_attributes(self):
        item = self.reading
        if item and item.reported_at is not None:
            return {"reported_at": datetime.fromtimestamp(item.reported_at, UTC).isoformat()}
        return None


def add_dynamic(entry, async_add_entities, desired):
    coordinator = entry.runtime_data
    known = set()

    @callback
    def discover():
        if not coordinator.policy_current:
            return
        new = []
        for key, make in desired(coordinator.data):
            if key not in known:
                known.add(key)
                new.append(make())
        if new:
            async_add_entities(new)

    discover()
    entry.async_on_unload(coordinator.async_add_listener(discover))
