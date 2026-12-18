"""Persistent, read-only status for each configured plug."""

from homeassistant.components.binary_sensor import BinarySensorDeviceClass, BinarySensorEntity

from .entity import ShimEntity, TelemetryEntity, add_dynamic

TELEMETRY_CLASS = {
    "door": ("Contact", BinarySensorDeviceClass.DOOR),
    "window": ("Contact", BinarySensorDeviceClass.WINDOW),
    "opening": ("Contact", BinarySensorDeviceClass.OPENING),
    "unlocked": ("Lock status", BinarySensorDeviceClass.LOCK),
    "connectivity": ("Last broadband test", BinarySensorDeviceClass.CONNECTIVITY),
    "camera-configured": ("Configured", None),
}


class PlugStatus(ShimEntity, BinarySensorEntity):
    _attr_name = "Status"

    def __init__(self, entry, alias):
        super().__init__(entry, alias, "status")

    @property
    def is_on(self):
        return self.observed.state if self.observed else None


class TelemetryBinarySensor(TelemetryEntity, BinarySensorEntity):
    def __init__(self, entry, key, reading):
        super().__init__(entry, key, reading)
        self._attr_name, self._attr_device_class = TELEMETRY_CLASS[reading.kind]

    @property
    def is_on(self):
        item = self.reading
        return item.value if item and item.fresh else None


async def async_setup_entry(hass, entry, async_add_entities):
    def desired(data):
        capabilities = data.capabilities
        for alias in capabilities.plugs:
            yield ("plug", alias), lambda alias=alias: PlugStatus(entry, alias)
        for key, reading in data.snapshot.sensors.items():
            if reading.kind in TELEMETRY_CLASS:
                yield ("telemetry", key), lambda key=key, reading=reading: TelemetryBinarySensor(
                    entry, key, reading
                )

    add_dynamic(entry, async_add_entities, desired)
