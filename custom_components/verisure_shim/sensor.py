"""Read-only alarm and last-command-failure sensors."""

from datetime import UTC, datetime

from homeassistant.components.sensor import SensorDeviceClass, SensorEntity, SensorStateClass
from homeassistant.const import PERCENTAGE, UnitOfTemperature
from homeassistant.helpers.entity import EntityCategory

from .entity import ShimEntity, TelemetryEntity, add_dynamic

TELEMETRY_CLASS = {
    "temperature": ("Temperature", SensorDeviceClass.TEMPERATURE, UnitOfTemperature.CELSIUS),
    "humidity": ("Humidity", SensorDeviceClass.HUMIDITY, PERCENTAGE),
    "camera-capture": ("Last capture", SensorDeviceClass.TIMESTAMP, None),
}


class AlarmStatus(ShimEntity, SensorEntity):
    _attr_name = "Status"

    def __init__(self, entry):
        super().__init__(entry, None, "status")

    @property
    def native_value(self):
        item = self.observed
        return item.state.lower() if item and item.state is not None else None


class ControlStatus(ShimEntity, SensorEntity):
    """Expose the current gate without making an actuator service call."""

    _attr_name = "Control status"

    def __init__(self, entry, alias):
        super().__init__(entry, alias, "control_status")

    @property
    def available(self):
        return True

    @property
    def native_value(self):
        data = self.coordinator.data
        if data is None:
            return "observation_required"
        caps = data.capabilities
        if self.alias is None:
            action = "arm" if caps.arm_mode else None
        else:
            action = next((name for name in ("on", "off")
                           if caps.allows(self.alias, name)), None)
        if action is None:
            return "read_only"
        return self.coordinator.control_block(self.alias, action) or "ready"


class LastFailure(ShimEntity, SensorEntity):
    _attr_name = "Last failed command"
    _attr_entity_category = EntityCategory.DIAGNOSTIC

    def __init__(self, entry, alias):
        super().__init__(entry, alias, "last_failure")

    @property
    def available(self):
        return True

    @property
    def native_value(self):
        outcome = self.coordinator.failures.get(self.alias)
        return outcome["reason"] if outcome else None

    @property
    def extra_state_attributes(self):
        return self.coordinator.failures.get(self.alias)


class TelemetrySensor(TelemetryEntity, SensorEntity):
    def __init__(self, entry, key, reading):
        super().__init__(entry, key, reading)
        self._attr_name, self._attr_device_class, self._attr_native_unit_of_measurement = (
            TELEMETRY_CLASS[reading.kind]
        )
        if self._attr_native_unit_of_measurement is not None:
            self._attr_state_class = SensorStateClass.MEASUREMENT

    @property
    def native_value(self):
        item = self.reading
        if item is None or not item.fresh or item.value is None:
            return None
        if item.kind == "camera-capture":
            return datetime.fromtimestamp(item.value, UTC)
        return item.value


async def async_setup_entry(hass, entry, async_add_entities):
    async_add_entities([AlarmStatus(entry), ControlStatus(entry, None), LastFailure(entry, None)])

    def desired(data):
        capabilities = data.capabilities
        for alias, policy in capabilities.plugs.items():
            yield (alias, "control_status"), lambda alias=alias: ControlStatus(entry, alias)
            if policy.on or policy.off:
                yield (alias, "last_failure"), lambda alias=alias: LastFailure(entry, alias)
        for key, reading in data.snapshot.sensors.items():
            if reading.kind in TELEMETRY_CLASS:
                yield ("telemetry", key), lambda key=key, reading=reading: TelemetrySensor(
                    entry, key, reading
                )

    add_dynamic(entry, async_add_entities, desired)
