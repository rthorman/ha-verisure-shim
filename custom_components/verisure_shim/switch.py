"""Switches require both local permissions and confirmed state."""

from homeassistant.components.switch import SwitchEntity

from .entity import ShimEntity, add_dynamic


class PlugSwitch(ShimEntity, SwitchEntity):
    _attr_name = None

    def __init__(self, entry, alias):
        super().__init__(entry, alias, "switch")

    @property
    def available(self):
        return self.coordinator.control_granted(self.alias, "on", control="switch")

    @property
    def is_on(self):
        return self.observed.state if self.observed else None

    async def async_turn_on(self, **kwargs):
        await self.coordinator.run_command(
            self.alias, "on", self._context, control="switch"
        )

    async def async_turn_off(self, **kwargs):
        await self.coordinator.run_command(
            self.alias, "off", self._context, control="switch"
        )


async def async_setup_entry(hass, entry, async_add_entities):
    def desired(data):
        capabilities = data.capabilities
        for alias, policy in capabilities.plugs.items():
            if policy.on and policy.off:
                yield alias, lambda alias=alias: PlugSwitch(entry, alias)

    add_dynamic(entry, async_add_entities, desired)
