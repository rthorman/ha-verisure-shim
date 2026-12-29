"""Separate arm and one-direction plug controls."""

from homeassistant.components.button import ButtonEntity

from .entity import ShimEntity, add_dynamic


class ControlButton(ShimEntity, ButtonEntity):
    def __init__(self, entry, alias, action):
        super().__init__(entry, alias, action)
        self.action = action
        self._arm_mode = None
        if action == "arm":
            self._arm_mode = self.coordinator.data.capabilities.arm_mode
            self._attr_name = f"Arm {self._arm_mode}"
        else:
            self._attr_name = {"on": "Turn on", "off": "Turn off"}[action]

    @property
    def available(self):
        if not self.coordinator.control_granted(self.alias, self.action, control="button"):
            return False
        # A previously named arm button cannot silently change its target.
        return self.alias is not None or self.coordinator.data.capabilities.arm_mode == self._arm_mode

    @property
    def extra_state_attributes(self):
        attributes = super().extra_state_attributes or {}
        if self.alias is None and self.available and self.coordinator.policy_current:
            return {
                **attributes,
                "arm_mode": self._arm_mode,
            }
        return attributes

    async def async_press(self):
        await self.coordinator.run_command(
            self.alias, self.action, self._context, control="button", expected_arm_mode=self._arm_mode
        )


async def async_setup_entry(hass, entry, async_add_entities):
    def desired(data):
        capabilities = data.capabilities
        if capabilities.arm_mode is not None and not capabilities.arm_pin_required:
            yield (None, "arm"), lambda: ControlButton(entry, None, "arm")
        for alias, policy in capabilities.plugs.items():
            if policy.on != policy.off:
                action = "on" if policy.on else "off"
                yield (
                    (alias, action),
                    lambda alias=alias, action=action: ControlButton(
                        entry, alias, action
                    ),
                )

    add_dynamic(entry, async_add_entities, desired)
