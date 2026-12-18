"""Set up, reconfigure or rotate the scoped HTTPS token."""

import ssl

import voluptuous as vol
from homeassistant.config_entries import ConfigFlow
from homeassistant.helpers.selector import (
    TextSelector,
    TextSelectorConfig,
    TextSelectorType,
)

from . import DOMAIN, make_client
from .api import ShimError, origin


class ShimConfigFlow(ConfigFlow, domain=DOMAIN):
    VERSION = 1

    async def async_step_user(self, user_input=None):
        return await self._form("user", user_input)

    async def async_step_reconfigure(self, user_input=None):
        return await self._form(
            "reconfigure", user_input, self._get_reconfigure_entry()
        )

    async def async_step_reauth(self, entry_data):
        return await self.async_step_reauth_confirm()

    async def async_step_reauth_confirm(self, user_input=None):
        return await self._form("reauth_confirm", user_input, self._get_reauth_entry())

    async def _form(self, step, user_input, entry=None):
        errors = {}
        if user_input is not None:
            try:
                data = {**user_input, "url": origin(user_input["url"])}
                if entry is not None and data["url"] != entry.unique_id:
                    return self.async_abort(reason="different_origin")
                client = await make_client(self.hass, data)
                capabilities = await client.capabilities()
                await client.snapshot(capabilities)
            except ssl.SSLError:
                errors["base"] = "certificate_invalid"
            except ValueError:
                errors["base"] = "invalid_configuration"
            except ShimError as error:
                errors["base"] = {
                    "unauthorized": "invalid_auth",
                    "protocol_mismatch": "incompatible",
                    "certificate_invalid": "certificate_invalid",
                }.get(error.reason, "cannot_connect")
            else:
                if entry is not None:
                    return self.async_update_reload_and_abort(entry, data_updates=data)
                await self.async_set_unique_id(data["url"])
                self._abort_if_unique_id_configured()
                return self.async_create_entry(
                    title=data.get("name", "").strip() or "Verisure shim", data=data
                )

        initial = entry.data if entry is not None else {}
        schema = vol.Schema(
            {
                vol.Required("url"): str,
                vol.Required("token"): TextSelector(
                    TextSelectorConfig(type=TextSelectorType.PASSWORD)
                ),
                vol.Optional("certificate", default=""): TextSelector(
                    TextSelectorConfig(multiline=True)
                ),
            }
        )
        if step == "user":
            schema = schema.extend({vol.Optional("name", default=""): str})
        suggested = {
            key: initial[key] for key in ("url", "certificate") if key in initial
        }
        return self.async_show_form(
            step_id=step,
            data_schema=self.add_suggested_values_to_schema(schema, suggested),
            errors=errors,
        )
