"""Home Assistant client for the isolated Verisure shim."""

from homeassistant.config_entries import ConfigEntry
from homeassistant.const import Platform
from homeassistant.helpers.aiohttp_client import async_get_clientsession

from .api import ShimClient, tls_context
from .arm_view import ArmView, read_http_test
from .coordinator import Coordinator

DOMAIN = "verisure_shim"
PLATFORMS = (Platform.SENSOR, Platform.BINARY_SENSOR, Platform.BUTTON, Platform.SWITCH)
type ShimEntry = ConfigEntry[Coordinator]


async def async_setup(hass, config):
    http_test = await hass.async_add_executor_job(
        read_http_test, hass.config.path("verisure-shim-http-test.json")
    )
    hass.http.register_view(ArmView(hass, DOMAIN, http_test))
    return True


async def make_client(hass, data):
    context = await hass.async_add_executor_job(
        tls_context, data.get("certificate", "")
    )
    return ShimClient(
        async_get_clientsession(hass), data["url"], data["token"], context
    )


async def async_setup_entry(hass, entry: ShimEntry):
    coordinator = Coordinator(hass, entry, await make_client(hass, entry.data))
    await coordinator.async_config_entry_first_refresh()
    entry.runtime_data = coordinator
    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)
    return True


async def async_unload_entry(hass, entry: ShimEntry):
    return await hass.config_entries.async_unload_platforms(entry, PLATFORMS)
