"""Accept a PIN for one arm request without putting it into HA service data."""

import json
from pathlib import Path
import re
from time import time

from aiohttp import web
from homeassistant.components.http import HomeAssistantView
from homeassistant.components.http.const import KEY_HASS_USER
from homeassistant.core import Context
from homeassistant.exceptions import HomeAssistantError


def read_http_test(path):
    try:
        data = json.loads(Path(path).read_text())
        entry = data["entry_id"]
        expires = data["expires_at"]
    except (OSError, ValueError, TypeError, KeyError):
        return None
    if isinstance(entry, str) and type(expires) in (int, float):
        return entry, expires
    return None


def reply(message, status):
    return web.json_response({"message": message}, status=status,
                             headers={"Cache-Control": "no-store"})


class ArmView(HomeAssistantView):
    url = "/api/verisure_shim/arm_away/{entry_id}"
    name = "api:verisure_shim:arm_away"
    requires_auth = True

    def __init__(self, hass, domain, http_test):
        self.hass = hass
        self.domain = domain
        self.http_test = http_test

    async def post(self, request, entry_id):
        user = request[KEY_HASS_USER]
        if not user.is_admin:
            return reply("Administrator access is required.", 403)
        if not request.secure and (self.http_test is None
                                   or self.http_test[0] != entry_id
                                   or time() >= self.http_test[1]):
            return reply("Use HTTPS to enter the alarm PIN.", 403)
        entry = self.hass.config_entries.async_get_entry(entry_id)
        if entry is None or entry.domain != self.domain or not hasattr(entry, "runtime_data"):
            return reply("Alarm unavailable.", 404)
        coordinator = entry.runtime_data
        data = coordinator.data
        if data is None or data.capabilities.arm_mode != "away" or not data.capabilities.arm_pin_required:
            return reply("PIN arming is unavailable for this alarm.", 403)
        if request.content_type != "application/json" or not 1 <= (request.content_length or 0) <= 64:
            return reply("Enter a 4–8 digit alarm PIN.", 400)
        try:
            payload = await request.json()
        except (ValueError, UnicodeError):
            return reply("Enter a 4–8 digit alarm PIN.", 400)
        pin = payload.get("pin") if isinstance(payload, dict) else None
        if not isinstance(pin, str) or not re.fullmatch(r"[0-9]{4,8}", pin):
            return reply("Enter a 4–8 digit alarm PIN.", 400)
        try:
            await coordinator.run_command(None, "arm", Context(user_id=user.id), pin=pin)
        except HomeAssistantError as error:
            return reply(str(error), 409)
        if not request.secure:
            self.http_test = None
        return reply("Away arming confirmed.", 200)
