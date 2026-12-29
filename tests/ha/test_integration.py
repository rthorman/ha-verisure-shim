"""Exercise the custom integration in Core against the actual shim HTTP app."""

import asyncio
import json
import os
import shutil
import socket
import subprocess
import tempfile
import unittest
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
from threading import Event
from time import time
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

import aiohttp
import uvicorn
from homeassistant import bootstrap, loader
from homeassistant.config_entries import ConfigEntryState
from homeassistant.core import HomeAssistant, callback
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers import entity_registry

from custom_components.verisure_shim.api import ShimClient, ShimError, tls_context
from custom_components.verisure_shim.arm_view import ArmView
from custom_components.verisure_shim.button import ControlButton
from custom_components.verisure_shim.coordinator import EVENT
from shim.cloud import CommandError
from shim.command import WriteWindow
from shim.config import PlugPolicy
from shim.service import App
from shim.upstream import observation, unavailable

DOMAIN = "verisure_shim"
TOKEN = "a" * 43
POLICIES = {
    "both": PlugPolicy("test-both", True, True),
    "on-only": PlugPolicy("test-on", True, False),
    "off-only": PlugPolicy("test-off", False, True),
    "read-only": PlugPolicy("test-read"),
}


class ArmViewTests(unittest.IsolatedAsyncioTestCase):
    async def test_only_admins_using_https_can_arm_enabled_entry(self):
        class Request(dict):
            secure = False
            content_type = "application/json"
            content_length = 14

            async def json(self):
                return {"pin": "1639"}

        coordinator = Mock()
        coordinator.data.capabilities = SimpleNamespace(arm_mode="away", arm_pin_required=True)
        coordinator.run_command = AsyncMock()
        hass = Mock()
        hass.config_entries.async_get_entry.return_value = SimpleNamespace(
            domain=DOMAIN, state=ConfigEntryState.LOADED, runtime_data=coordinator,
        )
        view = ArmView(hass, DOMAIN)
        request = Request(hass_user=SimpleNamespace(is_admin=False, id="test"))
        request.secure = True
        self.assertEqual((await view.post(request, "allowed")).status, 403)
        request["hass_user"].is_admin = True
        request.secure = False
        self.assertEqual((await view.post(request, "allowed")).status, 403)
        request.secure = True
        entry = hass.config_entries.async_get_entry.return_value
        entry.state = ConfigEntryState.NOT_LOADED
        self.assertEqual((await view.post(request, "allowed")).status, 404)
        entry.state = ConfigEntryState.LOADED
        coordinator.data.capabilities.arm_mode = None
        self.assertEqual((await view.post(request, "allowed")).status, 403)
        coordinator.run_command.assert_not_called()
        coordinator.data.capabilities.arm_mode = "away"
        self.assertEqual((await view.post(request, "allowed")).status, 200)
        coordinator.run_command.assert_awaited_once()
        self.assertEqual(coordinator.run_command.await_args.kwargs, {"pin": "1639"})

        async def change_policy_while_reading():
            coordinator.data = SimpleNamespace(
                capabilities=SimpleNamespace(arm_mode="home", arm_pin_required=True)
            )
            return {"pin": "1639"}

        request.json = change_policy_while_reading
        self.assertEqual((await view.post(request, "allowed")).status, 409)
        coordinator.run_command.assert_awaited_once()


class Backend:
    def __init__(self):
        self.atomic_error = None
        self.plugs = {policy.device_id: False for policy in POLICIES.values()}
        self.writes = []
        self.hazard = False
        self.stale = False
        self.absent = set()
        self.telemetry = SimpleNamespace(current=self.sensors)
        self.account = SimpleNamespace(backoff_until=0)
        self.pending = {}

    def run(self, action):
        return action()

    def alarm(self):
        return {"state": "DISARMED"}

    def arm(self, *, window):
        window.submit()
        self.writes.append(("alarm", "arm"))
        return {"state": "ARMED_AWAY", "changed": True}

    def plug(self, label):
        return {"on": self.plugs[label]}

    def set_plug(self, label, on, *, window):
        if self.atomic_error is None or not self.atomic_error.before_write:
            window.submit()
        self.writes.append((label, on))
        if self.atomic_error:
            raise self.atomic_error
        changed = self.plugs[label] != on
        self.plugs[label] = on
        return {"on": on, "changed": changed}

    def sensors(self):
        now = time()
        return {
            f"{kind}-{'a' * 24}": {
                "kind": kind, "device": "a" * 24, "name": "Example room A",
                "value": value, "observed_at": now, "reported_at": now - 60,
            }
            for kind, value in (("temperature", 20.5), ("humidity", 44), ("opening", False))
        }

    def snapshot(self, *, budget=None, site=None):
        now = time() - (95 if self.stale else 0)
        return {
            "alarm": observation("DISARMED", now),
            "plugs": {
                alias: unavailable()
                if alias in self.absent
                else observation(self.plugs[policy.device_id], now, not self.hazard)
                for alias, policy in self.config.plugs.items()
            },
        }, {}

class ContractTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        asyncio.get_running_loop().set_debug(False)
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.key = self.directory / "key.pem"
        self.cert = self.directory / "cert.pem"
        await asyncio.to_thread(
            subprocess.run,
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-noenc",
                "-days",
                "1",
                "-subj",
                "/CN=127.0.0.1",
                "-addext",
                "subjectAltName=IP:127.0.0.1",
                "-addext",
                "basicConstraints=critical,CA:FALSE",
                "-addext",
                "keyUsage=critical,digitalSignature",
                "-addext",
                "extendedKeyUsage=serverAuth",
                "-keyout",
                str(self.key),
                "-out",
                str(self.cert),
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        self.pem = self.cert.read_text()
        self.backend = Backend()
        self.old = False
        self.replace_app()
        listener = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(listener.close)
        self.port = listener.getsockname()[1]
        self.url = f"https://127.0.0.1:{self.port}"
        server = uvicorn.Server(
            uvicorn.Config(
                self.asgi,
                ssl_keyfile=str(self.key),
                ssl_certfile=str(self.cert),
                interface="asgi3",
                lifespan="off",
                log_level="error",
                access_log=False,
            )
        )
        task = asyncio.create_task(server.serve(sockets=[listener]))

        async def shutdown():
            server.should_exit = True
            await task

        self.addAsyncCleanup(shutdown)
        async with asyncio.timeout(5):
            while not server.started:
                await asyncio.sleep(0.01)

    def replace_app(self, policies=None, *, arm=True, arm_mode="away", token=TOKEN):
        self.backend.config = SimpleNamespace(
            installation="test-installation",
            allow_arm=arm,
            arm_mode=arm_mode,
            token=token,
            plugs=POLICIES if policies is None else policies,
        )
        self.app = App(self.backend, self.backend.config)
        self.app.poll_snapshot()

    async def asgi(self, scope, receive, send):
        if self.old and scope["path"] in ("/v1/capabilities", "/v1/state"):
            await send({"type": "http.response.start", "status": 404, "headers": []})
            await send({"type": "http.response.body", "body": b"{}"})
            return
        await self.app(scope, receive, send)

    async def test_tls_wrong_certificate_and_previous_pair(self):
        async with aiohttp.ClientSession() as session:
            client = ShimClient(session, self.url, TOKEN, tls_context(self.pem))
            async with session.get(
                self.url + "/v1/capabilities",
                ssl=tls_context(self.pem),
                headers={"Authorization": f"Bearer {TOKEN}"},
            ) as response:
                self.assertEqual(response.status, 200, await response.text())
            self.assertEqual((await client.capabilities()).arm_mode, "away")
            self.assertEqual(
                (await client.snapshot(await client.capabilities())).alarm.state,
                "DISARMED",
            )
            for url, certificate in (
                (f"https://localhost:{self.port}", self.pem),
                (self.url, ""),
            ):
                wrong = ShimClient(session, url, TOKEN, tls_context(certificate))
                with self.assertRaisesRegex(ShimError, "certificate_invalid"):
                    await wrong.capabilities()
            with patch.dict(os.environ, {"SSL_CERT_FILE": str(self.cert)}):
                default_client = ShimClient(session, self.url, TOKEN, tls_context(""))
                self.assertEqual((await default_client.capabilities()).arm_mode, "away")
            async with session.get(
                self.url + "/v1/alarm",
                ssl=tls_context(self.pem),
                headers={"Authorization": f"Bearer {TOKEN}"},
            ) as response:
                self.assertEqual(await response.json(), {"state": "DISARMED"})
            self.old = True
            with self.assertRaisesRegex(ShimError, "protocol_mismatch"):
                await client.capabilities()
            self.old = False
            self.replace_app(token="b" * 43)
            with self.assertRaisesRegex(ShimError, "unauthorized"):
                await client.capabilities()
            self.assertEqual(self.backend.writes, [])

    async def load_ha(self):
        conf = self.directory / "ha"
        conf.mkdir()
        repo = Path(__file__).resolve().parents[2]
        shutil.copytree(
            repo / "custom_components",
            conf / "custom_components",
            ignore=shutil.ignore_patterns("__pycache__"),
        )
        hass = HomeAssistant(str(conf))
        loader.async_setup(hass)
        hass.config.skip_pip = True
        self.addAsyncCleanup(hass.async_stop, force=True)
        self.assertIs(
            await bootstrap.async_from_config_dict({"homeassistant": {}}, hass), hass
        )
        flow = await hass.config_entries.flow.async_init(
            DOMAIN, context={"source": "user"}
        )
        self.assertEqual(flow["type"], "form")
        result = await hass.config_entries.flow.async_configure(
            flow["flow_id"],
            {
                "url": self.url,
                "token": TOKEN,
                "certificate": self.pem,
            },
        )
        self.assertEqual(result["type"], "create_entry", result.get("errors", {}))
        await hass.async_block_till_done()
        return hass, result["result"]

    async def test_ha_entities_revocation_and_visible_failures(self):
        hass, entry = await self.load_ha()
        self.assertEqual(entry.runtime_data.update_interval, timedelta(seconds=10))
        registry = entity_registry.async_get(hass)

        def find(platform, key):
            return registry.async_get_entity_id(
                platform, DOMAIN, f"{entry.entry_id}:{key}"
            )

        switch = find("switch", "plug:both:switch")
        self.assertEqual(hass.states.get(switch).state, "off")
        self.assertIsNotNone(find("sensor", "alarm:status"))
        self.assertIsNotNone(find("button", "alarm:arm"))
        alarm_control = find("sensor", "alarm:control_status")
        plug_control = find("sensor", "plug:both:control_status")
        self.assertEqual(hass.states.get(alarm_control).state, "ready")
        self.assertEqual(hass.states.get(plug_control).state, "ready")
        self.assertIsNotNone(find("binary_sensor", "plug:both:status"))
        temperature = find("sensor", f"telemetry:temperature-{'a' * 24}")
        humidity = find("sensor", f"telemetry:humidity-{'a' * 24}")
        contact = find("binary_sensor", f"telemetry:opening-{'a' * 24}")
        self.assertEqual(hass.states.get(temperature).state, "20.5")
        self.assertEqual(hass.states.get(humidity).state, "44")
        self.assertEqual(hass.states.get(contact).state, "off")
        self.assertEqual(registry.async_get(temperature).device_id,
                         registry.async_get(humidity).device_id)
        self.assertIsNone(find("switch", f"telemetry:opening-{'a' * 24}"))
        for alias, actions in (
            ("on-only", ("on",)),
            ("off-only", ("off",)),
            ("read-only", ()),
        ):
            self.assertIsNotNone(find("binary_sensor", f"plug:{alias}:status"))
            self.assertIsNone(find("switch", f"plug:{alias}:switch"))
            for action in ("on", "off"):
                self.assertEqual(
                    find("button", f"plug:{alias}:{action}") is not None,
                    action in actions,
                )
        self.assertFalse(
            any(
                state.domain == "alarm_control_panel"
                for state in hass.states.async_all()
            )
        )
        events = []

        @callback
        def record(event):
            events.append(event.data)

        hass.bus.async_listen(EVENT, record)
        self.backend.atomic_error = CommandError(403, "provider_rejected")
        with self.assertRaisesRegex(HomeAssistantError, "Verisure rejected"):
            await hass.services.async_call(
                "switch", "turn_on", {"entity_id": switch}, blocking=True
            )
        await hass.async_block_till_done()
        self.assertEqual(events[-1]["category"], "provider_denied")
        failure = find("sensor", "plug:both:last_failure")
        self.assertEqual(hass.states.get(failure).state, "provider_rejected")
        self.assertEqual(hass.states.get(switch).state, "off")
        self.assertNotIn(TOKEN, json.dumps(events))
        self.assertEqual(self.backend.writes, [("test-both", True)])
        prior = dict(self.app._state["plugs"]["both"])
        self.backend.atomic_error = CommandError(502, "command_unconfirmed")
        with self.assertRaisesRegex(HomeAssistantError, "outcome is unconfirmed"):
            await hass.services.async_call(
                "switch", "turn_on", {"entity_id": switch}, blocking=True
            )
        await hass.async_block_till_done()
        self.assertEqual(events[-1]["category"], "unconfirmed")
        await entry.runtime_data.async_refresh()
        self.assertIsNone(entry.runtime_data.observed("both"))
        self.assertEqual(hass.states.get(switch).state, "unknown")
        self.app._state["plugs"]["both"] = prior
        await entry.runtime_data.async_refresh()
        self.assertIsNone(entry.runtime_data.observed("both"))
        self.app.poll_snapshot()
        await entry.runtime_data.async_refresh()
        self.assertEqual(hass.states.get(switch).state, "off")
        self.assertEqual(len(self.backend.writes), 2)
        self.backend.atomic_error = None
        # Rendered permission was granted when the button was created. Server
        # restart revokes it before the next coordinated capability poll.
        stale = ControlButton(entry, "on-only", "on")
        self.assertTrue(stale.available)
        self.replace_app({**POLICIES, "on-only": PlugPolicy("test-on")}, arm=False)
        with self.assertRaisesRegex(HomeAssistantError, "shim policy"):
            await stale.async_press()
        self.assertEqual(len(self.backend.writes), 2)
        await entry.runtime_data.async_refresh()
        self.assertFalse(stale.available)
        self.assertEqual(
            hass.states.get(find("button", "alarm:arm")).state, "unavailable"
        )
        self.backend.hazard = True
        self.app.poll_snapshot()
        await entry.runtime_data.async_refresh()
        self.assertEqual(hass.states.get(switch).state, "off")
        self.assertEqual(hass.states.get(plug_control).state, "plug_write_not_ready")
        self.assertEqual(hass.states.get(alarm_control).state, "read_only")
        with self.assertRaisesRegex(HomeAssistantError, "safe to operate"):
            await hass.services.async_call(
                "switch", "turn_on", {"entity_id": switch}, blocking=True
            )
        self.assertEqual(events[-1]["category"], "safety_veto")
        self.assertEqual(len(self.backend.writes), 2)
        self.backend.hazard = False
        self.backend.stale = True
        self.app.poll_snapshot()
        await entry.runtime_data.async_refresh()
        self.assertEqual(hass.states.get(switch).state, "unknown")
        with self.assertRaisesRegex(HomeAssistantError, "current observation"):
            await hass.services.async_call(
                "switch", "turn_on", {"entity_id": switch}, blocking=True
            )
        self.assertEqual(events[-1]["category"], "unavailable")
        self.assertEqual(len(self.backend.writes), 2)

        self.backend.stale = False
        self.backend.plugs["new-id"] = False
        self.replace_app(
            {**POLICIES, "new-approved": PlugPolicy("new-id", True)}, arm=False
        )
        await entry.runtime_data.async_refresh()
        await hass.async_block_till_done()
        new = find("button", "plug:new-approved:on")
        self.assertIsNotNone(new)
        self.assertNotEqual(hass.states.get(new).state, "unavailable")
        self.backend.absent.add("new-approved")
        self.app.poll_snapshot()
        await entry.runtime_data.async_refresh()
        with self.assertRaisesRegex(HomeAssistantError, "current observation"):
            await hass.services.async_call(
                "button", "press", {"entity_id": new}, blocking=True
            )
        self.assertEqual(events[-1]["category"], "unavailable")
        self.assertEqual(len(self.backend.writes), 2)
        self.backend.absent.clear()
        self.app.poll_snapshot()
        await entry.runtime_data.async_refresh()
        self.assertEqual(find("button", "plug:new-approved:on"), new)
        self.assertNotEqual(hass.states.get(new).state, "unavailable")

    async def test_unloaded_coordinator_cannot_send_a_command(self):
        hass, entry = await self.load_ha()
        coordinator = entry.runtime_data
        self.assertIsNone(coordinator.control_block("both", "on", control="switch"))
        self.assertTrue(await hass.config_entries.async_unload(entry.entry_id))
        with self.assertRaisesRegex(HomeAssistantError, "current observation"):
            await coordinator.run_command("both", "on", control="switch")
        self.assertEqual(self.backend.writes, [])

    async def test_named_arm_button_never_dispatches_a_different_mode(self):
        hass, entry = await self.load_ha()
        away = ControlButton(entry, None, "arm")
        self.assertTrue(away.available)
        self.replace_app(arm_mode="home")
        await entry.runtime_data.async_refresh()
        self.assertFalse(away.available)
        self.assertTrue(ControlButton(entry, None, "arm").available)
        with self.assertRaisesRegex(HomeAssistantError, "shim policy"):
            await away.async_press()
        self.assertEqual(self.backend.writes, [])

    async def test_command_waiting_for_refresh_cannot_follow_a_reassigned_alias(self):
        hass, entry = await self.load_ha()
        coordinator = entry.runtime_data
        async with coordinator._lock:
            command = asyncio.create_task(coordinator.run_command("both", "on", control="switch"))
            await asyncio.sleep(0)
            self.backend.plugs["replacement"] = False
            self.replace_app({**POLICIES, "both": PlugPolicy("replacement", True, True)})
            caps = await coordinator.client.capabilities()
            snapshot = await coordinator.client.snapshot(caps)
            coordinator.data = replace(coordinator.data, capabilities=caps, snapshot=snapshot)
        with self.assertRaisesRegex(HomeAssistantError, "shim policy"):
            await command
        self.assertEqual(self.backend.writes, [])

    async def test_provider_backoff_keeps_cached_status_and_defers_commands(self):
        hass, entry = await self.load_ha()
        coordinator = entry.runtime_data
        switch = entity_registry.async_get(hass).async_get_entity_id(
            "switch", DOMAIN, f"{entry.entry_id}:plug:both:switch",
        )
        self.backend.atomic_error = CommandError(503, "verisure_backoff", 120, before_write=True)
        with self.assertRaisesRegex(HomeAssistantError, "waiting before contacting Verisure"):
            await hass.services.async_call("switch", "turn_on", {"entity_id": switch}, blocking=True)
        await coordinator.async_refresh()
        self.assertTrue(coordinator.last_update_success)
        self.assertEqual(hass.states.get(switch).state, "off")
        self.assertTrue(coordinator.failures["both"]["before_write"])
        self.assertEqual(coordinator.control_block("on-only", "on"), "verisure_backoff")
        self.assertEqual(self.backend.writes, [("test-both", True)])

    async def test_legacy_backoff_after_submission_hides_previous_state(self):
        hass, entry = await self.load_ha()
        coordinator = entry.runtime_data
        self.assertIs(coordinator.observed("both").state, False)
        self.backend.atomic_error = CommandError(503, "verisure_backoff", 120)
        with self.assertRaisesRegex(HomeAssistantError, "outcome is unconfirmed"):
            await coordinator.run_command("both", "on", control="switch")
        self.assertIsNone(coordinator.observed("both"))
        self.assertEqual(coordinator.failures["both"]["category"], "unconfirmed")
        self.assertEqual(coordinator.control_block("on-only", "on"), "verisure_backoff")
        await coordinator.async_refresh()
        self.assertTrue(coordinator.last_update_success)
        self.assertEqual(self.backend.writes, [("test-both", True)])

    async def test_internal_error_preserves_explicit_pre_submission_refusal(self):
        async with aiohttp.ClientSession() as session:
            client = ShimClient(session, self.url, TOKEN, tls_context(self.pem))
            caps = await client.capabilities()
            for reason in ("internal_error", "incomplete_request"):
                for before_write in (True, False):
                    self.backend.atomic_error = CommandError(500, reason, before_write=before_write)
                    with self.assertRaises(ShimError) as failed:
                        await client.command(caps, "both", "on")
                    self.assertIs(failed.exception.before_write, before_write)
                    self.assertEqual(failed.exception.reason, reason if before_write else "command_unconfirmed")

    async def test_plug_cooldown_does_not_block_status_or_other_controls(self):
        hass, entry = await self.load_ha()
        registry = entity_registry.async_get(hass)
        switch = registry.async_get_entity_id(
            "switch", DOMAIN, f"{entry.entry_id}:plug:both:switch"
        )
        other = registry.async_get_entity_id(
            "button", DOMAIN, f"{entry.entry_id}:plug:on-only:on"
        )
        arm = registry.async_get_entity_id(
            "button", DOMAIN, f"{entry.entry_id}:alarm:arm"
        )
        self.backend.atomic_error = CommandError(429, "plug_cooldown")
        with self.assertRaisesRegex(HomeAssistantError, "safety cooldown"):
            await hass.services.async_call(
                "switch", "turn_on", {"entity_id": switch}, blocking=True
            )

        self.backend.atomic_error = None
        await entry.runtime_data.async_refresh()
        self.assertTrue(entry.runtime_data.last_update_success)
        with self.assertRaisesRegex(HomeAssistantError, "safety cooldown"):
            await hass.services.async_call(
                "switch", "turn_on", {"entity_id": switch}, blocking=True
            )
        await hass.services.async_call(
            "button", "press", {"entity_id": other}, blocking=True
        )
        await hass.services.async_call(
            "button", "press", {"entity_id": arm}, blocking=True
        )
        self.assertEqual(
            self.backend.writes,
            [("test-both", True), ("test-on", True), ("alarm", "arm")],
        )

    async def test_busy_preserves_local_snapshot_and_malformed_policy_fails_closed(self):
        async with aiohttp.ClientSession() as session:
            client = ShimClient(session, self.url, TOKEN, tls_context(self.pem))
            capabilities = await client.capabilities()
            with self.app.lock, patch("shim.service.COMMAND_WAIT_SECONDS", 0.1), self.assertRaises(ShimError) as busy:
                await client.command(capabilities, "both", "on")
            self.assertEqual(
                (busy.exception.category, busy.exception.retry_after), ("busy", None)
            )
            self.assertEqual(self.backend.writes, [])
            self.assertIs((await client.snapshot(capabilities)).plugs["both"].state, False)
            with (
                patch.object(self.app, "capabilities", return_value={"version": 1}),
                self.assertRaisesRegex(ShimError, "protocol_mismatch"),
            ):
                await client.capabilities()

    async def test_dropped_https_connection_stops_in_progress_preflight(self):
        loop = asyncio.get_running_loop()
        reading = asyncio.Event()
        disconnected = Event()
        original = self.backend.set_plug

        class ObservedWindow(WriteWindow):
            def cancel(self):
                super().cancel()
                disconnected.set()

        def delayed(*args, **kwargs):
            loop.call_soon_threadsafe(reading.set)
            disconnected.wait(3)
            return original(*args, **kwargs)

        self.backend.set_plug = delayed
        self.replace_app()
        async with aiohttp.ClientSession() as session:
            client = ShimClient(session, self.url, TOKEN, tls_context(self.pem))
            caps = await client.capabilities()
            with patch("shim.service.WriteWindow", ObservedWindow):
                command = asyncio.create_task(client.command(caps, "both", "on"))
                await asyncio.wait_for(reading.wait(), 2)
                command.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await command
                async with asyncio.timeout(4):
                    while self.app.write_lock.locked():
                        await asyncio.sleep(0.01)
            self.assertTrue(disconnected.is_set())
            self.assertEqual(self.backend.writes, [])
            self.assertIs((await client.snapshot(caps)).plugs["both"].state, False)

    async def test_confirmed_write_and_no_op_on_matching_pair(self):
        async with aiohttp.ClientSession() as session:
            client = ShimClient(session, self.url, TOKEN, tls_context(self.pem))
            capabilities = await client.capabilities()
            self.assertIs(await client.command(capabilities, "both", "on"), True)
            self.assertIs(await client.command(capabilities, "both", "on"), True)
            self.assertIs(
                (await client.snapshot(capabilities)).plugs["both"].state, True
            )
