import asyncio
import json
import logging
import tempfile
import unittest
from io import BytesIO
from pathlib import Path
from threading import Event
from time import monotonic, time
from types import SimpleNamespace
from unittest.mock import ANY, Mock, patch

import requests

from shim import __version__
from shim.account import VerisureAccount
from shim.cloud import CloudSession, CommandError
from shim.command import ARM_SUBMIT_LIMIT, PLUG_SUBMIT_LIMIT, WriteWindow
from shim.config import Config, PlugPolicy, load_sites
from shim.service import App, SiteRouter
from shim.state import lock_state
from shim.upstream import Verisure, observation, unavailable

CONFIG = SimpleNamespace(
    token="a" * 43,
    plugs={
        "example-plug": PlugPolicy("plug-1", allow_on=True, allow_off=True),
        "on-only": PlugPolicy("plug-2", allow_on=True),
        "status-only": PlugPolicy("plug-3"),
    },
    installation="123",
    arm_mode="away",
    allow_arm=True,
    arm_pin="1234",
)
AUTH = (b"authorization", b"Bearer " + CONFIG.token.encode())


def provider_response(status, body=b"", headers=None):
    response = requests.Response()
    response.status_code = status
    response.headers = headers or {}
    response.raw = BytesIO(body)
    response.raw.read1 = Mock(side_effect=lambda size, **_: response.raw.read(size))
    return response


class InterfaceTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.backend = Mock()
        self.backend.run.side_effect = lambda action: action()
        self.backend.alarm.return_value = {"state": "DISARMED"}
        self.backend.arm.return_value = {"state": "ARMED_AWAY"}
        self.backend.set_plug.return_value = {"on": True}
        self.backend.telemetry.current.return_value = {}
        self.backend.account.backoff_until = 0
        self.backend.pending = {}
        self.app = App(self.backend, CONFIG)

    async def request(
        self,
        method,
        path,
        *,
        headers=None,
        query=b"",
        body=b"",
        raw=None,
        scheme="https",
        disconnect=None,
        waiting=None,
        response_headers=None,
    ):
        messages = []
        if headers is None:
            headers = [AUTH]
            if method == "POST":
                headers.append((b"if-match", f'"{self.app.policy_revision}"'.encode()))

        async def send(message):
            messages.append(message)

        consumed = False

        async def receive():
            nonlocal consumed
            if not consumed:
                consumed = True
                return {"type": "http.request", "body": body}
            if waiting is not None:
                waiting.set()
            if disconnect is None:
                await asyncio.Future()
            else:
                await disconnect.wait()
            return {"type": "http.disconnect"}

        await self.app(
            {
                "method": method,
                "path": path,
                "raw_path": raw or path.encode(),
                "scheme": scheme,
                "query_string": query,
                "headers": headers,
            },
            receive,
            send,
        )
        if response_headers is not None:
            response_headers.update(messages[0]["headers"])
        return messages[0]["status"], json.loads(messages[1]["body"])

    async def test_only_exact_routes_can_call_backend(self):
        for method, path in (
            ("POST", "/v1/alarm/disarm"),
            ("POST", "/v1/alarm/arm/home"),
            ("POST", "/v1/alarm/arm/"),
            ("GET", "/v1/alarm/arm"),
            ("POST", "/v1/plugs/plug-1/on"),
            ("POST", "/v1/plugs/protected-plug/off"),
            ("POST", "/v1/plugs/on-only/off"),
            ("POST", "/v1/plugs/status-only/on"),
            ("POST", "/v1/plugs/status-only/off"),
            ("GET", "/v1/plugs/protected-plug"),
            ("POST", "/graphql"),
            ("POST", "/v1/locks/front/unlock"),
        ):
            with self.subTest(path=path):
                self.assertEqual((await self.request(method, path))[0], 404)
        self.backend.run.assert_not_called()

    async def test_authentication_and_parameter_rejections_happen_before_access(self):
        for kwargs, status in (
            ({"headers": []}, 401),
            ({"headers": [(b"authorization", b"Bearer wrong")]}, 401),
            ({"headers": [AUTH, AUTH]}, 401),
            ({"scheme": "http"}, 400),
            ({"query": b"force=true"}, 400),
            ({"body": b'{"operation":"disarm"}'}, 400),
            ({"headers": [AUTH, (b"content-length", b"4")]}, 400),
            ({"headers": [AUTH, (b"transfer-encoding", b"chunked")]}, 400),
            ({"raw": b"/v1/alarm/%61rm"}, 404),
        ):
            with self.subTest(kwargs=kwargs):
                self.assertEqual(
                    (await self.request("POST", "/v1/alarm/arm", **kwargs))[0], status
                )
        self.backend.run.assert_not_called()

    async def test_capabilities_are_private_static_and_match_registered_routes(self):
        status, _ = await self.request("GET", "/v1/capabilities", headers=[])
        self.assertEqual(status, 401)
        with self.app.lock:
            status, data = await self.request("GET", "/v1/capabilities")
        self.assertEqual(status, 200)
        self.assertEqual(data, {"version": 1, "server_version": __version__, "cached_state": True, "policy_revision": self.app.policy_revision, "alarm": {"state_type": "arm_state", "arm_mode": "away"},
                                "plugs": {
                                    "example-plug": {"state_type": "boolean", "on": True, "off": True},
                                    "on-only": {"state_type": "boolean", "on": True, "off": False},
                                    "status-only": {"state_type": "boolean", "on": False, "off": False},
                                }})
        self.assertEqual((await self.request("GET", "/v1/capabilities", query=b"x=1"))[0], 400)
        self.backend.run.assert_not_called()

    async def test_arm_disabled_and_old_token_rejected_after_reload(self):
        self.app = App(self.backend, SimpleNamespace(**{**vars(CONFIG), "allow_arm": False, "token": "b" * 43}))
        self.assertEqual((await self.request("GET", "/v1/capabilities"))[0], 401)
        headers = [(b"authorization", b"Bearer " + b"b" * 43)]
        _, cap = await self.request("GET", "/v1/capabilities", headers=headers)
        self.assertIsNone(cap["alarm"]["arm_mode"])
        self.assertEqual((await self.request("POST", "/v1/alarm/arm", headers=headers))[0], 404)
        self.backend.run.assert_not_called()

    async def test_arm_with_request_pin_only_on_its_authorized_route(self):
        prior_revision = self.app.policy_revision
        self.app = App(self.backend, SimpleNamespace(**{
            **vars(CONFIG), "arm_pin_from_request": True, "arm_pin": "",
        }))
        self.assertNotEqual(prior_revision, self.app.policy_revision)
        _, caps = await self.request("GET", "/v1/capabilities")
        self.assertTrue(caps["alarm"]["pin_required"])
        headers = [AUTH, (b"if-match", f'"{self.app.policy_revision}"'.encode())]
        pin = (b"x-verisure-arm-pin", b"1639")
        for extra in ([], [pin, pin], [(pin[0], b"bad")]):
            self.assertEqual(await self.request("POST", "/v1/alarm/arm", headers=headers + extra),
                             (400, {"error": "arm_pin_required"}))
        self.assertEqual((await self.request("POST", "/v1/plugs/example-plug/on", headers=headers + [pin]))[0], 400)
        self.assertEqual((await self.request("GET", "/v1/capabilities", headers=[AUTH, pin]))[0], 400)
        self.backend.run.assert_not_called()
        self.assertEqual((await self.request("POST", "/v1/alarm/arm", headers=headers + [pin]))[0], 200)
        self.backend.arm.assert_called_once_with("1639", window=ANY)

    async def test_write_requires_matching_policy_revision(self):
        for headers in ([AUTH], [AUTH, (b"if-match", b'"retired"')]):
            self.assertEqual(await self.request("POST", "/v1/alarm/arm", headers=headers),
                             (412, {"error": "policy_changed"}))
        self.backend.arm.assert_not_called()

    async def test_supported_commands_have_fixed_arguments(self):
        self.assertEqual((await self.request("GET", "/v1/alarm"))[0], 200)
        self.assertEqual((await self.request("POST", "/v1/alarm/arm"))[0], 200)
        self.assertEqual((await self.request("POST", "/v1/plugs/example-plug/on"))[0], 200)
        self.assertEqual(
            (await self.request("POST", "/v1/plugs/example-plug/off"))[0], 200
        )
        self.backend.arm.assert_called_once_with(window=ANY)
        self.assertIsInstance(self.backend.arm.call_args.kwargs["window"], WriteWindow)
        self.assertEqual(self.backend.set_plug.call_args_list[0].args, ("plug-1", True))
        self.backend.set_plug.assert_called_with("plug-1", False, window=ANY)
        self.assertIsInstance(self.backend.set_plug.call_args.kwargs["window"], WriteWindow)

    async def test_write_log_contains_only_safe_route_and_outcome(self):
        self.backend.set_plug.return_value = {"on": True, "changed": True}
        with self.assertLogs("shim", level="INFO") as logs:
            self.assertEqual((await self.request("POST", "/v1/plugs/on-only/on"))[0], 200)
        self.assertEqual(len(logs.output), 1)
        self.assertRegex(logs.output[0], r"^INFO:shim:write site=default path=/v1/plugs/on-only/on "
                                        r"result=changed wait_ms=\d+ preflight_ms=\d+ elapsed_ms=\d+$")

    async def test_busy_commands_are_rejected_without_queuing(self):
        self.app.lock.acquire()
        try:
            self.assertEqual((await self.request("POST", "/v1/alarm/arm"))[0], 503)
            self.backend.run.assert_not_called()
        finally:
            self.app.lock.release()

    async def test_shared_alarm_request_waits_for_current_poll(self):
        self.app = App(self.backend, CONFIG, shared=True)
        self.app.lock.acquire()
        asyncio.get_running_loop().call_later(0.02, self.app.lock.release)
        self.assertEqual((await self.request("POST", "/v1/alarm/arm"))[0], 200)
        self.backend.arm.assert_called_once_with(window=ANY)

    async def test_plug_waits_for_cloud_read_without_queuing_other_writes(self):
        waiting = asyncio.Event()
        headers = {}
        with self.app.lock:
            pending = asyncio.create_task(self.request("POST", "/v1/plugs/example-plug/on", waiting=waiting))
            await asyncio.wait_for(waiting.wait(), 1)
            self.assertEqual(await self.request("POST", "/v1/plugs/example-plug/off", response_headers=headers),
                             (503, {"error": "busy"}))
            self.assertNotIn(b"retry-after", headers)
            self.assertEqual((await self.request("GET", "/v1/state"))[0], 200)
            self.backend.run.assert_not_called()
        self.assertEqual(await asyncio.wait_for(pending, 1), (200, {"on": True}))
        self.backend.set_plug.assert_called_once_with("plug-1", True, window=ANY)

    async def test_disconnect_during_preflight_or_submission_has_distinct_outcomes(self):
        loop = asyncio.get_running_loop()
        for during_submission in (False, True):
            with self.subTest(during_submission=during_submission), tempfile.TemporaryDirectory() as directory:
                disconnect = asyncio.Event()
                observed = Event()

                class TrackedWindow(WriteWindow):
                    def cancel(self):
                        super().cancel()
                        observed.set()

                def drop_connection():
                    loop.call_soon_threadsafe(disconnect.set)
                    if not observed.wait(2):
                        raise AssertionError("Disconnect not observed while the worker was running")

                def read(*args, **kwargs):
                    if not during_submission:
                        drop_connection()
                    state = "ON" if session.mutate_once.called else "OFF"
                    return cloud_read(smartplugs=[plug_record(state)])

                def submit(operation):
                    drop_connection()
                    return {"SmartPlugSetState": True}

                session = Mock()
                session.read_operations.side_effect = read
                session.mutate_once.side_effect = submit
                backend = Verisure(CONFIG, Path("unused"), session=session, state_directory=Path(directory))
                backend.account.last_refresh = monotonic()
                backend.approved["plug-1"] = {"kind": "Device", "location": None, "hazardous": False}
                self.app = App(backend, CONFIG)
                previous = observation(False, time())
                self.app._state["plugs"]["example-plug"] = previous
                with patch("shim.service.WriteWindow", TrackedWindow), patch("shim.upstream.sleep"), \
                        self.assertLogs("shim", level="INFO") as logs:
                    response = await self.request("POST", "/v1/plugs/example-plug/on", disconnect=disconnect)
                cached = self.app.cached_state()["plugs"]["example-plug"]
                if during_submission:
                    self.assertEqual(response, (200, {"on": True, "changed": True}))
                    session.mutate_once.assert_called_once()
                    self.assertEqual(session.read_operations.call_count, 2)
                    self.assertTrue(cached["state"])
                    self.assertRegex(logs.output[-1], r"mutation_ms=\d+ confirm_ms=\d+$")
                else:
                    self.assertEqual(response, (400, {"error": "incomplete_request", "before_write": True}))
                    session.mutate_once.assert_not_called()
                    self.assertEqual(cached, previous)
                    self.assertIn("stage=client_disconnect", logs.output[-1])
                self.assertFalse(backend.pending)
                self.assertFalse(self.app.lock.locked())
                self.assertFalse(self.app.write_lock.locked())

    async def test_plug_never_dispatches_after_waiting_request_disconnects_or_expires(self):
        for disconnected in (True, False):
            with self.subTest(disconnected=disconnected), self.app.lock:
                waiting = asyncio.Event()
                disconnect = asyncio.Event()
                with patch("shim.service.COMMAND_WAIT_SECONDS", 0.2):
                    pending = asyncio.create_task(self.request(
                        "POST", "/v1/plugs/example-plug/on", waiting=waiting, disconnect=disconnect,
                    ))
                    await asyncio.wait_for(waiting.wait(), 1)
                    if disconnected:
                        disconnect.set()
                    status, payload = await asyncio.wait_for(pending, 1)
                self.assertEqual((status, payload), (400, {"error": "incomplete_request"}) if disconnected
                                 else (503, {"error": "busy"}))
                self.assertFalse(self.app.write_lock.locked())
        self.backend.run.assert_not_called()

    async def test_command_error_is_safe_and_does_not_trigger_retry(self):
        self.backend.arm.side_effect = CommandError(502, "arm_command_unconfirmed")
        self.assertEqual(
            await self.request("POST", "/v1/alarm/arm"),
            (502, {"error": "arm_command_unconfirmed"}),
        )
        self.backend.arm.assert_called_once()

    async def test_cached_reads_are_local_during_work_and_expire(self):
        stamp = time()
        lamp = observation(False, stamp)
        status = {"alarm": observation("DISARMED", stamp),
                  "plugs": {alias: lamp for alias in CONFIG.plugs}}
        self.backend.snapshot.return_value = status, {}
        self.assertEqual((await self.request("GET", "/v1/state"))[1]["alarm"], unavailable())
        await self.app.single_flight(self.app.poll_snapshot)
        with self.app.lock:
            code, cached = await self.request("GET", "/v1/state")
        self.assertEqual(code, 200)
        self.assertEqual(cached["plugs"]["example-plug"], lamp)
        self.backend.run.assert_not_called()
        self.backend.snapshot.assert_called_once_with(budget=None, site="default")

        self.backend.snapshot.return_value = ({"alarm": unavailable(), "plugs": {}},
                                              {"batch": "verisure_read_timeout"})
        with self.assertLogs("shim", level="WARNING") as logs:
            await self.app.single_flight(self.app.poll_snapshot)
        self.assertIn("site=default feed=batch error=verisure_read_timeout", logs.output[0])
        retained = (await self.request("GET", "/v1/state"))[1]
        self.assertEqual(retained["alarm"], {**status["alarm"], "write_ready": False})
        with patch("shim.service.time", return_value=stamp + 91):
            self.assertEqual((await self.request("GET", "/v1/state"))[1]["alarm"], unavailable())

        self.backend.snapshot.return_value = status, {}
        with self.assertLogs("shim", level="INFO") as logs:
            await self.app.single_flight(self.app.poll_snapshot)
        self.assertIn("site=default result=recovered failed_polls=1", logs.output[0])

    async def test_uncertain_write_invalidates_only_its_observation(self):
        stamp = time()
        self.backend.snapshot.return_value = ({
            "alarm": observation("DISARMED", stamp),
            "plugs": {alias: observation(False, stamp) for alias in CONFIG.plugs},
        }, {})
        await self.app.single_flight(self.app.poll_snapshot)
        self.backend.set_plug.side_effect = CommandError(502, "plug_command_unconfirmed")
        self.assertEqual((await self.request("POST", "/v1/plugs/example-plug/on"))[0], 502)
        _, cached = await self.request("GET", "/v1/state")
        self.assertEqual(cached["plugs"]["example-plug"], unavailable())
        self.assertEqual(cached["alarm"]["observed_at"], stamp)
        self.assertEqual(cached["plugs"]["on-only"]["observed_at"], stamp)

    async def test_known_preflight_failure_and_provider_backoff_keep_observations(self):
        stamp = time()
        same = observation(True, stamp)
        self.backend.snapshot.return_value = ({
            "alarm": observation("DISARMED", stamp),
            "plugs": {alias: same for alias in CONFIG.plugs},
        }, {})
        await self.app.single_flight(self.app.poll_snapshot)
        self.backend.set_plug.side_effect = CommandError(502, "verisure_unavailable", before_write=True)
        self.assertEqual(await self.request("POST", "/v1/plugs/example-plug/off"),
                         (502, {"error": "verisure_unavailable", "before_write": True}))
        _, cached = await self.request("GET", "/v1/state")
        self.assertEqual(cached["plugs"]["example-plug"], {**same, "write_ready": False})
        self.assertEqual(cached["plugs"]["on-only"], same)
        self.backend.account.backoff_until = monotonic() + 60
        _, cached = await self.request("GET", "/v1/state")
        self.assertEqual(cached["plugs"]["on-only"], {**same, "write_ready": False})

    async def test_confirmed_write_with_failed_cleanup_stays_visible_but_gated(self):
        with tempfile.TemporaryDirectory() as directory:
            session = Mock()
            backend = Verisure(CONFIG, Path("unused"), session=session, state_directory=Path(directory))
            backend.account.last_refresh = monotonic()
            backend.approved["plug-1"] = {"kind": "Device", "location": None, "hazardous": False}
            self.app = App(backend, CONFIG)
            session.read_operations.side_effect = [
                cloud_read(smartplugs=[plug_record("OFF")]),
                cloud_read(smartplugs=[plug_record("ON")]),
            ]
            session.mutate_once.return_value = {"SmartPlugSetState": True}
            persist = backend._persist_pending

            def fail_cleanup(pending):
                if not pending:
                    raise OSError
                persist(pending)

            with patch.object(backend, "_persist_pending", side_effect=fail_cleanup), \
                    patch("shim.upstream.sleep"), self.assertLogs("shim", level="ERROR"):
                result = await self.request("POST", "/v1/plugs/example-plug/on")
            self.assertEqual(result, (200, {"on": True, "changed": True}))
            item = (await self.request("GET", "/v1/state"))[1]["plugs"]["example-plug"]
            self.assertIs(item["state"], True)
            self.assertFalse(item["write_ready"])
            self.assertIn("plug-1", json.loads(backend.pending_path.read_text()))
            session.mutate_once.assert_called_once()


class SnapshotTests(unittest.TestCase):
    def setUp(self):
        self.session = CloudSession("user", "password")

    def test_batch_uses_remaining_budget_when_failing_over(self):
        alarm = self.session.arm_state(CONFIG.installation)
        plugs = self.session.smartplugs(CONFIG.installation)
        replies = iter([provider_response(502), provider_response(200, b'[{"data": {}}, {"data": {}}]')])
        with patch.object(self.session, "_send", side_effect=lambda *a, **kw: next(replies)) as send:
            with patch("shim.cloud.monotonic", side_effect=[0, 0, 0, 10, 10, 10, 10, 10]):
                self.assertEqual(self.session.read_operations(alarm, plugs), ([{"data": {}}, {"data": {}}], None))
        self.assertEqual(send.call_count, 2)
        self.assertEqual(json.loads(send.call_args.kwargs["data"]), [alarm, plugs])
        self.assertEqual(send.call_args_list[0].kwargs["timeout"].total, 20)
        self.assertEqual(send.call_args_list[1].kwargs["timeout"].total, 15)

    def test_throttling_stops_failover_and_honors_retry_after(self):
        for reply, delay in (
            (provider_response(429, headers={"Retry-After": "120"}), 120),
            (provider_response(403, b'{"error": "AUT_00021"}'), None),
        ):
            with patch.object(self.session, "_send", return_value=reply) as send:
                with self.assertRaisesRegex(CommandError, "verisure_backoff") as raised:
                    self.session.read_operations(self.session.arm_state(CONFIG.installation))
                self.assertEqual(raised.exception.retry_after, delay)
                send.assert_called_once()

    def test_throttled_mutation_keeps_marker_and_defers_the_whole_account(self):
        for status, body in (
            (429, b""), (503, b""), (403, b'{"error":"AUT_00021"}'),
            (200, b'[{"errors":[{"message":"AUT_00021"}]}]'),
        ):
            with self.subTest(status=status), tempfile.TemporaryDirectory() as directory:
                backend = Verisure(CONFIG, Path("unused"), session=self.session, state_directory=Path(directory))
                backend.approved["plug-1"] = {"kind": "Device", "location": None, "hazardous": False}
                replies = [
                    provider_response(200, json.dumps(installation(smartplugs=[plug_record("ON")])).encode()),
                    provider_response(status, body, {"Retry-After": "150"}),
                ]
                with patch.object(self.session, "_send", side_effect=replies) as send:
                    with self.assertRaisesRegex(CommandError, "command_unconfirmed") as failed:
                        backend.set_plug("plug-1", False)
                    self.assertFalse(failed.exception.before_write)
                    self.assertEqual((failed.exception.status, failed.exception.retry_after), (503, 150))
                    self.assertIn("plug-1", json.loads(backend.pending_path.read_text()))
                    self.assertEqual(backend.snapshot()[1], {"batch": "verisure_backoff"})
                    self.assertEqual(send.call_count, 2)

    def test_short_budget_and_provider_failure_stage(self):
        body = b'[{"errors": [{"message": "SYS_00004"}]}]'
        alarm = self.session.arm_state(CONFIG.installation)
        with patch.object(self.session, "_send", side_effect=lambda *a, **kw: provider_response(200, body)) as send:
            with self.assertRaisesRegex(CommandError, "verisure_unavailable") as raised:
                self.session.read_operations(alarm, budget=8)
        self.assertEqual(raised.exception.stage, "batch_provider_sys_00004")
        for request in send.call_args_list:
            self.assertLessEqual(request.kwargs["timeout"].total, 8)

    def test_response_size_is_capped(self):
        with patch.object(self.session, "_send", return_value=provider_response(200, b"x" * (256 * 1024 + 1))):
            with self.assertRaisesRegex(CommandError, "verisure_response_too_large"):
                self.session.read_operations(self.session.arm_state(CONFIG.installation))

    def test_partial_batch_keeps_healthy_feed_and_sets_account_backoff(self):
        backend = Verisure(CONFIG, Path("unused"), session=self.session)
        with patch.object(backend.account, "_refresh"), patch.object(self.session, "read_operations") as read:
            read.return_value = ([
                {"data": {"installation": {"armState": {"statusType": "DISARMED"}}}},
                {"errors": [{"message": "AUT_00021"}]},
            ], 120)
            status, errors = backend.snapshot()
            self.assertEqual(status["alarm"]["state"], "DISARMED")
            self.assertEqual(status["plugs"]["example-plug"], unavailable())
            self.assertEqual(errors, {"plugs": "verisure_backoff"})
            self.assertGreater(backend.account.backoff_until - monotonic(), 119)
            self.assertEqual(backend.snapshot()[1], {"batch": "verisure_backoff"})
            read.assert_called_once()

    def test_partial_provider_outage_marks_only_affected_feed_transient(self):
        backend = Verisure(CONFIG, Path("unused"), session=self.session)
        replies = installation(armState={"statusType": "DISARMED"}) + [
            {"errors": [{"message": "SYS_00004"}]},
        ]
        with patch.object(backend.account, "_refresh"), patch.object(
            self.session, "read_operations", return_value=(replies, None),
        ):
            status, errors = backend.snapshot()
        self.assertEqual(status["alarm"]["state"], "DISARMED")
        self.assertEqual(status["plugs"]["example-plug"], unavailable())
        self.assertEqual(errors, {"plugs": "verisure_unavailable"})

    @patch("shim.upstream.sleep")
    def test_plug_off_fails_over_reads_and_confirms_with_one_mutation(self, _sleep):
        backend = Verisure(CONFIG, Path("unused"), session=self.session)
        backend.approved["plug-1"] = {"kind": "Device", "location": None, "hazardous": False}
        first, second = self.session._base_urls
        replies = [
            provider_response(200, b'[{"errors": [{"message": "SYS_00004"}]}]'),
            provider_response(200, json.dumps(installation(smartplugs=[plug_record("ON")])).encode()),
            provider_response(200, b'[{"data": {"SmartPlugSetState": null}}]'),
            requests.ReadTimeout(), requests.ReadTimeout(),
            provider_response(200, json.dumps(installation(smartplugs=[plug_record("OFF")])).encode()),
        ]
        with patch.object(self.session, "_send", side_effect=replies) as send:
            self.assertEqual(backend.set_plug("plug-1", False), {"on": False, "changed": True})
        operations = [json.loads(call.kwargs["data"])[0] for call in send.call_args_list]
        self.assertEqual([item["operationName"] for item in operations],
                         ["SmartPlug", "SmartPlug", "UpdateState", "SmartPlug", "SmartPlug", "SmartPlug"])
        self.assertTrue(all("deviceLabel" not in item["variables"] for item in operations
                            if item["operationName"] == "SmartPlug"))
        self.assertIs(operations[2]["variables"]["state"], False)
        self.assertEqual([call.args[1] for call in send.call_args_list],
                         [origin + "/graphql" for origin in (first, second, second, second, first, second)])

    @patch("shim.upstream.sleep")
    def test_plug_off_uses_targeted_read_after_both_provider_origins_fail(self, sleep):
        backend = Verisure(CONFIG, Path("unused"), session=self.session)
        backend.approved["plug-1"] = {"kind": "Device", "location": None, "hazardous": False}
        failure = b'[{"errors": [{"message": "SYS_00004"}]}]'
        replies = [
            provider_response(200, failure), provider_response(200, failure),
            provider_response(200, json.dumps(installation(smartplugs=[plug_record("ON")])).encode()),
            provider_response(200, b'[{"data": {"SmartPlugSetState": true}}]'),
            provider_response(200, json.dumps(installation(smartplugs=[plug_record("OFF")])).encode()),
        ]
        with patch.object(self.session, "_send", side_effect=replies) as send:
            self.assertEqual(backend.set_plug("plug-1", False), {"on": False, "changed": True})
        operations = [json.loads(call.kwargs["data"])[0] for call in send.call_args_list]
        self.assertEqual([item["operationName"] for item in operations],
                         ["SmartPlug", "SmartPlug", "SmartPlug", "UpdateState", "SmartPlug"])
        self.assertEqual(operations[2]["variables"]["deviceLabel"], "plug-1")
        self.assertIs(operations[3]["variables"]["state"], False)
        self.assertEqual([call.args for call in sleep.call_args_list], [(1,), (1,)])

    @patch("shim.upstream.sleep")
    def test_persistent_sys_00004_never_reaches_a_mutation(self, _sleep):
        backend = Verisure(CONFIG, Path("unused"), session=self.session)
        failure = b'[{"errors": [{"message": "SYS_00004"}]}]'
        replies = [provider_response(200, failure) for _ in range(6)]
        with patch.object(self.session, "_send", side_effect=replies) as send, \
                self.assertLogs("shim", level="WARNING") as logs, \
                self.assertRaisesRegex(CommandError, "verisure_unavailable") as failed:
            backend.set_plug("plug-1", True, window=WriteWindow(monotonic(), arming=False))
        self.assertTrue(failed.exception.before_write)
        self.assertEqual(len(logs.output), 3)
        self.assertTrue(all("stage=batch_provider_sys_00004" in line for line in logs.output))
        operations = [json.loads(call.kwargs["data"])[0] for call in send.call_args_list]
        self.assertEqual([op["operationName"] for op in operations], ["SmartPlug"] * 6)
        self.assertFalse(backend.next_plug_write)
        self.assertFalse(backend.pending)

    def test_retry_channel_rejects_writes_without_contacting_provider(self):
        mutation = self.session.set_smartplug("plug-1", False, CONFIG.installation)
        with patch.object(self.session, "_send") as send, self.assertRaisesRegex(ValueError, "named GraphQL query"):
            self.session.read_operations(mutation)
        send.assert_not_called()


def installation(**values):
    return [{"data": {"installation": values}}]


def cloud_read(**values):
    return installation(**values), None


def plug_record(state, label="plug-1"):
    return {"device": {"deviceLabel": label, "__typename": "Device"}, "currentState": state,
            "isHazardous": False}


class CloudTests(unittest.TestCase):
    def setUp(self):
        self.session = Mock()
        self.backend = Verisure(CONFIG, Path("unused"), session=self.session)
        self.backend.approved.update({name: {"kind": "Device", "location": None, "hazardous": False}
                                      for name in ("plug-1", "plug-2")})

    def test_slow_third_read_can_recover_within_request_budget(self):
        # Two provider errors around 5 s apart, followed by a slow but valid
        # inventory response. Include the queue wait in the admission limit.
        now = 8.0
        budgets = []

        def advance(seconds):
            nonlocal now
            now += seconds

        def read(*args, budget):
            budgets.append(budget)
            if len(budgets) <= 2:
                advance(5.1)
                raise CommandError(502, "verisure_unavailable", stage="batch_provider_sys_00004")
            advance(4 if len(budgets) == 3 else 0.1)
            return cloud_read(smartplugs=[plug_record("ON" if self.session.mutate_once.called else "OFF")])

        window = WriteWindow(0, arming=False)
        self.session.read_operations.side_effect = read
        self.session.mutate_once.return_value = {"SmartPlugSetState": True}
        with patch("shim.command.monotonic", lambda: now), patch("shim.upstream.monotonic", lambda: now), \
                patch("shim.upstream.sleep", advance), self.assertLogs("shim", level="WARNING") as logs:
            result = self.backend.set_plug("plug-1", True, window=window)
        self.assertEqual(result, {"on": True, "changed": True})
        self.assertEqual(len(budgets), 4)
        self.assertAlmostEqual(budgets[2], 5.8)
        self.assertAlmostEqual(window.submitted, 25.2)
        self.session.mutate_once.assert_called_once()
        self.assertIn("attempt=1 query=inventory elapsed_ms=5100", logs.output[0])
        self.assertIn("attempt=2 query=target", logs.output[1])

    def test_fresh_response_after_deadline_never_authorizes_submission(self):
        for arming, limit in ((False, PLUG_SUBMIT_LIMIT), (True, ARM_SUBMIT_LIMIT)):
            with self.subTest(arming=arming):
                now = limit - 1
                window = WriteWindow(0, arming=arming)

                def late_read(*args, budget):
                    nonlocal now
                    self.assertLessEqual(budget, 1)
                    now += 1.1
                    return cloud_read(armState={"statusType": "DISARMED"}, smartplugs=[plug_record("OFF")])

                self.session.read_operations.side_effect = late_read
                with patch("shim.command.monotonic", lambda: now), patch("shim.upstream.monotonic", lambda: now), \
                        self.assertRaises(CommandError) as failed:
                    if arming:
                        self.backend.arm(window=window)
                    else:
                        self.backend.set_plug("plug-1", True, window=window)
                self.assertEqual(failed.exception.stage, "submission_deadline")
                self.assertTrue(failed.exception.before_write)
                self.session.mutate_once.assert_not_called()

    def test_transient_arm_read_failure_is_distinct_from_failed_confirmation(self):
        self.session.read_operations.side_effect = CommandError(502, "verisure_read_timeout")
        with self.assertRaises(CommandError) as failed:
            self.backend.arm(window=WriteWindow(monotonic(), arming=True))
        self.assertTrue(failed.exception.before_write)
        self.assertEqual(failed.exception.stage, "arm_read")
        self.session.mutate_once.assert_not_called()

    @patch("shim.upstream.sleep")
    def test_throttle_before_or_after_arm_submission_has_distinct_outcomes(self, _sleep):
        self.session.read_operations.side_effect = CommandError(503, "verisure_backoff", 90)
        with self.assertRaisesRegex(CommandError, "verisure_backoff") as blocked:
            self.backend.arm()
        self.assertTrue(blocked.exception.before_write)
        self.session.mutate_once.assert_not_called()
        self.backend.account.backoff_until = 0
        self.session.read_operations.side_effect = [
            cloud_read(armState={"statusType": "DISARMED"}),
            CommandError(503, "verisure_backoff", 180),
        ]
        self.session.mutate_once.return_value = {"armStateArmAway": "transaction"}
        with self.assertRaisesRegex(CommandError, "command_unconfirmed") as failed:
            self.backend.arm()
        self.assertFalse(failed.exception.before_write)
        self.assertEqual(failed.exception.retry_after, 180)
        self.session.mutate_once.assert_called_once()

    def test_disconnect_during_journal_write_removes_marker_and_skips_cooldown(self):
        with tempfile.TemporaryDirectory() as directory:
            backend = Verisure(CONFIG, Path("unused"), session=self.session, state_directory=Path(directory))
            window = WriteWindow(monotonic(), arming=False)
            persist = backend._persist_pending

            def cancel_while_saving(pending):
                persist(pending)
                window.cancel()

            with patch.object(backend, "_persist_pending", side_effect=cancel_while_saving), \
                    self.assertRaises(CommandError) as failed:
                backend._submit("plug-1", {}, window=window)
            self.assertTrue(failed.exception.before_write)
            self.assertFalse(backend.next_plug_write)
            self.assertFalse(backend.pending)
            self.assertEqual(json.loads(backend.pending_path.read_text()), {})
            self.session.mutate_once.assert_not_called()

    @patch("shim.upstream.sleep")
    def test_readback_requires_same_approved_nonhazardous_device(self, _sleep):
        for changes in ({"isHazardous": True}, {"isHazardous": None},
                        {"device": {"deviceLabel": "plug-1", "__typename": "Replacement"}}):
            with self.subTest(changes=changes), tempfile.TemporaryDirectory() as directory:
                backend = Verisure(CONFIG, Path("unused"), session=self.session, state_directory=Path(directory))
                backend.approved = self.backend.approved
                self.session.mutate_once.reset_mock()
                self.session.mutate_once.return_value = {"SmartPlugSetState": True}
                self.session.read_operations.side_effect = [
                    cloud_read(smartplugs=[plug_record("OFF")]),
                    cloud_read(smartplugs=[{**plug_record("ON"), **changes}]),
                ]
                with self.assertRaisesRegex(CommandError, "plug_command_unconfirmed") as failed:
                    backend.set_plug("plug-1", True)
                self.assertFalse(failed.exception.before_write)
                self.assertIn("plug-1", backend.pending)
                self.session.mutate_once.assert_called_once()

    def test_upstream_sdk_logs_do_not_reach_service_handlers(self):
        with self.assertLogs(level="DEBUG") as records:
            logging.getLogger("shim").info("Safe command result")
            logging.getLogger("verisure.session").warning("Synthetic private upstream response")
        self.assertEqual(records.output, ["INFO:shim:Safe command result"])

    def test_refuses_to_change_alarm_modes_or_act_on_unknown_state(self):
        for state, status in (("ARMED_HOME", 409), ("TRIGGERED", 502), (None, 502)):
            self.session.read_operations.return_value = cloud_read(
                armState={"statusType": state}
            )
            with self.subTest(state=state), self.assertRaises(CommandError) as error:
                self.backend.arm()
            self.assertEqual(error.exception.status, status)
        self.session.mutate_once.assert_not_called()

    def test_already_in_target_mode_is_idempotent(self):
        self.session.read_operations.return_value = cloud_read(
            armState={"statusType": "ARMED_AWAY"}
        )
        self.assertEqual(self.backend.arm(), {"state": "ARMED_AWAY", "changed": False})
        self.session.mutate_once.assert_not_called()

    @patch("shim.upstream.sleep")
    def test_arm_requires_transaction_confirmation_and_force_is_false(self, _sleep):
        self.session.read_operations.side_effect = [
            cloud_read(armState={"statusType": "DISARMED"}),
            cloud_read(armStateChangePollResult=None),
            cloud_read(armStateChangePollResult={"result": "OK"}),
            cloud_read(armState={"statusType": "ARMED_AWAY"}),
        ]
        self.session.mutate_once.return_value = {"armStateArmAway": "transaction"}
        self.assertEqual(self.backend.arm(), {"state": "ARMED_AWAY", "changed": True})
        self.session.arm_away.assert_called_once_with("1234", "123", force_arm=False)
        self.session.poll_arm_state.assert_called_with(
            "transaction", "ARMED_AWAY", "123"
        )
        self.session.mutate_once.assert_called_once()

    @patch("shim.upstream.sleep")
    def test_arm_poll_confirmation_requires_matching_live_state(self, _sleep):
        self.session.read_operations.side_effect = [
            cloud_read(armState={"statusType": "DISARMED"}),
            cloud_read(armStateChangePollResult={"result": "OK"}),
            cloud_read(armState={"statusType": "ARMED_HOME"}),
        ]
        self.session.mutate_once.return_value = {"armStateArmAway": "transaction"}
        with self.assertRaisesRegex(CommandError, "arm_command_unconfirmed"):
            self.backend.arm()
        self.session.mutate_once.assert_called_once()

    @patch("shim.upstream.sleep")
    def test_rejected_arm_does_not_report_success_or_resend(self, _sleep):
        self.session.read_operations.side_effect = [
            cloud_read(armState={"statusType": "DISARMED"}),
            cloud_read(armStateChangePollResult={"result": "DENIED"}),
        ]
        self.session.mutate_once.return_value = {"armStateArmAway": "transaction"}
        with self.assertRaisesRegex(CommandError, "provider_rejected"):
            self.backend.arm()
        self.session.mutate_once.assert_called_once()

    @patch("shim.upstream.sleep")
    def test_plug_needs_matching_id_and_observed_state(self, _sleep):
        for plugs in ([plug_record("OFF", label="other")], [plug_record("OFF"), plug_record("OFF")]):
            self.session.read_operations.return_value = installation(smartplugs=plugs), None
            with self.assertRaisesRegex(CommandError, "plug_unavailable"):
                self.backend.set_plug("plug-1", True)
        self.session.mutate_once.assert_not_called()
        self.session.read_operations.side_effect = [
            (installation(smartplugs=[plug_record(state), plug_record("ON", label="other")]), None)
            for state in ("OFF", "OFF", "ON")
        ]
        self.session.mutate_once.return_value = {"SmartPlugSetState": None}
        self.assertEqual(
            self.backend.set_plug("plug-1", True), {"on": True, "changed": True}
        )
        self.session.set_smartplug.assert_called_once_with("plug-1", True, "123")

    @patch("shim.upstream.sleep")
    def test_plug_transport_failure_before_or_after_dispatch_preserves_outcome(self, _sleep):
        failed_read = CommandError(502, "verisure_read_timeout", stage="batch_read_timeout")
        self.session.read_operations.side_effect = failed_read
        with self.assertRaisesRegex(CommandError, "verisure_unavailable") as rejected:
            self.backend.set_plug("plug-1", True)
        self.assertTrue(rejected.exception.before_write)
        self.session.mutate_once.assert_not_called()
        self.session.read_operations.side_effect = [
            (installation(smartplugs=[plug_record("OFF")]), None),
            failed_read, failed_read, failed_read, failed_read,
        ]
        self.session.mutate_once.return_value = {"SmartPlugSetState": True}
        with self.assertRaisesRegex(CommandError, "plug_command_unconfirmed"):
            self.backend.set_plug("plug-1", True)
        self.session.mutate_once.assert_called_once()

    def test_failed_pending_journal_prevents_provider_submission(self):
        with tempfile.TemporaryDirectory() as directory:
            backend = Verisure(CONFIG, Path("unused"), session=self.session,
                               state_directory=Path(directory))
            with patch("shim.upstream.save_json", side_effect=OSError), self.assertRaisesRegex(
                CommandError, "command_state_unavailable",
            ) as failed:
                backend._submit("plug-1", {})
            self.assertTrue(failed.exception.before_write)
            self.session.mutate_once.assert_not_called()

    def test_plug_writes_fail_closed_if_hazardous_or_flag_missing(self):
        for flag in ({}, {"isHazardous": True}, {"isHazardous": None}, {"isHazardous": 0}):
            with self.subTest(flag=flag), self.assertRaisesRegex(CommandError, "safety_unverified"):
                self.session.read_operations.return_value = installation(smartplugs=[{
                    "device": {"deviceLabel": "plug-1"}, "currentState": "OFF", **flag,
                }]), None
                self.backend.set_plug("plug-1", False)
        self.session.mutate_once.assert_not_called()

    def test_changed_approved_identity_blocks_write(self):
        self.backend.approved["plug-1"] = {"kind": "OldPlug"}
        self.session.read_operations.return_value = installation(smartplugs=[{
            "device": {"deviceLabel": "plug-1", "__typename": "Replacement"},
            "isHazardous": False, "currentState": "OFF",
        }]), None
        with self.assertRaisesRegex(CommandError, "plug_identity_unverified"):
            self.backend.set_plug("plug-1", True)
        self.session.mutate_once.assert_not_called()

    def test_identity_requires_approval_and_unchanged_location(self):
        device = {"__typename": "Device", "area": "Other"}
        self.assertFalse(self.backend._identity_matches("unapproved", device))
        self.assertFalse(self.backend._identity_matches("plug-1", device))
        self.assertTrue(self.backend._identity_matches("plug-1", {"__typename": "Device"}))

    def test_pending_write_survives_restart(self):
        with tempfile.TemporaryDirectory() as directory:
            backend = Verisure(CONFIG, Path("unused"), session=self.session,
                               state_directory=Path(directory))
            self.session.mutate_once.side_effect = CommandError(502, "command_unconfirmed")
            with self.assertRaisesRegex(CommandError, "command_unconfirmed"):
                backend._submit("plug-1", {})
            restarted = Verisure(CONFIG, Path("unused"), session=self.session,
                                 state_directory=Path(directory))
            with self.assertRaisesRegex(CommandError, "awaiting_reconciliation"):
                restarted._reconcile("plug-1", time())
            restarted._reconcile("plug-1", restarted.pending["plug-1"])
            self.assertFalse(restarted.pending)

    def test_reconciliation_requires_post_quiet_period_read_and_durable_cleanup(self):
        self.backend.pending = {"plug-1": 120, "alarm": 120}
        self.backend.account.last_refresh = monotonic()
        self.session.read_operations.return_value = (
            installation(armState={"statusType": "DISARMED"}) + installation(smartplugs=[plug_record("OFF")]),
            None,
        )
        with patch("shim.upstream.time", side_effect=[119, 124]):
            status, errors = self.backend.snapshot()
        self.assertFalse(errors)
        self.assertFalse(status["alarm"]["write_ready"])
        self.assertFalse(status["plugs"]["example-plug"]["write_ready"])
        with patch.object(self.backend, "_persist_pending", side_effect=OSError), \
                self.assertLogs("shim", level="ERROR"):
            status, errors = self.backend.snapshot()
            self.assertFalse(status["alarm"]["write_ready"])
            self.assertFalse(status["plugs"]["example-plug"]["write_ready"])
            with self.assertRaisesRegex(CommandError, "command_state_unavailable") as blocked:
                self.backend._reconcile("plug-1", 125)
            self.assertTrue(blocked.exception.before_write)
        self.assertEqual(self.backend.pending, {"plug-1": 120, "alarm": 120})
        status, errors = self.backend.snapshot()
        self.assertTrue(status["alarm"]["write_ready"])
        self.assertTrue(status["plugs"]["example-plug"]["write_ready"])
        self.assertFalse(self.backend.pending)
        self.session.mutate_once.assert_not_called()

    def test_ambiguous_write_cools_down_only_that_plug(self):
        self.session.mutate_once.side_effect = CommandError(502, "command_unconfirmed")
        for label, error in (("plug-1", "command_unconfirmed"), ("plug-1", "plug_cooldown"),
                             ("plug-2", "command_unconfirmed")):
            self.session.read_operations.return_value = installation(smartplugs=[plug_record("OFF", label)]), None
            with self.assertRaisesRegex(CommandError, error):
                self.backend.set_plug(label, True)
        self.assertEqual(self.session.mutate_once.call_count, 2)

    @patch("requests.Session.request", autospec=True, side_effect=requests.Timeout)
    def test_mutation_transport_never_retries_or_redirects(self, request):
        session = CloudSession("user", "password")
        with self.assertRaisesRegex(CommandError, "command_unconfirmed"):
            session.mutate_once({"operationName": "armAway"})
        request.assert_called_once()
        self.assertEqual(request.call_args.kwargs["timeout"], (2, 12))
        self.assertFalse(request.call_args.args[0].trust_env)
        self.assertFalse(request.call_args.kwargs["allow_redirects"])

    @patch("requests.Session.request", autospec=True)
    def test_arm_transaction_survives_graphql_warnings(self, request):
        request.return_value = provider_response(200, json.dumps([{
            "data": {"armStateArmAway": "transaction"},
            "errors": [{"message": "warning"}],
        }]).encode())
        session = CloudSession("user", "password")
        self.assertEqual(session.mutate_once({"operationName": "armAway"}),
                         {"armStateArmAway": "transaction"})
        request.assert_called_once()

    def test_mutation_response_is_bounded_and_never_resent(self):
        session = CloudSession("user", "password")
        with patch.object(session, "_send", return_value=provider_response(200, b"x" * (256 * 1024 + 1))) as send:
            with self.assertRaisesRegex(CommandError, "command_unconfirmed"):
                session.mutate_once(session.set_smartplug("plug-1", False, CONFIG.installation))
            send.assert_called_once()

    @patch("requests.Session.request", autospec=True)
    def test_read_transport_uses_same_tls_and_redirect_policy(self, request):
        request.return_value = Mock(status_code=200, text='{"data": {}}')
        session = CloudSession("user", "password")
        self.assertEqual(session.request({"operationName": "Alarm"}), {"data": {}})
        request.assert_called_once()
        self.assertFalse(request.call_args.args[0].trust_env)
        self.assertFalse(request.call_args.kwargs["allow_redirects"])

    def test_failed_cookie_update_preserves_previous_state(self):
        with tempfile.TemporaryDirectory() as directory:
            cookie = Path(directory) / "session.pickle"
            cookie.write_bytes(b"previous")
            config = SimpleNamespace(**vars(CONFIG), username="user", password="password")
            adapter = Verisure(config, cookie, session=self.session)
            with (
                self.assertRaisesRegex(RuntimeError, "write failed"),
                adapter.account.stage_session(enrolling=True),
            ):
                Path(self.session._cookie_file_name).write_bytes(b"partial")
                raise RuntimeError("write failed")
            self.assertEqual(cookie.read_bytes(), b"previous")
            self.assertEqual(self.session._cookie_file_name, str(cookie))


    def test_session_is_bound_to_configured_account(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "session.json"
            config = SimpleNamespace(username="owner", password="old")
            account = VerisureAccount(config, path)
            with account.stage_session(enrolling=True):
                account.session._cookies = requests.cookies.cookiejar_from_dict({"vid": "sample"})
            self.assertEqual(account._load_session()[1].get("vid"), "sample")
            replacement = VerisureAccount(SimpleNamespace(username="owner", password="new"), path)
            with self.assertRaisesRegex(CommandError, "enrollment_required"):
                replacement._load_session()


class FilesystemTests(unittest.TestCase):
    def test_refuses_config_readable_by_other_users(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.toml"
            path.touch(mode=0o644)
            with self.assertRaisesRegex(ValueError, "private regular file"):
                Config.load(path)

    def test_enabling_stored_pin_arming_requires_an_explicit_pin(self):
        example = Path(__file__).resolve().parents[1] / "deploy/config.example.toml"
        config = example.read_text().replace("replace-with-output-from-the-token-command", "a" * 43)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.toml"
            path.touch(mode=0o600)
            path.write_text(config)
            self.assertFalse(Config.load(path).allow_arm)
            path.write_text(config.replace("allow_arm = false", "allow_arm = true"))
            with self.assertRaisesRegex(ValueError, "quoted numeric PIN"):
                Config.load(path)

    def test_config_preserves_legacy_status_and_requires_explicit_write_direction(self):
        example = Path(__file__).resolve().parents[1] / "deploy/config.example.toml"
        config = example.read_text().replace("replace-with-output-from-the-token-command", "a" * 43)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.toml"
            path.touch(mode=0o600)
            path.write_text(config + 'legacy = "plug-1"\n[plugs.light]\n'
                            'device_id = "AB12 CD34"\nallow_on = true\nallow_off = false\n')
            with self.assertLogs("shim", level="WARNING"):
                loaded = Config.load(path)
            self.assertFalse(loaded.allow_arm)
            path.write_text(path.read_text().replace(
                'allow_arm = false # Set true explicitly to grant this fixed arming operation.\n', ''
            ))
            with self.assertLogs("shim", level="WARNING"):
                self.assertFalse(Config.load(path).allow_arm)
            self.assertEqual(loaded.plugs["legacy"], PlugPolicy("plug-1"))
            self.assertEqual(loaded.plugs["light"], PlugPolicy("AB12 CD34", allow_on=True))
            path.write_text(config + '[plugs.light]\ndevice_id = "plug-2"\nallow_on = true\n')
            with self.assertRaisesRegex(ValueError, "require device_id"):
                Config.load(path)

    def test_listener_refuses_wildcard_addresses(self):
        example = Path(__file__).resolve().parents[1] / "deploy/config.example.toml"
        config = example.read_text().replace("replace-with-output-from-the-token-command", "a" * 43)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.toml"
            path.touch(mode=0o600)
            for wildcard in ("*", "0.0.0.0", "::", "::ffff:0.0.0.0"):
                with self.subTest(wildcard=wildcard):
                    path.write_text(config.replace("127.0.0.1", wildcard))
                    with self.assertRaisesRegex(ValueError, "wildcard"):
                        Config.load(path)

    def test_only_one_service_can_open_the_session_directory(self):
        with (
            tempfile.TemporaryDirectory() as directory,
            lock_state(Path(directory)),
            self.assertRaisesRegex(ValueError, "already owns"),
            lock_state(Path(directory)),
        ):
            self.fail("lock was not exclusive")


    def test_multiple_sites_validate_account_and_scope(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.toml"
            path.touch(mode=0o600)
            common = (
                'host = "127.0.0.1"\ncertificate = "/cert"\nprivate_key = "/key"\n'
                'username = "user"\npassword = "password"\n'
            )
            site_a = f'[sites.example-a]\nport = 8443\ninstallation = "123"\narm_mode = "away"\ntoken = "{"a" * 43}"\n'
            site_b = f'[sites.example-b]\nport = 8444\ninstallation = "456"\narm_mode = "home"\ntoken = "{"b" * 43}"\n'
            path.write_text(common + site_a + site_b)
            sites = load_sites(path)
            self.assertEqual(list(sites), ["example-a", "example-b"])
            self.assertFalse(sites["example-a"].allow_arm)
            self.assertEqual(sites["example-a"].plugs, {})
            for invalid in (
                site_b.replace("8444", "8443"),
                site_b.replace("456", "123"),
                site_b.replace("b" * 43, "a" * 43),
                site_b + "allow_arm = true\n",
            ):
                path.write_text(common + site_a + invalid)
                with self.assertRaises(ValueError):
                    load_sites(path)


class SiteRouterTests(unittest.IsolatedAsyncioTestCase):
    async def test_transient_poll_retries_once_and_backs_off_across_sites(self):
        class Complete(Exception):
            pass

        cases = [
            (
                [("verisure_unavailable", 15), (None, 1)],
                [(0, "site-a", None), (19, "site-a", 8), (30, "site-b", None), (60, "site-a", None)],
            ),
            (
                [("verisure_unavailable", 15), ("verisure_read_timeout", 8), ("verisure_unavailable", 1)],
                [(0, "site-a", None), (19, "site-a", 8), (87, "site-b", None), (208, "site-a", None)],
            ),
            (
                [("verisure_unavailable", 22)],
                [(0, "site-a", None), (30, "site-b", None), (60, "site-a", None), (90, "site-b", None)],
            ),
        ]
        for outcomes, expected in cases:
            with self.subTest(outcomes=outcomes), tempfile.TemporaryDirectory() as directory:
                account = Mock(backoff_until=0, last_refresh=0)
                sites = {
                    name: SimpleNamespace(**{**vars(CONFIG), "port": port})
                    for name, port in (("site-a", 8443), ("site-b", 8444))
                }
                router = SiteRouter(sites, account, Path(directory))
                now = 0
                starts = []

                async def sleep(seconds):
                    nonlocal now
                    if len(starts) == len(expected):
                        raise Complete
                    now += seconds

                for app, _ in router.listeners.values():
                    async def single_flight(action, site=app.site):
                        nonlocal now
                        starts.append((now, site, getattr(action, "keywords", {}).get("budget")))
                        index = len(starts) - 1
                        error, duration = outcomes[index] if index < len(outcomes) else (None, 0)
                        now += duration
                        return error

                    app.single_flight = single_flight

                with patch("shim.service.monotonic", lambda: now), patch("shim.service.asyncio.sleep", sleep):
                    with self.assertRaises(Complete):
                        await router.refresh_status()
                self.assertEqual(starts, expected)

    async def test_status_batches_are_staggered_and_resume_after_shared_backoff(self):
        class Complete(Exception):
            pass

        with tempfile.TemporaryDirectory() as directory:
            account = Mock(backoff_until=0)
            sites = {
                name: SimpleNamespace(**{**vars(CONFIG), "port": port})
                for name, port in (("site-a", 8443), ("site-b", 8444))
            }
            router = SiteRouter(sites, account, Path(directory))
            now = 0.0
            starts = []

            async def poll(site):
                starts.append((site, now))
                if len(starts) == 1:
                    account.backoff_until = 80

            for app, _ in router.listeners.values():
                async def single_flight(action, site=app.site):
                    await poll(site)

                app.single_flight = single_flight
            async def sleep(seconds):
                nonlocal now
                if len(starts) == 4:
                    raise Complete
                now += seconds

            with patch("shim.service.monotonic", lambda: now), patch("shim.service.asyncio.sleep", sleep):
                with self.assertRaises(Complete):
                    await router.refresh_status()
            self.assertEqual(starts, [("site-a", 0), ("site-a", 80), ("site-b", 110), ("site-a", 140)])

    async def test_listener_port_and_token_scope_and_shared_cloud_lock(self):
        with tempfile.TemporaryDirectory() as directory:
            account = Mock()
            account.run.side_effect = lambda action: action()
            account.read_installation.return_value = {"armState": {"statusType": "DISARMED"}}
            site_a = SimpleNamespace(**{**vars(CONFIG), "port": 8443})
            site_b = SimpleNamespace(**{
                **vars(CONFIG), "port": 8444, "installation": "456",
                "token": "b" * 43, "allow_arm": False,
            })
            router = SiteRouter({"example-a": site_a, "example-b": site_b}, account, Path(directory))

            async def get(port, token, host):
                messages = []

                async def receive():
                    return {"type": "http.request"}

                async def send(message):
                    messages.append(message)

                await router({
                    "type": "http", "server": ("127.0.0.1", port), "scheme": "https",
                    "method": "GET", "path": "/v1/alarm", "raw_path": b"/v1/alarm",
                    "headers": [(b"authorization", b"Bearer " + token), (b"host", host)],
                    "query_string": b"",
                }, receive, send)
                return messages[0]["status"]

            self.assertEqual(await get(8444, b"a" * 43, b"example:8443"), 401)
            self.assertEqual(await get(8443, b"b" * 43, b"example:8444"), 401)
            account.run.assert_not_called()
            self.assertEqual(await get(8443, b"a" * 43, b"example:8444"), 200)
            self.assertEqual(await get(8444, b"b" * 43, b"example:8443"), 200)
            self.assertEqual([call.args for call in account.session.arm_state.call_args_list],
                             [("123",), ("456",)])
            with router.listeners[8443][0].lock:
                self.assertEqual(await get(8444, b"b" * 43, b"example:8444"), 503)
            self.assertTrue((Path(directory) / "sites" / "example-b").is_dir())

    async def test_only_shared_snapshot_waits_for_cloud_lock(self):
        app = App(Mock(), CONFIG, shared=True)
        self.assertTrue(app.lock.acquire(blocking=False))
        loop = asyncio.get_running_loop()
        loop.call_later(0.02, app.lock.release)
        with self.assertRaisesRegex(CommandError, "busy"):
            await app.single_flight(lambda: None, "/v1/alarm/arm")
        self.assertEqual(await app.single_flight(lambda: 42, wait_when_busy=True), 42)


if __name__ == "__main__":
    unittest.main()
