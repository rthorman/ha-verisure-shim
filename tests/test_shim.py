import asyncio
import json
import logging
import tempfile
import unittest
from io import BytesIO
from pathlib import Path
from time import monotonic, time
from types import SimpleNamespace
from unittest.mock import Mock, patch

import requests

from shim.__main__ import App, Config, PlugPolicy, SiteRouter, load_sites, lock_state
from shim.upstream import CloudSession, CommandError, Verisure, VerisureAccount, observation, unavailable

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


class InterfaceTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.backend = Mock()
        self.backend.run.side_effect = lambda action: action()
        self.backend.alarm.return_value = {"state": "DISARMED"}
        self.backend.arm.return_value = {"state": "ARMED_AWAY"}
        self.backend.set_plug.return_value = {"on": True}
        self.backend.telemetry.current.return_value = {}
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
    ):
        messages = []
        if headers is None:
            headers = [AUTH]
            if method == "POST":
                headers.append((b"if-match", f'"{self.app.policy_revision}"'.encode()))

        async def send(message):
            messages.append(message)

        async def receive():
            return {"type": "http.request", "body": body}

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
        self.assertEqual(data, {"version": 1, "cached_state": True, "policy_revision": self.app.policy_revision, "alarm": {"state_type": "arm_state", "arm_mode": "away"},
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
        self.backend.run.assert_not_called()
        self.assertEqual((await self.request("POST", "/v1/alarm/arm", headers=headers + [pin]))[0], 200)
        self.backend.arm.assert_called_once_with("1639")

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
        self.backend.arm.assert_called_once_with()
        self.assertEqual(self.backend.set_plug.call_args_list[0].args, ("plug-1", True))
        self.backend.set_plug.assert_called_with("plug-1", False)

    async def test_write_log_contains_only_safe_route_and_outcome(self):
        self.backend.set_plug.return_value = {"on": True, "changed": True}
        with self.assertLogs("shim", level="INFO") as logs:
            self.assertEqual((await self.request("POST", "/v1/plugs/on-only/on"))[0], 200)
        self.assertEqual(logs.output, ["INFO:shim:write site=default path=/v1/plugs/on-only/on result=changed"])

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
        self.backend.arm.assert_called_once_with()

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
        self.backend.snapshot.assert_called_once_with()

        self.backend.snapshot.return_value = ({"alarm": unavailable(), "plugs": {}},
                                              {"batch": "verisure_read_timeout"})
        with self.assertLogs("shim", level="WARNING") as logs:
            await self.app.single_flight(self.app.poll_snapshot)
        self.assertIn("site=default feed=batch error=verisure_read_timeout", logs.output[0])
        retained = (await self.request("GET", "/v1/state"))[1]
        self.assertEqual(retained["alarm"], {**status["alarm"], "write_ready": False})
        with patch("shim.__main__.time", return_value=stamp + 91):
            self.assertEqual((await self.request("GET", "/v1/state"))[1]["alarm"], unavailable())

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


class SnapshotTests(unittest.TestCase):
    def setUp(self):
        self.session = CloudSession("user", "password")

    def response(self, status, body=b"", headers=None):
        response = requests.Response()
        response.status_code = status
        response.headers = headers or {}
        response.raw = BytesIO(body)
        response.raw.read1 = Mock(side_effect=lambda size, **_: response.raw.read(size))
        return response

    def test_batch_uses_remaining_budget_when_failing_over(self):
        alarm = self.session.arm_state(CONFIG.installation)
        plugs = self.session.smartplugs(CONFIG.installation)
        replies = iter([self.response(502), self.response(200, b'[{"data": {}}, {"data": {}}]')])
        with patch.object(self.session, "_send", side_effect=lambda *a, **kw: next(replies)) as send:
            with patch("shim.upstream.monotonic", side_effect=[0, 0, 0, 10, 10, 10, 10, 10]):
                self.assertEqual(self.session.read_snapshot(alarm, plugs), ([{"data": {}}, {"data": {}}], None))
        self.assertEqual(send.call_count, 2)
        self.assertEqual(json.loads(send.call_args.kwargs["data"]), [alarm, plugs])
        self.assertEqual(send.call_args_list[0].kwargs["timeout"].total, 25)
        self.assertEqual(send.call_args_list[1].kwargs["timeout"].total, 15)

    def test_throttling_stops_failover_and_honors_retry_after(self):
        for reply, delay in (
            (self.response(429, headers={"Retry-After": "120"}), 120),
            (self.response(403, b'{"error": "AUT_00021"}'), None),
        ):
            with patch.object(self.session, "_send", return_value=reply) as send:
                with self.assertRaisesRegex(CommandError, "verisure_backoff") as raised:
                    self.session.read_snapshot(self.session.arm_state(CONFIG.installation))
                self.assertEqual(raised.exception.retry_after, delay)
                send.assert_called_once()

    def test_response_size_is_capped(self):
        with patch.object(self.session, "_send", return_value=self.response(200, b"x" * (256 * 1024 + 1))):
            with self.assertRaisesRegex(CommandError, "verisure_response_too_large"):
                self.session.read_snapshot(self.session.arm_state(CONFIG.installation))

    def test_partial_batch_keeps_healthy_feed_and_sets_account_backoff(self):
        backend = Verisure(CONFIG, Path("unused"), session=self.session)
        with patch.object(backend.account, "_refresh"), patch.object(self.session, "read_snapshot") as read:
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


def installation(**values):
    return [{"data": {"installation": values}}]


class CloudTests(unittest.TestCase):
    def setUp(self):
        self.session = Mock()
        self.backend = Verisure(CONFIG, Path("unused"), session=self.session)
        self.backend.approved.update({name: {"kind": "Device", "location": None, "hazardous": False}
                                      for name in ("plug-1", "plug-2")})

    def test_upstream_sdk_logs_do_not_reach_service_handlers(self):
        with self.assertLogs(level="DEBUG") as records:
            logging.getLogger("shim").info("Safe command result")
            logging.getLogger("verisure.session").warning("Synthetic private upstream response")
        self.assertEqual(records.output, ["INFO:shim:Safe command result"])

    def test_refuses_to_change_alarm_modes_or_act_on_unknown_state(self):
        for state, status in (("ARMED_HOME", 409), ("TRIGGERED", 502), (None, 502)):
            self.session.request.return_value = installation(
                armState={"statusType": state}
            )
            with self.subTest(state=state), self.assertRaises(CommandError) as error:
                self.backend.arm()
            self.assertEqual(error.exception.status, status)
        self.session.mutate_once.assert_not_called()

    def test_already_in_target_mode_is_idempotent(self):
        self.session.request.return_value = installation(
            armState={"statusType": "ARMED_AWAY"}
        )
        self.assertEqual(self.backend.arm(), {"state": "ARMED_AWAY", "changed": False})
        self.session.mutate_once.assert_not_called()

    @patch("shim.upstream.sleep")
    def test_arm_requires_transaction_confirmation_and_force_is_false(self, _sleep):
        self.session.request.side_effect = [
            installation(armState={"statusType": "DISARMED"}),
            installation(armStateChangePollResult=None),
            installation(armStateChangePollResult={"result": "OK"}),
            installation(armState={"statusType": "ARMED_AWAY"}),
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
        self.session.request.side_effect = [
            installation(armState={"statusType": "DISARMED"}),
            installation(armStateChangePollResult={"result": "OK"}),
            installation(armState={"statusType": "ARMED_HOME"}),
        ]
        self.session.mutate_once.return_value = {"armStateArmAway": "transaction"}
        with self.assertRaisesRegex(CommandError, "arm_command_unconfirmed"):
            self.backend.arm()
        self.session.mutate_once.assert_called_once()

    @patch("shim.upstream.sleep")
    def test_rejected_arm_does_not_report_success_or_resend(self, _sleep):
        self.session.request.side_effect = [
            installation(armState={"statusType": "DISARMED"}),
            installation(armStateChangePollResult={"result": "DENIED"}),
        ]
        self.session.mutate_once.return_value = {"armStateArmAway": "transaction"}
        with self.assertRaisesRegex(CommandError, "provider_rejected"):
            self.backend.arm()
        self.session.mutate_once.assert_called_once()

    @patch("shim.upstream.sleep")
    def test_plug_needs_matching_id_and_observed_state(self, _sleep):
        self.session.request.return_value = installation(
            smartplugs=[{"device": {"deviceLabel": "other"}, "currentState": "OFF"}]
        )
        with self.assertRaisesRegex(CommandError, "plug_unavailable"):
            self.backend.set_plug("plug-1", True)
        self.session.mutate_once.assert_not_called()
        self.session.request.side_effect = [
            installation(
                smartplugs=[
                    {"device": {"deviceLabel": "plug-1", "__typename": "Device"}, "currentState": state,
                     "isHazardous": False}
                ]
            )
            for state in ("OFF", "OFF", "ON")
        ]
        self.session.mutate_once.return_value = {"SmartPlugSetState": None}
        self.assertEqual(
            self.backend.set_plug("plug-1", True), {"on": True, "changed": True}
        )
        self.session.set_smartplug.assert_called_once_with("plug-1", True, "123")

    def test_plug_writes_fail_closed_if_hazardous_or_flag_missing(self):
        for flag in ({}, {"isHazardous": True}, {"isHazardous": None}, {"isHazardous": 0}):
            with self.subTest(flag=flag), self.assertRaisesRegex(CommandError, "safety_unverified"):
                self.session.request.return_value = installation(smartplugs=[{
                    "device": {"deviceLabel": "plug-1"}, "currentState": "OFF", **flag,
                }])
                self.backend.set_plug("plug-1", False)
        self.session.mutate_once.assert_not_called()

    def test_changed_approved_identity_blocks_write(self):
        self.backend.approved["plug-1"] = {"kind": "OldPlug"}
        self.session.request.return_value = installation(smartplugs=[{
            "device": {"deviceLabel": "plug-1", "__typename": "Replacement"},
            "isHazardous": False, "currentState": "OFF",
        }])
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
                restarted._reconcile("plug-1")
            with patch("shim.upstream.time", return_value=restarted.pending["plug-1"]):
                restarted._reconcile("plug-1")
            self.assertFalse(restarted.pending)

    def test_ambiguous_write_cools_down_only_that_plug(self):
        self.session.mutate_once.side_effect = CommandError(502, "command_unconfirmed")
        for label, error in (("plug-1", "command_unconfirmed"), ("plug-1", "plug_cooldown"),
                             ("plug-2", "command_unconfirmed")):
            self.session.request.return_value = installation(smartplugs=[{
                "device": {"deviceLabel": label, "__typename": "Device"}, "currentState": "OFF", "isHazardous": False,
            }])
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
        request.return_value = Mock(status_code=200)
        request.return_value.json.return_value = [{
            "data": {"armStateArmAway": "transaction"},
            "errors": [{"message": "warning"}],
        }]
        session = CloudSession("user", "password")
        self.assertEqual(session.mutate_once({"operationName": "armAway"}),
                         {"armStateArmAway": "transaction"})
        request.assert_called_once()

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

            with patch("shim.__main__.monotonic", lambda: now), patch("shim.__main__.asyncio.sleep", sleep):
                with self.assertRaises(Complete):
                    await router.refresh_status()
            self.assertEqual(starts, [("site-a", 0), ("site-a", 80), ("site-b", 110), ("site-a", 140)])

    async def test_listener_port_and_token_scope_and_shared_cloud_lock(self):
        with tempfile.TemporaryDirectory() as directory:
            account = Mock()
            account.run.side_effect = lambda action: action()
            account.session.request.return_value = installation(
                armState={"statusType": "DISARMED"}
            )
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
