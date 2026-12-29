import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

from shim.config import PlugPolicy
from shim.service import App
from shim.operator import InventoryReview, request_review, serve_review
from shim.cloud import CommandError
from shim.upstream import Verisure


def configured():
    return SimpleNamespace(
        allow_arm=False,
        arm_mode="home",
        token="a" * 43,
        plugs={"lamp": PlugPolicy("provider-a", allow_on=True)},
        installation="test",
    )


def row(key="provider-a", **values):
    return {
        "id": key,
        "hazardous": False,
        "kind": "Plug",
        "location": "Example room A",
        "state": False,
        **values,
    }


class InventoryTests(unittest.TestCase):
    def test_inventory_compare_approve_and_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            backend = Mock(approved={})
            backend.run.return_value = [row(), row("new-plug")]
            manager = InventoryReview(backend, configured(), Path(directory))
            initial = manager.review(None)
            self.assertEqual(initial["new"], ["new-plug"])
            self.assertEqual(initial["missing"], [])
            self.assertFalse(manager.review("not-the-reviewed-revision")["ok"])
            self.assertFalse(manager.path.exists())
            stored = manager.review(initial["revision"])
            self.assertEqual(stored["approved"], ["provider-a"])
            self.assertNotIn("new-plug", json.loads(manager.path.read_text()))
            backend.run.return_value = [row(hazardous=None, location="Example room B")]
            changed = manager.review(None)
            self.assertEqual(
                changed["changed"]["provider-a"],
                {
                    "hazardous": {"before": False, "after": None},
                    "location": {"before": "Example room A", "after": "Example room B"},
                },
            )
            backend.run.return_value = [row("replacement")]
            replacement = manager.review(None)
            self.assertEqual(replacement["missing"], ["provider-a"])
            self.assertEqual(replacement["new"], ["replacement"])
            backend.run.side_effect = CommandError(503, "verisure_backoff")
            failure = manager.review(None)
            self.assertEqual(failure["availability"], "unavailable")
            self.assertNotIn("missing", failure)

    def test_state_snapshot_only_exposes_policy_and_observations(self):
        backend = Verisure(configured(), Path("unused"), session=Mock())
        item = row()
        backend.approved[item["id"]] = {
            field: item[field] for field in ("kind", "location", "hazardous")
        }
        def batch(*ids):
            return [
                {"data": {"installation": {"armState": {"statusType": "DISARMED"}}}},
                {"data": {"installation": {"smartplugs": [
                    {"currentState": "OFF", "isHazardous": False,
                     "device": {"deviceLabel": label, "__typename": item["kind"], "area": item["location"]}}
                    for label in ids
                ]}}},
            ]

        backend.session.read_operations.side_effect = [
            (batch("provider-a", "new-plug"), None), (batch("replacement"), None),
        ]
        backend.run = lambda action: action()
        data, errors = backend.snapshot()
        self.assertEqual(errors, {})
        self.assertEqual(set(data["plugs"]), {"lamp"})
        self.assertTrue(data["plugs"]["lamp"]["write_ready"])
        self.assertNotIn("provider-a", json.dumps(data))
        self.assertEqual(
            backend.snapshot()[0]["plugs"]["lamp"]["availability"], "unavailable"
        )


class SocketTests(unittest.IsolatedAsyncioTestCase):
    async def test_private_socket_uses_single_flight_and_reads_only(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            config = configured()
            backend = Mock(approved={})
            backend.run.return_value = [row()]
            app = App(backend, config)
            manager = InventoryReview(backend, config, path)
            async with serve_review(app, manager):
                self.assertEqual(
                    (path / "inventory.sock").stat().st_mode & 0o777, 0o600
                )
                with app.lock:
                    busy = await request_review(path, None)
                    self.assertEqual(busy, {"ok": False, "reason": "busy"})
                    backend.run.assert_not_called()
                report = await request_review(path, None)
                self.assertEqual(report["inventory"], [row()])
                backend.run.assert_called_once_with(backend.inventory)
            self.assertFalse((path / "inventory.sock").exists())
