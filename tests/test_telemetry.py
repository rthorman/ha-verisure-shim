import unittest
from unittest.mock import Mock, patch

from shim.telemetry import Telemetry
from shim.cloud import CommandError


class TelemetryTests(unittest.TestCase):
    def setUp(self):
        self.feed = Telemetry("installation-1")
        self.device = {"deviceLabel": "TEST 1234", "area": "Example zone"}
        self.data = {
            "climates": [{
                "device": self.device,
                "temperatureValue": 21.3,
                "temperatureTimestamp": "2026-12-18T07:00:00Z",
                "humidityEnabled": True, "humidityValue": 42,
            }],
            "doorWindows": [{"device": self.device, "state": "CLOSE"}],
            "smartLocks": [{
                "device": self.device, "lockStatus": "LOCKED", "doorState": "OPEN",
                "user": {"name": "private name"},
            }],
            "broadband": {"isBroadbandConnected": False},
            "cameras": [{
                "device": self.device, "initiallyConfigured": True,
                "latestCameraSeries": {"image": {"captureTime": "2026-12-18T07:00:00Z",
                                                 "url": "private camera URL"}},
            }],
        }

    def test_partial_provider_data_preserves_false_and_excludes_private_fields(self):
        account = Mock()
        account.run.side_effect = lambda operation: operation()
        account.session.read_operations.return_value = ([{
            "errors": [{"message": "provider details"}],
            "data": {"installation": self.data},
        }], None)
        with patch("shim.telemetry.monotonic", return_value=100):
            readings = self.feed.refresh(account)
            self.assertEqual(self.feed.refresh(account), readings)
        account.session.read_operations.assert_called_once()
        by_kind = {item["kind"]: item for item in readings.values()}
        self.assertEqual(by_kind["temperature"]["value"], 21.3)
        self.assertEqual(by_kind["temperature"]["device"], by_kind["humidity"]["device"])
        self.assertIs(by_kind["unlocked"]["value"], False)
        self.assertIs(by_kind["connectivity"]["value"], False)
        self.assertIs(by_kind["camera-configured"]["value"], True)
        self.assertIsInstance(by_kind["camera-capture"]["value"], float)
        self.assertNotIn("TEST 1234", repr(readings))
        self.assertNotIn("private", repr(readings))

    def test_unavailable_group_keeps_identity_without_reusing_old_value(self):
        self.feed.update(self.data, 1000)
        old = self.feed.readings["climates"]
        self.feed.update({"doorWindows": []}, 1001)
        self.assertEqual(self.feed.readings["climates"].keys(), old.keys())
        self.assertTrue(all(x["value"] is None and x["observed_at"] is None
                            for x in self.feed.readings["climates"].values()))
        self.assertEqual(self.feed.readings["doorWindows"], {})

    def test_disablement_unknown_and_duplicate_identity_are_safe(self):
        self.data["climates"][0].update(humidityEnabled=False, temperatureValue=True)
        self.data["doorWindows"] *= 2
        self.feed.update(self.data, 1000)
        climate = list(self.feed.readings["climates"].values())
        self.assertEqual(len(climate), 1)
        self.assertIsNone(climate[0]["value"])
        self.assertEqual(self.feed.readings["doorWindows"], {})

    def test_provider_failure_has_no_effect_on_other_snapshot_fields(self):
        self.feed.update(self.data, 1000)
        account = Mock()
        account.run.side_effect = CommandError(503, "verisure_backoff")
        results = self.feed.refresh(account)
        self.assertTrue(results)
        self.assertTrue(all(reading["observed_at"] is None for reading in results.values()))


if __name__ == "__main__":
    unittest.main()
