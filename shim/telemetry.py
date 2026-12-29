"""Read-only, per-installation telemetry projected from fixed Verisure fields."""

import hashlib
import math
from datetime import datetime
from time import monotonic, time

from .cloud import QUERY_BUDGET, CommandError, read_error

QUERY = """query ShimTelemetry($giid: String!) {
  installation(giid: $giid) {
    climates {
      device { deviceLabel area gui { label } }
      temperatureValue temperatureTimestamp
      humidityEnabled humidityValue humidityTimestamp
    }
    doorWindows {
      device { deviceLabel area gui { label } }
      area type state reportTime
    }
    smartLocks {
      device { deviceLabel area gui { label } }
      lockStatus doorState eventTime
    }
    broadband { isBroadbandConnected testDate }
    cameras(allCameras: true) {
      device { deviceLabel area gui { label } }
      initiallyConfigured
      latestCameraSeries { image { captureTime } }
    }
  }
}"""

POLL_INTERVAL = 45
GROUPS = ("climates", "doorWindows", "smartLocks", "broadband", "cameras")


def text(value):
    return " ".join(value.split())[:80] if isinstance(value, str) else ""


def timestamp(value):
    if not isinstance(value, str):
        return None
    try:
        date = datetime.fromisoformat(value)
        return date.timestamp() if date.tzinfo is not None else None
    except (ValueError, OverflowError, OSError):
        return None


def number(value, lower, upper):
    return value if type(value) in (int, float) and lower <= value <= upper and math.isfinite(value) else None


def boolean(value):
    return value if type(value) is bool else None


def contact(value):
    if value == "OPEN":
        return True
    if value in ("CLOSE", "CLOSED"):
        return False
    return None


def unlocked(value):
    if value in ("UNLOCKED", "UNLOCK"):
        return True
    if value in ("LOCKED", "LOCK"):
        return False
    return None


def latest_capture(row):
    series = row.get("latestCameraSeries")
    images = series.get("image") if isinstance(series, dict) else None
    if isinstance(images, dict):
        images = [images]
    if not isinstance(images, list):
        return None
    return max(
        (stamp for image in images if isinstance(image, dict)
         if (stamp := timestamp(image.get("captureTime"))) is not None),
        default=None,
    )


class Telemetry:
    def __init__(self, installation):
        self.installation = installation
        self.next_poll = 0.0
        self.readings = {group: {} for group in GROUPS}

    def current(self):
        return {key: item for group in self.readings.values() for key, item in group.items()}

    def refresh(self, account):
        if monotonic() >= self.next_poll:
            try:
                replies, delay = account.run(lambda: account.session.read_operations({
                    "operationName": "ShimTelemetry",
                    "variables": {"giid": self.installation},
                    "query": QUERY,
                }, budget=QUERY_BUDGET))
                reply = replies[0]
                if read_error(reply) == "verisure_backoff":
                    account.defer_snapshot(CommandError(503, "verisure_backoff", delay))
                data = reply.get("data") if isinstance(reply, dict) else None
                data = data.get("installation") if isinstance(data, dict) else None
                # A partially denied query can still contain other valid feeds.
                self.update(data if isinstance(data, dict) else {}, time())
            except CommandError as error:
                account.defer_snapshot(error)
                self.update({}, time())
            finally:
                self.next_poll = monotonic() + POLL_INTERVAL
        return self.current()

    def update(self, data, now):
        for group, previous in self.readings.items():
            rows = data.get(group)
            if group == "broadband":
                rows = [rows] if isinstance(rows, dict) else None
            if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
                self.readings[group] = {
                    key: {**item, "value": None, "observed_at": None, "reported_at": None}
                    for key, item in previous.items()
                }
                continue
            result = {}
            duplicates = set()
            for position, row in enumerate(rows, 1):
                for key, item in self.project(group, row, position, now):
                    if key in result:
                        duplicates.add(key)
                    result[key] = item
            for key in duplicates:
                result.pop(key)
            self.readings[group] = result

    def project(self, group, row, position, now):
        if group == "broadband":
            label, name = "panel-broadband", "Verisure panel"
        else:
            device = row.get("device")
            if not isinstance(device, dict):
                return
            label = device.get("deviceLabel")
            if not isinstance(label, str) or not label.strip() or len(label) > 128:
                return
            gui = device.get("gui")
            gui_label = text(gui.get("label")) if isinstance(gui, dict) else ""
            fallback = {
                "climates": "Climate sensor", "doorWindows": "Contact",
                "smartLocks": "Lock", "cameras": "Camera",
            }[group]
            name = text(row.get("area")) or text(device.get("area")) or gui_label
            if not name or name == label:
                name = f"{fallback} {position}"
        device_key = hashlib.sha256(
            f"{self.installation}\0{group}\0{label}".encode()
        ).hexdigest()[:24]

        def reading(kind, value, reported=None):
            return f"{kind}-{device_key}", {
                "kind": kind, "device": device_key, "name": name, "value": value,
                "observed_at": now, "reported_at": reported,
            }

        if group == "climates":
            yield reading("temperature", number(row.get("temperatureValue"), -100, 150),
                          timestamp(row.get("temperatureTimestamp")))
            if row.get("humidityEnabled") is True:
                yield reading("humidity", number(row.get("humidityValue"), 0, 100),
                              timestamp(row.get("humidityTimestamp")))
        elif group == "doorWindows":
            kind = {"DOOR": "door", "WINDOW": "window"}.get(text(row.get("type")).upper(), "opening")
            yield reading(kind, contact(row.get("state")), timestamp(row.get("reportTime")))
        elif group == "smartLocks":
            stamp = timestamp(row.get("eventTime"))
            yield reading("unlocked", unlocked(row.get("lockStatus")), stamp)
            yield reading("opening", contact(row.get("doorState")), stamp)
        elif group == "broadband":
            yield reading("connectivity", boolean(row.get("isBroadbandConnected")),
                          timestamp(row.get("testDate")))
        elif group == "cameras":
            yield reading("camera-configured", boolean(row.get("initiallyConfigured")))
            yield reading("camera-capture", latest_capture(row))
