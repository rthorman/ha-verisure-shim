#!/usr/bin/env python3
"""Regenerate the operator-owned native HA dashboard from the saved registries."""

import json
import os
import re
from collections import defaultdict
from pathlib import Path
import tempfile

CONFIG = Path("/config")
DASHBOARD = CONFIG / "verisure-status.yaml"
ROUTE = "/verisure-security/"
KINDS = {
    "temperature": "Temperature", "humidity": "Humidity",
    "opening": "Contact", "door": "Door contact", "window": "Window contact",
    "connectivity": "Last broadband test", "unlocked": "Lock status",
    "camera-configured": "Camera configured", "camera-capture": "Last reported capture",
}
CONTROL_DOMAINS = {"light", "switch", "fan", "media_player", "climate", "cover", "lock"}


def registry(name, kind):
    return json.loads((CONFIG / ".storage" / name).read_text())["data"][kind]


def tile(entity, name=None):
    value = {"type": "tile", "entity": entity, "tap_action": {"action": "more-info"},
             "icon_tap_action": {"action": "none"}}
    if name:
        value["name"] = name
    return value


def entry_row(entity, name, **extra):
    return {"entity": entity, "name": name, **extra}


def condition(entity, state, *, negate=False):
    return {"entity": entity, "state_not" if negate else "state": state}


def if_row(conditions, row):
    return {"type": "conditional", "conditions": conditions, "row": row}


def command(entity, title, direction):
    return {
        "type": "button", "name": "Power control", "action_name": f"Turn {direction}",
        "tap_action": {
            "action": "perform-action", "perform_action": f"switch.turn_{direction}",
            "target": {"entity_id": entity},
            "confirmation": {"text": f"Turn {title} {direction}?"},
        },
    }


def entities_card(title, rows):
    return {"type": "entities", "title": title, "show_header_toggle": False,
            "entities": rows}


def shim_card(title, children):
    key = {row["unique_id"].rsplit(":", 1)[1]: row["entity_id"] for row in children
           if ":telemetry:" not in row["unique_id"]}
    telemetry = [row for row in children if ":telemetry:" in row["unique_id"]]
    if telemetry:
        rows = []
        for row in sorted(telemetry, key=lambda e: e["entity_id"]):
            entity = row["entity_id"]
            kind = row["unique_id"].split(":telemetry:")[1].rsplit("-", 1)[0]
            extra = {}
            if kind in {"temperature", "humidity", "connectivity"}:
                extra["secondary_info"] = "reported_at"
                extra["time_format"] = "relative"
            rows.append(entry_row(entity, KINDS.get(kind, "Status"), **extra))
        return entities_card(title, rows)
    primary = key.get("status")
    if primary is None:
        return None
    if any(":alarm:" in row["unique_id"] for row in children):
        return entities_card(title, [entry_row(primary, "Alarm state")])
    switch, readiness = key.get("switch"), key.get("control_status")
    rows = [entry_row(primary, "Plug power")]
    if readiness:
        rows.append(if_row([condition(readiness, "ready", negate=True)],
                           entry_row(readiness, "Control status")))
    if switch and readiness:
        for state, direction in (("off", "on"), ("on", "off")):
            rows.append(if_row([condition(readiness, "ready"), condition(primary, state)],
                               command(switch, title, direction)))
    elif readiness:
        for direction in ("on", "off"):
            if button := key.get(direction):
                rows.append(if_row([condition(readiness, "ready")], {
                    "type": "button", "name": "Power control", "action_name": f"Turn {direction}",
                    "tap_action": {"action": "perform-action", "perform_action": "button.press",
                                   "target": {"entity_id": button},
                                   "confirmation": {"text": f"Turn {title} {direction}?"}},
                }))
    if not readiness:
        rows.append({"type": "section", "label": "Read only"})
    return entities_card(title, rows)


def status_failure(title, entity):
    return if_row(
        [condition(entity, state, negate=True) for state in ("unknown", "unavailable")],
        entry_row(entity, title, secondary_info=["direction", "timestamp"], time_format="relative"),
    )


def section(title, cards):
    return {"type": "grid", "cards": [{"type": "heading", "heading": title}, *cards]}


def view(title, path, sections, **extra):
    return {"title": title, "path": path, "type": "sections", "sections": sections, **extra}


def build():
    devices = {d["id"]: d for d in registry("core.device_registry", "devices")}
    areas = {a["id"]: a["name"] for a in registry("core.area_registry", "areas")}
    entries = {e["entry_id"]: e for e in registry("core.config_entries", "entries")}
    rows = registry("core.entity_registry", "entities")
    by_device = defaultdict(list)
    for row in rows:
        if (
            row.get("platform") == "verisure_shim"
            and row.get("device_id")
            and not (row.get("disabled_by") or row.get("hidden_by"))
        ):
            by_device[row["device_id"]].append(row)

    room_cards = defaultdict(list)
    site_cards = defaultdict(list)
    failures = []
    for device_id, group in by_device.items():
        device = devices.get(device_id)
        if device is None:
            continue
        title = device.get("name_by_user") or device.get("name") or "Verisure device"
        site = entries[group[0]["config_entry_id"]]["title"]
        rendered = shim_card(title, group)
        if rendered:
            site_cards[site].append(rendered)
            room_cards[device.get("area_id")].append(rendered)
        for row in group:
            if row["unique_id"].endswith(":last_failure"):
                failures.append(status_failure(title, row["entity_id"]))

    for row in rows:
        entity = row["entity_id"]
        domain = entity.split(".", 1)[0]
        if (row.get("platform") == "verisure_shim" or row.get("disabled_by")
                or row.get("hidden_by")
                or row.get("entity_category")
                or domain not in CONTROL_DOMAINS):
            continue
        area = row.get("area_id") or devices.get(row.get("device_id"), {}).get("area_id")
        if domain in {"lock", "cover"}:
            # Sensitive controls retain their existing placement and behavior.
            continue
        card = tile(entity)
        if domain in {"light", "switch"}:
            card["icon_tap_action"] = {"action": "toggle"}
        if domain == "media_player":
            card["features"] = [{"type": "media-player-playback"}]
        room_cards[area].append(card)

    def room_path(area):
        return "room-" + re.sub(r"[^a-z0-9-]", "-", area.lower()) if area else "unassigned"

    room_names = {**areas, None: "Unassigned devices"}
    navigation = [{
        "type": "button", "name": room_names.get(area, "Room"), "icon": "mdi:door",
        "tap_action": {"action": "navigate", "navigation_path": ROUTE + room_path(area)},
    } for area in room_names if room_cards[area]]
    navigation.append({
        "type": "button", "name": "Verisure", "icon": "mdi:shield-home",
        "tap_action": {"action": "navigate", "navigation_path": ROUTE + "status"},
    })
    views = [view("Rooms", "rooms", [
        section("Go to", navigation),
    ], icon="mdi:home")]
    for area, name in room_names.items():
        if room_cards[area]:
            views.append(view(name, room_path(area), [section(name, room_cards[area])], subview=True))
    sections = [section(site, cards) for site, cards in sorted(site_cards.items(), reverse=True)]
    if failures:
        sections.append(section("Recent command failures", [
            entities_card("Last failed command per device", failures)
        ]))
    views.append(view("Verisure", "status", sections, icon="mdi:shield-home"))
    return {"title": "Home controls", "views": views}


def main():
    data = json.dumps(build(), ensure_ascii=False, indent=2) + "\n"
    if DASHBOARD.exists() and DASHBOARD.read_text() == data:
        return
    with tempfile.NamedTemporaryFile(mode="w", dir=CONFIG, delete=False) as file:
        path = Path(file.name)
        try:
            file.write(data)
            file.close()
            os.replace(path, DASHBOARD)
        finally:
            path.unlink(missing_ok=True)


if __name__ == "__main__":
    main()
