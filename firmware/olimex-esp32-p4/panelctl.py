#!/usr/bin/env python3
"""Read or set the Olimex panel hardware mode over USB."""

import argparse
import json
import time

import serial


MODES = ("headless", "display-only", "one-button", "two-buttons")


def exchange(port, command, data=b"", timeout=60):
    port.reset_input_buffer()
    port.write(command.encode("ascii") + b"\n")
    if data:
        port.write(data)
    port.flush()
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        line = port.readline(65536)
        if line.startswith(b"SHIM ") and line.endswith(b"\n"):
            return line[5:].rstrip().decode("utf-8")
    raise TimeoutError("The board did not respond over USB")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", required=True, help="USB serial device, for example /dev/ttyACM0")
    parser.add_argument("mode", nargs="?", choices=MODES, help="Mode to apply at the next boot")
    args = parser.parse_args()
    command = f"panel {args.mode}" if args.mode else "panel"
    try:
        with serial.Serial(args.port, 115200, timeout=1, write_timeout=15, exclusive=True) as port:
            reply = exchange(port, command, timeout=10)
        if not reply.startswith("{"):
            raise ValueError(f"Board replied {reply}")
        report = json.loads(reply)
        if (not isinstance(report, dict) or report.get("saved") not in MODES
                or report.get("boot_mode") not in MODES or type(report.get("restart_required")) is not bool):
            raise ValueError("Invalid panel response")
    except (OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")
    print(f"Panel mode {report['boot_mode']}")
    if report["restart_required"]:
        print(f"Restart the board to apply {report['saved']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
