#!/usr/bin/env python3
"""Configure or enroll the Olimex board over its USB serial port."""

import argparse
import getpass
import json
import os
from pathlib import Path
import stat
import time

import serial


def read_private(path):
    with path.open("rb") as file:
        mode = os.fstat(file.fileno()).st_mode
        if not stat.S_ISREG(mode) or mode & 0o077:
            raise ValueError(f"{path.name} must be a private regular file (mode 0600 or 0400)")
        return file.read()


def payload(path):
    try:
        config = json.loads(read_private(path))
        config["certificate"] = (path.parent / config["certificate"]).read_text()
        config["private_key"] = read_private(path.parent / config["private_key"]).decode()
        data = json.dumps(config, separators=(",", ":"), ensure_ascii=False).encode()
    except (TypeError, KeyError, json.JSONDecodeError, UnicodeError) as error:
        raise ValueError("Invalid provisioning file") from error
    if len(data) >= 32768:
        raise ValueError("Provisioning file exceeds the firmware limit")
    return data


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
    commands = parser.add_subparsers(dest="command", required=True)
    configure = commands.add_parser("configure")
    configure.add_argument("config", type=Path)
    commands.add_parser("status")
    commands.add_parser("enroll")
    inventory = commands.add_parser("inventory")
    inventory.add_argument("site_port", type=int)
    approve = commands.add_parser("approve")
    approve.add_argument("site_port", type=int)
    approve.add_argument("revision")
    args = parser.parse_args()
    if args.command == "approve" and (
        len(args.revision) != 64 or set(args.revision) - set("0123456789abcdef")
    ):
        parser.error("Use the 64-character hexadecimal revision from inventory")
    try:
        with serial.Serial(args.port, 115200, timeout=1, write_timeout=15, exclusive=True) as port:
            if args.command == "configure":
                data = payload(args.config)
                reply = exchange(port, f"configure {len(data)}", data)
            elif args.command == "enroll":
                reply = exchange(port, "enroll")
                if reply == "mfa_required":
                    code = getpass.getpass("Verisure verification code: ")
                    if not (4 <= len(code) <= 8 and code.isascii() and code.isdecimal()):
                        raise ValueError("Enter the numeric verification code")
                    reply = exchange(port, f"mfa {code}")
            elif args.command == "inventory":
                reply = exchange(port, f"inventory {args.site_port}")
            elif args.command == "approve":
                reply = exchange(port, f"approve {args.site_port} {args.revision}")
            else:
                reply = exchange(port, "status", timeout=10)
        if reply.startswith("{"):
            print(json.dumps(json.loads(reply), indent=2, ensure_ascii=False))
            return 0
        print(reply)
        return int(reply not in {"configured", "enrolled", "approved", "unconfigured",
                                 "waiting_for_network_time", "ready"})
    except (OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    raise SystemExit(main())
