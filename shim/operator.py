"""Read and acknowledge inventory through a private, local management socket."""

import asyncio
import hashlib
import json
import os
import tempfile
from contextlib import asynccontextmanager
from functools import partial
from time import time

from .upstream import CommandError

SOCKET = "inventory.sock"
APPROVALS = "inventory-approved.json"
FIELDS = ("hazardous", "kind", "location")


class InventoryReview:
    def __init__(self, backend, config, directory):
        self.backend = backend
        self.config = config
        self.path = directory / APPROVALS
        self.observed_at = None
        if self.path.is_file():
            approved = json.loads(self.path.read_text())
            if not isinstance(approved, dict) or any(
                not isinstance(value, dict) for value in approved.values()
            ):
                raise ValueError("Invalid approved inventory file")
            self.backend.approved.update(approved)

    def review(self, revision):
        configured = {policy.device_id for policy in self.config.plugs.values()}
        baseline = self.backend.approved
        try:
            rows = {
                item["id"]: item for item in self.backend.run(self.backend.inventory)
            }
        except CommandError as error:
            return {
                "ok": False,
                "availability": "unavailable",
                "reason": error.code,
                "last_observed_at": self.observed_at,
            }
        self.observed_at = time()
        known = configured | baseline.keys()
        metadata = {
            key: {field: row[field] for field in FIELDS} for key, row in rows.items()
        }
        changes = {
            key: {
                field: {
                    "before": baseline[key].get(field),
                    "after": metadata[key][field],
                }
                for field in FIELDS
                if baseline[key].get(field) != metadata[key][field]
            }
            for key in baseline.keys() & rows.keys()
        }
        report = {
            "ok": True,
            "availability": "available",
            "observed_at": self.observed_at,
            "new": sorted(rows.keys() - known),
            "missing": sorted(known - rows.keys()),
            "changed": {
                key: fields for key, fields in sorted(changes.items()) if fields
            },
            "configured": sorted(configured),
            "inventory": list(rows.values()),
        }
        digest = hashlib.sha256(
            json.dumps([sorted(configured), metadata], sort_keys=True).encode()
        ).hexdigest()
        report["revision"] = digest
        if revision is None:
            return report
        if revision != digest:
            return {"ok": False, "reason": "inventory_changed"}
        if configured - rows.keys():
            return {"ok": False, "reason": "configured_devices_missing"}
        approved = {key: metadata[key] for key in sorted(configured)}
        temp = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="w", dir=self.path.parent, delete=False
            ) as file:
                temp = file.name
                json.dump(approved, file, indent=2)
                file.flush()
                os.fsync(file.fileno())
            os.replace(temp, self.path)
        finally:
            if temp is not None and os.path.exists(temp):
                os.unlink(temp)
        baseline.clear()
        baseline.update(approved)
        return {"ok": True, "approved": sorted(approved), "revision": digest}


@asynccontextmanager
async def serve_review(app, operator):
    path = operator.path.parent / SOCKET
    if path.is_socket():
        path.unlink()

    async def handle(reader, writer):
        try:
            line = await asyncio.wait_for(reader.readline(), timeout=2)
            prefix = b"approve "
            if line == b"review\n":
                revision = None
            elif line.startswith(prefix) and len(line) == len(prefix) + 65:
                revision = line[len(prefix) : -1].decode("ascii")
            else:
                raise ValueError("Invalid request")
            result = await app.single_flight(partial(operator.review, revision))
        except CommandError as error:
            result = {"ok": False, "reason": error.code}
        except (OSError, ValueError, TimeoutError):
            result = {"ok": False, "reason": "inventory_request_failed"}
        try:
            writer.write(json.dumps(result).encode() + b"\n")
            await asyncio.wait_for(writer.drain(), timeout=2)
        except (OSError, TimeoutError):
            pass
        finally:
            writer.close()

    # StateDirectory is already locked and checked for mode 0700 by the caller.
    server = await asyncio.start_unix_server(handle, path, limit=256)
    path.chmod(0o600)
    try:
        async with server:
            yield
    finally:
        path.unlink(missing_ok=True)


async def request_review(directory, revision):
    reader, writer = await asyncio.open_unix_connection(
        directory / SOCKET, limit=1024 * 1024
    )
    try:
        command = "review" if revision is None else f"approve {revision}"
        writer.write(command.encode("ascii") + b"\n")
        await writer.drain()
        data = await asyncio.wait_for(reader.readline(), timeout=45)
        return json.loads(data)
    except TimeoutError:
        return {"ok": False, "reason": "inventory_timeout"}
    finally:
        writer.close()
        await writer.wait_closed()
