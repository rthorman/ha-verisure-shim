"""Check the portable firmware against the existing Home Assistant client."""

import asyncio
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import ssl
import subprocess
import sys
import tempfile
import threading
import time

import aiohttp

from custom_components.verisure_shim.api import ShimClient, tls_context
from shim import __version__


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def send_json(self, value):
        body = json.dumps(value).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def authorized(self):
        if self.headers.get("Authorization") == "Bearer " + "a" * 43:
            return True
        self.send_error(401)
        return False

    def do_GET(self):
        if not self.authorized():
            return
        if self.path == "/v1/capabilities":
            self.send_json(self.server.capabilities)
        elif self.path == "/v1/state":
            self.send_json(self.server.snapshot)
        else:
            self.send_error(404)

    def do_POST(self):
        if not self.authorized():
            return
        revision = self.server.capabilities["policy_revision"]
        if self.headers.get("If-Match") != f'"{revision}"':
            self.send_error(412)
        elif self.path == "/v1/plugs/office/on":
            self.send_json(self.server.plug)
        elif self.path == "/v1/alarm/arm" and self.headers.get("X-Verisure-Arm-Pin") == "1234":
            self.send_json(self.server.alarm)
        else:
            self.send_error(404)


async def verify(port, certificate):
    async with aiohttp.ClientSession() as session:
        client = ShimClient(session, f"https://127.0.0.1:{port}", "a" * 43, tls_context(certificate))
        caps = await client.capabilities()
        assert caps.arm_mode == "home" and caps.arm_pin_required
        state = await client.snapshot(caps)
        assert state.alarm.state == "DISARMED" and state.alarm.fresh
        assert state.plugs["office"].state is False
        assert state.plugs["office"].write_ready is False
        assert await client.command(caps, "office", "on")
        assert await client.command(caps, None, "arm", pin="1234")


def main():
    output = subprocess.check_output([sys.argv[1]], text=True)
    caps, snapshot, stale, plug, alarm = map(json.loads, output.splitlines())
    data = ["first", True, "home", [["office", "ABCD 1234", True, False]], "arm_pin_from_request"]
    revision = hmac.new(
        b"Bearer " + b"a" * 43, json.dumps(data, separators=(",", ":")).encode(), hashlib.sha256,
    ).hexdigest()
    assert caps["policy_revision"] == revision
    assert caps["server_version"] == __version__
    assert stale["alarm"]["availability"] == "unavailable"
    assert stale["plugs"]["office"]["availability"] == "unavailable"
    snapshot["alarm"]["observed_at"] = snapshot["plugs"]["office"]["observed_at"] = time.time()

    with tempfile.TemporaryDirectory() as temporary:
        cert, key = Path(temporary, "cert.pem"), Path(temporary, "key.pem")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1",
                        "-keyout", str(key), "-out", str(cert)], check=True, capture_output=True)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
            server.capabilities, server.snapshot, server.plug, server.alarm = caps, snapshot, plug, alarm
            server.socket = context.wrap_socket(server.socket, server_side=True)
            thread = threading.Thread(target=server.serve_forever)
            thread.start()
            try:
                asyncio.run(verify(server.server_port, cert.read_text()))
            finally:
                server.shutdown()
                thread.join()


if __name__ == "__main__":
    main()
