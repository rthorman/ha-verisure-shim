"""Exercise the actual two-listener process using synthetic credentials."""

import json
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import unittest
from urllib.error import URLError
from urllib.request import Request, urlopen


class MultiSiteProcessTests(unittest.TestCase):
    def test_scoped_capabilities_over_both_real_tls_listeners(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cert, key = root / "tls.crt", root / "tls.key"
            subprocess.run(
                ["openssl", "req", "-x509", "-newkey", "ec",
                 "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "1",
                 "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1",
                 "-keyout", str(key), "-out", str(cert)],
                check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            with socket.create_server(("127.0.0.1", 0)) as site_a, socket.create_server(
                ("127.0.0.1", 0)
            ) as site_b:
                ports = site_a.getsockname()[1], site_b.getsockname()[1]

            config = root / "config.toml"
            config.touch(mode=0o600)
            lines = [
                'host = "127.0.0.1"', f'certificate = "{cert}"', f'private_key = "{key}"',
                'username = "synthetic"', 'password = "synthetic"',
            ]
            sites = (("example-a", ports[0], "1", "a" * 43), ("example-b", ports[1], "2", "b" * 43))
            for name, port, installation, token in sites:
                lines += [
                    f"[sites.{name}]", f"port = {port}", f'installation = "{installation}"',
                    f'token = "{token}"', 'arm_mode = "away"',
                ]
            config.write_text("\n".join(lines) + "\n")

            with subprocess.Popen(
                [sys.executable, "-m", "shim", "serve", "--config", str(config),
                 "--state-dir", str(root / "state")],
                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
            ) as service:
                try:
                    context = ssl.create_default_context(cafile=str(cert))
                    revisions = set()
                    for _, port, _, token in sites:
                        request = Request(f"https://127.0.0.1:{port}/v1/capabilities",
                                          headers={"Authorization": f"Bearer {token}"})
                        for attempt in range(25):
                            try:
                                with urlopen(request, context=context, timeout=1) as response:
                                    capabilities = json.load(response)
                                break
                            except URLError:
                                if service.poll() is not None or attempt == 24:
                                    self.fail(f"Listener failed to start, exit={service.poll()}")
                                time.sleep(0.1)
                        self.assertIsNone(capabilities["alarm"]["arm_mode"])
                        revisions.add(capabilities["policy_revision"])
                    self.assertEqual(len(revisions), 2)
                finally:
                    service.terminate()
                    service.communicate(timeout=10)
