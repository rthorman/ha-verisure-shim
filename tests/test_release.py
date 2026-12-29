"""Keep Marketplace assets and version markers consistent on every push."""

import json
from pathlib import Path
import struct
import unittest
import zlib

from shim import __version__

ROOT = Path(__file__).resolve().parents[1]
COMPONENT = ROOT / "custom_components" / "verisure_shim"


class ReleaseTests(unittest.TestCase):
    def test_brand_icons(self):
        for name, size in (("icon.png", 256), ("icon@2x.png", 512)):
            with self.subTest(name=name):
                data = (COMPONENT / "brand" / name).read_bytes()
                self.assertEqual(data[:16], b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")
                self.assertEqual(struct.unpack(">II", data[16:24]), (size, size))
                self.assertEqual(zlib.crc32(data[12:29]), int.from_bytes(data[29:33], "big"))
                self.assertTrue(data.endswith(b"\x00\x00\x00\x00IEND\xaeB\x60\x82"))

    def test_versions(self):
        self.assertEqual(json.loads((COMPONENT / "manifest.json").read_text())["version"], __version__)
        header = ROOT / "firmware" / "olimex-esp32-p4" / "main" / "shim.h"
        self.assertIn(f'#define SHIM_VERSION "{__version__}"', header.read_text().splitlines())
