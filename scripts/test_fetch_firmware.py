# SPDX-License-Identifier: GPL-3.0-or-later
"""Tests for docker/fetch-firmware.py's retry handling."""

import importlib.util
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location("fetch_firmware", ROOT / "docker/fetch-firmware.py")
fetch_firmware = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(fetch_firmware)


class ShortBodyResponse:
    status = 206

    def __init__(self, request):
        self.headers = {"Content-Range": "bytes 0-15/16"}

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self, size):
        return b""


class FetchFirmwareTest(unittest.TestCase):
    def test_short_body_is_retried_then_fails(self):
        calls = []
        sleeps = []
        original_open = fetch_firmware.urllib.request.urlopen
        original_sleep = fetch_firmware.time.sleep

        def urlopen(request, **kwargs):
            calls.append(request)
            if len(calls) > 30:
                raise KeyboardInterrupt("short body looped without backoff")
            return ShortBodyResponse(request)

        fetch_firmware.urllib.request.urlopen = urlopen
        fetch_firmware.time.sleep = lambda seconds: sleeps.append(seconds)
        try:
            with tempfile.TemporaryDirectory() as out:
                member = {"basename": "member.bin", "data": 0, "csize": 16, "usize": 16, "method": 0, "crc": 0}
                with self.assertRaises(RuntimeError):
                    fetch_firmware.fetch_member("https://example.invalid/archive.ipsw", out, member)
                if len(calls) != 11 or not sleeps:
                    self.fail(f"calls={len(calls)} sleeps={sleeps}")
        finally:
            fetch_firmware.urllib.request.urlopen = original_open
            fetch_firmware.time.sleep = original_sleep


if __name__ == "__main__":
    unittest.main()
