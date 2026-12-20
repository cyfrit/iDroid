# SPDX-License-Identifier: GPL-3.0-or-later
"""Check that fw/isa_census.py says when it has no cache to scan."""
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

try:
    import numpy
except ImportError:
    numpy = None

CENSUS = Path(__file__).resolve().parents[2] / "fw" / "isa_census.py"


class IsaCensusTest(unittest.TestCase):
    def run_census(self, *args):
        return subprocess.run([sys.executable, str(CENSUS), *args],
                              capture_output=True, text=True)

    def test_usage_without_arguments(self):
        result = self.run_census()
        self.assertEqual(result.returncode, 1)
        self.assertIn("usage: fw/isa_census.py CACHE_DIR", result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    def test_refuses_a_directory_with_no_cache(self):
        with tempfile.TemporaryDirectory() as empty:
            result = self.run_census(empty)
        self.assertEqual(result.returncode, 1)
        self.assertIn("no dyld_shared_cache_arm64e", result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    @unittest.skipIf(numpy is None, "numpy is not installed")
    def test_scans_a_cache(self):
        # A cache with one executable mapping of two words: the scan still runs.
        with tempfile.TemporaryDirectory() as cache:
            header = bytearray(0x200)
            header[0:8] = b"dyld_v1\x00"
            struct.pack_into("<II", header, 0x10, 0x200, 1)
            mapping = struct.pack("<QQQII", 0, 8, 0x200 + 32, 5, 4)
            (Path(cache) / "dyld_shared_cache_arm64e").write_bytes(
                bytes(header) + mapping + b"\x00" * 8)
            result = self.run_census(cache)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("executable words scanned: 2 ", result.stdout)


if __name__ == "__main__":
    unittest.main()
