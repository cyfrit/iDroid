# SPDX-License-Identifier: GPL-3.0-or-later

import os
from pathlib import Path
import subprocess
import tempfile
import unittest


SYMBOLIZER = Path(__file__).with_name("sym.sh").resolve()
MOCK_IPSW = """#!/bin/sh
case "$4" in
    0x10) printf 'cache info\nfirst_symbol\n' ;;
    0x20)
        printf 'partial output\n'
        printf 'cache lookup failed for %s\n' "$4" >&2
        exit 7 ;;
    0x30) printf 'cache info\nlast_symbol\n' ;;
    *) exit 99 ;;
esac
"""


class SymbolizerTest(unittest.TestCase):
    def run_symbolizer(self, *addresses):
        with tempfile.TemporaryDirectory() as directory:
            ipsw = Path(directory) / "ipsw"
            ipsw.write_text(MOCK_IPSW)
            ipsw.chmod(0o755)
            return subprocess.run(
                ["sh", str(SYMBOLIZER), *addresses],
                env={**os.environ, "PATH": directory + os.pathsep + os.defpath},
                capture_output=True,
                text=True,
                check=False,
            )

    def test_success_prints_final_line_per_address(self):
        result = self.run_symbolizer("0x10", "0x30")
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "0x10 first_symbol\n0x30 last_symbol\n")
        self.assertEqual(result.stderr, "")

    def test_lookup_failure_is_reported_and_later_addresses_are_processed(self):
        result = self.run_symbolizer("0x10", "0x20", "0x30")
        self.assertEqual(
            (result.returncode, result.stdout, result.stderr),
            (1, "0x10 first_symbol\n0x30 last_symbol\n", "cache lookup failed for 0x20\n"),
        )


if __name__ == "__main__":
    unittest.main()
