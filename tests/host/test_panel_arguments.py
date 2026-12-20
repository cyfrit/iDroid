# SPDX-License-Identifier: GPL-3.0-or-later
"""Check that a command line panel.py cannot run says so instead of crashing."""
import os
import socket
import sys
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
import panel


class PanelArgumentsTest(unittest.TestCase):
    def test_argument(self):
        self.assertEqual(panel.argument(["shot", "out.png"], 0), "out.png")
        with self.assertRaises(SystemExit) as caught:
            panel.argument(["shot"], 0)
        self.assertEqual(caught.exception.code, panel.__doc__)

    def test_numbers(self):
        self.assertEqual(panel.numbers(["tap", "0.5", "0.25"], 0, 2), [0.5, 0.25])
        for argv in (["tap", "0.5"], ["tap", "abc", "0.5"]):
            with self.subTest(argv=argv), self.assertRaises(SystemExit) as caught:
                panel.numbers(argv, 0, 2)
            self.assertEqual(caught.exception.code, panel.__doc__)

    def test_missing_argument_prints_the_usage(self):
        # A link that is there and then gone: `shot` without a file name has to
        # stop with the usage text before it asks the link for a frame.
        server = socket.socket()
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        self.addCleanup(server.close)

        def accept():
            try:
                conn, _ = server.accept()
            except OSError:
                return
            conn.close()

        threading.Thread(target=accept, daemon=True).start()
        with patch.dict(os.environ, {"IDROID_PANEL_PORT": str(server.getsockname()[1])}):
            with self.assertRaises(SystemExit) as caught:
                panel.main(["shot"])
        self.assertEqual(caught.exception.code, panel.__doc__)


if __name__ == "__main__":
    unittest.main()
