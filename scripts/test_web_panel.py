# SPDX-License-Identifier: GPL-3.0-or-later
"""Tests of docker/web-panel.py's control request length parsing."""

import importlib.util
from pathlib import Path
import sys
import types
import unittest

# The panel only uses Pillow when decoding frames; provide the module for the parse tests.
if "PIL" not in sys.modules:
    pil = types.ModuleType("PIL")
    image = types.ModuleType("PIL.Image")
    image.Image = object
    pil.Image = image
    sys.modules["PIL"] = pil
    sys.modules["PIL.Image"] = image

spec = importlib.util.spec_from_file_location(
    "web_panel", Path(__file__).resolve().parent.parent / "docker" / "web-panel.py")
web_panel = importlib.util.module_from_spec(spec)
spec.loader.exec_module(web_panel)


class ContentLength(unittest.TestCase):
    def test_valid_lengths(self):
        self.assertEqual(web_panel.parse_content_length("0"), 0)
        self.assertEqual(web_panel.parse_content_length(" 42 "), 42)

    def test_invalid_and_oversized(self):
        for bad in (None, "", "  ", "-1", "abc", "1.5", "+1", "1_0", "١٢"):
            with self.assertRaises(web_panel.InvalidContentLength, msg=repr(bad)):
                web_panel.parse_content_length(bad)
        with self.assertRaises(web_panel.ContentTooLarge):
            web_panel.parse_content_length(str(web_panel.MAX_CONTROL_BODY + 1))

    def test_many_digits(self):
        # Python 3.11+ refuses int() on very long digit strings with a ValueError of its own;
        # parse_content_length must raise its own errors (and handle zero padding) instead.
        with self.assertRaises(web_panel.ContentTooLarge):
            web_panel.parse_content_length("9" * 10000)
        self.assertEqual(web_panel.parse_content_length("0" * 10000), 0)
        self.assertEqual(web_panel.parse_content_length("0" * 5000 + "7"), 7)


if __name__ == "__main__":
    unittest.main()
