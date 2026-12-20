# SPDX-License-Identifier: GPL-3.0-or-later
"""Check the panel CLI's TCP destinations without opening a connection."""
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
import panel


class PanelPortsTest(unittest.TestCase):
    def test_panel_and_audio_ports(self):
        for env, base in (({}, 27042), ({"IDROID_PANEL_PORT": "27142"}, 27142)):
            for argv, port in (([], base), (["listen", "out.wav"], base + 1)):
                with self.subTest(env=env, argv=argv), patch.dict(os.environ, env, clear=True), \
                        patch.object(panel.socket, "create_connection", side_effect=ConnectionRefusedError) as connect:
                    with self.assertRaises(ConnectionRefusedError):
                        panel.main(argv)
                    connect.assert_called_once_with(("127.0.0.1", port))
