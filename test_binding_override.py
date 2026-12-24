"""Exercise the mapping readback without touching the host's identity store."""

import importlib.util
import os
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, call, patch


class MappingTest(unittest.TestCase):
    def setUp(self):
        # Importing the forced-command entry point creates a privileged state directory.
        source = Path(__file__).parent / "bindings" / "node.py"
        spec = importlib.util.spec_from_file_location("cube_node", source)
        node = importlib.util.module_from_spec(spec)
        with patch.object(Path, "mkdir"), patch("os.umask"), patch.dict(os.environ):
            spec.loader.exec_module(node)
        self.commands = Mock()
        self.lookup = Mock()
        self.fields = "lab4-lin@cube::4101:4101::/home/lin::".split(":")
        self.record = {"lab4-lin": self.fields}
        node.call = self.commands
        node.passwd = self.lookup
        node.overrides = lambda: self.record
        self.apply = lambda: node.override("lab4-lin", "4101", "4101", "/home/lin")
        self.restart = call("systemctl", "restart", "sssd.service")

    def test_visible(self):
        self.lookup.return_value = self.fields
        self.apply()
        self.assertNotIn(self.restart, self.commands.call_args_list)

    def test_first_local_view(self):
        self.lookup.side_effect = [None, self.fields]
        self.apply()
        self.assertEqual(self.commands.call_args_list.count(self.restart), 1)

    def test_missing_record(self):
        self.record.clear()
        self.lookup.return_value = None
        with self.assertRaisesRegex(RuntimeError, "not stored"):
            self.apply()
        self.assertNotIn(self.restart, self.commands.call_args_list)

    def test_mismatch_after_restart(self):
        self.lookup.return_value = "user:*:22000:22000::/home/user:".split(":")
        with self.assertRaisesRegex(RuntimeError, "not visible"):
            self.apply()
        self.assertEqual(self.commands.call_args_list.count(self.restart), 1)


class BindingIsolation(unittest.TestCase):
    def test_stale_overrides_and_journals(self):
        from policy.nodeproof import verify_overrides
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            row = "alice@cube::4101:4101::/home/lin::".split(":")
            overrides = {"alice": row, "unrelated": row}
            def check():
                verify_overrides(root, "one", overrides, ["alice"])
            with self.assertRaises(ValueError):
                check()
            original = dict(name="alice", uid="4101", gid="4101", home="/home/lin",
                            state="bound", instance="one")
            path = root / "4101.json"
            path.write_text(json.dumps(original))
            check()
            self.assertIn("unrelated", overrides)
            path.write_text(json.dumps(dict(original, instance="two")))
            with self.assertRaises(ValueError):
                check()
            path.write_text(json.dumps(original))
            row[2] = "4102"
            with self.assertRaises(ValueError):
                check()
            undo = root / "undo"
            undo.write_text(json.dumps(dict(name="alice", instance="two")))
            with self.assertRaises(ValueError):
                check()
            undo.write_text(json.dumps(dict(name="alice", instance="one")))
            check()
            undo.unlink()
            del overrides["alice"]
            with self.assertRaises(ValueError):
                check()
