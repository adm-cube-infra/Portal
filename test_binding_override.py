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
        self.node = node
        self.commands = Mock()
        self.lookup = Mock()
        self.fields = "lab4-lin@cube::4101:4101::/home/lin::".split(":")
        self.record = {"lab4-lin": self.fields}
        node.call = self.commands
        node.passwd = self.lookup
        node.overrides = lambda: self.record
        self.apply = lambda: node.override("lab4-lin", "4101", "4101", "/home/lin")
        self.restart = call("systemctl", "restart", "sssd.service")

    def test_shell_must_survive_readback(self):
        self.fields[6] = "/usr/bin/zsh"
        self.lookup.return_value = self.fields
        self.node.override("lab4-lin", "4101", "4101", "/home/lin", self.fields[6])
        self.assertEqual(self.commands.call_args_list[0].args[-2:], ("-s", "/usr/bin/zsh"))
        self.lookup.return_value = [*self.fields[:6], "/bin/bash"]
        with self.assertRaisesRegex(RuntimeError, "not visible"):
            self.node.override("lab4-lin", "4101", "4101", "/home/lin", self.fields[6])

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
            row[6] = "/bin/zsh"
            with self.assertRaisesRegex(ValueError, "unverified"):
                check()
            original["shell"] = row[6]
            path.write_text(json.dumps(original))
            check()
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


class HomeChecks(unittest.TestCase):
    def test_home_mount_and_ownership(self):
        from policy.nodeproof import home_ok
        with tempfile.TemporaryDirectory() as folder:
            home = Path(folder).resolve() / "member"
            home.mkdir()
            alias = home.with_name("alias")
            alias.symlink_to(home)
            uid = os.getuid()
            with patch.object(Path, "read_text", side_effect=["", ""]):
                self.assertTrue(home_ok(str(home), uid))
            self.assertFalse(home_ok(str(alias), uid))
            self.assertFalse(home_ok(str(home), uid + 1))
            with patch.object(Path, "read_text", side_effect=["", f"UUID=test {home.parent} ext4 defaults 0 2"]):
                self.assertFalse(home_ok(str(home), uid))
            home.chmod(0o600)
            self.assertFalse(home_ok(str(home), uid))

class UndoTests(unittest.TestCase):
    def test_unchanged_record_needs_no_rewrite_when_save_failed(self):
        source = Path(__file__).parent / "bindings" / "node.py"
        spec = importlib.util.spec_from_file_location("cube_node", source)
        node = importlib.util.module_from_spec(spec)
        with patch.object(Path, "mkdir"), patch("os.umask"), patch.dict(os.environ):
            spec.loader.exec_module(node)
        with tempfile.TemporaryDirectory() as folder:
            node.root = Path(folder)
            node.journal = node.root / "undo"
            row = "cubehold1234:x:64000:1234::/nonexistent:/usr/sbin/nologin".split(":")
            target = "aa:*:1234:1234::/disk/aa:/bin/zsh".split(":")
            record = dict(uid="1234", state="bound", shell=target[-1])
            file = node.root / "1234.json"
            file.write_text(json.dumps(record))
            (node.root / "1234.tmp").mkdir()
            node.journal.write_text(json.dumps(dict(
                name="aa", uid="1234", gid="1234", op="freeze", account=row,
                names=[row[0]], numbers=[row[2]], shadow=[], mapping=None,
                target=target, record=record,
            )))
            node.check_instance = Mock()
            node.passwd = lambda service, name: target if service == "sss" else row
            node.shadow = lambda name: []
            node.set_mapping = Mock()
            node.refresh_identity = Mock()
            node.rollback()
            self.assertFalse(node.journal.exists())
            self.assertEqual(json.loads(file.read_text()), record)
