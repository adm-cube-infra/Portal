"""Exercise rotation and recovery with synthetic node files and no network."""
import contextlib
import importlib.util
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE / "policy"))
import node_change as change


class Rotation(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.lab = Path(temp.name)
        self.p = SimpleNamespace(lab=self.lab, cluster=self.lab / "cluster", mysql=Mock(), verify_usage=Mock())
        self.p.cluster.mkdir()
        self.p.atomic = lambda path, data, mode=0o644: path.write_text(data)
        self.r = dict(id="c1", app=dict(host="192.0.2.1", watch="1", instance="node-1"),
                      public_keys={"host": "pinned"}, detail="", collector=None)
        self.db = Mock()
        self.db.transaction = contextlib.nullcontext
        self.files = {key: self.lab / key for key in ("watch", "stream", "collector", "public")}
        self.files["collector"] = self.lab / "c1/secrets/collector"
        self.files["collector"].parent.mkdir(parents=True)
        self.files["public"] = self.lab / "c1/stream.pub"
        self.old = "ssh-ed25519 " + "A" * 68
        self.new = "ssh-ed25519 " + "B" * 68
        self.line = 'from="192.0.2.1",restrict,command="fixed" ' + self.old + "\n"
        self.files["watch"].write_text(self.line)
        self.journal = self.lab / "rotate-c1.json"
        self.ops = []
        self.failure = None
        for mock in (patch.object(change.web_trust, "remote_writer", return_value=None),
                     patch.object(change, "paths", return_value=self.files),
                     patch.object(change, "rpc", side_effect=self.rpc),
                     patch.object(change.os, "chdir")):
            mock.start()
            self.addCleanup(mock.stop)

    def rpc(self, p, r, op, **kw):
        self.ops.append((op, kw["collect"], kw.get("tx")))
        if self.failure == op:
            raise TimeoutError
        if op == "node-stage":
            return {k: self.new for k in (["watch", "stream"] if kw["collect"] else ["watch"])}
        return True

    def usage(self):
        (self.p.cluster / "applications.json").write_text(json.dumps([
            dict(id="c1", instance="node-1", usageGid=123, host=self.r["app"]["host"])
        ]))
        self.files["collector"].write_text("a" * 64 + "\n")
        self.files["stream"].write_text(self.line)
        self.files["public"].write_text(self.old + " comment\n")

    def rotate(self):
        return change.rotate(self.p, self.db, self.r)

    def test_late_usage_install_and_post_commit_cleanup(self):
        self.usage()
        self.assertIsNone(self.rotate())
        self.assertTrue(self.journal.exists())
        self.assertEqual(self.ops[-1][:2], ("node-switch", True))
        _, _, collector, self.r["detail"], _ = self.db.execute.call_args.args[1]
        self.assertEqual(self.files["collector"].read_text(), collector)
        self.assertEqual(self.files["public"].read_text().strip(), self.new)
        self.failure = "node-finish"
        with self.assertRaises(TimeoutError):
            self.rotate()
        self.assertTrue(self.journal.exists())
        self.failure = None
        self.assertIn("已更新采集", self.rotate())
        self.assertFalse(self.journal.exists())
        self.assertEqual([op for op, *_ in self.ops].count("node-stage"), 1)
        self.assertEqual(len({tx for _, _, tx in self.ops if tx}), 1)

    def test_wrong_inventory_or_database_blocks_rotation(self):
        self.usage()
        self.r["app"]["instance"] = "node-2"
        with self.assertRaises(ValueError):
            self.rotate()
        self.p.verify_usage.assert_not_called()
        self.r["app"]["instance"] = "node-1"
        self.p.verify_usage.side_effect = ValueError("mismatched database")
        with self.assertRaises(ValueError):
            self.rotate()
        self.p.verify_usage.assert_called_once_with("c1", "node-1")
        self.assertFalse(self.ops)
        self.assertFalse(self.journal.exists())
        self.p.mysql.assert_not_called()

    def test_partial_collector_rejected_before_changes(self):
        self.usage()
        self.files["collector"].unlink()
        with self.assertRaises(FileNotFoundError):
            self.rotate()
        self.assertFalse(self.ops)
        self.assertFalse(self.db.execute.called)
        self.assertEqual(self.files["watch"].read_text(), self.line)

    def test_conflicting_registered_credential(self):
        self.usage()
        self.r["collector"] = "b" * 64
        with self.assertRaises(ValueError):
            self.rotate()
        self.assertFalse(self.ops)

    def test_lost_stage_reply(self):
        self.failure = "node-stage"
        with self.assertRaises(TimeoutError):
            self.rotate()
        self.assertEqual([op for op, *_ in self.ops], [
            "node-check", "node-stage", "node-revert", "node-finish"
        ])
        self.assertFalse(self.journal.exists())
        self.assertFalse(self.p.mysql.called)
        self.assertTrue(all(not collect for _, collect, _ in self.ops))

    def test_lost_switch_reply_restores_originals(self):
        self.usage()
        original = {k: path.read_bytes() for k, path in self.files.items()}
        self.failure = "node-switch"
        with self.assertRaises(TimeoutError):
            self.rotate()
        self.assertFalse(self.db.execute.called)
        self.assertFalse(self.journal.exists())
        self.assertEqual(original, {k: path.read_bytes() for k, path in self.files.items()})
        self.assertEqual(self.p.mysql.call_count, 2)
        self.assertIn("a" * 64, self.p.mysql.call_args.args[0])

    def test_commit_aborted_between_worker_ticks(self):
        self.usage()
        original = {k: path.read_bytes() for k, path in self.files.items()}
        self.rotate()
        # Simulate an aborted commit. The next worker sees the original DB row.
        self.failure = "node-check"
        with self.assertRaises(TimeoutError):
            self.rotate()
        self.assertEqual([op for op, *_ in self.ops[-3:]], [
            "node-revert", "node-finish", "node-check"
        ])
        self.assertEqual(original, {k: path.read_bytes() for k, path in self.files.items()})
        self.assertFalse(self.journal.exists())

    def test_remote_usage_rotation_no_controller_secret(self):
        target = dict(id="usage" + "a"*20, kind="usage", instance="site")
        with patch.object(change.web_trust, "remote_writer", return_value=target), \
                patch.object(change.web_trust, "writer_request") as submit:
            self.assertIsNone(self.rotate())
            self.assertEqual(submit.call_args.args, (target, self.r["app"], "set"))
            kw = submit.call_args.kwargs
            self.assertEqual(kw["stream"], self.new)
            self.assertNotIn(kw["collector"], self.journal.read_text())
            keys, _, password, self.r["detail"], _ = self.db.execute.call_args.args[1]
            self.assertIsNone(password)
            self.assertNotIn("stream", json.loads(keys))
            self.assertFalse(self.p.mysql.called)
            submit.side_effect = TimeoutError
            with self.assertRaises(TimeoutError):
                self.rotate()
            self.assertTrue(self.journal.exists())
            submit.side_effect = None
            self.assertIn("已更新采集", self.rotate())
            submit.assert_called_with(target, self.r["app"], "finish", tx=kw["tx"])
            self.assertFalse(self.journal.exists())
            self.assertEqual([op for op, *_ in self.ops].count("node-stage"), 1)

    def test_remote_usage_rollback_includes_lost_response(self):
        target = dict(id="usage" + "a"*20, kind="usage", instance="site")
        for lose_set in (True, False):
            with self.subTest(lose_set=lose_set), \
                    patch.object(change.web_trust, "remote_writer", return_value=target), \
                    patch.object(change.web_trust, "writer_request") as submit:
                if lose_set:
                    submit.side_effect = [TimeoutError, True]
                else:
                    self.failure = "node-switch"
                with self.assertRaises(TimeoutError):
                    self.rotate()
                self.assertEqual([a.args[2] for a in submit.call_args_list], ["set", "revert"])
                self.assertEqual(submit.call_args_list[0].kwargs["tx"], submit.call_args.kwargs["tx"])
                self.assertEqual(self.files["watch"].read_text(), self.line)
                self.assertFalse(self.p.mysql.called)
                self.assertFalse(self.journal.exists())

    def test_restore_management_channel_when_writer_offline(self):
        target = dict(id="usage" + "a"*20, kind="usage", instance="site")
        with patch.object(change.web_trust, "remote_writer", return_value=target), \
                patch.object(change.web_trust, "writer_request", side_effect=TimeoutError) as submit:
            with self.assertRaises(TimeoutError):
                self.rotate()
            self.assertEqual(self.files["watch"].read_text(), self.line)
            self.assertEqual(self.ops[-1][0], "node-revert")
            self.assertTrue(self.journal.exists())
            submit.side_effect = None
            self.failure = "node-check"
            with self.assertRaises(TimeoutError):
                self.rotate()
            self.assertFalse(self.journal.exists())

    def test_node_receiver(self):
        spec = importlib.util.spec_from_file_location("binding_node", HERE / "bindings/node.py")
        receiver = importlib.util.module_from_spec(spec)
        with patch.object(Path, "mkdir"), patch.object(os, "umask"), patch.dict(os.environ):
            spec.loader.exec_module(receiver)
        receiver.root = self.lab
        def local(path):
            return self.lab / str(path).lstrip("/")
        for path in ("/etc/cube-node", "/etc/cube-push/key", "/etc/cube-telemetry"):
            local(path).parent.mkdir(exist_ok=True, parents=True)
            local(path).write_text("c1")
        local("/etc/cube-node-uuid").write_text("node-1")
        (self.lab / "instance").write_text("node-1")
        tx = dict(node="c1", instance="node-1", collect=False, tx="a"*32, client="b"*64)
        def send(op, **updates):
            return receiver.service_key(dict(tx, op=op) | updates)
        with patch.object(receiver, "Path", side_effect=lambda s: Path(s) if str(s).startswith(str(self.lab)) else local(s)):
            with self.assertRaises(ValueError):
                send("node-check", collect=True)
            with patch.object(receiver.subprocess, "run", side_effect=OSError):
                with self.assertRaises(OSError):
                    send("node-stage")
            self.assertFalse((self.lab / "keys").exists())
            self.assertFalse((self.lab / "keys.staging").exists())
            def fake_keygen(args, **kw):
                Path(str(args[-1]) + ".pub").write_text(self.new)
            with patch.object(receiver.subprocess, "run", side_effect=fake_keygen):
                self.assertEqual(send("node-stage"), {"watch": self.new})
            with self.assertRaises(ValueError):
                send("node-finish", tx="c"*32)
            self.assertTrue(send("node-revert"))
            self.assertTrue(send("node-finish"))
            self.assertTrue(send("node-finish"))


class Hostname(unittest.TestCase):
    def setUp(self):
        self.app = dict(id="c1", host="192.0.2.8", watch="1", dns="c1", internalDns="rack-a.internal.example.org", instance="node-1")
        self.host = self.app["internalDns"]
        self.key = "ssh-ed25519 " + "A" * 68
        self.row = dict(id="c1", app=self.app, phase="active", public_keys={"host": self.key})
        spec = importlib.util.spec_from_file_location("provision", HERE / "policy/provision.py")
        self.p = importlib.util.module_from_spec(spec)
        with patch.dict(sys.modules, enroll=Mock()), patch.object(sys, "path", sys.path.copy()):
            spec.loader.exec_module(self.p)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.file = self.p.KNOWN_HOSTS = Path(tmp.name) / "known_hosts"

    def test_refresh_and_rpc_use_the_same_enrolled_identity(self):
        for port in (22, 2222):
            self.p.SSH_PORT = port
            old = "192.0.2.8" if port == 22 else "[192.0.2.8]:2222"
            name = self.host if port == 22 else f"[{self.host}]:2222"
            record = name + " " + self.key + "\n"
            self.file.write_text("other host\n" + old + " " + self.key + "\n")
            for _ in range(2):
                db = Mock()
                db.execute.side_effect = [None, [self.row]]
                self.p.refresh_host_keys(db)
                self.assertEqual(self.file.read_text(), "other host\n" + record)

            def ssh(args, **kw):
                self.assertIn("root@" + self.host, args)
                self.assertIn("StrictHostKeyChecking=yes", args)
                pin = next(s.split("=", 1)[1] for s in args if s.startswith("UserKnownHostsFile="))
                self.assertEqual(Path(pin).read_text(), record)
                return SimpleNamespace(stdout="true")

            with patch.object(change.subprocess, "run", side_effect=ssh):
                self.assertTrue(change.rpc(self.p, self.row, "node-check", collect=False))
            self.p.pin_hosts([(self.app, None)])
            self.assertEqual(self.file.read_text(), "other host\n")

    def test_pending_node_blocks_entire_refresh(self):
        self.file.write_text("preserve\n")
        db = Mock()
        db.execute.side_effect = [None, [self.row, dict(self.row, phase="rotate")]]
        with self.assertRaises(ValueError):
            self.p.refresh_host_keys(db)
        self.assertEqual(self.file.read_text(), "preserve\n")
