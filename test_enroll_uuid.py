"""Enrollment identity checks, plus optional PostgreSQL replay in a private schema."""
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch, Mock
from uuid import uuid4
import importlib.util
import json
import os
import sys
import unittest

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "policy"))
import instances, web_trust


class NodeUUID(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location("enroll", ROOT / "policy/enroll.py")
        self.module = importlib.util.module_from_spec(spec)
        with patch.dict(sys.modules, {"psycopg.types.json":SimpleNamespace(Jsonb=lambda v:v)}):
            spec.loader.exec_module(self.module)
        self.uid = str(uuid4())
        self.node = dict(id="c1", instance=self.uid)
        self.site = dict(kind="usage", id="usage"+"c"*20, instance=str(uuid4()))

    def test_recovery_requires_previous_secret_and_host_pin(self):
        data = dict(keys=dict(host="pinned"), instance=self.uid, previous="a"*64)
        row = dict(restore_host="pinned", restore_client=self.module.digest(data["previous"]),
                   join_origin="detached", app=self.node)
        self.module.verify_claim(row, data)
        for altered in (dict(instance=str(uuid4())), dict(previous="b"*64),
                        dict(keys=dict(host="replacement")), dict(previous="")):
            with self.subTest(altered=altered), self.assertRaises(PermissionError):
                self.module.verify_claim(row, dict(data, **altered))
        with self.assertRaises(PermissionError):
            self.module.verify_claim(dict(row, restore_client=None), dict(data, previous=""))

    def test_new_registration_cannot_use_cached_identity(self):
        row = dict(restore_client=None, join_origin="cancelled")
        with self.assertRaises(PermissionError):
            self.module.verify_claim(row, dict(previous="a"*64))
        self.module.verify_claim(row, dict(previous=""))

    def test_all_usage_installations_confirm_retirement(self):
        cfg = dict(modules=[
            self.site, dict(self.site, id="usage"+"b"*20, phase="maintenance"),
            dict(self.site, kind="ai"), dict(self.site, phase="removed")
        ])
        self.site["phase"]="active"
        db = Mock()
        db.execute.return_value.__iter__ = lambda _:iter(())
        db.execute.return_value.fetchone.return_value = {"payload": json.dumps(cfg)}
        with patch.dict(sys.modules, enroll=self.module), patch.object(sys, "path", sys.path.copy()):
            import provision
        r = dict(phase="archiving", app=self.node)
        with patch.object(web_trust,"update_usage_node") as send:
            provision.usage_lifecycle(db, r)
            self.assertEqual(send.call_count, 2)
            for args, kwargs in send.call_args_list:
                self.assertEqual(args[1:], (self.node, "retire"))
            send.side_effect = TimeoutError()
            with self.assertRaises(TimeoutError):
                provision.usage_lifecycle(db, r)

    def test_probe_unique_remote_writer_and_validate_receipts(self):
        node = dict(self.node, host="192.0.2.1")
        first = dict(self.site, phase="active")
        second = dict(first, id="usage"+"b"*20)
        config = Mock()
        config.read_text.return_value = json.dumps({a["id"]: ["w.example.org", 22] for a in (first, second)})
        db = Mock()
        db.execute.return_value.fetchone.return_value = {"payload":json.dumps({"modules":[first,second]})}
        with patch.object(web_trust, "admissions", return_value={}), patch.object(web_trust, "CONFIG", config), patch.object(web_trust, "site_call") as send:
            send.side_effect = lambda app, req, **kw: dict(nonce=req["nonce"], bound=app["id"]==first["id"])
            self.assertEqual(web_trust.remote_writer(db,node,False)["id"], first["id"])
            with self.assertRaisesRegex(ValueError, "multiple Usage"):
                web_trust.remote_writer(db,node,True)
            send.side_effect = lambda app, req, **kw: dict(nonce=req["nonce"], bound=True)
            with self.assertRaisesRegex(ValueError, "multiple Usage"):
                web_trust.remote_writer(db,node,False)
            send.side_effect = lambda app, req, **kw: dict(nonce="stale", bound=True)
            with self.assertRaisesRegex(ValueError, "receipt"):
                web_trust.remote_writer(db,node,False)
            send.side_effect = lambda app, req, **kw: dict(nonce=req["nonce"], bound=False)
            with self.assertRaisesRegex(ValueError, "receipt"):
                web_trust.writer_request(first,node,"set")

    def test_ssh_remote_checks_receipt(self):
        def reply(command, **kw):
            self.assertEqual(command[-2:], ["root@site.internal.example.org", "cube-web-trust"])
            self.assertIn("StrictHostKeyChecking=yes", command)
            req = json.loads(kw["input"])
            self.assertEqual(req["node_uuid"], self.uid)
            self.assertEqual(req["instance"], self.site["instance"])
            return SimpleNamespace(stdout=json.dumps(req["nonce"]))
        mapping={self.site["id"]:("site.internal.example.org",22)}
        with patch.object(web_trust, "targets", return_value=mapping), patch.object(
            web_trust.subprocess, "run", side_effect=reply
        ):
            web_trust.update_usage_node(self.site, self.node, "retire")
        with patch.object(web_trust, "site_call", return_value="stale"), self.assertRaises(ValueError):
            web_trust.update_usage_node(self.site, self.node, "retire")


@unittest.skipUnless(os.environ.get("CUBE_TEST_PG"), "requires disposable PostgreSQL")
class Reenrollment(unittest.TestCase):
    def setUp(self):
        import psycopg
        from psycopg.rows import dict_row, tuple_row
        import enroll
        self.m = enroll
        self.schema = "isolated_"+uuid4().hex

        def connect(*,named=False):
            return psycopg.connect(os.environ["CUBE_TEST_PG"], options="-c search_path="+self.schema,
                                   row_factory=dict_row if named else tuple_row)
        self.open = connect
        with connect() as db:
            db.execute("CREATE SCHEMA "+self.schema)
            for table in ("operations", "status", "applied"):
                db.execute("CREATE TABLE "+table+"(x int)")
            db.execute("CREATE TABLE revisions(revision bigint PRIMARY KEY, payload text)")
            db.execute("INSERT INTO revisions VALUES(0,'{}')")
            db.execute("CREATE VIEW active_policy AS SELECT payload FROM revisions")
            for name in ["enroll", "instances"]:
                db.execute((ROOT/f"database/{name}.sql").read_text())
        self.addCleanup(self.clear)
        stub = SimpleNamespace(APPS=[], GIDS={}, NODES={}, BY_ID={}, TRANSPORT="ip")
        for p in (patch.object(enroll.storage, "connect", connect),patch.object(enroll,"engine",stub)):
            p.start()
            self.addCleanup(p.stop)
        self.ip = "192.0.2.44"
        self.dns = "gpu-a.example.edu"
        self.data = dict(op="register", internalDns=self.dns, resolvedIp=self.ip, title="c")
        self.lookup = self.enterContext(patch.object(
            enroll.modules.socket, "getaddrinfo",
            return_value=[(None, None, None, None, (self.ip, 0))],
        ))
        self.uid = str(uuid4())

    def clear(self):
        with self.open() as db:
            db.execute("DROP SCHEMA "+self.schema+" CASCADE")

    def do(self, **changes):
        payload = self.data | changes if changes.get("op", "register") == "register" else changes
        return self.m.admin(payload, "operator", {})

    def test_ip_only_registration_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "完整域名"):
            self.m.admin(dict(op="register", title="c", ip=self.ip), "operator", {})
        self.lookup.assert_not_called()

    def test_dns_change_does_not_reserve_identity_or_issue_ticket(self):
        self.lookup.return_value = [(None, None, None, None, ("192.0.2.45", 0))]
        with self.assertRaisesRegex(ValueError, "解析已变化"):
            self.do(instance=self.uid)
        with self.open() as db:
            self.assertEqual(db.execute("SELECT count(*) FROM enrolled").fetchone()[0], 0)
            self.assertEqual(db.execute("SELECT count(*) FROM cube_instances").fetchone()[0], 0)
        self.do(instance=self.uid, resolvedIp="192.0.2.45")
        with self.open() as db:
            row = db.execute("SELECT host(ip), app->>'internalDns', app->>'instance' FROM enrolled").fetchone()
            self.assertEqual(row, ("192.0.2.45", self.dns, self.uid))

    def test_cancel_reregister_and_retired_credentials(self):
        first = self.do(instance=self.uid)
        self.assertEqual(first["instance"],self.uid)
        self.do(op="cancel",id="c1",epoch=1)
        with self.assertRaises(PermissionError):
            self.do(op="ticket",id="c1",epoch=2)
        with self.assertRaises(instances.Conflict):
            self.do(instance=self.uid)
        second = self.do()
        self.assertEqual(second["id"], "c2")
        self.assertNotEqual(second["instance"], self.uid)
        bad = dict(op="claim", token=first["token"], client="a"*64)
        with self.assertRaises(PermissionError):
            self.m.machine(bad, self.ip)
        key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI"+"a"*43
        valid = dict(bad,token=second["token"],keys=dict(watch=key,stream=key,host=key))
        with self.assertRaises(PermissionError):
            self.m.machine(dict(valid, instance=self.uid), self.ip)
        self.assertEqual(self.m.machine(valid,self.ip)["instance"], second["instance"])
        with self.assertRaises(PermissionError):
            self.m.machine(valid, self.ip)

    def test_same_name_and_ip_after_terminal_removal(self):
        self.do(instance=self.uid)
        with self.open() as db:
            db.execute("UPDATE enrolled SET phase='detached',join_origin=NULL,ticket=NULL")
        with self.assertRaises(ValueError):
            self.do()
        self.do(op="archive", id="c1", epoch=1)
        import provision
        with self.open(named=True) as db:
            row = db.execute("SELECT * FROM enrolled").fetchone()
            self.assertEqual(row["phase"],"archiving")
            provision.process(db,row)
        with self.assertRaises(instances.Conflict):
            self.do(instance=self.uid)
        self.assertEqual(self.do()["id"],"c2")
        with self.open() as db:
            rows=db.execute("SELECT id,app->>'instance',app->>'gid' FROM enrolled ORDER BY id").fetchall()
            self.assertTrue(all(a!=b for a,b in zip(*rows)))
