"""Run with CUBE_TEST_PG pointing at a disposable PostgreSQL cluster."""

import hashlib
import json
import os
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
from uuid import uuid4

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "policy"))
import engine, instances, modules, operations, rollout, storage, toolkit, web_trust

KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI" + "a" * 43
IP = "192.0.2.12"
HEALTH = dict(host=IP, port=2022, host_key=KEY, db_port=18001)


class AdmissionConfig(unittest.TestCase):
    def setUp(self):
        where = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(
            patch.dict(
                os.environ,
                CREDENTIALS_DIRECTORY=str(where),
                CUBE_INTERNAL_DOMAIN="test.example",
                CUBE_EXTERNAL_DOMAIN="outside.example",
                CUBE_HOST_SUFFIX="-sandbox",
            )
        )
        for field, value in (("toolkit-ca", "PUBLIC CA"), ("web-pub", KEY), ("modules", "a" * 64)):
            (where / field).write_text(value)
        self.enterContext(patch.object(toolkit, "INSTALLER", where / "install.py"))
        toolkit.INSTALLER.write_text('root = Path("/root/app")\n')

    def test_compute(self):
        c = toolkit.config("compute", str(uuid4()), "ticket")
        self.assertEqual(c["portal"], "https://portal-sandbox.test.example")
        self.assertEqual(c["installer_sha256"], hashlib.sha256(toolkit.INSTALLER.read_bytes()).hexdigest())
        self.assertEqual(c["cache"], "/root/app")
        self.assertNotIn("a" * 64, json.dumps(c))

    def test_per_instance_pin(self):
        def run(command, **kwargs):
            known = next(x for x in command if x.startswith("UserKnownHostsFile=")).split("=", 1)[1]
            self.assertEqual(Path(known).read_text(), f"[{IP}]:222 {KEY}\n")
            self.assertIn("GlobalKnownHostsFile=/dev/null", command)
            self.assertIn("/etc/cube-links/toolkit-web", command)
            return Path(known)

        with patch.object(web_trust.subprocess, "run", side_effect=run):
            self.assertFalse(web_trust.invoke([IP, 222, KEY], {}, 8).exists())
            with self.assertRaises(ValueError):
                web_trust.invoke([IP, 222, KEY + "\nother"], {}, 8)


@unittest.skipUnless(os.getenv("CUBE_TEST_PG"), "requires disposable PostgreSQL")
class Admissions(unittest.TestCase):
    def setUp(self):
        import psycopg, enroll
        from psycopg.rows import dict_row, tuple_row

        AdmissionConfig.setUp(self)
        schema = "admission_" + uuid4().hex

        def connect(*, named=False):
            return psycopg.connect(
                os.environ["CUBE_TEST_PG"],
                options="-c search_path=" + schema,
                row_factory=dict_row if named else tuple_row,
            )

        self.enterContext(patch.object(storage, "connect", connect))
        self.enterContext(patch.object(engine, "BASE", [a for a in engine.BASE if a["id"] in ("m", "iam")]))
        self.enterContext(patch.object(engine, "TRANSPORT", "dns"))
        self.cfg = dict(revision=0, defaults={}, force={}, modes={}, users={}, roles={}, modules=[])
        self.enterContext(patch.object(rollout, "watermark", side_effect=lambda: self.cfg["revision"]))
        self.preflight = self.enterContext(patch.object(modules, "preflight"))
        with connect() as db:
            db.execute("CREATE SCHEMA " + schema)
            db.execute(
                "CREATE TABLE operations(id text,action text,actor text,subject text,revision bigint,phase text,updated bigint)"
            )
            db.execute("CREATE TABLE applied(id text)")
            db.execute("CREATE TABLE status(name text,payload text)")
            db.execute("CREATE TABLE revisions(revision bigint PRIMARY KEY,payload text)")
            db.execute(
                "CREATE VIEW active_policy AS SELECT payload FROM revisions ORDER BY revision DESC LIMIT 1"
            )
            db.execute("INSERT INTO revisions VALUES(0,%s)", (json.dumps(self.cfg),))
            for script in ("enroll", "instances", "instances"):
                db.execute((ROOT / f"database/{script}.sql").read_text())

        def drop():
            with connect() as db:
                db.execute("DROP SCHEMA " + schema + " CASCADE")

        self.addCleanup(drop)
        self.enroll = enroll

    def save(self, cfg, actor):
        ident = uuid4().hex
        operations.publish(dict(cfg, actor=actor, time=1, operation=ident), create_policy=True)
        self.cfg = cfg
        return ident

    def manage(self, op, uid=None, **params):
        data = dict(op=op, instance=uid, revision=self.cfg["revision"], **params)
        return modules.manage(data, self.cfg, "admin", self.save)

    def register(self, kind="usage"):
        title = "unit" + str(len(self.cfg["modules"]))
        return self.manage(
            "register", kind=kind, origin=f"https://{title}.example", title=title, allSources=True
        )["instance"]

    def post(self, uid, op, **data):
        return toolkit.machine(dict(op=op, instance=uid, **data), IP, self.cfg, self.save)

    def state(self, uid):
        return next(i["toolkit"] for i in self.manage("list")["items"] if i["instance"] == uid)

    def claim(self, uid, **data):
        config = self.manage("toolkit", uid)["config"]
        return self.post(uid, "claim", token=config["token"], **data)

    def test_restore_identity_requires_matching_registration(self):
        uid = self.register("ai")
        receipt = self.claim(uid)["receipt"]
        args = dict(receipt=receipt, host_key=KEY)
        self.assertRaises(PermissionError, self.post, uid, "identity", **args)
        self.post(uid, "healthy", receipt=receipt, **HEALTH)
        self.assertEqual(self.post(uid, "identity", **args), dict(ok=True, instance=uid))
        self.manage("enable", uid)
        self.assertTrue(self.post(uid, "identity", **args)["ok"])
        for invalid in (dict(receipt="wrong"), dict(host_key="wrong")):
            self.assertRaises(PermissionError, self.post, uid, "identity", **(args | invalid))
        self.assertRaises(PermissionError, toolkit.machine, dict(instance=uid, op="identity", **args),
                          "192.0.2.13", self.cfg, self.save)

    def test_expiry_replacement_concurrency_and_cancellation(self):
        first, second = self.register("ai"), self.register("overleaf")
        config = self.manage("toolkit", first)["config"]
        self.assertEqual(config["kind"], "ai")
        self.assertNotIn(config["token"], json.dumps(self.manage("list")))
        self.assertRaises(ValueError, self.manage, "toolkit", second)
        with self.assertRaisesRegex(ValueError, "正在接入"):
            self.enroll.admin(dict(op="register", title="Rack A", internalDns="rack-a.example.org",
                                   resolvedIp="192.0.2.14"), "root", {})
        with storage.connect() as db:
            db.execute("UPDATE toolkit_admission SET expiry=now()")
        self.assertRaises(PermissionError, self.post, first, "claim", token=config["token"])
        self.assertFalse(self.state(first)["valid"])
        new = self.manage("toolkit", first)["config"]
        self.assertRaises(PermissionError, self.post, first, "claim", token=config["token"])

        def consume(_):
            try:
                return self.post(first, "claim", token=new["token"])["receipt"]
            except PermissionError:
                return None

        with ThreadPoolExecutor(6) as pool:
            winners = [r for r in pool.map(consume, range(10)) if r]
        self.assertEqual(len(winners), 1)
        self.assertRaises(ValueError, self.manage, "enable", first)
        self.post(first, "failed", receipt=winners[0], detail="launch")
        self.assertIn("启动失败", self.state(first)["detail"])
        self.assertRaises(PermissionError, self.post, first, "healthy", receipt="wrong", **HEALTH)
        self.post(first, "healthy", receipt=winners[0], **HEALTH)
        self.assertEqual(self.state(first)["phase"], "healthy")
        old_secret = self.manage("credentials", first)["client_secret"]
        self.manage("cancel", first)
        self.assertNotEqual(self.manage("credentials", first)["client_secret"], old_secret)
        self.assertRaises(PermissionError, self.post, first, "healthy", receipt=winners[0], **HEALTH)
        self.assertEqual(self.claim(second)["kind"], "overleaf")
        self.manage("cancel", second)

    def test_multiple_usage_detach_restore_archive(self):
        node = dict(id="c1", host="192.0.2.4", gid=32100, title="C1", instance=str(uuid4()))
        with storage.connect() as db:
            db.execute(
                """INSERT INTO enrolled(id,ip,app,phase,operator,public_keys,client)
                VALUES('c1',%s,%s,'active','operator',%s,%s)""",
                (
                    node["host"],
                    json.dumps(node),
                    json.dumps(dict(host=KEY, stream=KEY)),
                    self.enroll.digest("client"),
                ),
            )
        auth = dict(id="c1", instance=node["instance"], host=KEY, client="client")

        def api(op):
            return self.enroll.machine(dict(auth, op=op), node["host"])

        apps = []
        for i in range(2):
            uid = self.register()
            reply = self.claim(uid)
            self.assertEqual(reply["nodes"][0]["stream_pub"], KEY)
            receipt = reply["receipt"]
            self.post(uid, "healthy", receipt=receipt, **dict(HEALTH, db_port=18001 + i))
            self.assertIn("SHA256:", self.state(uid)["hostFingerprint"])
            self.assertFalse(web_trust.admissions()[reply["credentials"]["client_id"]])
            self.manage("enable", uid)
            self.assertRaises(ValueError, self.post, uid, "removed", receipt=receipt)
            apps.append((uid, reply))
        self.assertEqual(self.preflight.call_count, 2)
        collectors = api("collectors")["collectors"]
        self.assertEqual([c["host"] for c in collectors], ["unit0.example", "unit1.example"])
        self.assertNotEqual(collectors[0]["collector"], collectors[1]["collector"])
        self.assertEqual(collectors[1]["collector"], apps[1][1]["nodes"][0]["collector"])
        uid, reply = apps[0]
        self.manage("disable", uid)
        for op in ("check-remove", "removed", "removed"):
            self.assertTrue(self.post(uid, op, receipt=reply["receipt"])["ok"])
        self.assertEqual(self.state(uid)["phase"], "detached")
        self.assertEqual(api("collectors")["collectors"], collectors[1:])
        self.assertRaises(ValueError, self.manage, "enable", uid)
        token = self.manage("toolkit", uid)["config"]["token"]
        self.assertRaises(PermissionError, self.post, uid, "claim", token=token)
        self.assertRaises(PermissionError, self.post, uid, "claim", token=token, previous=reply["receipt"])
        interrupted = self.post(uid, "claim", token=token, previous=reply["receipt"], host_key=KEY)
        self.manage("cancel", uid)
        self.assertRaises(
            PermissionError, self.post, uid, "healthy", receipt=interrupted["receipt"], **HEALTH
        )
        restored = self.claim(uid, previous=interrupted["receipt"], host_key=KEY)
        self.assertNotEqual(restored["credentials"]["client_secret"], reply["credentials"]["client_secret"])
        self.assertEqual(restored["nodes"], reply["nodes"])
        self.assertRaises(
            PermissionError,
            self.post,
            uid,
            "healthy",
            receipt=restored["receipt"],
            **dict(HEALTH, host_key=KEY[:-1] + "b"),
        )
        self.post(uid, "healthy", receipt=restored["receipt"], **HEALTH)
        self.manage("enable", uid)
        self.manage("detach", uid)
        self.manage("remove", uid)
        self.assertRaises(ValueError, self.manage, "toolkit", uid)
        self.assertRaises(
            instances.Conflict,
            self.manage,
            "register",
            uid,
            title="r",
            kind="ai",
            origin="https://r.example",
        )
        self.assertRaises(PermissionError, api, "removed")
        with storage.connect() as db:
            db.execute("UPDATE enrolled SET phase='disabled'")
        self.assertTrue(api("check-remove")["ok"])
        for _ in range(2):
            self.assertEqual(api("removed")["phase"], "detaching")
        self.assertRaises(PermissionError, api, "collectors")

    def test_late_sources_require_receipt_and_current_placement(self):
        uid = self.register()
        receipt = self.claim(uid)["receipt"]
        self.post(uid, "healthy", receipt=receipt, **HEALTH)
        self.assertEqual(self.post(uid, "sources", receipt=receipt), dict(ok=True))
        self.manage("enable", uid)
        stale = self.post(uid, "sources", receipt=receipt)["ticket"]
        node = dict(id="c1", host="192.0.2.4", gid=32100, title="C1", instance=str(uuid4()))
        with storage.connect() as db:
            db.execute(
                """INSERT INTO enrolled(id,ip,app,phase,operator,public_keys,client)
                VALUES('c1',%s,%s,'active','operator',%s,%s)""",
                (node["host"], json.dumps(node), json.dumps(dict(host=KEY)), self.enroll.digest("client")),
            )
        auth = dict(id="c1", instance=node["instance"], host=KEY, client="client", op="collectors")

        def collectors():
            return self.enroll.machine(auth, node["host"])["collectors"]

        self.assertEqual(self.state(uid)["missingStream"], ["c1"])
        self.enroll.machine(dict(auth, stream_pub=KEY), node["host"])
        self.assertRaises(
            PermissionError, self.enroll.machine, dict(auth, stream_pub=KEY[:-1] + "b"), node["host"]
        )
        self.assertEqual(self.state(uid)["pendingSources"], ["c1"])
        self.assertEqual(collectors(), [])
        self.assertRaises(ValueError, self.post, uid, "sources-applied", receipt=receipt, ticket=stale)
        fresh = self.post(uid, "sources", receipt=receipt)
        self.assertEqual(fresh["nodes"][0]["instance"], node["instance"])
        self.post(uid, "sources-applied", receipt=receipt, ticket=fresh["ticket"])
        self.assertEqual(self.state(uid)["pendingSources"], [])
        self.assertEqual(collectors()[0]["collector"], fresh["nodes"][0]["collector"])
        with storage.connect() as db:
            db.execute("UPDATE enrolled SET phase='disabled'")
        self.assertEqual(collectors(), [])
        self.assertEqual(
            self.post(uid, "sources", receipt=receipt)["nodes"], [dict(fresh["nodes"][0], paused=True)]
        )
        with storage.connect() as db:
            db.execute("UPDATE enrolled SET phase='active'")
        with patch.object(engine, "COMPUTE", {"c1": node}):
            ticket = self.manage("scope", uid, sources=[], preview=True)["ticket"]
            self.manage("scope", uid, sources=[], ticket=ticket)
        self.assertEqual(collectors(), [])
        self.assertEqual(self.state(uid)["pendingSources"], ["c1"])
        fresh = self.post(uid, "sources", receipt=receipt)
        self.assertFalse(fresh["nodes"])
        self.post(uid, "sources-applied", receipt=receipt, ticket=fresh["ticket"])
        self.assertFalse(self.state(uid)["configuredSources"])
