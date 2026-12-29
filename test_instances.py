"""Set CUBE_TEST_PG to a disposable PostgreSQL DSN for isolated concurrency tests."""
from concurrent.futures import ThreadPoolExecutor
import json, os, sys, unittest
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "policy"))
import instances, modules


class IdentityTests(unittest.TestCase):
    def test_validation(self):
        for bad in ("", 0, {}, "0"*36, uuid4().hex, str(uuid4())+" ", str(instances.UUID(int=0))):
            with self.assertRaises(ValueError):
                instances.canonical(bad)

    @patch.object(modules, "resolve_ipv4", return_value="192.0.2.3")
    def test_caller_provided_uuid_independent_of_group(self, resolver):
        uid = str(uuid4())
        refs = set()
        for kind in modules.TYPES:
            app = modules.descriptor(dict(kind=kind, instance=uid.upper(), title="站点",
                origin="https://a.example.org", redirect="https://a.example.org/auth"), {})
            self.assertEqual(app["instance"], uid)
            self.assertFalse(app["id"].endswith(uid.replace("-", "")[:20]))
            refs.add(app["id"])
        self.assertEqual(len(refs), len(modules.TYPES))


@unittest.skipUnless(os.getenv("CUBE_TEST_PG"), "requires disposable PostgreSQL")
class RegistryTests(unittest.TestCase):
    def setUp(self):
        import psycopg
        self.schema = "isolated_"+uuid4().hex
        self.open = lambda: psycopg.connect(os.environ["CUBE_TEST_PG"], options="-c search_path="+self.schema)
        with self.open() as db:
            db.execute("CREATE SCHEMA "+self.schema)
            db.execute("CREATE TABLE revisions(revision bigint PRIMARY KEY, payload text)")
            db.execute("CREATE TABLE enrolled(id text PRIMARY KEY, app jsonb)")
            db.execute("CREATE TABLE operations(id text PRIMARY KEY,action text,actor text,subject text,revision bigint,phase text,updated bigint)")
            db.execute("INSERT INTO revisions VALUES(0,'{}')")
            db.execute((ROOT/'database/instances.sql').read_text())

    def tearDown(self):
        with self.open() as db:
            db.execute("DROP SCHEMA "+self.schema+" CASCADE")

    def test_races(self):
        uid = str(uuid4())
        def claim(n):
            try:
                with self.open() as db:
                    return instances.allocate(db,uid,"ai" if n%2 else "compute",str(n))
            except instances.Conflict:
                return None
        with ThreadPoolExecutor(8) as pool:
            self.assertEqual(list(pool.map(claim, range(40))).count(uid), 1)
        with self.open() as db:
            other=uuid4()
            with patch.object(instances,"uuid4",side_effect=[uid,other]):
                self.assertEqual(instances.allocate(db,None,"oidc","fresh"),str(other))

    def test_rollback(self):
        import operations
        uid = str(uuid4())
        with self.open() as db:
            instances.allocate(db,uid,"compute","c1")
        with patch.object(operations.storage,"connect",self.open):
            with self.assertRaises(instances.Conflict):
                operations.publish(dict(revision=1, module_event=dict(revision=1,op="register",instance=uid),
                    modules=[dict(instance=uid,kind="ai",id="ai1")], operation="op",actor="user",time=1),
                    create_policy=True)
        with self.open() as db:
            self.assertEqual(db.execute("SELECT max(revision) FROM revisions").fetchone(),(0,))
            self.assertEqual(db.execute("SELECT count(*) FROM operations").fetchone(),(0,))

    def test_foundation(self):
        from database.identity import register
        with self.open() as db:
            requested = dict(management="",portal=str(uuid4()),sso=str(uuid4()))
            before = register(db,requested,b"k"*32,True)
            self.assertEqual(register(db,requested,b"k"*32,False), before)
            with self.assertRaises(ValueError):
                register(db,requested,b"x"*32,True)
            with self.assertRaises(ValueError):
                register(db,dict(requested,portal=str(uuid4())),b"k"*32,True)
