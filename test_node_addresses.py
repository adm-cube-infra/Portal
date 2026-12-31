"""No SSH, database or live files are used by these controller tests."""

import json
import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from management import node_addresses as addr


class Addresses(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.lab = Path(tmp.name)
        self.hosts = self.lab / "hosts"
        self.catalog = self.lab / "registered.json"
        self.manifest = self.lab / "cluster/applications.json"
        self.manifest.parent.mkdir()
        self.known = self.lab / "known_hosts"
        self.p = SimpleNamespace(
            KNOWN_HOSTS=self.known, policy=self.lab, cluster=self.manifest.parent,
            SSH_PORT=2222, check=Mock(),
            engine=SimpleNamespace(BASE=[dict(id="m", host="192.0.2.1")],
                                   compute_dns=lambda a: a.get("internalDns") or a["dns"] + ".example.org"))
        self.rows = []
        self.files = {}
        self.ops = []
        for i in (1, 2):
            name, ip = f"c{i}", f"192.0.2.{i+10}"
            key = "ssh-ed25519 " + str(i)*68
            app = dict(id=name, instance="node-"+name, host=ip, watch=str(i), dns=name, internalDns=f"rack-{i}.example.org", gid=1000+i)
            self.rows.append(dict(id=name, app=app, ip=ip, phase="active",
                                  public_keys=dict(host=key, watch=key), collected=False))
            files = self.files[name] = {k: self.lab / (name+k) for k in
                                        ("watch", "stream", "public", "collector")}
            files["watch"].write_text(f'from="{ip}",restrict,command="relay" {key}\n')
            files["watch"].chmod(0o600)
        self.catalog.write_text(json.dumps([row["app"] for row in self.rows]))
        self.hosts.write_text("192.0.2.11 rack-1.example.org alias1 # keep\n"
                              "192.0.2.12 rack-2.example.org # Cube enrollment c2\n")
        self.known.write_text("other untouched\n[192.0.2.11]:2222 old\n")
        self.db = Mock()
        self.db.execute.side_effect = self.execute
        self.fail_commit = False
        self.storage = SimpleNamespace(connect=self.connect)
        mock = patch.object(addr, "probe")
        mock.start()
        self.addCleanup(mock.stop)

    def execute(self, sql, params=None):
        if "FROM enrolled" in sql:
            return self.rows
        if "FROM cert_events" in sql:
            return SimpleNamespace(fetchone=lambda: None)
        if params:
            self.ops.append((sql, params))

    @contextmanager
    def connect(self, named):
        self.assertTrue(named)
        yield self.db
        if self.fail_commit:
            raise RuntimeError("commit failed")

    def apply(self, nodes, transport="dns"):
        return addr.reconcile(self.storage, self.p, lambda p, row: self.files[row["id"]],
                              nodes, transport)

    def snapshot(self):
        return {p: (p.read_bytes(), p.stat().st_mode) for p in self.lab.rglob("*") if p.is_file()}

    def usage(self):
        self.manifest.write_text(json.dumps([dict(id="c1", instance="node-c1", host="192.0.2.11", usageGid=32080)]))
        f = self.files["c1"]
        key = "ssh-ed25519 " + "A"*68
        f["stream"].write_text('from="192.0.2.11",restrict,port-forwarding,command="live" ' + key + "\n")
        f["public"].write_text(key + " comment\n")
        f["collector"].write_text("synthetic")

    def test_usage_optional_and_permissions_preserved(self):
        self.usage()
        self.assertEqual(self.apply({"c1": "192.0.2.14"}), {"c1": "192.0.2.11"})
        addr.probe.assert_called_once_with("192.0.2.14", 2222, self.rows[0]["public_keys"]["host"])
        self.assertEqual(json.loads(self.manifest.read_text())[0],
                         dict(id="c1", instance="node-c1", host="192.0.2.14", usageGid=32080))
        self.assertEqual(json.loads(self.catalog.read_text())[0],
                         dict(self.rows[0]["app"], host="192.0.2.14"))
        self.assertEqual(self.files["c1"]["collector"].read_text(), "synthetic")
        self.assertEqual(self.files["c1"]["watch"].stat().st_mode & 0o777, 0o600)
        self.assertIn('from="192.0.2.14",restrict,port-forwarding,command="live"',
                      self.files["c1"]["stream"].read_text())
        self.assertNotIn("192.0.2.14", self.hosts.read_text())
        self.assertIn("[rack-1.example.org]:2222", self.known.read_text())
        self.assertNotIn("192.0.2.11", self.known.read_text())
        self.assertIn("other untouched", self.known.read_text())
        self.assertEqual(self.ops[1][1], ("192.0.2.14", "192.0.2.14", "c1"))

    def test_empty_and_unchanged_skip_writes_and_ssh(self):
        original = self.snapshot()
        self.assertEqual(self.apply({}), {})
        self.assertEqual(self.apply({"c1": "192.0.2.11"}, "ip"), {})
        self.assertFalse(self.ops)
        addr.probe.assert_not_called()
        self.assertEqual(self.snapshot(), original)

    def test_ip_swap_and_no_usage(self):
        self.p.SSH_PORT = 22
        self.known.write_text("other untouched\n")
        result = self.apply({"c1": "192.0.2.12", "c2": "192.0.2.11"}, "ip")
        self.assertEqual(result, {"c1": "192.0.2.11", "c2": "192.0.2.12"})
        self.assertEqual(addr.probe.call_count, 2)
        self.assertIn("192.0.2.11 " + self.rows[1]["public_keys"]["host"], self.known.read_text())
        self.assertIn("192.0.2.12 rack-2.example.org", self.hosts.read_text())
        self.assertFalse(self.manifest.exists())

    def test_reject_conflicts_and_unfinished_changes(self):
        original = self.snapshot()
        for values in ({"c3": "192.0.2.18"}, {"c1": "192.0.2.12"},
                       {"c1": "192.0.2.1"}, {"c1": "example.org"}):
            with self.assertRaises(ValueError):
                self.apply(values)
        self.rows[1]["phase"] = "rotate"
        with self.assertRaises(ValueError):
            self.apply({"c1": "192.0.2.14"})
        self.assertEqual(self.snapshot(), original)
        addr.probe.assert_not_called()

    def test_wrong_host_or_partial_usage_stops_before_writes(self):
        self.usage()
        original = self.snapshot()
        addr.probe.side_effect = RuntimeError("wrong host")
        with self.assertRaises(RuntimeError):
            self.apply({"c1": "192.0.2.14"})
        self.assertEqual(self.snapshot(), original)
        self.files["c1"]["collector"].unlink()
        with self.assertRaises(ValueError):
            self.apply({"c1": "192.0.2.14"})
        self.assertFalse(self.ops)

    def test_remote_usage_updates_after_pinned_probe_and_rolls_back(self):
        original = self.snapshot()
        app = self.rows[0]["app"]
        destination = "192.0.2.14"
        for fault in ("commit", "lost-reply", None):
            with self.subTest(fault=fault):
                trust = Mock()
                site = trust.remote_writer.return_value
                self.fail_commit = fault == "commit"
                if fault == "lost-reply":
                    trust.writer_request.side_effect = [TimeoutError, True]
                def apply():
                    return addr.reconcile(self.storage, self.p, lambda p, row: self.files[row["id"]],
                                          {"c1": destination}, "dns", trust)
                if fault:
                    with self.assertRaises((RuntimeError, TimeoutError)):
                        apply()
                    self.assertEqual(self.snapshot(), original)
                    trust.writer_request.assert_called_with(
                        site, dict(app, host=destination), "address", new=app["host"])
                else:
                    self.assertEqual(apply(), {"c1": app["host"]})
                    trust.writer_request.assert_called_once_with(site, app, "address", new=destination)
                trust.remote_writer.assert_called_once_with(self.db, app, False, new=destination)
                self.assertFalse(self.files["c1"]["stream"].exists())

    def test_write_failure_restores_already_changed_files(self):
        self.usage()
        original = self.snapshot()
        write = addr.write
        def fail(path, raw):
            if path == self.manifest:
                raise OSError("write failed")
            write(path, raw)
        with patch.object(addr, "write", side_effect=fail), self.assertRaises(OSError):
            self.apply({"c1": "192.0.2.14"})
        self.assertEqual(self.snapshot(), original)

    def test_commit_failure_restores_sources_and_files(self):
        self.usage()
        original = self.snapshot()
        self.fail_commit = True
        with self.assertRaises(RuntimeError):
            self.apply({"c1": "192.0.2.14"})
        self.assertEqual(self.snapshot(), original)


class Probe(unittest.TestCase):
    def test_pin_uses_target_ip_without_discovery(self):
        key = "ssh-ed25519 " + "K"*68
        def check(args, **kwargs):
            pin = next(s.partition("=")[2] for s in args if s.startswith("UserKnownHostsFile="))
            self.assertEqual(Path(pin).read_text(), "[192.0.2.14]:2222 " + key + "\n")
            self.assertIn("StrictHostKeyChecking=yes", args)
            self.assertIn("GlobalKnownHostsFile=/dev/null", args)
            self.assertIn("root@192.0.2.14", args)
            self.assertEqual(json.loads(kwargs["input"]), dict(op="probe"))
            return SimpleNamespace(stdout="true\n")
        with patch.object(addr.subprocess, "run", side_effect=check):
            addr.probe("192.0.2.14", 2222, key)


class EnrollmentDNS(unittest.TestCase):
    def setUp(self):
        import importlib.util
        import sys
        policy = Path(__file__).parent / "policy"
        spec = importlib.util.spec_from_file_location("enroll", policy / "enroll.py")
        self.enroll = importlib.util.module_from_spec(spec)
        with patch.object(sys, "path", [str(policy), *sys.path]), patch.dict(
            sys.modules, {"psycopg.types.json": SimpleNamespace(Jsonb=lambda obj: obj)}
        ):
            spec.loader.exec_module(self.enroll)
        self.engine = SimpleNamespace(BY_ID={"m": {}}, APPS=[], GIDS={}, NODES={"m": "192.0.2.1"},
                                      TRANSPORT="dns", compute_dns=lambda a: a.get("internalDns") or a["dns"] + ".example.org")
        self.enroll.engine = self.engine
        self.rows = [dict(id="c1", dns="c1", internalDns="rack-1.example.org", phase="active", join_origin=None, host_key=None)]
        self.db = Mock()
        self.db.execute.side_effect = self.query
        self.enroll.storage = SimpleNamespace(connect=lambda **kw: self.connect())
        resolver = patch.object(self.enroll.socket, "getaddrinfo")
        self.lookup = resolver.start()
        self.addCleanup(resolver.stop)

    def query(self, sql, args=None):
        if sql.startswith("INSERT INTO cube_instances"):
            return SimpleNamespace(fetchone=lambda: (args[0],))
        if sql.startswith("SELECT 1 FROM enrolled"):
            return SimpleNamespace(fetchone=lambda: None)
        if "FROM enrolled" in sql:
            return [dict(r) for r in self.rows]
        return []

    @contextmanager
    def connect(self):
        yield self.db

    def request(self, op):
        data = dict(op=op)
        if op == "register":
            data.update(title="Compute", internalDns="gpu-A.example.org",
                        externalDns="rack.external.example.org", resolvedIp="192.0.2.14")
        return self.enroll.admin(data, "admin", {})

    def test_registration_uses_custom_name_independent_of_slot(self):
        self.engine.BY_ID["c2"] = {}
        self.engine.GIDS["reserved"] = 32150
        result = self.request("list")
        self.assertEqual(result["items"][0]["internalDns"], "rack-1.example.org")
        self.assertNotIn("nextDns", result)
        self.lookup.return_value = [(None, None, None, None, ("192.0.2.14", 0))]*2
        self.assertEqual(self.request("register")["id"], "c4")
        self.assertEqual(self.lookup.call_args.args[0], "gpu-a.example.org")

    def test_rejects_wrong_zone_and_ip_literals(self):
        for args in (dict(internalDns="192.0.2.1"), dict(internalDns="foo.example.org", externalDns="foo.notexternal.example.org")):
            with self.assertRaises(ValueError):
                self.enroll.admin(dict(op="register",title="Lab",**args), "admin", {})
        self.lookup.assert_not_called()

    def test_bad_dns_never_issues_ticket(self):
        for ips in ([], ["192.0.2.15"], ["192.0.2.14", "192.0.2.15"]):
            self.lookup.return_value = [(None, None, None, None, (ip, 0)) for ip in ips]
            with self.assertRaisesRegex(ValueError, "gpu-a.example.org"):
                self.request("register")
        self.lookup.side_effect = self.enroll.socket.gaierror
        with self.assertRaisesRegex(ValueError, "gpu-a.example.org"):
            self.request("register")
        self.assertFalse(any(c.args[0].startswith(("INSERT", "UPDATE"))
                             for c in self.db.execute.call_args_list))

    def test_ip_transport_resolves_once_at_enrollment(self):
        self.engine.TRANSPORT = "ip"
        result = self.request("list")
        self.lookup.return_value = [(None, None, None, None, ("192.0.2.14", 0))]
        self.assertEqual(self.request("register")["id"], "c2")
        self.lookup.assert_called_once()
