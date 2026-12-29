"""Management delivery tests with a synthetic hub report and no network."""
import hashlib
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

from edge import replica


class UsageReportTests(unittest.TestCase):
    def setUp(self):
        folder = self.enterContext(tempfile.TemporaryDirectory())
        self.report = Path(folder) / "status.json"
        self.enterContext(patch.object(replica, "REPORT", self.report))
        self.item = dict(id="usage1", kind="usage", phase="active", instance="test",
                         sources=["c1"], node_uuids={"c1": "one"},
                         origin="https://usage.example.org", receiver="https://usage.example.org/snapshot")
        self.grants = dict(revision=7, run=10, web={"alice": {"usage1": True}})
        self.now = int(time.time())
        self.hub = dict(at=self.now, revision=7, projection_run=10, roles="ok", callbacks={"internal": 1},
                        nodes={"7": dict(id="c1", title="First", revision=7, online=True, seen=self.now,
                                         result="ok", last_ok=self.now, event="internal"),
                               "1": dict(id="c2", title="Second", revision=6, online=False,
                                         result="offline", last_ok=0)})
        self.report.write_text(json.dumps(self.hub))

    def deliver(self):
        requests = []

        def send(url, token, body, headers=None):
            requests.append(json.loads(body))
            return (200, body if url.endswith("bindings") else hashlib.sha256(body).hexdigest().encode())

        with patch.object(replica, "post", side_effect=send), patch.object(replica, "write") as ack:
            replica.deliver_instance(self.item, self.grants, {}, b"test")
            ack.assert_called_once()
            self.assertEqual(json.loads(ack.call_args.args[1]), [7, 10, requests[-1]["serial"]])
        self.assertEqual(len(requests), 2)
        scope, wire = requests
        self.assertNotIn("report", scope)
        self.assertTrue(wire["web"]["alice"]["usage"])
        return wire["report"]

    def test_watcher_numbers_are_not_node_names(self):
        report = self.deliver()
        self.assertEqual(list(report["nodes"]), ["c1"])
        self.assertEqual(report["nodes"]["c1"]["title"], "First")
        self.assertNotIn("internal", json.dumps(report))
        self.assertNotIn("Second", json.dumps(report))
        self.assertEqual(report["at"], self.now)
        self.assertEqual(report["roles"], "ok")

    def test_offline_node_and_no_sources(self):
        self.item.update(sources=["c2"], node_uuids={"c2": "two"})
        self.assertEqual(self.deliver()["nodes"], {
            "c2": dict(title="Second", revision=6, online=False, seen=0, result="offline", last_ok=0)})
        self.item.update(sources=[], node_uuids={})
        self.assertEqual(self.deliver()["nodes"], {})

    def test_unavailable_report_clears_display_without_blocking_grants(self):
        self.report.unlink()
        self.assertEqual(self.deliver(), {})
        self.report.write_text("{")
        self.assertEqual(self.deliver(), {})
        for change in (dict(revision=6), dict(projection_run=9), dict(at=self.now-16),
                       dict(at=self.now+120), dict(nodes=[]), dict(nodes={"1": {"id": "c1"}})):
            with self.subTest(change=change):
                self.report.write_text(json.dumps(dict(self.hub, **change)))
                self.assertEqual(self.deliver(), {})

    def test_not_in_other_services(self):
        for kind in ("ai", "overleaf"):
            item = dict(self.item, kind=kind)
            self.assertNotIn("report", replica.instance_snapshot(item, self.grants, {}, self.hub))

    def test_invalid_scope_receipt(self):
        for replies in ([(200, b"{}")], [(200, b'{"wrong":true}')], [(503, b"unavailable")]):
            with patch.object(replica, "post", side_effect=replies), patch.object(replica, "write") as ack:
                with self.assertRaisesRegex(ValueError, "scope receipt"):
                    replica.deliver_instance(self.item, self.grants, {}, b"test")
                ack.assert_not_called()

    def test_invalid_snapshot_receipt(self):
        def send(url, token, body, headers=None):
            return (200, body if url.endswith("bindings") else b"incorrect digest")
        with patch.object(replica, "post", side_effect=send), patch.object(replica, "write") as ack:
            with self.assertRaisesRegex(ValueError, "instance receipt"):
                replica.deliver_instance(self.item, self.grants, {}, b"test")
            ack.assert_not_called()
