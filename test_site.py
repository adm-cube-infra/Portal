import importlib.util
import unittest
from pathlib import Path
from uuid import uuid4

spec = importlib.util.spec_from_file_location("site_protocol", Path(__file__).parent / "edge/binding-site/service.py")
protocol = importlib.util.module_from_spec(spec)
spec.loader.exec_module(protocol)


class Protocol(unittest.TestCase):
    def test_validation(self):
        d = dict(client="ai1", op="bind", id="4", uid=str(uuid4()), preview=False,
                 transaction=uuid4().hex, expected=dict(state="free", id="4"))
        protocol.check(d, "ai1")
        for delta in (dict(client="ai2"), dict(id="5"), dict(op="freeze"),
                      dict(uid=""), dict(node="c1"), dict(transaction=""),
                      dict(op="restore", expected=dict(id="4", state="bound"), hash="")):
            with self.assertRaises(ValueError):
                protocol.check(dict(d, **delta), "ai1")
        self.assertIsNone(protocol.select(d, [dict(id="4", state="bound")]))
        self.assertIsNone(protocol.select(d, [d["expected"], dict(id="5", state="bound")]))
