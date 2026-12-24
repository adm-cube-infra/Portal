import importlib.util
import unittest
import hmac
import tempfile
from pathlib import Path
from uuid import uuid4

spec = importlib.util.spec_from_file_location("site_protocol", Path(__file__).parent / "edge/binding-site/service.py")
protocol = importlib.util.module_from_spec(spec)
spec.loader.exec_module(protocol)


class Protocol(unittest.TestCase):
    def test_validation(self):
        d = dict(client="ai1", instance=str(uuid4()), op="bind", id="4", uid=str(uuid4()), preview=False,
                 transaction=uuid4().hex, expected=dict(state="free", id="4"))
        protocol.check(d, "ai1", d["instance"])
        for delta in (dict(client="ai2"), dict(instance=str(uuid4())), dict(instance=None), dict(id="5"), dict(op="freeze"),
                      dict(uid=""), dict(node="c1"), dict(transaction=""),
                      dict(op="restore", expected=dict(id="4", state="bound"), hash="")):
            with self.assertRaises(ValueError):
                protocol.check(dict(d, **delta), "ai1", d["instance"])
        self.assertIsNone(protocol.select(d, [dict(id="4", state="bound")]))
        self.assertIsNone(protocol.select(d, [d["expected"], dict(id="5", state="bound")]))

    def test_instance_requires_the_original_secret(self):
        with tempfile.TemporaryDirectory() as path:
            uid = str(uuid4())
            key = "ab" * 32
            root = Path(path)
            (root / "instance_uuid").write_text(uid)
            (root / "instance_key").write_text(key)
            site = protocol.Instance(root)
            proof = hmac.digest(bytes.fromhex(key), uid.encode(), "sha256").hex()
            site.verify(uid, proof)
            for value, digest in ((str(uuid4()), proof), (uid, "cd"*32), (uid, None)):
                with self.assertRaises(ValueError):
                    site.verify(value, digest)
