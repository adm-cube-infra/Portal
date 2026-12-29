"""Exercise the real ingress, snapshot receipt and local read paths offline."""
import hashlib
import http.client
import json
import os
from pathlib import Path
import socket
import stat
import subprocess
import sys
import tempfile
import time
import unittest
import uuid


class Connection(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(3)
        self.sock.connect(str(self.path))


class ReplicaTest(unittest.TestCase):
    def test_socket_isolation_and_receipts(self):
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            cfg = dict(site="ai" + "a"*20, instance=str(uuid.uuid4()),
                       push="0"*64, clients={"ai": "1"*64})
            (base / "config").write_text(json.dumps(cfg))
            state = base / "state"
            state.mkdir()
            script = Path(__file__).parent / "edge/replica.py"
            uid = str(uuid.uuid4())
            data = dict(site=cfg["site"], instance=cfg["instance"], revision=1, run=1,
                        serial=1, sessions={}, web={uid: {"ai": True}})
            ingress = base / "snapshot.sock"
            local = state / "local/status.sock"
            def send(path, route, token="", raw=b""):
                client = Connection("localhost")
                client.path = path
                try:
                    client.request("POST" if raw else "GET", route, raw,
                                   {"Authorization": "Bearer " + token})
                    r = client.getresponse()
                    return r.status, r.read()
                finally:
                    client.close()
            for attempt in range(2):
                with subprocess.Popen([sys.executable, "-I", script], env=dict(
                        CREDENTIALS_DIRECTORY=folder, RUNTIME_DIRECTORY=folder,
                        STATE_DIRECTORY=str(state))) as child:
                    try:
                        for _ in range(100):
                            if child.poll() is None and ingress.is_socket() and local.is_socket():
                                break
                            time.sleep(.025)
                        self.assertEqual(stat.S_IMODE(ingress.stat().st_mode), 0o660)
                        self.assertFalse((state / "local/snapshot.sock").exists())
                        route = "/ai/" + uid
                        self.assertEqual(send(local, route)[0], 503 if not attempt else 200)
                        raw = json.dumps(data).encode()
                        self.assertEqual(send(local, "/snapshot", cfg["push"], raw)[0], 403)
                        self.assertEqual(send(ingress, "/snapshot", "bad", raw)[0], 403)
                        self.assertEqual(send(ingress, "/snapshot", cfg["push"], raw),
                                         (200, hashlib.sha256(raw).hexdigest().encode()))
                        self.assertEqual(send(local, route)[0], 200)
                        self.assertEqual(send(ingress, "/snapshot", cfg["push"],
                                             json.dumps(dict(data, revision=0)).encode())[0], 409)
                    finally:
                        child.terminate()
                        child.wait(5)
                ingress.unlink()
