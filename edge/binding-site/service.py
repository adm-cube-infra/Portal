"""One private, serial binding worker per application database. No request logging."""
import hmac
import json
import re
import signal
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from uuid import UUID


class Instance:
    def __init__(self, root=Path("/run")):
        self.uuid = (root / "instance_uuid").read_text().strip()
        key = (root / "instance_key").read_text().strip()
        uid = UUID(self.uuid)
        if not uid.int or str(uid) != self.uuid or not re.fullmatch(r"[0-9a-f]{64}", key):
            raise ValueError("invalid instance credentials")
        self._proof = hmac.digest(bytes.fromhex(key), self.uuid.encode(), "sha256").hex()

    def verify(self, uid, proof):
        if uid != self.uuid or not isinstance(proof, str) or not hmac.compare_digest(self._proof, proof):
            raise ValueError("application database identity mismatch")


def check(d, client, instance):
    if d.get("client") != client or d.get("node") is not None or d.get("instance") != instance:
        raise ValueError()
    op = d["op"]
    if op == "lookup" and str(UUID(d["uid"])) == d["uid"]:
        return
    if op == "probe":
        return
    if op == "status" or op != "list" and d.get("preview") is not True:
        if not re.fullmatch("[0-9a-f]{32}", d["transaction"]):
            raise ValueError()
    if op == "status":
        return
    if str(UUID(d["uid"])) != d["uid"]:
        raise ValueError()
    if op == "list":
        return
    rules = {"free": ("bind",), "bound": ("freeze", "restore"), "frozen": ("restore", "bind")}
    if d["id"] != d["expected"]["id"] or op not in rules[d["expected"]["state"]]:
        raise ValueError()
    if not isinstance(d["preview"], bool):
        raise ValueError()
    if not d["preview"] and op == "restore" and not re.fullmatch(
        r"\$2[ab]\$12\$[./A-Za-z0-9]{53}", d["hash"]
    ):
        raise ValueError()


def select(d, rows):
    row = next((r for r in rows if r["id"] == d["id"]), None)
    if row != d["expected"] or d["op"] == "bind" and any(x["state"] == "bound" for x in rows):
        return None
    return row


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        if self.path != "/internal/cube-bindings" or not hmac.compare_digest(
            self.headers.get("Authorization", "").encode(), self.server.auth
        ):
            return self.send_error(403)
        try:
            self.connection.settimeout(8)
            size = int(self.headers["Content-Length"])
            if not 0 < size <= 65536:
                raise ValueError()
            data = json.loads(self.rfile.read(size))
            check(data, self.server.client, self.server.instance.uuid)
        except (ValueError, TypeError, AttributeError, KeyError):
            return self.send_error(400)
        try:
            if data["op"] == "lookup":
                body = json.dumps(dict(login=self.server.adapter.lookup(data["uid"]))).encode()
            elif data["op"] == "probe":
                self.server.adapter.probe()
                body = json.dumps(dict(client=self.server.client, instance=self.server.instance.uuid)).encode()
            else:
                body = json.dumps(self.server.adapter.handle(data)).encode()
        except Exception as exc:
            print("binding failure", type(exc).__name__, flush=True)
            return self.send_error(503)
        self.send_response(200)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    client, key = Path("/run/binding").read_text().split()
    if not re.fullmatch("(ai|overleaf)[a-f0-9]{20}", client) or not re.fullmatch("[a-f0-9]{64}", key):
        raise ValueError("invalid instance credentials")
    if client.startswith("ai"):
        from ai import Adapter
    else:
        from leaf import Adapter
    server = HTTPServer(("", 8080), Handler)
    server.client = client
    server.auth = ("Bearer " + key).encode()
    server.instance = Instance()
    server.adapter = Adapter(server.instance)
    # A PID 1 Python process otherwise ignores SIGTERM. Finish the current
    # binding transaction before exiting, without calling shutdown() in-thread.
    stopping = False

    def request_stop(signum, frame):
        global stopping
        stopping = True

    signal.signal(signal.SIGTERM, request_stop)
    server.timeout = 0.25
    with server:
        while not stopping:
            server.handle_request()
