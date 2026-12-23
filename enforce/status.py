"""Local authorization only. No sessions, passwords, application keys or user data returned."""

import json, os, re, socketserver, socket, struct, threading
from http.server import BaseHTTPRequestHandler
from pathlib import Path

import sys

sys.path.insert(0, "/usr/local/lib/cube-policy")
import engine

store = Path("/var/lib/cube-check/grants.json")
lock = threading.Lock()
snapshot = json.loads(store.read_text()) if store.exists() else {}


def apply(data):
    global snapshot
    with lock:
        if (
            not data["principals"]
            or not data["web"]
            or (data["revision"], data["run"])
            < (snapshot.get("revision", 0), snapshot.get("run", 0))
        ):
            return 409
        if snapshot == data:
            return 200
        tmp = store.with_suffix(".tmp")
        with tmp.open("w") as f:
            os.fchmod(f.fileno(), 0o600)
            json.dump(data, f)
            f.flush()
            os.fsync(f.fileno())
        tmp.replace(store)
        snapshot = data
        return 200


def status(app, subject, scopes, policy, external=False):
    result = policy["web"].get(subject, {})
    if not result.get(engine.EXTERNAL[app] if external else app):
        return 403
    if app == "usage":
        scopes.extend(
            node for node, key in engine.USAGE_NODES.items() if result.get(key)
        )
    if app == "ai" and result.get("ai_root"):
        scopes.append("root")
    return 201 if result.get(app + "_admin") else 200


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        uid = struct.unpack(
            "3i", self.connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
        )[1]
        size = int(self.headers.get("Content-Length", 0))
        if uid or self.path != "/_apply" or not 0 < size <= 16777216:
            return self.send_error(403)
        code = apply(json.loads(self.rfile.read(size)))
        self.send_response(code)
        self.end_headers()

    def do_GET(self):
        match = re.fullmatch(
            r"/([a-z][a-z0-9]*)/(external/)?([0-9a-f-]{36})", self.path
        )
        scopes = []
        revision = None
        try:
            policy = snapshot
            revision = policy["revision"]
            if self.path == "/_revision":
                code = 200
            elif match and match[1] in engine.WEB:
                code = status(match[1], match[3], scopes, policy, bool(match[2]))
            else:
                code = 403
        except Exception:
            code = 503
        self.send_response(code)
        if revision is not None:
            self.send_header("X-Cube-Revision", str(revision))
        if scopes and match[1] == "ai" and code == 201:
            self.send_header("X-Cube-AI-Role", "root")
        elif scopes and code in (200, 201):
            self.send_header("X-Cube-Usage-Nodes", ",".join(scopes))
        self.send_header("Content-Length", "0")
        self.end_headers()


class Local(socketserver.ThreadingUnixStreamServer):
    daemon_threads = True
    request_queue_size = 128


sock = Path("/var/lib/cube-check/status.sock")
sock.unlink(missing_ok=True)
with Local(str(sock), Handler) as server:
    sock.chmod(0o666)
    server.serve_forever()
