"""Self-contained web authorization replica. Only sync and logout cross hosts."""

import hashlib, hmac, http.client, http.server, json, os, re, socketserver, ssl, threading, time
from pathlib import Path
from uuid import UUID
from urllib.parse import urlsplit


def write(path, data, mode=0o600):
    tmp = path.with_suffix(".new")
    with tmp.open("wb") as f:
        os.fchmod(f.fileno(), mode)
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    tmp.replace(path)
    fd = os.open(path.parent, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def post(url, token, data, headers=None, ca=None):
    u = urlsplit(url)
    if u.scheme != "https" or not u.hostname or u.username or u.fragment or u.query:
        raise ValueError("HTTPS endpoint required")
    c = http.client.HTTPSConnection(
        u.hostname,
        u.port,
        timeout=4,
        context=ssl.create_default_context(cafile=ca or cfg.get("ca")),
    )
    try:
        c.request(
            "POST",
            u.path,
            body=data,
            headers={"Authorization": "Bearer " + token, **(headers or {})},
        )
        r = c.getresponse()
        return r.status, r.read(512)
    finally:
        c.close()


class Response(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def answer(self, status, data=b"", **headers):
        self.send_response(status)
        for k, v in headers.items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        if data:
            self.wfile.write(data)


class Receive(Response):
    def do_POST(self):
        global state
        if self.path != "/snapshot" or not hmac.compare_digest(
            self.headers.get("Authorization", "").encode(),
            ("Bearer " + cfg["push"]).encode(),
        ):
            size = self.headers.get("Content-Length", "")
            if size.isdigit() and len(size) < 6 and int(size) < 65536:
                self.rfile.read(int(size))
            return self.answer(403)
        try:
            size = int(self.headers["Content-Length"])
            if not 0 < size <= 16777216:
                return self.answer(413)
            raw = self.rfile.read(size)
            value = json.loads(raw)
            if not (
                len(raw) == size
                and value["site"] == cfg["site"]
                and isinstance(value["sessions"], dict)
                and isinstance(value["web"], dict)
                and value["web"]
                and all(type(value[k]) is int for k in ("revision", "run", "serial"))
            ):
                return self.answer(400)
            with lock:
                if state and (
                    (value["revision"], value["run"])
                    < (state["revision"], state["run"])
                    or value["serial"] <= state["serial"]
                    and value != state
                ):
                    return self.answer(409)
                if value != state:
                    write(store, raw)
                    if "report" in value:
                        write(
                            base / "local/status.json",
                            json.dumps(value["report"]).encode(),
                            0o644,
                        )
                    state = value
                saved = store.read_bytes()
                if saved != raw:
                    return self.answer(500)
                return self.answer(200, hashlib.sha256(saved).hexdigest().encode())
        except (KeyError, ValueError, TypeError):
            return self.answer(400)


class Local(Response):
    def do_GET(self):
        s = state
        if not s:
            return self.answer(503)
        match = re.fullmatch(
            r"/(ai|usage|overleaf)/(external/)?([0-9a-f-]{36})", self.path
        )
        if not match:
            return self.answer(403)
        app, ext, uid = match.groups()
        grants = s["web"].get(uid, {})
        if not grants.get(("external_" if ext else "") + app):
            return self.answer(403, **{"X-Cube-Revision": str(s["revision"])})
        headers = {"X-Cube-Revision": str(s["revision"])}
        admin = grants.get(app + "_admin")
        if app == "ai" and admin and grants.get("ai_root"):
            headers["X-Cube-AI-Role"] = "root"
        if app == "usage":
            headers["X-Cube-Usage-Nodes"] = ",".join(
                k[12:]
                for k, v in grants.items()
                if v and re.fullmatch("usage_admin_[a-z0-9]+", k)
            )
        return self.answer(201 if admin else 200, **headers)

    def do_POST(self):
        auth = self.headers.get("Authorization", "").encode()
        if not any(
            hmac.compare_digest(auth, ("Bearer " + v).encode())
            for v in cfg["clients"].values()
            if v
        ):
            return self.answer(403)
        try:
            sub, sid = (
                str(UUID(self.headers[k])) for k in ("X-Cube-Subject", "X-Cube-Session")
            )
        except (ValueError, TypeError):
            return self.answer(400)
        if self.path == "/slo/logout":
            try:
                code, _ = post(
                    cfg["logout"],
                    auth[7:].decode(),
                    b"",
                    {"X-Cube-Subject": sub, "X-Cube-Session": sid},
                )
                return self.answer(code)
            except (OSError, http.client.HTTPException):
                return self.answer(503)
        if self.path != "/slo/check":
            return self.answer(404)
        for _ in range(32):
            row = state.get("sessions", {}).get(sid)
            if row:
                return self.answer(
                    204 if row[0] == sub and row[1] > time.time() else 401
                )
            time.sleep(0.1)
        return self.answer(401 if state else 503)


class Unix(socketserver.ThreadingUnixStreamServer):
    daemon_threads = True
    request_queue_size = 128


def serve():
    global state
    (base / "local").mkdir(mode=0o755, exist_ok=True)
    (base / "local").chmod(0o755)
    state = json.loads(store.read_bytes()) if store.exists() else {}
    for name in ("status.sock", "slo.sock"):
        sock = base / "local" / name
        sock.unlink(missing_ok=True)
        listener = Unix(str(sock), Local)
        sock.chmod(0o666)
        threading.Thread(target=listener.serve_forever, daemon=True).start()
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cred / "cert", cred / "key")

    class Ingress(http.server.ThreadingHTTPServer):
        def finish_request(self, sock, addr):
            sock.settimeout(6)
            with tls.wrap_socket(sock, server_side=True) as secure:
                super().finish_request(secure, addr)

    Ingress((cfg["bind"], cfg["port"]), Receive).serve_forever()


def publish(target):
    current = None
    last = 0
    data = Path("/var/lib/cube-check")
    ack = Path("/run/cube-delivery") / target["site"]
    apps = target["apps"]
    keys = {key for app in apps for key in (app, app + "_admin", "external_" + app)}
    if "ai" in apps:
        keys.add("ai_root")
    while True:
        try:
            files = [data / "grants.json", data / "sessions.json"]
            if "usage" in apps:
                files.append(Path("/run/cube-push/report/status.json"))
            stamp = [x.stat().st_mtime_ns for x in files]
            if stamp != current or time.monotonic() - last > 10:
                g, s, *report = [json.loads(x.read_bytes()) for x in files]
                web = {
                    uid: {
                        k: v
                        for k, v in values.items()
                        if k in keys
                        or ("usage" in apps and k.startswith("usage_admin_"))
                    }
                    for uid, values in g["web"].items()
                }
                serial = time.time_ns()
                payload = dict(
                    site=target["site"],
                    web=web,
                    sessions={
                        k: v
                        for k, v in s.items()
                        if v[0] in web and any(web[v[0]].get(a) for a in apps)
                    },
                    revision=g["revision"],
                    run=g["run"],
                    serial=serial,
                )
                if report:
                    payload["report"] = report[0]
                raw = json.dumps(payload, separators=(",", ":")).encode()
                status, proof = post(
                    target["url"], target["push"], raw, ca=target.get("ca")
                )
                if status != 200 or proof != hashlib.sha256(raw).hexdigest().encode():
                    raise ValueError("receipt")
                write(ack, json.dumps([g["revision"], g["run"], serial]).encode())
                current, last = stamp, time.monotonic()
        except Exception as exc:
            print("pending", target["site"], type(exc).__name__, flush=True)
            time.sleep(1)
        time.sleep(0.2)


if __name__ == "__main__":
    cred = Path(os.environ["CREDENTIALS_DIRECTORY"])
    cfg = json.loads((cred / "config").read_text())
    base = Path(os.environ.get("STATE_DIRECTORY", "/var/lib/cube-edge"))
    store = base / "snapshot.json"
    lock = threading.Lock()
    if "targets" in cfg:
        targets = cfg["targets"]
        if (
            not targets
            or len({t["site"] for t in targets}) != len(targets)
            or len({t["push"] for t in targets}) != len(targets)
            or {app for t in targets for app in t["apps"]}
            != {"ai", "usage", "overleaf"}
        ):
            raise ValueError("invalid or incomplete web targets")
        for t in targets:
            if (
                not re.fullmatch("[a-z0-9-]+", t["site"])
                or len(t["push"]) < 40
                or not t["apps"]
            ):
                raise ValueError("invalid web target")
        for t in targets:
            threading.Thread(target=publish, args=(t,)).start()
    else:
        if len(cfg["push"]) < 40 or not cfg["clients"]:
            raise ValueError("invalid web credentials")
        serve()
