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
        source_address=("0.0.0.0", 0),
        context=ssl.create_default_context(cafile=ca or os.getenv("CUBE_WEB_TRUST") or cfg.get("ca")),
    )
    try:
        c.request(
            "POST",
            u.path,
            body=data,
            headers={"Authorization": "Bearer " + token, **(headers or {})},
        )
        r = c.getresponse()
        return r.status, r.read(16384)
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


def revoked_tokens(previous, incoming, cutoffs, now):
    result = cutoffs.copy()
    for uid, ts in incoming.get("through", {}).items():
        if type(ts) is not int or ts < 0:
            raise ValueError("invalid token cutoff")
        result[uid] = max(result.get(uid, 0), ts)
    if incoming.get("maintenance"):
        return result
    for uid, rights in previous.get("web", {}).items():
        if rights.get("ai") and not incoming["web"].get(uid, {}).get("ai"):
            result[uid] = max(result.get(uid, 0), now)
    return result


class Receive(Response):
    def do_GET(self):
        challenge = self.headers.get("X-Cube-Probe", "")
        if self.path != "/snapshot" or not re.fullmatch("[0-9a-f]{64}", challenge):
            return self.answer(404)
        proof = hmac.new(
            cfg["push"].encode(),
            (cfg["site"] + ":" + challenge).encode(),
            hashlib.sha256,
        )
        self.answer(200, proof.hexdigest().encode())

    def do_POST(self):
        global state, cutoffs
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
                and value.get("instance") == cfg["instance"]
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
                    updated = revoked_tokens(state, value, cutoffs, int(time.time()))
                    if updated != cutoffs:
                        write(base / "revoked.json", json.dumps(updated).encode())
                        cutoffs = updated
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
        headers = {"X-Cube-Revision": str(s["revision"])}
        if app in ("ai", "overleaf"):
            headers["X-Cube-Revoked-Through"] = str(cutoffs.get(uid, 0))
            if app == "ai" and self.headers.get("X-Cube-Key-Status") == "1":
                headers["X-Cube-Key-Reasons"] = json.dumps(
                    s.get("reasons", {}).get(uid, []), separators=(",", ":"))
            if s.get("maintenance"):
                return self.answer(423, **headers)
        if not grants.get(("external_" if ext else "") + app):
            return self.answer(403, **headers)
        admin = grants.get(app + "_admin")
        if app == "ai" and admin and grants.get("ai_root"):
            headers["X-Cube-AI-Role"] = "root"
        if app == "usage":
            headers["X-Cube-Usage-Scope"] = ",".join(s.get("sources", []))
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
    cutoff_file = base / "revoked.json"
    global cutoffs
    cutoffs = json.loads(cutoff_file.read_bytes()) if cutoff_file.exists() else {}
    state = json.loads(store.read_bytes()) if store.exists() else {}
    if state and (state.get("site") != cfg["site"] or state.get("instance") != cfg["instance"]):
        # A pre-upgrade or misplaced snapshot cannot grant access.
        state = {}
    for name in ("status.sock", "slo.sock"):
        sock = base / "local" / name
        sock.unlink(missing_ok=True)
        listener = Unix(str(sock), Local)
        sock.chmod(0o666)
        threading.Thread(target=listener.serve_forever, daemon=True).start()
    # Never expose the write endpoint in the directory mounted by clients.
    ingress = Path(os.environ["RUNTIME_DIRECTORY"]) / "snapshot.sock"
    ingress.unlink(missing_ok=True)
    with Unix(str(ingress), Receive) as server:
        if group := os.environ.get("CUBE_NGINX_GROUP"):
            import grp
            os.chown(ingress, -1, grp.getgrnam(group).gr_gid)
        ingress.chmod(0o660)
        server.serve_forever()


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


REPORT = Path("/run/cube-push/report/status.json")


def usage_report(app, grants):
    """Project a current hub report to this Usage instance, never block policy delivery."""
    try:
        source = json.loads(REPORT.read_bytes())
        if (source["revision"] != grants["revision"] or source["projection_run"] != grants["run"]
                or type(source["at"]) is not int or not -2 <= time.time() - source["at"] < 16
                or source["roles"] not in ("ok", "failed", "pending")):
            return {}
        # The hub indexes watchers by connection number, Usage indexes nodes by alias.
        nodes = {}
        allowed = set(app.get("sources", []))
        for record in source["nodes"].values():
            alias = record["id"]
            if alias not in allowed:
                continue
            if (alias in nodes or type(record["online"]) is not bool
                    or not isinstance(record["title"], str) or not isinstance(record["result"], str)
                    or any(type(record.get(k, 0)) is not int for k in ("revision", "seen", "last_ok"))):
                return {}
            nodes[alias] = {key: record[key] for key in ("title", "revision", "online", "result", "last_ok")}
            nodes[alias]["seen"] = record.get("seen", 0)
        return dict(at=source["at"], roles=source["roles"], nodes=nodes,
                    revision=source["revision"], projection_run=source["projection_run"])
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
        return {}


def instance_snapshot(app, grants, sessions, report=None):
    """Send one instance only its own grants, translated to the adapter's local names."""
    kind, key = app["kind"], app["id"]
    web = {}
    for uid, rights in grants["web"].items():
        allowed = app["phase"] == "active" and rights.get(key, False)
        local = {kind: allowed}
        if allowed:
            local.update(
                {
                    kind + suffix: bool(rights.get(key + suffix))
                    for suffix in ("_admin", "_root")
                }
            )
            local["external_" + kind] = bool(rights.get("external_" + key))
            if kind == "usage":
                local.update(
                    {
                        "usage" + k[len(key) :]: v
                        for k, v in rights.items()
                        if k.startswith(key + "_admin_")
                    }
                )
        web[uid] = local
    payload = dict(
        site=key,
        instance=app["instance"],
        web=web,
        revision=grants["revision"],
        run=grants["run"],
        serial=time.time_ns(),
        sessions={sid: r for sid, r in sessions.items() if web.get(r[0], {}).get(kind)},
    )
    if kind in ("ai","overleaf"):
        policy = grants.get("token_history", {}).get(key)
        if policy is not None:
            payload["through"] = policy["through"]
            if kind == "ai" and policy.get("reasons"):
                payload["reasons"] = policy["reasons"]
            payload["maintenance"] = app["phase"] == "maintenance"
    if kind == "usage":
        payload["sources"] = app.get("sources", [])
        payload["node_uuids"] = app.get("node_uuids", {})
    if report is not None and kind == "usage":
        payload["report"] = report
    return payload


def deliver_instance(item, grants, sessions, master):
    uid = item.get("keyRef",item["instance"])

    def derive(purpose):
        return hmac.new(
            master, (uid + ":" + purpose).encode(), hashlib.sha256
        ).hexdigest()

    # {} invalidates a previous status file when the hub is unavailable or changing runs.
    report = usage_report(item, grants) if item["kind"] == "usage" else None
    payload = instance_snapshot(item, grants, sessions, report)
    raw = json.dumps(payload, separators=(",", ":")).encode()
    if item["kind"] == "usage":
        scope = dict(client=item["id"], op="scope", sources=payload["sources"],
                     node_uuids=payload["node_uuids"],
                     revision=payload["revision"], run=payload["run"])
        code, ack = post(item["origin"] + "/internal/cube-bindings", derive("bindings"),
                         json.dumps(scope).encode(), {"Content-Type": "application/json"})
        if code != 200 or json.loads(ack) != scope:
            raise ValueError("Usage scope receipt")
    status, digest = post(item["receiver"], derive("push"), raw)
    if status != 200 or not hmac.compare_digest(
        digest, hashlib.sha256(raw).hexdigest().encode()
    ):
        raise ValueError("instance receipt")
    if item["kind"] == "overleaf":
        status, version = post(
            item["origin"] + "/cube/refresh",
            derive("slo"),
            b"",
            {"X-Cube-Revision": str(grants["revision"])},
        )
        if status != 200 or version != str(grants["revision"]).encode():
            raise ValueError("Overleaf callback")
    write(
        Path("/run/cube-delivery") / item["id"],
        json.dumps([grants["revision"], grants["run"], payload["serial"]]).encode(),
        0o644,
    )


def dynamic_targets():
    from concurrent.futures import ThreadPoolExecutor

    files = [
        Path("/var/lib/cube-check") / name for name in ("grants.json", "sessions.json")
    ]
    done, inflight = {}, {}
    master = (cred / "modules").read_bytes().strip()
    if len(master) < 32:
        raise ValueError("invalid module key")
    with ThreadPoolExecutor(max_workers=8) as pool:
        while True:
            try:
                stamp = tuple(f.stat().st_mtime_ns for f in files)
                grants, sessions = [json.loads(f.read_bytes()) for f in files]
                for name, (future, sent) in list(inflight.items()):
                    if future.done():
                        del inflight[name]
                        if future.exception() is None:
                            done[name] = (sent, time.monotonic())
                        else:
                            print(
                                "instance delivery failed",
                                name,
                                type(future.exception()).__name__,
                                flush=True,
                            )
                for item in grants.get("instances", []):
                    name = item["id"]
                    previous, last = done.get(name, (None, 0))
                    # Usage expires reports after 16s. Reserve time for both HTTPS callbacks.
                    refresh = 5 if item["kind"] == "usage" else 10
                    if name not in inflight and (
                        stamp != previous or time.monotonic() - last >= refresh
                    ):
                        inflight[name] = (
                            pool.submit(
                                deliver_instance, item, grants, sessions, master
                            ),
                            stamp,
                        )
            except (OSError, ValueError, KeyError) as exc:
                print("waiting for web snapshot", type(exc).__name__, flush=True)
            time.sleep(1)


if __name__ == "__main__":
    cred = Path(os.environ["CREDENTIALS_DIRECTORY"])
    cfg = json.loads((cred / "config").read_text())
    base = Path(os.environ.get("STATE_DIRECTORY", "/var/lib/cube-edge"))
    store = base / "snapshot.json"
    lock = threading.Lock()
    if "targets" in cfg:
        targets = cfg["targets"]
        if (
            len({t["site"] for t in targets}) != len(targets)
            or len({t["push"] for t in targets}) != len(targets)
            or {app for t in targets for app in t["apps"]} - {"ai", "usage", "overleaf"}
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
        dynamic_targets()
    else:
        if (len(cfg["push"]) < 40 or not cfg["clients"] or
                str(UUID(cfg["instance"])) != cfg["instance"] or not UUID(cfg["instance"]).int):
            raise ValueError("invalid web credentials")
        serve()
