"""One request on a systemd private socket. Destinations come from the active catalog."""

import bcrypt, hashlib, hmac, json, secrets, subprocess, sys, time, uuid
from pathlib import Path

sys.path.insert(0, "/usr/local/lib/cube-policy")
import engine as catalog
import storage

ROOT = Path("/var/lib/cube-links")


def run(cmd, payload):
    p = subprocess.run(
        cmd, input=json.dumps(payload), text=True, capture_output=True, timeout=30
    )
    if p.returncode:
        raise RuntimeError("adapter failed")
    return json.loads(p.stdout)


def adapter(d):
    app = d["app"]
    if app not in catalog.BINDINGS:
        raise ValueError("未注册的关联应用")
    if app in catalog.USAGE_BINDINGS or app in catalog.WEB:
        from http.client import HTTPSConnection
        from urllib.parse import urlsplit
        import modules

        client, node = catalog.USAGE_BINDINGS.get(app, (app, None))
        site = catalog.WEB[client]
        if not site.get("instance") or site["phase"] != "active" or site["kind"] not in ("ai", "overleaf", "usage"):
            raise ValueError("应用不可用")
        if site["kind"] != "usage":
            d = {k: v for k, v in d.items() if k not in ("password", "ticket")}
        url = urlsplit(site["origin"])
        if url.scheme != "https" or not url.hostname:
            raise ValueError("无效应用地址")
        conn = HTTPSConnection(url.hostname, url.port, timeout=15, source_address=("0.0.0.0", 0))
        try:
            conn.request(
                "POST", "/internal/cube-bindings",
                body=json.dumps(dict(d, client=client, node=node, instance=site["instance"],
                    **({"node_uuid": catalog.COMPUTE[node]["instance"]} if node else {}))).encode(),
                headers={"Authorization": "Bearer " + modules.secret(site, "bindings"),
                         "Content-Type": "application/json"},
            )
            response = conn.getresponse()
            if response.status != 200:
                raise RuntimeError("应用关联请求失败")
            return json.load(response)
        finally:
            conn.close()
    if app in catalog.COMPUTE:
        host = catalog.compute_host(catalog.COMPUTE[app])
        return run(
            [
                "ssh", "-4",
                "-F",
                "/dev/null",
                "-o",
                "IdentitiesOnly=yes",
                "-o",
                "BatchMode=yes",
                "-o",
                "StrictHostKeyChecking=yes",
                "-o",
                "UserKnownHostsFile=/etc/cube-links/known_hosts",
                "-o",
                "ConnectTimeout=5",
                "-i",
                "/etc/cube-links/node",
                "root@" + host,
                "cube-links",
            ],
            dict(d, instance=catalog.COMPUTE[app]["instance"]),
        )
    raise ValueError()


def audit(d, label, outcome):
    event = {k: d[k] for k in ("actor", "uid", "name", "app", "op", "id")}
    event.update(transaction=d.get("transaction"), at=int(time.time()), label=label, result=outcome)
    with storage.connect() as db:
        db.execute("INSERT INTO link_events(payload) VALUES(%s)", (json.dumps(event),))


def clear_pending():
    with storage.connect() as db:
        db.execute("DELETE FROM link_pending")


def settle(event, ok):
    if not ok or not event.get("transfer"):
        clear_pending()
        return
    # Durable handoff. Only cube-policy can publish the corresponding revision.
    with storage.connect() as db:
        db.execute("DELETE FROM link_pending WHERE app=%s", (json.dumps(event),))
        db.execute("INSERT INTO link_pending(app) VALUES(%s)", (json.dumps(dict(event, ready=True)),))


def recover_remote():
    if storage.pending():
        app = storage.pending()
        catalog.read()
        if app.startswith("{"):
            event = json.loads(app)
            if event.get("ready"):
                return
            result = adapter(dict(app=event["app"], op="status", transaction=event["transaction"]))
            if result.get("settled"):
                audit(event, event["label"], "done" if result.get("ok") else "rejected")
                settle(event, result.get("ok"))
            return
        if app not in catalog.COMPUTE:
            raise ValueError()
        if adapter(dict(app=app, op="recover")).get("ready"):
            clear_pending()


def main():
    d = json.loads(sys.stdin.buffer.readline(8192))
    assert str(uuid.UUID(d["uid"])) == d["uid"]
    if d["op"] == "history":
        with storage.connect() as db:
            return dict(
                events=[
                    x[0]
                    for x in db.execute(
                        "SELECT payload FROM link_events WHERE payload->>'uid'=%s ORDER BY seq DESC LIMIT 40",
                        (d["uid"],),
                    )
                ]
            )
    cfg = catalog.read()
    person = d.pop("person", None)
    listing = adapter(dict(d, op="list"))
    if "error" in listing:
        return listing
    rows = listing["rows"]
    # Changes need a fresh, subject-specific snapshot, also for restore.
    stamp = hashlib.sha256(
        json.dumps(
            [
                d["uid"],
                d["app"],
                [{k: v for k, v in r.items() if k != "last"} for r in rows],
            ],
            sort_keys=True,
        ).encode()
    ).hexdigest()
    if d["op"] == "list":
        return dict(rows=rows, stamp=stamp)
    if d.get("stamp") != stamp:
        return dict(error="身份资料已变化，请刷新后重新核对")
    row = next((x for x in rows if x["id"] == d["id"]), None)
    if not row or d["op"] not in {
        "free": ["bind"],
        "bound": ["freeze", "restore"],
        "frozen": ["bind", "restore"],
        "record": ["release"],
        "past": ["bind"],
    }.get(row["state"], []):
        return dict(error="当前状态不允许此操作")
    if d["app"].startswith("records-") and d["op"] not in ("bind", "release"):
        return dict(error="计算记录仅可关联或停止共享")
    if d["op"] == "bind" and any(x["state"] == "bound" for x in rows):
        return dict(error="同一应用只能关联一个登录账号")
    d["expected"] = row
    # A preview remains valid for this exact actor, target and operation until inputs change.
    scope = {k: d[k] for k in ("actor", "name", "uid", "app", "id", "op", "stamp")}
    check = adapter(dict(d, preview=True))
    if "error" in check:
        return check
    if check.get("blockers"):
        return check if d["preview"] else dict(error="；".join(check["blockers"]))
    path = ROOT / "preview.key"
    if not path.exists():
        tmp = ROOT / "preview.tmp"
        tmp.write_bytes(secrets.token_bytes(32))
        tmp.replace(path)
    key = path.read_bytes()
    if len(key) != 32:
        raise RuntimeError()
    plan = check["plan"]
    try:
        transfer = catalog.leaf_transfer(cfg, person, d["app"], row, d["op"])
    except ValueError as err:
        return dict(error=str(err))
    extra = []
    if transfer:
        scope["transfer"] = transfer
        if transfer["grant"]:
            extra.append("为该 Cube ID 授予本实例管理员权限，解除关联时撤回迁入的管理员授权")
            if transfer["access"]:
                extra.append("同时授予本实例使用权限，解除关联后保留使用权限")
        else:
            extra.append("撤回本次迁入的管理员授权，保留独立分配的权限和角色")
    elif row.get("localAdmin"):
        extra.append("该 Cube ID 已有本实例管理员权限，保留原授权")
    token = hmac.digest(
        key, json.dumps([scope, plan], sort_keys=True).encode(), "sha256"
    ).hex()
    if d["preview"]:
        return dict(ticket=token, plan=plan + extra)
    if not hmac.compare_digest(d.get("ticket", "").encode(), token.encode()):
        return dict(error="请先预览并核对当前操作")
    if storage.pending():
        return dict(error="上一笔节点操作尚未完成")
    d["plan"] = plan
    password = secrets.token_urlsafe(20) + "!a9"
    d["password"] = password if d["op"] == "restore" else ""
    d["hash"] = (
        bcrypt.hashpw(password.encode(), bcrypt.gensalt(12)).decode()
        if d["op"] == "restore"
        else ""
    )
    d["transaction"] = uuid.uuid4().hex
    audit(d, row["label"], "pending")
    try:
        node = d["app"] in catalog.COMPUTE
        event = {k: d[k] for k in ("transaction", "app", "actor", "uid", "name", "op", "id")}
        event["label"] = row["label"]
        if transfer:
            event["transfer"] = transfer
        pending = d["app"] if node else json.dumps(event)
        with storage.connect() as db:
            db.execute("INSERT INTO link_pending(app) VALUES(%s)", (pending,))
        result = adapter(d)
        if not node and not result.get("settled"):
            raise RuntimeError("awaiting receipt")
        audit(d, row["label"], "done" if result.get("ok") else "rejected")
        if not result.get("recovering"):
            settle(event, result.get("ok"))
        if not result.get("ok"):
            return dict(error=result.get("error", "关联未完成，请刷新重试"))
    except Exception:
        audit(d, row["label"], "check")
        raise
    return dict(
        ok=True,
        transfer=bool(transfer),
        password=d["password"],
        login=result.get("login", ""),
        notice=result.get("notice", ""),
    )


if __name__ == "__main__":
    with storage.Lock(3):
        if sys.argv[1:] == ["--retry"]:
            recover_remote()
            sys.exit()
        try:
            print(json.dumps(main()))
        except Exception as e:
            print(type(e).__name__, file=sys.stderr)
            print(
                json.dumps(dict(error="无法确认提交结果，请刷新核对当前关联和审计记录"))
            )
