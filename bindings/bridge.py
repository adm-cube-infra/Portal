"""One request on a systemd private socket. Destinations come from the active catalog."""

import bcrypt, hashlib, hmac, json, os, secrets, sqlite3, subprocess, sys, time, uuid
from pathlib import Path

sys.path.insert(0, "/usr/local/lib/cube-policy")
import engine as catalog
import storage

HERE = Path(__file__).resolve().parent
ROOT = Path("/var/lib/cube-links")
DB = "/root/lab/ai/data/one-api.db"


def run(cmd, payload):
    p = subprocess.run(
        cmd, input=json.dumps(payload), text=True, capture_output=True, timeout=30
    )
    if p.returncode:
        raise RuntimeError("adapter failed")
    return json.loads(p.stdout)


def ai(d):
    with sqlite3.connect("file:" + DB + "?mode=rw", uri=True, timeout=4) as db:
        db.execute("BEGIN IMMEDIATE")
        users = db.execute("""SELECT id,username,oidc_id,role,status,auth_version FROM users
            WHERE deleted_at IS NULL ORDER BY id""").fetchall()
        rows = []
        for k, name, sub, role, status, v in users:
            if k == 1 or (not sub and (role != 1 or status != 1)):
                continue
            frozen = (sub or "").startswith("!cube:")
            if sub and not frozen and sub != d["uid"]:
                continue
            rows.append(
                dict(
                    id=str(k),
                    label=name,
                    version=str(v),
                    state="frozen" if frozen else "bound" if sub else "free",
                )
            )
        if d["op"] == "list":
            return dict(rows=rows)
        row = next((r for r in rows if r["id"] == d["id"]), None)
        if (
            not row
            or row != d["expected"]
            or (d["op"] == "bind" and any(r["state"] == "bound" for r in rows))
        ):
            return dict(error="账号已关联或状态发生变化")
        k = int(d["id"])
        counts = [
            db.execute(
                f"SELECT count(*) FROM {table} WHERE user_id=?" + where, (k,)
            ).fetchone()[0]
            for table, where in [
                ("user_sessions", " AND status='active'"),
                ("tokens", " AND status=1"),
                ("user_access_tokens", ""),
            ]
        ]
        plan = [
            f"用户 ID {k} · 保留账号、余额和历史用量",
            f"撤销 {counts[0]} 个活动会话。全部模型 Key 和访问令牌失效，包括 {counts[1]} 个启用的模型 Key 和 {counts[2]} 个个人访问令牌。",
            "基础角色设为普通用户，关联期间生效权限由 IAM 决定。",
        ]
        if d["preview"]:
            return dict(plan=plan)
        if d.get("plan") != plan:
            return dict(error="会话或令牌已变化，请重新预览")
        oidc = {
            "bind": d["uid"],
            "freeze": "!cube:" + secrets.token_hex(16),
            "restore": "",
        }[d["op"]]
        db.execute(
            """UPDATE users SET oidc_id=?,password=?,auth_version=auth_version+1,
             access_token=NULL,access_token_created_at=0,role=1 WHERE id=?""",
            (oidc, d["hash"], k),
        )
        db.execute(
            "UPDATE user_sessions SET status='revoked',revoked_at=?,revoked_reason='identity_change' WHERE user_id=? AND status='active'",
            (int(time.time()), k),
        )
        db.execute("DELETE FROM user_access_tokens WHERE user_id=?", (k,))
        db.execute("UPDATE tokens SET status=2,expired_time=1 WHERE user_id=?", (k,))
        return dict(ok=True, login=row["label"])


def mongo_js(js):
    return subprocess.run(
        [
            "docker",
            "exec",
            "ov-mongo-1",
            "mongosh",
            "--quiet",
            "sharelatex",
            "--eval",
            js,
        ],
        text=True,
        capture_output=True,
        check=True,
        timeout=10,
    ).stdout


def flush_leaf(key):
    if len(key) != 24 or any(c not in "0123456789abcdef" for c in key):
        raise ValueError()
    cleanup = """for _,k in ipairs(redis.call('smembers', KEYS[1])) do
        if string.sub(k,1,5)=='sess:' then redis.call('del',k) end
        end
        return redis.call('del',KEYS[1])"""
    subprocess.run(
        [
            "docker",
            "exec",
            "ov-redis-1",
            "redis-cli",
            "-e",
            "EVAL",
            cleanup,
            "1",
            "UserSessions:{" + key + "}",
        ],
        check=True,
        capture_output=True,
        timeout=8,
    )

    mongo_js("db.CUBE_SESSION_CLEANUP.deleteOne({_id:" + json.dumps(key) + "})")


def retry_leaf():
    keys = json.loads(
        mongo_js(
            "print(JSON.stringify(db.CUBE_SESSION_CLEANUP.find().limit(10).toArray().map(x=>x._id)))"
        )
    )
    for key in keys:
        flush_leaf(key)


def adapter(d):
    app = d["app"]
    if app not in catalog.BINDINGS:
        raise ValueError("未注册的关联应用")
    if app == "ai":
        return ai(d)
    if app == "overleaf":
        if d["op"] != "list":
            ping = subprocess.run(
                ["docker", "exec", "ov-redis-1", "redis-cli", "-e", "PING"],
                capture_output=True,
                timeout=5,
            )
            if ping.stdout.strip() != b"PONG":
                return dict(error="会话服务不可用，未执行变更")
        script = (HERE / "leaf.js").read_text()
        result = run(
            [
                "docker",
                "exec",
                "-i",
                "ov-mongo-1",
                "mongosh",
                "--quiet",
                "sharelatex",
                "--eval",
                script,
            ],
            d,
        )
        if result.get("ok"):
            try:
                flush_leaf(d["id"])
            except Exception:
                result["notice"] = "数据库已提交，旧会话清理将自动重试。"
        return result
    if app in catalog.USAGE_BINDINGS:
        from http.client import HTTPSConnection
        from urllib.parse import urlsplit
        import modules

        client, node = catalog.USAGE_BINDINGS[app]
        site = catalog.WEB[client]
        url = urlsplit(site["origin"])
        if url.scheme != "https" or not url.hostname:
            raise ValueError("无效台账地址")
        conn = HTTPSConnection(url.hostname, url.port, timeout=15)
        try:
            conn.request(
                "POST", "/internal/cube-bindings",
                body=json.dumps(dict(d, client=client, node=node)).encode(),
                headers={"Authorization": "Bearer " + modules.secret(site, "bindings"),
                         "Content-Type": "application/json"},
            )
            response = conn.getresponse()
            if response.status != 200:
                raise RuntimeError("台账关联请求失败")
            return json.load(response)
        finally:
            conn.close()
    if app in catalog.COMPUTE:
        host = catalog.NODES[app]
        return run(
            [
                "ssh",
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
            d,
        )
    raise ValueError()


def audit(d, label, outcome):
    event = {k: d[k] for k in ("actor", "uid", "name", "app", "op", "id")}
    event.update(at=int(time.time()), label=label, result=outcome)
    with storage.connect() as db:
        db.execute("INSERT INTO link_events(payload) VALUES(%s)", (json.dumps(event),))


def clear_pending():
    with storage.connect() as db:
        db.execute("DELETE FROM link_pending")


def recover_remote():
    if storage.pending():
        app = storage.pending()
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
    catalog.read()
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
    token = hmac.digest(
        key, json.dumps([scope, plan], sort_keys=True).encode(), "sha256"
    ).hex()
    if d["preview"]:
        return dict(ticket=token, plan=plan)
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
    audit(d, row["label"], "pending")
    try:
        node = d["app"] in catalog.COMPUTE
        if node:
            with storage.connect() as db:
                db.execute("INSERT INTO link_pending(app) VALUES(%s)", (d["app"],))
        result = adapter(d)
        if node and not result.get("recovering"):
            clear_pending()
        if not result.get("ok"):
            audit(d, row["label"], "rejected")
            return dict(error=result.get("error", "关联未完成，请刷新重试"))
        try:
            audit(d, row["label"], "done")
        except OSError:
            result["notice"] = (
                result.get("notice", "") + "变更已提交，审计结果写入失败，请核查。"
            )
    except Exception:
        audit(d, row["label"], "check")
        raise
    return dict(
        ok=True,
        password=d["password"],
        login=result.get("login", ""),
        notice=result.get("notice", ""),
    )


if __name__ == "__main__":
    with storage.Lock(3):
        if sys.argv[1:] == ["--retry"]:
            recover_remote()
            retry_leaf()
            sys.exit()
        try:
            print(json.dumps(main()))
        except Exception as e:
            print(type(e).__name__, file=sys.stderr)
            print(
                json.dumps(dict(error="无法确认提交结果，请刷新核对当前关联和审计记录"))
            )
