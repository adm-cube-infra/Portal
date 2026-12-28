"""Local Toolkit admission. Credentials travel once over the internal HTTPS endpoint."""

import base64
import hashlib
import hmac
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets

import instances
import modules
import storage

INSTALLER = Path("/usr/local/share/cube-join/install.py")
MANAGEMENT_IP = "192.0.2.229"
FAILURES = {
    "preflight": "部署前检查失败",
    "render": "配置生成失败",
    "launch": "启动失败",
    "health": "健康检查失败",
    "receipt": "回执失败",
}
PENDING = ("claimed", "failed", "healthy")


def credential(name):
    return (Path(os.environ["CREDENTIALS_DIRECTORY"]) / name).read_text().strip()


def config(kind, uid, token):
    suffix = os.getenv("CUBE_HOST_SUFFIX", "")
    domain = os.environ["CUBE_INTERNAL_DOMAIN"]
    result = dict(
        version=1,
        kind=kind,
        instance=uid,
        token=token,
        portal=f"https://portal{suffix}.{domain}",
        ca=credential("toolkit-ca"),
        tls=dict(certificate="/etc/cube/tls/fullchain.pem", private_key="/etc/cube/tls/privkey.pem"),
    )
    if kind == "compute":
        script = INSTALLER.read_bytes()
        result["installer_sha256"] = hashlib.sha256(script).hexdigest()
        cache = re.search(rb'^root\s*=\s*Path\("(/[^"]+)"\)', script, re.M)
        if cache:
            result["cache"] = cache[1].decode()
    return result


def occupant(db):
    rows = db.execute("""SELECT i.ref FROM toolkit_admission t JOIN cube_instances i USING(instance)
                        WHERE phase IN ('claimed','healthy','failed')
                        OR (phase='ticket' AND expiry>clock_timestamp()) LIMIT 1""")
    return next((row["ref"] for row in rows), None)


def status(db, apps):
    rows = db.execute("""SELECT instance::text,phase,detail,expiry>clock_timestamp() valid,
                         host(host) host,port,host_key,sources FROM toolkit_admission WHERE phase!='removed'""")
    result = {}
    usage = {app["instance"]: app for app in apps if app["kind"] == "usage"}
    missing = (
        [
            r["id"]
            for r in db.execute("""SELECT id FROM enrolled WHERE phase IN ('active','maintenance')
              AND NOT COALESCE(public_keys ? 'stream',false) ORDER BY id""")
        ]
        if usage
        else []
    )
    for row in rows:
        snapshot = row.pop("sources")
        app = usage.get(row["instance"])
        if app and row["phase"] == "linked":
            selected = source_snapshot(source_nodes(db, app, snapshot, with_secrets=False))
            row["missingStream"] = [
                node for node in missing if app.get("allSources") or node in app["sources"]
            ]
            row["pendingSources"] = sorted(
                k for k in selected.keys() | snapshot.keys() if snapshot.get(k) != selected.get(k)
            )
            row["configuredSources"] = sorted(snapshot)
        key = row.pop("host_key")
        if key and row["phase"] in ("linked", "healthy"):
            digest = hashlib.sha256(base64.b64decode(key.split()[1], validate=True)).digest()
            row["hostFingerprint"] = "SHA256:" + base64.b64encode(digest).decode().rstrip("=")
        result[row.pop("instance")] = row
    return result


def issue(db, app, actor, row):
    import enroll

    if app["phase"] not in ("ready", "disabled") or (
        row and row["phase"] not in ("ticket", "cancelled", "detached")
    ):
        raise ValueError("请先完成或取消本次接入，恢复须先解除原关联")
    enroll.check_slot(db, app["id"])
    token = secrets.token_urlsafe(32)
    db.execute(
        """INSERT INTO toolkit_admission (instance,phase,actor,ticket,expiry)
                  VALUES(%s,'ticket',%s,%s,now()+interval '20 minutes')
                  ON CONFLICT(instance) DO UPDATE SET phase='ticket',actor=excluded.actor,
                  ticket=excluded.ticket,expiry=excluded.expiry,updated=now(),detail=''""",
        (app["instance"], actor, enroll.digest(token)),
    )
    return dict(config=config(app["kind"], app["instance"], token))


def admin(app, op, actor):
    """Console holds the policy lock. Slot changes share enrollment's transaction lock."""
    with storage.connect(named=True) as db:
        db.execute("SELECT pg_advisory_xact_lock(71932,11)")
        row = db.execute(
            "SELECT phase,previous FROM toolkit_admission WHERE instance=%s FOR UPDATE", (app["instance"],)
        ).fetchone()
        if op == "toolkit":
            return issue(db, app, actor, row)
        if not row:
            if op in ("cancel", "detach"):
                raise ValueError("没有 Toolkit 接入记录")
            return
        phase = row["phase"]
        if op == "cancel" and phase in (*PENDING, "ticket"):
            return
        if op == "detach" and phase == "linked" and app["phase"] in ("active", "maintenance", "disabled"):
            return
        if op in ("cancel", "detach"):
            raise ValueError("当前接入状态不支持该操作")
        if op == "enable" and phase not in ("healthy", "linked"):
            raise ValueError("请先完成 Toolkit 接入并提交健康回执")
        if op == "rekey" and phase != "linked":
            raise ValueError("请先完成 Toolkit 接入")
        if op == "scope" and phase in PENDING:
            raise ValueError("请先完成本次接入")


def publish(db, event, actor):
    """Atomically couple policy changes and the lifetime of the receipt."""
    op, uid = event["op"], event["instance"]
    if op == "enable":
        db.execute(
            """UPDATE toolkit_admission SET phase='linked',previous=NULL,actor=%s,
                      updated=now() WHERE instance=%s AND phase='healthy'""",
            (actor, uid),
        )
    elif op in ("remove", "cancel", "detach"):
        # Preserve only a recovery proof after detach, never an active bearer.
        target = {
            "remove": "'removed'",
            "detach": "'detached'",
            "cancel": "CASE WHEN previous IS NULL THEN 'cancelled' ELSE 'detached' END",
        }[op]
        proof = {"remove": "NULL", "detach": "receipt", "cancel": "previous"}[op]
        # A cancelled restore may have saved its replacement locally or lost the
        # claim response. Accept either proof only alongside a fresh ticket.
        alternate = "CASE WHEN previous IS NOT NULL THEN receipt END" if op == "cancel" else "NULL"
        db.execute(
            f"""UPDATE toolkit_admission SET phase={target},previous={proof},receipt={alternate},
                       ticket=NULL,expiry=NULL,sources='{{}}',detail='',actor=%s,updated=now(),
                       host_key=CASE WHEN {proof} IS NULL THEN NULL ELSE host_key END
                       WHERE instance=%s""",
            (actor, uid),
        )


def source_nodes(db, app, bound=None, *, with_secrets=True):
    if app["kind"] != "usage":
        return []
    rows = db.execute("""SELECT app,phase,public_keys->>'stream' stream_pub FROM enrolled
                         WHERE phase NOT IN ('archived','cancelled') AND public_keys ? 'stream' ORDER BY id""")
    nodes = []
    for row in rows:
        node = row["app"]
        if not app.get("allSources") and node["id"] not in app["sources"]:
            continue
        if row["phase"] not in ("active", "maintenance") and node["id"] not in (bound or {}):
            continue
        nodes.append(
            dict(
                paused=row["phase"] in ("disabled", "detached", "detaching"),
                id=node["id"],
                instance=node["instance"],
                host=node["host"],
                title=node["title"],
                usageGid=node.get("usageGid", node["gid"] + 40),
                stream_pub=row["stream_pub"],
                collector=collector_secret(app, node) if with_secrets else None,
            )
        )
    return nodes


def collector_secret(app, node):
    # Application sign-in key rotation does not alter the independent writer account.
    return modules.secret({"instance": app["instance"]}, "collector:" + node["instance"])


def source_snapshot(nodes):
    # Keep the actual per-site SSH binding separate from display authorization.
    return {
        n["id"]: {"instance": n["instance"], "host": n["host"], "stream": n["stream_pub"]} for n in nodes
    }


def sync_sources(db, row, app, data):
    if app["kind"] != "usage":
        raise PermissionError
    if row["phase"] == "healthy" and data["op"] == "sources":
        return dict(ok=True)
    if row["phase"] != "linked":
        raise PermissionError
    nodes = source_nodes(db, app, row["sources"])
    ticket = hmac.digest(
        modules.secret(app, "sources").encode(),
        json.dumps([row["receipt"], nodes], sort_keys=True).encode(),
        "sha256",
    ).hex()
    if data["op"] == "sources":
        return dict(ok=True, nodes=nodes, ticket=ticket)
    if not hmac.compare_digest(ticket.encode(), data["ticket"].encode()):
        raise ValueError("采集范围或凭据已变化，请在 Usage 重新执行 bin/up")
    db.execute(
        "UPDATE toolkit_admission SET sources=%s,updated=now() WHERE instance=%s",
        (json.dumps(source_snapshot(nodes)), app["instance"]),
    )
    return dict(ok=True)


def collectors(db, row):
    import engine
    from urllib.parse import urlsplit

    if row["phase"] != "active":
        return []
    node = row["app"]
    cfg = json.loads(db.execute("SELECT payload FROM active_policy").fetchone()["payload"])
    results = []
    for app in cfg.get("modules", []):
        if (
            app["kind"] != "usage"
            or app["phase"] != "active"
            or not (app.get("allSources") or node["id"] in app["sources"])
        ):
            continue
        binding = dict(
            instance=node["instance"], host=node["host"], stream=row["public_keys"].get("stream")
        )
        endpoint = db.execute(
            """SELECT host(host) host,host_key,port,db_port FROM toolkit_admission
            WHERE instance=%s AND phase='linked' AND sources->%s::text=%s::jsonb""",
            (app["instance"], node["id"], json.dumps(binding)),
        ).fetchone()
        if endpoint:
            if engine.TRANSPORT == "dns":
                endpoint["host"] = urlsplit(app["origin"]).hostname
            results.append(
                dict(
                    endpoint,
                    instance=app["instance"],
                    user="cu" + app["instance"].replace("-", "")[:16] + node["id"],
                    collector=collector_secret(app, node),
                )
            )
    return results


def matches(saved, value):
    import enroll

    return saved and hmac.compare_digest(saved, enroll.digest(value))


def claim(db, row, app, data, ip):
    import enroll

    if (
        row["phase"] != "ticket"
        or not row["valid"]
        or not matches(row["ticket"], data.get("token"))
        or (
            row["previous"]
            and (
                row["host_key"] != data.get("host_key")
                or not any(
                    matches(saved, data.get("previous")) for saved in (row["previous"], row["receipt"])
                )
            )
        )
    ):
        raise PermissionError
    enroll.check_slot(db, app["id"])
    receipt = secrets.token_urlsafe(32)
    nodes = source_nodes(db, app)
    db.execute(
        """UPDATE toolkit_admission SET phase='claimed',host=%s,ticket=NULL,expiry=NULL,
                  receipt=%s,previous=%s,sources=%s,updated=now() WHERE instance=%s""",
        (
            ip,
            enroll.digest(receipt),
            enroll.digest(data["previous"]) if row["previous"] else None,
            json.dumps(source_snapshot(nodes)),
            app["instance"],
        ),
    )
    return dict(
        instance=app["instance"],
        kind=app["kind"],
        origin=app["origin"],
        credentials=modules.credentials(app),
        receipt=receipt,
        management_ip=MANAGEMENT_IP,
        ca=credential("toolkit-ca"),
        web_pub=credential("web-pub"),
        nodes=nodes,
        internal_domain=os.environ["CUBE_INTERNAL_DOMAIN"],
        external_domain=os.environ["CUBE_EXTERNAL_DOMAIN"],
        host_suffix=os.getenv("CUBE_HOST_SUFFIX", ""),
    )


def health(db, row, app, data, ip):
    key = data["host_key"]
    port = data["port"]
    db_port = data["db_port"] if app["kind"] == "usage" else None
    if (
        data["host"] != ip
        or not re.fullmatch("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI[A-Za-z0-9+/]{43}", key)
        or (row["host_key"] and row["host_key"] != key)
        or any(type(p) is not int or not 1 <= p <= 65535 for p in (port, db_port or 22))
        or (app["kind"] == "usage" and not db_port)
    ):
        raise PermissionError
    db.execute(
        """UPDATE toolkit_admission SET phase='healthy',host_key=%s,port=%s,db_port=%s,
                  detail='',updated=now() WHERE instance=%s""",
        (key, port, db_port, app["instance"]),
    )


def machine(data, ip, current, commit):
    import rollout

    uid = instances.canonical(data["instance"])
    ip = str(ipaddress.IPv4Address(ip))
    op = data["op"]
    app = next((a for a in current.get("modules", []) if a["instance"] == uid and a.get("receiver")), None)
    if not app or app["phase"] == "removed":
        raise PermissionError
    with storage.connect(named=True) as db:
        db.execute("SELECT pg_advisory_xact_lock(71932,11)")
        row = db.execute(
            """SELECT *,host(host) ip,expiry>clock_timestamp() valid
                            FROM toolkit_admission WHERE instance=%s FOR UPDATE""",
            (uid,),
        ).fetchone()
        if not row:
            raise PermissionError
        if op == "claim":
            return claim(db, row, app, data, ip)
        if ip != row["ip"]:
            raise PermissionError
        if row["phase"] == "detached" and op == "removed" and matches(row["previous"], data.get("receipt")):
            return dict(ok=True)
        if row["phase"] not in (*PENDING, "linked") or not matches(row["receipt"], data.get("receipt")):
            raise PermissionError
        if op == "identity":
            # Cold restore reuses the original registration, never claims another ticket.
            if row["phase"] not in ("linked", "healthy") or row["host_key"] != data.get("host_key"):
                raise PermissionError
            return dict(ok=True, instance=uid)
        if op in ("sources", "sources-applied"):
            return sync_sources(db, row, app, data)
        if op in ("check-remove", "removed"):
            if (
                row["phase"] != "linked"
                or app["phase"] != "disabled"
                or rollout.watermark() != current["revision"]
            ):
                raise ValueError("请先在门户停用并等待策略生效")
        elif row["phase"] in PENDING and op == "healthy":
            health(db, row, app, data, ip)
        elif row["phase"] in PENDING and op == "failed":
            db.execute(
                "UPDATE toolkit_admission SET phase='failed',detail=%s,updated=now() WHERE instance=%s",
                (FAILURES[data["detail"]], uid),
            )
        else:
            raise PermissionError
    if op == "removed":
        # Console serializes this with admin mutations. Publish revocation together with rekey.
        modules.manage(
            dict(op="detach", instance=uid, revision=current["revision"]), current, row["actor"], commit
        )
    return dict(ok=True)
