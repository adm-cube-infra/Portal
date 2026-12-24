"""Portal registration, one-use node enrollment and durable transitions."""

import secrets, hashlib, re, ipaddress, json, time, hmac, base64
from pathlib import Path
import storage, engine
from psycopg.types.json import Jsonb


def digest(v):
    return hashlib.sha256(v.encode()).hexdigest()


def change(db, node, phase, actor, detail=""):
    db.execute(
        "UPDATE enrolled SET phase=%s,updated=now(),operator=%s,detail=%s,epoch=epoch+1 WHERE id=%s",
        (phase, actor, detail, node),
    )
    db.execute(
        "INSERT INTO enrollment_events(node,actor,phase,detail) VALUES(%s,%s,%s,%s)",
        (node, actor, phase, detail),
    )


def resume_phase(detail):
    origin = detail.partition(" / ")[0]
    return (
        origin
        if origin
        in {
            "enable",
            "disable",
            "maintain",
            "detaching",
            "rotate",
            "publish",
            "unpublish",
        }
        else "claimed"
    )


# A ticket expires without a background job. Its claim and every administrative
# transition share the transaction lock, including the check after lock acquisition.
CANCELLABLE = {
    "ticket",
    "claimed",
    "prepared",
    "installing",
    "verifying",
    "ready",
    "failed",
    "cancel_failed",
}
JOIN_PHASES = {
    "cancelling",
    "cancel_failed",
    "claimed",
    "prepared",
    "installing",
    "verifying",
    "ready",
    "enable",
    "rotate", "relocate",
    "update",
    "publish",
}
JOIN_OPS = {"register", "ticket", "retry", "enable", "rotate", "relocate", "update", "publish"}


def occupying(items):
    return next(
        (
            x["id"]
            for x in items
            if x["phase"] in JOIN_PHASES or (x["phase"] == "ticket" and x["valid"])
        ),
        None,
    )


def check_slot(db, node):
    owner = occupying(
        db.execute("SELECT id,phase,expiry>clock_timestamp() valid FROM enrolled")
    )
    if owner and owner != node:
        raise ValueError(f"{owner} 正在接入，请先完成该节点。")


def finish_cancel(db, node, actor, origin):
    if origin not in ("cancelled", "detached", "archived"):
        raise ValueError("接入前状态无效")
    db.execute("UPDATE enrolled SET join_origin=NULL WHERE id=%s", (node,))
    change(db, node, origin, actor, "已取消本次接入")


def admin(data, actor, config):
    op = data.get("op", "list")
    with storage.connect(named=True) as db:
        if op == "list":
            items = list(
                db.execute(
                    """SELECT id,host(ip) ip,phase,join_origin,wan,public_keys->>'host' host_key,app->>'dns' dns,app->>'title' title,detail,operator,revision,epoch,to_char(updated,'YYYY-MM-DD HH24:MI:SS') updated,expiry>now() valid FROM enrolled ORDER BY length(id), id"""
                )
            )
            for item in items:
                key = item.pop("host_key")
                if key:
                    blob = base64.b64decode(key.split()[1], validate=True)
                    digest_bytes = hashlib.sha256(blob).digest()
                    item["hostFingerprint"] = "SHA256:" + base64.b64encode(digest_bytes).decode().rstrip("=")
                item["canCancel"] = (
                    bool(item.pop("join_origin")) and item["phase"] in CANCELLABLE
                )
            events = list(
                db.execute(
                    "SELECT node,actor,phase,detail,to_char(at,'MM-DD HH24:MI:SS') stamp FROM enrollment_events ORDER BY seq DESC LIMIT 18"
                )
            )
            return dict(
                items=items,
                events=events,
                occupant=occupying(items),
                joinOps=sorted(JOIN_OPS),
            )
        db.execute("SELECT pg_advisory_xact_lock(71932,11)")
        if op in JOIN_OPS:
            check_slot(db, None if op == "register" else data["id"])
        if op == "register":
            ip = str(ipaddress.IPv4Address(data["ip"]))
            title = data["title"].strip()
            network = ipaddress.ip_network("192.0.2.0/24")
            address = ipaddress.ip_address(ip)
            if (
                address not in network
                or address in (network.network_address, network.broadcast_address)
                or ip in engine.NODES.values()
                or not re.fullmatch(r"[\w .()-]{1,32}", title)
            ):
                raise ValueError("请填写未使用的实验网地址和有效节点名称。")
            if db.execute(
                "SELECT 1 FROM enrolled WHERE ip=%s OR app->>'title'=%s", (ip, title)
            ).fetchone():
                raise ValueError("节点已登记。")
            n = next(
                (
                    i
                    for i in range(1, 600)
                    if "c" + str(i) not in engine.BY_ID
                    and all(a.get("dns") != "server" + str(i) for a in engine.APPS)
                    and not set(engine.GIDS.values()).intersection(
                        32000 + i * 50 + j for j in (0, 10, 20, 30, 40)
                    )
                    and not db.execute(
                        "SELECT 1 FROM enrolled WHERE id=%s", ("c" + str(i),)
                    ).fetchone()
                ),
                None,
            )
            if n is None:
                raise ValueError("没有可用的节点编号或组号。")
            node = "c" + str(n)
            app = dict(
                id=node,
                title=title,
                host=ip,
                gid=32000 + n * 50,
                instance=str(__import__("uuid").uuid4()),
                kind="compute",
                watch=str(n),
                dns="server" + str(n),
                externalMode="separate",
                registered=True,
            )
            db.execute(
                "INSERT INTO enrolled(id,ip,app,phase,operator) VALUES (%s,%s,%s,'new',%s)",
                (node, ip, Jsonb(app), actor),
            )
        else:
            node = data["id"]
            row = db.execute(
                "SELECT * FROM enrolled WHERE id=%s FOR UPDATE", (node,)
            ).fetchone()
            if not row or row["epoch"] != data["epoch"]:
                raise ValueError("状态已更新，请刷新。")
            allowed = {
                "ticket": {
                    "new",
                    "ticket",
                    "failed",
                    "detached",
                    "archived",
                    "cancelled",
                },
                "retry": {"failed"},
                "cancel": CANCELLABLE if row["join_origin"] else set(),
                "enable": {"ready", "maintenance", "disabled"},
                "disable": {"active", "maintenance", "ready"},
                "maintain": {"active"},
                "detach": {"disabled"},
                "archive": {"detached"},
                "rotate": {"maintenance"},
                "relocate": {"maintenance"} if not row["wan"] else set(),
                "publish": {"active"} if not row["wan"] else set(),
                "unpublish": {"active", "maintenance", "disabled"}
                if row["wan"]
                else set(),
                "update": {"maintenance"},
            }
            if (
                op == "ticket"
                and row["phase"] == "failed"
                and resume_phase(row["detail"]) != "claimed"
            ):
                raise ValueError("请先重试未完成的管理操作。")
            if (
                op == "unpublish"
                and row["wan"]
                and (
                    row["phase"] == "publish"
                    or (
                        row["phase"] == "failed"
                        and resume_phase(row["detail"]) == "publish"
                    )
                )
            ):
                allowed["unpublish"].add(row["phase"])
            if row["phase"] not in allowed.get(op, set()):
                raise PermissionError()
        if op == "relocate":
            ip = ipaddress.IPv4Address(data["ip"])
            network = ipaddress.ip_network("192.0.2.0/24")
            dns = data["dns"]
            if (ip not in network or ip in (network.network_address,network.broadcast_address)
                or str(ip)==engine.NODES["m"]
                or not re.fullmatch("[a-z][a-z0-9-]{0,38}[a-z0-9]|[a-z]",dns)
                or dns in {"portal","id","management"}
                or any(a["id"]!=node and a.get("dns",a["id"])==dns for a in engine.APPS)
                or db.execute("SELECT 1 FROM enrolled WHERE id<>%s AND (ip=%s OR app->>'dns'=%s)",(node,str(ip),dns)).fetchone()):
                raise ValueError("内网 IP 或主机名无效或已使用")
            if row["app"]["host"]==str(ip) and dns==row["app"]["dns"]:
                raise ValueError("地址没有变化")
            change(db,node,op,actor,json.dumps(dict(host=str(ip),dns=dns)))
            return {}
        if op == "cancel":
            if row["phase"] != "ticket":
                check_slot(db, node)
            # Revoke admission in the same transaction. No RPC to the joining host.
            db.execute(
                """UPDATE enrolled SET ticket=NULL,expiry=NULL,client=NULL,
                          public_keys=NULL,collector=NULL WHERE id=%s""",
                (node,),
            )
            if row["phase"] == "ticket":
                finish_cancel(db, node, actor, row["join_origin"])
            else:
                change(
                    db, node, "cancelling", actor, "已撤销节点凭据，正在清理管理端配置"
                )
            return {}
        if op in ("register", "ticket"):
            token = secrets.token_urlsafe(32)
            db.execute(
                """UPDATE enrolled SET join_origin=COALESCE(join_origin,
                   CASE WHEN phase IN ('archived','detached') THEN phase ELSE 'cancelled' END),
                   ticket=%s,expiry=now()+interval '20 min',client=NULL,public_keys=NULL WHERE id=%s""",
                (digest(token), node),
            )
            change(db, node, "ticket", actor)
            return dict(id=node, token=token)
        if op in ("enable", "disable"):
            db.execute("UPDATE enrolled SET join_origin=NULL WHERE id=%s", (node,))
        if op in ("enable", "disable", "maintain", "publish", "unpublish"):
            import operations, rollout

            if operations.records(True) or rollout.watermark() != config["revision"]:
                raise ValueError("等待上一版策略生效。")
            ident = secrets.token_hex(16)
            rev = config["revision"] + 1
            config.pop("approved", None)
            if op in ("publish", "unpublish"):
                config.setdefault("node_public", {})[node] = op == "publish"
                if op == "publish" and config["modes"][node] == "off":
                    config["modes"][node] = "separate"
                db.execute(
                    "UPDATE enrolled SET origin=%s,wan=%s WHERE id=%s",
                    (
                        row["origin"]
                        if row["phase"] in ("publish", "failed")
                        else row["phase"],
                        op == "publish",
                        node,
                    ),
                )
            else:
                config.setdefault("node_states", {})[node] = op == "enable"
                if op == "disable" and row["wan"]:
                    config.setdefault("node_public", {})[node] = False
                    db.execute("UPDATE enrolled SET wan=false WHERE id=%s", (node,))
            config.update(
                revision=rev,
                operation=ident,
                actor=actor,
                time=int(time.time()),
                scope=["*"],
            )
            config.pop("account_event", None)
            db.execute("SELECT pg_advisory_xact_lock(71932,5)")
            db.execute(
                "INSERT INTO operations(id,action,actor,subject,revision,phase,updated) VALUES(%s,%s,%s,%s,%s,'saved',%s)",
                (ident, op, actor, node, rev, int(time.time())),
            )
            db.execute("INSERT INTO revisions VALUES(%s,%s)", (rev, json.dumps(config)))
            db.execute("UPDATE enrolled SET revision=%s WHERE id=%s", (rev, node))
            change(db, node, op, actor)
            return dict(revision=rev, operation=ident)
        if op == "detach":
            db.execute(
                "UPDATE enrolled SET client=NULL,ticket=NULL WHERE id=%s", (node,)
            )
        change(
            db,
            node,
            dict(
                detach="detaching",
                archive="archived",
                retry=resume_phase(row["detail"]),
                rotate="rotate",
                update="update",
            )[op],
            actor,
        )
        return {}


def machine(data, ip):
    op = data["op"]
    with storage.connect(named=True) as db:
        if op == "claim":
            db.execute("SELECT pg_advisory_xact_lock(71932,11)")
        row = db.execute(
            "SELECT *,expiry>clock_timestamp() valid FROM enrolled WHERE ip=%s FOR UPDATE",
            (ip,),
        ).fetchone()
        if not row:
            raise PermissionError()
        node = row["id"]
        client = digest(data["client"])
        if op == "claim":
            if (
                row["phase"] != "ticket"
                or not row["valid"]
                or not hmac.compare_digest(row["ticket"], digest(data["token"]))
            ):
                raise PermissionError()
            check_slot(db, node)
            keys = data["keys"]
            if set(keys) != {"stream", "watch", "host"} or any(
                not re.fullmatch(
                    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI[A-Za-z0-9+/]{43}", x
                )
                for x in keys.values()
            ):
                raise ValueError("公钥无效")
            if not re.fullmatch("[a-f0-9]{64}", data["client"]):
                raise ValueError()
            db.execute(
                "UPDATE enrolled SET ticket=NULL,client=%s,public_keys=%s,collector=%s WHERE id=%s",
                (client, Jsonb({k:v for k,v in keys.items() if k!="stream" or "usageGid" in row["app"]}), secrets.token_hex(32) if "usageGid" in row["app"] else None, node),
            )
            change(db, node, "claimed", row["operator"])
            return dict(id=node)
        if not row["client"] or not hmac.compare_digest(client, row["client"]):
            raise PermissionError
        if op == "fetch" and row["phase"] in (
            "prepared",
            "installing",
            "update",
        ):
            change(db, node, "installing", row["operator"])
            return dict(
                id=node,
                phase="installing",
                watch=row["app"]["watch"],
                collector=row["collector"],
                reader=(
                    Path(__import__("os").environ["CREDENTIALS_DIRECTORY"])
                    / "join-reader"
                )
                .read_text()
                .strip(),
                linkkey=(
                    Path(__import__("os").environ["CREDENTIALS_DIRECTORY"]) / "link-key"
                )
                .read_text()
                .strip(),
                hostkey=Path("/etc/ssh/ssh_host_ed25519_key.pub").read_text().strip(),
            )
        if op == "report" and row["phase"] == "installing":
            if data["step"] not in (
                "packages",
                "identity",
                "services",
                "verify",
                "rollback",
                "failed",
            ):
                raise ValueError()
            change(
                db,
                node,
                dict(verify="verifying", rollback="failed", failed="failed").get(
                    data["step"], "installing"
                ),
                row["operator"],
                data["step"],
            )
        return dict(id=node, phase=row["phase"])
