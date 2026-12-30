"""Portal certificate API. Private material is only returned for explicit audited reads."""

import datetime as dt
import hashlib
import json
import os
import socket
import subprocess
import sys
from zoneinfo import ZoneInfo
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import storage

LABELS = {
    "ca": "内部根 CA",
    "tls": "内部 HTTPS 与 LDAPS",
    "jwt": "authentik 内部 JWT",
    "oidc": "authentik 默认签名",
    "mysql-ca": "Usage MySQL CA",
    "mysql-server": "Usage MySQL 服务端",
    "mysql-client": "Usage MySQL 客户端",
}
STEPS = (180, 90, 30, 7, 1, 0)
PENDING = "phase NOT IN ('done','failed','rolled_back')"


def threshold(seconds):
    if seconds <= 0:
        return 0
    return next((d for d in STEPS if (d - 1) * 86400 < seconds <= d * 86400), None)


def request(data, actor):
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(50)
        sock.connect("/run/cube-cert.sock")
        sock.sendall(json.dumps([actor, data]).encode())
        sock.shutdown(socket.SHUT_WR)
        answer = json.load(sock.makefile())
    if "error" in answer:
        raise ValueError(answer["error"])
    return answer


def ak(ids, keys=False):
    # No ORM startup for read requests. Select only the requested columns.
    from pki import NAMES

    fields = "name,certificate_data" + (",key_data" if keys else "")
    names = ",".join("'" + NAMES[i] + "'" for i in ids)
    sql = f"SELECT json_build_array({fields}) FROM authentik_crypto_certificatekeypair WHERE name IN ({names})"
    rows = subprocess.run(
        [
            "docker",
            "compose", "-p", "auth", "exec", "-T", "postgresql",
            "sh",
            "-c",
            'exec psql -X -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -At',
        ],
        input=sql + ";\n",
        capture_output=True,
        text=True,
        timeout=10,
        check=True,
    ).stdout.splitlines()
    values = {name: pair for name, *pair in map(json.loads, rows)}
    return {i: values[NAMES[i]] for i in ids}


MYSQL = Path("/var/lib/adm-accounting/mysql")
FILES = {
    "ca": ("ca.crt", "ca.key"),
    "tls": ("tls.crt", "tls.key"),
    "mysql-ca": ("ca.pem", "ca-key.pem"),
    "mysql-server": ("server-cert.pem", "server-key.pem"),
    "mysql-client": ("client-cert.pem", "client-key.pem"),
}


def paths(i):
    from pki import BASE

    return [(MYSQL if i.startswith("mysql") else BASE) / f for f in FILES[i]]


def read(i, keys=False):
    if i not in FILES:
        return ak([i], keys)[i]
    result = []
    for f in paths(i)[: 2 if keys else 1]:
        if f.is_symlink() or not f.is_file() or f.stat().st_size > 32768:
            raise RuntimeError("invalid certificate path")
        result.append(f.read_text())
    return result


def describe(i, text):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes

    c = x509.load_pem_x509_certificate(text.encode())
    return dict(
        id=i,
        label=LABELS[i],
        issuer=c.issuer.rfc4514_string(),
        subject=c.subject.rfc4514_string(),
        start=c.not_valid_before_utc.isoformat(),
        end=c.not_valid_after_utc.isoformat(),
        fp=c.fingerprint(hashes.SHA256()).hex(),
    )


def inventory():
    import remote_mysql

    rows = []
    for i in LABELS:
        if i.startswith("mysql") and not MYSQL.exists():
            continue
        try:
            rows.append(describe(i, read(i)[0]))
        except Exception:
            rows.append(dict(id=i, label=LABELS[i], error="证书不可用"))
    return rows + remote_mysql.inventory()


def events():
    with storage.connect(named=True) as db:
        return db.execute(
            """SELECT id,actor,action,target,phase,at::text FROM cert_events
            ORDER BY id DESC LIMIT 25"""
        ).fetchall()


def busy():
    return storage.scalar(
        "SELECT EXISTS(SELECT 1 FROM cert_events WHERE " + PENDING + ")"
    )


def handle(actor, d):
    import service_keys as keys
    op = d["op"]
    if op in ("key-probe","key-install"):
        import web_trust
        return web_trust.site_keys(d)
    if op == "list":
        with storage.connect(named=True) as db:
            checks = db.execute(
                """SELECT event,target,check_name,detail FROM cert_receipt
                WHERE event=(SELECT max(id) FROM cert_events WHERE action='rotate') ORDER BY id"""
            ).fetchall()
            overlap = db.execute(
                "SELECT slug,until_at::text FROM cert_overlap WHERE until_at>now() ORDER BY slug"
            ).fetchall()
        return dict(
            items=[*inventory(),*keys.inventory()],
            events=events(),
            busy=busy(),
            checks=checks,
            overlap=overlap,
        )
    i = d["id"]
    credential = i in keys.LABELS
    if op not in ("view", "download", "rotate"):
        raise PermissionError
    remote = None
    if not credential and i not in LABELS:
        import remote_mysql
        item, remote = remote_mysql.target(i)
    if busy():
        return dict(error="请等待上一笔证书操作完成")
    if remote:
        pem = remote_mysql.public(remote)[item]
        fp = describe(item, pem)["fp"]
    else:
        fp = keys.fingerprint(keys.read(i)) if credential else describe(i, read(i)[0])["fp"]
    if d.get("fp") != fp:
        return dict(error="证书已变更，请刷新并重新确认")
    if op == "rotate":
        if i in ("ca","key-ldap","key-ssh") and storage.scalar(
            "SELECT EXISTS(SELECT 1 FROM enrolled WHERE phase NOT IN ('active','maintenance','disabled','detached','archived','cancelled','removed'))"
        ):
            return dict(error="请先完成节点接入或维护")
        action, phase = "rotate", "queued"
    else:
        if d["part"] not in (("key",) if credential else ("key","cert")):
            raise PermissionError
        action, phase = op + "-" + d["part"], "done"
    seq = storage.scalar(
        """INSERT INTO cert_events(actor,action,target,fingerprint,phase)
        VALUES(%s,%s,%s,%s,%s) RETURNING id""",
        (actor, action, i, fp, phase),
    )
    if op == "rotate":
        subprocess.run(
            ["systemctl", "start", "--no-block", "cube-cert.service"], check=True
        )
        return dict(id=seq)
    if remote:
        return dict(pem=pem if d["part"] == "cert" else remote_mysql.key(remote, item, fp))
    if credential:
        raw = keys.read(i)
        if keys.fingerprint(raw) != fp:
            raise ValueError
        return dict(pem=raw)
    from pki import unpack

    pair = read(i, True)
    unpack(pair)
    if describe(i, pair[0])["fp"] != fp:
        raise ValueError
    return dict(pem=pair[int(d["part"] == "key")])


def recipients():
    from console import get, e

    cfg = e.read()
    host = (
        "id" + os.environ["CUBE_HOST_SUFFIX"] + "." + os.environ["CUBE_INTERNAL_DOMAIN"]
    )
    page = 1
    while True:
        result = get(f"users/?page_size=100&page={page}", hostname=host)
        for u in result["results"]:
            if (
                u["is_active"]
                and u["is_superuser"]
                and e.managed_user(u)
                and (e.owner(u) or e.evaluate(cfg, e.identity(u))["iam_root"]["value"])
            ):
                yield u["uuid"], u.get("email", "")
        if page >= result["pagination"]["total_pages"]:
            return
        page += 1


def notices(rows, now):
    from email.message import EmailMessage
    import mailbox_verify as mail

    targets = None
    cfg = json.loads(mail.secret("smtp"))
    for row in rows:
        if "error" in row:
            print("Unavailable certificate", row["id"], file=sys.stderr)
            continue
        end = dt.datetime.fromisoformat(row["end"])
        day = threshold((end - now).total_seconds())
        if day is None:
            continue
        if targets is None:
            targets = list(recipients())
        for uid, email in targets:
            try:
                msg = EmailMessage()
                msg["From"] = cfg["sender"]
                msg["To"] = mail.address(email)
                label = "已过期" if not day else f"将在 {day} 天内到期"
                msg["Subject"] = f"Cube ID 内部证书 · {row['label']} {label}"
                url = (
                    "https://portal"
                    + os.environ["CUBE_HOST_SUFFIX"]
                    + "."
                    + os.environ["CUBE_INTERNAL_DOMAIN"]
                    + "/admin/#certificates"
                )
                instance = ("台账实例 " + row["instance"] + "\n") if row.get("instance") else ""
                msg.set_content(
                    f"{instance}{row['label']} {label}。\n到期时间 {end.astimezone(ZoneInfo('Asia/Shanghai')):%Y-%m-%d %H:%M CST}\n签发者 {row['issuer']}\n证书管理 {url}"
                )
                fingerprint = row["fp"]
                if row.get("instance"):
                    fingerprint = hashlib.sha256((row["id"] + ":" + fingerprint).encode()).hexdigest()
                args = (fingerprint, day, uid)
                if not storage.scalar(
                    """INSERT INTO cert_mail VALUES(%s,%s,%s,'sending',now())
                    ON CONFLICT(fingerprint,threshold,recipient) DO UPDATE SET state='sending',updated=now()
                    WHERE cert_mail.state='retry' RETURNING 1""",
                    args,
                ):
                    continue
                state = "sent"
                try:
                    mail.deliver(cfg, msg)
                except Exception:
                    state = "retry"
                    print("Delivery failed", row["id"], day, file=sys.stderr)
                storage.scalar(
                    """UPDATE cert_mail SET state=%s,updated=now()
                    WHERE fingerprint=%s AND threshold=%s AND recipient=%s RETURNING 1""",
                    (state, *args),
                )
            except Exception as err:
                print(
                    "Notice unavailable", row["id"], type(err).__name__, file=sys.stderr
                )


if __name__ == "__main__":
    sys.path.insert(0, "/root/lab/cube-sso/bootstrap")
    if sys.argv[1] == "request":
        try:
            result = handle(*json.loads(sys.stdin.buffer.read(65536)))
        except Exception as exc:
            print(type(exc).__name__, file=sys.stderr)
            result = dict(error="证书操作失败，请检查组件状态")
        print(json.dumps(result))
    elif sys.argv[1] == "work":
        from cert_rotate import work

        work()
        notices(inventory(), dt.datetime.now(dt.timezone.utc))
        work()
