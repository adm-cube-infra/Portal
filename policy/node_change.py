"""Maintenance-only node changes. Pin the enrolled host key even on its new address."""

import json, os, re, secrets, subprocess, tempfile
from pathlib import Path
from psycopg.types.json import Jsonb
import enroll


def rpc(p, r, op, **kw):
    ip = r["app"]["host"]
    address = ip if p.SSH_PORT == 22 else f"[{ip}]:{p.SSH_PORT}"
    with tempfile.NamedTemporaryFile("w") as f:
        f.write(address + " " + r["public_keys"]["host"] + "\n")
        f.flush()
        args = [
            "ssh",
            "-F",
            "/dev/null",
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=6",
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            "GlobalKnownHostsFile=/dev/null",
            "-o",
            "UserKnownHostsFile=" + f.name,
            "-o",
            "HostKeyAlgorithms=ssh-ed25519",
            "-p",
            str(p.SSH_PORT),
            "-i",
            "/etc/cube-links/node",
            "root@" + ip,
            "cube-service-key",
        ]
        return json.loads(
            subprocess.run(
                args,
                input=json.dumps(dict(op=op, node=r["id"], **kw)),
                text=True,
                check=True,
                capture_output=True,
                timeout=65,
            ).stdout
        )


def channels(p, r):
    n = r["app"]["watch"]
    files = {"watch": Path("/var/lib/cube-watch" + n + "/.ssh/authorized_keys")}
    secret = p.lab / r["id"] / "secrets/collector"
    if secret.exists():
        files["stream"] = Path("/home/usage" + n + "/.ssh/authorized_keys")
    result = {}
    for k, path in files.items():
        line = path.read_text().strip()
        if (
            "\n" in line
            or not line.startswith('from="' + r["app"]["host"] + '",restrict,')
            or " ssh-ed25519 " not in line
        ):
            raise ValueError("unexpected forwarding restrictions")
        result[k] = (path, line)
    return secret, result


def rotate(p, db, r):
    secret, files = channels(p, r)
    collect = secret.exists()
    node = r["id"]
    client = secrets.token_hex(32)
    data = dict(client=client, collect=collect)
    if collect:
        os.chdir(p.cluster)
        old = secret.read_text().strip()
        if not re.fullmatch("[0-9a-f]{64}", old):
            raise ValueError()
        data["collector"] = secrets.token_hex(32)

    def password(value):
        p.mysql(f"ALTER USER 'adm_collector_{node}'@'%' IDENTIFIED BY '{value}'")
        p.atomic(secret, value, 0o600)

    keys = rpc(p, r, "node-stage", **data)
    switched = False
    try:
        for k, (file, line) in files.items():
            if not re.fullmatch("ssh-ed25519 [A-Za-z0-9+/]{68}", keys[k]):
                raise ValueError()
            prefix = line.split(" ssh-ed25519 ")[0]
            p.atomic(file, prefix + " " + keys[k] + "\n")
        if collect:
            password(data["collector"])
        switched = True
        rpc(p, r, "node-switch", collect=collect)
        if collect:
            p.atomic(secret.parent.parent / "stream.pub", keys["stream"] + "\n")
        db.execute(
            "UPDATE enrolled SET public_keys=%s,client=%s,collector=%s WHERE id=%s",
            (
                Jsonb({**r["public_keys"], **keys}),
                enroll.digest(client),
                data.get("collector"),
                node,
            ),
        )
    except Exception:
        for file, line in files.values():
            p.atomic(file, line + "\n")
        if collect:
            password(old)
        if switched:
            rpc(p, r, "node-revert", collect=collect)
        rpc(p, r, "node-finish")
        raise
    rpc(p, r, "node-finish")
    return "SSH 推送与节点令牌已轮换" + (
        "，已更新采集连接与数据库凭据" if collect else ""
    )


def relocate(p, db, r):
    node = r["id"]
    old = r["app"]
    new = dict(old, **json.loads(r["detail"]))
    p.check(new)
    # This command authenticates against the original host key, not ssh-keyscan.
    if rpc(p, dict(r, app=new), "probe") is not True:
        raise ValueError("host")
    secret, files = channels(p, r)
    hosts = Path("/etc/hosts")
    marker = " # Cube enrollment " + node
    existing = hosts.read_text()
    lines = [s for s in existing.splitlines() if not s.endswith(marker)]
    if old["host"] != new["host"] and new["dns"] == old["dns"]:
        for s in lines:
            fields = s.partition("#")[0].split()
            if (
                fields
                and fields[0] == old["host"]
                and old["dns"] + p.INTERNAL_SUFFIX in fields[1:]
            ):
                raise ValueError("remove duplicate manual hosts entry first")
    name = new["dns"] + p.INTERNAL_SUFFIX
    if any(
        name in s.partition("#")[0].split()[1:] and s.split()[0] != new["host"]
        for s in lines
    ):
        raise ValueError("hosts conflict")
    lines.append(new["host"] + " " + name + marker)
    targets = {
        file: line.replace('from="' + old["host"] + '"', 'from="' + new["host"] + '"')
        + "\n"
        for file, line in files.values()
    }
    if secret.exists():
        manifest = p.cluster / "applications.json"
        rows = json.loads(manifest.read_text())
        target = next(x for x in rows if x["id"] == node)
        target["host"] = new["host"]
        targets[manifest] = json.dumps(rows)
    targets[hosts] = "\n".join(lines) + "\n"
    before = {path: path.read_text() for path in targets}
    for path in (p.policy / "registered.json", Path("/etc/cube-links/known_hosts")):
        before[path] = path.read_text()
    try:
        with db.transaction():
            db.execute(
                "UPDATE enrolled SET app=%s,ip=%s WHERE id=%s",
                (Jsonb(new), new["host"], node),
            )
            for path, content in targets.items():
                p.atomic(path, content)
            p.pin_host(old["host"])
            p.pin_host(new["host"], r["public_keys"]["host"])
            p.publish(db, False)
    except Exception:
        for file, value in before.items():
            p.atomic(file, value)
        p.run("systemctl", "restart", "cube-policy", "cube-check", "cube-push")
        raise
    return old["host"] + " → " + new["host"] + " · " + name + " · SSH 主机密钥一致"
