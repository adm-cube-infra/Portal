"""Rotate maintenance-mode node credentials using the enrolled host key."""

import hashlib, json, os, re, secrets, subprocess, tempfile
from pathlib import Path

import engine
import web_trust


def rpc(p, r, op, **kw):
    host = engine.compute_host(r["app"])
    address = host if p.SSH_PORT == 22 else f"[{host}]:{p.SSH_PORT}"
    with tempfile.NamedTemporaryFile("w") as f:
        f.write(address + " " + r["public_keys"]["host"] + "\n")
        f.flush()
        args = [
            "ssh", "-4",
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
            "root@" + host,
            "cube-service-key",
        ]
        return json.loads(
            subprocess.run(
                args,
                input=json.dumps(dict(op=op, node=r["id"], instance=r["app"]["instance"], **kw)),
                text=True,
                check=True,
                capture_output=True,
                timeout=65,
            ).stdout
        )


def confirm(p, r, op, **kwargs):
    if rpc(p, r, op, **kwargs) is not True:
        raise ValueError("unexpected node response")


def paths(p, r):
    n = r["app"]["watch"]
    return {
        "watch": Path("/var/lib/cube-watch" + n + "/.ssh/authorized_keys"),
        "stream": Path("/home/usage" + n + "/.ssh/authorized_keys"),
        "collector": p.lab / r["id"] / "secrets/collector",
        "public": p.lab / r["id"] / "stream.pub",
    }


def channels(p, r):
    files = paths(p, r)
    manifest = p.cluster / "applications.json"
    rows = json.loads(manifest.read_text()) if manifest.exists() else []
    matched = [x for x in rows if x["id"] == r["id"] and "usageGid" in x]
    # Usage may have been installed independently after Compute enrollment.
    collect = bool(
        matched or "usageGid" in r["app"] or r.get("collector") is not None
        or "stream" in r["public_keys"]
        or any(files[k].exists() for k in ("stream", "collector", "public"))
    )
    if collect:
        if (len(matched) != 1 or matched[0]["host"] != r["app"]["host"]
                or matched[0].get("instance") != r["app"]["instance"]
                or matched[0].get("retired")):
            raise ValueError("collector inventory mismatch")
        p.verify_usage(r["id"], r["app"]["instance"])
        old = files["collector"].read_text().strip()
        if not re.fullmatch("[0-9a-f]{64}", old) or r.get("collector") not in (None, old):
            raise ValueError("collector credential mismatch")
    result = {}
    for k in (("watch", "stream") if collect else ("watch",)):
        path = files[k]
        line = path.read_text().strip()
        if (
            "\n" in line
            or not line.startswith('from="' + r["app"]["host"] + '",restrict,')
            or " ssh-ed25519 " not in line
        ):
            raise ValueError("unexpected forwarding restrictions")
        result[k] = (path, line)
    if collect and files["public"].exists():
        public = " ".join(files["public"].read_text().split()[:2])
        if not public or not result["stream"][1].endswith(" " + public):
            raise ValueError("stream key mismatch")
    return files["collector"], result


def password(p, node, value):
    if not re.fullmatch("[0-9a-f]{64}", value):
        raise ValueError("invalid collector")
    os.chdir(p.cluster)
    p.mysql(f"ALTER USER 'adm_collector_{node}'@'%' IDENTIFIED BY '{value}'")


def restore(p, r, journal):
    record = json.loads(journal.read_text())
    args = record["args"]
    if record.get("instance") != r["app"]["instance"] or record["host"] != r["public_keys"]["host"]:
        raise ValueError("host key changed")
    remote_error = None
    if record["changing"]:
        files = paths(p, r)
        if record.get("remote"):
            try:
                web_trust.writer_request(record["remote"], r["app"], "revert", tx=args["tx"])
            except Exception as exc:
                # Restore the management channel even if the Usage host is offline.
                remote_error = exc
        elif args["collect"]:
            p.verify_usage(r["id"], r["app"]["instance"])
            password(p, r["id"], record["before"]["collector"].strip())
        for name, content in record["before"].items():
            if content is None:
                files[name].unlink(missing_ok=True)
            else:
                p.atomic(files[name], content, 0o600 if name == "collector" else 0o644)
    confirm(p, r, "node-revert", **args)
    if remote_error:
        raise remote_error  # Keep both journals until every participant confirms.
    confirm(p, r, "node-finish", **args)
    journal.unlink()


def rotate(p, db, r):
    node = r["id"]
    journal = p.lab / ("rotate-" + node + ".json")
    # A committed marker is visible only on the next worker invocation.
    if r["detail"].startswith("finish:"):
        _, tx, flag = r["detail"].split(":")
        collect = flag == "1"
        if journal.exists():
            record = json.loads(journal.read_text())
            if (record["args"] != dict(tx=tx, collect=collect)
                    or record["instance"] != r["app"]["instance"]
                    or record["host"] != r["public_keys"]["host"]):
                raise ValueError("rotation journal conflict")
            if record.get("remote"):
                web_trust.writer_request(record["remote"], r["app"], "finish", tx=tx)
        confirm(p, r, "node-finish", tx=tx, collect=collect)
        journal.unlink(missing_ok=True)
        return "SSH 推送与节点令牌已轮换" + (
            "，已更新采集连接与数据库凭据" if collect else ""
        )
    if journal.exists():
        restore(p, r, journal)
    secret, files = channels(p, r)
    remote = web_trust.remote_writer(db, r["app"], local="stream" in files)
    collect = "stream" in files or remote is not None
    confirm(p, r, "node-check", collect=collect)
    args = dict(tx=secrets.token_hex(16), collect=collect)
    client = secrets.token_hex(32)
    data = dict(client=client, **args)
    before = {k: file.read_text() for k, (file, _) in files.items()}
    public = secret.parent.parent / "stream.pub"
    if "stream" in files:
        before.update(collector=secret.read_text(), public=public.read_text() if public.exists() else None)
    if collect:
        data["collector"] = secrets.token_hex(32)
    record = dict(remote=remote, args=args, instance=r["app"]["instance"], before=before, host=r["public_keys"]["host"], changing=False)
    p.atomic(journal, json.dumps(record), 0o600)
    try:
        keys = rpc(p, r, "node-stage", **data)
        expected = {"watch", "stream"} if collect else {"watch"}
        if set(keys) != expected or any(
            not re.fullmatch("ssh-ed25519 [A-Za-z0-9+/]{68}", v) for v in keys.values()
        ):
            raise ValueError("unexpected staged keys")
        record["changing"] = True
        p.atomic(journal, json.dumps(record), 0o600)
        for k, (file, line) in files.items():
            prefix = line.split(" ssh-ed25519 ")[0]
            p.atomic(file, prefix + " " + keys[k] + "\n")
        if remote:
            web_trust.writer_request(remote, r["app"], "set", tx=args["tx"],
                                     stream=keys["stream"], collector=data["collector"])
        elif collect:
            password(p, node, data["collector"])
            p.atomic(secret, data["collector"], 0o600)
            p.atomic(public, keys["stream"] + "\n")
        confirm(p, r, "node-switch", **args)
        with db.transaction():
            db.execute(
                "UPDATE enrolled SET public_keys=%s::jsonb,client=%s,collector=%s,detail=%s WHERE id=%s",
                (
                    json.dumps({**r["public_keys"], **{k: keys[k] for k in files}}),
                    hashlib.sha256(client.encode()).hexdigest(),
                    None if remote else data.get("collector"),
                    "finish:" + args["tx"] + ":" + str(int(collect)),
                    node,
                ),
            )
    except Exception:
        restore(p, r, journal)
        raise
    return None
