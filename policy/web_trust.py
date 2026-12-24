"""Route by enrolled Web instance ID, independent of compute membership."""

from pathlib import Path
import hashlib, ipaddress, json, secrets, subprocess
import storage

CONFIG = Path("/etc/cube-policy/web-trust.json")


def receipt(seq, site, step, detail):
    storage.scalar(
        "INSERT INTO cert_receipt(event,target,check_name,detail) VALUES(%s,%s,%s,%s) RETURNING id",
        (seq, site, step, detail),
    )


def targets(apps):
    mapping = json.loads(CONFIG.read_text()) if CONFIG.exists() else {}
    result = {}
    for a in apps:
        site = a["id"]
        if site in mapping:
            host, port = mapping[site]
            result[site] = [str(ipaddress.IPv4Address(host)), int(port)]
        elif not (Path("/etc/cube-edge") / site / "config").is_file():
            raise ValueError("missing trust target")
    return result


def distribute(seq, targets, step, certs):
    digest = hashlib.sha256("".join(certs).encode()).hexdigest()
    for site, (host, port) in targets.items():
        request = dict(site=site, nonce=secrets.token_hex(24), op=step)
        command = [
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
            "UserKnownHostsFile=/etc/cube-links/web-hosts",
            "-p",
            str(port),
            "-i",
            "/etc/cube-links/web",
            "root@" + host,
            "cube-web-trust",
        ]
        try:
            result = subprocess.run(
                command,
                input=json.dumps(dict(request, certs=certs)),
                text=True,
                check=True,
                timeout=150,
                capture_output=True,
            )
            if json.loads(result.stdout) != dict(request, digest=digest):
                raise RuntimeError("Web trust receipt mismatch")
        except Exception:
            receipt(seq, site, step, "未通过")
            raise
        receipt(seq, site, step, digest)


def site_keys(d):
    import engine, modules

    cfg = engine.read()
    site = d["id"]
    app = next(x for x in cfg["modules"] if x["id"] == site and x.get("receiver"))
    if app["phase"] not in ("maintenance", "disabled"):
        raise PermissionError
    req = dict(
        site=site, instance=app["instance"], op=d["op"], nonce=secrets.token_hex(16)
    )
    expected = req["nonce"]
    if d["op"] == "key-install":
        event = cfg["module_event"]
        if (
            event["revision"] != cfg["revision"]
            or event["op"] != "rekey"
            or event["instance"] != app["instance"]
        ):
            raise PermissionError
        req["keys"] = modules.credentials(app)
        purposes = ["oidc", "bindings", "push", "slo"] + (
            ["summary"] if app["kind"] == "usage" else []
        )
        expected += (
            ":"
            + hashlib.sha256(
                "".join(modules.secret(app, k) for k in purposes).encode()
            ).hexdigest()
        )
    mapping = targets([app])
    if site in mapping:
        host, port = mapping[site]
        answer = subprocess.run(
            [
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
                "UserKnownHostsFile=/etc/cube-links/web-hosts",
                "-p",
                str(port),
                "-i",
                "/etc/cube-links/web",
                "root@" + host,
                "cube-web-trust",
            ],
            input=json.dumps(req),
            text=True,
            check=True,
            capture_output=True,
            timeout=42,
        )
        result = json.loads(answer.stdout)
    else:
        import site_keys as receiver

        result = receiver.apply(req)
    if result != expected:
        raise ValueError("invalid receipt")
    return dict(ok=True)
