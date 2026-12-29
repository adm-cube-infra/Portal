"""Route by enrolled Web instance ID, independent of compute membership."""

from pathlib import Path
import hashlib, ipaddress, re, json, secrets, subprocess
import storage, tempfile

CONFIG = Path("/etc/cube-policy/web-trust.json")


def receipt(seq, site, step, detail):
    storage.scalar(
        "INSERT INTO cert_receipt(event,target,check_name,detail) VALUES(%s,%s,%s,%s) RETURNING id",
        (seq, site, step, detail),
    )


def admissions():
    with storage.connect() as db:
        return {site: (host, port, pin) if phase=="linked" else None
                for site,phase,host,port,pin in db.execute(
                    """SELECT i.ref,t.phase,host(t.host),t.port,t.host_key
                       FROM toolkit_admission t JOIN cube_instances i USING(instance)""")}


def destinations():
    mapping = json.loads(CONFIG.read_text()) if CONFIG.exists() else {}
    for site, endpoint in admissions().items():
        if endpoint:
            mapping[site] = endpoint
        else:
            mapping.pop(site,None)
    return mapping


def targets(apps):
    mapping = destinations()
    result = {}
    for a in apps:
        site = a["id"]
        if site in mapping:
            host, port, *pins = mapping[site]
            if not (isinstance(host, str) and len(host) <= 235 and "." in host
                    and all(re.fullmatch("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part) for part in host.split("."))
                    and type(port) is int and 1 <= port <= 65535):
                raise ValueError("invalid web SSH domain or port")
            if not re.search("[a-z]",host.rsplit(".",1)[1]):
                host = str(ipaddress.IPv4Address(host))
            result[site] = [host, port, *pins]
        elif not (Path("/etc/cube-edge") / site / "config").is_file():
            raise ValueError("missing trust target")
    return result


def invoke(target, req, timeout):
    host, port, *pins = target
    with tempfile.NamedTemporaryFile("w") as known:
        path = "/etc/cube-links/web-hosts"
        if pins:
            if len(pins)!=1 or not re.fullmatch(r"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI[A-Za-z0-9+/]{43}",pins[0]):
                raise ValueError("invalid Toolkit SSH host pin")
            name = host if port==22 else f"[{host}]:{port}"
            known.write(f"{name} {pins[0]}\n")
            known.flush()
            path = known.name
        return subprocess.run([
            "ssh", "-4", "-F", "/dev/null", "-o", "BatchMode=yes", "-o", "ConnectTimeout=6",
            "-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=yes",
            "-o", "GlobalKnownHostsFile=/dev/null", "-o", "UserKnownHostsFile="+path,
            "-p", str(port), "-i", "/etc/cube-links/toolkit-web" if pins else "/etc/cube-links/web", "root@" + host, "cube-web-trust",
        ], input=json.dumps(req), text=True, check=True, timeout=timeout, capture_output=True)


def distribute(seq, targets, step, certs):
    digest = hashlib.sha256("".join(certs).encode()).hexdigest()
    for site, target in targets.items():
        request = dict(site=site, nonce=secrets.token_hex(24), op=step)
        try:
            result = invoke(target, dict(request,certs=certs), 150)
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
    purposes = ["oidc", "bindings", "push", "slo"]
    if app["kind"] == "usage":
        purposes.append("summary")
    digest = hashlib.sha256(
        "".join(modules.secret(app, k) for k in purposes).encode()
    ).hexdigest()
    if d["op"] == "key-probe":
        req["expected"] = digest
    else:
        expected += ":" + digest
    if site_call(app, req, timeout=42) != expected:
        raise ValueError("invalid receipt")
    return dict(ok=True)


def site_call(app, req, *, timeout):
    site = app["id"]
    mapping = targets([app])
    if site in mapping:
        answer = invoke(mapping[site],req,timeout)
        result = json.loads(answer.stdout)
    else:
        if req["op"] == "mysql-cert" or req.get("action", "").startswith("writer-"):
            raise ValueError("missing remote Usage destination")
        import site_keys as receiver

        result = receiver.apply(req)
    return result

def update_usage_node(app, node, action):
    if action not in ("detach", "restore", "retire") or app["kind"] != "usage":
        raise ValueError("invalid Usage lifecycle operation")
    req = dict(site=app["id"], instance=app["instance"], op="usage-node",
               action=action, node=node["id"], node_uuid=node["instance"],
               nonce=secrets.token_hex(16))
    if site_call(app, req, timeout=150) != req["nonce"]:
        raise ValueError("invalid Usage lifecycle receipt")


def writer_request(app, node, action, **params):
    """Route only to a pinned remote Usage site. Never fall back to the local writer."""
    if app["kind"] != "usage" or action not in ("probe", "address", "set", "revert", "finish"):
        raise ValueError("invalid remote writer operation")
    req = dict(site=app["id"], instance=app["instance"], op="usage-node",
               action="writer-" + action, node=node["id"], node_uuid=node["instance"],
               params=dict(host=node["host"], **params), nonce=secrets.token_hex(16))
    result = site_call(app, req, timeout=150)
    if (not isinstance(result, dict) or result.get("nonce") != req["nonce"]
            or type(result.get("bound")) is not bool or not result["bound"] and action != "probe"):
        raise ValueError("invalid Usage writer receipt")
    return result["bound"]


def remote_writer(db, node, local, **params):
    """Find the single collector destination separately from the Web display scope."""
    mapping = destinations()
    cfg = json.loads(db.execute("SELECT payload FROM active_policy").fetchone()["payload"])
    managed = admissions()
    target = None
    for app in cfg.get("modules", []):
        if app["kind"] != "usage" or app["phase"] == "removed":
            continue
        # Toolkit collectors use independent credentials per Usage UUID.
        # Do not rotate or overwrite those as a legacy single-destination writer.
        if app["id"] in managed:
            continue
        if app["id"] not in mapping:
            if app["phase"] != "ready":
                targets([app])  # An installed local receiver must exist.
            continue
        site = {k: app[k] for k in ("id", "instance", "kind")}
        if writer_request(site, node, "probe", **params):
            if local or target:
                raise ValueError("multiple Usage collectors for one node")
            target = site
    return target
