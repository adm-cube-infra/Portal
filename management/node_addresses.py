"""Reconcile enrolled Compute addresses before starting the controller services."""

import ipaddress
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

POLICY = Path("/usr/local/lib/cube-policy")
LIVE = {"active", "maintenance", "disabled", "ready"}
RETIRED = {"detached", "cancelled", "archived"}
KEY = r"ssh-ed25519 [A-Za-z0-9+/]{68}"


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def address(host, port):
    return host if port == 22 else f"[{host}]:{port}"


def probe(ip, port, key):
    # DNS and the local known_hosts may still point to the previous machine.
    with tempfile.NamedTemporaryFile("w") as pins:
        pins.write(f"{address(ip, port)} {key}\n")
        pins.flush()
        response = subprocess.run(
            ["ssh", "-F", "/dev/null", "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes",
             "-o", "ConnectTimeout=6", "-o", "StrictHostKeyChecking=yes",
             "-o", "HostKeyAlgorithms=ssh-ed25519", "-o", "GlobalKnownHostsFile=/dev/null",
             "-o", "UserKnownHostsFile=" + pins.name, "-p", str(port),
             "-i", "/etc/cube-links/node", "root@" + ip, "cube-service-key"],
            input='{"op":"probe"}', text=True, capture_output=True, timeout=20, check=True,
        )
        require(response.stdout.strip() == "true", "node probe failed")


def write(path, data):
    st = path.stat() if path.exists() else None
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        tmp = Path(f.name)
        try:
            if st:
                os.fchown(f.fileno(), st.st_uid, st.st_gid)
            os.fchmod(f.fileno(), st.st_mode & 0o777 if st else 0o644)
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
            tmp.replace(path)
        finally:
            tmp.unlink(missing_ok=True)


def source(path, old, new, key):
    text = path.read_text()
    line = text.rstrip("\n")
    require(re.fullmatch(KEY, key) and "\n" not in line and
            line.endswith(" " + key) and
            any(line.startswith(f'from="{ip}",restrict,') for ip in (old, new)),
            "unexpected SSH authorization in " + str(path))
    return text.replace(f'from="{old}",', f'from="{new}",', 1)


def prepare(db, p, paths, nodes, transport):
    db.execute("SELECT pg_advisory_xact_lock(71932,11)")
    rows = {r["id"]: r for r in db.execute(
        "SELECT id, host(ip) AS ip, app, phase, public_keys, collector IS NOT NULL AS collected "
        "FROM enrolled ORDER BY id FOR UPDATE"
    )}
    require(nodes.keys() <= rows.keys(), "unknown Compute node")
    changed = {n: rows[n]["ip"] for n, ip in nodes.items() if rows[n]["ip"] != ip}
    live = {n: r for n, r in rows.items() if r["phase"] in LIVE}
    if not changed:
        return {}, {}, []
    require(changed.keys() <= live.keys(), "node is not enrolled or is busy")
    require(all(r["phase"] in LIVE | RETIRED for r in rows.values()), "finish node operations first")
    require(not db.execute("SELECT 1 FROM cert_events WHERE phase NOT IN "
                           "('done','failed','rolled_back') LIMIT 1").fetchone(),
            "finish credential rotation first")
    targets = {n: nodes.get(n, r["ip"]) for n, r in rows.items()
               if r["phase"] not in ("archived", "cancelled")}
    reserved = {a["host"] for a in p.engine.BASE if "host" in a and a["id"] not in rows}
    require(len(set(targets.values())) == len(targets) and not reserved.intersection(targets.values()),
            "occupied IP address")
    pins, remove, checks, changes = {}, set(), [], {}
    known = p.KNOWN_HOSTS
    previous = known.read_text().splitlines() if known.exists() else []
    catalog = p.policy / "registered.json"
    apps = json.loads(catalog.read_text())
    manifest = p.cluster / "applications.json"
    usage = json.loads(manifest.read_text()) if manifest.exists() else []
    usage_changed = False
    writers = []
    for node in changed:
        row = live[node]
        app, old, new = row["app"], row["ip"], targets[node]
        require(app["id"] == node and app["host"] == old, "inconsistent enrollment")
        p.check(dict(app, host=new))
        dns = p.engine.compute_dns(app)
        host = address(dns if transport == "dns" else new, p.SSH_PORT)
        key = row["public_keys"]["host"]
        require(host not in pins and re.fullmatch(KEY, key), "invalid host identity")
        pins[host] = key
        remove.update(address(x, p.SSH_PORT) for x in (old, dns, new))
        checks.append((new, p.SSH_PORT, key))
        entry, = [a for a in apps if a["id"] == node]
        require(entry["host"] in (old, new) and entry["watch"] == app["watch"] and
                entry["dns"] == app["dns"] and entry["instance"] == app["instance"] and not entry.get("retired"), "node catalog mismatch")
        entry["host"] = new
        files = paths(p, row)
        watch = files["watch"]
        changes[watch] = source(watch, old, new, row["public_keys"]["watch"])
        records = [a for a in usage if a["id"] == node]
        if records:
            record, = records
            require(record["host"] in (old, new) and record.get("instance") == app["instance"]
                    and not record.get("retired"), "Usage identity or address mismatch")
            record["host"] = new
            usage_changed = True
        if ("usageGid" in app or row["collected"] or "stream" in row["public_keys"]
                or any("usageGid" in a for a in records)
                or any(files[k].exists() for k in ("stream", "collector", "public"))):
            require(records and "usageGid" in records[0] and files["collector"].is_file(),
                    "incomplete Usage registration")
            public = row["public_keys"].get("stream")
            if files["public"].exists():
                local = " ".join(files["public"].read_text().split()[:2])
                require(public in (None, local), "Usage public key mismatch")
                public = local
            stream = files["stream"]
            changes[stream] = source(stream, old, new, public or "")
        writers.append((app, new, files["stream"] in changes))
    changes[catalog] = json.dumps(apps)
    if usage_changed:
        changes[manifest] = json.dumps(usage)
    lines = [s for s in previous if s.partition(" ")[0] not in remove]
    lines.extend(f"{name} {key}" for name, key in pins.items())
    changes[known] = "".join(line + "\n" for line in lines)
    for path in changes:
        require(path.resolve() == path, "unexpected symlink in managed paths")
    for args in checks:
        probe(*args)
    return changed, changes, writers


def reconcile(storage, p, paths, nodes, transport, trust=None):
    require(transport in ("dns", "ip") and isinstance(nodes, dict), "invalid node configuration")
    for node, ip in nodes.items():
        require(isinstance(node, str) and re.fullmatch("c[1-9][0-9]{0,2}", node)
                and isinstance(ip, str) and str(ipaddress.IPv4Address(ip)) == ip,
                "invalid Compute ID or IPv4 address")
    if not nodes:
        return {}
    before = {}
    sent = []
    try:
        with storage.connect(named=True) as db:
            changed, files, writers = prepare(db, p, paths, nodes, transport)
            if trust:
                # All new SSH host keys and writer inventories must pass before the first write.
                targets = [(trust.remote_writer(db, app, local, new=new), app, new)
                           for app, new, local in writers]
                for site, app, new in targets:
                    if site:
                        sent.append((site, app, new))  # Include a potentially lost reply.
                        trust.writer_request(site, app, "address", new=new)
            if changed:
                # The unique inet constraint is immediate. IPv4-mapped values
                # are private to this transaction while two nodes exchange IPs.
                db.execute("UPDATE enrolled SET ip=('::ffff:' || host(ip))::inet WHERE id=ANY(%s)",
                           (list(changed),))
            for node, old in changed.items():
                new = nodes[node]
                db.execute(
                    "UPDATE enrolled SET ip=%s, app=jsonb_set(app,'{host}',to_jsonb(%s::text)),"
                    "epoch=epoch+1,updated=now() WHERE id=%s", (new, new, node))
                db.execute("INSERT INTO enrollment_events(node,actor,phase,detail) "
                           "VALUES (%s,'root','address',%s)", (node, old + " -> " + new))
            for path, text in files.items():
                raw = path.read_bytes() if path.exists() else None
                if raw != text.encode():
                    before[path] = raw
                    write(path, text.encode())
        return changed
    except BaseException:
        errors = []
        for site, app, new in reversed(sent):
            try:
                trust.writer_request(site, dict(app, host=new), "address", new=app["host"])
            except Exception as exc:
                errors.append(exc)
        for path, raw in reversed(before.items()):
            try:
                if raw is None:
                    path.unlink(missing_ok=True)
                elif path.read_bytes() != raw:
                    write(path, raw)
            except Exception as exc:
                errors.append(exc)
        if errors:
            raise RuntimeError("address rollback incomplete; retry after restoring connectivity") from errors[0]
        raise


def apply(nodes, transport):
    """Apply an optional partial node map. Return the previous IPs of changed nodes."""
    if os.geteuid() != 0:
        raise PermissionError("root required")
    if str(POLICY) not in sys.path:
        sys.path.insert(0, str(POLICY))
    import node_change, provision, storage, web_trust

    return reconcile(storage, provision, node_change.paths, nodes, transport, web_trust)
