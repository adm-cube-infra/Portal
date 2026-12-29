"""Per-node immutable SSH snapshot, including public keys and stable directory IDs."""

import json, hashlib


def fingerprint(bundle):
    return hashlib.sha256(
        json.dumps(bundle, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def publish(policy, users, nodes, gids, run):
    import storage, engine

    proofs = {}
    with storage.connect() as db:
        keys = {}
        for uid, body in db.execute("SELECT subject,body FROM keys ORDER BY body"):
            keys.setdefault(uid, []).append(body)
        for node in nodes:
            groups = {
                f"cube-{role}-{node}": gids[f"cube-{role}-{node}"]
                for role in ("ssh", "external", "sudo")
            }
            if node != "m":
                groups["cube-full-" + node] = gids["cube-full-" + node]
            relevant = set(groups) | {
                "cube-keep-ssh",
                "cube-keep-root",
                "cube-keep-disabled",
                "cube-stop-jobs",
            }
            records = {}
            for u, expected in users:
                attrs = u["attributes"]
                name = u["username"]
                posix = all(
                    str(attrs.get(x, "")).isdigit() and 1000 <= int(attrs[x]) < 2**31
                    for x in ("uidNumber", "gidNumber")
                )
                if not posix:
                    continue
                allowed = u["is_active"] and "cube-ssh-" + node in expected
                records[name] = dict(
                    subject=u["uuid"],
                    active=u["is_active"],
                    groups=sorted(relevant.intersection(expected)),
                    uid=int(attrs["uidNumber"]),
                    gid=int(attrs["gidNumber"]),
                    keys=keys.get(u["uuid"], []) if allowed else [],
                )
            bundle = dict(
                node=node, revision=policy["revision"], groups=groups, users=records
            )
            if node != "m":
                bundle["instance"] = engine.COMPUTE[node]["instance"]
            proofs[node] = fingerprint(bundle)
            db.execute(
                """INSERT INTO node_replica VALUES(%s,%s,%s,%s) ON CONFLICT(node) DO UPDATE SET revision=excluded.revision,generation=excluded.generation,payload=excluded.payload WHERE (node_replica.revision,node_replica.generation)<(excluded.revision,excluded.generation)""",
                (node, policy["revision"], run, json.dumps(bundle)),
            )
    return proofs


def home_ok(home, uid):
    """Check local mounts before adopting an existing home or starting a session."""
    from pathlib import Path
    import re

    path = Path(home)
    if not re.fullmatch(r"/[A-Za-z0-9._/-]+", home) or str(path) != home:
        return False
    try:
        if path.resolve(strict=True) != path or not path.is_dir():
            return False
        info = path.stat()
        if info.st_uid != int(uid) or not info.st_mode & 0o100:
            return False
        # A missing data mount must not turn its underlying directory into HOME.
        mounted = {line.split()[4] for line in Path("/proc/self/mountinfo").read_text().splitlines()}
        for line in Path("/etc/fstab").read_text().splitlines():
            item = line.partition("#")[0].split()
            if len(item) < 3 or not item[1].startswith("/") or item[2] == "swap":
                continue
            mount = Path(item[1])
            if mount == path or mount in path.parents:
                if str(mount) not in mounted:
                    return False
        return True
    except (OSError, RuntimeError):
        return False


def verify_overrides(root, instance, overrides, users):
    """Only consume mappings belonging to this node. Leave unrelated entries alone."""
    expected = {}
    managed = set()
    bound = set()
    empty_shell = set()
    for path in root.glob("*.json"):
        r = json.loads(path.read_text())
        if r.get("instance") != instance:
            raise ValueError("wrong account binding UUID")
        name = r["name"]
        managed.add(name)
        if r["state"] == "bound":
            if name in bound:
                raise ValueError("duplicate bound Cube ID")
            bound.add(name)
            if r.get("shell") == "":
                empty_shell.add(name)
            expected[name] = (r["uid"], r["gid"], r["home"], r.get("shell", ""))
        elif name == r["local"] and name not in expected:
            expected[name] = (*r["base"], "/home/cube-" + name + "-" + r["base"][0], "")
    pending = root / "undo"
    changing = None
    if pending.exists():
        journal = json.loads(pending.read_text())
        if journal.get("instance") != instance:
            raise ValueError("wrong binding transaction UUID")
        changing = journal["name"]
        if not journal.get("rolling_back"):
            empty_shell.discard(changing)
            if journal.get("op") == "bind" and journal.get("shell") == "":
                empty_shell.add(changing)
    legacy = root / "legacy-overrides"
    if legacy.exists():
        saved = json.loads(legacy.read_text())
        if saved.get("instance") != instance:
            raise ValueError("wrong adopted mapping UUID")
        for name, row in saved["overrides"].items():
            if name not in managed:
                expected[name] = (row[2], row[3], row[5], row[6])
    for name in users:
        if name == changing:
            continue
        if name not in overrides:
            if name in bound:
                raise ValueError("missing Cube ID override")
            continue
        fields = overrides[name]
        if expected.get(name) != (fields[2], fields[3], fields[5], fields[6]):
            raise ValueError("unverified Cube ID override")
    return empty_shell
