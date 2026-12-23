"""Per-node immutable SSH snapshot, including public keys and stable directory IDs."""

import json, hashlib


def fingerprint(bundle):
    return hashlib.sha256(
        json.dumps(bundle, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def publish(policy, users, nodes, gids, run):
    import storage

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
            proofs[node] = fingerprint(bundle)
            db.execute(
                """INSERT INTO node_replica VALUES(%s,%s,%s,%s) ON CONFLICT(node) DO UPDATE SET revision=excluded.revision,generation=excluded.generation,payload=excluded.payload WHERE (node_replica.revision,node_replica.generation)<(excluded.revision,excluded.generation)""",
                (node, policy["revision"], run, json.dumps(bundle)),
            )
    return proofs
