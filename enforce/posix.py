"""Project effective policy into the managed directory groups."""

import http.client
import json
import os
import ssl
from pathlib import Path

cfg = json.loads((Path(os.environ["CREDENTIALS_DIRECTORY"]) / "posix").read_text())
import sys

sys.path.insert(0, "/usr/local/lib/cube-policy")
import engine, nodeproof


def request(path, body=None):
    conn = http.client.HTTPSConnection(
        "192.0.2.229", context=ssl.create_default_context(), timeout=6
    )
    try:
        conn.request(
            "POST" if body else "GET",
            "/api/v3/core/" + path,
            json.dumps(body) if body else None,
            {
                "Authorization": "Bearer " + cfg["token"],
                "Content-Type": "application/json",
            },
        )
        res = conn.getresponse()
        if not 200 <= res.status < 300:
            raise RuntimeError((path, res.status))
        if not body:
            return json.load(res)
    finally:
        conn.close()


def records(path):
    page = 1
    while True:
        data = request(f"{path}/?page_size=200&page={page}")
        yield from data["results"]
        if page >= data["pagination"]["total_pages"]:
            break
        page += 1


graph = {x["pk"]: x for x in records("groups")}
targets = cfg["groups"]
for name, key in targets.items():
    assert graph[key]["name"] == name and not graph[key]["is_superuser"]
cfg_policy = engine.read()
for instance in cfg_policy.get("modules", []):
    names = ([instance["group"]] if instance.get("callback") or instance.get("radiusIp") else []) + (
        [instance["adminGroup"]] if instance.get("radiusIp") and instance.get("adminGroup") else []
    ) + (
        [instance["externalGroup"]] if instance.get("published") else []
    )
    for name in names:
        group = next((g for g in graph.values() if g["name"] == name), None)
        if not group and cfg_policy.get("module_event", {}).get("op") == "register" and (
            cfg_policy["module_event"].get("instance") == instance["instance"]
            and cfg_policy["module_event"].get("revision") == cfg_policy["revision"]
        ):
            # The directory transaction is still creating this group. Do not
            # acknowledge this revision until its memberships can be verified.
            print("Waiting for registered directory group", name)
            sys.exit(0)
        if not group:
            raise RuntimeError("missing managed group: " + name)
        if (
            group["is_superuser"]
            or group["attributes"].get("CUBE_INSTANCE") != instance["instance"]
            or group.get("roles")
            or group.get("parents")
        ):
            raise ValueError("unsafe instance binding")
        targets[group["name"]] = group["pk"]
assert set(targets) == set(engine.MANAGED) - engine.LOCAL_GROUPS
for u in records("users"):
    if not engine.pinned(u) and not engine.managed_user(u):
        continue
    desired = engine.memberships(engine.evaluate(cfg_policy, engine.identity(u)))
    direct = set(u["groups"])

    # Set session exceptions before changing eligibility. Remove obsolete grants before adding new ones.
    def order(name, desired=desired):
        if name.startswith("cube-keep-") or name == "cube-stop-jobs":
            return 0
        return 2 if name in desired else 1

    for name in sorted(targets, key=order):
        key = targets[name]
        if (key in direct) == (name in desired):
            continue
        action = "add_user" if name in desired else "remove_user"
        request(f"groups/{key}/{action}/", {"pk": u["pk"]})
        print("revision", cfg_policy["revision"], action, name, u["pk"])

# Read back the directory before acknowledging this exact snapshot.
rows = []
web = {}
principals = {}
for u in records("users"):
    if engine.pinned(u) or engine.managed_user(u):
        effective = engine.evaluate(cfg_policy, engine.identity(u))
        expected = engine.memberships(effective)
        if u["is_active"] and engine.managed_user(u):
            principals[str(u["pk"])] = u["uuid"]
            web[u["uuid"]] = {
                k: v["value"] for k, v in effective.items() if k in engine.ACCESS
            }
        rows.append((u, expected))
        if {name for name, key in targets.items() if key in u["groups"]} != set(
            expected
        ) - engine.LOCAL_GROUPS:
            raise RuntimeError("directory changed during projection")
import time

run = time.time_ns()
marker = Path("/var/lib/cube-roles/applied.json")
previous = json.loads(marker.read_bytes()) if marker.exists() else {}
history = engine.token_history(cfg_policy, (engine.identity(u) for u, _ in rows),
                               previous, run // 1_000_000_000)
tmp = marker.with_suffix(".tmp")
tmp.write_text(
    json.dumps(
        dict(
            revision=cfg_policy["revision"],
            run=run,
            instances=[
                {
                    **{k: a[k] for k in ("id", "instance", "kind", "receiver", "phase", "origin")},
                    "keyRef": a.get("keyRef", a["instance"]),
                    "node_uuids": {n: engine.COMPUTE[n]["instance"]
                                   for n in engine.USAGE_SCOPES.get(a["id"], {})
                                   if not engine.COMPUTE[n].get("retired")},
                    "sources": sorted(n for n in engine.USAGE_SCOPES.get(a["id"], {})
                                      if not engine.COMPUTE[n].get("retired"))
                }
                for a in cfg_policy.get("modules", [])
                if engine.needs_delivery(a,cfg_policy["revision"])
            ],
            web=web,
            token_history=history,
            principals=principals,
            proofs=nodeproof.publish(cfg_policy, rows, engine.NODES, engine.GIDS, run),
        )
    )
)
tmp.replace(marker)
