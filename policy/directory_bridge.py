"""Fixed operation over a private systemd socket. No credentials on the command line."""

from pathlib import Path
import json, subprocess, sys

sys.path.insert(0, "/usr/local/lib/cube-policy")
import engine as e

data = json.loads(sys.stdin.buffer.readline(8192))
if data.get("action") == "recent-logins":
    from summary import recent_logins

    print(json.dumps({"events": recent_logins(data["subject"])}))
    sys.exit()
data["pinned"] = e.OWNER
data["protected_groups"] = [e.TARGETS[k] for k in e.PROTECTED]
if data.get("action") == "sync-native":
    # Only read the current policy locally. Never trust a caller-supplied member list.

    cfg = e.read()
    data = dict(
        action="sync-native",
        group=Path("/etc/cube-policy/native-group").read_text().strip(),
        members=[
            uid
            for uid in cfg["users"]
            if uid != e.OWNER and e.root_grants(cfg, uid)["iam_root"]["value"]
        ],
    )
elif data.get("action") == "retired-modules":
    # Only persisted tombstones can trigger directory removal.
    cfg = e.read()
    data = {
        "action": "retired-modules",
        "items": [
            {k: app[k] for k in ("id", "group", "instance")}
            for app in cfg.get("modules", [])
            if app["phase"] == "removed" and app.get("callback")
        ],
    }
elif data.get("action") == "sync-external":
    cfg = e.read()
    if cfg["revision"] != data["revision"] or set(data["members"]) != set(
        cfg.get("node_public", {})
    ):
        sys.exit(1)
    for node, ids in data["members"].items():
        if not e.COMPUTE[node].get("registered"):
            sys.exit(1)
        for uid in ids:
            if not e.evaluate(
                cfg, dict(uuid=uid, owner=uid == e.OWNER, posix=True, is_active=True)
            )[e.EXTERNAL[node]]["value"]:
                sys.exit(1)
    # Existing directory-backed groups and claims continue through the POSIX projector.
    data["members"] = {
        n: v
        for n, v in data["members"].items()
        if not e.COMPUTE[n].get("directoryGroups")
    }
    data["enabled"] = {n: cfg["node_public"][n] for n in data["members"]}
elif data.get("action") == "module":
    if data["app"] not in e.read().get("modules", []):
        raise PermissionError()
elif data.get("action") == "create":
    reserved = json.loads(Path("/etc/cube-policy/reserved.json").read_text())
    if not e.valid_username(data["username"]) or data["username"].casefold() in {
        value.casefold() for value in reserved["names"]
    }:
        print(json.dumps({"error": "该账号已被系统保留。"}))
        sys.exit()
    data["reserved_numbers"] = reserved["numbers"]
script = Path("/usr/local/lib/cube-policy/directory_action.py").read_text()
radius = data.get("action") == "module" and data.get("app", {}).get("radiusIp")
if radius or data.get("action") == "radius-ready":
    sys.path.insert(0, "/usr/local/lib/cube-bmc")
    import runtime as bmc_runtime
    if not radius:
        print(json.dumps({"ok": bmc_runtime.ready()}))
        sys.exit()
    cfg = e.read()
    app = data["app"]
    if app not in cfg.get("modules", []) or app["kind"] != "bmc":
        sys.exit(1)
    data["outpost"] = json.loads(Path("/etc/cube-policy/bmc.json").read_text())["outpost"]
    script = Path("/usr/local/lib/cube-bmc/directory.py").read_text() + "\n" + script
p = subprocess.run(
    ["/usr/bin/docker", "compose", "-p", "auth", "exec", "-T", "server", "python", "-c", script],
    input=json.dumps(data),
    capture_output=True,
    text=True,
    timeout=32,
)
if p.returncode:
    print("Directory operation failed", file=sys.stderr)
    sys.exit(1)
response = (
    next(
        line.removeprefix("CUBE_RESULT ")
        for line in p.stdout.splitlines()
        if line.startswith("CUBE_RESULT ")
    )
)

if radius and json.loads(response).get("ok"):
    bmc_runtime.reconcile(any(a.get("radiusIp") and a["phase"] != "removed"
                              for a in cfg.get("modules", [])))
print(response)
