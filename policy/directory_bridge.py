"""Fixed operation over a private systemd socket. No credentials on the command line."""

from pathlib import Path
import json, subprocess, sys

sys.path.insert(0, "/usr/local/lib/cube-policy")
import engine as e

data = json.loads(sys.stdin.buffer.readline(8192))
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
elif data.get("action") == "create":
    reserved = json.loads(Path("/etc/cube-policy/reserved.json").read_text())
    if data["username"] in reserved["names"]:
        print(json.dumps({"error": "该账号已被系统保留。"}))
        sys.exit()
    data["reserved_numbers"] = reserved["numbers"]
script = Path("/usr/local/lib/cube-policy/directory_action.py").read_text()
p = subprocess.run(
    ["/usr/bin/docker", "exec", "-i", "auth-server-1", "python", "-c", script],
    input=json.dumps(data),
    capture_output=True,
    text=True,
    timeout=32,
)
if p.returncode:
    print("Directory operation failed", file=sys.stderr)
    sys.exit(1)
print(
    next(
        line.removeprefix("CUBE_RESULT ")
        for line in p.stdout.splitlines()
        if line.startswith("CUBE_RESULT ")
    )
)
