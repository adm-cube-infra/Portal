"""Install one complete, node-specific NSS and authorization generation."""

import sys, os, fcntl, json, subprocess, re, tempfile, hashlib
from pathlib import Path

sys.path.insert(0, "/usr/local/lib/cube-node")
from nodeproof import fingerprint

node = Path("/etc/cube-node").read_text().strip()
root = Path("/var/lib/cube-replica")
base = Path("/var/lib/misc")
current = root / "active"


def run(*args):
    return subprocess.check_output(args, text=True, timeout=8)


def read():
    data = json.loads((current / "policy").read_text())
    bundle = data["bundle"]
    if bundle["node"] != node or fingerprint(bundle) != data["proof"]:
        raise ValueError("invalid policy")
    return data


def readback():
    data = read()
    for k, h in data["outputs"].items():
        if hashlib.sha256((base / k).read_bytes()).hexdigest() != h:
            raise ValueError("NSS snapshot mismatch")
    return data["proof"]


def render(bundle):
    users = bundle["users"]
    overrides = {
        a[0].split("@")[0]: a
        for a in (s.split(":") for s in run("sss_override", "user-find").splitlines())
    }
    groups = dict(bundle["groups"])
    groups.update({"cube-compute": 31000, "cube-compute-admins": 31001, "sudo": 27})
    members = {k: [] for k in groups}
    occupied = {
        int(s.split(":")[2]) for s in Path("/etc/passwd").read_text().splitlines()
    }
    names = {s.split(":")[0] for s in Path("/etc/passwd").read_text().splitlines()}
    local = {
        int(s.split(":")[2]): s.split(":")[0]
        for s in Path("/etc/group").read_text().splitlines()
    }
    passwd = []
    for name, u in sorted(users.items()):
        if name in names or not re.fullmatch("[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}", name):
            raise ValueError("local login collision " + name)
        override = overrides.get(name, [""] * 8)
        uid, gid = int(override[2] or u["uid"]), int(override[3] or u["gid"])
        home = override[5] or "/home/" + name
        if (
            min(uid, gid) < 1000
            or uid in occupied
            or not re.fullmatch(r"/[A-Za-z0-9._/-]+", home)
        ):
            raise ValueError("invalid UID or path " + name)
        occupied.add(uid)
        passwd.append(f"{name}:*:{uid}:{gid}:{name}:{home}:/bin/bash")
        if gid not in local:
            groups["primary-" + name] = gid
            members["primary-" + name] = []
        elif not override[3]:
            raise ValueError("local group collision " + name)
        if not u["active"] or "cube-ssh-" + node not in u["groups"]:
            continue
        for group in u["groups"]:
            if group in members:
                members[group].append(name)
        members["cube-compute"].append(name)
        if node != "m" and "cube-sudo-" + node in u["groups"]:
            members["cube-compute-admins"].append(name)
        if ("cube-sudo-m" if node == "m" else "cube-full-" + node) in u["groups"]:
            members["sudo"].append(name)
    if len(set(groups.values())) != len(groups) or not passwd:
        raise ValueError("ambiguous NSS map")
    for name, gid in groups.items():
        if name != "sudo" and (name in local.values() or gid in local):
            raise ValueError("group collision " + name)
    return dict(
        passwd=passwd,
        group=[f"{n}:*:{g}:" + ",".join(members[n]) for n, g in groups.items()],
    )


def synchronize(*, local=False):
    from connections import api

    root.mkdir(mode=0o755, exist_ok=True)
    # NSS must traverse the directory after sshd drops privileges. Policy stays 0600.
    root.chmod(0o711)
    with (root / "lock").open("a") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        data = read() if local else api("snapshot")
        bundle = data["bundle"]
        if bundle["node"] != node:
            raise ValueError("wrong node")
        proof = fingerprint(bundle)
        previous = read() if current.exists() else None
        if previous and (bundle["revision"], data["generation"]) < (
            previous["bundle"]["revision"],
            previous["generation"],
        ):
            raise ValueError("older snapshot")
        lines = render(bundle)
        source = fingerprint(lines)
        if previous and previous["proof"] == proof and previous["source"] == source:
            return readback()
        folder = Path(tempfile.mkdtemp(dir=root))
        outputs = {}
        for table, records in lines.items():
            raw = ""
            for i, line in enumerate(records):
                name, _, number, *_ = line.split(":")
                raw += f"0{i} {line}\n.{name} {line}\n={number} {line}\n"
            path = folder / (table + ".db")
            subprocess.run(
                ["makedb", "--quiet", "-o", str(path), "-"],
                input=raw,
                text=True,
                check=True,
                timeout=10,
            )
            path.chmod(0o644)
            outputs[path.name] = hashlib.sha256(path.read_bytes()).hexdigest()
        data.update(proof=proof, source=source, outputs=outputs)
        policy = folder / "policy"
        policy.write_text(json.dumps(data))
        policy.chmod(0o600)
        folder.chmod(0o755)
        for k in outputs:
            dst = base / k
            if dst.is_symlink() and dst.readlink() == current / k:
                continue
            if dst.exists() or dst.is_symlink():
                raise RuntimeError("occupied NSS DB")
            dst.symlink_to(current / k)
        tmp = root / "pending"
        tmp.unlink(missing_ok=True)
        tmp.symlink_to(folder)
        old = current.resolve() if current.exists() else None
        tmp.replace(current)
        if old and old.parent == root:
            for name in ("policy", "group.db", "passwd.db"):
                (old / name).unlink(missing_ok=True)
            old.rmdir()
        return readback()


if __name__ == "__main__":
    print(synchronize(local=sys.argv[1:] == ["--refresh-local"]))
