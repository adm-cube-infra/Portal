"""Fixed receiver operation for one root-enrolled compose deployment."""

import hashlib, json, os, re, subprocess, tempfile
from pathlib import Path

ROOT = Path("/etc/cube-edge")
PROC = Path("/proc")
TOKEN = r"[a-f0-9]{64}"


def replace(path, data):
    stat = path.stat()
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        os.fchown(f.fileno(), stat.st_uid, stat.st_gid)
        os.fchmod(f.fileno(), stat.st_mode & 0o777)
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    Path(f.name).replace(path)


def require(ok):
    if not ok:
        raise ValueError("site credential or deployment mismatch")


def credentials(data, site, instance, kind):
    receiver = data["receiver"]
    require(data["client_id"] == site and data["instance"] == instance)
    require(receiver["instance"] == instance and receiver["site"] == site and set(receiver["clients"]) == {kind})
    keys = dict(oidc=data["client_secret"], binding=data["binding_token"],
                push=receiver["push"], slo=receiver["clients"][kind])
    if kind == "usage":
        keys["summary"] = data["summary_token"]
    require(all(re.fullmatch(TOKEN, v) for v in keys.values()))
    require(len(set(keys.values())) == len(keys))
    return keys


def digest(keys):
    return hashlib.sha256("".join(keys.values()).encode()).hexdigest()


def deployment(app, base, kind):
    """Describe only the credentials managed by each reference deployment."""
    project = app if kind != "usage" else app.parent / "cluster"
    plain = {app / name: name for name in ("oidc", "slo")}
    env, mounts = {}, {}
    status = None
    if kind == "usage":
        plain.update({app / "summary": "summary", app / "bindings": "binding"})
        env["CUBE_SLO_TOKEN"] = "slo"
        mounts["web"] = {}
        for name, purpose in (("oidc", "oidc"), ("iam-summary", "summary"), ("iam-bindings", "binding")):
            live = app.parent / "unified/secrets" / name
            plain[project / "secrets" / name] = plain[live] = purpose
            mounts["web"]["/run/adm/" + name] = live
    else:
        plain[app / "binding"] = "binding"
        if kind == "ai":
            mounts["ai"] = {"/run/secrets/oidc": app / "oidc", "/run/secrets/slo": app / "slo",
                            "/etc/cube-ai.yaml": app / "config.yaml"}
        else:
            env.update(OVERLEAF_OIDC_CLIENT_SECRET="oidc", CUBE_TOKEN="slo")
            mounts["sharelatex"] = {}
            status = Path((base / "status-path").read_text().strip())
            require(status.is_absolute())
        mounts["bindings"] = {"/run/binding": app / "binding", "/run/instance_uuid": app / "instance_uuid",
                              "/run/instance_key": app / "instance_key"}
        if kind == "ai":
            mounts["ai"]["/run/secrets/instance_key"] = app / "instance_key"
    return project, plain, env, mounts, status


def apply(req):
    site = req["site"]
    require(re.fullmatch("(ai|usage|overleaf)[a-f0-9]{20}", site))
    base = ROOT / site
    app = Path((base / "app-path").read_text().strip())
    require(app.is_absolute() and app.resolve() == app and (app / "site").read_text().strip() == site)
    kind = site[:-20]
    access = app / "access.json"
    original = access.read_bytes()
    old = json.loads(original)
    before = credentials(old, site, req["instance"], kind)
    if req["op"] == "mysql-cert":
        require(kind == "usage" and not access.is_symlink())
        cfg = json.loads((base / "config").read_text())
        require(cfg["site"] == site and cfg["instance"] == req["instance"])
        import mysql_tls
        return mysql_tls.handle(app.parent / "cluster", base, req)
    if req["op"] == "usage-node":
        writer = req["action"] in ("writer-probe", "writer-address", "writer-set",
                                   "writer-revert", "writer-finish")
        require(kind == "usage" and (writer or req["action"] in ("detach", "restore", "retire")))
        require(re.fullmatch("c[1-9][0-9]{0,2}", req["node"]))
        require(re.fullmatch("[0-9a-f-]{36}", req["node_uuid"]))
        require(re.fullmatch("[0-9a-f-]{36}", req["instance"]))
        proc = subprocess.run(
            ["python3", "scripts/node_lifecycle.py", req["action"], req["node"],
             req["node_uuid"], req["instance"]],
            input=json.dumps(req["params"]).encode() if writer else None,
            cwd=app.parent / "cluster", check=True, capture_output=True, timeout=135,
        )
        if writer:
            bound = json.loads(proc.stdout)
            require(type(bound) is bool and (bound or req["action"] == "writer-probe"))
            return dict(nonce=req["nonce"], bound=bound)
        return req["nonce"]
    probe = req["op"] == "key-probe"
    require(probe or req["op"] == "key-install")
    if probe and "expected" in req:
        require(digest(before) == req["expected"])
    after = before if probe else credentials(req["keys"], site, req["instance"], kind)
    project, plain, env, mounts, status = deployment(app, base, kind)
    unit = "cube-edge-" + site
    originals = {access: original}
    updates = {}

    def run(*args):
        return subprocess.run(args, cwd=project, capture_output=True, check=True, timeout=120).stdout

    def read(path):
        require(path.is_file() and not path.is_symlink())
        originals[path] = path.read_bytes()
        return originals[path].decode()

    def value(current, purpose):
        require(re.fullmatch(TOKEN, current))
        # Resume a partially applied change. A committed retry can also repair a
        # stale copy restored independently of access.json.
        if probe or before != after:
            require(current in (before[purpose], after[purpose]))
        return after[purpose]

    def update_receiver(data):
        require(data.get("instance") == req["instance"] and data["site"] == site and data["bind"] == "127.0.0.1" and set(data["clients"]) == {kind})
        data["push"] = value(data["push"], "push")
        data["clients"][kind] = value(data["clients"][kind], "slo")

    def update_json(path, obj):
        if json.loads(originals[path]) != obj:
            updates[path] = json.dumps(obj).encode()

    require(not access.is_symlink())
    if kind in ("ai", "overleaf"):
        require(read(app / "instance_uuid").strip() == req["instance"])
        instance_key = read(app / "instance_key").strip()
        require(re.fullmatch("[a-f0-9]{64}", instance_key))
    if kind == "ai":
        import yaml
        try:
            config = yaml.safe_load((app / "config.yaml").read_bytes())
        except yaml.YAMLError:
            raise ValueError("invalid AI configuration") from None
        require(config["environment"]["CUBE_INSTANCE_UUID"] == req["instance"])
        require(config["secret_files"]["CUBE_INSTANCE_KEY"] == "/run/secrets/instance_key")
        oidc = config["defaults"]["oidc"]
        require(oidc["client_id"] == site and oidc["client_secret_file"] == "/run/secrets/oidc")
        require(config["secret_files"]["CUBE_SLO_TOKEN"] == "/run/secrets/slo")
    for path, purpose in plain.items():
        text = read(path)
        prefix = site + " " if path == app / "binding" else ""
        require(text.startswith(prefix))
        current = text[len(prefix):].strip()
        updates[path] = text.replace(current, value(current, purpose), 1).encode()
    for path in (app / "receiver.json", base / "config"):
        data = json.loads(read(path))
        update_receiver(data)
        update_json(path, data)
    update_receiver(old["receiver"])
    old.update(client_secret=after["oidc"], binding_token=after["binding"])
    if kind == "usage":
        old["summary_token"] = after["summary"]
    update_json(access, old)

    if env:
        path = project / "variables.env"
        text = read(path)
        if kind == "overleaf":
            for k, v in (("CUBE_INSTANCE_UUID", req["instance"]), ("CUBE_INSTANCE_KEY", instance_key)):
                require(re.findall(rf"(?m)^{k}=(.*)$", text) == [v])
        for name, purpose in env.items():
            pattern = re.compile(rf"""(?m)^({name}=(['"]?))({TOKEN})(\2)$""")
            require(len(re.findall(rf"(?m)^{name}=", text)) == 1)
            match = pattern.search(text)
            require(match)
            text = text[:match.start(3)] + value(match[3], purpose) + text[match.end(3):]
        updates[path] = text.encode()
    if status:
        text = read(status)
        pattern = re.compile(
            r'(?m)^([ \t]*if\s*\(\$http_authorization\s*!=\s*"Bearer )('
            + TOKEN + r')("\s*\)\s*\{\s*return 401;\s*\}[ \t]*)$'
        )
        text, count = pattern.subn(lambda m: m[1] + value(m[2], "slo") + m[3], text)
        require(count == 2)
        updates[status] = text.encode()

    def verify():
        require(access.read_bytes() == original)
        for path, raw in originals.items():
            if path != access:
                require(path.read_bytes() == updates.get(path, raw))
        # systemd copies LoadCredential files on activation. Check the running
        # unit's copy, not just the source file that the next restart would use.
        pid = int(run("systemctl", "show", "--value", "-p", "MainPID", unit))
        require(pid > 0)
        loaded = PROC / str(pid) / "root/run/credentials" / (unit + ".service") / "config"
        require(loaded.read_bytes() == (base / "config").read_bytes())
        for service, files in mounts.items():
            ids = run("docker", "compose", "ps", "-q", service).decode().split()
            require(len(ids) == 1 and re.fullmatch("[a-f0-9]{12,64}", ids[0]))
            meta, = json.loads(run("docker", "inspect", ids[0]))
            state = meta["State"]
            require(state["Running"] and state["Pid"] > 0)
            if service != "bindings":
                values = {name: after[key] for name, key in env.items()}
                if kind == "usage":
                    values["CUBE_CLIENT"] = site
                elif kind == "overleaf":
                    values["OVERLEAF_OIDC_CLIENT_ID"] = site
                    values["CUBE_INSTANCE_UUID"] = req["instance"]
                    values["CUBE_INSTANCE_KEY"] = instance_key
                else:
                    values["CUBE_CONFIG"] = "/etc/cube-ai.yaml"
                for name, expected in values.items():
                    require([v for v in meta["Config"]["Env"] if v.startswith(name + "=")] == [name + "=" + expected])
            for target, source in files.items():
                mount, = [m for m in meta["Mounts"] if m["Destination"] == target]
                require(mount["Source"] == str(source) and not mount["RW"] and mount["Type"] == "bind")
                # An atomic rename can leave a live bind mount on the old inode.
                live = PROC / str(state["Pid"]) / "root" / target.lstrip("/")
                require(live.samefile(source))

    def reload():
        run("systemctl", "restart", unit)
        if status:
            run("nginx", "-t")
            run("systemctl", "reload", "nginx")
        run("docker", "compose", "up", "-d", "--no-deps", "--no-build",
            "--pull", "never", "--force-recreate", *mounts)

    run("docker", "compose", "config", "--quiet")
    if probe:
        verify()
        return req["nonce"]
    changed = {p: raw for p, raw in updates.items() if raw != originals[p]}
    if not changed:
        try:
            verify()
        except (OSError, ValueError, subprocess.SubprocessError):
            pass
        else:
            return req["nonce"] + ":" + digest(after)
    try:
        for path, raw in changed.items():
            if path != access:
                replace(path, raw)
        reload()
        verify()
        if access in changed:
            replace(access, changed[access])
        require(credentials(json.loads(access.read_bytes()), site, req["instance"], kind) == after)
    except Exception:
        for path in changed:
            replace(path, originals[path])
        reload()
        raise
    return req["nonce"] + ":" + digest(after)
