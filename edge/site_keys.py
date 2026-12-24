"""Fixed receiver operation for one root-enrolled compose deployment."""

import hashlib, json, os, re, subprocess, tempfile
from pathlib import Path


def replace(path, data):
    stat = path.stat()
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        os.fchown(f.fileno(), stat.st_uid, stat.st_gid)
        os.fchmod(f.fileno(), stat.st_mode & 0o777)
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    Path(f.name).replace(path)


def apply(req):
    site = req["site"]
    if not re.fullmatch("(ai|usage|overleaf)[a-f0-9]{20}", site):
        raise ValueError()
    base = Path("/etc/cube-edge") / site
    app = Path((base / "app-path").read_text().strip())
    if (
        not app.is_absolute()
        or app.resolve() != app
        or (app / "site").read_text().strip() != site
    ):
        raise ValueError("site mapping")
    kind = site[:-20]
    access = app / "access.json"
    old = json.loads(access.read_text())
    if old["client_id"] != site or old["instance"] != req["instance"]:
        raise ValueError("site identity")
    services = {
        "ai": ["ai", "bindings"],
        "overleaf": ["sharelatex", "bindings"],
        "usage": ["web"],
    }[kind]
    project = app if kind != "usage" else app.parent / "cluster"

    def run(*args):
        return subprocess.run(
            args, cwd=project, capture_output=True, check=True, timeout=120
        ).stdout

    files = [app / f for f in ("receiver.json", "oidc", "slo")] + [base / "config"]
    if kind == "usage":
        files.extend([app / "summary", app / "bindings", project / "variables.env"])
        for folder in [project, app.parent / "unified"]:
            files.extend(
                folder / "secrets" / name
                for name in ("oidc", "iam-summary", "iam-bindings")
            )
    else:
        files.append(app / "binding")
    if kind == "overleaf":
        files.extend(
            [app / "variables.env", Path((base / "status-path").read_text().strip())]
        )
    state = json.loads((base / "config").read_text())
    if state["site"] != site or state["bind"] != "127.0.0.1":
        raise ValueError()
    originals = {f: f.read_bytes() for f in files + [access]}
    run("docker", "compose", "config", "--quiet")
    if req["op"] == "key-probe":
        return req["nonce"]
    new = req["keys"]
    if (
        req["op"] != "key-install"
        or new["client_id"] != site
        or new["instance"] != old["instance"]
    ):
        raise ValueError()

    def parts(d):
        vals = [
            d["client_secret"],
            d["binding_token"],
            d["receiver"]["push"],
            d["receiver"]["clients"][kind],
        ]
        if kind == "usage":
            vals.append(d["summary_token"])
        if len(set(vals)) != len(vals) or not all(
            re.fullmatch("[a-f0-9]{64}", s) for s in vals
        ):
            raise ValueError("invalid secret")
        return [v.encode() for v in vals]

    before, after = parts(old), parts(new)
    if before != after:
        updates = {}
        for path, data in originals.items():
            if not any(v in data for v in before + after):
                raise ValueError("unrecognized local deployment")
            for a, b in zip(before, after):
                data = data.replace(a, b)
            updates[path] = data

        def reload():
            run("systemctl", "restart", "cube-edge-" + site)
            if kind == "overleaf":
                run("nginx", "-t")
                run("systemctl", "reload", "nginx")
            run(
                "docker",
                "compose",
                "up",
                "-d",
                "--no-deps",
                "--no-build",
                "--pull",
                "never",
                "--force-recreate",
                *services
            )

        try:
            for f in files:
                replace(f, updates[f])
            reload()
            replace(access, updates[access])
        except Exception:
            for f, raw in originals.items():
                replace(f, raw)
            reload()
            raise
    return (
        req["nonce"]
        + ":"
        + hashlib.sha256(b"".join(parts(json.loads(access.read_text())))).hexdigest()
    )
