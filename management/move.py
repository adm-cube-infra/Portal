#!/usr/bin/python3 -I
"""Apply a reviewed controller address plan to a reference host. Does not configure NICs."""

import argparse, io, ipaddress, json, os, re, shlex, shutil, subprocess, sys, tarfile, tempfile
from pathlib import Path

LAB = Path("/root/lab")
POLICY = Path("/usr/local/lib/cube-policy")
ENV = Path("/etc/cube-policy/domains.env")
sys.path[:0] = [str(POLICY), str(LAB / "cube-sso/bootstrap")]
os.umask(0o077)


def run(*args, data=None, cwd=None):
    return subprocess.run(
        args, input=data, capture_output=True, check=True, cwd=cwd, timeout=150
    ).stdout


def validate(site):
    ip = ipaddress.IPv4Address(site["ip"])
    if (
        ip.is_multicast
        or ip.is_reserved
        or ip.is_loopback
        or ip.is_link_local
        or int(ip) < 2**24
    ):
        raise ValueError("unicast IP required")
    if not re.fullmatch(
        r"(?:[a-z0-9][a-z0-9-]{0,61}[a-z0-9]?[.])+[a-z]{2,63}", site["domain"]
    ):
        raise ValueError("domain")
    if site["suffix"] and not re.fullmatch("-[a-z0-9][a-z0-9-]{0,31}", site["suffix"]):
        raise ValueError("suffix")
    return site["suffix"] + "." + site["domain"]


def update(path, data):
    st = path.stat()
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        os.fchmod(f.fileno(), st.st_mode & 0o777)
        os.fchown(f.fileno(), st.st_uid, st.st_gid)
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    Path(f.name).replace(path)


def package(path, transform):
    out = io.BytesIO()
    with tarfile.open(path) as src, tarfile.open(fileobj=out, mode="w:gz") as dest:
        for item in src:
            content = None
            if item.isfile():
                blob = src.extractfile(item).read()
                if b"\0" not in blob and not item.name.endswith(
                    (".crt", ".pem", ".key")
                ):
                    blob = transform(blob)
                item.size = len(blob)
                content = io.BytesIO(blob)
            dest.addfile(item, content)
    return out.getvalue()


def portal(old, new):
    import cert_checks

    script = """
from authentik.root.setup import setup
setup()
import django,sys,json
django.setup()
from authentik.providers.oauth2.models import OAuth2Provider
from authentik.core.models import Application
from django.db import transaction
client,old,new=json.load(sys.stdin)
with transaction.atomic():
    p=OAuth2Provider.objects.select_for_update().get(client_id=client)
    target=Application.objects.get(provider=p)
    urls=p._redirect_uris
    assert any(r['url']==old+'/oidc/callback' for r in urls)
    for row in urls:
        if row['url']==old+'/oidc/callback':
            row['url']=new+'/oidc/callback'
    p._redirect_uris=urls
    p.save(update_fields=['_redirect_uris'])
    if target.meta_launch_url.startswith(old+'/'):
        target.meta_launch_url=new+target.meta_launch_url[len(old):]
        target.save(update_fields=['meta_launch_url'])
"""
    run(
        "docker",
        "exec",
        "-i",
        "auth-server-1",
        "python",
        "-c",
        script,
        data=json.dumps(
            [cert_checks.PORTAL_CLIENT, "https://portal" + old, "https://portal" + new]
        ).encode(),
    )


def activate(role, sites):
    run("systemctl", "daemon-reload")
    if role == "compute":
        units = ["sssd", "cube-agent"]
        if Path("/etc/systemd/system/cube-forward.service").exists():
            units += ["cube-forward", "accounting-collector"]
        run("systemctl", "restart", *units)
        return
    if role == "controller":
        run("nginx", "-t")
        run("systemctl", "reload", "nginx")
        for folder, services in [
            (LAB / "auth", ["server", "worker"]),
            (LAB / "ldap", ["ldap"]),
            (Path("/etc/cube-bmc"), []),
        ]:
            if (folder / "compose.yaml").exists():
                project = []
                if folder == Path("/etc/cube-bmc"):
                    project = ["-p", "cube-bmc-radius"]
                    if not run(
                        "docker", "compose", *project, "ps", "-q", "radius", cwd=folder
                    ).strip():
                        continue
                run(
                    "docker",
                    "compose",
                    *project,
                    "up",
                    "-d",
                    "--no-build",
                    "--pull",
                    "never",
                    "--wait",
                    *services,
                    cwd=folder
                )
        run(
            "systemctl",
            "restart",
            "sssd",
            "cube-policy",
            "cube-slo",
            "cube-check",
            "cube-push",
        )
    for base, app, services in sites:
        run("systemctl", "restart", "cube-edge-" + base.name)
        run(
            "docker",
            "compose",
            "up",
            "-d",
            "--no-deps",
            "--pull",
            "never",
            "--no-build",
            "--force-recreate",
            *services,
            cwd=app
        )


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("role", choices=["controller", "web", "compute"])
    parser.add_argument("plan", type=Path)
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args()
    plan = json.loads(args.plan.read_text())
    old, new = plan["from"], plan["to"]
    src, dst = validate(old), validate(new)
    if old == new:
        raise ValueError("unchanged")
    pairs = {old["ip"]: new["ip"]}
    for name in ["id", "portal", *plan["nodes"]]:
        if not re.fullmatch("[a-z][a-z0-9-]{0,39}", name):
            raise ValueError("name")
        pairs[name + src] = name + dst

    def transform(data):
        for a, b in pairs.items():
            data = re.sub(
                rb"(?<![a-zA-Z0-9_.-])"
                + re.escape(a.encode())
                + rb"(?![a-zA-Z0-9_.-])",
                b.encode(),
                data,
            )
        return data

    paths = {Path("/etc/hosts")}

    def collect(root, *patterns):
        for pattern in patterns:
            paths.update(root.glob(pattern))

    sites = []
    if args.role in ("compute", "controller"):
        collect(
            Path("/etc"),
            "sssd/sssd.conf",
            "cube-push/hosts",
            "adm-accounting/hosts",
            "systemd/system/cube-forward.service",
        )
        collect(Path("/usr/local/lib"), "cube-node/*.py", "cube-agent.py")
    if args.role == "compute":
        paths.add(Path("/root/.ssh/authorized_keys"))
        collect(
            LAB / "pre-cache",
            "cube-compute/join/*",
            "cube-compute/ssh/*",
            "cube-compute/agent/*",
            "bindings/node.py",
        )
    if args.role == "controller":
        import engine, storage, certificates, pki

        current = engine.read()
        env = dict(v.split("=", 1) for v in shlex.split(ENV.read_text()))
        if (
            old["ip"] != engine.NODES["m"]
            or old["domain"] != env["CUBE_INTERNAL_DOMAIN"]
            or old["suffix"] != env["CUBE_HOST_SUFFIX"]
            or current["revision"] != plan["revision"]
            or certificates.busy()
            or storage.scalar(
                "SELECT EXISTS(SELECT 1 FROM enrolled WHERE phase NOT IN ('active','disabled','maintenance','archived','detached','cancelled'))"
            )
        ):
            raise ValueError("stale plan or busy")
        if new["ip"] in [engine.NODES[n] for n in engine.COMPUTE]:
            raise ValueError("occupied")
        run("ip", "-4", "addr", "show", "to", new["ip"] + "/32")
        if new["ip"].encode() + b"/" not in run("ip", "-4", "addr", "show"):
            raise ValueError("add the destination IP first")
        for name in ("id", "portal"):
            result = run(
                "openssl",
                "x509",
                "-in",
                LAB / "web.crt",
                "-noout",
                "-checkhost",
                name + dst,
            )
            if b"does match" not in result:
                raise ValueError("replace public HTTPS certificate first")
        collect(POLICY, "*.py", "applications.json")
        collect(Path("/usr/local/lib"), "cube-roles.py", "cube-check.py", "cube-slo.py")
        collect(
            Path("/usr/local/share"),
            "cube-sessions/*.js",
            "cube-sessions/*.html",
            "cube-brand/*.js",
            "cube-join/install.py",
        )
        collect(Path("/etc"), "cube-policy/bmc.json", "cube-bmc/compose.yaml")
        collect(LAB, "guard/internal.conf", "auth/.env", "ldap/compose.yaml")
        paths.add(ENV)
    if args.role in ("controller", "web"):
        collect(
            Path("/etc/nginx"),
            "conf.d/cube.conf",
            "conf.d/internal.conf",
            "*-module.inc",
            "usage-extra.inc",
        )
        for base in Path("/etc/cube-edge").glob("*"):
            if not (base / "app-path").exists():
                raise ValueError("missing receiver registration")
            app = Path((base / "app-path").read_text().strip())
            kind = base.name[:-20]
            if not app.is_absolute() or (app / "site").read_text().strip() != base.name:
                raise ValueError("site mismatch")
            collect(base, "config", "id-host")
            collect(
                app,
                "access.json",
                "receiver.json",
                "config.yaml",
                "variables.env",
                ".env",
                "compose*.yaml",
            )
            if kind == "usage":
                app = app.parent / "cluster"
                collect(app, "compose*.yaml", ".env", "variables.env")
            services = {"usage": ["web"], "ai": ["ai"], "overleaf": ["sharelatex"]}[
                kind
            ]
            sites.append((base, app, services))
    changes = {}
    for path in sorted(paths):
        if not path.is_file() or path.is_symlink():
            continue
        raw = path.read_bytes()
        data = transform(raw)
        if path.name in ("variables.env", "config.yaml"):
            for k, v in [
                ("CUBE_INTERNAL_DOMAIN", new["domain"]),
                ("CUBE_HOST_SUFFIX", new["suffix"]),
            ]:
                data = re.sub(
                    rb"(?m)^( *" + k.encode() + rb"(?:=|: *))[^\n]+$",
                    lambda m: m[1] + ("'" + v + "'").encode(),
                    data,
                )
        if (
            path.name in ("compose.cube.yaml", "compose.override.yaml")
            and b"CUBE_ISSUER:" in raw
        ):
            namespace = re.search(
                rb"(?m)^ +CUBE_(?:ACCOUNT_NAMESPACE|ISSUER): +([^\n]+)", raw
            )
            if not namespace:
                raise ValueError("missing account issuer")
            data = re.sub(rb"(?m)^ +CUBE_ACCOUNT_NAMESPACE: +[^\n]+\n", b"", data)
            data = re.sub(
                rb"(?m)^( +)CUBE_ISSUER:",
                lambda m: m[1]
                + b"CUBE_ACCOUNT_NAMESPACE: "
                + namespace[1]
                + b"\n"
                + m[0],
                data,
            )
        if path == ENV:
            for k, v in [
                ("CUBE_INTERNAL_DOMAIN", new["domain"]),
                ("CUBE_HOST_SUFFIX", new["suffix"]),
            ]:
                data = re.sub(
                    rb"(?m)^" + k.encode() + rb"=.*$",
                    (k + "=" + shlex.quote(v)).encode(),
                    data,
                )
        if path.name == "provision.py":
            data = data.replace(src.encode(), dst.encode())
        if path.name == "authorized_keys":
            data = b"".join(
                (
                    transform(line)
                    if b'command="/usr/local/sbin/cube-links-node"' in line
                    else line
                )
                for line in raw.splitlines(True)
            )
        if data != raw:
            changes[path] = data
    if args.role == "controller":
        pkg = Path("/usr/local/share/cube-join/package.tgz")
        if pkg.exists():

            def convert(blob):
                return transform(blob).replace(src.encode(), dst.encode())

            changes[pkg] = package(pkg, convert)
        ca = certificates.read("ca", True)
        pair = pki.leaf("id" + dst, new["ip"], ca)
        for name, value in zip(["tls.crt", "tls.key"], pair):
            changes[LAB / name] = value.encode()
    for path in changes:
        print(path)
    if not args.apply:
        print("Preview only")
        return
    backup = Path(tempfile.mkdtemp(prefix="address-", dir=LAB))
    print("Backup", backup, flush=True)
    for path in changes:
        save = backup / path.relative_to("/")
        save.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path, save)
    changed = False
    try:
        if args.role == "controller":
            portal(src, dst)
            changed = True
            pki.authentik(["tls"], {"tls": pair})
        for path, data in changes.items():
            update(path, data)
        activate(args.role, sites)
    except Exception:
        for path in changes:
            update(path, (backup / path.relative_to("/")).read_bytes())
        if changed:
            import time

            for i in range(10):
                try:
                    portal(dst, src)
                    break
                except subprocess.CalledProcessError:
                    if i == 9:
                        raise
                    time.sleep(3)
            pki.authentik(["tls"], {"tls": certificates.read("tls", True)})
        activate(args.role, sites)
        raise


if __name__ == "__main__":
    main()
