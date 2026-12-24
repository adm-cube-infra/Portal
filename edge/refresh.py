"""Refresh fixed-name deployments. No NIC, DNS, identity or client URL changes."""
import io
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tarfile
import tempfile

import yaml

LAB = Path("/root/lab")
POLICY = Path("/usr/local/lib/cube-policy")
SETTINGS = Path("/etc/cube-addresses.yaml")
STATE = Path("/var/lib/cube-addresses/state.json")
PACKAGE = Path("/usr/local/share/cube-join/package.tgz")
sys.path[:0] = [str(Path(__file__).resolve().parent), str(POLICY), str(LAB / "cube-sso/bootstrap")]


def run(*args, cwd=None):
    return subprocess.run(args, check=True, capture_output=True, cwd=cwd, timeout=120).stdout


def address(value):
    ip = ipaddress.IPv4Address(value)
    if ip.is_loopback or ip.is_multicast or ip.is_link_local or ip.is_reserved or int(ip) < 2**24:
        raise ValueError("expected an IPv4 unicast address")
    return str(ip)


def resolve(host):
    if not isinstance(host, str) or not re.fullmatch("[a-z0-9.-]{1,253}", host):
        raise ValueError("invalid hostname")
    if re.fullmatch("[.0-9]+", host):
        return address(host)
    ips = {address(row[4][0]) for row in socket.getaddrinfo(host, None, socket.AF_INET)}
    if len(ips) != 1:
        raise ValueError("expected a single IPv4 address for " + host)
    return ips.pop()


def put(path, data):
    if path.is_symlink():
        raise ValueError("unexpected symlink")
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        if path.exists():
            st = path.stat()
            os.fchown(f.fileno(), st.st_uid, st.st_gid)
            os.fchmod(f.fileno(), st.st_mode & 0o777)
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    Path(f.name).replace(path)


def init(role, controller, ip, identity, local=None, web_ip=None):
    if role not in ("controller", "web") or (role == "web") != bool(local and web_ip):
        raise ValueError("expected controller or web")
    config = dict(management=controller)
    state = dict(role=role, management=address(ip), identity=identity)
    if local:
        config["web"] = local
        state["web"] = address(web_ip)
    for key, host in config.items():
        if resolve(host) != state[key]:
            raise ValueError("check DNS before installation: " + host)
    STATE.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if not SETTINGS.exists():
        put(SETTINGS, yaml.safe_dump(config).encode())
    if not STATE.exists():
        put(STATE, json.dumps(state).encode())


def swap(data, old, new):
    # Avoid partial IPv4 matches and do not modify CIDR network rules.
    return re.sub(rb"(?<![\w.])"+re.escape(old.encode())+rb"(?![\w.]|/\d)", new.encode(), data)


def join(old, new):
    out = io.BytesIO()
    with tarfile.open(PACKAGE) as src, tarfile.open(fileobj=out, mode="w:gz") as dst:
        for entry in src:
            stream = None
            if entry.isfile():
                raw = src.extractfile(entry).read()
                if entry.name.startswith("cube-compute/") and b"\0" not in raw:
                    raw = swap(raw, old, new)
                entry.size = len(raw)
                stream = io.BytesIO(raw)
            dst.addfile(entry, stream)
    return out.getvalue()


def collect(state, target):
    main = state["role"] == "controller"
    old, new = state["management"], target["management"]
    here, there = state.get("web", old), target.get("web", new)
    updates, apps = {}, []

    def add(path, src=old, dst=new):
        if path.is_file() and not path.is_symlink():
            raw = path.read_bytes()
            updated = swap(raw, src, dst)
            if raw != updated:
                updates[path] = updated

    nginx = Path("/etc/nginx")
    for name in ("*-module.inc","usage-extra.inc"):
        for path in nginx.glob(name):
            add(path)
    if not main:
        if target["web"] == new or old == here:
            raise ValueError("Web and management must be distinct")
        def update_pair(path):
            if path.is_file() and not path.is_symlink():
                raw = path.read_bytes()
                addresses = {old.encode(): new.encode(), here.encode(): there.encode()}
                pattern = rb"(?<![\w.])(?:" + b"|".join(map(re.escape,addresses)) + rb")(?![\w.]|/\d)"
                changed = re.sub(pattern, lambda m: addresses[m.group()], raw)
                if changed != raw:
                    updates[path] = changed
        update_pair(LAB / "site")
        add(nginx / "conf.d/00-cube-web.conf", here, there)
    if main:
        for path in ("site", "guard/internal.conf", "ldap/compose.yaml", "internal.template"):
            add(LAB / path)
        for path in ("cube-policy/domains.env","cube-policy/bmc.json","cube-bmc/compose.yaml"):
            add(Path("/etc") / path)
        for path in ("cube-slo.py","cube-node/connections.py","cube-roles.py"):
            add(Path("/usr/local/lib") / path)
        for path in ("applications.json","personal.py","portal_oidc.py","console.py","modules.py"):
            add(POLICY / path)
        for name in ("internal","cube"):
            add(nginx / "conf.d" / (name+".conf"))
        for project in ("cube-sso", "cube-portal", "cube-compute"):
            for path in (LAB / project).rglob("*"):
                if path.suffix in (".py",".yaml",".env",".json",".service") or path.name in ("links","configure"):
                    add(path)
        add(LAB/"cluster/applications.json")
        if PACKAGE.exists():
            updates[PACKAGE] = join(old, new)
        import pki, certificates
        tls = pki.leaf(state["identity"], new, certificates.read("ca", True))
        for name, value in zip(("tls.crt","tls.key"),tls):
            updates[LAB / name] = value.encode()
    for base in Path("/etc/cube-edge").glob("*"):
        if not re.fullmatch("(ai|usage|overleaf)[a-f0-9]{20}",base.name):
            continue
        app = Path((base / "app-path").read_text().strip())
        if not app.is_absolute() or app.resolve()!=app or (app/"site").read_text().strip()!=base.name:
            raise ValueError("invalid site mapping")
        kind = base.name[:-20]
        add(base/"config")
        add(nginx/"conf.d"/(app.name+".conf"), here, there)
        if not main:
            add(nginx/"conf.d"/(app.name+"-adapter.conf"), here, there)
            update_pair(app / ".env")
        for name in ("access.json","receiver.json","variables.env") + ((".env",) if main else ()):
            add(app / name)
        if kind=="usage":
            app = app.parent/"cluster"
        for path in app.glob("compose*.yaml"):
            add(path)
        apps.append((base.name,app,{"usage":"web","ai":"ai","overleaf":"sharelatex"}[kind]))
    return updates, apps


def restart_management():
    run("systemctl","restart","cube-check","cube-policy","cube-push","cube-slo","cube-delivery")
    run("systemctl","start","cube-roles")


def activate(main, apps):
    run("nginx","-t")
    run("systemctl","reload-or-restart","nginx")
    if main:
        import pki, certificates
        pki.authentik(["tls"], {"tls":certificates.read("tls", True)})
        run("docker","compose","-p","ldap","up","-d","--pull","never","--force-recreate","ldap",cwd=LAB/"ldap")
        radius = Path("/etc/cube-bmc")
        cmd = ("docker","compose","-p","cube-bmc-radius")
        if (radius/"compose.yaml").exists() and run(*cmd,"ps","-aq","radius",cwd=radius).strip():
            run(*cmd,"up","-d","--pull","never","radius",cwd=radius)
        run("systemctl","restart","sssd")
        restart_management()
    for site, app, service in apps:
        run("systemctl","restart","cube-edge-"+site)
        run("docker","compose","up","-d","--no-deps","--no-build","--pull","never",
            "--force-recreate",service,cwd=app)


def refresh(state, hosts):
    main = state["role"] == "controller"
    if set(hosts) != ({"management"} if main else {"management","web"}):
        raise ValueError("unexpected address settings")
    target = {**state, **{key:resolve(value) for key,value in hosts.items()}}
    if main:
        import engine, certificates, node_addresses
        if target["management"] in (v["host"] for v in engine.COMPUTE.values() if not v.get("retired")):
            raise ValueError("management address occupied")
    if state == target:
        if main and engine.TRANSPORT == "dns":
            changes = {}
            for key, app in engine.COMPUTE.items():
                if not app.get("retired"):
                    try:
                        ip = resolve(engine.compute_dns(app))
                    except (socket.gaierror, ValueError):
                        print("Unresolved Compute address:", key, file=sys.stderr)
                        continue
                    if ip != app["host"]:
                        changes[key] = ip
            if changes and node_addresses.apply(changes, engine.TRANSPORT):
                restart_management()
        return
    if main and certificates.busy():
        raise RuntimeError("credential change in progress")
    local = target.get("web",target["management"])
    interfaces = json.loads(run("ip","-j","-4","addr","show"))
    if not any(item["local"]==local for nic in interfaces for item in nic.get("addr_info",[])):
        raise ValueError("DNS address is not on this host")
    if main and state["management"] != engine.NODES["m"]:
        raise RuntimeError("installed address differs from last successful update")
    updates, apps = collect(state,target)
    backup = Path(tempfile.mkdtemp(prefix="backup-",dir=STATE.parent))
    print("Saving previous configuration in",backup,flush=True)
    for path in updates:
        dest = backup / path.relative_to("/")
        dest.parent.mkdir(parents=True,exist_ok=True)
        dest.write_bytes(path.read_bytes())
    try:
        for path,data in updates.items():
            put(path,data)
        activate(main, apps)
        put(STATE,json.dumps(target).encode())
    except Exception:
        for path in updates:
            put(path,(backup/path.relative_to("/")).read_bytes())
        activate(main, apps)
        raise


if __name__=="__main__":
    os.umask(0o077)
    if sys.argv[1:2]==["init"]:
        init(*sys.argv[2:])
    else:
        refresh(json.loads(STATE.read_text()), yaml.safe_load(SETTINGS.read_text()))
