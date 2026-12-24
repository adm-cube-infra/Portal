"""Render a private, self-contained deployment tree without editing the checkout."""

import argparse
from uuid import UUID
import ipaddress
import json
import os
import re
import shutil
import tempfile
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent


class Strict(yaml.SafeLoader):
    def construct_mapping(self, node, deep=False):
        result = super().construct_mapping(node, deep)
        if len(result) != len(node.value):
            raise ValueError("duplicate YAML key")
        return result


def read(path):
    return yaml.load(path.read_text(), Loader=Strict)


def check(ok, key):
    if not ok:
        raise ValueError("Invalid setting: " + key)


def shape(cfg, example, key="config"):
    if type(example) is float:
        check(type(cfg) in (int, float), key)
        return
    check(type(cfg) is type(example), key)
    if isinstance(cfg, dict):
        check(cfg.keys() == example.keys(), key + " (missing or unknown fields)")
        for k, v in example.items():
            shape(cfg[k], v, key + "." + k)
    elif isinstance(cfg, str):
        check(not any(ord(x) < 32 for x in cfg), key)
        if key.endswith("_file") and cfg:
            check(Path(cfg).is_absolute(), key)
    elif type(cfg) is int:
        check(1 <= cfg <= 65535, key)


def word(value):
    check(re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]*", value), "identifier")
    return value


def path(value):
    check(
        re.fullmatch(r"(/[a-zA-Z0-9_.-]+)+", value) and ".." not in Path(value).parts,
        "absolute path",
    )
    return value


def domain(value):
    check(
        len(value) <= 235
        and all(
            re.fullmatch("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", x)
            for x in value.split(".")
        ),
        "hostname",
    )
    return value


def secret(filename):
    if not filename:
        return ""
    value = Path(filename).read_text().rstrip("\r\n")
    check(value and all(c.isprintable() for c in value), "secret file")
    return value


def write(name, text):
    target = OUT / name
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text)
    target.chmod(0o600)


def edit(name, pairs):
    target = OUT / name
    data = target.read_text()
    for old in pairs:
        check(old in data, "template " + str(name) + " " + old)
    pattern = "|".join(re.escape(x) for x in sorted(pairs, key=len, reverse=True))
    target.write_text(re.sub(pattern, lambda m: str(pairs[m.group()]), data))


def envfile(name, values):
    def quote(v):
        s = str(v)
        check("'" not in s and "\\" not in s and "\n" not in s, "env file value")
        return "'" + s + "'"

    write(name, "".join(k + "=" + quote(v) + "\n" for k, v in values.items()))


def generate(cfg):
    requested = {}
    for name, value in cfg["instances"].items():
        if value:
            uid = UUID(value)
            check(str(uid) == value.lower() and uid.int not in (0, 2**128-1)
                  and str(uid) not in requested.values(), "instances." + name)
        requested[name] = value.lower()
    write("instance.json", json.dumps(requested))
    site = cfg["site"]
    # The first render needs an address for local listeners and source ACLs.
    endpoint = site["management_ip"]
    if endpoint == "management" + site["host_suffix"] + "." + site["internal_domain"]:
        import socket
        try:
            ips = {row[4][0] for row in socket.getaddrinfo(domain(endpoint), None, socket.AF_INET)}
        except socket.gaierror as exc:
            raise ValueError("cannot resolve management hostname") from exc
        check(len(ips) == 1, "management hostname must resolve to one IPv4")
        endpoint = ips.pop()
    addr = str(ipaddress.IPv4Address(endpoint))
    check(site["transport"] in ("dns", "ip"), "site.transport")
    suffix = site["host_suffix"]
    check(re.fullmatch("(?:-[a-z0-9-]{1,24})?", suffix), "host_suffix")
    internal = domain(site["internal_domain"])
    external = domain(site["external_domain"])
    check(internal != external, "distinct domains")
    env = dict(
        CUBE_INTERNAL_DOMAIN=internal,
        CUBE_EXTERNAL_DOMAIN=external,
        CUBE_HOST_SUFFIX=suffix,
    )
    names = {
        "-test.internal.example.org": suffix + "." + internal,
        "-test.external.example.org": suffix + "." + external,
        "internal.example.org": internal,
        "external.example.org": external,
        "192.0.2.229": addr,
    }
    for item in INPUTS:
        src = ROOT / item
        check(
            not src.is_symlink() and not any(x.is_symlink() for x in src.rglob("*")),
            item,
        )
        if src.is_file():
            shutil.copy2(src, OUT / item)
        else:
            shutil.copytree(
                src,
                OUT / item,
                ignore=shutil.ignore_patterns(
                    "__pycache__",
                    ".DS_Store",
                    ".ruff_cache",
                    ".pytest_cache",
                    "*.pyc",
                    "*.key",
                    "*.pem",
                    ".env*",
                    "secrets",
                    "*.whl",
                    "*.asc",
                    "id_ed25519*",
                    "variables.env",
                ),
            )
    for f in OUT.rglob("*"):
        check(not f.is_symlink(), str(f))
        if f.is_file() and "vendor" not in f.parts:
            text = f.read_text()
            pairs = {k: v for k, v in names.items() if k in text}
            if pairs:
                edit(f, pairs)
    p = cfg["portal"]
    ports = cfg["ports"]
    network = ipaddress.IPv4Network(p["enrollment_network"])
    check(
        network.num_addresses >= 4
        and p["tunnel_port"] >= 1024
        and p["edge_port"] >= 1024,
        "network and ports",
    )
    check(len(set(ports.values())) == len(ports), "duplicate application port")
    catalog = json.loads((OUT / "policy/applications.json").read_text())
    check({a["id"] for a in catalog} == {"iam","m"}, "core applications")
    gids = {31200}
    for app in catalog:
        key = app["id"]
        if key == "m":
            node = cfg["management"]
            check(re.fullmatch("[a-z][a-z0-9-]{0,39}", node["dns"]) and node["title"].strip(), "management")
            app.update(node,host=addr)
        if key in ports:
            app["port"] = ports[key]
        if "host" in app:
            for offset in [10, 40] if key == "m" else [10, 30, 40]:
                gid = app["gid"] + offset
                check(30000 <= gid < 65534 and gid not in gids, "derived gid")
                gids.add(gid)
        for field in ("gid", "usageGid"):
            if field in app:
                v = app[field]
                check(30000 <= v < 65534 and v not in gids, "gid")
                gids.add(v)
    check(
        len({a.get("dns", a["id"]) for a in catalog}) == len(catalog),
        "duplicate application name",
    )
    edit("policy/cert_rotate.py", {
        "SSH_PORT = 22": "SSH_PORT = " + str(p["ssh_port"]),
        "LDAP_PORT = 636": "LDAP_PORT = " + str(p["ldap_port"]),
    })
    mapping={}
    for row in cfg.get("web_trust",[]):
        check(isinstance(row,dict) and set(row)=={"site","host","port"},"web_trust")
        sid=row["site"]
        check(re.fullmatch(r"(ai|usage|overleaf)[0-9a-f]{20}",sid) and sid not in mapping,"web_trust.site")
        check(type(row["port"]) is int and 1<=row["port"]<=65535,"web_trust.port")
        host = domain(row["host"])
        if not ("." in host and re.search("[a-z]",host.rsplit(".",1)[1])):
            host = str(ipaddress.IPv4Address(host))
        mapping[sid]=[host,row["port"]]
    write("web-trust.json",json.dumps(mapping))
    edit("policy/cert_checks.py", {
        'LDAP_PORT = 636': 'LDAP_PORT = '+str(p["ldap_port"]),
        'LDAP_BASE = "dc=cube,dc=test"': 'LDAP_BASE = '+json.dumps(p["ldap_base_dn"]),
        'LDAP_READER = "CUBE_LDAP_READER"': 'LDAP_READER = '+json.dumps(p["ldap_reader"]),
        'PORTAL_SLUG = "portal"': 'PORTAL_SLUG = '+json.dumps(p["issuer_slug"]),
        'PORTAL_CLIENT = "portal"': 'PORTAL_CLIENT = '+json.dumps(p["client_id"]),
    })
    edit("policy/jwks.py", {"9000": ports["iam"]})
    edit("policy/modules.py", {"9444": p["edge_port"]})
    edit("edge/module.nginx", {"9444": p["edge_port"]})
    edit(
        "bindings/bridge.py",
        {'"root@" + host': f'"-p", "{p["ssh_port"]}", "root@" + host'},
    )
    edit(
        "policy/provision.py",
        {
            "127.0.0.1:14338": "127.0.0.1:" + str(p["usage_db_port"]),
            "SSH_PORT = 22": "SSH_PORT = " + str(p["ssh_port"]),
        },
    )
    write(
        "policy/applications.json",
        json.dumps(catalog, indent=2, ensure_ascii=False) + "\n",
    )
    # Registered nodes are mutable live state. Never replace them during an upgrade.
    (OUT / "policy/registered.json").unlink(missing_ok=True)
    for file in ["policy/enroll.py", "policy/provision.py", "policy/nginx.inc"]:
        edit(file, {"192.0.2.0/24": network})
    edit("policy/index.html", {"192.0.2.126": str(network[1])})
    for file in ["policy/personal.js", "policy/app.js"]:
        pairs = {"ssh -p 22 ": "ssh -p " + str(p["ssh_port"]) + " "}
        pairs.update(
            {"Port 22": "Port " + str(p["ssh_port"])}
            if "personal" in file
            else {":22</small>": ":" + str(p["ssh_port"]) + "</small>"}
        )
        edit(file, pairs)
    edit("edge/usage.nginx", {":14885": ":" + str(ports["usage"])})
    check(
        re.fullmatch("[a-zA-Z0-9_.+-]+@[a-zA-Z0-9.-]+", p["admin_email"]), "admin_email"
    )
    for file in [
        "policy/lifecycle.py",
        "policy/console.py",
        "policy/directory_action.py",
    ]:
        edit(file, {"akadmin@example.test": p["admin_email"]})
    client = word(p["client_id"])
    edit(
        "policy/portal_oidc.py",
        {
            'client_id="portal"': f'client_id="{client}"',
            'audience="portal"': f'audience="{client}"',
            "/application/o/portal/": "/application/o/" + word(p["issuer_slug"]) + "/",
            "8 hours": str(p["session_hours"]) + " hours",
            "28800": p["session_hours"] * 3600,
        },
    )
    edit(
        "push/cube-roles.timer",
        {"OnUnitInactiveSec=30": "OnUnitInactiveSec=" + str(p["refresh_seconds"])},
    )
    check(
        re.fullmatch(r"dc=[a-zA-Z0-9-]+(,dc=[a-zA-Z0-9-]+)*", p["ldap_base_dn"]),
        "ldap_base_dn",
    )
    reader = p["ldap_reader"]
    check(
        isinstance(reader, str) and len(reader) <= 31
        and re.fullmatch(r"CUBE_[A-Z0-9]+(?:_[A-Z0-9]+)*", reader)
        and reader not in {"CUBE_STATUS_READER", "CUBE_POSIX_ROLES", "CUBE_WEB_LOGOUT"},
        "invalid Cube LDAP service name",
    )
    edit("bootstrap/portal.py", {"CUBE_LDAP_READER": reader})
    ldap = "ldaps://id" + suffix + "." + internal
    edit(
        "bindings/node.py",
        {
            ldap: ldap + ":" + str(p["ldap_port"]),
            "dc=cube,dc=test": p["ldap_base_dn"],
            "CUBE_LDAP_READER": word(p["ldap_reader"]),
        },
    )
    recovery = p["recovery_user"]
    check(re.fullmatch(r"[a-z_][a-z0-9_.-]{0,31}", recovery), "recovery_user")
    edit("management/install", {"@RECOVERY@": recovery})
    directory = {"dc=cube,dc=test": p["ldap_base_dn"], "CUBE_LDAP_READER": word(p["ldap_reader"])}
    edit("management/ssh/activate", {"dc=cube,dc=test": p["ldap_base_dn"], "recovery=user": "recovery=" + recovery})
    edit("management/ssh/sssd.conf", {**directory, ldap: ldap + ":" + str(p["ldap_port"])})
    port = p["tunnel_port"]
    edit("management/ssh/sshd.conf", {"Port 2222": f"Port {port}"})
    edit("management/ssh/connections.py", {
        "0100007F:08AE": f"0100007F:{port:04X}", "uses 2222": f"uses {port}"
    })
    for f in OUT.rglob("*"):
        if f.is_file() and "/root/lab" in f.read_text():
            edit(f, {"/root/lab": path(p["root"])})
    check(
        not re.search(r"password\s*=", p["dsn"], re.I) and "://" not in p["dsn"],
        "use peer authentication or PGPASSFILE",
    )
    if site["transport"] == "ip":
        edit("policy/engine.py", {'TRANSPORT = "dns"': 'TRANSPORT = "ip"'})
        edit("policy/modules.py", {'MANAGEMENT_HOST = ""': 'MANAGEMENT_HOST = "' + addr + '"'})
    env.update(
        CUBE_PORTAL_DSN=p["dsn"],
        CUBE_SESSION_HOST=domain(p["session_host"] or addr),
    )
    envfile("domains.env", env)
    edit("policy/storage.py", {'"dbname=cube_portal"': json.dumps(p["dsn"])})
    cf = cfg["cloudflare"]
    check("." not in domain(cf["team"]), "cloudflare.team")
    edit(
        "policy/console.py",
        {"example-team.cloudflareaccess.com": cf["team"] + ".cloudflareaccess.com"},
    )
    edit(
        "policy/node_cloud.py",
        {
            "cloudflare-access-test": word(cf["client_id"]),
            "{node}-test": "{node}" + suffix,
            ":2222": ":" + str(p["tunnel_port"]),
        },
    )
    if cf["audience"]:
        write("native-admin.json", json.dumps(dict(aud=cf["audience"])))
    if cf["token_file"]:
        check(
            all(cf[k] for k in ["account", "zone", "idp", "client_secret_file"]),
            "cloudflare",
        )
        access = dict(
            account=cf["account"], token=secret(cf["token_file"]), idp=cf["idp"]
        )
        write("credentials/access", json.dumps(access))
        write(
            "credentials/cloud",
            json.dumps(
                dict(access, zone=cf["zone"], secret=secret(cf["client_secret_file"]))
            ),
        )
    smtp = cfg["smtp"].copy()
    check(
        smtp["mode"] == "starttls"
        or (
            smtp["mode"] == "sink" and smtp["host"] == "127.0.0.1" and not smtp["user"]
        ),
        "smtp.mode",
    )
    smtp["password"] = secret(smtp.pop("password_file"))
    check(not smtp["user"] or smtp["password"], "smtp.password_file")
    write("credentials/smtp", json.dumps(smtp))
    for key, out in {
        "client_secret": "portal",
        "api_token": "config",
        "mail_key": "mail-key",
        "slo_token": "slo-console",
        "ldap_password": "reader",
    }.items():
        filename = cfg["credentials"][key + "_file"]
        if filename:
            value = secret(filename)
            write(
                "credentials/" + out,
                json.dumps(dict(token=value)) if out == "config" else value,
            )


INPUTS = ["bootstrap", "management", "policy", "push", "bindings", "database", "enforce", "edge"]


def main():
    global OUT
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=ROOT / "config.yaml")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    os.umask(0o077)
    target = (args.output or ROOT / "build").absolute()
    if any(target.resolve().is_relative_to((ROOT / item).resolve()) for item in INPUTS):
        parser.error("output in source tree")
    if not args.check and (target.exists() or target.is_symlink()):
        parser.error("choose a new output directory")
    try:
        cfg = read(args.config)
        if isinstance(cfg, dict) and isinstance(cfg.get("site"), dict):
            cfg["site"].setdefault("transport","ip")
        if isinstance(cfg, dict) and isinstance(cfg.get("portal"), dict):
            cfg.setdefault("web_trust",[])
            cfg["portal"].setdefault("recovery_user", "user")
        cfg.setdefault("instances", {'management': '', 'portal': ''})
        shape(cfg, read(ROOT / "config.example.yaml"))
        with tempfile.TemporaryDirectory(
            dir=None if args.check else target.parent
        ) as tmp:
            OUT = Path(tmp) / "release"
            OUT.mkdir()
            generate(cfg)
            if not args.check:
                OUT.rename(target)
    except (
        ValueError,
        TypeError,
        KeyError,
        OSError,
        yaml.YAMLError,
        RecursionError,
    ) as exc:
        parser.error(
            str(exc)
            if isinstance(exc, (ValueError, OSError))
            else "invalid YAML or configuration"
        )
    print("configuration OK" if args.check else target)


if __name__ == "__main__":
    main()
