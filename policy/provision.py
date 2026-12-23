"""Reconcile lab node infrastructure. Only fixed local commands and verified paths."""

import json, sys, os, re, pwd, time, subprocess, ipaddress
from pathlib import Path

sys.path.insert(0, "/usr/local/lib/cube-policy")
import storage, enroll

lab = Path("/root/lab")
cluster = lab / "cluster"
policy = Path("/usr/local/lib/cube-policy")
sys.path.insert(0, str(cluster / "scripts"))
from bootstrap_db import mysql

os.chdir(cluster)


def run(*args):
    subprocess.run(args, check=True, timeout=120, stdout=subprocess.DEVNULL)


def atomic(path, value, mode=0o644):
    temp = path.with_name(path.name + ".new")
    temp.write_text(value)
    temp.chmod(mode)
    temp.replace(path)


def check(app):
    n = app["watch"]
    ip = ipaddress.ip_address(app["host"])
    network = ipaddress.ip_network("192.0.2.0/24")
    if (
        not re.fullmatch("[1-9][0-9]{0,2}", n)
        or app["id"] != "c" + n
        or ip not in network
        or ip in (network.network_address, network.broadcast_address)
        or not re.fullmatch("[a-z][a-z0-9-]{0,39}", app["dns"])
    ):
        raise ValueError("node")
    return n


def publish(db):
    new = []
    current = policy / "registered.json"
    known = (
        {a["id"] for a in json.loads(current.read_text())}
        if current.exists()
        else set()
    )
    for r in db.execute(
        "SELECT app,phase,revision,join_origin FROM enrolled WHERE phase <> 'new' ORDER BY id"
    ):
        a = r["app"]
        check(a)
        if r["phase"] in ("ticket", "cancelling", "cancel_failed", "cancelled"):
            if a["id"] not in known:
                continue
            if not r["revision"] and r["join_origin"] in ("cancelled", None):
                # An unrelated policy edit may have serialized this node's defaults.
                # Keep a retired identifier only if its removal would break that policy.
                item = db.execute("SELECT payload FROM active_policy").fetchone()
                if not item or not re.search(
                    r'"(?:[a-z_]+_)?' + re.escape(a["id"]) + r'"', item["payload"]
                ):
                    continue
        if r["phase"] in (
            "cancelling",
            "cancel_failed",
            "cancelled",
            "detached",
            "detaching",
            "archived",
            "ticket",
            "failed",
        ):
            a["retired"] = True
        new.append(a)
    atomic(policy / "registered.json", json.dumps(new))
    base = json.loads((policy / "applications.json").read_text())
    atomic(
        cluster / "applications.json",
        json.dumps(enroll.engine.merge_catalog(base, new)),
    )
    run("python3", "scripts/topology.py", "render")
    run("docker", "compose", "up", "-d", "--no-deps", "--no-build", "--wait", "web")
    run("systemctl", "restart", "cube-check", "cube-policy", "cube-push")
    run("systemctl", "start", "cube-roles")
    run("systemctl", "restart", "cube-push")


def pin_host(ip, key=None):
    ip = str(ipaddress.IPv4Address(ip))
    address = ip if SSH_PORT == 22 else f"[{ip}]:{SSH_PORT}"
    file = Path("/etc/cube-links/known_hosts")
    lines = file.read_text().splitlines() if file.exists() else []
    lines = [s for s in lines if not s.startswith(address + " ")]
    if key:
        if not re.fullmatch("ssh-ed25519 [A-Za-z0-9+/]{68}", key):
            raise ValueError("host key")
        lines.append(address + " " + key)
    atomic(file, "".join(s + "\n" for s in lines))


SSH_PORT = 22


def authorize(r):
    app = r["app"]
    n = check(app)
    node = app["id"]
    ip = app["host"]
    pin_host(ip, r["public_keys"]["host"])
    live = lab / node / "live"
    secret = lab / node / "secrets" / "collector"
    secret.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    atomic(secret, r["collector"], 0o600)
    names = []
    for key, user, home, cmd in (
        (
            "watch",
            "cube-watch" + n,
            Path("/var/lib/cube-watch" + n),
            'command="/usr/bin/python3 -I /usr/local/lib/cube-relay.py"',
        ),
        (
            "stream",
            "usage" + n,
            Path("/home/usage" + n),
            'port-forwarding,permitopen="127.0.0.1:14338",command="/usr/bin/python3 /usr/local/bin/live.py"',
        ),
    ):
        public = r["public_keys"][key]
        if not re.fullmatch("ssh-ed25519 [A-Za-z0-9+/]{68}", public):
            raise ValueError("key")
        marker = "Cube enrollment " + node
        try:
            u = pwd.getpwnam(user)
        except KeyError:
            run(
                "useradd",
                "--system",
                "-M",
                "-c",
                marker,
                "-d",
                str(home),
                "-s",
                "/bin/sh",
                user,
            )
            u = pwd.getpwnam(user)
        if u.pw_dir != str(home) or u.pw_gecos != marker:
            raise ValueError("occupied account")
        home.mkdir(mode=0o755, exist_ok=True)
        home.chmod(0o755)
        d = home / ".ssh"
        d.mkdir(mode=0o755, exist_ok=True)
        d.chmod(0o755)
        atomic(d / "authorized_keys", f'from="{ip}",restrict,{cmd} {public}\n')
        names.append(user)
        if key == "stream":
            live.mkdir(exist_ok=True)
            os.chown(live, u.pw_uid, 10001)
            live.chmod(0o2750)
            dest = home / "live"
            dest.mkdir(exist_ok=True)
            entry = f"{live} {dest} none bind 0 0"
            if entry not in Path("/etc/fstab").read_text().splitlines():
                with open("/etc/fstab", "a") as f:
                    f.write(entry + "\n")
                run("systemctl", "daemon-reload")
            if not os.path.samefile(live, dest):
                run("mount", str(dest))
    path = Path("/etc/ssh/sshd_config.d/60-cube.conf")
    conf = path.read_text()
    for user in names:
        if "!" + user not in conf.splitlines()[0].split(","):
            conf = conf.replace("Match User *,", "Match User *,!" + user + ",", 1)
    atomic(path, conf)
    run("sshd", "-t")
    run("systemctl", "reload", "ssh")
    host = app["dns"] + "-test.internal.example.org"
    if host not in Path("/etc/hosts").read_text().split():
        with open("/etc/hosts", "a") as f:
            f.write(f"{ip} {host} # Cube enrollment {node}\n")


def process(db, r):
    node = r["id"]
    phase = r["phase"]
    actor = r["operator"]
    n = check(r["app"])
    if node != "c" + n:
        raise ValueError()

    def change(phase, detail=""):
        enroll.change(db, node, phase, actor, detail)

    def usage(enabled):
        mysql(
            f"UPDATE accounting.cluster_node SET enabled={int(enabled)} WHERE node_id='{node}'"
        )

    if phase in ("prepared", "update", "installing", "verifying") and r["expired"]:
        change("failed", "安装或核验超时，请检查节点并重试")
        return
    if phase == "claimed":
        authorize(r)
        publish(db)
        run("python3", "scripts/topology.py", "prepare", node)
        if not re.fullmatch("[a-f0-9]{64}", r["collector"]):
            raise ValueError("collector")
        mysql(
            f"ALTER USER 'adm_collector_{node}'@'%' IDENTIFIED BY '{r['collector']}' ACCOUNT UNLOCK"
        )
        usage(True)
        change("prepared", "已分配节点组及采集凭据")
    elif phase == "verifying":
        marker = lab / node / "live/snapshot.json"
        if not marker.exists() or time.time() - marker.stat().st_mtime > 15:
            return
        report = json.loads(Path("/run/cube-push/report/status.json").read_text())
        info = report["nodes"].get(n, {})
        if (
            not info.get("verified")
            or not info.get("online")
            or info.get("revision") != report["revision"]
        ):
            return
        if not int(
            mysql(
                f"SELECT COUNT(*) FROM accounting.node_applied_batch WHERE node_id='{node}' AND created_us>UNIX_TIMESTAMP()*1000000-120000000"
            ).strip()
        ):
            return
        change("ready", "已收到采样、实时快照及策略回执")
    elif phase in ("enable", "disable", "maintain", "publish", "unpublish"):
        effective = db.execute(
            "SELECT payload FROM status WHERE name='effective'"
        ).fetchone()
        if (
            not effective
            or json.loads(effective["payload"])["revision"] < r["revision"]
        ):
            return
        if phase in ("publish", "unpublish") or (phase == "disable" and r["resources"]):
            import node_cloud

            if not node_cloud.reconcile(db, r):
                return
            if phase != "disable":
                change(
                    r["origin"],
                    "外网 SSH 已开通" if phase == "publish" else "外网 SSH 已撤下",
                )
                return
        usage(phase != "disable")
        change(dict(enable="active", maintain="maintenance", disable="disabled")[phase])
    elif phase == "cancelling":
        pin_host(r["app"]["host"])
        # Only touch the identities created by this enrollment on the controller.
        for home in [Path("/home/usage" + n), Path("/var/lib/cube-watch" + n)]:
            try:
                user = pwd.getpwnam(home.name)
            except KeyError:
                continue
            if user.pw_gecos != "Cube enrollment " + node or user.pw_dir != str(home):
                continue
            (home / ".ssh/authorized_keys").unlink(missing_ok=True)
            if (
                subprocess.run(
                    ["loginctl", "show-user", home.name], capture_output=True
                ).returncode
                == 0
            ):
                run("loginctl", "terminate-user", home.name)
        secret = lab / node / "secrets/collector"
        if secret.exists():
            usage(False)
            mysql(f"ALTER USER IF EXISTS 'adm_collector_{node}'@'%' ACCOUNT LOCK")
        current = policy / "registered.json"
        if secret.exists() or (
            current.exists()
            and any(a["id"] == node for a in json.loads(current.read_text()))
        ):
            publish(db)
        if r["join_origin"] == "cancelled":
            hosts = Path("/etc/hosts")
            marker = f"{r['app']['host']} {r['app']['dns']}-test.internal.example.org # Cube enrollment {node}"
            text = hosts.read_text()
            if marker in text.splitlines():
                atomic(
                    hosts,
                    "".join(
                        line
                        for line in text.splitlines(keepends=True)
                        if line.rstrip() != marker
                    ),
                )
        enroll.finish_cancel(db, node, actor, r["join_origin"])
    elif phase == "detaching":
        pin_host(r["app"]["host"])
        usage(False)
        for path in [Path("/home/usage" + n), Path("/var/lib/cube-watch" + n)]:
            (path / ".ssh/authorized_keys").unlink(missing_ok=True)
            run("loginctl", "terminate-user", path.name) if subprocess.run(
                ["loginctl", "show-user", path.name], capture_output=True
            ).returncode == 0 else None
        mysql(f"ALTER USER 'adm_collector_{node}'@'%' ACCOUNT LOCK")
        publish(db)
        change("detached", "已关闭转发与采集凭据，保留历史")
    elif phase == "rotate":
        import secrets

        value = secrets.token_hex(32)
        mysql(f"ALTER USER 'adm_collector_{node}'@'%' IDENTIFIED BY '{value}'")
        atomic(lab / node / "secrets/collector", value, 0o600)
        db.execute("UPDATE enrolled SET collector=%s WHERE id=%s", (value, node))
        change("prepared", "请在节点执行安装命令刷新采集凭据")


def seed(db):
    from psycopg.types.json import Jsonb

    present = {r["id"] for r in db.execute("SELECT id FROM enrolled")}
    for key, app in enroll.engine.SEEDS.items():
        if key in present:
            continue
        check(app)
        db.execute(
            """INSERT INTO enrolled(id,ip,app,phase,operator)
            VALUES(%s,%s,%s,'new','bootstrap') ON CONFLICT(id) DO NOTHING""",
            (key, app["host"], Jsonb(dict(app, registered=True))),
        )


def main():
    with storage.connect(named=True) as db:
        seed(db)
        r = db.execute(
            """SELECT *, updated < now() - interval '30 minutes' expired FROM enrolled
            WHERE phase IN ('cancelling','claimed','verifying','publish','unpublish','enable','disable','maintain','detaching','rotate')
            OR (phase IN ('prepared','update','installing') AND updated < now() - interval '30 minutes')
            ORDER BY (phase='verifying'),updated,id FOR UPDATE SKIP LOCKED LIMIT 1"""
        ).fetchone()
        if not r:
            return
        try:
            process(db, r)
        except Exception as exc:
            print("Enrollment", r["id"], r["phase"], type(exc).__name__, flush=True)
            if isinstance(exc, subprocess.CalledProcessError):
                print("Failed", exc.cmd[0], exc.returncode, flush=True)
            enroll.change(
                db,
                r["id"],
                "cancel_failed" if r["phase"] == "cancelling" else "failed",
                r["operator"],
                r["phase"] + " / " + type(exc).__name__,
            )


if __name__ == "__main__":
    main()
