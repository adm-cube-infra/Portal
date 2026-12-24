"""Reconcile lab node infrastructure. Only fixed local commands and verified paths."""

import json, sys, os, re, pwd, time, subprocess, ipaddress
from pathlib import Path

sys.path.insert(0, "/usr/local/lib/cube-policy")
import storage, enroll, engine

lab = Path("/root/lab")
cluster = lab / "cluster"
policy = Path("/usr/local/lib/cube-policy")
sys.path.insert(0, str(cluster / "scripts"))
def mysql(query):
    from bootstrap_db import mysql as execute
    return execute(query)


def verify_usage(node, instance):
    from instance_guard import require_site
    from cluster_schema import assert_binding

    os.chdir(cluster)
    require_site(mysql)
    assert_binding(node, instance)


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


def publish(db, collect):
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
            "archiving",
            "ticket",
            "failed",
        ):
            a["retired"] = True
        new.append(a)
    atomic(policy / "registered.json", json.dumps(new))
    if collect:
        os.chdir(cluster)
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


SSH_PORT = 22
KNOWN_HOSTS = Path("/etc/cube-links/known_hosts")


def pin_hosts(entries):
    def address(value):
        return value if SSH_PORT == 22 else f"[{value}]:{SSH_PORT}"

    names, replacements, pinned = set(), [], set()
    for app, key in entries:
        check(app)
        host = address(engine.compute_host(app))
        names.update((host, address(app["host"]), address(engine.compute_dns(app))))
        if key is not None:
            if host in pinned:
                raise ValueError("duplicate node hostname")
            pinned.add(host)
            if not re.fullmatch("ssh-ed25519 [A-Za-z0-9+/]{68}", key):
                raise ValueError("host key")
            replacements.append(host + " " + key)
    if not names:
        return
    lines = KNOWN_HOSTS.read_text().splitlines() if KNOWN_HOSTS.exists() else []
    keep = [s for s in lines if s.partition(" ")[0] not in names]
    atomic(KNOWN_HOSTS, "".join(s + "\n" for s in keep + replacements))


def refresh_host_keys(db):
    # Serialize the upgrade with enrollment. Never rediscover host keys over SSH.
    db.execute("SELECT pg_advisory_xact_lock(71932,11)")
    entries = []
    for row in db.execute("SELECT app,phase,public_keys FROM enrolled ORDER BY id FOR UPDATE"):
        if row["phase"] in ("active", "disabled", "maintenance", "ready"):
            key = row["public_keys"]["host"]
            if not key:
                raise ValueError("missing enrolled host key")
        elif row["phase"] in ("detached", "archived", "cancelled"):
            key = None
        else:
            raise ValueError("finish pending node operations before upgrading")
        entries.append((row["app"], key))
    pin_hosts(entries)


def authorize(r):
    app = r["app"]
    n = check(app)
    node = app["id"]
    ip = app["host"]
    enroll.check_dns(app)
    pin_hosts([(app, r["public_keys"]["host"])])
    live = lab / node / "live"
    secret = lab / node / "secrets" / "collector"
    if r["collector"]:
        secret.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        atomic(secret, r["collector"], 0o600)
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
        if key=="stream" and not r["collector"]:
            continue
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


def usage_lifecycle(db, r):
    """Retire writers on every configured Usage installation, including late joins."""
    import web_trust

    phase = r["phase"]
    terminal = phase == "archiving" or (phase == "cancelling" and r["join_origin"] == "cancelled")
    action = "retire" if terminal else "restore" if phase == "enable" else "detach"
    cfg = json.loads(db.execute("SELECT payload FROM active_policy").fetchone()["payload"])
    bindings = {x["ref"]: x["sources"] if x["phase"]=="linked" else {}
                for x in db.execute("""SELECT i.ref,t.phase,t.sources FROM toolkit_admission t
                                        JOIN cube_instances i USING(instance) WHERE i.kind='usage'""")}
    for app in cfg.get("modules", []):
        if app["id"] in bindings:
            bound=bindings[app["id"]].get(r["app"]["id"])
            if (bound.get("instance") if isinstance(bound,dict) else bound)!=r["app"]["instance"]:
                continue
        elif phase=="disable" or (phase=="enable" and not r["restore_host"]):
            continue
        if app["kind"] != "usage" or app["phase"] == "removed":
            continue
        if app["phase"] == "ready" and not app.get("stopRevision"):
            # Registration may precede any installation of the host agent.
            if (not (Path("/etc/cube-edge") / app["id"] / "config").is_file()
                    and (not web_trust.CONFIG.exists() or app["id"] not in json.loads(web_trust.CONFIG.read_text()))):
                continue
        web_trust.update_usage_node(app, r["app"], action)


def process(db, r):
    node = r["id"]
    phase = r["phase"]
    actor = r["operator"]
    n = check(r["app"])
    collect = "usageGid" in r["app"]
    if collect:
        os.chdir(cluster)
    if node != "c" + n:
        raise ValueError()

    def change(phase, detail=""):
        enroll.change(db, node, phase, actor, detail)

    def usage(enabled):
        if not collect:
            return
        mysql(
            f"UPDATE accounting.cluster_node SET enabled={int(enabled)} WHERE node_id='{node}' "
            f"AND instance_uuid='{r['app']['instance']}' AND NOT retired"
        )

    if phase in ("prepared", "update", "installing", "verifying") and r["expired"]:
        change("failed", "安装或核验超时，请检查节点并重试")
        return
    if phase == "claimed":
        authorize(r)
        publish(db, collect)
        if not collect:
            change("prepared", "身份服务已就绪")
            return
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
        if collect and (not marker.exists() or time.time() - marker.stat().st_mtime > 15):
            return
        report = json.loads(Path("/run/cube-push/report/status.json").read_text())
        info = report["nodes"].get(n, {})
        if (
            not info.get("verified")
            or not info.get("online")
            or info.get("revision") != report["revision"]
        ):
            return
        if collect and json.loads(marker.read_text()).get("node_uuid") != r["app"]["instance"]:
            raise ValueError("Usage snapshot UUID mismatch")
        if collect and not int(
            mysql(
                f"SELECT COUNT(*) FROM accounting.node_applied_batch WHERE node_id='{node}' AND node_uuid='{r['app']['instance']}' AND created_us>UNIX_TIMESTAMP()*1000000-120000000"
            ).strip()
        ):
            return
        change("ready", "已收到策略回执" if not collect else "已收到采样、实时快照及策略回执")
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
        if phase in ("enable", "disable"):
            usage_lifecycle(db, r)
        if phase == "enable":
            db.execute("UPDATE enrolled SET restore_client=NULL,restore_host=NULL WHERE id=%s", (node,))
        usage(phase != "disable")
        change(dict(enable="active", maintain="maintenance", disable="disabled")[phase])
    elif phase == "cancelling":
        pin_hosts([(r["app"], None)])
        # Only touch the identities created by this enrollment on the controller.
        for home in ([Path("/home/usage" + n)] if collect else []) + [Path("/var/lib/cube-watch" + n)]:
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
        if collect and secret.exists():
            usage(False)
            mysql(f"ALTER USER IF EXISTS 'adm_collector_{node}'@'%' ACCOUNT LOCK")
        current = policy / "registered.json"
        if secret.exists() or (
            current.exists()
            and any(a["id"] == node for a in json.loads(current.read_text()))
        ):
            publish(db, collect)
        usage_lifecycle(db, r)
        enroll.finish_cancel(db, node, actor, r["join_origin"])
    elif phase == "detaching":
        pin_hosts([(r["app"], None)])
        usage(False)
        for path in ([Path("/home/usage" + n)] if collect else []) + [Path("/var/lib/cube-watch" + n)]:
            (path / ".ssh/authorized_keys").unlink(missing_ok=True)
            run("loginctl", "terminate-user", path.name) if subprocess.run(
                ["loginctl", "show-user", path.name], capture_output=True
            ).returncode == 0 else None
        if collect:
            mysql(f"ALTER USER 'adm_collector_{node}'@'%' ACCOUNT LOCK")
        usage_lifecycle(db, r)
        publish(db, collect)
        change("detached", "已关闭转发与采集凭据，保留历史")
    elif phase == "archiving":
        usage_lifecycle(db, r)
        db.execute("""UPDATE enrolled SET restore_client=NULL,restore_host=NULL,
                       public_keys=NULL,collector=NULL,connector=NULL WHERE id=%s""", (node,))
        change("archived", "已归档，保留历史 UUID 和用量")
    elif phase == "rotate":
        import node_change

        msg = node_change.rotate(sys.modules[__name__], db, r)
        if msg is not None:
            change("maintenance", msg)


def main():
    with storage.connect(named=True) as db:
        if sys.argv[1:] == ["--refresh-host-keys"]:
            refresh_host_keys(db)
            return
        if sys.argv[1:]:
            raise SystemExit("usage: provision.py [--refresh-host-keys]")
        r = db.execute(
            """SELECT *, updated < now() - interval '30 minutes' expired FROM enrolled
            WHERE phase IN ('cancelling','claimed','verifying','publish','unpublish','enable','disable','maintain','detaching','archiving','rotate')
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
            if r["phase"] == "rotate" and r["detail"].startswith("finish:"):
                # Keep the committed cleanup marker for the next timer tick.
                return
            enroll.change(
                db,
                r["id"],
                "cancel_failed" if r["phase"] == "cancelling" else "failed",
                r["operator"],
                r["phase"] + " / " + type(exc).__name__,
            )


if __name__ == "__main__":
    main()
