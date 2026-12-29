#!/usr/bin/python3 -I
"""Forced SSH command. Adopt an idle, unprivileged local identity without moving files."""

from pathlib import Path
import fcntl, json, os, re, subprocess, sys

os.umask(0o077)
os.environ["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin"
root = Path("/var/lib/cube-bindings")
root.mkdir(mode=0o700, exist_ok=True)
valid = re.compile(r"[a-z][a-z0-9_-]{1,30}")
protected = {
    "root",
    "user",
    "local-only",
    "nobody",
    "cube-policy",
}


def call(*cmd, check=True, data=None):
    return subprocess.run(
        cmd, text=True, input=data, capture_output=True, check=check, timeout=10
    )


def passwd(service, name):
    r = call("getent", "-s", service, "passwd", str(name), check=False)
    return r.stdout.strip().split(":") if r.returncode == 0 else None


def busy(uid):
    if call("pgrep", "-u", str(uid), check=False).returncode != 1:
        return True
    for f in Path("/proc").glob("[0-9]*/loginuid"):
        try:
            if f.read_text().strip() == str(uid):
                return True
        except FileNotFoundError:
            pass
    return False


def obstacles(a):
    from nodeproof import home_ok

    name, _, uid, gid, _, home, _ = a
    issues = []
    if not home_ok(home, uid):
        issues.append("主目录路径、挂载、所有权或访问权限异常")
    elif any(
        record[0] != name and record[5] == home
        for record in (line.split(":") for line in Path("/etc/passwd").read_text().splitlines())
    ):
        issues.append("其他本地账号正在共用该主目录")
    for path, msg in (
        ("/var/spool/cron/crontabs/", "存在个人 crontab"),
        ("/var/lib/systemd/linger/", "已启用 linger"),
        ("/var/mail/", "存在本地邮箱"),
    ):
        if Path(path + name).exists():
            issues.append(msg)
    group = (
        call("getent", "-s", "files", "group", gid, check=False)
        .stdout.strip()
        .split(":")
    )
    if (
        group[0] != name
        or group[-1]
        or sum(
            x.split(":")[3] == gid for x in Path("/etc/passwd").read_text().splitlines()
        )
        != 1
    ):
        issues.append("主组不是独立同名组")
    groups = [
        x.split(":")[0]
        for x in Path("/etc/group").read_text().splitlines()
        if name in x.split(":")[-1].split(",")
    ]
    if groups:
        issues.append("本地附加组 · " + ", ".join(groups))
    return issues


journal = root / "undo"


def sync_root():
    fd = os.open(root, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write_json(path, obj):
    tmp = path.with_suffix(".tmp")
    with tmp.open("w") as f:
        json.dump(obj, f)
        f.flush()
        os.fsync(f.fileno())
    tmp.replace(path)
    sync_root()


def overrides():
    return {
        x[0].split("@")[0]: x
        for x in (
            s.split(":") for s in call("sss_override", "user-find").stdout.splitlines()
        )
    }


def shadow(login):
    return next(
        (
            x.split(":")
            for x in Path("/etc/shadow").read_text().splitlines()
            if x.startswith(login + ":")
        ),
        None,
    )


def refresh_identity():
    call(
        "/usr/bin/python3",
        "-I",
        "/usr/local/lib/cube-node/replica.py",
        "--refresh-local",
    )


def set_mapping(name, fields):
    current = overrides().get(name)
    if current != fields:
        if fields:
            args = ["sss_override", "user-add", name + "@cube"]
            for flag, value in zip(
                ("-n", "-u", "-g", "-c", "-h", "-s", "-x"), fields[1:]
            ):
                if value:
                    args.extend([flag, value])
            call(*args)
        elif current:
            call("sss_override", "user-del", name + "@cube")
    call("sss_cache", "-u", name)
    if overrides().get(name) != fields:
        raise RuntimeError("SSSD")


def finish():
    journal.unlink()
    sync_root()


def rollback():
    j = json.loads(journal.read_text())
    check_instance(j.get("instance"))
    name, uid = j["name"], j["uid"]
    previous = j["account"]
    current = [x for x in (passwd("files", n) for n in j["names"]) if x]
    if len(current) > 1:
        raise RuntimeError("conflicting accounts")
    actual = current[0] if current else None
    if actual and (actual[2] not in j["numbers"] or actual[3] != j["gid"]):
        raise RuntimeError("unexpected uid")
    if j["op"] == "bind":
        set_mapping(name, j["mapping"])
        # Drop the tentative NSS UID and login before usermod restores files.
        write_json(journal, dict(j, rolling_back=True))
        refresh_identity()
    if previous and not actual:
        raise RuntimeError("missing account")
    if actual and not previous:
        # Only for a newly created, previously absent legacy local identity.
        if actual[0] != j["created"]:
            raise RuntimeError()
        call("userdel", actual[0])
    elif previous:
        old = previous[0]
        who = actual[0]
        if actual != previous:
            if actual[5] != "/nonexistent":
                call("usermod", "-d", "/nonexistent", "-s", "/usr/sbin/nologin", who)
            if actual[2] != previous[2]:
                call("usermod", "-u", previous[2], who)
            if who != old:
                call("usermod", "-l", old, who)
            call("usermod", "-d", previous[5], "-s", previous[6], old)
        before = j["shadow"]
        if before != shadow(old):
            call("chpasswd", "-e", data=old + ":" + before[1] + "\n")
            if shadow(old)[2] != before[2]:
                call("chage", "-d", before[2] or "-1", old)
        if passwd("files", old) != previous or shadow(old) != before:
            raise RuntimeError("account verification")
    if j["op"] != "bind":
        set_mapping(name, j["mapping"])
    refresh_identity()
    if passwd("sss", name)[2:] != j["target"][2:]:
        raise RuntimeError("directory verification")
    file = root / (uid + ".json")
    if j["record"] is None:
        file.unlink(missing_ok=True)
    elif not file.exists() or json.loads(file.read_text()) != j["record"]:
        write_json(file, j["record"])
    finish()


def save(record):
    write_json(root / (record["uid"] + ".json"), record)


def apply(r, op, source, held, login, spare, password):
    name, uid, gid = r["name"], r["uid"], r["gid"]
    if op == "bind":
        if source == "free":
            call(
                "usermod",
                "-p",
                "!",
                "-s",
                "/usr/sbin/nologin",
                "-d",
                "/nonexistent",
                "-l",
                held,
                r["local"],
            )
        call("usermod", "-u", spare, held)
        if source == "free" and name == r["local"]:
            # sss_override resolves through NSS after the local login is parked.
            refresh_identity()
        override(name, uid, gid, r["home"], r["shell"])
        refresh_identity()
        if (
            call("id", "-u", name).stdout.strip() != uid
            or call("getent", "passwd", uid).stdout.split(":")[0] != name
            or passwd("db", name)[5:] != [r["home"], r["shell"]]
        ):
            raise RuntimeError()
        if passwd("files", held)[2] != spare or shadow(held)[1] != "!":
            raise RuntimeError()
        save(dict(r, state="bound"))
        return name
    if source == "bound":
        if r["local"] == name:
            override(name, *r["base"], "/home/cube-" + name + "-" + r["base"][0])
        else:
            set_mapping(name, None)
        refresh_identity()
        if passwd("sss", name)[2:4] != r["base"]:
            raise RuntimeError()
    parked = passwd("files", held)
    if parked and parked[2] != uid:
        call("usermod", "-u", uid, held)
    if op == "freeze":
        if not parked:
            call(
                "useradd",
                "-M",
                "-u",
                uid,
                "-g",
                gid,
                "-s",
                "/usr/sbin/nologin",
                "-d",
                "/nonexistent",
                held,
            )
        if passwd("files", uid)[0] != held or shadow(held)[1] != "!":
            raise RuntimeError()
        save(dict(r, state="frozen"))
        return r["local"]
    if parked:
        call("usermod", "-l", login, held)
        call("usermod", "-d", r["home"], "-s", r["shell"], login)
    else:
        call(
            "useradd",
            "-M",
            "-u",
            uid,
            "-g",
            gid,
            "-s",
            r["shell"],
            "-d",
            r["home"],
            login,
        )
    if passwd("files", login)[2:4] != [uid, gid] or passwd("files", login)[5:] != [
        r["home"],
        r["shell"],
    ]:
        raise RuntimeError()
    call("chpasswd", data=login + ":" + password + "\n")
    save(dict(r, state="free"))
    return login


def override(name, uid, gid, home, shell=""):
    args = ["sss_override", "user-add", name + "@cube", "-u", uid, "-g", gid, "-h", home]
    if shell:
        args.extend(["-s", shell])
    call(*args)
    call("sss_cache", "-u", name)
    def visible():
        found = passwd("sss", name)
        return (
            found and found[2:4] == [uid, gid] and found[5] == home
            and (not shell or found[6] == shell)
        )

    if not visible():
        # On a fresh host SSSD may not load the local view until its first restart.
        stored = overrides().get(name)
        if not stored or stored[2:4] != [uid, gid] or stored[5:7] != [home, shell]:
            raise RuntimeError("SSSD mapping not stored")
        call("systemctl", "restart", "sssd.service")
        if not visible():
            raise RuntimeError("SSSD mapping not visible")


def check_instance(requested):
    instance = Path("/etc/cube-node-uuid").read_text().strip()
    if (not instance or instance != requested or
            (root / "instance").read_text().strip() != instance):
        raise ValueError("node UUID mismatch")


def run(d):
    check_instance(d.get("instance"))
    if d.get("op") == "recover":
        return dict(ready=True)
    name = d["name"]
    if (
        not re.fullmatch(r"[a-z][a-z0-9_-]{1,30}", name)
        or name.casefold().startswith(("cube_", "cube-", "authentik-"))
        or name in protected
        or re.fullmatch(r"(?:usage|cube-watch)[0-9]+", name)
        or Path("/etc/cube-node").read_text().strip() != d["app"]
    ):
        raise ValueError()
    records = {p.stem: json.loads(p.read_text()) for p in root.glob("*.json")}
    existing = {
        x[0].split("@")[0]: x
        for x in (
            s.split(":") for s in call("sss_override", "user-find").stdout.splitlines()
        )
    }
    sys.path.insert(0, "/usr/local/lib/cube-node")
    from nodeproof import home_ok, verify_overrides
    verify_overrides(root, d["instance"], existing, [name])
    reserved = {v[2] for v in existing.values()}
    rows = []
    for line in Path("/etc/passwd").read_text().splitlines():
        a = line.split(":")
        if (
            valid.fullmatch(a[0])
            and a[0] not in protected
            and not re.fullmatch(r"(?:usage|cube-watch)[0-9]+", a[0])
            and not a[0].startswith("cubehold")
            and 1000 < int(a[2]) < 60000
            and 1000 <= int(a[3]) < 60000
            and a[2] not in reserved
        ):
            rows.append(
                dict(id=a[2], label=a[0] + " · UID " + a[2], state="free", login=a[0])
            )
    for uid, r in records.items():
        if r["state"] == "free":
            continue
        if r["state"] == "bound" and r["name"] != name:
            continue
        if r["state"] == "frozen" and r["name"] != name:
            continue
        if r["state"] == "pending":
            if r["name"] == name:
                return dict(error="节点有未完成的迁移，请管理员先核查节点日志")
            continue
        rows.append(
            dict(
                id=uid,
                label=r["local"] + " · UID " + uid,
                state=r["state"],
                login=r["local"],
            )
        )
    legacy = existing.get(name)
    if legacy and not any(r["state"] == "bound" for r in rows) and not legacy[5]:
        rows.append(
            dict(
                id=legacy[2],
                label=name + " · UID " + legacy[2],
                state="bound",
                login=name,
            )
        )
    if d["op"] == "list":
        return dict(rows=rows)
    row = d["expected"]
    if row not in rows or row["id"] != d["id"]:
        return dict(error="节点状态已变化")
    uid = row["id"]
    local = row["login"]
    target = passwd("sss", name)
    if not target:
        return dict(error="未找到该 Cube ID 的节点身份")
    if not 1000 < int(uid) < 60000 or not 1000 < int(target[2]) < 60000:
        raise ValueError()
    issues = []
    if busy(uid) or busy(target[2]):
        issues.append("存在活动会话或任务，请结束后重试")
    held = "cubehold" + uid
    original = records.get(uid)
    op = d["op"]
    source = row["state"]
    spare = None
    parked = passwd("files", held)
    if source == "free":
        a = passwd("files", local)
        if not a or a[2] != uid:
            raise ValueError()
        issues.extend(obstacles(a))
        if parked or shadow(held):
            issues.append("占位账号已存在")
        if not shadow(local):
            issues.append("缺少本地密码记录")
        if (
            passwd("sss", uid)
            or sum(
                x.split(":")[2] == uid
                for x in Path("/etc/passwd").read_text().splitlines()
            )
            != 1
        ):
            issues.append("检测到重复 UID")
        if local != name and passwd("sss", local):
            issues.append("原用户名与目录账号冲突")
        r = dict(
            name=name,
            uid=uid,
            gid=a[3],
            home=a[5],
            shell=a[6],
            local=local,
            base=target[2:4],
        )
    elif original and original["state"] != "free":
        r = original.copy()
        if r.get("subject", d["uid"]) != d["uid"]:
            raise ValueError()
        if (
            not parked
            or parked[3] != r["gid"]
            or parked[5:] != ["/nonexistent", "/usr/sbin/nologin"]
            or shadow(held)[1] != "!"
        ):
            issues.append("占位账号已变化，请核查节点")
        elif (parked[2] == uid) != (source == "frozen"):
            issues.append("占位 UID 不一致")
    else:
        if not legacy or legacy[2] != uid or int(uid) < 1001 or passwd("files", uid):
            raise ValueError()
        if (
            target[5] != "/home/" + name
            or not Path(target[5]).is_dir()
            or Path(target[5]).stat().st_uid != int(uid)
        ):
            raise ValueError()
        # Older lab overrides have no parked local account. Query the original POSIX IDs from LDAP.
        out = call(
            "ldapsearch",
            "-LLL",
            "-x",
            "-H",
            "ldaps://id-test.internal.example.org",
            "-D",
            "cn=CUBE_LDAP_READER,ou=users,dc=cube,dc=test",
            "-y",
            "/root/lab/reader",
            "-b",
            "ou=users,dc=cube,dc=test",
            f"(cn={name})",
            "uidNumber",
            "gidNumber",
        ).stdout
        base = [
            re.findall("^" + k + ": ([0-9]+)$", out, re.M)[0]
            for k in ("uidNumber", "gidNumber")
        ]
        r = dict(
            name=name,
            uid=uid,
            gid=target[3],
            home=target[5],
            shell=target[6],
            local=name,
            base=base,
            state="pending",
        )

    r["instance"] = d["instance"]
    r["subject"] = d["uid"]
    login = local if name != local else "local" + uid
    if source != "free" and not home_ok(r["home"], uid):
        issues.append("原主目录或所有者发生变化")
    if source == "bound" and (
        not legacy
        or target[2:4] != [uid, r["gid"]]
        or target[5] != r["home"]
        or (r["shell"] and target[6] != r["shell"])
        or passwd("files", uid)
    ):
        issues.append("当前目录映射与迁移记录不一致")
    if source == "frozen" and passwd("sss", uid):
        issues.append("冻结 UID 已被目录占用")
    if op == "bind":
        if source not in ("free", "frozen") or any(x["state"] == "bound" for x in rows):
            raise ValueError()
        if legacy and not (
            original and original["name"] == name and legacy[2] == r["base"][0]
        ):
            issues.append("已有节点映射，不能覆盖")
        if passwd("files", name) and name != local:
            issues.append("Cube ID 在本机已有同名账号")
        if target[5] != r["home"] and Path(target[5]).exists():
            issues.append("Cube ID 已有主目录，请先核对文件归属")
        spare = next(
            (
                str(n)
                for n in range(64000, 60000, -1)
                if call("getent", "passwd", str(n), check=False).returncode == 2
            ),
            None,
        )
        if not spare:
            issues.append("无可用的临时 UID")
    elif source not in ("bound", "frozen") or op not in ("freeze", "restore"):
        raise ValueError()
    elif op == "restore" and (
        passwd("files", login) or passwd("sss", login) or shadow(login)
    ):
        issues.append("恢复后的独立用户名已被占用")
    if source == "bound" and passwd("files", r["base"][0]):
        issues.append("原目录 UID 已被本地账号占用")
    if source == "bound" and name == local:
        newhome = Path("/home/cube-" + name + "-" + r["base"][0])
        if newhome.is_symlink() or (
            newhome.exists() and newhome.stat().st_uid != int(r["base"][0])
        ):
            issues.append("恢复后的目录路径冲突")
    dest = [uid, r["gid"]] if op == "bind" else r["base"]
    plan = [
        f"Cube ID {name} · UID/GID {'/'.join(target[2:4])} → {'/'.join(dest)}",
        f"登录 Shell {r['shell']} · 原样保留",
        f"原目录 {r['home']} · 保留 UID/GID {uid}/{r['gid']}，不搬移文件",
    ]
    if op == "bind":
        plan.append(
            f"停用 {local}，锁定为 {held} · 临时 UID {spare}，登录名改用 {name}"
        )
    elif op == "freeze":
        plan.append(f"{held} 锁定并保留 UID {uid}，禁止独立登录")
    else:
        plan.append(f"恢复独立登录 {login} · UID {uid}，重设密码")
    if op != "bind":
        plan.append("保留 Cube ID 的节点权限。目录身份不再使用原文件的 UID。")
    if d["preview"]:
        return dict(plan=plan, blockers=issues)
    if issues:
        return dict(error="；".join(issues))
    if plan != d.get("plan"):
        return dict(error="迁移计划发生变化，请重新预览")
    account = a if source == "free" else parked
    names = {held}
    if source == "free":
        names.add(local)
    if op == "restore":
        names.add(login)
    before = dict(
        instance=d["instance"],
        name=name,
        uid=uid,
        gid=r["gid"],
        op=op,
        record=original,
        account=account,
        created=login if op == "restore" else held,
        shadow=shadow(account[0]) if account else None,
        mapping=legacy,
        shell=r["shell"],
        target=target,
        names=list(names),
        numbers=[uid, spare, account[2] if account else None],
    )
    write_json(journal, before)
    try:
        result = apply(r, op, source, held, login, spare, d["password"])
    except Exception:
        rollback()
        return dict(error="节点操作失败，已回滚并核对原身份")
    finish()
    return dict(ok=True, login=result)


def node_keys(d, atomic):
    import shutil

    cache = Path("/root/lab/pre-cache")
    tmp = root / "keys"
    staging = root / "keys.staging"
    node = Path("/etc/cube-node").read_text().strip()
    check_instance(d.get("instance"))
    if d["node"] != node:
        raise ValueError("node mismatch")
    op = d["op"]
    paths = {"watch": Path("/etc/cube-push/key"), "client": Path("/etc/cube-telemetry")}
    usage = Path("/etc/adm-accounting")
    extra = {"stream": usage / "stream", "collector": usage / "secrets/collector"}
    if op in ("node-check", "node-stage"):
        if tmp.exists():
            raise RuntimeError("unfinished key change")
        if d["collect"] != any(path.exists() for path in extra.values()):
            raise ValueError("collector mismatch")
        if d["collect"] and not all(path.is_file() for path in extra.values()):
            raise ValueError("incomplete collector")
        if op == "node-check":
            return True
    if d["collect"]:
        paths.update(extra)
    tx = d["tx"]
    if not re.fullmatch("[0-9a-f]{32}", tx):
        raise ValueError("transaction")
    if op == "node-stage":
        # Never expose a partially built backup as a usable transaction.
        if staging.exists():
            shutil.rmtree(staging)
        staging.mkdir(mode=0o700)
        try:
            result = {}
            for name, path in paths.items():
                atomic(staging / (name + ".old"), path.read_text())
                if name in ("client", "collector"):
                    if not re.fullmatch("[a-f0-9]{64}", d[name]):
                        raise ValueError()
                    atomic(staging / name, d[name])
                else:
                    subprocess.run(
                        ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", staging / name],
                        check=True,
                    )
                    result[name] = " ".join((staging / (name + ".pub")).read_text().split()[:2])
            atomic(staging / "tx", tx + ":" + str(d["collect"]))
            staging.rename(tmp)
            return result
        finally:
            if staging.exists():
                shutil.rmtree(staging)
    if not tmp.exists() and op in ("node-revert", "node-finish"):
        return True
    if (tmp / "tx").read_text() != tx + ":" + str(d["collect"]):
        raise ValueError("transaction mismatch")
    if op == "node-finish":
        tmp.rename(staging)
        shutil.rmtree(staging)
        return True
    if op == "node-revert" and not (tmp / "switching").exists():
        return True
    atomic(tmp / "switching", tx)
    for name, path in paths.items():
        value = (tmp / (name + (".old" if op == "node-revert" else ""))).read_text()
        atomic(path, value)
        if name != "collector":
            atomic(cache / name, value)
        if name in ("watch", "stream"):
            atomic(cache / (name + ".pub"), subprocess.check_output(
                ["ssh-keygen", "-y", "-f", path], text=True
            ))
    units = ["cube-agent"]
    if d["collect"]:
        units += ["cube-forward", "accounting-collector"]
    subprocess.run(["systemctl", "restart", *units], check=True, capture_output=True, timeout=45)
    return True


def service_key(d):
    """Restricted rotation channel. No arbitrary paths or commands."""
    import tempfile

    def atomic(path, text):
        with tempfile.NamedTemporaryFile("w", dir=path.parent, delete=False) as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        Path(f.name).replace(path)

    op = d["op"]
    if op in ("node-check", "node-stage", "node-switch", "node-revert", "node-finish"):
        return node_keys(d, atomic)
    if op == "probe":
        return True
    if op in {"stage", "commit"}:
        auth = Path("/root/.ssh/authorized_keys")
        assert not auth.is_symlink()
        marker = 'command="/usr/local/sbin/cube-links-node" '
        lines = auth.read_text().splitlines()
        current = [s for s in lines if s.startswith('restrict,from=') and marker in s]
        prefixes = {s.split(marker)[0] + marker for s in current}
        key = d["key"]
        if len(prefixes) != 1 or not re.fullmatch(r"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI[A-Za-z0-9+/]{43}",key):
            raise ValueError
        line = prefixes.pop() + key
        if op == "commit":
            if line not in current:
                raise ValueError
            lines = [s for s in lines if s not in current]
        if line not in lines:
            lines.append(line)
        atomic(auth,"\n".join(lines)+"\n")
        return True
    if op != "ldap" or not re.fullmatch("[A-Za-z0-9_+=/-]{24,256}",d["key"]):
        raise ValueError
    path = Path("/etc/sssd/sssd.conf")
    text, count = re.subn(r"(?m)^ldap_default_authtok = .+$","ldap_default_authtok = "+d["key"],path.read_text())
    if count != 1:
        raise ValueError
    cfg = dict(s.split(" = ",1) for s in text.splitlines() if " = " in s)
    with tempfile.NamedTemporaryFile("w") as f:
        f.write(d["key"])
        f.flush()
        subprocess.run(["ldapsearch","-LLL","-x","-H",cfg["ldap_uri"],"-D",cfg["ldap_default_bind_dn"],"-y",f.name,"-b",cfg["ldap_search_base"],"-s","base","1.1"],
                       capture_output=True,timeout=10,check=True,
                       env=dict(os.environ, LDAPTLS_REQCERT="demand",LDAPTLS_CACERT=cfg["ldap_tls_cacert"]))
    atomic(path,text)
    subprocess.run(["systemctl","restart","sssd"],capture_output=True,timeout=30,check=True)
    return True


def install_trust(certs):
    """Called by the management host via the pinned, forced SSH command."""
    import ssl, tempfile
    if certs is None:
        return Path("/usr/local/share/ca-certificates/cube.crt").is_file()
    if not isinstance(certs, list) or len(certs) not in (1, 2):
        raise ValueError()
    for cert in certs:
        if not re.fullmatch(r"-----BEGIN CERTIFICATE-----\n[A-Za-z0-9+/=\n]+-----END CERTIFICATE-----\n",cert):
            raise ValueError()
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.load_verify_locations(cadata=cert)
        if ctx.cert_store_stats()["x509_ca"] != 1:
            raise ValueError()
    path=Path("/usr/local/share/ca-certificates/cube.crt")
    with tempfile.NamedTemporaryFile("w",dir=path.parent,delete=False) as f:
        f.write("".join(certs))
    staged=Path(f.name)
    staged.chmod(0o644)
    staged.replace(path)
    subprocess.run(["update-ca-certificates"],check=True,capture_output=True,timeout=45)
    subprocess.run(["systemctl","restart","sssd"],check=True,capture_output=True,timeout=45)
    return path.read_text() == "".join(certs)


if __name__ == "__main__":
    with (root / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if os.environ.get("SSH_ORIGINAL_COMMAND") == "cube-service-key":
            print(json.dumps(service_key(json.loads(sys.stdin.buffer.read(4096)))))
            sys.exit(0)
        if os.environ.get("SSH_ORIGINAL_COMMAND") == "cube-trust":
            print(json.dumps(install_trust(json.loads(sys.stdin.buffer.read(16384)))))
            sys.exit(0)
        recover = sys.argv[1:] == ["--recover"]
        try:
            if not recover and os.environ.get("SSH_ORIGINAL_COMMAND") != "cube-links":
                raise PermissionError()
            if journal.exists():
                check_instance((root / "instance").read_text().strip())
                rollback()
            if not recover:
                print(json.dumps(run(json.load(sys.stdin))))
        except Exception as exc:
            print(type(exc).__name__, file=sys.stderr)
            if recover:
                sys.exit(1)
            print(
                json.dumps(
                    dict(
                        recovering=journal.exists(),
                        error="自动回滚待重试，已暂停节点迁移，请核查"
                        if journal.exists()
                        else "节点检查失败，请核对 UID、主目录和迁移记录",
                    )
                )
            )
