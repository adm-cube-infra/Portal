"""Node-local SSH inventory. Only local PID identities can be acted on."""

import select, ssl
import os, sys, json, re, time, pwd, subprocess, signal, http.client, hashlib
from pathlib import Path

node = Path("/etc/cube-node").read_text().strip()
token = Path("/etc/cube-telemetry").read_text().strip()
boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
ticks = os.sysconf("SC_CLK_TCK")
os.umask(0o077)
cache = Path("/run/cube-auth-metadata")


def api(action, **data):
    conn = http.client.HTTPSConnection("192.0.2.229", timeout=5, source_address=("0.0.0.0", 0), context=ssl.create_default_context(cafile="/usr/local/share/ca-certificates/cube.crt"))
    try:
        conn.request(
            "POST",
            "/cube-node/",
            json.dumps(dict(node=node, action=action, **data)),
            {"Authorization": "Bearer " + token, "Content-Type": "application/json"},
        )
        res = conn.getresponse()
        if res.status != 200:
            raise RuntimeError("node API " + str(res.status))
        return json.load(res)
    finally:
        conn.close()


def identity(proc):
    return int((proc / "stat").read_text().rsplit(")", 1)[1].split()[19])


def scope(proc):
    return (proc / "cgroup").read_text().splitlines()[0].split(":", 2)[2]


def inspect_login(proc, name, started, old):
    pid = int(proc.name)
    identifier = hashlib.sha256(f"{boot}:{pid}:{started}".encode()).hexdigest()[:32]
    if identifier in old and old[identifier]["name"] == name:
        return old[identifier]
    record = dict(
        id=identifier,
        name=name,
        auth="unknown",
        fp="",
        ip="",
        at=int(
            (time.time() - time.clock_gettime(time.CLOCK_BOOTTIME) + started / ticks)
            * 1e6
        ),
    )
    logs = subprocess.check_output(
        [
            "journalctl",
            "-b",
            "--no-pager",
            "-o",
            "json",
            "-n",
            "50",
            "_PID=" + str(pid),
            "_UID=0",
            "_EXE=/usr/lib/openssh/sshd-session",
        ],
        text=True,
        timeout=3,
    )
    for line in logs.splitlines():
        item = json.loads(line)
        delta = int(item["__MONOTONIC_TIMESTAMP"]) - started * 1e6 / ticks
        if delta < -20000 or delta > 300_000_000:
            continue
        match = re.fullmatch(
            r"Accepted (publickey|password) for "
            + re.escape(name)
            + r" from ([\da-fA-F.:]+) port \d+ ssh2(?:: [^ ]+ (SHA256:[\w+/]+))?",
            item.get("MESSAGE", ""),
        )
        if match:
            auth, ip, fp = match.groups()
            if auth == "publickey" and not fp:
                continue
            record.update(
                auth=auth, ip=ip, fp=fp or "", at=int(item["__REALTIME_TIMESTAMP"])
            )
    return record


def tunnel_sockets():
    # Only the root-owned loopback listener uses 2222. The source IP alone
    # cannot distinguish a forwarded LAN login from the external SSH entry.
    return {
        "socket:[" + row[9] + "]"
        for line in Path("/proc/net/tcp").read_text().splitlines()[1:]
        if len(row := line.split()) > 9 and row[1] == "0100007F:08AE" and row[3] == "01"
    }


def from_tunnel(proc, sockets):
    if sockets:
        for fd in (proc / "fd").iterdir():
            try:
                if os.readlink(fd) in sockets:
                    return True
            except FileNotFoundError:
                continue
    return False


def starting_user_manager(uid, cg, exe, status, start):
    # PAM sets loginuid before PID 1's executor switches to the user's UID.
    # Readlink can already show systemd by the time we inspect the same PID.
    return (
        cg == f"/user.slice/user-{uid}.slice/user@{uid}.service/init.scope"
        and exe in ("/usr/lib/systemd/systemd-executor", "/usr/lib/systemd/systemd")
        and re.search(r"^PPid:\s+1$", status, re.M) is not None
        and 0 <= time.clock_gettime(time.CLOCK_BOOTTIME) - start / ticks < 8
    )


def snapshot(users):
    sockets = tunnel_sockets()
    byuid = {x["uid"]: k for k, x in users.items()}
    try:
        old = json.loads(cache.read_text())
    except (OSError, ValueError):
        old = {}
    connections = {}
    procs = []
    for p in Path("/proc").glob("[0-9]*"):
        try:
            if int(p.name) <= 1:
                continue
            start = identity(p)
            login = int((p / "loginuid").read_text())
            status = (p / "status").read_text()
            ids = list(
                map(
                    int,
                    re.search(r"^Uid:\s+(.+)$", status, re.M)[1].split(),
                )
            )
            owner = byuid.get(login)
            if not owner and login == 4294967295 and ids[0] == ids[1]:
                owner = byuid.get(ids[0])
            if not owner:
                continue
            name = users[owner]["name"]
            cg = scope(p)
            exe = os.readlink(p / "exe").removesuffix(" (deleted)")
            monitor = exe == "/usr/lib/openssh/sshd-session"
            if (
                monitor
                and ids[0] == 0
                and (p / "cmdline").read_bytes().split(b"\0")[0].decode().strip()
                == f"sshd-session: {name} [priv]"
            ):
                row = inspect_login(p, name, start, old)
                row["external"] = row.get("external", False) or from_tunnel(p, sockets)
                if identity(p) != start:
                    continue
                connections[row["id"]] = (owner, row, cg)
                users[owner]["sessions"].append(row)
            elevated = (
                login in byuid
                and not monitor
                and (ids[1] != login or "/cube-elevated" in cg)
                and not (
                    ids[:2] == [0, 0]
                    and starting_user_manager(login, cg, exe, status, start)
                )
            )
            # Named system services are stopped via systemd below so Restart= cannot respawn them.
            if not elevated and re.fullmatch(
                r"/system.slice/cube-job-"
                + str(ids[0])
                + r"-[a-zA-Z0-9_.-]+[.]service",
                cg,
            ):
                continue
            procs.append((owner, p, start, cg, elevated, monitor))
        except (OSError, ValueError, IndexError, TypeError, subprocess.SubprocessError):
            continue
    cache.write_text(
        json.dumps(
            {i: v[1] for i, v in connections.items() if v[1]["auth"] != "unknown"}
        )
    )
    cache.chmod(0o600)
    return connections, procs


# Only policy-driven stops use this ledger. Interactive disconnect requests
# must continue to report actual exit. All audits hold cube-sessions.lock.
ledger = Path("/run/cube-exit-watch.json")
cgroups = Path("/sys/fs/cgroup")


class ExitWatch:
    def __init__(self):
        try:
            self.pending = json.loads(ledger.read_text())
        except FileNotFoundError:
            self.pending = {}

    def remember(self, key):
        if key not in self.pending:
            self.pending[key] = time.clock_gettime(time.CLOCK_BOOTTIME)
            self.save()

    def save(self):
        tmp = ledger.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.pending))
        tmp.replace(ledger)

    def group(self, path):
        # Pin the cgroup instance even if systemd drops the unit from its list.
        try:
            if populated(path):
                self.remember(f"g:{path.stat().st_ino}:{path}")
                return True
        except FileNotFoundError:
            pass
        return False

    def alive(self, key):
        kind, ident, path = key.split(":", 2)
        p = Path(path)
        try:
            if kind == "g":
                return p.stat().st_ino == int(ident) and populated(p)
            if kind != "p":
                raise ValueError("invalid exit record")
            return identity(p) == int(ident) and not re.search(
                r"^State:\s+[ZX]", (p / "status").read_text(), re.M
            )
        except (FileNotFoundError, ProcessLookupError):
            return False

    def result(self):
        self.pending = {k: v for k, v in self.pending.items() if self.alive(k)}
        self.save()
        if not self.pending:
            return "ok"
        now = time.clock_gettime(time.CLOCK_BOOTTIME)
        return "conditional" if now - max(self.pending.values()) >= 60 else "draining"


def populated(path):
    lines = (path / "cgroup.events").read_text().splitlines()
    if "populated 1" in lines:
        return True
    if "populated 0" in lines:
        return False
    raise ValueError("missing population status")


def stop(proc, start, watch=None):
    try:
        fd = os.pidfd_open(int(proc.name))
        try:
            if identity(proc) == start:
                signal.pidfd_send_signal(fd, signal.SIGKILL)
                if watch is not None:
                    watch.remember(f"p:{start}:{proc}")
                    return
                poll = select.poll()
                poll.register(fd, select.POLLIN)
                if not any(mask & select.POLLIN for _, mask in poll.poll(2500)):
                    raise TimeoutError("process exit not confirmed")
        finally:
            os.close(fd)
    except (FileNotFoundError, ProcessLookupError):
        pass


def reconcile_local():
    """Local membership has no IAM UUID. Never send these sessions to the hub."""
    sockets = tunnel_sockets()
    if not sockets:
        return
    # Read files directly, including primary group membership, even if LDAP is down.
    group = next(
        (
            r.split(":")
            for r in Path("/etc/group").read_text().splitlines()
            if r.startswith("cube-local-external:")
        ),
        None,
    )
    members = set(group[3].split(",")) if group else set()
    removed = {}
    for line in Path("/etc/passwd").read_text().splitlines():
        name, _, uid, gid, *_ = line.split(":")
        if not group or (name not in members and gid != group[2]):
            removed[int(uid)] = name
    for proc in Path("/proc").glob("[0-9]*"):
        try:
            start = identity(proc)
            name = removed.get(int((proc / "loginuid").read_text()))
            if not name:
                continue
            if (
                os.readlink(proc / "exe").removesuffix(" (deleted)")
                != "/usr/lib/openssh/sshd-session"
            ):
                continue
            # Both the monitor and the user's sshd-session worker hold the
            # accepted socket. Closing just [priv] leaves an orphan transport.
            if from_tunnel(proc, sockets):
                stop(proc, start)
        except (OSError, ValueError, IndexError):
            continue


def kill_scope(uid, group):
    # A kernel cgroup kill includes nested sudo scopes and forks racing the scan.
    if not re.fullmatch(
        rf"/user\.slice/user-{uid}\.slice/session-[a-zA-Z0-9]+\.scope", group
    ):
        return False
    try:
        (Path("/sys/fs/cgroup") / group[1:] / "cgroup.kill").write_text("1")
        empty_group(group)
    except FileNotFoundError:
        pass
    return True


def empty_group(group):
    if not group or not group.startswith("/") or ".." in group.split("/"):
        raise ValueError("invalid cgroup path")
    events = Path("/sys/fs/cgroup") / group[1:] / "cgroup.events"
    for _ in range(40):
        try:
            if "populated 0" in events.read_text().splitlines():
                return
        except FileNotFoundError:
            return
        time.sleep(0.05)
    raise TimeoutError("cgroup still populated")


def request_stop(unit, watch):
    # Never turn a failed stop request or missing state into a timed success.
    path = cgroups / "system.slice" / unit
    def state():
        return subprocess.check_output(
            ["systemctl", "show", "-p", "ActiveState", "--value", unit],
            text=True, timeout=4,
        ).strip()

    current = state()
    if current not in ("inactive", "failed", "deactivating"):
        subprocess.run(["systemctl", "stop", "--no-block", unit], check=True, timeout=5)
        current = state()
    if current == "deactivating":
        if not watch.group(path):
            raise RuntimeError("stop not yet confirmed")
    elif current in ("inactive", "failed"):
        if watch.group(path):
            try:
                (path / "cgroup.kill").write_text("1")
            except FileNotFoundError:
                if path.exists():
                    raise
    else:
        raise RuntimeError("stop not yet in progress")


def stop_unit(unit):
    # A systemd stop can finish while processes survive under KillMode=process.
    def field(prop):
        return subprocess.check_output(
            ["/usr/bin/systemctl", "show", "--value", "-p", prop, unit],
            text=True,
            timeout=4,
        ).strip()

    group = field("ControlGroup")
    subprocess.run(["/usr/bin/systemctl", "stop", unit], check=True, timeout=15)
    if field("ActiveState") not in ("inactive", "failed"):
        raise RuntimeError("managed job still active")
    if group:
        empty_group(group)


def end_tasks(user):
    """Stop managed restartable jobs, then sweep the account including detached jobs."""
    uid, name = user["uid"], user["name"]
    units = subprocess.check_output(
        [
            "systemctl",
            "list-units",
            "--type=service",
            "--no-legend",
            "--plain",
            f"cube-job-{uid}-*.service",
        ],
        text=True,
        timeout=5,
    )
    for line in units.splitlines():
        unit = line.split()[0]
        if not re.fullmatch(rf"cube-job-{uid}-[a-zA-Z0-9_.-]+\.service", unit):
            continue
        owner = subprocess.check_output(
            ["systemctl", "show", "-p", "User", "--value", unit], text=True, timeout=4
        ).strip()
        if owner in (name, str(uid)):
            stop_unit(unit)
    for attempt in range(5):
        found = False
        for proc in Path("/proc").glob("[0-9]*"):
            if int(proc.name) <= 1:
                continue
            try:
                start = identity(proc)
                status = (proc / "status").read_text()
                if re.search(r"^State:\s+[ZX]", status, re.M):
                    continue
                ids = re.search(r"^Uid:\s+(.+)$", status, re.M)[1].split()
                if str(uid) in ids[:2] or (
                    proc / "loginuid"
                ).read_text().strip() == str(uid):
                    found = True
                    stop(proc, start)
            except (FileNotFoundError, ProcessLookupError):
                continue
        if not found:
            return True
        time.sleep(0.12)
    return False


def reconcile(check, jobs, close_external, watch):
    reconcile_local()
    roster_cache = Path("/run/cube-ssh-accounts")
    available = True
    try:
        plan = api("plan")
        if "connector" in plan and Path("/usr/local/lib/cube-node/tunnel.py").exists():
            stamp = Path("/etc/cube-push/tunnel.sha")
            if plan["connector"] != (stamp.read_text().strip() if stamp.exists() else "") or (not plan["connector"] and Path("/etc/cube-push/tunnel").exists()):
                subprocess.run(["systemctl","start","--no-block","cube-tunnel-sync.service"],timeout=3,check=False)
        tmp = roster_cache.with_suffix(".tmp")
        tmp.write_text(json.dumps(plan["users"]))
        tmp.replace(roster_cache)
    except (OSError, RuntimeError, ValueError, http.client.HTTPException):
        # Directory authorization can still be checked when the console is down.
        available = False
        plan = dict(users=json.loads(roster_cache.read_text()), commands=[])
    local = Path("/etc/passwd").read_text().splitlines()
    names = {x.split(":")[0] for x in local}
    uids = {int(x.split(":")[2]) for x in local}
    users = {}
    for sub, name in plan["users"].items():
        if name in names:
            continue
        try:
            u = pwd.getpwnam(name)
            if (
                u.pw_uid < 1000
                or u.pw_uid in uids
                or pwd.getpwuid(u.pw_uid).pw_name != name
            ):
                continue
        except KeyError:
            continue
        users[sub] = dict(uid=u.pw_uid, name=name, sessions=[])
    # Measure age at observation, excluding slow directory checks below.
    sampled_at = time.clock_gettime(time.CLOCK_BOOTTIME)
    connections, procs = snapshot(users)
    decisions = {k: check(users[k]["name"], audit=True) for k in {x[0] for x in procs}}
    done = {}
    closing = {
        i
        for i, (owner, row, _) in connections.items()
        if row.get("external") and users[owner]["name"] in close_external
    }
    bulk = {}
    # Only execute a bulk command once, even if the acknowledgement was lost.
    receipts = Path("/run/cube-bulk-receipts")
    receipts.mkdir(mode=0o700, exist_ok=True)
    for f in receipts.iterdir():
        if time.time() - f.stat().st_mtime > 600:
            f.unlink(missing_ok=True)
    for cmd in plan["commands"]:
        owner = cmd["subject"]
        if cmd["kind"] == "all":
            if (
                node == "m"
                or owner not in users
                or not re.fullmatch("[a-f0-9]{32}", cmd["id"])
            ):
                done[cmd["id"]] = "failed:0"
                continue
            receipt = receipts / cmd["id"]
            if receipt.exists():
                done[cmd["id"]] = receipt.read_text() or "failed:0"
                continue
            if not -5_000_000 <= time.time_ns() // 1000 - cmd["at"] < 60_000_000:
                done[cmd["id"]] = "failed:0"
                continue
            receipt.write_text("failed:0")
            bulk[cmd["id"]] = (owner, receipt)
        if owner not in users:
            continue
        matches = []
        unknown = False
        for i, (k, row, cg) in connections.items():
            if k != owner:
                continue
            if cmd["kind"] == "all" or (cmd["kind"] == "session" and cmd["item"] == i):
                matches.append(i)
            if cmd["kind"] == "key" and row["at"] <= cmd["at"]:
                if row["auth"] == "unknown":
                    unknown = True
                if cmd["item"] == row["fp"]:
                    matches.append(i)
        closing.update(matches)
        done[cmd["id"]] = (
            ("unknown" if unknown else "closed" if matches else "gone")
            + ":"
            + str(len(matches))
        )
    groups = {
        (connections[i][0], connections[i][2].split("/cube-elevated")[0])
        for i in closing
    }
    for owner, group in groups:
        if node != "m":
            kill_scope(users[owner]["uid"], group)
    for k, p, start, cg, elevated, monitor in procs:
        rule = decisions[k]
        name = users[k]["name"]
        scoped = bool(re.search(r"/session-[a-zA-Z0-9]+\.scope(?:/|$)", cg))
        exact = scoped and any(
            k == owner and (cg == group or cg.startswith(group + "/"))
            for owner, group in groups
        )
        detached = not scoped or not any(
            owner == k and (cg == group or cg.startswith(group + "/"))
            for owner, _, group in connections.values()
        )
        if (
            rule == 13
            and elevated
            and scoped
            and "/cube-elevated" not in cg
            and not exact
            and name not in jobs
        ):
            # PAM may have moved this same sudo process while LDAP was queried.
            # Never exempt a process from explicit disconnect or job cleanup.
            try:
                current = scope(p)
                # A slow NSS lookup can keep the setuid sudo front end in
                # its original session for longer than the sampling window.
                # PAM must still authorize and tag the actual command.
                if (
                    current == cg
                    and os.readlink(p / "exe") == "/usr/bin/sudo"
                    and (p / "status").read_text().split("Uid:", 1)[1].split()[:2]
                    == [str(users[k]["uid"]), "0"]
                ):
                    continue
                if current == cg + "/cube-elevated-limited":
                    continue
            except FileNotFoundError:
                continue
        if (
            (exact and (node != "m" or monitor or elevated))
            or (rule == 10 and not detached)
            or (rule in (10, 12) and elevated)
            or (
                rule == 13
                and elevated
                and "/cube-elevated-limited" not in cg
                # Before PAM opens a session sudo and its LDAP helper briefly
                # have euid 0 in the ordinary login scope. Re-sample next tick.
                and (
                    "/cube-elevated" in cg
                    or not scoped
                    or sampled_at - start / ticks > 8
                )
            )
            or (name in jobs and detached)
        ):
            stop(p, start, None if exact else watch)
    for command, (owner, receipt) in bulk.items():
        if end_tasks(users[owner]):
            done[command] = "closed:" + str(len(users[owner]["sessions"]))
        else:
            done[command] = "failed:0"
        receipt.write_text(done[command])
    if closing:
        time.sleep(0.15)
        remaining, _ = snapshot({k: dict(v, sessions=[]) for k, v in users.items()})
        for i in closing:
            if i in remaining:
                raise RuntimeError("session did not close")
        for v in users.values():
            v["sessions"] = [r for r in v["sessions"] if r["id"] not in closing]
    if not available:
        return False
    api("report", info=users, done=done)
    return 11 not in decisions.values()


if __name__ == "__main__":
    if sys.argv[1] == "keys":
        from replica import read
        for key in read()["bundle"]["users"].get(sys.argv[2],{}).get("keys",[]):
            print(key)
    elif sys.argv[1] == "mark" and os.getenv("PAM_TYPE") == "open_session":
        parent = Path("/proc") / str(os.getppid())
        if int((parent / "loginuid").read_text()) in (0, 4294967295):
            sys.exit()
        group = scope(parent)
        if re.fullmatch(
            r"/user.slice/user-\d+.slice/session-[a-zA-Z0-9]+.scope", group
        ):
            tag = (
                "cube-elevated-limited"
                if os.getenv("PAM_SERVICE") == "cube-limited"
                else "cube-elevated"
            )
            dest = Path("/sys/fs/cgroup") / group[1:] / tag
            dest.mkdir(exist_ok=True)
            (dest / "cgroup.procs").write_text(parent.name)
