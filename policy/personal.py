"""Self service and a small authenticated inventory protocol for the SSH nodes."""

import threading, ipaddress, socket
import http.client
import pwd
import base64, hashlib, hmac, json, os, re, psycopg, subprocess, time, uuid
from contextlib import closing, nullcontext
from pathlib import Path
import engine as e
import storage

tokens = json.loads((Path(os.environ["CREDENTIALS_DIRECTORY"]) / "nodes").read_text())


def validate(key):
    if (
        not isinstance(key, str)
        or len(key) > 8192
        or "\n" in key.strip()
        or "\r" in key.strip()
    ):
        raise ValueError("请粘贴一行 OpenSSH 公钥")
    parts = key.strip().split(None, 2)
    if len(parts) < 2 or not re.fullmatch(
        "ssh-(ed25519|rsa)|ecdsa-sha2-nistp(256|384|521)|sk-(ssh-ed25519|ecdsa-sha2-nistp256)@openssh.com",
        parts[0],
    ):
        raise ValueError(
            "只接受 Ed25519、ECDSA、RSA 或安全密钥公钥，不接受私钥、证书或命令选项"
        )
    try:
        raw = base64.b64decode(parts[1], validate=True)
        kind = parts[0].encode()
        if not raw.startswith(len(kind).to_bytes(4, "big") + kind):
            raise ValueError
        body = parts[0] + " " + base64.b64encode(raw).decode()
        fp = "SHA256:" + base64.b64encode(hashlib.sha256(raw).digest()).decode().rstrip(
            "="
        )
        out = subprocess.run(
            ["/usr/bin/ssh-keygen", "-l", "-E", "sha256", "-f", "-"],
            input=body + "\n",
            text=True,
            capture_output=True,
            timeout=3,
            check=True,
        ).stdout.split()
        if out[1] != fp or int(out[0]) < (2048 if parts[0] == "ssh-rsa" else 256):
            raise ValueError
    except (ValueError, IndexError, subprocess.SubprocessError):
        raise ValueError("公钥格式无效或长度不足")
    return body, fp


# Only the stable UUID-to-login inventory is shared between simultaneous checks.
# Access, key lookup and mutations always use current authorization.
inventory_lock = threading.Lock()
inventory_until = 0.0
inventory = {}


def current_names(roster):
    global inventory, inventory_until
    with inventory_lock:
        if time.monotonic() >= inventory_until:
            inventory = {k: v["username"] for k, v in roster().items() if v["posix"]}
            inventory_until = time.monotonic() + 6
        return inventory


def node_api(header, data, get, roster):
    node = data["node"]
    if node in e.NODES and e.BY_ID[node].get("registered"):
        key = storage.scalar("SELECT client FROM enrolled WHERE id=%s", (node,))
        if (
            data.get("instance") != e.BY_ID[node]["instance"]
            or not key
            or not header.startswith("Bearer ")
            or not hmac.compare_digest(
                hashlib.sha256(header[7:].encode()).hexdigest(), key
            )
        ):
            raise PermissionError
    elif node not in e.NODES or not hmac.compare_digest(
        header, "Bearer " + tokens[node]
    ):
        raise PermissionError
    now = time.time_ns() // 1000
    with storage.connect() as db:
        if data["action"] == "tunnel" and e.BY_ID[node].get("registered"):
            row = db.execute(
                "SELECT connector,wan FROM enrolled WHERE id=%s AND client=%s",
                (node, key),
            ).fetchone()
            if not row:
                raise PermissionError()
            return dict(token=row[0] if row[1] else None)
        if data["action"] == "snapshot":
            generation, payload = db.execute(
                "SELECT generation,payload FROM node_replica WHERE node=%s", (node,)
            ).fetchone()
            return dict(generation=generation, bundle=payload)
        if data["action"] == "plan":
            extra = {}
            if e.BY_ID[node].get("registered"):
                row = db.execute(
                    "SELECT connector,wan FROM enrolled WHERE id=%s AND client=%s",
                    (node, key),
                ).fetchone()
                if not row:
                    raise PermissionError()
                extra["connector"] = (
                    hashlib.sha256(row[0].encode()).hexdigest()
                    if row[0] and row[1]
                    else ""
                )
            return dict(
                **extra,
                users=current_names(roster),
                commands=[
                    dict(id=i, subject=k, kind=t, item=f, at=a)
                    for i, k, t, f, a in db.execute(
                        "select id,subject,kind,item,at from commands where node=%s and result is null order by at limit 100",
                        (node,),
                    )
                ],
            )
        if data["action"] != "report":
            raise PermissionError
        info = data["info"] if node != "m" else {}
        db.execute(
            "insert into reports values(%s,%s,%s) on conflict(node) do update set seen=excluded.seen,payload=excluded.payload where reports.seen<excluded.seen",
            (node, now, json.dumps(info)),
        )
        for k, user in info.items():
            for row in user["sessions"]:
                db.execute(
                    "insert into logins values(%s,%s,%s,%s,%s) on conflict(node,subject,id) do update set detail=excluded.detail,at=excluded.at where logins.detail<>excluded.detail",
                    (node, k, row["id"], json.dumps(row), int(row["at"])),
                )
        db.execute("delete from logins where at<%s", (now - 90 * 86400 * 1000000,))
        for i, r in data["done"].items():
            if not re.fullmatch(r"(closed|gone|unknown|failed):[0-9]+", r):
                raise ValueError
            db.execute(
                "update commands set result=%s where node=%s and id=%s and result is null",
                (r, node, i),
            )
        return {}


def handle(route, data, actor, get, config):
    if route == "recent-logins" and data != {}:
        raise PermissionError
    admin = actor["is_superuser"]
    me = get(f"users/{actor['pk']}/")
    own = data.get("subject", me["uuid"]) == me["uuid"]
    if (
        not e.managed_user(me)
        or not me["is_active"]
        or (
            admin
            and not e.owner(me)
            and not e.evaluate(config, e.identity(me))["iam_root"]["value"]
        )
    ):
        raise PermissionError
    subject = me["uuid"] if own else str(uuid.UUID(data["subject"]))
    if not admin:
        if (
            me["type"] != "internal"
            or me["is_superuser"]
            or not me["is_active"]
            or me["pk"] != actor["pk"]
        ):
            raise PermissionError
        rights = e.evaluate(config, e.identity(me))
        if not own and not rights["iam_admin"]["value"]:
            raise PermissionError
    u = me if own else get("users/?uuid=" + subject)["results"][0]
    if (
        u["uuid"] != subject
        or e.identity(u)["archived"]
        or u["type"] != "internal"
        or not e.managed_user(u)
        or (u["is_superuser"] and not admin)
    ):
        raise PermissionError
    rights = e.evaluate(config, e.identity(u))
    hosts = {n: ip for n, ip in e.NODES.items() if rights["ssh_" + n]["value"]}
    if own and not (hosts or rights["iam"]["value"]):
        raise PermissionError
    if route == "recent-logins":
        from lifecycle import directory

        return directory({"action": "recent-logins", "subject": me["uuid"]})
    manage = route in {"ssh-sessions", "close-node", "close-session"}
    if manage and not own and not admin and e.admin_reserved(config, subject):
        raise PermissionError
    if (
        not manage
        and not own
        and not admin
        and (
            e.admin_reserved(config, subject)
            or e.reserved_ssh(config, subject)
            or e.evaluate(config, dict(e.identity(u), is_active=True))["ssh_m"]["value"]
        )
    ):
        raise PermissionError
    if route in ("usage", "linked-account"):
        import modules
        from urllib.parse import urlsplit

        key = data.get("instance")
        app = e.WEB.get(key) if isinstance(key, str) else None
        linked = route == "linked-account"
        kinds = ("ai", "overleaf") if linked else ("usage",)
        if not (own and app and app.get("kind") in kinds
                and app.get("phase") == "active" and rights.get(key, {}).get("value")):
            raise PermissionError
        target = urlsplit(app["origin"])
        conn = http.client.HTTPSConnection(target.hostname, target.port, timeout=10, source_address=("0.0.0.0", 0))
        try:
            token = modules.secret(app, "bindings" if linked else "summary")
            conn.request(
                "POST",
                "/internal/cube-bindings" if linked else "/internal/personal-usage",
                json.dumps(dict(op="lookup", client=key, uid=subject, instance=app["instance"]) if linked else dict(subject=subject)),
                {
                    "Authorization": "Bearer " + token,
                    "Content-Type": "application/json",
                },
            )
            res = conn.getresponse()
            if res.status != 200:
                raise RuntimeError
            return json.load(res)
        finally:
            conn.close()
    now = time.time_ns() // 1000
    with storage.connect() as db:

        def rows(sql):
            return list(
                db.cursor(row_factory=psycopg.rows.dict_row).execute(sql, (subject,))
            )

        def enqueue(n, kind, item):
            db.execute(
                "insert into commands values(%s,%s,%s,%s,%s,%s,null)",
                (uuid.uuid4().hex, n, subject, kind, item, now),
            )

        info = {}
        for n, t, payload in db.execute("select * from reports"):
            if n != "m" and (n in hosts or not own):
                row = json.loads(payload).get(subject)
                if row and row["name"] == u["username"]:
                    info[n] = dict(**row, seen=t, online=0 <= now - t < 20_000_000)
        compute = {n for n in e.NODES if n != "m" and (n in hosts or not own)}
        if route == "ssh-sessions":
            return dict(
                username=u["username"],
                nodes=sorted(compute),
                history=[
                    dict(node=node, **json.loads(detail))
                    for node, detail in db.execute(
                        "select node,detail from logins where subject=%s and node=ANY(%s) "
                        "order by at desc, node, id limit 30",
                        (subject, sorted(compute)),
                    )
                ] if own and compute else [],
                info={n: v for n, v in info.items() if n in compute},
                results=rows(
                    "select node,kind,item,at,result from commands where subject=%s and node!='m' and kind in ('session','all') order by at desc limit 12"
                ),
            )
        if route != "profile":
            db.execute("SELECT pg_advisory_xact_lock(71932,6)")
            if own and not hosts:
                raise PermissionError
            if route == "add-key" and own:
                body, item = validate(data["key"])
                label = data["label"].strip()
                if not 1 <= len(label) <= 80 or not label.isprintable():
                    raise ValueError("备注应为 1 至 80 个可见字符")
                if len(rows("select id from keys where subject=%s")) >= 32:
                    raise ValueError("最多保存 32 把公钥")
                try:
                    db.execute(
                        "insert into keys values(%s,%s,%s,%s,%s,%s)",
                        (subject, uuid.uuid4().hex, item, body, label, now),
                    )
                except psycopg.IntegrityError:
                    raise ValueError("公钥已登记")
            elif route == "revoke-key":
                hit = db.execute(
                    "select fp from keys where id=%s and subject=%s",
                    (data["id"], subject),
                ).fetchone()
                if not hit:
                    raise ValueError("公钥已变更，请刷新")
                item = hit[0]
                db.execute("delete from keys where id=%s", (data["id"],))
                if data.get("close") is True:
                    route = "revoke-and-close"
                    for node in e.NODES:
                        if node != "m":
                            enqueue(node, "key", item)
            elif route == "close-node":
                item = data["node"]
                targets = compute if item == "all" else {item}
                if not targets or not targets <= compute:
                    raise PermissionError
                for n in targets:
                    if not info.get(n, {}).get("online"):
                        raise ValueError(
                            "节点离线或回执过期，未执行。请刷新后单独选择在线节点。"
                        )
                for n in targets:
                    enqueue(n, "all", n)
            elif route == "close-session":
                n = data["node"]
                item = data["id"]
                if (
                    n not in compute
                    or not info.get(n, {}).get("online")
                    or not any(x["id"] == item for x in info[n]["sessions"])
                ):
                    raise PermissionError
                enqueue(n, "session", item)
            else:
                raise PermissionError
            db.execute(
                "insert into audit values(%s,%s,%s,%s,%s)",
                (subject, actor["username"], route, item, now),
            )
            print(
                "credential event", actor["username"], subject, route, item, flush=True
            )
            return dict(ok=True)
        response = dict(username=u["username"], subject=subject, info=info, hosts=hosts)
        if hosts or not own:
            response.update(
                keys=rows(
                    "select id,fp,body,label,created from keys where subject=%s order by created desc"
                ),
                audit=rows(
                    "select actor,action,item,at from audit where subject=%s order by at desc limit 30"
                ),
                results=[
                    x
                    for x in rows(
                        "select node,kind,item,at,result from commands where subject=%s order by at desc limit 30"
                    )
                    if x["node"] != "m" and (x["node"] in hosts or not own)
                ],
            )
        if own:
            if "m" in hosts:
                try:
                    response["managementUid"] = pwd.getpwnam(u["username"]).pw_uid
                except (KeyError, OSError):
                    pass
            response["lan"] = {n: lan_address(n) for n in hosts}
            response["external"], response["externalStatus"] = external_ssh(rights, db=db)
            response["rights"] = [
                dict(title=e.KEYS[k], source=v["source"], value=v["value"])
                for k, v in e.display_rights(rights).items()
                if (k in e.ACCESS and v["value"]) or (hosts and k in e.SAFETY)
            ]
            response["linkedApps"] = [
                dict(id=k, title=a["title"]) for k, a in e.WEB.items()
                if a.get("kind") in ("ai", "overleaf") and a.get("phase") == "active"
                and rights.get(k, {}).get("value")
            ]
            response["ledgers"] = [
                dict(id=k, title=a["title"]) for k, a in e.WEB.items()
                if a.get("kind") == "usage" and a.get("phase") == "active"
                and rights.get(k, {}).get("value")
            ]
        return response


def management_ssh_active():
    # The management tunnel is installed manually, outside enrollment.
    if not Path("/etc/ssh/cube-external.conf").is_file():
        return False
    try:
        unit = subprocess.run(
            ["/usr/bin/systemctl", "is-active", "cube-external.service"],
            capture_output=True, timeout=1,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if unit.returncode == 0 and unit.stdout.strip() == b"active":
        return True
    return False if unit.stdout.strip() in (b"inactive", b"failed") else None


def external_ssh(rights, *, db=None, node=None):
    """Return usable SSH addresses and IAM root diagnostics for the current user."""
    root = rights["iam_root"]["value"]
    nodes = [
        n for n in e.NODES
        if (not node or node == n) and rights["ssh_" + n]["value"]
        and (root or rights[e.EXTERNAL[n]]["value"])
    ]
    domain = os.getenv("CUBE_EXTERNAL_DOMAIN")
    addresses, status, enrolled = {}, {}, {}
    if any(n != "m" for n in nodes):
        with nullcontext(db) if db is not None else storage.connect() as conn:
            # The policy flag is set before Tunnel, Access and DNS converge.
            enrolled = {n: (phase, wan, dns) for n, phase, wan, dns in conn.execute(
                "SELECT id,phase,wan,app->>'externalDns' FROM enrolled"
            )}
    for n in nodes:
        message = None
        if n == "m":
            active = management_ssh_active()
            if active is None:
                message = "无法确认管理节点外网 SSH 服务状态"
            elif not active:
                message = "该节点尚未开通外网 SSH"
        else:
            phase, wan, dns = enrolled.get(n, (None, False, None))
            if not wan:
                message = "该节点尚未开通外网 SSH"
            elif phase != "active":
                message = "该节点外网 SSH 尚未就绪"
        if not message and not domain:
            message = "尚未配置外网域名"
        if not message and not rights[e.EXTERNAL[n]]["value"]:
            message = "当前策略未允许外网 SSH"
        if not message:
            addresses[n] = dns if n != "m" and dns else node_host(n, domain)
        elif root:
            status[n] = message
    return addresses, status


def lan_address(app):
    # Only resolve known application names from the local configuration.
    domain = os.getenv("CUBE_INTERNAL_DOMAIN")
    if not domain or app not in {*e.NODES, *e.WEB, "iam"}:
        return None
    if e.BY_ID[app].get("origin"):
        from urllib.parse import urlsplit
        name=urlsplit(e.BY_ID[app]["origin"]).hostname
    elif app in e.NODES:
        name = e.BY_ID[app].get("internalDns") or node_host(app, domain)
    else:
        name = (
            ("id" if app == "iam" else e.BY_ID[app].get("dns", app))
            + os.getenv("CUBE_HOST_SUFFIX", "")
            + "."
            + domain
        )
    try:
        addr = socket.gethostbyname(name)
    except OSError:
        addr = None
    return dict(name=name, ip=addr)


def node_host(node, domain):
    if not domain:
        return None
    name = e.BY_ID[node].get("dns", node)
    return name + os.getenv("CUBE_HOST_SUFFIX", "") + "." + domain


def _agent_version(agent):
    parts = []
    for field in ("major", "minor", "patch", "patch_minor"):
        value = (agent or {}).get(field)
        if value is None or value == "":
            break
        parts.append(str(value))
    return ".".join(parts)


def record_device(headers, data, external, get):
    """Only the authenticated browser can describe its own current sign-in."""
    from datetime import datetime, timezone
    cookie = headers.get("Cookie", "")
    if not cookie.removeprefix("authentik_session=") or not isinstance(data, dict):
        raise PermissionError()
    page = 1
    while True:
        result = get(f"authenticated_sessions/?page_size=100&page={page}", cookie)
        item = next((s for s in result["results"] if s["current"]), None)
        if item:
            break
        if page >= result["pagination"]["total_pages"]:
            raise PermissionError()
        page += 1
    pk = int(item["user"])
    subject = str(uuid.UUID(get(f"users/{pk}/")["uuid"]))
    sid = str(uuid.UUID(item["uuid"]))
    expiry = datetime.fromisoformat(item["expires"])
    if expiry <= datetime.now(timezone.utc):
        raise PermissionError()
    peer = ipaddress.ip_address(headers["X-Cube-Client-IP"])
    addr = str(peer)
    if external and peer.is_loopback:
        forwarded = headers.get("X-Cube-Tunnel-IP")
        addr = str(ipaddress.ip_address(forwarded)) if forwarded else None
    client = data.get("client")
    names = {"": "Cube ID", "portal": "Cube Portal", "cloudflare-access-test": "Cloudflare Access"}
    app = (names.get(client) or e.WEB.get(client, {}).get("title")) if isinstance(client, str) else None
    def version(name):
        v = data.get(name)
        return v if isinstance(v, str) and re.fullmatch(r"[0-9]{1,6}(?:\.[0-9]{1,6}){0,3}", v) else None
    ua = item.get("user_agent") or {}
    system = (ua.get("os") or {}).get("family")
    platform = version("platform")
    os_version = None
    if system in ("Mac OS X", "macOS", "Android") and platform:
        os_version = platform
    elif system == "Windows" and platform:
        # Chromium reports a Windows API contract number, not the product version.
        major = int(platform.split(".")[0])
        if major >= 13:
            os_version = "11"
        elif 1 <= major <= 10:
            os_version = "10"
    browser = ua.get("user_agent") or {}
    full = version("browser")
    if (browser.get("family") not in ("Chrome", "Edge", "Chromium", "HeadlessChrome", "Chrome Mobile")
            or not full or full.split(".")[0] != str(browser.get("major"))):
        full = None
    with storage.connect() as db:
        db.execute("DELETE FROM origins WHERE expires<=%s", (int(time.time()),))
        db.execute(
            "INSERT INTO origins(subject,sid,source,ip,expires,login_app,os_version,browser_version) "
            "VALUES(%s,%s,%s,%s,%s,%s,%s,%s) ON CONFLICT(subject,sid) DO NOTHING",
            (subject, sid, "外网" if external else "内网", addr, int(expiry.timestamp()), app, os_version, full),
        )


def web_sessions(actor, current_sid, get, data):
    """Always derive identity and current session from the same browser cookie."""
    from portal_oidc import session_channel
    from datetime import datetime, timezone

    key = (
        (Path(os.environ["CREDENTIALS_DIRECTORY"]) / "slo-console").read_text().strip()
    )
    if set(data) - {"end", "subject"} or not isinstance(data.get("end", ""), str):
        raise PermissionError()
    me = get(f"users/{actor['pk']}/")
    cfg = e.read()
    if not me["is_active"] or me["type"] != "internal" or not e.managed_user(me):
        raise PermissionError()
    rights = e.evaluate(cfg, e.identity(me))
    own = data.get("subject", me["uuid"]) == me["uuid"]
    if own:
        if not rights["iam"]["value"]:
            raise PermissionError()
        user = me
    else:
        subject = str(uuid.UUID(data["subject"]))
        if not (
            e.owner(me) or (me["is_superuser"] and rights["iam_root"]["value"])
        ) and (not rights["iam_admin"]["value"] or e.admin_reserved(cfg, subject)):
            raise PermissionError()
        found = get("users/?uuid=" + subject)["results"]
        if len(found) != 1:
            raise PermissionError()
        user = found[0]
        if (
            user["uuid"] != subject
            or user["type"] != "internal"
            or not e.managed_user(user)
            or (e.pinned(user) and not rights["iam_root"]["value"])
            or e.identity(user)["archived"]
        ):
            raise PermissionError()
    page = 1
    sessions = {}
    now = datetime.now(timezone.utc)
    while True:
        with closing(session_channel()) as conn:
            conn.request(
                "POST",
                "/portal-slo/list",
                headers={
                    "Authorization": "Bearer " + key,
                    "X-Cube-Subject": user["uuid"],
                    "X-Cube-User": str(user["pk"]),
                    "X-Cube-Page": str(page),
                },
            )
            response = conn.getresponse()
            if response.status != 200:
                raise RuntimeError()
            result = json.load(response)
        for item in result["results"]:
            if (
                item["user"] != user["pk"]
                or datetime.fromisoformat(item["expires"]) <= now
            ):
                continue
            ua = item["user_agent"] or {}
            sid = str(uuid.UUID(item["uuid"]))
            sessions[sid] = dict(
                id=sid,
                current=own and current_sid == sid,
                ip=None,
                source=None,
                browser=(ua.get("user_agent") or {}).get("family"),
                browserVersion=_agent_version(ua.get("user_agent")),
                osVersion=_agent_version(ua.get("os")),
                os=(ua.get("os") or {}).get("family"),
                device=(ua.get("device") or {}).get("family"),
                brand=(ua.get("device") or {}).get("brand"),
                model=(ua.get("device") or {}).get("model"),
                userAgent=item.get("last_user_agent") or ua.get("string"),
                last=item["last_used"],
                expires=item["expires"],
            )
        if page >= result["pagination"]["total_pages"]:
            break
        page += 1
    if sum(x["current"] for x in sessions.values()) != int(own):
        raise PermissionError()
    with storage.connect() as db:
        for sid, source, addr, app, os_version, full in db.execute(
            "SELECT sid,source,ip,login_app,os_version,browser_version FROM origins "
            "WHERE subject=%s AND expires>%s", (user["uuid"], int(time.time()))
        ):
            if sid in sessions:
                row = sessions[sid]
                row.update(source=source, ip=addr, loginApp=app)
                row["osVersion"] = os_version or row["osVersion"]
                row["browserVersion"] = full or row["browserVersion"]
    target = data.get("end")
    if not target:
        return dict(
            username=user["username"],
            own=own,
            sessions=sorted(
                sessions.values(),
                key=lambda x: (x["current"], x["last"] or ""),
                reverse=True,
            ),
        )
    others = [sid for sid, row in sessions.items() if not row["current"]]
    if target != "others" and target not in others:
        raise PermissionError()

    closed = failed = 0
    for sid in others if target == "others" else [target]:
        conn = session_channel()
        try:
            conn.request(
                "POST",
                "/portal-slo/logout",
                headers={
                    "Authorization": "Bearer " + key,
                    "X-Cube-Subject": user["uuid"],
                    "X-Cube-Session": sid,
                },
            )
            if conn.getresponse().status == 204:
                closed += 1
            else:
                failed += 1
        except (OSError, http.client.HTTPException):
            failed += 1
        finally:
            conn.close()
    print("web logout", me["username"], user["username"], closed, failed, flush=True)
    return dict(closed=closed, failed=failed)
