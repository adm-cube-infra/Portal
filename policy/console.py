from uuid import uuid4
import os, sys, ssl, json, http.client, socketserver, socket, threading, time, hashlib
from pathlib import Path
from http.server import BaseHTTPRequestHandler

sys.path.insert(0, "/usr/local/lib/cube-policy")
import engine as e
import impact
import personal, portal_oidc, mailbox_verify
import lifecycle, operations as ops, rollout
from contextlib import nullcontext

suffix = os.getenv("CUBE_HOST_SUFFIX", "")
domains = [os.getenv("CUBE_INTERNAL_DOMAIN"), os.getenv("CUBE_EXTERNAL_DOMAIN")]
sites = {"portal" + suffix + "." + d for d in domains if d}


def browser_links(app, host):
    links = app.get("links", {})
    if app.get("origin"):
        if domains[1] and host=="portal"+suffix+"."+domains[1]:
            if not app.get("published"):
                return {}
            return {label:app["publicOrigin"]+url[len(app["origin"]):] for label,url in links.items()}
        return links
    if host == "192.0.2.229":
        return links
    from urllib.parse import urlsplit

    return {
        label: urlsplit(url)
        ._replace(
            scheme="https",
            netloc=app.get("dns", app["id"]) + host.removeprefix("portal"),
        )
        .geturl()
        for label, url in links.items()
    }


import storage

lock = storage.Lock(1)
wake = threading.Event()
binding_target = None
binding_condition = threading.Condition()
binding_writing = False
binding_revision = 0


def binding_status(revision):
    with binding_condition:
        if revision == binding_revision:
            binding_condition.wait_for(
                lambda: revision != binding_revision,
                timeout=1 if bool(storage.pending()) else 10,
            )
        return dict(
            busy=binding_writing or bool(storage.pending()), revision=binding_revision
        )


reader = json.loads((Path(os.environ["CREDENTIALS_DIRECTORY"]) / "reader").read_text())[
    "token"
]


def get(path, cookie=None, *, hostname=None):
    conn = http.client.HTTPSConnection(hostname or "192.0.2.229", context=ssl.create_default_context(), timeout=5)
    try:
        conn.request(
            "GET",
            "/api/v3/core/" + path,
            headers={"Cookie": cookie}
            if cookie
            else {"Authorization": "Bearer " + reader},
        )
        res = conn.getresponse()
        if res.status in (401, 403):
            raise PermissionError()
        if res.status != 200:
            raise RuntimeError()
        return json.load(res)
    finally:
        conn.close()


def roster(include_owner=False, include_archive=False, names=None):
    page = 1
    users = {}
    while True:
        data = get(f"users/?page_size=100&page={page}")
        for u in data["results"]:
            if not e.managed_user(u):
                continue
            if names is not None and not u.get("path", "").startswith(
                "users/cube-archive/"
            ):
                names[u["uuid"]] = dict(
                    username=u["username"],
                    name=u.get("name") or u["username"],
                    note="",
                    revision=0,
                )
            if include_owner or not e.pinned(u):
                person = e.identity(u)
                if not person["archived"] or include_archive:
                    users[u["uuid"]] = person
        if page >= data["pagination"]["total_pages"]:
            return users
        page += 1


def reconcile_native(cfg, people=None):
    if people is None:
        people = roster(include_archive=True)
    if cfg.get("node_public"):
        ext_people = roster(include_owner=True, include_archive=True)
        wanted_ext = {
            node: sorted(
                uid
                for uid, v in ext_people.items()
                if e.evaluate(cfg, v)[e.EXTERNAL[node]]["value"]
            )
            for node in cfg["node_public"]
        }
        result = lifecycle.directory(
            {
                "action": "sync-external",
                "revision": cfg["revision"],
                "members": wanted_ext,
            }
        )
        if result.get("matched") is not True:
            raise RuntimeError("external group mismatch")
    actual = {k for k, v in people.items() if v["native"]}
    wanted = {k for k, v in people.items() if e.evaluate(cfg, v)["iam_root"]["value"]}
    if actual != wanted:
        result = lifecycle.directory({"action": "sync-native"})
        if set(result["members"]) != wanted:
            raise RuntimeError("native projection changed")
        print("native membership reconciled", cfg["revision"], flush=True)


def finish_transfer():
    """Called under the writer lock. Receipt consumption and publication commit together."""
    raw = storage.pending()
    if not raw or not raw.startswith("{"):
        return
    event = json.loads(raw)
    if not event.get("ready") or not event.get("transfer"):
        return
    new = e.transfer_policy(e.read(), event["uid"], event["app"], event["id"], event["transfer"])
    commit(new, event["actor"], binding=raw)
    return new["revision"]


def recover():
    while True:
        try:
            with lock:
                lifecycle.recover(commit)
                if not binding_writing and not ops.records(True):
                    finish_transfer()
        except Exception as err:
            print("account recovery failed", type(err).__name__, flush=True)
        time.sleep(5)


def retry_native():
    last = 0
    checked_retired = False
    while True:
        try:
            cfg = e.read()
            if cfg["revision"] != rollout.native or time.monotonic() - last > 30:
                if not checked_retired:
                    if any(app["phase"]=="removed" for app in cfg.get("modules",[])):
                        if not lifecycle.directory({"action":"retired-modules"}).get("ok"):
                            raise RuntimeError("directory cleanup pending")
                    checked_retired = True
                if cfg["revision"] != rollout.native:
                    import modules
                    modules.project_directory(cfg)
                reconcile_native(cfg)
                rollout.native = cfg["revision"]
                last = time.monotonic()
            with storage.Lock(4):
                rollout.verify(cfg)
        except Exception as err:
            rollout.native = 0
            print("reconciliation failed", type(err).__name__, flush=True)
        wake.wait(1)
        wake.clear()


def commit(cfg, actor, ident=None, *, binding=None):
    cfg = cfg.copy()
    cfg.pop("approved", None)
    create_policy = not ident
    if create_policy:
        ident = uuid4().hex
    else:
        cfg["scope"] = ["user:" + cfg["account_event"]["uuid"]]
    cfg.update(operation=ident, actor=actor, time=int(time.time()))
    ops.publish(cfg, create_policy=create_policy, binding=binding)
    wake.set()
    return ident


def panel_allowed(cfg, rights):
    if cfg["modes"]["iam"] != "follow" or "external_iam" in cfg["force"]:
        return rights is not None and rights["external_iam"]["value"]
    return (
        rights is None
        or rights["iam"]["value"]
        or any(rights["ssh_" + n]["value"] for n in e.NODES)
    )


def external_rights(actor, cfg):
    account = get(f"users/{actor['pk']}/")
    if not e.managed_user(account):
        raise PermissionError()
    if account["type"] != "internal" or not account["is_active"]:
        raise PermissionError()
    return e.evaluate(cfg, e.identity(account))


issuer = "https://example-team.cloudflareaccess.com"


def native_allowed(token, cookie):
    if not cookie or not token or len(token) > 8192:
        return False
    try:
        import jwt

        config = json.loads(Path("/etc/cube-policy/native-admin.json").read_text())
        if not config["aud"] or jwt.get_unverified_header(token)["alg"] != "RS256":
            return False
        global native_keys
        if native_keys is None:
            native_keys = jwt.PyJWKClient(issuer + "/cdn-cgi/access/certs", timeout=4)
        key = native_keys.get_signing_key_from_jwt(token)
        claims = jwt.decode(
            token,
            key.key,
            algorithms=["RS256"],
            issuer=issuer,
            audience=config["aud"],
            options={"require": ["exp", "iat"]},
        )
        if claims.get("type") != "app":
            return False
        actor = get("users/me/", cookie)["user"]
        u = get(f"users/{actor['pk']}/")
        if not e.managed_user(u) or not u["is_superuser"] or not u["is_active"]:
            return False
        email = (
            "akadmin@example.test"
            if e.owner(u) and u["email"] == "root@example.com"
            else u["email"]
        )
        rights = e.evaluate(e.read(), e.identity(u))
        return (
            email
            and claims.get("email") == email
            and (e.owner(u) or u["email"] == email)
            and rights["iam_root"]["value"]
            and rights["external_iam"]["value"]
        )
    except Exception:
        return False


native_keys = None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, code, obj):
        try:
            self.send_json(code, obj)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def send_json(self, code, obj):
        body = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Cube-Time", str(time.time_ns() // 1000000))
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        try:
            import jwks
            matched = jwks.PATH.fullmatch(self.path.split("?",1)[0])
            if matched:
                return jwks.serve(self,matched[1])
            cookie = self.headers.get("Cookie")
            if self.headers.get("Host") in sites and self.path.startswith("/oidc/"):
                return portal_oidc.handle(self, "portal" + suffix + "." + domains[0])
            if self.path == "/native-admin-check":
                valid = self.headers.get("Host") == "id" + suffix + "." + domains[
                    1
                ] and native_allowed(self.headers.get("X-Cube-JWT"), cookie)
                return self.reply(200 if valid else 403, {})
            raise PermissionError()
        except PermissionError:
            return self.reply(403, {})
        except Exception as exc:
            print("Portal error", type(exc).__name__, flush=True)
            return self.reply(503, {})

    def my_avatar(self):
        # A simple text POST keeps the subject out of URLs. Only this read
        # permits credentialed requests from a registered application origin.
        host, origin = self.headers.get("Host"), self.headers.get("Origin")
        if (host not in sites or not origin or not self.headers.get("Cookie")
                or self.headers.get_content_type() != "text/plain"
                or self.headers.get("Content-Length") != "36"):
            raise PermissionError
        external = domains[1] and host == "portal" + suffix + "." + domains[1]
        cfg = e.read()
        app = next((a for a in e.WEB.values()
                    if a.get("kind") in ("ai", "usage") and a.get("phase") == "active"
                    and (not external or a.get("published"))
                    and a.get("publicOrigin" if external else "origin") == origin), None)
        if not app:
            raise PermissionError
        actor, _ = portal_oidc.actor(self.headers["Cookie"], host, get)
        if (self.rfile.read(36) != actor["uuid"].encode() or not actor["is_active"]
                or not e.managed_user(actor) or actor["type"] != "internal"):
            raise PermissionError
        rights = e.evaluate(cfg, e.identity(actor))
        if (not rights["iam"]["value"] or not rights[app["id"]]["value"]
                or (external and (not panel_allowed(cfg, rights)
                                  or not rights[app["external"]]["value"]))):
            raise PermissionError
        body = lifecycle.avatar(actor["uuid"]).encode("ascii")
        self.send_response(200)
        self.send_header("Access-Control-Allow-Origin", origin)
        self.send_header("Access-Control-Allow-Credentials", "true")
        self.send_header("Vary", "Origin")
        self.send_header("Cache-Control", "private, no-store")
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        global binding_writing, binding_revision, binding_target
        owns_binding = False
        try:
            if self.path == "/cube-login-device":
                host = self.headers.get("Host")
                size = int(self.headers.get("Content-Length", "0"))
                if (host not in {"id" + suffix + "." + d for d in domains if d}
                        or self.headers.get("Origin") != "https://" + host
                        or self.headers.get("Content-Type") != "application/json"
                        or not 0 < size <= 1024):
                    raise PermissionError()
                personal.record_device(self.headers, json.loads(self.rfile.read(size)),
                                       host == "id" + suffix + "." + (domains[1] or ""), get)
                return self.reply(200, {})
            if (
                self.path == "/join/register"
                and self.headers.get("Host") == "portal" + suffix + "." + domains[0]
            ):
                import enroll

                size = int(self.headers["Content-Length"])
                if not 0 < size <= 4096:
                    raise PermissionError
                return self.reply(
                    200,
                    enroll.machine(
                        json.loads(self.rfile.read(size)),
                        self.headers["X-Cube-Client-IP"],
                    ),
                )
            if self.path == "/cube-toolkit/":
                import toolkit

                size = int(self.headers["Content-Length"])
                if (self.headers.get("Host") != "portal" + suffix + "." + domains[0]
                        or not 0 < size <= 8192):
                    raise PermissionError
                data = json.loads(self.rfile.read(size))
                with lock:
                    if data.get("op") == "removed" and (ops.records(True) or storage.pending() or binding_writing
                            or storage.scalar("SELECT EXISTS(SELECT 1 FROM cert_events WHERE phase NOT IN ('done','failed','rolled_back'))")):
                        raise ValueError("请等待管理任务完成后重试")
                    result = toolkit.machine(data, self.headers["X-Cube-Client-IP"], e.read(), commit)
                return self.reply(200, result)
            if self.path == "/cube-node/":
                size = int(self.headers["Content-Length"])
                if not 0 < size <= 2**20:
                    raise ValueError
                return self.reply(
                    200,
                    personal.node_api(
                        self.headers.get("Authorization", ""),
                        json.loads(self.rfile.read(size)),
                        get,
                        lambda: roster(include_owner=True, include_archive=True),
                    ),
                )
            if self.path == "/cube-sessions/api/my-avatar":
                return self.my_avatar()
            cookie = self.headers.get("Cookie", "")
            if (
                self.headers.get("Host") not in sites
                or self.headers.get("Origin") != "https://" + self.headers["Host"]
                or self.headers.get("Content-Type") != "application/json"
                or self.headers.get("X-Cube-Request") != "console"
            ):
                raise PermissionError()
            # An anonymous browser must never fall back to the directory reader.
            if not cookie:
                return self.reply(401, dict(error="请登录 Cube ID"))
            try:
                actor, cookie = portal_oidc.actor(cookie, self.headers["Host"], get)
            except PermissionError:
                return self.reply(401, dict(error="请重新登录 Cube ID"))
            if not actor["is_active"]:
                raise PermissionError()
            external = (
                domains[1]
                and self.headers["Host"] == "portal" + suffix + "." + domains[1]
            )
            if external:
                cfg = e.read()
                rights = external_rights(actor, cfg)
                if not panel_allowed(cfg, rights):
                    raise PermissionError()
            size = int(self.headers["Content-Length"])
            if not 0 < size <= 65536:
                raise ValueError("请求过大")
            data = json.loads(self.rfile.read(size))
            route = self.path.removeprefix("/cube-sessions/api/")
            if route == "session-check":
                return self.reply(200, dict(actorId=actor["uuid"]))
            if route == "bindings-status" or (
                route == "bindings"
                and data.get("op") in ("bind", "freeze", "release", "restore")
                and data.get("preview") is not True
            ):
                if not actor["is_superuser"]:
                    raise PermissionError()
                if route == "bindings-status":
                    return self.reply(200, binding_status(data.get("revision")))
                with binding_condition:
                    if binding_writing or bool(storage.pending()):
                        return self.reply(409, dict(error="上一笔身份操作尚未完成"))
                    binding_target = data.get("target")
                    owns_binding = binding_writing = True
                    binding_revision += 1
                    binding_condition.notify_all()
            if route == "web-sessions":
                return self.reply(
                    200,
                    personal.web_sessions(
                        actor,
                        cookie,
                        get,
                        data,
                    ),
                )
            if route in {"ssh-sessions", "close-node"}:
                return self.reply(
                    200, personal.handle(route, data, actor, get, e.read())
                )
            if route in {"profile", "recent-logins", "usage", "linked-account", "add-key", "revoke-key", "close-session"}:
                with lifecycle.key_lock if route == "add-key" else nullcontext():
                    result = personal.handle(route, data, actor, get, e.read())
                return self.reply(200, result)
            writing = route in {"account", "save", "display-name", "avatar", "note"}
            if route in {"nodes","modules","certificates"} and data.get("op") != "list":
                writing = True
            with lock if writing else nullcontext():
                if route == "save" and (binding_writing or storage.pending()):
                    return self.reply(409, dict(error="请等待身份关联完成"))
                if writing and ops.records(True):
                    return self.reply(
                        409, dict(error="上一笔目录事务恢复中，请稍后重新载入。")
                    )
                current = e.read()
                u = get(f"users/{actor['pk']}/")
                if not e.managed_user(u) or not u["is_active"]:
                    raise PermissionError()
                uid = u["uuid"]
                mine = e.evaluate(current, e.identity(u))
                root = u["is_superuser"] and (e.owner(u) or mine["iam_root"]["value"])
                if u["is_superuser"] and not root:
                    raise PermissionError()
                if route == "certificates":
                    if not root:
                        raise PermissionError
                    if data.get("op") not in {"view","download","list","rotate"}:
                        raise PermissionError
                    import certificates
                    return self.reply(200, certificates.request(data, u["username"]))
                if route in {"nodes","modules"} and writing and storage.scalar(
                    "SELECT EXISTS(SELECT 1 FROM cert_events WHERE phase NOT IN ('done','failed','rolled_back'))"
                ):
                    raise ValueError("请等待证书变更完成")
                if route == "modules":
                    import modules
                    if not root:
                        raise PermissionError
                    if writing and (storage.pending() or binding_writing):
                        raise ValueError("等待身份关联完成")
                    return self.reply(200, modules.manage(data,current,u["username"],commit))
                if route == "nodes":
                    import enroll

                    if not root:
                        raise PermissionError
                    return self.reply(200, enroll.admin(data, u["username"], current))
                if route in {"display-name", "avatar"}:
                    if not mine["iam"]["value"] or set(data) != {"value"}:
                        raise PermissionError()
                    value = data["value"]
                    if route == "avatar":
                        lifecycle.set_avatar(uid, value)
                        return self.reply(200, dict(avatar=value))
                    if (
                        not isinstance(value, str)
                        or not value.strip()
                        or len(value) > 64
                        or not value.isprintable()
                    ):
                        raise ValueError("名称需要 1 至 64 个可见字符")
                    return self.reply(
                        200,
                        lifecycle.directory(
                            dict(
                                action=route,
                                uuid=uid,
                                previous=u["name"],
                                name=value.strip(),
                            )
                        ),
                    )
                node = data.get("node")
                if (
                    node
                    or data.get("personal")
                    or (not root and not mine["iam_admin"]["value"])
                ):
                    if self.path != "/cube-sessions/api/state":
                        raise PermissionError()
                    if node:
                        if node not in e.NODES or not mine["ssh_" + node]["value"]:
                            raise PermissionError()
                    elif not mine["iam"]["value"]:
                        raise PermissionError()
                    external, external_status = personal.external_ssh(mine, node=node)
                    apps = []
                    for app in e.APPS:
                        if node and app["id"] != node:
                            continue
                        allowed = [
                            v for k, v in app["fields"].items() if mine[k]["value"]
                        ]
                        if allowed:
                            apps.append(
                                dict(
                                    title=app["title"],
                                    allowed=allowed,
                                    host=app.get("host"),
                                    node=app["id"], kind=app.get("kind"),
                                    origin=app.get("origin"),
                                    publicOrigin=app.get("publicOrigin") if app.get("published") and mine[app["external"]]["value"] else None,
                                    lan=personal.lan_address(app["id"]),
                                    wan=external.get(app["id"]),
                                    wanStatus=external_status.get(app["id"]),
                                    links=browser_links(app, self.headers["Host"]) if not app.get("published") or mine[app["external"]]["value"] or not domains[1] or self.headers["Host"]!="portal"+suffix+"."+domains[1] else {},
                                    hint=app.get("hint"),
                                )
                            )
                    return self.reply(
                        200,
                        dict(
                            personal=apps,
                            actorId=uid,
                            name=u.get("name") or u["username"],
                            avatar=lifecycle.avatar(uid),
                            nodeLabels={
                                k: e.BY_ID[k]["title"]
                                for k in e.COMPUTE
                                if mine["ssh_" + k]["value"]
                            },
                            username=u["username"],
                            manager=root or mine["iam_admin"]["value"],
                            nativeAdmin=root,
                            iam=mine["iam"]["value"],
                        ),
                    )
                if route == "receipt-history":
                    if not root:
                        raise PermissionError()
                    result = ops.history(data.get("page", 1), data.get("size", 20), data.get("before"))
                    return self.reply(200, dict(result, effective=rollout.watermark()))
                if route == "sync-status":
                    progress = rollout.status(current)
                    progress["mine"] = next(
                        (
                            r["revision"]
                            for r in ops.unapplied(progress["effective"])
                            if r["actor"] == actor["username"]
                        ),
                        0,
                    )
                    return self.reply(200, progress)
                names = {} if route in {"state", "note", "export-directory"} else None
                people = roster(include_archive=root, names=names)
                archived = {
                    k: people.pop(k) for k in list(people) if people[k]["archived"]
                }
                allowed = {
                    k: lifecycle.actions(current, v, root, uid)
                    for k, v in people.items()
                }
                if not root and (
                    uid not in people
                    or not e.evaluate(current, people[uid])["iam_admin"]["value"]
                ):
                    raise PermissionError()
                email_targets = {
                    k: v
                    for k, v in people.items()
                    if root
                    or (
                        k != uid
                        and not e.admin_reserved(current, k)
                        and not v["native"]
                    )
                }
                if root and e.OWNER:
                    email_targets[e.OWNER] = roster(include_owner=True)[e.OWNER]
                if route == "email-code":
                    target = data["target"]
                    if target not in email_targets:
                        raise PermissionError()
                    address = mailbox_verify.address(data["email"])
                    if any(
                        (v.get("email") or "").lower() == address
                        for v in roster(
                            include_owner=True, include_archive=True
                        ).values()
                    ):
                        raise ValueError("邮箱已占用。")
                    mailbox_verify.send(uid, target, address)
                    return self.reply(200, dict(sent=True))
                if names is not None:
                    if not root:
                        names = {
                            k: v
                            for k, v in names.items()
                            if k in people
                            and k != uid
                            and not e.root_grants(current, k)["iam_root"]["value"]
                        }
                    if route == "note":
                        subject = data.get("id")
                        if (
                            not isinstance(subject, str)
                            or subject not in names
                            or (not root and e.admin_reserved(current, subject))
                        ):
                            raise PermissionError()
                        result = lifecycle.update_note(subject, data, uid)
                        if result is None:
                            return self.reply(
                                409, dict(error="备注已更新，请重新载入后核对。")
                            )
                        return self.reply(200, result)
                    lifecycle.admin_directory(names)
                    if route == "export-directory":
                        return self.reply(200, dict(xlsx=lifecycle.workbook(names)))
                version = rollout.version(current, people, archived, actor["pk"])
                if route == "bindings":
                    if not root:
                        raise PermissionError()
                    if data.get("version") != version:
                        raise ValueError("权限已变化，请重新载入")
                    subject = data.get("target")
                    person = e.identity(u) if subject == uid else people.get(subject)
                    if e.OWNER and subject == e.OWNER and subject != uid:
                        person = roster(include_owner=True).get(subject)
                    op, app = data.get("op"), data.get("app")
                    if not person or app not in e.BINDINGS:
                        raise ValueError("请选择用户和应用")
                    if op not in {
                        "list",
                        "history",
                        "bind",
                        "restore",
                        "freeze",
                        "release",
                    }:
                        raise ValueError("未知操作")
                    if (
                        op not in {"list", "history"}
                        and data.get("preview") is not True
                        and data.get("confirm") != person["username"]
                    ):
                        raise ValueError("请核对 Cube ID")
                    payload = dict(
                        actor=u["username"],
                        name=person["username"],
                        uid=subject,
                        app=app,
                        op=op,
                        id=data.get("id", ""),
                        stamp=data.get("stamp", ""),
                        ticket=data.get("ticket", ""),
                    )
                    if not all(
                        isinstance(v, str) and len(v) <= 256 for v in payload.values()
                    ):
                        raise ValueError("身份参数有误")
                    payload["person"] = {k: person.get(k) for k in (
                        "uuid", "owner", "is_active", "archived", "email", "provisioned", "posix")}
                    payload["preview"] = data.get("preview") is True
                    if owns_binding:
                        with lock:
                            if (
                                ops.records(True)
                                or current["revision"] != e.read()["revision"]
                            ):
                                return self.reply(
                                    409, dict(error="权限已变化，请重新预览")
                                )
                    with socket.socket(socket.AF_UNIX) as client:
                        client.settimeout(65)
                        client.connect("/run/cube-links.sock")
                        client.sendall(json.dumps(payload).encode() + b"\n")
                        client.shutdown(socket.SHUT_WR)
                        with client.makefile("rb") as stream:
                            result = json.loads(stream.readline(4 * 1024 * 1024))
                    if "error" in result:
                        raise ValueError(result["error"])
                    if owns_binding and result.pop("transfer", False):
                        try:
                            with lock:
                                result["revision"] = finish_transfer()
                            result["notice"] = f"已提交权限版本 {result['revision']}，请等待同步完成。"
                        except Exception as err:
                            print("pending binding policy", type(err).__name__, flush=True)
                            result["notice"] = "关联已写入，权限正在自动重试，请稍后复核。"
                    return self.reply(200, result)

                def evaluate(c):
                    return {
                        k: e.display_rights(e.evaluate(c, u)) for k, u in people.items()
                    }

                before = evaluate(current)
                if self.path == "/cube-sessions/api/state":
                    baseline = rollout.baseline(current, actor["pk"])
                    return self.reply(
                        200,
                        dict(
                            config={
                                k: v for k, v in current.items() if k != "account_event"
                            },
                            users=people,
                            directory=names,
                            emailTargets={
                                k: v["username"] for k, v in email_targets.items()
                            },
                            accountActions=allowed,
                            archived=archived if root else {},
                            access=e.ACCESS,
                            apps=[
                                dict(app, lan=personal.lan_address(app["id"]))
                                for app in e.APPS if app.get("phase")!="removed"
                            ],
                            modes=e.MODES,
                            delegated=not root,
                            rootKeys=sorted(e.ROOTS),
                            superusers=[
                                k
                                for k in people
                                if e.root_grants(current, k)["iam_root"]["value"]
                            ],
                            bindingOwner=e.OWNER if root else None,
                            ownerActive=email_targets.get(e.OWNER,{}).get("is_active") if root else None,
                            bindingApps=e.BINDINGS if root else {},
                            actorId=uid,
                            avatar=lifecycle.avatar(uid),
                            username=u["username"],
                            locked=sorted(e.PROTECTED | set(e.SAFETY))
                            if not root
                            else [],
                            protectedSSH={k: e.reserved_ssh(current, k) for k in people}
                            if not root
                            else {},
                            reserved=[k for k in people if e.admin_reserved(current, k)]
                            if not root
                            else [],
                            roleKeys={
                                k: sorted(e.role_keys(current, [k]))
                                for k in current["roles"]
                            },
                            safety=e.SAFETY,
                            version=version,
                            userVersions={
                                k: rollout.user_version(baseline, v)
                                for k, v in people.items()
                            },
                            effective=before,
                        ),
                    )
                if self.path == "/cube-sessions/api/account":
                    if data.get("version") != version:
                        return self.reply(
                            409, dict(error="账号或策略已更新，请重新载入后复核。")
                        )
                    if root:
                        allowed.update({k: ["restore"] for k in archived})
                    if data.get("action") in ("archive", "restore") and (
                        binding_target == data.get("id") or bool(storage.pending())
                    ):
                        return self.reply(409, dict(error="关联事务完成后再操作此账号"))
                    if data.get("action") != "disable":
                        for task in ops.unapplied(rollout.watermark()):
                            if task["actor"] == actor["username"]:
                                return self.reply(
                                    409,
                                    dict(
                                        error=f"版本 {task['revision']} 尚未生效，请等待同步。"
                                    ),
                                )
                            affected = rollout.snapshot(task["revision"]).get(
                                "scope", ["*"]
                            )
                            if (
                                "*" in affected
                                or "user:" + str(data.get("id")) in affected
                            ):
                                return self.reply(
                                    409,
                                    dict(
                                        error="该账号有待生效的变更，请稍后基于最新版本处理。"
                                    ),
                                )
                    if data["action"] == "email":
                        subject = data["id"]
                        if subject not in email_targets:
                            raise PermissionError
                        allowed[subject] = ["email"]
                        people[subject] = email_targets[subject]
                    if root and e.OWNER and data.get("id")==e.OWNER and uid!=e.OWNER and data["action"] in ("enable","disable"):
                        owner=email_targets[e.OWNER]
                        allowed[e.OWNER]=["disable" if owner["is_active"] else "enable"]
                        people[e.OWNER]=owner
                    result = lifecycle.change(
                        data, actor, {**people, **archived}, current, allowed, commit
                    )
                    wake.set()
                    return self.reply(202 if result.get("pending") else 200, result)
                if self.path not in (
                    "/cube-sessions/api/save",
                    "/cube-sessions/api/preview",
                ):
                    return self.reply(404, {})
                conflict = rollout.check(data, current, people, archived, actor)
                if conflict:
                    return self.reply(
                        409,
                        dict(
                            error=f"{conflict}。请基于最新版本 {current['revision']} 重新预览。"
                        ),
                    )
                edit = data["edit"]
                if not root and (edit.get("type") != "users" or edit.get("id") == uid):
                    raise PermissionError()
                new = e.apply(current, edit, people)
                if not root:
                    e.check_delegation(current, edit, uid, people)
                impact.protect(u, root, new)
                preview_id = impact.ticket(version, edit)
                if writing and data.get("previewId") != preview_id:
                    return self.reply(409, dict(error="账号或策略已更新，请重新预览后提交。"))
                if root and e.OWNER:
                    people[e.OWNER]=email_targets[e.OWNER]
                    before[e.OWNER]=e.display_rights(e.evaluate(current,people[e.OWNER]))
                after = evaluate(new)
                diff = {
                    u: [
                        k
                        for k in e.KEYS
                        if before[u][k]["value"] != after[u][k]["value"]
                    ]
                    for u in people
                }
                affected = impact.workload(diff, people, before, after, e.COMPUTE) if not writing else {}
                example = None
                rid = data["edit"].get("id")
                if data["edit"]["type"] == "roles":
                    rid = rid or next(
                        iter(new["roles"].keys() - current["roles"].keys())
                    )
                    sample = dict(
                        new,
                        users={"sample": dict(roles=[rid])},
                        approved={"sample": "verified"},
                    )
                    example = e.evaluate(
                        sample,
                        dict(
                            uuid="sample", is_active=True, posix=True, email="verified"
                        ),
                    )
                    example = e.display_rights(example)
                if self.path.endswith("/save"):
                    new.pop("account_event", None)
                    new["scope"] = sorted(rollout.scope(new, edit["type"], rid))
                    try:
                        operation = commit(new, actor["username"])
                    except Exception:
                        if e.read()["revision"] != new["revision"]:
                            raise
                        operation = e.read()["operation"]
                        print(
                            "published policy awaiting recovery", operation, flush=True
                        )
                return self.reply(
                    200,
                    dict(
                        operation=operation if writing else None,
                        effective=after, previewId=preview_id, workload=affected,
                        previous={k: {field: before[k][field] for field in fields} for k,fields in diff.items() if fields},
                        example=example,
                        id=rid,
                        changed={u: keys for u, keys in diff.items() if keys},
                        revision=new["revision"],
                    ),
                )
        except PermissionError:
            self.reply(403, dict(error="当前账号无权操作，请联系 Cube ID 超级管理员。"))
        except (TypeError, AttributeError, KeyError, ValueError) as err:
            self.reply(
                400,
                dict(
                    error=str(err) if isinstance(err, ValueError) else "无效的策略字段"
                ),
            )
        except Exception as err:
            print(type(err).__name__, flush=True)
            self.reply(503, dict(error="目录或策略服务暂不可用。"))

        finally:
            if owns_binding:
                with binding_condition:
                    binding_target = None
                    binding_writing = False
                    binding_revision += 1
                    binding_condition.notify_all()


class Server(socketserver.ThreadingUnixStreamServer):
    request_queue_size = 128
    daemon_threads = True


if __name__ == "__main__":
    path = Path("/run/cube-policy/admin.sock")
    path.unlink(missing_ok=True)
    threading.Thread(target=recover, daemon=True).start()
    threading.Thread(target=retry_native, daemon=True).start()
    with Server(str(path), Handler) as server:
        path.chmod(0o666)
        server.serve_forever()
