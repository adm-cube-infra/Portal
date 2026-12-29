"""Instance descriptors live in the same immutable revisions as application rights."""

import socket, base64, copy, hashlib, hmac, json, os, re
from ipaddress import IPv4Address
from pathlib import Path
from urllib.parse import urlsplit
from uuid import uuid4
import instances

# OIDC redirect, home, administrator, needs a local policy replica.
MANAGEMENT_HOST = ""
TYPES = {
    "ai": ("/oauth/oidc", "/sign-in?via=cube", True, True),
    "overleaf": ("/oidc/login/callback", "/oidc/login", True, True),
    "usage": ("/auth/callback", "/auth/cube", True, True),
    "oidc": ("", "", False, False),
    "bmc": (None, "", True, False),
}
TRANSITIONS = {
    "ready": {"enable": "active", "remove": "removed"},
    "active": {"maintain": "maintenance", "disable": "disabled"},
    "maintenance": {"enable": "active", "disable": "disabled"},
    "disabled": {"enable": "active", "remove": "removed"},
}


def address(value, origin=False):
    if (
        not isinstance(value, str)
        or len(value) > 512
        or not value.isascii()
        or re.search(r'[\s\\#?"<>]', value)
    ):
        raise ValueError("请输入不含查询参数的 HTTPS 地址")
    u = urlsplit(value)
    if (
        u.scheme != "https"
        or not u.hostname
        or u.username is not None
        or len(u.hostname) > 253
        or "." not in u.hostname

        or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part) for part in u.hostname.split("."))
        or u.port == 0
        or (origin and u.path not in ("", "/"))
    ):
        raise ValueError("请填写有效的 HTTPS 地址")
    return (
        "https://"
        + u.hostname
        + (":" + str(u.port) if u.port and u.port != 443 else "")
        + (u.path if not origin else "")
    )


def title(value):
    if (
        not isinstance(value, str)
        or not value.strip()
        or not value.isprintable()
        or len(value) > 60
    ):
        raise ValueError("请填写不超过 60 个字符的应用名")
    return value.strip()


RADIUS_SITE = Path("/etc/cube-policy/bmc.json")


def radius_site():
    try:
        site = json.loads(RADIUS_SITE.read_text())
        if not site["server"] or not 1 <= site["port"] <= 65535:
            raise ValueError()
        return site
    except (OSError, KeyError, TypeError, ValueError):
        raise ValueError("管理节点尚未安装或配置 Cube BMC") from None


def device_ip(value):
    try:
        ip = IPv4Address(value if isinstance(value, str) else "")
    except ValueError:
        raise ValueError("解析结果不是有效的 IPv4 地址") from None
    if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or int(ip) < 2**24:
        raise ValueError("需要可路由的 BMC 单播地址")
    return str(ip)


def web_origin(value):
    if isinstance(value, str) and "://" not in value:
        value = "https://" + value
    origin = address(value, True)
    # Browser URL parsers accept abbreviated, octal and hexadecimal IPv4.
    last = urlsplit(origin).hostname.rsplit(".", 1)[-1]
    if re.fullmatch(r"[0-9]+|0x[0-9a-f]*", last):
        raise ValueError("网页入口必须使用 HTTPS 域名")
    return origin


def hostname(value):
    if not isinstance(value, str) or not re.fullmatch(r"[a-zA-Z0-9.-]+", value):
        raise ValueError("请填写完整域名，不含协议、端口或路径")
    return urlsplit(web_origin(value)).hostname


def resolve_ipv4(name, expected=None):
    name = hostname(name)
    try:
        ips = {entry[4][0] for entry in socket.getaddrinfo(
            name, None, socket.AF_INET, socket.SOCK_STREAM)}
    except socket.gaierror:
        ips = set()
    if len(ips) != 1:
        raise ValueError(f"请在管理机 DNS 或 hosts 中为 {name} 配置唯一 IPv4")
    ip = device_ip(ips.pop())
    if expected and expected != ip:
        raise ValueError(f"{name} 的解析已变化，原地址为 {expected}，请重新核对")
    return ip


def descriptor(data, nodes):
    kind = data.get("kind")
    if kind not in TYPES:
        raise ValueError("不支持的应用类型")
    callback, home, admin, replica = TYPES[kind]
    if kind == "bmc":
        origin = web_origin(data.get("origin"))
        ip = resolve_ipv4(urlsplit(origin).hostname, data.get("resolvedIp"))
        data = dict(data, title=data.get("title") or "BMC · " + urlsplit(origin).hostname[:54])
    else:
        origin = web_origin(data.get("origin"))
    requested = data.get("instance")
    uid = str(uuid4()) if requested in (None, "") else instances.canonical(requested)
    # Internal group names are bounded. Never truncate a caller-selected UUID
    # to derive an authorization key (two callers can share the same prefix).
    key = kind + uuid4().hex[:20]
    row = dict(
        kind=kind,
        id=key,
        instance=str(uid),
        title=title(data.get("title")),
        origin=origin,
        phase="ready",
        group="cube-" + key,
        externalMode="off",
        links={"打开应用": origin + home},
    )
    if kind == "bmc":
        row.update(radiusIp=ip, protected=True)
    if data.get("publicOrigin"):
        public = web_origin(data["publicOrigin"])
        if public == origin:
            raise ValueError("内外网入口不能相同")
        row.update(
            publicOrigin=public,
            published=True,
            externalMode="separate" if kind == "bmc" else "follow",
            externalGroup="cube-external-" + key,
        )
    if admin:
        row.update(adminGroup="cube-" + key + "-admins", rootRole=kind == "ai")
    if callback is not None:
        row["callback"] = (
            address(data.get("redirect")) if kind == "oidc" else origin + callback
        )
        if not row["callback"].startswith(origin + "/"):
            raise ValueError("回调必须与应用同源")
        if row.get("published"):
            row["publicCallback"] = row["publicOrigin"] + row["callback"][len(origin) :]
    if replica:
        row["receiver"] = address(
            data.get("receiver") or origin + "/cube-module/snapshot"
        )
        if urlsplit(row["receiver"]).path != "/cube-module/snapshot":
            raise ValueError("接收路径必须为 /cube-module/snapshot")
    if kind == "usage":
        set_sources(row, data, nodes)
    return row


def set_sources(item, data, nodes):
    selected = data.get("sources", [])
    auto = data.get("allSources", False)
    if (type(auto) is not bool or not isinstance(selected, list)
            or any(not isinstance(k, str) or k not in nodes or nodes[k].get("retired") for k in selected)
            or len(selected) != len(set(selected)) or (auto and selected)):
        raise ValueError("台账节点无效")
    item.update(sources=sorted(selected), allSources=auto)


def change_scope(item, data, cfg, nodes):
    if item["kind"] != "usage" or item["phase"] not in ("ready", "active"):
        raise ValueError("请先启用台账或完成维护")
    available = {k for k, v in nodes.items() if not v.get("retired")}
    before = set(nodes) if item.get("allSources") else set(item["sources"])
    old_auto = item.get("allSources", False)
    set_sources(item, data, nodes)
    after = set(nodes) if item["allSources"] else set(item["sources"])
    if before == after and old_auto == item["allSources"]:
        raise ValueError("管理范围没有变化")
    removed = before - after
    keys = {item["id"] + "_admin_" + k for k in removed}
    impact = dict(added=sorted((after-before) & available), removed=sorted(removed),
                  users=[], roles=[], defaults=[], force=[], allSources=item["allSources"])
    for group in ("users", "roles"):
        for name, record in cfg[group].items():
            rules = record.get("rules", {})
            if keys & rules.keys():
                impact[group].append(record.get("name") or name)
                for key in keys:
                    rules.pop(key, None)
    for group in ("defaults", "force"):
        for key in sorted(keys):
            if key in cfg[group] and (group == "force" or cfg[group][key]):
                impact[group].append(key)
            cfg[group].pop(key, None)
    return impact


def secret(app, purpose):
    key = (Path(os.environ["CREDENTIALS_DIRECTORY"]) / "modules").read_bytes().strip()
    if len(key) < 32:
        raise ValueError("未初始化应用凭据")
    return hmac.new(
        key, (app.get("keyRef",app["instance"]) + ":" + purpose).encode(), hashlib.sha256
    ).hexdigest()


def radius_secret(app):
    # Separate purpose and unique instance UUID. Stay below firmware's 32-character limit.
    raw = bytes.fromhex(secret(app, "radius-v1"))
    return base64.b32encode(raw).decode("ascii")[:24]


def credentials(app):
    if app.get("radiusIp"):
        site = radius_site()
        result = dict(instance=app["instance"], ip=app["radiusIp"], server=site["server"], port=site["port"],
                      secret=radius_secret(app), administrator="H=4")
        if app.get("adminGroup"):
            result["operator"] = "H=3"
        if app.get("published"):
            result["access_claim"] = "external_" + app["id"]
        return result
    r = {
        "instance": app["instance"],
        "client_id": app["id"],
        "redirect_uri": app["callback"],
        "client_secret": secret(app, "oidc"),
    }
    suffix = os.getenv("CUBE_HOST_SUFFIX", "")
    internal = os.getenv("CUBE_INTERNAL_DOMAIN")
    if internal:
        r["issuer"] = f"https://id{suffix}.{internal}/application/o/{app['id']}/"
    r["CUBE_INTERNAL_HOST"] = urlsplit(app["origin"]).netloc
    if app.get("published"):
        r["CUBE_EXTERNAL_HOST"] = urlsplit(app["publicOrigin"]).netloc
        r.update(
            public_redirect_uri=app["publicCallback"],
            access_claim="external_" + app["id"],
        )
    if app.get("kind") == "usage":
        r["summary_token"] = secret(app, "summary")
    if app.get("kind") in ("ai", "overleaf", "usage"):
        r["binding_token"] = secret(app, "bindings")
    if app.get("receiver"):
        r["receiver"] = dict(
            site=app["id"],
            instance=app["instance"],
            bind="127.0.0.1",
            logout="https://" + (MANAGEMENT_HOST or f"management{suffix}.{internal or 'internal.example.org'}") + "/edge-end",
            push=secret(app, "push"),
            clients={app["kind"]: secret(app, "slo")},
        )
    return r


def plan(current, data, engine):
    if data.get("revision") != current["revision"]:
        raise ValueError("策略版本已更新，请重新载入")
    new = copy.deepcopy(current)
    rows = new.setdefault("modules", [])
    op = data.get("op")
    if op == "register":
        item = descriptor(data, engine.COMPUTE)
        if any(row["instance"] == item["instance"] for row in rows):
            raise instances.Conflict("实例 UUID 已登记，已移除的标识也不能复用")
        rows.append(item)
    else:
        item = next((a for a in rows if a["instance"] == data.get("instance")), None)
        if not item or item["phase"] == "removed":
            raise ValueError("应用已移除或不存在")
        if op == "scope":
            impact = change_scope(item, data, new, engine.COMPUTE)
        elif op in ("cancel", "detach"):
            if not item.get("receiver"):
                raise ValueError("该应用不支持 Toolkit")
            item["keyRef"] = str(uuid4())
            if op == "detach":
                item["phase"] = "disabled"
                item.pop("stopRevision", None)
        elif op == "rekey":
            if item["phase"] not in ("ready","disabled","maintenance"):
                raise ValueError("请先让应用进入维护，再修改接入信息")
            item["keyRef"] = str(uuid4())
        elif op == "bmcOrigin":
            if not item.get("radiusIp"):
                raise ValueError("请选择 BMC 实例")
            item["origin"] = web_origin(data.get("origin"))
            resolve_ipv4(urlsplit(item["origin"]).hostname, item["radiusIp"])
            item["links"]["打开应用"] = item["origin"]
        elif op == "rename":
            item["title"] = title(data.get("title"))
        elif op in TRANSITIONS[item["phase"]]:
            if item["phase"] == "active" and op in ("disable", "maintain"):
                item["stopRevision"] = current["revision"] + 1
            item["phase"] = TRANSITIONS[item["phase"]][op]
        else:
            raise ValueError("当前状态不支持该操作")
    active = [a for a in rows if a["phase"] != "removed"]
    urls = [a[k] for a in active for k in ("origin", "publicOrigin") if k in a]
    if len(urls) != len(set(urls)):
        raise ValueError("内外网入口已被其他实例使用")
    for key in ("title", "origin", "receiver", "radiusIp"):
        values = [a[key].casefold() for a in active if key in a]
        if len(values) != len(set(values)):
            raise ValueError("应用名称、入口、BMC 来源 IP 或接收端重复")
    if any(item["title"].casefold() == a["title"].casefold() for a in engine.BASE):
        raise ValueError("与现有应用重名")
    catalog = engine.build_catalog(rows)
    new["defaults"] = {**catalog["DEFAULTS"], **new["defaults"]}
    new["modes"] = {**catalog["DEFAULT_MODES"], **current["modes"]}
    new["revision"] += 1
    new["scope"] = ["*"]
    new.pop("account_event", None)
    new["module_event"] = {
        "op": op,
        "instance": item["instance"],
        "revision": new["revision"],
    }
    if op == "scope":
        new["module_event"]["impact"] = impact
    return new, item


def preflight(app):
    import http.client, secrets

    target = urlsplit(app["receiver"])
    nonce = secrets.token_hex(32)
    conn = http.client.HTTPSConnection(target.hostname, target.port, timeout=4, source_address=("0.0.0.0", 0))
    try:
        conn.request("GET", target.path, headers={"X-Cube-Probe": nonce})
        response = conn.getresponse()
        expected = hmac.new(
            secret(app, "push").encode(),
            (app["id"] + ":" + nonce).encode(),
            hashlib.sha256,
        )
        if response.status != 200 or not hmac.compare_digest(
            response.read(65), expected.hexdigest().encode()
        ):
            raise ValueError("策略接收端未通过实例身份校验，请检查接入配置")
    except (OSError, http.client.HTTPException) as exc:
        raise ValueError("策略接收端不可用，请检查地址与 TLS 配置") from exc
    finally:
        conn.close()


    if app["kind"] in ("usage", "ai", "overleaf"):
        target = urlsplit(app["origin"])
        conn = http.client.HTTPSConnection(target.hostname, target.port, timeout=5, source_address=("0.0.0.0", 0))
        try:
            identity = dict(client=app["id"])
            if app["kind"] in ("ai", "overleaf"):
                identity["instance"] = app["instance"]
            conn.request("POST", "/internal/cube-bindings",
                         body=json.dumps(dict(identity, op="probe")),
                         headers={"Authorization": "Bearer " + secret(app, "bindings"),
                                  "Content-Type": "application/json"})
            response = conn.getresponse()
            if response.status != 200 or json.loads(response.read(256)) != identity:
                raise ValueError("请检查该实例的身份关联服务与凭据")
        except (OSError, http.client.HTTPException, json.JSONDecodeError) as exc:
            raise ValueError("无法验证应用关联服务") from exc
        finally:
            conn.close()


def require_radius():
    import lifecycle
    if not lifecycle.directory({"action": "radius-ready"}).get("ok"):
        raise ValueError("RADIUS 服务未就绪，请检查 Cube BMC")


def manage(data, current, actor, commit):
    import engine, rollout, toolkit

    if data.get("op") == "resolve":
        return dict(ip=resolve_ipv4(urlsplit(web_origin(data.get("origin"))).hostname))
    if data.get("op") == "list":
        import enroll
        with toolkit.storage.connect(named=True) as db:
            states = toolkit.status(db,current.get("modules", []))
            occupant = toolkit.occupant(db) or enroll.occupying(
                db.execute("SELECT id,phase,expiry>clock_timestamp() valid FROM enrolled"))
        return dict(
            occupant=occupant,
            infrastructure=instances.infrastructure(),
            removed=[{k: i[k] for k in ("instance", "title", "kind", "origin", "id")}
                     for i in current.get("modules", []) if i["phase"] == "removed"],
            items=[dict(i, toolkit=states.get(i["instance"])) for i in current.get("modules", []) if i["phase"] != "removed"],
            revision=current["revision"],
            busy=rollout.watermark() != current["revision"],
        )
    if data.get("op") == "credentials":
        item = next(
            (
                a
                for a in current.get("modules", [])
                if a["instance"] == data.get("instance")
                and a["phase"] != "removed"
                and (a.get("callback") or a.get("radiusIp"))
            ),
            None,
        )
        if not item:
            raise ValueError("无此应用")
        return credentials(item)
    app = next((a for a in current.get("modules",[]) if a["instance"]==data.get("instance")
                and a.get("receiver") and a["phase"]!="removed"), None)
    # Forced detachment must also work if an unreachable receiver blocked the final denial.
    if rollout.watermark() != current["revision"] and not (
            app and data["op"] == "detach" and app.get("stopRevision")==current["revision"]):
        raise ValueError("请等待上一版策略生效")
    if data["op"] in ("toolkit","cancel","detach") and not app:
        raise ValueError("请选择有效的 Web 应用实例")
    if app and data["op"] in ("toolkit","cancel","detach","enable","rekey","scope"):
        if data.get("revision") != current["revision"]:
            raise ValueError("策略版本已更新，请重新载入")
        result = toolkit.admin(app, data["op"], actor)
        if result:
            return result
    if data["op"] == "register":
        for _ in range(16):
            try:
                new, item = plan(current, data, engine)
                if item.get("radiusIp"):
                    radius_site()
                    radius_secret(item)
                    require_radius()
                operation = commit(new, actor)
                return dict(operation=operation, revision=new["revision"], instance=item["instance"])
            except instances.Conflict:
                if data.get("instance"):
                    raise
        raise instances.Conflict("无法分配实例 UUID，请重试")
    new, item = plan(current, data, engine)
    if data["op"] == "scope":
        impact = new["module_event"]["impact"]
        body = json.dumps([actor, item, current["revision"], impact], sort_keys=True).encode()
        ticket = hmac.digest(secret(item, "scope").encode(), body, "sha256").hex()
        if data.get("preview") is True:
            return dict(impact=impact, ticket=ticket)
        if not hmac.compare_digest(str(data.get("ticket", "")).encode(), ticket.encode()):
            raise ValueError("请重新预览管理范围")
    if item.get("radiusIp") and data["op"] == "enable":
        radius_site()
        radius_secret(item)
        require_radius()
    if data["op"]=="rekey" and item.get("receiver") and item["phase"]!="ready":
        import certificates
        certificates.request(dict(op="key-probe",id=item["id"]),actor)
    if data["op"] == "enable" and item.get("receiver"):
        preflight(item)
    return dict(
        operation=commit(new, actor),
        revision=new["revision"],
        instance=item["instance"],
    )


def project_directory(cfg):
    # Use the durable policy revision as the retry record. A half-created
    # directory object cannot become visible on a failed Portal write.
    event = cfg.get("module_event", {})
    if event.get("revision") != cfg["revision"] or event.get("op") not in (
        "register",
        "rename", "rekey", "cancel", "detach",
        "remove",
    ):
        return
    app = next(a for a in cfg["modules"] if a["instance"] == event["instance"])
    if not (app.get("callback") or app.get("published") or app.get("radiusIp")):
        return
    import lifecycle

    if event["op"]=="rekey" and app.get("receiver") and app["phase"]!="ready":
        import certificates
        certificates.request(dict(op="key-install",id=app["id"]),cfg["actor"])
        preflight(app)
    result = lifecycle.directory(
        dict(action="module", app=app, secret=radius_secret(app) if app.get("radiusIp") else secret(app, "oidc"))
    )
    if not result.get("ok"):
        raise RuntimeError("module directory projection incomplete")
