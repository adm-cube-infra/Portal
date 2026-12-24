"""Instance descriptors live in the same immutable revisions as application rights."""

import base64, copy, hashlib, hmac, json, os, re
from ipaddress import IPv4Address
from pathlib import Path
from urllib.parse import urlsplit
from uuid import uuid4

# OIDC redirect, home, administrator, needs a local policy replica.
TYPES = {
    "ai": ("/oauth/oidc", "/sign-in?via=cube", True, True),
    "overleaf": ("/oidc/login/callback", "/oidc/login", True, True),
    "usage": ("/auth/callback", "/auth/cube", True, True),
    "oidc": ("", "", False, False),
    "bmc": (None, "", False, False),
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
        or not re.fullmatch(r"[a-z0-9][a-z0-9.-]*", u.hostname)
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
        raise ValueError("请填写 BMC 的 IPv4 地址") from None
    if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or int(ip) < 2**24:
        raise ValueError("需要可路由的 BMC 单播地址")
    return str(ip)


def descriptor(data, nodes):
    kind = data.get("kind")
    if kind not in TYPES:
        raise ValueError("不支持的应用类型")
    callback, home, admin, replica = TYPES[kind]
    if kind == "bmc":
        ip = device_ip(data.get("ip"))
        origin = "https://" + ip
        data = dict(data, title=data.get("title") or "BMC · " + ip)
    else:
        origin = address(data.get("origin"), True)
    uid = uuid4()
    key = kind + uid.hex[:20]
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
        public = address(data["publicOrigin"], True)
        if public == origin:
            raise ValueError("内外网入口不能相同")
        row.update(
            publicOrigin=public,
            published=True,
            externalMode="follow",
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
        sources = data.get("sources", [])
        if (
            not isinstance(sources, list)
            or set(sources) - set(nodes)
            or len(sources) != len(set(sources))
        ):
            raise ValueError("台账节点无效")
        row["sources"] = sorted(sources)
    return row


def secret(app, purpose):
    key = (Path(os.environ["CREDENTIALS_DIRECTORY"]) / "modules").read_bytes().strip()
    if len(key) < 32:
        raise ValueError("未初始化应用凭据")
    return hmac.new(
        key, (app["instance"] + ":" + purpose).encode(), hashlib.sha256
    ).hexdigest()


def radius_secret(app):
    # Separate purpose and unique instance UUID. Stay below firmware's 32-character limit.
    raw = bytes.fromhex(secret(app, "radius-v1"))
    return base64.b32encode(raw).decode("ascii")[:24]


def credentials(app):
    if app.get("radiusIp"):
        site = radius_site()
        result = dict(ip=app["radiusIp"], server=site["server"], port=site["port"],
                      secret=radius_secret(app), administrator="H=4", kvm=True, vmedia=True)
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
        r["binding_token"] = secret(app, "bindings")
    if app.get("receiver"):
        r["receiver"] = dict(
            site=app["id"],
            bind="127.0.0.1",
            port=9444,
            logout="https://192.0.2.229/edge-end",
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
        rows.append(item)
    else:
        item = next((a for a in rows if a["instance"] == data.get("instance")), None)
        if not item or item["phase"] == "removed":
            raise ValueError("应用已移除或不存在")
        if op == "rename":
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
    for key in ("title", "origin", "receiver"):
        values = [a[key].casefold() for a in active if key in a]
        if len(values) != len(set(values)):
            raise ValueError("应用名称、地址或接收端重复")
    if any(item["title"].casefold() == a["title"].casefold() for a in engine.BASE):
        raise ValueError("与现有应用重名")
    catalog = engine.build_catalog(rows)
    new["defaults"] = {**catalog["DEFAULTS"], **current["defaults"]}
    new["modes"] = {**catalog["DEFAULT_MODES"], **current["modes"]}
    new["revision"] += 1
    new["scope"] = ["*"]
    new.pop("account_event", None)
    new["module_event"] = {
        "op": op,
        "instance": item["instance"],
        "revision": new["revision"],
    }
    return new, item


def preflight(app):
    import http.client, secrets

    target = urlsplit(app["receiver"])
    nonce = secrets.token_hex(32)
    conn = http.client.HTTPSConnection(target.hostname, target.port, timeout=4)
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


def manage(data, current, actor, commit):
    import engine, rollout

    if data.get("op") == "list":
        return dict(
            items=[i for i in current.get("modules", []) if i["phase"] != "removed"],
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
    if rollout.watermark() != current["revision"]:
        raise ValueError("请等待上一版策略生效")
    new, item = plan(current, data, engine)
    if item.get("radiusIp") and data["op"] in ("register", "enable"):
        radius_site()
        radius_secret(item)
        import lifecycle
        if not lifecycle.directory({"action": "radius-ready"}).get("ok"):
            raise ValueError("RADIUS 服务未就绪，请检查 Cube BMC")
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
        "rename",
        "remove",
    ):
        return
    app = next(a for a in cfg["modules"] if a["instance"] == event["instance"])
    if not (app.get("callback") or app.get("published") or app.get("radiusIp")):
        return
    import lifecycle

    result = lifecycle.directory(
        dict(action="module", app=app, secret=radius_secret(app) if app.get("radiusIp") else secret(app, "oidc"))
    )
    if not result.get("ok"):
        raise RuntimeError("module directory projection incomplete")
