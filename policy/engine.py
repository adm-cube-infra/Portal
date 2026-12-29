"""Authoritative evaluator for simulation, live Web requests and directory projection."""

from pathlib import Path
from ipaddress import IPv4Address
from urllib.parse import urlsplit
import json, re, copy
from uuid import uuid4

ROOT = Path("/var/lib/cube-policy")
FILE = ROOT / "current.json"
BASE = json.loads(Path(__file__).with_name("applications.json").read_text())


def merge_catalog(base, nodes):
    # A deployed node owns its identity even after a config re-render.
    incoming = {a["id"]: a for a in nodes}
    if len(incoming) != len(nodes) or any(
        not re.fullmatch(r"c[1-9][0-9]{0,2}", n) for n in incoming
    ):
        raise ValueError("重复的接入节点")
    result = []
    for app in base:
        row = incoming.pop(app["id"], None)
        if row is not None and (
            app["id"] == "m"
            or "host" not in app
            or any(
                row.get(k) != app.get(k)
                for k in ("host", "watch", "gid", "usageGid", "dns")
            )
        ):
            raise ValueError("初始化目录与已接入节点冲突")
        result.append(row if row is not None else app)
    return result + list(incoming.values())


extra = Path(__file__).with_name("registered.json")
if extra.is_file():
    BASE = merge_catalog(BASE, json.loads(extra.read_text()))


TRANSPORT = "dns"


def compute_dns(app):
    """Use the enrolled DNS name for transport and retain host for source checks."""
    if app.get("internalDns"):
        return app["internalDns"]
    name = app["dns"]
    if not re.fullmatch("[a-z][a-z0-9-]{0,39}", name):
        raise ValueError("无效计算节点名称")
    return name + "-test.internal.example.org"


def compute_host(app):
    return compute_dns(app) if TRANSPORT == "dns" else app["host"]


def compute_hosts():
    return sorted(compute_host(app) for app in COMPUTE.values() if not app.get("retired"))


def build_catalog(instances):
    APPS = copy.deepcopy(BASE + instances)
    BY_ID = {a["id"]: a for a in APPS}
    COMPUTE = {k: a for k, a in BY_ID.items() if "host" in a and k != "m"}
    WATCH = {a["watch"]: k for k, a in COMPUTE.items()}
    WEB = {
        k: a
        for k, a in BY_ID.items()
        if "host" not in a and not a.get("reserved") and k != "iam"
    }
    BINDINGS = {k: a["title"] for k, a in WEB.items() if a.get("binding")}
    for key, site in WEB.items():
        if site.get("kind") in ("ai", "overleaf") and site.get("instance") and site["phase"] == "active":
            BINDINGS[key] = site["title"] + " · 账号"
    USAGE_BINDINGS = {}
    CALLBACKS = {k: a["notifyUnit"] for k, a in WEB.items() if a.get("notifyUnit")}
    if (
        len(BY_ID) != len(APPS)
        or len(WATCH) != len(COMPUTE)
        or not BY_ID["m"].get("protected")
        or "host" not in BY_ID["m"]
    ):
        raise ValueError("目录 ID、管理节点或监听账号无效")
    for k, a in COMPUTE.items():
        if "usageGid" in a and len(k) > 16:
            raise ValueError("Usage 节点 ID 最长 16 个字符")
        if not re.fullmatch("[a-z0-9]{1,16}", a["watch"]):
            raise ValueError("监听账号无效")
        if not a.get("retired"):
            BINDINGS[k] = a["title"] + " SSH"
    for a in APPS:
        n = a["id"]
        if "host" in a:
            IPv4Address(a["host"])
        if (
            not re.fullmatch("[a-z][a-z0-9-]{0,39}", a.get("dns", n))
            or not a["title"].strip()
        ):
            raise ValueError("应用名称无效")
        if a.get("binding") and a["binding"] not in ("ai", "overleaf", "usage"):
            raise ValueError("未知身份适配器")
        if a.get("notifyUnit") and not re.fullmatch(
            "cube-[a-z0-9-]+-notify[.]service", a["notifyUnit"]
        ):
            raise ValueError("通知单元无效")
        if a.get("rootRole") and not a.get("adminGroup"):
            raise ValueError("缺少管理员组")
        for url in a.get("links", {}).values():
            if urlsplit(url).scheme != "https" or not urlsplit(url).hostname:
                raise ValueError("应用入口必须是 HTTPS")
    if len({a.get("dns", a["id"]) for a in APPS}) != len(APPS):
        raise ValueError("入口域名重复")
    ORIGINS = {a.get("dns", k): a for k, a in BY_ID.items() if "port" in a}
    if len(set(CALLBACKS.values())) != len(CALLBACKS) or any(
        type(a["port"]) != int
        or not 1 <= a["port"] <= 65535
        or type(a.get("access")) != bool
        or "host" in a
        for a in ORIGINS.values()
    ):
        raise ValueError("服务端口、外网配置或回调单元无效")
    if any(k in BY_ID for k in ("safety", "disconnect", "disabled", "jobs")):
        raise ValueError("保留的应用 ID")
    ACCESS = {}
    REQUIRES = {}
    TARGETS = {}
    GIDS = {}
    NODES = {}
    PROTECTED = set()
    for app in APPS:
        name, title = app["id"], app["title"]
        if not re.fullmatch("[a-z][a-z0-9]*", name):
            raise ValueError("应用 ID 无效")
        if "host" in app:
            NODES[name] = app["host"]
            access, admin = "ssh_" + name, "sudo_" + name
            app["group"], app["adminGroup"] = "cube-ssh-" + name, "cube-sudo-" + name
            labels = [
                "SSH 登录",
                "完整 sudo（免密）" if name == "m" else "受限运维（免密）",
            ]
            if name != "m":
                app["hint"] = (
                    "受限运维可安装指定软件、操作 GPU、读日志、重启或关机。完整 sudo 等同 root。"
                )
        else:
            access, admin = name, name + "_admin"
            labels = ["普通用户", "管理员"] if name == "iam" else ["访问", "管理"]
            if app.get("radiusIp"):
                labels = ["操作员", "管理员"] if app.get("adminGroup") else ["管理员"]
                if app.get("adminGroup"):
                    app["hint"] = "管理员包含操作员权限。拒绝操作员将禁止登录。KVM 和虚拟介质由设备统一控制。"
            if app.get("reserved"):
                labels = ["预留管理资格"]
        keys = [access]
        if app.get("adminGroup"):
            keys.append(admin)
            REQUIRES[admin] = access
        if app.get("protected"):
            PROTECTED.update(keys)
        if name == "iam":
            PROTECTED.add(admin)
        app["fields"] = dict(zip(keys, labels[: len(keys)], strict=True))
        for i, key in enumerate(keys):
            group = app["adminGroup" if i else "group"]
            if key in ACCESS or group in TARGETS.values():
                raise ValueError("重复的应用权限或目录组")
            ACCESS[key] = title + " · " + labels[i]
            TARGETS[key] = group
            if "gid" in app:
                GIDS[group] = app["gid"] + 10 * i

    # The native authentik group is written separately from non-privileged POSIX groups.
    NATIVE = "cube-authentik-roots"
    ROOTS = {a["id"] + "_root" for a in APPS if a.get("rootRole")}
    for app in APPS:
        if app.get("rootRole"):
            key = app["id"] + "_root"
            app["fields"][key] = "超级管理员"
            ACCESS[key] = app["title"] + " · 超级管理员"
            TARGETS[key] = "cube-" + app["id"] + "-roots"
            PROTECTED.add(key)

    MODES = {
        "off": "禁止 Cube ID 外网访问",
        "follow": "跟随使用权限",
        "separate": "独立授权",
    }
    EXTERNAL = {}
    DEFAULT_MODES = {}
    FULL = {}
    for host in APPS:
        n = host["id"]
        external = ("ssh_external_" if n in NODES else "external_") + n
        host["external"] = EXTERNAL[n] = external
        DEFAULT_MODES[n] = host.get("externalMode", "off")
        if DEFAULT_MODES[n] not in MODES:
            raise ValueError("外网模式无效")
        REQUIRES[external] = next(iter(host["fields"]))
        if host.get("protected"):
            PROTECTED.add(external)
        host["fields"][external] = "外网访问"
        ACCESS[external] = host["title"] + " · " + host["fields"][external]
        TARGETS[external] = "cube-external-" + n
        if n not in NODES:
            continue
        GIDS[TARGETS[external]] = host["gid"] + 40
        if n == "m":
            continue
        key = "full_" + n
        FULL[key] = REQUIRES[key] = "ssh_" + n
        PROTECTED.add(key)
        host["fields"][key] = "完整 sudo（免密）"
        ACCESS[key] = host["title"] + " · " + host["fields"][key]
        TARGETS[key] = "cube-full-" + n
        GIDS[TARGETS[key]] = host["gid"] + 30

    USAGE_NODES = {}
    USAGE_SCOPES = {}
    for uid, usage in WEB.items():
        if usage.get("kind", usage.get("binding")) != "usage":
            continue
        admin = uid + "_admin"
        usage["fields"][admin] = "全局管理"
        ACCESS[admin] = usage["title"] + " · 全局管理"
        scopes = USAGE_SCOPES[uid] = {}
        active = usage.get("phase") == "active" and usage.get("instance")
        if active:
            BINDINGS[uid] = usage["title"] + " · 台账账号"
            USAGE_BINDINGS[uid] = (uid, None)
        for node, host in COMPUTE.items():
            if uid == "usage" and "usageGid" in host:
                gid = host["usageGid"]
            elif usage.get("allSources") or node in usage.get("sources", []):
                gid = None
            else:
                continue
            key = admin + "_" + node
            if active and not host.get("retired"):
                record = f"records-{uid}-{node}"
                BINDINGS[record] = usage["title"] + " · " + host["title"] + "记录"
                USAGE_BINDINGS[record] = (uid, node)
            scopes[node] = key
            if uid == "usage":
                USAGE_NODES[node] = key
            REQUIRES[key] = uid
            usage["fields"][key] = host["title"] + "管理"
            ACCESS[key] = usage["title"] + " · " + usage["fields"][key]
            TARGETS[key] = "cube-" + uid + "-admins-" + node
            if gid is not None:
                GIDS[TARGETS[key]] = gid

    SAFETY = {
        "disconnect": "失去计算权限时断开 SSH",
        "kill_root": "失去提权资格时结束 sudo 会话与派生任务",
        "disabled": "账号禁用时断开 SSH",
        "jobs": "禁用或失去 SSH 时停止独立任务",
    }
    KEYS = {**ACCESS, **SAFETY}
    TARGETS.update(
        disconnect="cube-keep-ssh",
        kill_root="cube-keep-root",
        disabled="cube-keep-disabled",
        jobs="cube-stop-jobs",
    )
    GIDS["cube-compute-admins"] = 31001
    MANAGED = set(TARGETS.values()) | {"cube-compute", "cube-compute-admins"}
    if len(MANAGED) != len(KEYS) + 2 or len(GIDS) != len(set(GIDS.values())):
        raise ValueError("目录组或 GID 冲突")
    # Keep retired fields for historical rules, never their network destination.
    NODES = {k: ip for k, ip in NODES.items() if not BY_ID[k].get("retired")}
    if (
        len(set(NODES.values())) != len(NODES)
        or NATIVE in MANAGED
        or any(not re.fullmatch("cube-[a-z0-9-]{1,50}", g) for g in MANAGED)
        or any(type(g) != int or not 30000 <= g < 65534 for g in GIDS.values())
    ):
        raise ValueError("节点地址、目录组或 GID 无效")
    LOCAL_GROUPS = {
        TARGETS[k]
        for n, a in COMPUTE.items()
        if a.get("registered") and not a.get("directoryGroups")
        for k in [*a["fields"], *([USAGE_NODES[n]] if n in USAGE_NODES else [])]
    }
    WATCH = {i: n for i, n in WATCH.items() if not COMPUTE[n].get("retired")}
    DEFAULTS = {k: k in SAFETY for k in KEYS}

    LOCAL_GROUPS.update(
        TARGETS[k]
        for a in APPS
        if a.get("instance") and "host" not in a
        for k in a["fields"]
        if (k != a["id"] or not (a.get("callback") or a.get("radiusIp")))
        and not (a.get("radiusIp") and k == a["id"] + "_admin")
        and not (a.get("externalGroup") and k == a["external"])
    )
    return {k: v for k, v in locals().items() if k.isupper()}


globals().update(build_catalog([]))
_loaded = []


def needs_delivery(app, revision):
    # A stopped service must acknowledge its final denial. It may then go offline.
    return bool(app.get("receiver")) and (
        app["phase"] == "active"
        or (
            app["phase"] in {"disabled", "maintenance"}
            and app.get("stopRevision") == revision
        )
    )


def load_instances(config):
    global _loaded
    instances = config.get("modules", [])
    if instances != _loaded:
        globals().update(build_catalog(instances))
        _loaded = copy.deepcopy(instances)


def modes(values):
    if (
        not isinstance(values, dict)
        or set(values) != set(EXTERNAL)
        or any(v not in MODES for v in values.values())
    ):
        raise ValueError("外网模式与应用目录不匹配")
    return values


def read():
    import storage

    config = json.loads(storage.scalar("SELECT payload FROM active_policy"))
    load_instances(config)
    config["approved"] = json.loads(Path("/etc/cube-policy/approved.json").read_text())
    if set(config["defaults"]) - set(KEYS):
        raise ValueError("应用目录与当前策略版本不匹配")
    config["defaults"] = {**DEFAULTS, **config["defaults"]}
    config["modes"] = modes({**DEFAULT_MODES, **config.get("modes", {})})
    return config


# Only the separately provisioned identity receives the built-in grants.
owner_file = Path("/etc/cube-policy/owner")
OWNER = owner_file.read_text().strip() if owner_file.exists() else None


def pinned(u):
    return bool(OWNER and u.get("uuid") == OWNER)


def owner(u):
    return (
        pinned(u)
        and u.get("type") == "internal"
        and u.get("is_superuser") is True
    )


def valid_username(name):
    return (
        isinstance(name, str)
        and not name.casefold().startswith(("cube_", "cube-", "authentik-"))
        and re.fullmatch(r"[a-z][a-z0-9_-]{1,30}", name) is not None
    )


def managed_user(u):
    return u["type"] == "internal" and (
        owner(u)
        if pinned(u)
        else not u["is_superuser"]
        or any(g["name"] == NATIVE for g in u.get("groups_obj", []))
    )


def evaluate(config, user):
    person = config["users"].get(user["uuid"], {})
    votes = {k: {True: [], False: []} for k in KEYS}
    visited = set()

    def visit(rid):
        if rid in visited:
            return
        visited.add(rid)
        role = config["roles"][rid]
        for k, v in role["rules"].items():
            votes[k][v].append(role["name"])
        for parent in role["roles"]:
            visit(parent)

    for rid in person.get("roles", []):
        visit(rid)
    result = {}
    for k in KEYS:
        sources = votes[k]
        direct = person.get("rules", {}).get(k)
        if k in config["force"]:
            val = config["force"][k]
            why = "全局强制"
        elif user.get("owner") and pinned(user) and k in ACCESS:
            val = True
            why = "超级管理员内置授权"
        elif direct is not None:
            val = direct
            why = "个人覆盖"
        elif sources[True] or sources[False]:
            strict = k in SAFETY
            val = strict if sources[strict] else not strict
            why = "、".join(sorted(sources[val]))
            if sources[not val]:
                why = ("从严优先" if strict else "拒绝优先") + " · " + why
        else:
            val = config["defaults"][k]
            why = "系统默认"
        detail = []
        for b in (True, False):
            if sources[b]:
                label = (
                    ("开启" if b else "关闭")
                    if k in SAFETY
                    else ("允许" if b else "拒绝")
                )
                detail.append(label + "：" + "、".join(sorted(sources[b])))
        if direct is not None and k in config["force"]:
            detail.append("个人设置被全局强制策略覆盖")
        result[k] = {"value": val, "source": why, "detail": detail}

    def block(k, why):
        item = result[k]
        if item["value"]:
            item["detail"].append("原授权：" + item["source"])
        item.update(value=False, source=why)

    # Resolve inherited superuser votes first. Lower-level grants stay intact
    # and take effect again when the superuser assignment is withdrawn.
    for name in ["iam", *sorted(k[:-5] for k in ROOTS if k != "iam_root")]:
        key = name + "_root"
        if not result[key]["value"]:
            continue
        if name in config["force"] or name + "_admin" in config["force"]:
            block(key, "全局强制")
            continue
        implied = ACCESS if name == "iam" else (name, name + "_admin")
        for k in implied:
            if k != key and k not in config["force"]:
                result[k].update(value=True, source=ACCESS[key])

    # A BMC administrator can log in without a second grant. An explicit
    # denial of the base permission still blocks all access to the device.
    for key, app in WEB.items():
        if not app.get("radiusIp") or not app.get("adminGroup"):
            continue
        if (result[key + "_admin"]["value"] and not result[key]["value"]
                and key not in config["force"] and key not in person.get("rules", {})
                and not votes[key][False]):
            result[key].update(value=True, source=ACCESS[key + "_admin"])

    if not user.get("provisioned") and (
        not user.get("email") or user["uuid"] not in config["approved"]
    ):
        for key, app in WEB.items():
            if (
                app.get("kind", app.get("binding")) == "overleaf"
                and result[key]["value"]
            ):
                block(key, "未通过邮箱配对")
    if not user.get("posix"):
        for node in NODES:
            key = "ssh_" + node
            if result[key]["value"]:
                block(key, "未配置计算身份")
    for app, key in EXTERNAL.items():
        mode = config.get("modes", DEFAULT_MODES)[app]
        if mode == "off":
            block(key, "应用禁止 Cube ID 外网访问")
        elif mode == "follow" and key not in config["force"]:
            base = result[REQUIRES[key]]
            result[key].update(
                value=base["value"],
                source="跟随使用权限 · " + base["source"],
                detail=["独立授权设置暂不生效"],
            )
    for n, app in COMPUTE.items():
        if app.get("registered"):
            if not config.get("node_states", {}).get(
                n, app.get("initialActive", False)
            ) or app.get("retired"):
                for k in app["fields"]:
                    block(k, "节点尚未启用")
            if not config.get("node_public", {}).get(n, app.get("initialWan", False)):
                block(EXTERNAL[n], "未配置外网接入")
    for item in config.get("modules", []):
        app = BY_ID[item["id"]]
        if item["phase"] != "active":
            for k in app["fields"]:
                block(k, "应用未启用")
        if not item.get("published"):
            block(EXTERNAL[item["id"]], "未配置外网接入")
    for admin, key in REQUIRES.items():
        if result[admin]["value"] and not result[key]["value"]:
            block(admin, "缺少" + ACCESS[key])
    if user.get("archived"):
        for k in SAFETY:
            result[k].update(value=True, source="已归档")
    if not user["is_active"] or user.get("archived"):
        for k in ACCESS:
            block(k, "账号已禁用")
    return result


def token_history(config, users, previous, now):
    """Track real revocations while a receiver is stopped for maintenance.

    This separate calculation never grants access. The normal web projection
    remains denied throughout maintenance. The durable history travels with
    the next acknowledged projection, even if a grant has since been restored.
    """
    instances = [a for a in config.get("modules", [])
                 if a["kind"] in ("ai", "overleaf") and a["phase"] != "removed"]
    if not instances:
        return {}
    view = dict(config, modules=[
        dict(a, phase="active") if a["phase"] == "maintenance" else a
        for a in config["modules"]
    ])
    entitled = {a["id"]: [] for a in instances}
    ai = {a["id"] for a in instances if a["kind"] == "ai"}
    disabled = set()
    for user in users:
        if not user["is_active"] or user.get("archived"):
            disabled.add(user["uuid"])
        rights = evaluate(view, user)
        for key, members in entitled.items():
            if rights[key]["value"]:
                members.append(user["uuid"])
    result = {}
    for key, members in entitled.items():
        last = previous.get("token_history", {}).get(key)
        if last is None:
            old = [uid for uid, rules in previous.get("web", {}).items() if rules.get(key)]
            last = dict(members=old, through={})
        through = last["through"].copy()
        reasons = last.get("reasons", {}).copy()
        for uid in set(last["members"]).difference(members):
            start = through.get(uid, 0)
            through[uid] = max(now, start)
            if key in ai and now > start:
                # Bound display history independently of the permanent cutoff.
                event = dict(after=start, through=now,
                             reason="disabled" if uid in disabled else "revoked")
                reasons[uid] = reasons.get(uid, [])[-31:] + [event]
        result[key] = dict(members=sorted(members), through=through)
        if key in ai and reasons:
            result[key]["reasons"] = reasons
    return result


def display_rights(result):
    """Show the same node scope as Usage without granting extra directory groups."""
    view = result.copy()
    for uid, scope in USAGE_SCOPES.items():
        if result[uid + "_admin"]["value"]:
            for key in scope.values():
                rule = result[key]
                label = "允许" if rule["value"] else "拒绝"
                view[key] = dict(
                    value=True,
                    source="全局管理覆盖全部节点",
                    detail=[f"单节点设置为{label} · {rule['source']}", *rule["detail"]],
                )
    return view


def memberships(result):
    # Administrators already pass the Usage application binding.
    groups = {
        group
        for k, group in TARGETS.items()
        if not (k == "usage" and result["usage_admin"]["value"])
        and result[k]["value"] != (k in ("disconnect", "kill_root", "disabled"))
    }

    # LDAP bind eligibility only. Every host checks its own group separately.
    if any(result["ssh_" + n]["value"] for n in NODES):
        groups.add("cube-compute")
    if any(result["sudo_" + n]["value"] for n in NODES if n != "m"):
        groups.add("cube-compute-admins")
    return groups


def role_keys(cfg, ids):
    keys, visited = set(), set()
    pending = list(ids)
    while pending:
        rid = pending.pop()
        if rid in visited:
            continue
        visited.add(rid)
        role = cfg["roles"][rid]
        keys.update(role["rules"])
        pending.extend(role["roles"])
    return keys


def admin_reserved(cfg, uid):
    # Treat dormant assignments as protected too, even on disabled accounts.
    person = cfg["users"].get(uid, {})
    probe = dict(
        cfg,
        force={k: v for k, v in cfg["force"].items() if k != "iam"},
        users={uid: dict(person, rules={**person.get("rules", {}), "iam": True})},
    )
    return evaluate(probe, dict(uuid=uid, is_active=True))["iam_admin"]["value"]


def root_grants(cfg, uid):
    return evaluate(cfg, dict(uuid=uid, is_active=True))


def reserved_ssh(cfg, uid):
    # Ignore missing SSH/posix and account disablement when checking dormant grants.
    probe = dict(cfg, force={**cfg["force"], **dict.fromkeys(FULL.values(), True)})
    result = evaluate(probe, dict(uuid=uid, is_active=True, posix=True))
    return [ssh for key, ssh in FULL.items() if result[key]["value"]]


def check_delegation(cfg, edit, actor, people):
    """Only superadmins can edit roles, global rules or protected assignments."""
    uid = edit.get("id")
    if edit.get("type") != "users" or uid not in people or uid == actor:
        raise PermissionError()
    old = cfg["users"].get(uid, {"roles": [], "rules": {}})
    touched = {k for k in KEYS if old["rules"].get(k) != edit["rules"].get(k)}
    touched |= role_keys(cfg, set(old["roles"]) ^ set(edit["roles"]))
    # Retention exceptions and job cleanup must never modify management access.
    if root_grants(cfg, uid)["iam_root"]["value"]:
        raise PermissionError()
    if touched & (PROTECTED | set(SAFETY)):
        raise PermissionError()
    if touched.intersection(FULL.values()) and touched.intersection(
        reserved_ssh(cfg, uid)
    ):
        raise PermissionError()
    if {"iam", "external_iam"} & touched and admin_reserved(cfg, uid):
        raise PermissionError()


def identity(u):
    path = u.get("path", "")
    archived = path.startswith("users/cube-archive/")
    groups = {g["name"] for g in u.get("groups_obj", [])}
    attrs = u.get("attributes", {})
    return dict(
        uuid=u["uuid"],
        username=u["username"],
        email=u.get("email"),
        archived=archived,
        native=NATIVE in groups,
        provisioned=(path == "users/cube" and bool(u.get("email"))),
        directory_locked=bool(u.get("roles") or groups - MANAGED - {NATIVE}),
        protected_groups=bool(groups & {TARGETS[k] for k in PROTECTED}),
        is_active=not archived and u["is_active"] and (not pinned(u) or owner(u)),
        owner=owner(u),
        posix=all(
            str(attrs.get(k, "")).isdigit() and int(attrs[k]) >= 1000
            for k in ("uidNumber", "gidNumber")
        ),
    )


def leaf_transfer(cfg, user, app, row, op):
    site = WEB.get(app, {})
    if site.get("kind") != "overleaf":
        return None
    uid, instance = user["uuid"], site["instance"]
    key = app + "_admin"
    rules = cfg["users"].get(uid, {}).get("rules", {})
    if op == "bind" and row.get("localAdmin") is True:
        before = evaluate(cfg, user)
        if before[key]["value"]:
            return None
        if any(cfg["force"].get(k) is False for k in (app, key)):
            raise ValueError("全局策略禁止迁移管理员，请先核对该实例授权")
        transfer = dict(instance=instance, grant=True, access=not before[app]["value"],
                        previous=rules.get(key))
        trial = transfer_policy(cfg, uid, app, row["id"], transfer)
        if not evaluate(trial, user)[key]["value"]:
            raise ValueError("目标 Cube ID 不能使用此实例，请先检查账号状态和邮箱")
        return transfer
    if op in ("restore", "freeze") and row["state"] == "bound":
        source = cfg.get("leaf_imports", {}).get(uid, {}).get(instance)
        if source and source["id"] == row["id"]:
            return dict(instance=instance, grant=False, previous=source["previous"])


def transfer_policy(cfg, uid, app, account, transfer):
    instance = transfer["instance"]
    if WEB[app]["instance"] != instance or WEB[app]["kind"] != "overleaf":
        raise ValueError("关联实例已变化")
    new = copy.deepcopy(cfg)
    rules = new["users"].setdefault(uid, dict(roles=[], rules={}))["rules"]
    imports = new.setdefault("leaf_imports", {}).setdefault(uid, {})
    key = app + "_admin"
    if transfer["grant"]:
        if transfer["access"]:
            rules[app] = True
        rules[key] = True
        imports[instance] = dict(id=account, previous=transfer["previous"])
    else:
        imports.pop(instance, None)
        if rules.get(key) is True:
            if transfer["previous"] is None:
                del rules[key]
            else:
                rules[key] = transfer["previous"]
    new["revision"] += 1
    new.pop("account_event", None)
    new["scope"] = ["user:" + uid]
    return new


def apply(old, edit, people):
    cfg = copy.deepcopy(old)

    def rules(values):
        if not isinstance(values, dict) or any(
            k not in KEYS or type(v) != bool for k, v in values.items()
        ):
            raise ValueError("未知权限或状态")
        return values

    kind = edit["type"]
    if kind == "delete":
        rid = edit["id"]
        if rid not in cfg["roles"]:
            raise ValueError("角色不存在")
        if any(
            rid in obj["roles"]
            for group in ("roles", "users")
            for obj in cfg[group].values()
        ):
            raise ValueError("角色仍被账号或其他角色引用，请先解除分配或继承。")
        del cfg["roles"][rid]
    elif kind == "global":
        defaults = rules(edit["defaults"])
        force = rules(edit["force"])
        if any(defaults.get(k) for k in ROOTS):
            raise ValueError("超级管理员只能通过账号或角色授予。")
        if set(defaults) != set(KEYS) or any(
            v != (k in SAFETY) for k, v in force.items()
        ):
            raise ValueError("全局约束只能收紧权限")
        cfg.update(defaults=defaults, force=force, modes=modes(edit["modes"]))
    else:
        rid = edit["id"]
        if kind not in ("users", "roles") or not isinstance(rid, str):
            raise ValueError("未知对象")
        roles = edit["roles"]
        if not isinstance(roles, list) or any(r not in cfg["roles"] for r in roles):
            raise ValueError("角色已变更")
        obj = {"rules": rules(edit["rules"]), "roles": sorted(set(roles))}
        if kind == "users":
            for name, site in WEB.items():
                if site.get("kind") == "overleaf" and obj["rules"].get(name + "_admin") is not True:
                    cfg.get("leaf_imports", {}).get(rid, {}).pop(site.get("instance"), None)
            if rid not in people:
                raise ValueError("用户不存在")
        else:
            name = edit["name"].strip()
            if not name or len(name) > 48 or any(ord(c) < 32 for c in name):
                raise ValueError("角色名需为 1–48 个字符")
            if any(
                k != rid and r["name"].casefold() == name.casefold()
                for k, r in cfg["roles"].items()
            ):
                raise ValueError("角色名已存在")
            if rid and rid not in cfg["roles"]:
                raise ValueError("角色不存在")
            rid = rid or uuid4().hex
            obj["name"] = name
        cfg[kind][rid] = obj
        depths = {}

        def depth(i, path):
            if i in path or len(path) >= 32:
                raise ValueError("角色继承存在循环或超过 32 层")
            if i not in depths:
                depths[i] = 1 + max(
                    (depth(r, path | {i}) for r in cfg["roles"][i]["roles"]),
                    default=0,
                )
            if depths[i] + len(path) > 32:
                raise ValueError("角色继承超过 32 层")
            return depths[i]

        for i in cfg["roles"]:
            depth(i, set())
    cfg["revision"] += 1
    return cfg
