"""Versioned delivery and optimistic concurrency for full-object policy edits."""

import json, time, hashlib, os
from pathlib import Path
import engine as e
import operations as ops
import storage

REPORT = Path("/run/cube-push/report/status.json")
native = 0


def version(cfg, people, archived, actor):
    return hashlib.sha256(
        json.dumps([cfg, people, archived, e.APPS, actor], sort_keys=True).encode()
    ).hexdigest()


def baseline(cfg, actor):
    # Hash the policy once, independently of unrelated directory membership.
    return version(cfg, {}, {}, actor)


def user_version(base, person):
    return hashlib.sha256(
        json.dumps([base, person], sort_keys=True).encode()
    ).hexdigest()


def scope(cfg, kind, subject):
    # Replacing a whole record conflicts even when separate fields were edited.
    if kind == "global":
        return {"*"}
    if kind == "users":
        return {"user:" + subject}
    affected = {subject}
    while True:
        more = {k for k, v in cfg["roles"].items() if affected.intersection(v["roles"])}
        if more <= affected:
            break
        affected.update(more)
    return {"role:" + k for k in affected} | {
        "user:" + k
        for k, v in cfg["users"].items()
        if affected.intersection(v["roles"])
    }


def snapshot(rev):
    raw = storage.scalar("SELECT payload FROM revisions WHERE revision=%s", (rev,))
    if raw is None:
        raise FileNotFoundError(rev)
    return json.loads(raw)


def confirmation():
    return json.loads(
        storage.scalar("SELECT payload FROM status WHERE name='effective'") or "{}"
    )


def watermark():
    return confirmation().get("revision", 0)


def check(data, current, people, archived, actor):
    latest = current["revision"]
    base = data.get("base", latest)
    if type(base) != int or not max(1, latest - 256) <= base <= latest:
        return "编辑版本已过期"
    cfg = current
    if base != latest:
        try:
            cfg = snapshot(base)
        except FileNotFoundError:
            return "编辑版本已过期"
        cfg.update(
            approved=current["approved"],
            defaults={**e.DEFAULTS, **cfg["defaults"]},
            modes={**e.DEFAULT_MODES, **cfg["modes"]},
        )
    edit = data["edit"]
    kind = edit["type"]
    uid = edit.get("id") or ""
    if not isinstance(uid, str):
        raise ValueError("对象无效")
    if kind == "users" and "userVersion" in data:
        if uid not in people or data["userVersion"] != user_version(
            baseline(cfg, actor["pk"]), people[uid]
        ):
            return "该账号或编辑基线已变化"
    elif data["version"] != version(cfg, people, archived, actor["pk"]):
        return "目录、权限或策略基线已变化"
    touched = scope(current, kind, uid) if uid or kind == "global" else set()
    dependencies = set()
    todo = list(edit.get("roles", []))
    while todo:
        role = todo.pop()
        if role not in dependencies:
            dependencies.add(role)
            todo.extend(current["roles"].get(role, {}).get("roles", []))
    touched.update("role:" + k for k in dependencies)
    applied = watermark()
    # Check both unseen edits and in-flight versions, including a fresh editor.
    for rev in range(latest, min(base, applied), -1):
        row = current if rev == latest else snapshot(rev)
        if not row.get("operation") or rev <= applied and rev <= base:
            break
        if rev > applied and row["actor"] == actor["username"]:
            return f"您提交的版本 {rev} 尚未生效，请等待同步"
        other = set(row.get("scope", ["*"]))
        if "*" in touched | other or touched & other:
            return f"与版本 {rev} 的账号、角色或全局策略冲突"
    return None


def status(cfg):
    rev = cfg["revision"]
    try:
        report = json.loads(REPORT.read_text())
        fresh = -2 <= time.time() - report["at"] < 16
    except (OSError, ValueError, KeyError, TypeError):
        report = {}
        fresh = False
    exact = fresh and report.get("revision") == rev
    rows = []

    def add(title, result, version, ok, node=False):
        rows.append(
            dict(
                title=title,
                result=result
                if node and ok
                else "ok"
                if ok
                else result
                if result in ("offline", "failed")
                else "pending",
                revision=version,
            )
        )

    add("authentik 管理员组", "pending", native, native == rev)
    for name, key in [
        ("目录组回读", "roles"),
        ("管理节点", "management"),
        ("Web 策略回执", "web"),
    ]:
        add(
            name,
            report.get(key) if fresh else "offline",
            report.get("revision"),
            exact
            and (
                report.get(key) == "ok"
                or (
                    key == "management"
                    and report.get(key) in ("conditional", "draining")
                )
            ),
            node=key == "management",
        )
    for n, k in e.WATCH.items():
        item = report.get("nodes", {}).get(n, {})
        online = fresh and item.get("online") and time.time() - item.get("seen", 0) < 16
        add(
            e.BY_ID[k]["title"],
            item.get("result") if online else "offline",
            item.get("revision"),
            online
            and exact
            and item.get("verified") is True
            and item.get("revision") == rev
            and item.get("result") in ("ok", "conditional", "draining")
            and report.get("event")
            and item.get("ack") == report["event"],
            node=True,
        )
    for instance in cfg.get("modules", []):
        if not e.needs_delivery(instance,rev):
            continue
        try:
            ack = Path("/run/cube-delivery") / instance["id"]
            version, run, serial = json.loads(ack.read_bytes())
            ok = (
                exact
                and version == rev
                and run == report.get("projection_run")
                and 0 <= time.time() - ack.stat().st_mtime < 35
            )
        except (OSError, ValueError, TypeError):
            version, ok = None, False
        add(instance["title"], "offline", version, ok)
    for name in e.CALLBACKS:
        item = report.get("callbacks", {}).get(name, {})
        add(
            e.BY_ID[name]["title"] + " 账号同步",
            item.get("result") if fresh else "offline",
            item.get("revision"),
            fresh and item.get("revision") == rev and item.get("result") == "ok",
        )
    cleanup = storage.scalar(
        "SELECT a.status FROM access_cleanup a JOIN operations o ON o.id=a.operation WHERE o.phase='saved' AND a.status!='done' ORDER BY o.revision LIMIT 1"
    )
    if cleanup:
        add(
            "Access 邮箱同步" + (" · 需人工复核" if cleanup == "review" else ""),
            "failed" if cleanup in ("retry", "review") else "pending",
            rev,
            False,
        )
    pending = ops.records(True)
    synced = not pending and all(r["result"] in ("ok", "conditional") for r in rows)
    saved = confirmation()
    applied = saved.get("revision", 0)
    return dict(
        observed=report.get("at"),
        event=report.get("event"),
        revision=rev,
        effective=applied,
        rows=rows,
        synced=synced,
        conditional=applied == rev and bool(saved.get("conditional")),
        cleanup=saved.get("conditional", []),
        stage=4
        if applied >= rev
        else 3
        if synced
        else 2
        if exact or native == rev
        else 1,
        recovery=bool(pending),
    )


def verify(cfg):
    # Two independent samples before advancing the durable high-water mark.
    saved = confirmation()
    if saved.get("revision", 0) >= cfg["revision"] and not saved.get("conditional"):
        return
    first = status(cfg)

    def residuals(report):
        return [r["title"] for r in report["rows"] if r["result"] == "conditional"]

    if saved.get("revision") == cfg["revision"] and residuals(first) == saved.get(
        "conditional"
    ):
        return
    if not first["synced"]:
        return
    time.sleep(1)
    final = status(cfg)
    for _ in range(8):
        if not final["synced"] or final["observed"] != first["observed"]:
            break
        time.sleep(0.25)
        final = status(cfg)
    if (
        e.read()["revision"] != cfg["revision"]
        or not final["synced"]
        or final["observed"] <= first["observed"]
        or final["event"] != first["event"]
        or residuals(first) != residuals(final)
    ):
        return
    ops.confirm(cfg["revision"], final["rows"], residuals(final))
