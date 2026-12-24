"""Manage a complete TLS group on one pinned remote Usage installation."""
from concurrent.futures import ThreadPoolExecutor
import json
import re
import secrets
from uuid import UUID

import certificates as cert
import storage
import web_trust

ITEMS = ("mysql-ca", "mysql-server", "mysql-client")
TARGET = re.compile(r"(mysql-(?:ca|server|client))@(usage[a-f0-9]{20})@([a-f0-9-]{36})")


def sites():
    mapping = json.loads(web_trust.CONFIG.read_text()) if web_trust.CONFIG.exists() else {}
    if not any(k.startswith("usage") for k in mapping):
        return {}
    cfg = json.loads(storage.scalar("SELECT payload FROM active_policy"))
    return {app["id"]: app for app in cfg["modules"]
            if app["kind"] == "usage" and app["phase"] != "removed" and app["id"] in mapping}


def target(name):
    match = TARGET.fullmatch(name)
    if not match:
        raise PermissionError
    item, site, instance = match.groups()
    app = sites().get(site)
    if not app or app["instance"] != instance or str(UUID(instance)) != instance:
        raise PermissionError
    return item, app


def call(app, action, **fields):
    tag = dict(site=app["id"], instance=app["instance"], nonce=secrets.token_hex(16), action=action)
    if "tx" in fields:
        tag["tx"] = fields.pop("tx")
    result = web_trust.site_call(app, dict(tag, op="mysql-cert", **fields),
                                 timeout=25 if action in ("list", "key") else 135)
    if not isinstance(result, dict) or any(result.get(k) != v for k, v in tag.items()):
        raise ValueError("remote MySQL receipt mismatch")
    return result


def public(app):
    values = call(app, "list")["certs"]
    if set(values) != set(ITEMS):
        raise ValueError("incomplete remote TLS group")
    return values


def inventory():
    def rows(app):
        try:
            values = public(app)
        except Exception:
            values = {}
        items = []
        for item in ITEMS:
            try:
                data = cert.describe(item, values[item])
            except Exception:
                data = dict(error="异机证书不可用，请检查台账信任通道和实例绑定")
            data.update(id="@".join((item, app["id"], app["instance"])),
                        instance=app["instance"], site=app["id"],
                        label=app["title"] + " · " + cert.LABELS[item])
            items.append(data)
        return items

    try:
        apps = sites()
    except Exception:
        return [dict(id="mysql-remote", label="异机 Usage MySQL", error="无法获取台账实例和信任配置")]
    if not apps:
        return []
    with ThreadPoolExecutor(max_workers=8) as pool:
        return [item for group in pool.map(rows, apps.values()) for item in group]


def key(app, item, fp):
    from pki import unpack

    pair = call(app, "key", item=item, fp=fp)["pair"]
    unpack(pair)
    if cert.describe(item, pair[0])["fp"] != fp:
        raise ValueError("remote MySQL key mismatch")
    return pair[1]


def fingerprints(values):
    return {i: cert.describe(i, values[i])["fp"] for i in ITEMS}


def complete(worker, record):
    """The durable decision on M determines which generation W must confirm."""
    seq = record["seq"]
    _, app = target(record["target"])
    committed = record["commit"]
    step = "commit" if committed else "restore"
    if not committed:
        worker.phase(seq, "recovering")
    expected = record["new" if committed else "old"]
    reply = call(app, step, tx=record["tx"], expected=expected)
    if reply.get("fps") != expected:
        raise ValueError("unconfirmed MySQL TLS generation")
    web_trust.receipt(seq, app["id"], ("生效" if committed else "回滚") + " · MySQL TLS 查询与三证书核验", "通过")
    worker.phase(seq, "done" if committed else "rolled_back")
    worker.JOURNAL.unlink(missing_ok=True)


def rotate(worker, seq, name, status, fp):
    path = worker.JOURNAL
    record = None
    try:
        if path.exists():
            previous = json.loads(path.read_text())
            if previous["seq"] == seq:
                if previous["target"] != name:
                    raise ValueError("journal conflict")
                complete(worker, previous)
                return
            if status != "queued":
                raise ValueError("journal sequence mismatch")
            path.unlink()
        if status != "queued":
            worker.phase(seq, "failed")  # No switch was dispatched before the journal.
            return
        worker.phase(seq, "running")
        item, app = target(name)
        before = call(app, "probe")["fps"]
        if set(before) != set(ITEMS) or before[item] != fp:
            raise ValueError("stale MySQL certificate request")
        web_trust.receipt(seq, app["id"], "台账实例与数据库绑定", app["instance"])
        values = worker.prepare(item)
        expected = fingerprints({k: pair[0] for k, pair in values.items()})
        pending = dict(seq=seq, target=name, commit=False, tx=secrets.token_hex(16),
                       old=before, new=expected)
        worker.write(path, json.dumps(pending), 0o600)
        record = pending
        worker.phase(seq, "distributing")
        result = call(app, "switch", tx=record["tx"], expected=before, values=values)
        if result.get("fps") != expected:
            raise ValueError("remote TLS switch mismatch")
        worker.phase(seq, "verifying")
        web_trust.receipt(seq, app["id"], "加载证书并通过 TLS 登录查询台账", "通过")
        if fingerprints(public(app)) != expected:
            raise ValueError("remote TLS readback mismatch")
        for field in ITEMS:
            web_trust.receipt(seq, app["id"], cert.LABELS[field], expected[field])
        if app["phase"] == "active":
            worker.cert_checks.web(app)
            web_trust.receipt(seq, app["id"], "实例鉴权、业务与 OIDC", "通过")
        worker.write(path, json.dumps(dict(record, commit=True)), 0o600)
    except Exception as exc:
        web_trust.receipt(seq, name, "异机轮换或恢复未完成", type(exc).__name__)
        if record is None:
            worker.phase(seq, "blocked" if path.exists() else "failed")
            return
    # Reread the journal even on failure: a rename may have succeeded before fsync failed.
    try:
        complete(worker, json.loads(path.read_text()))
    except Exception as exc:
        web_trust.receipt(seq, name, "等待异机恢复", type(exc).__name__)
        worker.phase(seq, "blocked")
