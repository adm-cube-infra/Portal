"""Root-only service credential inventory and reversible distribution."""

import hashlib
import json
import os
import secrets
import subprocess
import tempfile
import time
from pathlib import Path

import engine
import cert_checks as checks
from web_trust import receipt

BASE = Path("/root/lab")
LINK = Path("/etc/cube-links/node")
GUARD = BASE / "guard"
LABELS = {
    "key-reader": ("目录查询", "config", "CUBE_STATUS_READER"),
    "key-posix": ("权限同步", "posix", "CUBE_POSIX_ROLES"),
    "key-logout": ("统一退出", "slo", "CUBE_WEB_LOGOUT"),
    "key-portal": ("门户 OIDC", "portal", checks.PORTAL_CLIENT),
    "key-ldap": ("LDAP 绑定", "reader.secret", checks.LDAP_READER),
    "key-ssh": ("节点受限 SSH 通道", "node", "管理节点和所有计算节点"),
}


def read(i):
    if i == "key-ssh":
        return LINK.read_text()
    if i == "key-ldap":
        return (BASE / "reader.secret").read_text().strip()
    raw = (GUARD / LABELS[i][1]).read_text().strip()
    return json.loads(raw)["token"] if i in ("key-reader", "key-posix") else raw


def fingerprint(raw):
    return hashlib.sha256(raw.encode()).hexdigest()


def inventory():
    for i, (label, _, target) in LABELS.items():
        try:
            yield dict(
                id=i,
                label=label,
                issuer=target,
                credential=True,
                fp=fingerprint(read(i)),
            )
        except (OSError, ValueError, KeyError):
            yield dict(id=i, label=label, error="未配置")


# Input only via stdin. Never print credentials or put them into arguments.
DIRECTORY = """
from authentik.root.setup import setup
setup()
import django,json,sys
django.setup()
from authentik.core.models import User,Token
from authentik.stages.password.models import PasswordDevice
from authentik.providers.oauth2.models import OAuth2Provider
i,name,raw=json.load(sys.stdin)
if i=='key-portal':
    obj=OAuth2Provider.objects.get(client_id=name)
    obj.client_secret=raw
    obj.save(update_fields=['client_secret'])
    obj.refresh_from_db()
    assert obj.client_secret==raw
else:
    user=User.objects.get(type='service_account',username=name,is_active=True)
    if i=='key-ldap':
        PasswordDevice.set_password(user,raw)
    else:
        token=Token.objects.get(user=user,identifier=name,intent='api')
        token.key=raw
        token.save(update_fields=['key'])
        token.refresh_from_db()
        assert token.key==raw
"""


def send(host, op, key="", identity=LINK):
    from cert_rotate import SSH_PORT, run

    result = run(
        "ssh",
        "-F",
        "/dev/null",
        "-o",
        "IdentitiesOnly=yes",
        "-o",
        "BatchMode=yes",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        "UserKnownHostsFile=/etc/cube-links/known_hosts",
        "-o",
        "ConnectTimeout=6",
        "-p",
        str(SSH_PORT),
        "-i",
        str(identity),
        "root@" + host,
        "cube-service-key",
        data=json.dumps(dict(op=op, key=key)),
    )
    checks.require(result.strip() == "true")


def generate(i):
    if i != "key-ssh":
        return secrets.token_hex(32)
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "node"
        subprocess.run(
            ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", path], check=True
        )
        return path.read_text()


def ssh(seq, nodes, raw, previous):
    from cert_rotate import run, write

    with tempfile.TemporaryDirectory(dir=LINK.parent) as tmp:
        key = Path(tmp) / "node"
        alt = Path(tmp) / "alt"
        write(key, raw, 0o600)
        write(alt, previous, 0o600)
        public = run("ssh-keygen", "-y", "-f", str(key))
        public = " ".join(public.split()[:2])
        for host in nodes:
            try:
                send(host, "stage", public, alt)
            except subprocess.CalledProcessError:
                send(host, "stage", public, key)
            send(host, "probe", identity=key)
            receipt(seq, host, "新 SSH 通道", "已核对主机密钥并登录")
        write(LINK, raw, 0o600)
        write(LINK.with_suffix(".pub"), public + "\n", 0o600)
        for host in nodes:
            send(host, "commit", public)
            receipt(seq, host, "节点授权", "已移除上一把通道密钥")


def apply(seq, i, raw, previous, nodes):
    from cert_rotate import run, write, phase

    phase(seq, "distributing")
    _, filename, target = LABELS[i]
    if i == "key-ssh":
        ssh(seq, nodes, raw, previous)
    else:
        run(
            "docker",
            "exec",
            "-i",
            "auth-server-1",
            "python",
            "-c",
            DIRECTORY,
            data=json.dumps([i, target, raw]),
        )
        receipt(seq, target, "authentik", "已更新")
        if i == "key-ldap":
            for path in [BASE / "reader", BASE / "reader.secret"]:
                write(path, raw, 0o600)
            for host in [None, *nodes]:
                for attempt in range(12):
                    try:
                        if host:
                            send(host, "ldap", raw)
                        else:
                            checks.require(
                                run(
                                    "env",
                                    "SSH_ORIGINAL_COMMAND=cube-service-key",
                                    "python3",
                                    "-I",
                                    "/usr/local/sbin/cube-links-node",
                                    data=json.dumps(dict(op="ldap", key=raw)),
                                ).strip()
                                == "true"
                            )
                        break
                    except subprocess.CalledProcessError:
                        if attempt == 11:
                            raise
                        time.sleep(1)
                receipt(seq, host or "M", "LDAPS", "绑定成功，SSSD 已重载")
        else:
            path = GUARD / filename
            content = raw
            if i in ("key-reader", "key-posix"):
                content = json.dumps(dict(json.loads(path.read_text()), token=raw))
            write(path, content, 0o600)
            if (BASE / filename).exists() and filename in ("posix", "config"):
                write(BASE / filename, content, 0o600)
            if i == "key-portal":
                write(BASE / "portal.secret", raw, 0o600)
    phase(seq, "verifying")
    checks.require(read(i) == raw)
    if i in ("key-reader", "key-posix", "key-logout"):
        code, _, body = checks.get(
            "https://" + engine.NODES["m"] + "/api/v3/core/users/me/",
            {"Authorization": "Bearer " + raw},
        )
        checks.require(code == 200 and json.loads(body)["user"]["username"] == target)
    unit = {"key-logout": "cube-slo", "key-posix": "cube-roles"}.get(i, "cube-policy")
    run("systemctl", "restart", unit)
    if unit != "cube-roles":
        run("systemctl", "is-active", unit)
    receipt(seq, unit, "凭据加载", "已核对")


def rotate(seq, i, status, fp):
    from cert_rotate import JOURNAL, phase, write

    if status == "queued":
        old = read(i)
        checks.require(fingerprint(old) == fp)
        nodes = (
            sorted(engine.NODES[n] for n, app in engine.COMPUTE.items() if not app.get("retired"))
            if i in ("key-ldap", "key-ssh")
            else []
        )
        for host in nodes:
            send(host, "probe")
        new = generate(i)
        write(
            JOURNAL,
            json.dumps(dict(seq=seq, target=i, old=old, new=new, nodes=nodes)),
            0o600,
        )
        phase(seq, "running")
        try:
            apply(seq, i, new, old, nodes)
        except Exception as exc:
            receipt(seq, i, "分发失败", type(exc).__name__)
        else:
            phase(seq, "done")
            JOURNAL.unlink()
            return
    record = json.loads(JOURNAL.read_text())
    checks.require((record["seq"], record["target"]) == (seq, i))
    phase(seq, "recovering")
    apply(seq, i, record["old"], record["new"], record["nodes"])
    phase(seq, "rolled_back")
    JOURNAL.unlink()
