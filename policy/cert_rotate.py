"""Serialized, recoverable internal PKI operations for a colocated installation."""

import hashlib
import io
import json
import os
import socket
import ssl
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path

import cert_checks, jwks, web_trust
import engine
import storage
from certificates import PENDING, ak, describe, paths, read
from pki import BASE, NAMES, issue, leaf, unpack, authentik

SSH_PORT = 22
LDAP_PORT = 636
JOURNAL = BASE / "cert-rollback.json"
PACKAGE = Path("/usr/local/share/cube-join/package.tgz")
TRUST = Path("/usr/local/share/ca-certificates/cube.crt")
SQL_IDS = ["mysql-ca", "mysql-server", "mysql-client"]


def run(*args, data=None, timeout=90):
    return subprocess.run(
        args, input=data, capture_output=True, text=True, timeout=timeout, check=True
    ).stdout


def write(path, content, mode):
    if path.is_symlink():
        raise ValueError("symlink")
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False, mode="w") as f:
        tmp = Path(f.name)
        if path.exists():
            st = path.stat()
            os.fchown(f.fileno(), st.st_uid, st.st_gid)
        os.fchmod(f.fileno(), mode)
        f.write(content)
        f.flush()
        os.fsync(f.fileno())
    tmp.replace(path)
    fd = os.open(path.parent, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def phase(seq, value):
    storage.scalar(
        "UPDATE cert_events SET phase=%s,updated=now() WHERE id=%s RETURNING id",
        (value, seq),
    )


def save_pairs(values):
    for i, pair in values.items():
        unpack(pair)
        for path, text, mode in zip(paths(i), pair, (0o644, 0o600)):
            write(path, text, mode)


def trust(nodes, certs):
    for host in nodes:
        result = run(
            "ssh", "-4",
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
            "ConnectTimeout=5",
            "-p",
            str(SSH_PORT),
            "-i",
            "/etc/cube-links/node",
            "root@" + host,
            "cube-trust",
            data=json.dumps(certs),
        )
        if result.strip() != "true":
            raise RuntimeError("node trust")
    if certs is None:
        return
    write(TRUST, "".join(certs), 0o644)
    run("update-ca-certificates")
    run("systemctl", "restart", "sssd")


def refresh_web():
    ldap = run("docker", "compose", "-p", "ldap", "ps", "-q", "ldap").strip()
    ldap_name = run("docker", "inspect", "--format", "{{.Name}}", ldap).strip().lstrip("/")
    names = run("docker", "ps", "--format", "{{.Names}}").splitlines()
    for name in names:
        mounts = run(
            "docker",
            "inspect",
            "--format",
            "{{range .Mounts}}{{println .Destination}}{{end}}",
            name,
        )
        if "/cube.crt" in mounts.splitlines() and name != ldap_name:
            run("docker", "restart", name)


def join_package(cert):
    if not PACKAGE.exists():
        return
    tmp = PACKAGE.with_suffix(".next")
    try:
        with tarfile.open(PACKAGE) as src, tarfile.open(tmp, "w:gz") as dest:
            found = False
            for item in src:
                if item.name == "cube.crt":
                    blob = cert.encode()
                    item.size = len(blob)
                    dest.addfile(item, io.BytesIO(blob))
                    found = True
                else:
                    dest.addfile(item, src.extractfile(item) if item.isfile() else None)
            if not found:
                raise RuntimeError("missing join CA")
        tmp.chmod(0o644)
        tmp.replace(PACKAGE)
    finally:
        tmp.unlink(missing_ok=True)


def verify_tls(pair):
    expected = describe("tls", pair[0])["fp"]
    host = engine.NODES["m"]
    for port in (443, LDAP_PORT):
        for attempt in range(35):
            try:
                with socket.create_connection((host, port), timeout=3) as raw:
                    with ssl.create_default_context(cafile=str(TRUST)).wrap_socket(
                        raw, server_hostname=host
                    ) as s:
                        if hashlib.sha256(s.getpeercert(True)).hexdigest() == expected:
                            break
            except OSError:
                pass
            time.sleep(1)
        else:
            raise RuntimeError("unverified TLS")


def reload_mysql(server):
    query = "ALTER INSTANCE RELOAD TLS; SHOW STATUS LIKE 'Ssl_server_not_after';"
    result = run(
        "docker",
        "exec",
        "-i",
        "usage-db-1",
        "sh",
        "-ec",
        'MYSQL_PWD=$(cat "$MYSQL_ROOT_PASSWORD_FILE") exec mysql -N -uroot',
        data=query,
    )
    expiry = unpack(server)[0].not_valid_after_utc.strftime("%b %e %H:%M:%S %Y GMT")
    if expiry not in result:
        raise RuntimeError("mysql did not reload")


def apply(seq, values, previous, nodes, remote, restoring=False):
    tag = "回滚" if restoring else "生效"
    if "oidc" in values or "jwt" in values:
        if "oidc" in values and not restoring:
            jwks.publish(seq, values["oidc"], engine.NODES["m"])
            web_trust.receipt(seq, "OIDC", "新旧公钥预发布", "通过")
        authentik(values, values)
        if ak(values, True) != values:
            raise RuntimeError("signing update")
        if "oidc" in values:
            if restoring:
                storage.scalar(
                    "DELETE FROM cert_overlap WHERE event=%s RETURNING event", (seq,)
                )
            else:
                jwks.verify(seq, engine.NODES["m"], True)
                web_trust.receipt(seq, "OIDC", "新签名与旧公钥并存", "通过")
    elif "mysql-ca" in values:
        save_pairs(values)
        reload_mysql(values["mysql-server"])
    else:
        if "ca" in values:
            bundle = [previous["ca"][0], values["ca"][0]]
            web_trust.distribute(seq, remote, "stage", bundle)
            trust(nodes, bundle)
        save_pairs(values)
        authentik(["tls"], {"tls": values["tls"]})
        run("nginx", "-t")
        run("systemctl", "reload", "nginx")
        run("docker", "restart", run("docker", "compose", "-p", "ldap", "ps", "-q", "ldap").strip())
        if "ca" in values:
            trust(nodes, [values["ca"][0]])
            web_trust.distribute(
                seq, remote, "restore" if restoring else "commit", [values["ca"][0]]
            )
            refresh_web()
            join_package(values["ca"][0])
    if not restoring:
        phase(seq, "verifying")
    if "tls" in values:
        verify_tls(values["tls"])
    cert_checks.check(seq, values, tag)


def prepare(i):
    if i in ("jwt", "oidc"):
        return {i: issue(NAMES[i], 10)}
    if i.startswith("mysql"):
        ca = issue("Usage MySQL CA", 10, ca=True)
        return {
            "mysql-ca": ca,
            "mysql-server": issue("Usage Server", 10, ca),
            "mysql-client": issue("Usage Client", 10, ca),
        }
    new = {}
    if i == "ca":
        new["ca"] = issue("Cube CA " + os.urandom(6).hex(), 20, ca=True)
    new["tls"] = leaf(
        "id"
        + os.environ["CUBE_HOST_SUFFIX"]
        + "."
        + os.environ["CUBE_INTERNAL_DOMAIN"],
        engine.NODES["m"],
        new.get("ca") or read("ca", True),
    )
    return new


def recover(seq):
    if not JOURNAL.exists():
        phase(seq, "failed")
        return
    record = json.loads(JOURNAL.read_text())
    if record["seq"] != seq:
        raise RuntimeError("journal mismatch")
    phase(seq, "recovering")
    apply(
        seq,
        record["old"],
        record["new"],
        record["nodes"],
        record.get("remote", {}),
        True,
    )
    phase(seq, "rolled_back")
    JOURNAL.unlink()


def work():
    with storage.Lock(47), storage.connect() as db:
        engine.read()
        with storage.connect() as cleanup:
            cleanup.execute("DELETE FROM cert_overlap WHERE until_at<=now()")
        row = db.execute(
            "SELECT id,target,phase,fingerprint FROM cert_events WHERE " + PENDING
        ).fetchone()
        if not row:
            JOURNAL.unlink(missing_ok=True)
            return
        seq, i, status, fp = row
        if i.startswith("mysql-") and "@" in i:
            import remote_mysql
            remote_mysql.rotate(sys.modules[__name__], seq, i, status, fp)
            return
        if i.startswith("key-"):
            import service_keys
            try:
                service_keys.rotate(seq,i,status,fp)
            except Exception as exc:
                web_trust.receipt(seq,i,"轮换中止",type(exc).__name__)
                phase(seq,"blocked" if JOURNAL.exists() else "failed")
            return
        try:
            if status != "queued":
                recover(seq)
                return
            if JOURNAL.exists():
                record = json.loads(JOURNAL.read_text())
                if record["seq"] == seq:
                    recover(seq)
                    return
                JOURNAL.unlink()
            phase(seq, "running")
            nodes = engine.compute_hosts()
            remote = {}
            if i == "ca":
                trust(nodes, None)
                remote = web_trust.targets(cert_checks.sites())
                web_trust.distribute(seq, remote, "probe", [read("ca")[0]])
            new = prepare(i)
            old = {k: read(k, True) for k in new}
            for v in old.values():
                unpack(v)
            if describe(i, old[i][0])["fp"] != fp:
                raise RuntimeError("stale request")
            if "tls" in old and ak(["tls"])["tls"][0].strip() != old["tls"][0].strip():
                raise RuntimeError("LDAPS does not match")
            write(
                JOURNAL,
                json.dumps(dict(seq=seq, old=old, new=new, nodes=nodes, remote=remote)),
                0o600,
            )
            phase(seq, "distributing")
            apply(seq, new, old, nodes, remote)
            phase(seq, "done")
        except Exception as err:
            print("Rotation failed", seq, type(err).__name__, file=sys.stderr)
            try:
                recover(seq)
            except Exception as rollback:
                print("Recovery pending", seq, type(rollback).__name__, file=sys.stderr)
                phase(seq, "blocked")
        else:
            JOURNAL.unlink(missing_ok=True)
