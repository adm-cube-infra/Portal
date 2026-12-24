"""Usage MySQL TLS operations restricted to one enrolled Compose project."""
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
from uuid import UUID

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization

FILES = {
    "mysql-ca": ("ca.pem", "ca-key.pem"),
    "mysql-server": ("server-cert.pem", "server-key.pem"),
    "mysql-client": ("client-cert.pem", "client-key.pem"),
}
ROOT_SQL = '''export MYSQL_PWD="$(cat /run/secrets/root)"
exec mysql --protocol=socket --batch --skip-column-names -uroot'''
REPORT_SQL = '''IFS= read -r MYSQL_PWD || test -n "$MYSQL_PWD"
export MYSQL_PWD
exec mysql --ssl-mode=VERIFY_CA --ssl-ca=/var/lib/mysql/ca.pem \
 --ssl-cert=/var/lib/mysql/client-cert.pem --ssl-key=/var/lib/mysql/client-key.pem \
 -h127.0.0.1 -uadm_report --batch --skip-column-names \
 -e "SELECT COUNT(*) FROM accounting.cluster_node; SHOW SESSION STATUS LIKE 'Ssl_cipher'; SHOW SESSION STATUS LIKE 'Ssl_server_not_after';"'''


def require(condition):
    if not condition:
        raise ValueError("Usage MySQL identity or TLS state mismatch")


def command(*args, cwd=None, data=None):
    return subprocess.run(args, cwd=cwd, input=data, capture_output=True, text=True,
                          timeout=18, check=True).stdout


def sql(cid, query):
    return command("docker", "exec", "-i", cid, "sh", "-ec", ROOT_SQL, data=query)


def resolve(project, instance):
    """Pin to the actual DB mount and require the same installation proof as Usage."""
    require(str(UUID(instance)) == instance and UUID(instance).int and project.resolve() == project)
    env = (project / ".env").read_text()

    def setting(name):
        value, = re.findall(rf"^{name}=['\"]?([^'\"\n]+)['\"]?$", env, re.M)
        return value

    require(setting("CUBE_INSTANCE_UUID") == instance)
    data = Path(setting("ADM_DB_DATA"))
    secrets = Path(setting("ADM_ETC")) / "secrets"
    require(data.resolve() == data and secrets.resolve() == secrets)
    cid = command("docker", "compose", "ps", "--quiet", "db", cwd=project).strip()
    require(re.fullmatch("[a-f0-9]{12,64}", cid))
    meta, = json.loads(command("docker", "inspect", cid))
    state = meta["State"]
    require(state["Running"] and state["Pid"] > 0)
    mount, = [v for v in meta["Mounts"] if v["Destination"] == "/var/lib/mysql"]
    require(mount["RW"] and data.samefile(Path("/proc") / str(state["Pid"]) / "root/var/lib/mysql"))
    seed = text(secrets / "instance-key").strip()
    require(re.fullmatch("[a-f0-9]{64}", seed))
    proof = hmac.new(bytes.fromhex(seed), instance.encode(), hashlib.sha256).hexdigest()
    row = sql(cid, "SELECT instance_uuid,proof FROM accounting.cube_instance WHERE id=1;")
    require(hmac.compare_digest(row.strip(), instance + "\t" + proof))
    return data, cid, secrets / "report"


def text(path):
    require(path.is_file() and not path.is_symlink() and path.stat().st_size <= 32768)
    return path.read_text()


def atomic(path, content, mode):
    require(not path.is_symlink())
    with tempfile.NamedTemporaryFile(dir=path.parent, mode="w", delete=False) as output:
        tmp = Path(output.name)
        try:
            if path.exists():
                st = path.stat()
                os.fchown(output.fileno(), st.st_uid, st.st_gid)
            os.fchmod(output.fileno(), mode)
            output.write(content)
            output.flush()
            os.fsync(output.fileno())
            tmp.replace(path)
            fd = os.open(path.parent, os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        finally:
            tmp.unlink(missing_ok=True)


def read(data):
    return {i: [text(data / f) for f in pair] for i, pair in FILES.items()}


def validate(values):
    require(set(values) == set(FILES))
    certs = {}
    for i, (pem, private) in values.items():
        c = x509.load_pem_x509_certificate(pem.encode())
        key = serialization.load_pem_private_key(private.encode(), password=None)
        require(c.public_key().public_numbers() == key.public_key().public_numbers())
        certs[i] = c
    ca = certs["mysql-ca"]
    require(ca.extensions.get_extension_for_class(x509.BasicConstraints).value.ca)
    for cert in certs.values():
        cert.verify_directly_issued_by(ca)
    return {i: cert.fingerprint(hashes.SHA256()).hex() for i, cert in certs.items()}


def verify(cid, report, server):
    pwd = text(report).strip()
    require(pwd and "\n" not in pwd)
    reply = command("docker", "exec", "-i", cid, "sh", "-ec", REPORT_SQL, data=pwd+"\n")
    count, cipher, expiry = reply.splitlines()
    expected = x509.load_pem_x509_certificate(server.encode()).not_valid_after_utc
    require(count.isdigit() and re.fullmatch(r"Ssl_cipher\s+\S+", cipher))
    require(expiry.split("\t") == ["Ssl_server_not_after", expected.strftime("%b %e %H:%M:%S %Y GMT")])


def switch(data, cid, report, values):
    for i, files in FILES.items():
        for path, value, mode in zip(files, values[i], (0o644, 0o600)):
            atomic(data / path, value, mode)
    require(read(data) == values)
    sql(cid, "ALTER INSTANCE RELOAD TLS;")
    verify(cid, report, values["mysql-server"][0])


def handle(project, base, req):
    instance = req["instance"]
    data, cid, report = resolve(project, instance)
    journal = base / "mysql-rollback.json"
    action = req["action"]
    tx = req.get("tx")
    result = {k: req[k] for k in ("site", "instance", "nonce", "action")}
    if action == "list":
        result["certs"] = {
            i: x509.load_pem_x509_certificate(text(data / pair[0]).encode()).public_bytes(
                serialization.Encoding.PEM
            ).decode() for i, pair in FILES.items()
        }
        return result
    if action == "probe":
        require(not journal.exists())
        result["fps"] = validate(read(data))
        return result
    if action == "key":
        require(not journal.exists())
        values = read(data)
        require(validate(values)[req["item"]] == req["fp"])
        result["pair"] = values[req["item"]]
        return result
    require(action in ("switch", "restore", "commit") and re.fullmatch("[a-f0-9]{32}", tx))
    result["tx"] = tx
    identity = [req["site"], instance, tx]
    if action == "switch":
        require(not journal.exists())
        old, new = read(data), req["values"]
        require(validate(old) == req["expected"])
        issued = validate(new)
        require(all(issued[i] != req["expected"][i] for i in FILES))
        atomic(journal, json.dumps(dict(identity=identity, old=old, new=new)), 0o600)
        switch(data, cid, report, new)
        result["fps"] = issued
        return result

    # After an interrupted write, files can belong to either generation.
    current = read(data)
    if journal.exists():
        require(not journal.is_symlink())
        state = json.loads(journal.read_text())
        require(state["identity"] == identity)
        old, new = state["old"], state["new"]
        require(all(current[i][j] in (old[i][j], new[i][j]) for i in FILES for j in (0, 1)))
        if action == "restore":
            require(validate(old) == req["expected"])
            switch(data, cid, report, old)
            current = old
        else:
            require(current == new)
    require(validate(current) == req["expected"])
    if action != "restore" or not journal.exists():
        verify(cid, report, current["mysql-server"][0])
    journal.unlink(missing_ok=True)
    fd = os.open(base, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    result["fps"] = req["expected"]
    return result
