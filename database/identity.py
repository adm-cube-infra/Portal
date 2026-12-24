"""Run as the deployment owner. The durable installation key must accompany a DB restore."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE / "policy"))
from instances import canonical, allocate
from storage import connect


def register(db, requested, key, init):
    db.execute("SELECT pg_advisory_xact_lock(71932,11)")
    ids = {}
    expected = {"sso": "sso", "management": "m", "portal": "portal"}
    for kind, ref in expected.items():
        row = db.execute("SELECT instance::text,kind FROM cube_instances WHERE ref=%s", (ref,)).fetchone()
        uid = requested[kind]
        if row:
            if (uid and canonical(uid) != row[0]) or row[1] != kind:
                raise ValueError(f"{kind} UUID cannot be changed")
            ids[kind] = row[0]
        elif init:
            ids[kind] = allocate(db, uid, kind, ref)
        else:
            raise ValueError("missing instance registry")
    proof = hashlib.sha256(key + json.dumps(ids, sort_keys=True).encode()).hexdigest()
    if init:
        db.execute("INSERT INTO cube_installation(proof) VALUES (%s) ON CONFLICT DO NOTHING", (proof,))
    if db.execute("SELECT proof FROM cube_installation").fetchone() != (proof,):
        raise ValueError("management database and installation key do not match")
    return ids


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--init", action="store_true")
    args = parser.parse_args()
    os.umask(0o077)
    base = HERE.parent
    requested = json.loads((HERE / "instance.json").read_text())
    sso = subprocess.check_output([sys.executable, base/"cube-sso/bootstrap/instance.py"],
                                  cwd=base/"auth", text=True).strip()
    requested["sso"] = canonical(sso)
    path = base/"guard/installation.key"
    if args.init and not path.exists():
        with path.open("xb") as stream:
            stream.write(secrets.token_bytes(32))
    key = path.read_bytes()
    if len(key) != 32:
        raise ValueError("invalid management recovery key")
    with connect() as db:
        result = register(db, requested, key, args.init)
    print(json.dumps(result))


if __name__ == "__main__":
    main()
