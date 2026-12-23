"""Read-only view of associated identities, recent successful logins and private usage."""

import json, sqlite3, subprocess, time, os
from pathlib import Path


def command(*args, script=None):
    return subprocess.check_output(args, input=script, text=True, timeout=20)


accounts = {}
events = {}
if Path("/root/lab/ai/data/one-api.db").is_file():
    with sqlite3.connect("file:/root/lab/ai/data/one-api.db?mode=ro", uri=True) as c:
        for uid, name in c.execute(
            "select oidc_id,username from users where deleted_at is null and length(oidc_id)=36"
        ):
            accounts.setdefault(uid, {})["ai"] = name
try:
    links = json.loads(
        command(
            "docker",
            "exec",
            "ov-mongo-1",
            "mongosh",
            "--quiet",
            "sharelatex",
            "--eval",
            """print(JSON.stringify(db.users.find({'thirdPartyIdentifiers.providerId':'oidc'},{email:1,thirdPartyIdentifiers:1}).toArray().map(u=>[u.thirdPartyIdentifiers.find(x=>x.providerId==='oidc').externalUserId,u.email])))""",
        )
    )
    for uid, label in links:
        accounts.setdefault(uid, {})["overleaf"] = label
except (OSError,subprocess.SubprocessError,ValueError):
    pass
records = command(
    "docker",
    "exec",
    "auth-postgresql-1",
    "psql",
    "-U",
    "authentik",
    "-d",
    "authentik",
    "-Atc",
    """select json_build_array("user"->>'pk',extract(epoch from created)::bigint,host(client_ip))
from authentik_events_event where action='login' and app not like '%ldap%' and created>now()-interval '30 days' order by created desc limit 2000""",
)
for line in records.splitlines():
    pk, at, ip = json.loads(line)
    rows = events.setdefault(pk, [])
    if len(rows) < 10:
        rows.append([at, ip])
data = dict(accounts=accounts, events=events, at=int(time.time()))
p = Path("/run/cube-summary/accounts.json")
tmp = p.with_suffix(".new")
tmp.write_text(json.dumps(data))
os.chown(tmp, 0, p.parent.stat().st_gid)
tmp.chmod(0o640)
tmp.replace(p)
