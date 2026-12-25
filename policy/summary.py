"""Read-only view of recent successful logins."""

import json, subprocess, time, os
from pathlib import Path


def command(*args, script=None):
    return subprocess.check_output(args, input=script, text=True, timeout=20)


events = {}
records = command(
    "docker",
    "compose", "-p", "auth", "exec", "-T", "postgresql",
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
data = dict(events=events, at=int(time.time()))
p = Path("/run/cube-summary/accounts.json")
tmp = p.with_suffix(".new")
tmp.write_text(json.dumps(data))
os.chown(tmp, 0, p.parent.stat().st_gid)
tmp.chmod(0o640)
tmp.replace(p)
