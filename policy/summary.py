"""Read one authenticated user's recent successful web logins on demand."""

import json
import subprocess
from uuid import UUID

QUERY = """
SELECT json_build_array(floor(extract(epoch FROM e.created))::bigint, host(e.client_ip))
FROM authentik_events_event e
JOIN authentik_core_user u ON u.id::text = e."user"->>'pk'
WHERE u.uuid = :'subject'::uuid AND e.action = 'login'
  AND e.app NOT ILIKE '%ldap%' AND e.created > now() - interval '30 days'
ORDER BY e.created DESC LIMIT 10;
"""


def recent_logins(subject):
    # Use the existing private directory bridge. No shell interpolation of user
    # input, and no Docker or authentik audit permissions for the web process.
    uid = str(UUID(subject))
    output = subprocess.check_output(
        [
            "/usr/bin/docker", "compose", "-p", "auth", "exec", "-T",
            "-e", "PGOPTIONS=-c default_transaction_read_only=on -c statement_timeout=3000",
            "postgresql", "sh", "-ec",
            'exec psql -X -qAt -v ON_ERROR_STOP=1 -v subject="$1" '
            '-U "$POSTGRES_USER" -d "$POSTGRES_DB"',
            "recent-logins", uid,
        ],
        input=QUERY, text=True, timeout=6,
    )
    return [json.loads(line) for line in output.splitlines()]
