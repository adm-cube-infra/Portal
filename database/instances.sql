-- All types share one namespace. Never release an identity, even after removal.
BEGIN;
CREATE TABLE IF NOT EXISTS cube_instances (
    instance uuid PRIMARY KEY CHECK (instance <> '00000000-0000-0000-0000-000000000000'),
    kind text NOT NULL,
    ref text UNIQUE NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
GRANT SELECT,INSERT ON cube_instances TO "cube-policy";
GRANT SELECT,INSERT ON cube_instances TO root;
CREATE TABLE IF NOT EXISTS cube_installation (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    proof text NOT NULL
);
GRANT SELECT,INSERT ON cube_installation TO root;
-- Existing deployments carry full UUIDs in their immutable catalog rows.
-- Only exact matches are idempotent. Missing/ambiguous legacy data aborts migration.
INSERT INTO cube_instances(instance,kind,ref)
SELECT (app->>'instance')::uuid, 'compute', id FROM enrolled
UNION ALL
SELECT (m->>'instance')::uuid,m->>'kind',m->>'id'
FROM (SELECT payload::jsonb FROM revisions ORDER BY revision DESC LIMIT 1) c,
LATERAL jsonb_array_elements(c.payload->'modules') m
EXCEPT SELECT instance,kind,ref FROM cube_instances;
COMMIT;

-- One admission per Web instance. Never store plaintext tickets or receipts.
CREATE TABLE IF NOT EXISTS toolkit_admission (
    instance uuid PRIMARY KEY REFERENCES cube_instances(instance),
    phase text NOT NULL CHECK (phase IN ('ticket','claimed','healthy','failed','linked','detached','cancelled','removed')),
    actor text NOT NULL,
    ticket text UNIQUE, expiry timestamptz, receipt text UNIQUE, previous text,
    detail text NOT NULL DEFAULT '', updated timestamptz NOT NULL DEFAULT now(),
    host inet, port integer, host_key text, db_port integer,
    sources jsonb NOT NULL DEFAULT '{}'
);
GRANT SELECT,INSERT,UPDATE ON toolkit_admission TO "cube-policy";
GRANT SELECT ON toolkit_admission TO root;
