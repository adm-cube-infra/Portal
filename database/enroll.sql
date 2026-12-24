CREATE TABLE IF NOT EXISTS enrolled (
 id text PRIMARY KEY CHECK(id~'^c[0-9]+$'), ip inet NOT NULL, app jsonb UNIQUE NOT NULL,
 phase text NOT NULL, ticket text UNIQUE, expiry timestamptz, client text UNIQUE,
 collector text, public_keys jsonb, operator text NOT NULL, updated timestamptz NOT NULL DEFAULT now(),
 detail text NOT NULL DEFAULT '', revision bigint, epoch bigint NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS enrollment_events(
 seq bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, node text NOT NULL REFERENCES enrolled(id),
 actor text NOT NULL, phase text NOT NULL, at timestamptz DEFAULT now(), detail text);
GRANT SELECT,UPDATE,INSERT ON enrolled,enrollment_events TO "cube-policy",root;
GRANT SELECT ON operations,applied,status TO root;
ALTER TABLE enrolled ADD COLUMN IF NOT EXISTS wan boolean NOT NULL DEFAULT false,
 ADD COLUMN IF NOT EXISTS origin text, ADD COLUMN IF NOT EXISTS connector text,
 ADD COLUMN IF NOT EXISTS resources jsonb NOT NULL DEFAULT '{}';
ALTER TABLE enrolled ADD COLUMN IF NOT EXISTS join_origin text;
CREATE UNIQUE INDEX IF NOT EXISTS one_active_join ON enrolled ((1))
 WHERE phase IN ('claimed','prepared','installing','verifying','ready','enable','rotate','update','publish','cancelling','cancel_failed');

-- Terminal rows retain their addresses for history, not for future admission.
ALTER TABLE enrolled ADD COLUMN IF NOT EXISTS restore_client text,
 ADD COLUMN IF NOT EXISTS restore_host text;
CREATE UNIQUE INDEX IF NOT EXISTS enrolled_live_ip ON enrolled (ip)
 WHERE phase NOT IN ('archived','cancelled');
ALTER TABLE enrolled DROP CONSTRAINT IF EXISTS enrolled_ip_key;
