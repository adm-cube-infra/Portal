CREATE TABLE IF NOT EXISTS portal_flows (
 digest text PRIMARY KEY, host text NOT NULL, state text NOT NULL, nonce text NOT NULL,
 verifier text NOT NULL, destination text NOT NULL, expires timestamptz NOT NULL
);
CREATE TABLE IF NOT EXISTS portal_sessions (
 digest text PRIMARY KEY, host text NOT NULL, subject uuid NOT NULL, sid uuid NOT NULL,
 expires timestamptz NOT NULL
);
GRANT SELECT,INSERT,DELETE ON portal_flows,portal_sessions TO "cube-policy";
ALTER TABLE origins ADD COLUMN IF NOT EXISTS login_app text,
                    ADD COLUMN IF NOT EXISTS os_version text,
                    ADD COLUMN IF NOT EXISTS browser_version text;
