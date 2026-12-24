CREATE TABLE IF NOT EXISTS email_challenge(
 actor uuid, target text, address text, proof text, sent timestamptz, attempts int,
 PRIMARY KEY(actor,target));
CREATE TABLE IF NOT EXISTS access_cleanup(
 operation text PRIMARY KEY REFERENCES operations(id), subject uuid NOT NULL,
 previous text NOT NULL, status text NOT NULL DEFAULT 'pending', attempts int DEFAULT 0,
 retry timestamptz DEFAULT now());
GRANT SELECT,INSERT,DELETE,UPDATE ON email_challenge,access_cleanup TO "cube-policy";

CREATE TABLE IF NOT EXISTS cert_events (
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, at timestamptz NOT NULL DEFAULT now(),
 actor text NOT NULL, action text NOT NULL, target text NOT NULL, fingerprint text NOT NULL,
 phase text NOT NULL, updated timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS cert_one_change ON cert_events ((1))
 WHERE phase IN ('queued','running','distributing','verifying','recovering','blocked');
CREATE TABLE IF NOT EXISTS cert_mail (
 fingerprint text NOT NULL, threshold int NOT NULL, recipient text NOT NULL,
 state text NOT NULL, updated timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY (fingerprint,threshold,recipient)
);
GRANT SELECT, INSERT, UPDATE ON cert_events,cert_mail TO root;
GRANT SELECT ON cert_events TO "cube-policy";

CREATE TABLE IF NOT EXISTS cert_overlap (
 event bigint REFERENCES cert_events(id), slug text NOT NULL, retiring jsonb NOT NULL,
 incoming jsonb NOT NULL, until_at timestamptz NOT NULL, lifetime int NOT NULL,
 PRIMARY KEY (event,slug)
);
CREATE TABLE IF NOT EXISTS cert_receipt (
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, event bigint REFERENCES cert_events(id),
 target text NOT NULL, check_name text NOT NULL, detail text NOT NULL,
 at timestamptz NOT NULL DEFAULT now()
);
GRANT SELECT,INSERT,UPDATE,DELETE ON cert_overlap TO root;
GRANT SELECT,INSERT ON cert_receipt TO root;
GRANT SELECT ON cert_overlap,cert_receipt TO "cube-policy";
