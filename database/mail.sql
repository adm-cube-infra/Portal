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
