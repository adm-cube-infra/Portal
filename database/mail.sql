CREATE TABLE IF NOT EXISTS email_challenge(
 actor uuid, target text, address text, proof text, sent timestamptz, attempts int,
 PRIMARY KEY(actor,target));
CREATE TABLE IF NOT EXISTS access_cleanup(
 operation text PRIMARY KEY REFERENCES operations(id), subject uuid NOT NULL,
 previous text NOT NULL, status text NOT NULL DEFAULT 'pending', attempts int DEFAULT 0,
 retry timestamptz DEFAULT now());
GRANT SELECT,INSERT,DELETE,UPDATE ON email_challenge,access_cleanup TO "cube-policy";
