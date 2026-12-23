CREATE TABLE IF NOT EXISTS node_replica(node text PRIMARY KEY,revision bigint NOT NULL,generation bigint NOT NULL,payload jsonb NOT NULL);
GRANT SELECT,INSERT,UPDATE ON node_replica TO "cube-roles";
GRANT SELECT ON node_replica TO "cube-policy";
GRANT SELECT(subject,body) ON keys TO "cube-roles";
