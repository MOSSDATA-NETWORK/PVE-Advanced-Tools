-- Preserve previously managed hosts and deliberate pauses. New hosts have no service or rule.
ALTER TABLE native_qos_nodes ADD COLUMN installed_at INTEGER;
ALTER TABLE native_qos_nodes ADD COLUMN rule_json TEXT;
UPDATE native_qos_nodes SET installed_at=COALESCE(switched_at,last_seen,unixepoch())
WHERE installed_at IS NULL AND (switched_at IS NOT NULL OR enabled=1);
