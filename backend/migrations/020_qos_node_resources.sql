ALTER TABLE native_qos_nodes ADD COLUMN resource_net INTEGER NOT NULL DEFAULT 1 CHECK(resource_net IN (0,1));
ALTER TABLE native_qos_nodes ADD COLUMN resource_cpu INTEGER NOT NULL DEFAULT 1 CHECK(resource_cpu IN (0,1));
ALTER TABLE native_qos_nodes ADD COLUMN resource_disk INTEGER NOT NULL DEFAULT 1 CHECK(resource_disk IN (0,1));

-- Older rules carried CPU and disk switches. Seed each node from its complete effective rule.
WITH prior AS (
    SELECT host_id, COALESCE(rule_json, (SELECT value FROM settings WHERE key='native_qos_policy'), '{}') AS rule
    FROM native_qos_nodes
)
UPDATE native_qos_nodes AS n
SET resource_cpu=COALESCE(json_extract(prior.rule, '$.cpu_enabled'), 1),
    resource_disk=COALESCE(json_extract(prior.rule, '$.disk_enabled'), 1)
FROM prior
WHERE n.host_id=prior.host_id AND json_valid(prior.rule)
  AND (json_type(prior.rule, '$.cpu_enabled') IS NOT NULL OR json_type(prior.rule, '$.disk_enabled') IS NOT NULL);

UPDATE native_qos_nodes SET rule_json=json_remove(rule_json, '$.cpu_enabled', '$.disk_enabled')
WHERE json_valid(rule_json) AND (json_type(rule_json, '$.cpu_enabled') IS NOT NULL OR json_type(rule_json, '$.disk_enabled') IS NOT NULL);
UPDATE settings SET value=json_remove(value, '$.cpu_enabled', '$.disk_enabled')
WHERE key='native_qos_policy' AND json_valid(value);

-- Only clear the former built-in URL on a recorded panel origin. An external site may use the same path.
UPDATE settings SET value=json_remove(json_set(value, '$.endpoint', ''), '$.bearer_token_encrypted')
WHERE key='native_qos_policy' AND json_valid(value) AND json_extract(value, '$.endpoint') IN (
    SELECT rtrim(panel_url, '/') || '/api/v1/native-qos/snapshot'
    FROM qos_installations WHERE panel_url IS NOT NULL AND panel_url <> ''
);

DROP TABLE IF EXISTS native_qos_plans;
