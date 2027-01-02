-- IDC 对外集成 API v1：专用 API Key、幂等记录表与原生 QoS 实时 VM 状态表

CREATE TABLE IF NOT EXISTS integration_api_keys (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    key_prefix TEXT NOT NULL,
    key_hash TEXT NOT NULL UNIQUE,
    scopes_json TEXT NOT NULL,
    allowed_host_ids_json TEXT,
    allowed_vmids_json TEXT,
    allowed_cidrs_json TEXT,
    stop_requires_abuse INTEGER NOT NULL DEFAULT 1 CHECK (stop_requires_abuse IN (0, 1)),
    rate_limit_per_min INTEGER NOT NULL DEFAULT 120 CHECK (rate_limit_per_min >= 1 AND rate_limit_per_min <= 6000),
    enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    expires_at DATETIME,
    last_used_at DATETIME,
    last_used_ip TEXT,
    created_by TEXT NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    revoked_at DATETIME
);
CREATE INDEX IF NOT EXISTS idx_integration_keys_active ON integration_api_keys(enabled, revoked_at);

CREATE TABLE IF NOT EXISTS integration_idempotency (
    key_id INTEGER NOT NULL REFERENCES integration_api_keys(id) ON DELETE CASCADE,
    idempotency_key TEXT NOT NULL,
    method TEXT NOT NULL,
    path TEXT NOT NULL,
    request_hash TEXT NOT NULL,
    status_code INTEGER NOT NULL,
    response_json TEXT NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (key_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_integration_idempotency_created ON integration_idempotency(created_at);

CREATE TABLE IF NOT EXISTS native_qos_vm_states (
    host_id INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    vmid TEXT NOT NULL,
    service_id INTEGER,
    origin TEXT NOT NULL DEFAULT 'domestic',
    net_json TEXT NOT NULL DEFAULT '{}',
    cpu_stage INTEGER,
    cpu_points REAL,
    cpu_limit_cores REAL,
    cpu_base_cores REAL,
    disk_stage INTEGER,
    disk_points REAL,
    disk_limit_json TEXT,
    disk_base_json TEXT,
    max_stage INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (host_id, vmid)
);
CREATE INDEX IF NOT EXISTS idx_native_qos_vm_states_stage ON native_qos_vm_states(host_id, max_stage);
