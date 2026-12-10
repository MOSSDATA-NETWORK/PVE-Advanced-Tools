-- Pairing never changes an existing node's mode. First activation is recorded separately from pause.
CREATE TABLE IF NOT EXISTS native_qos_nodes (
    host_id INTEGER PRIMARY KEY REFERENCES hosts(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    enabled INTEGER NOT NULL DEFAULT 0,
    switched_at INTEGER,
    last_seen INTEGER,
    ready INTEGER NOT NULL DEFAULT 0,
    legacy_running INTEGER,
    report_json TEXT,
    reported_at INTEGER
);
