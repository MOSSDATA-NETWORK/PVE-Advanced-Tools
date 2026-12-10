-- Only the latest provisioning attempt can introduce a host's next pairing token.
-- The permanent jobs table holds progress and history, never the install credentials.
CREATE TABLE IF NOT EXISTS qos_installations (
    host_id INTEGER PRIMARY KEY REFERENCES hosts(id) ON DELETE CASCADE,
    job_id INTEGER NOT NULL UNIQUE REFERENCES jobs(id) ON DELETE CASCADE,
    host_binding TEXT NOT NULL,
    panel_url TEXT,
    payload_enc TEXT,
    pending_hash TEXT UNIQUE,
    sent INTEGER NOT NULL DEFAULT 0,
    confirmed_at INTEGER
);
