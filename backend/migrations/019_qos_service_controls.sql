-- Last administrator-requested service operation. A successful installation supersedes it.
ALTER TABLE native_qos_nodes ADD COLUMN service_job_id INTEGER REFERENCES jobs(id) ON DELETE SET NULL;
ALTER TABLE native_qos_nodes ADD COLUMN needs_service_update INTEGER NOT NULL DEFAULT 0;
