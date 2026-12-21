CREATE TABLE IF NOT EXISTS scan_findings (
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    host_id INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    vmid TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (scan_id, host_id, vmid)
);
CREATE INDEX IF NOT EXISTS idx_scan_findings_scan ON scan_findings(scan_id);

-- 幂等回填当前 results 表中尚未被覆盖的历史命中记录
INSERT OR IGNORE INTO scan_findings (scan_id, host_id, vmid, status)
SELECT scan_id, host_id, vmid, status
FROM results
WHERE scan_id IS NOT NULL AND host_id IS NOT NULL AND status IN ('detected', 'confirmed');
