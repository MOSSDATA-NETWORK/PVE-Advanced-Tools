-- 结果属于哪台 VM：VMID 会被重复使用，用 SMBIOS UUID 区分。空串表示 VM 没有 UUID，NULL 表示旧版本写入、不知道是哪台
ALTER TABLE results ADD COLUMN vm_uuid TEXT;
-- 变化记录：每次发现和清除各一行
CREATE TABLE IF NOT EXISTS result_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    host_id INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    vmid TEXT NOT NULL,
    vm_uuid TEXT,
    status TEXT NOT NULL,
    method TEXT,
    evidence TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_result_history_vm ON result_history(host_id, vmid);
