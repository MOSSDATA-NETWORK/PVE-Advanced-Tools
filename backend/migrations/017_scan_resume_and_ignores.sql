-- 扫描继续：记住扫描选项，并按主机记录已扫完的部分
ALTER TABLE scans ADD COLUMN disk_fallback INTEGER NOT NULL DEFAULT 0;
CREATE TABLE IF NOT EXISTS scan_hosts (
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    host_id INTEGER NOT NULL,
    total INTEGER NOT NULL DEFAULT 0,
    ga INTEGER NOT NULL DEFAULT 0,
    disk INTEGER NOT NULL DEFAULT 0,
    found INTEGER NOT NULL DEFAULT 0,
    busy INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (scan_id, host_id)
);

-- 面板侧误报白名单：按 主机 + VMID + VM UUID + 规则代码 + 明细 精确匹配。
-- 明细（含命中数量）变化即视为新证据，会重新告警；白名单存在面板库里，VM 内部无法修改
CREATE TABLE IF NOT EXISTS result_ignores (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    host_id INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    vmid TEXT NOT NULL,
    vm_uuid TEXT NOT NULL DEFAULT '',
    token TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '',
    created_by TEXT NOT NULL DEFAULT '',
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    UNIQUE (host_id, vmid, vm_uuid, token, detail)
);
