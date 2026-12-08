-- 定时扫描配置：QA（Guest Agent）无法使用时是否自动执行磁盘检测
ALTER TABLE schedules ADD COLUMN disk_fallback INTEGER NOT NULL DEFAULT 0;
