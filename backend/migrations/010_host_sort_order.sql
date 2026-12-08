-- 主机列表自定义排序：按原有展示顺序（id 倒序）初始化 sort_order
ALTER TABLE hosts ADD COLUMN sort_order INTEGER NOT NULL DEFAULT 0;
UPDATE hosts SET sort_order = (SELECT COUNT(*) FROM hosts h2 WHERE h2.id > hosts.id);
