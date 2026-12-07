-- 默认拦截域名：shlii.io、fuckip.me 启用，userlocations.googleapis.com 保留但停用。
-- 只在这里写一次，之后删除或停用都不会在重启时被改回
INSERT OR IGNORE INTO netguard_domains (domain, comment) VALUES ('shlii.io', '内置'), ('fuckip.me', '内置'), ('userlocations.googleapis.com', '内置');
UPDATE netguard_domains SET enabled = 0 WHERE domain = 'userlocations.googleapis.com';
