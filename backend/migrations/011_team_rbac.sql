-- 团队协作与三级角色权限（super_admin / admin / operator）+ 一次性邀请链接
ALTER TABLE users ADD COLUMN enabled INTEGER NOT NULL DEFAULT 1;
-- 历史单管理员平滑升级为超级管理员
UPDATE users SET role = 'super_admin' WHERE role = 'admin' AND NOT EXISTS (SELECT 1 FROM users WHERE role = 'super_admin');

CREATE TABLE IF NOT EXISTS user_invites (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    token_hash TEXT NOT NULL UNIQUE,
    role TEXT NOT NULL CHECK (role IN ('super_admin', 'admin', 'operator')),
    note TEXT,
    created_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
    expires_at DATETIME NOT NULL,
    used_at DATETIME,
    used_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
    revoked INTEGER NOT NULL DEFAULT 0,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_user_invites_expires ON user_invites(expires_at);
