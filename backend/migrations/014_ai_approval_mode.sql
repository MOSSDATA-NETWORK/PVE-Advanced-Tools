-- AI 会话执行权限模式：'ask'（请求授权，对话中弹审批卡）与 'auto'（无需审批，自动审计放行）
ALTER TABLE ai_sessions ADD COLUMN approval_mode TEXT NOT NULL DEFAULT 'ask';
ALTER TABLE ai_settings ADD COLUMN default_approval_mode TEXT NOT NULL DEFAULT 'ask';
ALTER TABLE ai_settings ADD COLUMN allow_auto_approve INTEGER NOT NULL DEFAULT 1;
