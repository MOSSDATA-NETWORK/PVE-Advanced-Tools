-- 支持每个 AI Key 导入多个模型，并在会话中自由切换具体模型
ALTER TABLE ai_providers ADD COLUMN models_json TEXT NOT NULL DEFAULT '[]';
ALTER TABLE ai_sessions ADD COLUMN model_name TEXT;
