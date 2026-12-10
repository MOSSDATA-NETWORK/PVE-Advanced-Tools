-- 全局默认 AI 模型，格式 "<provider_id>::<model>"；空串表示未设置（回退到第一个可用 Key 的首个模型）
ALTER TABLE ai_settings ADD COLUMN default_model_key TEXT NOT NULL DEFAULT '';
