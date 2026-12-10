-- AI 会话的模型思考强度：空串 = 自动（不向模型传参）；low / medium / high / xhigh / max
ALTER TABLE ai_sessions ADD COLUMN thinking_effort TEXT NOT NULL DEFAULT '';
