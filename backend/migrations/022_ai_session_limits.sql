-- 提高 AI 会话的自主分析上限（原默认值在批量分析十几台 VM 时不够用）。
-- 只在仍是旧默认值时调整，保留用户自定义。
UPDATE ai_settings SET max_steps_per_turn = 40 WHERE max_steps_per_turn = 12;
UPDATE ai_settings SET max_ssh_per_session = 200 WHERE max_ssh_per_session = 60;
