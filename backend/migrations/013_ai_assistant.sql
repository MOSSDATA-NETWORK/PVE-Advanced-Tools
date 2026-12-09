-- AI 助手完整数据表（全局策略、共享/个人 Provider、授权、Skill 与脚本定级、持久化会话、大输出存储、冻结审批卡、多机金丝雀滚动、每日额度）

CREATE TABLE IF NOT EXISTS ai_settings (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    byok_policy TEXT NOT NULL DEFAULT 'allow_any_public' CHECK (byok_policy IN ('allow_any_public', 'official_only', 'disabled')),
    default_ip_mode TEXT NOT NULL DEFAULT 'pseudonym' CHECK (default_ip_mode IN ('pseudonym', 'preserve', 'redact')),
    tenant_tools_local_only INTEGER NOT NULL DEFAULT 0,
    operator_can_approve INTEGER NOT NULL DEFAULT 1,
    default_daily_token_limit INTEGER NOT NULL DEFAULT 0,
    max_steps_per_turn INTEGER NOT NULL DEFAULT 12,
    max_ssh_per_session INTEGER NOT NULL DEFAULT 60,
    session_retention_days INTEGER NOT NULL DEFAULT 0,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

INSERT OR IGNORE INTO ai_settings (id) VALUES (1);

CREATE TABLE IF NOT EXISTS ai_providers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    scope TEXT NOT NULL CHECK (scope IN ('global', 'personal')),
    owner_user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
    protocol TEXT NOT NULL CHECK (protocol IN ('anthropic', 'openai')),
    base_url TEXT NOT NULL,
    api_key_encrypted TEXT NOT NULL,
    api_key_hint TEXT NOT NULL DEFAULT '',
    model TEXT NOT NULL,
    allow_private_net INTEGER NOT NULL DEFAULT 0,
    supports_vision INTEGER NOT NULL DEFAULT 0,
    supports_tools INTEGER NOT NULL DEFAULT 1,
    max_context_tokens INTEGER NOT NULL DEFAULT 128000,
    daily_token_limit INTEGER NOT NULL DEFAULT 0,
    ip_mode_override TEXT,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_ai_providers_scope_owner ON ai_providers(scope, owner_user_id);

CREATE TABLE IF NOT EXISTS ai_provider_grants (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    provider_id INTEGER NOT NULL REFERENCES ai_providers(id) ON DELETE CASCADE,
    grant_type TEXT NOT NULL CHECK (grant_type IN ('all', 'role', 'user')),
    target_value TEXT NOT NULL DEFAULT '',
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(provider_id, grant_type, target_value)
);

CREATE TABLE IF NOT EXISTS ai_skills (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL DEFAULT '',
    version_hash TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    imported_by TEXT NOT NULL DEFAULT '',
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS ai_skill_files (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    skill_id INTEGER NOT NULL REFERENCES ai_skills(id) ON DELETE CASCADE,
    rel_path TEXT NOT NULL,
    file_kind TEXT NOT NULL CHECK (file_kind IN ('skill_md', 'reference', 'script', 'patch')),
    content TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    size_bytes INTEGER NOT NULL DEFAULT 0,
    UNIQUE(skill_id, rel_path)
);

CREATE TABLE IF NOT EXISTS ai_skill_scripts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    skill_id INTEGER NOT NULL REFERENCES ai_skills(id) ON DELETE CASCADE,
    rel_path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    interpreter TEXT NOT NULL CHECK (interpreter IN ('bash', 'python3')),
    risk_level TEXT NOT NULL DEFAULT 'unclassified' CHECK (risk_level IN ('unclassified', 'readonly', 'blocked')),
    allowed_subcommands_json TEXT NOT NULL DEFAULT '[]',
    timeout_secs INTEGER NOT NULL DEFAULT 60,
    classified_by TEXT,
    classified_at DATETIME,
    UNIQUE(skill_id, rel_path)
);

CREATE TABLE IF NOT EXISTS ai_sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    title TEXT NOT NULL DEFAULT '新会话',
    provider_id INTEGER REFERENCES ai_providers(id) ON DELETE SET NULL,
    scope_mode TEXT NOT NULL DEFAULT 'single' CHECK (scope_mode IN ('single', 'multi', 'all')),
    bound_host_ids_json TEXT NOT NULL DEFAULT '[]',
    bound_vmid TEXT,
    ip_mode TEXT NOT NULL DEFAULT 'pseudonym' CHECK (ip_mode IN ('pseudonym', 'preserve', 'redact')),
    ip_map_json TEXT NOT NULL DEFAULT '{}',
    skill_snapshot_json TEXT NOT NULL DEFAULT '{}',
    qga_auth_json TEXT,
    status TEXT NOT NULL DEFAULT 'idle' CHECK (status IN ('idle', 'running', 'waiting_approval', 'interrupted', 'archived')),
    active_run_id TEXT,
    active_run_host_id INTEGER,
    ssh_call_count INTEGER NOT NULL DEFAULT 0,
    total_input_tokens INTEGER NOT NULL DEFAULT 0,
    total_output_tokens INTEGER NOT NULL DEFAULT 0,
    last_error TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_ai_sessions_user_updated ON ai_sessions(user_id, updated_at DESC);

CREATE TABLE IF NOT EXISTS ai_messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id INTEGER NOT NULL REFERENCES ai_sessions(id) ON DELETE CASCADE,
    seq INTEGER NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('user', 'assistant', 'tool', 'system_event')),
    content TEXT NOT NULL DEFAULT '',
    redacted_content TEXT NOT NULL DEFAULT '',
    tool_calls_json TEXT,
    tool_call_id TEXT,
    tool_name TEXT,
    tool_output_id INTEGER,
    meta_json TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_ai_messages_session_seq ON ai_messages(session_id, seq ASC);

CREATE TABLE IF NOT EXISTS ai_tool_outputs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id INTEGER NOT NULL REFERENCES ai_sessions(id) ON DELETE CASCADE,
    host_id INTEGER,
    tool_name TEXT NOT NULL,
    summary TEXT NOT NULL DEFAULT '',
    sections_json TEXT NOT NULL DEFAULT '[]',
    content_redacted TEXT NOT NULL,
    size_bytes INTEGER NOT NULL DEFAULT 0,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_ai_tool_outputs_session ON ai_tool_outputs(session_id, id DESC);

CREATE TABLE IF NOT EXISTS ai_approvals (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id INTEGER NOT NULL REFERENCES ai_sessions(id) ON DELETE CASCADE,
    requester_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    requester_username TEXT NOT NULL,
    approver_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    approver_username TEXT,
    kind TEXT NOT NULL,
    title TEXT NOT NULL,
    risk_level TEXT NOT NULL DEFAULT 'medium' CHECK (risk_level IN ('low', 'medium', 'high')),
    target_host_id INTEGER,
    target_host_name TEXT,
    target_vmid TEXT,
    preview_text TEXT NOT NULL,
    rollback_note TEXT NOT NULL DEFAULT '',
    evidence_summary TEXT NOT NULL DEFAULT '',
    frozen_payload_json TEXT NOT NULL,
    payload_hmac TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'rejected', 'expired', 'executed', 'failed')),
    expires_at DATETIME NOT NULL,
    decision_note TEXT,
    job_id INTEGER,
    rollout_id INTEGER,
    result_text TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    decided_at DATETIME,
    executed_at DATETIME
);

CREATE INDEX IF NOT EXISTS idx_ai_approvals_status_created ON ai_approvals(status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_ai_approvals_session ON ai_approvals(session_id, id DESC);

CREATE TABLE IF NOT EXISTS ai_rollouts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id INTEGER NOT NULL REFERENCES ai_sessions(id) ON DELETE CASCADE,
    approval_id INTEGER REFERENCES ai_approvals(id) ON DELETE SET NULL,
    action_kind TEXT NOT NULL,
    action_params_json TEXT NOT NULL DEFAULT '{}',
    canary_host_id INTEGER NOT NULL,
    wave_concurrency INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL DEFAULT 'pending_canary' CHECK (status IN (
        'pending_canary', 'running_canary', 'waiting_wave_approval',
        'running_waves', 'paused_restart', 'paused_failure', 'completed', 'aborted'
    )),
    current_wave INTEGER NOT NULL DEFAULT 0,
    last_error TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS ai_rollout_items (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    rollout_id INTEGER NOT NULL REFERENCES ai_rollouts(id) ON DELETE CASCADE,
    host_id INTEGER NOT NULL,
    host_name TEXT NOT NULL,
    seq INTEGER NOT NULL,
    is_canary INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'running', 'verifying', 'passed', 'failed', 'rolled_back', 'skipped')),
    job_id INTEGER,
    probe_output TEXT,
    error TEXT,
    started_at DATETIME,
    finished_at DATETIME
);

CREATE INDEX IF NOT EXISTS idx_ai_rollout_items_rollout ON ai_rollout_items(rollout_id, seq ASC);

CREATE TABLE IF NOT EXISTS ai_usage_daily (
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    day TEXT NOT NULL,
    input_tokens INTEGER NOT NULL DEFAULT 0,
    output_tokens INTEGER NOT NULL DEFAULT 0,
    request_count INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (user_id, day)
);
