//! 内置脱敏 PVE 运维 Skill（编译期内嵌到单文件二进制，启动时幂等导入并锁定安全定级）
//! 全部文件已通过公开仓库脱敏审查：零真实 IP/域名/凭据/客户信息。
use sha2::{Digest, Sha256};
use sqlx::SqlitePool;

use crate::ai::skills::parse_frontmatter;

struct BuiltinFile {
    rel_path: &'static str,
    file_kind: &'static str,
    content: &'static str,
}

struct BuiltinScriptPolicy {
    rel_path: &'static str,
    interpreter: &'static str,
    risk_level: &'static str,
    allowed_subcommands: &'static [&'static str],
    timeout_secs: i64,
}

struct BuiltinSkillPack {
    name: &'static str,
    files: &'static [BuiltinFile],
    scripts: &'static [BuiltinScriptPolicy],
}

const BUILTIN_SKILLS: &[BuiltinSkillPack] = &[
    BuiltinSkillPack {
        name: "pve-high-density-ops",
        files: &[
            BuiltinFile {
                rel_path: "SKILL.md",
                file_kind: "skill_md",
                content: include_str!("../../skills/pve-high-density-ops/SKILL.md"),
            },
            BuiltinFile {
                rel_path: "references/01-api-qmp-and-panel.md",
                file_kind: "reference",
                content: include_str!("../../skills/pve-high-density-ops/references/01-api-qmp-and-panel.md"),
            },
            BuiltinFile {
                rel_path: "references/02-storage-io-and-trim.md",
                file_kind: "reference",
                content: include_str!("../../skills/pve-high-density-ops/references/02-storage-io-and-trim.md"),
            },
            BuiltinFile {
                rel_path: "references/03-network-bridge-and-softirq.md",
                file_kind: "reference",
                content: include_str!("../../skills/pve-high-density-ops/references/03-network-bridge-and-softirq.md"),
            },
            BuiltinFile {
                rel_path: "references/04-host-security-and-isolation.md",
                file_kind: "reference",
                content: include_str!("../../skills/pve-high-density-ops/references/04-host-security-and-isolation.md"),
            },
            BuiltinFile {
                rel_path: "references/05-external-jobs-and-baseline.md",
                file_kind: "reference",
                content: include_str!("../../skills/pve-high-density-ops/references/05-external-jobs-and-baseline.md"),
            },
            BuiltinFile {
                rel_path: "references/QemuServer.pm.9.2.18.patch",
                file_kind: "patch",
                content: include_str!("../../skills/pve-high-density-ops/references/QemuServer.pm.9.2.18.patch"),
            },
            BuiltinFile {
                rel_path: "scripts/diagnose_pve_api.py",
                file_kind: "script",
                content: include_str!("../../skills/pve-high-density-ops/scripts/diagnose_pve_api.py"),
            },
            BuiltinFile {
                rel_path: "scripts/pve_high_density_diag.sh",
                file_kind: "script",
                content: include_str!("../../skills/pve-high-density-ops/scripts/pve_high_density_diag.sh"),
            },
            BuiltinFile {
                rel_path: "scripts/apply_pve_api_opt.sh",
                file_kind: "script",
                content: include_str!("../../skills/pve-high-density-ops/scripts/apply_pve_api_opt.sh"),
            },
        ],
        scripts: &[
            BuiltinScriptPolicy {
                rel_path: "scripts/diagnose_pve_api.py",
                interpreter: "python3",
                risk_level: "readonly",
                allowed_subcommands: &[],
                timeout_secs: 90,
            },
            BuiltinScriptPolicy {
                rel_path: "scripts/pve_high_density_diag.sh",
                interpreter: "bash",
                risk_level: "readonly",
                // 严格排除 watch（常驻 nohup 后台进程）和 pvestatd（60s 重采样）
                allowed_subcommands: &["static", "net", "history", "capture"],
                timeout_secs: 90,
            },
            BuiltinScriptPolicy {
                rel_path: "scripts/apply_pve_api_opt.sh",
                interpreter: "bash",
                // 改系统源码与服务的写脚本：定级为 mutating，走 ai_approvals 审批/无需审批受控写通道
                risk_level: "mutating",
                allowed_subcommands: &["--dry-run", "--apply", "--with-volatile-journal", "--fix-dirty-sysctl"],
                timeout_secs: 180,
            },
        ],
    },
    BuiltinSkillPack {
        name: "pve-api-timeout-opt",
        files: &[
            BuiltinFile {
                rel_path: "SKILL.md",
                file_kind: "skill_md",
                content: include_str!("../../skills/pve-api-timeout-opt/SKILL.md"),
            },
            BuiltinFile {
                rel_path: "references/root-causes-and-tuning.md",
                file_kind: "reference",
                content: include_str!("../../skills/pve-api-timeout-opt/references/root-causes-and-tuning.md"),
            },
            BuiltinFile {
                rel_path: "references/host-security-hardening.md",
                file_kind: "reference",
                content: include_str!("../../skills/pve-api-timeout-opt/references/host-security-hardening.md"),
            },
            BuiltinFile {
                rel_path: "references/QemuServer.pm.9.2.18.patch",
                file_kind: "patch",
                content: include_str!("../../skills/pve-api-timeout-opt/references/QemuServer.pm.9.2.18.patch"),
            },
            BuiltinFile {
                rel_path: "scripts/diagnose_pve_api.py",
                file_kind: "script",
                content: include_str!("../../skills/pve-api-timeout-opt/scripts/diagnose_pve_api.py"),
            },
            BuiltinFile {
                rel_path: "scripts/apply_pve_api_opt.sh",
                file_kind: "script",
                content: include_str!("../../skills/pve-api-timeout-opt/scripts/apply_pve_api_opt.sh"),
            },
        ],
        scripts: &[
            BuiltinScriptPolicy {
                rel_path: "scripts/diagnose_pve_api.py",
                interpreter: "python3",
                risk_level: "readonly",
                allowed_subcommands: &[],
                timeout_secs: 90,
            },
            BuiltinScriptPolicy {
                rel_path: "scripts/apply_pve_api_opt.sh",
                interpreter: "bash",
                risk_level: "mutating",
                allowed_subcommands: &["--dry-run", "--apply", "--with-volatile-journal", "--fix-dirty-sysctl"],
                timeout_secs: 180,
            },
        ],
    },
];

fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().iter().map(|b| format!("{:02x}", b)).collect()
}

/// 幂等导入内置 PVE Skill：
/// - 启动时 force_restore=false：补齐缺失项；若系统内置包内容（如中文说明/文档）有更新，自动同步文本与新版本哈希并保留当前启用状态与管理员对未变更脚本的自定义定级
/// - 超级管理员点「恢复默认内置 Skill」时 force_restore=true：强制恢复全部文件、默认启用状态与默认安全定级
pub async fn seed_builtin_skills(pool: &SqlitePool, force_restore: bool, actor: &str) -> anyhow::Result<usize> {
    crate::ai::skills::ensure_skill_scripts_mutating_schema(pool).await?;
    let mut seeded = 0usize;

    for pack in BUILTIN_SKILLS {
        let skill_md = pack
            .files
            .iter()
            .find(|f| f.rel_path == "SKILL.md")
            .map(|f| f.content)
            .unwrap_or("");
        let (_, fm_desc) = parse_frontmatter(skill_md);
        let description = fm_desc.unwrap_or_default();

        let mut pkg_hasher = Sha256::new();
        for f in pack.files {
            let h = sha256_hex(f.content.as_bytes());
            pkg_hasher.update(f.rel_path.as_bytes());
            pkg_hasher.update(b":");
            pkg_hasher.update(h.as_bytes());
            pkg_hasher.update(b"\n");
        }
        let version_hash: String = pkg_hasher
            .finalize()
            .iter()
            .map(|b| format!("{:02x}", b))
            .collect();

        let existing: Option<(i64, String, String, i64)> = sqlx::query_as(
            "SELECT id, version_hash, COALESCE(imported_by, ''), enabled FROM ai_skills WHERE name = ?"
        )
        .bind(pack.name)
        .fetch_optional(pool)
        .await?;

        if let Some((existing_id, ref existing_hash, ref existing_by, _)) = existing {
            if !force_restore && (existing_hash == &version_hash || existing_by != "system-builtin") {
                // 兼容老库升级：即便整包哈希未变，也将 system-builtin 旧默认 blocked 的 apply_pve_api_opt.sh 自动升级为 mutating
                // 不覆盖管理员手工修改过的定级（classified_by != 'system-builtin' 保持不动）
                if !force_restore && existing_by == "system-builtin" {
                    if let Some(sp) = pack
                        .scripts
                        .iter()
                        .find(|s| s.rel_path == "scripts/apply_pve_api_opt.sh")
                    {
                        let allowed_json = serde_json::to_string(sp.allowed_subcommands)?;
                        sqlx::query(
                            "UPDATE ai_skill_scripts \
                             SET risk_level = ?, allowed_subcommands_json = ?, timeout_secs = ?, classified_at = CURRENT_TIMESTAMP \
                             WHERE skill_id = ? AND rel_path = ? AND risk_level = 'blocked' AND classified_by = 'system-builtin'"
                        )
                        .bind(sp.risk_level)
                        .bind(&allowed_json)
                        .bind(sp.timeout_secs)
                        .bind(existing_id)
                        .bind(sp.rel_path)
                        .execute(pool)
                        .await?;
                    }
                }
                continue;
            }
        }

        let mut tx = pool.begin().await?;
        let is_soft_upgrade = !force_restore && existing.is_some();
        let skill_id = if let Some((id, _, _, existing_enabled)) = existing {
            let next_enabled = if force_restore { 1 } else { existing_enabled };
            sqlx::query(
                "UPDATE ai_skills SET description = ?, version_hash = ?, enabled = ?, imported_by = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?"
            )
            .bind(&description)
            .bind(&version_hash)
            .bind(next_enabled)
            .bind(actor)
            .bind(id)
            .execute(&mut *tx)
            .await?;
            sqlx::query("DELETE FROM ai_skill_files WHERE skill_id = ?")
                .bind(id)
                .execute(&mut *tx)
                .await?;
            if force_restore {
                sqlx::query("DELETE FROM ai_skill_scripts WHERE skill_id = ?")
                    .bind(id)
                    .execute(&mut *tx)
                    .await?;
            }
            id
        } else {
            sqlx::query(
                "INSERT INTO ai_skills (name, description, version_hash, enabled, imported_by) VALUES (?, ?, ?, 1, ?)"
            )
            .bind(pack.name)
            .bind(&description)
            .bind(&version_hash)
            .bind(actor)
            .execute(&mut *tx)
            .await?
            .last_insert_rowid()
        };

        for f in pack.files {
            let h = sha256_hex(f.content.as_bytes());
            sqlx::query(
                "INSERT INTO ai_skill_files (skill_id, rel_path, file_kind, content, sha256, size_bytes) VALUES (?, ?, ?, ?, ?, ?)"
            )
            .bind(skill_id)
            .bind(f.rel_path)
            .bind(f.file_kind)
            .bind(f.content)
            .bind(&h)
            .bind(f.content.len() as i64)
            .execute(&mut *tx)
            .await?;
        }

        for sp in pack.scripts {
            let Some(file_entry) = pack.files.iter().find(|f| f.rel_path == sp.rel_path) else {
                continue;
            };
            let h = sha256_hex(file_entry.content.as_bytes());
            let allowed_json = serde_json::to_string(sp.allowed_subcommands)?;
            if is_soft_upgrade {
                let existing_sc: Option<(i64, String, String, Option<String>)> = sqlx::query_as(
                    "SELECT id, sha256, risk_level, classified_by FROM ai_skill_scripts WHERE skill_id = ? AND rel_path = ?"
                )
                .bind(skill_id)
                .bind(sp.rel_path)
                .fetch_optional(&mut *tx)
                .await?;
                if let Some((sc_id, sc_hash, sc_risk, sc_by)) = existing_sc {
                    if sc_hash == h {
                        if sp.rel_path == "scripts/apply_pve_api_opt.sh"
                            && sc_risk == "blocked"
                            && sc_by.as_deref() == Some("system-builtin")
                        {
                            sqlx::query(
                                "UPDATE ai_skill_scripts \
                                 SET risk_level = ?, allowed_subcommands_json = ?, timeout_secs = ?, classified_at = CURRENT_TIMESTAMP \
                                 WHERE id = ?"
                            )
                            .bind(sp.risk_level)
                            .bind(&allowed_json)
                            .bind(sp.timeout_secs)
                            .bind(sc_id)
                            .execute(&mut *tx)
                            .await?;
                        }
                        continue;
                    }
                    sqlx::query("DELETE FROM ai_skill_scripts WHERE id = ?")
                        .bind(sc_id)
                        .execute(&mut *tx)
                        .await?;
                }
            }
            sqlx::query(
                "INSERT INTO ai_skill_scripts (skill_id, rel_path, sha256, interpreter, risk_level, allowed_subcommands_json, timeout_secs, classified_by, classified_at) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)"
            )
            .bind(skill_id)
            .bind(sp.rel_path)
            .bind(&h)
            .bind(sp.interpreter)
            .bind(sp.risk_level)
            .bind(&allowed_json)
            .bind(sp.timeout_secs)
            .bind(actor)
            .execute(&mut *tx)
            .await?;
        }

        tx.commit().await?;
        seeded += 1;
    }

    Ok(seeded)
}

#[cfg(test)]
pub fn all_builtin_contents() -> Vec<(&'static str, &'static str, &'static str)> {
    let mut out = Vec::new();
    for p in BUILTIN_SKILLS {
        for f in p.files {
            out.push((p.name, f.rel_path, f.content));
        }
    }
    out
}
