/// 自动部署检测脚本到 PVE 宿主机
/// 支持密码和 SSH 私钥认证
use tokio::process::Command;

const SCRIPT_CONTENT: &str = include_str!("../scripts/chicken-check.sh");

/// SSH 认证方式
pub enum SshAuth {
    Password(String),
    KeyContent(String),
    None,
}

impl SshAuth {
    /// 从 Host 信息构建认证方式。解密失败必须报错（失败关闭），
    /// 不得静默降级为 None——否则可能误用平台进程的默认 SSH 密钥/agent
    pub fn from_host(password_enc: Option<&str>, key_enc: Option<&str>, master_key: &[u8]) -> anyhow::Result<Self> {
        // 优先用私钥
        if let Some(enc) = key_enc {
            return Ok(SshAuth::KeyContent(
                crate::crypto::decrypt(enc, master_key)
                    .map_err(|e| anyhow::anyhow!("SSH 私钥解密失败: {}", e))?,
            ));
        }
        if let Some(enc) = password_enc {
            return Ok(SshAuth::Password(
                crate::crypto::decrypt(enc, master_key)
                    .map_err(|e| anyhow::anyhow!("SSH 密码解密失败: {}", e))?,
            ));
        }
        Ok(SshAuth::None)
    }
}

/// SSH 传输层错误判定（连接拒绝/超时/认证被拒/255）：节点 sshd 限流等瞬时抖动可重试
pub fn is_transport_error(msg: &str) -> bool {
    msg.contains("Some(255)")
        || msg.contains("Connection refused")
        || msg.contains("Connection timed out")
        || msg.contains("Permission denied")
        || msg.contains("Connection reset")
}

/// 临时文件守卫：作用域结束自动删除（覆盖错误路径不清理的问题）
struct TempFileGuard(String);

impl TempFileGuard {
    /// 以 O_EXCL + 0600 创建（无泄露窗口），写失败自动清理
    async fn write(content: &str, prefix: &str) -> anyhow::Result<Self> {
        let path = format!("/tmp/{}-{}", prefix, uuid::Uuid::new_v4());
        let mut opts = tokio::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&path).await?;
        let guard = Self(path);
        tokio::io::AsyncWriteExt::write_all(&mut f, content.as_bytes()).await?;
        Ok(guard)
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// 验证主机名/用户名格式（防止命令注入）
pub fn validate_ssh_target(s: &str) -> anyhow::Result<()> {
    if s.is_empty() || s.len() > 253 {
        return Err(anyhow::anyhow!("主机名长度无效"));
    }
    if !s.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' || c == '@') {
        return Err(anyhow::anyhow!("主机名包含非法字符"));
    }
    Ok(())
}

/// 校验 VMID（纯数字，防止拼入远程命令时注入）
pub fn validate_vmid(vmid: &str) -> anyhow::Result<()> {
    if vmid.is_empty() || vmid.len() > 10 || !vmid.chars().all(|c| c.is_ascii_digit()) {
        return Err(anyhow::anyhow!("VMID 必须为纯数字"));
    }
    Ok(())
}

/// 主机密钥校验参数：传入 known_hosts 文件路径即启用指纹固定（StrictHostKeyChecking=yes）
fn host_key_args(known_hosts: Option<&str>) -> Vec<String> {
    match known_hosts {
        Some(kh) => vec![
            "-o".to_string(), "StrictHostKeyChecking=yes".to_string(),
            "-o".to_string(), format!("UserKnownHostsFile={}", kh),
        ],
        None => vec![
            "-o".to_string(), "StrictHostKeyChecking=accept-new".to_string(),
        ],
    }
}

/// 主机已确认指纹时返回 known_hosts 路径，否则 None（宽松模式，仅限指纹确认前的引导连接）
pub fn host_known_hosts<'a>(known_hosts_path: &'a str, host: &crate::db::Host) -> Option<&'a str> {
    match host.host_key_status.as_deref() {
        Some("confirmed") => Some(known_hosts_path),
        _ => None,
    }
}

/// 严格模式下远端命令非零退出的结构化错误：保留完整输出与退出码，
/// Display 维持历史格式，确保 is_transport_error 与既有错误展示兼容
#[derive(Debug)]
pub struct SshCommandError {
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

impl std::fmt::Display for SshCommandError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let detail: String = if self.stderr.trim().is_empty() {
            self.stdout.trim().chars().take(500).collect()
        } else {
            self.stderr.trim().chars().take(500).collect()
        };
        write!(f, "命令退出码 {:?}: {}", self.code, detail)
    }
}

impl std::error::Error for SshCommandError {}

/// SSH 执行结果判定
fn check_output(output: &std::process::Output, strict: bool) -> anyhow::Result<String> {
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    if strict {
        // 严格模式（任务框架）：非零退出即失败，避免「失败但有输出」被误判成功
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).to_string();
            return Err(anyhow::Error::new(SshCommandError {
                code: output.status.code(),
                stdout,
                stderr,
            }));
        }
        return Ok(stdout);
    }
    // 兼容模式（检测脚本）：历史行为——非零退出但 stdout 非空时仍返回输出
    if !output.status.success() && output.stdout.is_empty() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(anyhow::anyhow!("SSH 执行失败: {}", stderr.trim()));
    }
    Ok(stdout)
}

/// SSH 命令执行（兼容模式，供检测脚本等历史路径使用）
pub async fn ssh_exec(host: &str, port: u16, user: &str, auth: &SshAuth, cmd: &str) -> anyhow::Result<String> {
    ssh_exec_impl(host, port, user, auth, cmd, None, false, None).await
}

/// SSH 命令执行（指纹固定 + 兼容判定）：检测路径升级指纹校验用
pub async fn ssh_exec_kh_tolerant(host: &str, port: u16, user: &str, auth: &SshAuth, cmd: &str, known_hosts: Option<&str>) -> anyhow::Result<String> {
    ssh_exec_impl(host, port, user, auth, cmd, known_hosts, false, None).await
}

/// SSH 命令执行（指纹固定 + 严格判定）：任务框架用，非零退出一律报错
pub async fn ssh_exec_kh(host: &str, port: u16, user: &str, auth: &SshAuth, cmd: &str, known_hosts: Option<&str>) -> anyhow::Result<String> {
    ssh_exec_impl(host, port, user, auth, cmd, known_hosts, true, None).await
}

/// Provision only with the explicit host credentials and the key pinned for this job.
pub(crate) async fn ssh_provision(host: &crate::db::Host, auth: &SshAuth, cmd: &str, input: &[u8], timeout_secs: u64) -> anyhow::Result<()> {
    let has_credential = match auth {
        SshAuth::KeyContent(key) => !key.trim().is_empty(),
        SshAuth::Password(password) => !password.is_empty(),
        SshAuth::None => false,
    };
    anyhow::ensure!(has_credential, "请先为主机配置 SSH 凭据");
    let keys = host.host_key_known_hosts.as_deref().filter(|s| !s.trim().is_empty())
        .ok_or_else(|| anyhow::anyhow!("请先确认 SSH 主机指纹"))?;
    let pin = TempFileGuard::write(&format!("{}\n", keys.trim_end()), "ssh-qos-host").await?;
    let output = ssh_exec_impl(&host.host, u16::try_from(host.port)?, &host.username, auth, cmd, Some(&pin.0), true, Some((input, timeout_secs))).await?;
    anyhow::ensure!(output.lines().last().map(str::trim) == Some("QOS_INSTALL_OK"), "QOS_INSTALL_NO_RECEIPT");
    Ok(())
}

async fn ssh_exec_impl(host: &str, port: u16, user: &str, auth: &SshAuth, cmd: &str, known_hosts: Option<&str>, strict: bool, input: Option<(&[u8], u64)>) -> anyhow::Result<String> {
    if input.is_none() || host.parse::<std::net::Ipv6Addr>().is_err() { validate_ssh_target(host)?; }
    validate_ssh_target(user)?;

    let mut args = host_key_args(known_hosts);
    if input.is_some() {
        args.extend(["-F", "/dev/null", "-o", "GlobalKnownHostsFile=/dev/null", "-o", "UpdateHostKeys=no",
            "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none", "-o", "ClearAllForwardings=yes"].map(String::from));
    }
    args.extend([
        "-o".to_string(), "ConnectTimeout=10".to_string(),
        "-o".to_string(), "ServerAliveInterval=15".to_string(),
        "-o".to_string(), "ServerAliveCountMax=4".to_string(),
        "-p".to_string(), port.to_string(),
    ]);

    let _key_guard; // 私钥文件要保留到命令结束
    match auth {
        SshAuth::Password(pass) => {
            // 密码模式：不用 BatchMode（会禁用密码认证）；用 PubkeyAuthentication=no 禁用公钥尝试，避免 -i /dev/null 触发权限警告
            // 写密码到临时文件，避免进程列表泄露
            let pass_guard = TempFileGuard::write(pass, "ssh-pass").await?;

            args.extend([
                "-o".to_string(), "PubkeyAuthentication=no".to_string(),
                "-o".to_string(), "PreferredAuthentications=password,keyboard-interactive".to_string(),
            ]);
            args.push(format!("{}@{}", user, host));
            args.push(cmd.to_string());

            let mut command = Command::new("sshpass");
            command.args(["-f", &pass_guard.0, "ssh"]).args(&args);
            if input.is_none() {
                let output = command.kill_on_drop(true).output().await.map_err(|_| anyhow::anyhow!("sshpass 未安装"))?;
                return check_output(&output, strict);
            }
            return ssh_output(&mut command, strict, input).await;
        }
        SshAuth::KeyContent(key) => {
            // 密钥模式：可以用 BatchMode
            args.push("-o".to_string());
            args.push("BatchMode=yes".to_string());
            let guard = TempFileGuard::write(key, "ssh-key").await?;
            args.push("-i".to_string());
            args.push(guard.0.clone());
            _key_guard = guard;
        }
        SshAuth::None => {
            args.push("-o".to_string());
            args.push("BatchMode=yes".to_string());
        }
    }

    args.push(format!("{}@{}", user, host));
    args.push(cmd.to_string());

    ssh_output(Command::new("ssh").args(&args), strict, input).await
}

async fn ssh_output(command: &mut Command, strict: bool, input: Option<(&[u8], u64)>) -> anyhow::Result<String> {
    use std::process::Stdio;
    use tokio::io::AsyncWriteExt;
    command.kill_on_drop(true);
    let Some((data, timeout_secs)) = input else { return check_output(&command.output().await?, strict); };
    let mut child = command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
    let mut pipe = child.stdin.take().ok_or_else(|| anyhow::anyhow!("SSH 输入不可用"))?;
    let (write, remote) = tokio::join!(
        async move { pipe.write_all(data).await?; pipe.shutdown().await },
        wait_child_bounded(&mut child, 4096, 4096, timeout_secs, None)
    );
    let (status, stdout, _, stderr, _) = remote?;
    let result = check_output(&std::process::Output { status, stdout, stderr }, true)?;
    write?;
    Ok(result)
}

/// SCP 上传文件
async fn scp_upload(host: &str, port: u16, user: &str, auth: &SshAuth, local_path: &str, remote_path: &str, known_hosts: Option<&str>) -> anyhow::Result<()> {
    validate_ssh_target(host)?;
    validate_ssh_target(user)?;

    let mut base_args = host_key_args(known_hosts);
    base_args.extend([
        "-P".to_string(), port.to_string(),
    ]);

    let _key_guard; // 私钥文件要保留到命令结束
    match auth {
        SshAuth::Password(pass) => {
            let pass_guard = TempFileGuard::write(pass, "ssh-pass").await?;
            base_args.extend([
                "-o".to_string(), "PubkeyAuthentication=no".to_string(),
                "-o".to_string(), "PreferredAuthentications=password,keyboard-interactive".to_string(),
            ]);

            let output = Command::new("sshpass")
                .args(["-f", &pass_guard.0, "scp"])
                .args(&base_args)
                .args([local_path, &format!("{}@{}:{}", user, host, remote_path)])
                .kill_on_drop(true)
                .output()
                .await
                .map_err(|_| anyhow::anyhow!("sshpass 未安装"))?;

            if !output.status.success() {
                return Err(anyhow::anyhow!("SCP 失败: {}", String::from_utf8_lossy(&output.stderr)));
            }
            return Ok(());
        }
        SshAuth::KeyContent(key) => {
            let guard = TempFileGuard::write(key, "ssh-key").await?;
            base_args.push("-i".to_string());
            base_args.push(guard.0.clone());
            _key_guard = guard;
        }
        SshAuth::None => {}
    }

    let output = Command::new("scp")
        .args(&base_args)
        .args([local_path, &format!("{}@{}:{}", user, host, remote_path)])
        .kill_on_drop(true)
        .output()
        .await?;

    if !output.status.success() {
        return Err(anyhow::anyhow!("SCP 失败: {}", String::from_utf8_lossy(&output.stderr)));
    }
    Ok(())
}

/// 部署检测脚本到 PVE 主机（可选指纹固定）
pub async fn deploy_script_kh(host: &str, port: u16, user: &str, auth: &SshAuth, known_hosts: Option<&str>) -> anyhow::Result<()> {
    // 写临时脚本文件
    let tmp_path = format!("/tmp/chicken-check-{}.sh", uuid::Uuid::new_v4());
    tokio::fs::write(&tmp_path, SCRIPT_CONTENT).await?;

    // 先传到临时文件再改名：直接覆盖正在运行的脚本，bash 会执行到新旧混杂的内容
    let remote_path = "/usr/local/bin/chicken-check";
    let remote_tmp = format!("{}.{}", remote_path, uuid::Uuid::new_v4());
    let r = scp_upload(host, port, user, auth, &tmp_path, &remote_tmp, known_hosts).await;
    let _ = tokio::fs::remove_file(&tmp_path).await;
    r?;
    ssh_exec_kh(host, port, user, auth, &format!("chmod 755 {0} && mv -f {0} {1} || {{ rm -f {0}; exit 1; }}", remote_tmp, remote_path), known_hosts).await?;

    // 验证安装
    let result = ssh_exec_kh(host, port, user, auth, "chicken-check --check-agent", known_hosts).await?;
    if result.contains("\"agent\":\"installed\"") {
        tracing::info!("检测脚本已部署到 {}@{}", user, host);
    } else {
        return Err(anyhow::anyhow!("脚本部署验证失败"));
    }

    Ok(())
}

/// 主机上不是当前版本的脚本时重新部署
pub async fn ensure_script(host: &str, port: u16, user: &str, auth: &SshAuth, known_hosts: Option<&str>) -> anyhow::Result<()> {
    if check_script_version_kh(host, port, user, auth, known_hosts).await.as_deref() != Some(crate::version::SCRIPT_VERSION) {
        deploy_script_kh(host, port, user, auth, known_hosts).await?;
    }
    Ok(())
}

/// 检查一台 VM 的磁盘（allow_running=true 时允许对无 QA 的运行中 VM 做只读快照/共享挂载检测）
pub async fn run_disk_scan_opts(
    host: &str,
    port: u16,
    user: &str,
    auth: &SshAuth,
    vmid: &str,
    known_hosts: Option<&str>,
    allow_running: bool,
    ensure: bool,
) -> anyhow::Result<String> {
    validate_vmid(vmid)?;
    if ensure {
        ensure_script(host, port, user, auth, known_hosts).await?;
    }
    let extra = if allow_running { " --allow-running" } else { "" };
    ssh_exec_kh_tolerant(
        host,
        port,
        user,
        auth,
        &format!("timeout -k 15 300 chicken-check --vmid {} --disk{}", vmid, extra),
        known_hosts,
    )
    .await
}

/// 检查一台已关机 VM 的磁盘
pub async fn run_disk_scan(host: &str, port: u16, user: &str, auth: &SshAuth, vmid: &str, known_hosts: Option<&str>) -> anyhow::Result<String> {
    run_disk_scan_opts(host, port, user, auth, vmid, known_hosts, false, true).await
}

/// 离线取证（AI 工具用）：只读返回 Docker 容器创建时间、程序文件与日志时间戳，不写检测结果库
/// image 为 Some 时分析指定的磁盘副本/镜像文件（不读 VM 配置、不碰原 VM）
pub async fn run_disk_forensics(
    host: &str,
    port: u16,
    user: &str,
    auth: &SshAuth,
    vmid: &str,
    known_hosts: Option<&str>,
    image: Option<&str>,
) -> anyhow::Result<String> {
    if image.is_none() {
        validate_vmid(vmid)?;
    }
    let vmid_arg = if image.is_some() { "0" } else { vmid };
    let img = image.map(|i| format!(" --image {}", shell_single_quote(i))).unwrap_or_default();
    ssh_exec_kh_tolerant(
        host,
        port,
        user,
        auth,
        &format!("timeout -k 15 300 chicken-check --vmid {} --disk --allow-running --forensics{}", vmid_arg, img),
        known_hosts,
    )
    .await
}

/// 检查远程脚本版本（可选指纹固定）
pub async fn check_script_version_kh(host: &str, port: u16, user: &str, auth: &SshAuth, known_hosts: Option<&str>) -> Option<String> {
    let result = ssh_exec_kh_tolerant(host, port, user, auth, "chicken-check --version 2>/dev/null || echo none", known_hosts).await.ok()?;
    let v = result.trim().to_string();
    if v == "none" || v.is_empty() { None } else { Some(v) }
}

/// 批量重新部署脚本到所有已部署的主机
pub async fn redeploy_all(pool: &sqlx::SqlitePool, master_key: &[u8], known_hosts_path: &str) -> anyhow::Result<()> {
    let hosts = crate::db::list_hosts(pool).await?;
    let current_version = crate::version::SCRIPT_VERSION;
    let mut deployed = 0;
    let mut skipped = 0;
    let mut failed = 0;

    for host in &hosts {
        if !host.agent_deployed {
            skipped += 1;
            continue;
        }

        let auth = match SshAuth::from_host(
            host.password_encrypted.as_deref(),
            host.ssh_key_encrypted.as_deref(),
            master_key,
        ) {
            Ok(a) => a,
            Err(e) => {
                tracing::warn!("Redeploy {} skipped: {}", host.name, e);
                failed += 1;
                continue;
            }
        };
        let kh = host_known_hosts(known_hosts_path, host);

        // 检查远程脚本版本
        let remote_version = check_script_version_kh(&host.host, host.port as u16, &host.username, &auth, kh).await;

        if remote_version.as_deref() == Some(current_version) {
            skipped += 1;
            continue;
        }

        // 版本不同或无版本，重新部署
        tracing::info!("Redeploying script to {} (remote={}, target={})", host.name, remote_version.unwrap_or_default(), current_version);
        match deploy_script_kh(&host.host, host.port as u16, &host.username, &auth, kh).await {
            Ok(_) => {
                deployed += 1;
                let _ = crate::db::update_host_agent_status(pool, host.id, true).await;
            }
            Err(e) => {
                tracing::warn!("Redeploy to {} failed: {}", host.name, e);
                failed += 1;
            }
        }
    }

    tracing::info!("Script redeploy: {} deployed, {} skipped, {} failed", deployed, skipped, failed);
    Ok(())
}

/// 校验 AI 运行 ID（仅允许安全字符，防止路径穿越和命令注入）
pub fn validate_run_id(run_id: &str) -> anyhow::Result<()> {
    if run_id.len() < 6 || run_id.len() > 64
        || !run_id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(anyhow::anyhow!("非法的 run_id"));
    }
    Ok(())
}

/// 单引号安全转义（POSIX sh）
pub fn shell_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// 通过 SSH stdin 下发脚本或命令，带远端 timeout + setsid 进程组记录（run_id）+ 本地取消信号 + 输出字节上限
pub async fn ssh_exec_with_stdin(
    host: &str,
    port: u16,
    user: &str,
    auth: &SshAuth,
    known_hosts: Option<&str>,
    remote_cmd: &str,
    stdin_bytes: Option<&[u8]>,
    timeout_secs: u64,
    run_id: &str,
    max_output_bytes: usize,
    cancel_rx: Option<tokio::sync::watch::Receiver<bool>>,
    control_path: Option<&str>,
) -> anyhow::Result<String> {
    use tokio::io::AsyncWriteExt;

    validate_ssh_target(host)?;
    validate_ssh_target(user)?;
    validate_run_id(run_id)?;

    let timeout_secs = timeout_secs.clamp(5, 300);
    let wrapped_cmd = format!(
        "mkdir -p /dev/shm/pvetools-ai && PIDF=/dev/shm/pvetools-ai/{run_id}.pid && trap 'rm -f \"$PIDF\"' EXIT && PVETOOLS_RUN_ID={run_id} setsid -w sh -c 'echo $$ > \"$1\"; shift; exec timeout -k 5 \"$@\"' _ \"$PIDF\" {timeout_secs} sh -c {inner}",
        run_id = run_id,
        timeout_secs = timeout_secs,
        inner = shell_single_quote(remote_cmd),
    );

    let mut args = host_key_args(known_hosts);
    args.extend([
        "-o".to_string(), "ConnectTimeout=10".to_string(),
        "-o".to_string(), "ServerAliveInterval=15".to_string(),
        "-o".to_string(), "ServerAliveCountMax=4".to_string(),
        "-p".to_string(), port.to_string(),
    ]);

    // 连接复用（AI 会话）：ControlMaster 长连接，同主机同会话只建一次 TCP+认证，空闲 10 分钟自动关闭
    if let Some(cp) = control_path {
        args.extend([
            "-o".to_string(), "ControlMaster=auto".to_string(),
            "-o".to_string(), format!("ControlPath={}", cp),
            "-o".to_string(), "ControlPersist=600".to_string(),
        ]);
    }

    let _pass_guard: Option<TempFileGuard>;
    let _key_guard: Option<TempFileGuard>;
    let mut command = match auth {
        SshAuth::Password(pass) => {
            let guard = TempFileGuard::write(pass, "ssh-pass").await?;
            args.extend([
                "-o".to_string(), "PubkeyAuthentication=no".to_string(),
                "-o".to_string(), "PreferredAuthentications=password,keyboard-interactive".to_string(),
            ]);
            args.push(format!("{}@{}", user, host));
            args.push(wrapped_cmd);
            let mut c = Command::new("sshpass");
            c.args(["-f", &guard.0, "ssh"]).args(&args);
            _pass_guard = Some(guard);
            _key_guard = None;
            c
        }
        SshAuth::KeyContent(key) => {
            let guard = TempFileGuard::write(key, "ssh-key").await?;
            args.extend([
                "-o".to_string(), "BatchMode=yes".to_string(),
                "-i".to_string(), guard.0.clone(),
            ]);
            args.push(format!("{}@{}", user, host));
            args.push(wrapped_cmd);
            let mut c = Command::new("ssh");
            c.args(&args);
            _pass_guard = None;
            _key_guard = Some(guard);
            c
        }
        SshAuth::None => {
            args.extend(["-o".to_string(), "BatchMode=yes".to_string()]);
            args.push(format!("{}@{}", user, host));
            args.push(wrapped_cmd);
            let mut c = Command::new("ssh");
            c.args(&args);
            _pass_guard = None;
            _key_guard = None;
            c
        }
    };

    command
        .stdin(if stdin_bytes.is_some() { std::process::Stdio::piped() } else { std::process::Stdio::null() })
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);

    let mut child = command.spawn().map_err(|e| anyhow::anyhow!("启动 SSH 进程失败: {}", e))?;

    if let Some(bytes) = stdin_bytes {
        if let Some(mut stdin) = child.stdin.take() {
            let data = bytes.to_vec();
            tokio::spawn(async move {
                let _ = stdin.write_all(&data).await;
                let _ = stdin.shutdown().await;
            });
        }
    }

    let (status, stdout_bytes, stdout_truncated, stderr_bytes, _stderr_truncated) =
        wait_child_bounded(&mut child, max_output_bytes, 64 * 1024, timeout_secs + 15, cancel_rx).await?;

    if !stdout_truncated && !status.success() {
        let stderr = String::from_utf8_lossy(&stderr_bytes);
        let stdout_preview: String = String::from_utf8_lossy(&stdout_bytes).chars().take(400).collect();
        let detail = if stderr.trim().is_empty() {
            stdout_preview
        } else {
            stderr.trim().chars().take(500).collect()
        };
        return Err(anyhow::anyhow!("远端命令退出码 {:?}: {}", status.code(), detail));
    }

    let mut text = String::from_utf8_lossy(&stdout_bytes).into_owned();
    if stdout_truncated {
        text.push_str("\n...[输出已达字节上限并主动终止读取]");
    }
    Ok(text)
}

/// 流式读取子进程 stdout/stderr 并严格限制内存上限：任一流超限时立即终止子进程，避免 OOM
async fn wait_child_bounded(
    child: &mut tokio::process::Child,
    max_stdout: usize,
    max_stderr: usize,
    local_timeout_secs: u64,
    mut cancel_rx: Option<tokio::sync::watch::Receiver<bool>>,
) -> anyhow::Result<(std::process::ExitStatus, Vec<u8>, bool, Vec<u8>, bool)> {
    use tokio::io::AsyncReadExt;

    let mut stdout_pipe = child.stdout.take().ok_or_else(|| anyhow::anyhow!("无法捕获 stdout"))?;
    let mut stderr_pipe = child.stderr.take().ok_or_else(|| anyhow::anyhow!("无法捕获 stderr"))?;

    let (overflow_tx, mut overflow_rx) = tokio::sync::oneshot::channel::<()>();
    let overflow_tx = std::sync::Arc::new(tokio::sync::Mutex::new(Some(overflow_tx)));

    let otx1 = overflow_tx.clone();
    let stdout_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 8192];
        let mut truncated = false;
        loop {
            match stdout_pipe.read(&mut chunk).await {
                Ok(0) => break,
                Ok(n) => {
                    if buf.len() + n > max_stdout {
                        let remain = max_stdout.saturating_sub(buf.len());
                        if remain > 0 {
                            buf.extend_from_slice(&chunk[..remain]);
                        }
                        truncated = true;
                        if let Some(tx) = otx1.lock().await.take() {
                            let _ = tx.send(());
                        }
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
                Err(_) => break,
            }
        }
        (buf, truncated)
    });

    let otx2 = overflow_tx.clone();
    let stderr_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        let mut truncated = false;
        let mut total_seen = 0usize;
        loop {
            match stderr_pipe.read(&mut chunk).await {
                Ok(0) => break,
                Ok(n) => {
                    total_seen += n;
                    if buf.len() < max_stderr {
                        let remain = max_stderr - buf.len();
                        buf.extend_from_slice(&chunk[..n.min(remain)]);
                    } else {
                        truncated = true;
                    }
                    // 防止恶意脚本狂刷 stderr 占满 CPU/管道
                    if total_seen > max_stderr.saturating_mul(8).max(512 * 1024) {
                        truncated = true;
                        if let Some(tx) = otx2.lock().await.take() {
                            let _ = tx.send(());
                        }
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        (buf, truncated)
    });

    let local_timeout = tokio::time::Duration::from_secs(local_timeout_secs);
    let wait_res = tokio::select! {
        res = tokio::time::timeout(local_timeout, child.wait()) => {
            match res {
                Ok(Ok(st)) => Ok(st),
                Ok(Err(e)) => Err(anyhow::anyhow!("等待 SSH 子进程失败: {}", e)),
                Err(_) => {
                    let _ = child.kill().await;
                    let _ = child.wait().await;
                    Err(anyhow::anyhow!("SSH 执行超时（>{}s）", local_timeout_secs))
                }
            }
        }
        _ = &mut overflow_rx => {
            let _ = child.kill().await;
            let st = child.wait().await.map_err(|e| anyhow::anyhow!("终止超限子进程失败: {}", e))?;
            Ok(st)
        }
        _ = async {
            if let Some(rx) = cancel_rx.as_mut() {
                while !*rx.borrow() {
                    if rx.changed().await.is_err() {
                        std::future::pending::<()>().await;
                    }
                }
            } else {
                std::future::pending::<()>().await;
            }
        } => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            Err(anyhow::anyhow!("操作已由用户取消"))
        }
    };

    let status = match wait_res {
        Ok(st) => st,
        Err(e) => {
            stdout_task.abort();
            stderr_task.abort();
            return Err(e);
        }
    };

    let (stdout_bytes, stdout_truncated) = stdout_task.await.unwrap_or_default();
    let (stderr_bytes, stderr_truncated) = stderr_task.await.unwrap_or_default();
    Ok((status, stdout_bytes, stdout_truncated, stderr_bytes, stderr_truncated))
}

/// 读取远端二进制输出（仅用于受控单 VM VGA 截屏等场景，流式字节上限 + run_id + 取消支持）
#[allow(clippy::too_many_arguments)]
pub async fn ssh_exec_raw_bytes(
    host: &str,
    port: u16,
    user: &str,
    auth: &SshAuth,
    known_hosts: Option<&str>,
    remote_cmd: &str,
    timeout_secs: u64,
    run_id: &str,
    max_bytes: usize,
    cancel_rx: Option<tokio::sync::watch::Receiver<bool>>,
) -> anyhow::Result<Vec<u8>> {
    validate_ssh_target(host)?;
    validate_ssh_target(user)?;
    validate_run_id(run_id)?;
    let timeout_secs = timeout_secs.clamp(5, 60);

    let wrapped_cmd = format!(
        "mkdir -p /dev/shm/pvetools-ai && PIDF=/dev/shm/pvetools-ai/{run_id}.pid && trap 'rm -f \"$PIDF\"' EXIT && PVETOOLS_RUN_ID={run_id} setsid -w sh -c 'echo $$ > \"$1\"; shift; exec timeout -k 5 \"$@\"' _ \"$PIDF\" {timeout_secs} sh -c {inner}",
        run_id = run_id,
        timeout_secs = timeout_secs,
        inner = shell_single_quote(remote_cmd),
    );

    let mut args = host_key_args(known_hosts);
    args.extend([
        "-o".to_string(), "ConnectTimeout=10".to_string(),
        "-p".to_string(), port.to_string(),
    ]);

    let _pass_guard: Option<TempFileGuard>;
    let _key_guard: Option<TempFileGuard>;
    let mut command = match auth {
        SshAuth::Password(pass) => {
            let guard = TempFileGuard::write(pass, "ssh-pass").await?;
            args.extend([
                "-o".to_string(), "PubkeyAuthentication=no".to_string(),
                "-o".to_string(), "PreferredAuthentications=password,keyboard-interactive".to_string(),
            ]);
            args.push(format!("{}@{}", user, host));
            args.push(wrapped_cmd);
            let mut c = Command::new("sshpass");
            c.args(["-f", &guard.0, "ssh"]).args(&args);
            _pass_guard = Some(guard);
            _key_guard = None;
            c
        }
        SshAuth::KeyContent(key) => {
            let guard = TempFileGuard::write(key, "ssh-key").await?;
            args.extend([
                "-o".to_string(), "BatchMode=yes".to_string(),
                "-i".to_string(), guard.0.clone(),
            ]);
            args.push(format!("{}@{}", user, host));
            args.push(wrapped_cmd);
            let mut c = Command::new("ssh");
            c.args(&args);
            _pass_guard = None;
            _key_guard = Some(guard);
            c
        }
        SshAuth::None => {
            args.extend(["-o".to_string(), "BatchMode=yes".to_string()]);
            args.push(format!("{}@{}", user, host));
            args.push(wrapped_cmd);
            let mut c = Command::new("ssh");
            c.args(&args);
            _pass_guard = None;
            _key_guard = None;
            c
        }
    };

    command
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);

    let mut child = command.spawn().map_err(|e| anyhow::anyhow!("启动 SSH 进程失败: {}", e))?;
    let (status, stdout_bytes, stdout_truncated, stderr_bytes, _) =
        wait_child_bounded(&mut child, max_bytes, 64 * 1024, timeout_secs + 10, cancel_rx).await?;

    if stdout_truncated {
        return Err(anyhow::anyhow!("远端返回数据超过 {} 字节上限", max_bytes));
    }
    if !status.success() {
        let stderr = String::from_utf8_lossy(&stderr_bytes);
        return Err(anyhow::anyhow!("远端命令失败: {}", stderr.trim().chars().take(300).collect::<String>()));
    }
    Ok(stdout_bytes)
}

/// 按 run_id 终止宿主机上可能仍在运行的 AI 诊断进程组（核验 /proc/$P/environ 中的 PVETOOLS_RUN_ID，防止 PID 复用误杀无关进程）
pub async fn ssh_kill_run_id(
    host: &str,
    port: u16,
    user: &str,
    auth: &SshAuth,
    known_hosts: Option<&str>,
    run_id: &str,
) -> anyhow::Result<()> {
    validate_run_id(run_id)?;
    let cmd = format!(
        "PIDF=/dev/shm/pvetools-ai/{id}.pid; if [ -f \"$PIDF\" ]; then P=$(cat \"$PIDF\" 2>/dev/null); if [ -n \"$P\" ] && tr '\\0' '\\n' < \"/proc/$P/environ\" 2>/dev/null | grep -Fxq \"PVETOOLS_RUN_ID={id}\"; then kill -TERM -- -\"$P\" 2>/dev/null || kill -TERM \"$P\" 2>/dev/null || true; sleep 1; kill -KILL -- -\"$P\" 2>/dev/null || kill -KILL \"$P\" 2>/dev/null || true; fi; rm -f \"$PIDF\"; fi",
        id = run_id
    );
    let _ = tokio::time::timeout(
        tokio::time::Duration::from_secs(15),
        ssh_exec_kh_tolerant(host, port, user, auth, &cmd, known_hosts),
    )
    .await;
    Ok(())
}
