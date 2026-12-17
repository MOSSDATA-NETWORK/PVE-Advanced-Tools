# PVE Advanced Tools · PVE 母机一体化管控平台

**简体中文** | [English](README.en.md)

面向 VPS 运营方的一体化 **Proxmox VE** 母机管理平台：一个 Web 控制台统一管理多台 PVE 宿主机，
集「防滥用检测 + 网络管控 + 性能优化 + 资源 QoS + 巡检告警」于一体，替代散落在各处的脚本。

- **后端**：Rust + Axum + SQLite（单二进制，前端内嵌）
- **前端**：Vue 3 + Vite
- **节点执行**：主机运维通过 SSH 作业器完成，管理员选择的 PVE 主机可安装独立的 QoS 服务。

## 核心亮点：AI 助手

内置 **AI 助手**（侧栏 → *AI 助手*），用于 PVE 宿主机与 VM 的故障排查和滥用核实。默认只读；所有写操作都要在对话里经审批卡确认。

- **对话诊断**：会话永久保存，刷新页面或服务重启后可继续。模型、范围（单主机 / 指定多机 / 全部宿主机）、限定 VMID、IP 脱敏方式都直接在对话页选择。锁屏或切走页面，AI 仍在后台继续执行。
- **检测结果一键 AI 分析**：「待检测」「新发现」「持续存在」的 VM 行都有「AI 分析」按钮。待检测行用排查提示词；新发现 / 持续存在行带上命中的证据明细，让 AI 逐条核实、排除误报并给出处置建议。
- **自主磁盘扫描与离线取证**：AI 可对已关机 VM 做只读磁盘扫描、在辅助虚拟机里做离线取证（容器创建时间、关键文件与日志时间、自启动项），无需 guest agent 和租户工单；也可限速复制客户磁盘留证（运行中的 VM 不受影响）。报告会附上「部署时间线」。
- **两种执行权限，随时在对话里切换**：
  - 🔒 **请求授权**（默认）：所有写操作（QGA 修复、SSH 变更、救援 ISO、多机灰度）都会在输入框上方弹出审批卡，批准后才执行。
  - ⚡ **无需审批**：写操作经审计后自动执行，下面的安全红线仍然生效。超级管理员可在全局策略里整体关闭此模式。
- **多个 AI Key 与模型导入**：可添加多个 Key（OpenAI 兼容、Anthropic、第三方中转站、内网 Ollama/vLLM）。点「获取模型列表」拉取模型，默认全部勾选，不需要的取消即可；每个会话单独选择当前模型。个人 Key（BYOK）用 AES-GCM 加密，仅本人可见；共享 Key 由超级管理员管理，并决定哪些角色或成员可用。
- **零泄露网关**：密码、私钥、Token 不会传给模型。工具输出经五层脱敏；IP 替换为可逆假名（`198.18.x.y`）或完全打码，只在你看到的页面还原；上游报错文本同样脱敏。
- **PVE Skill**：AI 遵循的运维手册（`SKILL.md` + `references/` + `scripts/`）。内置两个中文 Skill：`pve-high-density-ops`（400–1000+ VM 高密度节点全栈排障）与 `pve-api-timeout-opt`（API/QMP 超时优化）。可从 ZIP 或 GitHub 仓库导入更多。新导入的脚本默认「未定级」不可执行，须由管理员审核定级，定级与脚本的 SHA-256 绑定，文件被改动即失效；会修改系统的脚本始终禁止 AI 执行。
- **安全变更**：QGA 命令只执行一次并带客户机侧超时，高危命令有拦截清单；救援 ISO 挂载遇到 `ide3` 已有磁盘会拒绝；多机操作先在金丝雀主机执行，再等你放行其余主机，带健康探针和一键中止。租户数据（QGA、VGA 截屏）需要限时授权（30 分钟），也可限制只用自建模型。
- **审计与限额**：审批、执行与灰度均有记录；每用户每日 Token、单轮步数、单会话 SSH 次数都可在*模型与授权*页配置。

该助手经过三轮独立安全复查，发现的问题均已在发布前修复。

## 功能

### 防滥用检测（Noqjj 底座）
- 通过 guest agent 进入运行中的 VM 检查：切鸡（把 VPS 切开转卖：Incus / LXD / NodeHatch（hatch-agent 面板）/ Runman / Podman 批量容器等）、卖流量程序（Honeygain、EarnApp、Pawns、Grass、URnetwork 等，发现一种即报告，只记录程序名和发现位置）、自定义特征
- 发现问题时，报告附带部署时间线（容器创建时间、关键文件修改时间、安装命令历史，令牌自动遮盖），便于判断是谁、何时部署的
- 检测脚本由面板经 SSH 自动推送：服务启动时逐台核对版本，扫描前再确认一次，落后即补装，与 GitHub Release 无关
- 定时扫描（北京时间，每隔几小时、每天或每周）、变化记录、Telegram / 企业微信通知
- 磁盘扫描只用于已关机的 VM：磁盘只读接入一台临时小虚拟机，母机不挂载客户的文件系统，也不需要装软件
- 母机繁忙时先等待，同时最多检查 4 台 VM；没查完的 VM 不会显示为正常
- 查不了：没有启用 guest agent 的运行中 VM、Windows、加密磁盘。VM 的 root 用户可以隐藏或伪造痕迹

### 网络管控
- **出网管控（netguard）**：按主机的端口/域名封堵，iptables 一次提交、原子切换；VMID 白名单；用 Gmail 发信（发往 Google 自有地址段的 465/587）始终放行；可接管正在用 PVE-shell 版 vm-netguard 的主机
- **ARP 降噪（arpfilter）**：passive / static 双模式，单任务原子切换，灰度白名单与静态映射表按主机下发；首次下发前先导入节点上在用的名单

### 母机优化
- 一键初始化（no-subscription 换源、去订阅弹窗）
- 内核/sysctl/THP/KSM/IO 调度/ZFS ARC 优化，清单式备份，支持回滚

### QoS
- 独立的节点程序为网络、CPU、磁盘分别计分，根据持续负载自动限速和恢复。
- 外部网站返回受管 VM 及每台 VM 的网卡速率、CPU 核数和磁盘额度。主机默认继承全局规则，也可单独设置阈值和三档限速比例。网络、CPU 和磁盘可按节点独立开关，清单地址留空时不执行限速。[VM 列表 GET 对接规范](docs/qos-vm-list.zh-CN.md)
- 点击「选择安装节点」，勾选目标 PVE 主机后提交安装。面板通过已确认指纹的 SSH 安装服务，每台主机安装成功即启用。
- 「节点接入」中，每台已安装主机都有独立的服务开关和卸载按钮。关闭或卸载会先恢复该主机上由 QoS 修改的虚拟机限额。卸载时需确认主机。

### 平台基础能力
- **SSH 作业器**：任务包 HMAC-SHA256 签名、步骤检查点续跑、同主机串行、fail-open / fail-closed 分类失败策略、排队 TTL、重启对账、步骤级回滚
- **SSH 主机密钥指纹固定（TOFU）**：指纹确认流程 + 平台维护 known_hosts，确认后强制 `StrictHostKeyChecking=yes`
- **VM 稳定标识**：SMBIOS UUID 优先、node+VMID 兜底，自动重绑并留痕
- **巡检告警**：定时巡检（磁盘/内存/负载/VM 数/组件存活），Telegram 与企业微信通知，告警去重
- **审计日志**：敏感操作全部留痕可查
- **在线更新**：GitHub Releases 检查、SHA256SUMS 校验（失败关闭）、原子替换（网页内置在程序里，随程序一起更新）、更新前自动备份 SQLite 与二进制、启动自检与 `.bak` 回滚
- **认证**：密码 + TOTP，或单独使用 Passkey；初始化时必须绑定其中一种；登录限流；首次管理员通过网页初始化（首个管理员创建前对外开放）或 `INITIAL_ADMIN_*` 环境变量引导

## 环境要求

| 组件 | 要求 |
|---|---|
| 平台宿主机 | 预编译二进制：Linux x86_64，glibc 2.36 及以上（Debian 12 及更新版本）；Docker 镜像：任意 x86_64 Docker 主机；其他平台：源码构建。约 50 MB 内存 |
| 被管节点 | Proxmox VE 7 / 8 / 9，root SSH 可达 |
| 节点工具 | `curl`、`sha256sum`、`iptables`、`python3`（arpfilter）、`systemd` |

## 部署教程

### 方式 A —— 预编译二进制（推荐）

从 [Releases](https://github.com/MOSSDATA-NETWORK/PVE-Advanced-Tools/releases) 下载并校验：

```bash
curl -fSLO https://github.com/MOSSDATA-NETWORK/PVE-Advanced-Tools/releases/latest/download/pve-advanced-tools-linux-x86_64
curl -fSLO https://github.com/MOSSDATA-NETWORK/PVE-Advanced-Tools/releases/latest/download/SHA256SUMS
grep pve-advanced-tools-linux-x86_64 SHA256SUMS | sha256sum -c -

# 用本仓库的安装脚本安装为系统服务（见下文）
git clone https://github.com/MOSSDATA-NETWORK/PVE-Advanced-Tools.git
install -m 755 pve-advanced-tools-linux-x86_64 PVE-Advanced-Tools/pve-advanced-tools
sudo bash PVE-Advanced-Tools/deploy/install.sh
```

网页与数据库迁移都已内置在程序里，无需另外复制文件。

### 方式 B —— 源码构建

```bash
# 先构建前端：产物（backend/static）会内置进程序
cd frontend && npm install && npm run build   # 输出到 backend/static

# 后端
cd ../backend && cargo build --release        # target/release/pve-advanced-tools-backend
```

### 安装为系统服务

```bash
sudo bash deploy/install.sh [端口]   # 默认 3210
```

安装脚本会：
- 把程序复制到 `/opt/pve-advanced-tools`（网页已内置在程序里）
- **生成并持久化 `MASTER_KEY`** 到 `/opt/pve-advanced-tools/env`（600 权限）——重装时复用
- 注册并启动 `pve-advanced-tools` systemd 服务

**创建管理员**（三种方式任选）：

1. **网页初始化**：直接访问 `http://<服务器或域名>:3210`，填写用户名和密码，然后必须绑定 TOTP 或 Passkey（二选一）。页面对外开放，仅首次有效；
   请在部署后尽快完成初始化——初始化前的窗口期内任何访问者都可创建管理员，被抢先请重装或清空数据库重来。
2. **环境变量引导**：启动前在服务配置中设置 `INITIAL_ADMIN_USERNAME=admin` 与
   `INITIAL_ADMIN_PASSWORD=<强密码>`（install.sh 可写入 `/opt/pve-advanced-tools/env`），
   首次启动自动建号；**创建成功后请移除这两个变量并重启**。该账户须在首次登录时绑定 TOTP 或 Passkey。
3. **SSH 隧道**：`ssh -L 3210:127.0.0.1:3210 root@服务器`，浏览器访问 `http://127.0.0.1:3210`。

初始化完成后，日常访问走域名反代即可，无任何限制。TOTP 或 Passkey 在初始化时绑定（二选一），另一种可在登录后于设置中添加作为备用。

### Docker 部署

镜像作为文件附在每个 Release 上（不提供镜像仓库拉取）：

```bash
curl -fSLO https://github.com/MOSSDATA-NETWORK/PVE-Advanced-Tools/releases/latest/download/pve-advanced-tools-docker-linux-x86_64.tar.gz
curl -fSLO https://github.com/MOSSDATA-NETWORK/PVE-Advanced-Tools/releases/latest/download/SHA256SUMS
grep pve-advanced-tools-docker-linux-x86_64.tar.gz SHA256SUMS | sha256sum -c -
docker load -i pve-advanced-tools-docker-linux-x86_64.tar.gz   # 得到 pve-advanced-tools:<版本号> 与 :latest

curl -fSLO https://raw.githubusercontent.com/MOSSDATA-NETWORK/PVE-Advanced-Tools/main/deploy/docker/docker-compose.yml
docker compose up -d
# 或：docker run -d --name pve-advanced-tools --init --restart unless-stopped \
#       -p 3210:3210 -v pve-advanced-tools-data:/data pve-advanced-tools:latest
```

- 数据（数据库、`master.key`、`known_hosts`）保存在数据卷 `pve-advanced-tools-data` 中。首次启动会生成 `MASTER_KEY` 并写入 `/data/master.key`，请连同数据卷一起备份。若数据库还在但 `master.key` 丢失，容器会拒绝启动，而不是生成一把读不了已存凭据的新密钥。
- 改用宿主机目录保存数据时，先对该目录执行 `chown 10001:10001`（容器以用户 10001 运行）。
- 经 HTTPS 反向代理访问时，在 compose 文件中设置 `BEHIND_TLS_PROXY=1`（可选 `RP_ORIGIN`），Passkey 才能使用。
- 管理员的创建方式同上（网页初始化或 `INITIAL_ADMIN_*` 环境变量）。

### 配置项（环境变量）

| 变量 | 默认值 | 说明 |
|---|---|---|
| `MASTER_KEY` | 自动生成（打印一次） | **生产必填**。64 位 hex，用于加密已存凭据；丢失或变更后旧凭据无法解密（失败关闭） |
| `INITIAL_ADMIN_USERNAME` / `INITIAL_ADMIN_PASSWORD` | — | 首次启动引导创建管理员（仅无管理员时生效）；创建成功后应移除 |
| `DATABASE_URL` | `sqlite:pve-advanced-tools.db?mode=rwc` | SQLite 路径 |
| `PORT` / `HOST` | `3210` / `0.0.0.0` | 监听地址 |
| `TLS_CERT` / `TLS_KEY` | — | 直接 TLS；或在 HTTPS 反代后设 `BEHIND_TLS_PROXY=1` |
| `RP_ORIGIN` | 浏览器使用的地址 | 可选。固定 Passkey 唯一接受的面板地址，例如 `https://pve.example.com` |
| `RP_ID` | 面板的域名 | 可选。Passkey 域名，须等于面板域名或其父域名，例如 `example.com` |
| `STATIC_DIR` | `static` | 网页目录；仅未内置网页的程序会读取（发布版程序已内置） |
| `DATA_DIR` | `data` | 运行时文件（平台维护的 known_hosts） |
| `DEPLOY_MODE` | — | Docker 镜像中为 `docker`：此时拒绝在线更新（改为加载新镜像更新） |
| `UPDATE_GITHUB_REPO` | `MOSSDATA-NETWORK/PVE-Advanced-Tools` | 更新来源仓库 |

### Passkey

Passkey 需要通过域名以 HTTPS 打开面板（同一台机器上可用 `http://localhost`）——IP 地址和明文 HTTP 不可用。位于反向代理之后时，浏览器的 `Origin` 头必须原样到达后端（随附的 nginx 配置已满足）。每个 Passkey 绑定注册时的精确地址（协议、域名、端口）——更换该地址后，请用密码 + TOTP 登录并重新注册，因此建议保留 TOTP 作为备用。

## 快速上手

1. **主机** → 添加 PVE 节点（SSH 凭据）→ 确认 SSH 指纹（TOFU）
2. 各组件页（**出网管控 / ARP 降噪 / 母机优化**）按主机安装与配置；所有动作都是可审计、可回滚的任务（见**任务**页）
3. **QoS** → 在「节点接入」选择主机并安装，在「资源规则」配置监控 VM 列表地址和机器规则。[VM 列表 GET 对接规范](docs/qos-vm-list.zh-CN.md)
4. **滥用检测**：在**定时扫描**里添加每天或每周的扫描，结果见**检测结果**
5. **告警与巡检**：配置 Telegram / 企业微信通知渠道，调整巡检间隔与告警规则
6. **AI 助手** → *模型与授权*：添加 AI Key 并获取模型列表（超级管理员可添加共享 Key 并授权给角色或成员），再进入*对话诊断*描述问题

## 更新与回滚

**升级说明**：v0.1.0 起的 AI 助手相关的数据库迁移（013–015）会在首次启动时自动执行，原有数据不受影响。助手至少需要一个 AI Key 才能回答，在此之前面板的其他功能与原来一致。从早于 v0.0.1 的版本升级后，所有人会登出一次；没有 TOTP 或 Passkey 的账户须在下次登录时绑定一种。用第一版 v0.0.1（已被当前 v0.0.1 替换）安装的面板无法自行更新，请按方式 A 重装一次。v0.0.1 的检测结果没有记录是哪台 VM，升级后第一次扫描会把仍有问题的 VM 重新通知一次。

- **面板**：设置 → 检查更新 → 一键更新。面板从最新的 GitHub Release 下载程序，按该发布的 `SHA256SUMS` 校验后替换（网页随程序一起更新），再重启 systemd 服务。服务器须能访问 `api.github.com` 与 `github.com`。若使用自己的反向代理，请为 `/api/version/update` 留出最长 15 分钟的超时（随附的 nginx 配置已设置）。
- **Docker**：先备份数据卷，按上文 Docker 步骤加载新镜像，再执行一次 `docker compose up -d`（或删除后重建容器）。Docker 中的面板内更新按钮会拒绝执行。
- **回滚**：恢复同目录下的 `<二进制>.bak` 与 `<数据库>.bak`（每次更新前自动写入），重启服务即可。两个文件要一起恢复，旧程序不要配新数据库使用。Docker：恢复数据卷备份，并运行上一个版本的镜像。

## 安全说明

- SSH 主机密钥在显式确认指纹后固定；地址变更自动失效需重新确认
- 凭据使用 AES-256-GCM 加密；解密失败按失败关闭处理
- QoS 的配对凭据按主机签发，面板通过哈希验证签到。安装所需凭据在任务期间加密暂存，经指纹已固定的 SSH 传输；服务在节点本地读取 Proxmox 凭据。
- 在线更新按发布的 `SHA256SUMS` 校验程序：能发现下载损坏或不完整，但没有单独的签名密钥——能在本 GitHub 仓库发布版本的人都能推送更新，请保管好仓库权限

## 署名

Copyright © MOSSDATA。由 **mossdata** 维护。

整合来源：Noqjj（检测底座）、PVE-shell（运维脚本集）。

## 许可证

本仓库未附带 LICENSE 文件，默认保留所有权利。商用前请联系 MOSSDATA。
