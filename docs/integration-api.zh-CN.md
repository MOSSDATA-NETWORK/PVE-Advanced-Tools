# PVE-Advanced-Tools IDC 对外集成 API v1 对接文档

本文档面向外部 IDC 业务面板、财务/工单系统与自动化运维平台，介绍如何通过专用 API Key 安全对接 **PVE-Advanced-Tools** 的外部集成接口（`/api/integration/v1/*`）。

---

## 1. 架构与安全设计

- **认证完全隔离**：`/api/integration/v1/*` 仅接受超级管理员在面板签发的**专用集成 API Key**，绝不接受 Web 管理后台的登录会话 Cookie。
- **最小权限原则（Scopes）**：每个 Key 必须显式授予所需权限点（共 11 个白名单权限点），并支持限定允许访问的宿主机白名单（`allowed_host_ids`）、VMID 白名单（`allowed_vmids`）及调用方来源 IP CIDR 白名单（`allowed_cidrs`，支持 IPv4 / IPv6）。
  - **作用域边界说明**：`allowed_vmids` 仅作用于 VM 级资源与操作（如 `/hosts/{host_id}/vms`、`/abuse/results`、`/vms/{vmid}/power`、`/qos/policies`、`/qos/vm-states`、`/netguard/whitelist` 及 `vm.power` 任务查询）；不会裁剪宿主机级列表 `/hosts` 与非结构化告警文本 `/alerts/history`（如需按主机隔离请配合配置 `allowed_host_ids`）。
- **防 XFF / CF 头伪造**：仅当请求来自本机回环反代（`127.0.0.1` / `::1`，如本机 Nginx / Caddy / cloudflared）时，才信任转发头；**默认优先信任反代强制覆盖的 `X-Real-IP`**，其次 `X-Forwarded-For` 中最后一个非回环地址，**默认不信任客户端可伪造的 `CF-Connecting-IP`**。仅当源站防火墙/安全组已严格锁定只允许 Cloudflare 回源 IP（或走纯 Cloudflare Tunnel）且在面板环境变量显式设置 `TRUST_CF_CONNECTING_IP=1` 时，才优先读取 `CF-Connecting-IP`；非回环直连来源始终使用真实 TCP 对端 IP 校验白名单。
- **防误停机双重护栏**：
  1. `stop_requires_abuse`（默认开启 `true`）：开启后，该 Key 只能对当前存在 `detected` / `confirmed` 滥用记录的 VM 执行 `shutdown` / `stop`，禁止 `start` / `reboot` 及停机正常 VM；即使调用方未传 `expected_vm_uuid`，系统也会**自动绑定该滥用记录的 SMBIOS UUID**，在资产表与宿主机 `qm config` 上双重核对；若滥用记录本身缺少 UUID 且调用方也未传入 `expected_vm_uuid`，系统将**失败关闭（返回 `409 UUID_MISMATCH`）**，彻底杜绝 VMID 复用误停干净新机。
  2. `expected_vm_uuid`（强烈推荐）：传入 VM 的 SMBIOS UUID，系统先校验面板资产库与滥用记录，再在宿主机实际执行 `qm` 前二次核对实时 `qm config <vmid>` 中的 UUID，彻底杜绝 VM 销毁重建后同 VMID 串扰停错客户机。
- **幂等键与全量审计**：所有 VM 电源操作强制要求 `Idempotency-Key` 请求头；所有写操作均写入严格审计日志（`actor = apikey:<名称>#<ID>`），所有响应自动附带 `Cache-Control: no-store`。
- **绝不开放的高危接口**：外部集成 API 永不开放任意 Shell 任务执行、宿主机增删改及 SSH 凭据读取、在线更新 / `dist-upgrade`、AI 助手与后台用户 / 2FA 管理。

---

## 2. 认证方式与密钥管理

### 2.1 创建密钥

由面板**超级管理员（SuperAdmin）**进入「系统设置 → 外部集成 API」创建 API Key（对应后台接口 `POST /api/integration-keys`）。

密钥格式：

```text
pveat_live_<8位小写hex>_<48位小写hex>
```

> **重要**：密钥明文仅在创建或轮换时展示一次，数据库仅保存前 19 位前缀（`pveat_live_<8hex>`）与 SHA-256 哈希。若密钥泄露，请立即执行**轮换**或**吊销**。

### 2.2 请求头传参

推荐使用标准 Bearer 认证头（备用支持 `X-API-Key`）：

```http
Authorization: Bearer pveat_live_a1b2c3d4_0123456789abcdef...
```

或：

```http
X-API-Key: pveat_live_a1b2c3d4_0123456789abcdef...
```

### 2.3 Cloudflare WAF / 反代放行建议

如果面板部署在 Cloudflare 或 Nginx 反代之后：

1. **反代配置与 `TRUST_CF_CONNECTING_IP` 前置安全条件**：
   - 确保反代通过本机回环地址（`127.0.0.1`）转发到面板，并由反代用 `$remote_addr` 强制覆盖 `X-Real-IP`、剥离 `CF-Connecting-IP`（参见仓库 `deploy/nginx.conf`）。
   - **仅当**源站防火墙已严格锁定只接受 Cloudflare 回源 IP（或完全通过 `cloudflared` Tunnel 接入，不存在绕过 Cloudflare 直连 Nginx 的公网路径）时，才应在面板服务环境变量设置 `TRUST_CF_CONNECTING_IP=1` 并在 Nginx 中透传 `CF-Connecting-IP`。未锁定源站时切勿开启，否则攻击者可通过直连源站伪造 `CF-Connecting-IP` 绕过 `allowed_cidrs`。
2. **Cloudflare WAF / Zero Trust 策略**：
   - 对路径前缀 `/api/integration/v1/*` 跳过交互式质询（Managed Challenge / JS Challenge）或 Cloudflare Access 浏览器登录拦截，避免机器调用返回 HTML 质询页。
   - 建议在 Cloudflare WAF 额外叠加上游 IDC 面板的固定出口 IP 放行规则，并与 API Key 自身的 `allowed_cidrs` 形成双层白名单。
   - 关闭 `/api/integration/v1/*` 的边缘缓存（面板已返回 `Cache-Control: no-store`）。

---

## 3. 权限点（Scopes）与预设模板

### 3.1 全部 11 个权限点

| Scope | 分组 | 风险级别 | 覆盖能力 |
| --- | --- | --- | --- |
| `hosts:read` | 主机与 VM | `read` | 读取宿主机列表、在线状态、组件状态（脱敏，无 SSH 凭据） |
| `vms:read` | 主机与 VM | `read` | 读取宿主机 VM 列表与 SMBIOS UUID |
| `vms:power` | 主机与 VM | `high` | 执行受控 VM 关机 / 强制断电 / 开机 / 重启 |
| `abuse:read` | 滥用检测 | `read` | 读取滥用检测结果、变化历史、统计摘要与扫描任务详情 |
| `abuse:write` | 滥用检测 | `write` | 触发宿主机/全局滥用扫描任务 |
| `qos:read` | QoS 限速 | `read` | 读取 QoS 节点健康度、VM 额度策略与实时积分/限速档位 |
| `qos:write` | QoS 限速 | `write` | 全量或单台同步、删除 VM 的 QoS 额度策略 |
| `netguard:read` | 出网管控 | `read` | 读取出网管控节点状态与 VM 白名单 |
| `netguard:write` | 出网管控 | `write` | 增删出网管控 VM 白名单并触发下发 |
| `alerts:read` | 告警与任务 | `read` | 读取节点与资源告警历史 |
| `jobs:read` | 告警与任务 | `read` | 查询异步任务（如停机、白名单下发）进度与脱敏结果 |

### 3.2 内置预设模板

| 预设 ID | 说明 | 包含权限点 | 默认 `stop_requires_abuse` |
| --- | --- | --- | --- |
| `readonly_monitor` | 只读监控 | `hosts:read`, `vms:read`, `abuse:read`, `qos:read`, `netguard:read`, `alerts:read` | `true` |
| `abuse_mitigation` | 滥用处置（读+受控停机） | `hosts:read`, `vms:read`, `abuse:read`, `vms:power`, `jobs:read` | `true` |
| `qos_sync` | QoS 状态读取与额度同步 | `hosts:read`, `qos:read`, `qos:write` | `true` |
| `full_idc` | 完整 IDC 面板联动 | 全部 11 项 | `true` |

---

## 4. 幂等键（Idempotency-Key）与错误码规范

### 4.1 幂等键规则

- 格式：1–128 位不含空白字符的可见 ASCII 字符串（推荐使用业务动作 + UUID，例如 `abuse-stop-host7-vm200-20270102-01`）。
- **强制要求**：`POST /hosts/{host_id}/vms/{vmid}/power` 与 `POST /hosts/{host_id}/vms/{vmid}/stop` 必须携带 `Idempotency-Key` 请求头。
- **可选支持**：`POST /abuse/scans`、`PUT /qos/hosts/{host_id}/policies`、`PUT /qos/hosts/{host_id}/vms/{vmid}/policy`、`POST /netguard/deploy`。
- **行为**：
  - 幂等键按 `(key_id, idempotency_key)` 全局唯一索引，请求哈希覆盖 `method` + 规范化路径（消除如 `0200` 与 `200` 的前导零别名）+ 规范化请求体。
  - 同一 Key 下重复携带相同 `Idempotency-Key`，且方法、规范化路径与请求体完全一致：直接重放首次响应并附带响应头 `X-Idempotency-Replayed: true`，绝不重复创建异步任务或重复写库。
  - 同一 Key 下重复携带相同 `Idempotency-Key`，但请求方法、目标路径/VMID 或请求体任一项不同：直接返回 `409 IDEMPOTENCY_CONFLICT`。
  - 幂等记录保留 7 天自动清理。

### 4.2 统一错误格式

所有失败响应均为 JSON：

```json
{
  "ok": false,
  "error": "中文错误描述",
  "code": "ERROR_CODE"
}
```

### 4.3 错误码对照表

| HTTP 状态码 | `code` | 含义与排查建议 |
| --- | --- | --- |
| `400` | `INVALID_PARAM` | 参数格式或取值越界（如非法 VMID、非法 UUID、非法 QoS 额度等） |
| `400` | `IDEMPOTENCY_KEY_REQUIRED` | VM 电源操作未传 `Idempotency-Key` 请求头 |
| `401` | `UNAUTHORIZED` | 缺少 Key、Key 错误、已被停用、已被吊销或已过期 |
| `403` | `INSUFFICIENT_SCOPE` | Key 未授予该接口所需的 Scope |
| `403` | `IP_NOT_ALLOWED` | 调用方 IP 不在 Key 的 `allowed_cidrs` 白名单内，或未从受信任反代传递来源 IP |
| `403` | `HOST_OUT_OF_SCOPE` | 目标主机不在 `allowed_host_ids` 范围内，或受限 Key 未显式指定 `host_id` |
| `403` | `VM_OUT_OF_SCOPE` | 目标 VM 不在 `allowed_vmids` 范围内，或受 VM 限制的 Key 尝试执行整机操作 |
| `403` | `ABUSE_GUARD_BLOCKED` | Key 开启了 `stop_requires_abuse=true`，禁止开机/重启或停机无活跃滥用记录的 VM |
| `404` | `NOT_FOUND` | 路径不存在，或目标主机 / 任务 / 扫描 / 白名单 / 策略记录不存在 |
| `405` | `METHOD_NOT_ALLOWED` | 当前路径不支持该 HTTP 请求方法 |
| `409` | `IDEMPOTENCY_CONFLICT` | 同一 `Idempotency-Key` 被用于不同的请求目标或参数 |
| `409` | `UUID_MISMATCH` | `expected_vm_uuid` 与面板记录不一致，或开启滥用护栏时滥用记录缺少 UUID 且未显式提供 `expected_vm_uuid` |
| `409` | `CONFLICT` | 目标主机 SSH 指纹未确认或未配置可用 SSH 凭据 |
| `429` | `RATE_LIMITED` | 超出 Key 每分钟限流次数，请按 `Retry-After` 响应头等待后重试 |
| `500` | `INTERNAL_ERROR` | 服务端内部错误（如数据库或严格审计写入异常） |

---

## 5. 全部接口参考（基础路径：`/api/integration/v1`）

### 5.1 健康检查与 Key 自检

#### `GET /health`（任意有效 Key）

```bash
curl -sS https://panel.example.com/api/integration/v1/health \
  -H "Authorization: Bearer $API_KEY"
```

响应示例：

```json
{
  "ok": true,
  "data": {
    "api_version": "v1",
    "panel_version": "0.2.2",
    "key": {
      "id": 1,
      "name": "主站 IDC 面板",
      "key_prefix": "pveat_live_a1b2c3d4",
      "scopes": ["abuse:read", "hosts:read", "jobs:read", "qos:read", "vms:power"],
      "allowed_host_ids": [7],
      "allowed_vmids": [],
      "stop_requires_abuse": true,
      "rate_limit_per_min": 120
    }
  }
}
```

---

### 5.2 主机与 VM 资产

#### `GET /hosts`（`hosts:read`）

返回作用域内的宿主机脱敏清单及已安装组件状态。

```json
{
  "ok": true,
  "data": [
    {
      "id": 7,
      "name": "LAX1-SRV23",
      "host": "64.178.127.254",
      "status": "online",
      "agent_deployed": true,
      "last_check": "2027-01-02T01:00:00",
      "host_key_status": "confirmed",
      "pve_version": "9.0.1",
      "sort_order": 0,
      "components": [
        { "component": "netguard", "status": "ok", "detail": "active", "updated_at": "2027-01-02 00:50:00" }
      ]
    }
  ]
}
```

#### `GET /hosts/{host_id}/vms`（`vms:read`）

- 查询参数：`status`（默认 `active`，可选 `deleted` / `stale` / `all`）、`vmid`（可选）。
- 返回该宿主机上同步到的 VM 清单与 `smbios_uuid`。

---

### 5.3 滥用检测

#### `GET /abuse/results`（`abuse:read`）

- 查询参数：`host_id`、`vmid`、`vm_uuid`、`status`（支持逗号分隔多值，如 `detected,confirmed`）、`updated_after`（如 `2027-01-01 00:00:00`）、`limit`（1–200，默认 50）、`offset`（默认 0）。

```bash
curl -sS "https://panel.example.com/api/integration/v1/abuse/results?status=detected,confirmed&limit=50" \
  -H "Authorization: Bearer $API_KEY"
```

响应示例：

```json
{
  "ok": true,
  "data": [
    {
      "id": 88,
      "scan_id": 15,
      "host_id": 7,
      "host_name": "LAX1-SRV23",
      "vmid": "200",
      "vm_uuid": "550e8400-e29b-41d4-a716-446655440000",
      "status": "detected",
      "method": "ga",
      "evidence": "lxd",
      "first_seen": "2027-01-02 00:30:00",
      "last_seen": "2027-01-02 01:00:00",
      "created_at": "2027-01-02 00:30:00"
    }
  ],
  "total": 1,
  "limit": 50,
  "offset": 0
}
```

#### `GET /abuse/results/{id}/history`（`abuse:read`）

查询单条检测结果的历史变更轨迹（仅限同一 `vm_uuid`）。

#### `GET /abuse/stats`（`abuse:read`）

按 Key 作用域聚合宿主机数、在线数、扫描数、活跃威胁数（`detected` / `confirmed` / `cleaned`）。

#### `POST /abuse/scans`（`abuse:write`，支持 `Idempotency-Key`）

- 请求体：`{ "host_id": 7, "disk_fallback": false }`（均可选；若 Key 限定了 `allowed_host_ids` 则必须显式传范围内的 `host_id`；若限定了 `allowed_vmids` 则禁止触发整机扫描）。
- 返回 `202 Accepted` 及新创建的扫描任务对象。

#### `GET /abuse/scans/{id}`（`abuse:read`）

查询扫描任务进度与作用域内命中的 `found_items`。

---

### 5.4 受控 VM 电源控制与异步任务查询

#### `POST /hosts/{host_id}/vms/{vmid}/power`（`vms:power`，**必传 `Idempotency-Key`**）

请求体：

```json
{
  "action": "shutdown",
  "expected_vm_uuid": "550e8400-e29b-41d4-a716-446655440000",
  "timeout_secs": 60,
  "reason": "滥用处置：检测到未授权嵌套容器"
}
```

- `action`：`shutdown`（优雅关机）、`stop`（强制断电）、`start`（开机）、`reboot`（重启）。
- `timeout_secs`：默认 `60`，自动限制在 `15..=300` 秒。
- `expected_vm_uuid`：强烈建议传入 36 位标准 SMBIOS UUID。当 Key 开启 `stop_requires_abuse=true` 时，即使省略此字段，系统也会自动绑定滥用记录中的 UUID 并在宿主机侧强制复核；若滥用记录本身缺少 UUID 且未传入此字段，将失败关闭返回 `409 UUID_MISMATCH`。

#### `POST /hosts/{host_id}/vms/{vmid}/stop`（`vms:power`，**必传 `Idempotency-Key`**）

停机便捷别名：

```json
{
  "force": false,
  "expected_vm_uuid": "550e8400-e29b-41d4-a716-446655440000",
  "timeout_secs": 60,
  "reason": "工单自动停机"
}
```

`force: false` 等价于 `action: "shutdown"`，`force: true` 等价于 `action: "stop"`。

两接口成功均返回 `202 Accepted`：

```json
{
  "ok": true,
  "data": {
    "job_id": 412,
    "host_id": 7,
    "vmid": "200",
    "action": "shutdown",
    "status": "queued"
  }
}
```

#### `GET /jobs/{job_id}`（`jobs:read`）

轮询异步任务状态与步骤摘要（已脱敏，不返回底层命令、签名或 QoS 凭据输出）：

```json
{
  "ok": true,
  "data": {
    "job": {
      "id": 412,
      "host_id": 7,
      "kind": "vm.power",
      "seq": 19,
      "status": "succeeded",
      "failure_policy": "fail_closed",
      "checkpoint_step": 1,
      "timeout_secs": 90,
      "queue_ttl_secs": 1800,
      "error": null,
      "created_by": "apikey:主站 IDC 面板#1",
      "created_at": "2027-01-02T01:05:00",
      "started_at": "2027-01-02T01:05:01",
      "finished_at": "2027-01-02T01:05:08"
    },
    "steps": [
      {
        "id": 801,
        "seq": 1,
        "name": "VM 200 shutdown",
        "rerun_safe": false,
        "status": "succeeded",
        "output": "",
        "exit_code": 0,
        "started_at": "2027-01-02T01:05:01",
        "finished_at": "2027-01-02T01:05:08"
      }
    ]
  }
}
```

---

### 5.5 原生 QoS 实时状态与额度同步

#### `GET /qos/nodes`（`qos:read`）

返回宿主机原生 QoS 状态、资源开关、健康度（`disabled` / `fresh` / `degraded` / `stale`）、当前受限 VM 数量 `throttled_vms` 与最近遥测上报时间 `telemetry_updated_at`。

#### `GET /qos/vm-states`（`qos:read`）

返回由节点程序 `pve-native-qos` 实时上报的每台 VM 积分、限速档位、当前限速值与基础额度：

- 查询参数：`host_id`、`vmid`、`min_stage`（0–3，例如 `min_stage=1` 只看正在被限速的 VM）、`limit`（1–200，默认 50）、`offset`。
- `stale`：当距离最近一次上报超过 180 秒时标记为 `true`（`GET /qos/nodes` 的 `throttled_vms` 同样只统计最近 180 秒内的新鲜数据）。
- **限速值口径说明**：返回的 `limit_mbps`、`cpu.limit_cores`、`disk.limit` 为节点程序依据基础额度（`base_*`）与当前档位比例计算出的**目标限速值**（并非从 Proxmox 实时回读的底层瞬时配置）。

响应示例：

```json
{
  "ok": true,
  "data": [
    {
      "host_id": 7,
      "host_name": "LAX1-SRV23",
      "vmid": "200",
      "service_id": 11,
      "origin": "domestic",
      "max_stage": 1,
      "throttled": true,
      "network": {
        "net0": { "stage": 1, "points": -2.5, "limit_mbps": 400.0, "base_mbps": 1000.0 }
      },
      "cpu": { "stage": 0, "points": 98.4, "limit_cores": 4.0, "base_cores": 4.0 },
      "disk": {
        "stage": 0,
        "points": 100.0,
        "limit": { "mbps_rd": 400.0, "mbps_wr": 400.0, "iops_rd": 5000.0, "iops_wr": 5000.0 },
        "base": { "mbps_rd": 400.0, "mbps_wr": 400.0, "iops_rd": 5000.0, "iops_wr": 5000.0 }
      },
      "updated_at": 1798822700,
      "stale": false
    }
  ],
  "total": 1,
  "limit": 50,
  "offset": 0
}
```

#### `GET /qos/policies`（`qos:read`）

查询已录入的 VM QoS 额度策略（支持 `host_id`、`vmid`、`origin`、`enabled`）。

#### `PUT /qos/hosts/{host_id}/policies`（`qos:write`，支持 `Idempotency-Key`）

原子全量替换某台宿主机的全部 VM 策略，并自动保留未删除 VM 原有的 `service_id`（防止节点积分表重置）。若 Key 设置了 `allowed_vmids`，不允许全量替换。

```json
{
  "policies": [
    {
      "vmid": "200",
      "origin": "domestic",
      "initial_mbps": 1000,
      "net2_mbps": null,
      "enabled": true,
      "cpu_cores": 4.0,
      "mbps_rd": 400.0,
      "mbps_wr": 400.0,
      "iops_rd": 5000.0,
      "iops_wr": 5000.0
    }
  ]
}
```

#### `PUT /qos/hosts/{host_id}/vms/{vmid}/policy`（`qos:write`，支持 `Idempotency-Key`）

单台 VM 额度新增或更新（upsert），更新时保留原有 `service_id`。适合 IDC 在开通、升降配、续费解封时实时增量同步。

```json
{
  "origin": "domestic",
  "initial_mbps": 1000,
  "enabled": true,
  "cpu_cores": 4.0,
  "mbps_rd": 400.0,
  "mbps_wr": 400.0,
  "iops_rd": 5000.0,
  "iops_wr": 5000.0
}
```

#### `DELETE /qos/hosts/{host_id}/vms/{vmid}/policy`（`qos:write`）

删除单台 VM 的 QoS 策略（可选查询参数 `?origin=domestic` 或 `?origin=international`；省略则删除该 VM 在该主机下的策略）。适合销毁 VM 时调用。

---

### 5.6 出网管控（Netguard）

#### `GET /netguard/status`（`netguard:read`）

查询作用域内宿主机的出网管控启用范围、安装状态以及全局启用的封堵端口/域名计数。

#### `GET /netguard/whitelist`（`netguard:read`）

查询作用域内的 VM 出网白名单（支持 `host_id`、`vmid`）。

#### `POST /netguard/whitelist`（`netguard:write`）

添加 VM 出网白名单，可选 `deploy: true` 立即触发下发任务：

```json
{
  "host_id": 7,
  "vmid": 200,
  "note": "工单 #1024 客户申请放行 SMTP 25 端口",
  "deploy": true
}
```

#### `DELETE /netguard/whitelist/{id}`（`netguard:write`）

移除白名单记录；可选查询参数 `?deploy=true` 立即触发重新下发。

#### `POST /netguard/deploy`（`netguard:write`，支持 `Idempotency-Key`）

请求体 `{ "host_id": 7 }`（可选；不传则下发作用域内所有受管主机），返回 `202 Accepted` 与任务列表。

---

### 5.7 告警历史

#### `GET /alerts/history`（`alerts:read`）

查询参数：`host_id`、`level`、`limit`（1–200，默认 50）、`offset`。若 Key 限制了 `allowed_host_ids`，不会返回未绑定主机的全局告警。

---

## 6. 典型 IDC 业务联动流程

### 6.1 滥用巡检与自动受控停机

1. IDC 后台定时轮询 `GET /api/integration/v1/abuse/results?status=detected,confirmed`。
2. 取出命中记录的 `host_id`、`vmid`、`vm_uuid` 与 `evidence`，关联 IDC 订单与客户信息发送违规通知。
3. 达到停机条件时，生成唯一 `Idempotency-Key` 并携带 `expected_vm_uuid` 调用 `POST /api/integration/v1/hosts/{host_id}/vms/{vmid}/stop`。
4. 轮询 `GET /api/integration/v1/jobs/{job_id}` 直至 `status` 变为 `succeeded` 或 `failed`（若返回 `UUID_MISMATCH`，说明该 VMID 已被销毁复用，自动中止处置并告警人工复核）。

### 6.2 客户控制台展示实时 QoS 限速档位与积分

1. 客户打开 VPS 详情页时，IDC 后端调用 `GET /api/integration/v1/qos/vm-states?host_id=7&vmid=200`（建议短缓存 10–15 秒）。
2. 当 `throttled == true` 且 `stale == false` 时，向客户展示具体受限资源（网络 / CPU / 磁盘）、当前档位 `stage`、实时积分 `points` 与当前限速值（例如 `400 Mbps / 1000 Mbps`）。
3. 运营后台可调用 `GET /api/integration/v1/qos/vm-states?min_stage=1` 集中展示全网正在被限速的 VM 列表。

### 6.3 开通 / 升降配 / 销毁 VM 自动同步 QoS 额度

- **开通或升降配**：调用 `PUT /api/integration/v1/qos/hosts/{host_id}/vms/{vmid}/policy`，传入最新带宽、CPU 核数与磁盘四项额度；面板会自动保留原有 `service_id`。
- **销毁 VM**：调用 `DELETE /api/integration/v1/qos/hosts/{host_id}/vms/{vmid}/policy`。
- **每日对账**：按宿主机调用 `PUT /api/integration/v1/qos/hosts/{host_id}/policies` 一次性对齐整台母鸡策略。

### 6.4 工单审批通过自动加出网白名单

1. 客服在工单系统审核通过某台 VM 的特殊出网申请。
2. 工单系统调用 `POST /api/integration/v1/netguard/whitelist`，传入 `host_id`、`vmid`、`note` 及 `"deploy": true`。
3. 如返回 `job_id`，通过 `GET /api/integration/v1/jobs/{job_id}` 确认规则下发完成后自动回复工单。
