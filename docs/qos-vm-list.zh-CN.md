# QoS 监控 VM 列表对接规范（v2）

网站提供一个只读 GET 接口，按 PVE 主机返回受管虚拟机（VM）及**每台 VM 自己的资源额度**。网站决定哪些 VM 参与、每张网卡多少 Mbit/s、CPU 多少核、磁盘多少 IOPS 和 MiB/s。面板的全局规则或机器规则提供阈值和三档百分比，节点上独立的网络、CPU、磁盘开关决定启用哪些资源。网站只需实现这一个 GET 接口。

## 1. 节点发来的请求

例如，管理员配置 `https://inventory.example.test/integrations/qos/vms?site=west`，主机管理地址为 `192.0.2.10`。使用网站专用令牌时，HTTP/1.1 请求如下。

```http
GET /integrations/qos/vms?site=west&node_ip=192.0.2.10 HTTP/1.1
Host: inventory.example.test
Accept: application/json
Authorization: Bearer <site-issued-token>
```

| 项目 | 约定 |
| --- | --- |
| 方法与请求体 | GET，无请求体。每次请求一份快照，无分页、游标或增量参数。 |
| `node_ip` | 节点追加的唯一业务查询参数，字符串，按 URL 查询参数编码。值来自安装配置中的主机管理地址，可以是 IP 地址或主机名。网站应按解码后的**原字符串**查找主机，并在响应中原样返回。例如查询值 `2001%3Adb8%3A%3A10` 应回显为 `"2001:db8::10"`。对接按集群接口 IPv4 登记节点的网站时，请在面板中使用同一地址，例如该节点在 vmbr0 上的 IPv4。 |
| URL | 配置中已有的查询参数会保留。网站提供给管理员的 URL 应省略 `node_ip`，因为节点会追加它。生产地址使用 HTTPS，回环测试可用 HTTP。地址最长 2048 字节，不接受 URL 用户名、密码或片段。 |
| 请求头 | 节点发送 `Accept: application/json`。HTTP 的 `Host`（HTTP/2 为 `:authority`）来自目标 URL。网站按令牌和 `node_ip` 识别授权范围，勿依赖特定的 `User-Agent`。 |
| 外站认证 | **默认省略 `Authorization`。** 网站可签发令牌，由超级管理员在「QoS → 资源规则 → 全局规则」的清单地址旁填写令牌本身。节点请求该地址时发送 `Authorization: Bearer <网站令牌>`。令牌只放在请求头中。 |

管理员可以在面板替换或清除令牌。已保存的令牌在修改已有 URL（包括路径、查询串或末尾斜杠）时自动清除，同次保存可为新地址填写新令牌。新版节点在下一次成功签到时使用新设置。地址为空期间不会请求网站。节点不跟随重定向。

已有节点可以保留本地配置。面板令牌为空且节点配置的 `source_endpoint` 与列表 URL 完全相同时，节点读取 `source_token_file`，去掉首尾空白并使用文件中的令牌。比较使用追加 `node_ip` 前的 URL。匹配但文件不可读时，本轮拉取失败。面板令牌优先，网站对它返回 401 或 403 时，节点不会换用本地令牌重试。

所有使用该面板全局设置的节点共用一个网站令牌。网站应按令牌限定可查询的主机范围，并校验请求中的 `node_ip` 属于该范围。`node_ip` 本身不能证明主机身份。节点的配对令牌仅用于面板签到，本机 Proxmox API 令牌仅用于访问 Proxmox。

## 2. 成功响应

返回 **HTTP 200** 和 `Content-Type: application/json; charset=utf-8`，正文直接使用下列 UTF-8 JSON 对象，最大 **8 MiB（8,388,608 字节）**。节点从正文根部读取 `schema_version`、`node_ip`、`sources`。不要套用管理接口的 `{"ok":true,"data":…}` 外层。请直接返回未压缩 JSON，不要强制压缩或跳转到其他 URL。

下面的两台国内 VM 在同一主机上，`net0` 的额度分别是 200 和 50 Mbit/s。若两台都进入 40% 档，目标分别是 80 和 20 Mbit/s。国际来源的 VM 只参与 CPU 限制，仍需返回空数组 `ports: []`。

```json
{
  "schema_version": 2,
  "node_ip": "192.0.2.10",
  "sources": {
    "domestic": {
      "complete": true,
      "counts": {"services": 2},
      "services": [
        {
          "service_id": 41001, "vmid": 8101,
          "report_target": {"type": "domestic"},
          "ports": [{"name": "net0", "initial_mbps": 200}, {"name": "net2", "initial_mbps": 80}],
          "cpu": {"cores": 4},
          "disk": {"mbps_rd": 120, "mbps_wr": 60, "iops_rd": 2400, "iops_wr": 1200}
        },
        {
          "service_id": 41002, "vmid": 8102,
          "report_target": {"type": "domestic"},
          "ports": [{"name": "net0", "initial_mbps": 50}],
          "disk": {"mbps_rd": 32.5, "mbps_wr": 16, "iops_rd": 450.5, "iops_wr": 300}
        }
      ]
    },
    "international": {
      "complete": true,
      "counts": {"services": 1},
      "services": [{
        "service_id": 51001, "vmid": 8201,
        "report_target": {"type": "international", "cluster_id": 82},
        "ports": [], "cpu": {"cores": 2.0}
      }]
    }
  }
}
```

| 字段 | 必填与类型 | 含义与校验 |
| --- | --- | --- |
| `schema_version`、`node_ip` | 必填，整数 2、字符串 | 版本和主机必须同时匹配，否则整份响应无效。 |
| `sources` | 必填，对象 | 只识别 `domestic`（国内来源）和 `international`（国际来源），按来源独立更新。至少一个来源完整有效才能更新缓存。 |
| 每个来源的 `complete` | 布尔值 | 只有字面值 `true` 表示提供该来源的全量清单。暂时查不到可返回 `{"complete":false}`，或省略该来源。 |
| `counts.services`、`services` | 完整来源必填，非负整数、数组 | 数量必须等于本次该来源的数组长度。完整清单中省略某台 VM，即从该来源撤下它。 |
| `services[].service_id` | 必填，有符号 64 位整数 | 网站侧稳定的服务或订单 ID。 |
| `services[].vmid` | 必填，无符号 32 位整数 | 该 PVE 主机上实际存在的 VMID。 |
| `services[].report_target` | 必填，对象 | `{"type":"domestic"}` 或 `{"type":"international","cluster_id":82}`。两个来源都可包含任一类型，均须显式填写。国际类型的 `cluster_id` 为必填的有符号 64 位整数。该对象与 `service_id` 共同标识订单。服务 ID、类型或国际集群变化时重新计分。网站无需提供上报地址。 |
| `services[].ports` | 必填，数组 | 每项均须包含字符串 `name` 和无符号 32 位整数 `initial_mbps`（0–4294967295）。按网卡填写基础带宽，单位为 **Mbit/s**。节点管理正速率的 `net0` 和 `net2`，忽略其它网卡名。0 表示跳过该网卡。没有受管网卡时传 `[]`。 |
| `services[].cpu.cores` | 可选，数值 | 分配给这台 VM 的 CPU 核数。必须 ≥1 且为整数值，`2` 和 `2.0` 均有效。缺失、字符串、零或小数核数均跳过这台 VM 的 CPU 限制。 |
| `services[].disk.mbps_rd`、`mbps_wr` | 可选磁盘对象中的必填项，正数 | 整台 VM 的读、写吞吐额度，单位为 **MiB/s**（1 MiB = 1,048,576 字节）。 |
| `services[].disk.iops_rd`、`iops_wr` | 同上，正数 | 整台 VM 每秒读、写操作数。磁盘四个数值均可带小数，必须同时有效。缺一项、为零或为字符串时，仅跳过这台 VM 的磁盘限制。 |

每个来源内的 VMID 应唯一，每台 VM 的网卡名也应唯一。若同一来源内意外出现重复 VMID，最后一条生效。若两个来源包含同一 VMID，取国内来源的**整条记录**。例如国内记录省略 CPU 时，该 VM 就没有 CPU 额度。订单身份不变时，更新仍受管资源的额度会沿用已有积分。

根部版本或主机地址错误使整份响应无效。某个来源的计数不符、必填字段缺失或类型错误（包括任一端口记录格式错误），节点保留该来源上次的名单和额度。另一来源仍可更新。`cpu` 和 `disk` 单独校验，省略、传 `null` 或格式错误只影响对应资源。未识别的字段会被忽略，例如根部的 `clusters`、来源的 `status` 或端口的 `mac`。字段名区分大小写。版本、计数、ID 和端口速率都须写成 JSON 整数字面量，CPU 核数和磁盘数值按上表规则处理。

### 供网站校验输出的 JSON Schema

下列 JSON Schema 可检查网站生成的响应。可选资源应省略、填 `null` 或填写有效额度。节点读取到格式错误的可选资源时，仍会保留这条记录的其它资源。网站另需核对 `node_ip` 与请求一致、`counts.services` 等于数组长度。Schema 的 `integer` 按数值判断，生成 JSON 时还需遵守上述整数字面量要求。

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "required": ["schema_version", "node_ip", "sources"],
  "properties": {
    "schema_version": {"const": 2},
    "node_ip": {"type": "string", "minLength": 1},
    "sources": {
      "type": "object",
      "properties": {
        "domestic": {"$ref": "#/$defs/source"},
        "international": {"$ref": "#/$defs/source"}
      }
    }
  },
  "$defs": {
    "u32": {"type": "integer", "minimum": 0, "maximum": 4294967295},
    "i64": {"type": "integer", "minimum": -9223372036854775808, "maximum": 9223372036854775807},
    "positive": {"type": "number", "exclusiveMinimum": 0},
    "source": {
      "oneOf": [
        {"$ref": "#/$defs/full"},
        {"type": "object", "required": ["complete"], "properties": {"complete": {"const": false}}}
      ]
    },
    "full": {
      "type": "object",
      "required": ["complete", "counts", "services"],
      "properties": {
        "complete": {"const": true},
        "counts": {"type": "object", "required": ["services"], "properties": {"services": {"type": "integer", "minimum": 0, "maximum": 18446744073709551615}}},
        "services": {"type": "array", "items": {"$ref": "#/$defs/vm"}}
      }
    },
    "vm": {
      "type": "object",
      "required": ["service_id", "vmid", "report_target", "ports"],
      "properties": {
        "service_id": {"$ref": "#/$defs/i64"},
        "vmid": {"$ref": "#/$defs/u32"},
        "report_target": {
          "type": "object",
          "oneOf": [
            {"required": ["type"], "properties": {"type": {"const": "domestic"}}},
            {"required": ["type", "cluster_id"], "properties": {
              "type": {"const": "international"}, "cluster_id": {"$ref": "#/$defs/i64"}
            }}
          ]
        },
        "ports": {
          "type": "array",
          "items": {"type": "object", "required": ["name", "initial_mbps"], "properties": {
            "name": {"type": "string"}, "initial_mbps": {"$ref": "#/$defs/u32"}
          }}
        },
        "cpu": {
          "type": ["object", "null"], "required": ["cores"],
          "properties": {"cores": {"type": "integer", "minimum": 1}}
        },
        "disk": {
          "type": ["object", "null"], "required": ["mbps_rd", "mbps_wr", "iops_rd", "iops_wr"],
          "properties": {
            "mbps_rd": {"$ref": "#/$defs/positive"}, "mbps_wr": {"$ref": "#/$defs/positive"},
            "iops_rd": {"$ref": "#/$defs/positive"}, "iops_wr": {"$ref": "#/$defs/positive"}
          }
        }
      }
    }
  }
}
```

## 3. 空清单、部分数据与错误

**已确认该主机没有受管 VM** 时，返回 HTTP 200 和两个完整空来源。这会撤下两个来源中此前的全部记录。只有一个业务来源的网站，也可以把确定不用的另一来源长期返回为完整空清单。

```json
{
  "schema_version": 2, "node_ip": "192.0.2.10",
  "sources": {
    "domestic": {"complete": true, "counts": {"services": 0}, "services": []},
    "international": {"complete": true, "counts": {"services": 0}, "services": []}
  }
}
```

**国内来源查询失败，国际来源已确认没有 VM** 时，下面的 HTTP 200 只撤下国际来源的记录。国内来源继续使用上次有效数据。

```json
{
  "schema_version": 2, "node_ip": "192.0.2.10",
  "sources": {
    "domestic": {"complete": false},
    "international": {"complete": true, "counts": {"services": 0}, "services": []}
  }
}
```

| 网站遇到的情况 | 网站响应 | 节点行为 |
| --- | --- | --- |
| 正常，至少一个来源完整 | 200 和上述快照 | 验证并替换有效来源，保留其余来源。 |
| 缺少或无法识别请求参数 | 400。主机未登记也可返回 404 | 本次拉取失败，保留匹配的缓存。 |
| 网站要求令牌，令牌无效或无权访问该主机 | 401 或 403 | 本次拉取失败，保留匹配的缓存。拒绝网站请求不会主动撤下节点已有的清单。 |
| 限流、网站或数据源暂不可用 | 429、5xx，例如 503 和 `{"error":"inventory_unavailable"}` | 错误正文无需特定结构。不会用它更新清单，下一轮按正常周期再试。 |
| 没有正文、JSON 无效、超过 8 MiB，或两个来源都不完整 | 不构成有效快照 | 有匹配缓存则继续使用。首次获取且无匹配缓存时没有可执行的清单。 |

节点只接受 HTTP 200，使用 204、206、3xx 或其他状态时，即使正文含有效快照也会保留上次数据。要主动撤下来源中的 VM，请返回该来源完整的空数组，或在完整快照中省略这台 VM。

## 4. 拉取频率与缓存

- 节点启动即检查面板控制状态，此后约每 **30 秒**检查一次。本机 PVE API 就绪状态变化可提前触发一轮，错过的定时轮次会跳过。面板控制请求失败的轮次不会拉取网站清单。一次网站 GET 的总超时为 **45 秒**。网站应允许同一主机在 30 秒内重复 GET。
- 节点获准管理、处于启用状态、没有旧限速器冲突且列表 URL 非空时，才向该 URL 拉取。URL 默认为空。清空它后，节点停止请求网站、停止使用缓存清单限速，并在核对 PVE 配置后恢复本服务设置的限制。关闭某一资源开关只恢复该资源的限额。
- 节点按来源缓存最后一次完整清单。默认文件是 `/var/lib/pve-native-qos/inventory.json`，写入成功后原子替换。重启时只复用**配置的 URL 与本机地址均匹配**的缓存。有效全量数据会覆盖旧数据，不按 VM 逐项追加。
- 升级时，只有 VMID 和服务编号的旧缓存无法提供逐 VM 额度。网站应先发布上述完整响应。节点更新后，按来源取得有效快照才开始使用其中的额度。
- 节点的清单缓存没有固定有效期。只要面板继续授权，网站超时、返回 401/403/5xx 或发来坏数据后，节点仍可使用上次有效清单。要撤下一个 VM，应从其所属来源的下一个完整快照中移除。节点不发送 `If-None-Match` 或 `If-Modified-Since`，也不会按网站的 `Cache-Control` 或 `Retry-After` 改变轮询周期。
- 面板控制连接有单独的保护。如果该连接持续发生传输故障，节点在距上次有效签到至少 120 秒的失败检查中退出主动限速。网站列表请求失败不会启动这个计时。
