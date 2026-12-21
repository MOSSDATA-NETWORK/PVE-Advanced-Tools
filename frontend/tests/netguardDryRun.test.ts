import { parseNetguardDryRunOutput } from '../src/api/index.ts'

let failed = 0

function check(cond: boolean, message: string) {
  if (!cond) {
    failed += 1
    console.error(message)
  }
}

// 1. ok 场景
const okRaw = [
  'CHANGE: 将新增端口封堵 25,465,587',
  'CHANGE: 将更新域名列表（12 条）',
  'INFO: Gmail 465/587 例外保持放行',
  'RESULT: ok',
].join('\n')
const okParsed = parseNetguardDryRunOutput(okRaw)
check(okParsed.result === 'ok' && okParsed.hasExplicitResult, 'ok result parsed explicitly')
check(okParsed.changes.length === 2 && okParsed.changes[0] === '将新增端口封堵 25,465,587', 'ok changes parsed')
check(okParsed.infos.length === 1 && okParsed.infos[0] === 'Gmail 465/587 例外保持放行', 'ok infos parsed')
check(okParsed.warns.length === 0 && okParsed.conflicts.length === 0, 'ok has no warns or conflicts')
check(okParsed.raw === okRaw, 'ok keeps full raw output')

// 2. warn 场景
const warnRaw = [
  'CHANGE: 将重写 /etc/nftables.d/netguard.nft',
  'WARN: 检测到自定义规则表 custom_fw，请确认优先级',
  'INFO: 白名单 VMID: 101, 102',
  'RESULT: warn',
].join('\n')
const warnParsed = parseNetguardDryRunOutput(warnRaw)
check(warnParsed.result === 'warn' && warnParsed.hasExplicitResult, 'warn result parsed explicitly')
check(warnParsed.changes.length === 1, 'warn changes parsed')
check(warnParsed.warns.length === 1 && warnParsed.warns[0] === '检测到自定义规则表 custom_fw，请确认优先级', 'warn lines parsed')
check(warnParsed.infos.length === 1, 'warn infos parsed')
check(warnParsed.conflicts.length === 0, 'warn has no conflicts')

// 3. conflict 场景（脚本退出码为 2 时仍解析输出）
const conflictRaw = [
  'CHANGE: 将接管表 inet netguard',
  'CONFLICT: 节点存在外部手工部署的 /usr/local/sbin/netguard-apply',
  'CONFLICT: dnsmasq 配置端口 53 被其他服务占用',
  'WARN: 当前内核日志限速未开启',
  'INFO: 影响范围：宿主机 pve-01',
  'RESULT: conflict',
].join('\n')
const conflictParsed = parseNetguardDryRunOutput(conflictRaw)
check(conflictParsed.result === 'conflict' && conflictParsed.hasExplicitResult, 'conflict result parsed explicitly')
check(conflictParsed.conflicts.length === 2, 'conflict lines parsed')
check(conflictParsed.conflicts[1] === 'dnsmasq 配置端口 53 被其他服务占用', 'conflict second line matches')
check(conflictParsed.warns.length === 1 && conflictParsed.changes.length === 1 && conflictParsed.infos.length === 1, 'conflict keeps all other groups')

// 4. 无 RESULT 行场景
const noResultConflict = parseNetguardDryRunOutput('CHANGE: 更新规则\nCONFLICT: 发现冲突规则')
check(noResultConflict.result === 'conflict' && !noResultConflict.hasExplicitResult, 'missing RESULT infers conflict when CONFLICT exists')

const noResultWarn = parseNetguardDryRunOutput('CHANGE: 更新规则\nWARN: 存在旧版配置文件')
check(noResultWarn.result === 'warn' && !noResultWarn.hasExplicitResult, 'missing RESULT infers warn when WARN exists without CONFLICT')

const noResultOk = parseNetguardDryRunOutput('CHANGE: 卸载出网管控规则\nINFO: 将保留原有系统防火墙')
check(noResultOk.result === 'ok' && !noResultOk.hasExplicitResult, 'missing RESULT infers ok when only CHANGE/INFO exist')

const noResultUnknown = parseNetguardDryRunOutput('bash: line 1: nft: command not found')
check(noResultUnknown.result === 'unknown' && !noResultUnknown.hasExplicitResult, 'missing RESULT with no known prefixes yields unknown')
check(
  noResultUnknown.changes.length === 0 &&
    noResultUnknown.conflicts.length === 0 &&
    noResultUnknown.warns.length === 0 &&
    noResultUnknown.infos.length === 0,
  'unknown output produces empty groups',
)
check(noResultUnknown.raw === 'bash: line 1: nft: command not found', 'unknown output preserves raw text')

// 5. 含无关行与 CRLF / 空白处理
const noisyRaw = [
  '+ set -euo pipefail',
  '',
  '  CHANGE:新增规则条目  ',
  'debug: some unrelated line',
  'warning: lowercase prefix should be ignored',
  '  INFO:  节点内核 6.8',
  'random footer line',
  'RESULT: WARN',
  'trailing noise after result',
].join('\r\n')
const noisyParsed = parseNetguardDryRunOutput(noisyRaw)
check(noisyParsed.result === 'warn' && noisyParsed.hasExplicitResult, 'noisy output parses case-insensitive RESULT')
check(noisyParsed.changes.length === 1 && noisyParsed.changes[0] === '新增规则条目', 'noisy output trims CHANGE content and allows no space after colon')
check(noisyParsed.infos.length === 1 && noisyParsed.infos[0] === '节点内核 6.8', 'noisy output parses INFO')
check(noisyParsed.warns.length === 0 && noisyParsed.conflicts.length === 0, 'unrelated lines are ignored in groups')
check(noisyParsed.raw === noisyRaw, 'noisy output preserves exact raw string for collapsible view')

// 6. 空输出
const emptyParsed = parseNetguardDryRunOutput('')
check(emptyParsed.result === 'unknown' && !emptyParsed.hasExplicitResult && emptyParsed.raw === '', 'empty output yields unknown')

if (failed) throw new Error(`${failed} netguard dry-run parser checks failed`)
console.log('netguard dry-run parser fixtures ok')
