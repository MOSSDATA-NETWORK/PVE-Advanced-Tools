import { validateEndpoint } from './qos.ts'

/** Percentages and points fill in only when that key is absent. Older rate fields are ignored. */

const U32_MAX = 4294967295

export const SCOPE_GLOBAL = '全局规则'
export const SOURCE_INHERITED = '完整继承全局规则'
export const SOURCE_CUSTOM = '自定义机器规则'
export const CREATE_HOST_RULE = '创建机器规则'
export const RESTORE_GLOBAL_RULE = '恢复全局规则'
export const INHERIT_RULE_HINT = '节点默认完整继承全局规则。保存自定义机器规则后，仅对该节点生效。'
export const PERCENT_GROUP_HINT = '三档比例依次递减，均大于 0% 且小于 100%。'
export const ALLOCATION_NOTE = '限额按清单网站为每台虚拟机提供的网络、CPU 和磁盘额度计算。'
export const VM_LIST_SCOPE = '所有主机共用此外部地址。'
export const EMPTY_VM_LIST_EFFECT = '留空时节点不获取虚拟机列表，也不执行限速。'
export const EXTERNAL_TOKEN_HINT = '外部清单需要认证时再填写，可以留空。'

const PERCENT_FALLBACK = {
  bandwidth_percent: [40, 10, 2.5],
  cpu_percent: [80, 40, 20],
  disk_percent: [40, 20, 10],
  sustained_percent: { network: 4, cpu: 20, disk: 10 },
  enter_points: [0, -10, -20],
  leave_points: [3, -7, -17],
} as const

export type Triple = [number, number, number]

export interface QosSustained {
  network: number
  cpu: number
  disk: number
}

export interface QosRule {
  bandwidth_percent: Triple
  cpu_percent: Triple
  disk_percent: Triple
  sustained_percent: QosSustained
  enter_points: Triple
  leave_points: Triple
}

export interface QosGlobalSettings extends QosRule {
  endpoint: string
  bearer_token_set: boolean
}

export interface QosSettingsUpdate extends QosRule {
  endpoint: string
  bearer_token?: string
}

export interface QosRuleHost {
  host_id: number
  name: string
  host: string
  managed: boolean
  rule_source: 'global' | 'node' | null
}

export interface NodeRuleState {
  host_id: number
  source: 'global' | 'node'
  rule: QosRule
}

export interface RuleDraft {
  endpoint: string
  bandwidth: string[]
  cpu: string[]
  diskPercent: string[]
  sustainedNetwork: string
  sustainedCpu: string
  sustainedDisk: string
  enter: string[]
  leave: string[]
}

export type Parsed<T> = { ok: true; value: T } | { ok: false; error: string }
export type DraftResult =
  | { ok: true; rule: QosRule; endpoint: string }
  | { ok: false; errors: Record<string, string> }
export type HostScope =
  | { kind: 'global' }
  | { kind: 'node'; host: QosRuleHost }
  | { kind: 'invalid'; query: string }

export function validateVmListUrl(raw: string): string | null {
  const error = validateEndpoint(raw)
  return error ? error.replaceAll('接入地址', '虚拟机清单地址') : null
}

export function validatePercentTriple(value: readonly number[], label: string): string | null {
  if (value.length !== 3 || value.some(n => typeof n !== 'number' || !Number.isFinite(n) || !(n > 0 && n < 100))) {
    return `${label}须为三个大于 0 且小于 100 的数字`
  }
  if (!(value[0] > value[1] && value[1] > value[2])) return `${label}须严格递减`
  return null
}

export function validateSustained(value: QosSustained): string | null {
  const entries = [value.network, value.cpu, value.disk]
  if (entries.some(n => typeof n !== 'number' || !Number.isFinite(n) || !(n > 0 && n <= 100))) {
    return '持续占用须大于 0 且不超过 100'
  }
  return null
}

export function validatePointPair(enter: readonly number[], leave: readonly number[]): string | null {
  if (!isPointTriple(enter) || !isPointTriple(leave)) {
    return '进入点数和离开点数须各为三个严格递减的数字，范围 -20 到 100'
  }
  for (let i = 0; i < 3; i += 1) {
    if (!(enter[i] < leave[i])) return '同一档的进入点数须小于离开点数'
  }
  for (let i = 0; i < 2; i += 1) {
    if (!(leave[i + 1] < enter[i])) return '下一档离开点数须小于上一档进入点数'
  }
  return null
}

export function nodeRuleBody(rule: QosRule): QosRule {
  return {
    bandwidth_percent: triple(rule.bandwidth_percent),
    cpu_percent: triple(rule.cpu_percent),
    disk_percent: triple(rule.disk_percent),
    sustained_percent: {
      network: rule.sustained_percent.network,
      cpu: rule.sustained_percent.cpu,
      disk: rule.sustained_percent.disk,
    },
    enter_points: triple(rule.enter_points),
    leave_points: triple(rule.leave_points),
  }
}

export function globalSettingsBody(rule: QosRule, endpoint: string, bearerToken?: string): QosSettingsUpdate {
  const body: QosSettingsUpdate = { endpoint, ...nodeRuleBody(rule) }
  if (bearerToken !== undefined) body.bearer_token = bearerToken
  return body
}

export function defaultQosRule(): QosRule {
  return {
    bandwidth_percent: triple(PERCENT_FALLBACK.bandwidth_percent),
    cpu_percent: triple(PERCENT_FALLBACK.cpu_percent),
    disk_percent: triple(PERCENT_FALLBACK.disk_percent),
    sustained_percent: { ...PERCENT_FALLBACK.sustained_percent },
    enter_points: triple(PERCENT_FALLBACK.enter_points),
    leave_points: triple(PERCENT_FALLBACK.leave_points),
  }
}

export function emptyRuleDraft(): RuleDraft {
  return draftFromRule(defaultQosRule())
}

export function draftFromRule(rule: QosRule, endpoint = ''): RuleDraft {
  return {
    endpoint,
    bandwidth: tripleText(rule.bandwidth_percent),
    cpu: tripleText(rule.cpu_percent),
    diskPercent: tripleText(rule.disk_percent),
    sustainedNetwork: String(rule.sustained_percent.network),
    sustainedCpu: String(rule.sustained_percent.cpu),
    sustainedDisk: String(rule.sustained_percent.disk),
    enter: tripleText(rule.enter_points),
    leave: tripleText(rule.leave_points),
  }
}

export function validateRuleDraft(draft: RuleDraft, includeEndpoint: boolean): DraftResult {
  const errors: Record<string, string> = {}
  const endpoint = draft.endpoint.trim()
  if (includeEndpoint) {
    const endpointError = validateVmListUrl(draft.endpoint)
    if (endpointError) errors.endpoint = endpointError
  }
  const bandwidth = readPercentTriple(draft.bandwidth, '带宽百分比')
  if (!bandwidth.ok) errors.bandwidth = bandwidth.error
  const cpu = readPercentTriple(draft.cpu, 'CPU 百分比')
  if (!cpu.ok) errors.cpu = cpu.error
  const diskPercent = readPercentTriple(draft.diskPercent, '磁盘百分比')
  if (!diskPercent.ok) errors.diskPercent = diskPercent.error
  const sustained = readSustained(draft)
  if (!sustained.ok) errors.sustained = sustained.error
  const points = readPoints(draft)
  if (!points.ok) errors.points = points.error
  if (Object.keys(errors).length || !bandwidth.ok || !cpu.ok || !diskPercent.ok || !sustained.ok || !points.ok) {
    return { ok: false, errors }
  }
  return {
    ok: true,
    endpoint,
    rule: {
      bandwidth_percent: bandwidth.value,
      cpu_percent: cpu.value,
      disk_percent: diskPercent.value,
      sustained_percent: sustained.value,
      enter_points: points.value.enter,
      leave_points: points.value.leave,
    },
  }
}

export function parseGlobalSettings(data: unknown): Parsed<QosGlobalSettings> {
  if (!isRecord(data)) return { ok: false, error: '规则数据无效' }
  if (typeof data.endpoint !== 'string') return { ok: false, error: '虚拟机清单地址无效' }
  const endpointError = validateVmListUrl(data.endpoint)
  if (endpointError) return { ok: false, error: endpointError }
  const rule = parseRule(data)
  if (!rule.ok) return rule
  if (data.bearer_token_set !== undefined && typeof data.bearer_token_set !== 'boolean')
    return { ok: false, error: '清单令牌状态无效' }
  return { ok: true, value: { ...nodeRuleBody(rule.value), endpoint: data.endpoint.trim(), bearer_token_set: data.bearer_token_set === true } }
}

export function parseNodeRule(data: unknown): Parsed<NodeRuleState> {
  if (!isRecord(data)) return { ok: false, error: '机器规则无效' }
  if (!isHostId(data.host_id)) return { ok: false, error: '机器规则无效' }
  if (data.source !== 'global' && data.source !== 'node') return { ok: false, error: '机器规则来源无效' }
  if (!isRecord(data.rule)) return { ok: false, error: '机器规则无效' }
  const rule = parseRule(data.rule)
  if (!rule.ok) return rule
  return { ok: true, value: { host_id: data.host_id, source: data.source, rule: nodeRuleBody(rule.value) } }
}

export function parseRuleHosts(data: unknown): Parsed<QosRuleHost[]> {
  if (!Array.isArray(data)) return { ok: false, error: '主机列表无效' }
  const hosts: QosRuleHost[] = []
  const seen = new Set<number>()
  for (const item of data) {
    const host = parseRuleHost(item)
    if (!host) return { ok: false, error: '主机记录无效' }
    if (seen.has(host.host_id)) return { ok: false, error: '主机重复' }
    seen.add(host.host_id)
    hosts.push(host)
  }
  return { ok: true, value: hosts }
}

export function resolveHostScope(
  query: string | readonly (string | null)[] | null | undefined,
  hosts: readonly QosRuleHost[],
): HostScope {
  if (query === undefined) return { kind: 'global' }
  if (query === null) return { kind: 'invalid', query: '' }
  if (typeof query !== 'string') {
    const parts = query.filter((item): item is string => typeof item === 'string' && item.trim() !== '')
    return { kind: 'invalid', query: parts.join(',') || '重复' }
  }
  const text = query.trim()
  if (!text || !/^\d+$/.test(text)) return { kind: 'invalid', query: text }
  const id = Number(text)
  if (!Number.isSafeInteger(id) || id <= 0 || id > U32_MAX) return { kind: 'invalid', query: text }
  const host = hosts.find(item => item.host_id === id)
  if (!host?.managed) return { kind: 'invalid', query: text }
  return { kind: 'node', host }
}

export function templatesQuery(scope: 'global' | number): { tab: 'templates'; host?: string } {
  if (scope === 'global') return { tab: 'templates' }
  return { tab: 'templates', host: String(scope) }
}

export function hostOptionLabel(host: QosRuleHost): string {
  return `${host.name}（${host.host}）`
}

export function hostOptionSource(host: QosRuleHost): string {
  return host.rule_source == null ? '已安装' : sourceLabel(host.rule_source)
}

export function sourceLabel(source: 'global' | 'node'): string {
  return source === 'node' ? SOURCE_CUSTOM : SOURCE_INHERITED
}

function parseRule(row: Record<string, unknown>): Parsed<QosRule> {
  const bandwidth = takePercent(row, 'bandwidth_percent', '带宽百分比', PERCENT_FALLBACK.bandwidth_percent)
  if (!bandwidth.ok) return bandwidth
  const cpu = takePercent(row, 'cpu_percent', 'CPU 百分比', PERCENT_FALLBACK.cpu_percent)
  if (!cpu.ok) return cpu
  const diskPercent = takePercent(row, 'disk_percent', '磁盘百分比', PERCENT_FALLBACK.disk_percent)
  if (!diskPercent.ok) return diskPercent
  const sustained = takeSustained(row)
  if (!sustained.ok) return sustained
  const enter = takePoints(row, 'enter_points', PERCENT_FALLBACK.enter_points)
  if (!enter.ok) return enter
  const leave = takePoints(row, 'leave_points', PERCENT_FALLBACK.leave_points)
  if (!leave.ok) return leave
  const pointsError = validatePointPair(enter.value, leave.value)
  if (pointsError) return { ok: false, error: pointsError }
  return {
    ok: true,
    value: {
      bandwidth_percent: bandwidth.value,
      cpu_percent: cpu.value,
      disk_percent: diskPercent.value,
      sustained_percent: sustained.value,
      enter_points: enter.value,
      leave_points: leave.value,
    },
  }
}

function takePercent(row: Record<string, unknown>, key: string, label: string, fallback: readonly [number, number, number]): Parsed<Triple> {
  if (!has(row, key)) return { ok: true, value: triple(fallback) }
  const raw = row[key]
  if (!Array.isArray(raw) || raw.length !== 3 || raw.some(item => typeof item !== 'number')) {
    return { ok: false, error: `${label}须为三个数字` }
  }
  const value: Triple = [raw[0], raw[1], raw[2]]
  const error = validatePercentTriple(value, label)
  return error ? { ok: false, error } : { ok: true, value }
}

function takeSustained(row: Record<string, unknown>): Parsed<QosSustained> {
  if (!has(row, 'sustained_percent')) {
    return { ok: true, value: { ...PERCENT_FALLBACK.sustained_percent } }
  }
  const raw = row.sustained_percent
  if (!isRecord(raw) || typeof raw.network !== 'number' || typeof raw.cpu !== 'number' || typeof raw.disk !== 'number') {
    return { ok: false, error: '持续占用无效' }
  }
  const value = { network: raw.network, cpu: raw.cpu, disk: raw.disk }
  const error = validateSustained(value)
  return error ? { ok: false, error } : { ok: true, value }
}

function takePoints(row: Record<string, unknown>, key: string, fallback: readonly [number, number, number]): Parsed<Triple> {
  if (!has(row, key)) return { ok: true, value: triple(fallback) }
  const raw = row[key]
  if (!Array.isArray(raw) || raw.length !== 3 || raw.some(item => typeof item !== 'number')) {
    return { ok: false, error: '点数须为三个数字' }
  }
  return { ok: true, value: [raw[0], raw[1], raw[2]] }
}

function parseRuleHost(item: unknown): QosRuleHost | null {
  if (!isRecord(item) || !isHostId(item.host_id)) return null
  if (typeof item.name !== 'string' || item.name.trim() === '') return null
  if (typeof item.host !== 'string' || item.host.trim() === '') return null
  if (typeof item.managed !== 'boolean') return null
  if (has(item, 'rule_source') && item.rule_source !== null && item.rule_source !== 'global' && item.rule_source !== 'node') return null
  const ruleSource = item.rule_source === 'global' || item.rule_source === 'node' ? item.rule_source : null
  return { host_id: item.host_id, name: item.name, host: item.host, managed: item.managed, rule_source: ruleSource }
}

function readPercentTriple(parts: readonly string[], label: string): Parsed<Triple> {
  if (parts.length !== 3) return { ok: false, error: `${label}须为三个数字` }
  const nums: number[] = []
  for (const part of parts) {
    const text = part.trim()
    if (!/^\d+(\.\d+)?$/.test(text)) return { ok: false, error: `${label}的每一档都必须是大于 0 的数字` }
    nums.push(Number(text))
  }
  const value: Triple = [nums[0], nums[1], nums[2]]
  const error = validatePercentTriple(value, label)
  return error ? { ok: false, error } : { ok: true, value }
}

function readSustained(draft: RuleDraft): Parsed<QosSustained> {
  const network = readPlainPercent(draft.sustainedNetwork, '网络持续占用')
  if (!network.ok) return network
  const cpu = readPlainPercent(draft.sustainedCpu, 'CPU 持续占用')
  if (!cpu.ok) return cpu
  const disk = readPlainPercent(draft.sustainedDisk, '磁盘持续占用')
  if (!disk.ok) return disk
  const value = { network: network.value, cpu: cpu.value, disk: disk.value }
  const error = validateSustained(value)
  return error ? { ok: false, error } : { ok: true, value }
}

function readPlainPercent(raw: string, label: string): Parsed<number> {
  const text = raw.trim()
  if (!/^\d+(\.\d+)?$/.test(text)) return { ok: false, error: `${label}必须是大于 0 的数字` }
  const value = Number(text)
  if (!(value > 0 && value <= 100)) return { ok: false, error: `${label}须大于 0 且不超过 100` }
  return { ok: true, value }
}

function readPoints(draft: RuleDraft): Parsed<{ enter: Triple; leave: Triple }> {
  const enter = readPointTriple(draft.enter)
  const leave = readPointTriple(draft.leave)
  if (!enter || !leave) return { ok: false, error: '进入点数和离开点数须各为三个数字' }
  const error = validatePointPair(enter, leave)
  return error ? { ok: false, error } : { ok: true, value: { enter, leave } }
}

function readPointTriple(parts: readonly string[]): Triple | null {
  if (parts.length !== 3) return null
  const nums: number[] = []
  for (const part of parts) {
    const text = part.trim()
    if (!/^-?\d+(\.\d+)?$/.test(text)) return null
    nums.push(Number(text))
  }
  return [nums[0], nums[1], nums[2]]
}

function isPointTriple(value: readonly number[]): value is Triple {
  return value.length === 3
    && value.every(n => typeof n === 'number' && Number.isFinite(n) && n >= -20 && n <= 100)
    && value[0] > value[1]
    && value[1] > value[2]
}

function isHostId(value: unknown): value is number {
  return typeof value === 'number' && Number.isInteger(value) && value > 0 && value <= U32_MAX
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === 'object' && !Array.isArray(value)
}

function has(row: Record<string, unknown>, key: string): boolean {
  return Object.prototype.hasOwnProperty.call(row, key)
}

function triple(value: readonly [number, number, number]): Triple {
  return [value[0], value[1], value[2]]
}

function tripleText(value: Triple): string[] {
  return [String(value[0]), String(value[1]), String(value[2])]
}
