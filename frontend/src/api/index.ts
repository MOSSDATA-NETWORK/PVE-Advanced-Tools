import axios from 'axios'
import type { QosSettingsUpdate, QosRule } from '../components/qosRules.ts'
import type { QosResource } from '../components/qos.ts'

export function checkResponses(...responses: ({ ok: boolean; error?: string } | null)[]) {
  for (const response of responses) {
    if (!response?.ok) throw new Error(response?.error || '无法读取数据，请重试')
  }
}

export function requestError(error: unknown): string {
  if (axios.isAxiosError(error) && error.response?.data?.error) return error.response.data.error
  return error instanceof Error ? error.message : '无法读取数据，请重试'
}

const api = axios.create({ baseURL: '/api' })

export const hostsApi = {
  list: () => api.get('/hosts').then(r => r.data),
  get: (id: number) => api.get(`/hosts/${id}`).then(r => r.data),
  create: (data: any) => api.post('/hosts', data).then(r => r.data),
  update: (id: number, data: any) => api.put(`/hosts/${id}`, data).then(r => r.data),
  reorder: (ids: number[]) => api.put('/hosts/reorder', { ids }).then(r => r.data),
  delete: (id: number) => api.delete(`/hosts/${id}`).then(r => r.data),
  test: (id: number) => api.post(`/hosts/${id}/test`).then(r => r.data),
  components: (id: number) => api.get(`/hosts/${id}/components`).then(r => r.data),
  deploy: (id: number) => api.post(`/hosts/${id}/deploy`).then(r => r.data),
}

export const scansApi = {
  list: (limit = 20, offset = 0) => api.get('/scans', { params: { limit, offset } }).then(r => r.data),
  get: (id: number) => api.get(`/scans/${id}`).then(r => r.data),
  create: (hostId?: number, diskFallback = false) =>
    api.post('/scans', { host_id: hostId, disk_fallback: diskFallback }).then(r => r.data),
  stop: (id: number) => api.post(`/scans/${id}/stop`).then(r => r.data),
  resume: (id: number) => api.post(`/scans/${id}/resume`).then(r => r.data),
}

export const schedulesApi = {
  list: () => api.get('/schedules').then(r => r.data),
  create: (data: { host_id: number | null; cron_expr: string; disk_fallback?: boolean }) =>
    api.post('/schedules', data).then(r => r.data),
  update: (id: number, data: { enabled?: boolean; disk_fallback?: boolean }) =>
    api.put(`/schedules/${id}`, data).then(r => r.data),
  delete: (id: number) => api.delete(`/schedules/${id}`).then(r => r.data),
}

export const resultsApi = {
  list: (params?: { host_id?: number; status?: string; limit?: number; offset?: number }) =>
    api.get('/results', { params }).then(r => r.data),
  stats: () => api.get('/results/stats').then(r => r.data),
  history: (id: number) => api.get(`/results/${id}/history`).then(r => r.data),
  diskBatchStatus: () => api.get('/results/disk-scan-batch').then(r => r.data),
  startDiskBatch: (hostId?: number) => api.post('/results/disk-scan-batch', { host_id: hostId ?? null }).then(r => r.data),
  stopDiskBatch: () => api.post('/results/disk-scan-batch/stop').then(r => r.data),
  markFalsePositive: (id: number, tokens: string[] = []) =>
    api.post(`/results/${id}/false-positive`, { tokens }).then(r => r.data),
  listIgnores: () => api.get('/result-ignores').then(r => r.data),
  deleteIgnore: (id: number) => api.delete(`/result-ignores/${id}`).then(r => r.data),
}

export const notificationsApi = {
  list: () => api.get('/notifications').then(r => r.data),
  create: (data: any) => api.post('/notifications', data).then(r => r.data),
  update: (id: number, data: any) => api.put(`/notifications/${id}`, data).then(r => r.data),
  test: () => api.post('/notifications/test').then(r => r.data),
}

export const versionApi = {
  current: () => api.get('/version').then(r => r.data),
  check: () => api.get('/version/check').then(r => r.data),
  changelog: () => api.get('/version/changelog').then(r => r.data),
  update: () => api.post('/version/update').then(r => r.data),
}

export const jobsApi = {
  list: (params?: { host_id?: number; status?: string; limit?: number; offset?: number }) =>
    api.get('/jobs', { params }).then(r => r.data),
  get: (id: number) => api.get(`/jobs/${id}`).then(r => r.data),
  create: (hostId: number, spec: any) => api.post(`/hosts/${hostId}/jobs`, spec).then(r => r.data),
  retry: (id: number) => api.post(`/jobs/${id}/retry`).then(r => r.data),
}

export const auditApi = {
  list: (params?: { limit?: number; offset?: number; action?: string; actor?: string; exclude_system?: boolean }) =>
    api.get('/audit', { params }).then(r => r.data),
}

export const vmsApi = {
  list: (hostId: number) => api.get(`/hosts/${hostId}/vms`).then(r => r.data),
  sync: (hostId: number) => api.post(`/hosts/${hostId}/vms/sync`).then(r => r.data),
  events: (hostId: number) => api.get(`/hosts/${hostId}/vm-events`).then(r => r.data),
}

export const hostkeyApi = {
  scan: (hostId: number) => api.post(`/hosts/${hostId}/hostkey/scan`).then(r => r.data),
  confirm: (hostId: number, fingerprint: string) => api.post(`/hosts/${hostId}/hostkey/confirm`, { fingerprint }).then(r => r.data),
  probe: (hostId: number) => api.post(`/hosts/${hostId}/probe`).then(r => r.data),
}

export const authApi = {
  me: () => api.get('/auth/me').then(r => r.data),
  changePassword: (data: { old_password: string; new_password: string }) => api.post('/auth/password', data).then(r => r.data),
  disableTotp: (password: string) => api.post('/auth/disable-totp', { password }).then(r => r.data),
}

export const teamApi = {
  listUsers: () => api.get('/team/users').then(r => r.data),
  updateRole: (id: number, role: string) => api.put(`/team/users/${id}/role`, { role }).then(r => r.data),
  setEnabled: (id: number, enabled: boolean) => api.put(`/team/users/${id}/enabled`, { enabled }).then(r => r.data),
  resetMfa: (id: number) => api.post(`/team/users/${id}/reset-mfa`).then(r => r.data),
  deleteUser: (id: number) => api.delete(`/team/users/${id}`).then(r => r.data),
  listInvites: () => api.get('/team/invites').then(r => r.data),
  createInvite: (data: { role: string; note?: string; expires_hours?: number }) => api.post('/team/invites', data).then(r => r.data),
  revokeInvite: (id: number) => api.delete(`/team/invites/${id}`).then(r => r.data),
}

export const inviteApi = {
  inspect: (token: string) => api.get(`/invites/${encodeURIComponent(token)}`).then(r => r.data),
  accept: (token: string, data: { username: string; password: string }) =>
    api.post(`/invites/${encodeURIComponent(token)}/accept`, data).then(r => r.data),
}

export const passkeyApi = {
  hasPasskey: (username?: string) => api.post('/passkey/has', username ? { username } : {}).then(r => r.data),
  loginStart: (username?: string) => api.post('/passkey/login/start', username ? { username } : {}).then(r => r.data),
  loginFinish: (username: string, credential: any) => api.post('/passkey/login/finish', { username: username || undefined, credential }).then(r => r.data),
  registerStart: () => api.post('/passkey/register/start').then(r => r.data),
  registerFinish: (credential: any) => api.post('/passkey/register/finish', credential).then(r => r.data),
  delete: () => api.post('/passkey/delete').then(r => r.data),
}

export type NetguardDryRunAction = 'apply' | 'uninstall'
export type NetguardDryRunVerdict = 'ok' | 'warn' | 'conflict' | 'unknown'

export interface NetguardDryRunParsed {
  result: NetguardDryRunVerdict
  hasExplicitResult: boolean
  changes: string[]
  conflicts: string[]
  warns: string[]
  infos: string[]
  raw: string
}

export interface NetguardDryRunHostItem {
  host_id: number
  host: string
  action?: NetguardDryRunAction
  job_id?: number
  status: 'running' | 'done' | 'error'
  jobStatus?: string
  parsed?: NetguardDryRunParsed
  error?: string
}

export function parseNetguardDryRunOutput(rawOutput: string): NetguardDryRunParsed {
  const raw = rawOutput ?? ''
  const changes: string[] = []
  const conflicts: string[] = []
  const warns: string[] = []
  const infos: string[] = []
  let explicitResult: 'ok' | 'warn' | 'conflict' | null = null

  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim()
    if (!trimmed) continue
    const match = trimmed.match(/^(CHANGE|CONFLICT|WARN|INFO|RESULT):\s*(.*)$/)
    if (!match) continue
    const prefix = match[1]
    const content = (match[2] ?? '').trim()

    if (prefix === 'RESULT') {
      const verdict = content.toLowerCase()
      if (verdict === 'ok' || verdict === 'warn' || verdict === 'conflict') {
        explicitResult = verdict
      }
      continue
    }

    if (!content) continue
    if (prefix === 'CHANGE') changes.push(content)
    else if (prefix === 'CONFLICT') conflicts.push(content)
    else if (prefix === 'WARN') warns.push(content)
    else if (prefix === 'INFO') infos.push(content)
  }

  let result: NetguardDryRunVerdict
  if (explicitResult) {
    result = explicitResult
  } else if (conflicts.length > 0) {
    result = 'conflict'
  } else if (warns.length > 0) {
    result = 'warn'
  } else if (changes.length > 0 || infos.length > 0) {
    result = 'ok'
  } else {
    result = 'unknown'
  }

  return {
    result,
    hasExplicitResult: explicitResult !== null,
    changes,
    conflicts,
    warns,
    infos,
    raw,
  }
}

export const netguardApi = {
  listPorts: () => api.get('/netguard/ports').then(r => r.data),
  addPort: (data: any) => api.post('/netguard/ports', data).then(r => r.data),
  delPort: (id: number) => api.delete(`/netguard/ports/${id}`).then(r => r.data),
  togglePort: (id: number) => api.post(`/netguard/ports/${id}/toggle`).then(r => r.data),
  listDomains: () => api.get('/netguard/domains').then(r => r.data),
  addDomain: (data: any) => api.post('/netguard/domains', data).then(r => r.data),
  importDomains: (text: string) => api.post('/netguard/domains/import', { text }).then(r => r.data),
  delDomain: (id: number) => api.delete(`/netguard/domains/${id}`).then(r => r.data),
  toggleDomain: (id: number) => api.post(`/netguard/domains/${id}/toggle`).then(r => r.data),
  getScope: () => api.get('/netguard/scope').then(r => r.data),
  setScope: (host_id: number, enabled: boolean) => api.post('/netguard/scope', { host_id, enabled }).then(r => r.data),
  addWhitelist: (data: any) => api.post('/netguard/whitelist', data).then(r => r.data),
  delWhitelist: (id: number) => api.delete(`/netguard/whitelist/${id}`).then(r => r.data),
  deploy: () => api.post('/netguard/deploy').then(r => r.data),
  dryRun: () => api.post('/netguard/dry-run').then(r => r.data),
  dryRunHost: (hostId: number) => api.post(`/netguard/dry-run/${hostId}`).then(r => r.data),
  detectAll: () => api.post('/netguard/detect').then(r => r.data),
  detectHost: (hostId: number) => api.post(`/netguard/detect/${hostId}`).then(r => r.data),
  logs: (hostId: number) => api.post(`/netguard/logs/${hostId}`).then(r => r.data),
  getLogEnabled: () => api.get('/netguard/log-enabled').then(r => r.data),
  setLogEnabled: (enabled: boolean) => api.post('/netguard/log-enabled', { enabled }).then(r => r.data),
}

export const arpApi = {
  modes: () => api.get('/arp/modes').then(r => r.data),
  detectAll: () => api.post('/arp/detect').then(r => r.data),
  detectHost: (hostId: number) => api.post(`/arp/detect/${hostId}`).then(r => r.data),
  setMode: (hostId: number, mode: string) => api.post(`/arp/mode/${hostId}`, { mode }).then(r => r.data),
  uninstall: (hostId: number) => api.post(`/arp/uninstall/${hostId}`).then(r => r.data),
  sync: (hostId: number) => api.post(`/arp/sync/${hostId}`).then(r => r.data),
  whitelistList: (hostId: number) => api.get(`/arp/whitelist/${hostId}/list`).then(r => r.data),
  whitelistAdd: (host_id: number, vmid: number) => api.post('/arp/whitelist', { host_id, vmid }).then(r => r.data),
  whitelistDel: (id: number) => api.delete(`/arp/whitelist/${id}`).then(r => r.data),
  mapList: (hostId: number) => api.get(`/arp/maps/${hostId}/list`).then(r => r.data),
  mapAdd: (data: any) => api.post('/arp/maps', data).then(r => r.data),
  mapImport: (host_id: number, text: string) => api.post('/arp/maps/import', { host_id, text }).then(r => r.data),
  mapDel: (id: number) => api.delete(`/arp/maps/${id}`).then(r => r.data),
}

export interface QosVmNetState {
  stage: number
  points: number
  limit_mbps: number
  base_mbps: number
}

export interface QosVmCpuState {
  stage: number
  points: number
  limit_cores: number
  base_cores: number
}

export interface QosVmDiskRates {
  mbps_rd: number
  mbps_wr: number
  iops_rd: number
  iops_wr: number
}

export interface QosVmDiskState {
  stage: number
  points: number
  limit: QosVmDiskRates
  base: QosVmDiskRates
}

export interface QosVmStateItem {
  host_id: number
  host_name: string
  vmid: string
  vm_name: string | null
  service_id: number | null
  origin: 'domestic' | 'international' | string
  max_stage: number
  throttled: boolean
  min_points: number
  network: Record<string, QosVmNetState>
  cpu: QosVmCpuState | null
  disk: QosVmDiskState | null
  updated_at: number
  stale: boolean
}

export interface QosVmStatesSummary {
  total_vms: number
  throttled_vms: number
  deducted_vms: number
  stale_vms: number
  latest_reported_at: number | null
}

export interface QosVmStatesData {
  summary: QosVmStatesSummary
  items: QosVmStateItem[]
  total: number
  limit: number
  offset: number
}

export type QosVmStatesFilter = 'all' | 'throttled' | 'deducted'
export type QosVmStatesSort = 'lowest_points' | 'vmid' | 'updated'

export interface QosVmStatesParams {
  host_id?: number
  search?: string
  filter?: QosVmStatesFilter
  sort?: QosVmStatesSort
  limit?: number
  offset?: number
}

export interface QosPolicyItem {
  id: number
  host_id: number
  host_name: string
  vm_uuid: string | null
  vmid: string
  vm_name: string | null
  origin: 'domestic' | 'international' | string
  initial_mbps: number
  net2_mbps: number | null
  enabled: boolean
  cpu_cores: number | null
  mbps_rd: number | null
  mbps_wr: number | null
  iops_rd: number | null
  iops_wr: number | null
}

export interface UpsertQosPolicyPayload {
  host_id: number
  vmid: string
  origin?: 'domestic' | 'international'
  initial_mbps: number
  net2_mbps?: number | null
  enabled: boolean
  cpu_cores?: number | null
  mbps_rd?: number | null
  mbps_wr?: number | null
  iops_rd?: number | null
  iops_wr?: number | null
}

export interface AddQosWhitelistPayload {
  host_id: number
  vmids: string[]
  origin?: 'domestic' | 'international' | null
}

export interface AddQosWhitelistResult {
  host_id: number
  updated: number
  inserted: number
  vmids: string[]
}

export interface DeleteQosPolicyResult {
  id: number
  host_id: number
  vmid: string
  origin: string
}

export const qosApi = {
  settings: () => api.get('/qos/native/settings').then(r => r.data),
  saveSettings: (data: QosSettingsUpdate) =>
    api.put('/qos/native/settings', data).then(r => r.data),
  nodes: () => api.get('/qos/native/nodes').then(r => r.data),
  nativeVmStates: (params?: QosVmStatesParams) =>
    api.get<{ ok: boolean; data?: QosVmStatesData; error?: string }>('/qos/native/vm-states', { params }).then(r => r.data),
  policies: (params?: { host_id?: number; enabled?: boolean }) =>
    api.get<{ ok: boolean; data?: QosPolicyItem[]; error?: string }>('/qos/policies', { params }).then(r => r.data),
  upsertPolicy: (data: UpsertQosPolicyPayload) =>
    api.put<{ ok: boolean; data?: QosPolicyItem; error?: string }>('/qos/policies/item', data).then(r => r.data),
  setPolicyEnabled: (id: number, enabled: boolean) =>
    api.put<{ ok: boolean; data?: QosPolicyItem; error?: string }>(`/qos/policies/${id}/enabled`, { enabled }).then(r => r.data),
  addWhitelist: (data: AddQosWhitelistPayload) =>
    api.post<{ ok: boolean; data?: AddQosWhitelistResult; error?: string }>('/qos/policies/whitelist', data).then(r => r.data),
  deletePolicy: (id: number) =>
    api.delete<{ ok: boolean; data?: DeleteQosPolicyResult; error?: string }>(`/qos/policies/${id}`).then(r => r.data),
  install: (hostId: number, body: { panel_url: string; pve_token?: string }) =>
    api.post(`/qos/native/nodes/${hostId}/install`, body).then(r => r.data),
  setEnabled: (hostId: number, enabled: boolean) =>
    api.post(`/qos/native/nodes/${hostId}/enabled`, { enabled }).then(r => r.data),
  uninstall: (hostId: number) => api.post(`/qos/native/nodes/${hostId}/uninstall`).then(r => r.data),
  nodeRule: (hostId: number) => api.get(`/qos/native/nodes/${hostId}/rule`).then(r => r.data),
  saveNodeRule: (hostId: number, data: QosRule) =>
    api.put(`/qos/native/nodes/${hostId}/rule`, data).then(r => r.data),
  deleteNodeRule: (hostId: number) => api.delete(`/qos/native/nodes/${hostId}/rule`).then(r => r.data),
  setResource: (hostId: number, resource: QosResource, enabled: boolean) =>
    api.put(`/qos/native/nodes/${hostId}/resources/${resource}`, { enabled }).then(r => r.data),
}

export const dashboardApi = {
  overview: () => api.get('/dashboard').then(r => r.data),
}

export const optimizeApi = {
  init: (hostId: number) => api.post(`/optimize/init/${hostId}`).then(r => r.data),
  tune: (hostId: number, items?: string[]) => api.post(`/optimize/tune/${hostId}`, items ? { items } : undefined).then(r => r.data),
  rollback: (hostId: number, component: string) => api.post(`/optimize/rollback/${hostId}`, { component }).then(r => r.data),
}

export const signaturesApi = {
  list: () => api.get('/signatures').then(r => r.data),
  create: (data: any) => api.post('/signatures', data).then(r => r.data),
  toggle: (id: number) => api.post(`/signatures/${id}/toggle`).then(r => r.data),
  del: (id: number) => api.delete(`/signatures/${id}`).then(r => r.data),
  push: (hostId: number) => api.post(`/signatures/push/${hostId}`).then(r => r.data),
  pushBatch: (host_ids: number[]) => api.post('/signatures/push', { host_ids }).then(r => r.data),
}

export const arpStatsApi = {
  list: (hostId: number) => api.get(`/arp/stats/${hostId}`).then(r => r.data),
  collect: (hostId: number) => api.post(`/arp/stats/${hostId}`).then(r => r.data),
}

export const aiApi = {
  getSettings: () => api.get('/ai/settings').then(r => r.data),
  putSettings: (data: any) => api.put('/ai/settings', data).then(r => r.data),
  usage: () => api.get('/ai/usage').then(r => r.data),

  listProviders: () => api.get('/ai/providers').then(r => r.data),
  createGlobalProvider: (data: any) => api.post('/ai/providers/global', data).then(r => r.data),
  updateGlobalProvider: (id: number, data: any) => api.put(`/ai/providers/global/${id}`, data).then(r => r.data),
  deleteGlobalProvider: (id: number) => api.delete(`/ai/providers/global/${id}`).then(r => r.data),
  createPersonalProvider: (data: any) => api.post('/ai/providers/personal', data).then(r => r.data),
  updatePersonalProvider: (id: number, data: any) => api.put(`/ai/providers/personal/${id}`, data).then(r => r.data),
  deletePersonalProvider: (id: number) => api.delete(`/ai/providers/personal/${id}`).then(r => r.data),
  testProvider: (data: any) => api.post('/ai/providers/test', data).then(r => r.data),
  fetchProviderModels: (data: any) => api.post('/ai/providers/models', data, { timeout: 30000 }).then(r => r.data),

  listSkills: () => api.get('/ai/skills').then(r => r.data),
  listSkillFiles: (id: number) => api.get(`/ai/skills/${id}/files`).then(r => r.data),
  importSkillZip: (filename: string, content_base64: string) =>
    api.post('/ai/skills/import', { filename, content_base64 }, { timeout: 60000 }).then(r => r.data),
  importSkillGitHub: (data: { url: string; git_ref?: string; subpath?: string; github_token?: string }) =>
    api.post('/ai/skills/import-github', data, { timeout: 60000 }).then(r => r.data),
  seedBuiltinSkills: () => api.post('/ai/skills/seed-builtin').then(r => r.data),
  toggleSkill: (id: number, enabled: boolean) => api.put(`/ai/skills/${id}/toggle`, { enabled }).then(r => r.data),
  deleteSkill: (id: number) => api.delete(`/ai/skills/${id}`).then(r => r.data),
  classifyScript: (scriptId: number, data: { risk_level: string; allowed_subcommands: string[]; timeout_secs: number }) =>
    api.put(`/ai/skills/scripts/${scriptId}`, data).then(r => r.data),

  listSessions: (include_archived = false) =>
    api.get('/ai/sessions', { params: { include_archived } }).then(r => r.data),
  createSession: (data: any) => api.post('/ai/sessions', data).then(r => r.data),
  getSession: (id: number, after_id = 0) =>
    api.get(`/ai/sessions/${id}`, { params: { after_id } }).then(r => r.data),
  updateSession: (id: number, data: any) => api.put(`/ai/sessions/${id}`, data).then(r => r.data),
  deleteSession: (id: number) => api.delete(`/ai/sessions/${id}`).then(r => r.data),
  sendMessage: (id: number, content?: string, resume = false) =>
    api.post(`/ai/sessions/${id}/messages`, { content, resume }).then(r => r.data),
  stopSession: (id: number) => api.post(`/ai/sessions/${id}/stop`).then(r => r.data),
  getToolOutput: (sessionId: number, outputId: number) =>
    api.get(`/ai/sessions/${sessionId}/outputs/${outputId}`).then(r => r.data),

  listApprovals: (params?: { session_id?: number; status?: string }) =>
    api.get('/ai/approvals', { params }).then(r => r.data),
  decideApproval: (id: number, approve: boolean, note?: string) =>
    api.post(`/ai/approvals/${id}/decide`, { approve, note }).then(r => r.data),

  listRollouts: (session_id?: number) =>
    api.get('/ai/rollouts', { params: session_id ? { session_id } : {} }).then(r => r.data),
  getRollout: (id: number) => api.get(`/ai/rollouts/${id}`).then(r => r.data),
  abortRollout: (id: number) => api.post(`/ai/rollouts/${id}/abort`).then(r => r.data),
}

export type IntegrationScopeRisk = 'read' | 'write' | 'high'

export interface IntegrationScopeDef {
  id: string
  group: string
  label: string
  description: string
  risk: IntegrationScopeRisk
}

export interface IntegrationKeyPreset {
  id: string
  label: string
  description: string
  scopes: string[]
  stop_requires_abuse: boolean
}

export interface IntegrationApiKey {
  id: number
  name: string
  description: string
  key_prefix: string
  scopes: string[]
  allowed_host_ids: number[]
  allowed_vmids: string[]
  allowed_cidrs: string[]
  stop_requires_abuse: boolean
  rate_limit_per_min: number
  enabled: boolean
  expires_at: string | null
  last_used_at: string | null
  last_used_ip: string | null
  created_by: string
  created_at: string | null
  updated_at: string | null
  revoked_at: string | null
}

export interface IntegrationKeysListData {
  keys: IntegrationApiKey[]
  available_scopes: IntegrationScopeDef[]
  presets: IntegrationKeyPreset[]
}

export interface IntegrationKeySecretData {
  key: IntegrationApiKey
  api_key: string
}

export interface CreateIntegrationKeyPayload {
  name: string
  description?: string
  scopes: string[]
  allowed_host_ids?: number[]
  allowed_vmids?: string[]
  allowed_cidrs?: string[]
  stop_requires_abuse?: boolean
  rate_limit_per_min?: number
  expires_in_days?: number | null
}

export interface UpdateIntegrationKeyPayload {
  name?: string
  description?: string
  scopes?: string[]
  allowed_host_ids?: number[]
  allowed_vmids?: string[]
  allowed_cidrs?: string[]
  stop_requires_abuse?: boolean
  rate_limit_per_min?: number
  expires_in_days?: number | null
  enabled?: boolean
  clear_expiry?: boolean
}

export const integrationKeysApi = {
  list: () => api.get<{ ok: boolean; data?: IntegrationKeysListData; error?: string }>('/integration-keys').then(r => r.data),
  create: (data: CreateIntegrationKeyPayload) =>
    api.post<{ ok: boolean; data?: IntegrationKeySecretData; error?: string }>('/integration-keys', data).then(r => r.data),
  update: (id: number, data: UpdateIntegrationKeyPayload) =>
    api.put<{ ok: boolean; data?: IntegrationApiKey; error?: string }>(`/integration-keys/${id}`, data).then(r => r.data),
  rotate: (id: number) =>
    api.post<{ ok: boolean; data?: IntegrationKeySecretData; error?: string }>(`/integration-keys/${id}/rotate`).then(r => r.data),
  revoke: (id: number) =>
    api.delete<{ ok: boolean; data?: IntegrationApiKey; error?: string }>(`/integration-keys/${id}`).then(r => r.data),
}
