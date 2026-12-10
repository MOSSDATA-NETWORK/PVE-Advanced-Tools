/** QoS panel rules. Values are targets, not measured throughput. */

export const CPU_STAGE_PERCENT = [80, 40, 20] as const
export const DISK_STAGE_PERCENT = [40, 20, 10] as const
export const HEARTBEAT_WINDOW_SEC = 120

const ENDPOINT_MAX_CHARS = 2048

export const INSTALL_JOB_STATUSES = [
  'queued',
  'running',
  'succeeded',
  'failed',
  'rolled_back',
  'abandoned',
  'rollback_failed',
] as const

export type InstallJobStatus = typeof INSTALL_JOB_STATUSES[number]

export interface NodeInstallation {
  job_id: number
  panel_url?: string | null
  status: InstallJobStatus
  step: string | null
  error: string | null
  confirmed: boolean
  sent: boolean
}

export const SERVICE_ACTIONS = ['start', 'stop', 'uninstall'] as const
export type ServiceAction = typeof SERVICE_ACTIONS[number]

/** Latest start, stop, or uninstall job for one host. Absent on older node payloads. */
export interface ServiceOperation {
  job_id: number
  action: ServiceAction
  status: InstallJobStatus
  step: string | null
  error: string | null
  /** Older daemon cannot prove it restored limits, so it stopped before changing them. */
  upgrade_required?: boolean
}

export interface QosNode {
  host_id: number
  name: string
  host: string
  confirmed: boolean
  paired: boolean
  enabled: boolean
  /** Prior install, or true as soon as a new install job succeeds. */
  managed: boolean
  rule_source: 'global' | 'node'
  legacy_running: boolean | null
  ready: boolean
  last_seen: number | null
  ssh_available: boolean
  installation: NodeInstallation | null
  service_operation: ServiceOperation | null
  resources: QosResources
}

export const QOS_RESOURCES = ['net', 'cpu', 'disk'] as const
export type QosResource = typeof QOS_RESOURCES[number]

export interface QosResources {
  net: boolean
  cpu: boolean
  disk: boolean
}

export const RESOURCE_LABEL: Record<QosResource, string> = {
  net: '网络',
  cpu: 'CPU',
  disk: '磁盘',
}

export const RESOURCE_SAVED_NOTE = '已保存，下次签到后生效'
export const RESOURCE_PAUSED_HINT = '服务关闭时也会保存，启动后下次签到生效。'

export interface ResourceFieldState {
  shown: boolean
  saved: boolean
  generation: number
  inflight: number | null
  error: string
  note: string
}

export type ResourceRowState = Record<QosResource, ResourceFieldState>

export function resourceToggleError(resource: QosResource, message: string): string {
  const detail = message.trim() || '没有写到面板'
  return `${RESOURCE_LABEL[resource]}未保存：${detail}。请重试`
}

function retainResourceField(seen: ResourceFieldState | undefined, now: ResourceFieldState | undefined): boolean {
  if (!now) return false
  if (now.inflight != null || seen?.inflight != null) return true
  return now.generation > (seen?.generation ?? 0)
}

/** Merge one host. `seen` is the row when the list read started; `current` is the row now. */
export function resourceRowFromServer(
  mask: QosResources,
  current: ResourceRowState | null,
  seen: ResourceRowState | null = current,
): ResourceRowState {
  const next = {} as ResourceRowState
  for (const key of QOS_RESOURCES) {
    const now = current?.[key]
    const atRead = seen?.[key]
    if (retainResourceField(atRead, now) && now) {
      next[key] = { ...now }
      continue
    }
    const echoed = now != null && now.shown === mask[key]
    next[key] = {
      shown: mask[key],
      saved: mask[key],
      generation: now?.generation ?? 0,
      inflight: null,
      error: echoed && now ? now.error : '',
      note: echoed && now ? now.note : '',
    }
  }
  return next
}

export function syncResourceRows(
  nodes: readonly Pick<QosNode, 'host_id' | 'managed' | 'resources'>[],
  atRead: ReadonlyMap<number, ResourceRowState>,
  current: ReadonlyMap<number, ResourceRowState> = atRead,
): Map<number, ResourceRowState> {
  const next = new Map<number, ResourceRowState>()
  for (const node of nodes) {
    if (!node.managed) continue
    next.set(node.host_id, resourceRowFromServer(
      node.resources,
      current.get(node.host_id) ?? null,
      atRead.get(node.host_id) ?? null,
    ))
  }
  return next
}

/** Flip one resource. A resource that is already saving does not start another request. */
export function beginResourceToggle(row: ResourceRowState, resource: QosResource, requestId?: number):
  { row: ResourceRowState; generation: number; enabled: boolean } | null {
  const field = row[resource]
  if (field.inflight != null) return null
  const generation = requestId ?? field.generation + 1
  if (!Number.isInteger(generation) || generation <= 0) return null
  if (field.generation > 0 && generation <= field.generation) return null
  const enabled = !field.shown
  return {
    generation,
    enabled,
    row: {
      ...row,
      [resource]: {
        ...field,
        shown: enabled,
        generation,
        inflight: generation,
        error: '',
        note: '',
      },
    },
  }
}

/** Apply the open request for one resource. A late or duplicate response does not change it or its siblings. */
export function settleResourceToggle(
  row: ResourceRowState,
  resource: QosResource,
  generation: number,
  result: { ok: true; value: boolean } | { ok: false; error: string },
): ResourceRowState {
  const field = row[resource]
  if (field.inflight !== generation) return row
  if (!result.ok) {
    return {
      ...row,
      [resource]: { ...field, shown: field.saved, inflight: null, error: result.error, note: '' },
    }
  }
  return {
    ...row,
    [resource]: {
      ...field,
      shown: result.value,
      saved: result.value,
      inflight: null,
      error: '',
      note: RESOURCE_SAVED_NOTE,
    },
  }
}

export type Parsed<T> = { ok: true; value: T } | { ok: false; error: string }

export function isLoopbackHost(hostname: string): boolean {
  const bare = hostname.replace(/^\[|\]$/g, '').toLowerCase()
  if (bare === 'localhost' || bare === '::1') return true
  const parts = /^127\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(bare)
  if (!parts) return false
  return parts.slice(1).every(part => Number(part) <= 255)
}

/** Blank is idle. HTTPS is allowed. HTTP only on this machine's loopback. */
export function validateEndpoint(raw: string): string | null {
  const value = raw.trim()
  if (!value) return null
  if (value.length > ENDPOINT_MAX_CHARS) return '接入地址不能超过 2048 个字符'
  let url: URL
  try {
    url = new URL(value)
  } catch {
    return '接入地址必须是完整的 URL'
  }
  if (url.username !== '' || url.password !== '') return '接入地址不能包含账号或密码'
  if (url.hash !== '') return '接入地址不能包含片段'
  if (url.protocol === 'https:') return null
  if (url.protocol === 'http:') {
    return isLoopbackHost(url.hostname) ? null : 'HTTP 只允许本机回环地址'
  }
  return '只允许 HTTPS，或本机回环上的 HTTP'
}

/** Blank is not a panel origin. HTTPS is allowed. HTTP only on loopback. */
export function validatePanelOrigin(raw: string): string | null {
  const value = raw.trim()
  if (!value) return '请填写节点能访问的面板地址'
  const error = validateEndpoint(value)
  if (error) return error
  const url = new URL(value)
  return url.href === url.origin + '/' ? null : '面板地址不能包含路径、查询参数或片段'
}

export function buildInstallRequest(panelUrl: string, token: string):
  | { ok: true; body: { panel_url: string; pve_token?: string } }
  | { ok: false; field: 'panel_url' | 'pve_token'; error: string } {
  const error = validatePanelOrigin(panelUrl)
  if (error) return { ok: false, field: 'panel_url', error }
  const panel_url = new URL(panelUrl.trim()).origin
  if (!token.trim()) return { ok: true, body: { panel_url } }
  const pveToken = token.trim().replace(/^PVEAPIToken=/, '')
  if (pveToken.length > 512 || /[^\x21-\x7e]/.test(pveToken) || !/^[^@!=]+@[^@!=]+![^@!=]+=[^@!]+$/.test(pveToken)) {
    return { ok: false, field: 'pve_token', error: 'PVE API 令牌格式应为 user@realm!name=secret' }
  }
  return { ok: true, body: { panel_url, pve_token: pveToken } }
}

export function seenWithin(lastSeen: number | null, nowSec: number, windowSec: number): boolean {
  if (lastSeen == null || !Number.isFinite(lastSeen) || !Number.isFinite(nowSec)) return false
  const age = nowSec - lastSeen
  return age <= windowSec && age >= -windowSec
}

export type SwitchControl = 'switch' | 'resume' | 'pause'

/** enabled is running. managed and not enabled is pause. */
export function switchControl(node: Pick<QosNode, 'enabled' | 'managed'>): SwitchControl {
  if (node.enabled) return 'pause'
  if (node.managed) return 'resume'
  return 'switch'
}

export function switchStatusLabel(node: Pick<QosNode, 'enabled' | 'managed'>): string {
  if (node.enabled) return '已启用'
  if (node.managed) return '已暂停'
  return '未启用'
}

export function switchActionLabel(node: Pick<QosNode, 'enabled' | 'managed'>): string {
  const control = switchControl(node)
  if (control === 'pause') return '暂停 QoS'
  if (control === 'resume') return '恢复 QoS'
  return '启用 QoS'
}

export const VM_LIST_ADDRESS_LABEL = '监控 VM 列表地址'

export function ruleSourceLabel(source: QosNode['rule_source']): string {
  return source === 'node' ? '机器规则' : '全局规则'
}

/** A heartbeat during an install that was sent but not yet authenticated belongs to the previous agent. */
export function heartbeatCounts(
  node: Pick<QosNode, 'last_seen' | 'installation'>,
  nowSec: number,
): boolean {
  if (!seenWithin(node.last_seen, nowSec, HEARTBEAT_WINDOW_SEC)) return false
  if (node.installation?.sent && !node.installation.confirmed) return false
  return true
}

export type HostPhase = 'enabled' | 'paused' | 'queued' | 'installing' | 'failed' | 'fresh'

export type HostAction = 'install' | 'repair' | 'pause' | 'resume' | 'inspect' | 'progress'

export interface HostPresentation {
  phase: HostPhase
  state: string
  reason: string
  action: HostAction | null
  actionLabel: string | null
  repair: boolean
  /** Failed install can edit the panel address. */
  fixOrigin: boolean
  jobId: number | null
  poll: boolean
  checkin: 'stamp' | 'never' | 'not-this-install'
}

export interface HostCheck {
  ok: boolean
  text: string
  hostId?: number
}

const TERMINAL_INSTALL = new Set<InstallJobStatus>(['failed', 'rolled_back', 'abandoned', 'rollback_failed'])

function hasConfirmedStop(node: QosNode): boolean {
  const op = node.service_operation
  return !node.enabled && op?.action === 'stop' && op.status === 'succeeded'
}

function checkinOf(node: QosNode): HostPresentation['checkin'] {
  if (node.installation?.sent && !node.installation.confirmed) return 'not-this-install'
  if (node.last_seen == null) return 'never'
  return 'stamp'
}

function failureReason(installation: NodeInstallation): string {
  const detail = installation.error?.trim()
  if (detail) return detail
  if (installation.status === 'rolled_back') return '已回滚'
  if (installation.status === 'abandoned') return '已放弃'
  if (installation.status === 'rollback_failed') return '回滚未完成'
  return '没有完成'
}

function present(
  node: QosNode,
  fields: Omit<HostPresentation, 'jobId' | 'checkin' | 'fixOrigin'> & { jobId?: number | null; fixOrigin?: boolean },
): HostPresentation {
  return {
    jobId: fields.jobId ?? null,
    checkin: checkinOf(node),
    fixOrigin: fields.fixOrigin ?? false,
    phase: fields.phase,
    state: fields.state,
    reason: fields.reason,
    action: fields.action,
    actionLabel: fields.actionLabel,
    repair: fields.repair,
    poll: fields.poll,
  }
}

export interface InstallEligibility {
  selectable: boolean
  reason: string
}

/** Selection only. A failed install can still be repaired inline when this returns false. */
export function installEligibility(node: QosNode): InstallEligibility {
  const status = node.installation?.status
  if (status === 'queued' || status === 'running') return { selectable: false, reason: '安装进行中' }
  if (node.managed || node.enabled || status === 'succeeded') return { selectable: false, reason: '已经接入' }
  if (!node.ssh_available) return { selectable: false, reason: '未保存 SSH 凭据' }
  if (!node.confirmed) return { selectable: false, reason: 'SSH 指纹未确认' }
  return { selectable: true, reason: '' }
}

/** Installed host whose current service job cannot restore limits until the node program is updated. */
export function nodeProgramUpdate(node: QosNode): boolean {
  return node.service_operation?.upgrade_required === true && installedHost(node)
}

export function repairAllowed(node: QosNode): { ok: boolean; reason: string } {
  const status = node.installation?.status
  if (status === 'queued' || status === 'running') return { ok: false, reason: '安装进行中' }
  if (node.service_operation?.upgrade_required === true && installedHost(node)) {
    if (serviceOperationPending(node.service_operation)) return { ok: false, reason: '操作进行中' }
    if (!node.ssh_available) return { ok: false, reason: '未保存 SSH 凭据' }
    if (!node.confirmed) return { ok: false, reason: 'SSH 指纹未确认' }
    return { ok: true, reason: '' }
  }
  if (!status || !TERMINAL_INSTALL.has(status)) return { ok: false, reason: '这次安装没有失败' }
  if (!node.ssh_available) return { ok: false, reason: '未保存 SSH 凭据' }
  if (!node.confirmed) return { ok: false, reason: 'SSH 指纹未确认' }
  return { ok: true, reason: '' }
}

/** Shown under 已启用 or 已暂停. None of these block pause or resume. */
export function operationalReasons(node: QosNode, endpoint: string | null, nowSec: number): string[] {
  const reasons: string[] = []
  if (endpoint === '') reasons.push(`${VM_LIST_ADDRESS_LABEL}为空，暂不执行限额`)
  else if (endpoint === null) reasons.push(`暂时无法确认${VM_LIST_ADDRESS_LABEL}`)
  else {
    const endpointError = validateEndpoint(endpoint)
    if (endpointError) reasons.push(endpointError)
  }
  if (!hasConfirmedStop(node)) {
    if (node.installation?.sent && !node.installation.confirmed) reasons.push('尚未收到这次签到')
    else if (node.last_seen == null || !node.paired) reasons.push('尚未收到首次签到')
    else if (!seenWithin(node.last_seen, nowSec, HEARTBEAT_WINDOW_SEC)) reasons.push('签到已中断')
    if (!node.ready) reasons.push('服务未就绪')
  }
  if (node.legacy_running === true) reasons.push('旧限速器仍在运行')
  else if (node.legacy_running === null) reasons.push('旧限速器未确认')
  return reasons
}

export function defaultPanelUrl(node: Pick<QosNode, 'installation'>, origin: string): string {
  const saved = node.installation?.panel_url?.trim()
  return saved ? saved : origin
}

export function pruneInstallDrafts<T>(drafts: ReadonlyMap<number, T>, selectedIds: readonly number[]): Map<number, T> {
  const keep = new Set(selectedIds)
  const next = new Map<number, T>()
  for (const [id, value] of drafts) {
    if (keep.has(id)) next.set(id, value)
  }
  return next
}

export interface InstallTargetDecision {
  hostId: number
  name: string
  address: string
  submit: boolean
  reason: string
}

/** One decision per id, in request order. Missing and ineligible hosts are not submitted. */
export function classifyInstallTargets(nodes: readonly QosNode[], ids: readonly number[]): InstallTargetDecision[] {
  const byId = new Map(nodes.map(node => [node.host_id, node]))
  const seen = new Set<number>()
  const decisions: InstallTargetDecision[] = []
  for (const id of ids) {
    if (seen.has(id)) continue
    seen.add(id)
    const node = byId.get(id)
    if (!node) {
      decisions.push({ hostId: id, name: '', address: '', submit: false, reason: '主机已不在列表中' })
      continue
    }
    const eligibility = installEligibility(node)
    decisions.push({
      hostId: node.host_id,
      name: node.name,
      address: node.host,
      submit: eligibility.selectable,
      reason: eligibility.selectable ? '' : eligibility.reason,
    })
  }
  return decisions
}

const OPEN_SERVICE = new Set<InstallJobStatus>(['queued', 'running'])
const FAILED_SERVICE = new Set<InstallJobStatus>(['failed', 'rolled_back', 'abandoned', 'rollback_failed'])

export function serviceOperationPending(op: ServiceOperation | null | undefined): boolean {
  return op != null && OPEN_SERVICE.has(op.status)
}

export function serviceOperationFailed(op: ServiceOperation | null | undefined): boolean {
  return op != null && FAILED_SERVICE.has(op.status)
}

/** Installed host. A historical failed repair does not remove it; only a queued or running install does. */
export function installedHost(node: QosNode): boolean {
  const status = node.installation?.status
  if (status === 'queued' || status === 'running') return false
  return node.managed || node.enabled || status === 'succeeded'
}

export const VERIFY_STOP_LABEL = '核实停止'
export const CONFIRM_UNINSTALL_LABEL = '确认卸载'
export const UNINSTALL_EFFECT_TEXT = '将恢复这台主机由 QoS 管理的网络、CPU 和磁盘限额，然后停止并移除 QoS 服务。这台机器的规则和历史会保留。'

/** Confirmed physical stop, old logical pause, last confirmed state, or unknown after a failed remote result. */
export function serviceStatusLabel(node: QosNode): string {
  const op = node.service_operation
  if (serviceOperationFailed(op)) return '未知'
  if (hasConfirmedStop(node)) return '已停止'
  if (node.enabled || (!node.managed && node.installation?.status === 'succeeded')) return '已启用'
  return '已暂停'
}

export function serviceVerb(action: ServiceAction): string {
  if (action === 'start') return '启动'
  if (action === 'stop') return '停止'
  return '卸载'
}

export function serviceRetryLabel(action: ServiceAction): string {
  return `重试${serviceVerb(action)}`
}

export function serviceSwitchName(node: Pick<QosNode, 'name' | 'host_id'>): string {
  return `${node.name}（#${node.host_id}）的 QoS 服务`
}

/** Job text only. A finished job is not a completed host state. */
export function serviceProgress(node: QosNode): string {
  const op = node.service_operation
  if (!op) return ''
  const verb = serviceVerb(op.action)
  if (op.status === 'queued') return op.step ? `${verb}排队中：${op.step}` : `${verb}排队中`
  if (op.status === 'running') {
    return op.step ? `${verb}服务 · ${op.step}` : `正在${verb}服务`
  }
  if (serviceOperationFailed(op)) {
    const detail = op.error?.trim()
    return detail ? `${verb}的远端结果尚未确认：${detail}` : `${verb}的远端结果尚未确认`
  }
  if (op.status === 'succeeded') {
    const verified = (op.action === 'start' && node.enabled)
      || (op.action === 'stop' && !node.enabled)
      || (op.action === 'uninstall' && !installedHost(node))
    if (verified) return ''
    return `${verb}的任务已结束，节点状态尚未核对为完成`
  }
  return ''
}

export interface ServiceControls {
  checked: boolean
  switchName: string
  pending: boolean
  /** What the switch submits. Empty while a service job is still open. */
  toggle: 'start' | 'stop' | null
  /** Explicit stop when this host has no confirmed stop, or the process is still ready. */
  verifyStop: boolean
  /** Explicit start after a failed stop or uninstall while the switch still shows on. */
  resumeStart: boolean
  uninstall: boolean
  retry: ServiceAction | null
  progress: string
  failed: boolean
  jobId: number | null
  statusLabel: string
}

/** Drop a retry that repeats the switch, the explicit start, or the uninstall button. */
export function visibleServiceRetry(
  action: ServiceAction | null,
  controls: Pick<ServiceControls, 'toggle' | 'resumeStart' | 'uninstall'>,
): ServiceAction | null {
  if (action == null) return null
  if (action === 'stop' && controls.toggle === 'stop') return null
  if (action === 'start' && (controls.toggle === 'start' || controls.resumeStart)) return null
  if (action === 'uninstall' && controls.uninstall) return null
  return action
}

export function describeService(node: QosNode): ServiceControls | null {
  if (!installedHost(node)) return null
  const op = node.service_operation
  const pending = serviceOperationPending(op)
  const failed = serviceOperationFailed(op)
  const failedStop = failed && op?.action === 'stop'
  const failedUninstall = failed && op?.action === 'uninstall'
  const confirmedStop = op?.action === 'stop' && op.status === 'succeeded' && !node.enabled
  const needsStopCheck = !node.enabled && (!confirmedStop || node.ready)
  const toggle = pending ? null : (node.enabled ? 'stop' : 'start')
  const resumeStart = !pending && (failedStop || failedUninstall) && node.enabled
  const uninstall = !pending
  return {
    checked: node.enabled,
    switchName: serviceSwitchName(node),
    pending,
    toggle,
    verifyStop: !pending && needsStopCheck && !failedStop,
    resumeStart,
    uninstall,
    retry: visibleServiceRetry(failed && op ? op.action : null, { toggle, resumeStart, uninstall }),
    progress: serviceProgress(node),
    failed,
    jobId: op?.job_id ?? null,
    statusLabel: serviceStatusLabel(node),
  }
}

export interface TrackedService {
  hostId: number
  jobId: number
}

/** Keep reading until the submitted job is visible and no longer queued or running. */
export function trackedServiceOpen(tracked: readonly TrackedService[], nodes: readonly QosNode[]): boolean {
  for (const item of tracked) {
    const node = nodes.find(entry => entry.host_id === item.hostId)
    if (!node) continue
    if (node.installation && node.installation.job_id > item.jobId) continue
    const op = node.service_operation
    if (!op || op.job_id < item.jobId) return true
    if (op.job_id === item.jobId && serviceOperationPending(op)) return true
  }
  return false
}

/** Success enables immediately. An empty VM list only suppresses enforcement. */
export function describeHost(node: QosNode, endpoint: string | null, nowSec: number): HostPresentation {
  const installation = node.installation
  const jobId = installation?.job_id ?? null

  if (installation?.status === 'queued') {
    return present(node, {
      phase: 'queued',
      state: '排队中',
      reason: installation.step ?? '',
      action: 'progress',
      actionLabel: '查看进度',
      repair: false,
      jobId,
      poll: true,
    })
  }

  if (installation?.status === 'running') {
    return present(node, {
      phase: 'installing',
      state: '安装中',
      reason: installation.step ?? '',
      action: 'progress',
      actionLabel: '查看进度',
      repair: false,
      jobId,
      poll: true,
    })
  }

  if (installation && TERMINAL_INSTALL.has(installation.status) && !node.enabled) {
    const repair = repairAllowed(node)
    return present(node, {
      phase: 'failed',
      state: '安装失败',
      reason: repair.ok ? failureReason(installation) : repair.reason,
      action: repair.ok ? 'repair' : 'inspect',
      actionLabel: repair.ok ? '修复安装' : '查看',
      repair: repair.ok,
      fixOrigin: repair.ok,
      jobId,
      poll: false,
    })
  }

  if (node.managed || node.enabled || installation?.status === 'succeeded') {
    const reason = operationalReasons(node, endpoint, nowSec).join('；')
    const paused = node.managed && !node.enabled
    const poll = serviceOperationPending(node.service_operation)
    const state = serviceStatusLabel(node)
    const phase = paused ? 'paused' : 'enabled'
    if (nodeProgramUpdate(node)) {
      const update = repairAllowed(node)
      return present(node, {
        phase,
        state,
        reason: update.ok ? reason : [reason, update.reason].filter(Boolean).join('；'),
        action: update.ok ? 'repair' : 'inspect',
        actionLabel: update.ok ? '更新节点程序' : '查看',
        repair: update.ok,
        fixOrigin: update.ok,
        jobId,
        poll,
      })
    }
    if (paused) {
      return present(node, {
        phase,
        state,
        reason,
        action: 'resume',
        actionLabel: '恢复 QoS',
        repair: false,
        jobId,
        poll,
      })
    }
    return present(node, {
      phase,
      state,
      reason,
      action: 'pause',
      actionLabel: '暂停 QoS',
      repair: false,
      jobId,
      poll,
    })
  }

  const eligibility = installEligibility(node)
  const removed = node.service_operation?.action === 'uninstall' && node.service_operation.status === 'succeeded'
    ? node.service_operation : null
  if (!eligibility.selectable) {
    return present(node, {
      phase: 'fresh',
      state: removed ? '已卸载' : '不可安装',
      reason: eligibility.reason,
      action: 'inspect',
      actionLabel: '查看',
      repair: false,
      jobId: removed?.job_id,
      poll: false,
    })
  }

  return present(node, {
    phase: 'fresh',
    state: removed ? '已卸载' : '未启用',
    reason: node.paired ? '已有登记，选择后才会安装' : '',
    action: 'install',
    actionLabel: '启用 QoS',
    repair: false,
    jobId: removed?.job_id,
    poll: false,
  })
}

export type HostTone = 'ok' | 'warn' | 'bad' | 'busy' | 'idle'

/** One status colour per host row: red needs a fix, amber runs with issues, blue has a job in flight. */
export function hostTone(
  view: Pick<HostPresentation, 'phase' | 'reason'>,
  service: Pick<ServiceControls, 'failed' | 'pending'> | null,
): HostTone {
  if (view.phase === 'failed' || service?.failed) return 'bad'
  if (view.phase === 'queued' || view.phase === 'installing' || service?.pending) return 'busy'
  if (view.phase === 'enabled') return view.reason ? 'warn' : 'ok'
  return 'idle'
}

export function receiptTone(state: TrackedInstallState): HostTone {
  if (state === 'ok') return 'ok'
  if (state === 'error') return 'bad'
  if (state === 'paused' || state === 'skipped') return 'idle'
  return 'busy'
}

export function toneSummary(tones: readonly HostTone[]): string {
  if (!tones.length) return ''
  const count = (...wanted: HostTone[]) => tones.filter(tone => wanted.includes(tone)).length
  const parts: string[] = []
  const add = (n: number, label: string) => { if (n) parts.push(`${n} 台${label}`) }
  add(count('ok'), '生效')
  add(count('busy'), '处理中')
  add(count('bad', 'warn'), '需要处理')
  add(count('idle'), '未生效')
  return `共 ${tones.length} 台：${parts.join('，')}`
}

export function hostChecks(node: QosNode, endpoint: string | null, nowSec: number): HostCheck[] {
  const checks: HostCheck[] = []
  checks.push(node.ssh_available
    ? { ok: true, text: '已保存 SSH 凭据' }
    : { ok: false, text: '前往主机详情配置 SSH 连接', hostId: node.host_id })
  checks.push(node.confirmed
    ? { ok: true, text: '指纹已确认' }
    : { ok: false, text: '前往主机详情确认 SSH 指纹', hostId: node.host_id })
  if (node.installation?.sent && !node.installation.confirmed) checks.push({ ok: false, text: '这次还没有签到' })
  else if (node.last_seen == null || !node.paired) checks.push({ ok: false, text: '还没有签到' })
  else if (!seenWithin(node.last_seen, nowSec, HEARTBEAT_WINDOW_SEC)) checks.push({ ok: false, text: '签到已中断' })
  else checks.push({ ok: true, text: '最近已签到' })
  checks.push({ ok: node.ready, text: node.ready ? '服务就绪' : '服务未就绪' })
  checks.push(node.legacy_running === false
    ? { ok: true, text: '旧限速器已停止' }
    : { ok: false, text: node.legacy_running === true ? '请先停下旧限速器' : '旧限速器未确认' })
  const endpointOk = !!endpoint?.trim() && !validateEndpoint(endpoint)
  checks.push({
    ok: endpointOk,
    text: endpointOk ? `${VM_LIST_ADDRESS_LABEL}已配置` : endpoint === '' ? `${VM_LIST_ADDRESS_LABEL}还没填写` : `${VM_LIST_ADDRESS_LABEL}未确认`,
  })
  return checks
}

export function readEndpoint(data: unknown): string | null {
  if (!data || typeof data !== 'object') return null
  const endpoint = (data as { endpoint?: unknown }).endpoint
  return typeof endpoint === 'string' ? endpoint : null
}

function blankToNull(value: string): string | null {
  const text = value.trim()
  return text ? text : null
}

function parseInstallation(value: unknown): NodeInstallation | null | undefined {
  if (value === null) return null
  if (!value || typeof value !== 'object') return undefined
  const row = value as Record<string, unknown>
  if (typeof row.job_id !== 'number' || !Number.isInteger(row.job_id) || row.job_id <= 0) return undefined
  if (typeof row.status !== 'string' || !INSTALL_JOB_STATUSES.includes(row.status as InstallJobStatus)) return undefined
  if (!(row.step === null || typeof row.step === 'string')) return undefined
  if (!(row.error === null || typeof row.error === 'string')) return undefined
  if (typeof row.confirmed !== 'boolean' || typeof row.sent !== 'boolean') return undefined
  return {
    job_id: row.job_id,
    status: row.status as InstallJobStatus,
    panel_url: typeof row.panel_url === 'string' ? row.panel_url : null,
    step: typeof row.step === 'string' ? blankToNull(row.step) : null,
    error: typeof row.error === 'string' ? blankToNull(row.error) : null,
    confirmed: row.confirmed,
    sent: row.sent,
  }
}

function parseNode(item: unknown): QosNode | null {
  if (!item || typeof item !== 'object') return null
  const row = item as Record<string, unknown>
  if (typeof row.host_id !== 'number' || !Number.isInteger(row.host_id) || row.host_id <= 0) return null
  if (typeof row.name !== 'string' || typeof row.host !== 'string') return null
  if (typeof row.confirmed !== 'boolean' || typeof row.paired !== 'boolean') return null
  if (typeof row.enabled !== 'boolean' || typeof row.ready !== 'boolean') return null
  if (!(row.legacy_running === null || typeof row.legacy_running === 'boolean')) return null
  if (!(row.last_seen === null || (typeof row.last_seen === 'number' && Number.isFinite(row.last_seen)))) return null
  if (typeof row.ssh_available !== 'boolean') return null
  if (typeof row.managed !== 'boolean') return null
  if (row.rule_source !== 'global' && row.rule_source !== 'node') return null
  const installation = parseInstallation(row.installation)
  if (installation === undefined) return null
  const service = parseServiceOperation(row)
  if (service === undefined) return null
  const resources = readResources(row.resources)
  if (!resources) return null
  return {
    host_id: row.host_id,
    name: row.name,
    host: row.host,
    confirmed: row.confirmed,
    paired: row.paired,
    enabled: row.enabled,
    legacy_running: row.legacy_running,
    ready: row.ready,
    last_seen: row.last_seen,
    ssh_available: row.ssh_available,
    managed: row.managed,
    rule_source: row.rule_source,
    installation,
    service_operation: service,
    resources,
  }
}

function readResources(value: unknown): QosResources | null {
  if (!value || typeof value !== 'object') return null
  const row = value as Record<string, unknown>
  if (typeof row.net !== 'boolean' || typeof row.cpu !== 'boolean' || typeof row.disk !== 'boolean') return null
  return { net: row.net, cpu: row.cpu, disk: row.disk }
}

export function parseResourceUpdate(data: unknown): Parsed<QosResources> {
  if (!data || typeof data !== 'object') return { ok: false, error: '资源开关结果无效' }
  const resources = readResources((data as { resources?: unknown }).resources)
  if (!resources) return { ok: false, error: '资源开关结果无效' }
  return { ok: true, value: resources }
}

function parseServiceOperation(row: Record<string, unknown>): ServiceOperation | null | undefined {
  if (!('service_operation' in row) || row.service_operation === null) return null
  const value = row.service_operation
  if (!value || typeof value !== 'object') return undefined
  const op = value as Record<string, unknown>
  if (typeof op.job_id !== 'number' || !Number.isInteger(op.job_id) || op.job_id <= 0) return undefined
  if (op.action !== 'start' && op.action !== 'stop' && op.action !== 'uninstall') return undefined
  if (typeof op.status !== 'string' || !INSTALL_JOB_STATUSES.includes(op.status as InstallJobStatus)) return undefined
  if (!(op.step === null || typeof op.step === 'string')) return undefined
  if (!(op.error === null || typeof op.error === 'string')) return undefined
  if ('upgrade_required' in op && op.upgrade_required != null && typeof op.upgrade_required !== 'boolean') return undefined
  const parsed: ServiceOperation = {
    job_id: op.job_id,
    action: op.action,
    status: op.status as InstallJobStatus,
    step: typeof op.step === 'string' ? blankToNull(op.step) : null,
    error: typeof op.error === 'string' ? blankToNull(op.error) : null,
  }
  if (op.upgrade_required === true) parsed.upgrade_required = true
  return parsed
}

export type TrackedInstallState = 'pending' | 'submitted' | 'queued' | 'running' | 'ok' | 'paused' | 'error' | 'skipped'

/** Read-only gap between progress GETs. Not an install or any other mutation. */
export const PROGRESS_POLL_MS = 4000

const OPEN_TRACKED = new Set<TrackedInstallState>(['submitted', 'queued', 'running'])

export interface TrackedInstall {
  hostId: number
  name: string
  address: string
  state: TrackedInstallState
  jobId: number | null
  detail: string
}

/** A signed job receipt is not success. Only the same job on an enabled host is 已启用. */
export function reconcileTrackedInstall(receipt: TrackedInstall, nodes: readonly QosNode[]): TrackedInstall {
  if (receipt.jobId == null) return { ...receipt }
  const node = nodes.find(item => item.host_id === receipt.hostId)
  if (!node) return { ...receipt, state: 'error', detail: '主机已不在列表中' }
  const installation = node.installation
  if (!installation || installation.job_id !== receipt.jobId) {
    return { ...receipt, state: 'submitted', jobId: receipt.jobId, detail: '跟踪的任务已不是当前安装' }
  }
  if (installation.status === 'queued') return { ...receipt, state: 'queued', detail: installation.step ?? '排队中' }
  if (installation.status === 'running') return { ...receipt, state: 'running', detail: installation.step ?? '安装中' }
  if (installation.status === 'succeeded') {
    if (node.enabled) return { ...receipt, state: 'ok', detail: '已启用' }
    if (node.managed) return { ...receipt, state: 'paused', detail: '已暂停' }
    return { ...receipt, state: 'submitted', detail: '等待节点接入' }
  }
  if (TERMINAL_INSTALL.has(installation.status)) {
    return { ...receipt, state: 'error', detail: failureReason(installation) }
  }
  return { ...receipt, state: 'submitted', detail: '已提交' }
}

export function reconcileTrackedInstalls(receipts: readonly TrackedInstall[], nodes: readonly QosNode[]): TrackedInstall[] {
  return receipts.map(receipt => reconcileTrackedInstall(receipt, nodes))
}

export function trackedInstallLabel(receipt: TrackedInstall): string {
  if (receipt.state === 'ok') return '已启用'
  if (receipt.state === 'paused') return '已暂停'
  if (receipt.state === 'queued') return '排队中'
  if (receipt.state === 'running') return '安装中'
  if (receipt.state === 'pending') return '正在提交'
  if (receipt.state === 'submitted') return '已提交'
  return receipt.state === 'error' ? '安装失败' : '未提交'
}

export function trackedInstallSummary(receipts: readonly TrackedInstall[]): string {
  if (!receipts.length) return ''
  const count = (state: TrackedInstallState) => receipts.filter(item => item.state === state).length
  const parts = [`共 ${receipts.length} 台`]
  if (count('pending')) parts.push(`${count('pending')} 台正在提交`)
  if (count('submitted')) parts.push(`${count('submitted')} 台已提交`)
  if (count('queued')) parts.push(`${count('queued')} 台排队中`)
  if (count('running')) parts.push(`${count('running')} 台安装中`)
  if (count('ok')) parts.push(`${count('ok')} 台已启用`)
  if (count('paused')) parts.push(`${count('paused')} 台已暂停`)
  if (count('error')) parts.push(`${count('error')} 台失败`)
  if (count('skipped')) parts.push(`${count('skipped')} 台未提交`)
  return parts.join('，')
}

/** Outstanding receipts and host rows that still need a read-only progress GET. */
export function progressStillOpen(receipts: readonly TrackedInstall[], nodes: readonly QosNode[]): boolean {
  for (const receipt of receipts) {
    if (receipt.jobId == null || !OPEN_TRACKED.has(receipt.state)) continue
    const installation = nodes.find(node => node.host_id === receipt.hostId)?.installation
    if (installation && installation.job_id !== receipt.jobId) continue
    return true
  }
  return nodes.some(node => describeHost(node, null, 0).poll)
}

export function parseJobReceipt(data: unknown): Parsed<{ job_id: number; reused: boolean }> {
  if (!data || typeof data !== 'object') return { ok: false, error: '操作结果无效' }
  const row = data as Record<string, unknown>
  if (typeof row.job_id !== 'number' || !Number.isInteger(row.job_id) || row.job_id <= 0) return { ok: false, error: '操作结果无效' }
  if (typeof row.reused !== 'boolean') return { ok: false, error: '操作结果无效' }
  return { ok: true, value: { job_id: row.job_id, reused: row.reused } }
}

export function parseInstallResult(data: unknown): Parsed<{ job_id: number; reused: boolean }> {
  const parsed = parseJobReceipt(data)
  if (!parsed.ok) return { ok: false, error: '安装结果无效' }
  return parsed
}

export function parseNodes(data: unknown): Parsed<QosNode[]> {
  if (!Array.isArray(data)) return { ok: false, error: '节点列表无效' }
  const nodes: QosNode[] = []
  const seen = new Set<number>()
  for (const item of data) {
    const node = parseNode(item)
    if (!node) return { ok: false, error: '节点记录无效' }
    if (seen.has(node.host_id)) return { ok: false, error: '节点主机重复' }
    seen.add(node.host_id)
    nodes.push(node)
  }
  return { ok: true, value: nodes }
}
