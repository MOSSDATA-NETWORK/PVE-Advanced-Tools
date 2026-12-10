<script lang="ts">
import { ref as vueRef } from 'vue'

const batchBusy = vueRef(false)
</script>

<script setup lang="ts">
import { computed, nextTick, onMounted, onUnmounted, ref } from 'vue'
import { useRoute } from 'vue-router'
import LoadError from './LoadError.vue'
import QosHostLifecycle from './QosHostLifecycle.vue'
import QosInstallTargets from './QosInstallTargets.vue'
import QosNodeResources from './QosNodeResources.vue'
import { checkResponses, qosApi, requestError } from '../api'
import { timeAgo } from '../time'
import {
  buildInstallRequest,
  classifyInstallTargets,
  defaultPanelUrl,
  describeHost,
  describeService,
  hostChecks,
  hostTone,
  installEligibility,
  beginResourceToggle,
  parseInstallResult,
  parseJobReceipt,
  parseNodes,
  parseResourceUpdate,
  PROGRESS_POLL_MS,
  progressStillOpen,
  pruneInstallDrafts,
  readEndpoint,
  receiptTone,
  reconcileTrackedInstalls,
  repairAllowed,
  resourceRowFromServer,
  resourceToggleError,
  ruleSourceLabel,
  serviceProgress,
  serviceVerb,
  toneSummary,
  trackedInstallLabel,
  trackedInstallSummary,
  trackedServiceOpen,
  settleResourceToggle,
  syncResourceRows,
  visibleServiceRetry,
  VM_LIST_ADDRESS_LABEL,
  type HostPresentation,
  type QosNode,
  type QosResource,
  type ResourceRowState,
  type ServiceAction,
  type ServiceControls,
  type TrackedInstall,
  type TrackedService,
} from './qos'

const props = defineProps<{ canControl: boolean }>()
const route = useRoute()
const submitting = batchBusy

type FlowStep = 'pick' | 'credentials' | 'results'
interface PanelDraft { panelUrl: string; token: string }
interface FieldError { field: 'panel_url' | 'pve_token'; error: string }
interface ServiceFeedback {
  state: 'submitting' | 'accepted' | 'failed'
  action: ServiceAction
  message: string
}

const nodes = ref<QosNode[]>([])
const endpoint = ref<string | null>(null)
const checkedAt = ref(0)
const nodesError = ref('')
const refreshNote = ref('')
const loading = ref(false)
const loaded = ref(false)
const step = ref<FlowStep | null>(null)
const selected = ref(new Set<number>())
const drafts = ref(new Map<number, PanelDraft>())
const fieldErrors = ref(new Map<number, FieldError>())
const flowError = ref('')
const pickNote = ref('')
const receipts = ref<TrackedInstall[]>([])
const repairId = ref<number | null>(null)
const repairPanel = ref('')
const repairToken = ref('')
const repairError = ref('')
const repairField = ref<'panel_url' | 'pve_token' | null>(null)
const inspectId = ref<number | null>(null)
const busyId = ref<number | null>(null)
const uninstallId = ref<number | null>(null)
const serviceFeedback = ref(new Map<number, ServiceFeedback>())
const trackedServices = ref<TrackedService[]>([])
const resourceRows = ref(new Map<number, ResourceRowState>())
const liveText = ref('')
const flowTitle = ref<HTMLElement | null>(null)
let uninstallReturn: HTMLElement | null = null
let lastServiceHost: number | null = null

let alive = true
const clock = ref(Date.now())
let clockTimer: ReturnType<typeof setInterval> | null = null
let openBodies: Map<number, { panel_url: string; pve_token?: string }> | null = null
let refreshQueue: Promise<boolean> = Promise.resolve(false)
let pollTimer: ReturnType<typeof setTimeout> | null = null
let returnFocus: HTMLElement | null = null
let lastResource: { hostId: number; resource: QosResource } | null = null
let resourceRequest = 0
let routeApplied = false
const seenPhase = new Map<number, string>()

const nowSec = computed(() => checkedAt.value || Math.floor(Date.now() / 1000))
const selectedNodes = computed(() => nodes.value.filter(node => selected.value.has(node.host_id)))
const selectionSummary = computed(() => {
  const rows = selectedNodes.value
  if (!rows.length) return '尚未选择节点'
  const names = rows.map(node => `${node.name}（${node.host}，#${node.host_id}）`).join('、')
  return `已选 ${rows.length} 台：${names}`
})
const resultSummary = computed(() => trackedInstallSummary(receipts.value))
const failedReceipts = computed(() => receipts.value.filter(item => item.state === 'error'))
const noSelectable = computed(() => loaded.value && nodes.value.length > 0 && nodes.value.every(node => !installEligibility(node).selectable))

function viewOf(node: QosNode): HostPresentation {
  return describeHost(node, endpoint.value, nowSec.value)
}

function shown(view: HostPresentation): HostPresentation {
  if (props.canControl) {
    if (view.action === 'pause' || view.action === 'resume') return { ...view, action: null, actionLabel: null }
    return view
  }
  if (view.action === 'progress' || view.action === 'inspect' || view.action == null) return { ...view, repair: false }
  return { ...view, action: 'inspect', actionLabel: '查看', repair: false }
}

const hostRows = computed(() => nodes.value.map(node => {
  const view = shown(viewOf(node))
  const service = describeService(node)
  return {
    node,
    view,
    service,
    feedback: serviceFeedback.value.get(node.host_id),
    tone: hostTone(view, service),
    seen: lastSeen(node, view),
    resources: node.managed
      ? resourceRows.value.get(node.host_id) ?? resourceRowFromServer(node.resources, null)
      : null,
  }
}))
const fleetSummary = computed(() => toneSummary(hostRows.value.map(row => row.tone)))
const choices = computed(() => hostRows.value.map(({ node, view, tone }) => {
  const eligibility = installEligibility(node)
  return {
    hostId: node.host_id,
    name: node.name,
    address: node.host,
    state: view.state,
    tone,
    note: eligibility.selectable ? view.reason : eligibility.reason,
    selectable: eligibility.selectable,
    checked: selected.value.has(node.host_id),
  }
}))

/** Relative to the wall clock, so it keeps ageing between refreshes; the exact time stays in the tooltip. */
function lastSeen(node: QosNode, view: HostPresentation): { iso: string; ago: string; exact: string } | null {
  if (view.checkin !== 'stamp' || node.last_seen == null) return null
  const date = new Date(node.last_seen * 1000)
  if (Number.isNaN(date.getTime())) return null
  const iso = date.toISOString()
  return {
    iso,
    ago: timeAgo(iso, new Date(clock.value)),
    exact: date.toLocaleString('zh-CN', { timeZone: 'Asia/Shanghai' }),
  }
}

function primaryShown(view: HostPresentation): boolean {
  return !!view.action && !!view.actionLabel && (step.value == null || (view.action !== 'install' && view.action !== 'repair'))
}

function installJob(view: HostPresentation): number | null {
  return view.phase === 'queued' || view.phase === 'installing' || view.phase === 'failed' ? view.jobId : null
}

function liveInstall(view: HostPresentation): boolean {
  return view.phase === 'queued' || view.phase === 'installing'
}

function machineRuleLink(hostId: number): string {
  return `/qos?tab=templates&host=${hostId}`
}

function wipeTokens(map: Map<number, PanelDraft>): Map<number, PanelDraft> {
  const next = new Map<number, PanelDraft>()
  for (const [id, draft] of map) next.set(id, { panelUrl: draft.panelUrl, token: '' })
  return next
}

function draftFor(node: QosNode): PanelDraft {
  return drafts.value.get(node.host_id) ?? { panelUrl: defaultPanelUrl(node, window.location.origin), token: '' }
}

function fieldError(id: number): FieldError | undefined {
  return fieldErrors.value.get(id)
}

function announce(list: QosNode[]) {
  const phrases: string[] = []
  for (const node of list) {
    const view = describeHost(node, endpoint.value, checkedAt.value)
    const prev = seenPhase.get(node.host_id)
    if (prev && prev !== view.phase) phrases.push(`${node.name}现在是${view.state}`)
    seenPhase.set(node.host_id, view.phase)
  }
  if (phrases.length) liveText.value = phrases.join('。')
}

function pruneSelection() {
  if (step.value !== 'pick' && step.value !== 'credentials') return
  const eligible = new Set(nodes.value.filter(node => installEligibility(node).selectable).map(node => node.host_id))
  const kept = [...selected.value].filter(id => eligible.has(id))
  if (kept.length === selected.value.size) return
  selected.value = new Set(kept)
  drafts.value = pruneInstallDrafts(drafts.value, kept)
  pickNote.value = '不能安装的节点已从选择中移除'
}

async function load(background: boolean): Promise<boolean> {
  if (!alive) return false
  if (!background) loading.value = true
  if (!background && !loaded.value) nodesError.value = ''
  const resourcesAtRead = resourceRows.value
  const nodesTask = qosApi.nodes().then(
    (res) => ({ ok: true as const, res }),
    (error: unknown) => ({ ok: false as const, error }),
  )
  const settingsTask = qosApi.settings().then(
    (res) => ({ ok: true as const, res }),
    (error: unknown) => ({ ok: false as const, error }),
  )
  const nodesOutcome = await nodesTask
  const settingsOutcome = await settingsTask
  if (!alive) return false

  let note = ''
  let nodesOk = false
  if (!nodesOutcome.ok) {
    if (background && loaded.value) note = '暂时无法刷新，仍显示上次的节点状态'
    else nodesError.value = requestError(nodesOutcome.error)
  } else {
    try {
      checkResponses(nodesOutcome.res)
      const parsed = parseNodes(nodesOutcome.res.data)
      if (!parsed.ok) throw new Error(parsed.error)
      nodes.value = parsed.value
      resourceRows.value = syncResourceRows(parsed.value, resourcesAtRead, resourceRows.value)
      checkedAt.value = Math.floor(Date.now() / 1000)
      nodesError.value = ''
      nodesOk = true
      if (receipts.value.some(item => item.jobId != null)) {
        receipts.value = reconcileTrackedInstalls(receipts.value, parsed.value)
      }
      pruneSelection()
      syncServiceTracking()
      if (inspectId.value != null && !parsed.value.some(node => node.host_id === inspectId.value)) {
        inspectId.value = null
        note = '打开的节点已不在列表中'
      }
      if (repairId.value != null && !parsed.value.some(node => node.host_id === repairId.value)) {
        repairToken.value = ''
        repairId.value = null
        note = note || '打开的节点已不在列表中'
      }
    } catch (error) {
      if (background && loaded.value) note = '暂时无法刷新，仍显示上次的节点状态'
      else nodesError.value = requestError(error)
    }
  }

  if (!alive) return false
  if (!settingsOutcome.ok) {
    if (!(background && endpoint.value !== null)) endpoint.value = null
    note = note || `暂时无法读取${VM_LIST_ADDRESS_LABEL}`
  } else {
    try {
      checkResponses(settingsOutcome.res)
      const next = readEndpoint(settingsOutcome.res.data)
      if (next === null) throw new Error(`${VM_LIST_ADDRESS_LABEL}无效`)
      endpoint.value = next
    } catch (error) {
      if (!(background && endpoint.value !== null)) {
        endpoint.value = null
        note = note || requestError(error)
      }
    }
  }

  if (nodesOk) {
    announce(nodes.value)
    if (!routeApplied) {
      routeApplied = true
      if (step.value == null) {
        const raw = route.query.host
        if (typeof raw === 'string') {
          const requested = nodes.value.find(node => String(node.host_id) === raw)
          if (requested) inspectId.value = requested.host_id
        }
      }
    }
  }
  refreshNote.value = note
  loading.value = false
  loaded.value = true
  syncPoll()
  return nodesOk
}

function refresh(background: boolean): Promise<boolean> {
  const run = refreshQueue.then(() => load(background), () => load(background))
  refreshQueue = run.then(() => true, () => false)
  return run
}

function stopPoll() {
  if (pollTimer == null) return
  clearTimeout(pollTimer)
  pollTimer = null
}

function needsPoll(): boolean {
  return progressStillOpen(receipts.value, nodes.value) || trackedServiceOpen(trackedServices.value, nodes.value)
}

function syncServiceTracking() {
  for (const tracked of trackedServices.value) {
    const node = nodes.value.find(item => item.host_id === tracked.hostId)
    const op = node?.service_operation
    if (node && op?.job_id === tracked.jobId && op.status === 'succeeded' && !serviceProgress(node)) {
      liveText.value = `${node.name} 的 QoS 服务已${serviceVerb(op.action)}。`
    }
  }
  for (const [hostId, feedback] of serviceFeedback.value) {
    const node = nodes.value.find(item => item.host_id === hostId)
    const latestJobId = Math.max(node?.installation?.job_id ?? 0, node?.service_operation?.job_id ?? 0)
    const received = feedback.state === 'accepted' && trackedServices.value.some(
      item => item.hostId === hostId && item.jobId <= latestJobId,
    )
    if (!node || received) serviceFeedback.value.delete(hostId)
  }
  if (uninstallId.value != null && !nodes.value.some(node => node.host_id === uninstallId.value)) {
    uninstallId.value = null
    uninstallReturn = null
  }
  trackedServices.value = trackedServices.value.filter(item => trackedServiceOpen([item], nodes.value))
}

function syncPoll() {
  if (!alive || !needsPoll()) {
    stopPoll()
    return
  }
  if (pollTimer != null) return
  pollTimer = setTimeout(() => {
    pollTimer = null
    if (!alive || !needsPoll()) return
    void refresh(true)
  }, PROGRESS_POLL_MS)
}

function focusFlow() {
  void nextTick(() => {
    flowTitle.value?.focus()
    flowTitle.value?.scrollIntoView({ block: 'nearest' })
  })
}

function openPick(preselect: number | null, event?: Event) {
  if (!props.canControl || batchBusy.value) return
  if (event?.currentTarget instanceof HTMLElement) returnFocus = event.currentTarget
  const next = new Set<number>()
  if (preselect != null) {
    const node = nodes.value.find(item => item.host_id === preselect)
    if (node && installEligibility(node).selectable) next.add(node.host_id)
  }
  selected.value = next
  drafts.value = pruneInstallDrafts(drafts.value, [...next])
  fieldErrors.value = new Map()
  flowError.value = ''
  pickNote.value = ''
  repairToken.value = ''
  repairId.value = null
  inspectId.value = null
  step.value = 'pick'
  focusFlow()
}

function onToggle(id: number, checked: boolean) {
  const node = nodes.value.find(item => item.host_id === id)
  if (!node || !installEligibility(node).selectable) return
  const next = new Set(selected.value)
  if (checked) next.add(id)
  else next.delete(id)
  selected.value = next
  drafts.value = pruneInstallDrafts(drafts.value, [...next])
}

function goCredentials() {
  if (batchBusy.value) return
  const origin = window.location.origin
  const eligible = nodes.value.filter(node => selected.value.has(node.host_id) && installEligibility(node).selectable)
  const dropped = [...selected.value].some(id => !eligible.some(node => node.host_id === id))
  selected.value = new Set(eligible.map(node => node.host_id))
  const next = pruneInstallDrafts(drafts.value, [...selected.value])
  for (const node of eligible) {
    if (!next.has(node.host_id)) next.set(node.host_id, { panelUrl: defaultPanelUrl(node, origin), token: '' })
  }
  drafts.value = next
  if (dropped) pickNote.value = '不能安装的节点已从选择中移除'
  if (!selected.value.size) return
  fieldErrors.value = new Map()
  flowError.value = ''
  step.value = 'credentials'
  focusFlow()
}

function backToPick() {
  if (batchBusy.value) return
  drafts.value = pruneInstallDrafts(drafts.value, [...selected.value])
  fieldErrors.value = new Map()
  flowError.value = ''
  step.value = 'pick'
  focusFlow()
}

function closeFlow(restoreFocus: boolean) {
  if (batchBusy.value) return
  for (const draft of drafts.value.values()) draft.token = ''
  drafts.value = new Map()
  selected.value = new Set()
  repairToken.value = ''
  repairId.value = null
  repairError.value = ''
  inspectId.value = null
  fieldErrors.value = new Map()
  flowError.value = ''
  pickNote.value = ''
  step.value = null
  receipts.value = []
  const target = returnFocus
  returnFocus = null
  if (restoreFocus) void nextTick(() => target?.focus())
}

function setDraft(id: number, patch: Partial<PanelDraft>) {
  const node = nodes.value.find(item => item.host_id === id)
  const current = drafts.value.get(id) ?? {
    panelUrl: node ? defaultPanelUrl(node, window.location.origin) : '',
    token: '',
  }
  const next = new Map(drafts.value)
  next.set(id, { ...current, ...patch })
  drafts.value = next
  if (fieldErrors.value.has(id)) {
    const copy = new Map(fieldErrors.value)
    copy.delete(id)
    fieldErrors.value = copy
  }
}

function onPanel(id: number, event: Event) {
  if (!(event.target instanceof HTMLInputElement)) return
  setDraft(id, { panelUrl: event.target.value })
}

function onToken(id: number, event: Event) {
  if (!(event.target instanceof HTMLInputElement)) return
  setDraft(id, { token: event.target.value })
}

async function submitInstall() {
  if (!props.canControl || batchBusy.value) return
  batchBusy.value = true
  const ids = nodes.value.filter(node => selected.value.has(node.host_id)).map(node => node.host_id)
  const problems = new Map<number, FieldError>()
  const bodies = new Map<number, { panel_url: string; pve_token?: string }>()
  openBodies = bodies
  try {
    if (!ids.length) {
      flowError.value = '尚未选择节点'
      await nextTick()
      document.getElementById('qos-flow-error')?.focus()
      return
    }
    for (const id of ids) {
      const draft = drafts.value.get(id)
      const built = buildInstallRequest(draft?.panelUrl ?? '', draft?.token ?? '')
      if (!built.ok) problems.set(id, { field: built.field, error: built.error })
      else bodies.set(id, built.body)
    }
    if (problems.size) {
      fieldErrors.value = problems
      const first = ids.find(id => problems.has(id))
      const field = first == null ? undefined : problems.get(first)?.field
      await nextTick()
      document.getElementById(field === 'pve_token' ? `qos-token-${first}` : `qos-panel-${first}`)?.focus()
      return
    }
    fieldErrors.value = new Map()
    flowError.value = ''
    drafts.value = wipeTokens(drafts.value)
    const rows: TrackedInstall[] = ids.map(id => {
      const node = nodes.value.find(item => item.host_id === id)
      return {
        hostId: id,
        name: node?.name ?? String(id),
        address: node?.host ?? '',
        state: 'pending',
        jobId: null,
        detail: '正在确认节点',
      }
    })
    showReceipts(rows)
    step.value = 'results'
    focusFlow()
    const fresh = await refresh(true)
    if (!alive) return
    if (!fresh) {
      showReceipts(rows.map(row => ({ ...row, state: 'error' as const, detail: '暂时无法确认节点，未提交安装' })))
      return
    }
    const prior = new Map(rows.map(row => [row.hostId, row]))
    const decisions = classifyInstallTargets(nodes.value, ids)
    const next: TrackedInstall[] = decisions.map(decision => {
      const previous = prior.get(decision.hostId)
      return {
        hostId: decision.hostId,
        name: decision.name || previous?.name || String(decision.hostId),
        address: decision.address || previous?.address || '',
        state: decision.submit ? 'pending' as const : 'skipped' as const,
        jobId: null,
        detail: decision.submit ? '正在提交' : decision.reason,
      }
    })
    showReceipts(next)
    for (let index = 0; index < decisions.length; index += 1) {
      if (!alive) break
      const decision = decisions[index]
      if (!decision?.submit) continue
      const body = bodies.get(decision.hostId)
      if (!body) {
        next[index] = { ...next[index], state: 'error', detail: '安装内容已失效' }
        showReceipts(next)
        continue
      }
      const payload: { panel_url: string; pve_token?: string } = { panel_url: body.panel_url }
      if (body.pve_token) payload.pve_token = body.pve_token
      const hadToken = body.pve_token != null
      delete body.pve_token
      bodies.delete(decision.hostId)
      try {
        const res = await qosApi.install(decision.hostId, payload)
        if (!alive) break
        checkResponses(res)
        const parsed = parseInstallResult(res.data)
        if (!parsed.ok) throw new Error(parsed.error)
        next[index] = {
          ...next[index],
          state: 'submitted',
          jobId: parsed.value.job_id,
          detail: parsed.value.reused ? '沿用进行中的安装' : '已提交',
        }
      } catch (error) {
        if (!alive) break
        const message = requestError(error)
        next[index] = {
          ...next[index],
          state: 'error',
          detail: hadToken ? `${message}。令牌已从页面清除，需要的话请重新输入` : message,
        }
      }
      showReceipts(next)
    }
    bodies.clear()
    if (alive) {
      await refresh(true)
      liveText.value = trackedInstallSummary(receipts.value)
    }
  } finally {
    bodies.clear()
    if (openBodies === bodies) openBodies = null
    batchBusy.value = false
  }
}

function showReceipts(rows: TrackedInstall[]) {
  if (!alive) return
  receipts.value = rows.map(item => ({ ...item }))
}

function retryFailed(event?: Event) {
  if (!props.canControl || batchBusy.value) return
  if (event?.currentTarget instanceof HTMLElement) returnFocus = event.currentTarget
  const failedIds = new Set(receipts.value.filter(item => item.state === 'error').map(item => item.hostId))
  const origin = window.location.origin
  const next = new Map<number, PanelDraft>()
  for (const node of nodes.value) {
    if (!failedIds.has(node.host_id) || !installEligibility(node).selectable) continue
    const previous = drafts.value.get(node.host_id)
    next.set(node.host_id, { panelUrl: previous?.panelUrl || defaultPanelUrl(node, origin), token: '' })
  }
  selected.value = new Set(next.keys())
  drafts.value = next
  fieldErrors.value = new Map()
  if (selected.value.size < failedIds.size) pickNote.value = '不能安装的节点已从重试中移除'
  if (!selected.value.size) {
    flowError.value = '失败的节点现在不能安装'
    void nextTick(() => document.getElementById('qos-flow-error')?.focus())
    return
  }
  flowError.value = ''
  step.value = 'credentials'
  focusFlow()
}

function openInspect(node: QosNode, event?: Event) {
  if (event?.currentTarget instanceof HTMLElement) returnFocus = event.currentTarget
  repairToken.value = ''
  repairId.value = null
  inspectId.value = node.host_id
  void nextTick(() => document.getElementById(`qos-inspect-${node.host_id}`)?.focus())
}

function openRepair(node: QosNode, event?: Event) {
  if (!props.canControl || batchBusy.value || hostBusy(node.host_id)) return
  if (event?.currentTarget instanceof HTMLElement) returnFocus = event.currentTarget
  inspectId.value = null
  repairId.value = node.host_id
  repairPanel.value = defaultPanelUrl(node, window.location.origin)
  repairToken.value = ''
  repairError.value = ''
  repairField.value = null
  void nextTick(() => document.getElementById('qos-repair-panel')?.focus())
}

function cancelRepair(restoreFocus: boolean) {
  repairToken.value = ''
  repairId.value = null
  repairError.value = ''
  repairField.value = null
  if (restoreFocus) {
    const target = returnFocus
    returnFocus = null
    void nextTick(() => target?.focus())
  }
}

function onRepairPanel(event: Event) {
  if (!(event.target instanceof HTMLInputElement)) return
  repairPanel.value = event.target.value
  repairError.value = ''
}

function onRepairToken(event: Event) {
  if (!(event.target instanceof HTMLInputElement)) return
  repairToken.value = event.target.value
  repairError.value = ''
}

async function submitRepair() {
  if (!props.canControl || batchBusy.value || repairId.value == null || hostBusy(repairId.value)) return
  const node = nodes.value.find(item => item.host_id === repairId.value)
  if (!node) {
    repairError.value = '主机已不在列表中'
    return
  }
  const allowed = repairAllowed(node)
  if (!allowed.ok) {
    repairError.value = allowed.reason
    return
  }
  const built = buildInstallRequest(repairPanel.value, repairToken.value)
  if (!built.ok) {
    repairField.value = built.field
    repairError.value = built.error
    await nextTick(() => {
      const id = built.field === 'panel_url' ? 'qos-repair-panel' : 'qos-repair-token'
      document.getElementById(id)?.focus()
    })
    return
  }
  const hadToken = 'pve_token' in built.body
  const hostId = node.host_id
  const body = built.body
  repairField.value = null
  repairError.value = ''
  busyId.value = hostId
  batchBusy.value = true
  try {
    const fresh = await refresh(true)
    const current = nodes.value.find(item => item.host_id === hostId)
    if (!fresh || !current) {
      repairError.value = fresh ? '主机已不在列表中' : '暂时无法确认节点，未提交安装'
      if (!current) repairId.value = null
      return
    }
    const again = repairAllowed(current)
    if (!again.ok) {
      repairError.value = again.reason
      return
    }
    repairToken.value = ''
    const res = await qosApi.install(hostId, body)
    checkResponses(res)
    const parsed = parseInstallResult(res.data)
    if (!parsed.ok) throw new Error(parsed.error)
    repairId.value = null
    liveText.value = node.service_operation?.upgrade_required
      ? `${current.name}已开始更新节点程序。完成后请再停止或卸载`
      : `${current.name}已开始安装`
    if (alive) await refresh(true)
  } catch (error) {
    if (!alive) return
    const message = requestError(error)
    repairError.value = hadToken ? `${message}。令牌已从页面清除，需要的话请重新输入` : message
    await nextTick(() => document.getElementById('qos-repair-error')?.focus())
  } finally {
    busyId.value = null
    batchBusy.value = false
  }
}

function hostBusy(hostId: number): boolean {
  return busyId.value === hostId
    || (busyId.value == null && batchBusy.value && selected.value.has(hostId))
    || serviceFeedback.value.get(hostId)?.state === 'submitting'
    || trackedServices.value.some(item => item.hostId === hostId)
}

function retryOf(node: QosNode, service: ServiceControls): ServiceAction | null {
  if (!props.canControl) return null
  const feedback = serviceFeedback.value.get(node.host_id)
  const action = feedback?.state === 'failed' ? feedback.action : service.retry
  return visibleServiceRetry(action, service)
}

function serviceAllowed(node: QosNode, action: ServiceAction): boolean {
  const controls = describeService(node)
  if (!controls || controls.pending) return false
  if (action === 'uninstall') return controls.uninstall || controls.retry === 'uninstall'
  if (action === 'start') return controls.toggle === 'start' || controls.resumeStart || controls.retry === 'start'
  return controls.toggle === 'stop' || controls.verifyStop || controls.retry === 'stop'
}

function focusServiceResult(hostId: number, failed: boolean) {
  const row = document.querySelector<HTMLElement>(`.qos-host[data-host-id="${hostId}"]`)
  const active = document.activeElement
  if (!row || !(row.contains(active) || (active === document.body && lastServiceHost === hostId))) return
  const result = document.getElementById(`qos-service-${failed ? 'error' : 'progress'}-${hostId}`)
  const target = result ?? row.querySelector<HTMLElement>('.qos-switch')
  target?.focus()
}

async function submitService(node: QosNode, action: ServiceAction) {
  if (!alive || !props.canControl || hostBusy(node.host_id) || !serviceAllowed(node, action)) return
  const hostId = node.host_id
  const verb = serviceVerb(action)
  lastServiceHost = hostId
  serviceFeedback.value.set(hostId, { state: 'submitting', action, message: `正在提交${verb}请求。` })
  try {
    const res = action === 'uninstall'
      ? await qosApi.uninstall(hostId)
      : await qosApi.setEnabled(hostId, action === 'start')
    if (!alive) return
    checkResponses(res)
    const parsed = parseJobReceipt(res.data)
    if (!parsed.ok) throw new Error(parsed.error)
    trackedServices.value = [
      ...trackedServices.value.filter(item => item.hostId !== hostId),
      { hostId, jobId: parsed.value.job_id },
    ]
    const message = `${parsed.value.reused ? '继续跟踪' : '已提交'}${verb}任务。完成前显示上次确认的状态。`
    serviceFeedback.value.set(hostId, { state: 'accepted', action, message })
    liveText.value = `${node.name}（#${hostId}）：${message}`
    if (action === 'uninstall' && uninstallId.value === hostId) {
      uninstallId.value = null
      uninstallReturn = null
    }
    await refresh(true)
    if (!alive) return
    await nextTick()
    focusServiceResult(hostId, false)
  } catch (error) {
    if (!alive) return
    serviceFeedback.value.set(hostId, { state: 'failed', action, message: requestError(error) })
    await nextTick()
    focusServiceResult(hostId, true)
  }
}

function onSwitch(node: QosNode) {
  const toggle = describeService(node)?.toggle
  if (toggle) void submitService(node, toggle)
}

function patchResources(hostId: number, update: (row: ResourceRowState) => ResourceRowState) {
  const node = nodes.value.find(item => item.host_id === hostId)
  const current = resourceRows.value.get(hostId)
  if (!current || !node?.managed) return
  const next = new Map(resourceRows.value)
  next.set(hostId, update(current))
  resourceRows.value = next
}

function focusResourceResult(hostId: number, resource: QosResource, failed: boolean) {
  const button = document.getElementById(`qos-resource-switch-${hostId}-${resource}`)
  const active = document.activeElement
  if (!(button instanceof HTMLElement)) return
  const onThis = active === button || (
    active === document.body && lastResource?.hostId === hostId && lastResource.resource === resource
  )
  if (!onThis) return
  const result = document.getElementById(`qos-resource-${failed ? 'error' : 'note'}-${hostId}-${resource}`)
  if (result instanceof HTMLElement) result.focus()
}

async function submitResource(node: QosNode, resource: QosResource) {
  if (!alive || !props.canControl || !node.managed) return
  let generation = 0
  let enabled = false
  const requestId = ++resourceRequest
  if (!resourceRows.value.has(node.host_id)) {
    const seeded = new Map(resourceRows.value)
    seeded.set(node.host_id, resourceRowFromServer(node.resources, null))
    resourceRows.value = seeded
  }
  patchResources(node.host_id, row => {
    const begun = beginResourceToggle(row, resource, requestId)
    if (!begun) return row
    generation = begun.generation
    enabled = begun.enabled
    return begun.row
  })
  if (generation === 0) return
  const hostId = node.host_id
  lastResource = { hostId, resource }
  try {
    const res = await qosApi.setResource(hostId, resource, enabled)
    if (!alive) return
    checkResponses(res)
    const parsed = parseResourceUpdate(res.data)
    if (!parsed.ok) throw new Error(parsed.error)
    patchResources(hostId, row => settleResourceToggle(row, resource, generation, {
      ok: true,
      value: parsed.value[resource],
    }))
    await nextTick()
    focusResourceResult(hostId, resource, false)
  } catch (error) {
    if (!alive) return
    const message = resourceToggleError(resource, requestError(error))
    patchResources(hostId, row => settleResourceToggle(row, resource, generation, { ok: false, error: message }))
    await nextTick()
    focusResourceResult(hostId, resource, true)
  }
}

function requestUninstall(node: QosNode, event: Event) {
  if (!props.canControl || hostBusy(node.host_id) || !describeService(node)?.uninstall) return
  if (event.currentTarget instanceof HTMLElement) uninstallReturn = event.currentTarget
  lastServiceHost = node.host_id
  uninstallId.value = node.host_id
  void nextTick(() => document.getElementById(`qos-uninstall-title-${node.host_id}`)?.focus())
}

function cancelUninstall(restoreFocus: boolean) {
  if (uninstallId.value != null && serviceFeedback.value.get(uninstallId.value)?.state === 'submitting') return
  uninstallId.value = null
  const target = uninstallReturn
  uninstallReturn = null
  if (restoreFocus) void nextTick(() => target?.focus())
}

function onServiceRetry(node: QosNode, event: Event) {
  const service = describeService(node)
  if (!service) return
  const action = retryOf(node, service)
  if (!action) return
  if (action === 'uninstall') {
    requestUninstall(node, event)
    return
  }
  void submitService(node, action)
}

function onPrimary(node: QosNode, view: HostPresentation, event: Event) {
  if (view.action === 'install') openPick(node.host_id, event)
  else if (view.action === 'repair') openRepair(node, event)
  else if (view.action === 'inspect' || view.action === 'progress') openInspect(node, event)
}

function onKey(event: KeyboardEvent) {
  if (event.key !== 'Escape') return
  if (uninstallId.value != null) {
    event.preventDefault()
    cancelUninstall(true)
    return
  }
  if (batchBusy.value) return
  if (repairId.value != null) {
    event.preventDefault()
    cancelRepair(true)
    return
  }
  if (step.value === 'credentials') {
    event.preventDefault()
    backToPick()
    return
  }
  if (step.value != null || inspectId.value != null) {
    event.preventDefault()
    closeFlow(true)
  }
}

onMounted(() => {
  window.addEventListener('keydown', onKey)
  clockTimer = setInterval(() => { clock.value = Date.now() }, 30_000)
  void refresh(false)
})

onUnmounted(() => {
  alive = false
  stopPoll()
  if (clockTimer) clearInterval(clockTimer)
  if (openBodies) {
    for (const body of openBodies.values()) delete body.pve_token
    openBodies.clear()
    openBodies = null
  }
  for (const draft of drafts.value.values()) draft.token = ''
  drafts.value = new Map()
  repairToken.value = ''
  receipts.value = []
  trackedServices.value = []
  uninstallReturn = null
  window.removeEventListener('keydown', onKey)
})
</script>

<template>
  <section class="qos-nodes" aria-labelledby="qos-hosts-title" :aria-busy="submitting ? 'true' : undefined">
    <div class="qos-nodes-head">
      <div>
        <h3 id="qos-hosts-title" tabindex="-1">节点接入</h3>
        <p class="qos-lead">只安装选中的节点，成功后即启用。</p>
      </div>
      <div class="qos-head-actions">
        <button type="button" class="btn btn-secondary qos-action" :disabled="loading" @click="refresh(false)">刷新</button>
        <button
          v-if="canControl && step == null"
          type="button"
          class="btn btn-primary qos-action"
          :disabled="!loaded || submitting"
          @click="openPick(null, $event)"
        >选择安装节点</button>
      </div>
    </div>
    <p v-if="!canControl" class="qos-lead">当前账号只能查看。安装、开关、卸载和修复需要超级管理员。</p>
    <p class="qos-endpoint">
      <span class="qos-endpoint-label">{{ VM_LIST_ADDRESS_LABEL }}</span>
      <bdi v-if="endpoint" class="qos-endpoint-value">{{ endpoint }}</bdi>
      <span v-else-if="endpoint === ''" class="qos-endpoint-value">未配置</span>
      <span v-else class="qos-endpoint-value">暂时无法读取</span>
      <router-link class="qos-quiet-link" to="/qos?tab=templates">{{ canControl ? '在资源规则中修改' : '在资源规则中查看' }}</router-link>
    </p>
    <p v-if="endpoint === ''" class="qos-hint">地址为空时，已启用的节点不执行限额。</p>
    <p class="qos-live" aria-live="polite">{{ liveText }}</p>
    <p v-if="nodesError && nodes.length" class="qos-alert" role="alert">
      {{ nodesError }}
      <button type="button" class="qos-text-btn" @click="refresh(false)">重试</button>
    </p>
    <p v-if="refreshNote && !nodesError" class="qos-note" role="status">{{ refreshNote }}</p>
    <p v-if="flowError && step == null" id="qos-flow-error" class="qos-alert" role="alert" tabindex="-1">{{ flowError }}</p>

    <div v-if="step === 'pick'" class="qos-flow" role="region" aria-labelledby="qos-pick-title">
      <div class="qos-flow-bar">
        <h4 id="qos-pick-title" ref="flowTitle" tabindex="-1">选择节点</h4>
        <button type="button" class="qos-text-btn" :disabled="submitting" @click="closeFlow(true)">取消</button>
      </div>
      <p id="qos-pick-count" class="qos-summary" aria-live="polite">{{ selectionSummary }}</p>
      <p v-if="pickNote" class="qos-note" role="status">{{ pickNote }}</p>
      <p v-if="loaded && !nodes.length" class="qos-empty">还没有节点。节点登记后会出现在这里。</p>
      <p v-else-if="noSelectable" class="qos-note">没有可以安装的节点。进行中、已接入，或尚未确认 SSH 的节点不能选择。</p>
      <QosInstallTargets v-if="nodes.length" :choices="choices" @toggle="onToggle" />
      <div class="qos-actions qos-flow-foot">
        <span class="qos-foot-count" aria-hidden="true">已选 {{ selectedNodes.length }} 台</span>
        <button
          type="button"
          class="btn btn-primary qos-action"
          :disabled="!selectedNodes.length || submitting"
          aria-describedby="qos-pick-count"
          @click="goCredentials"
        >下一步</button>
      </div>
    </div>

    <form v-else-if="step === 'credentials'" class="qos-flow" aria-labelledby="qos-credentials-title" @submit.prevent="submitInstall">
      <div class="qos-flow-bar">
        <h4 id="qos-credentials-title" ref="flowTitle" tabindex="-1">确认安装</h4>
        <button type="button" class="qos-text-btn" :disabled="submitting" @click="backToPick">返回修改选择</button>
      </div>
      <p class="qos-summary">{{ selectionSummary }}</p>
      <p v-if="pickNote" class="qos-note" role="status">{{ pickNote }}</p>
      <article v-for="node in selectedNodes" :key="node.host_id" class="qos-target" :data-host-id="node.host_id">
        <h5 class="qos-target-title">
          <span class="qos-host-name">{{ node.name }}</span>
          <span class="qos-host-addr">{{ node.host }} · #{{ node.host_id }}</span>
        </h5>
        <div class="qos-target-fields">
          <div class="qos-field">
            <label class="form-label" :for="'qos-panel-' + node.host_id">面板地址</label>
            <input
              :id="'qos-panel-' + node.host_id"
              class="form-input"
              :value="draftFor(node).panelUrl"
              autocomplete="off"
              spellcheck="false"
              :aria-invalid="fieldError(node.host_id)?.field === 'panel_url' ? 'true' : undefined"
              :aria-describedby="fieldError(node.host_id)?.field === 'panel_url' ? 'qos-field-error-' + node.host_id : 'qos-panel-hint-' + node.host_id"
              @input="onPanel(node.host_id, $event)"
            />
            <p :id="'qos-panel-hint-' + node.host_id" class="qos-hint">填写这台主机可访问且证书受信任的 HTTPS 地址。回环地址指向这台主机本身。</p>
          </div>
          <div class="qos-field">
            <label class="form-label" :for="'qos-token-' + node.host_id">这台主机的 PVE API 令牌（可选）</label>
            <input
              :id="'qos-token-' + node.host_id"
              class="form-input"
              type="password"
              :value="draftFor(node).token"
              autocomplete="off"
              spellcheck="false"
              :aria-invalid="fieldError(node.host_id)?.field === 'pve_token' ? 'true' : undefined"
              :aria-describedby="fieldError(node.host_id)?.field === 'pve_token' ? 'qos-field-error-' + node.host_id : 'qos-token-hint-' + node.host_id"
              @input="onToken(node.host_id, $event)"
            />
            <p :id="'qos-token-hint-' + node.host_id" class="qos-hint">只用于这台主机，不会带到其他节点。留空沿用主机上的令牌。格式为 <code>user@realm!name=secret</code>。</p>
          </div>
        </div>
        <p v-if="fieldError(node.host_id)" :id="'qos-field-error-' + node.host_id" class="qos-alert" role="alert">{{ fieldError(node.host_id)?.error }}</p>
      </article>
      <p v-if="flowError" id="qos-flow-error" class="qos-alert" role="alert" tabindex="-1">{{ flowError }}</p>
      <div class="qos-actions qos-flow-foot">
        <button type="submit" class="btn btn-primary qos-action" :disabled="submitting || !selectedNodes.length">安装并启用</button>
      </div>
    </form>

    <div v-else-if="step === 'results'" class="qos-flow" role="region" aria-labelledby="qos-results-title">
      <div class="qos-flow-bar">
        <h4 id="qos-results-title" ref="flowTitle" tabindex="-1">安装结果</h4>
        <button type="button" class="qos-text-btn" :disabled="submitting" @click="closeFlow(true)">返回列表</button>
      </div>
      <p class="qos-summary" aria-live="polite">{{ resultSummary }}</p>
      <p v-if="flowError" id="qos-flow-error" class="qos-alert" role="alert" tabindex="-1">{{ flowError }}</p>
      <ul class="qos-results">
        <li v-for="item in receipts" :key="item.hostId" :data-state="item.state" :data-host-id="item.hostId">
          <div class="qos-host-id">
            <span class="qos-host-name">{{ item.name }}</span>
            <span class="qos-host-addr">{{ item.address }} · #{{ item.hostId }}</span>
          </div>
          <div class="qos-host-state">
            <span class="qos-pill" :data-tone="receiptTone(item.state)">{{ trackedInstallLabel(item) }}</span>
            <p v-if="item.detail && item.detail !== trackedInstallLabel(item)" class="qos-hint">{{ item.detail }}</p>
          </div>
          <p v-if="item.jobId || item.state === 'ok'" class="qos-links">
            <router-link v-if="item.jobId" class="qos-quiet-link" :to="`/jobs?job=${item.jobId}`">任务详情</router-link>
            <router-link v-if="item.state === 'ok'" class="qos-quiet-link" :to="machineRuleLink(item.hostId)">配置机器规则</router-link>
          </p>
        </li>
      </ul>
      <div v-if="canControl && failedReceipts.length" class="qos-actions">
        <button type="button" class="btn btn-secondary qos-action" :disabled="submitting" @click="retryFailed($event)">重试失败的节点</button>
      </div>
    </div>

    <LoadError v-if="nodesError && !nodes.length" :message="nodesError" @retry="refresh(false)" />
    <div v-else-if="!loaded" class="qos-loading" role="status">
      <div class="spinner" aria-hidden="true"></div>
      <span class="qos-loading-label">正在加载</span>
    </div>
    <p v-else-if="step !== 'pick' && !nodes.length" class="qos-empty">还没有节点。节点登记后会出现在这里。</p>
    <div v-else-if="step !== 'pick'" class="qos-ledger">
      <p class="qos-fleet">{{ fleetSummary }}</p>
      <div class="qos-ledger-head" aria-hidden="true">
        <span>节点</span>
        <span>状态</span>
        <span>限速资源</span>
        <span class="qos-ledger-end">服务</span>
      </div>
      <ul class="qos-host-list">
        <li
          v-for="{ node, view, service, feedback, tone, seen, resources } in hostRows"
          :key="node.host_id"
          class="qos-host"
          :data-host-id="node.host_id"
          :aria-busy="hostBusy(node.host_id) || service?.pending ? 'true' : undefined"
        >
          <div class="qos-host-id">
            <span class="qos-host-name">{{ node.name }}</span>
            <p class="qos-host-meta">
              <span class="qos-host-addr"><bdi>{{ node.host }}</bdi><span class="qos-meta-sep"> · #{{ node.host_id }}</span></span>
              <template v-if="view.phase === 'enabled' || view.phase === 'paused'">
                <span class="qos-rule-source"><span class="qos-meta-sep" aria-hidden="true"> · </span>{{ ruleSourceLabel(node.rule_source) }}</span>
                <router-link
                  class="qos-quiet-link"
                  :to="machineRuleLink(node.host_id)"
                  :aria-label="`${canControl ? '配置' : '查看'} ${node.name} 的机器规则`"
                >{{ canControl ? '配置' : '查看' }}</router-link>
              </template>
              <span v-else class="qos-sr">未生效</span>
            </p>
          </div>
          <div class="qos-host-state">
            <span class="qos-pill" :data-tone="tone">{{ view.state }}</span>
            <p v-if="seen" class="qos-host-seen">
              <span class="qos-sr">最近签到</span>
              <span class="qos-seen-label" aria-hidden="true">签到</span>
              <time :datetime="seen.iso" :title="seen.exact">{{ seen.ago }}</time>
            </p>
            <p v-else class="qos-sr">最近签到{{ view.checkin === 'not-this-install' ? '这次还没有' : '还没有' }}</p>
          </div>
          <div
            v-if="view.reason || installJob(view)"
            :class="liveInstall(view) ? 'qos-row-strip' : 'qos-host-note'"
          >
            <p v-if="view.reason" :id="'qos-reason-' + node.host_id" class="qos-reason">
              <span class="qos-sr">{{ node.name }}（#{{ node.host_id }}）：</span>{{ view.reason }}
            </p>
            <router-link
              v-if="installJob(view)"
              class="qos-quiet-link"
              :to="`/jobs?job=${installJob(view)}`"
            >任务详情</router-link>
          </div>
          <QosHostLifecycle
            v-if="service"
            part="feedback"
            class="qos-host-feedback"
            :node="node"
            :controls="service"
            :can-control="canControl"
            :busy="hostBusy(node.host_id)"
            :confirming="uninstallId === node.host_id"
            :fault="feedback?.state === 'failed' ? feedback.message : ''"
            :note="feedback && feedback.state !== 'failed' ? feedback.message : ''"
            :host-state="view.state"
            :retry-action="retryOf(node, service)"
            @confirm="submitService(node, 'uninstall')"
            @cancel="cancelUninstall(true)"
          />
          <QosNodeResources
            v-if="resources"
            class="qos-host-resources"
            :host-id="node.host_id"
            :name="node.name"
            :enabled="node.enabled"
            :can-control="canControl"
            :row="resources"
            @toggle="submitResource(node, $event)"
          />
          <div
            v-if="primaryShown(view) || (service && canControl)"
            class="qos-host-action"
            :hidden="uninstallId === node.host_id && !primaryShown(view) ? true : undefined"
          >
            <button
              v-if="primaryShown(view)"
              type="button"
              class="btn btn-secondary qos-action"
              :disabled="submitting || hostBusy(node.host_id)"
              :aria-describedby="view.reason ? 'qos-reason-' + node.host_id : undefined"
              :aria-label="`${view.actionLabel} ${node.name}`"
              @click="onPrimary(node, view, $event)"
            >{{ view.actionLabel }}</button>
            <QosHostLifecycle
              v-if="service && canControl"
              part="controls"
              :node="node"
              :controls="service"
              :can-control="canControl"
              :busy="hostBusy(node.host_id)"
              :confirming="uninstallId === node.host_id"
              :fault="feedback?.state === 'failed' ? feedback.message : ''"
              :note="feedback && feedback.state !== 'failed' ? feedback.message : ''"
              :host-state="view.state"
              :retry-action="retryOf(node, service)"
              @toggle="onSwitch(node)"
              @stop="submitService(node, 'stop')"
              @start="submitService(node, 'start')"
              @retry="onServiceRetry(node, $event)"
              @uninstall="requestUninstall(node, $event)"
            />
          </div>
          <div v-if="inspectId === node.host_id" class="qos-detail">
            <h4 :id="'qos-inspect-' + node.host_id" tabindex="-1">{{ node.name }}</h4>
            <ul class="qos-checks">
              <li v-for="(item, index) in hostChecks(node, endpoint, nowSec)" :key="index" :data-ok="item.ok ? 'true' : 'false'">
                <router-link v-if="item.hostId" :to="`/hosts/${item.hostId}`">{{ item.text }}</router-link>
                <span v-else>{{ item.text }}</span>
              </li>
            </ul>
            <p v-if="view.jobId"><router-link :to="`/jobs?job=${view.jobId}`">任务详情</router-link></p>
            <button type="button" class="qos-text-btn" @click="inspectId = null">收起</button>
          </div>
          <form v-if="repairId === node.host_id && canControl" class="qos-detail" @submit.prevent="submitRepair">
            <h4 tabindex="-1">{{ node.service_operation?.upgrade_required ? '更新节点程序' : '修复安装' }}</h4>
            <p class="qos-host-addr">{{ node.name }} · {{ node.host }} · #{{ node.host_id }}</p>
            <div class="qos-field">
              <label class="form-label" for="qos-repair-panel">面板地址</label>
              <input
                id="qos-repair-panel"
                class="form-input"
                :value="repairPanel"
                autocomplete="off"
                spellcheck="false"
                :aria-invalid="repairField === 'panel_url' ? 'true' : undefined"
                :aria-describedby="repairError && repairField === 'panel_url' ? 'qos-repair-error' : undefined"
                @input="onRepairPanel"
              />
            </div>
            <div class="qos-field">
              <label class="form-label" for="qos-repair-token">这台主机的 PVE API 令牌（可选）</label>
              <input
                id="qos-repair-token"
                class="form-input"
                type="password"
                :value="repairToken"
                autocomplete="off"
                spellcheck="false"
                :aria-invalid="repairField === 'pve_token' ? 'true' : undefined"
                :aria-describedby="repairError && repairField === 'pve_token' ? 'qos-repair-error' : undefined"
                @input="onRepairToken"
              />
            </div>
            <p v-if="repairError" id="qos-repair-error" class="qos-alert" role="alert" tabindex="-1">{{ repairError }}</p>
            <div class="qos-actions">
              <button type="submit" class="btn btn-primary qos-action" :disabled="submitting || hostBusy(node.host_id)">{{ node.service_operation?.upgrade_required ? '更新节点程序' : '安装并启用' }}</button>
              <button type="button" class="qos-text-btn" :disabled="submitting" @click="cancelRepair(true)">取消</button>
            </div>
          </form>
        </li>
      </ul>
      <p v-if="canControl && hostRows.some(row => row.service || row.resources)" id="qos-switch-effect" class="qos-hint qos-ledger-foot">关闭服务会先恢复该节点上由 QoS 管理的全部限额。资源开关在下次签到后生效，单独关闭一项只恢复该项的限额。</p>
    </div>
  </section>
</template>

<style scoped>
.qos-nodes { display: grid; gap: 16px; min-width: 0; container: qos-nodes / inline-size; }
.qos-nodes-head, .qos-flow-bar, .qos-head-actions, .qos-host-action, .qos-actions, .qos-links {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}
.qos-nodes-head, .qos-flow-bar { justify-content: space-between; align-items: flex-start; }
.qos-nodes-head h3, .qos-flow h4, .qos-detail h4 {
  margin: 0;
  font-size: 16px;
  font-weight: 600;
  line-height: 1.3;
  letter-spacing: -0.011em;
}
.qos-lead, .qos-note, .qos-hint, .qos-summary { margin: 0; color: var(--qos-muted); font-size: 13px; line-height: 1.5; }
.qos-summary { color: var(--text); }
.qos-endpoint {
  display: flex;
  flex-wrap: wrap;
  align-items: baseline;
  gap: 2px 12px;
  margin: 0;
  font-size: 13px;
  line-height: 1.5;
}
.qos-endpoint-label { color: var(--qos-muted); }
.qos-endpoint-value { min-width: 0; overflow-wrap: anywhere; }
.qos-quiet-link {
  color: var(--qos-link, var(--text));
  text-decoration: underline;
  text-decoration-color: color-mix(in srgb, currentColor 40%, transparent);
  text-underline-offset: 3px;
}
.qos-quiet-link:hover { text-decoration-color: currentColor; }
.qos-host-state .qos-quiet-link { font-size: 13px; line-height: 1.5; }
.qos-live, .qos-sr {
  position: absolute;
  width: 1px;
  height: 1px;
  padding: 0;
  margin: -1px;
  overflow: hidden;
  clip: rect(0 0 0 0);
  white-space: nowrap;
  border: 0;
}
.qos-alert {
  margin: 0;
  padding: 8px 12px;
  border-radius: var(--radius-xs);
  background: rgba(255, 59, 48, 0.12);
  color: var(--text);
  font-size: 14px;
  line-height: 1.5;
}
.qos-flow, .qos-detail {
  display: grid;
  gap: 12px;
  min-width: 0;
  padding: 16px;
  border: 1px solid var(--qos-divider);
  border-radius: var(--radius-sm);
  background: var(--bg-secondary);
}
.qos-flow h4:focus, .qos-detail h4:focus, .qos-nodes-head h3:focus { outline: none; }
.qos-flow h4:focus-visible, .qos-detail h4:focus-visible, .qos-nodes-head h3:focus-visible {
  outline: 2px solid var(--accent);
  outline-offset: 2px;
}
.qos-flow-foot {
  position: sticky;
  bottom: 0;
  z-index: 1;
  justify-content: flex-end;
  margin: 0 -16px -16px;
  padding: 12px 16px max(12px, env(safe-area-inset-bottom, 0px));
  border-top: 1px solid var(--qos-divider);
  border-radius: 0 0 var(--radius-sm) var(--radius-sm);
  background: var(--bg-secondary);
}
.qos-foot-count { margin-right: auto; color: var(--qos-muted); font-size: 13px; font-variant-numeric: tabular-nums; }
.qos-target { display: grid; gap: 12px; min-width: 0; padding-top: 12px; border-top: 1px solid var(--qos-divider); }
.qos-target-title { display: flex; flex-wrap: wrap; align-items: baseline; gap: 2px 10px; margin: 0; font-size: 14px; }
.qos-target-fields { display: grid; gap: 12px; min-width: 0; }
.qos-field { display: grid; gap: 8px; min-width: 0; align-content: start; }
.qos-field .form-input, .qos-detail .form-input { width: 100%; max-width: 420px; }
.qos-action { min-height: 44px; touch-action: manipulation; }
.qos-text-btn {
  min-height: 44px;
  padding: 8px 4px;
  border: 0;
  background: transparent;
  color: var(--text);
  font: inherit;
  cursor: pointer;
  text-decoration: underline;
  text-underline-offset: 3px;
}
.qos-text-btn:disabled { cursor: default; opacity: 0.55; }
.qos-host-list, .qos-results, .qos-checks { list-style: none; margin: 0; padding: 0; }
.qos-fleet { margin: 0 0 8px; font-size: 13px; line-height: 1.5; font-variant-numeric: tabular-nums; }
.qos-ledger { display: grid; min-width: 0; }
.qos-ledger-head { display: none; }
.qos-ledger-foot { margin-top: 12px; }
.qos-host {
  display: grid;
  grid-template-columns: minmax(0, 1fr) auto;
  column-gap: 12px;
  row-gap: 6px;
  align-items: start;
  min-width: 0;
  padding: 12px 0;
  border-top: 1px solid var(--qos-divider);
}
.qos-host-id { display: grid; gap: 2px; grid-column: 1; min-width: 0; align-content: center; align-self: center; }
.qos-host-state {
  grid-column: 2;
  display: flex;
  flex-direction: column;
  align-items: flex-end;
  gap: 2px;
  max-width: 9rem;
  min-width: 0;
}
.qos-host-note,
.qos-row-strip,
.qos-host-feedback,
.qos-host-resources,
.qos-host-action,
.qos-detail { grid-column: 1 / -1; min-width: 0; }
.qos-host-meta {
  display: flex;
  flex-wrap: wrap;
  align-items: baseline;
  gap: 0 2px;
  margin: 0;
  color: var(--qos-muted);
  font-size: 13px;
  line-height: 1.35;
}
.qos-host-meta .qos-quiet-link { min-height: 0; padding: 0 2px; position: relative; }
.qos-host-meta .qos-quiet-link::after { content: ""; position: absolute; inset: -13px -6px; }
.qos-host-seen {
  display: inline-flex;
  flex-wrap: wrap;
  justify-content: flex-end;
  column-gap: 0.35em;
  max-width: 100%;
  margin: 0;
  color: var(--qos-muted);
  font-size: 13px;
  line-height: 1.35;
  font-variant-numeric: tabular-nums;
}
.qos-host-seen time { white-space: nowrap; }
.qos-rule-source { color: var(--qos-muted); }
.qos-host-note { display: flex; flex-wrap: wrap; align-items: center; gap: 2px 12px; }
.qos-row-strip {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 2px 12px;
  padding: 6px 10px;
  border-radius: var(--radius-xs);
  background: var(--qos-surface, color-mix(in srgb, var(--text) 4%, transparent));
}
.qos-host-resources {
  margin-top: 8px;
  padding: 4px 8px 2px;
  border-radius: var(--radius-xs);
  background: var(--qos-surface, color-mix(in srgb, var(--text) 4%, transparent));
}
.qos-host-action {
  margin-top: 4px;
  padding-top: 10px;
  border-top: 1px solid var(--qos-divider);
}
.qos-host-action[hidden] { display: none !important; }
.qos-results li {
  display: grid;
  gap: 8px;
  min-width: 0;
  padding: 12px 0;
  border-top: 1px solid var(--qos-divider);
}
.qos-host-name { display: block; overflow-wrap: anywhere; font-weight: 600; line-height: 1.35; letter-spacing: -0.011em; }
.qos-host-addr { color: var(--qos-muted); font-weight: 400; font-variant-numeric: tabular-nums; overflow-wrap: anywhere; }
.qos-reason { margin: 0; color: var(--text); font-size: 13px; line-height: 1.45; overflow-wrap: anywhere; }
.qos-links a, .qos-checks a, .qos-quiet-link {
  min-height: 44px;
  display: inline-flex;
  align-items: center;
  touch-action: manipulation;
}
.qos-links a, .qos-checks a { color: var(--qos-link, var(--text)); }
.qos-checks { display: grid; gap: 8px; }
.qos-checks li { display: flex; align-items: center; gap: 10px; font-size: 13px; line-height: 1.5; }
.qos-checks li::before { content: ""; flex: none; width: 8px; height: 8px; border: 1px solid currentColor; border-radius: 50%; }
.qos-checks li[data-ok="true"]::before {
  width: 5px; height: 9px; margin-inline: 1.5px; border-width: 0 1.5px 1.5px 0;
  border-color: var(--accent); border-radius: 0; transform: translateY(-1px) rotate(45deg);
}
.qos-loading { display: flex; flex-direction: column; align-items: center; gap: 8px; padding: 28px; }
.qos-loading-label { color: var(--qos-muted); font-size: 13px; line-height: 1.4; }
.qos-empty { margin: 0; padding: 28px 0; color: var(--qos-muted); }
.qos-nodes :is(button, a, input):focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
.qos-nodes button:active:not(:disabled) { transform: scale(0.98); }
@media (prefers-reduced-motion: reduce) {
  .qos-nodes button:active:not(:disabled) { transform: none; }
}
@container qos-nodes (min-width: 680px) {
  .qos-target-fields { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .qos-results li { grid-template-columns: minmax(0, 1.2fr) minmax(0, 2fr) auto; align-items: center; column-gap: 20px; }
}
/* One row: identity, status, resources, service. Subgrid keeps the header on the same edges. */
@container qos-nodes (min-width: 840px) {
  .qos-ledger {
    grid-template-columns: minmax(0, 1.15fr) minmax(8.5rem, 0.95fr) minmax(14.5rem, 1.15fr) minmax(9rem, auto);
    column-gap: 20px;
  }
  .qos-fleet, .qos-ledger-foot { grid-column: 1 / -1; }
  .qos-ledger-head {
    display: grid;
    grid-column: 1 / -1;
    grid-template-columns: subgrid;
    align-items: end;
    min-height: 36px;
    padding-bottom: 6px;
    color: var(--qos-muted);
    font-size: 12px;
    font-weight: 400;
    line-height: 1.4;
    letter-spacing: 0.01em;
  }
  .qos-ledger-end { text-align: end; }
  .qos-host-list, .qos-host {
    display: grid;
    grid-column: 1 / -1;
    grid-template-columns: subgrid;
  }
  .qos-host { row-gap: 2px; column-gap: 20px; padding: 12px 0; }
  .qos-host > .qos-host-id { grid-column: 1; grid-row: 1; align-self: center; }
  .qos-host > .qos-host-state {
    grid-column: 2;
    grid-row: 1;
    flex-direction: row;
    flex-wrap: wrap;
    align-items: center;
    justify-content: flex-start;
    align-self: center;
    max-width: none;
  }
  .qos-host > .qos-host-state .qos-host-seen { justify-content: flex-start; }
  .qos-host > .qos-host-note { grid-column: 2; grid-row: 2; }
  .qos-host > .qos-host-resources {
    grid-column: 3;
    grid-row: 1;
    align-self: center;
    margin-top: 0;
    padding: 0;
    background: none;
  }
  .qos-host > .qos-host-action {
    grid-column: 4;
    grid-row: 1;
    align-self: center;
    justify-content: flex-end;
    margin-top: 0;
    padding-top: 0;
    border-top: 0;
  }
  .qos-host > .qos-row-strip,
  .qos-host > .qos-host-feedback,
  .qos-host > .qos-detail { grid-column: 1 / -1; }
}
</style>
