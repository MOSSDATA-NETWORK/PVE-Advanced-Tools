<script setup lang="ts">
import { computed, nextTick, onMounted, onUnmounted, reactive, ref } from 'vue'
import AppleSelect, { type AppleSelectOption } from './AppleSelect.vue'
import LoadError from './LoadError.vue'
import { appConfirm } from '../dialog'
import {
  checkResponses,
  qosApi,
  requestError,
  type AddQosWhitelistPayload,
  type QosPolicyItem,
  type UpsertQosPolicyPayload,
} from '../api'

interface HostChoice {
  host_id: number
  name: string
  host: string
  managed: boolean
}

type PolicyStatusFilter = 'all' | 'whitelist' | 'throttled'
type PolicyOrigin = 'domestic' | 'international'

const VMID_REGEX = /^[1-9]\d{0,8}$/
const MAX_WHITELIST_BATCH = 200
const MAX_MBPS = 4_294_967_295
const BUILTIN_INVENTORY_PATH = '/api/v1/native-qos/inventory'

const props = defineProps<{ canControl: boolean }>()

const hosts = ref<HostChoice[]>([])
const policies = ref<QosPolicyItem[]>([])
const endpoint = ref<string | null>(null)

const selectedHostId = ref<'all' | number>('all')
const statusFilter = ref<PolicyStatusFilter>('all')
const searchInput = ref('')

const loading = ref(false)
const refreshing = ref(false)
const loaded = ref(false)
const loadError = ref('')
const feedbackSuccess = ref('')
const feedbackError = ref('')
const rowBusyId = ref<number | null>(null)

// 添加白名单弹窗状态
const whitelistModalOpen = ref(false)
const whitelistSubmitting = ref(false)
const whitelistError = ref('')
const whitelistForm = reactive<{
  hostId: number | null
  vmidsText: string
  origin: PolicyOrigin | null
}>({
  hostId: null,
  vmidsText: '',
  origin: null,
})

// 新增 / 编辑策略弹窗状态
const policyModalOpen = ref(false)
const policyModalMode = ref<'create' | 'edit'>('create')
const policyModalHint = ref('')
const policySubmitting = ref(false)
const policyError = ref('')
const policyForm = reactive<{
  hostId: number | null
  vmid: string
  origin: PolicyOrigin
  enabled: boolean
  initialMbps: string
  net2Mbps: string
  cpuCores: string
  mbpsRd: string
  mbpsWr: string
  iopsRd: string
  iopsWr: string
}>({
  hostId: null,
  vmid: '',
  origin: 'domestic',
  enabled: true,
  initialMbps: '',
  net2Mbps: '',
  cpuCores: '',
  mbpsRd: '',
  mbpsWr: '',
  iopsRd: '',
  iopsWr: '',
})

let alive = true
let requestSeq = 0

const originOptions: AppleSelectOption[] = [
  { value: 'domestic', label: '国内 (domestic)' },
  { value: 'international', label: '国际 (international)' },
]

const whitelistOriginOptions: AppleSelectOption[] = [
  { value: null, label: '默认（自动 / 保留已有）' },
  { value: 'domestic', label: '国内 (domestic)' },
  { value: 'international', label: '国际 (international)' },
]

const hostFilterOptions = computed<AppleSelectOption[]>(() => {
  const opts: AppleSelectOption[] = [{ value: 'all', label: '全部宿主机' }]
  const managed = hosts.value.filter(h => h.managed)
  const unmanaged = hosts.value.filter(h => !h.managed)
  const useGroups = managed.length > 0 && unmanaged.length > 0
  for (const h of managed) {
    opts.push({
      value: h.host_id,
      label: h.name,
      desc: h.host,
      group: useGroups ? '已接入 QoS' : undefined,
    })
  }
  for (const h of unmanaged) {
    opts.push({
      value: h.host_id,
      label: h.name,
      desc: `${h.host} · 未接入`,
      group: useGroups ? '其他宿主机' : undefined,
    })
  }
  return opts
})

const hostPickerOptions = computed<AppleSelectOption[]>(() => {
  const managed = hosts.value.filter(h => h.managed)
  const unmanaged = hosts.value.filter(h => !h.managed)
  const useGroups = managed.length > 0 && unmanaged.length > 0
  const opts: AppleSelectOption[] = []
  for (const h of managed) {
    opts.push({
      value: h.host_id,
      label: h.name,
      desc: h.host,
      group: useGroups ? '已接入 QoS' : undefined,
    })
  }
  for (const h of unmanaged) {
    opts.push({
      value: h.host_id,
      label: h.name,
      desc: `${h.host} · 未接入`,
      group: useGroups ? '其他宿主机' : undefined,
    })
  }
  return opts
})

const totalCount = computed(() => policies.value.length)
const throttledCount = computed(() => policies.value.filter(item => item.enabled).length)
const whitelistCount = computed(() => policies.value.filter(item => !item.enabled).length)

const isExternalEndpoint = computed(() =>
  endpoint.value !== null && endpoint.value !== '' && !endpoint.value.includes(BUILTIN_INVENTORY_PATH),
)

const hasActiveFilter = computed(() =>
  selectedHostId.value !== 'all' || statusFilter.value !== 'all' || searchInput.value.trim() !== '',
)

const filteredPolicies = computed(() => {
  const q = searchInput.value.trim().toLowerCase()
  return policies.value.filter(item => {
    if (statusFilter.value === 'whitelist' && item.enabled) return false
    if (statusFilter.value === 'throttled' && !item.enabled) return false
    if (q) {
      const matchId = item.vmid.toLowerCase().includes(q)
      const matchName = (item.vm_name ?? '').toLowerCase().includes(q)
      const matchHost = selectedHostId.value === 'all' && item.host_name.toLowerCase().includes(q)
      if (!matchId && !matchName && !matchHost) return false
    }
    return true
  })
})

const parsedWhitelistPreview = computed(() => parseWhitelistVmids(whitelistForm.vmidsText))

function isWhitelistPlaceholder(item: QosPolicyItem): boolean {
  return !item.enabled && item.initial_mbps === 0 && !item.cpu_cores && !item.mbps_rd
}

function formatRate(value: number): string {
  if (!Number.isFinite(value)) return '0'
  if (Math.abs(value - Math.round(value)) < 0.005) return String(Math.round(value))
  return String(Number(value.toFixed(2)))
}

function originLabel(origin: string): string {
  if (origin === 'domestic') return '国内'
  if (origin === 'international') return '国际'
  return origin
}

function hasDiskQuota(item: QosPolicyItem): boolean {
  return item.mbps_rd != null || item.mbps_wr != null || item.iops_rd != null || item.iops_wr != null
}

function defaultHostId(): number | null {
  if (typeof selectedHostId.value === 'number') return selectedHostId.value
  const firstManaged = hosts.value.find(h => h.managed)
  if (firstManaged) return firstManaged.host_id
  return hosts.value[0]?.host_id ?? null
}

function parseWhitelistVmids(raw: string): {
  vmids: string[]
  invalid: string[]
  duplicates: number
} {
  const tokens = raw.split(/[\s,，;；]+/).map(s => s.trim()).filter(Boolean)
  const seen = new Set<string>()
  const vmids: string[] = []
  const invalid: string[] = []
  let duplicates = 0
  for (const token of tokens) {
    if (!VMID_REGEX.test(token)) {
      invalid.push(token)
      continue
    }
    if (seen.has(token)) {
      duplicates += 1
      continue
    }
    seen.add(token)
    vmids.push(token)
  }
  return { vmids, invalid, duplicates }
}

async function fetchMeta() {
  const [nodesOutcome, settingsOutcome] = await Promise.all([
    qosApi.nodes().then(
      res => ({ ok: true as const, res }),
      () => ({ ok: false as const }),
    ),
    qosApi.settings().then(
      res => ({ ok: true as const, res }),
      () => ({ ok: false as const }),
    ),
  ])
  if (!alive) return
  if (nodesOutcome.ok && nodesOutcome.res?.ok && Array.isArray(nodesOutcome.res.data)) {
    const list: HostChoice[] = []
    for (const raw of nodesOutcome.res.data) {
      if (raw && typeof raw.host_id === 'number' && typeof raw.name === 'string') {
        list.push({
          host_id: raw.host_id,
          name: raw.name,
          host: typeof raw.host === 'string' ? raw.host : '',
          managed: Boolean(raw.managed),
        })
      }
    }
    hosts.value = list
  }
  if (settingsOutcome.ok && settingsOutcome.res?.ok && typeof settingsOutcome.res.data?.endpoint === 'string') {
    endpoint.value = settingsOutcome.res.data.endpoint.trim()
  }
}

async function fetchPolicies(options: { silent?: boolean } = {}) {
  if (!alive) return
  const seq = ++requestSeq
  if (!loaded.value) loading.value = true
  refreshing.value = true
  if (!options.silent) {
    feedbackError.value = ''
    if (!loaded.value) loadError.value = ''
  }

  try {
    const params = typeof selectedHostId.value === 'number' ? { host_id: selectedHostId.value } : undefined
    const res = await qosApi.policies(params)
    if (!alive || seq !== requestSeq) return
    checkResponses(res)
    if (!Array.isArray(res.data)) throw new Error('策略列表格式异常')
    policies.value = res.data
    loadError.value = ''
    loaded.value = true
  } catch (error) {
    if (!alive || seq !== requestSeq) return
    const message = requestError(error)
    if (loaded.value) {
      feedbackError.value = message
    } else {
      loadError.value = message
    }
  } finally {
    if (alive && seq === requestSeq) {
      loading.value = false
      refreshing.value = false
    }
  }
}

function onHostChange(value: string | number | null) {
  const next = typeof value === 'number' ? value : 'all'
  if (next === selectedHostId.value) return
  selectedHostId.value = next
  void fetchPolicies()
}

function resetFilters() {
  const hostChanged = selectedHostId.value !== 'all'
  selectedHostId.value = 'all'
  statusFilter.value = 'all'
  searchInput.value = ''
  if (hostChanged) void fetchPolicies()
}

function clearFeedback() {
  feedbackSuccess.value = ''
  feedbackError.value = ''
}

// ---------- 添加白名单弹窗 ----------
function openWhitelistModal() {
  if (!props.canControl) return
  whitelistForm.hostId = defaultHostId()
  whitelistForm.vmidsText = ''
  whitelistForm.origin = null
  whitelistError.value = ''
  whitelistModalOpen.value = true
  void nextTick(() => document.getElementById('qos-wl-vmids')?.focus())
}

function closeWhitelistModal() {
  if (whitelistSubmitting.value) return
  whitelistModalOpen.value = false
  whitelistError.value = ''
}

async function submitWhitelist() {
  if (!props.canControl || whitelistSubmitting.value) return
  whitelistError.value = ''
  if (whitelistForm.hostId == null) {
    whitelistError.value = '请选择目标宿主机。'
    return
  }
  const { vmids, invalid } = parseWhitelistVmids(whitelistForm.vmidsText)
  if (invalid.length > 0) {
    const sample = invalid.slice(0, 5).join('、')
    whitelistError.value = `包含无效 VMID（须为 1–999999999 的正整数）：${sample}${invalid.length > 5 ? ' 等' : ''}`
    return
  }
  if (vmids.length === 0) {
    whitelistError.value = '请至少输入一个有效的 VMID。'
    return
  }
  if (vmids.length > MAX_WHITELIST_BATCH) {
    whitelistError.value = `单次最多添加 ${MAX_WHITELIST_BATCH} 台 VM，当前共 ${vmids.length} 台。`
    return
  }

  whitelistSubmitting.value = true
  try {
    const payload: AddQosWhitelistPayload = {
      host_id: whitelistForm.hostId,
      vmids,
      origin: whitelistForm.origin,
    }
    const res = await qosApi.addWhitelist(payload)
    if (!alive) return
    checkResponses(res)
    const data = res.data
    whitelistModalOpen.value = false
    feedbackError.value = ''
    if (data) {
      feedbackSuccess.value = `已将 ${data.vmids.length} 台 VM 加入白名单（新增 ${data.inserted} 条，已有策略转白名单 ${data.updated} 条）；节点 30 秒内自动释放限速。`
    } else {
      feedbackSuccess.value = `已将 ${vmids.length} 台 VM 加入 QoS 白名单；节点 30 秒内自动释放限速。`
    }
    await fetchPolicies({ silent: true })
  } catch (error) {
    if (!alive) return
    whitelistError.value = requestError(error)
  } finally {
    if (alive) whitelistSubmitting.value = false
  }
}

// ---------- 新增 / 编辑策略弹窗 ----------
function openCreatePolicy() {
  if (!props.canControl) return
  policyModalMode.value = 'create'
  policyModalHint.value = ''
  policyError.value = ''
  policyForm.hostId = defaultHostId()
  policyForm.vmid = ''
  policyForm.origin = 'domestic'
  policyForm.enabled = true
  policyForm.initialMbps = ''
  policyForm.net2Mbps = ''
  policyForm.cpuCores = ''
  policyForm.mbpsRd = ''
  policyForm.mbpsWr = ''
  policyForm.iopsRd = ''
  policyForm.iopsWr = ''
  policyModalOpen.value = true
  void nextTick(() => document.getElementById('qos-policy-vmid')?.focus())
}

function openEditPolicy(item: QosPolicyItem, options: { forceEnable?: boolean } = {}) {
  if (!props.canControl) return
  policyModalMode.value = 'edit'
  policyModalHint.value = options.forceEnable
    ? '该条目为仅白名单占位，恢复限速前请填写 net0 基础带宽及其他可选额度。'
    : ''
  policyError.value = ''
  policyForm.hostId = item.host_id
  policyForm.vmid = item.vmid
  policyForm.origin = item.origin === 'international' ? 'international' : 'domestic'
  policyForm.enabled = options.forceEnable ? true : item.enabled
  policyForm.initialMbps = item.initial_mbps > 0 ? String(item.initial_mbps) : (options.forceEnable ? '' : '0')
  policyForm.net2Mbps = item.net2_mbps != null && item.net2_mbps > 0 ? String(item.net2_mbps) : ''
  policyForm.cpuCores = item.cpu_cores != null ? String(item.cpu_cores) : ''
  policyForm.mbpsRd = item.mbps_rd != null ? String(item.mbps_rd) : ''
  policyForm.mbpsWr = item.mbps_wr != null ? String(item.mbps_wr) : ''
  policyForm.iopsRd = item.iops_rd != null ? String(item.iops_rd) : ''
  policyForm.iopsWr = item.iops_wr != null ? String(item.iops_wr) : ''
  policyModalOpen.value = true
  void nextTick(() => document.getElementById('qos-policy-net0')?.focus())
}

function closePolicyModal() {
  if (policySubmitting.value) return
  policyModalOpen.value = false
  policyError.value = ''
  policyModalHint.value = ''
}

function onPolicyOriginChange(val: string | number | null) {
  if (policyModalMode.value === 'edit') return
  const next: PolicyOrigin = val === 'international' ? 'international' : 'domestic'
  policyForm.origin = next
  if (next !== 'domestic') {
    policyForm.net2Mbps = ''
  }
}

function parseOptionalBoundedInt(
  raw: string,
  min: number,
  max: number,
): { present: boolean; value: number | null; valid: boolean } {
  const s = raw.trim()
  if (!s) return { present: false, value: null, valid: true }
  if (!/^\d+$/.test(s)) return { present: true, value: null, valid: false }
  const n = Number(s)
  if (!Number.isInteger(n) || n < min || n > max) {
    return { present: true, value: null, valid: false }
  }
  return { present: true, value: n, valid: true }
}

function parseOptionalPositiveNumber(raw: string): { present: boolean; value: number | null; valid: boolean } {
  const s = raw.trim()
  if (!s) return { present: false, value: null, valid: true }
  const n = Number(s)
  if (!Number.isFinite(n) || n <= 0) return { present: true, value: null, valid: false }
  return { present: true, value: n, valid: true }
}

function parseOptionalPositiveInt(raw: string): { present: boolean; value: number | null; valid: boolean } {
  const s = raw.trim()
  if (!s) return { present: false, value: null, valid: true }
  if (!/^[1-9]\d*$/.test(s)) return { present: true, value: null, valid: false }
  const n = Number(s)
  if (!Number.isSafeInteger(n) || n <= 0) return { present: true, value: null, valid: false }
  return { present: true, value: n, valid: true }
}

async function submitPolicy() {
  if (!props.canControl || policySubmitting.value) return
  policyError.value = ''

  if (policyForm.hostId == null) {
    policyError.value = '请选择宿主机。'
    return
  }
  const vmid = policyForm.vmid.trim()
  if (!VMID_REGEX.test(vmid)) {
    policyError.value = 'VMID 须为 1–999999999 的正整数。'
    return
  }

  // net0 带宽校验（整数 Mbps，上限 u32::MAX）
  const net0Raw = policyForm.initialMbps.trim()
  let initialMbps = 0
  if (policyForm.enabled) {
    const parsed = parseOptionalBoundedInt(net0Raw, 1, MAX_MBPS)
    if (!parsed.present || !parsed.valid || parsed.value == null) {
      policyError.value = `限速纳管模式下，net0 带宽须为 1–${MAX_MBPS} 的正整数（Mbps）。`
      return
    }
    initialMbps = parsed.value
  } else {
    const parsed = parseOptionalBoundedInt(net0Raw, 0, MAX_MBPS)
    if (!parsed.valid) {
      policyError.value = `白名单模式下，net0 带宽须为 0–${MAX_MBPS} 的非负整数（Mbps），或留空默认 0。`
      return
    }
    initialMbps = parsed.value ?? 0
  }

  // net2 带宽校验（仅 domestic 可填，非负整数 Mbps，上限 u32::MAX）
  let net2Mbps: number | null = null
  if (policyForm.origin === 'domestic') {
    const parsed = parseOptionalBoundedInt(policyForm.net2Mbps, 0, MAX_MBPS)
    if (!parsed.valid) {
      policyError.value = `net2 带宽须为 0–${MAX_MBPS} 的非负整数（Mbps），或留空。`
      return
    }
    net2Mbps = parsed.value
  }

  // CPU 核数校验（可选正整数）
  const cpuParsed = parseOptionalPositiveInt(policyForm.cpuCores)
  if (!cpuParsed.valid) {
    policyError.value = 'CPU 核数须为正整数（或留空）。'
    return
  }

  // 磁盘四项额度校验（须全填正数或全留空）
  const rdMbps = parseOptionalPositiveNumber(policyForm.mbpsRd)
  const wrMbps = parseOptionalPositiveNumber(policyForm.mbpsWr)
  const rdIops = parseOptionalPositiveInt(policyForm.iopsRd)
  const wrIops = parseOptionalPositiveInt(policyForm.iopsWr)
  const diskFlags = [rdMbps.present, wrMbps.present, rdIops.present, wrIops.present]
  const filledDiskCount = diskFlags.filter(Boolean).length
  if (filledDiskCount > 0 && filledDiskCount < 4) {
    policyError.value = '磁盘四项额度（读/写 MB/s 与读/写 IOPS）须全填正数或全留空。'
    return
  }
  if (filledDiskCount === 4) {
    if (!rdMbps.valid || !wrMbps.valid) {
      policyError.value = '磁盘读/写带宽（MB/s）须为大于 0 的数值。'
      return
    }
    if (!rdIops.valid || !wrIops.valid) {
      policyError.value = '磁盘读/写 IOPS 须为正整数。'
      return
    }
  }

  const payload: UpsertQosPolicyPayload = {
    host_id: policyForm.hostId,
    vmid,
    origin: policyForm.origin,
    initial_mbps: initialMbps,
    net2_mbps: net2Mbps,
    enabled: policyForm.enabled,
    cpu_cores: cpuParsed.value,
    mbps_rd: filledDiskCount === 4 ? rdMbps.value : null,
    mbps_wr: filledDiskCount === 4 ? wrMbps.value : null,
    iops_rd: filledDiskCount === 4 ? rdIops.value : null,
    iops_wr: filledDiskCount === 4 ? wrIops.value : null,
  }

  policySubmitting.value = true
  try {
    const res = await qosApi.upsertPolicy(payload)
    if (!alive) return
    checkResponses(res)
    policyModalOpen.value = false
    feedbackError.value = ''
    feedbackSuccess.value = policyForm.enabled
      ? `已保存 VM ${vmid} 的限速策略。`
      : `已保存 VM ${vmid} 为白名单免限速；节点 30 秒内自动释放限速。`
    await fetchPolicies({ silent: true })
  } catch (error) {
    if (!alive) return
    policyError.value = requestError(error)
  } finally {
    if (alive) policySubmitting.value = false
  }
}

// ---------- 行操作 ----------
async function handleAddToWhitelist(item: QosPolicyItem) {
  if (!props.canControl || rowBusyId.value != null) return
  const confirmed = await appConfirm(
    `确认将 VM ${item.vmid}（${item.host_name}）加入 QoS 白名单？原有网络/CPU/磁盘限速额度会保留，节点将在 30 秒内自动释放限速，后续可随时一键恢复。`,
    { title: '加入 QoS 白名单', confirmText: '加入白名单' },
  )
  if (!confirmed || !alive) return

  rowBusyId.value = item.id
  clearFeedback()
  try {
    const res = await qosApi.setPolicyEnabled(item.id, false)
    if (!alive) return
    checkResponses(res)
    feedbackSuccess.value = `已将 VM ${item.vmid} 加入白名单（原额度已保留，节点 30 秒内自动释放限速）。`
    await fetchPolicies({ silent: true })
  } catch (error) {
    if (!alive) return
    feedbackError.value = requestError(error)
  } finally {
    if (alive) rowBusyId.value = null
  }
}

async function handleRestoreThrottle(item: QosPolicyItem) {
  if (!props.canControl || rowBusyId.value != null) return
  if (isWhitelistPlaceholder(item)) {
    openEditPolicy(item, { forceEnable: true })
    return
  }
  const confirmed = await appConfirm(
    `确认恢复 VM ${item.vmid}（${item.host_name}）的 QoS 限速纳管？节点将按已配置的额度重新执行限速。`,
    { title: '恢复限速纳管', confirmText: '恢复限速' },
  )
  if (!confirmed || !alive) return

  rowBusyId.value = item.id
  clearFeedback()
  try {
    const res = await qosApi.setPolicyEnabled(item.id, true)
    if (!alive) return
    checkResponses(res)
    feedbackSuccess.value = `已恢复 VM ${item.vmid} 的 QoS 限速纳管。`
    await fetchPolicies({ silent: true })
  } catch (error) {
    if (!alive) return
    feedbackError.value = requestError(error)
  } finally {
    if (alive) rowBusyId.value = null
  }
}

async function handleDelete(item: QosPolicyItem) {
  if (!props.canControl || rowBusyId.value != null) return
  const actionLabel = item.enabled ? '删除策略' : '移出白名单并删除记录'
  const confirmed = await appConfirm(
    `确认${actionLabel}：VM ${item.vmid}（${item.host_name}）？删除后将不再出现在面板内置清单中，此操作不可撤销。`,
    { title: '确认删除', confirmText: '删除', danger: true },
  )
  if (!confirmed || !alive) return

  rowBusyId.value = item.id
  clearFeedback()
  try {
    const res = await qosApi.deletePolicy(item.id)
    if (!alive) return
    checkResponses(res)
    feedbackSuccess.value = `已删除 VM ${item.vmid} 的策略记录。`
    await fetchPolicies({ silent: true })
  } catch (error) {
    if (!alive) return
    feedbackError.value = requestError(error)
  } finally {
    if (alive) rowBusyId.value = null
  }
}

function onKeydown(e: KeyboardEvent) {
  if (e.key !== 'Escape') return
  if (whitelistModalOpen.value) {
    e.preventDefault()
    closeWhitelistModal()
  } else if (policyModalOpen.value) {
    e.preventDefault()
    closePolicyModal()
  }
}

onMounted(() => {
  window.addEventListener('keydown', onKeydown)
  void fetchMeta()
  void fetchPolicies()
})

onUnmounted(() => {
  alive = false
  requestSeq += 1
  window.removeEventListener('keydown', onKeydown)
})
</script>

<template>
  <section class="qos-policies" aria-labelledby="qos-policies-title" :aria-busy="loading || refreshing ? 'true' : undefined">
    <div class="qos-policies-head">
      <div>
        <h3 id="qos-policies-title">VM 策略与白名单</h3>
        <p class="qos-policies-lead">
          管理各宿主机的 VM 限速策略与白名单豁免；加入白名单会保留原有额度，便于随时恢复。
        </p>
      </div>
      <div class="qos-policies-head-actions">
        <button
          type="button"
          class="btn btn-secondary qos-head-btn"
          :disabled="refreshing"
          @click="fetchPolicies()"
        >{{ refreshing ? '刷新中…' : '刷新' }}</button>
        <button
          v-if="canControl"
          type="button"
          class="btn btn-secondary qos-head-btn"
          :disabled="hosts.length === 0"
          @click="openCreatePolicy"
        >新增 VM 策略</button>
        <button
          v-if="canControl"
          type="button"
          class="btn btn-primary qos-head-btn"
          :disabled="hosts.length === 0"
          @click="openWhitelistModal"
        >添加白名单 VM</button>
      </div>
    </div>

    <p v-if="!canControl" class="qos-readonly-note">当前账号仅可查看策略与白名单；新增、编辑、豁免和删除需要超级管理员权限。</p>

    <!-- 顶部 3 项 KPI -->
    <div class="qos-kpi-grid" role="region" aria-label="策略与白名单统计">
      <div class="qos-kpi">
        <span class="qos-kpi-label">总策略 VM 数</span>
        <span class="qos-kpi-value">{{ loaded ? totalCount : '—' }}</span>
        <span class="qos-kpi-meta">{{ selectedHostId === 'all' ? '全部宿主机范围' : '当前宿主机范围' }}</span>
      </div>
      <div class="qos-kpi">
        <span class="qos-kpi-label">限速纳管中</span>
        <span class="qos-kpi-value" :data-tone="loaded && throttledCount > 0 ? 'busy' : undefined">
          {{ loaded ? throttledCount : '—' }}
        </span>
        <span class="qos-kpi-meta">按节点规则与额度生效</span>
      </div>
      <div class="qos-kpi" :class="{ 'qos-kpi-whitelist': loaded && whitelistCount > 0 }">
        <div class="qos-kpi-head">
          <span class="qos-kpi-label">白名单免限速</span>
          <span v-if="loaded && whitelistCount > 0" class="qos-pill" data-tone="ok">豁免生效</span>
        </div>
        <span class="qos-kpi-value" :data-tone="loaded && whitelistCount > 0 ? 'ok' : undefined">
          {{ loaded ? whitelistCount : '—' }}
        </span>
        <span class="qos-kpi-meta">自动释放网络、CPU 与磁盘限速</span>
      </div>
    </div>

    <!-- 生效提示条 -->
    <div class="qos-notice" :class="{ 'qos-notice-warn': isExternalEndpoint }">
      <p class="qos-notice-text">
        设为白名单后，节点通常在 30 秒内自动释放该 VM 的网络/CPU/磁盘限速并恢复原始配置。
      </p>
      <p v-if="isExternalEndpoint" class="qos-notice-sub">
        <span>当前节点使用外部清单（<bdi class="qos-notice-url">{{ endpoint }}</bdi>），本页白名单适用于面板内置清单（<code>{{ BUILTIN_INVENTORY_PATH }}</code>）。</span>
        <router-link class="qos-quiet-link" to="/qos?tab=templates">前往资源规则查看</router-link>
      </p>
      <p v-else-if="endpoint === ''" class="qos-notice-sub">
        <span>当前全局清单地址为空，已启用节点暂不拉取清单；如需启用内置清单，请先在资源规则中配置。</span>
        <router-link class="qos-quiet-link" to="/qos?tab=templates">前往资源规则</router-link>
      </p>
    </div>

    <!-- 筛选与搜索栏 -->
    <div class="qos-controls">
      <div class="qos-control-host">
        <AppleSelect
          :model-value="selectedHostId"
          :options="hostFilterOptions"
          size="sm"
          placeholder="全部宿主机"
          :menu-min-width="220"
          @change="onHostChange"
        />
      </div>

      <div class="qos-segmented" role="group" aria-label="策略状态筛选">
        <button
          type="button"
          class="qos-seg-btn"
          :class="{ active: statusFilter === 'all' }"
          :aria-pressed="statusFilter === 'all'"
          @click="statusFilter = 'all'"
        >全部 ({{ totalCount }})</button>
        <button
          type="button"
          class="qos-seg-btn"
          :class="{ active: statusFilter === 'whitelist' }"
          :aria-pressed="statusFilter === 'whitelist'"
          @click="statusFilter = 'whitelist'"
        >白名单豁免 ({{ whitelistCount }})</button>
        <button
          type="button"
          class="qos-seg-btn"
          :class="{ active: statusFilter === 'throttled' }"
          :aria-pressed="statusFilter === 'throttled'"
          @click="statusFilter = 'throttled'"
        >限速纳管 ({{ throttledCount }})</button>
      </div>

      <div class="qos-search-wrap">
        <svg class="qos-search-icon" viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true">
          <circle cx="11" cy="11" r="8" />
          <path d="M21 21l-4.35-4.35" />
        </svg>
        <input
          v-model="searchInput"
          type="search"
          class="form-input qos-search-input"
          placeholder="搜索 VMID 或名称"
          aria-label="按 VMID 或 VM 名称搜索"
          autocomplete="off"
          spellcheck="false"
        />
        <button
          v-if="searchInput"
          type="button"
          class="qos-search-clear"
          aria-label="清空搜索"
          @click="searchInput = ''"
        >×</button>
      </div>
    </div>

    <div v-if="feedbackSuccess" class="qos-banner qos-banner-ok" role="status">
      <span>{{ feedbackSuccess }}</span>
      <button type="button" class="qos-banner-close" aria-label="关闭提示" @click="feedbackSuccess = ''">×</button>
    </div>

    <div v-if="feedbackError && loaded" class="qos-banner qos-banner-err" role="alert">
      <span>{{ feedbackError }}</span>
      <button type="button" class="qos-text-btn" @click="fetchPolicies()">重试</button>
    </div>

    <!-- 错误 / 加载 / 空态 / 表格 -->
    <LoadError v-if="loadError && !loaded" :message="loadError" @retry="fetchPolicies()" />

    <div v-else-if="loading && !loaded" class="qos-loading" role="status">
      <div class="spinner" aria-hidden="true"></div>
      <span class="qos-loading-label">正在加载 VM 策略与白名单…</span>
    </div>

    <div v-else-if="loaded && filteredPolicies.length === 0" class="qos-empty-box">
      <template v-if="hasActiveFilter">
        <p class="qos-empty-title">暂无符合筛选条件的记录</p>
        <p class="qos-empty-desc">尝试切换宿主机、状态分组或清空搜索关键词。</p>
        <button type="button" class="btn btn-secondary btn-sm" @click="resetFilters">重置筛选</button>
      </template>
      <template v-else>
        <p class="qos-empty-title">尚未配置任何 VM 策略或白名单</p>
        <p class="qos-empty-desc">
          {{ canControl ? '点击右上角「添加白名单 VM」或「新增 VM 策略」即可快速配置。' : '当前没有已登记的 VM 策略或白名单条目。' }}
        </p>
      </template>
    </div>

    <div v-else class="qos-table-shell" :class="{ 'is-updating': refreshing }">
      <div class="table-container qos-table-wrap">
        <table class="qos-policy-table">
          <thead>
            <tr>
              <th class="col-vm">VM</th>
              <th class="col-status">状态</th>
              <th class="col-net">网络额度</th>
              <th class="col-cpu">CPU 核数</th>
              <th class="col-disk">磁盘额度</th>
              <th v-if="canControl" class="col-actions">操作</th>
            </tr>
          </thead>
          <tbody>
            <tr
              v-for="item in filteredPolicies"
              :key="item.id"
              :class="{ 'row-whitelist': !item.enabled }"
            >
              <!-- VM 列 -->
              <td class="col-vm">
                <div class="vm-id-line">
                  <span class="vm-id-code">{{ item.vmid }}</span>
                  <span
                    v-if="item.origin"
                    class="vm-tag"
                    :class="`vm-tag-origin-${item.origin === 'domestic' ? 'domestic' : item.origin === 'international' ? 'intl' : 'other'}`"
                  >{{ originLabel(item.origin) }}</span>
                </div>
                <div v-if="item.vm_name" class="vm-name" :title="item.vm_name">{{ item.vm_name }}</div>
                <div v-if="selectedHostId === 'all'" class="vm-host-row">
                  <span class="vm-tag vm-tag-host" :title="`${item.host_name} (#${item.host_id})`">{{ item.host_name }}</span>
                </div>
              </td>

              <!-- 状态列 -->
              <td class="col-status">
                <span class="qos-pill" :data-tone="item.enabled ? 'busy' : 'ok'">
                  {{ item.enabled ? '限速纳管' : '白名单免限速' }}
                </span>
              </td>

              <!-- 网络额度列 -->
              <td class="col-net">
                <template v-if="isWhitelistPlaceholder(item)">
                  <span class="policy-placeholder-tag">仅白名单占位（未设额度）</span>
                </template>
                <div v-else class="quota-stack">
                  <div class="quota-line">
                    <span class="quota-key">net0</span>
                    <span class="quota-val">{{ formatRate(item.initial_mbps) }} Mbps</span>
                  </div>
                  <div v-if="item.net2_mbps != null && item.net2_mbps > 0" class="quota-line">
                    <span class="quota-key">net2</span>
                    <span class="quota-val">{{ formatRate(item.net2_mbps) }} Mbps</span>
                  </div>
                </div>
              </td>

              <!-- CPU 核数列 -->
              <td class="col-cpu">
                <span v-if="item.cpu_cores != null && item.cpu_cores > 0" class="quota-val">
                  {{ formatRate(item.cpu_cores) }} 核
                </span>
                <span v-else class="res-empty">—</span>
              </td>

              <!-- 磁盘额度列 -->
              <td class="col-disk">
                <div v-if="hasDiskQuota(item)" class="quota-stack">
                  <div class="quota-line">
                    <span class="quota-label">读/写</span>
                    <span class="quota-val">{{ formatRate(item.mbps_rd ?? 0) }}/{{ formatRate(item.mbps_wr ?? 0) }} MB/s</span>
                  </div>
                  <div class="quota-line quota-sub">
                    <span>{{ formatRate(item.iops_rd ?? 0) }}/{{ formatRate(item.iops_wr ?? 0) }} IOPS</span>
                  </div>
                </div>
                <span v-else class="res-empty">—</span>
              </td>

              <!-- 操作列 -->
              <td v-if="canControl" class="col-actions">
                <div class="row-actions">
                  <button
                    v-if="item.enabled"
                    type="button"
                    class="btn btn-secondary btn-sm"
                    :disabled="rowBusyId === item.id"
                    @click="handleAddToWhitelist(item)"
                  >加入白名单</button>
                  <button
                    v-else
                    type="button"
                    class="btn btn-secondary btn-sm"
                    :disabled="rowBusyId === item.id"
                    @click="handleRestoreThrottle(item)"
                  >恢复限速</button>
                  <button
                    type="button"
                    class="btn btn-secondary btn-sm"
                    :disabled="rowBusyId === item.id"
                    @click="openEditPolicy(item)"
                  >编辑</button>
                  <button
                    type="button"
                    class="btn btn-sm qos-text-danger"
                    :disabled="rowBusyId === item.id"
                    @click="handleDelete(item)"
                  >{{ item.enabled ? '删除' : '移出' }}</button>
                </div>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>

    <!-- 弹窗 1：批量添加白名单 VM -->
    <Teleport to="body">
      <div
        v-if="whitelistModalOpen"
        class="modal-overlay"
        role="presentation"
        @click.self="closeWhitelistModal"
      >
        <form
          class="modal qos-modal"
          role="dialog"
          aria-modal="true"
          aria-labelledby="qos-wl-modal-title"
          @submit.prevent="submitWhitelist"
        >
          <div class="modal-header qos-modal-header">
            <h3 id="qos-wl-modal-title">添加白名单 VM</h3>
            <p class="qos-modal-sub">将指定 VM 设为免限速；若该 VM 已有策略记录，会保留其原有额度并切换为白名单。</p>
          </div>
          <div class="modal-body qos-modal-body">
            <div class="qos-modal-field">
              <label class="form-label" for="qos-wl-host">目标宿主机</label>
              <AppleSelect
                id="qos-wl-host"
                v-model="whitelistForm.hostId"
                :options="hostPickerOptions"
                placeholder="请选择宿主机"
                :disabled="whitelistSubmitting"
              />
            </div>

            <div class="qos-modal-field">
              <label class="form-label" for="qos-wl-vmids">VMID 列表</label>
              <textarea
                id="qos-wl-vmids"
                v-model="whitelistForm.vmidsText"
                class="form-input qos-textarea"
                rows="4"
                placeholder="输入单个或多个 VMID，支持逗号、空格或换行分隔&#10;例如：101, 102 103"
                spellcheck="false"
                :disabled="whitelistSubmitting"
              ></textarea>
              <p class="qos-modal-hint">
                每项须为 1–999999999 的正整数，单次最多 {{ MAX_WHITELIST_BATCH }} 台，自动去重。
                <template v-if="parsedWhitelistPreview.vmids.length > 0">
                  已识别 <strong>{{ parsedWhitelistPreview.vmids.length }}</strong> 台
                  <template v-if="parsedWhitelistPreview.duplicates > 0">（已去重 {{ parsedWhitelistPreview.duplicates }} 项）</template>
                </template>
              </p>
            </div>

            <div class="qos-modal-field">
              <label class="form-label" for="qos-wl-origin">线路（可选）</label>
              <AppleSelect
                id="qos-wl-origin"
                v-model="whitelistForm.origin"
                :options="whitelistOriginOptions"
                placeholder="默认（自动 / 保留已有）"
                :disabled="whitelistSubmitting"
              />
            </div>

            <p v-if="whitelistError" class="qos-modal-error" role="alert">{{ whitelistError }}</p>
          </div>
          <div class="modal-footer">
            <button type="button" class="btn btn-secondary" :disabled="whitelistSubmitting" @click="closeWhitelistModal">取消</button>
            <button type="submit" class="btn btn-primary" :disabled="whitelistSubmitting">
              {{ whitelistSubmitting ? '提交中…' : '加入白名单' }}
            </button>
          </div>
        </form>
      </div>
    </Teleport>

    <!-- 弹窗 2：新增 / 编辑 VM 策略 -->
    <Teleport to="body">
      <div
        v-if="policyModalOpen"
        class="modal-overlay"
        role="presentation"
        @click.self="closePolicyModal"
      >
        <form
          class="modal qos-modal qos-modal-wide"
          role="dialog"
          aria-modal="true"
          aria-labelledby="qos-policy-modal-title"
          @submit.prevent="submitPolicy"
        >
          <div class="modal-header qos-modal-header">
            <h3 id="qos-policy-modal-title">
              {{ policyModalMode === 'create' ? '新增 VM 策略' : `编辑 VM ${policyForm.vmid} 策略` }}
            </h3>
            <p v-if="policyModalHint" class="qos-modal-callout">{{ policyModalHint }}</p>
          </div>
          <div class="modal-body qos-modal-body">
            <div class="qos-modal-row2">
              <div class="qos-modal-field">
                <label class="form-label" for="qos-policy-host">宿主机</label>
                <AppleSelect
                  id="qos-policy-host"
                  v-model="policyForm.hostId"
                  :options="hostPickerOptions"
                  placeholder="请选择宿主机"
                  :disabled="policySubmitting || policyModalMode === 'edit'"
                />
              </div>
              <div class="qos-modal-field">
                <label class="form-label" for="qos-policy-vmid">VMID</label>
                <input
                  id="qos-policy-vmid"
                  v-model="policyForm.vmid"
                  class="form-input"
                  inputmode="numeric"
                  placeholder="例如 101"
                  autocomplete="off"
                  :readonly="policyModalMode === 'edit'"
                  :disabled="policySubmitting"
                />
              </div>
            </div>

            <div class="qos-modal-row2">
              <div class="qos-modal-field">
                <label class="form-label" for="qos-policy-origin">线路</label>
                <AppleSelect
                  id="qos-policy-origin"
                  :model-value="policyForm.origin"
                  :options="originOptions"
                  :disabled="policySubmitting || policyModalMode === 'edit'"
                  @change="onPolicyOriginChange"
                />
                <p v-if="policyModalMode === 'edit'" class="qos-modal-hint">
                  编辑时不可更换线路；如需调整线路，请新建对应线路策略后删除旧记录。
                </p>
              </div>
              <div class="qos-modal-field">
                <span class="form-label">模式</span>
                <div class="qos-mode-switch" role="group" aria-label="策略模式">
                  <button
                    type="button"
                    class="qos-mode-btn"
                    :class="{ active: policyForm.enabled }"
                    :aria-pressed="policyForm.enabled"
                    :disabled="policySubmitting"
                    @click="policyForm.enabled = true"
                  >限速纳管</button>
                  <button
                    type="button"
                    class="qos-mode-btn"
                    :class="{ active: !policyForm.enabled }"
                    :aria-pressed="!policyForm.enabled"
                    :disabled="policySubmitting"
                    @click="policyForm.enabled = false"
                  >白名单免限速</button>
                </div>
              </div>
            </div>

            <div class="qos-modal-row2">
              <div class="qos-modal-field">
                <label class="form-label" for="qos-policy-net0">
                  net0 带宽（整数 Mbps{{ policyForm.enabled ? '' : '，可选' }}）{{ policyForm.enabled ? ' *' : '' }}
                </label>
                <input
                  id="qos-policy-net0"
                  v-model="policyForm.initialMbps"
                  class="form-input"
                  inputmode="numeric"
                  autocomplete="off"
                  :placeholder="policyForm.enabled ? '正整数，例如 1000' : '非负整数，留空默认 0'"
                  :disabled="policySubmitting"
                />
              </div>
              <div v-if="policyForm.origin === 'domestic'" class="qos-modal-field">
                <label class="form-label" for="qos-policy-net2">net2 带宽（整数 Mbps，可选）</label>
                <input
                  id="qos-policy-net2"
                  v-model="policyForm.net2Mbps"
                  class="form-input"
                  inputmode="numeric"
                  autocomplete="off"
                  placeholder="非负整数，仅国内线路可填，留空不限"
                  :disabled="policySubmitting"
                />
              </div>
              <div v-else class="qos-modal-field">
                <label class="form-label" for="qos-policy-cpu">CPU 核数（可选）</label>
                <input
                  id="qos-policy-cpu"
                  v-model="policyForm.cpuCores"
                  class="form-input"
                  inputmode="numeric"
                  autocomplete="off"
                  placeholder="正整数，例如 4"
                  :disabled="policySubmitting"
                />
              </div>
            </div>

            <div v-if="policyForm.origin === 'domestic'" class="qos-modal-field">
              <label class="form-label" for="qos-policy-cpu-dom">CPU 核数（可选）</label>
              <input
                id="qos-policy-cpu-dom"
                v-model="policyForm.cpuCores"
                class="form-input"
                inputmode="numeric"
                autocomplete="off"
                placeholder="正整数，例如 4；留空表示不单独指定"
                :disabled="policySubmitting"
              />
            </div>

            <fieldset class="qos-disk-fieldset">
              <legend>磁盘额度（可选，四项须全填正数或全留空）</legend>
              <div class="qos-modal-row2">
                <div class="qos-modal-field">
                  <label class="form-label" for="qos-policy-mbps-rd">读带宽 (MB/s)</label>
                  <input
                    id="qos-policy-mbps-rd"
                    v-model="policyForm.mbpsRd"
                    class="form-input"
                    inputmode="decimal"
                    autocomplete="off"
                    placeholder="例如 400"
                    :disabled="policySubmitting"
                  />
                </div>
                <div class="qos-modal-field">
                  <label class="form-label" for="qos-policy-mbps-wr">写带宽 (MB/s)</label>
                  <input
                    id="qos-policy-mbps-wr"
                    v-model="policyForm.mbpsWr"
                    class="form-input"
                    inputmode="decimal"
                    autocomplete="off"
                    placeholder="例如 400"
                    :disabled="policySubmitting"
                  />
                </div>
                <div class="qos-modal-field">
                  <label class="form-label" for="qos-policy-iops-rd">读 IOPS</label>
                  <input
                    id="qos-policy-iops-rd"
                    v-model="policyForm.iopsRd"
                    class="form-input"
                    inputmode="numeric"
                    autocomplete="off"
                    placeholder="例如 5000"
                    :disabled="policySubmitting"
                  />
                </div>
                <div class="qos-modal-field">
                  <label class="form-label" for="qos-policy-iops-wr">写 IOPS</label>
                  <input
                    id="qos-policy-iops-wr"
                    v-model="policyForm.iopsWr"
                    class="form-input"
                    inputmode="numeric"
                    autocomplete="off"
                    placeholder="例如 5000"
                    :disabled="policySubmitting"
                  />
                </div>
              </div>
            </fieldset>

            <p v-if="policyError" class="qos-modal-error" role="alert">{{ policyError }}</p>
          </div>
          <div class="modal-footer">
            <button type="button" class="btn btn-secondary" :disabled="policySubmitting" @click="closePolicyModal">取消</button>
            <button type="submit" class="btn btn-primary" :disabled="policySubmitting">
              {{ policySubmitting ? '保存中…' : '保存策略' }}
            </button>
          </div>
        </form>
      </div>
    </Teleport>
  </section>
</template>

<style scoped>
.qos-policies {
  display: grid;
  gap: 16px;
  min-width: 0;
}

.qos-policies-head {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: flex-start;
  gap: 12px 16px;
}

.qos-policies-head h3 {
  margin: 0;
  font-size: 16px;
  font-weight: 600;
  line-height: 1.3;
  letter-spacing: -0.011em;
}

.qos-policies-lead,
.qos-readonly-note {
  margin: 4px 0 0;
  color: var(--qos-muted);
  font-size: 13px;
  line-height: 1.5;
}

.qos-readonly-note {
  margin: 0;
}

.qos-policies-head-actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}

.qos-head-btn {
  min-height: 36px;
  padding: 6px 14px;
  font-size: 13px;
}

/* KPI 概览条 */
.qos-kpi-grid {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 12px;
}

.qos-kpi {
  display: flex;
  flex-direction: column;
  gap: 4px;
  min-width: 0;
  padding: 12px 14px;
  border-radius: var(--radius-sm);
  border: 1px solid var(--qos-divider);
  background: var(--qos-surface);
}

.qos-kpi-whitelist {
  border-color: color-mix(in srgb, var(--green) 36%, var(--qos-divider));
  background: color-mix(in srgb, var(--green) 6%, var(--qos-surface));
}

.qos-kpi-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.qos-kpi-label {
  font-size: 12px;
  font-weight: 500;
  color: var(--qos-muted);
  line-height: 1.35;
}

.qos-kpi-value {
  font-size: 24px;
  font-weight: 700;
  line-height: 1.2;
  letter-spacing: -0.02em;
  font-variant-numeric: tabular-nums;
  color: var(--text);
}

.qos-kpi-value[data-tone="ok"] {
  color: var(--qos-tone-ok);
}

.qos-kpi-value[data-tone="busy"] {
  color: var(--qos-tone-busy);
}

.qos-kpi-meta {
  font-size: 12px;
  color: var(--qos-muted);
  line-height: 1.35;
}

/* 生效提示条 */
.qos-notice {
  display: grid;
  gap: 4px;
  padding: 10px 14px;
  border-radius: var(--radius-sm);
  border: 1px solid var(--qos-divider);
  background: var(--qos-surface);
  font-size: 13px;
  line-height: 1.5;
  color: var(--text);
}

.qos-notice-warn {
  border-color: color-mix(in srgb, var(--orange) 38%, var(--qos-divider));
  background: var(--qos-tone-warn-bg);
}

.qos-notice-text {
  margin: 0;
}

.qos-notice-sub {
  margin: 0;
  display: flex;
  flex-wrap: wrap;
  align-items: baseline;
  gap: 4px 10px;
  font-size: 12.5px;
  color: var(--qos-muted);
}

.qos-notice-warn .qos-notice-sub {
  color: var(--qos-tone-warn);
}

.qos-notice-url {
  font-family: var(--mono, ui-monospace, 'SFMono-Regular', Menlo, Consolas, monospace);
  overflow-wrap: anywhere;
}

.qos-notice-sub code {
  padding: 1px 5px;
  border-radius: 4px;
  background: color-mix(in srgb, var(--text) 7%, transparent);
  font-size: 12px;
}

/* 控制栏 */
.qos-controls {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 10px 12px;
}

.qos-control-host {
  flex: 0 1 210px;
  min-width: 168px;
}

.qos-segmented {
  display: inline-flex;
  align-items: center;
  padding: 2px;
  border-radius: var(--radius-xs);
  background: color-mix(in srgb, var(--text) 6%, transparent);
  border: 1px solid var(--qos-divider);
}

.qos-seg-btn {
  min-height: 30px;
  padding: 4px 12px;
  border: 0;
  border-radius: calc(var(--radius-xs) - 2px);
  background: transparent;
  color: var(--qos-muted);
  font-family: inherit;
  font-size: 13px;
  font-weight: 500;
  cursor: pointer;
  white-space: nowrap;
  font-variant-numeric: tabular-nums;
  transition: background-color 0.15s ease, color 0.15s ease, box-shadow 0.15s ease;
}

.qos-seg-btn:hover:not(.active) {
  color: var(--text);
}

.qos-seg-btn.active {
  background: var(--bg-secondary);
  color: var(--text);
  font-weight: 600;
  box-shadow: 0 1px 2px rgb(0 0 0 / 10%);
}

html[data-theme="console"] .qos-segmented {
  background: var(--surface-muted);
  border-color: var(--control-border);
}

html[data-theme="console"] .qos-seg-btn.active {
  background: var(--accent-soft);
  color: var(--accent);
  box-shadow: none;
}

.qos-search-wrap {
  position: relative;
  flex: 1 1 200px;
  min-width: 180px;
  max-width: 280px;
  margin-left: auto;
}

.qos-search-icon {
  position: absolute;
  left: 10px;
  top: 50%;
  transform: translateY(-50%);
  color: var(--qos-muted);
  pointer-events: none;
}

.qos-search-input {
  min-height: 34px;
  padding: 6px 28px 6px 32px;
  font-size: 13px;
}

.qos-search-input::-webkit-search-cancel-button {
  -webkit-appearance: none;
  appearance: none;
}

html[data-theme="console"] .qos-search-input.form-input {
  min-height: 32px;
  padding: 5px 28px 5px 32px;
}

.qos-search-clear {
  position: absolute;
  right: 6px;
  top: 50%;
  transform: translateY(-50%);
  width: 22px;
  height: 22px;
  border: 0;
  border-radius: 50%;
  background: transparent;
  color: var(--qos-muted);
  font-size: 15px;
  line-height: 1;
  cursor: pointer;
  display: inline-flex;
  align-items: center;
  justify-content: center;
}

.qos-search-clear:hover {
  background: color-mix(in srgb, var(--text) 8%, transparent);
  color: var(--text);
}

/* 提示横幅 */
.qos-banner {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px 12px;
  padding: 8px 12px;
  border-radius: var(--radius-xs);
  font-size: 13px;
  line-height: 1.5;
}

.qos-banner-ok {
  background: var(--qos-tone-ok-bg);
  color: var(--qos-tone-ok);
}

.qos-banner-err {
  background: var(--qos-tone-bad-bg);
  color: var(--text);
}

.qos-banner-close {
  border: 0;
  background: transparent;
  color: inherit;
  font-size: 16px;
  line-height: 1;
  cursor: pointer;
  padding: 2px 6px;
}

.qos-text-btn {
  padding: 2px 6px;
  border: 0;
  background: transparent;
  color: var(--qos-link);
  font: inherit;
  font-weight: 600;
  cursor: pointer;
  text-decoration: underline;
  text-underline-offset: 3px;
}

.qos-quiet-link {
  color: var(--qos-link, var(--accent));
  font-size: 12.5px;
  text-decoration: underline;
  text-decoration-color: color-mix(in srgb, currentColor 40%, transparent);
  text-underline-offset: 3px;
}

.qos-quiet-link:hover {
  text-decoration-color: currentColor;
}

/* 加载 / 空态 */
.qos-loading {
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 8px;
  padding: 40px 20px;
}

.qos-loading-label {
  color: var(--qos-muted);
  font-size: 13px;
}

.qos-empty-box {
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 8px;
  padding: 40px 20px;
  text-align: center;
  border-top: 1px solid var(--qos-divider);
}

.qos-empty-title {
  margin: 0;
  font-size: 14px;
  font-weight: 600;
  color: var(--text);
}

.qos-empty-desc {
  margin: 0;
  font-size: 13px;
  color: var(--qos-muted);
  max-width: 480px;
}

/* 表格 */
.qos-table-shell {
  min-width: 0;
  transition: opacity 0.15s ease;
}

.qos-table-shell.is-updating {
  opacity: 0.72;
}

.qos-table-wrap {
  border: 1px solid var(--qos-divider);
  border-radius: var(--radius-sm);
}

.qos-policy-table {
  width: 100%;
  min-width: 780px;
  border-collapse: separate;
  border-spacing: 0;
}

.qos-policy-table th {
  padding: 10px 12px;
  font-size: 12px;
  font-weight: 600;
  color: var(--qos-muted);
  border-bottom: 1px solid var(--qos-divider);
  background: var(--qos-surface);
  text-transform: none;
  letter-spacing: 0;
}

.qos-policy-table td {
  padding: 11px 12px;
  font-size: 13px;
  vertical-align: middle;
  border-bottom: 1px solid var(--qos-divider);
}

.qos-policy-table tbody tr:last-child td {
  border-bottom: none;
}

.qos-policy-table tbody tr.row-whitelist td {
  background: color-mix(in srgb, var(--green) 3.5%, transparent);
}

.col-vm {
  width: 185px;
  min-width: 155px;
}

.col-status {
  width: 130px;
  white-space: nowrap;
}

.col-net {
  min-width: 165px;
}

.col-cpu {
  width: 96px;
  white-space: nowrap;
}

.col-disk {
  min-width: 185px;
}

.col-actions {
  width: 220px;
  white-space: nowrap;
  text-align: right;
}

.qos-policy-table th.col-actions {
  text-align: right;
}

.vm-id-line {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 6px;
}

.vm-id-code {
  font-family: var(--mono, ui-monospace, 'SFMono-Regular', Menlo, Consolas, monospace);
  font-size: 14px;
  font-weight: 700;
  color: var(--text);
  font-variant-numeric: tabular-nums;
}

.vm-name {
  margin-top: 2px;
  font-size: 12px;
  color: var(--qos-muted);
  max-width: 175px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.vm-host-row {
  margin-top: 4px;
}

.vm-tag {
  display: inline-flex;
  align-items: center;
  padding: 1px 6px;
  border-radius: 5px;
  font-size: 11px;
  font-weight: 600;
  line-height: 1.45;
  white-space: nowrap;
}

.vm-tag-host {
  background: var(--qos-tone-idle-bg);
  color: var(--qos-muted);
  max-width: 160px;
  overflow: hidden;
  text-overflow: ellipsis;
}

.vm-tag-origin-domestic {
  background: color-mix(in srgb, var(--accent) 12%, transparent);
  color: var(--qos-tone-busy);
}

.vm-tag-origin-intl {
  background: color-mix(in srgb, var(--purple) 13%, transparent);
  color: color-mix(in srgb, var(--purple) 78%, var(--text));
}

.vm-tag-origin-other {
  background: var(--qos-tone-idle-bg);
  color: var(--qos-muted);
}

.policy-placeholder-tag {
  display: inline-flex;
  align-items: center;
  padding: 2px 8px;
  border-radius: 6px;
  background: var(--qos-tone-idle-bg);
  color: var(--qos-muted);
  font-size: 12px;
  font-weight: 500;
  white-space: nowrap;
}

.quota-stack {
  display: flex;
  flex-direction: column;
  gap: 3px;
}

.quota-line {
  display: flex;
  align-items: baseline;
  gap: 6px;
  line-height: 1.35;
  font-variant-numeric: tabular-nums;
}

.quota-key {
  font-family: var(--mono, ui-monospace, 'SFMono-Regular', Menlo, Consolas, monospace);
  font-size: 11px;
  font-weight: 600;
  padding: 0 5px;
  border-radius: 4px;
  background: var(--qos-tone-idle-bg);
  color: var(--text);
}

.quota-label {
  font-size: 12px;
  color: var(--qos-muted);
}

.quota-val {
  font-size: 13px;
  font-weight: 600;
  color: var(--text);
  font-variant-numeric: tabular-nums;
}

.quota-sub {
  font-size: 12px;
  color: var(--qos-muted);
}

.res-empty {
  color: var(--qos-muted);
  font-size: 13px;
}

.row-actions {
  display: inline-flex;
  align-items: center;
  justify-content: flex-end;
  gap: 6px;
}

@media (max-width: 960px) {
  .qos-search-wrap {
    margin-left: 0;
    max-width: none;
  }
}

@media (max-width: 768px) {
  .qos-kpi-grid {
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 8px;
  }
  .qos-kpi {
    padding: 10px 10px;
  }
  .qos-kpi-head {
    flex-direction: column;
    align-items: flex-start;
    gap: 4px;
  }
  .qos-kpi-value {
    font-size: 20px;
  }
  .qos-controls {
    gap: 8px;
  }
  .qos-control-host,
  .qos-search-wrap {
    flex: 1 1 100%;
    min-width: 0;
    max-width: none;
  }
  .qos-segmented {
    width: 100%;
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
  }
  .qos-seg-btn {
    min-height: 36px;
    padding: 6px 6px;
    font-size: 12px;
  }
}
</style>

<!-- Teleported modals live on document.body outside .qos-page, so style them with root theme tokens. -->
<style>
.qos-modal {
  max-width: 520px;
}

.qos-modal-wide {
  max-width: 580px;
}

.qos-modal-header {
  display: grid;
  gap: 6px;
}

.qos-modal-header h3 {
  margin: 0;
  font-size: 18px;
  font-weight: 700;
  line-height: 1.3;
  color: var(--text);
}

.qos-modal-sub {
  margin: 0;
  font-size: 13px;
  font-weight: 400;
  line-height: 1.5;
  color: var(--text-secondary);
}

.qos-modal-callout {
  margin: 2px 0 0;
  padding: 8px 10px;
  border-radius: var(--radius-xs);
  background: color-mix(in srgb, var(--orange) 12%, transparent);
  color: color-mix(in srgb, var(--orange) 50%, var(--text));
  font-size: 13px;
  font-weight: 500;
  line-height: 1.45;
}

.qos-modal-body {
  display: grid;
  gap: 14px;
}

.qos-modal-row2 {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 12px;
}

.qos-modal-field {
  display: grid;
  gap: 6px;
  min-width: 0;
  align-content: start;
}

.qos-modal-field .form-label {
  margin-bottom: 0;
}

.qos-textarea {
  resize: vertical;
  min-height: 92px;
  font-family: var(--mono, ui-monospace, 'SFMono-Regular', Menlo, Consolas, monospace);
  line-height: 1.5;
}

.qos-modal-hint {
  margin: 0;
  font-size: 12px;
  line-height: 1.45;
  color: var(--text-secondary);
}

.qos-mode-switch {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 4px;
  padding: 3px;
  border-radius: var(--radius-xs);
  border: 1px solid var(--control-border, rgba(0, 0, 0, 0.1));
  background: color-mix(in srgb, var(--text) 5%, transparent);
}

.qos-mode-btn {
  min-height: 34px;
  padding: 6px 10px;
  border: 0;
  border-radius: calc(var(--radius-xs) - 2px);
  background: transparent;
  color: var(--text-secondary);
  font-family: inherit;
  font-size: 13px;
  font-weight: 500;
  cursor: pointer;
  transition: background-color 0.15s ease, color 0.15s ease, box-shadow 0.15s ease;
}

.qos-mode-btn.active {
  background: var(--bg-secondary);
  color: var(--text);
  font-weight: 600;
  box-shadow: 0 1px 2px rgb(0 0 0 / 10%);
}

html[data-theme="console"] .qos-mode-switch {
  background: var(--surface-muted);
}

html[data-theme="console"] .qos-mode-btn.active {
  background: var(--accent-soft);
  color: var(--accent);
  box-shadow: none;
}

.qos-disk-fieldset {
  margin: 0;
  padding: 12px;
  border: 1px solid var(--border);
  border-radius: var(--radius-sm);
  display: grid;
  gap: 10px;
}

.qos-disk-fieldset legend {
  padding: 0 6px;
  font-size: 12.5px;
  font-weight: 600;
  color: var(--text-secondary);
}

.qos-modal-error {
  margin: 0;
  padding: 8px 12px;
  border-radius: var(--radius-xs);
  background: color-mix(in srgb, var(--red) 12%, transparent);
  color: color-mix(in srgb, var(--red) 72%, var(--text));
  font-size: 13px;
  line-height: 1.5;
}

@media (max-width: 600px) {
  .qos-modal-row2 {
    grid-template-columns: minmax(0, 1fr);
  }
}
</style>
