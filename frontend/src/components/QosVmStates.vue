<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import AppleSelect, { type AppleSelectOption } from './AppleSelect.vue'
import LoadError from './LoadError.vue'
import { appConfirm } from '../dialog'
import {
  checkResponses,
  qosApi,
  requestError,
  type QosVmNetState,
  type QosVmStateItem,
  type QosVmStatesFilter,
  type QosVmStatesParams,
  type QosVmStatesSort,
  type QosVmStatesSummary,
} from '../api'
import { timeAgo } from '../time'

const props = withDefaults(defineProps<{ canControl?: boolean }>(), { canControl: false })
const router = useRouter()

interface HostChoice {
  host_id: number
  name: string
  host: string
  managed: boolean
}

interface FormattedStamp {
  iso: string
  ago: string
  exact: string
}

const PAGE_SIZE = 100
const AUTO_REFRESH_MS = 30_000
const SEARCH_DEBOUNCE_MS = 250
const POINTS_MIN = -20
const POINTS_MAX = 100
const POINTS_SPAN = POINTS_MAX - POINTS_MIN // 120
// 0 分在 -20 ~ 100 区间中的位置：(0 - (-20)) / 120 = 16.6667%
const ZERO_TICK_PERCENT = ((0 - POINTS_MIN) / POINTS_SPAN) * 100

const filterChoices: { value: QosVmStatesFilter; label: string }[] = [
  { value: 'all', label: '全部' },
  { value: 'throttled', label: '已降档' },
  { value: 'deducted', label: '扣分中' },
]

const sortOptions: AppleSelectOption[] = [
  { value: 'lowest_points', label: '最低积分优先' },
  { value: 'vmid', label: '按 VMID' },
  { value: 'updated', label: '最近更新' },
]

const hosts = ref<HostChoice[]>([])
const selectedHostId = ref<'all' | number>('all')
const filter = ref<QosVmStatesFilter>('all')
const sort = ref<QosVmStatesSort>('lowest_points')
const searchInput = ref('')
const offset = ref(0)
const limit = ref(PAGE_SIZE)

const summary = ref<QosVmStatesSummary>({
  total_vms: 0,
  throttled_vms: 0,
  deducted_vms: 0,
  stale_vms: 0,
  latest_reported_at: null,
})
const items = ref<QosVmStateItem[]>([])
const total = ref(0)

const loading = ref(false)
const refreshing = ref(false)
const loaded = ref(false)
const loadError = ref('')
const refreshError = ref('')
const actionNotice = ref('')
const exemptingKey = ref<string | null>(null)
const autoRefresh = ref(true)
const clock = ref(Date.now())

let alive = true
let requestSeq = 0
let autoTimer: ReturnType<typeof setInterval> | null = null
let clockTimer: ReturnType<typeof setInterval> | null = null
let searchTimer: ReturnType<typeof setTimeout> | null = null

const hostOptions = computed<AppleSelectOption[]>(() => {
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

const hasActiveFilter = computed(() =>
  selectedHostId.value !== 'all' || filter.value !== 'all' || searchInput.value.trim() !== '',
)

const latestReported = computed(() => formatUnixStamp(summary.value.latest_reported_at, clock.value))

const vmRows = computed(() =>
  items.value.map(item => ({
    item,
    networks: sortedNetworks(item.network),
    updated: formatUnixStamp(item.updated_at, clock.value),
    diskBaseTitle: diskBaseTitle(item),
  })),
)

const currentPage = computed(() => Math.floor(offset.value / limit.value) + 1)
const totalPages = computed(() => Math.max(1, Math.ceil(total.value / limit.value)))
const pageStart = computed(() => (total.value === 0 ? 0 : offset.value + 1))
const pageEnd = computed(() => Math.min(offset.value + items.value.length, total.value))
const hasPrev = computed(() => offset.value > 0)
const hasNext = computed(() => offset.value + limit.value < total.value)

function formatUnixStamp(ts: number | null | undefined, nowMs: number): FormattedStamp | null {
  if (ts == null || !Number.isFinite(ts) || ts <= 0) return null
  const date = new Date(ts * 1000)
  if (Number.isNaN(date.getTime())) return null
  const iso = date.toISOString()
  return {
    iso,
    ago: timeAgo(iso, new Date(nowMs)),
    exact: date.toLocaleString('zh-CN', { timeZone: 'Asia/Shanghai' }),
  }
}

function finitePoints(points: number): number | undefined {
  return Number.isFinite(points) ? Number(points.toFixed(2)) : undefined
}

function formatPoints(points: number): string {
  if (!Number.isFinite(points)) return '—'
  return points.toFixed(2)
}

function pointsPercent(points: number): number {
  if (!Number.isFinite(points)) return 0
  const pct = ((points - POINTS_MIN) / POINTS_SPAN) * 100
  return Math.max(0, Math.min(100, pct))
}

function formatRate(value: number): string {
  if (!Number.isFinite(value)) return '0'
  if (Math.abs(value - Math.round(value)) < 0.005) return String(Math.round(value))
  return String(Number(value.toFixed(2)))
}

function stageTone(stage: number): 'ok' | 'warn' | 'bad' {
  if (stage >= 3) return 'bad'
  if (stage >= 1) return 'warn'
  return 'ok'
}

function stageLabel(stage: number): string {
  if (stage <= 0) return '0 档正常'
  return `${stage} 档限速`
}

function originLabel(origin: string): string {
  if (origin === 'domestic') return '国内'
  if (origin === 'international') return '国际'
  return origin
}

function sortedNetworks(network: Record<string, QosVmNetState> | null | undefined): [string, QosVmNetState][] {
  if (!network) return []
  return Object.entries(network).sort(([a], [b]) => a.localeCompare(b, undefined, { numeric: true }))
}

function diskBaseTitle(item: QosVmStateItem): string | undefined {
  if (!item.disk) return undefined
  const b = item.disk.base
  return `基础限额：读/写 ${formatRate(b.mbps_rd)}/${formatRate(b.mbps_wr)} MB/s · ${formatRate(b.iops_rd)}/${formatRate(b.iops_wr)} IOPS`
}

function buildParams(): QosVmStatesParams {
  const params: QosVmStatesParams = {
    filter: filter.value,
    sort: sort.value,
    limit: limit.value,
    offset: offset.value,
  }
  if (typeof selectedHostId.value === 'number') {
    params.host_id = selectedHostId.value
  }
  const q = searchInput.value.trim()
  if (q) {
    params.search = q
  }
  return params
}

async function fetchHosts() {
  try {
    const res = await qosApi.nodes()
    if (!alive) return
    if (res?.ok && Array.isArray(res.data)) {
      const list: HostChoice[] = []
      for (const raw of res.data) {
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
  } catch {
    // 宿主机列表读取失败时不阻断实时积分展示，保留「全部宿主机」选项
  }
}

async function fetchStates(options: { background?: boolean } = {}) {
  if (!alive) return
  const background = Boolean(options.background)
  const seq = ++requestSeq
  if (!loaded.value && !background) {
    loading.value = true
  }
  refreshing.value = true
  if (!background) {
    refreshError.value = ''
    if (!loaded.value) loadError.value = ''
  }

  try {
    const res = await qosApi.nativeVmStates(buildParams())
    if (!alive || seq !== requestSeq) return
    checkResponses(res)
    if (!res.data) throw new Error('实时积分响应为空')
    const data = res.data

    // 若当前页已超出新总数，自动回退到最后一有效页
    if (data.items.length === 0 && offset.value > 0 && data.total > 0) {
      const lastOffset = Math.floor((data.total - 1) / limit.value) * limit.value
      if (lastOffset !== offset.value) {
        offset.value = lastOffset
        void fetchStates({ background })
        return
      }
    }

    summary.value = data.summary
    items.value = data.items
    total.value = data.total
    loadError.value = ''
    refreshError.value = ''
    loaded.value = true
    clock.value = Date.now()
  } catch (error) {
    if (!alive || seq !== requestSeq) return
    const message = requestError(error)
    if (loaded.value) {
      refreshError.value = background ? `自动刷新失败，仍显示上次数据：${message}` : message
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
  offset.value = 0
  void fetchStates()
}

function onFilterSelect(next: QosVmStatesFilter) {
  if (next === filter.value) return
  filter.value = next
  offset.value = 0
  void fetchStates()
}

function onSortChange(value: string | number | null) {
  if (value !== 'lowest_points' && value !== 'vmid' && value !== 'updated') return
  if (value === sort.value) return
  sort.value = value
  offset.value = 0
  void fetchStates()
}

function onSearchInput() {
  if (searchTimer != null) clearTimeout(searchTimer)
  searchTimer = setTimeout(() => {
    searchTimer = null
    offset.value = 0
    void fetchStates()
  }, SEARCH_DEBOUNCE_MS)
}

function onSearchSubmit() {
  if (searchTimer != null) {
    clearTimeout(searchTimer)
    searchTimer = null
  }
  offset.value = 0
  void fetchStates()
}

function clearSearch() {
  if (!searchInput.value) return
  searchInput.value = ''
  onSearchSubmit()
}

function resetFilters() {
  if (searchTimer != null) {
    clearTimeout(searchTimer)
    searchTimer = null
  }
  selectedHostId.value = 'all'
  filter.value = 'all'
  searchInput.value = ''
  offset.value = 0
  void fetchStates()
}

function goPrevPage() {
  if (!hasPrev.value || refreshing.value) return
  offset.value = Math.max(0, offset.value - limit.value)
  void fetchStates()
}

function goNextPage() {
  if (!hasNext.value || refreshing.value) return
  offset.value += limit.value
  void fetchStates()
}

function stopAutoTimer() {
  if (autoTimer != null) {
    clearInterval(autoTimer)
    autoTimer = null
  }
}

function startAutoTimer() {
  stopAutoTimer()
  if (!autoRefresh.value) return
  autoTimer = setInterval(() => {
    if (!alive || !autoRefresh.value || document.hidden || refreshing.value) return
    void fetchStates({ background: true })
  }, AUTO_REFRESH_MS)
}

function toggleAutoRefresh() {
  autoRefresh.value = !autoRefresh.value
  if (autoRefresh.value) {
    startAutoTimer()
  } else {
    stopAutoTimer()
  }
}

function onVisibilityChange() {
  if (!alive || document.hidden) return
  clock.value = Date.now()
  if (autoRefresh.value && !refreshing.value) {
    void fetchStates({ background: true })
  }
}

async function exemptVm(item: QosVmStateItem) {
  if (!props.canControl || exemptingKey.value != null) return
  const key = `${item.host_id}-${item.vmid}`
  const confirmed = await appConfirm(
    `确认将 VM ${item.vmid}（${item.host_name}）加入 QoS 白名单免限速？原有额度会保留，节点将在 30 秒内自动释放该 VM 的限速。`,
    { title: '加入 QoS 白名单', confirmText: '确认免限速' },
  )
  if (!confirmed || !alive) return

  exemptingKey.value = key
  actionNotice.value = ''
  refreshError.value = ''
  try {
    const res = await qosApi.addWhitelist({ host_id: item.host_id, vmids: [item.vmid] })
    if (!alive) return
    checkResponses(res)
    actionNotice.value = `已将 VM ${item.vmid} 加入 QoS 白名单（原额度已保留，节点 30 秒内自动释放限速）`
    await fetchStates({ background: true })
  } catch (error) {
    if (!alive) return
    refreshError.value = requestError(error)
  } finally {
    if (alive && exemptingKey.value === key) {
      exemptingKey.value = null
    }
  }
}

onMounted(() => {
  clockTimer = setInterval(() => {
    clock.value = Date.now()
  }, 15_000)
  document.addEventListener('visibilitychange', onVisibilityChange)
  startAutoTimer()
  void fetchHosts()
  void fetchStates()
})

onUnmounted(() => {
  alive = false
  requestSeq += 1
  stopAutoTimer()
  if (clockTimer != null) {
    clearInterval(clockTimer)
    clockTimer = null
  }
  if (searchTimer != null) {
    clearTimeout(searchTimer)
    searchTimer = null
  }
  document.removeEventListener('visibilitychange', onVisibilityChange)
})
</script>

<template>
  <section class="qos-states" aria-labelledby="qos-states-title" :aria-busy="loading || refreshing ? 'true' : undefined">
    <div class="qos-states-head">
      <div>
        <h3 id="qos-states-title">VM 实时积分</h3>
        <p class="qos-states-lead">实时查看各节点上报的虚拟机 QoS 积分、限速档位与当前目标限额。</p>
      </div>
      <div class="qos-states-head-actions">
        <button
          type="button"
          class="qos-switch qos-auto-switch"
          role="switch"
          :aria-checked="autoRefresh ? 'true' : 'false'"
          aria-label="每 30 秒自动刷新"
          @click="toggleAutoRefresh"
        >
          <span class="qos-switch-track" aria-hidden="true">
            <span class="qos-switch-thumb"></span>
          </span>
          <span class="qos-auto-label">自动刷新 30s</span>
        </button>
        <button
          type="button"
          class="btn btn-secondary qos-refresh-btn"
          @click="router.push('/qos?tab=policies')"
        >管理白名单</button>
        <button
          type="button"
          class="btn btn-secondary qos-refresh-btn"
          :disabled="refreshing"
          @click="fetchStates({ background: false })"
        >
          <svg
            class="qos-refresh-icon"
            :class="{ spinning: refreshing }"
            viewBox="0 0 24 24"
            width="15"
            height="15"
            fill="none"
            stroke="currentColor"
            stroke-width="2"
            stroke-linecap="round"
            stroke-linejoin="round"
            aria-hidden="true"
          >
            <polyline points="23 4 23 10 17 10" />
            <polyline points="1 20 1 14 7 14" />
            <path d="M3.51 9a9 9 0 0 1 14.85-3.36L23 10M1 14l4.64 4.36A9 9 0 0 0 20.49 15" />
          </svg>
          <span>{{ refreshing ? '刷新中…' : '刷新' }}</span>
        </button>
      </div>
    </div>

    <!-- 顶部 KPI 概览条 -->
    <div class="qos-kpi-grid" role="region" aria-label="实时积分统计概览">
      <div class="qos-kpi">
        <span class="qos-kpi-label">纳管上报 VM</span>
        <span class="qos-kpi-value">{{ loaded ? summary.total_vms : '—' }}</span>
        <span class="qos-kpi-meta">{{ selectedHostId === 'all' ? '全部已上报节点' : '当前宿主机范围' }}</span>
      </div>
      <div class="qos-kpi" :class="{ 'qos-kpi-alert': loaded && summary.throttled_vms > 0 }">
        <span class="qos-kpi-label">当前已降档</span>
        <span class="qos-kpi-value" :data-tone="loaded && summary.throttled_vms > 0 ? 'bad' : undefined">
          {{ loaded ? summary.throttled_vms : '—' }}
        </span>
        <span class="qos-kpi-meta">{{ loaded && summary.throttled_vms > 0 ? '存在限速中的 VM' : '全部处于 0 档' }}</span>
      </div>
      <div class="qos-kpi" :class="{ 'qos-kpi-warn': loaded && summary.deducted_vms > 0 }">
        <span class="qos-kpi-label">正在扣分</span>
        <span class="qos-kpi-value" :data-tone="loaded && summary.deducted_vms > 0 ? 'warn' : undefined">
          {{ loaded ? summary.deducted_vms : '—' }}
        </span>
        <span class="qos-kpi-meta">任一资源积分低于 100</span>
      </div>
      <div class="qos-kpi" :class="{ 'qos-kpi-warn': loaded && summary.stale_vms > 0 }">
        <span class="qos-kpi-label">最近上报时间</span>
        <span class="qos-kpi-value qos-kpi-time">
          <time v-if="loaded && latestReported" :datetime="latestReported.iso" :title="latestReported.exact">
            {{ latestReported.ago }}
          </time>
          <span v-else>{{ loaded ? '暂无上报' : '—' }}</span>
        </span>
        <span v-if="loaded && summary.stale_vms > 0" class="qos-kpi-meta qos-kpi-stale">
          {{ summary.stale_vms }} 台数据已过期
        </span>
        <span v-else class="qos-kpi-meta">
          {{ loaded && latestReported ? latestReported.exact : '等待节点心跳上报' }}
        </span>
      </div>
    </div>

    <!-- 筛选与控制栏 -->
    <div class="qos-controls">
      <div class="qos-control-host">
        <AppleSelect
          :model-value="selectedHostId"
          :options="hostOptions"
          size="sm"
          placeholder="全部宿主机"
          :menu-min-width="220"
          @change="onHostChange"
        />
      </div>

      <div class="qos-segmented" role="group" aria-label="状态快筛">
        <button
          v-for="opt in filterChoices"
          :key="opt.value"
          type="button"
          class="qos-seg-btn"
          :class="{ active: filter === opt.value }"
          :aria-pressed="filter === opt.value"
          @click="onFilterSelect(opt.value)"
        >
          {{ opt.label }}
        </button>
      </div>

      <div class="qos-control-sort">
        <AppleSelect
          :model-value="sort"
          :options="sortOptions"
          size="sm"
          placeholder="排序方式"
          :menu-min-width="160"
          @change="onSortChange"
        />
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
          @input="onSearchInput"
          @keydown.enter.prevent="onSearchSubmit"
        />
        <button
          v-if="searchInput"
          type="button"
          class="qos-search-clear"
          aria-label="清空搜索"
          @click="clearSearch"
        >×</button>
      </div>
    </div>

    <div v-if="actionNotice" class="qos-inline-success" role="status">
      <span>{{ actionNotice }}</span>
      <div class="qos-inline-success-actions">
        <router-link class="qos-quiet-link" to="/qos?tab=policies">查看白名单</router-link>
        <button type="button" class="qos-banner-close" aria-label="关闭提示" @click="actionNotice = ''">×</button>
      </div>
    </div>

    <p v-if="refreshError && loaded" class="qos-inline-alert" role="alert">
      <span>{{ refreshError }}</span>
      <button type="button" class="qos-text-btn" @click="fetchStates({ background: false })">重试</button>
    </p>

    <!-- 初始错误 / 加载 / 空态 / 数据表 -->
    <LoadError v-if="loadError && !loaded" :message="loadError" @retry="fetchStates({ background: false })" />

    <div v-else-if="loading && !loaded" class="qos-loading" role="status">
      <div class="spinner" aria-hidden="true"></div>
      <span class="qos-loading-label">正在加载 VM 实时积分…</span>
    </div>

    <div v-else-if="loaded && items.length === 0" class="qos-empty-box">
      <template v-if="hasActiveFilter">
        <p class="qos-empty-title">暂无符合筛选条件的 VM</p>
        <p class="qos-empty-desc">尝试切换宿主机、状态筛选或清空搜索关键词。</p>
        <button type="button" class="btn btn-secondary btn-sm" @click="resetFilters">重置筛选</button>
      </template>
      <template v-else>
        <p class="qos-empty-title">尚无节点上报实时积分</p>
        <p class="qos-empty-desc">需节点 <code>pve-native-qos</code> 升级至 v0.2.3+ 且处于启用状态。</p>
        <router-link class="qos-quiet-link" to="/qos?tab=nodes">前往节点接入查看</router-link>
      </template>
    </div>

    <div v-else class="qos-table-shell" :class="{ 'is-updating': refreshing }">
      <div class="table-container qos-table-wrap">
        <table class="qos-vm-table">
          <thead>
            <tr>
              <th class="col-vm">VM</th>
              <th class="col-status">状态</th>
              <th class="col-net">网络</th>
              <th class="col-cpu">CPU</th>
              <th class="col-disk">磁盘</th>
              <th class="col-updated">更新时间</th>
              <th v-if="canControl" class="col-action">操作</th>
            </tr>
          </thead>
          <tbody>
            <tr
              v-for="{ item, networks, updated, diskBaseTitle: diskTitle } in vmRows"
              :key="`${item.host_id}-${item.vmid}`"
              :class="{ 'row-throttled': item.throttled, 'row-stale': item.stale }"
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
                <div class="status-stack">
                  <span class="qos-pill" :data-tone="stageTone(item.max_stage)">{{ stageLabel(item.max_stage) }}</span>
                  <span v-if="item.stale" class="vm-stale-badge" title="节点超过上报周期未刷新此 VM 状态">数据过期</span>
                </div>
              </td>

              <!-- 网络列 -->
              <td class="col-net">
                <div v-if="networks.length" class="net-list">
                  <div v-for="[nic, net] in networks" :key="nic" class="res-meter">
                    <div class="res-meter-head">
                      <span class="nic-badge">{{ nic }}</span>
                      <span class="res-points" :data-tone="net.stage > 0 ? stageTone(net.stage) : (net.points < 100 ? 'deduct' : 'ok')">
                        {{ formatPoints(net.points) }}
                      </span>
                    </div>
                    <div
                      class="points-track"
                      role="progressbar"
                      :aria-label="`${nic} 积分`"
                      :aria-valuenow="finitePoints(net.points)"
                      :aria-valuemin="POINTS_MIN"
                      :aria-valuemax="POINTS_MAX"
                      :title="`${nic}：${formatPoints(net.points)} 分（${stageLabel(net.stage)}）`"
                    >
                      <div
                        class="points-fill"
                        :data-tone="stageTone(net.stage)"
                        :style="{ width: `${pointsPercent(net.points)}%` }"
                      ></div>
                      <span
                        class="points-zero-tick"
                        :style="{ left: `${ZERO_TICK_PERCENT}%` }"
                        aria-hidden="true"
                      ></span>
                    </div>
                    <div class="res-limit">
                      <span :class="{ 'limit-throttled': net.stage > 0 }" :data-tone="net.stage > 0 ? stageTone(net.stage) : undefined">
                        {{ formatRate(net.limit_mbps) }}
                      </span>
                      <span class="limit-sep">/</span>
                      <span>{{ formatRate(net.base_mbps) }} Mbps</span>
                    </div>
                  </div>
                </div>
                <span v-else class="res-empty">—</span>
              </td>

              <!-- CPU 列 -->
              <td class="col-cpu">
                <div v-if="item.cpu" class="res-meter">
                  <div class="res-meter-head">
                    <span class="res-stage-mini" :data-tone="stageTone(item.cpu.stage)">{{ item.cpu.stage }} 档</span>
                    <span class="res-points" :data-tone="item.cpu.stage > 0 ? stageTone(item.cpu.stage) : (item.cpu.points < 100 ? 'deduct' : 'ok')">
                      {{ formatPoints(item.cpu.points) }}
                    </span>
                  </div>
                  <div
                    class="points-track"
                    role="progressbar"
                    aria-label="CPU 积分"
                    :aria-valuenow="finitePoints(item.cpu.points)"
                    :aria-valuemin="POINTS_MIN"
                    :aria-valuemax="POINTS_MAX"
                    :title="`CPU：${formatPoints(item.cpu.points)} 分（${stageLabel(item.cpu.stage)}）`"
                  >
                    <div
                      class="points-fill"
                      :data-tone="stageTone(item.cpu.stage)"
                      :style="{ width: `${pointsPercent(item.cpu.points)}%` }"
                    ></div>
                    <span
                      class="points-zero-tick"
                      :style="{ left: `${ZERO_TICK_PERCENT}%` }"
                      aria-hidden="true"
                    ></span>
                  </div>
                  <div class="res-limit">
                    <span :class="{ 'limit-throttled': item.cpu.stage > 0 }" :data-tone="item.cpu.stage > 0 ? stageTone(item.cpu.stage) : undefined">
                      {{ formatRate(item.cpu.limit_cores) }}
                    </span>
                    <span class="limit-sep">/</span>
                    <span>{{ formatRate(item.cpu.base_cores) }} 核</span>
                  </div>
                </div>
                <span v-else class="res-empty">—</span>
              </td>

              <!-- 磁盘列 -->
              <td class="col-disk">
                <div v-if="item.disk" class="res-meter" :title="diskTitle">
                  <div class="res-meter-head">
                    <span class="res-stage-mini" :data-tone="stageTone(item.disk.stage)">{{ item.disk.stage }} 档</span>
                    <span class="res-points" :data-tone="item.disk.stage > 0 ? stageTone(item.disk.stage) : (item.disk.points < 100 ? 'deduct' : 'ok')">
                      {{ formatPoints(item.disk.points) }}
                    </span>
                  </div>
                  <div
                    class="points-track"
                    role="progressbar"
                    aria-label="磁盘 积分"
                    :aria-valuenow="finitePoints(item.disk.points)"
                    :aria-valuemin="POINTS_MIN"
                    :aria-valuemax="POINTS_MAX"
                    :title="`磁盘：${formatPoints(item.disk.points)} 分（${stageLabel(item.disk.stage)}）`"
                  >
                    <div
                      class="points-fill"
                      :data-tone="stageTone(item.disk.stage)"
                      :style="{ width: `${pointsPercent(item.disk.points)}%` }"
                    ></div>
                    <span
                      class="points-zero-tick"
                      :style="{ left: `${ZERO_TICK_PERCENT}%` }"
                      aria-hidden="true"
                    ></span>
                  </div>
                  <div class="res-limit res-limit-disk">
                    <span>读/写 </span>
                    <span :class="{ 'limit-throttled': item.disk.stage > 0 }" :data-tone="item.disk.stage > 0 ? stageTone(item.disk.stage) : undefined">
                      {{ formatRate(item.disk.limit.mbps_rd) }}/{{ formatRate(item.disk.limit.mbps_wr) }}
                    </span>
                    <span> MB/s · </span>
                    <span :class="{ 'limit-throttled': item.disk.stage > 0 }" :data-tone="item.disk.stage > 0 ? stageTone(item.disk.stage) : undefined">
                      {{ formatRate(item.disk.limit.iops_rd) }}/{{ formatRate(item.disk.limit.iops_wr) }}
                    </span>
                    <span> IOPS</span>
                  </div>
                </div>
                <span v-else class="res-empty">—</span>
              </td>

              <!-- 更新时间列 -->
              <td class="col-updated">
                <time
                  v-if="updated"
                  class="vm-updated-time"
                  :class="{ 'is-stale': item.stale }"
                  :datetime="updated.iso"
                  :title="updated.exact"
                >
                  {{ updated.ago }}
                </time>
                <span v-else class="res-empty">—</span>
              </td>

              <!-- 快捷免限速列 -->
              <td v-if="canControl" class="col-action">
                <button
                  type="button"
                  class="btn btn-secondary btn-sm qos-exempt-btn"
                  :disabled="exemptingKey !== null"
                  @click="exemptVm(item)"
                >{{ exemptingKey === `${item.host_id}-${item.vmid}` ? '处理中…' : '免限速' }}</button>
              </td>
            </tr>
          </tbody>
        </table>
      </div>

      <!-- 分页条 -->
      <div v-if="total > limit" class="qos-pagination">
        <span class="qos-page-info">
          显示 {{ pageStart }}–{{ pageEnd }} 条，共 {{ total }} 台 · 第 {{ currentPage }} / {{ totalPages }} 页
        </span>
        <div class="qos-page-actions">
          <button
            type="button"
            class="btn btn-secondary btn-sm"
            :disabled="!hasPrev || refreshing"
            @click="goPrevPage"
          >上一页</button>
          <button
            type="button"
            class="btn btn-secondary btn-sm"
            :disabled="!hasNext || refreshing"
            @click="goNextPage"
          >下一页</button>
        </div>
      </div>
    </div>

    <!-- 分界说明条 -->
    <p class="qos-legend">
      满分 100 分、最低 -20 分；降至 0 / -10 / -20 分进入 1 / 2 / 3 档限速，回升至 -17 / -7 / +3 分逐档恢复（进度条刻度线为 0 分阈值）。
    </p>
  </section>
</template>

<style scoped>
.qos-states {
  display: grid;
  gap: 16px;
  min-width: 0;
}

.qos-states-head {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: flex-start;
  gap: 12px 16px;
}

.qos-states-head h3 {
  margin: 0;
  font-size: 16px;
  font-weight: 600;
  line-height: 1.3;
  letter-spacing: -0.011em;
}

.qos-states-lead {
  margin: 4px 0 0;
  color: var(--qos-muted);
  font-size: 13px;
  line-height: 1.5;
}

.qos-states-head-actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 10px 14px;
}

.qos-auto-switch {
  --qos-track-width: 34px;
  --qos-track-height: 20px;
  min-height: 36px;
  gap: 8px;
}

.qos-auto-label {
  color: var(--qos-muted);
  font-size: 13px;
  font-weight: 500;
  white-space: nowrap;
}

.qos-refresh-btn {
  min-height: 36px;
  padding: 6px 14px;
  font-size: 13px;
}

.qos-refresh-icon {
  flex: none;
}

.qos-refresh-icon.spinning {
  animation: qos-spin 0.85s linear infinite;
}

@keyframes qos-spin {
  to {
    transform: rotate(360deg);
  }
}

/* KPI 概览条 */
.qos-kpi-grid {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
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

.qos-kpi-alert {
  border-color: color-mix(in srgb, var(--red) 35%, var(--qos-divider));
  background: color-mix(in srgb, var(--red) 6%, var(--qos-surface));
}

.qos-kpi-warn {
  border-color: color-mix(in srgb, var(--orange) 35%, var(--qos-divider));
  background: color-mix(in srgb, var(--orange) 6%, var(--qos-surface));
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

.qos-kpi-value[data-tone="bad"] {
  color: var(--qos-tone-bad);
}

.qos-kpi-value[data-tone="warn"] {
  color: var(--qos-tone-warn);
}

.qos-kpi-time {
  font-size: 19px;
  line-height: 1.4;
}

.qos-kpi-meta {
  font-size: 12px;
  color: var(--qos-muted);
  line-height: 1.35;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  font-variant-numeric: tabular-nums;
}

.qos-kpi-stale {
  color: var(--qos-tone-warn);
  font-weight: 600;
}

/* 筛选控制栏 */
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

.qos-control-sort {
  flex: 0 1 156px;
  min-width: 140px;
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

.qos-inline-success {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px 12px;
  padding: 8px 12px;
  border-radius: var(--radius-xs);
  background: var(--qos-tone-ok-bg);
  color: var(--qos-tone-ok);
  font-size: 13px;
  line-height: 1.5;
}

.qos-inline-success-actions {
  display: inline-flex;
  align-items: center;
  gap: 10px;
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

.qos-inline-alert {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px 12px;
  margin: 0;
  padding: 8px 12px;
  border-radius: var(--radius-xs);
  background: var(--qos-tone-bad-bg);
  color: var(--text);
  font-size: 13px;
  line-height: 1.5;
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

.qos-empty-desc code {
  padding: 1px 5px;
  border-radius: 4px;
  background: var(--qos-surface);
  font-size: 12px;
}

.qos-quiet-link {
  color: var(--qos-link, var(--accent));
  font-size: 13px;
  text-decoration: underline;
  text-decoration-color: color-mix(in srgb, currentColor 40%, transparent);
  text-underline-offset: 3px;
}

.qos-quiet-link:hover {
  text-decoration-color: currentColor;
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

.qos-vm-table {
  width: 100%;
  min-width: 860px;
  border-collapse: separate;
  border-spacing: 0;
}

.qos-vm-table th {
  padding: 10px 12px;
  font-size: 12px;
  font-weight: 600;
  color: var(--qos-muted);
  border-bottom: 1px solid var(--qos-divider);
  background: var(--qos-surface);
  text-transform: none;
  letter-spacing: 0;
}

.qos-vm-table td {
  padding: 11px 12px;
  font-size: 13px;
  vertical-align: top;
  border-bottom: 1px solid var(--qos-divider);
}

.qos-vm-table tbody tr:last-child td {
  border-bottom: none;
}

.qos-vm-table tbody tr.row-throttled td {
  background: color-mix(in srgb, var(--orange) 3.5%, transparent);
}

.qos-vm-table tbody tr.row-stale td {
  opacity: 0.78;
}

.col-vm {
  width: 170px;
  min-width: 145px;
}

.col-status {
  width: 118px;
  white-space: nowrap;
}

.col-net {
  min-width: 195px;
}

.col-cpu {
  width: 155px;
  min-width: 140px;
}

.col-disk {
  min-width: 210px;
}

.col-updated {
  width: 96px;
  white-space: nowrap;
  text-align: right;
}

.qos-vm-table th.col-updated {
  text-align: right;
}

.col-action {
  width: 88px;
  white-space: nowrap;
  text-align: right;
}

.qos-vm-table th.col-action {
  text-align: right;
}

.qos-exempt-btn {
  padding: 4px 10px;
  font-size: 12px;
  min-height: 28px;
}

/* VM 标识 */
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
  max-width: 165px;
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
  max-width: 150px;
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

/* 状态列 */
.status-stack {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 5px;
}

.vm-stale-badge {
  display: inline-flex;
  align-items: center;
  padding: 1px 7px;
  border-radius: var(--qos-pill-radius);
  border: 1px dashed color-mix(in srgb, var(--orange) 55%, transparent);
  background: var(--qos-tone-warn-bg);
  color: var(--qos-tone-warn);
  font-size: 11px;
  font-weight: 600;
  line-height: 1.5;
  white-space: nowrap;
}

/* 资源积分条 */
.net-list {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.res-meter {
  display: flex;
  flex-direction: column;
  gap: 4px;
  min-width: 0;
}

.res-meter-head {
  display: flex;
  align-items: baseline;
  justify-content: space-between;
  gap: 8px;
  line-height: 1.25;
}

.nic-badge {
  font-family: var(--mono, ui-monospace, 'SFMono-Regular', Menlo, Consolas, monospace);
  font-size: 11px;
  font-weight: 600;
  color: var(--text);
  padding: 0 5px;
  border-radius: 4px;
  background: var(--qos-tone-idle-bg);
}

.res-stage-mini {
  font-size: 11px;
  font-weight: 600;
  color: var(--qos-muted);
}

.res-stage-mini[data-tone="warn"] {
  color: var(--qos-tone-warn);
}

.res-stage-mini[data-tone="bad"] {
  color: var(--qos-tone-bad);
}

.res-points {
  font-family: var(--mono, ui-monospace, 'SFMono-Regular', Menlo, Consolas, monospace);
  font-size: 12px;
  font-weight: 600;
  font-variant-numeric: tabular-nums;
  color: var(--text);
}

.res-points[data-tone="deduct"] {
  color: var(--qos-tone-warn);
}

.res-points[data-tone="warn"] {
  color: var(--qos-tone-warn);
}

.res-points[data-tone="bad"] {
  color: var(--qos-tone-bad);
}

.points-track {
  position: relative;
  height: 6px;
  width: 100%;
  border-radius: 999px;
  background: color-mix(in srgb, var(--text) 9%, transparent);
  overflow: hidden;
}

.points-fill {
  height: 100%;
  border-radius: 999px;
  transition: width 0.25s ease;
}

.points-fill[data-tone="ok"] {
  background: var(--green);
}

.points-fill[data-tone="warn"] {
  background: var(--orange);
}

.points-fill[data-tone="bad"] {
  background: var(--red);
}

.points-zero-tick {
  position: absolute;
  top: 0;
  bottom: 0;
  width: 1.5px;
  background: color-mix(in srgb, var(--text) 42%, var(--bg-secondary));
  pointer-events: none;
}

.res-limit {
  font-size: 12px;
  line-height: 1.35;
  color: var(--qos-muted);
  font-variant-numeric: tabular-nums;
  white-space: nowrap;
}

.res-limit-disk {
  white-space: normal;
  word-break: keep-all;
}

.limit-sep {
  margin: 0 2px;
  opacity: 0.6;
}

.limit-throttled {
  font-weight: 700;
  color: var(--qos-tone-warn);
}

.limit-throttled[data-tone="bad"] {
  color: var(--qos-tone-bad);
}

.res-empty {
  color: var(--qos-muted);
  font-size: 13px;
}

.vm-updated-time {
  font-size: 12px;
  color: var(--qos-muted);
  font-variant-numeric: tabular-nums;
}

.vm-updated-time.is-stale {
  color: var(--qos-tone-warn);
  font-weight: 600;
}

/* 分页 */
.qos-pagination {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 10px 16px;
  margin-top: 12px;
}

.qos-page-info {
  font-size: 13px;
  color: var(--qos-muted);
  font-variant-numeric: tabular-nums;
}

.qos-page-actions {
  display: flex;
  align-items: center;
  gap: 8px;
}

/* 底部说明条 */
.qos-legend {
  margin: 0;
  padding-top: 4px;
  font-size: 12px;
  line-height: 1.5;
  color: var(--qos-muted);
}

@media (max-width: 960px) {
  .qos-kpi-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
  .qos-search-wrap {
    margin-left: 0;
    max-width: none;
  }
}

@media (max-width: 768px) {
  .qos-kpi {
    padding: 10px 12px;
  }
  .qos-kpi-value {
    font-size: 20px;
  }
  .qos-kpi-time {
    font-size: 16px;
  }
  .qos-controls {
    gap: 8px;
  }
  .qos-control-host,
  .qos-control-sort,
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
    padding: 6px 8px;
  }
}

@media (prefers-reduced-motion: reduce) {
  .qos-refresh-icon.spinning {
    animation: none;
  }
  .points-fill {
    transition: none;
  }
}
</style>
