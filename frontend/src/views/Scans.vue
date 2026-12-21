<script setup lang="ts">
import { ref, onMounted, onUnmounted, computed, nextTick, watch } from 'vue'
import { useRouter } from 'vue-router'
import { scansApi, hostsApi } from '../api'
import { formatTime, parseUtcDate } from '../time'
import AppleSelect from '../components/AppleSelect.vue'

interface ScanFoundItem {
  host_id: number
  host_name: string
  vmid: string
  status: 'detected' | 'confirmed' | string
}

const router = useRouter()

const scans = ref<any[]>([])
const hosts = ref<any[]>([])
const loading = ref(true)
const total = ref(0)
const pageSize = ref(20)
const currentPage = ref(1)
const scanHostId = ref<string | number>('')
const scanDiskFallback = ref(false)
const startingScan = ref(false)
const scanNotice = ref<{ ok: boolean; text: string } | null>(null)
const loadError = ref('')
let refreshTimer: ReturnType<typeof setInterval> | null = null

const totalPages = computed(() => Math.max(1, Math.ceil(total.value / pageSize.value)))
const hostMap = computed(() => {
  const map: Record<number, string> = {}
  hosts.value.forEach((h: any) => { map[h.id] = h.name })
  return map
})

const pageOptions = [10, 20, 50, 100]

onMounted(async () => {
  await Promise.all([loadScans(), loadHosts()])
  startAutoRefresh()
})

async function loadHosts() {
  try {
    const res = await hostsApi.list()
    if (res.ok) hosts.value = res.data
  } catch {}
}

onUnmounted(() => {
  stopAutoRefresh()
  closeFoundPopover()
})

// ---- 命中数 VMID 浮层（Teleport 到 body，避免被表格滚动容器裁切） ----
const activePopoverScanId = ref<number | null>(null)
const activeTriggerEl = ref<HTMLElement | null>(null)
const popoverRef = ref<HTMLElement | null>(null)
const popoverStyle = ref<Record<string, string>>({})
let closePopoverTimer: number | null = null
let lastTouchTime = 0
let lastPointerDownTime = 0
let openedByHoverAt = 0
let popoverListenersAttached = false

const activePopoverScan = computed(() =>
  activePopoverScanId.value === null
    ? null
    : (scans.value.find((s: any) => s.id === activePopoverScanId.value) || null)
)

const activePopoverItems = computed<ScanFoundItem[]>(() => scanFoundItems(activePopoverScan.value))

const activePopoverCountLabel = computed(() => {
  const scan = activePopoverScan.value
  if (!scan) return ''
  const itemsLen = activePopoverItems.value.length
  const totalFound = Number(scan.found_count) || 0
  if (itemsLen > 0 && totalFound > itemsLen) {
    return `明细 ${itemsLen} / 共 ${totalFound} 台`
  }
  return `共 ${Math.max(totalFound, itemsLen)} 台`
})

const showPopoverHost = computed(() => {
  const scan = activePopoverScan.value
  if (!scan) return false
  if (!scan.host_id) return true
  const hostIds = new Set(activePopoverItems.value.map(item => item.host_id).filter(Boolean))
  return hostIds.size > 1
})

const showPartialNotice = computed(() => {
  const scan = activePopoverScan.value
  if (!scan) return false
  const itemsLen = activePopoverItems.value.length
  return itemsLen > 0 && (Number(scan.found_count) || 0) > itemsLen
})

function scanFoundItems(scan: any): ScanFoundItem[] {
  return Array.isArray(scan?.found_items) ? scan.found_items : []
}

function hasFoundDetail(scan: any): boolean {
  return (Number(scan?.found_count) || 0) > 0 || scanFoundItems(scan).length > 0
}

function foundStatusLabel(status: string): string {
  if (status === 'detected') return '新发现'
  if (status === 'confirmed') return '持续存在'
  return status || '-'
}

function foundStatusClass(status: string): string {
  if (status === 'detected') return 'is-detected'
  if (status === 'confirmed') return 'is-confirmed'
  return 'is-other'
}

function cancelClosePopover() {
  if (closePopoverTimer !== null) {
    window.clearTimeout(closePopoverTimer)
    closePopoverTimer = null
  }
}

function scheduleClosePopover() {
  cancelClosePopover()
  closePopoverTimer = window.setTimeout(() => {
    closePopoverTimer = null
    closeFoundPopover()
  }, 140)
}

function addPopoverListeners() {
  if (popoverListenersAttached) return
  popoverListenersAttached = true
  document.addEventListener('pointerdown', handlePopoverOutsideClick, true)
  window.addEventListener('keydown', handlePopoverKeydown)
  window.addEventListener('resize', updatePopoverPosition)
  window.visualViewport?.addEventListener('resize', updatePopoverPosition)
  window.addEventListener('scroll', handlePopoverOuterScroll, true)
}

function removePopoverListeners() {
  if (!popoverListenersAttached) return
  popoverListenersAttached = false
  document.removeEventListener('pointerdown', handlePopoverOutsideClick, true)
  window.removeEventListener('keydown', handlePopoverKeydown)
  window.removeEventListener('resize', updatePopoverPosition)
  window.visualViewport?.removeEventListener('resize', updatePopoverPosition)
  window.removeEventListener('scroll', handlePopoverOuterScroll, true)
}

function closeFoundPopover() {
  cancelClosePopover()
  activePopoverScanId.value = null
  activeTriggerEl.value = null
  removePopoverListeners()
}

function updatePopoverPosition() {
  const trigger = activeTriggerEl.value
  if (!trigger || !trigger.isConnected) {
    closeFoundPopover()
    return
  }
  const rect = trigger.getBoundingClientRect()
  const viewportW = window.visualViewport?.width || window.innerWidth
  const viewportH = window.visualViewport?.height || window.innerHeight
  const margin = 12
  const gap = 8
  const maxW = Math.min(328, viewportW - margin * 2)
  const measuredW = popoverRef.value?.offsetWidth || maxW
  const popW = Math.min(measuredW, maxW)
  const measuredH = popoverRef.value?.offsetHeight || 220

  const spaceBelow = viewportH - rect.bottom - gap - margin
  const spaceAbove = rect.top - gap - margin
  const openUpward = spaceBelow < measuredH && spaceAbove > spaceBelow

  let left = rect.right - popW
  if (left < margin) left = Math.max(margin, rect.left)
  if (left + popW > viewportW - margin) left = Math.max(margin, viewportW - popW - margin)

  const maxH = Math.max(150, openUpward ? spaceAbove : spaceBelow)
  const style: Record<string, string> = {
    position: 'fixed',
    left: `${Math.round(left)}px`,
    width: `${Math.round(maxW)}px`,
    maxHeight: `${Math.round(maxH)}px`,
    zIndex: '3200',
  }

  if (openUpward) {
    style.bottom = `${Math.round(Math.max(margin, viewportH - rect.top + gap))}px`
  } else {
    style.top = `${Math.round(Math.max(margin, rect.bottom + gap))}px`
  }

  popoverStyle.value = style
}

async function openFoundPopover(scan: any, el: HTMLElement | null, byHover = false) {
  if (!hasFoundDetail(scan) || !el) return
  cancelClosePopover()
  const wasSame = activePopoverScanId.value === scan.id
  activePopoverScanId.value = scan.id
  activeTriggerEl.value = el
  if (byHover && !wasSame) openedByHoverAt = Date.now()
  addPopoverListeners()
  updatePopoverPosition()
  await nextTick()
  if (activePopoverScanId.value === scan.id) {
    updatePopoverPosition()
  }
}

function onFoundTouchStart() {
  lastTouchTime = Date.now()
}

function onFoundPointerDown() {
  lastPointerDownTime = Date.now()
}

function onFoundMouseEnter(scan: any, e: MouseEvent) {
  if (Date.now() - lastTouchTime < 500) return
  openFoundPopover(scan, e.currentTarget as HTMLElement, true)
}

function onFoundFocus(scan: any, e: FocusEvent) {
  if (Date.now() - lastTouchTime < 500 || Date.now() - lastPointerDownTime < 300) return
  openFoundPopover(scan, e.currentTarget as HTMLElement, false)
}

function onFoundBlur(e: FocusEvent) {
  const next = e.relatedTarget as Node | null
  if (next && (popoverRef.value?.contains(next) || activeTriggerEl.value?.contains(next))) return
  scheduleClosePopover()
}

function toggleFoundPopover(scan: any, e: Event) {
  const el = e.currentTarget as HTMLElement
  if (activePopoverScanId.value === scan.id) {
    // 桌面端刚由 mouseenter 打开就立刻点击时保持打开，避免闪关
    if (Date.now() - openedByHoverAt < 280) {
      openedByHoverAt = 0
      cancelClosePopover()
      return
    }
    closeFoundPopover()
  } else {
    openedByHoverAt = 0
    openFoundPopover(scan, el, false)
  }
}

function handlePopoverOutsideClick(e: Event) {
  const target = e.target as Node | null
  if (!target) return
  if (popoverRef.value?.contains(target) || activeTriggerEl.value?.contains(target)) return
  closeFoundPopover()
}

function handlePopoverKeydown(e: KeyboardEvent) {
  if (e.key === 'Escape') closeFoundPopover()
}

function handlePopoverOuterScroll(e: Event) {
  const target = e.target as Node | null
  if (target && popoverRef.value?.contains(target)) return
  closeFoundPopover()
}

function goToResults() {
  closeFoundPopover()
  router.push('/results')
}

watch(activePopoverScan, (scan) => {
  if (!scan && activePopoverScanId.value !== null) {
    closeFoundPopover()
  }
})

watch(() => activePopoverItems.value.length, async () => {
  if (activePopoverScanId.value !== null) {
    await nextTick()
    if (activePopoverScanId.value !== null) updatePopoverPosition()
  }
})

async function loadScans() {
  loading.value = scans.value.length === 0
  loadError.value = ''
  try {
    const offset = (currentPage.value - 1) * pageSize.value
    const res = await scansApi.list(pageSize.value, offset)
    if (res.ok) {
      scans.value = res.data
      total.value = res.total || 0
    } else {
      loadError.value = res.error || '扫描记录加载失败'
    }
  } catch (e: any) {
    loadError.value = e.response?.data?.error || '扫描记录加载失败'
  } finally {
    loading.value = false
  }
}

function changePage(page: number) {
  if (page < 1 || page > totalPages.value) return
  currentPage.value = page
  loadScans()
}

function changePageSize(size: number) {
  pageSize.value = size
  currentPage.value = 1
  loadScans()
}

function hasRunningScans() {
  return scans.value.some((s: any) => s.status === 'running' || s.status === 'pending')
}

function startAutoRefresh() {
  if (refreshTimer) return
  refreshTimer = setInterval(async () => {
    await loadScans()
    if (!hasRunningScans()) stopAutoRefresh()
  }, 3000)
}

function stopAutoRefresh() {
  if (refreshTimer) { clearInterval(refreshTimer); refreshTimer = null }
}

function statusLabel(s: string) {
  const m: Record<string, string> = { pending: '等待中', running: '运行中', completed: '已完成', failed: '失败', stopped: '已停止' }
  return m[s] || s
}

function statusBadge(s: string) {
  const m: Record<string, string> = { running: 'badge-confirmed', completed: 'badge-clean', failed: 'badge-detected', stopped: 'badge-unknown' }
  return m[s] || 'badge-unknown'
}

async function startScan() {
  startingScan.value = true
  scanNotice.value = null
  try {
    const hid = scanHostId.value === '' ? undefined : Number(scanHostId.value)
    const res = await scansApi.create(hid, scanDiskFallback.value)
    if (res.ok) {
      scanNotice.value = {
        ok: true,
        text: scanDiskFallback.value ? '扫描已启动（已开启 QA 不可用时自动磁盘检测）' : '扫描已启动',
      }
      currentPage.value = 1
      await loadScans()
      startAutoRefresh()
    } else {
      scanNotice.value = { ok: false, text: res.error || '扫描启动失败' }
    }
  } catch (e: any) {
    scanNotice.value = { ok: false, text: e.response?.data?.error || '扫描启动失败' }
  } finally {
    startingScan.value = false
  }
}

const resumingId = ref<number | null>(null)
async function resumeScan(scanId: number) {
  resumingId.value = scanId
  scanNotice.value = null
  try {
    const res = await scansApi.resume(scanId)
    scanNotice.value = { ok: !!res.ok, text: res.ok ? `扫描 #${scanId} 已继续` : (res.error || '继续失败') }
    await loadScans()
    if (res.ok) startAutoRefresh()
  } catch (e: any) {
    scanNotice.value = { ok: false, text: e.response?.data?.error || '继续失败' }
  } finally {
    resumingId.value = null
  }
}

async function stopScan(scanId: number) {
  try {
    const res = await scansApi.stop(scanId)
    if (!res.ok) scanNotice.value = { ok: false, text: res.error || '停止扫描失败' }
    await loadScans()
  } catch (e: any) {
    scanNotice.value = { ok: false, text: e.response?.data?.error || '停止扫描失败' }
  }
}

// formatTime 从 ../time 导入

function duration(scan: any) {
  if (!scan.started_at) return '-'
  const end = scan.completed_at ? parseUtcDate(scan.completed_at).getTime() : Date.now()
  const diff = Math.floor((end - parseUtcDate(scan.started_at).getTime()) / 1000)
  if (diff < 60) return `${diff}秒`
  return `${Math.floor(diff/60)}分${diff%60}秒`
}

function progressPercent(scan: any) {
  if (scan.status !== 'running' || !scan.total_vms) return 0
  const processed = (scan.ga_count || 0) + (scan.disk_count || 0)
  return Math.min(100, Math.round((processed / scan.total_vms) * 100))
}

// 生成页码数组（带省略号）
function getPageNumbers() {
  const pages: (number | string)[] = []
  const p = currentPage.value
  const t = totalPages.value
  if (t <= 7) {
    for (let i = 1; i <= t; i++) pages.push(i)
  } else {
    pages.push(1)
    if (p > 3) pages.push('...')
    for (let i = Math.max(2, p - 1); i <= Math.min(t - 1, p + 1); i++) pages.push(i)
    if (p < t - 2) pages.push('...')
    pages.push(t)
  }
  return pages
}
</script>

<template>
  <div>
    <div class="page-header" style="display: flex; justify-content: space-between; align-items: flex-start; gap: 12px; flex-wrap: wrap;">
      <div>
        <h1 class="page-title">扫描记录</h1>
        <p class="page-subtitle">发起手动滥用扫描并查看历史扫描任务与进度</p>
      </div>
      <div class="page-actions">
        <AppleSelect
          style="width: 160px;"
          v-model="scanHostId"
          :options="[{ value: '', label: '全部主机' }, ...hosts.map(h => ({ value: h.id, label: h.name }))]"
        />
        <label class="scan-fallback-toggle">
          <input type="checkbox" v-model="scanDiskFallback" />
          QA 不可用时磁盘检测
        </label>
        <button class="btn btn-primary" :disabled="startingScan" @click="startScan">
          {{ startingScan ? '启动中...' : '开始扫描' }}
        </button>
        <button class="btn btn-secondary" @click="loadScans()">刷新</button>
      </div>
    </div>

    <div v-if="loadError" style="margin-bottom: 16px; padding: 12px 16px; border-radius: 12px; background: rgba(255,59,48,0.08); border: 1px solid rgba(255,59,48,0.2);">
      <span style="font-size: 14px;">{{ loadError }}</span>
    </div>

    <div v-if="scanNotice" style="margin-bottom: 16px; display: flex; align-items: center; gap: 10px; padding: 12px 16px; border-radius: 12px;"
      :style="{ background: scanNotice.ok ? 'rgba(52,199,89,0.08)' : 'rgba(255,59,48,0.08)', border: '1px solid ' + (scanNotice.ok ? 'rgba(52,199,89,0.2)' : 'rgba(255,59,48,0.2)') }">
      <span style="font-size: 16px;">{{ scanNotice.ok ? '✅' : '❌' }}</span>
      <span style="font-size: 14px; flex: 1;">{{ scanNotice.text }}</span>
      <button class="btn btn-sm btn-secondary" @click="scanNotice = null">关闭</button>
    </div>

    <div class="card card-list-shell">
      <div v-if="loading" style="text-align: center; padding: 40px;">
        <div class="spinner" style="margin: 0 auto;"></div>
      </div>
      <div v-else-if="scans.length === 0" class="empty-state">
        <p>{{ loadError ? '扫描记录加载失败' : '暂无扫描记录' }}</p>
      </div>
      <div v-else>
        <div class="table-container m-card-wrap">
          <table class="m-card-table" style="word-break: keep-all;">
            <thead>
              <tr>
                <th>ID</th>
                <th>主机</th>
                <th>状态</th>
                <th class="numeric">VM 总数</th>
                <th class="numeric">GA</th>
                <th class="numeric">磁盘</th>
                <th class="numeric">命中</th>
                <th class="numeric">耗时</th>
                <th>时间</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="s in scans" :key="s.id">
                <td class="m-card-title" style="font-weight: 600;">
                  <span>#{{ s.id }}<span class="m-only-inline"> · {{ s.host_id ? (hostMap[s.host_id] || `主机 #${s.host_id}`) : '全部主机' }}</span></span>
                </td>
                <td class="m-card-hide" data-label="主机">{{ s.host_id ? (hostMap[s.host_id] || `主机 #${s.host_id}`) : '全部' }}</td>
                <td data-label="状态">
                  <div class="scan-status">
                    <div class="scan-status-row">
                      <span :class="['badge', statusBadge(s.status)]">{{ statusLabel(s.status) }}</span>
                      <template v-if="s.status === 'running'">
                        <div v-if="s.total_vms > 0" class="scan-progress">
                          <div class="scan-progress-bar">
                            <div :style="{ width: progressPercent(s) + '%' }"></div>
                          </div>
                          <span>{{ (s.ga_count || 0) + (s.disk_count || 0) }}/{{ s.total_vms }}</span>
                        </div>
                        <div v-else class="spinner" style="width: 14px; height: 14px; border-width: 2px;"></div>
                        <button class="btn btn-sm btn-danger" @click="stopScan(s.id)" title="停止扫描">停止</button>
                      </template>
                      <button v-else-if="s.status === 'failed'" class="btn btn-sm btn-primary"
                        :disabled="resumingId === s.id" @click="resumeScan(s.id)"
                        title="已查完的 VM 不再重查，只继续没查完的">
                        {{ resumingId === s.id ? '继续中...' : '继续扫描' }}
                      </button>
                    </div>
                    <div v-if="s.error" class="scan-error" :class="{ failed: s.status === 'failed' }">{{ s.error }}</div>
                  </div>
                </td>
                <td class="numeric" data-label="VM 总数">{{ s.total_vms || '-' }}</td>
                <td class="numeric" data-label="GA 检测">{{ s.ga_count || '-' }}</td>
                <td class="numeric" data-label="磁盘检测">{{ s.disk_count || '-' }}</td>
                <td class="numeric" data-label="命中数">
                  <span
                    v-if="hasFoundDetail(s)"
                    role="button"
                    tabindex="0"
                    class="found-count-trigger"
                    :class="{ active: activePopoverScanId === s.id }"
                    aria-haspopup="dialog"
                    :aria-expanded="activePopoverScanId === s.id"
                    @touchstart.passive="onFoundTouchStart"
                    @pointerdown="onFoundPointerDown"
                    @mouseenter="onFoundMouseEnter(s, $event)"
                    @mouseleave="scheduleClosePopover"
                    @focus="onFoundFocus(s, $event)"
                    @blur="onFoundBlur"
                    @click.stop="toggleFoundPopover(s, $event)"
                    @keydown.enter.prevent="toggleFoundPopover(s, $event)"
                    @keydown.space.prevent="toggleFoundPopover(s, $event)"
                  >
                    {{ s.found_count }}
                  </span>
                  <span v-else class="found-count-zero">
                    {{ s.found_count || 0 }}
                  </span>
                </td>
                <td class="numeric" data-label="耗时">{{ duration(s) }}</td>
                <td data-label="时间" style="font-size: 13px; color: var(--text-secondary);">{{ formatTime(s.created_at) }}</td>
              </tr>
            </tbody>
          </table>
        </div>

        <!-- 分页栏 -->
        <div class="pagination">
          <div class="pagination-info">
            共 {{ total }} 条，第 {{ currentPage }}/{{ totalPages }} 页
          </div>
          <div class="pagination-controls">
            <AppleSelect
              size="sm"
              style="width: 112px;"
              :model-value="pageSize"
              :options="pageOptions.map(opt => ({ value: opt, label: `${opt} 条/页` }))"
              @update:model-value="v => changePageSize(Number(v))"
            />
            <div class="page-buttons">
              <button class="page-btn" :disabled="currentPage <= 1" @click="changePage(1)">
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" width="14" height="14"><polyline points="11 17 6 12 11 7"/><polyline points="18 17 13 12 18 7"/></svg>
              </button>
              <button class="page-btn" :disabled="currentPage <= 1" @click="changePage(currentPage - 1)">
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" width="14" height="14"><polyline points="15 18 9 12 15 6"/></svg>
              </button>
              <template v-for="(p, i) in getPageNumbers()" :key="i">
                <span v-if="p === '...'" class="page-ellipsis">...</span>
                <button v-else class="page-btn" :class="{ active: p === currentPage }" @click="changePage(Number(p))">
                  {{ p }}
                </button>
              </template>
              <button class="page-btn" :disabled="currentPage >= totalPages" @click="changePage(currentPage + 1)">
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" width="14" height="14"><polyline points="9 18 15 12 9 6"/></svg>
              </button>
              <button class="page-btn" :disabled="currentPage >= totalPages" @click="changePage(totalPages)">
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" width="14" height="14"><polyline points="13 17 18 12 13 7"/><polyline points="6 17 11 12 6 7"/></svg>
              </button>
            </div>
          </div>
        </div>
      </div>
    </div>
    <!-- 命中 VMID 列表浮层 -->
    <Teleport to="body">
      <div
        v-if="activePopoverScan"
        ref="popoverRef"
        class="scan-found-popover"
        :style="popoverStyle"
        role="dialog"
        aria-label="命中 VM 列表"
        @mouseenter="cancelClosePopover"
        @mouseleave="scheduleClosePopover"
      >
        <div class="scan-found-popover-header">
          <span class="scan-found-popover-title">命中 VM 列表</span>
          <span class="scan-found-popover-count">{{ activePopoverCountLabel }}</span>
        </div>

        <div v-if="activePopoverItems.length > 0" class="scan-found-popover-list">
          <div
            v-for="item in activePopoverItems"
            :key="`${item.host_id}-${item.vmid}`"
            class="scan-found-popover-row"
          >
            <div class="scan-found-popover-row-main">
              <span class="scan-found-popover-vmid">VM {{ item.vmid }}</span>
              <span
                v-if="showPopoverHost"
                class="scan-found-popover-host"
                :title="item.host_name || hostMap[item.host_id] || `主机 #${item.host_id}`"
              >
                {{ item.host_name || hostMap[item.host_id] || `主机 #${item.host_id}` }}
              </span>
            </div>
            <span class="scan-found-popover-badge" :class="foundStatusClass(item.status)">
              {{ foundStatusLabel(item.status) }}
            </span>
          </div>
        </div>
        <div v-else class="scan-found-popover-empty">
          早期历史扫描未保留 VMID 明细，请前往扫描结果查看最新状态
        </div>

        <div v-if="showPartialNotice" class="scan-found-popover-note">
          部分早期命中已被后续扫描覆盖，新扫描将完整保留
        </div>

        <div class="scan-found-popover-footer">
          <button type="button" class="scan-found-popover-link" @click="goToResults">
            前往扫描结果 →
          </button>
        </div>
      </div>
    </Teleport>
  </div>
</template>

<style scoped>
.scan-status {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 6px;
  min-width: 0;
}
.scan-status-row {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}
.scan-progress {
  display: flex;
  align-items: center;
  gap: 6px;
  font-size: 11px;
  color: var(--text-tertiary);
}
.scan-progress-bar {
  width: 72px;
  height: 6px;
  border-radius: 4px;
  background: var(--border);
  overflow: hidden;
}
.scan-progress-bar > div {
  height: 100%;
  border-radius: 4px;
  background: var(--accent);
  transition: width 0.3s;
}
.scan-error {
  max-width: 300px;
  padding: 3px 10px;
  border-radius: 8px;
  font-size: 12px;
  line-height: 1.5;
  white-space: normal;
  overflow-wrap: anywhere;
  color: var(--text-secondary);
  background: var(--border);
}
.scan-error.failed {
  color: var(--red);
  background: rgba(255, 59, 48, 0.08);
}
.pagination {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 16px 0 4px;
  flex-wrap: wrap;
  gap: 12px;
}

.pagination-info {
  font-size: 13px;
  color: var(--text-secondary);
}

.pagination-controls {
  display: flex;
  align-items: center;
  gap: 12px;
}

.page-size-select {
  padding: 6px 10px;
  border: 1px solid var(--border);
  border-radius: 8px;
  font-size: 13px;
  background: var(--bg-secondary);
  color: var(--text);
  cursor: pointer;
  font-family: var(--font);
}

.page-buttons {
  display: flex;
  align-items: center;
  gap: 4px;
}

.page-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  min-width: 32px;
  height: 32px;
  padding: 0 6px;
  border: 1px solid var(--border);
  border-radius: 8px;
  background: var(--bg-secondary);
  color: var(--text);
  font-size: 13px;
  font-weight: 500;
  cursor: pointer;
  transition: all 0.15s;
  font-family: var(--font);
}

.page-btn:hover:not(:disabled):not(.active) {
  background: rgba(0,0,0,0.04);
}

.page-btn.active {
  background: var(--accent);
  color: white;
  border-color: var(--accent);
}

.page-btn:disabled {
  opacity: 0.35;
  cursor: not-allowed;
}

.page-ellipsis {
  padding: 0 4px;
  color: var(--text-tertiary);
  font-size: 13px;
}

.found-count-trigger {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  min-width: 28px;
  padding: 2px 8px;
  border-radius: 999px;
  background: rgba(255, 59, 48, 0.1);
  background: color-mix(in srgb, var(--red) 12%, transparent);
  color: var(--red);
  font-weight: 600;
  font-variant-numeric: tabular-nums;
  text-decoration: underline;
  text-decoration-style: dashed;
  text-underline-offset: 3px;
  text-decoration-thickness: 1px;
  cursor: pointer;
  transition: background-color 0.15s ease;
  user-select: none;
}
.found-count-trigger:hover,
.found-count-trigger:focus-visible,
.found-count-trigger.active {
  background: rgba(255, 59, 48, 0.18);
  background: color-mix(in srgb, var(--red) 20%, transparent);
  outline: none;
}
.found-count-trigger:focus-visible {
  box-shadow: 0 0 0 2px color-mix(in srgb, var(--red) 35%, transparent);
}
.found-count-zero {
  color: var(--green);
  font-weight: 600;
  font-variant-numeric: tabular-nums;
}

.scan-fallback-toggle {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: 13px;
  color: var(--text-secondary);
  cursor: pointer;
  user-select: none;
}

@media (max-width: 768px) {
  .scan-fallback-toggle {
    flex: 1 1 100%;
    padding: 4px 0;
  }
  .pagination {
    flex-direction: column;
    align-items: stretch;
  }
  .pagination-controls {
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 8px;
  }
}
</style>

<style>
.scan-found-popover {
  display: flex;
  flex-direction: column;
  background: var(--bg-secondary);
  color: var(--text);
  border: 1px solid var(--border);
  border-radius: var(--radius-sm, 10px);
  box-shadow: var(--shadow-lg);
  font-family: var(--font);
  overflow: hidden;
  box-sizing: border-box;
}
:root[data-theme="console"] .scan-found-popover {
  border-color: var(--control-border, var(--border));
}
.scan-found-popover-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 10px 12px;
  background: var(--bg);
  border-bottom: 1px solid var(--border);
  flex-shrink: 0;
}
.scan-found-popover-title {
  font-size: 12.5px;
  font-weight: 600;
  color: var(--text);
}
.scan-found-popover-count {
  font-size: 12px;
  font-weight: 600;
  color: var(--red);
  font-variant-numeric: tabular-nums;
  white-space: nowrap;
}
.scan-found-popover-list {
  max-height: 240px;
  overflow-y: auto;
  overscroll-behavior: contain;
  -webkit-overflow-scrolling: touch;
  scrollbar-width: thin;
  padding: 4px 0;
  flex: 1 1 auto;
  min-height: 0;
}
.scan-found-popover-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 7px 12px;
  font-size: 13px;
  line-height: 1.4;
  transition: background-color 0.12s ease;
}
.scan-found-popover-row:hover {
  background: var(--bg);
}
.scan-found-popover-row-main {
  display: flex;
  align-items: center;
  gap: 6px;
  min-width: 0;
  flex-wrap: wrap;
}
.scan-found-popover-vmid {
  font-family: var(--mono, ui-monospace, 'SFMono-Regular', Menlo, Consolas, monospace);
  font-size: 12.5px;
  font-weight: 600;
  color: var(--text);
  font-variant-numeric: tabular-nums;
  white-space: nowrap;
}
.scan-found-popover-host {
  display: inline-block;
  max-width: 130px;
  padding: 1px 6px;
  border-radius: 5px;
  background: var(--bg);
  border: 1px solid var(--border);
  color: var(--text-secondary);
  font-size: 11px;
  line-height: 1.5;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.scan-found-popover-badge {
  display: inline-flex;
  align-items: center;
  padding: 2px 7px;
  border-radius: 6px;
  font-size: 11px;
  font-weight: 600;
  white-space: nowrap;
  flex-shrink: 0;
}
.scan-found-popover-badge.is-detected {
  background: rgba(255, 59, 48, 0.12);
  background: color-mix(in srgb, var(--red) 12%, transparent);
  color: var(--red);
}
.scan-found-popover-badge.is-confirmed {
  background: rgba(255, 149, 0, 0.12);
  background: color-mix(in srgb, var(--orange) 14%, transparent);
  color: var(--orange);
}
.scan-found-popover-badge.is-other {
  background: var(--bg);
  color: var(--text-secondary);
}
.scan-found-popover-empty {
  padding: 14px 12px;
  font-size: 12.5px;
  line-height: 1.6;
  color: var(--text-secondary);
}
.scan-found-popover-note {
  padding: 6px 12px;
  font-size: 11.5px;
  line-height: 1.5;
  color: var(--text-secondary);
  border-top: 1px solid var(--border);
  background: var(--bg);
  flex-shrink: 0;
}
.scan-found-popover-footer {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  padding: 8px 12px;
  border-top: 1px solid var(--border);
  background: var(--bg-secondary);
  flex-shrink: 0;
}
.scan-found-popover-link {
  border: none;
  background: transparent;
  color: var(--accent);
  font-family: var(--font);
  font-size: 12.5px;
  font-weight: 600;
  padding: 2px 6px;
  border-radius: 6px;
  cursor: pointer;
  transition: background-color 0.15s ease;
}
.scan-found-popover-link:hover {
  background: var(--accent-soft, rgba(0, 122, 255, 0.08));
}
</style>
