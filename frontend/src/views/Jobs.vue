<script setup lang="ts">
import { ref, onMounted, onUnmounted, computed, nextTick, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { jobsApi, hostsApi } from '../api'
import { formatTime } from '../time'
import AppleSelect from '../components/AppleSelect.vue'

const jobStatusOptions = [
  { value: '', label: '全部状态' },
  { value: 'queued', label: '排队中' },
  { value: 'running', label: '执行中' },
  { value: 'succeeded', label: '成功' },
  { value: 'failed', label: '失败' },
  { value: 'rolled_back', label: '已回滚' },
  { value: 'abandoned', label: '已放弃' },
]

const jobs = ref<any[]>([])
const hosts = ref<any[]>([])
const loading = ref(true)
const filterHost = ref<number | null>(null)
const filterStatus = ref('')
const detail = ref<{ job: any; steps: any[] } | null>(null)
const detailEl = ref<HTMLElement | null>(null)
const actionMsg = ref<{ ok: boolean; text: string } | null>(null)
const loadError = ref('')

const hostMap = computed(() => {
  const map: Record<number, string> = {}
  hosts.value.forEach((h: any) => { map[h.id] = h.name })
  return map
})

const route = useRoute()
const router = useRouter()
let detailReq = 0

function rawJobQuery(): string | null {
  const raw = route.query.job
  const value = Array.isArray(raw) ? raw[0] : raw
  if (value == null || value === '') return null
  return value
}

function clearJobQuery() {
  if (rawJobQuery() == null) return
  const query = { ...route.query }
  delete query.job
  router.replace({ query })
}

onMounted(async () => {
  window.addEventListener('keydown', onKey, true)
  try {
    const h = await hostsApi.list()
    if (h.ok) hosts.value = h.data
  } catch {}
  await loadJobs()
})

onUnmounted(() => {
  window.removeEventListener('keydown', onKey, true)
})

function onKey(e: KeyboardEvent) {
  if (document.querySelector('.apple-select-menu')) return
  if (e.key === 'Escape' && !detail.value && actionMsg.value && !actionMsg.value.ok && rawJobQuery() != null) {
    dismissAction()
    return
  }
  if (!detail.value || !detailEl.value) return
  if (e.key === 'Escape') {
    closeDetail()
    return
  }
  if (e.key !== 'Tab') return
  const items = [...detailEl.value.querySelectorAll<HTMLElement>('button, [href], input, select, textarea')]
    .filter(el => !el.hasAttribute('disabled'))
  if (!items.length) return
  const first = items[0]
  const last = items[items.length - 1]
  if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus() }
  else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus() }
}

async function loadJobs() {
  loading.value = true
  loadError.value = ''
  try {
    const params: any = { limit: 100 }
    if (filterHost.value) params.host_id = filterHost.value
    if (filterStatus.value) params.status = filterStatus.value
    const res = await jobsApi.list(params)
    if (res.ok) jobs.value = res.data
    else loadError.value = res.error || '任务加载失败'
  } catch (e: any) {
    loadError.value = e.response?.data?.error || '任务加载失败'
  } finally {
    loading.value = false
  }
}

function onFilterChange() { loadJobs() }

function requestJob(id: number) {
  if (rawJobQuery() === String(id)) {
    openDetail(id)
    return
  }
  router.replace({ query: { ...route.query, job: String(id) } })
}

function closeDetail() {
  detailReq++
  detail.value = null
  clearJobQuery()
}

function dismissAction() {
  actionMsg.value = null
  if (!detail.value) clearJobQuery()
}

async function openDetail(id: number) {
  const req = ++detailReq
  try {
    const res = await jobsApi.get(id)
    if (req !== detailReq) return
    if (res.ok && res.data?.job) {
      detail.value = res.data
      if (actionMsg.value && !actionMsg.value.ok) actionMsg.value = null
      nextTick(() => detailEl.value?.focus())
    } else {
      detail.value = null
      actionMsg.value = { ok: false, text: res.error || '无法打开任务详情' }
    }
  } catch (e: any) {
    if (req !== detailReq) return
    detail.value = null
    actionMsg.value = { ok: false, text: e.response?.data?.error || '无法打开任务详情' }
  }
}

watch(rawJobQuery, (value) => {
  if (value == null) {
    detailReq++
    detail.value = null
    return
  }
  if (!/^\d+$/.test(value) || Number(value) <= 0) {
    detailReq++
    detail.value = null
    actionMsg.value = { ok: false, text: '任务编号无效' }
    return
  }
  openDetail(Number(value))
}, { immediate: true })

async function retryJob(id: number) {
  actionMsg.value = null
  try {
    const res = await jobsApi.retry(id)
    actionMsg.value = res.ok
      ? { ok: true, text: `任务 #${id} 已重新入队（从检查点续跑）` }
      : { ok: false, text: res.error || '重跑失败' }
  } catch (e: any) {
    actionMsg.value = { ok: false, text: e.response?.data?.error || '重跑失败' }
  }
  await loadJobs()
  if (detail.value?.job?.id === id) openDetail(id)
}

function statusBadge(s: string) {
  const m: Record<string, string> = {
    queued: 'badge-confirmed', running: 'badge-confirmed', succeeded: 'badge-clean',
    failed: 'badge-detected', rolled_back: 'badge-cleaned', abandoned: 'badge-unknown',
  }
  return m[s] || 'badge-unknown'
}

function statusLabel(s: string) {
  const m: Record<string, string> = {
    queued: '排队中', running: '执行中', succeeded: '成功',
    failed: '失败', rolled_back: '已回滚', abandoned: '已放弃',
  }
  return m[s] || s
}

function stepStatusLabel(s: string) {
  const m: Record<string, string> = {
    pending: '等待', running: '执行中', succeeded: '成功', failed: '失败',
    skipped: '跳过', rolled_back: '已回滚', rollback_failed: '回滚失败',
  }
  return m[s] || s
}

function policyLabel(p: string) {
  return p === 'fail_open' ? 'fail-open（不断网）' : 'fail-closed（失败回滚）'
}

const KIND_LABELS: Record<string, string> = {
  'inspect.host': '主机巡检',
  'netguard.install': '安装/更新出网管控',
  'netguard.uninstall': '卸载出网管控',
  'netguard.logs': '拉取出网拦截日志',
  'netguard.status': '查询出网管控状态',
  'arpfilter.stats': '采集 ARP 降噪统计',
  'arpfilter.status': '查询 ARP 降噪状态',
  'detect.signatures': '下发防滥用特征库',
  'optimize.init': '母机一键初始化',
  'optimize.upgrade': '母机系统更新',
  'optimize.tune': '母机内核优化',
  'optimize.status': '查询母机优化状态',
  'qos.install_service': '安装 QoS',
  'qos.start_service': '启动 QoS',
  'qos.stop_service': '停止 QoS',
  'qos.uninstall_service': '卸载 QoS',
  'qos.install': '安装旧版 QoS',
  'qos.config_apply': '下发旧版 QoS 配置',
  'qos.uninstall': '卸载旧版 QoS',
  'qos.status': '查询旧版 QoS 状态',
}

const QOS_UI_KINDS = new Set(['qos.install_service', 'qos.start_service', 'qos.stop_service', 'qos.uninstall_service'])

function qosUiKind(kind: string) {
  return QOS_UI_KINDS.has(kind)
}

function qosServiceRetry(job: { kind: string; status: string }) {
  return qosUiKind(job.kind)
    && ['failed', 'rolled_back', 'abandoned', 'rollback_failed'].includes(job.status)
}

function qosRetryLabel(kind: string) {
  return kind === 'qos.install_service' ? '回到 QoS' : '在 QoS 中重试'
}

function kindLabel(kind: string) {
  if (KIND_LABELS[kind]) return KIND_LABELS[kind]
  if (kind.startsWith('arpfilter.install.')) return `安装 ARP 降噪（${kind.slice('arpfilter.install.'.length)}）`
  if (kind.startsWith('arpfilter.uninstall.')) return `卸载 ARP 降噪（${kind.slice('arpfilter.uninstall.'.length)}）`
  if (kind.startsWith('arpfilter.switch.')) return `切换 ARP 模式`
  if (kind.startsWith('arpfilter.sync.')) return `同步 ARP 规则`
  if (kind.startsWith('optimize.rollback.')) return `回滚母机优化`
  return kind
}
</script>

<template>
  <div>
    <div class="page-header" style="display: flex; justify-content: space-between; align-items: flex-start; gap: 12px;">
      <div>
        <h1 class="page-title">任务中心</h1>
        <p class="page-subtitle">主机任务下发与执行回采（同主机串行，支持检查点续跑与回滚）</p>
      </div>
      <div class="page-actions">
        <AppleSelect
          style="width: 170px;"
          v-model="filterHost"
          :options="[{ value: null, label: '全部主机' }, ...hosts.map(h => ({ value: h.id, label: h.name }))]"
          @change="onFilterChange"
        />
        <AppleSelect
          style="width: 140px;"
          v-model="filterStatus"
          :options="jobStatusOptions"
          @change="onFilterChange"
        />
      </div>
    </div>

    <div v-if="actionMsg" style="margin-bottom: 16px; display: flex; align-items: center; gap: 10px; padding: 12px 16px; border-radius: 12px;"
      :style="{ background: actionMsg.ok ? 'rgba(52,199,89,0.08)' : 'rgba(255,59,48,0.08)', border: '1px solid ' + (actionMsg.ok ? 'rgba(52,199,89,0.2)' : 'rgba(255,59,48,0.2)') }">
      <span style="font-size: 14px; flex: 1;">{{ actionMsg.text }}</span>
      <button class="btn btn-sm btn-secondary" @click="dismissAction">关闭</button>
    </div>

    <div v-if="loadError" style="margin-bottom: 16px; padding: 12px 16px; border-radius: 12px; background: rgba(255,59,48,0.08); border: 1px solid rgba(255,59,48,0.2);">
      <span style="font-size: 14px;">{{ loadError }}</span>
    </div>

    <div class="card card-list-shell">
      <div v-if="loading" style="text-align: center; padding: 40px;">
        <div class="spinner" style="margin: 0 auto;"></div>
      </div>
      <div v-else-if="jobs.length === 0" class="empty-state">
        <p>{{ loadError ? '任务加载失败' : '暂无任务' }}</p>
      </div>
      <div v-else class="table-container m-card-wrap">
        <table class="m-card-table">
          <thead>
            <tr>
              <th>ID</th>
              <th>主机</th>
              <th>类型</th>
              <th class="numeric">序号</th>
              <th>状态</th>
              <th>失败策略</th>
              <th>创建者</th>
              <th>创建时间</th>
              <th>操作</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="j in jobs" :key="j.id">
              <td class="m-card-title" style="font-weight: 600;">
                <span>#{{ j.id }}</span>
                <span :class="['badge', statusBadge(j.status)]" class="m-only-badge">{{ statusLabel(j.status) }}</span>
              </td>
              <td data-label="主机">{{ hostMap[j.host_id] || `#${j.host_id}` }}</td>
              <td data-label="类型">
                <div>
                  <div style="font-weight: 500; font-size: 13px;">{{ kindLabel(j.kind) }}</div>
                  <code v-if="kindLabel(j.kind) !== j.kind && !qosUiKind(j.kind)" style="font-size: 11px; color: var(--text-tertiary);">{{ j.kind }}</code>
                </div>
              </td>
              <td class="numeric" data-label="序号">{{ j.seq }}</td>
              <td class="m-card-hide" data-label="状态"><span :class="['badge', statusBadge(j.status)]">{{ statusLabel(j.status) }}</span></td>
              <td data-label="失败策略" style="font-size: 12px;">{{ policyLabel(j.failure_policy) }}</td>
              <td data-label="创建者" style="font-size: 13px;">{{ j.created_by || '-' }}</td>
              <td data-label="创建时间" style="font-size: 13px; color: var(--text-secondary);">{{ formatTime(j.created_at) }}</td>
              <td class="m-card-actions" style="white-space: nowrap;">
                <div style="display: inline-flex; gap: 8px;">
                  <button class="btn btn-sm btn-secondary" @click="requestJob(j.id)">详情</button>
                  <router-link
                    v-if="qosServiceRetry(j)"
                    class="btn btn-sm btn-primary"
                    style="text-decoration: none;"
                    :to="{ path: '/qos', query: { tab: 'nodes', host: String(j.host_id) } }"
                  >{{ qosRetryLabel(j.kind) }}</router-link>
                  <button v-else-if="['failed','rolled_back','abandoned'].includes(j.status)"
                    class="btn btn-sm btn-primary" @click="retryJob(j.id)">重跑</button>
                </div>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>

    <!-- 任务详情弹窗 -->
    <div v-if="detail" class="modal-overlay" @click.self="closeDetail">
      <div ref="detailEl" class="modal" role="dialog" aria-modal="true" aria-labelledby="job-detail-title" tabindex="-1" style="max-width: 640px;">
        <div class="modal-header" id="job-detail-title">任务 #{{ detail.job.id }} · {{ kindLabel(detail.job.kind) }}</div>
        <div class="modal-body">
          <div style="display: flex; flex-wrap: wrap; gap: 16px; margin-bottom: 14px; font-size: 13px; color: var(--text-secondary);">
            <span>状态：<b style="color: var(--text);">{{ statusLabel(detail.job.status) }}</b></span>
            <span>策略：{{ policyLabel(detail.job.failure_policy) }}</span>
            <span>检查点：步骤 {{ detail.job.checkpoint_step }}</span>
          </div>
          <div v-if="detail.job.error" style="padding: 10px 14px; margin-bottom: 12px; border-radius: 10px; background: rgba(255,59,48,0.06); border: 1px solid rgba(255,59,48,0.15); font-size: 13px;">
            {{ detail.job.error }}
          </div>
          <div v-for="s in detail.steps" :key="s.id"
            style="padding: 10px 14px; border: 1px solid var(--border); border-radius: 10px; margin-bottom: 8px;">
            <div style="display: flex; justify-content: space-between; align-items: center; gap: 8px; flex-wrap: wrap;">
              <div style="font-weight: 600; font-size: 14px;">{{ s.seq }}. {{ s.name }}</div>
              <span :class="['badge', statusBadge(s.status === 'rolled_back' ? 'rolled_back' : s.status)]">{{ stepStatusLabel(s.status) }}</span>
            </div>
            <code style="font-size: 12px; color: var(--text-secondary); word-break: break-all; display: block; margin-top: 4px;">{{ s.command }}</code>
            <pre v-if="s.output" style="font-size: 12px; background: var(--bg-secondary); padding: 8px; border-radius: 8px; margin-top: 6px; max-height: 160px; overflow: auto; white-space: pre-wrap; word-break: break-all;">{{ s.output }}</pre>
          </div>
        </div>
        <div class="modal-footer">
          <router-link
            v-if="qosServiceRetry(detail.job)"
            class="btn btn-primary"
            style="text-decoration: none;"
            :to="{ path: '/qos', query: { tab: 'nodes', host: String(detail.job.host_id) } }"
            @click="detail = null"
          >{{ qosRetryLabel(detail.job.kind) }}</router-link>
          <router-link
            v-if="detail.job.host_id"
            :class="['btn', qosServiceRetry(detail.job) ? 'btn-secondary' : 'btn-primary']"
            style="text-decoration: none;"
            :to="{ path: '/ai', query: { tab: 'chat', host_id: String(detail.job.host_id), title: `分析任务 #${detail.job.id}`, prompt: `请结合宿主机上下文和日志，帮我分析任务 #${detail.job.id}（${detail.job.kind}，状态 ${detail.job.status}）的报错原因并给出安全处理建议：${(detail.job.error || '').slice(0, 300)}` } }"
            @click="detail = null"
          >
            AI 分析原因
          </router-link>
          <button class="btn btn-secondary" @click="closeDetail">关闭</button>
        </div>
      </div>
    </div>
  </div>
</template>
