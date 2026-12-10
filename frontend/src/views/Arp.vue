<script setup lang="ts">
import { appConfirm } from '../dialog'
import LoadError from '../components/LoadError.vue'
import { ref, onMounted, computed, watch } from 'vue'
import { useRoute } from 'vue-router'
import { checkResponses, requestError, arpApi, hostsApi, arpStatsApi, jobsApi } from '../api'
import { formatTime } from '../time'
import AppleSelect from '../components/AppleSelect.vue'

const route = useRoute()
const tab = ref<string>((route.query.tab as string) || 'mode')
watch(() => route.query.tab, t => { tab.value = (t as string) || 'mode' })

const hosts = ref<any[]>([])
const modes = ref<Record<number, string>>({})
const modeDetails = ref<Record<number, string>>({})
const loading = ref(true)
const loadError = ref('')
const detectingAll = ref(false)
const detectingHost = ref<number | null>(null)
const statsHost = ref<number | null>(null)
const statsRows = ref<any[]>([])
const statsLoading = ref(false)
const notice = ref<{ ok: boolean; text: string } | null>(null)
const detailHost = ref<number | null>(null)
const whitelist = ref<any[]>([])
const maps = ref<any[]>([])
const newWlVmid = ref('')
const newMap = ref({ vmid: '', nic: 0, ip: '' })
const importText = ref('')

const hostMap = computed(() => {
  const m: Record<number, string> = {}
  hosts.value.forEach((h: any) => { m[h.id] = h.name })
  return m
})

onMounted(loadAll)

async function loadAll() {
  loading.value = true
  try {
    const [h, m] = await Promise.all([hostsApi.list(), arpApi.modes()])
    checkResponses(h, m)
    hosts.value = h.data
    const mm: Record<number, string> = {}
    const dm: Record<number, string> = {}
    m.data.forEach((r: any) => {
      mm[r.host_id] = r.mode
      if (r.detail) dm[r.host_id] = r.detail
    })
    modes.value = mm
    modeDetails.value = dm
    loadError.value = ''
  } catch (e) {
    loadError.value = requestError(e)
  } finally {
    loading.value = false
  }
}

function showNotice(ok: boolean, text: string) {
  notice.value = { ok, text }
  setTimeout(() => (notice.value = null), 8000)
}

async function setMode(hostId: number, mode: string) {
  const res = await arpApi.setMode(hostId, mode)
  showNotice(res.ok, res.ok ? `任务已下发（#${res.job_id}），详见「任务中心」。${res.note || ''}` : res.error)
  loadAll()
}

async function uninstall(hostId: number) {
  if (!(await appConfirm('确定停用该主机的 ARP 降噪？VM 网络不受影响（fail-open）。'))) return
  const res = await arpApi.uninstall(hostId)
  showNotice(res.ok, res.ok ? `卸载任务已下发（#${res.job_id}）` : res.error)
  loadAll()
}

async function openDetail(hostId: number) {
  if (detailHost.value !== hostId) {
    whitelist.value = []
    maps.value = []
    newWlVmid.value = ''
    newMap.value = { vmid: '', nic: 0, ip: '' }
    importText.value = ''
  }
  detailHost.value = hostId
  const [w, m] = await Promise.all([arpApi.whitelistList(hostId), arpApi.mapList(hostId)])
  if (detailHost.value !== hostId) return
  if (w.ok) whitelist.value = w.data
  if (m.ok) maps.value = m.data
}

async function addWl() {
  if (!detailHost.value || !newWlVmid.value) return
  const res = await arpApi.whitelistAdd(detailHost.value, Number(newWlVmid.value))
  showNotice(res.ok, res.ok ? '已加入灰度白名单（同步后生效）' : res.error)
  newWlVmid.value = ''
  openDetail(detailHost.value)
}

async function delWl(id: number) {
  await arpApi.whitelistDel(id)
  if (detailHost.value) openDetail(detailHost.value)
}

async function addMap() {
  if (!detailHost.value || !newMap.value.vmid || !newMap.value.ip) return
  const res = await arpApi.mapAdd({ host_id: detailHost.value, vmid: Number(newMap.value.vmid), nic: Number(newMap.value.nic) || 0, ip: newMap.value.ip })
  showNotice(res.ok, res.ok ? '映射已添加（同步后生效）' : res.error)
  newMap.value = { vmid: '', nic: 0, ip: '' }
  openDetail(detailHost.value)
}

async function importMaps() {
  if (!detailHost.value || !importText.value.trim()) return
  const res = await arpApi.mapImport(detailHost.value, importText.value)
  showNotice(res.ok, `导入完成：新增 ${res.added}，跳过 ${res.skipped}`)
  importText.value = ''
  openDetail(detailHost.value)
}

async function delMap(id: number) {
  await arpApi.mapDel(id)
  if (detailHost.value) openDetail(detailHost.value)
}

async function syncHost(hostId: number) {
  const res = await arpApi.sync(hostId)
  showNotice(res.ok, res.ok ? `同步任务已下发（#${res.job_id}）。${res.note || ''}` : res.error)
}

function modeLabel(m: string | undefined) {
  if (m === 'passive') return '被动学习'
  if (m === 'static') return '静态映射'
  return '未安装'
}

function modeBadgeClass(hostId: number) {
  if (!modes.value[hostId]) return 'badge-unknown'
  if ((modeDetails.value[hostId] || '').includes('已有部署')) return 'badge-confirmed'
  return 'badge-online'
}

async function detectAll() {
  detectingAll.value = true
  try {
    const res = await arpApi.detectAll()
    if (res.ok) {
      const s = res.summary || {}
      const extText = s.external ? `（含外部已有部署 ${s.external} 台）` : ''
      const failText = s.failed ? `，连接/指纹异常 ${s.failed} 台` : ''
      showNotice(true, `检测完成（共 ${s.total || 0} 台）：被动学习 ${s.passive || 0} 台、静态映射 ${s.static || 0} 台${extText}${failText}`)
      await loadAll()
    } else {
      showNotice(false, res.error || '检测失败')
    }
  } catch (e: any) {
    showNotice(false, e.response?.data?.error || '检测请求失败')
  } finally {
    detectingAll.value = false
  }
}

async function detectOne(h: any) {
  detectingHost.value = h.id
  try {
    const res = await arpApi.detectHost(h.id)
    if (res.ok) {
      showNotice(true, `${h.name}：${res.data.detail}`)
      await loadAll()
    } else {
      showNotice(false, `${h.name} 检测失败：${res.error || '未知错误'}`)
    }
  } catch (e: any) {
    showNotice(false, `${h.name} 检测失败：${e.response?.data?.error || '请求错误'}`)
  } finally {
    detectingHost.value = null
  }
}

async function collectStats() {
  if (!statsHost.value) { showNotice(false, '请选择主机'); return }
  statsLoading.value = true
  try {
    const res = await arpStatsApi.collect(statsHost.value)
    if (!res.ok) { showNotice(false, res.error); return }
    const jobId = res.job_id
    let finalStatus = ''
    for (let i = 0; i < 40; i++) {
      await new Promise(r => setTimeout(r, 1500))
      const j = await jobsApi.get(jobId)
      if (j.ok && ['succeeded', 'failed', 'rolled_back', 'rollback_failed', 'abandoned'].includes(j.data.job.status)) {
        finalStatus = j.data.job.status
        break
      }
    }
    if (finalStatus === 'succeeded') {
      showNotice(true, '采集完成')
      loadStats()
    } else if (finalStatus) {
      showNotice(false, `采集任务失败（${finalStatus}），详见任务中心 #${jobId}`)
    } else {
      showNotice(false, `采集超时（任务 #${jobId} 仍在运行，稍后在任务中心查看结果）`)
    }
  } finally {
    statsLoading.value = false
  }
}

async function loadStats() {
  const hostId = statsHost.value
  statsRows.value = []
  if (!hostId) return
  const res = await arpStatsApi.list(hostId)
  if (statsHost.value === hostId && res.ok) statsRows.value = res.data
}
</script>

<template>
  <div>
    <div class="page-header" style="display: flex; justify-content: space-between; align-items: flex-start; gap: 12px; flex-wrap: wrap;">
      <div>
        <h1 class="page-title">ARP 降噪</h1>
        <p class="page-subtitle">过滤上游网关的 ARP 广播风暴（fail-open 设计），支持自动识别节点已有部署</p>
      </div>
      <div class="page-actions">
        <button class="btn btn-secondary" @click="detectAll" :disabled="loading || !!loadError || detectingAll">
          {{ detectingAll ? '检测中...' : '检测节点状态' }}
        </button>
      </div>
    </div>

    <div v-if="notice" style="margin-bottom: 16px; display: flex; align-items: center; gap: 10px; padding: 12px 16px; border-radius: 12px;"
      :style="{ background: notice.ok ? 'rgba(52,199,89,0.08)' : 'rgba(255,59,48,0.08)', border: '1px solid ' + (notice.ok ? 'rgba(52,199,89,0.2)' : 'rgba(255,59,48,0.2)') }">
      <span style="font-size: 14px; flex: 1;">{{ notice.text }}</span>
      <button class="btn btn-sm btn-secondary" @click="notice = null">关闭</button>
    </div>

    <LoadError v-if="loadError" :message="loadError" @retry="loadAll" />
    <div class="card card-list-shell" v-else-if="tab === 'mode'" id="mode">
      <p style="font-size: 13px; color: var(--text-secondary); margin: 0 0 12px;">被动学习：新网卡先监听 4 小时，再开始过滤。静态映射：写进映射表的 VM 要写全它的每个 IP，漏掉的基本不通。</p>
      <div v-if="loading" style="text-align: center; padding: 40px;"><div class="spinner" style="margin: 0 auto;"></div></div>
      <div v-else class="table-container m-card-wrap">
        <table class="m-card-table">
          <thead><tr><th>主机</th><th>运行模式</th><th>运行详情</th><th>操作</th></tr></thead>
          <tbody>
            <tr v-for="h in hosts" :key="h.id">
              <td class="m-card-title" style="font-weight: 600;">
                <span>{{ h.name }}</span>
                <span :class="['badge', modeBadgeClass(h.id)]" class="m-only-badge">{{ modeLabel(modes[h.id]) }}</span>
              </td>
              <td class="m-card-hide" data-label="运行模式"><span :class="['badge', modeBadgeClass(h.id)]">{{ modeLabel(modes[h.id]) }}</span></td>
              <td class="m-card-block" :class="{ 'm-card-hide': !modeDetails[h.id] }" data-label="运行详情" style="font-size: 13px; color: var(--text-secondary);">{{ modeDetails[h.id] || '—' }}</td>
              <td class="m-card-actions">
                <div style="display: flex; gap: 8px; flex-wrap: wrap;">
                  <button class="btn btn-sm btn-secondary" @click="detectOne(h)" :disabled="detectingHost === h.id || detectingAll">
                    {{ detectingHost === h.id ? '检测中...' : '检测' }}
                  </button>
                  <button v-if="modes[h.id] !== 'passive'" class="btn btn-sm btn-secondary" @click="setMode(h.id, 'passive')">被动学习</button>
                  <button v-if="modes[h.id] !== 'static'" class="btn btn-sm btn-secondary" @click="setMode(h.id, 'static')">静态映射</button>
                  <button v-if="modes[h.id]" class="btn btn-sm btn-secondary" @click="syncHost(h.id)">同步数据</button>
                  <button v-if="modes[h.id]" class="btn btn-sm btn-secondary" @click="openDetail(h.id)">白名单/映射</button>
                  <button v-if="modes[h.id]" class="btn btn-sm btn-danger" @click="uninstall(h.id)">停用</button>
                </div>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>

    <!-- 效果统计 -->
    <div class="card" v-else-if="tab === 'stats'" id="stats" style="margin-top: 16px;">
      <h3 style="margin: 0 0 12px; font-size: 16px;">效果统计<span class="section-note">（广播包丢弃计数，节点最近一次应用以来）</span></h3>
      <div class="toolbar-row" style="margin-bottom: 12px;">
        <AppleSelect
          v-model="statsHost"
          :options="[{ value: null, label: '选择主机' }, ...hosts.map(h => ({ value: h.id, label: h.name }))]"
          style="width: 200px;"
          @change="loadStats"
        />
        <button class="btn btn-primary" @click="collectStats" :disabled="statsLoading">{{ statsLoading ? '采集中…' : '立即采集' }}</button>
      </div>
      <div v-if="statsRows.length" class="table-container m-card-wrap">
        <table class="m-card-table">
          <thead><tr><th>采集时间</th><th>VM 链丢弃（按链）</th><th>BPDU 丢弃</th></tr></thead>
          <tbody>
            <tr v-for="r in statsRows" :key="r.id">
              <td class="m-card-title" style="white-space: nowrap;">{{ formatTime(r.collected_at) }}</td>
              <td class="m-card-block" data-label="VM 链丢弃" style="font-family: monospace; font-size: 12px;">
                {{ Object.entries(r.vm_drops).map(([k, v]) => `${k}:${v}`).join(' ') || '—' }}
              </td>
              <td data-label="BPDU 丢弃">{{ r.bpdu_drops }}</td>
            </tr>
          </tbody>
        </table>
      </div>
      <p v-else style="color: #888; font-size: 13px;">暂无样本——选择主机后点「立即采集」</p>
    </div>

    <!-- 白名单管理：选主机后进入白名单/映射管理 -->
    <div class="card card-list-shell" v-else-if="tab === 'whitelist'" id="whitelist" style="margin-top: 16px;">
      <h3 style="margin: 0 0 12px; font-size: 16px;">白名单与静态映射管理</h3>
      <p style="font-size: 13px; color: var(--text-tertiary); margin: 0 0 12px;">灰度白名单：非空时只有列出的 VM 装过滤规则；静态映射表：static 模式的权威数据源。</p>
      <div class="table-container m-card-wrap">
        <table class="m-card-table">
          <thead><tr><th>主机</th><th>运行模式</th><th>操作</th></tr></thead>
          <tbody>
            <tr v-for="h in hosts.filter(h => modes[h.id])" :key="h.id">
              <td class="m-card-title" style="font-weight: 600;">
                <span>{{ h.name }}</span>
                <span class="badge badge-online m-only-badge">{{ modeLabel(modes[h.id]) }}</span>
              </td>
              <td class="m-card-hide" data-label="运行模式"><span class="badge badge-online">{{ modeLabel(modes[h.id]) }}</span></td>
              <td class="m-card-actions"><div><button class="btn btn-sm btn-primary" @click="openDetail(h.id)">管理白名单/映射</button></div></td>
            </tr>
            <tr v-if="!hosts.some(h => modes[h.id])" class="m-card-empty"><td colspan="3" style="text-align: center; color: #888;">暂无已启用 ARP 降噪的主机（先在「运行模式」页启用）</td></tr>
          </tbody>
        </table>
      </div>
    </div>

    <!-- 白名单与映射管理弹窗 -->
    <div v-if="detailHost" class="modal-overlay">
      <div class="modal" style="max-width: 640px;">
        <div class="modal-header">{{ hostMap[detailHost] }} · 白名单与映射</div>
        <div class="modal-body">
          <h4 style="margin: 0 0 8px; font-size: 14px;">灰度白名单（非空时只有列出的 VM 装规则）</h4>
          <div style="display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 8px;">
            <span v-for="w in whitelist" :key="w.id" class="badge badge-confirmed" style="cursor: pointer;" @click="delWl(w.id)" title="点击移除">
              {{ w.vmid }} ×
            </span>
            <span v-if="!whitelist.length" style="font-size: 13px; color: var(--text-tertiary);">空（全量过滤）</span>
          </div>
          <div style="display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 20px;">
            <input class="form-input" style="flex: 1 1 140px;" v-model="newWlVmid" placeholder="VMID" />
            <button class="btn btn-sm btn-primary" @click="addWl">添加</button>
          </div>

          <h4 style="margin: 0 0 8px; font-size: 14px;">静态映射表（VMID → IPv4，static 模式权威数据源）</h4>
          <div v-if="maps.length" class="table-container" style="margin-bottom: 8px;">
            <table>
              <thead><tr><th>VMID</th><th>网卡</th><th>IP</th><th></th></tr></thead>
              <tbody>
                <tr v-for="m in maps" :key="m.id">
                  <td>{{ m.vmid }}</td>
                  <td>net{{ m.nic }}</td>
                  <td><code style="font-size: 12px;">{{ m.ip }}</code></td>
                  <td><button class="btn btn-sm btn-danger" @click="delMap(m.id)">删</button></td>
                </tr>
              </tbody>
            </table>
          </div>
          <div style="display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 8px;">
            <input class="form-input" style="flex: 1 1 90px;" v-model="newMap.vmid" placeholder="VMID" />
            <input class="form-input" style="flex: 1 1 70px;" v-model="newMap.nic" placeholder="net序号" type="number" />
            <input class="form-input" style="flex: 2 1 140px;" v-model="newMap.ip" placeholder="10.0.0.1" />
            <button class="btn btn-sm btn-primary" @click="addMap">添加</button>
          </div>
          <textarea class="form-input" v-model="importText" rows="3" placeholder="批量导入，每行: vmid,ip 或 vmid,nic,ip"></textarea>
          <button class="btn btn-sm btn-secondary" style="margin-top: 6px;" @click="importMaps">批量导入</button>
          <p style="font-size: 12px; color: var(--text-tertiary); margin-top: 12px;">改完后点「同步数据」下发到节点。</p>
        </div>
        <div class="modal-footer">
          <button class="btn btn-secondary" @click="detailHost = null">关闭</button>
          <button class="btn btn-primary" @click="syncHost(detailHost!)">同步数据</button>
        </div>
      </div>
    </div>
  </div>
</template>
