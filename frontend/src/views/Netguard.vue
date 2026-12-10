<script setup lang="ts">
import { appConfirm } from '../dialog'
import LoadError from '../components/LoadError.vue'
import { ref, onMounted, computed, watch } from 'vue'
import { useRoute } from 'vue-router'
import { checkResponses, requestError, netguardApi, hostsApi, jobsApi } from '../api'
import AppleSelect from '../components/AppleSelect.vue'

const ports = ref<any[]>([])
const domains = ref<any[]>([])
const hosts = ref<any[]>([])
const scope = ref<Record<number, boolean>>({})
const whitelist = ref<any[]>([])
const components = ref<Record<string, any>>({})
const loading = ref(true)
const loadError = ref('')
const notice = ref<{ ok: boolean; text: string } | null>(null)

const newPort = ref({ name: '', ports: '' })
const newDomain = ref('')
const importText = ref('')
const showImport = ref(false)
const route = useRoute()
const tab = ref<string>((route.query.tab as string) || 'overview')
watch(() => route.query.tab, t => { tab.value = (t as string) || 'overview' })
const logEnabled = ref(false)
const savingLog = ref(false)
const logHost = ref<number | null>(null)
const logOutput = ref('')
const logLoading = ref(false)
const detectingAll = ref(false)
const detectingHost = ref<number | null>(null)
const newWl = ref<{ host_id: number | null; vmid: string }>({ host_id: null, vmid: '' })

const hostMap = computed(() => {
  const m: Record<number, string> = {}
  hosts.value.forEach((h: any) => { m[h.id] = h.name })
  return m
})

onMounted(loadAll)

async function loadAll() {
  loading.value = true
  try {
    const [p, d, h, s, st, lg] = await Promise.all([
      netguardApi.listPorts(), netguardApi.listDomains(), hostsApi.list(),
      netguardApi.getScope(), api200('/netguard/status'), netguardApi.getLogEnabled(),
    ])
    checkResponses(p, d, h, s, st, lg)
    ports.value = p.data
    domains.value = d.data
    hosts.value = h.data
    const m: Record<number, boolean> = {}
    s.scope.forEach((r: any) => { m[r.host_id] = r.enabled })
    scope.value = m
    whitelist.value = s.whitelist
    components.value = st.components
    logEnabled.value = lg.enabled
    loadError.value = ''
  } catch (e) {
    loadError.value = requestError(e)
  } finally {
    loading.value = false
  }
}

async function api200(path: string) {
  try {
    const r = await fetch(`/api${path}`)
    return await r.json()
  } catch { return null }
}

function showNotice(ok: boolean, text: string) {
  notice.value = { ok, text }
  setTimeout(() => (notice.value = null), 6000)
}

async function addPort() {
  const res = await netguardApi.addPort(newPort.value)
  showNotice(res.ok, res.ok ? '端口条目已添加（下发后生效）' : res.error)
  if (res.ok) { newPort.value = { name: '', ports: '' }; loadAll() }
}

async function addDomain() {
  if (!newDomain.value.trim()) return
  const res = await netguardApi.addDomain({ domain: newDomain.value })
  showNotice(res.ok, res.ok ? '域名已添加（下发后生效）' : res.error)
  if (res.ok) { newDomain.value = ''; loadAll() }
}

async function doImport() {
  const res = await netguardApi.importDomains(importText.value)
  showNotice(res.ok, res.ok ? `导入完成：新增 ${res.added}，跳过 ${res.skipped}` : res.error)
  if (res.ok) { importText.value = ''; showImport.value = false; loadAll() }
}

async function toggleScope(h: any) {
  const enabled = !scope.value[h.id]
  const res = await netguardApi.setScope(h.id, enabled)
  showNotice(res.ok, res.ok ? `${h.name} 已${enabled ? '纳入' : '移出'}管控范围（下发后生效）` : res.error)
  loadAll()
}

async function addWhitelist() {
  if (!newWl.value.host_id || !newWl.value.vmid) return
  const res = await netguardApi.addWhitelist({ host_id: newWl.value.host_id, vmid: Number(newWl.value.vmid) })
  showNotice(res.ok, res.ok ? '白名单已添加（下发后生效）' : res.error)
  if (res.ok) { newWl.value = { host_id: null, vmid: '' }; loadAll() }
}

async function delWhitelistRow(id: number) {
  await netguardApi.delWhitelist(id)
  loadAll()
}

async function deployAll() {
  if (!(await appConfirm('将把当前管控配置下发到所有生效主机，继续？'))) return
  const res = await netguardApi.deploy()
  if (res.ok) {
    showNotice(true, `已创建 ${res.jobs.length} 个下发任务，详见「任务中心」`)
  } else {
    showNotice(false, res.error || '下发失败')
  }
}

function componentBadge(hostId: number) {
  const c = components.value[String(hostId)]?.netguard
  if (!c) return '未安装'
  if (typeof c.detail === 'string' && c.detail.includes('已有部署')) return '已有部署'
  return '已安装'
}

function componentBadgeClass(hostId: number) {
  const label = componentBadge(hostId)
  if (label === '已有部署') return 'badge-confirmed'
  if (label === '已安装') return 'badge-online'
  return 'badge-unknown'
}

async function detectAll() {
  detectingAll.value = true
  try {
    const res = await netguardApi.detectAll()
    if (res.ok) {
      const s = res.summary || {}
      const extText = s.external ? `（含外部已有部署 ${s.external} 台）` : ''
      const failText = s.failed ? `，连接/指纹异常 ${s.failed} 台` : ''
      showNotice(true, `检测完成（共 ${s.total || 0} 台）：已部署 ${s.installed || 0} 台${extText}${failText}`)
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
    const res = await netguardApi.detectHost(h.id)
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

async function toggleLog() {
  const requested = logEnabled.value
  savingLog.value = true
  try {
    const res = await netguardApi.setLogEnabled(requested)
    if (!res.ok) throw new Error(res.error || '无法保存日志设置')
    showNotice(true, '已保存，点「下发到生效主机」后生效')
  } catch (e: any) {
    logEnabled.value = !requested
    showNotice(false, e.response?.data?.error || e.message || '无法保存日志设置')
  } finally {
    savingLog.value = false
  }
}

async function fetchLogs() {
  if (!logHost.value) { showNotice(false, '请选择主机'); return }
  logLoading.value = true
  logOutput.value = ''
  try {
    const res = await netguardApi.logs(logHost.value)
    if (!res.ok) { showNotice(false, res.error); return }
    const jobId = res.job_id
    for (let i = 0; i < 40; i++) {
      await new Promise(r => setTimeout(r, 1500))
      const j = await jobsApi.get(jobId)
      if (!j.ok) break
      const st = j.data.job.status
      if (['succeeded', 'failed', 'rolled_back', 'rollback_failed', 'abandoned'].includes(st)) {
        const out = (j.data.steps || []).map((x: any) => x.output || '').join('\n').trim()
        logOutput.value = out || (st === 'succeeded' ? '（近 2 小时无拦截记录——需开启日志开关并重新下发配置后才有记录）' : `任务${st}`)
        break
      }
    }
  } finally {
    logLoading.value = false
  }
}
</script>

<template>
  <div>
    <div class="page-header" style="display: flex; justify-content: space-between; align-items: flex-start; gap: 12px; flex-wrap: wrap;">
      <div>
        <h1 class="page-title">出网管控</h1>
        <p class="page-subtitle">VM 出网端口封堵与域名拦截（SNI/DNS 双通道，IPv4+IPv6），支持自动识别节点已有部署</p>
      </div>
      <div class="page-actions">
        <button class="btn btn-secondary" @click="detectAll" :disabled="loading || !!loadError || detectingAll">
          {{ detectingAll ? '检测中...' : '检测节点状态' }}
        </button>
        <button class="btn btn-primary" @click="deployAll" :disabled="loading || !!loadError">下发到生效主机</button>
      </div>
    </div>

    <div v-if="notice" style="margin-bottom: 16px; display: flex; align-items: center; gap: 10px; padding: 12px 16px; border-radius: 12px;"
      :style="{ background: notice.ok ? 'rgba(52,199,89,0.08)' : 'rgba(255,59,48,0.08)', border: '1px solid ' + (notice.ok ? 'rgba(52,199,89,0.2)' : 'rgba(255,59,48,0.2)') }">
      <span style="font-size: 14px; flex: 1;">{{ notice.text }}</span>
      <button class="btn btn-sm btn-secondary" @click="notice = null">关闭</button>
    </div>

    <LoadError v-if="loadError" :message="loadError" @retry="loadAll" />
    <!-- 页签 -->
    <!-- 管控总览 -->
    <div class="card card-list-shell" v-else-if="tab === 'overview'" id="overview" style="margin-bottom: 16px;">
      <h3 style="margin: 0 0 12px; font-size: 16px;">管控总览<span class="section-note">（各节点组件状态）</span></h3>
      <div class="table-container m-card-wrap">
        <table class="m-card-table">
          <thead><tr><th>节点</th><th>组件状态</th><th>明细</th><th style="text-align: right;">操作</th></tr></thead>
          <tbody>
            <tr v-for="h in hosts" :key="h.id">
              <td class="m-card-title" style="font-weight: 600;">
                <span>{{ h.name }}</span>
                <span class="badge m-only-badge" :class="componentBadgeClass(h.id)">{{ componentBadge(h.id) }}</span>
              </td>
              <td class="m-card-hide" data-label="组件状态">
                <span class="badge" :class="componentBadgeClass(h.id)">
                  {{ componentBadge(h.id) }}
                </span>
              </td>
              <td class="m-card-block" :class="{ 'm-card-hide': !components[h.id]?.netguard?.detail }" data-label="明细" style="font-size: 13px; color: var(--text-secondary);">{{ components[h.id]?.netguard?.detail || '—' }}</td>
              <td class="m-card-actions" style="text-align: right;">
                <div>
                  <button class="btn btn-sm btn-secondary" @click="detectOne(h)" :disabled="detectingHost === h.id || detectingAll">
                    {{ detectingHost === h.id ? '检测中...' : '检测' }}
                  </button>
                </div>
              </td>
            </tr>
            <tr v-if="!hosts.length" class="m-card-empty"><td colspan="4" style="text-align: center; color: #888;">暂无主机</td></tr>
          </tbody>
        </table>
      </div>
      <div class="ng-log-toggle">
        <label style="display: flex; align-items: flex-start; gap: 8px; font-size: 13.5px; line-height: 1.5; cursor: pointer;">
          <input type="checkbox" v-model="logEnabled" :disabled="loading || savingLog" @change="toggleLog" style="margin-top: 3px;" />
          <span>记录拦截日志（节点内核日志，限速 5 条/分钟；下发配置后生效）</span>
        </label>
      </div>
    </div>

    <!-- 拦截日志 -->
    <div class="card" v-else-if="tab === 'logs'" id="logs" style="margin-bottom: 16px;">
      <h3 style="margin: 0 0 12px; font-size: 16px;">拦截日志<span class="section-note">（近 2 小时内核日志）</span></h3>
      <div class="toolbar-row" style="margin-bottom: 12px;">
        <AppleSelect
          v-model="logHost"
          :options="[{ value: null, label: '选择主机' }, ...hosts.map(h => ({ value: h.id, label: h.name }))]"
          style="width: 200px;"
        />
        <button class="btn btn-primary" @click="fetchLogs" :disabled="logLoading">{{ logLoading ? '拉取中…' : '拉取日志' }}</button>
      </div>
      <pre v-if="logOutput" style="background: #1e1e1e; color: #d4d4d4; padding: 12px; border-radius: 8px; font-size: 12px; max-height: 320px; overflow: auto; white-space: pre-wrap;">{{ logOutput }}</pre>
    </div>

    <div v-else-if="loading" style="text-align: center; padding: 40px;"><div class="spinner" style="margin: 0 auto;"></div></div>
    <template v-else>
      <!-- 生效范围 -->
      <div class="card card-list-shell" v-if="tab === 'scope'" id="scope" style="margin-bottom: 16px;">
        <h3 style="margin: 0 0 12px; font-size: 16px;">生效范围<span class="section-note">（按宿主机）</span></h3>
        <div class="table-container m-card-wrap">
          <table class="m-card-table">
            <thead><tr><th>主机</th><th>组件状态</th><th>明细</th><th>纳入管控</th><th style="text-align: right;">操作</th></tr></thead>
            <tbody>
              <tr v-for="h in hosts" :key="h.id">
                <td class="m-card-title" style="font-weight: 600;">
                  <span>{{ h.name }}</span>
                  <span :class="['badge', componentBadgeClass(h.id)]" class="m-only-badge">{{ componentBadge(h.id) }}</span>
                </td>
                <td class="m-card-hide" data-label="组件状态"><span :class="['badge', componentBadgeClass(h.id)]">{{ componentBadge(h.id) }}</span></td>
                <td class="m-card-block" :class="{ 'm-card-hide': !components[h.id]?.netguard?.detail }" data-label="明细" style="font-size: 13px; color: var(--text-secondary);">{{ components[h.id]?.netguard?.detail || '—' }}</td>
                <td class="m-card-hide" data-label="纳入管控">
                  <button class="btn btn-sm" :class="scope[h.id] ? 'btn-primary' : 'btn-secondary'" @click="toggleScope(h)">
                    {{ scope[h.id] ? '已纳入' : '未纳入' }}
                  </button>
                </td>
                <td class="m-card-actions" style="text-align: right;">
                  <div>
                    <button class="btn btn-sm m-only-badge" :class="scope[h.id] ? 'btn-primary' : 'btn-secondary'" @click="toggleScope(h)">
                      {{ scope[h.id] ? '已纳入管控' : '未纳入管控' }}
                    </button>
                    <button class="btn btn-sm btn-secondary" @click="detectOne(h)" :disabled="detectingHost === h.id || detectingAll">
                      {{ detectingHost === h.id ? '检测中...' : '检测' }}
                    </button>
                  </div>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      <!-- 端口封堵 -->
      <div class="card" v-if="tab === 'ports'" id="ports" style="margin-bottom: 16px;">
        <h3 style="margin: 0 0 12px; font-size: 16px;">端口封堵列表</h3>
        <div style="display: flex; align-items: flex-start; gap: 10px; padding: 10px 14px; margin-bottom: 14px; border-radius: 10px; background: rgba(52,199,89,0.08); border: 1px solid rgba(52,199,89,0.22); font-size: 13px; line-height: 1.6; flex-wrap: wrap;">
          <span class="badge badge-online" style="flex-shrink: 0; margin-top: 1px;">内置放行</span>
          <div style="flex: 1; min-width: 200px;">
            <strong>Gmail 发信端口（TCP 465、587）已默认放行</strong>：下发防火墙规则时，发往 Google 自有 IPv4 / IPv6 地址段的 <code>465</code>、<code>587</code> 端口优先放行；发往其他目标的 465/587 以及所有 <code>25</code> 端口照常封堵。
          </div>
        </div>
        <div class="table-container m-card-wrap">
          <table class="m-card-table">
            <thead><tr><th>名称</th><th>端口（TCP）</th><th>状态</th><th>操作</th></tr></thead>
            <tbody>
              <tr style="background: rgba(52,199,89,0.04);">
                <td class="m-card-title">
                  <span><span style="font-weight: 500;">Gmail 发信例外</span><span style="font-size: 11px; color: var(--text-tertiary);">（内置放行）</span></span>
                </td>
                <td data-label="端口（TCP）"><code style="font-size: 12px;">465,587</code></td>
                <td data-label="状态"><span class="badge badge-online">始终放行</span></td>
                <td data-label="说明" style="font-size: 12px; color: var(--text-tertiary);">优先于封堵规则</td>
              </tr>
              <tr v-for="p in ports" :key="p.id">
                <td class="m-card-title"><span>{{ p.name }}<span v-if="p.builtin" style="font-size: 11px; color: var(--text-tertiary);">（内置）</span></span></td>
                <td data-label="端口（TCP）"><code style="font-size: 12px;">{{ p.ports }}</code></td>
                <td data-label="状态"><span :class="['badge', p.enabled ? 'badge-online' : 'badge-unknown']">{{ p.enabled ? '启用' : '停用' }}</span></td>
                <td class="m-card-actions">
                  <div style="display: inline-flex; gap: 6px;">
                    <button class="btn btn-sm btn-secondary" @click="netguardApi.togglePort(p.id).then(loadAll)">{{ p.enabled ? '停用' : '启用' }}</button>
                    <button v-if="!p.builtin" class="btn btn-sm btn-danger" @click="netguardApi.delPort(p.id).then(loadAll)">删除</button>
                  </div>
                </td>
              </tr>
              <tr class="m-card-add">
                <td data-label="名称"><input class="form-input" v-model="newPort.name" placeholder="名称，如 邮件提交" /></td>
                <td data-label="端口（TCP）"><input class="form-input" v-model="newPort.ports" placeholder="25,465 或 6880:6999" /></td>
                <td colspan="2"><button class="btn btn-sm btn-primary" @click="addPort">添加端口规则</button></td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      <!-- 域名拦截 -->
      <div class="card" v-if="tab === 'domains'" style="margin-bottom: 16px;">
        <div style="display: flex; justify-content: space-between; align-items: center; gap: 8px; flex-wrap: wrap; margin-bottom: 12px;">
          <h3 style="margin: 0; font-size: 16px;" id="domains">域名拦截列表</h3>
          <button class="btn btn-sm btn-secondary" @click="showImport = !showImport">批量导入</button>
        </div>
        <div v-if="showImport" style="margin-bottom: 12px;">
          <textarea class="form-input" v-model="importText" rows="4" placeholder="每行一个域名"></textarea>
          <button class="btn btn-sm btn-primary" style="margin-top: 8px;" @click="doImport">导入</button>
        </div>
        <div class="table-container m-card-wrap">
          <table class="m-card-table">
            <thead><tr><th>域名</th><th>备注</th><th>状态</th><th>操作</th></tr></thead>
            <tbody>
              <tr v-for="d in domains" :key="d.id">
                <td class="m-card-title"><code style="font-size: 14px;">{{ d.domain }}</code></td>
                <td data-label="备注" style="font-size: 13px; color: var(--text-secondary);">{{ d.comment || '-' }}</td>
                <td data-label="状态"><span :class="['badge', d.enabled ? 'badge-online' : 'badge-unknown']">{{ d.enabled ? '启用' : '停用' }}</span></td>
                <td class="m-card-actions">
                  <div style="display: inline-flex; gap: 6px;">
                    <button class="btn btn-sm btn-secondary" @click="netguardApi.toggleDomain(d.id).then(loadAll)">{{ d.enabled ? '停用' : '启用' }}</button>
                    <button class="btn btn-sm btn-danger" @click="netguardApi.delDomain(d.id).then(loadAll)">删除</button>
                  </div>
                </td>
              </tr>
              <tr class="m-card-add">
                <td data-label="域名"><input class="form-input" v-model="newDomain" placeholder="example.com" @keyup.enter="addDomain" /></td>
                <td colspan="3"><button class="btn btn-sm btn-primary" @click="addDomain">添加域名</button></td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      <!-- VM 白名单 -->
      <div class="card" v-if="tab === 'scope'" id="whitelist">
        <h3 style="margin: 0 0 12px; font-size: 16px;">VM 白名单豁免<span class="section-note">（按 VMID，guest 无法伪造）</span></h3>
        <div class="table-container m-card-wrap">
          <table class="m-card-table">
            <thead><tr><th>主机</th><th>VMID</th><th>备注</th><th>操作</th></tr></thead>
            <tbody>
              <tr v-for="w in whitelist" :key="w.id">
                <td class="m-card-title">{{ hostMap[w.host_id] || '#' + w.host_id }}</td>
                <td data-label="VMID" style="font-weight: 600;">{{ w.vmid }}</td>
                <td data-label="备注" style="font-size: 13px; color: var(--text-secondary);">{{ w.note || '-' }}</td>
                <td class="m-card-actions"><div><button class="btn btn-sm btn-danger" @click="delWhitelistRow(w.id)">删除</button></div></td>
              </tr>
              <tr class="m-card-add">
                <td data-label="主机">
                  <AppleSelect
                    v-model="newWl.host_id"
                    :options="[{ value: null, label: '选择主机' }, ...hosts.map(h => ({ value: h.id, label: h.name }))]"
                  />
                </td>
                <td data-label="VMID"><input class="form-input" v-model="newWl.vmid" placeholder="100" /></td>
                <td colspan="2"><button class="btn btn-sm btn-primary" @click="addWhitelist">添加白名单</button></td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>
    </template>
  </div>
</template>

<style scoped>
.ng-log-toggle {
  margin-top: 12px;
}
@media (max-width: 768px) {
  .ng-log-toggle {
    background: var(--bg-secondary);
    border: 1px solid var(--border);
    border-radius: 14px;
    padding: 12px 14px;
    box-shadow: 0 2px 10px rgba(0, 0, 0, 0.04);
  }
}
</style>
