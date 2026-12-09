<script setup lang="ts">
import LoadError from '../components/LoadError.vue'
import { ref, onMounted, computed, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { checkResponses, requestError, qosApi, hostsApi } from '../api'
import { formatTime } from '../time'
import AppleSelect from '../components/AppleSelect.vue'

const originOptions = [
  { value: 'domestic', label: '国内源' },
  { value: 'international', label: '国际源' },
]

const route = useRoute()
const router = useRouter()
const tab = computed(() => route.query.tab || 'nodes')
const hosts = ref<any[]>([])
const nodes = ref<any[]>([])
const templates = ref<any[]>([])
const policies = ref<any[]>([])
const events = ref<any[]>([])
const eventError = ref('')
const clusters = ref<any[]>([])
const loading = ref(true)
const loadError = ref('')
const notice = ref<{ ok: boolean; text: string } | null>(null)

const newPolicy = ref<{ host_id: number | null; vmid: string; origin: string; initial_mbps: number; net2_mbps: number | null }>(
  { host_id: null, vmid: '', origin: 'domestic', initial_mbps: 0, net2_mbps: null })
const newTemplate = ref({ name: '', config: '' })
const showTemplateForm = ref(false)
const eventFilter = ref<{ host_id: number | null; vmid: string }>({ host_id: null, vmid: '' })
const tokenResult = ref<{ host_id: number; purpose: string; token: string } | null>(null)
const tokenPanel = ref<{ host_id: number; tokens: any[] } | null>(null)
const tokenHost = ref<number | null>(null)
const issuing = ref(false)

const hostMap = computed(() => {
  const m: Record<number, string> = {}
  hosts.value.forEach((h: any) => { m[h.id] = h.name })
  return m
})

onMounted(loadAll)
watch(tab, t => {
  if (t === 'events') loadEvents()
  if (t !== 'access') {
    tokenHost.value = null
    tokenPanel.value = null
    tokenResult.value = null
  }
}, { immediate: true })

async function loadAll() {
  loading.value = true
  try {
    const [h, n, t, p, c] = await Promise.all([
      hostsApi.list(), qosApi.nodes(), qosApi.templates(), qosApi.policies(), qosApi.clusters(),
    ])
    checkResponses(h, n, t, p, c)
    hosts.value = h.data
    nodes.value = n.data
    templates.value = t.data
    policies.value = p.data
    clusters.value = c.data
    loadError.value = ''
  } catch (e) {
    loadError.value = requestError(e)
  } finally {
    loading.value = false
  }
}

function flash(ok: boolean, text: string) {
  notice.value = { ok, text }
  setTimeout(() => { notice.value = null }, 5000)
}

async function savePolicy() {
  const p = newPolicy.value
  if (!p.host_id || !p.vmid) { flash(false, '请选择主机并填写 VMID'); return }
  const res = await qosApi.savePolicy({
    host_id: p.host_id, vmid: p.vmid, origin: p.origin,
    initial_mbps: p.initial_mbps,
    net2_mbps: p.origin === 'domestic' ? p.net2_mbps : null,
    enabled: true,
  })
  if (res.ok) { newPolicy.value.vmid = ''; loadAll() }
  flash(res.ok, res.ok ? '策略已保存（下次快照生效）' : res.error)
}

async function createTemplate() {
  let cfg: any
  try { cfg = JSON.parse(newTemplate.value.config) } catch { flash(false, '配置不是合法 JSON'); return }
  const res = await qosApi.createTemplate({ name: newTemplate.value.name, config: cfg })
  if (res.ok) { newTemplate.value = { name: '', config: '' }; showTemplateForm.value = false; loadAll() }
  flash(res.ok, res.ok ? '模板已创建' : res.error)
}

async function assignTemplate(hostId: number, templateId: number | null) {
  const res = await qosApi.assignTemplate(hostId, templateId)
  flash(res.ok, res.ok ? '已设置节点模板（需下发配置生效）' : res.error)
  if (res.ok) loadAll()
}

async function loadEvents() {
  const params: any = { limit: 200 }
  if (eventFilter.value.host_id) params.host_id = eventFilter.value.host_id
  if (eventFilter.value.vmid) params.vmid = eventFilter.value.vmid
  try {
    const res = await qosApi.events(params)
    checkResponses(res)
    events.value = res.data
    eventError.value = ''
  } catch (e) {
    eventError.value = requestError(e)
  }
}

async function issueToken(hostId: number, purpose: string) {
  if (issuing.value) return
  issuing.value = true
  try {
    const res = await qosApi.issueToken(hostId, purpose)
    if (tokenHost.value !== hostId) return
    if (!res.ok) { flash(false, res.error || '签发失败'); return }
    tokenResult.value = { host_id: hostId, purpose, token: res.token }
    await Promise.all([showTokens(hostId), loadAll()])
  } catch {
    if (tokenHost.value === hostId) flash(false, '无法签发凭据，请检查连接')
  } finally {
    issuing.value = false
  }
}

async function showTokens(hostId: number) {
  if (tokenHost.value !== hostId) {
    tokenHost.value = hostId
    tokenPanel.value = null
    tokenResult.value = null
  }
  try {
    const res = await qosApi.tokens(hostId)
    if (tokenHost.value !== hostId) return
    if (res.ok) tokenPanel.value = { host_id: hostId, tokens: res.data }
    else flash(false, res.error || '无法加载凭据')
  } catch {
    if (tokenHost.value === hostId) flash(false, '无法加载凭据，请重试')
  }
}

async function openAccess(hostId: number) {
  await router.push({ path: '/qos', query: { ...route.query, tab: 'access' } })
  await showTokens(hostId)
}

async function action(fn: (id: number) => Promise<any>, hostId: number, label: string) {
  const res = await fn(hostId)
  flash(res.ok, res.ok ? `${label}任务已创建（见任务页）` : res.error)
}

const statusLabel: Record<string, string> = {
  fresh: '正常（快照拉取中）',
  degraded: '降级（有异常记录）',
  stale: '停滞（超时未拉取）',
}
const purposeLabel: Record<string, string> = { snapshot: '快照', report: '上报', intl: '国际站' }
</script>

<template>
  <div>
    <div class="page-header">
      <div>
        <h1 class="page-title">带宽 QoS</h1>
        <p class="page-subtitle">vmqos 动态限速：策略 → 快照 → 节点拉取。PVE 网卡限速为双向同值。</p>
      </div>
    </div>

    <div v-if="notice" :class="notice.ok ? 'notice-ok' : 'notice-err'" style="margin-bottom: 12px;">{{ notice.text }}</div>

    <LoadError v-if="loadError" :message="loadError" @retry="loadAll" />
    <!-- 节点状态 -->
    <div v-else-if="tab === 'nodes'" class="card">
      <h3 style="margin-bottom: 12px; font-size: 16px;">节点状态<span class="section-note">（快照拉取推断，非 vmqos 主动心跳）</span></h3>
      <div class="table-container m-card-wrap">
        <table class="m-card-table">
          <thead><tr><th>节点</th><th>地址</th><th>状态</th><th>档位模板</th><th>最近快照</th><th>最近事件</th><th>操作</th></tr></thead>
          <tbody>
            <tr v-for="n in nodes" :key="n.host_id">
              <td class="m-card-title" style="font-weight: 600;">{{ n.name }}</td>
              <td data-label="地址">{{ n.host }}</td>
              <td data-label="状态" style="white-space: nowrap;"><span :class="'status-' + n.status">{{ statusLabel[n.status] || n.status }}</span></td>
              <td data-label="档位模板">
                <AppleSelect
                  size="sm"
                  style="min-width: 130px; max-width: 180px;"
                  :model-value="n.template_id"
                  :options="[{ value: null, label: '默认阶梯' }, ...templates.map(t => ({ value: t.id, label: t.name }))]"
                  @update:model-value="v => assignTemplate(n.host_id, v != null ? Number(v) : null)"
                />
              </td>
              <td data-label="最近快照" style="white-space: nowrap;">{{ n.last_snapshot_at ? formatTime(n.last_snapshot_at) : '—' }}</td>
              <td data-label="最近事件" style="white-space: nowrap;">{{ n.last_report_at ? formatTime(n.last_report_at) : '—' }}</td>
              <td class="m-card-actions" style="white-space: nowrap;">
                <div style="display: inline-flex; gap: 6px; flex-wrap: wrap;">
                  <button class="btn btn-sm btn-primary" @click="action(qosApi.install, n.host_id, '安装')">安装</button>
                  <button class="btn btn-sm btn-secondary" @click="action(qosApi.configApply, n.host_id, '配置下发')">下发配置</button>
                  <button class="btn btn-sm btn-secondary" @click="action(qosApi.status, n.host_id, '状态回采')">状态</button>
                  <button class="btn btn-sm btn-secondary" @click="openAccess(n.host_id)">Token</button>
                  <button class="btn btn-sm btn-danger" @click="action(qosApi.uninstall, n.host_id, '卸载')">卸载</button>
                </div>
              </td>
            </tr>
            <tr v-if="!nodes.length" class="m-card-empty"><td colspan="7" style="text-align: center; color: #888;">暂无 QoS 节点——先在下方「Token」签发接入凭据并安装</td></tr>
          </tbody>
        </table>
      </div>
    </div>

    <!-- 带宽策略 -->
    <div v-else-if="tab === 'policies'" class="card">
      <h3 style="margin-bottom: 12px; font-size: 16px;">VM 带宽策略<span class="section-note">（initial_mbps 为基础速率，0 = 保留记录但跳过限速；国内/国际为双数据来源，国内优先合并）</span></h3>
      <div class="toolbar-row" style="margin-bottom: 12px;">
        <AppleSelect
          v-model="newPolicy.host_id"
          :options="[{ value: null, label: '选择主机' }, ...hosts.map(h => ({ value: h.id, label: h.name }))]"
          style="width: 170px;"
        />
        <input class="form-input" v-model="newPolicy.vmid" placeholder="VMID" style="width: 100px;" />
        <AppleSelect
          v-model="newPolicy.origin"
          :options="originOptions"
          style="width: 120px;"
        />
        <input class="form-input" type="number" v-model.number="newPolicy.initial_mbps" placeholder="基础速率 Mbps" style="width: 130px;" />
        <input v-if="newPolicy.origin === 'domestic'" class="form-input" type="number" v-model.number="newPolicy.net2_mbps" placeholder="net2 专线 Mbps（可选）" style="width: 170px;" />
        <button class="btn btn-primary" @click="savePolicy">保存策略</button>
      </div>
      <div class="table-container m-card-wrap">
        <table class="m-card-table">
          <thead><tr><th>主机</th><th>VMID</th><th>来源</th><th>基础速率</th><th>net2 专线</th><th>状态</th><th>操作</th></tr></thead>
          <tbody>
            <tr v-for="p in policies" :key="p.id">
              <td class="m-card-title"><span>{{ hostMap[p.host_id] || p.host_id }}<span class="m-only-inline"> · VM {{ p.vmid }}</span></span></td>
              <td data-label="VMID">{{ p.vmid }}</td>
              <td data-label="来源">{{ p.origin === 'domestic' ? '国内' : '国际' }}</td>
              <td data-label="基础速率" style="white-space: nowrap;">{{ p.initial_mbps }} Mbps</td>
              <td data-label="net2 专线" style="white-space: nowrap;">{{ p.net2_mbps ? p.net2_mbps + ' Mbps' : '—' }}</td>
              <td data-label="状态">{{ p.enabled ? '启用' : '停用' }}</td>
              <td class="m-card-actions" style="white-space: nowrap;">
                <div style="display: inline-flex; gap: 6px;">
                  <button class="btn btn-sm btn-secondary" @click="qosApi.togglePolicy(p.id).then(loadAll)">{{ p.enabled ? '停用' : '启用' }}</button>
                  <button class="btn btn-sm btn-danger" @click="qosApi.delPolicy(p.id).then(loadAll)">删除</button>
                </div>
              </td>
            </tr>
            <tr v-if="!policies.length" class="m-card-empty"><td colspan="7" style="text-align: center; color: #888;">暂无策略</td></tr>
          </tbody>
        </table>
      </div>
    </div>

    <!-- 档位模板 -->
    <div v-else-if="tab === 'templates'" class="card">
      <h3 style="margin-bottom: 8px; font-size: 16px;">阶梯档位模板<span class="section-note">（节点级生效：vmqos 档位配置为节点全局，切换模板后需「下发配置」）</span></h3>
      <p style="color: #888; font-size: 13px; margin-bottom: 12px;">使用率持续超阈值 → 升档压缩速率；limits 为各档位相对基础速率的比例。</p>
      <button class="btn btn-primary" style="margin-bottom: 12px;" @click="showTemplateForm = !showTemplateForm">新建模板</button>
      <div v-if="showTemplateForm" style="margin-bottom: 12px;">
        <input class="form-input" v-model="newTemplate.name" placeholder="模板名" style="max-width: 100%; width: 240px; margin-bottom: 8px;" />
        <textarea class="form-input" v-model="newTemplate.config" rows="8"
          placeholder='{"high_usage_ratio":0.8,"limits":{"0":1.0,"1":0.85,"2":0.7},"raise_rules":[{"stage":1,"seconds":600}],"stage_cap":6}'></textarea>
        <button class="btn btn-primary" style="margin-top: 8px;" @click="createTemplate">校验并创建</button>
      </div>
      <div class="table-container m-card-wrap">
        <table class="m-card-table">
          <thead><tr><th>名称</th><th>档位</th><th>阈值</th><th>来源</th><th>操作</th></tr></thead>
          <tbody>
            <tr v-for="t in templates" :key="t.id">
              <td class="m-card-title" style="white-space: nowrap;">{{ t.name }}</td>
              <td class="m-card-block" data-label="档位" style="font-size: 12px;">{{ Object.entries(t.config?.limits || {}).map(([k, v]) => `${k}:${v}`).join(' ') }}</td>
              <td data-label="阈值">{{ t.config?.high_usage_ratio }}</td>
              <td data-label="来源">{{ t.builtin ? '内置' : '自定义' }}</td>
              <td class="m-card-actions" :class="{ 'm-card-hide': t.builtin }"><div><button v-if="!t.builtin" class="btn btn-sm btn-danger" @click="qosApi.delTemplate(t.id).then(loadAll)">删除</button></div></td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>

    <!-- 限速事件流 -->
    <div v-else-if="tab === 'events'" class="card">
      <h3 style="margin-bottom: 12px; font-size: 16px;">限速事件流<span class="section-note">（vmqos 上报；同内容 2 分钟内去重）</span></h3>
      <div class="toolbar-row" style="margin-bottom: 12px;">
        <AppleSelect
          v-model="eventFilter.host_id"
          :options="[{ value: null, label: '全部主机' }, ...hosts.map(h => ({ value: h.id, label: h.name }))]"
          style="width: 170px;"
        />
        <input class="form-input" v-model="eventFilter.vmid" placeholder="VMID" style="width: 100px;" />
        <button class="btn btn-primary" @click="loadEvents">查询</button>
      </div>
      <LoadError v-if="eventError" :message="eventError" @retry="loadEvents" />
      <div v-else class="table-container m-card-wrap">
        <table class="m-card-table">
          <thead><tr><th>时间</th><th>主机</th><th>VMID</th><th>来源</th><th>档位</th><th>限速值</th></tr></thead>
          <tbody>
            <tr v-for="e in events" :key="e.id">
              <td class="m-card-title" style="white-space: nowrap;">{{ formatTime(e.reported_at) }}</td>
              <td data-label="主机">{{ e.host }}</td>
              <td data-label="VMID">{{ e.vmid }}</td>
              <td data-label="来源">{{ e.origin === 'domestic' ? '国内' : '国际' }}</td>
              <td data-label="档位" style="white-space: nowrap;">{{ e.stage === 0 ? '恢复（0 档）' : e.stage }}</td>
              <td data-label="限速值" style="white-space: nowrap;">{{ e.limit_mbps != null ? e.limit_mbps + ' Mbps' : '—' }}</td>
            </tr>
            <tr v-if="!events.length" class="m-card-empty"><td colspan="6" style="text-align: center; color: #888;">暂无事件</td></tr>
          </tbody>
        </table>
      </div>
    </div>

    <!-- 快照 API 接入 -->
    <div v-else-if="tab === 'access'" class="card">
      <h3 style="margin-bottom: 8px; font-size: 16px;">快照 API 接入<span class="section-note">（vmqos 节点凭据签发与轮换）</span></h3>
      <p style="color: #888; font-size: 13px; margin-bottom: 12px; word-break: break-word;">
        节点 vmqos 配置中的接入地址：<code>平台地址/api/v1/vmqos/snapshot</code>（快照）、<code>平台地址/api/v1/vmqos/qos</code>（上报）。
        轮换采用重叠期：新 token 签发后旧 token 仍可用，「下发配置」成功后旧 token 自动撤销。
      </p>
      <div class="toolbar-row" style="margin-bottom: 12px;">
        <AppleSelect
          style="width: 240px;"
          :model-value="tokenHost"
          :disabled="issuing"
          placeholder="选择主机管理 token"
          :options="hosts.map(h => ({ value: h.id, label: `${h.name}（${h.host}）` }))"
          @update:model-value="v => { if (v != null) showTokens(Number(v)) }"
        />
      </div>

      <div v-if="tokenPanel">
        <h4 style="margin-bottom: 8px;">接入 Token — {{ hostMap[tokenPanel.host_id] }}</h4>
        <div class="table-container m-card-wrap">
          <table class="m-card-table">
            <thead><tr><th>用途</th><th>状态</th><th>签发时间</th><th>最近使用</th></tr></thead>
            <tbody>
              <tr v-for="t in tokenPanel.tokens" :key="t.id">
                <td class="m-card-title">{{ purposeLabel[t.purpose] || t.purpose }}</td>
                <td data-label="状态">{{ t.status === 'active' ? '生效' : '轮换中（下次配置下发后撤销）' }}</td>
                <td data-label="签发时间" style="white-space: nowrap;">{{ formatTime(t.created_at) }}</td>
                <td data-label="最近使用" style="white-space: nowrap;">{{ t.last_used_at ? formatTime(t.last_used_at) : '—' }}</td>
              </tr>
              <tr v-if="!tokenPanel.tokens.length" class="m-card-empty"><td colspan="4" style="text-align: center; color: #888;">尚未签发</td></tr>
            </tbody>
          </table>
        </div>
        <div style="display: flex; gap: 8px; flex-wrap: wrap; margin-top: 12px;">
          <button class="btn btn-sm btn-secondary" :disabled="issuing" @click="issueToken(tokenPanel.host_id, 'snapshot')">签发/轮换快照 token</button>
          <button class="btn btn-sm btn-secondary" :disabled="issuing" @click="issueToken(tokenPanel.host_id, 'report')">签发/轮换上报 token</button>
          <button class="btn btn-sm btn-secondary" :disabled="issuing" @click="issueToken(tokenPanel.host_id, 'intl')">签发/轮换国际站 token</button>
        </div>
      </div>

      <div v-if="tokenResult" class="card" style="margin-top: 12px; background: #fff8e6;">
        <h4>新 token（{{ purposeLabel[tokenResult.purpose] }}）——仅此一次显示，请立即复制：</h4>
        <code style="word-break: break-all;">{{ tokenResult.token }}</code>
        <div style="margin-top: 8px;"><button class="btn btn-sm btn-secondary" @click="tokenResult = null">我已保存</button></div>
      </div>
    </div>
  </div>
</template>

<style scoped>
.status-fresh { color: #16a34a; }
.status-degraded { color: #d97706; }
.status-stale { color: #dc2626; }
.notice-ok { padding: 8px 12px; background: #dcfce7; border-radius: 6px; }
.notice-err { padding: 8px 12px; background: #fee2e2; border-radius: 6px; }
</style>
