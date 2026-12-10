<script setup lang="ts">
import { ref, onMounted, computed, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { hostsApi, vmsApi, jobsApi, arpApi, optimizeApi } from '../api'
import { formatTime } from '../time'

const route = useRoute()
const router = useRouter()
const hostId = Number(route.params.id)
const tab = ref<string>((route.query.tab as string) || 'overview')
watch(() => route.query.tab, t => { tab.value = (t as string) || 'overview' })
function setTab(t: string) {
  tab.value = t
  router.replace({ query: { ...route.query, tab: t } })
}
const host = ref<any>(null)
const components = ref<any[]>([])
const vms = ref<any[]>([])
const jobs = ref<any[]>([])
const loading = ref(true)
const loadError = ref('')
const notice = ref<{ ok: boolean; text: string } | null>(null)

onMounted(loadAll)

async function loadAll() {
  loading.value = true
  loadError.value = ''
  try {
    const [h, c, v, j] = await Promise.all([
      hostsApi.get(hostId),
      hostsApi.components(hostId),
      vmsApi.list(hostId),
      jobsApi.list({ host_id: hostId, limit: 50 }),
    ])
    if (!h.ok) {
      loadError.value = h.error || '未找到该主机'
      return
    }
    host.value = h.data
    if (c.ok) components.value = c.data
    if (v.ok) vms.value = v.data
    if (j.ok) jobs.value = j.data
  } catch {
    loadError.value = '无法加载主机详情，请重试'
  } finally {
    loading.value = false
  }
}

function flash(ok: boolean, text: string) {
  notice.value = { ok, text }
  setTimeout(() => { notice.value = null }, 5000)
}

function compInstalled(name: string) {
  return components.value.some(c => c.component === name)
}

async function run(fn: () => Promise<any>, label: string) {
  const res = await fn()
  flash(res.ok, res.ok ? `${label}任务已创建` : res.error)
}

interface CompAction {
  name: string
  label: string
  install: null | (() => Promise<any>)
  uninstall: null | (() => Promise<any>)
  note: string
  link?: string
  linkLabel?: string
}

const compActions = computed<CompAction[]>(() => ([
  {
    name: 'netguard', label: '出网管控（netguard）',
    install: null,
    link: '/netguard?tab=scope',
    uninstall: null,
    note: '安装/更新请到「出网管控」页按生效范围下发',
  },
  {
    name: 'arpfilter', label: 'ARP 降噪（arpfilter）',
    install: null, uninstall: () => arpApi.uninstall(hostId),
    note: '模式切换到「ARP 降噪」页操作；此处可卸载',
  },
  {
    name: 'nosub', label: '一键初始化（nosub）',
    install: () => optimizeApi.init(hostId), uninstall: null,
    note: '换 no-subscription 源 + 去订阅弹窗',
  },
  {
    name: 'optimize', label: '参数优化（pve-optimize）',
    install: () => optimizeApi.tune(hostId), uninstall: null,
    note: 'sysctl/THP/KSM/IO/ZFS ARC；回滚见「回滚」页签',
  },
  {
    name: 'vmqos', label: '带宽 QoS（历史记录）',
    install: null, uninstall: null,
    link: '/qos?tab=nodes',
    linkLabel: '前往主机',
    note: '旧限速器是否装过只作历史。QoS 只在选中的主机上安装，请到「QoS → 节点接入」。这里不再安装或下发。',
  },
]))

const jobStatusLabel: Record<string, string> = {
  queued: '排队中', running: '运行中', succeeded: '成功', failed: '失败',
  rolled_back: '已回滚', rollback_failed: '回滚失败', abandoned: '已放弃',
}
</script>

<template>
  <div>
    <div class="page-header" style="display: flex; justify-content: space-between; align-items: flex-start; gap: 12px; flex-wrap: wrap;">
      <div class="host-heading">
        <h1 class="page-title">{{ host?.name || '主机详情' }}</h1>
        <p class="page-subtitle" v-if="host">
          {{ host.host }}:{{ host.port }} ·
          指纹{{ host.host_key_status === 'confirmed' ? '已确认' : '未确认' }} ·
          {{ host.pve_version ? 'PVE ' + host.pve_version : '版本未知' }}
        </p>
      </div>
      <router-link
        v-if="host"
        class="btn btn-primary btn-sm"
        style="text-decoration: none;"
        :to="{ path: '/ai', query: { tab: 'chat', host_id: String(hostId), title: `AI 诊断：${host.name}`, prompt: `请对宿主机「${host.name}」执行全面只读体检，检查负载、IO PSI、LVM-thin、PVE 核心服务与近期告警/任务，给出诊断结论。` } }"
      >
        AI 诊断
      </router-link>
    </div>

    <div v-if="notice" :class="notice.ok ? 'notice-ok' : 'notice-err'" style="margin-bottom: 12px;">{{ notice.text }}</div>

    <div v-if="host && !loadError" class="tab-bar">
      <button v-for="t in ['overview', 'components', 'vms', 'jobs', 'rollback']" :key="t"
        class="btn btn-sm" :class="tab === t ? 'btn-primary' : 'btn-secondary'" @click="setTab(t)">
        {{ { overview: '概览', components: '组件管理', vms: 'VM 列表', jobs: '任务历史', rollback: '回滚操作' }[t] }}
      </button>
    </div>

    <div v-if="loading" style="text-align: center; padding: 40px;"><div class="spinner" style="margin: 0 auto;"></div></div>

    <div v-else-if="loadError" class="card empty-state" role="alert">
      <p>{{ loadError }}</p>
      <button class="btn btn-secondary" @click="loadAll">重试</button>
      <router-link class="btn btn-secondary" to="/hosts">返回主机列表</router-link>
    </div>

    <!-- 概览 -->
    <div v-else-if="tab === 'overview' && host" class="card">
      <div class="table-container">
        <table>
          <tbody>
            <tr><td style="width: 120px; color: var(--text-secondary); white-space: nowrap;">状态</td><td>{{ host.status }}</td></tr>
            <tr><td style="color: var(--text-secondary); white-space: nowrap;">地址</td><td style="word-break: break-all;">{{ host.host }}:{{ host.port }}（{{ host.username }}@{{ host.auth_type }}）</td></tr>
            <tr><td style="color: var(--text-secondary); white-space: nowrap;">主机密钥指纹</td><td style="font-family: monospace; font-size: 12px; word-break: break-all;">{{ host.host_key_fingerprint || '未获取' }}</td></tr>
            <tr><td style="color: var(--text-secondary); white-space: nowrap;">PVE 版本</td><td>{{ host.pve_version || '未知（点「探测」获取）' }}</td></tr>
            <tr><td style="color: var(--text-secondary); white-space: nowrap;">检测脚本</td><td>{{ host.agent_deployed ? '已部署' : '未部署' }}</td></tr>
            <tr><td style="color: var(--text-secondary); white-space: nowrap;">最近检查</td><td>{{ host.last_check ? formatTime(host.last_check) : '—' }}</td></tr>
          </tbody>
        </table>
      </div>
    </div>

    <!-- 组件管理 -->
    <div v-else-if="tab === 'components'" class="card">
      <div class="table-container m-card-wrap">
        <table class="m-card-table">
          <thead><tr><th>组件</th><th>状态</th><th>说明</th><th>操作</th></tr></thead>
          <tbody>
            <tr v-for="c in compActions" :key="c.name">
              <td class="m-card-title" style="font-weight: 600; white-space: nowrap;">
                <span>{{ c.label }}</span>
                <span class="badge m-only-badge" :class="compInstalled(c.name) ? 'badge-online' : 'badge-unknown'">
                  {{ compInstalled(c.name) ? '已安装' : '未安装' }}
                </span>
              </td>
              <td class="m-card-hide" data-label="状态">
                <span class="badge" :class="compInstalled(c.name) ? 'badge-online' : 'badge-unknown'">
                  {{ compInstalled(c.name) ? '已安装' : '未安装' }}
                </span>
              </td>
              <td class="m-card-block" data-label="说明" style="font-size: 13px; color: var(--text-secondary); min-width: 180px;">{{ c.note }}</td>
              <td class="m-card-actions" :class="{ 'm-card-hide': !c.link && !c.install && (!c.uninstall || !compInstalled(c.name)) }" style="white-space: nowrap;">
                <div style="display: inline-flex; gap: 6px;">
                  <router-link v-if="c.link" class="btn btn-sm btn-secondary" :to="c.link">{{ c.linkLabel || '查看生效范围' }}</router-link>
                  <button v-if="c.install" class="btn btn-sm btn-primary" @click="run(c.install!, '安装/更新')">安装/更新</button>
                  <button v-if="c.uninstall && compInstalled(c.name)" class="btn btn-sm btn-danger" @click="run(c.uninstall!, '卸载')">卸载</button>
                </div>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>

    <!-- VM 列表 -->
    <div v-else-if="tab === 'vms'" class="card">
      <div style="margin-bottom: 12px;">
        <button class="btn btn-primary" @click="run(() => vmsApi.sync(hostId), 'VM 同步')">同步 VM 列表</button>
      </div>
      <div class="table-container m-card-wrap">
        <table class="m-card-table">
          <thead><tr><th>VMID</th><th>名称</th><th>UUID</th><th>状态</th><th>操作</th></tr></thead>
          <tbody>
            <tr v-for="v in vms" :key="v.id">
              <td class="m-card-title"><span>VM {{ v.vmid }}<span class="m-only-inline" v-if="v.name"> · {{ v.name }}</span></span></td>
              <td data-label="名称">{{ v.name || '—' }}</td>
              <td class="m-card-block" data-label="UUID" style="font-family: monospace; font-size: 12px; word-break: break-all;">{{ v.uuid || '—' }}</td>
              <td data-label="状态">{{ v.status }}</td>
              <td class="m-card-actions" style="white-space: nowrap;">
                <router-link
                  class="btn btn-sm btn-secondary"
                  style="text-decoration: none;"
                  :to="{ path: '/ai', query: { tab: 'chat', host_id: String(hostId), vmid: String(v.vmid), title: `AI 诊断 VM ${v.vmid}`, prompt: `请从宿主机侧只读诊断 VM ${v.vmid}（${v.name || '无名'}，当前状态 ${v.status}）的配置、磁盘、网络与近期任务状态。` } }"
                >
                  AI 诊断
                </router-link>
              </td>
            </tr>
            <tr v-if="!vms.length" class="m-card-empty"><td colspan="5" style="text-align: center; color: #888;">暂无 VM 记录，点「同步 VM 列表」</td></tr>
          </tbody>
        </table>
      </div>
    </div>

    <!-- 任务历史 -->
    <div v-else-if="tab === 'jobs'" class="card">
      <div class="table-container m-card-wrap">
        <table class="m-card-table">
          <thead><tr><th>ID</th><th>类型</th><th>状态</th><th>创建时间</th><th>操作</th></tr></thead>
          <tbody>
            <tr v-for="j in jobs" :key="j.id">
              <td class="m-card-title">#{{ j.id }}</td>
              <td data-label="类型">{{ j.kind }}</td>
              <td data-label="状态">{{ jobStatusLabel[j.status] || j.status }}</td>
              <td data-label="创建时间" style="white-space: nowrap;">{{ formatTime(j.created_at) }}</td>
              <td class="m-card-actions" style="white-space: nowrap;">
                <div style="display: inline-flex; align-items: center; gap: 8px;">
                  <router-link class="btn btn-sm btn-secondary" :to="{ path: '/jobs', query: { job: j.id } }" style="text-decoration: none;">详情</router-link>
                  <button v-if="['failed','rolled_back','abandoned'].includes(j.status)" class="btn btn-sm btn-primary"
                    @click="run(() => jobsApi.retry(j.id), '重跑')">重跑</button>
                </div>
              </td>
            </tr>
            <tr v-if="!jobs.length" class="m-card-empty"><td colspan="5" style="text-align: center; color: #888;">暂无任务</td></tr>
          </tbody>
        </table>
      </div>
    </div>

    <!-- 回滚操作 -->
    <div v-else-if="tab === 'rollback'" class="card">
      <h3 style="margin-bottom: 12px;">母机优化回滚（恢复到上次备份）</h3>
      <div style="display: flex; gap: 8px; flex-wrap: wrap;">
        <button v-if="compInstalled('nosub')" class="btn btn-sm btn-danger"
          @click="run(() => optimizeApi.rollback(hostId, 'nosub'), '回滚初始化')">回滚一键初始化</button>
        <button v-if="compInstalled('optimize')" class="btn btn-sm btn-danger"
          @click="run(() => optimizeApi.rollback(hostId, 'optimize'), '回滚优化')">回滚参数优化</button>
        <span v-if="!compInstalled('nosub') && !compInstalled('optimize')" style="color: #888;">无可回滚的优化组件</span>
      </div>
      <p style="margin-top: 12px; font-size: 13px; color: var(--text-secondary);">
        失败任务的步骤级回滚由作业器自动执行；此处为手动触发的组件级回滚。
      </p>
    </div>
  </div>
</template>

<style scoped>
.host-heading { min-width: 0; max-width: 100%; overflow-wrap: anywhere; }
.notice-ok { padding: 8px 12px; background: #dcfce7; border-radius: 6px; }
.notice-err { padding: 8px 12px; background: #fee2e2; border-radius: 6px; }
</style>
