<script setup lang="ts">
import { ref, onMounted, onUnmounted, computed, nextTick } from 'vue'
import { useRouter } from 'vue-router'
import { resultsApi, hostsApi, scansApi } from '../api'
import { formatTime } from '../time'
import { hasMinRole } from '../auth'
import axios from 'axios'
import AppleSelect from '../components/AppleSelect.vue'

const resultStatusOptions = [
  { value: '', label: '全部状态' },
  { value: 'detected', label: '新发现' },
  { value: 'confirmed', label: '持续存在' },
  { value: 'cleaned', label: '已清除' },
  { value: 'needs_disk_scan', label: '待检测' },
  { value: 'error', label: '检测失败' },
]

const results = ref<any[]>([])
const hosts = ref<any[]>([])
const loading = ref(true)
const total = ref(0)
const pageSize = ref(20)
const currentPage = ref(1)
const filterHost = ref<number | null>(null)
const filterStatus = ref('')
const needsDiskTotal = ref(0)
const loadError = ref('')
const scanningId = ref<number | null>(null)
const runningScans = ref<any[]>([])
const liveRefreshing = ref(false)
let liveScanTimer: number | null = null
let liveScanInFlight = false
let isUnmounted = false
let resultsReqSeq = 0
const totalPages = computed(() => Math.max(1, Math.ceil(total.value / pageSize.value)))
const primaryScan = computed(() => runningScans.value[0] || null)
const hostMap = computed(() => {
  const map: Record<number, string> = {}
  hosts.value.forEach((h: any) => { map[h.id] = h.name })
  return map
})
const pageOptions = [10, 20, 50, 100]

onMounted(async () => {
  window.addEventListener('keydown', onEscape)
  try {
    const h = await hostsApi.list()
    if (!isUnmounted && h.ok) hosts.value = h.data
  } catch {}
  if (isUnmounted) return
  checkRunningScans()
  await loadResults()
  if (isUnmounted) return
  loadNeedsDiskCount()
  refreshBatch()
})

onUnmounted(() => {
  isUnmounted = true
  clearLiveScanTimer()
  if (batchTimer !== null) window.clearTimeout(batchTimer)
  window.removeEventListener('keydown', onEscape)
})

function clearLiveScanTimer() {
  if (liveScanTimer !== null) {
    window.clearTimeout(liveScanTimer)
    liveScanTimer = null
  }
}

function scheduleLiveScanPoll() {
  if (isUnmounted) return
  clearLiveScanTimer()
  liveScanTimer = window.setTimeout(() => {
    liveScanTimer = null
    checkRunningScans({ refreshResults: true })
  }, 4000)
}

function scanHostLabel(scan: any): string {
  if (!scan?.host_id) return '全部主机'
  return hostMap.value[scan.host_id] || scan.host_name || `主机 #${scan.host_id}`
}

function scanProgressText(scan: any): string {
  const totalVms = Number(scan?.total_vms) || 0
  if (totalVms <= 0) return '准备中'
  const processed = (Number(scan?.ga_count) || 0) + (Number(scan?.disk_count) || 0)
  return `${processed} / ${totalVms}`
}

function scanFoundCount(scan: any): number {
  return Number(scan?.found_count) || 0
}

async function checkRunningScans(options?: { refreshResults?: boolean }) {
  if (isUnmounted || liveScanInFlight) return
  liveScanInFlight = true
  const refreshResults = Boolean(options?.refreshResults)
  if (refreshResults) liveRefreshing.value = true
  const hadRunning = runningScans.value.length > 0
  let fetchOk = false
  try {
    const res = await scansApi.list(10, 0)
    if (isUnmounted) return
    if (res?.ok && Array.isArray(res.data)) {
      fetchOk = true
      runningScans.value = res.data
        .filter((s: any) => s.status === 'running' || s.status === 'pending')
        .sort((a: any, b: any) => (a.status === 'running' ? 0 : 1) - (b.status === 'running' ? 0 : 1))
    }

    const hasRunning = runningScans.value.length > 0
    const justFinished = fetchOk && hadRunning && !hasRunning

    if ((hasRunning && refreshResults) || justFinished) {
      await Promise.all([
        loadResults({ silent: true }),
        loadNeedsDiskCount(),
      ])
    }
  } catch {
    // 瞬时网络异常时保留当前运行态，待下一轮重试
  } finally {
    liveScanInFlight = false
    liveRefreshing.value = false
    if (!isUnmounted) {
      if (runningScans.value.length > 0) {
        scheduleLiveScanPoll()
      } else {
        clearLiveScanTimer()
      }
    }
  }
}

function refreshLiveNow() {
  if (liveScanInFlight) return
  clearLiveScanTimer()
  checkRunningScans({ refreshResults: true })
}

async function loadNeedsDiskCount() {
  try {
    const res = await resultsApi.list({ status: 'needs_disk_scan', limit: 1 })
    if (!isUnmounted && res.ok) needsDiskTotal.value = res.total || 0
  } catch {}
}

async function loadResults(options?: { silent?: boolean }) {
  const silent = Boolean(options?.silent)
  if (silent && loading.value) return
  const reqSeq = ++resultsReqSeq
  if (!silent) {
    loading.value = true
  }
  loadError.value = ''
  try {
    const offset = (currentPage.value - 1) * pageSize.value
    const params: any = { limit: pageSize.value, offset }
    if (filterHost.value) params.host_id = filterHost.value
    if (filterStatus.value) params.status = filterStatus.value
    const res = await resultsApi.list(params)
    if (isUnmounted || reqSeq !== resultsReqSeq) return
    if (res.ok) {
      results.value = res.data
      total.value = res.total || 0
    } else {
      loadError.value = res.error || '检测结果加载失败'
    }
  } catch (e: any) {
    if (isUnmounted || reqSeq !== resultsReqSeq) return
    loadError.value = e.response?.data?.error || '检测结果加载失败'
  } finally {
    if (reqSeq === resultsReqSeq) {
      loading.value = false
    }
  }
}

function changePage(page: number) {
  if (page < 1 || page > totalPages.value) return
  currentPage.value = page
  loadResults()
}

function changePageSize(size: number) {
  pageSize.value = size
  currentPage.value = 1
  loadResults()
}

function onFilterChange() {
  currentPage.value = 1
  loadResults()
}

function statusBadge(s: string) {
  const m: Record<string, string> = {
    detected: 'badge-detected', confirmed: 'badge-confirmed',
    cleaned: 'badge-cleaned', clean: 'badge-clean',
    needs_disk_scan: 'badge-confirmed', error: 'badge-detected',
  }
  return m[s] || 'badge-unknown'
}

function statusLabel(s: string) {
  const m: Record<string, string> = {
    detected: '新发现', confirmed: '持续存在', cleaned: '已清除', clean: '正常',
    needs_disk_scan: '待检测', error: '检测失败',
  }
  return m[s] || s
}

// 证据代码 → 中文说明（与后端 chicken-check.sh 的输出一一对应）
const EVIDENCE_FIXED: Record<string, { label: string; desc: string }> = {
  incus_dir: { label: 'Incus 切鸡目录', desc: '存在 /opt/incus 目录——安装了 Incus 容器系统，是切小鸡的核心组件' },
  incus_data: { label: 'Incus 数据目录', desc: '存在 /var/lib/incus——Incus 已初始化并实际使用过' },
  incushlii_agent: { label: 'incushlii 管理程序', desc: '存在 /usr/local/bin/incushlii-agent——shlii 平台的切鸡管理程序' },
  lxd: { label: 'LXD 运营痕迹', desc: 'LXD 已初始化（lxd.db / database / 非空容器或磁盘）——在用 LXD 分割实例' },
  nodehatch_proj: { label: 'NodeHatch 面板项目', desc: 'Incus 中存在 NodeHatch 切鸡面板创建的项目' },
  nodehatch_cert: { label: 'NodeHatch 面板证书', desc: 'Incus 信任证书中存在 NodeHatch 面板的证书' },
  zabbly_incus: { label: 'zabbly 软件源', desc: '配置了 zabbly 的 Incus 安装源——专门用于装 Incus 切鸡' },
  api_8443: { label: 'Incus 管理端口', desc: 'incusd 进程正在监听 8443 管理端口' },
  vm_stopped: { label: '已关机', desc: '检测时该 VM 处于关机状态，未执行检测' },
  podman_split: { label: 'Podman 批量容器', desc: 'Podman 运行多个容器并有 sing-box / xray 代理核心，且有批量开实例的特征：同一镜像 ≥3 个容器，或 ≥2 个容器开放 SSH(22) 端口——用容器切小鸡出售。磁盘检查看不到端口，只看同一镜像的数量' },
  panel_run: { label: '分销面板运营痕迹', desc: '配置文件里有 NarwhalCloud 平台对接地址（hosting.fuckip.me）或 agent 安装源（narwhal-cloud/runman-agent），或系统服务里出现 narwhalcloud / fuckip——在分销平台上出售本机' },
  runman: { label: 'Runman 分销程序', desc: '发现 NarwhalCloud（fuckip.me）节点程序 runman-agent 的专有痕迹（程序、配置、数据目录、系统服务、运行中的实例、rmbr0 网桥或 runman 防火墙表）——把本机切成容器出售。明细里 platform token set 表示已接入平台；只剩 /var/lib/runman-agent 说明装过、已卸载' },
  narwhal_agent: { label: 'NarwhalCloud 分销程序', desc: '发现 NarwhalCloud（fuckip.me）旧版节点程序 narwhal-agent 的专有痕迹（程序目录、数据目录、系统服务、进程、narwhal-net 网桥，或它留下的 podman / Incus / KVM 配置与镜像）——把本机切开出售' },
  no_guest_agent: { label: '没有可用的 Guest Agent', desc: 'VM 正在运行，但没有安装或启用 qemu-guest-agent，无法进入 VM 检查' },
  check_incomplete: { label: '没有查完', desc: 'VM 内的检查超时（文件太多或系统太忙），已查的部分没有发现，不能确认没有问题' },
  ga_exec_disabled: { label: '无法在 VM 内执行检查', desc: 'Guest Agent 在线，但 bash 与 cmd.exe 都执行失败：命令执行被禁用、超时或系统不支持' },
  io_pressure: { label: '主机 IO 高峰', desc: '扫描时主机磁盘 IO 正处于高峰窗口，为避免加重 IO 风暴已跳过，稍后重扫即可' },
  encrypted_disk: { label: '磁盘已加密', desc: '检测到 LUKS / BitLocker 加密盘，没有口令无法只读检查。唯一现实的通道是客户安装 Guest Agent（系统运行时内容已解密）' },
  routeros_vm: { label: 'RouterOS 网络设备', desc: 'RouterOS / MikroTik 系统，不能按 Linux 检查。常用于代理 / 流量转发，请人工确认客户用途' },
  timeline: { label: '部署时间线', desc: '滥用程序的安装时间线（容器创建时间 / 程序文件修改时间），用于确定什么时候装上的' },
  hatch_agent: { label: 'NodeHatch 切鸡面板 agent', desc: '存在 hatch-agent 本体、hatch-lxcfs、存储卷或相关服务——这台被装成 NodeHatch（如 nicecloud）的切鸡面板节点，用于把 VM 切开转卖' },
  hatch_hist: { label: 'NodeHatch 安装命令历史', desc: '命令历史里有安装或对接 NodeHatch hatch-agent 的命令（含平台对接地址），命令里的令牌已遮盖' },
}

interface EvidenceItem { raw: string; label: string; desc: string; items?: string[] }

const FARM_PLACE: Record<string, string> = {
  container: '容器', process: '进程', compose: '编排文件', files: '程序文件', service: '系统服务', installed: '已安装程序',
}

function farmItem(raw: string): string {
  const i = raw.indexOf(' ')
  if (i <= 0) return raw
  const name = raw.slice(0, i)
  const places = raw.slice(i + 1).split('/').map(s => s.trim()).filter(Boolean).map(p => FARM_PLACE[p] || p)
  return places.length ? `${name}（${places.join('、')}）` : name
}

// 格式: "farm:2 runman ##farm=honeygain container/compose##runman=/etc/runman-agent"
// '##' 后是明细；计数代码和固定代码都可以带明细
function evidenceItems(e: string | null | undefined): EvidenceItem[] {
  const parts = (e || '').split('##')
  const head = (parts.shift() || '').trim()
  if (!head) return []
  const detailMap: Record<string, string[]> = {}
  for (const sec of parts) {
    const i = sec.indexOf('=')
    if (i <= 0) continue
    const key = sec.slice(0, i)
    const vals = sec.slice(i + 1).split(',').map(s => s.trim()).filter(Boolean)
    detailMap[key] = [...(detailMap[key] || []), ...vals]
  }
  return head.split(/\s+/).filter(Boolean).map((t): EvidenceItem => {
    const m = t.match(/^(svc|hist|net|jeeyio|panel_hist|farm|honeypot):(\d+)$/)
    if (m) {
      const n = Number(m[2])
      let items = detailMap[m[1]]
      if ((m[1] === 'farm' || m[1] === 'honeypot') && items) items = items.map(farmItem)
      if (m[1] === 'svc') return { raw: t, label: `可疑系统服务 × ${n}`, desc: `在 /etc/systemd/system/ 下发现 ${n} 个名称含 incus / shlii / nodehatch 的服务文件——安装了切鸡或机场相关服务`, items }
      if (m[1] === 'hist') return { raw: t, label: `可疑命令历史 × ${n}`, desc: `命令历史（root 与各用户）中有 ${n} 条安装或运行 shlii.io / incushlii / nodehatch / jeeyio 相关程序的命令——装过或用过的证据。只是测连通、打开网页或查看的命令不计入；命令里的令牌和密码已遮盖`, items }
      if (m[1] === 'jeeyio') return { raw: t, label: `jeeyio 域名引用 × ${n}`, desc: `进程或配置文件中有 ${n} 处 jeeyio.com / jeeyio.net。只按域名匹配，不看 IP；日志、访问记录和命令历史不计入`, items }
      if (m[1] === 'panel_hist') return { raw: t, label: `分销面板命令历史 × ${n}`, desc: `命令历史中有 ${n} 条安装或操作 NarwhalCloud agent 的命令——装过的证据。只是测连通或打开网页的命令不计入；命令里的令牌和密码已遮盖`, items }
      if (m[1] === 'farm') return { raw: t, label: `卖流量程序 × ${n}`, desc: `发现 ${n} 种出售本机带宽的程序，把 VM 的流量卖给代理网络。只记录程序名和发现位置`, items }
      if (m[1] === 'honeypot') return { raw: t, label: `VPS 蜜罐程序 × ${n}`, desc: `发现 ${n} 种 VPS 蜜罐程序（如 T-Pot / Cowrie / HFish / Dionaea / Endlessh / OpenCanary 等），通过容器、进程、服务或安装目录命中`, items }
      return { raw: t, label: `可疑网络连接 × ${n}`, desc: `当前有 ${n} 条由可疑进程发起的网络连接——切鸡 / 机场程序正在联网运行`, items }
    }
    const fixed = EVIDENCE_FIXED[t]
    return fixed ? { raw: t, ...fixed, items: detailMap[t] } : { raw: t, label: t, desc: '' }
  })
}

function methodLabel(m: string | null | undefined) {
  const map: Record<string, string> = {
    ga: 'GA 内部检测', disk: '磁盘扫描', 'ga+disk': 'GA 内部检测 + 磁盘扫描', gone: 'VM 已不在母机上', none: '-',
  }
  return map[m || ''] || m || '-'
}

function historyEvidence(e: string | null | undefined) {
  const labels = evidenceItems(e).map(t => t.label)
  return labels.length ? labels.join('、') : '-'
}

const detailRow = ref<any>(null)
const detailEl = ref<HTMLElement | null>(null)
const confirmEl = ref<HTMLElement | null>(null)
const historyRows = ref<any[]>([])
const historyState = ref<'loading' | 'ready' | 'error'>('loading')
let historyReq = 0

function activeDialog() {
  return confirmBox.value ? confirmEl.value : detailEl.value
}

function onEscape(e: KeyboardEvent) {
  const root = activeDialog()
  if (!root) return
  if (e.key === 'Escape') {
    if (confirmBox.value) confirmBox.value = null
    else closeDetail()
    return
  }
  if (e.key !== 'Tab') return
  const items = [...root.querySelectorAll<HTMLElement>('button, [href], input, select, textarea')]
    .filter(el => !el.hasAttribute('disabled'))
  if (!items.length) return
  const first = items[0]
  const last = items[items.length - 1]
  if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus() }
  else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus() }
}

function closeDetail() {
  historyReq++
  detailRow.value = null
}

async function openDetail(row: any) {
  detailRow.value = row
  historyRows.value = []
  historyState.value = 'loading'
  const req = ++historyReq
  nextTick(() => detailEl.value?.focus())
  try {
    const res = await resultsApi.history(row.id)
    if (req !== historyReq || detailRow.value?.id !== row.id) return
    if (res.ok) {
      historyRows.value = res.data || []
      historyState.value = 'ready'
    } else {
      historyState.value = 'error'
    }
  } catch {
    if (req !== historyReq || detailRow.value?.id !== row.id) return
    historyState.value = 'error'
  }
}

const diskResult = ref<{ ok: boolean; text: string } | null>(null)

// ---- 误报白名单（管理员）----
const canMarkFalsePositive = computed(() => hasMinRole('admin'))
const markingFp = ref(false)

// 与后端 ignore.rs 的 NON_FINDING 保持一致：这些只说明检查没做完整，不是发现
const NON_FINDING = ['vm_stopped', 'no_guest_agent', 'check_incomplete', 'ga_exec_disabled', 'io_pressure', 'encrypted_disk', 'routeros_vm', 'timeline']
function markableItems(r: any) {
  return evidenceItems(r?.evidence).filter(t => !NON_FINDING.includes(t.raw))
}
function canMarkRow(r: any) {
  return canMarkFalsePositive.value && ['detected', 'confirmed'].includes(r?.status) && markableItems(r).length > 0
}

function askMarkFalsePositive(row: any, tokens: string[]) {
  const labels = markableItems(row).filter(t => !tokens.length || tokens.includes(t.raw)).map(t => t.label)
  askConfirm('标记为误报',
    `确定把 VM ${row.vmid} 的以下规则标记为误报？\n${labels.join('、')}\n\n只忽略「这台 VM、这批命中」：同一规则后续出现新文件或命中数量变化，会重新告警。可在「误报规则」里撤销。`,
    '标记误报',
    async () => {
      markingFp.value = true
      try {
        const res = await resultsApi.markFalsePositive(row.id, tokens)
        diskResult.value = { ok: !!res.ok, text: res.ok ? (res.message || '已标记误报') : (res.error || '标记失败') }
        if (res.ok) closeDetail()
      } catch (e: any) {
        diskResult.value = { ok: false, text: e.response?.data?.error || '标记失败' }
      } finally {
        markingFp.value = false
        await loadResults()
        loadNeedsDiskCount()
      }
    })
}

const ignoreModal = ref(false)
const ignoreRows = ref<any[]>([])
const ignoreLoading = ref(false)

async function openIgnores() {
  ignoreModal.value = true
  ignoreLoading.value = true
  try {
    const res = await resultsApi.listIgnores()
    ignoreRows.value = res.ok ? res.data : []
  } finally {
    ignoreLoading.value = false
  }
}

async function revokeIgnore(row: any) {
  const res = await resultsApi.deleteIgnore(row.id)
  if (res.ok) ignoreRows.value = ignoreRows.value.filter(x => x.id !== row.id)
  else diskResult.value = { ok: false, text: res.error || '撤销失败' }
}

function ignoreLabel(token: string) {
  return evidenceItems(token)[0]?.label || token
}
const confirmBox = ref<{ title: string; message: string; confirmText: string; action: () => void } | null>(null)

function askConfirm(title: string, message: string, confirmText: string, action: () => void) {
  confirmBox.value = { title, message, confirmText, action }
  nextTick(() => confirmEl.value?.focus())
}

function runConfirm() {
  const action = confirmBox.value?.action
  confirmBox.value = null
  action?.()
}

// 只在还需要磁盘扫描时显示：待检测 / 检测失败（含磁盘扫描失败，可重试）；
// 在运行中查出问题的（新发现 / 持续存在）且还没做过磁盘扫描的，可以用磁盘再核对一次。
// 已经磁盘扫描完成的（正常、已清除、或已核对过的发现）不再显示
function canDiskScan(r: any) {
  if (['needs_disk_scan', 'error', 'unknown'].includes(r.status)) return true
  return ['detected', 'confirmed'].includes(r.status) && !String(r.method || '').includes('disk')
}

// ---- 批量磁盘扫描：在服务器后台执行（不同主机并行、同一主机逐台），关闭页面不中断；这里只负责发起、看进度、停止 ----
const batch = ref<any | null>(null)
const batchRunning = computed(() => !!batch.value?.running)
const batchStopping = computed(() => !!batch.value?.stopping)
const batchPercent = computed(() => (batch.value?.total ? Math.min(100, Math.round((batch.value.done / batch.value.total) * 100)) : 0))
let batchTimer: number | null = null

async function refreshBatch() {
  const wasRunning = batchRunning.value
  try {
    const res = await resultsApi.diskBatchStatus()
    if (res.ok) batch.value = res.data
  } catch {}
  if (batchRunning.value) {
    if (batchTimer === null) batchTimer = window.setTimeout(() => { batchTimer = null; refreshBatch() }, 3000)
    return
  }
  if (wasRunning && batch.value) {
    const b = batch.value
    const reasons = (b.reasons || []).map((r: any) => `${r[0]} ×${r[1]}`).join('；')
    diskResult.value = {
      ok: b.fail === 0,
      text: `批量磁盘扫描${b.stopping ? '已停止' : '完成'}：成功 ${b.ok} 台` + (b.fail ? `，失败 ${b.fail} 台（${reasons}）` : '') + (b.stopping && b.done < b.total ? `，未扫描 ${b.total - b.done} 台` : ''),
    }
    await loadResults()
    loadNeedsDiskCount()
  }
}

function batchDiskScan() {
  const hostName = filterHost.value ? (hostMap.value[filterHost.value] || `#${filterHost.value}`) : ''
  askConfirm('批量磁盘扫描',
    `将在服务器后台对${hostName ? `主机「${hostName}」上` : '所有主机上'}的待检测 VM 逐台执行只读磁盘扫描：不同主机同时进行，同一台主机一次只扫一台。\n每台约几秒到几分钟，会占用母机一定磁盘 IO。关闭或离开本页不会中断，可随时回来查看进度或停止。`,
    '开始扫描',
    async () => {
      diskResult.value = null
      try {
        const res = await resultsApi.startDiskBatch(filterHost.value ?? undefined)
        if (!res.ok) {
          diskResult.value = { ok: false, text: res.error || '启动失败' }
          return
        }
      } catch (e: any) {
        diskResult.value = { ok: false, text: e.response?.data?.error || '启动失败' }
        return
      }
      if (batchTimer !== null) { window.clearTimeout(batchTimer); batchTimer = null }
      // 先标记为运行中再刷新，避免刷新时把「刚结束」误判成完成
      batch.value = { ...(batch.value || {}), running: true }
      await refreshBatch()
    })
}

async function stopBatch() {
  try {
    const res = await resultsApi.stopDiskBatch()
    if (!res.ok) diskResult.value = { ok: false, text: res.error || '停止失败' }
  } catch {}
  await refreshBatch()
}

const router = useRouter()

// 状态还没查清（待检测 / 检测失败）的行
function isUncertain(r: any) {
  return ['needs_disk_scan', 'error', 'unknown'].includes(r?.status)
}

// 行级「AI 分析」：查清不了的排查原因，已发现/持续存在的带证据明细核实
function showAi(r: any) {
  return !!r?.host_id && (isUncertain(r) || ['detected', 'confirmed'].includes(r.status))
}

// 把检测证据整理成人可读清单，交给 AI 逐条核实
function aiEvidenceText(r: any): string {
  return evidenceItems(r?.evidence).map((t, i) => {
    let s = `${i + 1}. ${t.label}`
    if (t.desc) s += `（${t.desc}）`
    if (t.items && t.items.length) s += `；明细：${t.items.join('、')}`
    return s
  }).join('\n')
}

// 单台 VM 的「AI 分析」跳转：查清不了的给排查提示词，已发现的带上证据明细让 AI 逐条核实
function aiVmQuery(r: any) {
  const hostName = hostMap.value[r.host_id] || `#${r.host_id}`
  const uncertain = isUncertain(r)
  const prompt = uncertain
    ? `请分析 VM ${r.vmid}（主机「${hostName}」）滥用检测无法完成的原因。当前状态：${statusLabel(r.status)}，证据：${evidenceItems(r.evidence).map(t => t.label).join('、') || '-'}。\n可用通道：vm_inspect 查配置（ostype 仅是开通时的标签，仅供参考）；GA 可用时查 QGA 基础信息；GA 不可用或执行失败时，直接调用 vm_disk_scan 做只读磁盘扫描——这是滥用检测的标配通道（临时小虚拟机只读挂载客户盘，能识别 Linux/Windows/加密盘/RouterOS，不需要 Guest Agent、不需要租户工单授权，结果自动入库）。\n给出：1. 最可能的原因与判断依据；2. 磁盘扫描发现的滥用证据（如有）；3. 下一步建议。只做只读操作，不要修改任何配置。`
    : `滥用检测在 VM ${r.vmid}（主机「${hostName}」）发现可疑迹象，当前状态「${statusLabel(r.status)}」，检测方式：${methodLabel(r.method)}。证据如下：\n${aiEvidenceText(r) || '（无明细）'}\n\n请逐条核实以上每一项证据，不要直接采信检测结论：\n1. 从宿主机侧只读核查该 VM 的配置、磁盘、网络与进程痕迹，确认每条证据是否真实存在、现在是否仍然有效（例如程序文件、容器镜像、系统服务、目录、网络连接）；\n2. 逐项排除误报可能（通用软件重名、正常业务用途）；\n3. 给出总结论（确认滥用 / 疑似 / 误报）与处置建议（限制网络、通知客户、关机等），并说明判断依据。\n只做只读操作，不要修改任何配置。`
  return {
    path: '/ai',
    query: {
      tab: 'chat',
      host_id: String(r.host_id),
      vmid: String(r.vmid),
      title: uncertain ? `AI 分析 VM ${r.vmid}` : `排查可疑 VM ${r.vmid}`,
      prompt,
    },
  }
}

// 批量 AI 分析：把所有「待检测」的 VM 按主机分组交给一个 AI 会话逐台分析
const batchAiLoading = ref(false)
async function batchAiAnalyze() {
  batchAiLoading.value = true
  try {
    const res = await resultsApi.list({ status: 'needs_disk_scan', limit: 100 })
    const rows: any[] = res.ok ? (res.data || []).filter((r: any) => r.host_id) : []
    if (!rows.length) {
      diskResult.value = { ok: false, text: '没有待检测的 VM' }
      return
    }
    const groups: Record<number, any[]> = {}
    rows.forEach(r => { (groups[r.host_id] ||= []).push(r) })
    const lines = Object.entries(groups).map(([hid, rs]) => {
      const name = hostMap.value[Number(hid)] || `#${hid}`
      const vms = rs.map(r => `VM ${r.vmid}（${evidenceItems(r.evidence).map(t => t.label).join('、') || '-'}）`).join('、')
      return `主机「${name}」：${vms}`
    })
    const hostIds = Object.keys(groups).map(Number)
    const prompt = `以下是滥用检测中 ${rows.length} 台「待检测」的 VM（运行中但没能完成检测，也没得出「正常 / 发现」的结论）：\n${lines.join('\n')}\n\n请批量分析：\n1. 逐台调用 vm_disk_scan 做只读磁盘扫描——这是滥用检测的标配通道（临时小虚拟机只读挂载客户盘，识别 Linux/Windows/加密盘/RouterOS 并检查滥用特征），不需要 Guest Agent、不需要租户授权，结果自动入库；同主机串行、不同主机可分批；失败会返回具体原因（如加密盘、IO 高峰），不要逐台做 QGA 探测浪费次数；\n2. 按结果分组汇总（正常 / 发现滥用 / Windows / 加密盘 / RouterOS / 其他原因）；\n3. 对有滥用证据的 VM 给出处置建议，对查不了的给出人工跟进建议；\n4. 最后输出一张清单：VMID | 主机 | 结论 | 建议。\n只做只读操作，不要修改任何配置。`
    router.push({ path: '/ai', query: { tab: 'chat', host_ids: hostIds.join(','), title: `批量 AI 分析：${rows.length} 台待检测 VM`, prompt } })
  } catch {
    diskResult.value = { ok: false, text: '读取待检测列表失败' }
  } finally {
    batchAiLoading.value = false
  }
}

async function triggerDiskScan(row: any) {
  const hostName = hostMap.value[row.host_id] || `#${row.host_id}`
  askConfirm('磁盘扫描',
    `确定对 VM ${row.vmid}（${hostName}）执行磁盘扫描？\n支持已关机及 QA 不可用的运行中 VM：只读接入隔离临时小虚拟机检查（LVM-thin 自动建只读快照并自动清理），不关机、不改动磁盘，约几秒到几分钟。`,
    '开始扫描',
    async () => {
      scanningId.value = row.id
      diskResult.value = null
      try {
        if (!row.host_id) {
          diskResult.value = { ok: false, text: '未找到主机信息' }
          return
        }
        const res = await axios.post(`/api/hosts/${row.host_id}/scan-vm`, { vmid: row.vmid })
        if (res.data.ok) {
          diskResult.value = { ok: true, text: res.data.message }
        } else {
          diskResult.value = { ok: false, text: res.data.error || '扫描失败' }
        }
      } catch (e: any) {
        diskResult.value = { ok: false, text: e.response?.data?.error || '请求失败' }
      } finally {
        scanningId.value = null
        await loadResults()
        loadNeedsDiskCount()
      }
    })
}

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
    <!-- 运行中扫描实时提示条 -->
    <div v-if="runningScans.length > 0 && primaryScan" class="live-scan-banner" role="status" aria-live="polite">
      <div class="live-scan-main">
        <span class="live-scan-dot" aria-hidden="true"></span>
        <div class="live-scan-text">
          正在扫描 <strong class="live-scan-host">{{ scanHostLabel(primaryScan) }}</strong>（<span class="live-scan-progress">{{ scanProgressText(primaryScan) }}</span><template v-if="scanFoundCount(primaryScan) > 0">，<span class="live-scan-found">已发现 {{ scanFoundCount(primaryScan) }} 台</span></template>）<template v-if="runningScans.length > 1"><span class="live-scan-muted">等 {{ runningScans.length }} 项扫描进行中 · 结果实时更新中</span></template><template v-else><span class="live-scan-muted">· 扫描结果实时更新中</span></template>
        </div>
      </div>
      <div class="live-scan-actions">
        <button type="button" class="btn btn-sm btn-secondary" @click="router.push('/scans')">查看扫描记录</button>
        <button type="button" class="btn btn-sm btn-secondary" :disabled="liveRefreshing" @click="refreshLiveNow">
          {{ liveRefreshing ? '刷新中...' : '立即刷新' }}
        </button>
      </div>
    </div>

    <div class="page-header" style="display: flex; justify-content: space-between; align-items: flex-start; gap: 12px;">
      <div>
        <h1 class="page-title">检测结果</h1>
        <p class="page-subtitle">查看所有 VM 的检测状态</p>
      </div>
      <div class="page-actions">
        <button class="btn btn-secondary" @click="openIgnores">误报规则</button>
        <AppleSelect
          style="width: 170px;"
          v-model="filterHost"
          :options="[{ value: null, label: '全部主机' }, ...hosts.map(h => ({ value: h.id, label: h.name }))]"
          @change="onFilterChange"
        />
        <AppleSelect
          style="width: 140px;"
          v-model="filterStatus"
          :options="resultStatusOptions"
          @change="onFilterChange"
        />
      </div>
    </div>

    <!-- 无法进入 VM 检查时的提示 -->
    <div v-if="needsDiskTotal > 0 || batchRunning" class="card" style="margin-bottom: 16px; background: rgba(255,149,0,0.04); border: 1px solid rgba(255,149,0,0.15);">
      <div style="display: flex; align-items: center; gap: 12px; flex-wrap: wrap;">
        <div style="flex: 1; min-width: 240px;">
          <div style="font-weight: 600;">{{ batchRunning ? `批量磁盘扫描中：${batch.done}/${batch.total}` : `${needsDiskTotal} 台 VM 没能查清` }}</div>
          <div v-if="batchRunning" style="margin-top: 8px;">
            <div style="background: var(--border); border-radius: 4px; height: 6px; overflow: hidden;">
              <div :style="{ width: batchPercent + '%', height: '100%', background: 'var(--accent)', borderRadius: '4px', transition: 'width 0.3s' }"></div>
            </div>
            <div style="font-size: 13px; color: var(--text-secondary); margin-top: 6px; line-height: 1.6;">
              成功 {{ batch.ok }} 台<template v-if="batch.fail">，失败 {{ batch.fail }} 台</template>
              <template v-if="batch.current && batch.current.length">　正在扫描：{{ batch.current.slice(0, 3).join('、') }}<template v-if="batch.current.length > 3"> 等 {{ batch.current.length }} 台</template></template>
              <template v-if="batchStopping">　正在停止，当前这几台扫完后结束</template>
            </div>
          </div>
          <div v-else style="font-size: 13px; color: var(--text-secondary); margin-top: 2px;">
            VM 正在运行，但没有启用 Guest Agent、禁止执行命令、系统不支持（如 Windows），或检查超时。可启用 Guest Agent 后重新扫描、逐台或批量执行只读磁盘扫描，或在「定时扫描」中开启「QA 无法使用时进行磁盘检测」。
          </div>
        </div>
        <button v-if="!batchRunning" class="btn btn-primary" :disabled="scanningId !== null" @click="batchDiskScan">批量磁盘扫描</button>
        <button v-if="!batchRunning && needsDiskTotal > 0" class="btn btn-secondary" :disabled="batchAiLoading" @click="batchAiAnalyze">{{ batchAiLoading ? '准备中...' : '批量 AI 分析' }}</button>
        <button v-else-if="batchRunning" class="btn btn-secondary" :disabled="batchStopping" @click="stopBatch">{{ batchStopping ? '正在停止...' : '停止' }}</button>
      </div>
    </div>

    <!-- 磁盘扫描结果条 -->
    <div v-if="diskResult" style="margin-bottom: 16px; display: flex; align-items: center; gap: 10px; padding: 12px 16px; border-radius: 12px;"
      :style="{ background: diskResult.ok ? 'rgba(52,199,89,0.08)' : 'rgba(255,59,48,0.08)', border: '1px solid ' + (diskResult.ok ? 'rgba(52,199,89,0.2)' : 'rgba(255,59,48,0.2)') }">
      <span style="font-size: 18px;">{{ diskResult.ok ? '✅' : '❌' }}</span>
      <span style="font-size: 14px; flex: 1;">{{ diskResult.text }}</span>
      <button class="btn btn-sm btn-secondary" @click="diskResult = null">关闭</button>
    </div>

    <div v-if="loadError" style="margin-bottom: 16px; padding: 12px 16px; border-radius: 12px; background: rgba(255,59,48,0.08); border: 1px solid rgba(255,59,48,0.2);">
      <span style="font-size: 14px;">{{ loadError }}</span>
    </div>

    <div class="card card-list-shell">
      <div v-if="loading" style="text-align: center; padding: 40px;">
        <div class="spinner" style="margin: 0 auto;"></div>
      </div>
      <div v-else-if="results.length === 0" class="empty-state">
        <p>{{ loadError ? '检测结果加载失败' : '暂无检测结果' }}</p>
      </div>
      <div v-else>
        <div class="table-container m-card-wrap">
          <table class="m-card-table" style="word-break: keep-all;">
            <thead>
              <tr>
                <th>VM ID</th>
                <th>主机</th>
                <th>状态</th>
                <th>检测方式</th>
                <th>证据</th>
                <th>首次发现</th>
                <th>最后检测</th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="r in results" :key="r.id">
                <td class="m-card-title" style="font-weight: 600; white-space: nowrap;">
                  <span>VM {{ r.vmid }}</span>
                  <span :class="['badge', statusBadge(r.status)]" class="m-only-badge">{{ statusLabel(r.status) }}</span>
                </td>
                <td data-label="主机">{{ hostMap[r.host_id] || `#${r.host_id}` }}</td>
                <td class="m-card-hide" data-label="状态"><span :class="['badge', statusBadge(r.status)]">{{ statusLabel(r.status) }}</span></td>
                <td data-label="检测方式" style="font-size: 13px;">{{ methodLabel(r.method) }}</td>
                <td class="m-card-block" data-label="证据" style="font-size: 13px; max-width: 300px;">
                  <div style="display: flex; flex-wrap: wrap; gap: 6px; align-items: center;">
                    <span v-for="t in evidenceItems(r.evidence)" :key="t.raw" class="evidence-tag">{{ t.label }}</span>
                    <button class="btn btn-sm btn-secondary" @click="openDetail(r)">详情</button>
                  </div>
                </td>
                <td data-label="首次发现" style="font-size: 13px; color: var(--text-secondary);">{{ formatTime(r.first_seen) }}</td>
                <td data-label="最后检测" style="font-size: 13px; color: var(--text-secondary);">{{ formatTime(r.last_seen) }}</td>
                <td class="m-card-actions" :class="{ 'm-card-hide': !canDiskScan(r) && !showAi(r) }">
                  <div style="display: flex; gap: 6px; flex-wrap: wrap;">
                    <button v-if="canDiskScan(r)"
                      class="btn btn-sm btn-secondary"
                      @click="triggerDiskScan(r)"
                      :disabled="scanningId === r.id || batchRunning">
                      {{ scanningId === r.id ? '扫描中...' : '磁盘扫描' }}
                    </button>
                    <router-link
                      v-if="showAi(r)"
                      class="btn btn-sm btn-secondary"
                      style="text-decoration: none;"
                      :to="aiVmQuery(r)"
                    >AI 分析</router-link>
                  </div>
                </td>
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

    <!-- 确认弹窗 -->
    <div v-if="confirmBox" class="modal-overlay" @click.self="confirmBox = null">
      <div ref="confirmEl" class="modal" role="dialog" aria-modal="true" tabindex="-1" style="max-width: 440px;">
        <div class="modal-header">{{ confirmBox.title }}</div>
        <div class="modal-body">
          <p style="font-size: 14px; color: var(--text-secondary); line-height: 1.8; margin: 0; white-space: pre-line;">{{ confirmBox.message }}</p>
        </div>
        <div class="modal-footer">
          <button class="btn btn-secondary" @click="confirmBox = null">取消</button>
          <button class="btn btn-primary" @click="runConfirm">{{ confirmBox.confirmText }}</button>
        </div>
      </div>
    </div>

    <!-- 误报规则弹窗 -->
    <div v-if="ignoreModal" class="modal-overlay" @click.self="ignoreModal = false">
      <div class="modal" style="max-width: 640px;">
        <div class="modal-header">误报规则</div>
        <div class="modal-body">
          <p style="font-size: 13px; color: var(--text-secondary); margin: 0 0 12px; line-height: 1.7;">
            已标记为误报的规则只对「这台 VM、这批命中」生效；同一规则出现新文件或命中数量变化会重新告警。撤销后，下次扫描起恢复检测。
          </p>
          <div v-if="ignoreLoading" style="text-align: center; padding: 20px;"><div class="spinner" style="margin: 0 auto;"></div></div>
          <p v-else-if="ignoreRows.length === 0" style="color: var(--text-secondary); font-size: 14px; margin: 0;">暂无误报规则</p>
          <div v-else>
            <div v-for="g in ignoreRows" :key="g.id"
              style="display: flex; align-items: flex-start; justify-content: space-between; gap: 12px; padding: 10px 0; border-top: 1px solid var(--border);">
              <div style="min-width: 0;">
                <div style="font-weight: 600; font-size: 14px;">VM {{ g.vmid }} · {{ g.host_name || `#${g.host_id}` }}</div>
                <div style="font-size: 13px; margin-top: 2px;">{{ ignoreLabel(g.token) }}</div>
                <div v-if="g.detail" style="font-size: 12px; color: var(--text-secondary); margin-top: 2px; word-break: break-all; max-height: 3.2em; overflow: hidden;">{{ g.detail }}</div>
                <div style="font-size: 12px; color: var(--text-tertiary); margin-top: 2px;">{{ g.created_by || '-' }} · {{ formatTime(g.created_at) }}</div>
              </div>
              <button v-if="canMarkFalsePositive" class="btn btn-sm btn-danger" @click="revokeIgnore(g)">撤销</button>
            </div>
          </div>
        </div>
        <div class="modal-footer">
          <button class="btn btn-secondary" @click="ignoreModal = false">关闭</button>
        </div>
      </div>
    </div>

    <!-- 检测详情弹窗 -->
    <div v-if="detailRow" class="modal-overlay" @click.self="closeDetail">
      <div ref="detailEl" class="modal" role="dialog" aria-modal="true" aria-labelledby="result-detail-title" tabindex="-1" style="max-width: 560px;">
        <div class="modal-header" id="result-detail-title">VM {{ detailRow.vmid }} 检测详情</div>
        <div class="modal-body">
          <div style="display: flex; flex-wrap: wrap; gap: 16px; margin-bottom: 14px; font-size: 13px; color: var(--text-secondary);">
            <span>状态：<b style="color: var(--text);">{{ statusLabel(detailRow.status) }}</b></span>
            <span>检测方式：{{ methodLabel(detailRow.method) }}</span>
            <span>主机：{{ hostMap[detailRow.host_id] || `#${detailRow.host_id}` }}</span>
          </div>
          <div v-if="evidenceItems(detailRow.evidence).length">
            <div v-for="t in evidenceItems(detailRow.evidence)" :key="t.raw"
              style="padding: 10px 14px; border: 1px solid var(--border); border-radius: 10px; margin-bottom: 8px;">
              <div style="display: flex; align-items: center; justify-content: space-between; gap: 8px;">
                <div style="font-weight: 600; font-size: 14px;">{{ t.label }}</div>
                <button v-if="canMarkRow(detailRow) && !NON_FINDING.includes(t.raw)" class="btn btn-sm btn-secondary" :disabled="markingFp"
                  @click="askMarkFalsePositive(detailRow, [t.raw])">标记误报</button>
              </div>
              <div style="font-size: 13px; color: var(--text-secondary); margin-top: 3px; line-height: 1.6;">
                {{ t.desc || ('原始证据：' + t.raw) }}
              </div>
              <ul v-if="t.items && t.items.length" style="margin: 6px 0 0; padding-left: 18px;">
                <li v-for="(it, i) in t.items" :key="i"
                  style="font-size: 12.5px; color: var(--text-secondary); line-height: 1.7; word-break: break-all;">{{ it }}</li>
              </ul>
            </div>
          </div>
          <p v-else style="color: var(--text-secondary); font-size: 14px; margin: 0;">没有发现滥用特征。</p>
          <div style="margin-top: 16px;">
            <div style="font-weight: 600; font-size: 14px; margin-bottom: 8px;">变化记录</div>
            <p v-if="historyState === 'loading'" style="color: var(--text-secondary); font-size: 13px; margin: 0;">加载中...</p>
            <p v-else-if="historyState === 'error'" style="color: var(--red); font-size: 13px; margin: 0;">变化记录加载失败</p>
            <p v-else-if="historyRows.length === 0" style="color: var(--text-secondary); font-size: 13px; margin: 0;">暂无变化记录</p>
            <div v-else>
              <div v-for="h in historyRows" :key="h.id" style="padding: 8px 0; border-top: 1px solid var(--border); font-size: 13px; line-height: 1.6;">
                <div>{{ formatTime(h.created_at) }} · {{ statusLabel(h.status) }} · {{ methodLabel(h.method) }}</div>
                <div style="color: var(--text-secondary);">{{ historyEvidence(h.evidence) }}</div>
              </div>
            </div>
          </div>
        </div>
        <div class="modal-footer">
          <router-link
            v-if="detailRow.host_id"
            class="btn btn-primary"
            style="text-decoration: none;"
            :to="aiVmQuery(detailRow)"
            @click="closeDetail"
          >
            {{ isUncertain(detailRow) ? 'AI 分析此 VM' : 'AI 诊断此 VM' }}
          </router-link>
          <button v-if="canMarkRow(detailRow) && markableItems(detailRow).length > 1" class="btn btn-secondary"
            :disabled="markingFp" @click="askMarkFalsePositive(detailRow, [])">全部标记为误报</button>
          <button class="btn btn-secondary" @click="closeDetail">关闭</button>
        </div>
      </div>
    </div>
  </div>
</template>

<style scoped>
.live-scan-banner {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
  margin-bottom: 16px;
  padding: 10px 14px;
  border-radius: var(--radius-sm, 10px);
  background: var(--accent-soft, rgba(0, 122, 255, 0.08));
  background: color-mix(in srgb, var(--accent) 8%, var(--bg-secondary));
  border: 1px solid var(--border);
  border-color: color-mix(in srgb, var(--accent) 22%, var(--border));
  color: var(--text);
  font-size: 13.5px;
  line-height: 1.5;
}
.live-scan-main {
  display: flex;
  align-items: center;
  gap: 10px;
  min-width: 0;
  flex: 1 1 260px;
}
.live-scan-dot {
  position: relative;
  width: 8px;
  height: 8px;
  border-radius: 50%;
  background: var(--accent);
  flex-shrink: 0;
}
.live-scan-dot::after {
  content: '';
  position: absolute;
  inset: -4px;
  border-radius: 50%;
  background: var(--accent);
  opacity: 0.35;
  animation: live-scan-pulse 1.8s ease-out infinite;
}
@keyframes live-scan-pulse {
  0% {
    transform: scale(0.75);
    opacity: 0.45;
  }
  70% {
    transform: scale(1.65);
    opacity: 0;
  }
  100% {
    transform: scale(1.65);
    opacity: 0;
  }
}
@media (prefers-reduced-motion: reduce) {
  .live-scan-dot::after {
    animation: none;
    opacity: 0.25;
  }
}
.live-scan-text {
  min-width: 0;
  overflow-wrap: anywhere;
  font-variant-numeric: tabular-nums;
}
.live-scan-host {
  font-weight: 600;
  color: var(--text);
}
.live-scan-progress {
  font-weight: 500;
}
.live-scan-found {
  color: var(--red);
  font-weight: 600;
}
.live-scan-muted {
  color: var(--text-secondary);
}
.live-scan-actions {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
  flex-shrink: 0;
}
.evidence-tag {
  display: inline-block;
  padding: 2px 8px;
  border-radius: 6px;
  font-size: 12px;
  background: rgba(255, 59, 48, 0.08);
  color: var(--red);
  border: 1px solid rgba(255, 59, 48, 0.2);
  white-space: nowrap;
}
.pagination {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 16px 0 4px;
  flex-wrap: wrap;
  gap: 12px;
}
.pagination-info { font-size: 13px; color: var(--text-secondary); }
.pagination-controls { display: flex; align-items: center; gap: 12px; }
.page-size-select {
  padding: 6px 10px; border: 1px solid var(--border); border-radius: 8px;
  font-size: 13px; background: var(--bg-secondary); color: var(--text);
  cursor: pointer; font-family: var(--font);
}
.page-buttons { display: flex; align-items: center; gap: 4px; }
.page-btn {
  display: inline-flex; align-items: center; justify-content: center;
  min-width: 32px; height: 32px; padding: 0 6px;
  border: 1px solid var(--border); border-radius: 8px;
  background: var(--bg-secondary); color: var(--text);
  font-size: 13px; font-weight: 500; cursor: pointer;
  transition: all 0.15s; font-family: var(--font);
}
.page-btn:hover:not(:disabled):not(.active) { background: rgba(0,0,0,0.04); }
.page-btn.active { background: var(--accent); color: white; border-color: var(--accent); }
.page-btn:disabled { opacity: 0.35; cursor: not-allowed; }
.page-ellipsis { padding: 0 4px; color: var(--text-tertiary); font-size: 13px; }
@media (max-width: 768px) {
  .live-scan-banner {
    align-items: stretch;
    padding: 10px 12px;
    gap: 10px;
  }
  .live-scan-main {
    flex: 1 1 100%;
    align-items: flex-start;
  }
  .live-scan-dot {
    margin-top: 6px;
  }
  .live-scan-actions {
    width: 100%;
    justify-content: flex-end;
  }
  .pagination { flex-direction: column; align-items: stretch; }
  .pagination-controls { justify-content: space-between; }
}
</style>
