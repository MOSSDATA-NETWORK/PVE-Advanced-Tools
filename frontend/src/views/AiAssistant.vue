<script setup lang="ts">
import { appAlert, appConfirm, appPrompt } from '../dialog'
import { ref, computed, onMounted, onBeforeUnmount, watch, nextTick } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { aiSection } from '../router'
import { aiApi, hostsApi } from '../api'
import { hasMinRole } from '../auth'
import AppleSelect from '../components/AppleSelect.vue'
import { formatTime } from '../time'
import { renderSafeMarkdown } from '../utils/safeMarkdown'

const route = useRoute()
const router = useRouter()

const activeTab = computed(() => aiSection(route.query.tab))
const historyModalOpen = ref(false)
const approvalModalOpen = ref(false)
const approvalModalActiveId = ref<number | null>(null)
const expandedApprovalPreviews = ref<Record<number, boolean>>({})
const pendingApprovalSectionRef = ref<HTMLElement | null>(null)
let seenPendingApprovalIds = new Set<number>()

const isSuperAdmin = computed(() => hasMinRole('super_admin'))
const isAdmin = computed(() => hasMinRole('admin'))
const hosts = ref<any[]>([])
const settings = ref<any>({
  byok_policy: 'allow_any_public',
  default_ip_mode: 'pseudonym',
  default_approval_mode: 'ask',
  allow_auto_approve: true,
  tenant_tools_local_only: false,
  operator_can_approve: true,
  default_daily_token_limit: 0,
  default_model_key: '',
  max_steps_per_turn: 40,
  max_ssh_per_session: 200,
  session_retention_days: 0,
})
const canAddPersonal = ref(true)
const canUseAutoApprove = ref(true)
const usage = ref<any>(null)

// Providers
const usableProviders = ref<any[]>([])
const globalProviders = ref<any[]>([])
const personalProviders = ref<any[]>([])
const allUsers = ref<any[]>([])

// Skills
const skills = ref<any[]>([])
const importingSkill = ref(false)
const skillMsg = ref('')
const skillErr = ref('')
const scriptEdits = ref<Record<number, { risk_level: string; subcommands: string; timeout_secs: number }>>({})
const ghModal = ref({
  open: false,
  loading: false,
  url: '',
  git_ref: '',
  subpath: '',
  github_token: '',
  error: '',
})

// Sessions & Chat
const sessions = ref<any[]>([])
const showArchived = ref(false)
const mobileSessionsOpen = ref(false)
const sessionMenuTrigger = ref<HTMLButtonElement | null>(null)
const sessionMenuClose = ref<HTMLButtonElement | null>(null)

async function toggleSessionMenu(open: boolean) {
  mobileSessionsOpen.value = open
  await nextTick()
  if (open) sessionMenuClose.value?.focus()
  else sessionMenuTrigger.value?.focus()
}
const activeSessionId = ref<number | null>(null)
const sessionDetail = ref<any>(null)
const draftConfig = ref<{
  provider_id: number | null
  model_name: string
  scope_mode: 'single' | 'multi' | 'all'
  bound_host_ids: number[]
  bound_vmid: string
  ip_mode: 'pseudonym' | 'redact' | 'preserve'
  approval_mode: 'ask' | 'auto'
  thinking_effort: string
}>({
  provider_id: null,
  model_name: '',
  scope_mode: 'single',
  bound_host_ids: [],
  bound_vmid: '',
  ip_mode: 'pseudonym',
  approval_mode: 'ask',
  thinking_effort: '',
})
const draftTouched = ref({
  ip_mode: false,
  approval_mode: false,
  host: false,
})
const messages = ref<any[]>([])
const sessionApprovals = ref<any[]>([])
const sessionRollouts = ref<any[]>([])
const expandedTools = ref<Record<number, boolean>>({})
const chatInput = ref('')
const sending = ref(false)
const chatErr = ref('')
const chatBodyRef = ref<HTMLElement | null>(null)

// Global approvals & rollouts tab
const globalApprovals = ref<any[]>([])
const globalRollouts = ref<any[]>([])
const approvalNotes = ref<Record<number, string>>({})
const decidingId = ref<number | null>(null)

// Tool output modal
const outputModal = ref<{ open: boolean; loading: boolean; data: any; showRedacted: boolean }>({
  open: false,
  loading: false,
  data: null,
  showRedacted: false,
})

// Provider modal
const providerModal = ref<{
  open: boolean
  scope: 'global' | 'personal'
  editId: number | null
  saving: boolean
  testing: boolean
  fetchingModels: boolean
  fetchError: string
  showKey: boolean
  availableModels: string[]
  modelSearch: string
  manualModel: string
  testResult: any
  form: any
}>({
  open: false,
  scope: 'personal',
  editId: null,
  saving: false,
  testing: false,
  fetchingModels: false,
  fetchError: '',
  showKey: false,
  availableModels: [],
  modelSearch: '',
  manualModel: '',
  testResult: null,
  form: emptyProviderForm('personal'),
})

const toastMsg = ref('')
let pollTimer: number | null = null
let pollInFlight = false

function emptyProviderForm(scope: 'global' | 'personal') {
  return {
    name: '',
    protocol: 'openai',
    base_url: 'https://api.openai.com/v1',
    api_key: '',
    model: '',
    models: [] as string[],
    allow_private_net: false,
    supports_vision: false,
    supports_tools: true,
    max_context_tokens: 128000,
    daily_token_limit: 0,
    enabled: true,
    grantMode: scope === 'global' ? 'all' : 'none',
    grantRoles: ['admin', 'operator'] as string[],
    grantUsers: [] as number[],
  }
}

const filteredAvailableModels = computed(() => {
  const q = providerModal.value.modelSearch.trim().toLowerCase()
  const all = providerModal.value.availableModels
  if (!q) return all
  return all.filter(m => m.toLowerCase().includes(q))
})

const currentChatConfig = computed(() => sessionDetail.value || draftConfig.value)

const selectedSessionModelKey = computed(() => {
  const cfg = currentChatConfig.value
  if (!cfg?.provider_id) return ''
  const p = usableProviders.value.find(x => x.id === cfg.provider_id)
  if (!p) return ''
  const models = providerModelsList(p)
  const m = cfg.model_name && models.includes(cfg.model_name) ? cfg.model_name : (models[0] || p.model || '')
  return m ? `${cfg.provider_id}::${m}` : ''
})

function providerModelsList(p: any): string[] {
  if (Array.isArray(p?.models) && p.models.length > 0) return p.models
  return p?.model ? [p.model] : []
}

function syncDraftDefaults() {
  // 1. 同步默认模型（当前选中的 Key 不存在或未选时自动选第一个可用 Key 的首个模型）
  const curProv = usableProviders.value.find(p => p.id === draftConfig.value.provider_id)
  if (!curProv) {
    const dk = String(settings.value?.default_model_key || '')
    const sep = dk.indexOf('::')
    const dProv = sep > 0 ? usableProviders.value.find(p => p.id === Number(dk.slice(0, sep))) : null
    const dModel = sep > 0 ? dk.slice(sep + 2) : ''
    const first = usableProviders.value[0]
    if (dProv && providerModelsList(dProv).includes(dModel)) {
      draftConfig.value.provider_id = dProv.id
      draftConfig.value.model_name = dModel
    } else if (first) {
      draftConfig.value.provider_id = first.id
      draftConfig.value.model_name = providerModelsList(first)[0] || first.model || ''
    } else {
      draftConfig.value.provider_id = null
      draftConfig.value.model_name = ''
    }
  } else {
    const ms = providerModelsList(curProv)
    if (ms.length > 0 && !ms.includes(draftConfig.value.model_name)) {
      draftConfig.value.model_name = ms[0]
    }
  }
  // 2. 同步默认绑定宿主机
  if (!draftTouched.value.host && draftConfig.value.bound_host_ids.length === 0 && hosts.value.length > 0) {
    draftConfig.value.bound_host_ids = [hosts.value[0].id]
  }
  // 3. 同步默认 IP 脱敏模式与审批方式
  if (!draftTouched.value.ip_mode && settings.value?.default_ip_mode) {
    draftConfig.value.ip_mode = settings.value.default_ip_mode
  }
  if (!draftTouched.value.approval_mode) {
    draftConfig.value.approval_mode =
      canUseAutoApprove.value && settings.value?.default_approval_mode === 'auto' ? 'auto' : 'ask'
  } else if (draftConfig.value.approval_mode === 'auto' && !canUseAutoApprove.value) {
    draftConfig.value.approval_mode = 'ask'
  }
}

// 模型下拉选项：按 Key 分组
const modelOptions = computed(() =>
  usableProviders.value.flatMap(p =>
    providerModelsList(p).map(m => ({
      value: `${p.id}::${m}`,
      label: m,
      group: `${p.name}（${p.scope === 'personal' ? '个人 Key' : '共享 Key'}）`,
    }))
  )
)

// 思考强度：自动 = 不向模型传参（使用模型默认）；各档对应 Claude 的 effort，OpenAI 兼容接口按 low / medium / high 传（超高、最高按 high）
const effortOptions = [
  { value: '', label: '思考强度：自动', desc: '不指定，使用模型默认' },
  { value: 'low', label: '思考强度：低', desc: '最快最省，适合简单排查' },
  { value: 'medium', label: '思考强度：中', desc: '速度与深度平衡' },
  { value: 'high', label: '思考强度：高', desc: '更深入，适合复杂故障' },
  { value: 'xhigh', label: '思考强度：超高', desc: '部分新模型支持，不支持会报错' },
  { value: 'max', label: '思考强度：最高', desc: '部分新模型支持，不支持会报错' },
]

const scopeOptions = [
  { value: 'single', label: '单主机' },
  { value: 'multi', label: '指定多机' },
  { value: 'all', label: '全部宿主机' },
]

const hostOptions = computed(() => hosts.value.map((h: any) => ({ value: h.id, label: h.name })))

const ipModeOptions = computed(() => [
  { value: 'pseudonym', label: 'IP 可逆假名（推荐）' },
  { value: 'redact', label: 'IP 全打码' },
  { value: 'preserve', label: `IP 原样保留${isCurrentByok.value ? '（个人 Key 禁用）' : ''}`, disabled: isCurrentByok.value },
])

async function onSessionModelChange(val: string) {
  const sep = val.indexOf('::')
  if (sep <= 0) return
  const pid = Number(val.slice(0, sep))
  const mname = val.slice(sep + 2)
  await updateCurrentSessionField({ provider_id: pid, model_name: mname })
}

function showToast(msg: string) {
  toastMsg.value = msg
  window.setTimeout(() => {
    if (toastMsg.value === msg) toastMsg.value = ''
  }, 3200)
}

const activeProvider = computed(() =>
  usableProviders.value.find(p => p.id === currentChatConfig.value?.provider_id) || null
)

const isCurrentByok = computed(() => activeProvider.value?.scope === 'personal')

const pendingSessionApprovals = computed(() =>
  sessionApprovals.value.filter(a => a.status === 'pending')
)

const activeModalApprovalIndex = computed(() => {
  const list = pendingSessionApprovals.value
  if (list.length === 0) return -1
  const idx = list.findIndex(a => a.id === approvalModalActiveId.value)
  return idx >= 0 ? idx : 0
})

const activeModalApproval = computed(() => {
  const idx = activeModalApprovalIndex.value
  return idx >= 0 ? pendingSessionApprovals.value[idx] : null
})

const PREVIEW_COLLAPSED_LINES = 8
const PREVIEW_COLLAPSED_CHARS = 520

function isApprovalPreviewLong(text: string | null | undefined): boolean {
  const s = String(text || '')
  if (s.length > PREVIEW_COLLAPSED_CHARS) return true
  return s.split('\n').length > PREVIEW_COLLAPSED_LINES
}

function displayApprovalPreview(ap: any): string {
  const s = String(ap?.preview_text || '')
  if (!s || expandedApprovalPreviews.value[ap.id] || !isApprovalPreviewLong(s)) return s
  const lines = s.split('\n')
  let cut = lines.slice(0, PREVIEW_COLLAPSED_LINES).join('\n')
  if (cut.length > PREVIEW_COLLAPSED_CHARS) {
    cut = cut.slice(0, PREVIEW_COLLAPSED_CHARS)
  }
  return `${cut}\n…`
}

function toggleApprovalPreview(id: number) {
  expandedApprovalPreviews.value[id] = !expandedApprovalPreviews.value[id]
}

function approvalKindText(kind: string): string {
  const map: Record<string, string> = {
    'session.tenant_auth': '租户限时授权 (QGA/截屏)',
    'host.action': '宿主机写操作',
    'host.skill_script': 'Skill 写脚本执行',
    'host.command': '宿主机受控命令',
    'host.file_write': '宿主机文件写入',
    'fleet.rollout': '多机金丝雀灰度',
    'fleet.rollout_continue': '放行剩余灰度主机',
    'vm.lifecycle': 'VM 电源控制',
    'vm.rescue_iso': 'VM 挂载救援 ISO',
    'vm.rescue_restore': 'VM 恢复启动顺序',
    'vm.qga_fix': 'VM QGA 修复',
    'ai.vm.rescue_iso': 'VM 挂载救援 ISO',
    'ai.vm.rescue_restore': 'VM 恢复启动顺序',
  }
  if (map[kind]) return map[kind]
  if (kind?.startsWith('ai.vm.')) return `VM 操作 (${kind.slice(6)})`
  return kind || '写操作授权'
}

function approvalTargetLabel(ap: any): string {
  const parts: string[] = []
  if (ap?.target_host_name) parts.push(ap.target_host_name)
  else if (ap?.target_host_id) parts.push(`主机 #${ap.target_host_id}`)
  if (ap?.target_vmid) parts.push(`VM ${ap.target_vmid}`)
  return parts.join(' · ')
}

function openApprovalModal(approvalId?: number | null) {
  const list = pendingSessionApprovals.value
  if (list.length === 0) return
  const target = approvalId && list.some(a => a.id === approvalId) ? approvalId : list[0].id
  approvalModalActiveId.value = target
  approvalModalOpen.value = true
}

function closeApprovalModal() {
  if (decidingId.value !== null) return
  approvalModalOpen.value = false
}

function scrollToPendingApproval(smooth = true) {
  nextTick(() => {
    const container = chatBodyRef.value
    const target = pendingApprovalSectionRef.value
    if (!container) return
    if (target) {
      const containerRect = container.getBoundingClientRect()
      const targetRect = target.getBoundingClientRect()
      const nextTop = container.scrollTop + (targetRect.top - containerRect.top) - 12
      container.scrollTo({
        top: Math.max(0, nextTop),
        behavior: smooth ? 'smooth' : 'auto',
      })
    } else {
      container.scrollTo({
        top: container.scrollHeight,
        behavior: smooth ? 'smooth' : 'auto',
      })
    }
  })
}

watch(
  () => pendingSessionApprovals.value.map(a => a.id),
  (ids, prevIds) => {
    if (ids.length === 0) {
      seenPendingApprovalIds = new Set<number>()
      approvalModalOpen.value = false
      approvalModalActiveId.value = null
      return
    }
    const hasNewId = ids.some(id => !seenPendingApprovalIds.has(id))
    const grew = ids.length > (prevIds?.length || 0)
    seenPendingApprovalIds = new Set<number>(ids)
    if (approvalModalOpen.value && (approvalModalActiveId.value === null || !ids.includes(approvalModalActiveId.value))) {
      approvalModalActiveId.value = ids[0]
    }
    if (hasNewId || grew) {
      scrollToPendingApproval(true)
    }
  }
)

function onGlobalKeydown(ev: KeyboardEvent) {
  if (ev.key === 'Escape' && approvalModalOpen.value) {
    closeApprovalModal()
  }
}

const pendingApprovalsCount = computed(() =>
  globalApprovals.value.filter(a => a.status === 'pending').length
)

const otherSessionsPendingCount = computed(() =>
  globalApprovals.value.filter(a => a.status === 'pending' && a.session_id !== activeSessionId.value).length
)

const quickPrompts = [
  { label: '宿主机全面体检', text: '请先对当前绑定宿主机做一次全面只读体检，重点看负载、IO PSI、LVM-thin 使用率、pvestatd FD 数和 PVE 核心服务状态，给出结论。' },
  { label: '排查 API/QMP 超时', text: '请按照已安装的 PVE 高密度运维 Skill 排查当前宿主机的 API 超时和 QMP 阻塞情况，给出基线数据和建议。' },
  { label: '全节点轻量对比', text: '请对当前范围的所有宿主机执行轻量健康对比，找出最需要关注的异常节点。' },
  { label: '排查 VM 卡 GRUB', text: '请从宿主机侧只读检查当前目标 VM 的配置、启动顺序、磁盘和 LVM-thin 空间，排查卡 GRUB/无法启动的可能原因。' },
]

watch(() => route.query.tab, tab => {
  if (tab === 'approvals') openHistoryModal()
  if (activeTab.value === 'skills') loadSkills()
  else loadProvidersAndSettings()
})

function switchTab(tab: 'chat' | 'models') {
  router.replace({ path: '/ai', query: { tab } })
}

async function openHistoryModal() {
  historyModalOpen.value = true
  await loadGlobalApprovalsAndRollouts()
}

async function setApprovalMode(mode: 'ask' | 'auto') {
  const curMode = (currentChatConfig.value?.approval_mode || 'ask') as 'ask' | 'auto'
  if (curMode === mode) return
  if (mode === 'auto' && !canUseAutoApprove.value) {
    showToast('当前策略未开启「无需审批」权限')
    return
  }
  if (!activeSessionId.value) {
    draftTouched.value.approval_mode = true
    draftConfig.value.approval_mode = mode
  } else {
    await updateCurrentSessionField({ approval_mode: mode })
    if (sessionDetail.value?.approval_mode !== mode) return
  }
  if (mode === 'auto') {
    showToast('已切换为「无需审批」：写操作与写脚本将自动审计放行（安全红线仍生效）')
  } else {
    showToast('已切换为「请求授权」：写操作与写脚本将请求您的授权确认')
  }
}

async function loadHosts() {
  try {
    const res = await hostsApi.list()
    if (res.ok) {
      hosts.value = res.data || []
      syncDraftDefaults()
    }
  } catch {}
}

async function loadProvidersAndSettings() {
  try {
    const [sRes, pRes, uRes] = await Promise.all([
      aiApi.getSettings(),
      aiApi.listProviders(),
      aiApi.usage(),
    ])
    if (sRes.ok && sRes.data) {
      settings.value = sRes.data.settings
      canAddPersonal.value = sRes.data.can_add_personal
      canUseAutoApprove.value = sRes.data.can_use_auto_approve !== false
    }
    if (pRes.ok && pRes.data) {
      usableProviders.value = pRes.data.usable || []
      globalProviders.value = pRes.data.global || []
      personalProviders.value = pRes.data.personal || []
      allUsers.value = pRes.data.users || []
    }
    if (uRes.ok) usage.value = uRes.data
    syncDraftDefaults()
  } catch {}
}

async function loadSkills() {
  try {
    const res = await aiApi.listSkills()
    if (res.ok) {
      skills.value = res.data || []
      for (const sk of skills.value) {
        for (const sc of sk.scripts || []) {
          scriptEdits.value[sc.id] = {
            risk_level: sc.risk_level,
            subcommands: (sc.allowed_subcommands || []).join(','),
            timeout_secs: sc.timeout_secs || 60,
          }
        }
      }
    }
  } catch {}
}

async function loadSessions(autoSelect = false) {
  try {
    const res = await aiApi.listSessions(showArchived.value)
    if (res.ok) {
      sessions.value = res.data || []
      if (autoSelect && !activeSessionId.value && sessions.value.length > 0) {
        const saved = Number(localStorage.getItem('pve_ai_last_session') || 0)
        const found = sessions.value.find(s => s.id === saved) || sessions.value[0]
        if (found) await selectSession(found.id)
      }
    }
  } catch {}
}

let sessionReqSeq = 0
let outputReqSeq = 0

async function selectSession(id: number) {
  activeSessionId.value = id
  localStorage.setItem('pve_ai_last_session', String(id))
  if (mobileSessionsOpen.value) toggleSessionMenu(false)
  outputModal.value.open = false
  outputModal.value.data = null
  approvalModalOpen.value = false
  approvalModalActiveId.value = null
  seenPendingApprovalIds = new Set<number>()
  // 先清空旧会话本地状态，杜绝切换瞬间轮询拿旧会话 lastId 拉新会话导致消息混串
  sessionDetail.value = null
  messages.value = []
  sessionApprovals.value = []
  sessionRollouts.value = []
  chatErr.value = ''
  await fetchSessionDetail(id, false)
  if (pendingSessionApprovals.value.length > 0) {
    scrollToPendingApproval(false)
  } else {
    scrollToBottom()
  }
}

async function fetchSessionDetail(id: number, incremental: boolean) {
  const reqSeq = ++sessionReqSeq
  const lastId = incremental && messages.value.length > 0
    ? messages.value[messages.value.length - 1].id
    : 0
  try {
    const res = await aiApi.getSession(id, lastId)
    // 统一请求序号 + 会话 ID 校验：丢弃过期或跨会话响应，杜绝全量与增量交错乱序
    if (!res.ok || activeSessionId.value !== id || reqSeq !== sessionReqSeq) return
    sessionDetail.value = res.data.session
    const incoming = res.data.messages || []
    if (incremental && lastId > 0) {
      if (incoming.length > 0) {
        const byId = new Map<number, any>()
        for (const m of messages.value) byId.set(m.id, m)
        for (const m of incoming) byId.set(m.id, m)
        messages.value = Array.from(byId.values()).sort((a, b) => a.id - b.id)
        scrollToBottom()
      }
    } else {
      messages.value = [...incoming].sort((a, b) => a.id - b.id)
    }
    sessionApprovals.value = res.data.approvals || []
    sessionRollouts.value = res.data.rollouts || []

    // 同步侧边栏会话列表状态与标题
    const idx = sessions.value.findIndex(s => s.id === id)
    if (idx >= 0 && sessionDetail.value) {
      sessions.value[idx] = {
        ...sessions.value[idx],
        title: sessionDetail.value.title,
        status: sessionDetail.value.status,
        updated_at: sessionDetail.value.updated_at,
      }
    }
    ensurePolling()
  } catch {}
}

function ensurePolling() {
  const st = sessionDetail.value?.status
  const activeRollout = sessionRollouts.value.some(r =>
    ['running_canary', 'running_waves'].includes(r.status)
  )
  const activeApproval = sessionApprovals.value.some(a => a.status === 'approved')
  if (st === 'running' || activeRollout || activeApproval) {
    if (!pollTimer) {
      pollTimer = window.setInterval(async () => {
        if (pollInFlight) return
        pollInFlight = true
        try {
          if (activeSessionId.value) {
            await fetchSessionDetail(activeSessionId.value, true)
          }
          if (historyModalOpen.value) {
            await loadGlobalApprovalsAndRollouts()
          }
        } finally {
          pollInFlight = false
        }
      }, 1500)
    }
  } else if (pollTimer) {
    window.clearInterval(pollTimer)
    pollTimer = null
  }
}

function scrollToBottom() {
  nextTick(() => {
    if (chatBodyRef.value) {
      chatBodyRef.value.scrollTop = chatBodyRef.value.scrollHeight
    }
  })
}

async function createNewSession(opts?: {
  hostIds?: number[]
  scopeMode?: 'single' | 'multi' | 'all'
  vmid?: string
  title?: string
  initialPrompt?: string
}) {
  chatErr.value = ''
  const defaultHostId = draftConfig.value.bound_host_ids.length
    ? [...draftConfig.value.bound_host_ids]
    : (hosts.value[0]?.id ? [hosts.value[0].id] : [])
  const chosenProv =
    usableProviders.value.find(p => p.id === draftConfig.value.provider_id) || usableProviders.value[0]
  const chosenModel =
    (chosenProv && draftConfig.value.model_name && providerModelsList(chosenProv).includes(draftConfig.value.model_name))
      ? draftConfig.value.model_name
      : (chosenProv ? providerModelsList(chosenProv)[0] : undefined)
  const chosenIpMode =
    chosenProv?.scope === 'personal' && draftConfig.value.ip_mode === 'preserve'
      ? 'pseudonym'
      : draftConfig.value.ip_mode
  const chosenApprovalMode =
    canUseAutoApprove.value && draftConfig.value.approval_mode === 'auto' ? 'auto' : 'ask'

  const res = await aiApi.createSession({
    title: opts?.title || '新会话',
    provider_id: chosenProv?.id ?? null,
    model_name: chosenModel,
    scope_mode: opts?.scopeMode || draftConfig.value.scope_mode || (defaultHostId.length ? 'single' : 'all'),
    bound_host_ids: opts?.hostIds ?? defaultHostId,
    bound_vmid: opts?.vmid ?? draftConfig.value.bound_vmid ?? '',
    ip_mode: chosenIpMode,
    approval_mode: chosenApprovalMode,
    thinking_effort: draftConfig.value.thinking_effort || undefined,
    initial_prompt: opts?.initialPrompt,
  })
  if (!res.ok) {
    chatErr.value = res.error || '创建会话失败'
    return
  }
  if (res.warning) chatErr.value = res.warning
  await loadSessions(false)
  await selectSession(res.data.id)
}

async function updateCurrentSessionField(patch: Record<string, any>) {
  // 尚未创建会话时，直接更新草稿配置，发起对话时自动带入
  if (!activeSessionId.value) {
    if ('provider_id' in patch) draftConfig.value.provider_id = patch.provider_id
    if ('model_name' in patch) draftConfig.value.model_name = patch.model_name || ''
    if ('scope_mode' in patch) draftConfig.value.scope_mode = patch.scope_mode
    if ('bound_host_ids' in patch) {
      draftTouched.value.host = true
      draftConfig.value.bound_host_ids = patch.bound_host_ids || []
    }
    if ('bound_vmid' in patch) draftConfig.value.bound_vmid = patch.bound_vmid || ''
    if ('ip_mode' in patch) {
      draftTouched.value.ip_mode = true
      draftConfig.value.ip_mode = patch.ip_mode
    }
    if ('approval_mode' in patch) {
      draftTouched.value.approval_mode = true
      draftConfig.value.approval_mode = patch.approval_mode
    }
    if ('thinking_effort' in patch) draftConfig.value.thinking_effort = patch.thinking_effort || ''
    return
  }
  const res = await aiApi.updateSession(activeSessionId.value, patch)
  if (!res.ok) {
    chatErr.value = res.error || '更新失败'
    return
  }
  await fetchSessionDetail(activeSessionId.value, false)
  await loadSessions(false)
}

function toggleMultiHost(hostId: number) {
  const cur: number[] = [...(currentChatConfig.value.bound_host_ids || [])]
  const idx = cur.indexOf(hostId)
  if (idx >= 0) cur.splice(idx, 1)
  else cur.push(hostId)
  updateCurrentSessionField({ bound_host_ids: cur })
}

async function renameSession(s: any) {
  const next = await appPrompt('输入新的会话标题：', s.title)
  if (!next || !next.trim()) return
  await aiApi.updateSession(s.id, { title: next.trim() })
  await loadSessions(false)
  if (activeSessionId.value === s.id) await fetchSessionDetail(s.id, false)
}

async function archiveSession(s: any, archived: boolean) {
  await aiApi.updateSession(s.id, { archived })
  await loadSessions(false)
  if (activeSessionId.value === s.id && archived && !showArchived.value) {
    activeSessionId.value = null
    sessionDetail.value = null
    messages.value = []
  }
}

async function removeSession(s: any) {
  if (!(await appConfirm(`确定永久删除会话「${s.title}」及其全部记录？`))) return
  await aiApi.deleteSession(s.id)
  if (activeSessionId.value === s.id) {
    activeSessionId.value = null
    sessionDetail.value = null
    messages.value = []
  }
  await loadSessions(false)
}

async function sendChat(resume = false) {
  chatErr.value = ''
  const text = chatInput.value.trim()
  if (!resume && !text) return

  if (!activeSessionId.value) {
    await createNewSession({ initialPrompt: text })
    chatInput.value = ''
    return
  }

  sending.value = true
  try {
    const res = await aiApi.sendMessage(activeSessionId.value, resume ? undefined : text, resume)
    if (!res.ok) {
      chatErr.value = res.error || '发送失败'
    } else {
      if (!resume) chatInput.value = ''
      await fetchSessionDetail(activeSessionId.value, false)
      scrollToBottom()
    }
  } catch (e: any) {
    chatErr.value = e?.response?.data?.error || e?.message || '请求失败'
  } finally {
    sending.value = false
  }
}

async function stopCurrentSession() {
  if (!activeSessionId.value) return
  const res = await aiApi.stopSession(activeSessionId.value)
  if (res.ok) showToast(res.message || '已停止')
  await fetchSessionDetail(activeSessionId.value, false)
}

async function openToolOutput(outputId: number) {
  const reqSessionId = activeSessionId.value
  if (!reqSessionId) return
  const reqSeq = ++outputReqSeq
  outputModal.value = { open: true, loading: true, data: null, showRedacted: false }
  try {
    const res = await aiApi.getToolOutput(reqSessionId, outputId)
    if (activeSessionId.value !== reqSessionId || reqSeq !== outputReqSeq) return
    if (res.ok) outputModal.value.data = res.data
  } finally {
    if (reqSeq === outputReqSeq) outputModal.value.loading = false
  }
}

// Approvals & Rollouts
async function loadGlobalApprovalsAndRollouts() {
  try {
    const [aRes, rRes] = await Promise.all([aiApi.listApprovals(), aiApi.listRollouts()])
    if (aRes.ok) globalApprovals.value = aRes.data || []
    if (rRes.ok) globalRollouts.value = rRes.data || []
  } catch {}
}

async function handleApprovalDecision(approvalId: number, approve: boolean) {
  if (decidingId.value) return
  const wasModalOpen = approvalModalOpen.value
  const currentIds = pendingSessionApprovals.value.map(a => a.id)
  const curIdx = currentIds.indexOf(approvalId)
  const nextCandidateId =
    curIdx >= 0 ? (currentIds[curIdx + 1] ?? currentIds[curIdx - 1] ?? null) : null
  decidingId.value = approvalId
  try {
    const note = approvalNotes.value[approvalId] || ''
    const res = await aiApi.decideApproval(approvalId, approve, note)
    if (!res.ok) {
      appAlert(res.error || '审批处理失败')
    } else {
      showToast(approve ? '已批准并开始执行' : '已拒绝该提议')
      if (activeSessionId.value) await fetchSessionDetail(activeSessionId.value, false)
      await loadGlobalApprovalsAndRollouts()
      if (wasModalOpen) {
        const remaining = pendingSessionApprovals.value
        if (remaining.length === 0) {
          approvalModalOpen.value = false
          approvalModalActiveId.value = null
        } else if (nextCandidateId && remaining.some(a => a.id === nextCandidateId)) {
          approvalModalActiveId.value = nextCandidateId
        } else {
          approvalModalActiveId.value = remaining[0].id
        }
      }
    }
  } finally {
    decidingId.value = null
  }
}

async function handleAbortRollout(rolloutId: number) {
  if (!(await appConfirm(`确定中止多机金丝雀灰度 #${rolloutId}？已跳过的剩余主机将不再执行。`))) return
  const res = await aiApi.abortRollout(rolloutId)
  if (res.ok) {
    showToast('已中止滚动发布')
    if (activeSessionId.value) await fetchSessionDetail(activeSessionId.value, false)
    await loadGlobalApprovalsAndRollouts()
  } else {
    appAlert(res.error || '中止失败')
  }
}

// Provider Modal
function openProviderModal(scope: 'global' | 'personal', item?: any) {
  const form = emptyProviderForm(scope)
  let initModels: string[] = []
  if (item) {
    form.name = item.name
    form.protocol = item.protocol
    form.base_url = item.base_url
    form.api_key = ''
    form.model = item.model || ''
    initModels = providerModelsList(item)
    form.models = [...initModels]
    form.allow_private_net = !!item.allow_private_net
    form.supports_vision = !!item.supports_vision
    form.supports_tools = !!item.supports_tools
    form.max_context_tokens = item.max_context_tokens || 128000
    form.daily_token_limit = item.daily_token_limit || 0
    form.enabled = item.enabled !== false
    if (scope === 'global') {
      const gs = item.grants || []
      if (gs.some((g: any) => g.grant_type === 'all')) {
        form.grantMode = 'all'
      } else if (gs.some((g: any) => g.grant_type === 'user')) {
        form.grantMode = 'users'
        form.grantUsers = gs.filter((g: any) => g.grant_type === 'user').map((g: any) => Number(g.target_value))
      } else if (gs.some((g: any) => g.grant_type === 'role')) {
        form.grantMode = 'roles'
        form.grantRoles = gs.filter((g: any) => g.grant_type === 'role').map((g: any) => g.target_value)
      } else {
        form.grantMode = 'super_only'
      }
    }
  }
  providerModal.value = {
    open: true,
    scope,
    editId: item ? item.id : null,
    saving: false,
    testing: false,
    fetchingModels: false,
    fetchError: '',
    showKey: false,
    availableModels: [...initModels],
    modelSearch: '',
    manualModel: '',
    testResult: null,
    form,
  }
}

function closeProviderModal() {
  providerModal.value.open = false
  providerModal.value.form.api_key = ''
  providerModal.value.showKey = false
}

function applyProviderPreset(preset: 'openai' | 'anthropic' | 'openrouter' | 'deepseek' | 'ollama') {
  const f = providerModal.value.form
  if (preset === 'openai') {
    f.protocol = 'openai'
    f.base_url = 'https://api.openai.com/v1'
    if (!f.name.trim()) f.name = 'OpenAI'
  } else if (preset === 'anthropic') {
    f.protocol = 'anthropic'
    f.base_url = 'https://api.anthropic.com'
    if (!f.name.trim()) f.name = 'Anthropic Claude'
  } else if (preset === 'openrouter') {
    f.protocol = 'openai'
    f.base_url = 'https://openrouter.ai/api/v1'
    if (!f.name.trim()) f.name = 'OpenRouter'
  } else if (preset === 'deepseek') {
    f.protocol = 'openai'
    f.base_url = 'https://api.deepseek.com/v1'
    if (!f.name.trim()) f.name = 'DeepSeek'
  } else if (preset === 'ollama') {
    f.protocol = 'openai'
    f.base_url = 'http://127.0.0.1:11434/v1'
    f.allow_private_net = true
    if (!f.name.trim()) f.name = '内网 Ollama'
  }
}

async function fetchModelsInModal() {
  const m = providerModal.value
  m.fetchingModels = true
  m.fetchError = ''
  try {
    const payload: any = {
      protocol: m.form.protocol,
      base_url: m.form.base_url,
      allow_private_net: m.scope === 'global' ? !!m.form.allow_private_net : false,
    }
    if (m.editId) payload.provider_id = m.editId
    if (m.form.api_key.trim()) payload.api_key = m.form.api_key.trim()

    const res = await aiApi.fetchProviderModels(payload)
    if (!res.ok) {
      m.fetchError = res.error || '获取模型列表失败'
      return
    }
    const fetched: string[] = res.data?.models || []
    const prevSelected = new Set<string>(m.form.models || [])
    const merged = Array.from(new Set([...fetched, ...m.form.models]))
    m.availableModels = merged
    // 新增拉取默认全部勾选导入；编辑已有 Key 且之前未拉取全集时，把新拉取到的也默认全选，用户可自行取消不想导入的模型
    if (!m.editId || prevSelected.size === 0) {
      m.form.models = [...merged]
    } else {
      for (const id of fetched) prevSelected.add(id)
      m.form.models = merged.filter(id => prevSelected.has(id))
    }
    if (!m.form.model && m.form.models.length > 0) {
      m.form.model = m.form.models[0]
    }
    showToast(`已拉取 ${fetched.length} 个模型（默认全部勾选导入，可自行取消）`)
  } catch (e: any) {
    m.fetchError = e?.response?.data?.error || e?.message || '请求模型列表失败'
  } finally {
    m.fetchingModels = false
  }
}

function toggleModelSelection(modelId: string) {
  const list: string[] = providerModal.value.form.models
  const idx = list.indexOf(modelId)
  if (idx >= 0) {
    list.splice(idx, 1)
  } else {
    list.push(modelId)
  }
}

function selectAllFilteredModels() {
  const set = new Set<string>(providerModal.value.form.models)
  for (const id of filteredAvailableModels.value) set.add(id)
  providerModal.value.form.models = providerModal.value.availableModels.filter(id => set.has(id))
}

function clearFilteredModels() {
  const drop = new Set<string>(filteredAvailableModels.value)
  providerModal.value.form.models = providerModal.value.form.models.filter((id: string) => !drop.has(id))
}

function invertFilteredModels() {
  const cur = new Set<string>(providerModal.value.form.models)
  for (const id of filteredAvailableModels.value) {
    if (cur.has(id)) cur.delete(id)
    else cur.add(id)
  }
  providerModal.value.form.models = providerModal.value.availableModels.filter(id => cur.has(id))
}

function addManualModel() {
  const m = providerModal.value
  const id = m.manualModel.trim()
  if (!id) return
  if (!m.availableModels.includes(id)) {
    m.availableModels.unshift(id)
  }
  if (!m.form.models.includes(id)) {
    m.form.models.unshift(id)
  }
  m.manualModel = ''
}

function buildGrantsPayload(form: any) {
  if (form.grantMode === 'all') return [{ grant_type: 'all', target_value: '' }]
  if (form.grantMode === 'roles') {
    return (form.grantRoles || []).map((r: string) => ({ grant_type: 'role', target_value: r }))
  }
  if (form.grantMode === 'users') {
    return (form.grantUsers || []).map((uid: number) => ({ grant_type: 'user', target_value: String(uid) }))
  }
  return []
}

async function saveProvider() {
  const m = providerModal.value
  const selectedModels: string[] = (m.form.models || []).filter((x: string) => x && x.trim())
  if (selectedModels.length === 0) {
    m.fetchError = '请先点击「获取模型列表」并勾选，或手动添加至少一个模型 ID'
    return
  }
  const primaryModel = selectedModels.includes(m.form.model) ? m.form.model : selectedModels[0]
  m.saving = true
  try {
    const payload: any = {
      name: m.form.name,
      protocol: m.form.protocol,
      base_url: m.form.base_url,
      api_key: m.form.api_key,
      model: primaryModel,
      models: selectedModels,
      allow_private_net: m.scope === 'global' ? !!m.form.allow_private_net : false,
      supports_vision: !!m.form.supports_vision,
      supports_tools: !!m.form.supports_tools,
      max_context_tokens: Number(m.form.max_context_tokens) || 128000,
      daily_token_limit: Number(m.form.daily_token_limit) || 0,
      enabled: !!m.form.enabled,
    }
    if (m.scope === 'global') payload.grants = buildGrantsPayload(m.form)

    const res = m.scope === 'global'
      ? (m.editId ? await aiApi.updateGlobalProvider(m.editId, payload) : await aiApi.createGlobalProvider(payload))
      : (m.editId ? await aiApi.updatePersonalProvider(m.editId, payload) : await aiApi.createPersonalProvider(payload))

    if (!res.ok) {
      appAlert(res.error || '保存失败')
      return
    }
    closeProviderModal()
    showToast(`已保存并导入 ${selectedModels.length} 个模型`)
    await loadProvidersAndSettings()
  } finally {
    m.saving = false
  }
}

async function testProviderInModal() {
  const m = providerModal.value
  const probeModel = (m.form.models || [])[0] || m.form.model || ''
  if (!probeModel) {
    m.testResult = { ok: false, message: '请先获取并勾选至少一个模型（或手动添加模型 ID）后再测试' }
    return
  }
  m.testing = true
  m.testResult = null
  try {
    const payload: any = {
      protocol: m.form.protocol,
      base_url: m.form.base_url,
      model: probeModel,
      allow_private_net: m.scope === 'global' ? !!m.form.allow_private_net : false,
      supports_vision: !!m.form.supports_vision,
    }
    if (m.editId) {
      payload.provider_id = m.editId
    }
    if (m.form.api_key.trim()) {
      payload.api_key = m.form.api_key.trim()
    }
    const res = await aiApi.testProvider(payload)
    m.testResult = res.data || { ok: res.ok, message: res.error || '测试完成' }
    if (res.ok && res.data) {
      m.form.supports_tools = !!res.data.supports_tools
    }
  } finally {
    m.testing = false
  }
}

async function testExistingProvider(item: any) {
  showToast(`正在测试「${item.name}」连通性...`)
  const res = await aiApi.testProvider({ provider_id: item.id })
  if (res.ok) {
    showToast(`${item.name}：${res.data?.message || '连接成功'} (${res.data?.latency_ms || 0}ms)`)
    await loadProvidersAndSettings()
  } else {
    appAlert(`${item.name} 连接失败：${res.error || res.data?.message || '未知错误'}`)
  }
}

async function deleteProvider(scope: 'global' | 'personal', item: any) {
  if (!(await appConfirm(`确定删除模型「${item.name}」？`))) return
  const res = scope === 'global'
    ? await aiApi.deleteGlobalProvider(item.id)
    : await aiApi.deletePersonalProvider(item.id)
  if (res.ok) {
    showToast('模型已删除')
    await loadProvidersAndSettings()
  } else {
    appAlert(res.error || '删除失败')
  }
}

async function saveGlobalSettings() {
  const res = await aiApi.putSettings(settings.value)
  if (res.ok) showToast('AI 全局安全策略已保存')
  else appAlert(res.error || '保存失败')
}

// Skill ZIP Import & Classification
async function onSkillZipSelected(ev: Event) {
  const input = ev.target as HTMLInputElement
  const file = input.files?.[0]
  if (!file) return
  importingSkill.value = true
  skillErr.value = ''
  skillMsg.value = ''
  try {
    const buf = await file.arrayBuffer()
    const bytes = new Uint8Array(buf)
    let bin = ''
    for (let i = 0; i < bytes.length; i += 0x8000) {
      bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000))
    }
    const b64 = btoa(bin)
    const res = await aiApi.importSkillZip(file.name, b64)
    if (!res.ok) {
      skillErr.value = res.error || '导入失败'
    } else {
      skillMsg.value = res.message || '导入成功'
      await loadSkills()
    }
  } catch (e: any) {
    skillErr.value = e?.response?.data?.error || e?.message || '导入失败'
  } finally {
    importingSkill.value = false
    input.value = ''
  }
}

async function saveScriptClassification(sc: any) {
  const ed = scriptEdits.value[sc.id]
  if (!ed) return
  const subs = ed.subcommands
    .split(/[,，\s]+/)
    .map(s => s.trim())
    .filter(s => s.length > 0)
  const res = await aiApi.classifyScript(sc.id, {
    risk_level: ed.risk_level,
    allowed_subcommands: subs,
    timeout_secs: Number(ed.timeout_secs) || 60,
  })
  if (res.ok) {
    showToast(`脚本 ${sc.rel_path} 已保存定级并锁定 SHA-256`)
    await loadSkills()
  } else {
    appAlert(res.error || '保存失败')
  }
}

async function toggleSkillEnabled(sk: any) {
  const res = await aiApi.toggleSkill(sk.id, !sk.enabled)
  if (res.ok) await loadSkills()
}

async function removeSkill(sk: any) {
  if (!(await appConfirm(`确定删除 Skill「${sk.name}」？`))) return
  const res = await aiApi.deleteSkill(sk.id)
  if (res.ok) {
    showToast('Skill 已删除')
    await loadSkills()
  }
}

async function restoreBuiltinSkills() {
  if (!(await appConfirm('将恢复内置的 pve-high-density-ops 与 pve-api-timeout-opt 两个脱敏 Skill 及其默认安全定级，继续吗？'))) return
  const res = await aiApi.seedBuiltinSkills()
  if (res.ok) {
    skillMsg.value = res.message || '已恢复内置 Skill'
    await loadSkills()
  } else {
    skillErr.value = res.error || '恢复失败'
  }
}

function closeGithubModal() {
  ghModal.value.open = false
  ghModal.value.github_token = ''
  ghModal.value.error = ''
}

async function submitGitHubSkillImport() {
  ghModal.value.error = ''
  if (!ghModal.value.url.trim()) {
    ghModal.value.error = '请填写 GitHub 仓库或 Skill 子目录链接'
    return
  }
  ghModal.value.loading = true
  try {
    const res = await aiApi.importSkillGitHub({
      url: ghModal.value.url.trim(),
      git_ref: ghModal.value.git_ref.trim() || undefined,
      subpath: ghModal.value.subpath.trim() || undefined,
      github_token: ghModal.value.github_token.trim() || undefined,
    })
    if (!res.ok) {
      ghModal.value.error = res.error || '从 GitHub 导入失败'
      return
    }
    ghModal.value.open = false
    ghModal.value.url = ''
    ghModal.value.git_ref = ''
    ghModal.value.subpath = ''
    ghModal.value.github_token = ''
    skillMsg.value = res.message || '已从 GitHub 导入 Skill'
    skillErr.value = ''
    await loadSkills()
  } catch (e: any) {
    ghModal.value.error = e?.response?.data?.error || e?.message || '请求失败'
  } finally {
    ghModal.value.loading = false
  }
}

function statusBadgeText(st: string) {
  const m: Record<string, string> = {
    idle: '空闲',
    running: '思考/诊断中',
    waiting_approval: '待审批',
    interrupted: '已中断',
    archived: '已归档',
    pending: '待审批',
    approved: '已批准',
    rejected: '已拒绝',
    expired: '已过期',
    executed: '已执行',
    failed: '失败',
    running_canary: '金丝雀执行中',
    waiting_wave_approval: '待放行剩余主机',
    running_waves: '滚动执行中',
    paused_restart: '重启已暂停',
    paused_failure: '失败已熔断',
    completed: '已完成',
    aborted: '已中止',
    verifying: '健康探针校验中',
    passed: '探针通过',
    rolled_back: '已回滚',
    skipped: '已跳过',
  }
  return m[st] || st
}

function grantSummary(grants: any[]) {
  if (!grants || grants.length === 0) return '仅超级管理员'
  if (grants.some(g => g.grant_type === 'all')) return '全体成员'
  const roles = grants.filter(g => g.grant_type === 'role').map(g => g.target_value)
  const users = grants.filter(g => g.grant_type === 'user').map(g => {
    const u = allUsers.value.find(x => String(x.id) === String(g.target_value))
    return u ? u.username : `#${g.target_value}`
  })
  return [...roles.map(r => `角色:${r}`), ...users.map(u => `用户:${u}`)].join('、') || '仅超级管理员'
}

function skillDisplayTitle(name: string) {
  const titles: Record<string, string> = {
    'pve-api-timeout-opt': 'PVE 9 API 超时专项诊断与优化',
    'pve-high-density-ops': '高密度 PVE 9 全栈排障与调优',
  }
  return titles[name] || name
}

const scriptRiskOptions = [
  { value: 'unclassified', label: '未定级（不可执行）' },
  { value: 'readonly', label: '只读诊断脚本（直接执行）' },
  { value: 'mutating', label: '写操作脚本（审批 / 无需审批执行）' },
  { value: 'blocked', label: '禁止执行' },
]

function scriptRiskBadgeClass(level: string): string {
  if (level === 'readonly') return 'badge-green'
  if (level === 'mutating') return 'badge-blue'
  if (level === 'blocked') return 'badge-red'
  return 'badge-orange'
}

function scriptRiskBadgeText(level: string): string {
  if (level === 'readonly') return '只读可执行'
  if (level === 'mutating') return '写操作（需审批）'
  if (level === 'blocked') return '禁止执行'
  return '未定级'
}

function scriptDisplayHint(relPath: string) {
  const hints: Record<string, string> = {
    'scripts/diagnose_pve_api.py': '只读 API / QMP / 脏页与日志延迟诊断脚本，可安全供 AI 直接调用',
    'scripts/pve_high_density_diag.sh': '只读全栈体检脚本，默认仅放行 static / net / history / capture 四个低开销子命令',
    'scripts/apply_pve_api_opt.sh': '系统源码与参数调优写脚本（默认定级为写操作可执行，走审批卡或无需审批模式执行，执行前自动备份）',
  }
  return hints[relPath] || ''
}

onMounted(async () => {
  window.addEventListener('keydown', onGlobalKeydown)
  if (route.query.tab === 'approvals') historyModalOpen.value = true
  await Promise.all([loadHosts(), loadProvidersAndSettings(), loadSkills(), loadGlobalApprovalsAndRollouts()])

  // 支持从主机详情 / 告警 / 任务 / 扫描结果页一键跳入并自动开诊断会话
  const qHost = route.query.host_id ? Number(route.query.host_id) : null
  const qHostIds = String(route.query.host_ids || '').split(',').map(s => Number(s.trim())).filter(n => Number.isInteger(n) && n > 0)
  const qVmid = (route.query.vmid as string) || ''
  const qPrompt = (route.query.prompt as string) || ''
  const qTitle = (route.query.title as string) || ''
  if (qPrompt || qHost || qHostIds.length) {
    const hostIds = qHostIds.length ? qHostIds : (qHost ? [qHost] : undefined)
    await loadSessions(false)
    await createNewSession({
      hostIds,
      scopeMode: hostIds ? (hostIds.length > 1 ? 'multi' : 'single') : 'all',
      vmid: qVmid,
      title: qTitle || (qVmid ? `诊断 VM ${qVmid}` : '一键 AI 诊断'),
      initialPrompt: qPrompt || undefined,
    })
    router.replace({ path: '/ai', query: { tab: 'chat' } })
  } else {
    await loadSessions(true)
  }
})

onBeforeUnmount(() => {
  window.removeEventListener('keydown', onGlobalKeydown)
  ghModal.value.github_token = ''
  providerModal.value.form.api_key = ''
  if (pollTimer) {
    window.clearInterval(pollTimer)
    pollTimer = null
  }
})
</script>

<template>
  <div class="ai-page">
    <div class="ai-topbar">
      <span v-if="usage" class="ai-usage-pill" title="今日 Token 消耗">
        今日 {{ ((usage.total_tokens || 0) / 1000).toFixed(1) }}k tokens
        <template v-if="usage.daily_limit > 0"> / {{ (usage.daily_limit / 1000).toFixed(0) }}k</template>
      </span>
      <button class="ai-history-btn" @click="openHistoryModal">
        执行记录
        <span v-if="pendingApprovalsCount > 0" class="ai-pending-count" :aria-label="`${pendingApprovalsCount} 条待审批操作`">{{ pendingApprovalsCount }}</span>
      </button>
    </div>

    <div v-if="toastMsg" class="ai-toast">{{ toastMsg }}</div>

    <!-- ==================== TAB 1: 对话诊断 ==================== -->
    <div v-if="activeTab === 'chat'" class="ai-chat-shell">
      <!-- 移动端会话抽屉遮罩 -->
      <div v-if="mobileSessionsOpen" class="ai-drawer-mask" @click="toggleSessionMenu(false)"></div>

      <!-- 左侧持久化会话列表 -->
      <aside id="ai-session-list" class="ai-session-pane" :class="{ open: mobileSessionsOpen }" @keydown.esc="mobileSessionsOpen && toggleSessionMenu(false)">
        <div class="ai-session-head">
          <button ref="sessionMenuClose" type="button" class="btn btn-sm ai-mobile-sessions-btn" aria-label="关闭会话列表" @click="toggleSessionMenu(false)">关闭</button>
          <button class="btn btn-primary btn-sm" style="flex: 1;" @click="createNewSession()">+ 新建会话</button>
          <button class="btn btn-sm" :title="showArchived ? '隐藏已归档' : '显示已归档'" @click="showArchived = !showArchived; loadSessions(false)">
            {{ showArchived ? '隐归档' : '看归档' }}
          </button>
        </div>
        <div class="ai-session-list">
          <div v-if="sessions.length === 0" class="ai-empty-hint">暂无历史会话，点击上方新建</div>
          <div
            v-for="s in sessions"
            :key="s.id"
            class="ai-session-item"
            :class="{ active: activeSessionId === s.id }"
            @click="selectSession(s.id)"
          >
            <div class="ai-session-row1">
              <button type="button" class="ai-session-title" :aria-pressed="activeSessionId === s.id" @click.stop="selectSession(s.id)">{{ s.title }}</button>
              <span class="badge" :class="s.status === 'running' ? 'badge-blue' : s.status === 'waiting_approval' ? 'badge-orange' : s.status === 'interrupted' ? 'badge-red' : 'badge-gray'">
                {{ statusBadgeText(s.status) }}
              </span>
            </div>
            <div class="ai-session-row2">
              <span class="ai-session-sub">{{ s.model_name ? `${s.model_name} · ` : '' }}{{ s.scope_mode === 'all' ? '全部宿主机' : s.scope_mode === 'multi' ? `多机(${(s.bound_host_ids||[]).length})` : '单主机' }}<template v-if="s.bound_vmid"> · VM {{ s.bound_vmid }}</template></span>
              <div class="ai-session-ops" @click.stop>
                <button class="ai-icon-btn" title="重命名" @click="renameSession(s)">✎</button>
                <button class="ai-icon-btn" :title="s.status === 'archived' ? '恢复' : '归档'" @click="archiveSession(s, s.status !== 'archived')">
                  {{ s.status === 'archived' ? '↩' : '⊟' }}
                </button>
                <button class="ai-icon-btn danger" title="删除" @click="removeSession(s)">×</button>
              </div>
            </div>
          </div>
        </div>
      </aside>

      <!-- 右侧对话主区域 -->
      <section class="ai-chat-main">
        <!-- 上下文配置条（新建会话前与对话中均常驻展示，随时选模型与主机范围） -->
        <div class="ai-context-bar">
          <button ref="sessionMenuTrigger" class="btn btn-sm ai-mobile-sessions-btn" aria-controls="ai-session-list" :aria-expanded="mobileSessionsOpen" @click="toggleSessionMenu(true)">
            会话列表 ({{ sessions.length }})
          </button>

          <AppleSelect
            size="sm"
            class="ai-bar-select"
            :model-value="currentChatConfig.scope_mode"
            :options="scopeOptions"
            @update:model-value="(v: any) => updateCurrentSessionField({ scope_mode: v })"
          />

          <AppleSelect
            v-if="currentChatConfig.scope_mode === 'single'"
            size="sm"
            class="ai-bar-select"
            :model-value="(currentChatConfig.bound_host_ids || [])[0] ?? null"
            :options="hostOptions"
            placeholder="绑定宿主机"
            @update:model-value="(v: any) => updateCurrentSessionField({ bound_host_ids: [Number(v)] })"
          />

          <input
            class="ai-mini-input"
            placeholder="限定 VMID (可选)"
            :value="currentChatConfig.bound_vmid || ''"
            @change="updateCurrentSessionField({ bound_vmid: ($event.target as HTMLInputElement).value })"
          />

          <AppleSelect
            size="sm"
            class="ai-bar-select"
            :model-value="isCurrentByok && currentChatConfig.ip_mode === 'preserve' ? 'pseudonym' : currentChatConfig.ip_mode"
            :options="ipModeOptions"
            @update:model-value="(v: any) => updateCurrentSessionField({ ip_mode: v })"
          />
        </div>

        <!-- 多机模式主机多选条 -->
        <div v-if="currentChatConfig.scope_mode === 'multi'" class="ai-multi-host-bar">
          <span class="ai-bar-label">已选主机：</span>
          <button
            v-for="h in hosts"
            :key="h.id"
            class="ai-host-chip"
            :class="{ selected: (currentChatConfig.bound_host_ids || []).includes(h.id) }"
            @click="toggleMultiHost(h.id)"
          >
            {{ h.name }}
          </button>
        </div>

        <!-- QGA/截屏 30 分钟租户授权状态条 -->
        <div v-if="sessionDetail?.qga_auth" class="ai-qga-banner">
          <span>
            🔐 已开启租户限时授权：主机 #{{ sessionDetail.qga_auth.host_id }} · VM {{ sessionDetail.qga_auth.vmid }}
            （工单 {{ sessionDetail.qga_auth.ticket }} · 过期 {{ sessionDetail.qga_auth.expires_at }} UTC）
          </span>
          <button class="btn btn-sm btn-danger" @click="updateCurrentSessionField({ revoke_qga_auth: true })">立即撤销</button>
        </div>

        <!-- 顶部紧凑待授权提示条（仅在当前会话有待审批项时展示，不挤占底部输入框） -->
        <div v-if="pendingSessionApprovals.length > 0" class="ai-pending-banner" role="status" aria-live="polite">
          <div class="ai-pending-banner-main">
            <span class="ai-pending-dot" aria-hidden="true"></span>
            <span class="ai-pending-banner-text">
              <strong>待授权确认（{{ pendingSessionApprovals.length }} 项）：</strong>{{ pendingSessionApprovals[0].title }}
            </span>
          </div>
          <div class="ai-pending-banner-ops">
            <button type="button" class="ai-banner-btn" @click="scrollToPendingApproval(true)">定位卡片</button>
            <button type="button" class="ai-banner-btn primary" @click="openApprovalModal(pendingSessionApprovals[0].id)">弹窗审批</button>
          </div>
        </div>

        <!-- 其他会话存在待审批提示条 -->
        <div v-if="otherSessionsPendingCount > 0" class="ai-other-pending-bar" @click="openHistoryModal">
          <span>另有 {{ otherSessionsPendingCount }} 条其他会话的待审批操作</span>
          <span class="ai-other-pending-link">查看 ›</span>
        </div>

        <!-- 消息流 -->
        <div ref="chatBodyRef" class="ai-chat-body">
          <div v-if="!sessionDetail || messages.length === 0" class="ai-welcome">
            <div class="ai-welcome-title">PVE 运维 AI 助手</div>
            <p class="ai-welcome-sub">
              专注 Proxmox VE 宿主机与 VM 故障诊断、高密度调优、GRUB 救援、受控 QGA 排障与多机金丝雀灰度。
              所有密码、私钥、Token 均在 5 层安全网关内物理隔离，绝不传入模型；会话记录永久保留，关闭页面后可随时继续。
            </p>
            <div class="ai-quick-grid">
              <button
                v-for="qp in quickPrompts"
                :key="qp.label"
                class="ai-quick-card"
                @click="chatInput = qp.text; sendChat(false)"
              >
                <div class="ai-quick-title">{{ qp.label }}</div>
                <div class="ai-quick-desc">{{ qp.text }}</div>
              </button>
            </div>
          </div>

          <template v-for="m in messages" :key="m.id">
            <!-- 用户消息 -->
            <div v-if="m.role === 'user'" class="ai-msg-row user">
              <div class="ai-bubble user">{{ m.content }}</div>
            </div>

            <!-- 系统事件 -->
            <div v-else-if="m.role === 'system_event'" class="ai-sys-event">
              <span>{{ m.content }}</span>
            </div>

            <!-- 工具调用结果折叠卡 -->
            <div v-else-if="m.role === 'tool'" class="ai-tool-card">
              <div class="ai-tool-head" @click="expandedTools[m.id] = !expandedTools[m.id]">
                <span class="ai-tool-name">🔧 工具结果：{{ m.tool_name }}</span>
                <span class="ai-tool-toggle">{{ expandedTools[m.id] ? '收起' : '展开查看（已脱敏）' }}</span>
              </div>
              <div v-if="expandedTools[m.id]" class="ai-tool-body">
                <pre>{{ m.content }}</pre>
                <button v-if="m.tool_output_id" class="btn btn-sm" style="margin-top: 8px;" @click="openToolOutput(m.tool_output_id)">
                  查看完整诊断输出 (#{{ m.tool_output_id }})
                </button>
              </div>
            </div>

            <!-- 助手回复 -->
            <div v-else-if="m.role === 'assistant'" class="ai-msg-row assistant">
              <div class="ai-bubble assistant" :class="{ 'tools-only': !m.content && m.tool_calls && m.tool_calls.length }">
                <div v-if="m.content" class="ai-md" v-html="renderSafeMarkdown(m.content)"></div>
                <div v-if="m.tool_calls && m.tool_calls.length" class="ai-tc-pills">
                  <span v-for="tc in m.tool_calls" :key="tc.id" class="ai-tc-pill">
                    调用 {{ tc.name }}
                  </span>
                </div>
              </div>
            </div>
          </template>

          <!-- 流内待审批卡片（自然衔接在最新消息后，随消息流整体顺滑滚动） -->
          <div v-if="pendingSessionApprovals.length > 0" ref="pendingApprovalSectionRef" class="ai-pending-stream-group">
            <div
              v-for="ap in pendingSessionApprovals"
              :id="'ai-approval-card-' + ap.id"
              :key="'ap-pending-' + ap.id"
              class="ai-approval-card pending"
            >
              <div class="ai-approval-head">
                <div class="ai-approval-title-group">
                  <span class="badge" :class="ap.risk_level === 'high' ? 'badge-red' : 'badge-orange'">
                    {{ ap.risk_level === 'high' ? '高风险授权' : '写操作授权' }}
                  </span>
                  <strong class="ai-approval-title">#{{ ap.id }} {{ ap.title }}</strong>
                </div>
                <div class="ai-approval-head-right">
                  <span class="ai-muted">发起：{{ ap.requester_username }}</span>
                  <button type="button" class="btn btn-sm ai-approval-expand-btn" @click="openApprovalModal(ap.id)">
                    全屏查看/审批
                  </button>
                </div>
              </div>
              <div v-if="approvalTargetLabel(ap) || ap.kind" class="ai-approval-tags">
                <span v-if="approvalTargetLabel(ap)" class="ai-approval-chip">{{ approvalTargetLabel(ap) }}</span>
                <span v-if="ap.kind" class="ai-approval-chip">{{ approvalKindText(ap.kind) }}</span>
              </div>
              <div class="ai-approval-preview-wrap">
                <pre class="ai-approval-preview">{{ displayApprovalPreview(ap) }}</pre>
                <div v-if="isApprovalPreviewLong(ap.preview_text)" class="ai-preview-toggle-row">
                  <button type="button" class="ai-link-btn" @click="toggleApprovalPreview(ap.id)">
                    {{ expandedApprovalPreviews[ap.id] ? '收起预览' : '展开全部预览' }}
                  </button>
                </div>
              </div>
              <div v-if="ap.rollback_note" class="ai-approval-meta">回滚说明：{{ ap.rollback_note }}</div>
              <div class="ai-approval-actions">
                <input
                  v-model="approvalNotes[ap.id]"
                  class="ai-mini-input ai-approval-note-input"
                  placeholder="审批备注（可选）"
                />
                <div class="ai-approval-btn-pair">
                  <button
                    type="button"
                    class="btn btn-sm btn-danger ai-approval-action-btn"
                    :disabled="decidingId === ap.id"
                    @click="handleApprovalDecision(ap.id, false)"
                  >
                    拒绝
                  </button>
                  <button
                    type="button"
                    class="btn btn-sm btn-primary ai-approval-action-btn"
                    :disabled="decidingId === ap.id"
                    @click="handleApprovalDecision(ap.id, true)"
                  >
                    {{ decidingId === ap.id ? '处理中...' : '批准执行' }}
                  </button>
                </div>
              </div>
            </div>
          </div>

          <!-- 会话内已处理/执行中的审批卡 -->
          <div
            v-for="ap in sessionApprovals.filter(a => a.status !== 'pending').slice(0, 6)"
            :key="'ap-done-' + ap.id"
            class="ai-approval-card done"
          >
            <div class="ai-approval-head">
              <div>
                <span class="badge" :class="ap.status === 'executed' ? 'badge-green' : ap.status === 'approved' ? 'badge-blue' : ap.status === 'failed' || ap.status === 'rejected' ? 'badge-red' : 'badge-gray'">
                  {{ ap.status === 'approved' ? '后台执行中...' : statusBadgeText(ap.status) }}
                </span>
                <strong style="margin-left: 8px;">#{{ ap.id }} {{ ap.title }}</strong>
              </div>
              <span class="ai-muted">{{ ap.decision_note || '' }}</span>
            </div>
            <div v-if="ap.result_text" class="ai-approval-meta">{{ ap.result_text }}</div>
          </div>

          <!-- 内联多机金丝雀灰度进度卡 -->
          <div v-for="ro in sessionRollouts" :key="'ro-' + ro.id" class="ai-rollout-card">
            <div class="ai-approval-head">
              <div>
                <strong>多机金丝雀灰度 #{{ ro.id }} · {{ ro.action_kind }}</strong>
                <span class="badge badge-blue" style="margin-left: 8px;">{{ statusBadgeText(ro.status) }}</span>
              </div>
              <button
                v-if="['running_canary', 'waiting_wave_approval', 'running_waves', 'paused_restart', 'paused_failure'].includes(ro.status)"
                class="btn btn-sm btn-danger"
                @click="handleAbortRollout(ro.id)"
              >
                中止滚动
              </button>
            </div>
            <div class="ai-rollout-grid">
              <div v-for="it in ro.items" :key="it.id" class="ai-rollout-item">
                <div class="ai-rollout-host">
                  {{ it.host_name }}
                  <span v-if="it.is_canary" class="badge badge-orange">金丝雀</span>
                </div>
                <span class="badge" :class="it.status === 'passed' ? 'badge-green' : it.status === 'failed' ? 'badge-red' : 'badge-gray'">
                  {{ statusBadgeText(it.status) }}
                </span>
              </div>
            </div>
            <div v-if="ro.last_error" class="ai-err-inline">{{ ro.last_error }}</div>
          </div>

          <!-- 运行中 / 已中断提示 -->
          <div v-if="sessionDetail?.status === 'running'" class="ai-running-bar">
            <span class="ai-pulse"></span> AI 正在后台分析并执行受控诊断工具...（切走或锁屏不会中断，回来自动续看）
          </div>
          <div v-if="sessionDetail?.status === 'interrupted'" class="ai-interrupted-bar">
            <span>会话上次执行被中断（{{ sessionDetail.last_error || '已暂停' }}）</span>
            <button class="btn btn-sm btn-primary" @click="sendChat(true)">继续恢复</button>
          </div>
        </div>

        <div v-if="chatErr" class="ai-err-bar ai-chat-err-bar">{{ chatErr }}</div>

        <!-- 权限模式切换条（请求授权 / 无需审批，常驻可见）+ 底部输入栏 -->
        <div class="ai-composer-wrap">
          <div class="ai-perm-bar">
            <div class="ai-perm-segment" role="group" aria-label="执行权限模式">
              <button
                type="button"
                class="ai-perm-btn"
                :class="{ active: (currentChatConfig.approval_mode || 'ask') === 'ask' }"
                @click="setApprovalMode('ask')"
              >
                🔒 请求授权
              </button>
              <button
                type="button"
                class="ai-perm-btn auto"
                :class="{ active: currentChatConfig.approval_mode === 'auto' }"
                :disabled="!canUseAutoApprove"
                :title="canUseAutoApprove ? '写操作/写脚本/QGA 自动审计放行，高危拦截与脱敏红线仍强制生效' : '全局策略已禁止无需审批模式'"
                @click="setApprovalMode('auto')"
              >
                ⚡ 无需审批
              </button>
            </div>
            <span class="ai-perm-hint" :class="{ warn: currentChatConfig.approval_mode === 'auto' }">
              {{ currentChatConfig.approval_mode === 'auto' ? '写操作/写脚本/QGA 自动审计放行（安全红线仍生效）' : '写操作与写脚本将在对话流与顶部提示中请求确认' }}
            </span>
            <div class="ai-perm-models">
              <AppleSelect
                v-if="usableProviders.length > 0"
                size="sm"
                class="ai-bar-select ai-model-select"
                :model-value="selectedSessionModelKey"
                :options="modelOptions"
                placeholder="选择 AI 模型"
                :menu-min-width="300"
                @update:model-value="onSessionModelChange"
              />
              <AppleSelect
                v-if="usableProviders.length > 0"
                size="sm"
                class="ai-bar-select"
                :model-value="currentChatConfig.thinking_effort || ''"
                :options="effortOptions"
                :menu-min-width="220"
                @update:model-value="(v: any) => updateCurrentSessionField({ thinking_effort: v })"
              />
              <button v-else class="btn btn-primary btn-sm" @click="switchTab('models')">
                + 先配置 AI 模型
              </button>
            </div>
          </div>
          <div class="ai-composer">
            <textarea
              v-model="chatInput"
              rows="2"
              placeholder="描述宿主机或 VM 问题… Ctrl+Enter 发送"
              @keydown.meta.enter.prevent="sendChat(false)"
              @keydown.ctrl.enter.prevent="sendChat(false)"
            ></textarea>
            <div class="ai-composer-btns">
              <button
                v-if="sessionDetail?.status === 'running'"
                class="btn btn-danger"
                @click="stopCurrentSession"
              >
                停止
              </button>
              <button
                v-else
                class="btn btn-primary"
                :disabled="sending || !chatInput.trim()"
                @click="sendChat(false)"
              >
                {{ sending ? '发送中...' : '发送' }}
              </button>
            </div>
          </div>
        </div>
      </section>
    </div>

    <!-- ==================== TAB 2: 模型与授权 ==================== -->
    <div v-else-if="activeTab === 'models'" class="ai-section-stack">
      <!-- 个人自带 AI（BYOK） -->
      <div class="card">
        <div class="card-header">
          <div>
            <h3>我的个人 AI 密钥与模型（BYOK）</h3>
            <div class="ai-muted">支持添加多个不同站点的 API Key（官方或公网 HTTPS 中转站），每个 Key 可拉取并勾选导入多个模型；密钥经 AES-GCM 加密仅本人可用</div>
          </div>
          <button v-if="canAddPersonal" class="btn btn-primary btn-sm" @click="openProviderModal('personal')">+ 添加个人 AI Key</button>
        </div>
        <div v-if="!canAddPersonal" class="ai-empty-hint">超级管理员当前已关闭个人自带 AI，请使用已授权的共享模型。</div>
        <div v-else-if="personalProviders.length === 0" class="ai-empty-hint">尚未添加个人 AI Key，点击上方按钮添加并导入模型</div>
        <div v-else class="ai-card-grid">
          <div v-for="p in personalProviders" :key="p.id" class="ai-provider-card">
            <div class="ai-provider-top">
              <strong>{{ p.name }}</strong>
              <span class="badge badge-blue">{{ p.protocol }}</span>
            </div>
            <div class="ai-muted">Key {{ p.api_key_hint }} · 已导入 {{ providerModelsList(p).length }} 个模型</div>
            <div class="ai-muted" style="word-break: break-all;">{{ p.base_url }}</div>
            <div class="ai-model-chips">
              <span v-for="m in providerModelsList(p).slice(0, 4)" :key="m" class="ai-model-chip">{{ m }}</span>
              <span v-if="providerModelsList(p).length > 4" class="ai-model-chip more">+{{ providerModelsList(p).length - 4 }} 更多</span>
            </div>
            <div class="ai-provider-tags">
              <span class="badge badge-gray">{{ p.supports_tools ? '原生工具调用' : '顾问模式' }}</span>
              <span v-if="p.supports_vision" class="badge badge-gray">视觉</span>
            </div>
            <div class="ai-provider-ops">
              <button class="btn btn-sm" @click="testExistingProvider(p)">测试</button>
              <button class="btn btn-sm" @click="openProviderModal('personal', p)">管理模型 / 编辑</button>
              <button class="btn btn-sm btn-danger" @click="deleteProvider('personal', p)">删除</button>
            </div>
          </div>
        </div>
      </div>

      <!-- 共享模型（超级管理员专属管理，其他成员展示已获授权列表） -->
      <div class="card">
        <div class="card-header">
          <div>
            <h3>{{ isSuperAdmin ? '共享 AI 密钥与成员授权（超级管理员）' : '已获授权的共享 AI 模型' }}</h3>
            <div class="ai-muted">支持添加多个共享 Key（Anthropic / OpenAI 兼容 / 第三方中转站 / 内网 Ollama/vLLM），统一拉取模型并按角色或成员授权</div>
          </div>
          <button v-if="isSuperAdmin" class="btn btn-primary btn-sm" @click="openProviderModal('global')">+ 添加共享 AI Key</button>
        </div>
        <div v-if="(isSuperAdmin ? globalProviders : usableProviders.filter(p => p.scope === 'global')).length === 0" class="ai-empty-hint">
          暂无共享 AI Key
        </div>
        <div v-else class="ai-card-grid">
          <div
            v-for="p in (isSuperAdmin ? globalProviders : usableProviders.filter(p => p.scope === 'global'))"
            :key="p.id"
            class="ai-provider-card"
          >
            <div class="ai-provider-top">
              <strong>{{ p.name }}</strong>
              <span class="badge" :class="p.enabled ? 'badge-green' : 'badge-gray'">{{ p.enabled ? '已启用' : '停用' }}</span>
            </div>
            <div class="ai-muted">{{ p.protocol }} · Key {{ p.api_key_hint }} · 已导入 {{ providerModelsList(p).length }} 个模型</div>
            <div class="ai-muted" style="word-break: break-all;">{{ p.base_url }}</div>
            <div class="ai-model-chips">
              <span v-for="m in providerModelsList(p).slice(0, 4)" :key="m" class="ai-model-chip">{{ m }}</span>
              <span v-if="providerModelsList(p).length > 4" class="ai-model-chip more">+{{ providerModelsList(p).length - 4 }} 更多</span>
            </div>
            <div class="ai-provider-tags">
              <span class="badge badge-blue">授权：{{ isSuperAdmin ? grantSummary(p.grants) : '已授权' }}</span>
              <span v-if="p.allow_private_net" class="badge badge-green">内网自建</span>
              <span v-if="p.supports_vision" class="badge badge-gray">视觉/截屏</span>
            </div>
            <div v-if="isSuperAdmin" class="ai-provider-ops">
              <button class="btn btn-sm" @click="testExistingProvider(p)">测试</button>
              <button class="btn btn-sm" @click="openProviderModal('global', p)">管理模型 / 授权</button>
              <button class="btn btn-sm btn-danger" @click="deleteProvider('global', p)">删除</button>
            </div>
          </div>
        </div>
      </div>

      <!-- 全局安全与限额策略（super_admin） -->
      <div v-if="isSuperAdmin" class="card">
        <div class="card-header">
          <div>
            <h3>AI 全局安全与限额策略（超级管理员）</h3>
            <div class="ai-muted">控制成员自带 Key 边界、默认脱敏与审批策略以及单轮/单会话执行配额</div>
          </div>
          <button class="btn btn-primary btn-sm" @click="saveGlobalSettings">保存策略</button>
        </div>
        <div class="ai-settings-grid">
          <label class="ai-field">
            <span>运维员/成员自带 Key（BYOK）策略</span>
            <AppleSelect v-model="settings.byok_policy" :options="[
              { value: 'allow_any_public', label: '允许任意公网 HTTPS 第三方 API 网站', desc: '默认，带 SSRF 防护' },
              { value: 'official_only', label: '仅允许主流官方 API 域名' },
              { value: 'disabled', label: '禁止个人自带 Key', desc: '仅用超级管理员授权模型' },
            ]" />
          </label>
          <label class="ai-field">
            <span>默认 AI 模型</span>
            <AppleSelect v-model="settings.default_model_key" :options="[{ value: '', label: '自动（第一个可用 Key 的首个模型）' }, ...modelOptions]" :menu-min-width="300" />
            <small class="ai-field-hint">新会话、滥用检测「AI 诊断」使用；不可用时回退到第一个模型</small>
          </label>
          <label class="ai-field">
            <span>默认 IP 脱敏模式</span>
            <AppleSelect v-model="settings.default_ip_mode" :options="[
              { value: 'pseudonym', label: '可逆网段保形假名化（推荐）', desc: '198.18.x.y' },
              { value: 'redact', label: '不可逆全打码', desc: '[REDACTED_IP]' },
              { value: 'preserve', label: '原样保留', desc: '仅推荐内网自建模型' },
            ]" />
          </label>
          <label class="ai-field">
            <span>新会话默认执行权限</span>
            <AppleSelect v-model="settings.default_approval_mode" :options="[
              { value: 'ask', label: '🔒 请求授权', desc: '默认，在对话内弹确认卡' },
              { value: 'auto', label: '⚡ 无需审批', desc: '写操作自动审计放行', disabled: !settings.allow_auto_approve },
            ]" />
          </label>
          <label class="ai-field">
            <span>每用户每日 Token 上限（0 = 不限）</span>
            <input v-model.number="settings.default_daily_token_limit" type="number" min="0" class="input" />
          </label>
          <label class="ai-field">
            <span>单轮最大工具调用步数（0 = 不限）</span>
            <input v-model.number="settings.max_steps_per_turn" type="number" min="0" max="60" class="input" />
          </label>
          <label class="ai-field">
            <span>单会话最大 SSH 诊断次数（0 = 不限）</span>
            <input v-model.number="settings.max_ssh_per_session" type="number" min="0" max="500" class="input" />
          </label>
          <div class="ai-checks-col">
            <label class="ai-check">
              <input v-model="settings.allow_auto_approve" type="checkbox" />
              <span>允许成员在会话中切换「无需审批」模式（仍保留安全红线与完整审计）</span>
            </label>
            <label class="ai-check">
              <input v-model="settings.operator_can_approve" type="checkbox" />
              <span>允许运维员（operator）自行审批其发起的写操作/QGA/灰度卡片</span>
            </label>
            <label class="ai-check">
              <input v-model="settings.tenant_tools_local_only" type="checkbox" />
              <span>合规严格模式：仅允许内网自建模型使用 QGA 与 VGA 截屏</span>
            </label>
          </div>
        </div>
      </div>
    </div>

    <!-- ==================== TAB 4: PVE Skill 管理 ==================== -->
    <div v-else-if="activeTab === 'skills'" class="ai-section-stack">
      <div class="card">
        <div class="card-header">
          <div>
            <h3>已安装的 PVE 运维 Skill</h3>
            <div class="ai-muted">
              支持从 GitHub 下载或上传标准 <code>SKILL.md + references/ + scripts/</code> ZIP 包，下载后可随时启用或停用。
              新导入脚本默认「未定级不可执行」，审核定级为只读或写操作并锁定 SHA-256 后即可供 AI 调用。
            </div>
          </div>
          <div class="card-header-actions">
            <button class="btn btn-sm" @click="restoreBuiltinSkills">恢复默认内置 Skill</button>
            <button class="btn btn-sm" @click="ghModal.open = true; ghModal.error = ''">从 GitHub 导入</button>
            <label class="btn btn-primary btn-sm" style="cursor: pointer;">
              {{ importingSkill ? '导入中...' : '+ 上传 Skill ZIP' }}
              <input type="file" accept=".zip" style="display: none;" :disabled="importingSkill" @change="onSkillZipSelected" />
            </label>
          </div>
        </div>
        <div v-if="skillMsg" class="ai-ok-bar">{{ skillMsg }}</div>
        <div v-if="skillErr" class="ai-err-bar">{{ skillErr }}</div>

        <div v-if="skills.length === 0" class="ai-empty-hint">
          尚未导入任何 Skill。请点击上方「恢复默认内置 Skill」或上传 Skill ZIP 包。
        </div>

        <div v-for="sk in skills" :key="sk.id" class="ai-skill-card">
          <div class="ai-skill-head">
            <div class="ai-skill-info">
              <div class="ai-skill-title-row">
                <strong class="ai-skill-title">{{ skillDisplayTitle(sk.name) }}</strong>
                <span class="badge" :class="sk.enabled ? 'badge-green' : 'badge-gray'">
                  {{ sk.enabled ? '已启用' : '已停用' }}
                </span>
              </div>
              <div class="ai-skill-meta-line">
                <code v-if="skillDisplayTitle(sk.name) !== sk.name" class="ai-skill-slug">{{ sk.name }}</code>
                <span>{{ sk.file_count }} 个文件</span>
                <span>·</span>
                <span>版本 {{ sk.version_hash.slice(0, 10) }}</span>
              </div>
            </div>
            <div class="ai-skill-ops">
              <button class="btn btn-sm" @click="toggleSkillEnabled(sk)">{{ sk.enabled ? '停用' : '启用' }}</button>
              <button class="btn btn-sm btn-danger" @click="removeSkill(sk)">删除</button>
            </div>
          </div>

          <p class="ai-skill-desc">{{ sk.description }}</p>

          <div v-if="sk.scripts && sk.scripts.length" class="ai-script-list">
            <div class="ai-bar-label">包含脚本（按 SHA-256 锁定安全定级）</div>
            <div v-for="sc in sk.scripts" :key="sc.id" class="ai-script-row">
              <div class="ai-script-head">
                <div class="ai-script-top">
                  <div class="ai-script-meta">
                    <code class="ai-script-path">{{ sc.rel_path }}</code>
                    <span class="badge badge-gray no-dot">{{ sc.interpreter }}</span>
                    <span class="badge" :class="scriptRiskBadgeClass(sc.risk_level)">
                      {{ scriptRiskBadgeText(sc.risk_level) }}
                    </span>
                  </div>
                  <span class="ai-script-hash">SHA-256：{{ sc.sha256.slice(0, 12) }}</span>
                </div>
                <div v-if="scriptDisplayHint(sc.rel_path)" class="ai-script-hint">{{ scriptDisplayHint(sc.rel_path) }}</div>
              </div>
              <div v-if="isAdmin && scriptEdits[sc.id]" class="ai-script-form">
                <label class="ai-field ai-script-field-risk">
                  <span>执行权限级别</span>
                  <AppleSelect v-model="scriptEdits[sc.id].risk_level" :options="scriptRiskOptions" />
                </label>
                <label class="ai-field ai-script-field-sub">
                  <span>允许子命令（逗号分隔，无参留空）</span>
                  <input
                    v-model="scriptEdits[sc.id].subcommands"
                    class="input"
                    placeholder="如 static,net,history（无参留空）"
                  />
                </label>
                <label class="ai-field ai-script-field-tmo">
                  <span>超时（秒）</span>
                  <input
                    v-model.number="scriptEdits[sc.id].timeout_secs"
                    type="number"
                    min="10"
                    max="300"
                    class="input"
                  />
                </label>
                <div class="ai-script-save-wrap">
                  <button class="btn btn-sm btn-primary ai-script-save-btn" @click="saveScriptClassification(sc)">保存定级</button>
                </div>
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>

    <!-- ==================== 全局执行与灰度记录弹层 ==================== -->
    <div v-if="historyModalOpen" class="modal-overlay ai-history-overlay" @click.self="historyModalOpen = false">
      <div class="modal ai-history-modal">
        <div class="modal-header ai-history-header">
          <h3>授权执行与多机灰度记录</h3>
          <div style="display: flex; gap: 8px; align-items: center;">
            <button class="btn btn-sm" @click="loadGlobalApprovalsAndRollouts">刷新</button>
            <button class="modal-close" @click="historyModalOpen = false">×</button>
          </div>
        </div>
        <div class="modal-body ai-history-body">
          <div>
            <div class="ai-bar-label" style="margin-bottom: 8px;">写操作与租户授权记录</div>
            <div v-if="globalApprovals.length === 0" class="ai-empty-hint">暂无授权或执行记录</div>
            <div v-for="ap in globalApprovals" :key="ap.id" class="ai-approval-card" :class="ap.status === 'pending' ? 'pending' : 'done'" style="margin-bottom: 10px;">
              <div class="ai-approval-head">
                <div class="ai-approval-title-group">
                  <span class="badge" :class="ap.status === 'pending' ? 'badge-orange' : ap.status === 'executed' ? 'badge-green' : ap.status === 'failed' || ap.status === 'rejected' ? 'badge-red' : 'badge-gray'">
                    {{ statusBadgeText(ap.status) }}
                  </span>
                  <strong class="ai-approval-title">#{{ ap.id }} {{ ap.title }}</strong>
                </div>
                <div class="ai-approval-head-right">
                  <span class="ai-muted">发起：{{ ap.requester_username }} · {{ formatTime(ap.created_at) }}</span>
                  <button
                    v-if="ap.session_id"
                    class="btn btn-sm"
                    @click="historyModalOpen = false; switchTab('chat'); selectSession(ap.session_id)"
                  >
                    进入会话
                  </button>
                </div>
              </div>
              <div class="ai-approval-preview-wrap">
                <pre class="ai-approval-preview">{{ displayApprovalPreview(ap) }}</pre>
                <div v-if="isApprovalPreviewLong(ap.preview_text)" class="ai-preview-toggle-row">
                  <button type="button" class="ai-link-btn" @click="toggleApprovalPreview(ap.id)">
                    {{ expandedApprovalPreviews[ap.id] ? '收起预览' : '展开全部预览' }}
                  </button>
                </div>
              </div>
              <div class="ai-approval-meta">
                回滚说明：{{ ap.rollback_note }}
                <template v-if="ap.result_text"> · 结果：{{ ap.result_text }}</template>
              </div>
              <div v-if="ap.status === 'pending'" class="ai-approval-actions">
                <input v-model="approvalNotes[ap.id]" class="ai-mini-input ai-approval-note-input" placeholder="审批备注（可选）" />
                <div class="ai-approval-btn-pair">
                  <button type="button" class="btn btn-sm btn-danger ai-approval-action-btn" :disabled="decidingId === ap.id" @click="handleApprovalDecision(ap.id, false)">拒绝</button>
                  <button type="button" class="btn btn-sm btn-primary ai-approval-action-btn" :disabled="decidingId === ap.id" @click="handleApprovalDecision(ap.id, true)">
                    {{ decidingId === ap.id ? '处理中...' : '批准执行' }}
                  </button>
                </div>
              </div>
            </div>
          </div>

          <div>
            <div class="ai-bar-label" style="margin-bottom: 8px;">多机金丝雀灰度发布</div>
            <div v-if="globalRollouts.length === 0" class="ai-empty-hint">暂无多机灰度发布记录</div>
            <div v-for="ro in globalRollouts" :key="ro.id" class="ai-rollout-card" style="margin-bottom: 10px;">
              <div class="ai-approval-head">
                <div>
                  <strong>灰度 #{{ ro.id }} · {{ ro.action_kind }}</strong>
                  <span class="badge badge-blue" style="margin-left: 8px;">{{ statusBadgeText(ro.status) }}</span>
                </div>
                <button
                  v-if="['running_canary', 'waiting_wave_approval', 'running_waves', 'paused_restart', 'paused_failure'].includes(ro.status)"
                  class="btn btn-sm btn-danger"
                  @click="handleAbortRollout(ro.id)"
                >
                  中止滚动
                </button>
              </div>
              <div class="ai-rollout-grid">
                <div v-for="it in ro.items" :key="it.id" class="ai-rollout-item">
                  <div>
                    <strong>{{ it.host_name }}</strong>
                    <span v-if="it.is_canary" class="badge badge-orange" style="margin-left: 6px;">金丝雀</span>
                    <div v-if="it.error" class="ai-err-inline">{{ it.error }}</div>
                  </div>
                  <span class="badge" :class="it.status === 'passed' ? 'badge-green' : it.status === 'failed' ? 'badge-red' : 'badge-gray'">
                    {{ statusBadgeText(it.status) }}
                  </span>
                </div>
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>

    <!-- ==================== 从 GitHub 导入 Skill 弹层 ==================== -->
    <div v-if="ghModal.open" class="modal-overlay">
      <div class="modal" style="max-width: 520px;">
        <div class="modal-header">
          <h3>从 GitHub 导入 Skill</h3>
          <button class="modal-close" @click="closeGithubModal">×</button>
        </div>
        <div class="modal-body" style="display: flex; flex-direction: column; gap: 12px;">
          <div class="ai-muted">
            仅从 <code>codeload.github.com</code> 下载并经防路径穿越/禁软链校验；导入后的脚本一律默认为「未定级不可执行」，需您审核后手动定级。
          </div>
          <label class="ai-field">
            <span>GitHub 仓库或子目录链接</span>
            <input
              v-model="ghModal.url"
              class="input"
              placeholder="如 https://github.com/owner/repo 或 .../tree/main/skills/my-skill"
            />
          </label>
          <div class="ai-form-grid-2">
            <label class="ai-field">
              <span>分支或 Tag（可选）</span>
              <input v-model="ghModal.git_ref" class="input" placeholder="留空自动尝试 main/master" />
            </label>
            <label class="ai-field">
              <span>Skill 子目录（可选）</span>
              <input v-model="ghModal.subpath" class="input" placeholder="如 skills/pve-ops" />
            </label>
          </div>
          <label class="ai-field">
            <span>私有仓库 GitHub Token（可选，仅本次下载使用不落盘）</span>
            <input v-model="ghModal.github_token" type="password" class="input" autocomplete="new-password" placeholder="ghp_... / github_pat_..." />
          </label>
          <div v-if="ghModal.error" class="ai-err-bar">{{ ghModal.error }}</div>
        </div>
        <div class="modal-footer">
          <button class="btn" @click="closeGithubModal">取消</button>
          <button class="btn btn-primary" :disabled="ghModal.loading" @click="submitGitHubSkillImport">
            {{ ghModal.loading ? '下载并校验中...' : '下载并导入' }}
          </button>
        </div>
      </div>
    </div>

    <!-- ==================== 完整工具输出查看弹层 ==================== -->
    <div v-if="outputModal.open" class="modal-overlay" @click.self="outputModal.open = false">
      <div class="modal" style="max-width: 820px;">
        <div class="modal-header">
          <h3>诊断输出详情 #{{ outputModal.data?.id }}</h3>
          <button class="modal-close" @click="outputModal.open = false">×</button>
        </div>
        <div class="modal-body">
          <div v-if="outputModal.loading" class="ai-empty-hint">加载中...</div>
          <template v-else-if="outputModal.data">
            <div style="display: flex; gap: 8px; margin-bottom: 10px;">
              <button class="btn btn-sm" :class="{ 'btn-primary': !outputModal.showRedacted }" @click="outputModal.showRedacted = false">
                展示视图（已还原 IP）
              </button>
              <button class="btn btn-sm" :class="{ 'btn-primary': outputModal.showRedacted }" @click="outputModal.showRedacted = true">
                入模原文（验证脱敏/假名）
              </button>
            </div>
            <pre class="ai-output-pre">{{ outputModal.showRedacted ? outputModal.data.content_redacted : outputModal.data.content_display }}</pre>
          </template>
        </div>
      </div>
    </div>

    <!-- ==================== 添加/编辑 AI Key 与模型导入弹层 ==================== -->
    <div v-if="providerModal.open" class="modal-overlay ai-modal-overlay">
      <div class="modal ai-provider-modal">
        <div class="modal-header ai-pm-header">
          <div>
            <h3 style="margin: 0; font-size: 17px;">
              {{ providerModal.editId ? '管理' : '添加' }}{{ providerModal.scope === 'global' ? '共享 AI Key 与模型' : '个人 AI Key 与模型 (BYOK)' }}
            </h3>
            <div class="ai-muted" style="margin-top: 2px;">可添加多个不同站点 Key；拉取模型列表后默认全选导入，在会话顶部随时切换</div>
          </div>
          <button class="modal-close" @click="closeProviderModal">×</button>
        </div>

        <div class="modal-body ai-pm-body">
          <!-- 分组 1：接口与密钥 -->
          <div class="ai-pm-section">
            <div class="ai-pm-section-title">1. 接口与密钥配置</div>
            <div class="ai-preset-row">
              <span class="ai-muted">快速填充：</span>
              <button type="button" class="ai-preset-chip" @click="applyProviderPreset('openai')">OpenAI</button>
              <button type="button" class="ai-preset-chip" @click="applyProviderPreset('anthropic')">Anthropic</button>
              <button type="button" class="ai-preset-chip" @click="applyProviderPreset('openrouter')">OpenRouter</button>
              <button type="button" class="ai-preset-chip" @click="applyProviderPreset('deepseek')">DeepSeek</button>
              <button v-if="providerModal.scope === 'global'" type="button" class="ai-preset-chip" @click="applyProviderPreset('ollama')">内网 Ollama</button>
            </div>

            <div class="ai-form-grid-2">
              <label class="ai-field">
                <span>密钥备注名称</span>
                <input v-model="providerModal.form.name" class="input" placeholder="如：主力中转站 / Claude 官方" />
              </label>
              <div class="ai-field">
                <span>接口协议</span>
                <div class="ai-proto-segment">
                  <button
                    type="button"
                    class="ai-proto-btn"
                    :class="{ active: providerModal.form.protocol === 'openai' }"
                    @click="providerModal.form.protocol = 'openai'"
                  >
                    OpenAI 兼容
                  </button>
                  <button
                    type="button"
                    class="ai-proto-btn"
                    :class="{ active: providerModal.form.protocol === 'anthropic' }"
                    @click="providerModal.form.protocol = 'anthropic'"
                  >
                    Anthropic 原生
                  </button>
                </div>
              </div>
            </div>

            <label class="ai-field">
              <span>API Base URL</span>
              <input v-model="providerModal.form.base_url" class="input" placeholder="https://api.example.com/v1" />
            </label>

            <label class="ai-field">
              <span>API Key {{ providerModal.editId ? '（留空保持已存密钥不变）' : '' }}</span>
              <div class="ai-key-input-wrap">
                <input
                  v-model="providerModal.form.api_key"
                  :type="providerModal.showKey ? 'text' : 'password'"
                  class="input"
                  autocomplete="new-password"
                  placeholder="sk-..."
                />
                <button type="button" class="ai-key-eye" @click="providerModal.showKey = !providerModal.showKey">
                  {{ providerModal.showKey ? '隐藏' : '显示' }}
                </button>
              </div>
            </label>

            <label v-if="providerModal.scope === 'global'" class="ai-check">
              <input v-model="providerModal.form.allow_private_net" type="checkbox" />
              <span>允许内网自建地址（Ollama / vLLM，支持免 Key 直连内网 IP）</span>
            </label>
          </div>

          <!-- 分组 2：获取模型列表 & 勾选导入 -->
          <div class="ai-pm-section">
            <div class="ai-pm-models-head">
              <div>
                <div class="ai-pm-section-title" style="margin: 0;">2. 选择要导入的模型</div>
                <div class="ai-muted">拉取后默认全部勾选，取消不需要的模型即可；导入后在对话顶部按 Key 分组选择</div>
              </div>
              <button
                type="button"
                class="btn btn-primary btn-sm"
                :disabled="providerModal.fetchingModels"
                @click="fetchModelsInModal"
              >
                {{ providerModal.fetchingModels ? '拉取中...' : '获取模型列表' }}
              </button>
            </div>

            <div v-if="providerModal.fetchError" class="ai-err-bar">{{ providerModal.fetchError }}</div>

            <!-- 搜索与全选/反选工具栏 -->
            <div v-if="providerModal.availableModels.length > 0" class="ai-model-toolbar">
              <input
                v-model="providerModal.modelSearch"
                class="input ai-model-search"
                placeholder="搜索模型名称（如 claude / gpt / deepseek）..."
              />
              <div class="ai-model-batch-btns">
                <span class="ai-model-counter">已选 <strong>{{ providerModal.form.models.length }}</strong> / {{ providerModal.availableModels.length }}</span>
                <button type="button" class="ai-link-btn" @click="selectAllFilteredModels">全选</button>
                <button type="button" class="ai-link-btn" @click="clearFilteredModels">全不选</button>
                <button type="button" class="ai-link-btn" @click="invertFilteredModels">反选</button>
              </div>
            </div>

            <!-- 可滚动模型勾选列表 -->
            <div v-if="providerModal.availableModels.length > 0" class="ai-model-picker-list">
              <div v-if="filteredAvailableModels.length === 0" class="ai-empty-hint" style="padding: 14px;">
                没有匹配「{{ providerModal.modelSearch }}」的模型
              </div>
              <label
                v-for="mid in filteredAvailableModels"
                :key="mid"
                class="ai-model-row"
                :class="{ checked: providerModal.form.models.includes(mid) }"
              >
                <input
                  type="checkbox"
                  :checked="providerModal.form.models.includes(mid)"
                  @change="toggleModelSelection(mid)"
                />
                <span class="ai-model-row-id">{{ mid }}</span>
                <span v-if="providerModal.form.models[0] === mid" class="ai-default-tag">默认</span>
              </label>
            </div>
            <div v-else class="ai-model-empty-box">
              填好 URL 和 Key 后点击右上角 <strong>「获取模型列表」</strong> 自动拉取，或在下方手动添加模型 ID
            </div>

            <!-- 手动添加模型 ID -->
            <div class="ai-manual-model-row">
              <input
                v-model="providerModal.manualModel"
                class="input"
                placeholder="手动添加模型 ID（如 claude-sonnet-4-6 / gpt-4.1）"
                @keydown.enter.prevent="addManualModel"
              />
              <button type="button" class="btn btn-sm" @click="addManualModel">+ 添加</button>
            </div>
          </div>

          <!-- 分组 3：能力与成员授权 -->
          <div class="ai-pm-section">
            <div class="ai-pm-section-title">3. 能力与授权设置</div>
            <div class="ai-pm-checks">
              <label class="ai-check">
                <input v-model="providerModal.form.supports_tools" type="checkbox" />
                <span>支持原生工具调用（Tool Calling）</span>
              </label>
              <label class="ai-check">
                <input v-model="providerModal.form.supports_vision" type="checkbox" />
                <span>支持视觉识别（可用于 VM VGA 截屏排障）</span>
              </label>
            </div>

            <template v-if="providerModal.scope === 'global'">
              <label class="ai-field" style="margin-top: 4px;">
                <span>授权给谁使用</span>
                <AppleSelect v-model="providerModal.form.grantMode" :options="[
                  { value: 'all', label: '全体成员（含运维员与管理员）' },
                  { value: 'roles', label: '指定角色' },
                  { value: 'users', label: '指定具体成员' },
                  { value: 'super_only', label: '仅超级管理员自己使用' },
                ]" />
              </label>
              <div v-if="providerModal.form.grantMode === 'roles'" style="display: flex; gap: 14px;">
                <label class="ai-check"><input v-model="providerModal.form.grantRoles" type="checkbox" value="admin" /><span>普通管理员</span></label>
                <label class="ai-check"><input v-model="providerModal.form.grantRoles" type="checkbox" value="operator" /><span>运维员</span></label>
              </div>
              <div v-if="providerModal.form.grantMode === 'users'" style="display: flex; flex-wrap: wrap; gap: 10px;">
                <label v-for="u in allUsers" :key="u.id" class="ai-check">
                  <input v-model="providerModal.form.grantUsers" type="checkbox" :value="u.id" />
                  <span>{{ u.username }} ({{ u.role }})</span>
                </label>
              </div>
            </template>
          </div>

          <div v-if="providerModal.testResult" :class="providerModal.testResult.ok ? 'ai-ok-bar' : 'ai-err-bar'">
            {{ providerModal.testResult.message }}
            <template v-if="providerModal.testResult.latency_ms"> ({{ providerModal.testResult.latency_ms }}ms)</template>
          </div>
        </div>

        <div class="modal-footer ai-pm-footer">
          <button type="button" class="btn" :disabled="providerModal.testing" @click="testProviderInModal">
            {{ providerModal.testing ? '探测中...' : '测试连接' }}
          </button>
          <div style="display: flex; gap: 8px;">
            <button type="button" class="btn" @click="closeProviderModal">取消</button>
            <button type="button" class="btn btn-primary" :disabled="providerModal.saving" @click="saveProvider">
              {{ providerModal.saving ? '保存中...' : `保存并导入 (${providerModal.form.models.length})` }}
            </button>
          </div>
        </div>
      </div>
    </div>

    <!-- ==================== 独立待审批确认弹层（桌面居中 / 移动端底部抽屉） ==================== -->
    <div
      v-if="approvalModalOpen && activeModalApproval"
      class="ai-approval-modal-overlay"
      role="dialog"
      aria-modal="true"
      aria-label="授权确认"
      @click.self="closeApprovalModal"
    >
      <div class="ai-approval-sheet">
        <div class="ai-approval-sheet-header">
          <div class="ai-approval-sheet-handle" aria-hidden="true"></div>
          <div class="ai-approval-sheet-top">
            <h3>授权确认（当前第 {{ activeModalApprovalIndex + 1 }} / {{ pendingSessionApprovals.length }} 项）</h3>
            <button
              type="button"
              class="modal-close"
              aria-label="关闭授权确认"
              :disabled="decidingId !== null"
              @click="closeApprovalModal"
            >
              ×
            </button>
          </div>
          <div v-if="pendingSessionApprovals.length > 1" class="ai-approval-sheet-tabs">
            <button
              v-for="(item, idx) in pendingSessionApprovals"
              :key="'sheet-tab-' + item.id"
              type="button"
              class="ai-approval-sheet-tab"
              :class="{ active: item.id === activeModalApproval.id }"
              @click="approvalModalActiveId = item.id"
            >
              <span class="ai-sheet-tab-dot" :class="item.risk_level === 'high' ? 'high' : 'medium'"></span>
              <span class="ai-sheet-tab-label">#{{ item.id }} {{ item.title }}</span>
              <span class="ai-sheet-tab-idx">{{ idx + 1 }}</span>
            </button>
          </div>
        </div>

        <div class="ai-approval-sheet-body">
          <div class="ai-approval-sheet-title-row">
            <span class="badge" :class="activeModalApproval.risk_level === 'high' ? 'badge-red' : 'badge-orange'">
              {{ activeModalApproval.risk_level === 'high' ? '高风险授权' : '写操作授权' }}
            </span>
            <strong class="ai-approval-sheet-title">#{{ activeModalApproval.id }} {{ activeModalApproval.title }}</strong>
          </div>

          <div class="ai-approval-meta-grid">
            <div v-if="approvalTargetLabel(activeModalApproval)" class="ai-approval-meta-pill">
              <span class="ai-approval-meta-k">目标</span>
              <span class="ai-approval-meta-v">{{ approvalTargetLabel(activeModalApproval) }}</span>
            </div>
            <div class="ai-approval-meta-pill">
              <span class="ai-approval-meta-k">类型</span>
              <span class="ai-approval-meta-v">{{ approvalKindText(activeModalApproval.kind) }}</span>
            </div>
            <div class="ai-approval-meta-pill">
              <span class="ai-approval-meta-k">发起人</span>
              <span class="ai-approval-meta-v">{{ activeModalApproval.requester_username }}</span>
            </div>
            <div v-if="activeModalApproval.created_at" class="ai-approval-meta-pill">
              <span class="ai-approval-meta-k">时间</span>
              <span class="ai-approval-meta-v">{{ formatTime(activeModalApproval.created_at) }}</span>
            </div>
          </div>

          <div class="ai-approval-sheet-section">
            <div class="ai-bar-label">命令 / 执行内容预览</div>
            <pre class="ai-approval-sheet-pre">{{ activeModalApproval.preview_text }}</pre>
          </div>

          <div v-if="activeModalApproval.evidence_summary" class="ai-approval-sheet-section">
            <div class="ai-bar-label">诊断依据</div>
            <div class="ai-approval-sheet-note-box">{{ activeModalApproval.evidence_summary }}</div>
          </div>

          <div v-if="activeModalApproval.rollback_note" class="ai-approval-sheet-section">
            <div class="ai-bar-label">回滚说明</div>
            <div class="ai-approval-sheet-note-box">{{ activeModalApproval.rollback_note }}</div>
          </div>

          <label class="ai-field">
            <span>审批备注（可选）</span>
            <input
              v-model="approvalNotes[activeModalApproval.id]"
              class="input"
              placeholder="填写审批备注或变更说明（可选）"
            />
          </label>
        </div>

        <div class="ai-approval-sheet-footer">
          <button
            type="button"
            class="btn btn-danger ai-sheet-btn"
            :disabled="decidingId === activeModalApproval.id"
            @click="handleApprovalDecision(activeModalApproval.id, false)"
          >
            {{ decidingId === activeModalApproval.id ? '处理中...' : '拒绝' }}
          </button>
          <button
            type="button"
            class="btn btn-primary ai-sheet-btn"
            :disabled="decidingId === activeModalApproval.id"
            @click="handleApprovalDecision(activeModalApproval.id, true)"
          >
            {{ decidingId === activeModalApproval.id ? '处理中...' : '批准执行' }}
          </button>
        </div>
      </div>
    </div>
  </div>
</template>

<style scoped>
.ai-page {
  --text-primary: var(--text, #1d1d1f);
  --surface: var(--bg-secondary, #ffffff);
  display: flex;
  flex-direction: column;
  gap: 16px;
  padding-bottom: 28px;
}
.ai-topbar { flex-shrink: 0; display: flex; align-items: center; justify-content: flex-end; gap: 8px; flex-wrap: wrap; }
.ai-pending-count { background: var(--red); color: #fff; font-size: 11px; padding: 1px 6px; border-radius: 999px; font-weight: 600; }
.ai-usage-pill { font-size: 12px; color: var(--text-secondary); background: rgba(142, 142, 147, 0.12); padding: 5px 11px; border-radius: 999px; white-space: nowrap; }
.ai-history-btn { border: 1px solid rgba(0,0,0,0.1); background: #fff; color: var(--text-primary); font-size: 12px; font-weight: 500; padding: 5px 12px; border-radius: 999px; cursor: pointer; display: inline-flex; align-items: center; gap: 5px; white-space: nowrap; }
.ai-history-btn:hover { background: #f5f5f7; }
.ai-toast { background: #1d1d1f; color: #fff; padding: 10px 14px; border-radius: 10px; font-size: 13px; }

/* 补齐全局样式缺失的卡片头部、徽章色系、中性按钮与弹窗标题栏，兼顾桌面宽屏与移动端呼吸感 */
.ai-page .card {
  padding: 24px 26px;
}
.ai-page .card-header {
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  gap: 14px 20px;
  flex-wrap: wrap;
  margin-bottom: 20px;
  padding-bottom: 16px;
  border-bottom: 1px solid rgba(0, 0, 0, 0.06);
}
.ai-page .card-header > div:first-child {
  flex: 1 1 300px;
  min-width: 0;
}
.ai-page .card-header h3 {
  margin: 0;
  font-size: 17px;
  font-weight: 700;
  line-height: 1.35;
  color: var(--text-primary);
  letter-spacing: -0.01em;
}
.ai-page .card-header h3 + .ai-muted {
  margin-top: 6px;
  line-height: 1.6;
  max-width: 74ch;
}
.ai-page .card-header-actions {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
  min-width: 0;
  max-width: 100%;
}
.ai-page .btn:not(.btn-primary):not(.btn-danger):not(.btn-secondary) {
  background: rgba(0, 0, 0, 0.055);
  color: var(--text-primary);
}
.ai-page .btn:not(.btn-primary):not(.btn-danger):not(.btn-secondary):hover {
  background: rgba(0, 0, 0, 0.095);
}
.ai-page .badge {
  padding: 3px 10px;
  font-size: 11.5px;
  font-weight: 600;
  gap: 5px;
  line-height: 1.3;
}
.ai-page .badge.no-dot::before {
  display: none;
}
.ai-page .badge-green {
  background: rgba(52, 199, 89, 0.14);
  color: #1a7f37;
}
.ai-page .badge-blue {
  background: rgba(0, 122, 255, 0.12);
  color: #0055b3;
}
.ai-page .badge-orange {
  background: rgba(255, 149, 0, 0.15);
  color: #a85500;
}
.ai-page .badge-red {
  background: rgba(255, 59, 48, 0.13);
  color: #c62828;
}
.ai-page .badge-gray {
  background: rgba(142, 142, 147, 0.15);
  color: #55555a;
}
.ai-page .modal-header {
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  gap: 12px;
  padding: 18px 20px 14px;
  border-bottom: 1px solid rgba(0, 0, 0, 0.06);
}
.ai-page .modal-header h3 {
  margin: 0;
  font-size: 17px;
  font-weight: 700;
  line-height: 1.35;
}
.ai-page .modal-close {
  width: 30px;
  height: 30px;
  border: none;
  border-radius: 999px;
  background: rgba(142, 142, 147, 0.15);
  color: var(--text-secondary);
  font-size: 18px;
  line-height: 1;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  cursor: pointer;
  flex-shrink: 0;
  transition: background 0.15s, color 0.15s;
}
.ai-page .modal-close:hover {
  background: rgba(142, 142, 147, 0.26);
  color: var(--text-primary);
}
.ai-page .modal-footer {
  padding: 14px 20px;
  border-top: 1px solid rgba(0, 0, 0, 0.06);
  background: #fff;
  display: flex;
  justify-content: flex-end;
  align-items: center;
  gap: 10px;
}

/* 统一表单控件苹果风格（修复 iOS Safari 原生 select 裁剪与无边框问题） */
.ai-page .input {
  width: 100%;
  box-sizing: border-box;
  min-height: 40px;
  padding: 8px 12px;
  border: 1px solid rgba(0, 0, 0, 0.14);
  border-radius: 10px;
  background: #fff;
  color: var(--text-primary);
  font-size: 14px;
  line-height: 1.4;
  font-family: inherit;
  outline: none;
  transition: border-color 0.15s, box-shadow 0.15s;
}
.ai-page .input:focus {
  border-color: var(--accent);
  box-shadow: 0 0 0 3px rgba(0, 122, 255, 0.14);
}
.ai-page select.input,
.ai-page select.ai-mini-select {
  appearance: none;
  -webkit-appearance: none;
  padding-right: 32px;
  text-overflow: ellipsis;
  background-image: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='12' height='12' viewBox='0 0 12 12'%3E%3Cpath fill='%236e6e73' d='M2.2 4.2a.75.75 0 0 1 1.06 0L6 6.94l2.74-2.74a.75.75 0 1 1 1.06 1.06l-3.27 3.27a.75.75 0 0 1-1.06 0L2.2 5.26a.75.75 0 0 1 0-1.06Z'/%3E%3C/svg%3E");
  background-repeat: no-repeat;
  background-position: right 10px center;
}

.ai-chat-shell { display: grid; grid-template-columns: 280px minmax(0, 1fr); grid-template-rows: minmax(0, 1fr); gap: 16px; height: calc(100dvh - 122px); min-height: 560px; position: relative; }
.ai-session-pane { background: var(--surface, #fff); border: 1px solid var(--border, rgba(0,0,0,0.08)); border-radius: 16px; display: flex; flex-direction: column; overflow: hidden; box-shadow: 0 2px 10px rgba(0,0,0,0.03); }
.ai-session-head { padding: 11px 14px; border-bottom: 1px solid var(--border, rgba(0,0,0,0.06)); display: flex; gap: 8px; }
.ai-session-list { flex: 1; overflow-y: auto; padding: 10px; display: flex; flex-direction: column; gap: 6px; }
.ai-session-item { padding: 10px 12px; border-radius: 11px; cursor: pointer; border: 1px solid transparent; transition: background 0.15s, border-color 0.15s; }
.ai-session-item:hover { background: rgba(0, 122, 255, 0.05); }
.ai-session-item.active { background: rgba(0, 122, 255, 0.1); border-color: rgba(0, 122, 255, 0.25); }
.ai-session-row1 { display: flex; align-items: center; justify-content: space-between; gap: 6px; margin-bottom: 4px; }
.ai-session-title { border: 0; padding: 0; background: none; color: inherit; font: inherit; font-size: 13px; font-weight: 600; text-align: left; cursor: pointer; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.ai-session-row2 { display: flex; align-items: center; justify-content: space-between; gap: 6px; font-size: 11.5px; color: var(--text-secondary); }
.ai-session-ops { display: flex; gap: 2px; flex-shrink: 0; }
.ai-icon-btn { border: none; background: transparent; cursor: pointer; font-size: 13px; padding: 2px 5px; border-radius: 6px; color: var(--text-secondary); }
.ai-icon-btn:hover { background: rgba(0,0,0,0.06); color: var(--text-primary); }
.ai-icon-btn.danger:hover { color: var(--red); }

.ai-chat-main { background: var(--surface, #fff); border: 1px solid var(--border, rgba(0,0,0,0.08)); border-radius: 16px; display: flex; flex-direction: column; overflow: hidden; min-width: 0; min-height: 0; box-shadow: 0 2px 10px rgba(0,0,0,0.03); }
/* 页面内普通下拉与 .input 输入框同高 */
.ai-page :deep(.apple-select-trigger) { box-sizing: border-box; height: 40px; min-height: 40px; padding-top: 0; padding-bottom: 0; }
/* 顶栏下拉与「限定 VMID」输入框保持同一高度、圆角和底色 */
.ai-page .ai-bar-select { width: auto; flex: 0 0 auto; min-width: 132px; max-width: 220px; }
.ai-page .ai-bar-select.ai-model-select { min-width: 200px; max-width: 280px; }
.ai-page .ai-bar-select :deep(.apple-select-trigger) { box-sizing: border-box; height: 34px; min-height: 34px; padding: 0 10px 0 12px; border: 1px solid rgba(0,0,0,0.13); border-radius: 9px; background: #fff; font-size: 13px; font-weight: 500; line-height: 1; }
.ai-page .ai-bar-select :deep(.apple-select-trigger:hover:not(:disabled)) { border-color: rgba(0,0,0,0.24); }
.ai-page .ai-bar-select :deep(.apple-select-trigger.apple-select-open),
.ai-page .ai-bar-select :deep(.apple-select-trigger:focus-visible) { border-color: var(--accent); box-shadow: 0 0 0 3px rgba(0, 122, 255, 0.14); }
.ai-context-bar .ai-mini-input { box-sizing: border-box; }
.ai-perm-models { margin-left: auto; display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.ai-context-bar { flex-shrink: 0; padding: 11px 16px; border-bottom: 1px solid var(--border, rgba(0,0,0,0.06)); display: flex; flex-wrap: wrap; gap: 8px 10px; align-items: center; background: rgba(245, 245, 247, 0.65); }
.ai-mobile-sessions-btn { display: none; }
.ai-session-head .btn, .ai-context-bar .ai-mobile-sessions-btn { box-sizing: border-box; height: 34px; min-height: 34px; padding-top: 0; padding-bottom: 0; align-items: center; justify-content: center; }
.ai-mini-select, .ai-mini-input { height: 34px; border: 1px solid rgba(0,0,0,0.13); border-radius: 9px; padding: 0 10px; font-size: 13px; background: #fff; color: var(--text-primary); outline: none; transition: border-color 0.15s, box-shadow 0.15s; }
.ai-mini-select:hover, .ai-mini-input:hover { border-color: rgba(0,0,0,0.24); }
.ai-mini-select:focus, .ai-mini-input:focus { border-color: var(--accent); box-shadow: 0 0 0 3px rgba(0, 122, 255, 0.14); }
.ai-mini-input { width: 142px; }
.ai-multi-host-bar { flex-shrink: 0; padding: 9px 16px; border-bottom: 1px solid var(--border, rgba(0,0,0,0.06)); display: flex; flex-wrap: wrap; gap: 6px; align-items: center; }
.ai-host-chip { border: 1px solid rgba(0,0,0,0.12); background: #fff; border-radius: 999px; padding: 4px 11px; font-size: 12px; cursor: pointer; transition: all 0.15s; }
.ai-host-chip:hover { border-color: var(--accent); color: var(--accent); }
.ai-host-chip.selected { background: var(--accent); color: #fff; border-color: var(--accent); }
.ai-qga-banner { flex-shrink: 0; padding: 9px 16px; background: rgba(255, 149, 0, 0.12); color: #9a5700; font-size: 12.5px; display: flex; justify-content: space-between; align-items: center; gap: 10px; flex-wrap: wrap; }

/* 对话区顶部紧凑待授权提示条 */
.ai-pending-banner {
  flex-shrink: 0;
  min-height: 40px;
  padding: 6px 14px;
  border-bottom: 1px solid rgba(255, 149, 0, 0.28);
  background: rgba(255, 149, 0, 0.11);
  color: #8a4b00;
  font-size: 12.5px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
}
.ai-pending-banner-main { display: flex; align-items: center; gap: 8px; min-width: 0; flex: 1; }
.ai-pending-dot {
  width: 8px;
  height: 8px;
  border-radius: 50%;
  background: var(--orange, #ff9500);
  box-shadow: 0 0 0 3px rgba(255, 149, 0, 0.24);
  flex-shrink: 0;
  animation: aiPulse 1.6s infinite;
}
.ai-pending-banner-text { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; min-width: 0; }
.ai-pending-banner-ops { display: flex; align-items: center; gap: 6px; flex-shrink: 0; }
.ai-banner-btn {
  height: 28px;
  padding: 0 10px;
  border-radius: 8px;
  border: 1px solid rgba(138, 75, 0, 0.25);
  background: rgba(255, 255, 255, 0.92);
  color: #8a4b00;
  font-size: 12px;
  font-weight: 600;
  cursor: pointer;
  white-space: nowrap;
  transition: background 0.15s, border-color 0.15s, color 0.15s;
}
.ai-banner-btn:hover { background: #fff; border-color: rgba(138, 75, 0, 0.45); }
.ai-banner-btn.primary { background: var(--accent); border-color: var(--accent); color: #fff; }
.ai-banner-btn.primary:hover { opacity: 0.92; }

.ai-other-pending-bar {
  flex-shrink: 0;
  padding: 6px 14px;
  border-bottom: 1px solid rgba(255, 149, 0, 0.18);
  background: rgba(255, 149, 0, 0.06);
  color: #9a5700;
  font-size: 12px;
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 8px;
  cursor: pointer;
}
.ai-other-pending-link { font-weight: 600; white-space: nowrap; }

.ai-chat-body {
  flex: 1;
  min-height: 0;
  overflow-y: auto;
  -webkit-overflow-scrolling: touch;
  overscroll-behavior: contain;
  padding: 20px 24px;
  display: flex;
  flex-direction: column;
  gap: 14px;
}
/* 消息超过一屏时禁止纵向压缩：否则工具卡被挤成 2px 细线、气泡留白异常 */
.ai-chat-body > * { flex-shrink: 0; }
.ai-welcome { max-width: 720px; width: 100%; margin: auto; padding: 20px 8px; text-align: center; }
.ai-welcome-title { font-size: 22px; font-weight: 700; margin-bottom: 10px; letter-spacing: -0.02em; }
.ai-welcome-sub { font-size: 13.5px; color: var(--text-secondary); line-height: 1.65; margin-bottom: 22px; }
.ai-quick-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; text-align: left; }
.ai-quick-card { border: 1px solid rgba(0,0,0,0.08); border-radius: 13px; padding: 14px 16px; background: #fbfbfd; cursor: pointer; transition: border-color 0.15s, background 0.15s, box-shadow 0.15s, transform 0.15s; }
.ai-quick-card:hover { border-color: var(--accent); background: rgba(0, 122, 255, 0.04); box-shadow: 0 4px 12px rgba(0, 122, 255, 0.08); transform: translateY(-1px); }
.ai-quick-title { font-size: 13.5px; font-weight: 600; margin-bottom: 5px; color: var(--text-primary); }
.ai-quick-desc { font-size: 12.5px; color: var(--text-secondary); line-height: 1.5; }

.ai-msg-row { display: flex; }
.ai-msg-row.user { justify-content: flex-end; }
.ai-msg-row.assistant { justify-content: flex-start; }
.ai-bubble { max-width: min(82%, 820px); border-radius: 15px; padding: 11px 16px; font-size: 14px; line-height: 1.65; word-break: break-word; }
.ai-bubble.user { background: var(--accent); color: #fff; white-space: pre-wrap; }
.ai-bubble.assistant { background: #f5f5f7; color: var(--text-primary); }

.ai-tc-pills { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 8px; }
.ai-tc-pill { font-size: 11px; padding: 2px 8px; border-radius: 999px; background: rgba(0, 122, 255, 0.1); color: #0055b3; }
/* 只有工具调用、没有文字的消息：去掉灰色气泡，只留紧凑的调用标签 */
.ai-bubble.assistant.tools-only { background: transparent; padding: 0 2px; }
.ai-bubble.assistant.tools-only .ai-tc-pills { margin-top: 0; }

.ai-tool-card { border: 1px solid rgba(0,0,0,0.08); border-radius: 11px; background: #fafafa; overflow: hidden; max-width: 920px; width: 100%; }
.ai-tool-head { padding: 8px 12px; font-size: 12px; display: flex; justify-content: space-between; align-items: center; cursor: pointer; color: var(--text-secondary); }
.ai-tool-name { font-weight: 600; color: var(--text-primary); }
.ai-tool-body { padding: 10px 12px; border-top: 1px solid rgba(0,0,0,0.06); }
.ai-tool-body pre { margin: 0; font-size: 12px; white-space: pre-wrap; word-break: break-word; max-height: 280px; overflow: auto; }

.ai-sys-event { text-align: center; font-size: 12px; color: var(--text-secondary); padding: 4px 10px; background: rgba(142,142,147,0.1); border-radius: 999px; align-self: center; }

.ai-pending-stream-group { display: flex; flex-direction: column; gap: 12px; }
.ai-approval-card { border: 1px solid rgba(255, 149, 0, 0.45); background: #fffbf2; border-radius: 14px; padding: 14px; display: flex; flex-direction: column; gap: 10px; }
.ai-approval-card.pending { border: 1.5px solid rgba(255, 149, 0, 0.55); background: #fffdf6; box-shadow: 0 4px 16px rgba(255, 149, 0, 0.1); }
.ai-approval-card.done { border-color: rgba(0, 0, 0, 0.08); background: #fafafa; padding: 12px; gap: 6px; }
.ai-approval-head { display: flex; justify-content: space-between; align-items: center; gap: 8px 12px; flex-wrap: wrap; }
.ai-approval-title-group { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; min-width: 0; flex: 1 1 200px; }
.ai-approval-title { font-size: 14px; color: var(--text-primary); word-break: break-word; line-height: 1.4; }
.ai-approval-head-right { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.ai-approval-tags { display: flex; flex-wrap: wrap; gap: 6px; }
.ai-approval-chip { font-size: 11.5px; padding: 2px 8px; border-radius: 6px; background: rgba(0, 0, 0, 0.055); color: var(--text-secondary); }
.ai-approval-preview-wrap { display: flex; flex-direction: column; gap: 4px; }
.ai-approval-preview {
  margin: 0;
  padding: 10px 12px;
  background: #fff;
  border: 1px solid rgba(0,0,0,0.08);
  border-radius: 10px;
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size: 12px;
  line-height: 1.55;
  white-space: pre-wrap;
  word-break: break-word;
  overflow-x: auto;
  overflow-y: visible;
}
.ai-preview-toggle-row { display: flex; justify-content: flex-end; }
.ai-approval-meta { font-size: 12px; color: var(--text-secondary); line-height: 1.5; word-break: break-word; }
.ai-approval-actions { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }
.ai-approval-note-input { flex: 1 1 180px; width: auto; min-width: 0; }
.ai-approval-btn-pair { display: flex; gap: 8px; align-items: center; flex-shrink: 0; }
.ai-approval-action-btn { min-height: 36px; padding: 0 14px; white-space: nowrap; }

.ai-chat-err-bar { flex-shrink: 0; margin: 0 12px 8px; }

/* 全局执行与灰度记录弹层 */
.ai-history-modal {
  max-width: 780px;
  max-height: 88dvh;
  display: flex;
  flex-direction: column;
  overflow: hidden;
}
.ai-history-header { flex-shrink: 0; }
.ai-history-body {
  flex: 1;
  min-height: 0;
  overflow-y: auto;
  -webkit-overflow-scrolling: touch;
  overscroll-behavior: contain;
  display: flex;
  flex-direction: column;
  gap: 16px;
  padding-bottom: calc(20px + env(safe-area-inset-bottom));
}

/* 独立待审批确认弹层（桌面居中 / 移动端底部抽屉） */
.ai-approval-modal-overlay {
  position: fixed;
  inset: 0;
  z-index: 1300;
  background: rgba(0, 0, 0, 0.38);
  backdrop-filter: blur(4px);
  -webkit-backdrop-filter: blur(4px);
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 16px;
}
.ai-approval-sheet {
  width: 100%;
  max-width: 680px;
  max-height: 88dvh;
  display: flex;
  flex-direction: column;
  overflow: hidden;
  border-radius: 18px;
  background: var(--surface, #fff);
  box-shadow: 0 24px 60px rgba(0, 0, 0, 0.22);
}
.ai-approval-sheet-header {
  flex-shrink: 0;
  padding: 14px 20px 12px;
  border-bottom: 1px solid var(--border, rgba(0, 0, 0, 0.08));
  background: var(--surface, #fff);
  display: flex;
  flex-direction: column;
  gap: 10px;
}
.ai-approval-sheet-handle {
  display: none;
  width: 36px;
  height: 4px;
  border-radius: 999px;
  background: rgba(0, 0, 0, 0.16);
  margin: 0 auto 2px;
}
.ai-approval-sheet-top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
}
.ai-approval-sheet-top h3 {
  margin: 0;
  font-size: 16px;
  font-weight: 700;
  line-height: 1.35;
  color: var(--text-primary);
}
.ai-approval-sheet-tabs {
  display: flex;
  gap: 6px;
  overflow-x: auto;
  -webkit-overflow-scrolling: touch;
  padding-bottom: 2px;
}
.ai-approval-sheet-tab {
  flex-shrink: 0;
  max-width: 220px;
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 5px 10px;
  border-radius: 999px;
  border: 1px solid rgba(0, 0, 0, 0.1);
  background: #f5f5f7;
  color: var(--text-secondary);
  font-size: 12px;
  cursor: pointer;
  transition: background 0.15s, border-color 0.15s, color 0.15s;
}
.ai-approval-sheet-tab.active {
  background: rgba(0, 122, 255, 0.1);
  border-color: rgba(0, 122, 255, 0.35);
  color: #0055b3;
  font-weight: 600;
}
.ai-sheet-tab-dot {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  flex-shrink: 0;
  background: var(--orange, #ff9500);
}
.ai-sheet-tab-dot.high { background: var(--red, #ff3b30); }
.ai-sheet-tab-label { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.ai-sheet-tab-idx { font-size: 11px; opacity: 0.7; flex-shrink: 0; }
.ai-approval-sheet-body {
  flex: 1;
  min-height: 0;
  overflow-y: auto;
  -webkit-overflow-scrolling: touch;
  overscroll-behavior: contain;
  padding: 16px 20px;
  display: flex;
  flex-direction: column;
  gap: 14px;
  background: #fbfbfd;
}
.ai-approval-sheet-title-row { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.ai-approval-sheet-title { font-size: 15px; font-weight: 700; color: var(--text-primary); line-height: 1.4; word-break: break-word; }
.ai-approval-meta-grid { display: flex; flex-wrap: wrap; gap: 8px; }
.ai-approval-meta-pill {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 4px 10px;
  border-radius: 8px;
  background: #fff;
  border: 1px solid rgba(0, 0, 0, 0.08);
  font-size: 12px;
}
.ai-approval-meta-k { color: var(--text-secondary); }
.ai-approval-meta-v { color: var(--text-primary); font-weight: 500; }
.ai-approval-sheet-section { display: flex; flex-direction: column; gap: 6px; }
.ai-approval-sheet-pre {
  margin: 0;
  padding: 12px 14px;
  border-radius: 12px;
  background: #1d1d1f;
  color: #f5f5f7;
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size: 12.5px;
  line-height: 1.55;
  white-space: pre-wrap;
  word-break: break-word;
  overflow-x: auto;
  overflow-y: visible;
}
.ai-approval-sheet-note-box {
  padding: 10px 12px;
  border-radius: 10px;
  background: #fff;
  border: 1px solid rgba(0, 0, 0, 0.08);
  font-size: 13px;
  line-height: 1.55;
  color: var(--text-primary);
  white-space: pre-wrap;
  word-break: break-word;
}
.ai-approval-sheet-footer {
  flex-shrink: 0;
  padding: 12px 20px calc(14px + env(safe-area-inset-bottom));
  border-top: 1px solid var(--border, rgba(0, 0, 0, 0.08));
  background: var(--surface, #fff);
  display: flex;
  justify-content: flex-end;
  gap: 10px;
}
.ai-sheet-btn { min-height: 42px; min-width: 118px; font-size: 14px; font-weight: 600; }

/* 权限模式切换（请求授权 / 无需审批）+ 输入栏容器 */
.ai-composer-wrap { flex-shrink: 0; border-top: 1px solid var(--border, rgba(0,0,0,0.06)); background: #fff; display: flex; flex-direction: column; }
.ai-perm-bar { padding: 9px 16px 0; display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.ai-perm-segment { display: inline-flex; align-items: stretch; box-sizing: border-box; height: 34px; background: rgba(142, 142, 147, 0.14); padding: 3px; border-radius: 9px; gap: 3px; }
.ai-perm-btn { display: inline-flex; align-items: center; border: none; background: transparent; padding: 0 11px; border-radius: 7px; font-size: 12px; font-weight: 500; color: var(--text-secondary); cursor: pointer; white-space: nowrap; transition: all 0.15s; }
.ai-perm-btn.active { background: #fff; color: var(--text-primary); box-shadow: 0 1px 2px rgba(0,0,0,0.08); }
.ai-perm-btn.auto.active { background: #fff4e0; color: #9a5700; box-shadow: 0 1px 2px rgba(255,149,0,0.2); }
.ai-perm-btn:disabled { opacity: 0.45; cursor: not-allowed; }
.ai-perm-hint { font-size: 12px; color: var(--text-secondary); }
.ai-perm-hint.warn { color: #9a5700; font-weight: 500; }

.ai-composer { padding: 10px 16px 14px; display: flex; gap: 12px; align-items: flex-end; background: #fff; }
.ai-composer textarea { flex: 1; resize: none; min-height: 46px; max-height: 180px; border: 1px solid rgba(0,0,0,0.14); border-radius: 12px; padding: 10px 14px; font-size: 14.5px; line-height: 1.5; font-family: inherit; outline: none; transition: border-color 0.15s, box-shadow 0.15s; }
.ai-composer textarea:focus { border-color: var(--accent); box-shadow: 0 0 0 3px rgba(0, 122, 255, 0.14); }
.ai-composer-btns { display: flex; gap: 8px; }
.ai-composer-btns .btn { height: 44px; padding: 0 20px; }

.ai-section-stack { display: flex; flex-direction: column; gap: 18px; padding-bottom: 40px; max-width: 1200px; width: 100%; }
.ai-checks-col {
  grid-column: 1 / -1;
  display: flex;
  flex-direction: column;
  gap: 12px;
  padding-top: 12px;
  margin-top: 4px;
  border-top: 1px solid rgba(0, 0, 0, 0.06);
}

.ai-rollout-card { border: 1px solid rgba(0, 122, 255, 0.3); background: #f5f9ff; border-radius: 12px; padding: 12px; display: flex; flex-direction: column; gap: 8px; }
.ai-rollout-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(180px, 1fr)); gap: 8px; }
.ai-rollout-item { background: #fff; border: 1px solid rgba(0,0,0,0.06); border-radius: 9px; padding: 8px 10px; display: flex; justify-content: space-between; align-items: center; gap: 6px; font-size: 12px; }

.ai-running-bar { display: flex; align-items: center; gap: 8px; font-size: 12px; color: #0055b3; padding: 8px 12px; background: rgba(0, 122, 255, 0.08); border-radius: 10px; }
.ai-pulse { width: 8px; height: 8px; border-radius: 50%; background: var(--accent); animation: aiPulse 1.2s infinite; }
@keyframes aiPulse { 0%,100% { opacity: 0.3; transform: scale(0.9); } 50% { opacity: 1; transform: scale(1.2); } }
.ai-interrupted-bar { display: flex; justify-content: space-between; align-items: center; gap: 10px; font-size: 13px; padding: 10px 12px; border-radius: 10px; background: rgba(255, 59, 48, 0.08); color: #b71c1c; }

.ai-card-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(320px, 1fr)); gap: 16px; }
.ai-provider-card { border: 1px solid rgba(0,0,0,0.08); border-radius: 14px; padding: 18px; display: flex; flex-direction: column; gap: 8px; background: #fbfbfd; transition: border-color 0.15s, box-shadow 0.15s; }
.ai-provider-card:hover { border-color: rgba(0, 122, 255, 0.28); box-shadow: 0 6px 18px rgba(0, 0, 0, 0.04); }
.ai-provider-top { display: flex; justify-content: space-between; align-items: center; gap: 8px; }
.ai-provider-tags { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 2px; }
.ai-provider-ops { display: flex; flex-wrap: wrap; gap: 8px; margin-top: auto; padding-top: 12px; border-top: 1px solid rgba(0,0,0,0.06); }

.ai-settings-grid { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 18px 20px; }
.ai-field { display: flex; flex-direction: column; gap: 7px; font-size: 13px; min-width: 0; }
.ai-field-hint { font-size: 12px; color: var(--text-tertiary, var(--text-secondary)); line-height: 1.5; }
.ai-field > span { font-weight: 500; color: var(--text-secondary); line-height: 1.4; }
.ai-check { display: inline-flex; align-items: flex-start; gap: 8px; font-size: 13px; line-height: 1.5; cursor: pointer; color: var(--text-primary); }
.ai-check input[type="checkbox"] { margin-top: 3px; width: 16px; height: 16px; accent-color: var(--accent); flex-shrink: 0; }

.ai-skill-card { border: 1px solid rgba(0,0,0,0.08); border-radius: 14px; padding: 18px 20px; background: #fbfbfd; }
.ai-skill-card + .ai-skill-card { margin-top: 16px; }
.ai-skill-head { display: flex; justify-content: space-between; align-items: flex-start; gap: 14px; flex-wrap: wrap; }
.ai-skill-info { display: flex; flex-direction: column; gap: 6px; min-width: 0; flex: 1 1 240px; }
.ai-skill-title-row { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.ai-skill-title { font-size: 16px; font-weight: 700; color: var(--text-primary); line-height: 1.35; }
.ai-skill-meta-line { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; font-size: 12px; color: var(--text-secondary); }
.ai-skill-slug { background: rgba(0, 0, 0, 0.055); color: #3a3a3c; padding: 1px 7px; border-radius: 5px; font-size: 11.5px; }
.ai-skill-ops { display: flex; gap: 8px; flex-shrink: 0; }
.ai-skill-desc { font-size: 13.5px; line-height: 1.65; color: #3a3a3c; margin: 12px 0 16px; max-width: 86ch; }
.ai-script-list { display: flex; flex-direction: column; gap: 12px; padding-top: 14px; border-top: 1px solid rgba(0,0,0,0.06); }
.ai-script-row { background: #fff; border: 1px solid rgba(0,0,0,0.08); border-radius: 12px; padding: 15px 16px; display: flex; flex-direction: column; gap: 12px; }
.ai-script-head { display: flex; flex-direction: column; gap: 6px; }
.ai-script-top { display: flex; justify-content: space-between; align-items: center; gap: 8px 14px; flex-wrap: wrap; }
.ai-script-meta { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; font-size: 12px; }
.ai-script-path { font-size: 12.5px; font-weight: 600; color: var(--text-primary); background: rgba(0, 0, 0, 0.045); padding: 2px 8px; border-radius: 6px; word-break: break-all; }
.ai-script-hint { font-size: 12.5px; color: #48484a; line-height: 1.5; }
.ai-script-hash { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 11.5px; color: var(--text-secondary); white-space: nowrap; }
.ai-script-form {
  display: grid;
  grid-template-columns: minmax(0, 1.35fr) minmax(0, 1.5fr) 108px auto;
  gap: 12px;
  align-items: end;
  padding-top: 12px;
  border-top: 1px dashed rgba(0,0,0,0.08);
}
.ai-script-save-wrap { display: flex; align-items: flex-end; }
.ai-script-save-btn { height: 40px; padding: 0 18px; }

.ai-output-pre { background: #1d1d1f; color: #f5f5f7; padding: 12px; border-radius: 10px; font-size: 12px; max-height: 60vh; overflow: auto; white-space: pre-wrap; word-break: break-word; }
.ai-empty-hint { text-align: center; color: var(--text-secondary); font-size: 13px; padding: 26px 14px; line-height: 1.6; }
.ai-muted { font-size: 12.5px; color: var(--text-secondary); line-height: 1.55; }
.ai-bar-label { font-size: 12.5px; font-weight: 600; color: var(--text-secondary); }
.ai-err-bar { padding: 10px 12px; background: rgba(255,59,48,0.1); color: #c62828; font-size: 13px; border-radius: 10px; margin-bottom: 12px; }
.ai-ok-bar { padding: 10px 12px; background: rgba(52,199,89,0.12); color: #1b5e20; font-size: 13px; border-radius: 10px; margin-bottom: 12px; }
.ai-err-inline { font-size: 12px; color: #c62828; }

.ai-md :deep(h2), .ai-md :deep(h3), .ai-md :deep(h4) { margin: 10px 0 6px; font-size: 15px; }
.ai-md :deep(p) { margin: 6px 0; }
.ai-md :deep(ul), .ai-md :deep(ol) { margin: 6px 0; padding-left: 20px; }
.ai-md :deep(code) { background: rgba(0,0,0,0.07); padding: 1px 5px; border-radius: 4px; font-size: 12.5px; }
.ai-md :deep(.ai-code-block) { background: #1d1d1f; color: #f5f5f7; border-radius: 10px; overflow: hidden; margin: 8px 0; }
.ai-md :deep(.ai-code-lang) { font-size: 11px; color: #a1a1a6; padding: 4px 10px; border-bottom: 1px solid rgba(255,255,255,0.08); }
.ai-md :deep(.ai-code-block pre) { margin: 0; padding: 10px 12px; overflow-x: auto; font-size: 12px; }
.ai-md :deep(.ai-code-block code) { background: transparent; padding: 0; color: inherit; }
.ai-md :deep(.ai-md-table-wrap) { overflow-x: auto; margin: 8px 0; }
.ai-md :deep(.ai-md-table) { width: 100%; border-collapse: collapse; font-size: 12.5px; }
.ai-md :deep(.ai-md-table th), .ai-md :deep(.ai-md-table td) { border: 1px solid rgba(0,0,0,0.1); padding: 6px 8px; text-align: left; }
.ai-md :deep(.ai-blocked-img) { display: inline-block; font-size: 12px; color: #b71c1c; background: rgba(255,59,48,0.1); padding: 1px 6px; border-radius: 6px; }

.ai-form-grid-2 { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; }
.ai-session-sub { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; flex: 1; min-width: 0; }
.ai-model-select { min-width: 180px; max-width: 280px; }

/* Provider 卡片内已导入模型标签 */
.ai-model-chips { display: flex; flex-wrap: wrap; gap: 5px; margin-top: 2px; }
.ai-model-chip { font-size: 11px; padding: 2px 8px; border-radius: 6px; background: rgba(0, 122, 255, 0.08); color: #0055b3; max-width: 100%; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.ai-model-chip.more { background: rgba(142, 142, 147, 0.14); color: var(--text-secondary); }

/* 美化后的添加/编辑 AI Key 弹层 */
.ai-modal-overlay { padding: 16px; }
.ai-provider-modal {
  width: 100%;
  max-width: 700px;
  max-height: 88dvh;
  display: flex;
  flex-direction: column;
  border-radius: 18px;
  overflow: hidden;
  box-shadow: 0 24px 60px rgba(0, 0, 0, 0.18);
}
.ai-pm-header { padding: 18px 22px; border-bottom: 1px solid rgba(0, 0, 0, 0.07); background: #fff; flex-shrink: 0; }
.ai-pm-body { padding: 18px 22px; overflow-y: auto; display: flex; flex-direction: column; gap: 16px; background: #fbfbfd; flex: 1; }
.ai-pm-footer { padding: 14px 22px; border-top: 1px solid rgba(0, 0, 0, 0.07); background: #fff; display: flex; justify-content: space-between; align-items: center; gap: 10px; flex-wrap: wrap; flex-shrink: 0; }

.ai-pm-section {
  background: #fff;
  border: 1px solid rgba(0, 0, 0, 0.07);
  border-radius: 14px;
  padding: 16px 18px;
  display: flex;
  flex-direction: column;
  gap: 12px;
}
.ai-pm-section-title { font-size: 13px; font-weight: 600; color: var(--text-primary); }
.ai-preset-row { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; }
.ai-preset-chip {
  border: 1px solid rgba(0, 0, 0, 0.1);
  background: #f5f5f7;
  color: var(--text-primary);
  font-size: 12px;
  padding: 4px 10px;
  border-radius: 999px;
  cursor: pointer;
  transition: all 0.15s;
}
.ai-preset-chip:hover { border-color: var(--accent); color: var(--accent); background: rgba(0, 122, 255, 0.06); }

.ai-proto-segment {
  display: grid;
  grid-template-columns: 1fr 1fr;
  background: rgba(142, 142, 147, 0.14);
  padding: 3px;
  border-radius: 10px;
  gap: 3px;
  min-height: 40px;
  box-sizing: border-box;
}
.ai-proto-btn {
  border: none;
  background: transparent;
  border-radius: 8px;
  font-size: 13px;
  font-weight: 500;
  color: var(--text-secondary);
  cursor: pointer;
  transition: all 0.15s;
}
.ai-proto-btn.active { background: #fff; color: var(--text-primary); box-shadow: 0 1px 3px rgba(0,0,0,0.08); }

.ai-key-input-wrap { display: flex; gap: 6px; align-items: center; }
.ai-key-eye {
  height: 40px;
  padding: 0 12px;
  border: 1px solid rgba(0, 0, 0, 0.14);
  border-radius: 10px;
  background: #f5f5f7;
  color: var(--text-primary);
  font-size: 12px;
  cursor: pointer;
  white-space: nowrap;
}
.ai-key-eye:hover { background: #ebebef; }

.ai-pm-models-head { display: flex; justify-content: space-between; align-items: flex-start; gap: 10px; flex-wrap: wrap; }
.ai-model-toolbar { display: flex; flex-direction: column; gap: 8px; }
.ai-model-search { min-height: 36px !important; font-size: 13px !important; }
.ai-model-batch-btns { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; font-size: 12px; }
.ai-model-counter { color: var(--text-secondary); margin-right: auto; }
.ai-link-btn { border: none; background: transparent; color: var(--accent); font-size: 12px; font-weight: 500; cursor: pointer; padding: 2px 4px; }
.ai-link-btn:hover { text-decoration: underline; }

.ai-model-picker-list {
  max-height: 260px;
  overflow-y: auto;
  border: 1px solid rgba(0, 0, 0, 0.08);
  border-radius: 10px;
  background: #fbfbfd;
  padding: 8px;
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 6px;
}
.ai-model-picker-list .ai-empty-hint {
  grid-column: 1 / -1;
}
.ai-model-row {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 7px 10px;
  border-radius: 8px;
  cursor: pointer;
  font-size: 13px;
  background: #fff;
  border: 1px solid transparent;
  transition: background 0.12s, border-color 0.12s;
}
.ai-model-row:hover { background: rgba(0, 122, 255, 0.04); }
.ai-model-row.checked { background: rgba(0, 122, 255, 0.07); border-color: rgba(0, 122, 255, 0.2); }
.ai-model-row-id { flex: 1; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12.5px; word-break: break-all; }
.ai-default-tag { font-size: 10.5px; padding: 1px 6px; border-radius: 999px; background: var(--accent); color: #fff; font-weight: 600; }
.ai-model-empty-box { padding: 14px; border: 1px dashed rgba(0,0,0,0.16); border-radius: 10px; text-align: center; font-size: 12.5px; color: var(--text-secondary); background: #fbfbfd; }

.ai-manual-model-row { display: flex; gap: 8px; align-items: center; }
.ai-manual-model-row .input { flex: 1; box-sizing: border-box; height: 38px; min-height: 38px; }
.ai-manual-model-row .btn { box-sizing: border-box; height: 38px; min-height: 38px; padding-top: 0; padding-bottom: 0; flex: 0 0 auto; }
.ai-pm-checks { display: flex; flex-direction: column; gap: 8px; }

/* 宽屏桌面优化（1440px+） */
@media (min-width: 1440px) {
  .ai-chat-shell { grid-template-columns: 300px minmax(0, 1fr); gap: 18px; }
}

/* 中等桌面 / 笔记本屏优化（769px–1180px，避免脚本定级与全局设置拥挤溢出） */
@media (max-width: 1180px) and (min-width: 769px) {
  .ai-chat-shell { grid-template-columns: 248px minmax(0, 1fr); gap: 12px; }
  .ai-settings-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .ai-script-form { grid-template-columns: 1fr 1fr; }
  .ai-script-save-wrap { justify-content: flex-end; }
}

@media (max-width: 768px) {
  .ai-page .card { padding: 18px 16px; }
  .ai-page .card-header { gap: 12px; margin-bottom: 16px; padding-bottom: 14px; }
  .ai-card-grid { grid-template-columns: 1fr; }
  .ai-script-form { grid-template-columns: 1fr; gap: 12px; }
  .ai-script-save-btn { width: 100%; }
  .ai-model-picker-list { grid-template-columns: 1fr; max-height: 220px; }
  .ai-modal-overlay { padding: 8px; align-items: flex-end; }
  .ai-provider-modal { max-height: 92dvh; border-radius: 20px 20px 14px 14px; }
  .ai-pm-header, .ai-pm-body, .ai-pm-footer { padding-left: 14px; padding-right: 14px; }
  .ai-pm-footer { padding-bottom: calc(12px + env(safe-area-inset-bottom)); }
  .ai-model-select { min-width: 0; max-width: 100%; flex: 1; }
  .ai-chat-body { padding: 14px; }
  .ai-composer { padding: 8px 12px calc(12px + env(safe-area-inset-bottom)); }
  .ai-composer textarea { min-height: 54px; max-height: 130px; }
  .ai-composer-btns .btn { height: 40px; padding: 0 16px; }
  .ai-page { padding-bottom: calc(96px + env(safe-area-inset-bottom)); }
  .ai-section-stack { padding-bottom: calc(110px + env(safe-area-inset-bottom)); }
  .ai-topbar { justify-content: space-between; }
  .ai-page:has(.ai-chat-shell) { height: calc(100dvh - 68px); min-height: 0; padding-bottom: 10px; overflow: hidden; }
  .ai-chat-shell { grid-template-columns: 1fr; grid-template-rows: minmax(0, 1fr); flex: 1; height: auto; min-height: 0; }
  .ai-chat-main { min-height: 0; height: 100%; }
  .ai-pending-banner { padding: 6px 10px; gap: 6px; min-height: 40px; }
  .ai-banner-btn { height: 30px; padding: 0 9px; font-size: 12px; }
  .ai-approval-card.pending { padding: 12px; }
  .ai-approval-actions { flex-direction: column; align-items: stretch; gap: 8px; }
  .ai-approval-note-input { flex: 0 0 auto; width: 100%; }
  .ai-approval-btn-pair { width: 100%; display: grid; grid-template-columns: 1fr 1fr; gap: 8px; }
  .ai-approval-action-btn { width: 100%; min-height: 42px; font-size: 14px; justify-content: center; }
  .ai-approval-expand-btn { min-height: 32px; }
  .ai-approval-modal-overlay { padding: 0; align-items: flex-end; }
  .ai-approval-sheet { max-width: 100%; max-height: 90dvh; border-radius: 20px 20px 0 0; }
  .ai-approval-sheet-handle { display: block; }
  .ai-approval-sheet-header { padding: 10px 16px 12px; }
  .ai-approval-sheet-body { padding: 14px 16px; }
  .ai-approval-sheet-footer { padding: 12px 16px calc(14px + env(safe-area-inset-bottom)); display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }
  .ai-sheet-btn { width: 100%; min-width: 0; min-height: 44px; justify-content: center; }
  .ai-history-modal { max-height: 90dvh; border-radius: 20px 20px 0 0; padding-bottom: 0; }
  .ai-history-body { padding: 14px 14px calc(18px + env(safe-area-inset-bottom)); }
  .ai-form-grid-2 { grid-template-columns: 1fr; }
  .ai-settings-grid { grid-template-columns: 1fr; }
  .ai-session-pane {
    position: fixed;
    top: 0;
    left: 0;
    bottom: 0;
    width: 82vw;
    max-width: 320px;
    z-index: 1200;
    border-radius: 0 16px 16px 0;
    transform: translateX(-105%);
    transition: transform 0.22s ease;
    padding-top: env(safe-area-inset-top);
    padding-bottom: env(safe-area-inset-bottom);
  }
  .ai-session-pane:not(.open) { visibility: hidden; }
  .ai-session-pane.open { transform: translateX(0); }
  .ai-drawer-mask { position: fixed; inset: 0; background: rgba(0,0,0,0.35); z-index: 1190; }
  .ai-mobile-sessions-btn { display: inline-flex; }
  .ai-quick-grid { grid-template-columns: 1fr; }
  .ai-bubble { max-width: 94%; }
  .ai-composer textarea, .ai-mini-select, .ai-mini-input, .ai-page .input { font-size: 16px; }
  .ai-mini-select, .ai-mini-input { height: 38px; }
  .ai-page .ai-bar-select :deep(.apple-select-trigger) { height: 38px; min-height: 38px; font-size: 16px; }
  .ai-page .ai-bar-select { flex: 1 1 140px; max-width: none; }
  .ai-perm-bar { padding: 8px 12px 0; }
  .ai-perm-segment { height: 38px; }
  .ai-context-bar { padding-left: 12px; padding-right: 12px; }
  .ai-session-head .btn, .ai-context-bar .ai-mobile-sessions-btn { height: 38px; min-height: 38px; }
  .ai-context-bar .ai-mini-input { flex: 1 1 140px; width: auto; min-width: 0; }
  .ai-perm-models { width: 100%; margin-left: 0; flex-wrap: nowrap; }
  .ai-perm-models .ai-bar-select, .ai-perm-models .ai-bar-select.ai-model-select { flex: 1 1 0; min-width: 0; max-width: none; }
}
</style>
