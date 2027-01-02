<script setup lang="ts">
import { ref, computed, onMounted, onBeforeUnmount } from 'vue'
import {
  hostsApi,
  integrationKeysApi,
  requestError,
  type CreateIntegrationKeyPayload,
  type IntegrationApiKey,
  type IntegrationKeyPreset,
  type IntegrationScopeDef,
  type IntegrationScopeRisk,
  type UpdateIntegrationKeyPayload,
} from '../api'
import { appConfirm } from '../dialog'
import { formatTime, parseUtcDate, timeAgo } from '../time'
import AppleSelect, { type AppleSelectOption } from './AppleSelect.vue'
import LoadError from './LoadError.vue'

interface HostOption {
  id: number
  name: string
  host: string
}

interface KeyFormState {
  name: string
  description: string
  scopes: string[]
  allowed_host_ids: number[]
  allowed_vmids_text: string
  allowed_cidrs_text: string
  stop_requires_abuse: boolean
  rate_limit_per_min: number
  expiry_mode: string
  custom_days: number
  enabled: boolean
}

interface SecretModalState {
  mode: 'create' | 'rotate'
  key: IntegrationApiKey
  api_key: string
}

const loading = ref(true)
const loadError = ref('')
const keys = ref<IntegrationApiKey[]>([])
const availableScopes = ref<IntegrationScopeDef[]>([])
const presets = ref<IntegrationKeyPreset[]>([])
const hosts = ref<HostOption[]>([])
const hostsLoadWarning = ref('')

const showRevoked = ref(false)
const showExamples = ref(false)
const notice = ref<{ ok: boolean; text: string } | null>(null)
let noticeTimer: ReturnType<typeof setTimeout> | null = null

const copiedId = ref('')
let copyTimer: ReturnType<typeof setTimeout> | null = null

const busyKeyId = ref<number | null>(null)

// Create / Edit modal state
const showFormModal = ref(false)
const editingKey = ref<IntegrationApiKey | null>(null)
const submitting = ref(false)
const formError = ref('')
const form = ref<KeyFormState>(createEmptyForm())

// One-time plaintext secret modal state
const secretModal = ref<SecretModalState | null>(null)

const apiBaseUrl = computed(() => `${window.location.origin}/api/integration/v1`)

const scopeMap = computed(() => {
  const map = new Map<string, IntegrationScopeDef>()
  for (const s of availableScopes.value) map.set(s.id, s)
  return map
})

const groupedScopes = computed(() => {
  const groups: { group: string; items: IntegrationScopeDef[] }[] = []
  const index = new Map<string, { group: string; items: IntegrationScopeDef[] }>()
  for (const scope of availableScopes.value) {
    const groupName = scope.group || '其他权限'
    let entry = index.get(groupName)
    if (!entry) {
      entry = { group: groupName, items: [] }
      index.set(groupName, entry)
      groups.push(entry)
    }
    entry.items.push(scope)
  }
  return groups
})

const hostMap = computed(() => {
  const map = new Map<number, HostOption>()
  for (const h of hosts.value) map.set(h.id, h)
  return map
})

const revokedCount = computed(() => keys.value.filter(k => Boolean(k.revoked_at)).length)
const activeCount = computed(() => keys.value.filter(k => getKeyStatus(k).code === 'active').length)

const visibleKeys = computed(() => {
  if (showRevoked.value) return keys.value
  return keys.value.filter(k => !k.revoked_at)
})

const hasVmPowerScope = computed(() => form.value.scopes.includes('vms:power'))

const createExpiryOptions: AppleSelectOption[] = [
  { value: 'never', label: '永不过期' },
  { value: '30', label: '30 天' },
  { value: '90', label: '90 天（推荐）' },
  { value: '180', label: '180 天' },
  { value: '365', label: '365 天' },
  { value: 'custom', label: '自定义天数' },
]

const editExpiryOptions: AppleSelectOption[] = [
  { value: 'keep', label: '保持当前到期时间不变' },
  { value: '30', label: '重设为 30 天后到期' },
  { value: '90', label: '重设为 90 天后到期' },
  { value: '180', label: '重设为 180 天后到期' },
  { value: '365', label: '重设为 365 天后到期' },
  { value: 'custom', label: '自定义天数' },
  { value: 'clear', label: '清除到期时间（永不过期）' },
]

const expirySelectOptions = computed(() => (editingKey.value ? editExpiryOptions : createExpiryOptions))

const parsedVmids = computed(() => parseVmidText(form.value.allowed_vmids_text))
const parsedCidrs = computed(() => parseCidrText(form.value.allowed_cidrs_text))

const quickExamples = computed(() => {
  const base = apiBaseUrl.value
  return [
    {
      id: 'ex-health',
      title: '1. 连通性与权限自检',
      method: 'GET',
      endpoint: '/api/integration/v1/health',
      desc: '验证 API Key 有效性、当前授予权限（scopes）、作用域限定及限流配额。',
      code: `curl -sS -H "Authorization: Bearer <API_KEY>" \\\n  "${base}/health"`,
    },
    {
      id: 'ex-abuse',
      title: '2. 读取活跃滥用列表',
      method: 'GET',
      endpoint: '/api/integration/v1/abuse/results?status=detected,confirmed',
      desc: '拉取处于「新发现 / 持续发现」状态的滥用记录，供 IDC 工单或自动化处置轮询。',
      code: `curl -sS -H "Authorization: Bearer <API_KEY>" \\\n  "${base}/abuse/results?status=detected,confirmed"`,
    },
    {
      id: 'ex-stop',
      title: '3. 受控停机（幂等 + UUID 校验）',
      method: 'POST',
      endpoint: '/api/integration/v1/hosts/{host_id}/vms/{vmid}/stop',
      desc: '建议始终携带 Idempotency-Key 防止重试重复触发，并传 expected_vm_uuid 防止 VMID 复用误杀。',
      code: `curl -sS -X POST \\\n  -H "Authorization: Bearer <API_KEY>" \\\n  -H "Content-Type: application/json" \\\n  -H "Idempotency-Key: stop-host1-vm101-20260101" \\\n  -d '{"expected_vm_uuid":"<VM_UUID>","reason":"IDC 滥用工单自动停机"}' \\\n  "${base}/hosts/1/vms/101/stop"`,
    },
    {
      id: 'ex-qos',
      title: '4. 读取 QoS 节点与实时被限速 VM 积分/档位',
      method: 'GET',
      endpoint: '/api/integration/v1/qos/nodes & /qos/vm-states?min_stage=1',
      desc: '查询节点 QoS 运行概览，以及当前处于限速档位（stage >= 1）的 VM 积分与限速状态。',
      code: `# 查看已接入 QoS 的宿主机节点\ncurl -sS -H "Authorization: Bearer <API_KEY>" \\\n  "${base}/qos/nodes"\n\n# 查看当前触发限速（档位 >= 1）的 VM 积分与限速档位\ncurl -sS -H "Authorization: Bearer <API_KEY>" \\\n  "${base}/qos/vm-states?min_stage=1"`,
    },
  ]
})

const secretHealthCurl = computed(() => {
  if (!secretModal.value) return ''
  return `curl -sS -H "Authorization: Bearer ${secretModal.value.api_key}" \\\n  "${apiBaseUrl.value}/health"`
})

function createEmptyForm(): KeyFormState {
  return {
    name: '',
    description: '',
    scopes: [],
    allowed_host_ids: [],
    allowed_vmids_text: '',
    allowed_cidrs_text: '',
    stop_requires_abuse: true,
    rate_limit_per_min: 120,
    expiry_mode: 'never',
    custom_days: 90,
    enabled: true,
  }
}

function showNotice(ok: boolean, text: string) {
  notice.value = { ok, text }
  if (noticeTimer) clearTimeout(noticeTimer)
  noticeTimer = setTimeout(() => {
    notice.value = null
  }, 6000)
}

async function copyText(id: string, text: string) {
  let copied = false
  if (navigator.clipboard && window.isSecureContext) {
    try {
      await navigator.clipboard.writeText(text)
      copied = true
    } catch {
      copied = false
    }
  }
  if (!copied) {
    const textarea = document.createElement('textarea')
    textarea.value = text
    textarea.setAttribute('readonly', '')
    textarea.style.position = 'fixed'
    textarea.style.opacity = '0'
    textarea.style.pointerEvents = 'none'
    document.body.appendChild(textarea)
    try {
      textarea.focus()
      textarea.select()
      copied = document.execCommand('copy')
    } catch {
      copied = false
    } finally {
      if (textarea.parentNode) {
        textarea.parentNode.removeChild(textarea)
      }
    }
  }
  if (copied) {
    copiedId.value = id
    if (copyTimer) clearTimeout(copyTimer)
    copyTimer = setTimeout(() => {
      if (copiedId.value === id) copiedId.value = ''
    }, 2400)
  } else {
    showNotice(false, '浏览器未授予剪贴板权限，请手动选中文本复制')
  }
}

async function loadAll() {
  loading.value = true
  loadError.value = ''
  hostsLoadWarning.value = ''
  try {
    const [keysResult, hostsResult] = await Promise.allSettled([
      integrationKeysApi.list(),
      hostsApi.list(),
    ])

    if (keysResult.status === 'rejected') {
      loadError.value = requestError(keysResult.reason)
      return
    }
    const res = keysResult.value
    if (!res?.ok || !res.data) {
      loadError.value = res?.error || '无法加载集成 API 密钥列表，请重试'
      return
    }
    keys.value = Array.isArray(res.data.keys) ? res.data.keys : []
    availableScopes.value = Array.isArray(res.data.available_scopes) ? res.data.available_scopes : []
    presets.value = Array.isArray(res.data.presets) ? res.data.presets : []

    if (hostsResult.status === 'fulfilled' && hostsResult.value?.ok && Array.isArray(hostsResult.value.data)) {
      hosts.value = hostsResult.value.data.map((h: any) => ({
        id: Number(h.id),
        name: String(h.name || `主机 #${h.id}`),
        host: String(h.host || ''),
      }))
    } else {
      hostsLoadWarning.value = '宿主机列表暂未加载完成，已配置的主机 ID 仍会正常保留。'
    }
  } catch (e) {
    loadError.value = requestError(e)
  } finally {
    loading.value = false
  }
}

function isExpired(k: IntegrationApiKey): boolean {
  if (k.revoked_at || !k.expires_at) return false
  const d = parseUtcDate(k.expires_at)
  return !isNaN(d.getTime()) && d.getTime() <= Date.now()
}

function getKeyStatus(k: IntegrationApiKey): { code: 'revoked' | 'disabled' | 'expired' | 'active'; label: string; cls: string } {
  if (k.revoked_at) return { code: 'revoked', label: '已吊销', cls: 'badge-unknown' }
  if (!k.enabled) return { code: 'disabled', label: '已停用', cls: 'badge-offline' }
  if (isExpired(k)) return { code: 'expired', label: '已过期', cls: 'badge-confirmed' }
  return { code: 'active', label: '启用中', cls: 'badge-online' }
}

function formatKeyPrefix(prefix: string): string {
  if (!prefix) return '—'
  return prefix.endsWith('...') ? prefix : `${prefix}...`
}

function scopeMeta(scopeId: string): { label: string; description: string; risk: IntegrationScopeRisk } {
  const def = scopeMap.value.get(scopeId)
  if (def) {
    return { label: def.label, description: def.description, risk: def.risk }
  }
  return { label: scopeId, description: scopeId, risk: 'read' }
}

function riskLabel(risk: IntegrationScopeRisk): string {
  if (risk === 'high') return '高危'
  if (risk === 'write') return '写入'
  return '只读'
}

function hostScopeSummary(ids: number[]): { text: string; title: string } {
  if (!ids || ids.length === 0) {
    return { text: '全部主机', title: '不限制宿主机范围' }
  }
  const names = ids.map(id => {
    const h = hostMap.value.get(id)
    return h ? h.name : `主机 #${id}`
  })
  const preview = names.slice(0, 3).join('、')
  const suffix = names.length > 3 ? ` 等 ${names.length} 台` : ''
  return {
    text: `限定 ${ids.length} 台主机（${preview}${suffix}）`,
    title: names.join('、'),
  }
}

function vmidScopeSummary(vmids: string[]): { text: string; title: string } {
  if (!vmids || vmids.length === 0) {
    return { text: '不限 VM', title: '不限制 VMID 范围' }
  }
  const preview = vmids.slice(0, 4).join(', ')
  const suffix = vmids.length > 4 ? ` 等 ${vmids.length} 个` : ''
  return {
    text: `限定 ${vmids.length} 个 VM（${preview}${suffix}）`,
    title: vmids.join(', '),
  }
}

function cidrScopeSummary(cidrs: string[]): { text: string; title: string } {
  if (!cidrs || cidrs.length === 0) {
    return { text: '不限来源 IP', title: '允许任意来源 IP 访问' }
  }
  const preview = cidrs.slice(0, 2).join(', ')
  const suffix = cidrs.length > 2 ? ` 等 ${cidrs.length} 条` : ''
  return {
    text: `IP 白名单 ${cidrs.length} 条（${preview}${suffix}）`,
    title: cidrs.join('\n'),
  }
}

function parseVmidText(raw: string): { valid: string[]; invalid: string[] } {
  const tokens = raw
    .split(/[\s,，;；]+/)
    .map(s => s.trim())
    .filter(Boolean)
  const valid: string[] = []
  const invalid: string[] = []
  const seen = new Set<string>()
  for (const token of tokens) {
    if (/^\d+$/.test(token)) {
      const stripped = token.replace(/^0+/, '')
      if (stripped.length >= 1 && stripped.length <= 9) {
        const num = Number(stripped)
        if (Number.isInteger(num) && num >= 1 && num <= 999999999) {
          const normalized = String(num)
          if (!seen.has(normalized)) {
            seen.add(normalized)
            valid.push(normalized)
          }
          continue
        }
      }
    }
    invalid.push(token)
  }
  return { valid, invalid }
}

function isValidIpv4(ip: string): boolean {
  const parts = ip.split('.')
  if (parts.length !== 4) return false
  return parts.every(part => {
    if (!/^\d{1,3}$/.test(part)) return false
    if (part.length > 1 && part.startsWith('0')) return false
    const n = Number(part)
    return n >= 0 && n <= 255
  })
}

function isValidIpv6(ip: string): boolean {
  if (!ip.includes(':') || /[^0-9a-fA-F:.]/.test(ip)) return false
  const doubleColons = ip.split('::')
  if (doubleColons.length > 2) return false
  const validateGroup = (g: string) => /^[0-9a-fA-F]{1,4}$/.test(g)
  const checkSide = (side: string, allowIpv4Tail: boolean): number | null => {
    if (!side) return 0
    const parts = side.split(':')
    let count = 0
    for (let i = 0; i < parts.length; i++) {
      const part = parts[i] ?? ''
      if (allowIpv4Tail && i === parts.length - 1 && part.includes('.')) {
        if (!isValidIpv4(part)) return null
        count += 2
      } else {
        if (!validateGroup(part)) return null
        count += 1
      }
    }
    return count
  }
  if (doubleColons.length === 2) {
    const leftCount = checkSide(doubleColons[0] ?? '', false)
    const rightCount = checkSide(doubleColons[1] ?? '', true)
    if (leftCount === null || rightCount === null) return false
    return leftCount + rightCount <= 7
  }
  const total = checkSide(ip, true)
  return total === 8
}

function isValidIpOrCidr(entry: string): boolean {
  if (!entry || /\s/.test(entry)) return false
  const slashIdx = entry.indexOf('/')
  if (slashIdx === -1) {
    return isValidIpv4(entry) || isValidIpv6(entry)
  }
  if (entry.indexOf('/', slashIdx + 1) !== -1) return false
  const addr = entry.slice(0, slashIdx)
  const prefixStr = entry.slice(slashIdx + 1)
  if (!/^\d{1,3}$/.test(prefixStr)) return false
  const prefix = Number(prefixStr)
  if (isValidIpv4(addr)) return prefix >= 0 && prefix <= 32
  if (isValidIpv6(addr)) return prefix >= 0 && prefix <= 128
  return false
}

function parseCidrText(raw: string): { valid: string[]; invalid: string[] } {
  const tokens = raw
    .split(/[\r\n,，;；]+/)
    .map(s => s.trim())
    .filter(Boolean)
  const valid: string[] = []
  const invalid: string[] = []
  const seen = new Set<string>()
  for (const token of tokens) {
    if (isValidIpOrCidr(token)) {
      if (!seen.has(token)) {
        seen.add(token)
        valid.push(token)
      }
    } else {
      invalid.push(token)
    }
  }
  return { valid, invalid }
}

function openCreateModal() {
  editingKey.value = null
  formError.value = ''
  const next = createEmptyForm()
  if (presets.value.length > 0) {
    const first = presets.value[0]
    if (first) {
      next.scopes = [...first.scopes]
      next.stop_requires_abuse = first.stop_requires_abuse
    }
  }
  form.value = next
  showFormModal.value = true
}

function openEditModal(k: IntegrationApiKey) {
  editingKey.value = k
  formError.value = ''
  form.value = {
    name: k.name,
    description: k.description || '',
    scopes: [...(k.scopes || [])],
    allowed_host_ids: [...(k.allowed_host_ids || [])],
    allowed_vmids_text: (k.allowed_vmids || []).join(', '),
    allowed_cidrs_text: (k.allowed_cidrs || []).join('\n'),
    stop_requires_abuse: k.stop_requires_abuse,
    rate_limit_per_min: k.rate_limit_per_min || 120,
    expiry_mode: 'keep',
    custom_days: 90,
    enabled: k.enabled,
  }
  showFormModal.value = true
}

function closeFormModal() {
  if (submitting.value) return
  showFormModal.value = false
}

function applyPreset(preset: IntegrationKeyPreset) {
  form.value.scopes = [...preset.scopes]
  form.value.stop_requires_abuse = preset.stop_requires_abuse
  formError.value = ''
}

function isPresetActive(preset: IntegrationKeyPreset): boolean {
  if (form.value.stop_requires_abuse !== preset.stop_requires_abuse) return false
  if (form.value.scopes.length !== preset.scopes.length) return false
  const set = new Set(form.value.scopes)
  return preset.scopes.every(s => set.has(s))
}

function toggleScope(scopeId: string) {
  const idx = form.value.scopes.indexOf(scopeId)
  if (idx >= 0) {
    form.value.scopes.splice(idx, 1)
  } else {
    form.value.scopes.push(scopeId)
  }
}

function selectGroupScopes(items: IntegrationScopeDef[]) {
  const set = new Set(form.value.scopes)
  for (const item of items) set.add(item.id)
  form.value.scopes = Array.from(set)
}

function clearGroupScopes(items: IntegrationScopeDef[]) {
  const removeSet = new Set(items.map(i => i.id))
  form.value.scopes = form.value.scopes.filter(s => !removeSet.has(s))
}

function groupSelectedCount(items: IntegrationScopeDef[]): number {
  const set = new Set(form.value.scopes)
  return items.filter(i => set.has(i.id)).length
}

function toggleHostSelection(hostId: number) {
  const idx = form.value.allowed_host_ids.indexOf(hostId)
  if (idx >= 0) {
    form.value.allowed_host_ids.splice(idx, 1)
  } else {
    form.value.allowed_host_ids.push(hostId)
  }
}

async function submitForm() {
  formError.value = ''
  const name = form.value.name.trim()
  const description = form.value.description.trim()
  if (!name) {
    formError.value = '请填写密钥名称'
    return
  }
  if (name.length > 64) {
    formError.value = '密钥名称不能超过 64 个字符'
    return
  }
  if (description.length > 512) {
    formError.value = '备注说明不能超过 512 个字符'
    return
  }
  if (form.value.scopes.length === 0) {
    formError.value = '请至少勾选一项 API 权限'
    return
  }
  if (form.value.allowed_host_ids.length > 500) {
    formError.value = '允许访问的宿主机最多选择 500 台'
    return
  }
  if (parsedVmids.value.invalid.length > 0) {
    formError.value = `允许 VMID 格式无效（仅支持 1-999999999 之间的正整数）：${parsedVmids.value.invalid.slice(0, 5).join('、')}`
    return
  }
  if (parsedVmids.value.valid.length > 1000) {
    formError.value = '允许 VMID 最多填写 1000 个'
    return
  }
  if (parsedCidrs.value.invalid.length > 0) {
    formError.value = `允许来源 IP / CIDR 格式无效：${parsedCidrs.value.invalid.slice(0, 3).join('、')}`
    return
  }
  if (parsedCidrs.value.valid.length > 64) {
    formError.value = '允许来源 IP / CIDR 白名单最多填写 64 条'
    return
  }
  const rateLimit = Number(form.value.rate_limit_per_min)
  if (!Number.isInteger(rateLimit) || rateLimit < 1 || rateLimit > 6000) {
    formError.value = '速率限制必须为 1 至 6000 之间的整数'
    return
  }

  let expiresInDays: number | null | undefined = undefined
  let clearExpiry: boolean | undefined = undefined
  if (form.value.expiry_mode === 'never') {
    expiresInDays = null
  } else if (form.value.expiry_mode === 'clear') {
    clearExpiry = true
  } else if (form.value.expiry_mode === 'custom') {
    const days = Number(form.value.custom_days)
    if (!Number.isInteger(days) || days < 1 || days > 3650) {
      formError.value = '自定义有效期必须为 1 至 3650 天之间的整数'
      return
    }
    expiresInDays = days
  } else if (form.value.expiry_mode !== 'keep') {
    expiresInDays = Number(form.value.expiry_mode)
  }

  submitting.value = true
  try {
    if (!editingKey.value) {
      const payload: CreateIntegrationKeyPayload = {
        name,
        description: form.value.description.trim(),
        scopes: [...form.value.scopes],
        allowed_host_ids: [...form.value.allowed_host_ids],
        allowed_vmids: [...parsedVmids.value.valid],
        allowed_cidrs: [...parsedCidrs.value.valid],
        stop_requires_abuse: form.value.stop_requires_abuse,
        rate_limit_per_min: rateLimit,
        expires_in_days: expiresInDays ?? null,
      }
      const res = await integrationKeysApi.create(payload)
      if (!res?.ok || !res.data) {
        formError.value = res?.error || '创建 API Key 失败'
        return
      }
      showFormModal.value = false
      secretModal.value = {
        mode: 'create',
        key: res.data.key,
        api_key: res.data.api_key,
      }
      showNotice(true, `API Key「${res.data.key.name}」已创建，请立即复制并妥善保存明文密钥`)
      await loadAll()
    } else {
      const payload: UpdateIntegrationKeyPayload = {
        name,
        description: form.value.description.trim(),
        scopes: [...form.value.scopes],
        allowed_host_ids: [...form.value.allowed_host_ids],
        allowed_vmids: [...parsedVmids.value.valid],
        allowed_cidrs: [...parsedCidrs.value.valid],
        stop_requires_abuse: form.value.stop_requires_abuse,
        rate_limit_per_min: rateLimit,
        enabled: form.value.enabled,
      }
      if (clearExpiry) {
        payload.clear_expiry = true
      } else if (expiresInDays !== undefined) {
        payload.expires_in_days = expiresInDays
      }
      const res = await integrationKeysApi.update(editingKey.value.id, payload)
      if (!res?.ok) {
        formError.value = res?.error || '更新 API Key 失败'
        return
      }
      showFormModal.value = false
      showNotice(true, `API Key「${name}」配置已更新`)
      await loadAll()
    }
  } catch (e) {
    formError.value = requestError(e)
  } finally {
    submitting.value = false
  }
}

async function toggleKeyEnabled(k: IntegrationApiKey) {
  if (k.revoked_at || busyKeyId.value !== null) return
  const nextEnabled = !k.enabled
  if (!nextEnabled) {
    const confirmed = await appConfirm(
      `确定停用密钥「${k.name}」（${formatKeyPrefix(k.key_prefix)}）？停用后使用该密钥的外部请求将立即返回 401/403，后续可随时重新启用。`,
      { title: '停用 API Key', confirmText: '停用', danger: true }
    )
    if (!confirmed) return
  }
  busyKeyId.value = k.id
  try {
    const res = await integrationKeysApi.update(k.id, { enabled: nextEnabled })
    if (res?.ok) {
      showNotice(true, `密钥「${k.name}」已${nextEnabled ? '启用' : '停用'}`)
      await loadAll()
    } else {
      showNotice(false, res?.error || '操作失败')
    }
  } catch (e) {
    showNotice(false, requestError(e))
  } finally {
    busyKeyId.value = null
  }
}

async function rotateKey(k: IntegrationApiKey) {
  if (k.revoked_at || busyKeyId.value !== null) return
  const confirmed = await appConfirm(
    `确定轮换密钥「${k.name}」（${formatKeyPrefix(k.key_prefix)}）？轮换后旧密钥会立即失效，原有权限、白名单与限流配置保持不变，新密钥明文仅展示一次。`,
    { title: '轮换 API Key', confirmText: '确认轮换', danger: true }
  )
  if (!confirmed) return
  busyKeyId.value = k.id
  try {
    const res = await integrationKeysApi.rotate(k.id)
    if (res?.ok && res.data) {
      secretModal.value = {
        mode: 'rotate',
        key: res.data.key,
        api_key: res.data.api_key,
      }
      showNotice(true, `密钥「${k.name}」已轮换，请立即更新外部 IDC 面板中的密钥配置`)
      await loadAll()
    } else {
      showNotice(false, res?.error || '轮换密钥失败')
    }
  } catch (e) {
    showNotice(false, requestError(e))
  } finally {
    busyKeyId.value = null
  }
}

async function revokeKey(k: IntegrationApiKey) {
  if (k.revoked_at || busyKeyId.value !== null) return
  const confirmed = await appConfirm(
    `确定永久吊销密钥「${k.name}」（${formatKeyPrefix(k.key_prefix)}）？吊销后该密钥将立即永久失效，不可恢复或重新启用，历史审计记录会保留。`,
    { title: '吊销 API Key', confirmText: '永久吊销', danger: true }
  )
  if (!confirmed) return
  busyKeyId.value = k.id
  try {
    const res = await integrationKeysApi.revoke(k.id)
    if (res?.ok) {
      showNotice(true, `密钥「${k.name}」已永久吊销`)
      await loadAll()
    } else {
      showNotice(false, res?.error || '吊销密钥失败')
    }
  } catch (e) {
    showNotice(false, requestError(e))
  } finally {
    busyKeyId.value = null
  }
}

onMounted(loadAll)

onBeforeUnmount(() => {
  if (noticeTimer) clearTimeout(noticeTimer)
  if (copyTimer) clearTimeout(copyTimer)
})
</script>

<template>
  <div class="integration-api-section">
    <!-- Notice Bar -->
    <div
      v-if="notice"
      class="notice-bar"
      role="status"
      :class="notice.ok ? 'ia-notice-ok' : 'ia-notice-err'"
    >
      <span class="ia-notice-icon" aria-hidden="true">{{ notice.ok ? '✓' : '!' }}</span>
      <span style="flex: 1; min-width: 0;">{{ notice.text }}</span>
      <button type="button" class="btn btn-sm btn-secondary" @click="notice = null">关闭</button>
    </div>

    <!-- Top Overview Card -->
    <div class="card ia-overview-card">
      <div class="ia-overview-head">
        <div class="ia-overview-title-wrap">
          <div class="ia-title-row">
            <h2 class="ia-title">对外集成 API（IDC 面板适配）</h2>
            <span class="badge badge-online" v-if="!loading && !loadError">活跃密钥 {{ activeCount }}</span>
          </div>
          <p class="ia-subtitle">
            为 WHMCS、魔方财务及自研 IDC 业务面板提供独立 API Key 鉴权，与管理后台登录会话完全隔离，支持按权限、宿主机、VMID 与来源 IP 精细授权并全量审计。
          </p>
        </div>
        <div class="page-actions ia-overview-actions">
          <button type="button" class="btn btn-secondary" @click="showExamples = !showExamples">
            {{ showExamples ? '收起快速接入示例' : '快速接入示例' }}
          </button>
          <button type="button" class="btn btn-primary" :disabled="loading || !!loadError" @click="openCreateModal">
            + 新建 API Key
          </button>
        </div>
      </div>

      <!-- Base URL Copy Box -->
      <div class="ia-baseurl-bar">
        <div class="ia-baseurl-label">接口基地址（Base URL）</div>
        <div class="ia-baseurl-row">
          <code class="ia-baseurl-code">{{ apiBaseUrl }}</code>
          <button
            type="button"
            class="btn btn-sm btn-secondary"
            @click="copyText('base-url', apiBaseUrl)"
          >
            {{ copiedId === 'base-url' ? '✓ 已复制' : '复制地址' }}
          </button>
        </div>
      </div>

      <!-- Cloudflare / Reverse Proxy Notice -->
      <div class="ia-cf-callout" role="note">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" width="18" height="18" class="ia-cf-icon" aria-hidden="true">
          <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
          <line x1="12" y1="8" x2="12" y2="12"/>
          <line x1="12" y1="16" x2="12.01" y2="16"/>
        </svg>
        <div class="ia-cf-body">
          <strong>Cloudflare / 反向代理安全建议：</strong>
          如需外部 IDC 业务机直接调用，建议在 Cloudflare WAF 或反向代理中<strong>仅对 <code>/api/integration/v1/*</code> 路径放行</strong>，并配合下方密钥的「允许来源 IP / CIDR」白名单双重限制；切勿放宽整个管理后台的防护规则。
        </div>
      </div>
    </div>

    <!-- Collapsible Quickstart Examples Card -->
    <div v-if="showExamples" class="card ia-examples-card">
      <div class="ia-section-head">
        <div>
          <h3 class="ia-section-title">快速接入示例（IDC 常用调用）</h3>
          <p class="ia-section-desc">所有集成接口均使用 <code>Authorization: Bearer &lt;API_KEY&gt;</code> 请求头鉴权。</p>
        </div>
        <button type="button" class="btn btn-sm btn-secondary" @click="showExamples = false">收起</button>
      </div>
      <div class="ia-examples-grid">
        <div v-for="ex in quickExamples" :key="ex.id" class="ia-example-item">
          <div class="ia-example-top">
            <div class="ia-example-meta">
              <div class="ia-example-title">{{ ex.title }}</div>
              <div class="ia-example-endpoint">
                <span class="ia-method-tag" :class="ex.method === 'POST' ? 'ia-method-post' : 'ia-method-get'">{{ ex.method }}</span>
                <code>{{ ex.endpoint }}</code>
              </div>
            </div>
            <button
              type="button"
              class="btn btn-sm btn-secondary"
              @click="copyText(ex.id, ex.code)"
            >
              {{ copiedId === ex.id ? '✓ 已复制' : '复制命令' }}
            </button>
          </div>
          <p class="ia-example-desc">{{ ex.desc }}</p>
          <pre class="ia-code-block"><code>{{ ex.code }}</code></pre>
        </div>
      </div>
    </div>

    <!-- Load Error -->
    <LoadError v-if="loadError" :message="loadError" @retry="loadAll" />

    <!-- Keys List Card -->
    <div v-else class="card ia-keys-card">
      <div class="ia-section-head ia-keys-head">
        <div>
          <h3 class="ia-section-title">
            API 密钥列表
            <span class="ia-count-muted">（{{ visibleKeys.length }} / {{ keys.length }}）</span>
          </h3>
          <p class="ia-section-desc">密钥原文仅在创建或轮换时展示一次，服务端仅保存不可逆哈希。</p>
        </div>
        <div class="ia-list-controls">
          <label class="ia-toggle-check">
            <input type="checkbox" v-model="showRevoked" />
            <span>显示已吊销<span v-if="revokedCount > 0">（{{ revokedCount }}）</span></span>
          </label>
          <button type="button" class="btn btn-sm btn-secondary" :disabled="loading" @click="loadAll">
            刷新
          </button>
        </div>
      </div>

      <div v-if="loading" class="ia-loading-box">
        <div class="spinner" style="margin: 0 auto;"></div>
      </div>

      <div v-else-if="visibleKeys.length === 0" class="empty-state ia-empty">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true">
          <path d="M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4"/>
        </svg>
        <p v-if="keys.length === 0">还没有创建任何集成 API Key</p>
        <p v-else>当前没有活跃或停用中的密钥（另有 {{ revokedCount }} 条已吊销密钥已隐藏）</p>
        <div class="ia-empty-actions">
          <button type="button" class="btn btn-primary" @click="openCreateModal">+ 新建 API Key</button>
          <button v-if="revokedCount > 0 && !showRevoked" type="button" class="btn btn-secondary" @click="showRevoked = true">
            查看已吊销密钥（{{ revokedCount }}）
          </button>
        </div>
      </div>

      <div v-else class="ia-key-list">
        <article
          v-for="k in visibleKeys"
          :key="k.id"
          class="ia-key-card"
          :class="{ 'ia-key-card-revoked': Boolean(k.revoked_at), 'ia-key-card-disabled': !k.revoked_at && !k.enabled }"
        >
          <div class="ia-key-top">
            <div class="ia-key-ident">
              <div class="ia-key-name-row">
                <span class="ia-key-name">{{ k.name }}</span>
                <span class="badge" :class="getKeyStatus(k).cls">{{ getKeyStatus(k).label }}</span>
                <code class="ia-key-prefix" title="密钥前缀（用于审计检索）">{{ formatKeyPrefix(k.key_prefix) }}</code>
              </div>
              <p v-if="k.description" class="ia-key-desc">{{ k.description }}</p>
            </div>

            <div class="ia-key-actions">
              <template v-if="!k.revoked_at">
                <button
                  type="button"
                  class="btn btn-sm btn-secondary"
                  :disabled="busyKeyId === k.id"
                  @click="openEditModal(k)"
                >
                  编辑
                </button>
                <button
                  type="button"
                  class="btn btn-sm btn-secondary"
                  :disabled="busyKeyId === k.id"
                  @click="toggleKeyEnabled(k)"
                >
                  {{ k.enabled ? '停用' : '启用' }}
                </button>
                <button
                  type="button"
                  class="btn btn-sm btn-secondary"
                  :disabled="busyKeyId === k.id"
                  @click="rotateKey(k)"
                >
                  轮换密钥
                </button>
                <button
                  type="button"
                  class="btn btn-sm btn-danger"
                  :disabled="busyKeyId === k.id"
                  @click="revokeKey(k)"
                >
                  吊销
                </button>
              </template>
              <span v-else class="ia-revoked-note">只读归档（已于 {{ formatTime(k.revoked_at) }} 吊销）</span>
            </div>
          </div>

          <!-- Scopes Badges -->
          <div class="ia-scopes-row">
            <span class="ia-row-label">权限</span>
            <div class="ia-scope-pills">
              <span
                v-for="scopeId in k.scopes"
                :key="scopeId"
                class="ia-scope-pill"
                :class="'ia-risk-' + scopeMeta(scopeId).risk"
                :title="`${scopeId}：${scopeMeta(scopeId).description}`"
              >
                <span class="ia-risk-dot" aria-hidden="true"></span>
                <span>{{ scopeMeta(scopeId).label }}</span>
              </span>
              <span v-if="!k.scopes || k.scopes.length === 0" class="ia-muted-inline">无权限</span>
            </div>
          </div>

          <!-- Scope & Guardrail Summary -->
          <div class="ia-meta-grid">
            <div class="ia-meta-item" :title="hostScopeSummary(k.allowed_host_ids).title">
              <span class="ia-meta-label">主机范围</span>
              <span class="ia-meta-value">{{ hostScopeSummary(k.allowed_host_ids).text }}</span>
            </div>
            <div class="ia-meta-item" :title="vmidScopeSummary(k.allowed_vmids).title">
              <span class="ia-meta-label">VM 范围</span>
              <span class="ia-meta-value">{{ vmidScopeSummary(k.allowed_vmids).text }}</span>
            </div>
            <div class="ia-meta-item" :title="cidrScopeSummary(k.allowed_cidrs).title">
              <span class="ia-meta-label">IP 白名单</span>
              <span class="ia-meta-value">{{ cidrScopeSummary(k.allowed_cidrs).text }}</span>
            </div>
            <div class="ia-meta-item">
              <span class="ia-meta-label">速率限制</span>
              <span class="ia-meta-value">{{ k.rate_limit_per_min }} 次/分</span>
            </div>
            <div class="ia-meta-item">
              <span class="ia-meta-label">最近调用</span>
              <span class="ia-meta-value">
                <template v-if="k.last_used_at">
                  <span :title="formatTime(k.last_used_at)">{{ timeAgo(k.last_used_at) }}</span>
                  <span class="ia-meta-sep">·</span>
                  <code class="ia-inline-code">{{ k.last_used_ip || '未知 IP' }}</code>
                </template>
                <span v-else class="ia-muted-inline">尚未使用</span>
              </span>
            </div>
            <div class="ia-meta-item">
              <span class="ia-meta-label">到期时间</span>
              <span class="ia-meta-value" :class="{ 'ia-text-danger': isExpired(k) }">
                <template v-if="k.expires_at">
                  {{ formatTime(k.expires_at) }}
                  <span v-if="isExpired(k)">（已过期）</span>
                </template>
                <template v-else>永不过期</template>
              </span>
            </div>
          </div>

          <!-- Footer Guardrail & Creator Info -->
          <div class="ia-key-foot">
            <div class="ia-guardrail-tags">
              <template v-if="k.scopes.includes('vms:power')">
                <span v-if="k.stop_requires_abuse" class="ia-guard-chip ia-guard-safe">
                  已开启护栏：仅滥用可停机
                </span>
                <span v-else class="ia-guard-chip ia-guard-warn">
                  高权限：允许停机任意作用域 VM
                </span>
              </template>
              <span v-else class="ia-guard-chip ia-guard-neutral">无 VM 电源操作权限</span>
            </div>
            <div class="ia-creator-info">
              创建人：{{ k.created_by || '—' }}
              <template v-if="k.created_at"> · 创建于 {{ formatTime(k.created_at) }}</template>
            </div>
          </div>
        </article>
      </div>
    </div>

    <!-- Create / Edit Key Modal -->
    <div v-if="showFormModal" class="modal-overlay" @click.self="closeFormModal">
      <div class="modal ia-form-modal">
        <div class="modal-header ia-modal-header">
          <div>{{ editingKey ? '编辑 API Key' : '新建 API Key' }}</div>
          <p class="ia-modal-sub">
            {{ editingKey ? `正在修改「${editingKey.name}」（${formatKeyPrefix(editingKey.key_prefix)}）的权限与安全约束` : '遵循最小权限原则，仅授予 IDC 面板实际需要的接口与作用域' }}
          </p>
        </div>

        <div class="modal-body ia-modal-body">
          <div v-if="formError" class="ia-form-error" role="alert">{{ formError }}</div>

          <!-- Quick Presets -->
          <div v-if="presets.length > 0" class="form-group">
            <div class="form-label">快速预设（一键填充权限与安全护栏）</div>
            <div class="ia-presets-grid">
              <button
                v-for="preset in presets"
                :key="preset.id"
                type="button"
                class="ia-preset-btn"
                :class="{ active: isPresetActive(preset) }"
                @click="applyPreset(preset)"
              >
                <div class="ia-preset-title">{{ preset.label }}</div>
                <div class="ia-preset-desc">{{ preset.description }}</div>
              </button>
            </div>
          </div>

          <!-- Basic Info -->
          <div class="ia-form-two-col">
            <div class="form-group">
              <label class="form-label" for="ia-key-name">密钥名称 <span class="ia-required">*</span></label>
              <input
                id="ia-key-name"
                class="form-input"
                v-model="form.name"
                placeholder="如：WHMCS 生产环境 / 滥用自动处置"
                maxlength="64"
              />
            </div>
            <div class="form-group">
              <label class="form-label" for="ia-key-desc">备注说明</label>
              <input
                id="ia-key-desc"
                class="form-input"
                v-model="form.description"
                placeholder="可选：说明调用方系统或负责人"
                maxlength="512"
              />
            </div>
          </div>

          <div v-if="editingKey" class="form-group">
            <label class="ia-inline-check">
              <input type="checkbox" v-model="form.enabled" />
              <span>启用此 API Key（取消勾选将立即暂停该密钥的所有调用）</span>
            </label>
          </div>

          <!-- Permission Matrix -->
          <div class="form-group">
            <div class="ia-label-row">
              <span class="form-label" style="margin-bottom: 0;">权限矩阵 <span class="ia-required">*</span></span>
              <span class="ia-muted-inline">已选 {{ form.scopes.length }} / {{ availableScopes.length }} 项</span>
            </div>
            <div class="ia-scope-groups">
              <div v-for="grp in groupedScopes" :key="grp.group" class="ia-scope-group">
                <div class="ia-scope-group-head">
                  <span class="ia-scope-group-title">
                    {{ grp.group }}
                    <span class="ia-muted-inline">（{{ groupSelectedCount(grp.items) }}/{{ grp.items.length }}）</span>
                  </span>
                  <div class="ia-scope-group-ops">
                    <button type="button" class="ia-link-btn" @click="selectGroupScopes(grp.items)">全选</button>
                    <span class="ia-muted-inline">·</span>
                    <button type="button" class="ia-link-btn" @click="clearGroupScopes(grp.items)">清空</button>
                  </div>
                </div>
                <div class="ia-scope-options">
                  <label
                    v-for="item in grp.items"
                    :key="item.id"
                    class="ia-scope-option"
                    :class="{ checked: form.scopes.includes(item.id) }"
                  >
                    <input
                      type="checkbox"
                      :checked="form.scopes.includes(item.id)"
                      @change="toggleScope(item.id)"
                    />
                    <div class="ia-scope-option-body">
                      <div class="ia-scope-option-head">
                        <span class="ia-scope-option-label">{{ item.label }}</span>
                        <span class="ia-risk-tag" :class="'ia-risk-' + item.risk">{{ riskLabel(item.risk) }}</span>
                      </div>
                      <div class="ia-scope-option-desc">{{ item.description }}</div>
                      <code class="ia-scope-option-id">{{ item.id }}</code>
                    </div>
                  </label>
                </div>
              </div>
            </div>
          </div>

          <!-- Security Guardrails -->
          <div class="ia-guardrail-box">
            <div class="ia-guardrail-heading">安全护栏与作用域限制</div>

            <!-- stop_requires_abuse (highlighted when vms:power is selected) -->
            <div
              v-if="hasVmPowerScope"
              class="ia-abuse-guard"
              :class="form.stop_requires_abuse ? 'ia-abuse-guard-on' : 'ia-abuse-guard-off'"
            >
              <label class="ia-inline-check ia-abuse-check">
                <input type="checkbox" v-model="form.stop_requires_abuse" />
                <span>
                  <strong>仅允许停机当前命中滥用的 VM</strong>（强烈推荐开启；关闭后允许对作用域内任意 VM 执行开/关/重启）
                </span>
              </label>
              <p v-if="form.stop_requires_abuse" class="ia-abuse-hint-text">
                开启后，停机将自动绑定滥用记录中的 SMBIOS UUID 并在宿主机实时复核，防止 VMID 复用误停干净新机。
              </p>
              <p v-else class="ia-abuse-warn-text">
                注意：已关闭滥用停机护栏，该密钥可对所选主机/VM 范围内的任意虚拟机执行电源控制，请务必同时限制主机范围与来源 IP 白名单。
              </p>
            </div>

            <!-- Allowed Hosts Multi-select -->
            <div class="form-group">
              <div class="ia-label-row">
                <span class="form-label" style="margin-bottom: 0;">允许访问的宿主机</span>
                <button
                  v-if="form.allowed_host_ids.length > 0"
                  type="button"
                  class="ia-link-btn"
                  @click="form.allowed_host_ids = []"
                >
                  清空已选（恢复全部主机）
                </button>
              </div>
              <p v-if="hostsLoadWarning" class="ia-field-hint ia-text-warn">{{ hostsLoadWarning }}</p>
              <div v-if="hosts.length > 0" class="ia-hosts-grid">
                <label
                  v-for="h in hosts"
                  :key="h.id"
                  class="ia-host-chip"
                  :class="{ checked: form.allowed_host_ids.includes(h.id) }"
                >
                  <input
                    type="checkbox"
                    :checked="form.allowed_host_ids.includes(h.id)"
                    @change="toggleHostSelection(h.id)"
                  />
                  <span class="ia-host-chip-text">
                    <span class="ia-host-chip-name">{{ h.name }}</span>
                    <code v-if="h.host" class="ia-host-chip-ip">{{ h.host }}</code>
                  </span>
                </label>
              </div>
              <p v-if="form.allowed_host_ids.length > 500" class="ia-field-error">
                已选择 {{ form.allowed_host_ids.length }} 台宿主机，超过上限（最多 500 台）。
              </p>
              <p v-else class="ia-field-hint">
                {{ form.allowed_host_ids.length === 0 ? '未勾选任何主机 = 允许访问全部主机。' : `已限定 ${form.allowed_host_ids.length} 台宿主机，其余主机请求将被拒绝。` }}
              </p>
            </div>

            <!-- Allowed VMIDs -->
            <div class="form-group">
              <label class="form-label" for="ia-allowed-vmids">允许 VMID（可选）</label>
              <input
                id="ia-allowed-vmids"
                class="form-input"
                v-model="form.allowed_vmids_text"
                placeholder="例如：101, 102, 205（逗号、空格或换行分隔，留空不限）"
              />
              <p v-if="parsedVmids.invalid.length > 0" class="ia-field-error">
                以下 VMID 无效（仅支持 1-999999999 之间的正整数）：{{ parsedVmids.invalid.join('、') }}
              </p>
              <p v-else-if="parsedVmids.valid.length > 1000" class="ia-field-error">
                已识别 {{ parsedVmids.valid.length }} 个 VMID，超过上限（最多 1000 个）。
              </p>
              <p v-else class="ia-field-hint">
                {{ parsedVmids.valid.length > 0 ? `将限定 ${parsedVmids.valid.length} 个 VMID：${parsedVmids.valid.slice(0, 10).join(', ')}${parsedVmids.valid.length > 10 ? ' …' : ''}` : '留空表示不限制 VMID（最多 1000 个）。' }}
              </p>
            </div>

            <!-- Allowed CIDRs / IPs -->
            <div class="form-group">
              <label class="form-label" for="ia-allowed-cidrs">允许来源 IP / CIDR 白名单（可选）</label>
              <textarea
                id="ia-allowed-cidrs"
                class="form-input ia-mono-textarea"
                rows="3"
                v-model="form.allowed_cidrs_text"
                placeholder="每行或逗号分隔，支持 IPv4 / IPv6 与 CIDR，例如：&#10;203.0.113.10&#10;10.0.0.0/24&#10;2001:db8::/32"
              ></textarea>
              <p v-if="parsedCidrs.invalid.length > 0" class="ia-field-error">
                以下 IP / CIDR 格式无效：{{ parsedCidrs.invalid.join('、') }}
              </p>
              <p v-else-if="parsedCidrs.valid.length > 64" class="ia-field-error">
                已识别 {{ parsedCidrs.valid.length }} 条白名单规则，超过上限（最多 64 条）。
              </p>
              <p v-else class="ia-field-hint">
                {{ parsedCidrs.valid.length > 0 ? `已识别 ${parsedCidrs.valid.length} 条白名单规则。` : '留空表示不限来源 IP（最多 64 条）；外网暴露场景建议填写 IDC 服务器出口 IP。' }}
              </p>
            </div>

            <!-- Rate limit & Expiry -->
            <div class="ia-form-two-col">
              <div class="form-group" style="margin-bottom: 0;">
                <label class="form-label" for="ia-rate-limit">速率限制（次 / 分钟）</label>
                <input
                  id="ia-rate-limit"
                  class="form-input"
                  type="number"
                  min="1"
                  max="6000"
                  step="1"
                  v-model.number="form.rate_limit_per_min"
                />
                <p class="ia-field-hint">默认 120，允许范围 1 - 6000。</p>
              </div>

              <div class="form-group" style="margin-bottom: 0;">
                <label class="form-label" for="ia-expiry-mode">有效期</label>
                <AppleSelect
                  id="ia-expiry-mode"
                  v-model="form.expiry_mode"
                  :options="expirySelectOptions"
                />
                <div v-if="form.expiry_mode === 'custom'" style="margin-top: 8px;">
                  <input
                    class="form-input"
                    type="number"
                    min="1"
                    max="3650"
                    step="1"
                    v-model.number="form.custom_days"
                    placeholder="输入有效天数（1-3650）"
                  />
                </div>
                <p v-if="editingKey" class="ia-field-hint">
                  当前到期：{{ editingKey.expires_at ? formatTime(editingKey.expires_at) : '永不过期' }}
                </p>
              </div>
            </div>
          </div>
        </div>

        <div class="modal-footer">
          <button type="button" class="btn btn-secondary" :disabled="submitting" @click="closeFormModal">取消</button>
          <button type="button" class="btn btn-primary" :disabled="submitting" @click="submitForm">
            {{ submitting ? '保存中...' : (editingKey ? '保存修改' : '生成 API Key') }}
          </button>
        </div>
      </div>
    </div>

    <!-- One-time Plaintext Secret Modal -->
    <div v-if="secretModal" class="modal-overlay">
      <div class="modal ia-secret-modal" role="dialog" aria-modal="true" aria-labelledby="ia-secret-title">
        <div class="modal-header">
          <div id="ia-secret-title">{{ secretModal.mode === 'create' ? 'API Key 创建成功' : 'API Key 轮换成功' }}</div>
        </div>
        <div class="modal-body">
          <div class="ia-secret-warning" role="alert">
            <strong>请立即妥善保存：</strong>此密钥明文仅展示这一次，关闭弹窗后无法再次查看。如不慎遗失，只能重新轮换密钥。
          </div>

          <div class="ia-secret-meta">
            <span>密钥名称：<strong>{{ secretModal.key.name }}</strong></span>
            <span>审计前缀：<code class="ia-inline-code">{{ formatKeyPrefix(secretModal.key.key_prefix) }}</code></span>
          </div>

          <div class="form-group">
            <div class="ia-label-row">
              <span class="form-label" style="margin-bottom: 0;">完整 API Key（明文）</span>
              <button
                type="button"
                class="btn btn-sm btn-primary"
                @click="copyText('secret-key', secretModal.api_key)"
              >
                {{ copiedId === 'secret-key' ? '✓ 已复制' : '复制密钥' }}
              </button>
            </div>
            <div class="ia-secret-box">
              <code>{{ secretModal.api_key }}</code>
            </div>
          </div>

          <div class="form-group" style="margin-bottom: 0;">
            <div class="ia-label-row">
              <span class="form-label" style="margin-bottom: 0;">连通性自检命令（可直接复制测试）</span>
              <button
                type="button"
                class="btn btn-sm btn-secondary"
                @click="copyText('secret-curl', secretHealthCurl)"
              >
                {{ copiedId === 'secret-curl' ? '✓ 已复制' : '复制 curl' }}
              </button>
            </div>
            <pre class="ia-code-block"><code>{{ secretHealthCurl }}</code></pre>
            <p class="ia-field-hint">
              后续在审计日志与密钥列表中可通过前缀 <code>{{ formatKeyPrefix(secretModal.key.key_prefix) }}</code> 定位该密钥。
            </p>
          </div>
        </div>
        <div class="modal-footer">
          <button type="button" class="btn btn-primary" @click="secretModal = null">我已妥善保存，关闭</button>
        </div>
      </div>
    </div>
  </div>
</template>

<style scoped>
.integration-api-section {
  display: flex;
  flex-direction: column;
  gap: 16px;
  min-width: 0;
}

.ia-notice-ok {
  background: color-mix(in srgb, var(--green) 10%, transparent);
  border: 1px solid color-mix(in srgb, var(--green) 26%, transparent);
  color: var(--text);
}

.ia-notice-err {
  background: color-mix(in srgb, var(--red) 10%, transparent);
  border: 1px solid color-mix(in srgb, var(--red) 26%, transparent);
  color: var(--text);
}

.ia-notice-icon {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 22px;
  height: 22px;
  border-radius: 50%;
  font-size: 12px;
  font-weight: 700;
  flex-shrink: 0;
}

.ia-notice-ok .ia-notice-icon {
  background: color-mix(in srgb, var(--green) 18%, transparent);
  color: var(--green);
}

.ia-notice-err .ia-notice-icon {
  background: color-mix(in srgb, var(--red) 18%, transparent);
  color: var(--red);
}

.ia-overview-card {
  display: flex;
  flex-direction: column;
  gap: 16px;
}

.ia-overview-head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 16px;
  flex-wrap: wrap;
}

.ia-overview-title-wrap {
  flex: 1 1 320px;
  min-width: 0;
}

.ia-title-row {
  display: flex;
  align-items: center;
  gap: 10px;
  flex-wrap: wrap;
}

.ia-title {
  font-size: 18px;
  font-weight: 700;
  color: var(--text);
  margin: 0;
}

.ia-subtitle {
  margin-top: 6px;
  font-size: 13.5px;
  color: var(--text-secondary);
  line-height: 1.6;
}

.ia-overview-actions {
  flex-shrink: 0;
}

.ia-baseurl-bar {
  padding: 12px 14px;
  border-radius: var(--radius-sm);
  background: var(--surface-muted, rgba(0, 0, 0, 0.03));
  border: 1px solid var(--border);
}

.ia-baseurl-label {
  font-size: 12px;
  font-weight: 600;
  color: var(--text-secondary);
  margin-bottom: 6px;
}

.ia-baseurl-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  flex-wrap: wrap;
}

.ia-baseurl-code {
  font-family: var(--mono, ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace);
  font-size: 13.5px;
  color: var(--text);
  word-break: break-all;
  user-select: all;
  min-width: 0;
  flex: 1;
}

.ia-cf-callout {
  display: flex;
  align-items: flex-start;
  gap: 10px;
  padding: 12px 14px;
  border-radius: var(--radius-sm);
  background: var(--accent-soft, color-mix(in srgb, var(--accent) 8%, transparent));
  border: 1px solid color-mix(in srgb, var(--accent) 22%, transparent);
  font-size: 13px;
  line-height: 1.6;
  color: var(--text);
}

.ia-cf-icon {
  color: var(--accent);
  flex-shrink: 0;
  margin-top: 2px;
}

.ia-cf-body code {
  font-family: var(--mono, ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace);
  font-size: 12px;
  padding: 1px 5px;
  border-radius: 4px;
  background: var(--bg-secondary);
  border: 1px solid var(--border);
}

/* Section headers */
.ia-section-head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
  margin-bottom: 16px;
}

.ia-section-title {
  font-size: 16px;
  font-weight: 650;
  color: var(--text);
  margin: 0;
}

.ia-count-muted {
  font-weight: 500;
  font-size: 13px;
  color: var(--text-secondary);
}

.ia-section-desc {
  margin-top: 4px;
  font-size: 13px;
  color: var(--text-secondary);
}

.ia-section-desc code {
  font-family: var(--mono, ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace);
  font-size: 12px;
  padding: 1px 5px;
  border-radius: 4px;
  background: var(--surface-muted, rgba(0, 0, 0, 0.04));
}

.ia-list-controls {
  display: flex;
  align-items: center;
  gap: 12px;
  flex-wrap: wrap;
}

.ia-toggle-check {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: 13px;
  color: var(--text-secondary);
  cursor: pointer;
  user-select: none;
}

/* Quickstart examples */
.ia-examples-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(min(320px, 100%), 1fr));
  gap: 14px;
}

.ia-example-item {
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding: 14px;
  border-radius: var(--radius-sm);
  border: 1px solid var(--border);
  background: var(--surface-muted, rgba(0, 0, 0, 0.02));
  min-width: 0;
}

.ia-example-top {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 10px;
}

.ia-example-meta {
  min-width: 0;
  flex: 1;
}

.ia-example-title {
  font-size: 14px;
  font-weight: 650;
  color: var(--text);
}

.ia-example-endpoint {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
  margin-top: 4px;
  font-size: 12px;
  color: var(--text-secondary);
}

.ia-example-endpoint code {
  font-family: var(--mono, ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace);
  word-break: break-all;
}

.ia-method-tag {
  display: inline-block;
  padding: 1px 6px;
  border-radius: 4px;
  font-size: 11px;
  font-weight: 700;
  font-family: var(--mono, ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace);
  flex-shrink: 0;
}

.ia-method-get {
  background: color-mix(in srgb, var(--accent) 14%, transparent);
  color: var(--accent);
}

.ia-method-post {
  background: color-mix(in srgb, var(--orange) 16%, transparent);
  color: var(--orange);
}

.ia-example-desc {
  font-size: 12.5px;
  color: var(--text-secondary);
  line-height: 1.5;
}

.ia-code-block {
  margin: 0;
  padding: 10px 12px;
  border-radius: var(--radius-xs);
  background: var(--bg-secondary);
  border: 1px solid var(--border);
  font-family: var(--mono, ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace);
  font-size: 12px;
  line-height: 1.55;
  color: var(--text);
  overflow-x: auto;
  max-width: 100%;
  white-space: pre;
}

/* Keys list */
.ia-loading-box {
  text-align: center;
  padding: 40px 0;
}

.ia-empty {
  padding: 44px 16px;
}

.ia-empty-actions {
  display: flex;
  gap: 10px;
  justify-content: center;
  flex-wrap: wrap;
}

.ia-key-list {
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.ia-key-card {
  display: flex;
  flex-direction: column;
  gap: 12px;
  padding: 16px 18px;
  border-radius: var(--radius-sm);
  border: 1px solid var(--border);
  background: var(--bg-secondary);
  transition: border-color 0.15s ease;
}

.ia-key-card:hover {
  border-color: color-mix(in srgb, var(--accent) 28%, var(--border));
}

.ia-key-card-disabled {
  background: var(--surface-muted, rgba(0, 0, 0, 0.015));
}

.ia-key-card-revoked {
  opacity: 0.72;
  background: var(--surface-muted, rgba(0, 0, 0, 0.025));
}

.ia-key-top {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
}

.ia-key-ident {
  min-width: 0;
  flex: 1 1 280px;
}

.ia-key-name-row {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.ia-key-name {
  font-size: 15.5px;
  font-weight: 700;
  color: var(--text);
  overflow-wrap: anywhere;
}

.ia-key-prefix {
  font-family: var(--mono, ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace);
  font-size: 12px;
  padding: 2px 8px;
  border-radius: 6px;
  background: var(--surface-muted, rgba(0, 0, 0, 0.04));
  border: 1px solid var(--border);
  color: var(--text-secondary);
}

.ia-key-desc {
  margin-top: 4px;
  font-size: 13px;
  color: var(--text-secondary);
  line-height: 1.5;
}

.ia-key-actions {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
  flex-shrink: 0;
}

.ia-revoked-note {
  font-size: 12.5px;
  color: var(--text-tertiary);
}

/* Scope pills */
.ia-scopes-row {
  display: flex;
  align-items: flex-start;
  gap: 10px;
}

.ia-row-label {
  font-size: 12px;
  font-weight: 600;
  color: var(--text-secondary);
  padding-top: 4px;
  flex-shrink: 0;
}

.ia-scope-pills {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  min-width: 0;
}

.ia-scope-pill,
.ia-risk-tag {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 2px 8px;
  border-radius: 6px;
  font-size: 12px;
  font-weight: 600;
  line-height: 1.5;
}

.ia-risk-dot {
  width: 5px;
  height: 5px;
  border-radius: 50%;
  background: currentColor;
  flex-shrink: 0;
}

.ia-risk-read {
  background: color-mix(in srgb, var(--accent) 11%, transparent);
  color: var(--accent);
}

.ia-risk-write {
  background: color-mix(in srgb, var(--orange) 13%, transparent);
  color: var(--orange);
}

.ia-risk-high {
  background: color-mix(in srgb, var(--red) 12%, transparent);
  color: var(--red);
}

/* Meta grid */
.ia-meta-grid {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 8px 16px;
  padding: 10px 12px;
  border-radius: var(--radius-xs);
  background: var(--surface-muted, rgba(0, 0, 0, 0.025));
  border: 1px solid var(--border);
}

.ia-meta-item {
  display: flex;
  flex-direction: column;
  gap: 2px;
  min-width: 0;
}

.ia-meta-label {
  font-size: 11.5px;
  font-weight: 600;
  color: var(--text-tertiary);
}

.ia-meta-value {
  font-size: 13px;
  color: var(--text);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.ia-meta-sep {
  margin: 0 4px;
  color: var(--text-tertiary);
}

.ia-inline-code {
  font-family: var(--mono, ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace);
  font-size: 12px;
}

.ia-muted-inline {
  font-size: 12.5px;
  color: var(--text-secondary);
}

.ia-text-danger {
  color: var(--red);
  font-weight: 600;
}

.ia-text-warn {
  color: var(--orange);
}

/* Key card footer */
.ia-key-foot {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px 16px;
  flex-wrap: wrap;
  padding-top: 8px;
  border-top: 1px solid var(--border);
}

.ia-guardrail-tags {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.ia-guard-chip {
  display: inline-flex;
  align-items: center;
  padding: 2px 8px;
  border-radius: 6px;
  font-size: 12px;
  font-weight: 600;
}

.ia-guard-safe {
  background: color-mix(in srgb, var(--green) 12%, transparent);
  color: var(--green);
}

.ia-guard-warn {
  background: color-mix(in srgb, var(--red) 12%, transparent);
  color: var(--red);
}

.ia-guard-neutral {
  background: var(--surface-muted, rgba(0, 0, 0, 0.04));
  color: var(--text-secondary);
}

.ia-creator-info {
  font-size: 12px;
  color: var(--text-tertiary);
}

/* Modal styles */
.ia-form-modal {
  max-width: 720px;
}

.ia-secret-modal {
  max-width: 600px;
}

.ia-modal-header {
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.ia-modal-sub {
  font-size: 13px;
  font-weight: 400;
  color: var(--text-secondary);
}

.ia-modal-body {
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.ia-form-error {
  margin-bottom: 14px;
  padding: 10px 12px;
  border-radius: var(--radius-xs);
  background: color-mix(in srgb, var(--red) 10%, transparent);
  border: 1px solid color-mix(in srgb, var(--red) 25%, transparent);
  color: var(--red);
  font-size: 13.5px;
  line-height: 1.5;
}

.ia-required {
  color: var(--red);
}

.ia-form-two-col {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 14px;
}

.ia-presets-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(min(190px, 100%), 1fr));
  gap: 8px;
}

.ia-preset-btn {
  text-align: left;
  padding: 10px 12px;
  border-radius: var(--radius-xs);
  border: 1px solid var(--control-border, var(--border));
  background: var(--bg-secondary);
  cursor: pointer;
  transition: border-color 0.15s, background-color 0.15s;
  font: inherit;
  color: var(--text);
}

.ia-preset-btn:hover {
  border-color: var(--accent);
  background: var(--surface-muted, rgba(0, 122, 255, 0.03));
}

.ia-preset-btn.active {
  border-color: var(--accent);
  background: var(--accent-soft, color-mix(in srgb, var(--accent) 10%, transparent));
}

.ia-preset-title {
  font-size: 13.5px;
  font-weight: 650;
  color: var(--text);
}

.ia-preset-desc {
  margin-top: 3px;
  font-size: 12px;
  color: var(--text-secondary);
  line-height: 1.45;
}

.ia-label-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
  margin-bottom: 8px;
}

.ia-link-btn {
  background: none;
  border: none;
  padding: 0;
  color: var(--accent);
  font-size: 12.5px;
  font-weight: 600;
  cursor: pointer;
  font-family: inherit;
}

.ia-link-btn:hover {
  text-decoration: underline;
}

.ia-inline-check {
  display: flex;
  align-items: flex-start;
  gap: 8px;
  font-size: 13.5px;
  color: var(--text);
  cursor: pointer;
  line-height: 1.5;
}

.ia-inline-check input {
  margin-top: 3px;
  flex-shrink: 0;
}

/* Scope matrix */
.ia-scope-groups {
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.ia-scope-group {
  border: 1px solid var(--border);
  border-radius: var(--radius-xs);
  overflow: hidden;
  background: var(--bg-secondary);
}

.ia-scope-group-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 8px 12px;
  background: var(--surface-muted, rgba(0, 0, 0, 0.03));
  border-bottom: 1px solid var(--border);
}

.ia-scope-group-title {
  font-size: 13px;
  font-weight: 650;
  color: var(--text);
}

.ia-scope-group-ops {
  display: inline-flex;
  align-items: center;
  gap: 6px;
}

.ia-scope-options {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 8px;
  padding: 10px;
}

.ia-scope-option {
  display: flex;
  align-items: flex-start;
  gap: 8px;
  padding: 8px 10px;
  border-radius: var(--radius-xs);
  border: 1px solid var(--border);
  cursor: pointer;
  transition: border-color 0.15s, background-color 0.15s;
}

.ia-scope-option:hover {
  border-color: color-mix(in srgb, var(--accent) 40%, var(--border));
}

.ia-scope-option.checked {
  border-color: var(--accent);
  background: var(--accent-soft, color-mix(in srgb, var(--accent) 7%, transparent));
}

.ia-scope-option input {
  margin-top: 3px;
  flex-shrink: 0;
}

.ia-scope-option-body {
  min-width: 0;
  flex: 1;
}

.ia-scope-option-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 6px;
  flex-wrap: wrap;
}

.ia-scope-option-label {
  font-size: 13px;
  font-weight: 600;
  color: var(--text);
}

.ia-scope-option-desc {
  margin-top: 2px;
  font-size: 12px;
  color: var(--text-secondary);
  line-height: 1.45;
}

.ia-scope-option-id {
  display: inline-block;
  margin-top: 3px;
  font-family: var(--mono, ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace);
  font-size: 11px;
  color: var(--text-tertiary);
}

/* Security guardrail panel */
.ia-guardrail-box {
  padding: 14px;
  border-radius: var(--radius-sm);
  border: 1px solid var(--border);
  background: var(--surface-muted, rgba(0, 0, 0, 0.02));
}

.ia-guardrail-heading {
  font-size: 14px;
  font-weight: 700;
  color: var(--text);
  margin-bottom: 12px;
}

.ia-abuse-guard {
  padding: 12px;
  border-radius: var(--radius-xs);
  margin-bottom: 14px;
}

.ia-abuse-guard-on {
  background: color-mix(in srgb, var(--green) 9%, transparent);
  border: 1px solid color-mix(in srgb, var(--green) 28%, transparent);
}

.ia-abuse-guard-off {
  background: color-mix(in srgb, var(--red) 9%, transparent);
  border: 1px solid color-mix(in srgb, var(--red) 28%, transparent);
}

.ia-abuse-hint-text {
  margin-top: 6px;
  padding-left: 22px;
  font-size: 12px;
  color: var(--text-secondary);
  line-height: 1.5;
}

.ia-abuse-warn-text {
  margin-top: 6px;
  padding-left: 22px;
  font-size: 12px;
  color: var(--red);
  line-height: 1.5;
}

.ia-hosts-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(min(185px, 100%), 1fr));
  gap: 8px;
  max-height: 170px;
  overflow-y: auto;
  padding: 2px;
}

.ia-host-chip {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 7px 10px;
  border-radius: var(--radius-xs);
  border: 1px solid var(--border);
  background: var(--bg-secondary);
  cursor: pointer;
  min-width: 0;
}

.ia-host-chip.checked {
  border-color: var(--accent);
  background: var(--accent-soft, color-mix(in srgb, var(--accent) 8%, transparent));
}

.ia-host-chip-text {
  display: flex;
  flex-direction: column;
  min-width: 0;
}

.ia-host-chip-name {
  font-size: 13px;
  font-weight: 600;
  color: var(--text);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.ia-host-chip-ip {
  font-family: var(--mono, ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace);
  font-size: 11px;
  color: var(--text-secondary);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.ia-mono-textarea {
  font-family: var(--mono, ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace);
  font-size: 13px;
  resize: vertical;
}

.ia-field-hint {
  margin-top: 5px;
  font-size: 12px;
  color: var(--text-secondary);
  line-height: 1.45;
}

.ia-field-error {
  margin-top: 5px;
  font-size: 12px;
  color: var(--red);
  line-height: 1.45;
}

/* Secret modal */
.ia-secret-warning {
  padding: 12px 14px;
  border-radius: var(--radius-xs);
  background: color-mix(in srgb, var(--orange) 12%, transparent);
  border: 1px solid color-mix(in srgb, var(--orange) 32%, transparent);
  color: var(--text);
  font-size: 13.5px;
  line-height: 1.55;
  margin-bottom: 14px;
}

.ia-secret-meta {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px 16px;
  flex-wrap: wrap;
  font-size: 13px;
  color: var(--text-secondary);
  margin-bottom: 14px;
}

.ia-secret-box {
  padding: 12px 14px;
  border-radius: var(--radius-xs);
  background: var(--surface-muted, rgba(0, 0, 0, 0.04));
  border: 1px solid var(--control-border, var(--border));
  font-family: var(--mono, ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace);
  font-size: 13.5px;
  font-weight: 600;
  color: var(--text);
  word-break: break-all;
  user-select: all;
}

/* Responsive adjustments */
@media (max-width: 960px) {
  .ia-meta-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}

@media (max-width: 768px) {
  .ia-examples-grid,
  .ia-form-two-col,
  .ia-scope-options,
  .ia-meta-grid {
    grid-template-columns: 1fr;
  }

  .ia-overview-actions {
    width: 100%;
  }

  .ia-key-card {
    padding: 14px;
  }

  .ia-key-actions {
    width: 100%;
  }

  .ia-key-actions .btn {
    flex: 1 1 auto;
  }

  .ia-scopes-row {
    flex-direction: column;
    gap: 6px;
  }

  .ia-row-label {
    padding-top: 0;
  }

  .ia-meta-value {
    white-space: normal;
    word-break: break-word;
  }

  .ia-baseurl-row {
    flex-direction: column;
    align-items: stretch;
  }

  .ia-baseurl-row .btn {
    width: 100%;
  }
}
</style>
