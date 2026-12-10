<script setup lang="ts">
import { appConfirm } from '../dialog'
import { ref, computed, onMounted, onBeforeUnmount } from 'vue'
import { teamApi } from '../api'
import { currentUser, hasMinRole } from '../auth'
import { formatTime } from '../time'
import AppleSelect from '../components/AppleSelect.vue'

const users = ref<any[]>([])
const invites = ref<any[]>([])
const loading = ref(true)
const notice = ref<{ ok: boolean; text: string } | null>(null)
let noticeTimer: ReturnType<typeof setTimeout> | null = null

const isSuperAdmin = computed(() => hasMinRole('super_admin'))

const inviteForm = ref({
  role: 'operator',
  note: '',
  expires_hours: 24,
})
const creatingInvite = ref(false)
const latestInviteLink = ref<{ url: string; role_label: string; expires_at: string } | null>(null)
const copied = ref(false)

const allRoleOptions = [
  { value: 'super_admin', label: '超级管理员', desc: '全部权限、全局设置、系统更新与所有成员管理' },
  { value: 'admin', label: '普通管理员', desc: '主机增删改、通知/告警配置与管理运维员' },
  { value: 'operator', label: '运维员', desc: '日常扫描、出网管控、ARP、QoS、优化与任务' },
]

const inviteRoleOptions = computed(() =>
  isSuperAdmin.value ? allRoleOptions : allRoleOptions.filter(r => r.value === 'operator')
)

const expiryOptions = [
  { value: 1, label: '1 小时' },
  { value: 6, label: '6 小时' },
  { value: 24, label: '24 小时（推荐）' },
  { value: 72, label: '3 天' },
  { value: 168, label: '7 天' },
]

function showNotice(ok: boolean, text: string) {
  notice.value = { ok, text }
  if (noticeTimer) clearTimeout(noticeTimer)
  noticeTimer = setTimeout(() => { notice.value = null }, 6000)
}

onMounted(loadAll)
onBeforeUnmount(() => {
  if (noticeTimer) clearTimeout(noticeTimer)
})

async function loadAll() {
  loading.value = true
  try {
    const [u, inv] = await Promise.all([teamApi.listUsers(), teamApi.listInvites()])
    const errors: string[] = []
    if (u.ok) users.value = u.data
    else errors.push(u.error || '加载成员列表失败')
    if (inv.ok) invites.value = inv.data
    else errors.push(inv.error || '加载邀请记录失败')
    if (errors.length) showNotice(false, errors.join('；'))
  } catch (e: any) {
    showNotice(false, e.response?.data?.error || '无权访问团队管理')
  } finally {
    loading.value = false
  }
}

async function createInvite() {
  creatingInvite.value = true
  copied.value = false
  try {
    const res = await teamApi.createInvite({
      role: inviteForm.value.role,
      note: inviteForm.value.note.trim() || undefined,
      expires_hours: inviteForm.value.expires_hours,
    })
    if (res.ok) {
      const fullUrl = `${window.location.origin}${res.data.path}`
      latestInviteLink.value = {
        url: fullUrl,
        role_label: res.data.role_label,
        expires_at: res.data.expires_at,
      }
      inviteForm.value.note = ''
      showNotice(true, '一次性邀请链接已生成，请复制发给对应成员（仅本次展示）')
      await loadAll()
    } else {
      showNotice(false, res.error || '生成失败')
    }
  } catch (e: any) {
    showNotice(false, e.response?.data?.error || '生成邀请链接失败')
  } finally {
    creatingInvite.value = false
  }
}

async function copyInviteUrl() {
  if (!latestInviteLink.value) return
  try {
    await navigator.clipboard.writeText(latestInviteLink.value.url)
    copied.value = true
    setTimeout(() => { copied.value = false }, 2500)
  } catch {
    showNotice(false, '浏览器未授予剪贴板权限，请手动全选复制')
  }
}

async function revokeInvite(id: number) {
  if (!(await appConfirm('确定撤销这条未使用的邀请链接？'))) return
  const res = await teamApi.revokeInvite(id)
  showNotice(res.ok, res.ok ? '邀请链接已撤销' : (res.error || '撤销失败'))
  if (res.ok) loadAll()
}

async function changeRole(u: any, newRole: string) {
  if (newRole === u.role) return
  const res = await teamApi.updateRole(u.id, newRole)
  showNotice(res.ok, res.ok ? `${u.username} 的角色已更新` : (res.error || '修改失败'))
  await loadAll()
}

async function toggleEnabled(u: any) {
  const next = !u.enabled
  if (!next && !(await appConfirm(`确定停用成员「${u.username}」？停用后将立即强制下线。`))) return
  const res = await teamApi.setEnabled(u.id, next)
  showNotice(res.ok, res.message || res.error || '操作完成')
  if (res.ok) loadAll()
}

async function resetMfa(u: any) {
  if (!(await appConfirm(`确定重置「${u.username}」的 TOTP 和 Passkey？该成员会被强制下线，下次登录需重新绑定二次验证。`))) return
  const res = await teamApi.resetMfa(u.id)
  showNotice(res.ok, res.message || res.error || '重置完成')
  if (res.ok) loadAll()
}

async function removeUser(u: any) {
  if (!(await appConfirm(`确定永久删除成员「${u.username}」？历史审计记录将保留。`))) return
  const res = await teamApi.deleteUser(u.id)
  showNotice(res.ok, res.message || res.error || '已删除')
  if (res.ok) loadAll()
}

function nameParts(name: string) {
  const parts: { text: string; breakAfter: boolean }[] = []
  const re = /[.-]/g
  let last = 0
  let match: RegExpExecArray | null
  while ((match = re.exec(name))) {
    if (match.index > last) parts.push({ text: name.slice(last, match.index), breakAfter: false })
    parts.push({ text: match[0], breakAfter: true })
    last = match.index + 1
  }
  if (last < name.length || !parts.length) parts.push({ text: name.slice(last), breakAfter: false })
  return parts
}

function roleBadgeClass(role: string) {
  if (role === 'super_admin') return 'badge-detected'
  if (role === 'admin') return 'badge-confirmed'
  return 'badge-online'
}

function inviteStatusLabel(st: string) {
  const map: Record<string, string> = { active: '有效', used: '已使用', revoked: '已撤销', expired: '已过期' }
  return map[st] || st
}

function inviteStatusClass(st: string) {
  if (st === 'active') return 'badge-online'
  if (st === 'used') return 'badge-confirmed'
  return 'badge-unknown'
}
</script>

<template>
  <div>
    <div class="page-header">
      <h1 class="page-title">团队管理</h1>
      <p class="page-subtitle">
        为每位成员分配独立账号与角色权限（当前身份：<strong>{{ currentUser?.username }}</strong> · {{ currentUser?.role_label }}）
      </p>
    </div>

    <div v-if="notice" style="margin-bottom: 16px; display: flex; align-items: center; gap: 10px; padding: 12px 16px; border-radius: 12px;"
      :style="{ background: notice.ok ? 'rgba(52,199,89,0.08)' : 'rgba(255,59,48,0.08)', border: '1px solid ' + (notice.ok ? 'rgba(52,199,89,0.2)' : 'rgba(255,59,48,0.2)') }">
      <span style="font-size: 16px;">{{ notice.ok ? '✅' : '❌' }}</span>
      <span style="font-size: 14px; flex: 1;">{{ notice.text }}</span>
      <button class="btn btn-sm btn-secondary" @click="notice = null">关闭</button>
    </div>

    <!-- 角色权限说明 -->
    <div class="role-guide-grid" style="margin-bottom: 16px;">
      <div class="role-guide-card">
        <span class="badge badge-detected">超级管理员</span>
        <p>全部功能 + 平台全局设置、在线更新、系统 dist-upgrade、QoS 的资源规则，以及在选中主机上安装和修复，还有所有成员管理。</p>
      </div>
      <div class="role-guide-card">
        <span class="badge badge-confirmed">普通管理员</span>
        <p>全部运维操作 + 主机增删改与指纹确认、通知与告警配置，可邀请和管理运维员。QoS 的资源规则、安装和修复只读。</p>
      </div>
      <div class="role-guide-card">
        <span class="badge badge-online">运维员</span>
        <p>扫描、特征库、出网管控、ARP 降噪、母机优化、主机排序与任务中心；不可改凭据与系统设置。QoS 的资源规则、安装和修复只读。</p>
      </div>
    </div>

    <!-- 邀请成员 -->
    <div class="card" style="margin-bottom: 16px;">
      <h3 style="margin: 0 0 12px; font-size: 16px;">邀请新成员<span class="section-note">（一次性链接）</span></h3>
      <div class="toolbar-row">
        <label class="visually-hidden" for="team-invite-role">邀请角色</label>
        <AppleSelect
          id="team-invite-role"
          v-model="inviteForm.role"
          :options="inviteRoleOptions"
          :menu-min-width="260"
          style="width: 180px;"
        />
        <label class="visually-hidden" for="team-invite-note">备注</label>
        <input
          id="team-invite-note"
          class="form-input"
          v-model="inviteForm.note"
          placeholder="备注（如：张三 - 晚班运维）"
          style="flex: 1; min-width: 200px;"
          @keyup.enter="createInvite"
        />
        <label class="visually-hidden" for="team-invite-expiry">有效期</label>
        <AppleSelect
          id="team-invite-expiry"
          v-model="inviteForm.expires_hours"
          :options="expiryOptions"
          style="width: 168px;"
        />
        <button class="btn btn-primary" @click="createInvite" :disabled="creatingInvite">
          {{ creatingInvite ? '生成中...' : '生成邀请链接' }}
        </button>
      </div>

      <div v-if="latestInviteLink" class="invite-banner">
        <div style="display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 8px; margin-bottom: 8px;">
          <span style="font-size: 13px; font-weight: 600; color: var(--green);">
            一次性邀请链接已生成（{{ latestInviteLink.role_label }}，有效期至 {{ formatTime(latestInviteLink.expires_at) }}）
          </span>
          <button class="btn btn-sm btn-primary" @click="copyInviteUrl">
            {{ copied ? '✓ 已复制' : '复制链接' }}
          </button>
        </div>
        <code class="invite-url-box">{{ latestInviteLink.url }}</code>
        <p style="font-size: 12px; color: var(--text-secondary); margin: 6px 0 0;">
          链接仅显示这一次（服务端只存哈希）。成员打开后自行设置用户名、密码并强制绑定个人 TOTP 或 Passkey。
        </p>
      </div>
    </div>

    <!-- 成员列表 -->
    <div class="card card-list-shell" style="margin-bottom: 16px;">
      <h3 style="margin: 0 0 12px; font-size: 16px;">团队成员<span class="section-note">（{{ users.length }}）</span></h3>
      <div v-if="loading" style="text-align: center; padding: 32px;"><div class="spinner" style="margin: 0 auto;"></div></div>
      <div v-else class="table-container m-card-wrap">
        <table class="m-card-table">
          <thead>
            <tr>
              <th>用户名</th>
              <th>角色</th>
              <th>二次验证</th>
              <th>状态</th>
              <th class="numeric">活跃会话</th>
              <th>加入时间</th>
              <th style="text-align: right;">操作</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="u in users" :key="u.id">
              <td class="m-card-title member-name" style="font-weight: 600;">
                <span class="member-name-text"><template v-for="(part, i) in nameParts(u.username)" :key="i">{{ part.text }}<wbr v-if="part.breakAfter" /></template><span v-if="u.is_self" style="font-size: 11px; color: var(--accent); margin-left: 6px;">（当前）</span></span>
                <span class="badge m-only-badge" :class="u.enabled ? 'badge-online' : 'badge-offline'">{{ u.enabled ? '正常' : '已停用' }}</span>
              </td>
              <td data-label="角色">
                <template v-if="u.manageable && isSuperAdmin">
                  <label class="visually-hidden" :for="'team-role-' + u.id">修改 {{ u.username }} 的角色</label>
                  <AppleSelect
                    :id="'team-role-' + u.id"
                    size="sm"
                    style="width: 132px;"
                    :model-value="u.role"
                    :options="allRoleOptions.map(r => ({ value: r.value, label: r.label }))"
                    @update:model-value="v => changeRole(u, String(v))"
                  />
                </template>
                <span v-else class="badge" :class="roleBadgeClass(u.role)">{{ u.role_label }}</span>
              </td>
              <td data-label="二次验证">
                <div style="display: flex; gap: 6px; flex-wrap: wrap; justify-content: flex-end;">
                  <span v-if="u.has_totp" class="badge badge-online">TOTP</span>
                  <span v-if="u.has_passkey" class="badge badge-online">Passkey</span>
                  <span v-if="!u.has_totp && !u.has_passkey" class="badge badge-unknown">未绑定</span>
                </div>
              </td>
              <td class="m-card-hide" data-label="状态">
                <span class="badge" :class="u.enabled ? 'badge-online' : 'badge-offline'">
                  {{ u.enabled ? '正常' : '已停用' }}
                </span>
              </td>
              <td class="numeric" data-label="活跃会话" style="font-size: 13px; color: var(--text-secondary);">{{ u.active_sessions }}</td>
              <td data-label="加入时间" style="font-size: 13px; color: var(--text-secondary);">{{ formatTime(u.created_at) }}</td>
              <td class="m-card-actions" style="text-align: right;">
                <div v-if="u.manageable" class="member-actions">
                  <button class="btn btn-sm btn-secondary" @click="toggleEnabled(u)">
                    {{ u.enabled ? '停用' : '启用' }}
                  </button>
                  <button class="btn btn-sm btn-secondary" @click="resetMfa(u)">重置 MFA</button>
                  <button class="btn btn-sm btn-danger" @click="removeUser(u)">删除</button>
                </div>
                <span v-else style="font-size: 12px; color: var(--text-tertiary);">
                  {{ u.is_self ? '个人账号' : '无权操作' }}
                </span>
              </td>
            </tr>
            <tr v-if="!loading && !users.length" class="m-card-empty">
              <td colspan="7" style="text-align: center; color: var(--text-secondary); padding: 24px;">暂无团队成员</td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>

    <!-- 邀请记录 -->
    <div class="card card-list-shell">
      <h3 style="margin: 0 0 12px; font-size: 16px;">邀请记录</h3>
      <div class="table-container m-card-wrap">
        <table class="m-card-table">
          <thead>
            <tr>
              <th>分配角色</th>
              <th>备注</th>
              <th>创建人</th>
              <th>状态</th>
              <th>使用人 / 过期时间</th>
              <th style="text-align: right;">操作</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="inv in invites" :key="inv.id">
              <td class="m-card-title">
                <span class="badge" :class="roleBadgeClass(inv.role)">{{ inv.role_label }}</span>
                <span class="badge m-only-badge" :class="inviteStatusClass(inv.status)">{{ inviteStatusLabel(inv.status) }}</span>
              </td>
              <td data-label="备注" style="font-size: 13px;">{{ inv.note || '—' }}</td>
              <td data-label="创建人" style="font-size: 13px; color: var(--text-secondary);">{{ inv.created_by || '—' }}</td>
              <td class="m-card-hide" data-label="状态"><span class="badge" :class="inviteStatusClass(inv.status)">{{ inviteStatusLabel(inv.status) }}</span></td>
              <td data-label="使用/过期" style="font-size: 13px; color: var(--text-secondary); white-space: nowrap;">
                <span v-if="inv.status === 'used'">{{ inv.used_by || '已注册' }}（{{ formatTime(inv.used_at) }}）</span>
                <span v-else>至 {{ formatTime(inv.expires_at) }}</span>
              </td>
              <td class="m-card-actions" :class="{ 'm-card-hide': !inv.can_revoke }" style="text-align: right;">
                <div v-if="inv.can_revoke"><button class="btn btn-sm btn-danger" @click="revokeInvite(inv.id)">撤销</button></div>
                <span v-else style="font-size: 12px; color: var(--text-tertiary);">—</span>
              </td>
            </tr>
            <tr v-if="!loading && !invites.length" class="m-card-empty">
              <td colspan="6" style="text-align: center; color: var(--text-secondary); padding: 24px;">暂无邀请记录</td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>
  </div>
</template>

<style scoped>
.role-guide-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
  gap: 12px;
}
.role-guide-card {
  background: var(--bg-secondary);
  border: 1px solid var(--border);
  border-radius: var(--radius-sm);
  padding: 14px 16px;
}
.role-guide-card p {
  margin: 8px 0 0;
  font-size: 12px;
  color: var(--text-secondary);
  line-height: 1.6;
}
.invite-banner {
  margin-top: 14px;
  padding: 14px 16px;
  border-radius: var(--radius-sm);
  background: rgba(52, 199, 89, 0.08);
  border: 1px solid rgba(52, 199, 89, 0.22);
}
.visually-hidden {
  position: absolute;
  width: 1px;
  height: 1px;
  padding: 0;
  margin: -1px;
  overflow: hidden;
  clip: rect(0, 0, 0, 0);
  white-space: nowrap;
  border: 0;
}
.member-name-text {
  overflow-wrap: break-word;
}
.member-actions {
  display: inline-flex;
  flex-wrap: wrap;
  gap: 6px;
  justify-content: flex-end;
  width: 108px;
}
@media (max-width: 768px) {
  .member-actions {
    width: auto;
    justify-content: flex-start;
  }
}
.invite-url-box {
  display: block;
  padding: 10px 12px;
  border-radius: 8px;
  background: var(--bg-secondary);
  border: 1px solid rgba(0, 0, 0, 0.08);
  font-size: 13px;
  word-break: break-all;
  user-select: all;
}
</style>
