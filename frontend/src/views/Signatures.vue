<script setup lang="ts">
import { ref, computed, onMounted, onBeforeUnmount } from 'vue'
import { signaturesApi, hostsApi } from '../api'
import AppleSelect from '../components/AppleSelect.vue'

const sigs = ref<any[]>([])
const hosts = ref<any[]>([])
const loading = ref(true)
const pushing = ref(false)
const notice = ref<{ ok: boolean; text: string } | null>(null)
const loadError = ref('')
let noticeTimer: ReturnType<typeof setTimeout> | null = null

const selectedHostIds = ref<number[]>([])
const form = ref({ name: '', sig_type: 'path', value: '' })

const TYPE_OPTIONS = [
  {
    value: 'path',
    label: '文件 / 目录路径',
    desc: 'GA 与磁盘模式都检查，需绝对路径',
    placeholder: '如 /opt/evil-panel',
  },
  {
    value: 'service',
    label: 'systemd 服务',
    desc: 'GA 查进程态，磁盘模式查 unit 文件',
    placeholder: '如 shady-agent',
  },
  {
    value: 'history',
    label: 'history 关键词',
    desc: 'bash_history 精确子串匹配',
    placeholder: '如 evil.example.com',
  },
]

const typeSelectOptions = TYPE_OPTIONS.map(o => ({ value: o.value, label: o.label, desc: o.desc }))

const typeLabel: Record<string, string> = {
  path: '文件 / 目录路径',
  service: 'systemd 服务',
  history: 'history 关键词',
}

const currentType = computed(() =>
  TYPE_OPTIONS.find(o => o.value === form.value.sig_type) || TYPE_OPTIONS[0]
)

// 只有已确认指纹的主机才允许下发任务
const pushableHosts = computed(() =>
  hosts.value.filter(h => h.host_key_status === 'confirmed')
)

const selectedSet = computed(() => new Set(selectedHostIds.value))

const allSelected = computed(() =>
  pushableHosts.value.length > 0 &&
  pushableHosts.value.every(h => selectedSet.value.has(h.id))
)

onMounted(loadAll)

onBeforeUnmount(() => {
  if (noticeTimer) clearTimeout(noticeTimer)
})

async function loadAll() {
  loading.value = true
  loadError.value = ''
  try {
    const [r, h] = await Promise.all([signaturesApi.list(), hostsApi.list()])
    if (r.ok) sigs.value = r.data
    else loadError.value = r.error || '特征列表加载失败'
    if (h.ok) {
      hosts.value = h.data
      // 剔除已不存在或指纹未确认的已选项
      const validIds = new Set(hosts.value.filter(x => x.host_key_status === 'confirmed').map(x => x.id))
      selectedHostIds.value = selectedHostIds.value.filter(id => validIds.has(id))
    } else if (!loadError.value) {
      loadError.value = h.error || '主机列表加载失败'
    }
  } catch (e: any) {
    loadError.value = e.response?.data?.error || '特征库加载失败'
  } finally {
    loading.value = false
  }
}

function showNotice(ok: boolean, text: string) {
  notice.value = { ok, text }
  if (noticeTimer) clearTimeout(noticeTimer)
  noticeTimer = setTimeout(() => { notice.value = null }, 6000)
}

function toggleHost(host: any) {
  if (host.host_key_status !== 'confirmed' || pushing.value) return
  if (selectedSet.value.has(host.id)) {
    selectedHostIds.value = selectedHostIds.value.filter(id => id !== host.id)
  } else {
    selectedHostIds.value = [...selectedHostIds.value, host.id]
  }
}

function selectAllHosts() {
  if (pushing.value) return
  selectedHostIds.value = pushableHosts.value.map(h => h.id)
}

function clearSelectedHosts() {
  if (pushing.value) return
  selectedHostIds.value = []
}

async function create() {
  if (!form.value.name.trim() || !form.value.value.trim()) {
    showNotice(false, '请填写名称与特征值')
    return
  }
  try {
    const res = await signaturesApi.create({
      name: form.value.name.trim(),
      sig_type: form.value.sig_type,
      value: form.value.value.trim(),
    })
    if (res.ok) {
      form.value = { name: '', sig_type: form.value.sig_type, value: '' }
      loadAll()
    }
    showNotice(res.ok, res.ok ? `已添加（${res.note || '下发后生效'}）` : (res.error || '添加失败'))
  } catch (e: any) {
    showNotice(false, e.response?.data?.error || '添加失败')
  }
}

async function toggleSig(id: number) {
  try {
    const res = await signaturesApi.toggle(id)
    if (!res.ok) {
      showNotice(false, res.error || '切换失败')
      return
    }
    await loadAll()
  } catch (e: any) {
    showNotice(false, e.response?.data?.error || '切换失败')
  }
}

async function deleteSig(id: number) {
  try {
    const res = await signaturesApi.del(id)
    if (!res.ok) {
      showNotice(false, res.error || '删除失败')
      return
    }
    await loadAll()
  } catch (e: any) {
    showNotice(false, e.response?.data?.error || '删除失败')
  }
}

async function pushSelected() {
  if (!selectedHostIds.value.length) {
    showNotice(false, '请至少选择一台母机')
    return
  }
  pushing.value = true
  try {
    const res = await signaturesApi.pushBatch(selectedHostIds.value)
    if (res.ok) {
      if (res.failed > 0) {
        const failedNames = (res.results || [])
          .filter((r: any) => !r.ok)
          .map((r: any) => `${r.host_name}(${r.error})`)
          .join('、')
        showNotice(true, `已创建 ${res.succeeded}/${res.total} 台母机下发任务（失败：${failedNames}），详见「任务中心」`)
      } else {
        showNotice(true, `已批量下发到 ${res.succeeded} 台母机，详见「任务中心」`)
      }
    } else {
      const detail = (res.results || []).map((r: any) => `${r.host_name}: ${r.error}`).join('；')
      showNotice(false, detail || res.error || '下发失败')
    }
  } catch (e: any) {
    showNotice(false, e.response?.data?.error || '下发请求失败')
  } finally {
    pushing.value = false
  }
}
</script>

<template>
  <div>
    <div class="page-header">
      <h1 class="page-title">特征库管理</h1>
      <p class="page-subtitle">内置特征检测切鸡（Incus / NodeHatch / Runman 等）、卖流量程序和 VPS 蜜罐程序；此处维护自定义追加特征，下发后随扫描生效</p>
    </div>

    <div v-if="loadError" style="margin-bottom: 16px; padding: 12px 16px; border-radius: 12px; background: rgba(255,59,48,0.08); border: 1px solid rgba(255,59,48,0.2);">
      <span style="font-size: 14px;">{{ loadError }}</span>
    </div>

    <!-- 操作通知条 -->
    <div v-if="notice" style="margin-bottom: 16px; display: flex; align-items: center; gap: 10px; padding: 12px 16px; border-radius: 12px;"
      :style="{ background: notice.ok ? 'rgba(52,199,89,0.08)' : 'rgba(255,59,48,0.08)', border: '1px solid ' + (notice.ok ? 'rgba(52,199,89,0.2)' : 'rgba(255,59,48,0.2)') }">
      <span style="font-size: 18px;">{{ notice.ok ? '✅' : '❌' }}</span>
      <span style="font-size: 14px; flex: 1;">{{ notice.text }}</span>
      <button class="btn btn-sm btn-secondary" @click="notice = null">关闭</button>
    </div>

    <!-- 新增特征 -->
    <div class="card" style="margin-bottom: 16px;">
      <h3 style="margin: 0 0 14px; font-size: 16px;">新增特征</h3>
      <div class="sig-form-row">
        <input class="form-input" v-model="form.name" placeholder="名称（如 evilpanel）" style="width: 190px;" />

        <!-- Apple 风格自定义下拉选择框 -->
        <AppleSelect
          v-model="form.sig_type"
          :options="typeSelectOptions"
          :menu-min-width="260"
          style="width: 200px;"
        />

        <input
          class="form-input"
          v-model="form.value"
          :placeholder="currentType.placeholder"
          style="flex: 1; min-width: 240px;"
          @keyup.enter="create"
        />
        <button class="btn btn-primary" @click="create">添加</button>
      </div>
      <p style="font-size: 13px; color: var(--text-secondary); margin-top: 10px;">
        {{ currentType.desc }}（示例：<code>{{ currentType.placeholder.replace(/^如\s*/, '') }}</code>）
      </p>
    </div>

    <!-- 下发特征库（多选母机） -->
    <div class="card" style="margin-bottom: 16px;">
      <div class="push-header">
        <div>
          <h3 style="margin: 0; font-size: 16px;">下发特征库</h3>
          <p style="font-size: 13px; color: var(--text-secondary); margin: 4px 0 0;">
            写入节点 <code>/etc/chicken-signatures.conf</code>，下次扫描自动加载（无需重装检测脚本）。
          </p>
        </div>
        <div class="push-toolbar">
          <span class="push-counter">已选 <strong>{{ selectedHostIds.length }}</strong> / {{ pushableHosts.length }} 台</span>
          <button
            class="btn btn-sm btn-secondary"
            @click="selectAllHosts"
            :disabled="pushing || pushableHosts.length === 0 || allSelected"
          >全选</button>
          <button
            class="btn btn-sm btn-secondary"
            @click="clearSelectedHosts"
            :disabled="pushing || selectedHostIds.length === 0"
          >清空全选</button>
          <button
            class="btn btn-sm btn-primary"
            @click="pushSelected"
            :disabled="pushing || selectedHostIds.length === 0"
          >{{ pushing ? '下发中...' : `下发到已选母机 (${selectedHostIds.length})` }}</button>
        </div>
      </div>

      <div v-if="loading" style="text-align: center; padding: 24px;">
        <div class="spinner" style="margin: 0 auto;"></div>
      </div>
      <div v-else-if="!loadError && hosts.length === 0" style="padding: 18px 0 4px; font-size: 13px; color: var(--text-secondary);">
        还没有添加主机，请先到「主机管理」添加并确认 SSH 指纹。
      </div>
      <div v-else class="host-picker-grid">
        <button
          v-for="h in hosts"
          :key="h.id"
          type="button"
          class="host-chip"
          :class="{
            'host-chip-selected': selectedSet.has(h.id),
            'host-chip-disabled': h.host_key_status !== 'confirmed',
          }"
          :disabled="h.host_key_status !== 'confirmed' || pushing"
          :title="h.host_key_status !== 'confirmed' ? '请先在主机管理确认 SSH 指纹' : `${h.name} (${h.host}:${h.port})`"
          @click="toggleHost(h)"
        >
          <span class="host-chip-checkbox" :class="{ checked: selectedSet.has(h.id) }">
            <svg v-if="selectedSet.has(h.id)" viewBox="0 0 12 12" width="10" height="10" fill="none" aria-hidden="true">
              <path d="M2.2 6.3L4.8 8.9L9.8 3.2" stroke="white" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" />
            </svg>
          </span>
          <span class="host-chip-info">
            <span class="host-chip-name">{{ h.name }}</span>
            <span class="host-chip-addr">{{ h.host }}:{{ h.port }}</span>
          </span>
          <span v-if="h.host_key_status !== 'confirmed'" class="host-chip-tag">未确认指纹</span>
          <span v-else class="host-chip-dot" :class="h.status === 'online' ? 'dot-online' : 'dot-offline'" :title="h.status"></span>
        </button>
      </div>
    </div>

    <!-- 特征列表 -->
    <div class="card">
      <h3 style="margin: 0 0 12px; font-size: 16px;">特征列表</h3>
      <div class="table-container m-card-wrap">
        <table class="m-card-table">
          <thead><tr><th>名称</th><th>类型</th><th>特征值</th><th>来源</th><th>状态</th><th style="text-align: right;">操作</th></tr></thead>
          <tbody>
            <tr v-for="sg in sigs" :key="sg.id">
              <td class="m-card-title" style="font-weight: 600;">{{ sg.name }}</td>
              <td data-label="类型">{{ typeLabel[sg.sig_type] || sg.sig_type }}</td>
              <td data-label="特征值" style="font-family: monospace; font-size: 13px; word-break: break-all;">{{ sg.value }}</td>
              <td data-label="来源"><span class="badge" :class="sg.builtin ? 'badge-unknown' : 'badge-confirmed'">{{ sg.builtin ? '内置' : '自定义' }}</span></td>
              <td data-label="状态"><span class="badge" :class="sg.enabled ? 'badge-online' : 'badge-unknown'">{{ sg.enabled ? '启用' : '停用' }}</span></td>
              <td class="m-card-actions" style="text-align: right;">
                <div style="display: inline-flex; gap: 6px;">
                  <button class="btn btn-sm btn-secondary" @click="toggleSig(sg.id)">{{ sg.enabled ? '停用' : '启用' }}</button>
                  <button v-if="!sg.builtin" class="btn btn-sm btn-danger" @click="deleteSig(sg.id)">删除</button>
                </div>
              </td>
            </tr>
            <tr v-if="loading && !sigs.length" class="m-card-empty">
              <td colspan="6" style="text-align: center; padding: 28px;">
                <div class="spinner" style="margin: 0 auto;"></div>
              </td>
            </tr>
            <tr v-else-if="!loadError && !sigs.length" class="m-card-empty">
              <td colspan="6" style="text-align: center; color: var(--text-secondary); padding: 28px;">
                暂无自定义特征（内置特征在检测脚本中，无需管理）
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>
  </div>
</template>

<style scoped>
.sig-form-row {
  display: flex;
  gap: 10px;
  flex-wrap: wrap;
  align-items: center;
}

/* 多选母机面板 */
.push-header {
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  gap: 12px;
  flex-wrap: wrap;
  margin-bottom: 14px;
}

.push-toolbar {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.push-counter {
  font-size: 13px;
  color: var(--text-secondary);
  margin-right: 4px;
}

.host-picker-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(220px, 1fr));
  gap: 10px;
}

.host-chip {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 10px 12px;
  border-radius: var(--radius-sm);
  border: 1px solid rgba(0, 0, 0, 0.08);
  background: var(--bg);
  color: var(--text);
  font-family: var(--font);
  text-align: left;
  cursor: pointer;
  transition: border-color 0.15s ease, background-color 0.15s ease, box-shadow 0.15s ease;
}

.host-chip:hover:not(:disabled) {
  border-color: rgba(0, 122, 255, 0.4);
  background: rgba(0, 122, 255, 0.03);
}

.host-chip-selected {
  border-color: var(--accent);
  background: rgba(0, 122, 255, 0.07);
  box-shadow: 0 0 0 1px rgba(0, 122, 255, 0.15);
}

.host-chip-disabled {
  opacity: 0.55;
  cursor: not-allowed;
}

.host-chip-checkbox {
  width: 18px;
  height: 18px;
  border-radius: 5px;
  border: 1.5px solid rgba(0, 0, 0, 0.22);
  background: var(--bg-secondary);
  display: inline-flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
  transition: all 0.15s ease;
}

.host-chip-checkbox.checked {
  border-color: var(--accent);
  background: var(--accent);
}

.host-chip-info {
  display: flex;
  flex-direction: column;
  min-width: 0;
  flex: 1;
}

.host-chip-name {
  font-size: 13px;
  font-weight: 600;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.host-chip-addr {
  font-size: 11px;
  color: var(--text-secondary);
  font-family: monospace;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.host-chip-dot {
  width: 8px;
  height: 8px;
  border-radius: 50%;
  flex-shrink: 0;
}

.dot-online {
  background: var(--green);
}

.dot-offline {
  background: var(--text-tertiary);
}

.host-chip-tag {
  font-size: 11px;
  color: var(--orange);
  background: rgba(255, 149, 0, 0.12);
  padding: 2px 6px;
  border-radius: 6px;
  flex-shrink: 0;
}

@media (max-width: 768px) {
  .sig-form-row > * {
    width: 100% !important;
    min-width: 0 !important;
    flex: 1 1 100% !important;
  }
  .push-toolbar {
    width: 100%;
  }
  .push-toolbar .push-counter {
    flex: 1 1 100%;
    margin-right: 0;
  }
  .push-toolbar .btn-primary {
    flex: 1 1 100%;
  }
  .host-picker-grid {
    grid-template-columns: repeat(auto-fill, minmax(155px, 1fr));
  }
}
</style>
