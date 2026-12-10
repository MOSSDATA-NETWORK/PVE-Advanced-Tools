<script setup lang="ts">
import { appConfirm } from '../dialog'
import { ref, computed, onMounted, onUnmounted, nextTick } from 'vue'
import { schedulesApi, hostsApi } from '../api'
import { formatTime } from '../time'
import AppleSelect from '../components/AppleSelect.vue'

const freqOptions = [
  { value: 'daily', label: '每天' },
  { value: 'weekly', label: '每周' },
  { value: 'hourly', label: '每隔几小时' },
]

const rows = ref<any[]>([])
const hosts = ref<any[]>([])
const loading = ref(true)
const message = ref('')
const show = ref(false)
const saving = ref(false)
const saveError = ref('')
const scopeInput = ref<{ focus: () => void } | null>(null)

const form = ref({
  hostId: '' as string | number,
  freq: 'daily',
  dow: 'MON',
  time: '03:00',
  interval: 6,
  diskFallback: false,
})

const weekdays = [
  { value: 'MON', label: '周一' },
  { value: 'TUE', label: '周二' },
  { value: 'WED', label: '周三' },
  { value: 'THU', label: '周四' },
  { value: 'FRI', label: '周五' },
  { value: 'SAT', label: '周六' },
  { value: 'SUN', label: '周日' },
]
const intervals = [2, 3, 4, 6, 8, 12]

const hostMap = computed(() => {
  const map: Record<number, string> = {}
  hosts.value.forEach((h: any) => { map[h.id] = h.name })
  return map
})

const WEEK: Record<string, string> = {
  MON: '一', TUE: '二', WED: '三', THU: '四', FRI: '五', SAT: '六', SUN: '日',
}

function cronText(expr: string) {
  const p = (expr || '').trim().split(/\s+/)
  if (p.length !== 5) return expr
  const [min, hour, day, month, dow] = p
  const hm = /^\d+$/.test(min) && /^\d+$/.test(hour)
  const clock = `${hour.padStart(2, '0')}:${min.padStart(2, '0')}`
  if (hm && day === '*' && month === '*' && dow === '*') return `每天 ${clock}`
  const week = WEEK[dow.toUpperCase()]
  if (hm && day === '*' && month === '*' && week) return `每周${week} ${clock}`
  const step = hour.match(/^\*\/(\d+)$/)
  if (min === '0' && step && day === '*' && month === '*' && dow === '*') return `每 ${step[1]} 小时`
  return expr
}

onMounted(() => {
  window.addEventListener('keydown', onKey, true)
  load()
})

onUnmounted(() => {
  window.removeEventListener('keydown', onKey, true)
})

function onKey(e: KeyboardEvent) {
  if (!show.value) return
  if (document.querySelector('.apple-select-menu')) return
  if (e.key === 'Escape') {
    show.value = false
    return
  }
  if (e.key !== 'Tab') return
  const root = document.querySelector('.modal')
  if (!root) return
  const items = [...root.querySelectorAll<HTMLElement>('button, [href], input, select, textarea')]
    .filter(el => !el.hasAttribute('disabled'))
  if (!items.length) return
  const first = items[0]
  const last = items[items.length - 1]
  if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus() }
  else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus() }
}

async function load() {
  loading.value = rows.value.length === 0
  try {
    const [sch, hostRes] = await Promise.all([schedulesApi.list(), hostsApi.list()])
    if (hostRes.ok) hosts.value = hostRes.data
    if (sch.ok) {
      rows.value = sch.data || []
      message.value = ''
    } else {
      message.value = sch.error || '加载失败'
    }
  } catch (e: any) {
    message.value = e.response?.data?.error || '加载失败'
  } finally {
    loading.value = false
  }
}

function openDialog() {
  form.value = { hostId: '', freq: 'daily', dow: 'MON', time: '03:00', interval: 6, diskFallback: false }
  saveError.value = ''
  show.value = true
  nextTick(() => scopeInput.value?.focus())
}

function buildExpr(): string | null {
  if (form.value.freq === 'hourly') return `0 */${Number(form.value.interval)} * * *`
  if (!form.value.time) return null
  const [hs, ms] = form.value.time.split(':')
  if (hs === undefined || ms === undefined || hs === '' || ms === '') return null
  const minute = String(Number(ms))
  const hour = String(Number(hs))
  if (form.value.freq === 'weekly') return `${minute} ${hour} * * ${form.value.dow}`
  return `${minute} ${hour} * * *`
}

async function save() {
  const expr = buildExpr()
  if (!expr) {
    saveError.value = '请选择时间'
    return
  }
  saving.value = true
  saveError.value = ''
  try {
    const hostId = form.value.hostId === '' ? null : Number(form.value.hostId)
    const res = await schedulesApi.create({
      host_id: hostId,
      cron_expr: expr,
      disk_fallback: form.value.diskFallback,
    })
    if (!res.ok) {
      saveError.value = res.error || '保存失败'
      return
    }
    show.value = false
    await load()
  } catch (e: any) {
    saveError.value = e.response?.data?.error || '保存失败'
  } finally {
    saving.value = false
  }
}

async function toggle(row: any) {
  message.value = ''
  try {
    const res = await schedulesApi.update(row.id, { enabled: !row.enabled })
    if (!res.ok) {
      message.value = res.error || '操作失败'
      return
    }
    await load()
  } catch (e: any) {
    message.value = e.response?.data?.error || '操作失败'
  }
}

async function toggleDiskFallback(row: any) {
  message.value = ''
  try {
    const res = await schedulesApi.update(row.id, { disk_fallback: !row.disk_fallback })
    if (!res.ok) {
      message.value = res.error || '操作失败'
      return
    }
    await load()
  } catch (e: any) {
    message.value = e.response?.data?.error || '操作失败'
  }
}

async function remove(row: any) {
  if (!(await appConfirm('确定删除这条定时扫描？'))) return
  message.value = ''
  try {
    const res = await schedulesApi.delete(row.id)
    if (!res.ok) {
      message.value = res.error || '删除失败'
      return
    }
    await load()
  } catch (e: any) {
    message.value = e.response?.data?.error || '删除失败'
  }
}
</script>

<template>
  <div>
    <div class="page-header" style="display: flex; justify-content: space-between; align-items: flex-start; gap: 12px; flex-wrap: wrap;">
      <div>
        <h1 class="page-title">定时扫描</h1>
        <p class="page-subtitle">按北京时间自动扫描。主机繁忙时会先等待，仍然繁忙则跳过剩下的 VM。</p>
      </div>
      <div class="page-actions">
        <button class="btn btn-primary" @click="openDialog">添加定时扫描</button>
      </div>
    </div>

    <div v-if="message" style="margin-bottom: 16px; padding: 12px 16px; border-radius: 12px; background: rgba(255,59,48,0.08); border: 1px solid rgba(255,59,48,0.2);">
      <span style="font-size: 14px;">{{ message }}</span>
    </div>

    <div class="card card-list-shell">
      <div v-if="loading" style="text-align: center; padding: 40px;">
        <div class="spinner" style="margin: 0 auto;"></div>
      </div>
      <div v-else-if="rows.length === 0" class="empty-state">
        <p>{{ message ? '定时扫描加载失败' : '还没有定时扫描' }}</p>
      </div>
      <div v-else class="table-container m-card-wrap">
        <table class="m-card-table" style="word-break: keep-all;">
          <thead>
            <tr>
              <th>范围</th>
              <th>执行时间</th>
              <th>QA 不可用磁盘检测</th>
              <th>下次执行</th>
              <th>上次执行</th>
              <th>状态</th>
              <th>操作</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="row in rows" :key="row.id">
              <td class="m-card-title">
                <span>{{ row.host_id == null ? '全部主机' : (hostMap[row.host_id] || `主机 #${row.host_id}`) }}</span>
                <span :class="['badge', row.enabled ? 'badge-clean' : 'badge-unknown']" class="m-only-badge">{{ row.enabled ? '启用' : '停用' }}</span>
              </td>
              <td data-label="执行时间">{{ cronText(row.cron_expr) }}</td>
              <td data-label="QA 不可用磁盘">
                <div style="display: inline-flex; align-items: center; gap: 8px;">
                  <span :class="['badge', row.disk_fallback ? 'badge-confirmed' : 'badge-unknown']">
                    {{ row.disk_fallback ? '开启' : '关闭' }}
                  </span>
                  <button class="btn btn-sm btn-secondary" @click="toggleDiskFallback(row)">
                    {{ row.disk_fallback ? '关闭' : '开启' }}
                  </button>
                </div>
              </td>
              <td data-label="下次执行" style="font-size: 13px; color: var(--text-secondary);">{{ formatTime(row.next_run) }}</td>
              <td data-label="上次执行" style="font-size: 13px; color: var(--text-secondary);">{{ formatTime(row.last_run) }}</td>
              <td class="m-card-hide" data-label="状态">
                <span :class="['badge', row.enabled ? 'badge-clean' : 'badge-unknown']">{{ row.enabled ? '启用' : '停用' }}</span>
              </td>
              <td class="m-card-actions">
                <div style="display: flex; gap: 8px;">
                  <button class="btn btn-sm btn-secondary" @click="toggle(row)">{{ row.enabled ? '停用' : '启用' }}</button>
                  <button class="btn btn-sm btn-danger" @click="remove(row)">删除</button>
                </div>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>

    <div v-if="show" class="modal-overlay">
      <div class="modal" role="dialog" aria-modal="true" aria-labelledby="schedule-dialog-title">
        <div class="modal-header" id="schedule-dialog-title">添加定时扫描</div>
        <div class="modal-body">
          <div class="form-group">
            <label class="form-label" for="schedule-scope">扫描范围</label>
            <AppleSelect
              id="schedule-scope"
              ref="scopeInput"
              v-model="form.hostId"
              :options="[{ value: '', label: '全部主机' }, ...hosts.map(h => ({ value: h.id, label: h.name }))]"
            />
          </div>
          <div class="form-group">
            <label class="form-label" for="schedule-freq">频率</label>
            <AppleSelect id="schedule-freq" v-model="form.freq" :options="freqOptions" />
          </div>
          <div v-if="form.freq === 'weekly'" class="form-group">
            <label class="form-label" for="schedule-dow">星期</label>
            <AppleSelect id="schedule-dow" v-model="form.dow" :options="weekdays" />
          </div>
          <div v-if="form.freq !== 'hourly'" class="form-group">
            <label class="form-label" for="schedule-time">时间</label>
            <input id="schedule-time" class="form-input" type="time" v-model="form.time" />
          </div>
          <div v-if="form.freq === 'hourly'" class="form-group">
            <label class="form-label" for="schedule-interval">间隔</label>
            <AppleSelect
              id="schedule-interval"
              v-model="form.interval"
              :options="intervals.map(n => ({ value: n, label: `${n} 小时` }))"
            />
          </div>
          <div class="form-group" style="padding: 12px 14px; border-radius: 10px; border: 1px solid var(--border); background: var(--bg);">
            <label style="display: flex; align-items: flex-start; gap: 10px; cursor: pointer; user-select: none;">
              <input type="checkbox" v-model="form.diskFallback" style="margin-top: 3px;" />
              <div>
                <div style="font-size: 14px; font-weight: 500; color: var(--text);">QA 无法使用时进行磁盘检测</div>
                <div style="font-size: 12.5px; color: var(--text-secondary); margin-top: 4px; line-height: 1.55;">
                  当运行中的 VM 未安装或禁用 QEMU Guest Agent 时，自动用只读隔离临时小虚拟机检查磁盘（LVM-thin 自动建只读快照并清理，无需关机或复制整盘）。关闭则仅标记为「待检测」。
                </div>
              </div>
            </label>
          </div>
          <p v-if="saveError" style="color: var(--red); font-size: 13px; margin: 0;">{{ saveError }}</p>
        </div>
        <div class="modal-footer">
          <button class="btn btn-secondary" @click="show = false">取消</button>
          <button class="btn btn-primary" :disabled="saving" @click="save">{{ saving ? '保存中...' : '保存' }}</button>
        </div>
      </div>
    </div>
  </div>
</template>
