<script setup lang="ts">
import { ref, computed, onMounted, onUnmounted, nextTick } from 'vue'
import { schedulesApi, hostsApi } from '../api'
import { formatTime } from '../time'

const rows = ref<any[]>([])
const hosts = ref<any[]>([])
const loading = ref(true)
const message = ref('')
const show = ref(false)
const saving = ref(false)
const saveError = ref('')
const scopeInput = ref<HTMLSelectElement | null>(null)

const form = ref({
  hostId: '' as string | number,
  freq: 'daily',
  dow: 'MON',
  time: '03:00',
  interval: 6,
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
  window.addEventListener('keydown', onKey)
  load()
})

onUnmounted(() => {
  window.removeEventListener('keydown', onKey)
})

function onKey(e: KeyboardEvent) {
  if (e.key === 'Escape' && show.value) show.value = false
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
  form.value = { hostId: '', freq: 'daily', dow: 'MON', time: '03:00', interval: 6 }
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
    const res = await schedulesApi.create({ host_id: hostId, cron_expr: expr })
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

async function remove(row: any) {
  if (!confirm('确定删除这条定时扫描？')) return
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
      <button class="btn btn-primary" @click="openDialog">添加定时扫描</button>
    </div>

    <div v-if="message" style="margin-bottom: 16px; padding: 12px 16px; border-radius: 12px; background: rgba(255,59,48,0.08); border: 1px solid rgba(255,59,48,0.2);">
      <span style="font-size: 14px;">{{ message }}</span>
    </div>

    <div class="card">
      <div v-if="loading" style="text-align: center; padding: 40px;">
        <div class="spinner" style="margin: 0 auto;"></div>
      </div>
      <div v-else-if="rows.length === 0" class="empty-state">
        <p>还没有定时扫描</p>
      </div>
      <div v-else class="table-container">
        <table style="word-break: keep-all;">
          <thead>
            <tr>
              <th>范围</th>
              <th>执行时间</th>
              <th>下次执行</th>
              <th>上次执行</th>
              <th>状态</th>
              <th>操作</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="row in rows" :key="row.id">
              <td>{{ row.host_id == null ? '全部主机' : (hostMap[row.host_id] || `主机 #${row.host_id}`) }}</td>
              <td>{{ cronText(row.cron_expr) }}</td>
              <td style="font-size: 13px; color: var(--text-secondary);">{{ formatTime(row.next_run) }}</td>
              <td style="font-size: 13px; color: var(--text-secondary);">{{ formatTime(row.last_run) }}</td>
              <td>
                <span :class="['badge', row.enabled ? 'badge-clean' : 'badge-unknown']">{{ row.enabled ? '启用' : '停用' }}</span>
              </td>
              <td>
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

    <div v-if="show" class="modal-overlay" @click.self="show = false">
      <div class="modal" role="dialog" aria-modal="true" aria-labelledby="schedule-dialog-title">
        <div class="modal-header" id="schedule-dialog-title">添加定时扫描</div>
        <div class="modal-body">
          <div class="form-group">
            <label class="form-label" for="schedule-scope">扫描范围</label>
            <select id="schedule-scope" ref="scopeInput" class="form-input" v-model="form.hostId">
              <option value="">全部主机</option>
              <option v-for="h in hosts" :key="h.id" :value="h.id">{{ h.name }}</option>
            </select>
          </div>
          <div class="form-group">
            <label class="form-label" for="schedule-freq">频率</label>
            <select id="schedule-freq" class="form-input" v-model="form.freq">
              <option value="daily">每天</option>
              <option value="weekly">每周</option>
              <option value="hourly">每隔几小时</option>
            </select>
          </div>
          <div v-if="form.freq === 'weekly'" class="form-group">
            <label class="form-label" for="schedule-dow">星期</label>
            <select id="schedule-dow" class="form-input" v-model="form.dow">
              <option v-for="d in weekdays" :key="d.value" :value="d.value">{{ d.label }}</option>
            </select>
          </div>
          <div v-if="form.freq !== 'hourly'" class="form-group">
            <label class="form-label" for="schedule-time">时间</label>
            <input id="schedule-time" class="form-input" type="time" v-model="form.time" />
          </div>
          <div v-if="form.freq === 'hourly'" class="form-group">
            <label class="form-label" for="schedule-interval">间隔</label>
            <select id="schedule-interval" class="form-input" v-model.number="form.interval">
              <option v-for="n in intervals" :key="n" :value="n">{{ n }} 小时</option>
            </select>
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
