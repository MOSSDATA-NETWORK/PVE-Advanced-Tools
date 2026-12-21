<script setup lang="ts">
import { computed } from 'vue'
import type { NetguardDryRunAction, NetguardDryRunHostItem } from '../api'

const props = defineProps<{
  items: NetguardDryRunHostItem[]
  running: boolean
}>()

const emit = defineEmits<{
  (e: 'clear'): void
}>()

const summary = computed(() => {
  let conflict = 0
  let warn = 0
  let runningCount = 0
  let errorCount = 0
  for (const item of props.items) {
    if (item.status === 'running') {
      runningCount += 1
    } else if (item.status === 'error') {
      errorCount += 1
    } else if (item.parsed?.result === 'conflict') {
      conflict += 1
    } else if (item.parsed?.result === 'warn') {
      warn += 1
    }
  }
  return {
    total: props.items.length,
    conflict,
    warn,
    running: runningCount,
    error: errorCount,
  }
})

function actionLabel(action?: NetguardDryRunAction) {
  if (action === 'uninstall') return '将卸载'
  if (action === 'apply') return '更新规则'
  return ''
}

function verdictText(item: NetguardDryRunHostItem) {
  if (item.status === 'running') return '预演中...'
  if (item.status === 'error') return '预演失败'
  switch (item.parsed?.result) {
    case 'ok': return '无冲突'
    case 'warn': return '有提醒'
    case 'conflict': return '有冲突'
    default: return '结果未知'
  }
}

function verdictClass(item: NetguardDryRunHostItem) {
  if (item.status === 'running') return 'badge-unknown'
  if (item.status === 'error') return 'badge-detected'
  switch (item.parsed?.result) {
    case 'ok': return 'badge-online'
    case 'warn': return 'badge-confirmed'
    case 'conflict': return 'badge-detected'
    default: return 'badge-unknown'
  }
}

function hasAnyGroup(item: NetguardDryRunHostItem) {
  const p = item.parsed
  if (!p) return false
  return p.changes.length > 0 || p.conflicts.length > 0 || p.warns.length > 0 || p.infos.length > 0
}
</script>

<template>
  <div v-if="items.length" class="card ng-dryrun-card">
    <div class="ng-dryrun-header">
      <div class="ng-dryrun-title-block">
        <h3 class="ng-dryrun-title">
          预演结果<span class="section-note">（只读检查，尚未对节点生效）</span>
        </h3>
        <div class="ng-dryrun-summary">
          <span>共 <strong>{{ summary.total }}</strong> 台</span>
          <span class="ng-sep">，</span>
          <span :class="{ 'ng-sum-conflict': summary.conflict > 0 }">
            冲突 <strong>{{ summary.conflict }}</strong> 台
          </span>
          <span class="ng-sep">，</span>
          <span :class="{ 'ng-sum-warn': summary.warn > 0 }">
            提醒 <strong>{{ summary.warn }}</strong> 台
          </span>
          <template v-if="summary.error > 0">
            <span class="ng-sep">，</span>
            <span class="ng-sum-conflict">失败 <strong>{{ summary.error }}</strong> 台</span>
          </template>
          <template v-if="summary.running > 0">
            <span class="ng-sep">，</span>
            <span>预演中 <strong>{{ summary.running }}</strong> 台</span>
          </template>
        </div>
      </div>
      <div class="ng-dryrun-actions">
        <button class="btn btn-sm btn-secondary" @click="emit('clear')">
          {{ running ? '停止并清除' : '清除结果' }}
        </button>
      </div>
    </div>

    <div class="ng-dryrun-list">
      <div
        v-for="item in items"
        :key="item.host_id"
        class="ng-host-block"
        :class="{
          'is-conflict': item.status === 'done' && item.parsed?.result === 'conflict',
          'is-warn': item.status === 'done' && item.parsed?.result === 'warn',
          'is-error': item.status === 'error',
        }"
      >
        <div class="ng-host-head">
          <div class="ng-host-meta">
            <span class="ng-host-name">{{ item.host }}</span>
            <span
              v-if="actionLabel(item.action)"
              class="ng-action-tag"
              :class="item.action === 'uninstall' ? 'ng-action-uninstall' : 'ng-action-apply'"
            >
              {{ actionLabel(item.action) }}
            </span>
          </div>
          <span class="badge" :class="verdictClass(item)">
            <span v-if="item.status === 'running'" class="spinner ng-inline-spinner"></span>
            {{ verdictText(item) }}
          </span>
        </div>

        <div v-if="item.status === 'running'" class="ng-host-state ng-info-text">
          正在主机上执行只读预演，请稍候...
        </div>

        <div v-else-if="item.status === 'error'" class="ng-host-state ng-conflict-text">
          {{ item.error || '预演失败' }}
        </div>

        <div v-else-if="item.parsed" class="ng-host-body">
          <div v-if="item.parsed.changes.length" class="ng-group ng-group-change">
            <div class="ng-group-label">变更摘要</div>
            <ul class="ng-lines">
              <li v-for="(line, idx) in item.parsed.changes" :key="'c-' + idx">{{ line }}</li>
            </ul>
          </div>

          <div v-if="item.parsed.conflicts.length" class="ng-group ng-group-conflict">
            <div class="ng-group-label">冲突</div>
            <ul class="ng-lines">
              <li v-for="(line, idx) in item.parsed.conflicts" :key="'x-' + idx">{{ line }}</li>
            </ul>
          </div>

          <div v-if="item.parsed.warns.length" class="ng-group ng-group-warn">
            <div class="ng-group-label">提醒</div>
            <ul class="ng-lines">
              <li v-for="(line, idx) in item.parsed.warns" :key="'w-' + idx">{{ line }}</li>
            </ul>
          </div>

          <div v-if="item.parsed.infos.length" class="ng-group ng-group-info">
            <div class="ng-group-label">说明</div>
            <ul class="ng-lines">
              <li v-for="(line, idx) in item.parsed.infos" :key="'i-' + idx">{{ line }}</li>
            </ul>
          </div>

          <div v-if="!hasAnyGroup(item)" class="ng-host-state ng-info-text">
            <template v-if="item.parsed.result === 'unknown'">
              未识别到标准预演输出{{ item.jobStatus ? `（任务状态：${item.jobStatus}）` : '' }}，请展开下方「原始输出」查看。
            </template>
            <template v-else>
              当前无规则变更或额外说明。
            </template>
          </div>

          <details v-if="item.parsed.raw" class="ng-raw-details">
            <summary class="ng-raw-summary">原始输出</summary>
            <pre class="ng-raw-pre">{{ item.parsed.raw }}</pre>
          </details>
        </div>
      </div>
    </div>
  </div>
</template>

<style scoped>
.ng-dryrun-card {
  margin-bottom: 16px;
}

.ng-dryrun-header {
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  gap: 12px;
  flex-wrap: wrap;
  margin-bottom: 14px;
}

.ng-dryrun-title-block {
  min-width: 0;
  flex: 1;
}

.ng-dryrun-title {
  margin: 0 0 6px;
  font-size: 16px;
}

.ng-dryrun-summary {
  font-size: 13.5px;
  color: var(--text-secondary);
  display: flex;
  flex-wrap: wrap;
  align-items: center;
}

.ng-dryrun-summary strong {
  color: var(--text);
  font-weight: 600;
}

.ng-sum-conflict,
.ng-sum-conflict strong {
  color: var(--red);
}

.ng-sum-warn,
.ng-sum-warn strong {
  color: var(--orange);
}

.ng-dryrun-actions {
  flex-shrink: 0;
}

.ng-dryrun-list {
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.ng-host-block {
  border: 1px solid var(--border);
  border-radius: var(--radius-sm);
  padding: 14px 16px;
  background: var(--bg);
}

.ng-host-block.is-conflict,
.ng-host-block.is-error {
  border-color: rgba(255, 59, 48, 0.28);
}

.ng-host-block.is-warn {
  border-color: rgba(255, 149, 0, 0.3);
}

.ng-host-head {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 10px;
  flex-wrap: wrap;
}

.ng-host-meta {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
  min-width: 0;
}

.ng-host-name {
  font-size: 15px;
  font-weight: 600;
  color: var(--text);
  word-break: break-word;
}

.ng-action-tag {
  display: inline-flex;
  align-items: center;
  padding: 2px 8px;
  border-radius: 6px;
  font-size: 12px;
  font-weight: 600;
  white-space: nowrap;
}

.ng-action-apply {
  background: rgba(0, 122, 255, 0.1);
  color: var(--accent);
}

.ng-action-uninstall {
  background: rgba(255, 149, 0, 0.14);
  color: var(--orange);
}

.ng-inline-spinner {
  width: 12px;
  height: 12px;
  border-width: 1.5px;
}

.ng-host-state {
  margin-top: 10px;
  font-size: 13.5px;
  line-height: 1.5;
}

.ng-host-body {
  margin-top: 10px;
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.ng-group {
  border-radius: var(--radius-xs);
  padding: 8px 12px;
  font-size: 13.5px;
  line-height: 1.55;
}

.ng-group-label {
  font-size: 12px;
  font-weight: 600;
  margin-bottom: 4px;
}

.ng-lines {
  margin: 0;
  padding-left: 18px;
  display: flex;
  flex-direction: column;
  gap: 3px;
  word-break: break-word;
}

.ng-group-change {
  background: var(--bg-secondary);
  border: 1px solid var(--border);
  color: var(--text);
}

.ng-group-change .ng-group-label {
  color: var(--text-secondary);
}

.ng-group-conflict {
  background: rgba(255, 59, 48, 0.08);
  border: 1px solid rgba(255, 59, 48, 0.22);
  color: var(--red);
}

.ng-group-warn {
  background: rgba(255, 149, 0, 0.1);
  border: 1px solid rgba(255, 149, 0, 0.25);
  color: var(--orange);
}

.ng-group-info {
  background: rgba(134, 134, 139, 0.08);
  border: 1px solid var(--border);
  color: var(--text-secondary);
}

.ng-conflict-text {
  color: var(--red);
}

.ng-info-text {
  color: var(--text-secondary);
}

.ng-raw-details {
  margin-top: 2px;
}

.ng-raw-summary {
  font-size: 12.5px;
  color: var(--text-secondary);
  cursor: pointer;
  user-select: none;
  display: inline-block;
}

.ng-raw-summary:hover {
  color: var(--text);
}

.ng-raw-pre {
  margin-top: 8px;
  background: #1e1e1e;
  color: #d4d4d4;
  padding: 10px 12px;
  border-radius: 8px;
  font-size: 12px;
  line-height: 1.5;
  max-height: 280px;
  overflow: auto;
  white-space: pre-wrap;
  word-break: break-word;
}

@media (max-width: 768px) {
  .ng-host-block {
    padding: 12px;
  }
  .ng-dryrun-actions {
    width: 100%;
  }
  .ng-dryrun-actions .btn {
    width: 100%;
  }
}
</style>
