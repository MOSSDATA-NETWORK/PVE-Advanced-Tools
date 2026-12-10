<script setup lang="ts">
import { computed } from 'vue'
import { CONFIRM_UNINSTALL_LABEL, serviceRetryLabel, UNINSTALL_EFFECT_TEXT, VERIFY_STOP_LABEL, type QosNode, type ServiceAction, type ServiceControls } from './qos'

const props = defineProps<{
  /** controls sit in the row's action column; feedback (confirmation, results) spans the row below it. */
  part: 'controls' | 'feedback'
  node: QosNode
  controls: ServiceControls
  canControl: boolean
  busy: boolean
  confirming: boolean
  fault: string
  note: string
  hostState: string
  retryAction: ServiceAction | null
}>()

const emit = defineEmits<{
  toggle: []
  stop: []
  start: []
  retry: [event: Event]
  uninstall: [event: Event]
  confirm: []
  cancel: []
}>()

const titleId = computed(() => `qos-uninstall-title-${props.node.host_id}`)
const errorId = computed(() => `qos-service-error-${props.node.host_id}`)
const progressId = computed(() => `qos-service-progress-${props.node.host_id}`)
const describedBy = computed(() => {
  const ids = ['qos-switch-effect']
  if (props.fault) ids.push(errorId.value)
  else if (props.controls.progress || props.note) ids.push(progressId.value)
  return ids.join(' ')
})
const hostContext = computed(() => `${props.node.name}（${props.node.host}，#${props.node.host_id}）`)
const hasFeedback = computed(() => props.confirming || !!props.fault || !!props.controls.progress || !!props.note)
</script>

<template>
  <div v-if="part === 'controls'" v-show="canControl && !confirming" class="qos-life-controls">
    <button
      type="button"
      class="qos-switch"
      role="switch"
      :aria-checked="controls.checked ? 'true' : 'false'"
      :aria-label="controls.switchName"
      :aria-describedby="describedBy"
      :aria-busy="controls.pending || busy ? 'true' : undefined"
      :disabled="busy || controls.pending || controls.toggle == null"
      @click="emit('toggle')"
    >
      <span aria-hidden="true">服务</span>
      <span class="qos-switch-track" aria-hidden="true"><span class="qos-switch-thumb"></span></span>
    </button>
    <span v-if="controls.statusLabel !== hostState" class="qos-switch-state" aria-hidden="true">{{ controls.statusLabel }}</span>
    <button
      v-if="controls.resumeStart"
      type="button"
      class="btn btn-secondary qos-action"
      :disabled="busy"
      :aria-label="`启动${node.name}（#${node.host_id}）的 QoS 服务`"
      @click="emit('start')"
    >启动 QoS</button>
    <button
      v-if="controls.verifyStop"
      type="button"
      class="btn btn-secondary qos-action"
      :disabled="busy"
      :aria-label="`${VERIFY_STOP_LABEL} ${node.name}（#${node.host_id}）的 QoS 服务`"
      @click="emit('stop')"
    >{{ VERIFY_STOP_LABEL }}</button>
    <button
      v-if="retryAction"
      type="button"
      class="btn btn-secondary qos-action"
      :disabled="busy"
      :aria-label="`${serviceRetryLabel(retryAction)} ${node.name}（#${node.host_id}）`"
      @click="emit('retry', $event)"
    >{{ serviceRetryLabel(retryAction) }}</button>
    <button
      v-if="controls.uninstall"
      type="button"
      class="btn qos-action qos-text-danger"
      :disabled="busy"
      :aria-label="`卸载 ${node.name}（#${node.host_id}）的 QoS`"
      @click="emit('uninstall', $event)"
    >卸载</button>
  </div>

  <div v-else-if="hasFeedback" class="qos-life-feedback">
    <div v-if="confirming" class="qos-confirm" role="group" :aria-labelledby="titleId">
      <h4 :id="titleId" tabindex="-1">卸载 {{ node.name }} 的 QoS</h4>
      <p>{{ node.name }}（{{ node.host }}，#{{ node.host_id }}）</p>
      <p>{{ UNINSTALL_EFFECT_TEXT }}</p>
      <div class="qos-actions">
        <button
          type="button"
          class="btn btn-danger qos-action"
          :disabled="busy"
          :aria-label="`${CONFIRM_UNINSTALL_LABEL} ${node.name}（#${node.host_id}）的 QoS`"
          @click="emit('confirm')"
        >{{ CONFIRM_UNINSTALL_LABEL }}</button>
        <button type="button" class="qos-text-btn" :disabled="busy" @click="emit('cancel')">取消</button>
      </div>
    </div>

    <p
      v-if="fault"
      :id="errorId"
      class="qos-alert"
      role="alert"
      tabindex="-1"
    ><span class="qos-sr">{{ hostContext }}：</span>{{ fault }}</p>
    <p
      v-else-if="controls.progress"
      :id="progressId"
      class="qos-status"
      :class="{ 'qos-alert': controls.failed }"
      :role="controls.failed ? 'alert' : 'status'"
      tabindex="-1"
    ><span class="qos-sr">{{ hostContext }}：</span>{{ controls.progress }}</p>
    <p
      v-else-if="note"
      :id="progressId"
      class="qos-status"
      role="status"
      tabindex="-1"
    ><span class="qos-sr">{{ hostContext }}：</span>{{ note }}</p>
    <router-link
      v-if="controls.jobId && (controls.progress || note)"
      class="qos-side-link"
      :to="`/jobs?job=${controls.jobId}`"
    >任务详情</router-link>
  </div>
</template>

<style scoped>
.qos-life-controls, .qos-life-feedback, .qos-actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  min-width: 0;
}
.qos-life-feedback { gap: 2px 12px; }
.qos-life-controls .qos-switch[aria-busy="true"] { color: var(--qos-tone-busy, var(--accent)); }
.qos-life-feedback:not(:has(.qos-confirm, .qos-alert)) {
  padding: 6px 10px;
  border-radius: var(--radius-xs);
  background: var(--qos-surface, color-mix(in srgb, var(--text) 4%, transparent));
  border-inline-start: 2px solid var(--qos-tone-busy, var(--accent));
}
.qos-sr {
  position: absolute;
  width: 1px;
  height: 1px;
  padding: 0;
  margin: -1px;
  overflow: hidden;
  clip: rect(0 0 0 0);
  white-space: nowrap;
  border: 0;
}
.qos-switch-state { font-size: 13px; font-weight: 600; line-height: 1.4; }
.qos-action { min-height: 44px; touch-action: manipulation; }
.qos-text-btn {
  min-height: 44px;
  padding: 8px 4px;
  border: 0;
  background: transparent;
  color: var(--text-secondary);
  font: inherit;
  cursor: pointer;
  text-decoration: underline;
  text-underline-offset: 3px;
}
.qos-text-btn:disabled { cursor: default; opacity: 0.55; }
.qos-confirm {
  display: grid;
  flex: 1 1 100%;
  gap: 8px;
  min-width: 0;
  padding: 12px;
  border: 1px solid color-mix(in srgb, var(--qos-tone-bad, var(--red)) 35%, var(--qos-divider, var(--border)));
  border-radius: var(--radius-sm);
  background: var(--bg-secondary);
}
.qos-confirm h4 { margin: 0; font-size: 16px; font-weight: 600; }
.qos-confirm h4:focus { outline: none; }
.qos-confirm h4:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
.qos-confirm p, .qos-status {
  margin: 0;
  color: var(--text);
  font-size: 13px;
  line-height: 1.5;
  overflow-wrap: anywhere;
}
.qos-status { color: var(--text); }
.qos-alert {
  margin: 0;
  padding: 8px 12px;
  border-radius: var(--radius-xs);
  background: var(--qos-tone-bad-bg, color-mix(in srgb, var(--red) 12%, transparent));
  color: var(--text);
  font-size: 14px;
  line-height: 1.5;
  overflow-wrap: anywhere;
}
.qos-status.qos-alert { font-size: 13px; }
.qos-side-link {
  display: inline-flex;
  align-items: center;
  min-height: 44px;
  color: var(--qos-link, var(--text));
  font-size: 13px;
  touch-action: manipulation;
}
.qos-life-controls :is(button, a):focus-visible,
.qos-life-feedback :is(button, a):focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
.qos-confirm .qos-actions { display: grid; gap: 8px; }
.qos-confirm .qos-action,
.qos-confirm .qos-text-btn { width: 100%; text-align: center; }
@container qos-nodes (min-width: 480px) {
  .qos-confirm .qos-actions { grid-template-columns: auto auto; justify-content: start; }
  .qos-confirm .qos-action,
  .qos-confirm .qos-text-btn { width: auto; }
}
</style>
