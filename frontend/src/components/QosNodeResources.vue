<script setup lang="ts">
import { QOS_RESOURCES, RESOURCE_LABEL, RESOURCE_PAUSED_HINT, type QosResource, type ResourceRowState } from './qos'

const props = defineProps<{
  hostId: number
  name: string
  enabled: boolean
  canControl: boolean
  row: ResourceRowState
}>()

const emit = defineEmits<{ toggle: [resource: QosResource] }>()

function pausedId(): string {
  return `qos-resource-paused-${props.hostId}`
}

function fieldId(resource: QosResource, part: 'switch' | 'error' | 'note') {
  return `qos-resource-${part}-${props.hostId}-${resource}`
}

function describedBy(resource: QosResource): string | undefined {
  const field = props.row[resource]
  if (field.error) return fieldId(resource, 'error')
  if (field.note) return fieldId(resource, 'note')
  return undefined
}

function onToggle(resource: QosResource) {
  if (!props.canControl || props.row[resource].inflight != null) return
  emit('toggle', resource)
}
</script>

<template>
  <div
    class="qos-resources"
    role="group"
    :aria-label="`${name}（#${hostId}）的资源开关`"
    :aria-describedby="enabled ? undefined : pausedId()"
  >
    <span class="qos-resource-heading" aria-hidden="true">限速资源</span>
    <div v-for="resource in QOS_RESOURCES" :key="resource" class="qos-resource">
      <div class="qos-resource-control">
        <button
          :id="fieldId(resource, 'switch')"
          type="button"
          class="qos-switch"
          role="switch"
          :aria-checked="row[resource].shown ? 'true' : 'false'"
          :aria-label="`${name}（#${hostId}）的${RESOURCE_LABEL[resource]}`"
          :aria-disabled="!canControl || row[resource].inflight != null ? 'true' : undefined"
          :disabled="row[resource].inflight != null"
          :aria-busy="row[resource].inflight != null ? 'true' : undefined"
          :aria-describedby="describedBy(resource)"
          :aria-errormessage="row[resource].error ? fieldId(resource, 'error') : undefined"
          @click="onToggle(resource)"
        >
          <span aria-hidden="true">{{ RESOURCE_LABEL[resource] }}</span>
          <span class="qos-switch-track" aria-hidden="true"><span class="qos-switch-thumb"></span></span>
        </button>
      </div>
      <p
        v-if="row[resource].error"
        :id="fieldId(resource, 'error')"
        class="qos-alert"
        role="alert"
        tabindex="-1"
      >{{ row[resource].error }}</p>
      <p
        v-else-if="row[resource].note"
        :id="fieldId(resource, 'note')"
        class="qos-resource-note"
        role="status"
        tabindex="-1"
      >{{ row[resource].note }}</p>
    </div>
    <p v-if="!enabled" :id="pausedId()" class="qos-resource-note">{{ RESOURCE_PAUSED_HINT }}</p>
  </div>
</template>

<style scoped>
.qos-resources {
  position: relative;
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  align-items: start;
  justify-content: start;
  gap: 2px 4px;
  width: 100%;
  max-width: 18rem;
  min-width: 0;
}
.qos-resource { display: grid; gap: 2px; min-width: 0; max-width: 100%; }
.qos-resource-control {
  display: flex;
  align-items: center;
  min-width: 44px;
  min-height: 44px;
}
.qos-resources .qos-switch {
  width: 100%;
  min-width: 44px;
  min-height: 44px;
  justify-content: space-between;
  touch-action: manipulation;
}
.qos-resource-heading {
  grid-column: 1 / -1;
  color: var(--qos-muted);
  font-size: 12px;
  font-weight: 400;
  letter-spacing: 0.01em;
  line-height: 1.4;
}
@container qos-nodes (min-width: 840px) {
  .qos-resource-heading {
    position: absolute;
    width: 1px;
    height: 1px;
    margin: -1px;
    padding: 0;
    overflow: hidden;
    clip: rect(0 0 0 0);
    white-space: nowrap;
    border: 0;
  }
}
.qos-resources > .qos-resource-note { grid-column: 1 / -1; }
.qos-resource-note {
  margin: 0;
  max-width: 100%;
  color: var(--qos-muted, var(--text));
  font-size: 12px;
  line-height: 1.5;
  overflow-wrap: anywhere;
}
.qos-resource-note:focus { outline: none; }
.qos-resource-note:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
.qos-alert {
  margin: 0;
  max-width: 100%;
  padding: 8px 12px;
  border-radius: var(--radius-xs);
  background: var(--qos-tone-bad-bg, color-mix(in srgb, var(--red) 12%, transparent));
  color: var(--text);
  font-size: 13px;
  line-height: 1.5;
  overflow-wrap: anywhere;
}
.qos-alert:focus { outline: none; }
.qos-alert:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
.qos-resources :is(button):focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
.qos-resources button:active:not(:disabled) { transform: scale(0.98); }
@media (prefers-reduced-motion: reduce) {
  .qos-resources button:active:not(:disabled) { transform: none; }
}
</style>
