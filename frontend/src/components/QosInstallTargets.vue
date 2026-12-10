<script setup lang="ts">
import type { HostTone } from './qos'

export interface InstallChoice {
  hostId: number
  name: string
  address: string
  state: string
  tone: HostTone
  note: string
  selectable: boolean
  checked: boolean
}

defineProps<{ choices: InstallChoice[] }>()
const emit = defineEmits<{ toggle: [id: number, checked: boolean] }>()

function onChange(id: number, event: Event) {
  const input = event.target
  if (!(input instanceof HTMLInputElement)) return
  emit('toggle', id, input.checked)
}
</script>

<template>
  <ul class="qos-choices">
    <li v-for="choice in choices" :key="choice.hostId" class="qos-choice" :data-host-id="choice.hostId">
      <input
        :id="'qos-pick-' + choice.hostId"
        type="checkbox"
        :checked="choice.checked"
        :disabled="!choice.selectable"
        :aria-describedby="choice.note ? 'qos-choice-note-' + choice.hostId : undefined"
        @change="onChange(choice.hostId, $event)"
      />
      <div class="qos-choice-id">
        <label :for="'qos-pick-' + choice.hostId">
          <span class="qos-host-name">{{ choice.name }}</span>
          <span class="qos-host-addr">{{ choice.address }} · #{{ choice.hostId }}</span>
        </label>
        <span class="qos-pill" :data-tone="choice.tone">{{ choice.state }}</span>
        <p v-if="choice.note" :id="'qos-choice-note-' + choice.hostId" class="qos-reason">{{ choice.note }}</p>
      </div>
    </li>
  </ul>
</template>

<style scoped>
.qos-choices { list-style: none; margin: 0; padding: 0; }
.qos-choice {
  display: grid;
  grid-template-columns: 44px minmax(0, 1fr);
  gap: 8px;
  align-items: center;
  min-width: 0;
  padding: 6px 0;
  border-top: 1px solid var(--qos-divider);
}
.qos-choice:has(input:checked) { background: color-mix(in srgb, var(--accent) 7%, transparent); }
.qos-choice input {
  width: 20px;
  height: 20px;
  margin: 0 auto;
  accent-color: var(--accent);
}
.qos-choice-id {
  display: grid;
  grid-template-columns: minmax(0, 1fr) auto;
  align-items: center;
  gap: 4px 12px;
  min-width: 0;
}
.qos-choice-id .qos-reason { grid-column: 1 / -1; }
.qos-choice label {
  display: grid;
  gap: 2px;
  min-height: 44px;
  min-width: 0;
  align-content: center;
  cursor: pointer;
  touch-action: manipulation;
}
.qos-choice input:disabled + .qos-choice-id label { cursor: default; }
.qos-host-name { overflow-wrap: anywhere; font-weight: 600; line-height: 1.35; letter-spacing: -0.011em; }
.qos-host-addr { color: var(--qos-muted); font-size: 13px; font-variant-numeric: tabular-nums; overflow-wrap: anywhere; }
.qos-reason { margin: 0; color: var(--qos-muted); font-size: 13px; line-height: 1.45; overflow-wrap: anywhere; }
.qos-choice :is(input, label):focus-visible {
  outline: 2px solid var(--accent);
  outline-offset: 2px;
}
</style>
