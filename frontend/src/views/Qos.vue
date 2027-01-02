<script setup lang="ts">
import QosNodes from '../components/QosNodes.vue'
import QosPolicies from '../components/QosPolicies.vue'
import QosRules from '../components/QosRules.vue'
import QosVmStates from '../components/QosVmStates.vue'
import { computed } from 'vue'
import { useRoute } from 'vue-router'
import { hasMinRole } from '../auth'

const route = useRoute()
const tab = computed(() => {
  if (route.query.tab === 'templates') return 'templates'
  if (route.query.tab === 'states') return 'states'
  if (route.query.tab === 'policies') return 'policies'
  return 'nodes'
})
const canControl = computed(() => hasMinRole('super_admin'))
</script>

<template>
  <div class="qos-page">
    <div class="page-header">
      <div>
        <h1 class="page-title">QoS</h1>
        <p class="page-subtitle">按 PVE 主机管理虚拟机的带宽、CPU 和磁盘限额。</p>
      </div>
    </div>

    <div v-if="tab === 'nodes'" class="card">
      <QosNodes :can-control="canControl" />
    </div>

    <div v-else-if="tab === 'states'" class="card">
      <QosVmStates :can-control="canControl" />
    </div>

    <div v-else-if="tab === 'policies'" class="card">
      <QosPolicies :can-control="canControl" />
    </div>

    <div v-else class="card">
      <QosRules :can-control="canControl" />
    </div>
  </div>
</template>

<style scoped>
.qos-page {
  --qos-muted: color-mix(in srgb, var(--text-secondary) 74%, var(--text));
  --qos-divider: color-mix(in srgb, var(--bg-secondary) 93.4%, var(--text));
  --qos-surface: color-mix(in srgb, var(--bg) 80%, var(--bg-secondary));
  --qos-link: color-mix(in srgb, var(--accent) 78%, var(--text));
  --qos-track-width: 40px;
  --qos-track-height: 24px;
  /* Status pill ink is darkened toward --text so 12px labels keep 4.5:1 on their tint. */
  --qos-tone-ok: color-mix(in srgb, var(--green) 50%, var(--text));
  --qos-tone-ok-bg: color-mix(in srgb, var(--green) 14%, transparent);
  --qos-tone-warn: color-mix(in srgb, var(--orange) 45%, var(--text));
  --qos-tone-warn-bg: color-mix(in srgb, var(--orange) 16%, transparent);
  --qos-tone-bad: color-mix(in srgb, var(--red) 62%, var(--text));
  --qos-tone-bad-bg: color-mix(in srgb, var(--red) 12%, transparent);
  --qos-tone-busy: color-mix(in srgb, var(--accent) 70%, var(--text));
  --qos-tone-busy-bg: color-mix(in srgb, var(--accent) 12%, transparent);
  --qos-tone-idle: var(--qos-muted);
  --qos-tone-idle-bg: color-mix(in srgb, var(--text) 7%, transparent);
  --qos-pill-radius: 999px;
  /* iOS green deepened just enough for 3:1 against the card. */
  --qos-switch-on: color-mix(in srgb, var(--green) 75%, var(--text));
}
html[data-theme="console"] .qos-page {
  --qos-muted: var(--text-secondary);
  --qos-divider: var(--border);
  --qos-surface: var(--surface-muted);
  --qos-link: var(--accent);
  --qos-tone-ok: var(--green);
  --qos-tone-warn: var(--orange);
  --qos-tone-bad: var(--red);
  --qos-tone-busy: var(--accent);
  --qos-pill-radius: 6px;
  --qos-switch-on: var(--green);
}
.qos-page :deep(.qos-resources) {
  --qos-track-width: 32px;
  --qos-track-height: 18px;
}
.qos-page :deep(.form-label) { color: var(--qos-muted); }
.qos-page :deep(.qos-switch) {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 8px;
  min-width: 44px;
  min-height: 44px;
  padding: 0;
  border: 0;
  border-radius: var(--radius-xs);
  background: transparent;
  color: inherit;
  font: inherit;
  font-size: 13px;
  font-weight: 600;
  cursor: pointer;
}
.qos-page :deep(.qos-switch-track) {
  box-sizing: border-box;
  display: flex;
  align-items: center;
  flex: none;
  width: var(--qos-track-width);
  height: var(--qos-track-height);
  padding: 1px;
  border: 1px solid var(--control-border, color-mix(in srgb, var(--text) 48%, var(--bg-secondary)));
  border-radius: 999px;
  background: color-mix(in srgb, var(--text) 7%, var(--bg-secondary));
}
.qos-page :deep(.qos-switch-thumb) {
  width: calc(var(--qos-track-height) - 4px);
  height: calc(var(--qos-track-height) - 4px);
  border-radius: 50%;
  background: var(--bg-secondary);
  box-shadow: 0 1px 2px rgb(0 0 0 / 20%);
  transition: transform 160ms cubic-bezier(0.23, 1, 0.32, 1);
}
.qos-page :deep(.qos-switch[aria-checked="true"] .qos-switch-track) {
  border-color: var(--qos-switch-on);
  background: var(--qos-switch-on);
}
.qos-page :deep(.qos-switch[aria-checked="true"] .qos-switch-thumb) {
  transform: translateX(calc(var(--qos-track-width) - var(--qos-track-height)));
  background: #fff;
}
.qos-page :deep(.qos-switch:is(:disabled, [aria-disabled="true"])) { cursor: default; }
.qos-page :deep(.qos-switch:disabled .qos-switch-track) { opacity: 0.65; }
@media (prefers-reduced-motion: reduce) {
  .qos-page :deep(.qos-switch-thumb) { transition: none; }
}
.qos-page :deep(.qos-pill) {
  display: inline-flex;
  flex: none;
  align-items: center;
  gap: 6px;
  padding: 2px 10px;
  border-radius: var(--qos-pill-radius);
  background: var(--qos-tone-idle-bg);
  color: var(--qos-tone-idle);
  font-size: 12px;
  font-weight: 600;
  line-height: 20px;
  white-space: nowrap;
}
.qos-page :deep(.qos-pill::before) {
  content: "";
  flex: none;
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: currentColor;
}
.qos-page :deep(.qos-pill[data-tone="ok"]) { background: var(--qos-tone-ok-bg); color: var(--qos-tone-ok); }
.qos-page :deep(.qos-pill[data-tone="warn"]) { background: var(--qos-tone-warn-bg); color: var(--qos-tone-warn); }
.qos-page :deep(.qos-pill[data-tone="bad"]) { background: var(--qos-tone-bad-bg); color: var(--qos-tone-bad); }
.qos-page :deep(.qos-pill[data-tone="busy"]) { background: var(--qos-tone-busy-bg); color: var(--qos-tone-busy); }
.qos-page :deep(.btn.qos-text-danger) {
  padding-inline: 10px;
  background: transparent;
  color: var(--qos-tone-bad);
  font-weight: 500;
}
.qos-page :deep(.btn.qos-text-danger:hover:not(:disabled)) { background: var(--qos-tone-bad-bg); }
.qos-page .page-subtitle { color: var(--qos-muted); }
html:not([data-theme="console"]) .qos-page :deep(.btn-primary:not(:hover)) {
  background-color: color-mix(in srgb, var(--accent) 90%, black);
}
@media (max-width: 768px) {
  html:not([data-theme="console"]) .qos-page { margin-inline: 2px; }
}
</style>
