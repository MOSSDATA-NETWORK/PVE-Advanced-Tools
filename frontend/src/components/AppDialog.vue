<script setup lang="ts">
import { nextTick, ref, watch } from 'vue'
import { dialogState, closeDialog } from '../dialog'

const confirmBtn = ref<HTMLButtonElement | null>(null)
const inputEl = ref<HTMLInputElement | null>(null)

watch(() => dialogState.open, async open => {
  if (!open) return
  await nextTick()
  if (dialogState.kind === 'prompt') {
    inputEl.value?.focus()
    inputEl.value?.select()
  } else {
    confirmBtn.value?.focus()
  }
})

function ok() {
  closeDialog(dialogState.kind === 'confirm' ? true : dialogState.kind === 'prompt' ? dialogState.value : undefined)
}

function cancel() {
  closeDialog(dialogState.kind === 'confirm' ? false : dialogState.kind === 'prompt' ? null : undefined)
}
</script>

<template>
  <Teleport to="body">
    <div v-if="dialogState.open" class="modal-overlay app-dialog-overlay" @click.self="dialogState.kind !== 'prompt' && cancel()" @keydown.esc="cancel">
      <div class="modal app-dialog" role="alertdialog" aria-modal="true" aria-labelledby="app-dialog-title" aria-describedby="app-dialog-msg">
        <div id="app-dialog-title" class="modal-header">{{ dialogState.title }}</div>
        <div class="modal-body">
          <p id="app-dialog-msg" class="app-dialog-msg">{{ dialogState.message }}</p>
          <input
            v-if="dialogState.kind === 'prompt'"
            ref="inputEl"
            v-model="dialogState.value"
            class="input app-dialog-input"
            @keydown.enter.prevent="ok"
          />
        </div>
        <div class="modal-footer">
          <button v-if="dialogState.kind !== 'alert'" type="button" class="btn btn-secondary" @click="cancel">取消</button>
          <button
            ref="confirmBtn"
            type="button"
            class="btn"
            :class="dialogState.danger ? 'btn-danger' : 'btn-primary'"
            @click="ok"
          >
            {{ dialogState.confirmText }}
          </button>
        </div>
      </div>
    </div>
  </Teleport>
</template>

<style scoped>
.app-dialog-overlay { z-index: 4000; }
.app-dialog { max-width: 440px; width: calc(100vw - 32px); }
.app-dialog-msg { margin: 0; font-size: 14px; line-height: 1.8; color: var(--text-secondary); white-space: pre-line; overflow-wrap: anywhere; }
.app-dialog-input { margin-top: 12px; width: 100%; box-sizing: border-box; }
</style>
