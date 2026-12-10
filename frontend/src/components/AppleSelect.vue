<script setup lang="ts">
import { ref, computed, nextTick, onBeforeUnmount } from 'vue'

export interface AppleSelectOption {
  value: string | number | null
  label: string
  desc?: string
  disabled?: boolean
  /** 分组标题：相邻且同名的选项归为一组，组首显示标题 */
  group?: string
}

const props = withDefaults(defineProps<{
  modelValue?: string | number | null
  options: AppleSelectOption[]
  placeholder?: string
  disabled?: boolean
  size?: 'md' | 'sm'
  id?: string
  menuMinWidth?: number
}>(), {
  modelValue: null,
  placeholder: '请选择',
  disabled: false,
  size: 'md',
})

const emit = defineEmits<{
  (e: 'update:modelValue', value: any): void
  (e: 'change', value: any): void
}>()

const open = ref(false)
const triggerRef = ref<HTMLButtonElement | null>(null)
const menuRef = ref<HTMLElement | null>(null)
const menuStyle = ref<Record<string, string>>({})

const selectedOption = computed(() =>
  props.options.find(opt => opt.value === props.modelValue)
)

const displayLabel = computed(() =>
  selectedOption.value ? selectedOption.value.label : props.placeholder
)

const isPlaceholder = computed(() => !selectedOption.value)

function updatePosition() {
  const trigger = triggerRef.value
  if (!trigger) return
  const rect = trigger.getBoundingClientRect()
  const viewportW = window.visualViewport?.width || window.innerWidth
  const viewportH = window.visualViewport?.height || window.innerHeight
  const menuW = Math.min(Math.max(rect.width, props.menuMinWidth ?? 0), viewportW - 16)
  const measuredH = menuRef.value ? menuRef.value.offsetHeight : Math.min(props.options.length * 44 + 16, 280)

  const gap = 6
  const spaceBelow = viewportH - rect.bottom - gap - 10
  const spaceAbove = rect.top - gap - 10
  const openUpward = spaceBelow < measuredH && spaceAbove > spaceBelow

  let left = rect.left
  if (left + menuW > viewportW - 8) {
    left = Math.max(8, viewportW - menuW - 8)
  }
  if (left < 8) left = 8

  const maxH = Math.max(120, Math.min(300, openUpward ? spaceAbove : spaceBelow))
  const style: Record<string, string> = {
    position: 'fixed',
    left: `${left}px`,
    minWidth: `${menuW}px`,
    maxWidth: `${Math.min(360, viewportW - 16)}px`,
    maxHeight: `${maxH}px`,
    zIndex: '3000',
  }

  if (openUpward) {
    style.bottom = `${viewportH - rect.top + gap}px`
  } else {
    style.top = `${rect.bottom + gap}px`
  }

  menuStyle.value = style
}

function addGlobalListeners() {
  document.addEventListener('pointerdown', handleOutsideClick, true)
  window.addEventListener('resize', updatePosition)
  window.visualViewport?.addEventListener('resize', updatePosition)
  window.addEventListener('scroll', handleWindowScroll, true)
}

function removeGlobalListeners() {
  document.removeEventListener('pointerdown', handleOutsideClick, true)
  window.removeEventListener('resize', updatePosition)
  window.visualViewport?.removeEventListener('resize', updatePosition)
  window.removeEventListener('scroll', handleWindowScroll, true)
}

function closeMenu() {
  if (!open.value) return
  open.value = false
  removeGlobalListeners()
}

async function openMenu() {
  if (props.disabled) return
  open.value = true
  updatePosition()
  addGlobalListeners()
  await nextTick()
  updatePosition()
  const options = enabledButtons()
  const current = options.find(button => button.getAttribute('aria-selected') === 'true')
  const firstFocus = current || options[0]
  firstFocus?.focus()
}

function toggleMenu() {
  if (open.value) closeMenu()
  else openMenu()
}

function selectOption(opt: AppleSelectOption) {
  if (opt.disabled) return
  const changed = opt.value !== props.modelValue
  emit('update:modelValue', opt.value)
  if (changed) emit('change', opt.value)
  closeMenu()
  triggerRef.value?.focus()
}

function handleOutsideClick(e: Event) {
  const target = e.target as Node
  if (triggerRef.value?.contains(target) || menuRef.value?.contains(target)) return
  closeMenu()
}

function handleWindowScroll(e: Event) {
  const target = e.target as Node | null
  if (target && menuRef.value?.contains(target)) return
  updatePosition()
}

function enabledButtons() {
  return Array.from(menuRef.value?.querySelectorAll<HTMLButtonElement>('button:not(:disabled)') || [])
}

function handleKeydown(e: KeyboardEvent) {
  if (props.disabled) return
  if (!open.value) {
    if (['ArrowDown', 'ArrowUp', 'Enter', ' '].includes(e.key)) {
      e.preventDefault()
      openMenu()
    }
    return
  }
  if (e.key === 'Escape' || e.key === 'Tab') {
    if (e.key === 'Escape') e.preventDefault()
    closeMenu()
    triggerRef.value?.focus()
    return
  }
  if (e.key !== 'ArrowUp' && e.key !== 'ArrowDown') return
  e.preventDefault()
  const buttons = enabledButtons()
  if (!buttons.length) return
  const index = buttons.indexOf(document.activeElement as HTMLButtonElement)
  const direction = e.key === 'ArrowUp' ? -1 : 1
  buttons[(index + direction + buttons.length) % buttons.length]?.focus()
}

function focus() {
  triggerRef.value?.focus()
}

defineExpose({ focus })

onBeforeUnmount(removeGlobalListeners)
</script>

<template>
  <div class="apple-select-wrap" :class="[`apple-select-${size}`, { 'apple-select-disabled': disabled }]">
    <button
      :id="id"
      ref="triggerRef"
      type="button"
      class="apple-select-trigger"
      :class="{ 'apple-select-open': open, 'apple-select-placeholder': isPlaceholder }"
      :disabled="disabled"
      :aria-expanded="open"
      aria-haspopup="listbox"
      @click="toggleMenu"
      @keydown="handleKeydown"
    >
      <span class="apple-select-value">{{ displayLabel }}</span>
      <svg class="apple-select-chevron" viewBox="0 0 12 12" width="12" height="12" fill="none" aria-hidden="true">
        <path d="M3 4.5L6 7.5L9 4.5" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" />
      </svg>
    </button>

    <Teleport to="body">
      <div
        v-if="open"
        ref="menuRef"
        class="apple-select-menu"
        :style="menuStyle"
        role="listbox"
        @keydown="handleKeydown"
      >
        <template v-for="(opt, idx) in options" :key="`${String(opt.value)}-${idx}`">
        <div v-if="opt.group && opt.group !== options[idx - 1]?.group" class="apple-select-group" role="presentation">{{ opt.group }}</div>
        <button
          type="button"
          class="apple-select-option"
          :class="{
            'apple-select-option-active': opt.value === modelValue,
            'apple-select-option-disabled': opt.disabled,
          }"
          :disabled="opt.disabled"
          role="option"
          tabindex="-1"
          :aria-selected="opt.value === modelValue"
          @click="selectOption(opt)"
        >
          <span class="apple-select-option-main">
            <span class="apple-select-option-label">{{ opt.label }}</span>
            <span v-if="opt.desc" class="apple-select-option-desc">{{ opt.desc }}</span>
          </span>
          <svg
            v-if="opt.value === modelValue"
            class="apple-select-check"
            viewBox="0 0 16 16"
            width="14"
            height="14"
            fill="none"
            aria-hidden="true"
          >
            <path d="M3.5 8.5L6.5 11.5L12.5 4.5" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" />
          </svg>
        </button>
        </template>
      </div>
    </Teleport>
  </div>
</template>

<style scoped>
.apple-select-wrap {
  position: relative;
  display: inline-block;
  width: 100%;
}

.apple-select-trigger {
  width: 100%;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 10px 12px 10px 14px;
  border: 1px solid rgba(0, 0, 0, 0.1);
  border-radius: var(--radius-xs);
  background: var(--bg-secondary);
  color: var(--text);
  font-size: 14px;
  font-family: var(--font);
  font-weight: 500;
  line-height: 1.4;
  cursor: pointer;
  text-align: left;
  transition: border-color 0.2s ease, box-shadow 0.2s ease, background-color 0.2s ease;
}

.apple-select-sm .apple-select-trigger {
  padding: 6px 10px 6px 12px;
  font-size: 13px;
}

.apple-select-trigger:hover:not(:disabled) {
  border-color: rgba(0, 0, 0, 0.2);
}

.apple-select-trigger.apple-select-open,
.apple-select-trigger:focus-visible {
  outline: none;
  border-color: var(--accent);
  box-shadow: 0 0 0 3px rgba(0, 122, 255, 0.15);
}

.apple-select-trigger:disabled {
  opacity: 0.55;
  cursor: not-allowed;
}

.apple-select-placeholder {
  color: var(--text-secondary);
  font-weight: 400;
}

.apple-select-value {
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.apple-select-chevron {
  color: var(--text-secondary);
  flex-shrink: 0;
  transition: transform 0.2s ease, color 0.2s ease;
}

.apple-select-open .apple-select-chevron {
  transform: rotate(180deg);
  color: var(--accent);
}

@media (max-width: 768px) {
  .apple-select-trigger {
    min-height: 44px;
    font-size: 16px;
  }
  .apple-select-sm .apple-select-trigger {
    min-height: 36px;
    font-size: 14px;
  }
}
</style>

<style>
.apple-select-menu {
  padding: 6px;
  background: rgba(255, 255, 255, 0.96);
  backdrop-filter: saturate(180%) blur(20px);
  -webkit-backdrop-filter: saturate(180%) blur(20px);
  border: 1px solid rgba(0, 0, 0, 0.08);
  border-radius: var(--radius-sm);
  box-shadow: var(--shadow-lg);
  overflow-y: auto;
  scrollbar-width: thin;
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.apple-select-option {
  width: 100%;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 8px 10px;
  border: none;
  border-radius: var(--radius-xs);
  background: transparent;
  color: var(--text);
  font-family: var(--font);
  text-align: left;
  cursor: pointer;
  transition: background-color 0.15s ease;
}

.apple-select-option:hover:not(:disabled) {
  background: rgba(0, 0, 0, 0.045);
}

.apple-select-option-active {
  background: rgba(0, 122, 255, 0.09);
}

.apple-select-option-active:hover:not(:disabled) {
  background: rgba(0, 122, 255, 0.13);
}

.apple-select-option-disabled {
  opacity: 0.45;
  cursor: not-allowed;
}

.apple-select-option-main {
  display: flex;
  flex-direction: column;
  gap: 2px;
  min-width: 0;
}

.apple-select-option-label {
  font-size: 13px;
  font-weight: 500;
  color: var(--text);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.apple-select-option-active .apple-select-option-label {
  color: var(--accent);
  font-weight: 600;
}

.apple-select-group {
  padding: 8px 10px 4px;
  font-size: 11px;
  font-weight: 600;
  letter-spacing: 0.02em;
  color: var(--text-tertiary, var(--text-secondary));
}
.apple-select-group:not(:first-child) {
  margin-top: 4px;
  border-top: 1px solid var(--border, rgba(0, 0, 0, 0.06));
}

.apple-select-option-desc {
  font-size: 11px;
  color: var(--text-secondary);
}

.apple-select-check {
  color: var(--accent);
  flex-shrink: 0;
}

@media (max-width: 768px) {
  .apple-select-trigger {
    min-height: 44px;
    font-size: 16px;
  }
  .apple-select-sm .apple-select-trigger {
    min-height: 36px;
    font-size: 14px;
  }
  .apple-select-menu {
    -webkit-overflow-scrolling: touch;
    overscroll-behavior: contain;
  }
  .apple-select-option {
    min-height: 44px;
    padding: 10px 12px;
  }
  .apple-select-option-label {
    font-size: 15px;
  }
  .apple-select-option-desc {
    font-size: 12px;
    white-space: normal;
  }
}
</style>
