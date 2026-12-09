import { ref } from 'vue'

type Theme = 'original' | 'console'
const storageKey = 'pve-advanced-tools:theme'
export const currentTheme = ref<Theme>('original')

function applyTheme(value: unknown) {
  const root = document.documentElement
  currentTheme.value = value === 'console' ? 'console' : 'original'
  if (currentTheme.value === 'console') root.dataset.theme = 'console'
  else delete root.dataset.theme

  const background = getComputedStyle(root).getPropertyValue('--bg').trim()
  document.querySelector('meta[name="theme-color"]')?.setAttribute('content', background)
}

function readPreference() {
  try {
    applyTheme(localStorage.getItem(storageKey))
  } catch {
    // Storage can be unavailable in a private or restricted browser.
  }
}

export function initializeTheme() {
  readPreference()
  window.addEventListener('storage', event => {
    if (event.key === storageKey || event.key === null) readPreference()
  })
}

export function setTheme(value: unknown) {
  applyTheme(value)
  try {
    localStorage.setItem(storageKey, currentTheme.value)
  } catch {
    // The selected theme still applies to this tab.
  }
}
