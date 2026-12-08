import { computed, ref } from 'vue'

export const THEME_STORAGE_KEY = 'honk.theme'
export const CONSOLE_TITLE_STORAGE_KEY = 'honk.consoleTitle'
export const DEFAULT_CONSOLE_TITLE = 'honk 控制台'

const THEME_META_COLOR = {
  dark: '#0e1113',
  light: '#f9f9f7',
}

export function normalizeConsoleTitle(raw) {
  if (typeof raw !== 'string') return DEFAULT_CONSOLE_TITLE
  const cleaned = raw.replace(/[\u0000-\u001f\u007f]+/g, ' ').trim().slice(0, 48)
  return cleaned || DEFAULT_CONSOLE_TITLE
}

function readStoredTheme() {
  try {
    if (typeof localStorage !== 'undefined') {
      const raw = localStorage.getItem(THEME_STORAGE_KEY)
      if (raw === 'light' || raw === 'dark') return raw
    }
  } catch {}
  return 'dark'
}

function readStoredConsoleTitle() {
  try {
    if (typeof localStorage !== 'undefined') {
      const raw = localStorage.getItem(CONSOLE_TITLE_STORAGE_KEY)
      if (raw && raw.trim()) return normalizeConsoleTitle(raw)
    }
  } catch {}
  return DEFAULT_CONSOLE_TITLE
}

export const theme = ref(readStoredTheme())
export const consoleTitle = ref(readStoredConsoleTitle())
export const consoleShortName = computed(() =>
  consoleTitle.value === DEFAULT_CONSOLE_TITLE ? 'honk' : consoleTitle.value
)

function syncDocumentTheme(val) {
  if (typeof document === 'undefined') return
  document.documentElement.dataset.theme = val
  const meta = document.querySelector('meta[name="theme-color"]')
  if (meta) {
    meta.setAttribute('content', THEME_META_COLOR[val] || THEME_META_COLOR.dark)
  }
}

function syncDocumentTitle(val) {
  if (typeof document === 'undefined') return
  document.title = normalizeConsoleTitle(val)
}

export function initTheme() {
  const val = readStoredTheme()
  theme.value = val
  syncDocumentTheme(val)
  const title = readStoredConsoleTitle()
  consoleTitle.value = title
  syncDocumentTitle(title)
  return val
}

export function setTheme(next) {
  const val = next === 'light' ? 'light' : 'dark'
  theme.value = val
  try {
    if (typeof localStorage !== 'undefined') {
      localStorage.setItem(THEME_STORAGE_KEY, val)
    }
  } catch {}
  syncDocumentTheme(val)
  return val
}

export function toggleTheme() {
  return setTheme(theme.value === 'light' ? 'dark' : 'light')
}

export function setConsoleTitle(next) {
  const normalized = normalizeConsoleTitle(next)
  consoleTitle.value = normalized
  try {
    if (typeof localStorage !== 'undefined') {
      if (normalized === DEFAULT_CONSOLE_TITLE) {
        localStorage.removeItem(CONSOLE_TITLE_STORAGE_KEY)
      } else {
        localStorage.setItem(CONSOLE_TITLE_STORAGE_KEY, normalized)
      }
    }
  } catch {}
  syncDocumentTitle(normalized)
  return normalized
}
