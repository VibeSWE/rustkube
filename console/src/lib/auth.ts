const TOKEN_STORAGE_KEY = 'rustkube-token'

type Listener = () => void

const listeners = new Set<Listener>()
let authRequired = false
let authMessage = ''

function emit() {
  for (const fn of listeners) fn()
}

export function getToken(): string {
  try {
    return (sessionStorage.getItem(TOKEN_STORAGE_KEY) ?? '').trim()
  } catch {
    return ''
  }
}

export function setToken(raw: string): void {
  const cleaned = raw.trim()
  try {
    if (cleaned) {
      sessionStorage.setItem(TOKEN_STORAGE_KEY, cleaned)
    } else {
      sessionStorage.removeItem(TOKEN_STORAGE_KEY)
    }
  } catch {
    // sessionStorage unavailable (e.g. restricted sandbox)
  }
  authRequired = false
  authMessage = ''
  emit()
}

export function clearToken(): void {
  setToken('')
}

export function hasToken(): boolean {
  return getToken().length > 0
}

export function promptAuth(message?: string): void {
  authRequired = true
  authMessage = message || 'Authentication required by the RustKube API server.'
  emit()
}

export function dismissAuthPrompt(): void {
  if (!authRequired) return
  authRequired = false
  emit()
}

export function getAuthState(): { hasToken: boolean; authRequired: boolean; authMessage: string } {
  return {
    hasToken: hasToken(),
    authRequired,
    authMessage,
  }
}

export function subscribeAuth(fn: Listener): () => void {
  listeners.add(fn)
  return () => listeners.delete(fn)
}

export function buildAuthHeaders(accept = 'application/json'): HeadersInit {
  const headers: Record<string, string> = { Accept: accept }
  const token = getToken()
  if (token) {
    headers.Authorization = `Bearer ${token}`
  }
  return headers
}
