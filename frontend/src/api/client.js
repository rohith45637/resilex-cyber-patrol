const TOKEN_STORAGE_KEY = 'resilex_auth_token'
const USER_STORAGE_KEY = 'resilex_auth_user'

/**
 * Derive fallback permission flags from role name when only `/api/auth/login` user data is present.
 */
export function permissionsForRole(role) {
  const normalized = (role || 'viewer').toLowerCase()
  return {
    can_view_dashboard: true,
    can_review: normalized === 'admin' || normalized === 'officer',
    can_export: normalized === 'admin' || normalized === 'officer',
    can_verify_audit: normalized === 'admin' || normalized === 'officer',
    can_manage_settings: normalized === 'admin',
  }
}

/**
 * Load stored Phase 1 session token and user profile from sessionStorage.
 */
export function getStoredSession() {
  try {
    const token = sessionStorage.getItem(TOKEN_STORAGE_KEY)
    const rawUser = sessionStorage.getItem(USER_STORAGE_KEY)
    if (!token) return null
    const user = rawUser ? JSON.parse(rawUser) : null
    return { token, user }
  } catch {
    return null
  }
}

/**
 * Persist Phase 1 token and user profile into sessionStorage.
 */
export function saveStoredSession(token, user) {
  try {
    sessionStorage.setItem(TOKEN_STORAGE_KEY, token)
    sessionStorage.setItem(USER_STORAGE_KEY, JSON.stringify(user))
  } catch {
    // Ignore storage quota errors in restricted browser contexts
  }
}

/**
 * Clear stored Phase 1 session data from sessionStorage.
 */
export function clearStoredSession() {
  try {
    sessionStorage.removeItem(TOKEN_STORAGE_KEY)
    sessionStorage.removeItem(USER_STORAGE_KEY)
  } catch {
    // Ignore storage errors
  }
}

/**
 * Perform a JSON API request with optional Bearer token and 401 session-expiry handling.
 */
export async function apiRequest(path, { method = 'GET', body, token, onUnauthorized, signal } = {}) {
  const isFormData = typeof FormData !== 'undefined' && body instanceof FormData
  const headers = {
    Accept: 'application/json',
  }
  if (body !== undefined && !isFormData) {
    headers['Content-Type'] = 'application/json'
  }
  if (token) {
    headers.Authorization = `Bearer ${token}`
  }

  let requestBody
  if (body !== undefined) {
    requestBody = isFormData ? body : JSON.stringify(body)
  }

  const response = await fetch(path, {
    method,
    headers,
    body: requestBody,
    signal,
  })

  let data = null
  const contentType = response.headers.get('content-type') || ''
  if (contentType.includes('application/json')) {
    try {
      data = await response.json()
    } catch {
      data = null
    }
  }

  if (response.status === 401 && onUnauthorized) {
    onUnauthorized()
  }

  if (!response.ok) {
    const error = new Error(
      data?.detail || data?.message || `Request failed with status ${response.status}`,
    )
    error.status = response.status
    error.data = data
    throw error
  }

  return data
}
