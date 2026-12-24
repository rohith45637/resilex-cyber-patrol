import { useCallback, useEffect, useState } from 'react'
import { Loader2, Shield } from 'lucide-react'
import {
  apiRequest,
  clearStoredSession,
  getStoredSession,
  permissionsForRole,
  saveStoredSession,
} from './api/client'
import { useBackendHealth } from './hooks/useBackendHealth'
import DashboardPage from './pages/DashboardPage'
import LoginPage from './pages/LoginPage'

const SESSION_EXPIRED_MESSAGE = 'Session expired. Please sign in again.'

/**
 * Root Phase 1 application managing sessionStorage auth state,
 * startup `/api/auth/me` verification, 401 session expiry, and sign-out.
 */
export default function App() {
  const initialSession = getStoredSession()
  const [token, setToken] = useState(initialSession?.token || null)
  const [user, setUser] = useState(initialSession?.user || null)
  const [checkingSession, setCheckingSession] = useState(Boolean(initialSession?.token))
  const [sessionMessage, setSessionMessage] = useState('')
  const health = useBackendHealth()

  const handleSessionExpired = useCallback(() => {
    clearStoredSession()
    setToken(null)
    setUser(null)
    setSessionMessage(SESSION_EXPIRED_MESSAGE)
  }, [])

  useEffect(() => {
    const stored = getStoredSession()
    if (!stored?.token) {
      setCheckingSession(false)
      return
    }

    let cancelled = false
    const controller = new AbortController()

    async function verifyStoredSession() {
      try {
        const me = await apiRequest('/api/auth/me', {
          method: 'GET',
          token: stored.token,
          signal: controller.signal,
        })
        if (cancelled) return
        const normalizedUser = {
          ...me,
          permissions: me.permissions || permissionsForRole(me.role),
        }
        saveStoredSession(stored.token, normalizedUser)
        setToken(stored.token)
        setUser(normalizedUser)
        setSessionMessage('')
      } catch (err) {
        if (cancelled || err?.name === 'AbortError') return
        clearStoredSession()
        setToken(null)
        setUser(null)
        if (err?.status === 401) {
          setSessionMessage(SESSION_EXPIRED_MESSAGE)
        }
      } finally {
        if (!cancelled) {
          setCheckingSession(false)
        }
      }
    }

    verifyStoredSession()
    return () => {
      cancelled = true
      controller.abort()
    }
  }, [])

  const handleSignIn = useCallback(async (loginPayload) => {
    const accessToken = loginPayload?.access_token
    if (!accessToken) return

    setSessionMessage('')
    let resolvedUser = {
      ...loginPayload.user,
      permissions:
        loginPayload.user?.permissions ||
        permissionsForRole(loginPayload.user?.role),
    }

    try {
      const me = await apiRequest('/api/auth/me', {
        method: 'GET',
        token: accessToken,
      })
      resolvedUser = {
        ...me,
        permissions: me.permissions || permissionsForRole(me.role),
      }
    } catch {
      // Fall back to user object returned by /api/auth/login if /me fails transiently
    }

    saveStoredSession(accessToken, resolvedUser)
    setToken(accessToken)
    setUser(resolvedUser)
  }, [])

  const handleSignOut = useCallback(async () => {
    const currentToken = token
    clearStoredSession()
    setToken(null)
    setUser(null)
    setSessionMessage('')

    if (currentToken) {
      try {
        await apiRequest('/api/auth/logout', {
          method: 'POST',
          token: currentToken,
        })
      } catch {
        // Local session is already cleared even if logout request fails
      }
    }
  }, [token])

  if (checkingSession) {
    return (
      <div className="flex min-h-screen flex-col items-center justify-center bg-slate-100 px-4 text-slate-900">
        <div className="flex items-center gap-3 rounded-xl border border-slate-300 bg-white px-6 py-5 shadow-sm">
          <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-indigo-900 text-white">
            <Shield className="h-5 w-5" aria-hidden="true" />
          </div>
          <div className="flex items-center gap-2.5 text-base font-semibold text-slate-900">
            <Loader2 className="h-5 w-5 animate-spin text-indigo-800" aria-hidden="true" />
            <span>Verifying active session...</span>
          </div>
        </div>
      </div>
    )
  }

  if (!token || !user) {
    return (
      <LoginPage
        onSignIn={handleSignIn}
        health={health}
        sessionMessage={sessionMessage}
        onClearSessionMessage={() => setSessionMessage('')}
      />
    )
  }

  return (
    <DashboardPage
      user={user}
      token={token}
      onSignOut={handleSignOut}
      onSessionExpired={handleSessionExpired}
      health={health}
    />
  )
}
