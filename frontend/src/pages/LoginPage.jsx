import { useState } from 'react'
import {
  AlertCircle,
  Clock,
  Info,
  Loader2,
  Lock,
  Shield,
  ShieldAlert,
} from 'lucide-react'
import { apiRequest } from '../api/client'
import HealthBadge from '../components/HealthBadge'
import LegalFooter from '../components/LegalFooter'

/**
 * Phase 1 Login page authenticating via Argon2 against `POST /api/auth/login`.
 * Handles invalid credentials (401), account lockout (423 Locked), and session-expiry notices.
 */
export default function LoginPage({
  onSignIn,
  health,
  sessionMessage,
  onClearSessionMessage,
}) {
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState('')
  const [isLockedError, setIsLockedError] = useState(false)
  const [submitting, setSubmitting] = useState(false)

  const handleSubmit = async (event) => {
    event.preventDefault()
    const trimmed = username.trim()

    if (!trimmed) {
      setIsLockedError(false)
      setError('Please enter your username.')
      return
    }
    if (!password) {
      setIsLockedError(false)
      setError('Please enter your password.')
      return
    }

    setSubmitting(true)
    setError('')
    setIsLockedError(false)
    if (onClearSessionMessage) onClearSessionMessage()

    try {
      const data = await apiRequest('/api/auth/login', {
        method: 'POST',
        body: { username: trimmed, password },
      })
      await onSignIn(data)
    } catch (err) {
      if (err?.status === 423) {
        setIsLockedError(true)
        setError(
          err?.data?.detail ||
            'Account is temporarily locked due to repeated failed login attempts. Please try again later.',
        )
      } else if (err?.status === 401) {
        setIsLockedError(false)
        setError(err?.data?.detail || 'Invalid username or password.')
      } else {
        setIsLockedError(false)
        setError(
          err?.data?.detail ||
            'Unable to sign in right now. Check that the local backend API is running.',
        )
      }
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <div className="flex min-h-screen flex-col bg-slate-100 text-slate-900">
      <header className="border-b border-slate-300 bg-white px-6 py-4">
        <div className="mx-auto flex max-w-5xl flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <div className="flex h-11 w-11 items-center justify-center rounded-lg bg-indigo-900 text-white">
              <Shield className="h-6 w-6" aria-hidden="true" />
            </div>
            <div>
              <h1 className="text-xl font-bold tracking-tight text-slate-950">
                RESILEX
              </h1>
              <p className="text-sm font-medium text-slate-700">
                Agentic AI for Cyber Patrolling &amp; Digital Intelligence
              </p>
            </div>
          </div>

          <HealthBadge
            status={health.status}
            details={health.details}
            onRefresh={health.refresh}
          />
        </div>
      </header>

      <main className="flex flex-1 items-center justify-center px-4 py-10">
        <div className="w-full max-w-lg rounded-xl border border-slate-300 bg-white p-8 shadow-sm">
          <div className="mb-6">
            <h2 className="text-2xl font-bold text-slate-950">
              Authorised Sign In
            </h2>
            <p className="mt-1.5 text-base text-slate-700">
              Local cyber patrolling workstation. Sign in with your assigned
              account.
            </p>
          </div>

          {sessionMessage && (
            <div
              className="mb-6 flex items-start gap-3 rounded-lg border border-amber-400 bg-amber-50 p-4 text-base text-amber-950"
              role="alert"
            >
              <Clock className="mt-0.5 h-5 w-5 shrink-0 text-amber-800" aria-hidden="true" />
              <div>
                <p className="font-bold">Session Expired</p>
                <p className="mt-0.5 text-sm font-medium text-amber-900">
                  {sessionMessage}
                </p>
              </div>
            </div>
          )}

          <div
            className="mb-6 flex items-start gap-3 rounded-lg border border-indigo-300 bg-indigo-50 p-4 text-base text-indigo-950"
            role="note"
          >
            <Info className="mt-0.5 h-5 w-5 shrink-0 text-indigo-800" aria-hidden="true" />
            <div>
              <p className="font-semibold">Role-Based Demo Accounts</p>
              <p className="mt-0.5 text-sm leading-relaxed text-indigo-900">
                Accounts are seeded from your local <code>.env</code> file for
                three roles: <strong>admin</strong>, <strong>officer</strong>,
                and <strong>viewer</strong>. Check your local <code>.env</code>{' '}
                configuration for credentials.
              </p>
            </div>
          </div>

          <form onSubmit={handleSubmit} className="space-y-5" noValidate>
            <div>
              <label
                htmlFor="username"
                className="mb-1.5 block text-base font-semibold text-slate-900"
              >
                Username
              </label>
              <input
                id="username"
                name="username"
                type="text"
                autoComplete="username"
                disabled={submitting}
                value={username}
                onChange={(e) => {
                  setUsername(e.target.value)
                  if (error) {
                    setError('')
                    setIsLockedError(false)
                  }
                }}
                placeholder="admin, officer, or viewer"
                className="w-full rounded-lg border border-slate-400 bg-white px-4 py-3 text-base text-slate-950 placeholder:text-slate-500 focus:border-indigo-700 focus:outline-none focus:ring-2 focus:ring-indigo-700/20 disabled:bg-slate-100"
              />
            </div>

            <div>
              <label
                htmlFor="password"
                className="mb-1.5 block text-base font-semibold text-slate-900"
              >
                Password
              </label>
              <input
                id="password"
                name="password"
                type="password"
                autoComplete="current-password"
                disabled={submitting}
                value={password}
                onChange={(e) => {
                  setPassword(e.target.value)
                  if (error) {
                    setError('')
                    setIsLockedError(false)
                  }
                }}
                placeholder="Enter your password"
                className="w-full rounded-lg border border-slate-400 bg-white px-4 py-3 text-base text-slate-950 placeholder:text-slate-500 focus:border-indigo-700 focus:outline-none focus:ring-2 focus:ring-indigo-700/20 disabled:bg-slate-100"
              />
            </div>

            {error && (
              <div
                className={`flex items-start gap-3 rounded-lg border px-4 py-3 text-base ${
                  isLockedError
                    ? 'border-amber-500 bg-amber-50 text-amber-950'
                    : 'border-red-300 bg-red-50 text-red-900'
                }`}
                role="alert"
              >
                {isLockedError ? (
                  <ShieldAlert
                    className="mt-0.5 h-5 w-5 shrink-0 text-amber-800"
                    aria-hidden="true"
                  />
                ) : (
                  <AlertCircle
                    className="mt-0.5 h-5 w-5 shrink-0 text-red-800"
                    aria-hidden="true"
                  />
                )}
                <div>
                  <p className="font-bold">
                    {isLockedError ? 'Account Locked (423)' : 'Sign In Failed'}
                  </p>
                  <p className="mt-0.5 text-sm font-medium">{error}</p>
                </div>
              </div>
            )}

            <button
              type="submit"
              disabled={submitting}
              className="flex w-full items-center justify-center gap-2 rounded-lg bg-indigo-800 px-5 py-3.5 text-lg font-semibold text-white transition hover:bg-indigo-900 disabled:cursor-not-allowed disabled:opacity-70"
            >
              {submitting ? (
                <>
                  <Loader2 className="h-5 w-5 animate-spin" aria-hidden="true" />
                  <span>Signing In...</span>
                </>
              ) : (
                <>
                  <Lock className="h-5 w-5" aria-hidden="true" />
                  <span>Sign In</span>
                </>
              )}
            </button>
          </form>
        </div>
      </main>

      <LegalFooter />
    </div>
  )
}
