import { useCallback, useEffect, useState } from 'react'
import {
  AlertTriangle,
  CheckCircle2,
  Eye,
  Link2,
  Loader2,
  RefreshCw,
  ShieldCheck,
} from 'lucide-react'
import { apiRequest } from '../api/client'

function formatTimestamp(isoString) {
  if (!isoString) return '—'
  const date = new Date(isoString)
  if (Number.isNaN(date.getTime())) return String(isoString)
  return date.toISOString().replace('T', ' ').slice(0, 19) + ' UTC'
}

function shortHash(hash) {
  if (!hash) return '—'
  if (hash.length <= 16) return hash
  return `${hash.slice(0, 10)}…${hash.slice(-6)}`
}

/**
 * Phase 1 Audit Log view showing hash-chained entries from `GET /api/audit`
 * and an Officer/Admin "Verify Hash Chain" action calling `GET /api/audit/verify`.
 */
export default function AuditLogView({ token, user, onSessionExpired }) {
  const [entries, setEntries] = useState([])
  const [total, setTotal] = useState(0)
  const [loading, setLoading] = useState(true)
  const [loadError, setLoadError] = useState('')

  const [verifying, setVerifying] = useState(false)
  const [verifyResult, setVerifyResult] = useState(null)
  const [verifyError, setVerifyError] = useState('')

  const role = (user?.role || 'viewer').toLowerCase()
  const canVerifyAudit =
    user?.permissions?.can_verify_audit ??
    (role === 'admin' || role === 'officer')

  const loadAuditEntries = useCallback(
    async (signal) => {
      setLoading(true)
      setLoadError('')
      try {
        const data = await apiRequest('/api/audit?limit=50&offset=0', {
          method: 'GET',
          token,
          onUnauthorized: onSessionExpired,
          signal,
        })
        setEntries(Array.isArray(data?.items) ? data.items : [])
        setTotal(typeof data?.total === 'number' ? data.total : 0)
      } catch (err) {
        if (err?.name === 'AbortError' || err?.status === 401) return
        setLoadError(err?.message || 'Failed to load audit log entries.')
      } finally {
        setLoading(false)
      }
    },
    [token, onSessionExpired],
  )

  useEffect(() => {
    const controller = new AbortController()
    loadAuditEntries(controller.signal)
    return () => controller.abort()
  }, [loadAuditEntries])

  const handleVerifyChain = async () => {
    if (!canVerifyAudit) return
    setVerifying(true)
    setVerifyError('')
    try {
      const result = await apiRequest('/api/audit/verify', {
        method: 'GET',
        token,
        onUnauthorized: onSessionExpired,
      })
      setVerifyResult(result)
    } catch (err) {
      if (err?.status === 401) return
      setVerifyResult(null)
      setVerifyError(
        err?.data?.detail ||
          err?.message ||
          'Failed to verify audit log hash chain.',
      )
    } finally {
      setVerifying(false)
    }
  }

  return (
    <div className="mx-auto max-w-6xl space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h2 className="text-2xl font-bold text-slate-950">Audit Log</h2>
          <p className="mt-1 text-base text-slate-700">
            Tamper-evident SHA-256 hash-chained log of logins, views, decisions,
            exports, and configuration changes ({total} total{' '}
            {total === 1 ? 'entry' : 'entries'}).
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <button
            type="button"
            onClick={() => loadAuditEntries()}
            disabled={loading}
            className="inline-flex items-center gap-2 rounded-lg border border-slate-400 bg-white px-4 py-2.5 text-base font-semibold text-slate-900 transition hover:bg-slate-100 disabled:opacity-60"
          >
            <RefreshCw
              className={`h-4 w-4 ${loading ? 'animate-spin' : ''}`}
              aria-hidden="true"
            />
            <span>Refresh</span>
          </button>

          {canVerifyAudit ? (
            <button
              type="button"
              onClick={handleVerifyChain}
              disabled={verifying}
              className="inline-flex items-center gap-2 rounded-lg bg-indigo-800 px-4 py-2.5 text-base font-semibold text-white transition hover:bg-indigo-900 disabled:cursor-not-allowed disabled:opacity-70"
            >
              {verifying ? (
                <Loader2 className="h-5 w-5 animate-spin" aria-hidden="true" />
              ) : (
                <ShieldCheck className="h-5 w-5" aria-hidden="true" />
              )}
              <span>{verifying ? 'Verifying...' : 'Verify Hash Chain'}</span>
            </button>
          ) : (
            <span
              className="inline-flex items-center gap-2 rounded-lg border border-amber-300 bg-amber-50 px-3.5 py-2 text-sm font-semibold text-amber-950"
              role="note"
            >
              <Eye className="h-4 w-4 text-amber-800" aria-hidden="true" />
              <span>Verify Hash Chain: Officer / Admin only</span>
            </span>
          )}
        </div>
      </div>

      {verifyResult && (
        <div
          className={`flex items-start gap-3 rounded-xl border p-5 shadow-sm ${
            verifyResult.valid
              ? 'border-emerald-400 bg-emerald-50 text-emerald-950'
              : 'border-red-400 bg-red-50 text-red-950'
          }`}
          role="status"
          aria-live="polite"
        >
          {verifyResult.valid ? (
            <CheckCircle2
              className="mt-0.5 h-6 w-6 shrink-0 text-emerald-800"
              aria-hidden="true"
            />
          ) : (
            <AlertTriangle
              className="mt-0.5 h-6 w-6 shrink-0 text-red-800"
              aria-hidden="true"
            />
          )}
          <div className="min-w-0 flex-1 space-y-1">
            <p className="text-lg font-bold">
              {verifyResult.valid
                ? 'Hash Chain Verified — Integrity Intact'
                : 'Hash Chain Verification Failed — Tampering Detected'}
            </p>
            <p className="text-sm font-medium">
              Checked {verifyResult.checked_entries} of{' '}
              {verifyResult.total_entries} entries.
              {verifyResult.broken_at_id !== null &&
                verifyResult.broken_at_id !== undefined && (
                  <span>
                    {' '}
                    Broken at entry ID <strong>#{verifyResult.broken_at_id}</strong>.
                  </span>
                )}
            </p>
            {verifyResult.reason && (
              <p className="text-sm">{verifyResult.reason}</p>
            )}
            {verifyResult.latest_hash && (
              <p className="break-all font-mono text-xs text-slate-800">
                Latest hash: {verifyResult.latest_hash}
              </p>
            )}
          </div>
        </div>
      )}

      {verifyError && (
        <div
          className="flex items-start gap-3 rounded-xl border border-red-300 bg-red-50 p-4 text-base text-red-900"
          role="alert"
        >
          <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0" aria-hidden="true" />
          <p>{verifyError}</p>
        </div>
      )}

      {loadError && (
        <div
          className="flex items-start gap-3 rounded-xl border border-red-300 bg-red-50 p-4 text-base text-red-900"
          role="alert"
        >
          <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0" aria-hidden="true" />
          <p>{loadError}</p>
        </div>
      )}

      <div className="overflow-hidden rounded-xl border border-slate-300 bg-white shadow-sm">
        {loading ? (
          <div className="flex items-center justify-center gap-3 p-10 text-base font-medium text-slate-700">
            <Loader2 className="h-5 w-5 animate-spin text-indigo-800" aria-hidden="true" />
            <span>Loading audit log entries...</span>
          </div>
        ) : entries.length === 0 ? (
          <div className="p-10 text-center text-base text-slate-700">
            No audit log entries recorded yet.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="min-w-full divide-y divide-slate-200 text-left text-sm">
              <thead className="bg-slate-50 text-xs font-bold uppercase tracking-wider text-slate-700">
                <tr>
                  <th scope="col" className="px-4 py-3.5">
                    ID
                  </th>
                  <th scope="col" className="px-4 py-3.5">
                    Time
                  </th>
                  <th scope="col" className="px-4 py-3.5">
                    User
                  </th>
                  <th scope="col" className="px-4 py-3.5">
                    Action
                  </th>
                  <th scope="col" className="px-4 py-3.5">
                    Object
                  </th>
                  <th scope="col" className="px-4 py-3.5">
                    Details
                  </th>
                  <th scope="col" className="px-4 py-3.5">
                    Hash Chain
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 bg-white">
                {entries.map((entry) => (
                  <tr key={entry.id} className="hover:bg-slate-50">
                    <td className="whitespace-nowrap px-4 py-3 font-mono font-semibold text-slate-900">
                      #{entry.id}
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 text-slate-700">
                      {formatTimestamp(entry.time)}
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 font-semibold text-slate-900">
                      {entry.user}
                    </td>
                    <td className="whitespace-nowrap px-4 py-3">
                      <span className="inline-flex rounded-md border border-indigo-200 bg-indigo-50 px-2.5 py-0.5 text-xs font-bold text-indigo-900">
                        {entry.action}
                      </span>
                    </td>
                    <td className="px-4 py-3 font-medium text-slate-900">
                      {entry.object}
                    </td>
                    <td className="max-w-xs break-words px-4 py-3 text-slate-700">
                      {entry.details || '—'}
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-xs text-slate-700">
                      <div className="flex items-center gap-1.5" title={entry.previous_hash}>
                        <span className="text-slate-500">prev:</span>
                        <span>{shortHash(entry.previous_hash)}</span>
                      </div>
                      <div className="mt-0.5 flex items-center gap-1.5 font-semibold text-slate-900" title={entry.entry_hash}>
                        <Link2 className="h-3.5 w-3.5 text-indigo-700" aria-hidden="true" />
                        <span>{shortHash(entry.entry_hash)}</span>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  )
}
