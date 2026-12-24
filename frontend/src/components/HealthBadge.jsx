import { AlertTriangle, CheckCircle2, Loader2, RefreshCw } from 'lucide-react'

/**
 * Accessible live indicator for backend `/health` status.
 * Always displays both icon and clear text label (never colour alone).
 */
export default function HealthBadge({ status, details, onRefresh }) {
  const isOk = status === 'ok'
  const isChecking = status === 'checking'

  const containerStyle = isChecking
    ? 'border-slate-300 bg-slate-100 text-slate-800'
    : isOk
      ? 'border-emerald-700 bg-emerald-50 text-emerald-950'
      : 'border-red-700 bg-red-50 text-red-950'

  const statusText = isChecking
    ? 'Checking...'
    : isOk
      ? 'OK'
      : 'Offline'

  return (
    <div
      className={`inline-flex items-center gap-2.5 rounded-lg border px-3.5 py-2 text-base font-semibold ${containerStyle}`}
      role="status"
      aria-live="polite"
    >
      {isChecking && (
        <Loader2 className="h-5 w-5 animate-spin text-slate-700" aria-hidden="true" />
      )}
      {!isChecking && isOk && (
        <CheckCircle2 className="h-5 w-5 text-emerald-800" aria-hidden="true" />
      )}
      {!isChecking && !isOk && (
        <AlertTriangle className="h-5 w-5 text-red-800" aria-hidden="true" />
      )}

      <span>Backend Health: {statusText}</span>

      {isOk && details?.service && (
        <span className="hidden text-sm font-normal text-emerald-900 sm:inline">
          ({details.service})
        </span>
      )}

      {onRefresh && (
        <button
          type="button"
          onClick={onRefresh}
          title="Recheck backend health"
          aria-label="Recheck backend health"
          className="ml-1 rounded-md border border-current/25 bg-white/80 p-1 text-current hover:bg-white"
        >
          <RefreshCw className="h-4 w-4" aria-hidden="true" />
        </button>
      )}
    </div>
  )
}
