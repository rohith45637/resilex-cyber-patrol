import { useCallback, useEffect, useState } from 'react'
import {
  Activity,
  AlertTriangle,
  Bot,
  Box,
  CheckCircle2,
  Database,
  Globe,
  Loader2,
  RefreshCw,
  ScanText,
  Server,
  XCircle,
} from 'lucide-react'
import { apiRequest } from '../api/client'
import { t, translateStatus } from '../i18n/translations'

const CHECK_ICONS = {
  backend: Server,
  database: Database,
  ollama: Bot,
  docker: Box,
  ocr: ScanText,
  geolite2: Globe,
}

const STATUS_STYLE = {
  ok: {
    badge: 'border-emerald-300 bg-emerald-50 text-emerald-950',
    icon: CheckCircle2,
    iconColor: 'text-emerald-700',
  },
  warning: {
    badge: 'border-amber-300 bg-amber-50 text-amber-950',
    icon: AlertTriangle,
    iconColor: 'text-amber-700',
  },
  unavailable: {
    badge: 'border-amber-400 bg-amber-50 text-amber-950',
    icon: AlertTriangle,
    iconColor: 'text-amber-800',
  },
  error: {
    badge: 'border-rose-300 bg-rose-50 text-rose-950',
    icon: XCircle,
    iconColor: 'text-rose-700',
  },
}

/**
 * Phase 10 System Health Check screen:
 * Checks Backend, Database, Ollama, Docker, OCR, and GeoLite2 with plain-language messages.
 */
export default function HealthCheckPage({
  token,
  lang = 'en',
  onSessionExpired,
  onRefreshBasicHealth,
}) {
  const [data, setData] = useState(null)
  const [loading, setLoading] = useState(true)
  const [errorMsg, setErrorMsg] = useState('')

  const loadDetails = useCallback(
    async (signal) => {
      setLoading(true)
      setErrorMsg('')
      try {
        const res = await apiRequest('/api/health/details', {
          method: 'GET',
          token,
          onUnauthorized: onSessionExpired,
          signal,
        })
        setData(res)
      } catch (err) {
        if (err?.name === 'AbortError' || err?.status === 401) return
        setErrorMsg(
          err?.data?.detail ||
            err?.message ||
            'Could not reach the backend API. Start FastAPI on port 8001 and click Refresh.',
        )
      } finally {
        setLoading(false)
      }
    },
    [token, onSessionExpired],
  )

  useEffect(() => {
    const controller = new AbortController()
    loadDetails(controller.signal)
    return () => controller.abort()
  }, [loadDetails])

  const handleRefresh = () => {
    loadDetails()
    if (onRefreshBasicHealth) onRefreshBasicHealth()
  }

  return (
    <div className="mx-auto max-w-5xl space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h2 className="flex items-center gap-2 text-2xl font-bold text-slate-950">
            <Activity className="h-6 w-6 text-indigo-800" aria-hidden="true" />
            <span>{t(lang, 'healthTitle')}</span>
          </h2>
          <p className="mt-1 text-sm text-slate-700">{t(lang, 'healthSubtitle')}</p>
        </div>

        <button
          type="button"
          onClick={handleRefresh}
          disabled={loading}
          className="inline-flex items-center gap-2 rounded-lg bg-indigo-800 px-4 py-2 text-sm font-bold text-white transition hover:bg-indigo-900 disabled:opacity-60"
        >
          <RefreshCw className={`h-4 w-4 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
          <span>{t(lang, 'refreshChecks')}</span>
        </button>
      </div>

      {errorMsg && (
        <div
          role="alert"
          className="flex items-start gap-2.5 rounded-xl border border-rose-300 bg-rose-50 px-4 py-3 text-sm font-semibold text-rose-900"
        >
          <XCircle className="mt-0.5 h-5 w-5 shrink-0" aria-hidden="true" />
          <span>{errorMsg}</span>
        </div>
      )}

      {loading && !data ? (
        <div className="flex items-center gap-2 rounded-xl border border-slate-300 bg-white p-8 text-sm font-semibold text-slate-700">
          <Loader2 className="h-5 w-5 animate-spin text-indigo-800" aria-hidden="true" />
          <span>Checking local services...</span>
        </div>
      ) : data ? (
        <>
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-300 bg-white px-5 py-4 shadow-sm">
            <div className="flex items-center gap-3">
              <span
                className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-extrabold uppercase ${
                  data.overall_status === 'ok'
                    ? 'border-emerald-300 bg-emerald-50 text-emerald-950'
                    : data.overall_status === 'error'
                      ? 'border-rose-300 bg-rose-50 text-rose-950'
                      : 'border-amber-300 bg-amber-50 text-amber-950'
                }`}
              >
                <span>{translateStatus(lang, data.overall_status)}</span>
              </span>
              <span className="text-sm font-semibold text-slate-800">
                DEMO_MODE: <code>{data.demo_mode ? 'true' : 'false'}</code>
              </span>
            </div>
            <span className="text-xs font-medium text-slate-600">
              {t(lang, 'healthLastChecked')}:{' '}
              {data.checked_at ? new Date(data.checked_at).toLocaleTimeString() : '—'}
            </span>
          </div>

          <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
            {(data.checks || []).map((item) => {
              const Icon = CHECK_ICONS[item.id] || Server
              const style = STATUS_STYLE[item.status] || STATUS_STYLE.warning
              const StatusIcon = style.icon
              return (
                <article
                  key={item.id}
                  className="rounded-xl border border-slate-300 bg-white p-5 shadow-sm"
                >
                  <div className="flex items-start justify-between gap-3">
                    <div className="flex items-center gap-2.5">
                      <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-slate-100 text-slate-800">
                        <Icon className="h-5 w-5" aria-hidden="true" />
                      </div>
                      <h3 className="text-base font-bold text-slate-950">{item.name}</h3>
                    </div>
                    <span
                      className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 text-xs font-bold uppercase ${style.badge}`}
                    >
                      <StatusIcon className={`h-3.5 w-3.5 ${style.iconColor}`} aria-hidden="true" />
                      <span>{translateStatus(lang, item.status)}</span>
                    </span>
                  </div>

                  <p className="mt-3 text-sm leading-relaxed text-slate-800">{item.message}</p>
                  {item.detail && (
                    <p className="mt-1.5 font-mono text-xs text-slate-500">{item.detail}</p>
                  )}
                </article>
              )
            })}
          </div>
        </>
      ) : null}
    </div>
  )
}
