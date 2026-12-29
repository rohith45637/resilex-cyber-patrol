import { useCallback, useEffect, useState } from 'react'
import {
  AlertTriangle,
  Bell,
  CheckCircle2,
  Download,
  FileSpreadsheet,
  Loader2,
  Pause,
  Play,
  Plus,
  Radar,
  RefreshCw,
  ShieldCheck,
  Trash2,
} from 'lucide-react'
import { apiRequest } from '../api/client'
import { t } from '../i18n/translations'
import { downloadAuthenticatedFile } from '../utils/download'

function formatUtc(iso) {
  if (!iso) return '—'
  const dt = new Date(iso)
  if (Number.isNaN(dt.getTime())) return String(iso)
  return dt.toISOString().replace('T', ' ').replace(/\.\d{3}Z$/, ' UTC')
}

/**
 * Phase 9 Passive Domain Monitoring & Alerts Console:
 * - APScheduler is OFF by default; Officer/Admin can add/pause/remove domains and trigger passive snapshot checks.
 * - Compares 11 infrastructure/payment/content dimensions and exports alerts as formula-safe CSV/XLSX.
 * - Viewer role is strictly read-only (mutations enforce 403 on backend).
 */
export default function MonitoringPage({
  token,
  user,
  lang = 'en',
  onSessionExpired,
}) {
  const roleKey = (user?.role || 'viewer').toLowerCase()
  const canManage = roleKey === 'admin' || roleKey === 'officer'

  const [monitorsData, setMonitorsData] = useState(null)
  const [alertsData, setAlertsData] = useState(null)
  const [snapshots, setSnapshots] = useState([])
  const [selectedMonitor, setSelectedMonitor] = useState(null)

  const [loading, setLoading] = useState(true)
  const [busyKey, setBusyKey] = useState('')
  const [errorMsg, setErrorMsg] = useState('')
  const [statusMsg, setStatusMsg] = useState('')

  const [newDomain, setNewDomain] = useState('')
  const [newSchedule, setNewSchedule] = useState('daily')
  const [newNotes, setNewNotes] = useState('')

  const loadMonitoring = useCallback(
    async (signal) => {
      setLoading(true)
      setErrorMsg('')
      try {
        const [mRes, aRes] = await Promise.all([
          apiRequest('/api/monitoring/monitors', {
            method: 'GET',
            token,
            onUnauthorized: onSessionExpired,
            signal,
          }),
          apiRequest('/api/monitoring/alerts', {
            method: 'GET',
            token,
            onUnauthorized: onSessionExpired,
            signal,
          }),
        ])
        setMonitorsData(mRes)
        setAlertsData(aRes)
      } catch (err) {
        if (err?.name === 'AbortError' || err?.status === 401) return
        setErrorMsg(err?.data?.detail || err?.message || 'Failed to load monitoring state.')
      } finally {
        setLoading(false)
      }
    },
    [token, onSessionExpired],
  )

  useEffect(() => {
    const controller = new AbortController()
    loadMonitoring(controller.signal)
    return () => controller.abort()
  }, [loadMonitoring])

  const loadSnapshots = async (mon) => {
    setSelectedMonitor(mon)
    try {
      const res = await apiRequest(`/api/monitoring/monitors/${mon.id}/snapshots`, {
        method: 'GET',
        token,
        onUnauthorized: onSessionExpired,
      })
      setSnapshots(Array.isArray(res) ? res : [])
    } catch {
      setSnapshots([])
    }
  }

  const handleAddMonitor = async (e) => {
    e.preventDefault()
    if (!canManage || busyKey) return
    setBusyKey('add')
    setErrorMsg('')
    setStatusMsg('')
    try {
      const created = await apiRequest('/api/monitoring/monitors', {
        method: 'POST',
        token,
        body: {
          domain: newDomain.trim(),
          schedule: newSchedule,
          notes: newNotes.trim() || null,
          run_initial_check: true,
        },
        onUnauthorized: onSessionExpired,
      })
      setNewDomain('')
      setNewNotes('')
      setStatusMsg(`Added monitor for ${created.domain} and recorded initial passive snapshot.`)
      await loadMonitoring()
    } catch (err) {
      setErrorMsg(err?.data?.detail || err?.message || 'Failed to add domain monitor.')
    } finally {
      setBusyKey('')
    }
  }

  const handleCheckNow = async (mon) => {
    if (!canManage || busyKey) return
    setBusyKey(`check-${mon.id}`)
    setErrorMsg('')
    setStatusMsg('')
    try {
      const res = await apiRequest(`/api/monitoring/monitors/${mon.id}/check`, {
        method: 'POST',
        token,
        onUnauthorized: onSessionExpired,
      })
      setStatusMsg(res?.message || `Checked ${mon.domain}.`)
      await loadMonitoring()
      if (selectedMonitor?.id === mon.id) {
        await loadSnapshots(mon)
      }
    } catch (err) {
      setErrorMsg(err?.data?.detail || err?.message || 'Monitoring check failed.')
    } finally {
      setBusyKey('')
    }
  }

  const handleToggleActive = async (mon) => {
    if (!canManage || busyKey) return
    setBusyKey(`toggle-${mon.id}`)
    setErrorMsg('')
    try {
      await apiRequest(`/api/monitoring/monitors/${mon.id}`, {
        method: 'PATCH',
        token,
        body: { is_active: !mon.is_active },
        onUnauthorized: onSessionExpired,
      })
      await loadMonitoring()
    } catch (err) {
      setErrorMsg(err?.data?.detail || err?.message || 'Failed to update monitor.')
    } finally {
      setBusyKey('')
    }
  }

  const handleDeleteMonitor = async (mon) => {
    if (!canManage || busyKey) return
    setBusyKey(`del-${mon.id}`)
    setErrorMsg('')
    setStatusMsg('')
    try {
      await apiRequest(`/api/monitoring/monitors/${mon.id}`, {
        method: 'DELETE',
        token,
        onUnauthorized: onSessionExpired,
      })
      if (selectedMonitor?.id === mon.id) {
        setSelectedMonitor(null)
        setSnapshots([])
      }
      setStatusMsg(`Removed monitor for ${mon.domain}.`)
      await loadMonitoring()
    } catch (err) {
      setErrorMsg(err?.data?.detail || err?.message || 'Failed to remove monitor.')
    } finally {
      setBusyKey('')
    }
  }

  const handleAcknowledge = async (al) => {
    if (!canManage || busyKey) return
    setBusyKey(`ack-${al.id}`)
    setErrorMsg('')
    try {
      await apiRequest(`/api/monitoring/alerts/${al.id}/acknowledge`, {
        method: 'POST',
        token,
        onUnauthorized: onSessionExpired,
      })
      await loadMonitoring()
    } catch (err) {
      setErrorMsg(err?.data?.detail || err?.message || 'Failed to acknowledge alert.')
    } finally {
      setBusyKey('')
    }
  }

  const handleExport = async (fmt) => {
    if (!canManage || busyKey) return
    setBusyKey(`export-${fmt}`)
    setErrorMsg('')
    try {
      await downloadAuthenticatedFile(
        `/api/monitoring/export?format=${fmt}`,
        `resilex_monitoring_alerts.${fmt}`,
        token,
        onSessionExpired,
      )
    } catch (err) {
      setErrorMsg(err?.message || 'Export failed.')
    } finally {
      setBusyKey('')
    }
  }

  const monitors = monitorsData?.items || []
  const alerts = alertsData?.items || []

  return (
    <div className="mx-auto max-w-6xl space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h2 className="flex items-center gap-2 text-2xl font-bold text-slate-950">
            <Radar className="h-6 w-6 text-indigo-800" aria-hidden="true" />
            <span>{t(lang, 'nav.monitoring')}</span>
          </h2>
          <p className="mt-1 text-sm text-slate-700">{t(lang, 'monitoringSubtitle')}</p>
          <div className="mt-2 flex flex-wrap items-center gap-2 text-xs">
            <span
              className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 font-bold ${
                monitorsData?.scheduler_running
                  ? 'border-emerald-300 bg-emerald-50 text-emerald-950'
                  : 'border-slate-300 bg-slate-100 text-slate-800'
              }`}
            >
              <span>
                Background Scheduler:{' '}
                {monitorsData?.scheduler_enabled
                  ? monitorsData.scheduler_running
                    ? 'Active'
                    : 'Configured'
                  : 'Off by default (Manual passive checks enabled)'}
              </span>
            </span>
            <span className="inline-flex items-center gap-1 rounded-full border border-indigo-200 bg-indigo-50 px-2.5 py-0.5 font-bold text-indigo-950">
              <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Passive Only (No forms/logins/POST)</span>
            </span>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {canManage && (
            <>
              <button
                type="button"
                disabled={Boolean(busyKey)}
                onClick={() => handleExport('csv')}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-400 bg-white px-3.5 py-2 text-xs font-bold text-slate-900 hover:bg-slate-100 disabled:opacity-50"
              >
                <Download className="h-4 w-4" aria-hidden="true" />
                <span>{t(lang, 'exportCsv')}</span>
              </button>
              <button
                type="button"
                disabled={Boolean(busyKey)}
                onClick={() => handleExport('xlsx')}
                className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-700 px-3.5 py-2 text-xs font-bold text-white hover:bg-emerald-800 disabled:opacity-50"
              >
                <FileSpreadsheet className="h-4 w-4" aria-hidden="true" />
                <span>{t(lang, 'exportXlsx')}</span>
              </button>
            </>
          )}
          <button
            type="button"
            onClick={() => loadMonitoring()}
            disabled={loading}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-400 bg-white px-3.5 py-2 text-xs font-bold text-slate-900 hover:bg-slate-100 disabled:opacity-50"
          >
            <RefreshCw className={`h-4 w-4 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
            <span>{t(lang, 'refreshChecks')}</span>
          </button>
        </div>
      </div>

      {errorMsg && (
        <div
          role="alert"
          className="flex items-start gap-2 rounded-xl border border-rose-300 bg-rose-50 px-4 py-3 text-sm font-semibold text-rose-900"
        >
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
          <span>{errorMsg}</span>
        </div>
      )}

      {statusMsg && (
        <div
          role="status"
          className="flex items-start gap-2 rounded-xl border border-emerald-300 bg-emerald-50 px-4 py-3 text-sm font-semibold text-emerald-950"
        >
          <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-700" aria-hidden="true" />
          <span>{statusMsg}</span>
        </div>
      )}

      {/* Add Domain Form (Officer / Admin only) */}
      {canManage && (
        <section className="rounded-xl border border-slate-300 bg-white p-5 shadow-sm">
          <h3 className="text-base font-bold text-slate-950">Add Domain to Watchlist</h3>
          <form onSubmit={handleAddMonitor} className="mt-3 grid grid-cols-1 gap-3 sm:grid-cols-12">
            <input
              type="text"
              required
              placeholder="e.g. fastprofit-india.example"
              value={newDomain}
              onChange={(e) => setNewDomain(e.target.value)}
              className="rounded-lg border border-slate-300 px-3 py-2 font-mono text-sm sm:col-span-4"
            />
            <select
              value={newSchedule}
              onChange={(e) => setNewSchedule(e.target.value)}
              className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm font-semibold sm:col-span-2"
            >
              <option value="daily">Daily</option>
              <option value="hourly">Hourly</option>
              <option value="weekly">Weekly</option>
            </select>
            <input
              type="text"
              placeholder="Reason / case reference (optional)"
              value={newNotes}
              onChange={(e) => setNewNotes(e.target.value)}
              className="rounded-lg border border-slate-300 px-3 py-2 text-sm sm:col-span-4"
            />
            <button
              type="submit"
              disabled={Boolean(busyKey)}
              className="inline-flex items-center justify-center gap-1.5 rounded-lg bg-indigo-800 px-4 py-2 text-sm font-bold text-white hover:bg-indigo-900 disabled:opacity-50 sm:col-span-2"
            >
              <Plus className="h-4 w-4" aria-hidden="true" />
              <span>Add Watch</span>
            </button>
          </form>
        </section>
      )}

      {/* Watched Domains Table */}
      <section className="overflow-hidden rounded-xl border border-slate-300 bg-white shadow-sm">
        <div className="border-b border-slate-200 bg-slate-50 px-5 py-3.5">
          <h3 className="text-base font-bold text-slate-950">
            Watched Domains ({monitors.length})
          </h3>
        </div>
        {loading && !monitorsData ? (
          <div className="flex items-center gap-2 p-8 text-sm font-semibold text-slate-600">
            <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
            <span>Loading monitored domains...</span>
          </div>
        ) : monitors.length === 0 ? (
          <div className="p-8 text-sm text-slate-600">
            No domains are currently monitored. Add a domain above to capture a baseline passive snapshot.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="min-w-full divide-y divide-slate-200 text-left text-xs">
              <thead className="bg-slate-100 text-[11px] font-bold uppercase text-slate-700">
                <tr>
                  <th className="px-4 py-2.5">Domain</th>
                  <th className="px-4 py-2.5">Schedule / State</th>
                  <th className="px-4 py-2.5">Last Snapshot Hash</th>
                  <th className="px-4 py-2.5">Last Checked</th>
                  <th className="px-4 py-2.5">Alerts</th>
                  <th className="px-4 py-2.5 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 bg-white">
                {monitors.map((mon) => (
                  <tr key={mon.id} className="hover:bg-slate-50">
                    <td className="px-4 py-3">
                      <button
                        type="button"
                        onClick={() => loadSnapshots(mon)}
                        className="font-mono font-bold text-indigo-900 hover:underline"
                      >
                        {mon.domain}
                      </button>
                      {mon.is_demo_data && (
                        <span className="ml-2 rounded border border-amber-300 bg-amber-50 px-1.5 py-0.5 text-[10px] font-bold text-amber-900">
                          DEMO DATA
                        </span>
                      )}
                      {mon.notes && <p className="mt-0.5 text-[11px] text-slate-500">{mon.notes}</p>}
                    </td>
                    <td className="px-4 py-3">
                      <span className="font-semibold uppercase text-slate-800">{mon.schedule}</span>
                      <span
                        className={`ml-2 rounded-full px-2 py-0.5 text-[10px] font-bold ${
                          mon.is_active
                            ? 'bg-emerald-100 text-emerald-900'
                            : 'bg-slate-200 text-slate-700'
                        }`}
                      >
                        {mon.is_active ? 'Active' : 'Paused'}
                      </span>
                    </td>
                    <td className="px-4 py-3 font-mono text-[11px] text-slate-700">
                      {mon.last_snapshot_hash ? `${mon.last_snapshot_hash.slice(0, 16)}...` : '—'}
                    </td>
                    <td className="px-4 py-3 font-mono text-slate-600">
                      {formatUtc(mon.last_checked_at)}
                    </td>
                    <td className="px-4 py-3 font-mono font-bold">
                      {mon.unacknowledged_alerts_count > 0 ? (
                        <span className="rounded bg-rose-100 px-2 py-0.5 text-rose-900">
                          {mon.unacknowledged_alerts_count} new
                        </span>
                      ) : (
                        <span className="text-slate-600">{mon.alerts_count}</span>
                      )}
                    </td>
                    <td className="px-4 py-3 text-right">
                      <div className="inline-flex flex-wrap gap-1.5">
                        <button
                          type="button"
                          onClick={() => loadSnapshots(mon)}
                          className="rounded border border-slate-300 bg-white px-2.5 py-1 font-bold text-slate-800 hover:bg-slate-100"
                        >
                          Snapshots
                        </button>
                        {canManage && (
                          <>
                            <button
                              type="button"
                              disabled={Boolean(busyKey)}
                              onClick={() => handleCheckNow(mon)}
                              className="rounded bg-indigo-800 px-2.5 py-1 font-bold text-white hover:bg-indigo-900 disabled:opacity-50"
                            >
                              {busyKey === `check-${mon.id}` ? 'Checking...' : 'Check Now'}
                            </button>
                            <button
                              type="button"
                              disabled={Boolean(busyKey)}
                              onClick={() => handleToggleActive(mon)}
                              className="inline-flex items-center gap-1 rounded border border-slate-300 bg-white px-2 py-1 font-bold text-slate-800 hover:bg-slate-100"
                            >
                              {mon.is_active ? (
                                <Pause className="h-3 w-3" aria-hidden="true" />
                              ) : (
                                <Play className="h-3 w-3" aria-hidden="true" />
                              )}
                              <span>{mon.is_active ? 'Pause' : 'Resume'}</span>
                            </button>
                            <button
                              type="button"
                              disabled={Boolean(busyKey)}
                              onClick={() => handleDeleteMonitor(mon)}
                              className="inline-flex items-center gap-1 rounded border border-rose-300 bg-rose-50 px-2 py-1 font-bold text-rose-900 hover:bg-rose-100"
                            >
                              <Trash2 className="h-3 w-3" aria-hidden="true" />
                              <span>Remove</span>
                            </button>
                          </>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Snapshot History Drawer */}
      {selectedMonitor && (
        <section className="rounded-xl border border-indigo-300 bg-white p-5 shadow-sm">
          <div className="flex items-center justify-between">
            <h3 className="text-base font-bold text-slate-950">
              Snapshot History: <span className="font-mono">{selectedMonitor.domain}</span> ({snapshots.length})
            </h3>
            <button
              type="button"
              onClick={() => {
                setSelectedMonitor(null)
                setSnapshots([])
              }}
              className="text-xs font-bold text-slate-600 hover:underline"
            >
              Close
            </button>
          </div>
          {snapshots.length === 0 ? (
            <p className="mt-2 text-xs text-slate-600">No snapshots recorded yet.</p>
          ) : (
            <ul className="mt-3 space-y-2 text-xs">
              {snapshots.map((snap) => (
                <li
                  key={snap.id}
                  className="rounded-lg border border-slate-200 bg-slate-50 p-3"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-mono font-bold text-slate-900">
                      Snapshot #{snap.id} · {snap.availability}
                    </span>
                    <span className="font-mono text-slate-600">{formatUtc(snap.captured_at)}</span>
                  </div>
                  <p className="mt-1 font-mono text-[11px] text-slate-700">
                    IP: {snap.snapshot?.ip || '—'} · Blacklist: {snap.snapshot?.blacklist_status || '—'} · Gateway:{' '}
                    {snap.snapshot?.payment_gateway || '—'} · IDs:{' '}
                    {(snap.snapshot?.payment_ids || []).join(', ') || 'None'}
                  </p>
                </li>
              ))}
            </ul>
          )}
        </section>
      )}

      {/* Alerts & Change Timeline */}
      <section className="overflow-hidden rounded-xl border border-slate-300 bg-white shadow-sm">
        <div className="flex items-center justify-between border-b border-slate-200 bg-slate-50 px-5 py-3.5">
          <h3 className="flex items-center gap-2 text-base font-bold text-slate-950">
            <Bell className="h-4 w-4 text-rose-700" aria-hidden="true" />
            <span>Change Alerts ({alerts.length})</span>
          </h3>
          <span className="text-xs font-bold text-slate-600">
            Unacknowledged: {alertsData?.unacknowledged_count ?? 0}
          </span>
        </div>

        {alerts.length === 0 ? (
          <div className="p-8 text-sm text-slate-600">
            No change alerts raised yet. Run a check after domain, payment ID, or page content changes to generate alerts.
          </div>
        ) : (
          <div className="divide-y divide-slate-200">
            {alerts.map((al) => (
              <div
                key={al.id}
                className="flex flex-wrap items-center justify-between gap-4 px-5 py-3.5 text-xs"
              >
                <div className="space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="rounded border border-rose-300 bg-rose-50 px-2 py-0.5 font-mono font-bold text-rose-900">
                      {al.change_type}
                    </span>
                    <span className="font-mono font-bold text-slate-950">{al.domain}</span>
                    <span className="font-mono text-slate-500">{formatUtc(al.alert_time)}</span>
                  </div>
                  <p className="text-slate-800">{al.details}</p>
                </div>

                {al.acknowledged ? (
                  <span className="rounded-full bg-emerald-100 px-2.5 py-1 text-[11px] font-bold text-emerald-900">
                    Acknowledged
                  </span>
                ) : canManage ? (
                  <button
                    type="button"
                    disabled={Boolean(busyKey)}
                    onClick={() => handleAcknowledge(al)}
                    className="rounded-lg border border-slate-400 bg-white px-3 py-1.5 text-xs font-bold text-slate-900 hover:bg-slate-100 disabled:opacity-50"
                  >
                    Acknowledge
                  </button>
                ) : (
                  <span className="rounded-full bg-amber-100 px-2.5 py-1 text-[11px] font-bold text-amber-900">
                    Unacknowledged
                  </span>
                )}
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  )
}
