import { useCallback, useEffect, useState } from 'react'
import {
  AlertTriangle,
  Archive,
  Download,
  FileSpreadsheet,
  FileText,
  Loader2,
  Lock,
  RefreshCw,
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
 * Phase 8 Notices & Exports screen:
 * - Lists generated Section 79(3)(b) draft notices with DOCX / PDF / Case ZIP downloads.
 * - Exports the 24-field consolidated Appendix E record as formula-safe CSV or XLSX.
 * - Viewer role has read-only access (downloads/exports enforced 403 on backend).
 */
export default function NoticesPage({
  token,
  user,
  lang = 'en',
  onSessionExpired,
}) {
  const roleKey = (user?.role || 'viewer').toLowerCase()
  const canExportOrGenerate = roleKey === 'admin' || roleKey === 'officer'

  const [notices, setNotices] = useState([])
  const [loading, setLoading] = useState(false)
  const [errorMsg, setErrorMsg] = useState('')
  const [verifiedOnly, setVerifiedOnly] = useState(false)
  const [busyAction, setBusyAction] = useState('')

  const loadNotices = useCallback(
    async (signal) => {
      if (!canExportOrGenerate) {
        setNotices([])
        return
      }
      setLoading(true)
      setErrorMsg('')
      try {
        const res = await apiRequest('/api/notices', {
          method: 'GET',
          token,
          onUnauthorized: onSessionExpired,
          signal,
        })
        setNotices(Array.isArray(res?.items) ? res.items : [])
      } catch (err) {
        if (err?.name === 'AbortError' || err?.status === 401) return
        setErrorMsg(err?.data?.detail || err?.message || 'Failed to load draft notices.')
      } finally {
        setLoading(false)
      }
    },
    [canExportOrGenerate, token, onSessionExpired],
  )

  useEffect(() => {
    const controller = new AbortController()
    loadNotices(controller.signal)
    return () => controller.abort()
  }, [loadNotices])

  const handleDownload = async (key, url, filename) => {
    if (!canExportOrGenerate || busyAction) return
    setBusyAction(key)
    setErrorMsg('')
    try {
      await downloadAuthenticatedFile(url, filename, token, onSessionExpired)
    } catch (err) {
      setErrorMsg(err?.message || 'Download failed.')
    } finally {
      setBusyAction('')
    }
  }

  return (
    <div className="mx-auto max-w-6xl space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h2 className="flex items-center gap-2 text-2xl font-bold text-slate-950">
            <FileText className="h-6 w-6 text-indigo-800" aria-hidden="true" />
            <span>Draft Notices &amp; 24-Field Exports (Phase 8)</span>
          </h2>
          <p className="mt-1 text-sm text-slate-700">
            All draft notices use placeholder Section 79(3)(b) templates marked{' '}
            <strong>DRAFT - for officer verification</strong> and are locked until an officer saves a{' '}
            <strong>Confirmed</strong> review.
          </p>
        </div>

        {canExportOrGenerate && (
          <button
            type="button"
            onClick={() => loadNotices()}
            disabled={loading}
            className="inline-flex items-center gap-2 rounded-lg border border-slate-400 bg-white px-4 py-2 text-sm font-semibold text-slate-900 hover:bg-slate-100 disabled:opacity-60"
          >
            <RefreshCw className={`h-4 w-4 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
            <span>Refresh</span>
          </button>
        )}
      </div>

      {!canExportOrGenerate ? (
        <div
          role="note"
          className="flex items-start gap-3 rounded-xl border border-amber-400 bg-amber-50 p-5 text-sm font-semibold text-amber-950"
        >
          <Lock className="mt-0.5 h-5 w-5 shrink-0 text-amber-800" aria-hidden="true" />
          <div>
            <p className="font-bold">Read-Only Access (Viewer Role)</p>
            <p className="mt-1 font-normal text-amber-900">
              Generating Section 79(3)(b) notices, downloading DOCX/PDF drafts or Case ZIPs, and exporting consolidated 24-field records are restricted to Officer and Admin accounts.
            </p>
          </div>
        </div>
      ) : (
        <>
          {/* 24-Field Appendix E Consolidated Export Card */}
          <section
            aria-label="Consolidated 24-field exports"
            className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-slate-300 bg-white p-5 shadow-sm"
          >
            <div>
              <h3 className="flex items-center gap-2 text-base font-bold text-slate-950">
                <FileSpreadsheet className="h-5 w-5 text-emerald-700" aria-hidden="true" />
                <span>Consolidated Record Export (24 Appendix E Fields)</span>
              </h3>
              <p className="mt-1 text-xs text-slate-600">
                Includes Complaint ID, URL, Final URL, Domain, Website Type, Fraud Type, Blacklist Status/Source, Domain Age, Hosting/IP, Payment fields, Red Flags, Verification, Remarks, and UTC Date/Time with formula-injection protection.
              </p>
              <label className="mt-2 inline-flex cursor-pointer items-center gap-2 text-xs font-semibold text-slate-800">
                <input
                  type="checkbox"
                  checked={verifiedOnly}
                  onChange={(e) => setVerifiedOnly(e.target.checked)}
                  className="h-4 w-4 rounded border-slate-400 text-indigo-800"
                />
                <span>Confirmed reviews only</span>
              </label>
            </div>

            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                disabled={Boolean(busyAction)}
                onClick={() =>
                  handleDownload(
                    'csv',
                    `/api/exports/consolidated?format=csv&verified_only=${verifiedOnly}`,
                    'resilex_consolidated_24_fields.csv',
                  )
                }
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-400 bg-white px-4 py-2 text-xs font-bold text-slate-900 hover:bg-slate-100 disabled:opacity-50"
              >
                {busyAction === 'csv' ? <Loader2 className="h-4 w-4 animate-spin" /> : <Download className="h-4 w-4" />}
                <span>{t(lang, 'exportCsv')}</span>
              </button>
              <button
                type="button"
                disabled={Boolean(busyAction)}
                onClick={() =>
                  handleDownload(
                    'xlsx',
                    `/api/exports/consolidated?format=xlsx&verified_only=${verifiedOnly}`,
                    'resilex_consolidated_24_fields.xlsx',
                  )
                }
                className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-700 px-4 py-2 text-xs font-bold text-white hover:bg-emerald-800 disabled:opacity-50"
              >
                {busyAction === 'xlsx' ? <Loader2 className="h-4 w-4 animate-spin" /> : <FileSpreadsheet className="h-4 w-4" />}
                <span>{t(lang, 'exportXlsx')}</span>
              </button>
            </div>
          </section>

          {errorMsg && (
            <div
              role="alert"
              className="flex items-start gap-2 rounded-xl border border-red-300 bg-red-50 px-4 py-3 text-xs font-semibold text-red-900"
            >
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-red-700" aria-hidden="true" />
              <span>{errorMsg}</span>
            </div>
          )}

          {/* Draft Notices List */}
          <section className="overflow-hidden rounded-xl border border-slate-300 bg-white shadow-sm">
            <div className="border-b border-slate-200 bg-slate-50 px-5 py-3.5">
              <h3 className="text-base font-bold text-slate-950">
                Generated Draft Notices ({notices.length})
              </h3>
            </div>

            {loading ? (
              <div className="flex items-center gap-2 p-8 text-sm font-semibold text-slate-600">
                <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                <span>Loading generated notices...</span>
              </div>
            ) : notices.length === 0 ? (
              <div className="p-8 text-sm text-slate-700">
                No notices generated yet. Open a case in <strong>Websites</strong> or <strong>Indicators</strong>, save a <strong>Confirmed</strong> officer review, and click <strong>Generate notice</strong>.
              </div>
            ) : (
              <div className="divide-y divide-slate-200">
                {notices.map((n) => (
                  <div
                    key={n.id}
                    className="flex flex-wrap items-center justify-between gap-4 px-5 py-4"
                  >
                    <div className="space-y-1 text-xs">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="rounded border border-rose-300 bg-rose-50 px-2 py-0.5 font-bold text-rose-900">
                          {n.draft_banner}
                        </span>
                        <span className="font-mono font-bold text-slate-950">
                          Notice #{n.id} · Scan #{n.scan_id}
                        </span>
                        <span className="font-mono text-slate-700">{n.domain}</span>
                      </div>
                      <p className="text-slate-800">
                        Verified Category: <strong>{n.final_category}</strong> · Template:{' '}
                        <code>{n.template}</code> · Confirmed Red Flags:{' '}
                        <strong>{n.confirmed_flags_count}</strong>
                      </p>
                      <p className="font-mono text-[11px] text-slate-500">
                        Created: {formatUtc(n.created_at)}
                      </p>
                    </div>

                    <div className="flex flex-wrap gap-2">
                      <button
                        type="button"
                        disabled={Boolean(busyAction)}
                        onClick={() =>
                          handleDownload(
                            `docx-${n.id}`,
                            `/api/notices/${n.id}/download?format=docx`,
                            n.docx_filename,
                          )
                        }
                        className="inline-flex items-center gap-1 rounded-lg border border-slate-400 bg-white px-3 py-1.5 text-xs font-bold text-slate-900 hover:bg-slate-100 disabled:opacity-50"
                      >
                        <Download className="h-3.5 w-3.5" aria-hidden="true" />
                        <span>DOCX</span>
                      </button>
                      <button
                        type="button"
                        disabled={Boolean(busyAction)}
                        onClick={() =>
                          handleDownload(
                            `pdf-${n.id}`,
                            `/api/notices/${n.id}/download?format=pdf`,
                            n.pdf_filename,
                          )
                        }
                        className="inline-flex items-center gap-1 rounded-lg bg-indigo-800 px-3 py-1.5 text-xs font-bold text-white hover:bg-indigo-900 disabled:opacity-50"
                      >
                        <Download className="h-3.5 w-3.5" aria-hidden="true" />
                        <span>PDF</span>
                      </button>
                      <button
                        type="button"
                        disabled={Boolean(busyAction)}
                        onClick={() =>
                          handleDownload(
                            `zip-${n.scan_id}`,
                            `/api/scans/${n.scan_id}/case-zip`,
                            `resilex_case_scan_${n.scan_id}.zip`,
                          )
                        }
                        className="inline-flex items-center gap-1 rounded-lg bg-slate-900 px-3 py-1.5 text-xs font-bold text-white hover:bg-slate-800 disabled:opacity-50"
                      >
                        <Archive className="h-3.5 w-3.5" aria-hidden="true" />
                        <span>Case ZIP</span>
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </section>
        </>
      )}
    </div>
  )
}
