import { useCallback, useEffect, useState } from 'react'
import {
  AlertOctagon,
  AlertTriangle,
  ArrowUpDown,
  CheckCircle2,
  Clock,
  Download,
  ExternalLink,
  FileSpreadsheet,
  Filter,
  Globe,
  Loader2,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  XCircle,
} from 'lucide-react'
import { apiRequest } from '../api/client'
import { t, translateRiskLevel, translateStatus } from '../i18n/translations'
import { downloadAuthenticatedFile } from '../utils/download'

const RISK_BADGE = {
  Critical: { cls: 'border-rose-500 bg-rose-600 text-white', icon: AlertOctagon },
  High: { cls: 'border-orange-500 bg-orange-600 text-white', icon: ShieldAlert },
  Medium: { cls: 'border-amber-400 bg-amber-300 text-slate-950', icon: AlertTriangle },
  Low: { cls: 'border-emerald-500 bg-emerald-600 text-white', icon: ShieldCheck },
}

const REVIEW_BADGE = {
  Confirmed: { cls: 'border-emerald-400 bg-emerald-50 text-emerald-950', icon: CheckCircle2 },
  Rejected: { cls: 'border-rose-400 bg-rose-50 text-rose-950', icon: XCircle },
  'Needs further examination': { cls: 'border-amber-400 bg-amber-50 text-amber-950', icon: Clock },
  Benign: { cls: 'border-sky-400 bg-sky-50 text-sky-950', icon: ShieldCheck },
  Pending: { cls: 'border-slate-300 bg-slate-100 text-slate-800', icon: Clock },
}

function formatInr(amount) {
  if (!amount) return '—'
  return new Intl.NumberFormat('en-IN', {
    style: 'currency',
    currency: 'INR',
    maximumFractionDigits: 0,
  }).format(Number(amount))
}

/**
 * Phase 7 Websites List screen:
 * Displays scanned websites with Risk badge, Website type, Correlation status,
 * Domain age, Payment mode, Review status, Search, Filters, and "Review first" sort.
 */
export default function WebsitesPage({
  token,
  user,
  lang = 'en',
  onSessionExpired,
  onOpenCase,
}) {
  const roleKey = (user?.role || 'viewer').toLowerCase()
  const canExport = roleKey === 'admin' || roleKey === 'officer'
  const [rows, setRows] = useState([])
  const [categories, setCategories] = useState([])
  const [loading, setLoading] = useState(true)
  const [exportingFmt, setExportingFmt] = useState('')
  const [errorMsg, setErrorMsg] = useState('')

  const [searchInput, setSearchInput] = useState('')
  const [debouncedSearch, setDebouncedSearch] = useState('')
  const [riskFilter, setRiskFilter] = useState('')
  const [typeFilter, setTypeFilter] = useState('')
  const [statusFilter, setStatusFilter] = useState('')
  const [reviewFilter, setReviewFilter] = useState('')
  const [langFilter, setLangFilter] = useState('')
  const [sortBy, setSortBy] = useState('review_first')

  useEffect(() => {
    const t = setTimeout(() => setDebouncedSearch(searchInput.trim()), 250)
    return () => clearTimeout(t)
  }, [searchInput])

  useEffect(() => {
    let active = true
    async function loadCats() {
      try {
        const res = await apiRequest('/api/categories', {
          method: 'GET',
          token,
          onUnauthorized: onSessionExpired,
        })
        if (active && Array.isArray(res?.items)) {
          setCategories(res.items)
        }
      } catch {
        // Ignore non-fatal category dropdown failure
      }
    }
    loadCats()
    return () => {
      active = false
    }
  }, [token, onSessionExpired])

  const loadWebsites = useCallback(
    async (signal) => {
      setLoading(true)
      setErrorMsg('')
      try {
        const params = new URLSearchParams({ sort: sortBy })
        if (debouncedSearch) params.set('search', debouncedSearch)
        if (riskFilter) params.set('risk_level', riskFilter)
        if (typeFilter) params.set('website_type', typeFilter)
        if (statusFilter) params.set('status', statusFilter)
        if (reviewFilter) params.set('review_status', reviewFilter)
        if (langFilter) params.set('language', langFilter)

        const data = await apiRequest(`/api/websites?${params.toString()}`, {
          method: 'GET',
          token,
          onUnauthorized: onSessionExpired,
          signal,
        })
        setRows(Array.isArray(data?.items) ? data.items : [])
      } catch (err) {
        if (err?.name === 'AbortError' || err?.status === 401) return
        setErrorMsg(err?.data?.detail || err?.message || 'Failed to load scanned websites.')
      } finally {
        setLoading(false)
      }
    },
    [
      token,
      onSessionExpired,
      debouncedSearch,
      riskFilter,
      typeFilter,
      statusFilter,
      reviewFilter,
      langFilter,
      sortBy,
    ],
  )

  useEffect(() => {
    const controller = new AbortController()
    loadWebsites(controller.signal)
    return () => controller.abort()
  }, [loadWebsites])

  const handleExport = async (fmt) => {
    if (!canExport || exportingFmt) return
    setExportingFmt(fmt)
    setErrorMsg('')
    try {
      await downloadAuthenticatedFile(
        `/api/exports/consolidated?format=${fmt}`,
        `resilex_consolidated_24_fields.${fmt}`,
        token,
        onSessionExpired,
      )
    } catch (err) {
      setErrorMsg(err?.message || `Failed to export ${fmt.toUpperCase()}.`)
    } finally {
      setExportingFmt('')
    }
  }

  return (
    <div className="mx-auto max-w-7xl space-y-5">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h2 className="flex items-center gap-2 text-2xl font-bold text-slate-950">
            <Globe className="h-6 w-6 text-indigo-800" aria-hidden="true" />
            <span>Websites List ({rows.length})</span>
          </h2>
          <p className="mt-1 text-sm text-slate-700">
            Prioritised queue of scanned URLs &amp; domains. AI categories are{' '}
            <strong>recommendation only</strong> until an officer saves a review decision. Click any row to open its Case View.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {canExport && (
            <>
              <button
                type="button"
                onClick={() => handleExport('csv')}
                disabled={Boolean(exportingFmt)}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-400 bg-white px-3.5 py-2 text-xs font-bold text-slate-900 transition hover:bg-slate-100 disabled:opacity-60"
              >
                <Download className="h-4 w-4" aria-hidden="true" />
                <span>{exportingFmt === 'csv' ? 'Exporting...' : 'Export CSV (24 fields)'}</span>
              </button>
              <button
                type="button"
                onClick={() => handleExport('xlsx')}
                disabled={Boolean(exportingFmt)}
                className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-700 px-3.5 py-2 text-xs font-bold text-white transition hover:bg-emerald-800 disabled:opacity-60"
              >
                <FileSpreadsheet className="h-4 w-4" aria-hidden="true" />
                <span>{exportingFmt === 'xlsx' ? 'Exporting...' : 'Export XLSX'}</span>
              </button>
            </>
          )}
          <button
            type="button"
            onClick={() => loadWebsites()}
            disabled={loading}
            className="inline-flex items-center gap-2 rounded-lg border border-slate-400 bg-white px-4 py-2 text-sm font-semibold text-slate-900 transition hover:bg-slate-100 disabled:opacity-60"
          >
            <RefreshCw className={`h-4 w-4 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
            <span>Refresh</span>
          </button>
        </div>
      </div>

      {/* Search & Filters Bar */}
      <section
        aria-label="Website filters and sort"
        className="grid grid-cols-1 gap-3 rounded-xl border border-slate-300 bg-white p-4 shadow-sm sm:grid-cols-2 lg:grid-cols-7"
      >
        <div className="lg:col-span-2">
          <label className="mb-1 flex items-center gap-1 text-xs font-bold uppercase text-slate-600">
            <Search className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Search</span>
          </label>
          <input
            type="text"
            value={searchInput}
            onChange={(e) => setSearchInput(e.target.value)}
            placeholder="Domain, URL, complaint ID, type..."
            className="w-full rounded-lg border border-slate-300 px-3 py-1.5 text-sm text-slate-900 focus:border-indigo-600 focus:outline-none"
          />
        </div>

        <div>
          <label className="mb-1 flex items-center gap-1 text-xs font-bold uppercase text-slate-600">
            <Filter className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Risk Level</span>
          </label>
          <select
            value={riskFilter}
            onChange={(e) => setRiskFilter(e.target.value)}
            className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-sm text-slate-900"
          >
            <option value="">All levels</option>
            <option value="Critical">Critical</option>
            <option value="High">High</option>
            <option value="Medium">Medium</option>
            <option value="Low">Low</option>
          </select>
        </div>

        <div>
          <label className="mb-1 block text-xs font-bold uppercase text-slate-600">
            Website Type
          </label>
          <select
            value={typeFilter}
            onChange={(e) => setTypeFilter(e.target.value)}
            className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-sm text-slate-900"
          >
            <option value="">All 21 types</option>
            {categories.map((cat) => (
              <option key={cat.id} value={cat.name}>
                {cat.name}
              </option>
            ))}
          </select>
        </div>

        <div>
          <label className="mb-1 block text-xs font-bold uppercase text-slate-600">
            Intel Status
          </label>
          <select
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-sm text-slate-900"
          >
            <option value="">All statuses</option>
            <option value="Blacklisted">Blacklisted</option>
            <option value="Previously Actioned">Previously Actioned</option>
            <option value="Under Monitoring">Under Monitoring</option>
            <option value="Previously Reported">Previously Reported</option>
            <option value="Whitelisted/Benign">Whitelisted/Benign</option>
            <option value="New">New</option>
          </select>
        </div>

        <div>
          <label className="mb-1 block text-xs font-bold uppercase text-slate-600">
            Review / Lang
          </label>
          <div className="flex gap-1.5">
            <select
              aria-label="Review status filter"
              value={reviewFilter}
              onChange={(e) => setReviewFilter(e.target.value)}
              className="w-1/2 rounded-lg border border-slate-300 bg-white px-1.5 py-1.5 text-xs text-slate-900"
            >
              <option value="">Review: All</option>
              <option value="Pending">Pending</option>
              <option value="Confirmed">Confirmed</option>
              <option value="Rejected">Rejected</option>
              <option value="Needs further examination">Needs Exam</option>
              <option value="Benign">Benign</option>
            </select>
            <select
              aria-label="Language filter"
              value={langFilter}
              onChange={(e) => setLangFilter(e.target.value)}
              className="w-1/2 rounded-lg border border-slate-300 bg-white px-1.5 py-1.5 text-xs text-slate-900"
            >
              <option value="">Lang: All</option>
              <option value="en">English</option>
              <option value="ta">Tamil</option>
              <option value="tanglish">Tanglish</option>
            </select>
          </div>
        </div>

        <div>
          <label className="mb-1 flex items-center gap-1 text-xs font-bold uppercase text-slate-600">
            <ArrowUpDown className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Sort</span>
          </label>
          <select
            value={sortBy}
            onChange={(e) => setSortBy(e.target.value)}
            className="w-full rounded-lg border border-indigo-300 bg-indigo-50 px-2.5 py-1.5 text-sm font-semibold text-indigo-950"
          >
            <option value="review_first">Review first (Risk, Repeats, Loss)</option>
            <option value="risk_desc">Risk % (Highest first)</option>
            <option value="newest">Newest Scans</option>
          </select>
        </div>
      </section>

      {errorMsg && (
        <div
          className="flex items-start gap-2 rounded-xl border border-red-300 bg-red-50 px-4 py-3 text-sm font-semibold text-red-900"
          role="alert"
        >
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-red-700" aria-hidden="true" />
          <span>{errorMsg}</span>
        </div>
      )}

      {/* Websites Table */}
      <section className="overflow-hidden rounded-xl border border-slate-300 bg-white shadow-sm">
        {loading ? (
          <div className="flex items-center justify-center gap-2 p-10 text-sm font-semibold text-slate-600">
            <Loader2 className="h-5 w-5 animate-spin text-indigo-800" aria-hidden="true" />
            <span>Loading scanned websites...</span>
          </div>
        ) : rows.length === 0 ? (
          <div className="p-10 text-center text-sm text-slate-700">
            No scanned websites match your filters. Open a complaint in <strong>Indicators</strong> and click <strong>Scan</strong> beside a URL first.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="min-w-full divide-y divide-slate-200 text-left text-xs">
              <thead className="bg-slate-100 text-[11px] font-bold uppercase tracking-wider text-slate-700">
                <tr>
                  <th className="px-4 py-3">Risk</th>
                  <th className="px-4 py-3">Website / Domain</th>
                  <th className="px-4 py-3">Website Type (AI / Final)</th>
                  <th className="px-4 py-3">Status</th>
                  <th className="px-4 py-3">Domain Age</th>
                  <th className="px-4 py-3">Payment Mode</th>
                  <th className="px-4 py-3">Repeats / Loss</th>
                  <th className="px-4 py-3">Review Status</th>
                  <th className="px-4 py-3 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 bg-white">
                {rows.map((row) => {
                  const rMeta = RISK_BADGE[row.risk_level] || RISK_BADGE.Low
                  const RiskIcon = rMeta.icon
                  const revMeta = REVIEW_BADGE[row.review_status] || REVIEW_BADGE.Pending
                  const RevIcon = revMeta.icon
                  const displayType = row.final_category || row.website_type || 'Suspicious website - category undetermined'

                  return (
                    <tr
                      key={row.scan_id}
                      onClick={() => onOpenCase?.(row)}
                      className="cursor-pointer transition hover:bg-indigo-50/50"
                    >
                      <td className="px-4 py-3 whitespace-nowrap">
                        <span
                          className={`inline-flex items-center gap-1 rounded-md border px-2 py-1 text-xs font-extrabold ${rMeta.cls}`}
                        >
                          <RiskIcon className="h-3.5 w-3.5" aria-hidden="true" />
                          <span>
                            {translateRiskLevel(lang, row.risk_level)} {Math.round(row.risk_percent)}%
                          </span>
                        </span>
                      </td>
                      <td className="px-4 py-3">
                        <p className="font-mono font-bold text-slate-950">{row.domain}</p>
                        <p className="max-w-xs truncate text-[11px] text-slate-600">
                          {row.complaint_id ? `${row.complaint_id} · ` : ''}
                          {row.language ? `[${row.language}] ` : ''}
                          {row.scan_count > 1 ? `Scan #${row.scan_id} (latest of ${row.scan_count}) · ` : ''}
                          {row.url}
                        </p>
                      </td>
                      <td className="px-4 py-3">
                        <p className="font-semibold text-slate-900">{displayType}</p>
                        <p className="text-[11px] text-slate-600">
                          Confidence: <strong>{row.confidence}</strong>
                          {row.review_status === 'Pending' && ' · Recommendation only'}
                        </p>
                      </td>
                      <td className="px-4 py-3 whitespace-nowrap">
                        <span className="rounded border border-slate-300 bg-slate-50 px-2 py-0.5 font-semibold text-slate-900">
                          {translateStatus(lang, row.correlation_status)}
                        </span>
                      </td>
                      <td className="px-4 py-3 whitespace-nowrap font-mono text-slate-800">
                        {row.domain_age_label}
                      </td>
                      <td className="px-4 py-3 whitespace-nowrap font-semibold text-slate-900">
                        {row.payment_mode}
                      </td>
                      <td className="px-4 py-3 whitespace-nowrap text-slate-800">
                        <span className="font-mono font-bold">{row.repeat_count}</span> case
                        {row.repeat_count === 1 ? '' : 's'}
                        <br />
                        <span className="text-[11px] text-slate-600">{formatInr(row.amount_lost)}</span>
                      </td>
                      <td className="px-4 py-3">
                        <span
                          className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 font-bold whitespace-nowrap ${revMeta.cls}`}
                        >
                          <RevIcon className="h-3.5 w-3.5" aria-hidden="true" />
                          <span>{translateStatus(lang, row.review_status)}</span>
                        </span>
                        {row.prior_review_note && (
                          <p className="mt-1 max-w-[220px] rounded border border-indigo-200 bg-indigo-50 px-1.5 py-0.5 text-[10px] font-semibold text-indigo-900">
                            {row.prior_review_note}
                          </p>
                        )}
                      </td>
                      <td className="px-4 py-3 text-right whitespace-nowrap">
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation()
                            onOpenCase?.(row)
                          }}
                          className="inline-flex items-center gap-1 rounded-lg bg-indigo-800 px-3 py-1.5 text-xs font-bold text-white hover:bg-indigo-900"
                        >
                          <span>Open case</span>
                          <ExternalLink className="h-3 w-3" aria-hidden="true" />
                        </button>
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  )
}
