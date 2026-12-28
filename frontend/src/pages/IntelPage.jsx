import { useCallback, useEffect, useRef, useState } from 'react'
import {
  AlertOctagon,
  AlertTriangle,
  Ban,
  CheckCircle2,
  ChevronLeft,
  ChevronRight,
  Database,
  Eye,
  FileSpreadsheet,
  Info,
  Loader2,
  Lock,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  UploadCloud,
  X,
} from 'lucide-react'
import { apiRequest } from '../api/client'

const PAGE_SIZE = 20

const LIST_FILTER_OPTIONS = [
  { id: '', label: 'All' },
  { id: 'blacklisted', label: 'blacklisted' },
  { id: 'actioned', label: 'actioned' },
  { id: 'monitored', label: 'monitored' },
  { id: 'reported', label: 'reported' },
  { id: 'whitelisted', label: 'whitelisted' },
]

const LIST_BADGE_META = {
  blacklisted: {
    label: 'Blacklisted',
    icon: Ban,
    badgeClass: 'border-rose-300 bg-rose-50 text-rose-950',
    pillActiveClass: 'border-rose-700 bg-rose-700 text-white',
    pillIdleClass: 'border-rose-200 bg-rose-50/70 text-rose-950 hover:bg-rose-100',
  },
  actioned: {
    label: 'Actioned',
    icon: ShieldAlert,
    badgeClass: 'border-purple-300 bg-purple-50 text-purple-950',
    pillActiveClass: 'border-purple-700 bg-purple-700 text-white',
    pillIdleClass: 'border-purple-200 bg-purple-50/70 text-purple-950 hover:bg-purple-100',
  },
  monitored: {
    label: 'Monitored',
    icon: Eye,
    badgeClass: 'border-amber-300 bg-amber-50 text-amber-950',
    pillActiveClass: 'border-amber-700 bg-amber-700 text-white',
    pillIdleClass: 'border-amber-200 bg-amber-50/70 text-amber-950 hover:bg-amber-100',
  },
  reported: {
    label: 'Reported',
    icon: AlertOctagon,
    badgeClass: 'border-orange-300 bg-orange-50 text-orange-950',
    pillActiveClass: 'border-orange-700 bg-orange-700 text-white',
    pillIdleClass: 'border-orange-200 bg-orange-50/70 text-orange-950 hover:bg-orange-100',
  },
  whitelisted: {
    label: 'Whitelisted',
    icon: ShieldCheck,
    badgeClass: 'border-emerald-300 bg-emerald-50 text-emerald-950',
    pillActiveClass: 'border-emerald-700 bg-emerald-700 text-white',
    pillIdleClass: 'border-emerald-200 bg-emerald-50/70 text-emerald-950 hover:bg-emerald-100',
  },
}

function getListMeta(listType) {
  const key = String(listType || '').trim().toLowerCase()
  return (
    LIST_BADGE_META[key] || {
      label: key || 'Unknown',
      icon: Info,
      badgeClass: 'border-slate-300 bg-slate-100 text-slate-900',
      pillActiveClass: 'border-indigo-800 bg-indigo-800 text-white',
      pillIdleClass: 'border-slate-300 bg-slate-50 text-slate-800 hover:bg-slate-100',
    }
  )
}

function formatDate(value) {
  if (!value) return '—'
  const str = String(value)
  const parsed = new Date(str)
  if (Number.isNaN(parsed.getTime())) return str
  return parsed.toISOString().slice(0, 10)
}

/**
 * Phase 3 Admin-only Threat Intelligence management page:
 * - CSV upload form (`POST /api/intel/import`) with expected schema hint & import feedback
 * - List filter tabs with counts, search, and paginated table (`GET /api/intel`)
 * - Admin delete action (`DELETE /api/intel/{id}`)
 */
export default function IntelPage({
  token,
  user,
  onSessionExpired,
  onIntelUpdated,
}) {
  const roleKey = (user?.role || 'viewer').toLowerCase()
  const isAdmin = roleKey === 'admin'

  const fileInputRef = useRef(null)
  const [isDragging, setIsDragging] = useState(false)
  const [selectedFile, setSelectedFile] = useState(null)
  const [uploading, setUploading] = useState(false)
  const [uploadError, setUploadError] = useState('')
  const [uploadResult, setUploadResult] = useState(null)

  const [listFilter, setListFilter] = useState('')
  const [searchInput, setSearchInput] = useState('')
  const [debouncedSearch, setDebouncedSearch] = useState('')
  const [offset, setOffset] = useState(0)

  const [entries, setEntries] = useState([])
  const [total, setTotal] = useState(0)
  const [listCounts, setListCounts] = useState({})
  const [loading, setLoading] = useState(true)
  const [loadError, setLoadError] = useState('')

  const [confirmDeleteId, setConfirmDeleteId] = useState(null)
  const [deletingId, setDeletingId] = useState(null)
  const [deleteError, setDeleteError] = useState('')

  useEffect(() => {
    const timer = setTimeout(() => {
      setDebouncedSearch(searchInput.trim())
      setOffset(0)
    }, 250)
    return () => clearTimeout(timer)
  }, [searchInput])

  const loadIntelEntries = useCallback(
    async (signal) => {
      if (!isAdmin) return
      setLoading(true)
      setLoadError('')
      try {
        const params = new URLSearchParams({
          limit: String(PAGE_SIZE),
          offset: String(offset),
        })
        if (listFilter) params.set('list_type', listFilter)
        if (debouncedSearch) params.set('search', debouncedSearch)

        const data = await apiRequest(`/api/intel?${params.toString()}`, {
          method: 'GET',
          token,
          onUnauthorized: onSessionExpired,
          signal,
        })

        const items = Array.isArray(data?.items) ? data.items : []
        setEntries(items)
        setTotal(typeof data?.total === 'number' ? data.total : items.length)
        setListCounts(data?.counts || data?.list_counts || {})
      } catch (err) {
        if (err?.name === 'AbortError' || err?.status === 401) return
        setLoadError(
          err?.data?.detail || err?.message || 'Failed to load threat intel entries.',
        )
      } finally {
        setLoading(false)
      }
    },
    [isAdmin, token, onSessionExpired, offset, listFilter, debouncedSearch],
  )

  useEffect(() => {
    if (!isAdmin) return
    const controller = new AbortController()
    loadIntelEntries(controller.signal)
    return () => controller.abort()
  }, [isAdmin, loadIntelEntries])

  const handleFileChosen = (file) => {
    if (!file || !isAdmin) return
    setSelectedFile(file)
    setUploadError('')
    setUploadResult(null)
  }

  const handleDrop = (event) => {
    event.preventDefault()
    setIsDragging(false)
    if (!isAdmin) return
    const dropped = event.dataTransfer?.files?.[0]
    if (dropped) handleFileChosen(dropped)
  }

  const handleResetFile = () => {
    setSelectedFile(null)
    setUploadError('')
    if (fileInputRef.current) {
      fileInputRef.current.value = ''
    }
  }

  const handleImportCsv = async (event) => {
    event.preventDefault()
    if (!selectedFile || !isAdmin || uploading) return

    setUploading(true)
    setUploadError('')
    setUploadResult(null)

    try {
      const formData = new FormData()
      formData.append('file', selectedFile)

      const result = await apiRequest('/api/intel/import', {
        method: 'POST',
        body: formData,
        token,
        onUnauthorized: onSessionExpired,
      })

      setUploadResult(result)
      setSelectedFile(null)
      if (fileInputRef.current) {
        fileInputRef.current.value = ''
      }
      setOffset(0)
      await loadIntelEntries()
      if (onIntelUpdated) onIntelUpdated()
    } catch (err) {
      if (err?.status === 401) return
      setUploadError(
        err?.data?.detail || err?.message || 'Failed to import threat intel CSV.',
      )
    } finally {
      setUploading(false)
    }
  }

  const handleDeleteEntry = async (entryId) => {
    if (!isAdmin || deletingId !== null) return
    setDeletingId(entryId)
    setDeleteError('')
    try {
      await apiRequest(`/api/intel/${entryId}`, {
        method: 'DELETE',
        token,
        onUnauthorized: onSessionExpired,
      })
      setConfirmDeleteId(null)
      await loadIntelEntries()
      if (onIntelUpdated) onIntelUpdated()
    } catch (err) {
      if (err?.status === 401) return
      setDeleteError(
        err?.data?.detail || err?.message || 'Failed to delete threat intel entry.',
      )
    } finally {
      setDeletingId(null)
    }
  }

  if (!isAdmin) {
    return (
      <div className="mx-auto max-w-3xl">
        <div
          className="rounded-xl border border-red-300 bg-white p-8 shadow-sm"
          role="alert"
        >
          <div className="flex items-center gap-3 text-red-900">
            <div className="flex h-11 w-11 items-center justify-center rounded-lg bg-red-100">
              <Lock className="h-6 w-6 text-red-800" aria-hidden="true" />
            </div>
            <div>
              <h2 className="text-2xl font-bold text-slate-950">
                Access Denied &mdash; Admin Only
              </h2>
              <p className="text-sm font-semibold text-red-800">
                Current role: {roleKey.toUpperCase()}
              </p>
            </div>
          </div>
          <p className="mt-4 text-base text-slate-700">
            Managing local threat-intelligence lists (importing CSV feeds and
            removing intel entries) is restricted to <strong>Admin</strong>{' '}
            accounts. Officers can view domain correlation statuses in the{' '}
            <strong>Indicators</strong> tab.
          </p>
        </div>
      </div>
    )
  }

  const allCountsTotal =
    typeof listCounts.all === 'number'
      ? listCounts.all
      : Object.entries(listCounts).reduce((sum, [key, val]) => {
          if (key === 'all') return sum
          return sum + (typeof val === 'number' ? val : 0)
        }, 0)

  const importedCount =
    uploadResult?.imported ??
    uploadResult?.imported_count ??
    uploadResult?.created ??
    uploadResult?.created_count ??
    0
  const updatedCount =
    uploadResult?.updated ?? uploadResult?.updated_count ?? 0
  const skippedCount =
    uploadResult?.skipped ?? uploadResult?.skipped_count ?? 0
  const correlatedCount =
    uploadResult?.domains_correlated ??
    uploadResult?.correlated_domains ??
    uploadResult?.domains_updated ??
    uploadResult?.correlation_updated ??
    null
  const uploadRowErrors = Array.isArray(uploadResult?.errors)
    ? uploadResult.errors
    : []

  return (
    <div className="mx-auto max-w-7xl space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <div className="flex flex-wrap items-center gap-2.5">
            <h2 className="text-2xl font-bold text-slate-950">
              Threat Intelligence Lists
            </h2>
            <span className="inline-flex items-center gap-1 rounded-md border border-indigo-300 bg-indigo-50 px-2.5 py-0.5 text-xs font-bold text-indigo-950">
              <Lock className="h-3 w-3" aria-hidden="true" />
              <span>ADMIN ONLY</span>
            </span>
          </div>
          <p className="mt-1 text-base text-slate-700">
            Import local threat-intelligence CSV feeds and manage blacklisted,
            actioned, monitored, reported, and whitelisted indicators for
            complaint correlation.
          </p>
        </div>

        <button
          type="button"
          onClick={() => loadIntelEntries()}
          disabled={loading}
          className="inline-flex items-center gap-2 rounded-lg border border-slate-400 bg-white px-4 py-2 text-base font-semibold text-slate-900 transition hover:bg-slate-100 disabled:opacity-60"
        >
          <RefreshCw
            className={`h-4 w-4 ${loading ? 'animate-spin' : ''}`}
            aria-hidden="true"
          />
          <span>Refresh</span>
        </button>
      </div>

      {/* CSV Upload Section */}
      <section
        aria-label="Import threat intelligence CSV"
        className="rounded-xl border border-slate-300 bg-white p-6 shadow-sm"
      >
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="flex items-start gap-3">
            <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-lg bg-indigo-50 text-indigo-800">
              <Database className="h-5 w-5" aria-hidden="true" />
            </div>
            <div>
              <h3 className="text-lg font-bold text-slate-950">
                Import Threat Intel CSV
              </h3>
              <p className="mt-0.5 text-sm text-slate-700">
                Uploading a CSV upserts entries into the local database and
                immediately re-correlates extracted domains.
              </p>
            </div>
          </div>
        </div>

        {/* Expected CSV schema hint */}
        <div className="mt-4 rounded-lg border border-indigo-200 bg-indigo-50/70 p-4 text-sm text-indigo-950">
          <p className="flex items-center gap-2 font-bold">
            <Info className="h-4 w-4 shrink-0 text-indigo-800" aria-hidden="true" />
            <span>Expected CSV Columns</span>
          </p>
          <p className="mt-1.5 break-all font-mono text-xs font-semibold text-indigo-900">
            indicator, indicator_type, list, source, date, reason, reliability,
            previous_action, related_domains
          </p>
          <p className="mt-2 text-xs text-indigo-900">
            Allowed <code>list</code> values:{' '}
            <code>blacklisted</code>, <code>actioned</code>,{' '}
            <code>monitored</code>, <code>reported</code>,{' '}
            <code>whitelisted</code>. Sample file available at{' '}
            <code>data/sample/intel_sample.csv</code>.
          </p>
        </div>

        <form onSubmit={handleImportCsv} className="mt-4 space-y-4">
          <div
            onDragOver={(e) => {
              e.preventDefault()
              setIsDragging(true)
            }}
            onDragLeave={() => setIsDragging(false)}
            onDrop={handleDrop}
            className={`flex flex-col items-center justify-center rounded-xl border-2 border-dashed p-6 text-center transition ${
              isDragging
                ? 'border-indigo-700 bg-indigo-50'
                : 'border-slate-300 bg-slate-50 hover:border-indigo-500'
            }`}
          >
            <UploadCloud
              className="h-8 w-8 text-indigo-800"
              aria-hidden="true"
            />
            <p className="mt-2 text-base font-bold text-slate-950">
              {selectedFile
                ? selectedFile.name
                : 'Drag and drop a UTF-8 .csv threat-intel file here'}
            </p>
            <p className="mt-0.5 text-xs text-slate-600">
              {selectedFile
                ? `${Math.max(1, Math.round(selectedFile.size / 1024))} KB ready to import`
                : 'Or select a .csv file from disk'}
            </p>

            <input
              ref={fileInputRef}
              type="file"
              accept=".csv,text/csv"
              className="hidden"
              onChange={(e) => {
                const file = e.target.files?.[0]
                if (file) handleFileChosen(file)
              }}
            />

            <div className="mt-4 flex flex-wrap items-center justify-center gap-3">
              <button
                type="button"
                onClick={() => fileInputRef.current?.click()}
                disabled={uploading}
                className="inline-flex items-center gap-2 rounded-lg border border-slate-400 bg-white px-4 py-2 text-sm font-semibold text-slate-900 transition hover:bg-slate-100 disabled:opacity-60"
              >
                <FileSpreadsheet className="h-4 w-4" aria-hidden="true" />
                <span>
                  {selectedFile ? 'Choose Another CSV' : 'Select .csv File'}
                </span>
              </button>

              {selectedFile && !uploading && (
                <button
                  type="button"
                  onClick={handleResetFile}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm font-semibold text-slate-700 hover:bg-slate-100"
                >
                  <X className="h-4 w-4" aria-hidden="true" />
                  <span>Clear</span>
                </button>
              )}

              <button
                type="submit"
                disabled={!selectedFile || uploading}
                className="inline-flex items-center gap-2 rounded-lg bg-indigo-800 px-5 py-2 text-sm font-bold text-white transition hover:bg-indigo-900 disabled:cursor-not-allowed disabled:opacity-50"
              >
                {uploading ? (
                  <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                ) : (
                  <UploadCloud className="h-4 w-4" aria-hidden="true" />
                )}
                <span>{uploading ? 'Importing CSV...' : 'Import Threat Intel'}</span>
              </button>
            </div>
          </div>
        </form>

        {uploadError && (
          <div
            className="mt-4 flex items-start gap-3 rounded-xl border border-red-300 bg-red-50 p-4 text-sm font-medium text-red-900"
            role="alert"
          >
            <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0" aria-hidden="true" />
            <p>{uploadError}</p>
          </div>
        )}

        {uploadResult && (
          <div
            className="mt-4 rounded-xl border border-emerald-400 bg-emerald-50 p-4 text-emerald-950"
            role="status"
            aria-live="polite"
          >
            <div className="flex items-start gap-3">
              <CheckCircle2
                className="mt-0.5 h-5 w-5 shrink-0 text-emerald-800"
                aria-hidden="true"
              />
              <div className="min-w-0 flex-1">
                <p className="text-base font-bold">
                  Threat Intel CSV Imported Successfully
                </p>
                <div className="mt-2 flex flex-wrap gap-2 text-xs font-bold">
                  {typeof uploadResult?.total_rows === 'number' && (
                    <span className="rounded-md border border-slate-300 bg-white px-2.5 py-1 text-slate-900">
                      Rows Processed: {uploadResult.total_rows}
                    </span>
                  )}
                  <span className="rounded-md border border-emerald-300 bg-white px-2.5 py-1 text-emerald-950">
                    Imported: {importedCount}
                  </span>
                  <span className="rounded-md border border-indigo-300 bg-white px-2.5 py-1 text-indigo-950">
                    Updated: {updatedCount}
                  </span>
                  {skippedCount > 0 && (
                    <span className="rounded-md border border-amber-300 bg-white px-2.5 py-1 text-amber-950">
                      Skipped: {skippedCount}
                    </span>
                  )}
                  {correlatedCount !== null && (
                    <span className="rounded-md border border-sky-300 bg-white px-2.5 py-1 text-sky-950">
                      Domains Correlated / Updated: {correlatedCount}
                    </span>
                  )}
                </div>
                {uploadRowErrors.length > 0 && (
                  <ul className="mt-2 list-disc space-y-0.5 pl-5 text-xs text-amber-950">
                    {uploadRowErrors.map((msg, idx) => (
                      <li key={idx}>
                        {typeof msg === 'string'
                          ? msg
                          : msg && typeof msg === 'object' && 'error' in msg
                            ? `${msg.row !== undefined ? `Row ${msg.row}: ` : ''}${msg.error}`
                            : JSON.stringify(msg)}
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            </div>
          </div>
        )}
      </section>

      {/* Filter Pills + Search */}
      <section
        aria-label="Filter threat intel entries"
        className="space-y-4 rounded-xl border border-slate-300 bg-white p-4 shadow-sm"
      >
        <div className="flex flex-wrap items-center gap-2" role="tablist" aria-label="Intel list filter">
          {LIST_FILTER_OPTIONS.map((opt) => {
            const isActive = listFilter === opt.id
            const count =
              opt.id === ''
                ? allCountsTotal || total
                : typeof listCounts[opt.id] === 'number'
                  ? listCounts[opt.id]
                  : 0
            const meta = opt.id ? getListMeta(opt.id) : null
            const Icon = meta?.icon

            const btnClass = opt.id
              ? isActive
                ? meta.pillActiveClass
                : meta.pillIdleClass
              : isActive
                ? 'border-indigo-800 bg-indigo-800 text-white'
                : 'border-slate-300 bg-slate-100 text-slate-900 hover:bg-slate-200'

            return (
              <button
                key={opt.id || 'all'}
                type="button"
                role="tab"
                aria-selected={isActive}
                onClick={() => {
                  setListFilter(opt.id)
                  setOffset(0)
                }}
                className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-sm font-bold transition ${btnClass}`}
              >
                {Icon && <Icon className="h-3.5 w-3.5" aria-hidden="true" />}
                <span>{opt.label}</span>
                <span
                  className={`rounded px-1.5 py-0.2 text-xs ${
                    isActive
                      ? 'bg-white/20 text-white'
                      : 'bg-white/80 text-slate-900'
                  }`}
                >
                  {count}
                </span>
              </button>
            )
          })}
        </div>

        <div className="relative">
          <Search
            className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500"
            aria-hidden="true"
          />
          <input
            id="intel-search"
            type="search"
            value={searchInput}
            onChange={(e) => setSearchInput(e.target.value)}
            placeholder="Search indicator, source, reason, previous action, or related domain..."
            className="w-full rounded-lg border border-slate-300 bg-white py-2.5 pl-9 pr-3 text-sm font-medium text-slate-900 placeholder:text-slate-500 focus:border-indigo-700 focus:outline-none"
          />
        </div>
      </section>

      {(loadError || deleteError) && (
        <div
          className="flex items-start gap-3 rounded-xl border border-red-300 bg-red-50 p-4 text-sm font-medium text-red-900"
          role="alert"
        >
          <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0" aria-hidden="true" />
          <p>{loadError || deleteError}</p>
        </div>
      )}

      {/* Paginated Intel Table */}
      <section
        aria-label="Threat intelligence entries"
        className="overflow-hidden rounded-xl border border-slate-300 bg-white shadow-sm"
      >
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 bg-slate-50 px-5 py-3.5">
          <h3 className="text-base font-bold text-slate-950">
            Intel Entries ({total})
          </h3>
          <span className="text-xs font-semibold text-slate-600">
            {total > 0
              ? `Showing ${offset + 1}–${Math.min(offset + entries.length, total)} of ${total}`
              : '0 entries'}
          </span>
        </div>

        {loading ? (
          <div className="flex items-center justify-center gap-3 p-10 text-base font-medium text-slate-700">
            <Loader2 className="h-5 w-5 animate-spin text-indigo-800" aria-hidden="true" />
            <span>Loading threat intelligence entries...</span>
          </div>
        ) : entries.length === 0 ? (
          <div className="p-10 text-center">
            <p className="text-lg font-bold text-slate-950">
              {listFilter || debouncedSearch
                ? 'No threat intel entries match your current filter'
                : 'No threat intelligence entries imported yet'}
            </p>
            <p className="mt-1 text-sm text-slate-700">
              {listFilter || debouncedSearch
                ? 'Try clearing your search query or switching list tabs.'
                : 'Import a CSV file above (for example data/sample/intel_sample.csv) to populate local intel.'}
            </p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="min-w-full divide-y divide-slate-200 text-left text-sm">
              <thead className="bg-slate-50 text-xs font-bold uppercase tracking-wider text-slate-700">
                <tr>
                  <th scope="col" className="px-4 py-3">
                    Indicator
                  </th>
                  <th scope="col" className="px-4 py-3">
                    Type
                  </th>
                  <th scope="col" className="px-4 py-3">
                    List
                  </th>
                  <th scope="col" className="px-4 py-3">
                    Source &amp; Date
                  </th>
                  <th scope="col" className="px-4 py-3">
                    Reason &amp; Reliability
                  </th>
                  <th scope="col" className="px-4 py-3">
                    Previous Action
                  </th>
                  <th scope="col" className="px-4 py-3">
                    Related Domains
                  </th>
                  <th scope="col" className="px-4 py-3 text-right">
                    Actions
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 bg-white">
                {entries.map((entry) => {
                  const listVal = entry.list_type || entry.list
                  const listMeta = getListMeta(listVal)
                  const ListIcon = listMeta.icon
                  const related = Array.isArray(entry.related_domains)
                    ? entry.related_domains
                    : []
                  const isConfirming = confirmDeleteId === entry.id
                  const isDeleting = deletingId === entry.id

                  return (
                    <tr key={entry.id} className="align-top hover:bg-slate-50">
                      <td className="break-all px-4 py-3 font-mono text-xs font-bold text-slate-950">
                        {entry.indicator}
                      </td>
                      <td className="whitespace-nowrap px-4 py-3">
                        <span className="inline-flex rounded border border-slate-300 bg-slate-100 px-2 py-0.5 text-xs font-semibold text-slate-800">
                          {entry.indicator_type || 'domain'}
                        </span>
                      </td>
                      <td className="whitespace-nowrap px-4 py-3">
                        <span
                          className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-0.5 text-xs font-bold ${listMeta.badgeClass}`}
                        >
                          <ListIcon className="h-3.5 w-3.5" aria-hidden="true" />
                          <span>{listVal || listMeta.label}</span>
                        </span>
                      </td>
                      <td className="px-4 py-3 text-xs text-slate-800">
                        <p className="font-semibold text-slate-950">
                          {entry.source || '—'}
                        </p>
                        <p className="mt-0.5 font-mono text-slate-600">
                          {formatDate(entry.date)}
                        </p>
                      </td>
                      <td className="max-w-xs px-4 py-3 text-xs text-slate-800">
                        <p className="font-medium text-slate-900">
                          {entry.reason || '—'}
                        </p>
                        {entry.reliability && (
                          <span className="mt-1 inline-block rounded border border-slate-200 bg-slate-100 px-1.5 py-0.5 text-[11px] font-semibold text-slate-700">
                            Reliability: {entry.reliability}
                          </span>
                        )}
                      </td>
                      <td className="max-w-[180px] px-4 py-3 text-xs text-slate-800">
                        {entry.previous_action || '—'}
                      </td>
                      <td className="px-4 py-3 text-xs">
                        {related.length > 0 ? (
                          <div className="flex flex-wrap gap-1">
                            {related.map((dom) => (
                              <span
                                key={dom}
                                className="rounded border border-slate-300 bg-slate-50 px-1.5 py-0.5 font-mono text-[11px] font-semibold text-slate-800"
                              >
                                {dom}
                              </span>
                            ))}
                          </div>
                        ) : (
                          <span className="text-slate-500">—</span>
                        )}
                      </td>
                      <td className="whitespace-nowrap px-4 py-3 text-right">
                        {isConfirming ? (
                          <div className="inline-flex items-center gap-1.5">
                            <button
                              type="button"
                              disabled={isDeleting}
                              onClick={() => handleDeleteEntry(entry.id)}
                              className="inline-flex items-center gap-1 rounded bg-red-700 px-2.5 py-1 text-xs font-bold text-white hover:bg-red-800 disabled:opacity-60"
                            >
                              {isDeleting ? (
                                <Loader2 className="h-3 w-3 animate-spin" aria-hidden="true" />
                              ) : (
                                <Trash2 className="h-3 w-3" aria-hidden="true" />
                              )}
                              <span>Confirm</span>
                            </button>
                            <button
                              type="button"
                              disabled={isDeleting}
                              onClick={() => setConfirmDeleteId(null)}
                              className="rounded border border-slate-300 bg-white px-2 py-1 text-xs font-semibold text-slate-700 hover:bg-slate-100"
                            >
                              Cancel
                            </button>
                          </div>
                        ) : (
                          <button
                            type="button"
                            onClick={() => setConfirmDeleteId(entry.id)}
                            aria-label={`Delete intel entry ${entry.indicator}`}
                            className="inline-flex items-center gap-1 rounded-lg border border-red-200 bg-red-50 px-2.5 py-1 text-xs font-bold text-red-900 transition hover:bg-red-100"
                          >
                            <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                            <span>Delete</span>
                          </button>
                        )}
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        )}

        {total > PAGE_SIZE && (
          <div className="flex items-center justify-between border-t border-slate-200 bg-slate-50 px-5 py-3">
            <button
              type="button"
              disabled={offset === 0 || loading}
              onClick={() => setOffset((prev) => Math.max(0, prev - PAGE_SIZE))}
              className="inline-flex items-center gap-1 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm font-semibold text-slate-800 hover:bg-slate-100 disabled:opacity-50"
            >
              <ChevronLeft className="h-4 w-4" aria-hidden="true" />
              <span>Prev</span>
            </button>
            <span className="text-xs font-semibold text-slate-700">
              Page {Math.floor(offset / PAGE_SIZE) + 1} of{' '}
              {Math.max(1, Math.ceil(total / PAGE_SIZE))}
            </span>
            <button
              type="button"
              disabled={offset + PAGE_SIZE >= total || loading}
              onClick={() => setOffset((prev) => prev + PAGE_SIZE)}
              className="inline-flex items-center gap-1 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm font-semibold text-slate-800 hover:bg-slate-100 disabled:opacity-50"
            >
              <span>Next</span>
              <ChevronRight className="h-4 w-4" aria-hidden="true" />
            </button>
          </div>
        )}
      </section>
    </div>
  )
}
