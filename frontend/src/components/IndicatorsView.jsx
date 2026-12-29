import { useCallback, useEffect, useMemo, useState } from 'react'
import {
  AlertOctagon,
  AlertTriangle,
  Ban,
  Bot,
  CheckCircle2,
  ChevronLeft,
  ChevronRight,
  Cpu,
  Eye,
  FileSearch,
  Filter,
  Globe,
  Inbox,
  Loader2,
  RefreshCw,
  Repeat,
  Search,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Upload,
} from 'lucide-react'
import { apiRequest } from '../api/client'
import { translateStatus } from '../i18n/translations'
import DomainIntelBlacklistPanel from './DomainIntelBlacklistPanel'
import RiskAndPaymentPanel from './RiskAndPaymentPanel'
import WebsiteInspectionPanel from './WebsiteInspectionPanel'
import {
  getIndicatorMeta,
  segmentTextWithIndicators,
} from '../utils/indicatorHighlight'

const PAGE_SIZE = 20

const SUSPECT_FIELD_LABELS = {
  suspect_url: 'Suspect Website / URL',
  suspect_payment: 'Suspect Payment ID',
  suspect_social: 'Suspect Social / Handle',
  suspect_phone: 'Suspect Phone',
  suspect_email: 'Suspect Email',
  reported_date: 'Reported Date',
  category: 'Category',
  language: 'Language',
  district: 'District',
  state: 'State',
}

const CORRELATION_STATUS_META = {
  Blacklisted: {
    label: 'Blacklisted',
    icon: Ban,
    badgeClass: 'border-rose-400 bg-rose-50 text-rose-950',
  },
  'Previously Actioned': {
    label: 'Previously Actioned',
    icon: ShieldAlert,
    badgeClass: 'border-purple-400 bg-purple-50 text-purple-950',
  },
  'Under Monitoring': {
    label: 'Under Monitoring',
    icon: Eye,
    badgeClass: 'border-amber-400 bg-amber-50 text-amber-950',
  },
  'Previously Reported': {
    label: 'Previously Reported',
    icon: AlertOctagon,
    badgeClass: 'border-orange-400 bg-orange-50 text-orange-950',
  },
  'Whitelisted/Benign': {
    label: 'Whitelisted/Benign',
    icon: ShieldCheck,
    badgeClass: 'border-emerald-400 bg-emerald-50 text-emerald-950',
  },
  New: {
    label: 'New',
    icon: Sparkles,
    badgeClass: 'border-slate-300 bg-slate-100 text-slate-800',
  },
}

const MATCH_TYPE_META = {
  lookalike: {
    label: 'Look-alike',
    badgeClass: 'border-rose-300 bg-rose-50 text-rose-950',
  },
  tld_variant: {
    label: 'TLD Variant',
    badgeClass: 'border-amber-300 bg-amber-50 text-amber-950',
  },
  typo_variant: {
    label: 'Typo Variant',
    badgeClass: 'border-orange-300 bg-orange-50 text-orange-950',
  },
  related_infra: {
    label: 'Related Infra',
    badgeClass: 'border-purple-300 bg-purple-50 text-purple-950',
  },
}

function getCorrelationStatusMeta(status) {
  if (!status) return null
  return (
    CORRELATION_STATUS_META[status] || {
      label: String(status),
      icon: Globe,
      badgeClass: 'border-slate-300 bg-slate-100 text-slate-800',
    }
  )
}

function getMatchTypeMeta(matchType) {
  const key = String(matchType || '').toLowerCase()
  return (
    MATCH_TYPE_META[key] || {
      label: matchType ? String(matchType).replace(/_/g, ' ') : 'Similar',
      badgeClass: 'border-slate-300 bg-slate-100 text-slate-900',
    }
  )
}

function formatAmount(amount) {
  if (amount === null || amount === undefined || Number.isNaN(Number(amount))) {
    return '—'
  }
  return new Intl.NumberFormat('en-IN', {
    style: 'currency',
    currency: 'INR',
    maximumFractionDigits: 2,
  }).format(Number(amount))
}

function formatTimestamp(isoString) {
  if (!isoString) return '—'
  const date = new Date(isoString)
  if (Number.isNaN(date.getTime())) return String(isoString)
  return date.toISOString().replace('T', ' ').slice(0, 19) + ' UTC'
}

function HighlightedText({ text, indicators }) {
  const segments = useMemo(
    () => segmentTextWithIndicators(text, indicators),
    [text, indicators],
  )

  return (
    <span>
      {segments.map((seg, idx) => {
        if (!seg.indicator) {
          return <span key={idx}>{seg.text}</span>
        }
        const meta = getIndicatorMeta(seg.indicator.type)
        const Icon = meta.icon
        const pct = Math.round((seg.indicator.confidence ?? 0) * 100)
        const needsReview = Boolean(seg.indicator.needs_review)
        const reviewSuffix = needsReview ? ' — Needs officer review' : ''
        return (
          <mark
            key={idx}
            title={`${meta.label}: ${seg.indicator.value} (${seg.indicator.extraction_method}, ${pct}%${reviewSuffix})`}
            className={`mx-0.5 inline-flex flex-wrap items-center gap-1 rounded px-1.5 py-0.5 font-semibold ${meta.highlightClass}`}
          >
            <Icon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            <span className="break-all">{seg.text}</span>
            <span className="rounded bg-white/80 px-1 py-0.2 text-[10px] font-bold uppercase tracking-wide text-slate-900">
              {meta.label}
            </span>
            {needsReview && (
              <span className="rounded bg-amber-200 px-1 py-0.2 text-[10px] font-bold uppercase tracking-wide text-amber-950">
                Needs officer review
              </span>
            )}
          </mark>
        )
      })}
    </span>
  )
}

/**
 * Phase 2 Indicators View:
 * - Lists ingested complaints (`GET /api/complaints`) with search, batch, language, and category filters.
 * - Fetches `GET /api/complaints/{id}` on selection to render `raw_text` & `suspect_fields`
 *   with inline color+icon+label indicator highlights and the normalized Indicators table.
 */
export default function IndicatorsView({
  token,
  user,
  lang = 'en',
  onSessionExpired,
  initialBatch = '',
  initialComplaintPk = null,
  initialScanId = null,
  onGoToUpload,
  onReviewSaved,
}) {
  const roleKey = (user?.role || 'viewer').toLowerCase()
  const canUpload = roleKey === 'admin' || roleKey === 'officer'
  const canRunCorrelation = roleKey === 'admin' || roleKey === 'officer'

  const [searchInput, setSearchInput] = useState('')
  const [debouncedSearch, setDebouncedSearch] = useState('')
  const [batchFilter, setBatchFilter] = useState(initialBatch || '')
  const [languageFilter, setLanguageFilter] = useState('')
  const [categoryFilter, setCategoryFilter] = useState('')
  const [offset, setOffset] = useState(0)

  const [listData, setListData] = useState({
    total: 0,
    items: [],
    batches: [],
    languages: [],
    categories: [],
  })
  const [listLoading, setListLoading] = useState(true)
  const [listError, setListError] = useState('')

  const [selectedId, setSelectedId] = useState(initialComplaintPk || null)
  const [preferredScanId, setPreferredScanId] = useState(initialScanId || null)
  const [detail, setDetail] = useState(null)
  const [detailLoading, setDetailLoading] = useState(false)
  const [detailError, setDetailError] = useState('')
  const [correlating, setCorrelating] = useState(false)
  const [correlationMessage, setCorrelationMessage] = useState('')
  const [correlationError, setCorrelationError] = useState('')
  const [riskRefreshCounter, setRiskRefreshCounter] = useState(0)

  useEffect(() => {
    if (initialComplaintPk) {
      setSelectedId(initialComplaintPk)
    }
    setPreferredScanId(initialScanId || null)
  }, [initialComplaintPk, initialScanId])

  useEffect(() => {
    if (initialBatch) {
      setBatchFilter(initialBatch)
      setOffset(0)
    }
  }, [initialBatch])

  useEffect(() => {
    const timer = setTimeout(() => {
      setDebouncedSearch(searchInput.trim())
      setOffset(0)
    }, 250)
    return () => clearTimeout(timer)
  }, [searchInput])

  const loadComplaints = useCallback(
    async (signal) => {
      setListLoading(true)
      setListError('')
      try {
        const params = new URLSearchParams({
          limit: String(PAGE_SIZE),
          offset: String(offset),
        })
        if (debouncedSearch) params.set('search', debouncedSearch)
        if (batchFilter) params.set('batch', batchFilter)
        if (languageFilter) params.set('language', languageFilter)
        if (categoryFilter) params.set('category', categoryFilter)

        const data = await apiRequest(`/api/complaints?${params.toString()}`, {
          method: 'GET',
          token,
          onUnauthorized: onSessionExpired,
          signal,
        })

        const items = Array.isArray(data?.items) ? data.items : []
        setListData({
          total: typeof data?.total === 'number' ? data.total : items.length,
          items,
          batches: Array.isArray(data?.batches) ? data.batches : [],
          languages: Array.isArray(data?.languages) ? data.languages : [],
          categories: Array.isArray(data?.categories) ? data.categories : [],
        })

        setSelectedId((prev) => {
          if (initialComplaintPk && (!prev || prev === initialComplaintPk)) {
            return initialComplaintPk
          }
          if (items.length === 0) return null
          if (prev && items.some((item) => item.id === prev)) return prev
          return items[0].id
        })
      } catch (err) {
        if (err?.name === 'AbortError' || err?.status === 401) return
        setListError(err?.message || 'Failed to load ingested complaints.')
      } finally {
        setListLoading(false)
      }
    },
    [
      token,
      onSessionExpired,
      offset,
      debouncedSearch,
      batchFilter,
      languageFilter,
      categoryFilter,
    ],
  )

  useEffect(() => {
    const controller = new AbortController()
    loadComplaints(controller.signal)
    return () => controller.abort()
  }, [loadComplaints])

  const loadDetail = useCallback(
    async (complaintPk, signal) => {
      if (!complaintPk) {
        setDetail(null)
        setDetailError('')
        return
      }
      setDetailLoading(true)
      setDetailError('')
      try {
        const data = await apiRequest(`/api/complaints/${complaintPk}`, {
          method: 'GET',
          token,
          onUnauthorized: onSessionExpired,
          signal,
        })
        setDetail(data)
      } catch (err) {
        if (err?.name === 'AbortError' || err?.status === 401) return
        setDetailError(err?.message || 'Failed to load complaint indicators.')
      } finally {
        setDetailLoading(false)
      }
    },
    [token, onSessionExpired],
  )

  useEffect(() => {
    setCorrelationMessage('')
    setCorrelationError('')
    if (!selectedId) {
      setDetail(null)
      setDetailError('')
      return
    }
    const controller = new AbortController()
    loadDetail(selectedId, controller.signal)
    return () => controller.abort()
  }, [selectedId, loadDetail])

  const handleRerunCorrelation = async () => {
    if (!canRunCorrelation || correlating) return
    setCorrelating(true)
    setCorrelationMessage('')
    setCorrelationError('')
    try {
      const res = await apiRequest('/api/correlation/run', {
        method: 'POST',
        token,
        onUnauthorized: onSessionExpired,
      })
      const count = res?.correlated_domains ?? res?.domains_correlated ?? 0
      setCorrelationMessage(
        `Correlation refreshed (${count} ${count === 1 ? 'domain' : 'domains'} evaluated).`,
      )
      if (selectedId) {
        await loadDetail(selectedId)
      }
    } catch (err) {
      if (err?.status === 401) return
      setCorrelationError(
        err?.data?.detail || err?.message || 'Failed to re-run correlation.',
      )
    } finally {
      setCorrelating(false)
    }
  }

  const indicatorSummaryByType = useMemo(() => {
    const counts = {}
    for (const ind of detail?.indicators || []) {
      const key = (ind.type || 'other_id').toLowerCase()
      counts[key] = (counts[key] || 0) + 1
    }
    return Object.entries(counts)
  }, [detail])

  const suspectDetailEntries = useMemo(() => {
    if (!detail?.suspect_fields) return []
    return Object.entries(detail.suspect_fields).filter(
      ([, val]) => val !== null && val !== undefined && String(val).trim() !== '',
    )
  }, [detail])

function normalizeIndicatorForMatchDedupe(ind) {
  const raw = String(ind?.value || '').trim().toLowerCase()
  if (!raw) return ''
  const indType = String(ind?.type || '').toLowerCase()
  if (indType === 'email' && raw.includes('@')) {
    return raw.split('@')[1].replace(/^www\./, '').replace(/\.+$/, '')
  }
  if (indType === 'url' || indType === 'domain' || raw.includes('://') || raw.includes('/')) {
    try {
      const parsed = new URL(raw.includes('://') ? raw : `https://${raw}`)
      return parsed.hostname.toLowerCase().replace(/^www\./, '').replace(/\.+$/, '')
    } catch {
      return raw
        .replace(/^[a-z]+:\/\//i, '')
        .split('/')[0]
        .split(':')[0]
        .replace(/^www\./, '')
        .replace(/\.+$/, '')
    }
  }
  return raw
}

function formatHistoryNote(earlierCount, laterCount) {
  if (earlierCount > 0 && laterCount > 0) {
    return `Seen in ${earlierCount} earlier ${earlierCount === 1 ? 'complaint' : 'complaints'}; appears in ${laterCount} later ${laterCount === 1 ? 'complaint' : 'complaints'}`
  }
  if (earlierCount > 0) {
    return `Seen in ${earlierCount} earlier ${earlierCount === 1 ? 'complaint' : 'complaints'}`
  }
  if (laterCount > 0) {
    return `First seen in this complaint; appears in ${laterCount} later ${laterCount === 1 ? 'complaint' : 'complaints'}`
  }
  return null
}

  const similarDomainMatches = useMemo(() => {
    const items = []
    const seen = new Set()
    const orderedIndicators = [...(detail?.indicators || [])].sort((a, b) => {
      const aIsDom = String(a?.type || '').toLowerCase() === 'domain' ? 0 : 1
      const bIsDom = String(b?.type || '').toLowerCase() === 'domain' ? 0 : 1
      return aIsDom - bIsDom
    })
    for (const ind of orderedIndicators) {
      if (!Array.isArray(ind.similar_domains)) continue
      const normalizedHost = normalizeIndicatorForMatchDedupe(ind)
      for (const match of ind.similar_domains) {
        if (!match || !match.domain) continue
        const dedupeKey = [
          normalizedHost,
          String(match.domain || '').toLowerCase(),
          String(match.match_type || '').toLowerCase(),
          String(match.target || '').toLowerCase(),
          String(match.reason || '').toLowerCase(),
        ].join('|')
        if (seen.has(dedupeKey)) continue
        seen.add(dedupeKey)
        items.push({
          ...match,
          indicatorValue: normalizedHost || ind.value,
          indicatorType: ind.type,
        })
      }
    }
    return items
  }, [detail])

  const hasDomainOrUrlIndicators = useMemo(
    () =>
      (detail?.indicators || []).some((ind) => {
        const t = String(ind.type || '').toLowerCase()
        return t === 'domain' || t === 'url'
      }),
    [detail],
  )

  const hasFilters = Boolean(
    debouncedSearch || batchFilter || languageFilter || categoryFilter,
  )

  const handleResetFilters = () => {
    setSearchInput('')
    setDebouncedSearch('')
    setBatchFilter('')
    setLanguageFilter('')
    setCategoryFilter('')
    setOffset(0)
  }

  return (
    <div className="mx-auto max-w-7xl space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h2 className="text-2xl font-bold text-slate-950">
            Extracted Indicators &amp; Complaints
          </h2>
          <p className="mt-1 text-base text-slate-700">
            Inspect ingested complaints, inline highlighted URLs, UPI IDs,
            social handles, phones, and extraction confidence scores.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <button
            type="button"
            onClick={() => loadComplaints()}
            disabled={listLoading}
            className="inline-flex items-center gap-2 rounded-lg border border-slate-400 bg-white px-4 py-2 text-base font-semibold text-slate-900 transition hover:bg-slate-100 disabled:opacity-60"
          >
            <RefreshCw
              className={`h-4 w-4 ${listLoading ? 'animate-spin' : ''}`}
              aria-hidden="true"
            />
            <span>Refresh</span>
          </button>

          {canUpload && onGoToUpload && (
            <button
              type="button"
              onClick={onGoToUpload}
              className="inline-flex items-center gap-2 rounded-lg bg-indigo-800 px-4 py-2 text-base font-semibold text-white transition hover:bg-indigo-900"
            >
              <Upload className="h-4 w-4" aria-hidden="true" />
              <span>Upload File</span>
            </button>
          )}
        </div>
      </div>

      {/* Filter Bar */}
      <section
        aria-label="Complaint filters"
        className="rounded-xl border border-slate-300 bg-white p-4 shadow-sm"
      >
        <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-5">
          <div className="xl:col-span-2">
            <label htmlFor="indicator-search" className="sr-only">
              Search complaints or indicators
            </label>
            <div className="relative">
              <Search
                className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500"
                aria-hidden="true"
              />
              <input
                id="indicator-search"
                type="search"
                value={searchInput}
                onChange={(e) => setSearchInput(e.target.value)}
                placeholder="Search complaint ID, text, URL, UPI, phone..."
                className="w-full rounded-lg border border-slate-300 bg-white py-2.5 pl-9 pr-3 text-sm font-medium text-slate-900 placeholder:text-slate-500 focus:border-indigo-700 focus:outline-none"
              />
            </div>
          </div>

          <div>
            <label htmlFor="filter-batch" className="sr-only">
              Filter by upload batch
            </label>
            <select
              id="filter-batch"
              value={batchFilter}
              onChange={(e) => {
                setBatchFilter(e.target.value)
                setOffset(0)
              }}
              className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2.5 text-sm font-medium text-slate-900 focus:border-indigo-700 focus:outline-none"
            >
              <option value="">All Batches</option>
              {listData.batches.map((b) => (
                <option key={b} value={b}>
                  Batch: {b}
                </option>
              ))}
            </select>
          </div>

          <div>
            <label htmlFor="filter-language" className="sr-only">
              Filter by language
            </label>
            <select
              id="filter-language"
              value={languageFilter}
              onChange={(e) => {
                setLanguageFilter(e.target.value)
                setOffset(0)
              }}
              className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2.5 text-sm font-medium text-slate-900 focus:border-indigo-700 focus:outline-none"
            >
              <option value="">All Languages</option>
              {listData.languages.map((lang) => (
                <option key={lang} value={lang}>
                  {lang}
                </option>
              ))}
            </select>
          </div>

          <div className="flex gap-2">
            <div className="flex-1">
              <label htmlFor="filter-category" className="sr-only">
                Filter by category
              </label>
              <select
                id="filter-category"
                value={categoryFilter}
                onChange={(e) => {
                  setCategoryFilter(e.target.value)
                  setOffset(0)
                }}
                className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2.5 text-sm font-medium text-slate-900 focus:border-indigo-700 focus:outline-none"
              >
                <option value="">All Categories</option>
                {listData.categories.map((cat) => (
                  <option key={cat} value={cat}>
                    {cat}
                  </option>
                ))}
              </select>
            </div>
            {hasFilters && (
              <button
                type="button"
                onClick={handleResetFilters}
                title="Clear all filters"
                className="inline-flex items-center gap-1 rounded-lg border border-slate-300 bg-slate-100 px-3 py-2 text-sm font-semibold text-slate-800 hover:bg-slate-200"
              >
                <Filter className="h-4 w-4" aria-hidden="true" />
                <span>Clear</span>
              </button>
            )}
          </div>
        </div>
      </section>

      {listError && (
        <div
          className="flex items-start gap-3 rounded-xl border border-red-300 bg-red-50 p-4 text-base text-red-900"
          role="alert"
        >
          <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0" aria-hidden="true" />
          <p>{listError}</p>
        </div>
      )}

      {!listLoading && listData.items.length === 0 ? (
        <div className="rounded-xl border border-slate-300 bg-white p-10 text-center shadow-sm">
          <div className="mx-auto flex h-14 w-14 items-center justify-center rounded-full bg-indigo-50 text-indigo-800">
            <Inbox className="h-7 w-7" aria-hidden="true" />
          </div>
          <h3 className="mt-4 text-xl font-bold text-slate-950">
            {hasFilters
              ? 'No complaints match your current filters'
              : 'No ingested complaints yet'}
          </h3>
          <p className="mx-auto mt-2 max-w-xl text-base text-slate-700">
            {hasFilters
              ? 'Try clearing your search query or selecting a different batch, language, or category.'
              : 'Upload an XLSX or CSV complaint file in the Upload tab to extract URLs, domains, UPI IDs, social handles, and phone numbers.'}
          </p>
          <div className="mt-5 flex justify-center gap-3">
            {hasFilters ? (
              <button
                type="button"
                onClick={handleResetFilters}
                className="rounded-lg border border-slate-400 bg-white px-4 py-2.5 text-base font-semibold text-slate-900 hover:bg-slate-100"
              >
                Reset Filters
              </button>
            ) : (
              canUpload &&
              onGoToUpload && (
                <button
                  type="button"
                  onClick={onGoToUpload}
                  className="inline-flex items-center gap-2 rounded-lg bg-indigo-800 px-5 py-2.5 text-base font-semibold text-white hover:bg-indigo-900"
                >
                  <Upload className="h-5 w-5" aria-hidden="true" />
                  <span>Go to Upload</span>
                </button>
              )
            )}
          </div>
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
          {/* Left column: Complaints list */}
          <section
            aria-label="Complaint list"
            className="flex flex-col overflow-hidden rounded-xl border border-slate-300 bg-white shadow-sm lg:col-span-5"
          >
            <div className="flex items-center justify-between border-b border-slate-200 bg-slate-50 px-4 py-3">
              <h3 className="text-base font-bold text-slate-900">
                Complaints ({listData.total})
              </h3>
              <span className="text-xs font-semibold text-slate-600">
                {listData.total > 0
                  ? `${offset + 1}–${Math.min(offset + listData.items.length, listData.total)} of ${listData.total}`
                  : '0'}
              </span>
            </div>

            {listLoading ? (
              <div className="flex items-center justify-center gap-2 p-8 text-base font-medium text-slate-700">
                <Loader2 className="h-5 w-5 animate-spin text-indigo-800" aria-hidden="true" />
                <span>Loading complaints...</span>
              </div>
            ) : (
              <ul className="max-h-[680px] divide-y divide-slate-200 overflow-y-auto">
                {listData.items.map((item) => {
                  const isSelected = item.id === selectedId
                  return (
                    <li key={item.id}>
                      <button
                        type="button"
                        onClick={() => setSelectedId(item.id)}
                        className={`w-full px-4 py-3.5 text-left transition ${
                          isSelected
                            ? 'border-l-4 border-indigo-800 bg-indigo-50/80'
                            : 'hover:bg-slate-50'
                        }`}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-mono text-sm font-bold text-slate-950">
                            {item.complaint_id}
                          </span>
                          <span className="inline-flex items-center gap-1 rounded-full border border-indigo-300 bg-indigo-100 px-2.5 py-0.5 text-xs font-bold text-indigo-950">
                            <FileSearch className="h-3 w-3" aria-hidden="true" />
                            <span>
                              {item.indicator_count}{' '}
                              {item.indicator_count === 1 ? 'indicator' : 'indicators'}
                            </span>
                          </span>
                        </div>

                        <div className="mt-1.5 flex flex-wrap items-center gap-1.5 text-xs font-semibold">
                          {item.category && (
                            <span className="rounded bg-slate-200 px-2 py-0.5 text-slate-900">
                              {item.category}
                            </span>
                          )}
                          {item.language && (
                            <span className="rounded bg-emerald-100 px-2 py-0.5 text-emerald-950">
                              {item.language}
                            </span>
                          )}
                          {item.amount !== null && item.amount !== undefined && (
                            <span className="rounded bg-amber-100 px-2 py-0.5 text-amber-950">
                              {formatAmount(item.amount)}
                            </span>
                          )}
                        </div>

                        <p className="mt-2 line-clamp-2 text-sm text-slate-700">
                          {item.raw_text_preview}
                        </p>
                      </button>
                    </li>
                  )
                })}
              </ul>
            )}

            {listData.total > PAGE_SIZE && (
              <div className="flex items-center justify-between border-t border-slate-200 bg-slate-50 px-4 py-2.5">
                <button
                  type="button"
                  disabled={offset === 0 || listLoading}
                  onClick={() => setOffset((prev) => Math.max(0, prev - PAGE_SIZE))}
                  className="inline-flex items-center gap-1 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm font-semibold text-slate-800 hover:bg-slate-100 disabled:opacity-50"
                >
                  <ChevronLeft className="h-4 w-4" aria-hidden="true" />
                  <span>Prev</span>
                </button>
                <button
                  type="button"
                  disabled={offset + PAGE_SIZE >= listData.total || listLoading}
                  onClick={() => setOffset((prev) => prev + PAGE_SIZE)}
                  className="inline-flex items-center gap-1 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm font-semibold text-slate-800 hover:bg-slate-100 disabled:opacity-50"
                >
                  <span>Next</span>
                  <ChevronRight className="h-4 w-4" aria-hidden="true" />
                </button>
              </div>
            )}
          </section>

          {/* Right column: Selected complaint detail & highlighted indicators */}
          <section
            aria-label="Complaint details and indicators"
            className="space-y-6 lg:col-span-7"
          >
            {detailLoading ? (
              <div className="flex items-center justify-center gap-3 rounded-xl border border-slate-300 bg-white p-12 text-base font-medium text-slate-700 shadow-sm">
                <Loader2 className="h-5 w-5 animate-spin text-indigo-800" aria-hidden="true" />
                <span>Loading complaint text and indicators...</span>
              </div>
            ) : detailError ? (
              <div
                className="flex items-start gap-3 rounded-xl border border-red-300 bg-red-50 p-5 text-base text-red-900"
                role="alert"
              >
                <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0" aria-hidden="true" />
                <p>{detailError}</p>
              </div>
            ) : detail ? (
              <>
                {/* Complaint header & metadata */}
                <div className="rounded-xl border border-slate-300 bg-white p-6 shadow-sm">
                  <div className="flex flex-wrap items-start justify-between gap-3 border-b border-slate-200 pb-4">
                    <div>
                      <p className="text-xs font-bold uppercase tracking-wider text-indigo-800">
                        Complaint Detail
                      </p>
                      <h3 className="mt-0.5 font-mono text-xl font-bold text-slate-950">
                        {detail.complaint_id}
                      </h3>
                      <p className="mt-1 text-sm text-slate-600">
                        Batch: <code>{detail.upload_batch || '—'}</code> &middot; Ingested:{' '}
                        {formatTimestamp(detail.created_at)}
                      </p>
                    </div>

                    <div className="text-right">
                      <p className="text-xs font-semibold uppercase text-slate-600">
                        Amount Lost
                      </p>
                      <p className="text-xl font-bold text-slate-950">
                        {formatAmount(detail.amount)}
                      </p>
                    </div>
                  </div>

                  {/* Indicator type summary chips */}
                  {indicatorSummaryByType.length > 0 && (
                    <div className="mt-4 flex flex-wrap gap-2">
                      {indicatorSummaryByType.map(([type, count]) => {
                        const meta = getIndicatorMeta(type)
                        const Icon = meta.icon
                        return (
                          <span
                            key={type}
                            className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 text-xs font-bold ${meta.badgeClass}`}
                          >
                            <Icon className="h-3.5 w-3.5" aria-hidden="true" />
                            <span>
                              {meta.label}: {count}
                            </span>
                          </span>
                        )
                      })}
                    </div>
                  )}

                  {/* Raw complaint text with inline highlights */}
                  <div className="mt-5">
                    <h4 className="text-sm font-bold uppercase tracking-wider text-slate-700">
                      Crime Additional Information (Highlighted Indicators)
                    </h4>
                    <div className="mt-2 rounded-lg border border-slate-200 bg-slate-50 p-4 text-base leading-relaxed text-slate-950">
                      <HighlightedText
                        text={detail.raw_text}
                        indicators={detail.indicators}
                      />
                    </div>
                  </div>

                  {/* Suspect detail fields with inline highlights */}
                  {suspectDetailEntries.length > 0 && (
                    <div className="mt-5">
                      <h4 className="text-sm font-bold uppercase tracking-wider text-slate-700">
                        Suspect &amp; Case Fields
                      </h4>
                      <dl className="mt-2 grid grid-cols-1 gap-3 sm:grid-cols-2">
                        {suspectDetailEntries.map(([key, val]) => {
                          const label = key.startsWith('extra:')
                            ? key.slice(6)
                            : SUSPECT_FIELD_LABELS[key] ||
                              key.replace(/_/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase())
                          return (
                            <div
                              key={key}
                              className="rounded-lg border border-slate-200 bg-slate-50 px-3.5 py-2.5"
                            >
                              <dt className="text-xs font-bold uppercase text-slate-600">
                                {label}
                              </dt>
                              <dd className="mt-1 break-words text-sm font-medium text-slate-900">
                                <HighlightedText
                                  text={String(val)}
                                  indicators={detail.indicators}
                                />
                              </dd>
                            </div>
                          )
                        })}
                      </dl>
                    </div>
                  )}
                </div>

                {/* Extracted Indicators Table */}
                <div className="overflow-hidden rounded-xl border border-slate-300 bg-white shadow-sm">
                  <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 bg-slate-50 px-5 py-3.5">
                    <div>
                      <h4 className="text-base font-bold text-slate-950">
                        Extracted Indicators ({detail.indicators?.length ?? 0})
                      </h4>
                      <span className="text-xs font-semibold text-slate-600">
                        Correlated against local threat intel &amp; prior complaints
                      </span>
                    </div>

                    {canRunCorrelation && (
                      <button
                        type="button"
                        onClick={handleRerunCorrelation}
                        disabled={correlating}
                        className="inline-flex items-center gap-1.5 rounded-lg border border-indigo-300 bg-white px-3 py-1.5 text-xs font-bold text-indigo-900 transition hover:bg-indigo-50 disabled:opacity-60"
                      >
                        <RefreshCw
                          className={`h-3.5 w-3.5 ${correlating ? 'animate-spin' : ''}`}
                          aria-hidden="true"
                        />
                        <span>
                          {correlating ? 'Re-running...' : 'Re-run Correlation'}
                        </span>
                      </button>
                    )}
                  </div>

                  {correlationMessage && (
                    <div
                      className="flex items-center gap-2 border-b border-emerald-200 bg-emerald-50 px-5 py-2.5 text-xs font-semibold text-emerald-950"
                      role="status"
                    >
                      <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-700" aria-hidden="true" />
                      <span>{correlationMessage}</span>
                    </div>
                  )}

                  {correlationError && (
                    <div
                      className="flex items-center gap-2 border-b border-red-200 bg-red-50 px-5 py-2.5 text-xs font-semibold text-red-900"
                      role="alert"
                    >
                      <AlertTriangle className="h-4 w-4 shrink-0 text-red-700" aria-hidden="true" />
                      <span>{correlationError}</span>
                    </div>
                  )}

                  {!detail.indicators || detail.indicators.length === 0 ? (
                    <div className="p-6 text-center text-sm text-slate-700">
                      No indicators were extracted from this complaint.
                    </div>
                  ) : (
                    <div className="overflow-x-auto">
                      <table className="min-w-full divide-y divide-slate-200 text-left text-sm">
                        <thead className="bg-slate-50 text-xs font-bold uppercase tracking-wider text-slate-700">
                          <tr>
                            <th scope="col" className="px-4 py-3">
                              Type
                            </th>
                            <th scope="col" className="px-4 py-3">
                              Normalized Value
                            </th>
                            <th scope="col" className="px-4 py-3">
                              Correlation &amp; History
                            </th>
                            <th scope="col" className="px-4 py-3">
                              Method
                            </th>
                            <th scope="col" className="px-4 py-3">
                              Confidence
                            </th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-200 bg-white">
                          {detail.indicators.map((ind) => {
                            const meta = getIndicatorMeta(ind.type)
                            const Icon = meta.icon
                            const pct = Math.round((ind.confidence ?? 0) * 100)
                            const isLlm =
                              (ind.extraction_method || '').toLowerCase() === 'llm'
                            const needsReview = Boolean(ind.needs_review)
                            const statusMeta = getCorrelationStatusMeta(
                              ind.correlation_status,
                            )
                            const StatusIcon = statusMeta?.icon
                            const earlierCount =
                              typeof ind.earlier_complaints_count === 'number'
                                ? ind.earlier_complaints_count
                                : 0
                            const laterCount =
                              typeof ind.later_complaints_count === 'number'
                                ? ind.later_complaints_count
                                : 0
                            const repeatNote =
                              ind.repeat_note ||
                              ind.repeat_reason ||
                              formatHistoryNote(earlierCount, laterCount)
                            const hasRepeat = Boolean(repeatNote)
                            const showSeparateRepeatText =
                              hasRepeat &&
                              repeatNote !== ind.correlation_reason

                            return (
                              <tr key={ind.id} className="align-top hover:bg-slate-50">
                                <td className="px-4 py-3">
                                  <div className="flex flex-wrap items-center gap-1.5">
                                    <span
                                      className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-0.5 text-xs font-bold ${meta.badgeClass}`}
                                    >
                                      <Icon className="h-3.5 w-3.5" aria-hidden="true" />
                                      <span>{meta.label}</span>
                                    </span>
                                    {needsReview && (
                                      <span
                                        title={ind.review_reason || 'Needs officer review'}
                                        className="inline-flex items-center gap-1 rounded-md border border-amber-400 bg-amber-50 px-2 py-0.5 text-[11px] font-bold text-amber-950"
                                      >
                                        <AlertTriangle className="h-3 w-3 shrink-0" aria-hidden="true" />
                                        <span>Needs officer review</span>
                                      </span>
                                    )}
                                  </div>
                                  {needsReview && ind.review_reason && (
                                    <p className="mt-1 text-xs text-amber-900">
                                      {ind.review_reason}
                                    </p>
                                  )}
                                </td>
                                <td className="break-all px-4 py-3 font-mono text-xs font-semibold text-slate-950">
                                  {ind.value}
                                </td>
                                <td className="px-4 py-3">
                                  {statusMeta || hasRepeat || ind.correlation_reason ? (
                                    <div className="space-y-1">
                                      <div className="flex flex-wrap items-center gap-1.5">
                                        {statusMeta && (
                                          <span
                                            title={
                                              ind.correlation_rule
                                                ? `Rule: ${ind.correlation_rule}`
                                                : undefined
                                            }
                                            className={`inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-xs font-bold ${statusMeta.badgeClass}`}
                                          >
                                            <StatusIcon
                                              className="h-3.5 w-3.5 shrink-0"
                                              aria-hidden="true"
                                            />
                                            <span>{translateStatus(lang, statusMeta.label)}</span>
                                          </span>
                                        )}
                                        {showSeparateRepeatText && (
                                          <span className="inline-flex items-center gap-1 rounded-md border border-sky-300 bg-sky-50 px-2 py-0.5 text-[11px] font-bold text-sky-950">
                                            <Repeat
                                              className="h-3 w-3 shrink-0"
                                              aria-hidden="true"
                                            />
                                            <span>{repeatNote}</span>
                                          </span>
                                        )}
                                      </div>
                                      {ind.correlation_reason && (
                                        <p className="text-xs font-medium text-slate-700">
                                          {ind.correlation_reason}
                                        </p>
                                      )}
                                      {ind.correlation_rule && (
                                        <p className="font-mono text-[10px] text-slate-500">
                                          Rule: {ind.correlation_rule}
                                        </p>
                                      )}
                                    </div>
                                  ) : (
                                    <span className="text-xs text-slate-400">—</span>
                                  )}
                                </td>
                                <td className="whitespace-nowrap px-4 py-3">
                                  <span
                                    className={`inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-xs font-bold ${
                                      isLlm
                                        ? 'border-purple-300 bg-purple-50 text-purple-950'
                                        : 'border-slate-300 bg-slate-100 text-slate-900'
                                    }`}
                                  >
                                    {isLlm ? (
                                      <Sparkles className="h-3 w-3" aria-hidden="true" />
                                    ) : (
                                      <Cpu className="h-3 w-3" aria-hidden="true" />
                                    )}
                                    <span>{isLlm ? 'llm' : 'regex'}</span>
                                  </span>
                                </td>
                                <td className="whitespace-nowrap px-4 py-3">
                                  <div className="flex items-center gap-2">
                                    <div className="h-2 w-16 overflow-hidden rounded-full bg-slate-200">
                                      <div
                                        className={`h-full ${
                                          pct >= 85
                                            ? 'bg-emerald-600'
                                            : pct >= 60
                                              ? 'bg-amber-500'
                                              : 'bg-rose-500'
                                        }`}
                                        style={{ width: `${Math.min(100, Math.max(0, pct))}%` }}
                                      />
                                    </div>
                                    <span className="font-mono text-xs font-bold text-slate-900">
                                      {pct}%
                                    </span>
                                  </div>
                                </td>
                              </tr>
                            )
                          })}
                        </tbody>
                      </table>
                    </div>
                  )}

                  {detail.indicators?.some((i) => Boolean(i.needs_review)) && (
                    <div className="flex items-center gap-2 border-t border-slate-200 bg-amber-50/80 px-5 py-2.5 text-xs font-semibold text-amber-950">
                      <AlertTriangle className="h-4 w-4 shrink-0 text-amber-700" aria-hidden="true" />
                      <span>
                        Some indicators are flagged &ldquo;Needs officer review&rdquo; (for example, bare @handles whose platform was not stated) and must be verified before issuing takedown notices.
                      </span>
                    </div>
                  )}

                  {detail.indicators?.some(
                    (i) => (i.extraction_method || '').toLowerCase() === 'llm',
                  ) && (
                    <div className="flex items-center gap-2 border-t border-slate-200 bg-purple-50/70 px-5 py-2.5 text-xs font-semibold text-purple-950">
                      <Bot className="h-4 w-4 shrink-0 text-purple-800" aria-hidden="true" />
                      <span>
                        Some indicators were extracted by the local Ollama LLM and verified against complaint text. Recommendation only — officer verification is mandatory.
                      </span>
                    </div>
                  )}
                </div>

                {/* Similar Domains & Related Infrastructure Panel */}
                {(similarDomainMatches.length > 0 || hasDomainOrUrlIndicators) && (
                  <section
                    aria-label="Similar domains"
                    className="overflow-hidden rounded-xl border border-slate-300 bg-white shadow-sm"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 bg-slate-50 px-5 py-3.5">
                      <div className="flex items-center gap-2">
                        <Globe className="h-4 w-4 text-indigo-800" aria-hidden="true" />
                        <h4 className="text-base font-bold text-slate-950">
                          Similar domains ({similarDomainMatches.length})
                        </h4>
                      </div>
                      <span className="text-xs font-semibold text-slate-600">
                        Look-alike, TLD, typo &amp; related infrastructure checks
                      </span>
                    </div>

                    {similarDomainMatches.length === 0 ? (
                      <div className="px-5 py-4 text-sm text-slate-700">
                        No look-alike, TLD variant, typographical variant, or
                        related-infrastructure domain matches were detected
                        against protected brands or local threat intelligence.
                      </div>
                    ) : (
                      <ul className="divide-y divide-slate-200">
                        {similarDomainMatches.map((match, idx) => {
                          const matchMeta = getMatchTypeMeta(match.match_type)
                          return (
                            <li
                              key={`${match.domain}-${match.match_type}-${idx}`}
                              className="px-5 py-3.5 hover:bg-slate-50"
                            >
                              <div className="flex flex-wrap items-center justify-between gap-2">
                                <div className="flex flex-wrap items-center gap-2">
                                  <span className="font-mono text-sm font-bold text-slate-950">
                                    {match.domain}
                                  </span>
                                  <span
                                    className={`inline-flex items-center rounded-md border px-2 py-0.5 text-xs font-bold ${matchMeta.badgeClass}`}
                                  >
                                    {matchMeta.label}
                                  </span>
                                  {match.indicatorValue &&
                                    match.indicatorValue !== match.domain && (
                                      <span className="rounded border border-slate-200 bg-slate-50 px-2 py-0.5 text-xs font-semibold text-slate-700">
                                        Indicator: <code>{match.indicatorValue}</code>
                                      </span>
                                    )}
                                  {match.target && (
                                    <span className="rounded border border-slate-200 bg-slate-100 px-2 py-0.5 text-xs font-semibold text-slate-800">
                                      Target: <code>{match.target}</code>
                                    </span>
                                  )}
                                  {match.source && (
                                    <span className="rounded border border-indigo-200 bg-indigo-50 px-2 py-0.5 text-[11px] font-semibold text-indigo-900">
                                      Source: {match.source}
                                    </span>
                                  )}
                                </div>

                                <div className="flex flex-wrap items-center gap-2 text-xs text-slate-600">
                                  {typeof match.similarity === 'number' && (
                                    <span className="font-mono font-semibold text-slate-800">
                                      Similarity: {Math.round(match.similarity)}%
                                    </span>
                                  )}
                                  {match.fuzzer && (
                                    <span className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[11px] text-slate-700">
                                      {match.fuzzer}
                                    </span>
                                  )}
                                </div>
                              </div>

                              {match.reason && (
                                <p className="mt-1.5 text-xs font-medium text-slate-800">
                                  {match.reason}
                                </p>
                              )}
                            </li>
                          )
                        })}
                      </ul>
                    )}
                  </section>
                )}

                {/* Phase 4 Website Inspection & Evidence Vault */}
                <WebsiteInspectionPanel
                  complaintPk={detail.id}
                  indicators={detail.indicators}
                  token={token}
                  user={user}
                  onSessionExpired={onSessionExpired}
                  onScanComplete={() => setRiskRefreshCounter((c) => c + 1)}
                />

                {/* Phase 5 Domain Intelligence & Blacklist Cards */}
                <DomainIntelBlacklistPanel
                  complaintPk={detail.id}
                  indicators={detail.indicators}
                  token={token}
                  user={user}
                  onSessionExpired={onSessionExpired}
                />

                {/* Phase 6 Risk Score, Why This Score?, Payment Card & Phase 7 Officer Review */}
                <RiskAndPaymentPanel
                  complaintPk={detail.id}
                  selectedScanId={detail.id === initialComplaintPk ? preferredScanId : null}
                  refreshSignal={riskRefreshCounter}
                  token={token}
                  user={user}
                  lang={lang}
                  onSessionExpired={onSessionExpired}
                  onReviewSaved={onReviewSaved}
                />
              </>
            ) : null}
          </section>
        </div>
      )}
    </div>
  )
}
