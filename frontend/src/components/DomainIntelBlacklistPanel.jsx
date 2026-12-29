import { useCallback, useEffect, useMemo, useState } from 'react'
import {
  AlertOctagon,
  AlertTriangle,
  Ban,
  CheckCircle2,
  Clock,
  Eye,
  Globe,
  HelpCircle,
  Info,
  Loader2,
  Lock,
  RefreshCw,
  Server,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react'
import { apiRequest } from '../api/client'

function extractHost(ind) {
  const raw = String(ind?.value || '').trim().toLowerCase()
  if (!raw) return ''
  const t = String(ind?.type || '').toLowerCase()
  if (t === 'domain') {
    return raw.replace(/^www\./, '').replace(/\.+$/, '')
  }
  if (t === 'url') {
    try {
      const parsed = new URL(raw.includes('://') ? raw : `https://${raw}`)
      return parsed.hostname.toLowerCase().replace(/^www\./, '').replace(/\.+$/, '')
    } catch {
      return ''
    }
  }
  return ''
}

function formatUtcDateTime(isoVal) {
  if (!isoVal) return '—'
  const dt = new Date(isoVal)
  if (Number.isNaN(dt.getTime())) return String(isoVal)
  return dt.toISOString().replace('T', ' ').replace(/\.\d{3}Z$/, ' UTC')
}

function formatUtcDate(isoVal) {
  if (!isoVal) return '—'
  const dt = new Date(isoVal)
  if (Number.isNaN(dt.getTime())) return String(isoVal)
  return dt.toISOString().slice(0, 10)
}

const BLACKLIST_STATUS_META = {
  'Confirmed Blacklisted': {
    badgeClass: 'border-rose-400 bg-rose-50 text-rose-950',
    icon: Ban,
  },
  Reported: {
    badgeClass: 'border-orange-400 bg-orange-50 text-orange-950',
    icon: AlertOctagon,
  },
  Suspected: {
    badgeClass: 'border-amber-400 bg-amber-50 text-amber-950',
    icon: Eye,
  },
  'Not Found': {
    badgeClass: 'border-emerald-400 bg-emerald-50 text-emerald-950',
    icon: ShieldCheck,
  },
  Unknown: {
    badgeClass: 'border-slate-300 bg-slate-100 text-slate-900',
    icon: HelpCircle,
  },
}

function getBlacklistMeta(status) {
  return (
    BLACKLIST_STATUS_META[status] || {
      badgeClass: 'border-slate-300 bg-slate-100 text-slate-900',
      icon: Info,
    }
  )
}

/**
 * Phase 5 Domain Intelligence & Blacklist cards rendered in the Indicators case view.
 */
export default function DomainIntelBlacklistPanel({
  complaintPk,
  indicators,
  token,
  user,
  onSessionExpired,
}) {
  const roleKey = (user?.role || 'viewer').toLowerCase()
  const canLookup = roleKey === 'admin' || roleKey === 'officer'

  const domains = useMemo(() => {
    const out = []
    const seen = new Set()
    for (const ind of indicators || []) {
      const host = extractHost(ind)
      if (host && host.includes('.') && !seen.has(host)) {
        seen.add(host)
        out.push(host)
      }
    }
    return out
  }, [indicators])

  const [selectedDomain, setSelectedDomain] = useState('')
  const [bundle, setBundle] = useState(null)
  const [loading, setLoading] = useState(false)
  const [runningLookup, setRunningLookup] = useState(false)
  const [errorMsg, setErrorMsg] = useState('')

  useEffect(() => {
    setErrorMsg('')
    setBundle(null)
    if (domains.length > 0) {
      setSelectedDomain((prev) => (prev && domains.includes(prev) ? prev : domains[0]))
    } else {
      setSelectedDomain('')
    }
  }, [domains])

  const loadDomainBundle = useCallback(
    async (dom, signal) => {
      if (!dom) {
        setBundle(null)
        return
      }
      setLoading(true)
      setErrorMsg('')
      try {
        const query = complaintPk
          ? `?complaint_id=${encodeURIComponent(complaintPk)}`
          : ''
        const data = await apiRequest(
          `/api/domain-intel/${encodeURIComponent(dom)}${query}`,
          {
            method: 'GET',
            token,
            onUnauthorized: onSessionExpired,
            signal,
          },
        )
        setBundle(data)
      } catch (err) {
        if (err?.name === 'AbortError' || err?.status === 401) return
        setErrorMsg(err?.data?.detail || err?.message || 'Failed to load domain intelligence.')
      } finally {
        setLoading(false)
      }
    },
    [complaintPk, token, onSessionExpired],
  )

  useEffect(() => {
    if (!selectedDomain) return
    const controller = new AbortController()
    loadDomainBundle(selectedDomain, controller.signal)
    return () => controller.abort()
  }, [selectedDomain, loadDomainBundle])

  const handleRunLookup = async () => {
    if (!canLookup || !selectedDomain || runningLookup) return
    setRunningLookup(true)
    setErrorMsg('')
    try {
      const data = await apiRequest('/api/domain-intel/lookup', {
        method: 'POST',
        token,
        body: { domain: selectedDomain, complaint_id: complaintPk || null },
        onUnauthorized: onSessionExpired,
      })
      setBundle(data)
    } catch (err) {
      if (err?.status === 401) return
      setErrorMsg(err?.data?.detail || err?.message || 'Domain intelligence lookup failed.')
    } finally {
      setRunningLookup(false)
    }
  }

  if (domains.length === 0) {
    return null
  }

  const snap = bundle?.latest_snapshot || null
  const history = Array.isArray(bundle?.history) ? bundle.history : []
  const bl = bundle?.blacklist || null
  const blMeta = getBlacklistMeta(bl?.status)
  const BlIcon = blMeta.icon

  return (
    <div className="space-y-5">
      {/* Domain Selector Header */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-300 bg-white px-5 py-3.5 shadow-sm">
        <div className="flex flex-wrap items-center gap-2">
          <Server className="h-4 w-4 text-indigo-800" aria-hidden="true" />
          <span className="text-sm font-bold text-slate-950">
            Active Domain for Intelligence &amp; Blacklist:
          </span>
          <div className="flex flex-wrap gap-1.5">
            {domains.map((dom) => (
              <button
                key={dom}
                type="button"
                onClick={() => setSelectedDomain(dom)}
                className={`rounded-lg border px-2.5 py-1 font-mono text-xs font-bold transition ${
                  selectedDomain === dom
                    ? 'border-indigo-800 bg-indigo-800 text-white'
                    : 'border-slate-300 bg-slate-50 text-slate-900 hover:bg-slate-100'
                }`}
              >
                {dom}
              </button>
            ))}
          </div>
        </div>

        {canLookup && selectedDomain && (
          <button
            type="button"
            onClick={handleRunLookup}
            disabled={runningLookup}
            className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-800 px-3.5 py-1.5 text-xs font-bold text-white transition hover:bg-indigo-900 disabled:opacity-60"
          >
            {runningLookup ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
            ) : (
              <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
            )}
            <span>{runningLookup ? 'Looking up...' : snap ? 'Refresh Snapshot' : 'Lookup Domain'}</span>
          </button>
        )}
      </div>

      {errorMsg && (
        <div
          className="flex items-start gap-2 rounded-xl border border-red-300 bg-red-50 px-4 py-3 text-xs font-semibold text-red-900"
          role="alert"
        >
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-red-700" aria-hidden="true" />
          <span>{errorMsg}</span>
        </div>
      )}

      {/* Domain Intelligence Card */}
      <section
        aria-label="Domain intelligence"
        className="overflow-hidden rounded-xl border border-slate-300 bg-white shadow-sm"
      >
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 bg-slate-50 px-5 py-3.5">
          <div className="flex flex-wrap items-center gap-2">
            <Globe className="h-4 w-4 text-indigo-800" aria-hidden="true" />
            <h4 className="text-base font-bold text-slate-950">
              Domain intelligence
            </h4>
            {selectedDomain && (
              <span className="rounded border border-slate-300 bg-white px-2 py-0.5 font-mono text-xs font-bold text-slate-900">
                {selectedDomain}
              </span>
            )}
            {snap?.is_demo_data && (
              <span className="rounded border border-amber-400 bg-amber-100 px-2 py-0.5 text-xs font-extrabold text-amber-950">
                DEMO DATA
              </span>
            )}
          </div>
          <span className="text-xs font-semibold text-slate-600">
            RDAP / WHOIS · DNS · GeoLite2 ASN · SSL Certificate (Domain name only leaves machine)
          </span>
        </div>

        {loading && !bundle ? (
          <div className="flex items-center gap-2 px-5 py-6 text-xs font-semibold text-slate-600">
            <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
            <span>Loading domain intelligence...</span>
          </div>
        ) : !snap ? (
          <div className="px-5 py-5 text-sm text-slate-700">
            No domain intelligence snapshot has been recorded for{' '}
            <code className="font-bold">{selectedDomain}</code> yet.
            {canLookup ? (
              <> Click <strong>Lookup Domain</strong> above to collect RDAP/WHOIS, DNS, GeoLite2 ASN, and SSL data.</>
            ) : (
              <> (Officer or Admin role required to run lookups.)</>
            )}
          </div>
        ) : (
          <div className="space-y-4 p-5">
            {snap.lookup_error && (
              <div
                className="flex items-start gap-2 rounded-lg border border-amber-300 bg-amber-50 px-3.5 py-2.5 text-xs font-semibold text-amber-950"
                role="status"
              >
                <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-700" aria-hidden="true" />
                <span>
                  Status: <span className="font-mono">{snap.lookup_status}</span> — {snap.lookup_error}
                </span>
              </div>
            )}

            <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
              {/* Registration & Ownership */}
              <div className="rounded-lg border border-slate-200 bg-slate-50 p-4">
                <h5 className="text-xs font-bold uppercase tracking-wider text-slate-600">
                  Registration &amp; Ownership
                </h5>
                <dl className="mt-2.5 space-y-1.5 text-xs">
                  <div className="flex justify-between gap-3">
                    <dt className="font-semibold text-slate-600">Registrar:</dt>
                    <dd className="text-right font-medium text-slate-950">{snap.registrar || 'Unavailable'}</dd>
                  </div>
                  <div className="flex justify-between gap-3">
                    <dt className="font-semibold text-slate-600">Created:</dt>
                    <dd className="font-mono text-slate-950">{formatUtcDate(snap.created)}</dd>
                  </div>
                  <div className="flex justify-between gap-3">
                    <dt className="font-semibold text-slate-600">Expires:</dt>
                    <dd className="font-mono text-slate-950">{formatUtcDate(snap.expires)}</dd>
                  </div>
                  <div className="flex justify-between gap-3">
                    <dt className="font-semibold text-slate-600">Domain Age:</dt>
                    <dd className="font-mono font-bold text-slate-950">
                      {typeof snap.domain_age_days === 'number'
                        ? `${snap.domain_age_days} day${snap.domain_age_days === 1 ? '' : 's'}`
                        : 'Unavailable'}
                    </dd>
                  </div>
                  <div className="flex justify-between gap-3">
                    <dt className="font-semibold text-slate-600">Domain Status:</dt>
                    <dd className="text-right font-mono text-slate-900">{snap.domain_status || 'Unavailable'}</dd>
                  </div>
                  <div className="flex justify-between gap-3">
                    <dt className="font-semibold text-slate-600">Privacy Protected:</dt>
                    <dd className="font-semibold text-slate-900">
                      {snap.registration_details?.privacy_protected ? 'Yes' : 'No / Unknown'}
                    </dd>
                  </div>
                  <div className="flex justify-between gap-3">
                    <dt className="font-semibold text-slate-600">Abuse Email:</dt>
                    <dd className="break-all font-mono text-slate-900">{snap.abuse_email || 'Unavailable'}</dd>
                  </div>
                  <div className="flex justify-between gap-3">
                    <dt className="font-semibold text-slate-600">Legal Contact Email:</dt>
                    <dd className="break-all font-mono text-slate-900">{snap.legal_email || 'Unavailable'}</dd>
                  </div>
                </dl>
              </div>

              {/* Infrastructure, DNS, ASN & SSL */}
              <div className="rounded-lg border border-slate-200 bg-slate-50 p-4">
                <h5 className="text-xs font-bold uppercase tracking-wider text-slate-600">
                  Hosting, DNS, ASN &amp; SSL
                </h5>
                <dl className="mt-2.5 space-y-1.5 text-xs">
                  <div className="flex justify-between gap-3">
                    <dt className="font-semibold text-slate-600">Resolved IP:</dt>
                    <dd className="font-mono font-bold text-slate-950">{snap.ip || 'Unavailable'}</dd>
                  </div>
                  <div className="flex justify-between gap-3">
                    <dt className="font-semibold text-slate-600">ASN (GeoLite2):</dt>
                    <dd className="text-right font-mono text-slate-950">{snap.asn || 'ASN unavailable'}</dd>
                  </div>
                  <div className="flex justify-between gap-3">
                    <dt className="font-semibold text-slate-600">Hosting Org:</dt>
                    <dd className="text-right font-medium text-slate-950">{snap.hosting_org || 'Unavailable'}</dd>
                  </div>
                  <div className="flex justify-between gap-3">
                    <dt className="font-semibold text-slate-600">CDN / Proxy:</dt>
                    <dd className="text-right font-medium text-slate-950">{snap.cdn_proxy || 'None detected'}</dd>
                  </div>
                  <div className="flex justify-between gap-3">
                    <dt className="font-semibold text-slate-600">SSL Issuer:</dt>
                    <dd className="text-right font-medium text-slate-950">{snap.ssl_issuer || 'Unavailable'}</dd>
                  </div>
                  <div className="flex justify-between gap-3">
                    <dt className="font-semibold text-slate-600">SSL Validity:</dt>
                    <dd className="text-right font-mono text-slate-900">
                      {snap.ssl_valid_from || snap.ssl_valid_to
                        ? `${formatUtcDate(snap.ssl_valid_from)} -> ${formatUtcDate(snap.ssl_valid_to)}`
                        : 'Unavailable'}
                    </dd>
                  </div>
                  <div className="flex justify-between gap-3">
                    <dt className="font-semibold text-slate-600">SSL Valid Now:</dt>
                    <dd>
                      {snap.ssl_valid_now === true ? (
                        <span className="inline-flex items-center gap-1 rounded border border-emerald-300 bg-emerald-50 px-2 py-0.5 text-[11px] font-bold text-emerald-950">
                          <CheckCircle2 className="h-3 w-3" aria-hidden="true" /> Valid Now
                        </span>
                      ) : snap.ssl_valid_now === false ? (
                        <span className="inline-flex items-center gap-1 rounded border border-rose-300 bg-rose-50 px-2 py-0.5 text-[11px] font-bold text-rose-950">
                          <AlertTriangle className="h-3 w-3" aria-hidden="true" /> Invalid / Expired
                        </span>
                      ) : (
                        <span className="text-slate-500">Unavailable</span>
                      )}
                    </dd>
                  </div>
                </dl>
              </div>
            </div>

            {/* DNS Records, Nameservers, MX */}
            <div className="grid grid-cols-1 gap-3 rounded-lg border border-slate-200 bg-white p-3.5 text-xs md:grid-cols-3">
              <div>
                <p className="font-bold uppercase text-slate-500">Nameservers</p>
                <p className="mt-1 break-all font-mono text-slate-900">
                  {Array.isArray(snap.nameservers) && snap.nameservers.length > 0
                    ? snap.nameservers.join(', ')
                    : 'None'}
                </p>
              </div>
              <div>
                <p className="font-bold uppercase text-slate-500">MX Records</p>
                <p className="mt-1 break-all font-mono text-slate-900">
                  {Array.isArray(snap.mx) && snap.mx.length > 0 ? snap.mx.join(', ') : 'None'}
                </p>
              </div>
              <div>
                <p className="font-bold uppercase text-slate-500">DNS Records (A / AAAA / TXT / CNAME)</p>
                <p className="mt-1 break-all font-mono text-slate-900">
                  {Object.entries(snap.dns_records || {})
                    .filter(([, vals]) => Array.isArray(vals) && vals.length > 0)
                    .map(([k, vals]) => `${k}: ${vals.join(', ')}`)
                    .join(' | ') || 'None'}
                </p>
              </div>
            </div>

            {/* Snapshot History */}
            <div className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-200 pt-3 text-xs text-slate-600">
              <span className="inline-flex items-center gap-1.5 font-semibold">
                <Clock className="h-3.5 w-3.5" aria-hidden="true" />
                Latest snapshot: <span className="font-mono">{formatUtcDateTime(snap.checked_at)}</span>
              </span>
              <span className="font-semibold">
                Stored local snapshots for this domain: <strong>{history.length}</strong>
              </span>
            </div>
          </div>
        )}
      </section>

      {/* Blacklist Card */}
      <section
        aria-label="Blacklist"
        className="overflow-hidden rounded-xl border border-slate-300 bg-white shadow-sm"
      >
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 bg-slate-50 px-5 py-3.5">
          <div className="flex items-center gap-2">
            <ShieldAlert className="h-4 w-4 text-indigo-800" aria-hidden="true" />
            <h4 className="text-base font-bold text-slate-950">Blacklist</h4>
          </div>
          <span className="text-xs font-semibold text-slate-600">
            Evaluated via config/sources.yaml (local intel_entries first)
          </span>
        </div>

        {/* Mandatory legal disclaimer */}
        <div className="flex items-center gap-2 border-b border-amber-200 bg-amber-50 px-5 py-2.5 text-xs font-bold text-amber-950">
          <Lock className="h-4 w-4 shrink-0 text-amber-700" aria-hidden="true" />
          <span>
            {bl?.indicator_disclaimer ||
              'A match is an indicator, not proof of fraud. Officer verification is mandatory.'}
          </span>
        </div>

        {!bl ? (
          <div className="px-5 py-4 text-xs text-slate-600">
            Loading blacklist evaluation...
          </div>
        ) : (
          <div className="space-y-4 p-5">
            <div className="flex flex-wrap items-center gap-3">
              <span
                className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-1 text-sm font-extrabold ${blMeta.badgeClass}`}
              >
                <BlIcon className="h-4 w-4 shrink-0" aria-hidden="true" />
                <span>{bl.status}</span>
              </span>
              <span className="text-xs font-semibold text-slate-600">
                Checked: <span className="font-mono">{formatUtcDateTime(bl.checked_at)}</span>
              </span>
            </div>

            <dl className="grid grid-cols-1 gap-3 rounded-lg border border-slate-200 bg-slate-50 p-4 text-xs sm:grid-cols-2 lg:grid-cols-3">
              <div>
                <dt className="font-bold uppercase text-slate-500">Source</dt>
                <dd className="mt-0.5 font-semibold text-slate-950">{bl.source || '—'}</dd>
              </div>
              <div>
                <dt className="font-bold uppercase text-slate-500">Source Reliability</dt>
                <dd className="mt-0.5 font-semibold text-slate-950">{bl.source_reliability || '—'}</dd>
              </div>
              <div>
                <dt className="font-bold uppercase text-slate-500">Previous Internal Complaints</dt>
                <dd className="mt-0.5 font-mono font-bold text-slate-950">
                  {bl.previous_internal_complaints ?? 0}
                </dd>
              </div>
              <div className="sm:col-span-2 lg:col-span-3">
                <dt className="font-bold uppercase text-slate-500">Reason / Category</dt>
                <dd className="mt-0.5 font-medium text-slate-900">{bl.reason || '—'}</dd>
              </div>
              <div className="sm:col-span-2">
                <dt className="font-bold uppercase text-slate-500">Previous Blocking / Takedown Action</dt>
                <dd className="mt-0.5 font-medium text-slate-900">{bl.previous_action || 'None recorded'}</dd>
              </div>
              <div>
                <dt className="font-bold uppercase text-slate-500">Related Blacklisted Indicators</dt>
                <dd className="mt-0.5 break-all font-mono text-slate-900">
                  {Array.isArray(bl.related_blacklisted_labeled) && bl.related_blacklisted_labeled.length > 0
                    ? bl.related_blacklisted_labeled.join(', ')
                    : (Array.isArray(bl.related_blacklisted_domains) && bl.related_blacklisted_domains.length > 0
                        ? bl.related_blacklisted_domains.join(', ')
                        : 'None')}
                </dd>
              </div>
            </dl>

            {Array.isArray(bl.sources_checked) && bl.sources_checked.length > 0 && (
              <div className="text-xs text-slate-700">
                <p className="font-bold uppercase text-slate-500">Configured Feeds (config/sources.yaml)</p>
                <ul className="mt-1.5 flex flex-wrap gap-2">
                  {bl.sources_checked.map((src) => (
                    <li
                      key={src.id}
                      className={`rounded border px-2.5 py-1 text-[11px] font-semibold ${
                        src.enabled
                          ? 'border-indigo-200 bg-indigo-50 text-indigo-950'
                          : 'border-slate-200 bg-slate-100 text-slate-600'
                      }`}
                    >
                      {src.name}: {src.status} ({src.detail})
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </div>
        )}
      </section>
    </div>
  )
}
