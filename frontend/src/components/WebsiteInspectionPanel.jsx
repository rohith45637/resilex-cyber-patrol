import { useCallback, useEffect, useMemo, useState } from 'react'
import {
  AlertTriangle,
  Camera,
  CheckCircle2,
  Clock,
  ExternalLink,
  FileCode2,
  Globe,
  Hash,
  Loader2,
  Lock,
  RefreshCw,
  ScanSearch,
  ServerCrash,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react'
import { apiRequest } from '../api/client'

const SCANNER_ERROR_STATUS = 'Scanner error'

function formatUtcTimestamp(isoValue) {
  if (!isoValue) return '—'
  const dt = new Date(isoValue)
  if (Number.isNaN(dt.getTime())) return String(isoValue)
  return dt.toISOString().replace('T', ' ').replace(/\.\d{3}Z$/, ' UTC')
}

function AuthenticatedEvidenceImage({
  scanId,
  evidenceId,
  token,
  alt,
  onSessionExpired,
}) {
  const [blobUrl, setBlobUrl] = useState('')
  const [loadError, setLoadError] = useState('')

  useEffect(() => {
    let active = true
    let createdUrl = ''
    setBlobUrl('')
    setLoadError('')

    async function fetchScreenshot() {
      try {
        const res = await fetch(
          `/api/scans/${scanId}/evidence/${evidenceId}/file`,
          {
            headers: {
              Authorization: `Bearer ${token}`,
            },
          },
        )
        if (res.status === 401) {
          onSessionExpired?.()
          return
        }
        if (!res.ok) {
          throw new Error(`HTTP ${res.status}`)
        }
        const blob = await res.blob()
        createdUrl = URL.createObjectURL(blob)
        if (active) {
          setBlobUrl(createdUrl)
        }
      } catch (err) {
        if (active) {
          setLoadError(err?.message || 'Unable to load screenshot')
        }
      }
    }

    fetchScreenshot()
    return () => {
      active = false
      if (createdUrl) {
        URL.revokeObjectURL(createdUrl)
      }
    }
  }, [scanId, evidenceId, token, onSessionExpired])

  if (loadError) {
    return (
      <div className="flex h-44 items-center justify-center rounded-lg border border-slate-300 bg-slate-100 p-4 text-xs font-medium text-slate-600">
        Screenshot unavailable ({loadError})
      </div>
    )
  }

  if (!blobUrl) {
    return (
      <div className="flex h-44 items-center justify-center gap-2 rounded-lg border border-slate-200 bg-slate-50 text-xs font-semibold text-slate-600">
        <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
        <span>Loading screenshot...</span>
      </div>
    )
  }

  return (
    <a
      href={blobUrl}
      target="_blank"
      rel="noreferrer"
      className="block overflow-hidden rounded-lg border border-slate-300 bg-slate-950"
      title="Open full-size captured screenshot"
    >
      <img
        src={blobUrl}
        alt={alt}
        className="max-h-64 w-full object-contain bg-white"
      />
    </a>
  )
}

/**
 * Phase 4 Website Inspection panel rendered inside the Indicators case view.
 * Provides one-click passive Docker-Playwright scans per URL, displays evidence
 * screenshots, SHA-256 hashes, detected elements, failure classifications, and
 * tamper verification.
 */
export default function WebsiteInspectionPanel({
  complaintPk,
  indicators,
  token,
  user,
  onSessionExpired,
  onScanComplete,
}) {
  const roleKey = (user?.role || 'viewer').toLowerCase()
  const canInspect = roleKey === 'admin' || roleKey === 'officer'

  const [scans, setScans] = useState([])
  const [websiteFailuresCount, setWebsiteFailuresCount] = useState(0)
  const [loading, setLoading] = useState(false)
  const [loadError, setLoadError] = useState('')
  const [scanningUrl, setScanningUrl] = useState('')
  const [scanError, setScanError] = useState('')
  const [verifyingScanId, setVerifyingScanId] = useState(null)
  const [verifyByScanId, setVerifyByScanId] = useState({})
  const [preflight, setPreflight] = useState(null)
  const [checkingDocker, setCheckingDocker] = useState(false)

  const scannableUrls = useMemo(() => {
    const items = []
    const seen = new Set()
    const list = Array.isArray(indicators) ? indicators : []

    for (const ind of list) {
      const indType = String(ind?.type || '').toLowerCase()
      if (indType !== 'url') continue
      const val = String(ind?.value || '').trim()
      if (!val || seen.has(val.toLowerCase())) continue
      seen.add(val.toLowerCase())
      items.push({ url: val, sourceType: 'url', id: ind.id })
    }

    // Also include bare domain indicators as https://<domain> if no URL shares that host
    const urlHosts = new Set(
      items.map((item) => {
        try {
          return new URL(item.url).hostname.toLowerCase().replace(/^www\./, '')
        } catch {
          return ''
        }
      }),
    )
    for (const ind of list) {
      const indType = String(ind?.type || '').toLowerCase()
      if (indType !== 'domain') continue
      const dom = String(ind?.value || '').trim().toLowerCase().replace(/^www\./, '')
      if (!dom || urlHosts.has(dom)) continue
      const candidateUrl = `https://${dom}`
      if (seen.has(candidateUrl)) continue
      seen.add(candidateUrl)
      items.push({ url: candidateUrl, sourceType: 'domain', id: ind.id })
    }

    return items
  }, [indicators])

  const loadScans = useCallback(
    async (signal) => {
      if (!complaintPk) {
        setScans([])
        return
      }
      setLoading(true)
      setLoadError('')
      try {
        const data = await apiRequest(
          `/api/scans?complaint_id=${encodeURIComponent(complaintPk)}&limit=50`,
          {
            method: 'GET',
            token,
            onUnauthorized: onSessionExpired,
            signal,
          },
        )
        setScans(Array.isArray(data?.items) ? data.items : [])
        setWebsiteFailuresCount(
          typeof data?.website_failures_count === 'number'
            ? data.website_failures_count
            : (Array.isArray(data?.items)
                ? data.items.filter(
                    (s) => s?.failure_reason && s.failure_reason !== SCANNER_ERROR_STATUS,
                  ).length
                : 0),
        )
      } catch (err) {
        if (err?.name === 'AbortError' || err?.status === 401) return
        setLoadError(err?.message || 'Failed to load website inspection records.')
      } finally {
        setLoading(false)
      }
    },
    [complaintPk, token, onSessionExpired],
  )

  const checkDockerPreflight = useCallback(
    async (signal) => {
      if (!token) return
      setCheckingDocker(true)
      try {
        const info = await apiRequest('/api/scans/preflight', {
          method: 'GET',
          token,
          onUnauthorized: onSessionExpired,
          signal,
        })
        setPreflight(info)
      } catch (err) {
        if (err?.name === 'AbortError' || err?.status === 401) return
        setPreflight({
          ready: false,
          status: 'error',
          message:
            err?.message ||
            'Unable to verify Docker scanner status. Ensure Docker Desktop is running.',
        })
      } finally {
        setCheckingDocker(false)
      }
    },
    [token, onSessionExpired],
  )

  useEffect(() => {
    const controller = new AbortController()
    checkDockerPreflight(controller.signal)
    return () => controller.abort()
  }, [checkDockerPreflight])

  useEffect(() => {
    setScanError('')
    setVerifyByScanId({})
    if (!complaintPk) {
      setScans([])
      setWebsiteFailuresCount(0)
      return
    }
    const controller = new AbortController()
    loadScans(controller.signal)
    return () => controller.abort()
  }, [complaintPk, loadScans])

  const latestScanByUrl = useMemo(() => {
    const map = {}
    for (const scan of scans) {
      const key = String(scan?.url || '').trim().toLowerCase()
      if (key && !map[key]) {
        map[key] = scan
      }
    }
    return map
  }, [scans])

  const handleScanUrl = async (targetUrl) => {
    if (!canInspect || scanningUrl) return
    setScanningUrl(targetUrl)
    setScanError('')
    try {
      const created = await apiRequest('/api/scans', {
        method: 'POST',
        token,
        body: { url: targetUrl, complaint_id: complaintPk },
        onUnauthorized: onSessionExpired,
      })
      setScans((prev) => {
        const next = [created, ...prev.filter((s) => s.id !== created.id)]
        setWebsiteFailuresCount(
          next.filter(
            (s) => s?.failure_reason && s.failure_reason !== SCANNER_ERROR_STATUS,
          ).length,
        )
        return next
      })
      if (created?.failure_reason === SCANNER_ERROR_STATUS) {
        checkDockerPreflight()
      } else {
        onScanComplete?.()
      }
    } catch (err) {
      if (err?.status === 401) return
      setScanError(
        err?.data?.detail || err?.message || `Failed to inspect ${targetUrl}.`,
      )
    } finally {
      setScanningUrl('')
    }
  }

  const handleVerifyEvidence = async (scanId) => {
    if (!canInspect || verifyingScanId === scanId) return
    setVerifyingScanId(scanId)
    try {
      const result = await apiRequest(`/api/scans/${scanId}/verify`, {
        method: 'POST',
        token,
        onUnauthorized: onSessionExpired,
      })
      setVerifyByScanId((prev) => ({ ...prev, [scanId]: result }))
    } catch (err) {
      if (err?.status === 401) return
      setVerifyByScanId((prev) => ({
        ...prev,
        [scanId]: {
          valid: false,
          message: err?.data?.detail || err?.message || 'Verification failed.',
        },
      }))
    } finally {
      setVerifyingScanId(null)
    }
  }

  return (
    <section
      aria-label="Website inspection"
      className="overflow-hidden rounded-xl border border-slate-300 bg-white shadow-sm"
    >
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 bg-slate-50 px-5 py-3.5">
        <div className="flex items-center gap-2">
          <Camera className="h-4 w-4 text-indigo-800" aria-hidden="true" />
          <h4 className="text-base font-bold text-slate-950">
            Website inspection ({scannableUrls.length} URL
            {scannableUrls.length === 1 ? '' : 's'})
          </h4>
          {websiteFailuresCount > 0 && (
            <span className="rounded border border-rose-300 bg-rose-50 px-2 py-0.5 text-[11px] font-bold text-rose-950">
              {websiteFailuresCount} website failure{websiteFailuresCount === 1 ? '' : 's'}
            </span>
          )}
        </div>
        <span className="text-xs font-semibold text-slate-600">
          Sandboxed Docker Playwright · Passive GET-only · Write-once SHA-256 vault
        </span>
      </div>

      {preflight && !preflight.ready && (
        <div
          role="alert"
          className="flex flex-wrap items-center justify-between gap-2 border-b border-orange-300 bg-orange-50 px-5 py-3 text-xs font-semibold text-orange-950"
        >
          <div className="flex items-start gap-2">
            <ServerCrash className="mt-0.5 h-4 w-4 shrink-0 text-orange-700" aria-hidden="true" />
            <span>{preflight.message}</span>
          </div>
          <button
            type="button"
            onClick={() => checkDockerPreflight()}
            disabled={checkingDocker}
            className="inline-flex items-center gap-1 rounded-md border border-orange-400 bg-white px-2.5 py-1 text-[11px] font-bold text-orange-950 transition hover:bg-orange-100 disabled:opacity-60"
          >
            <RefreshCw className={`h-3 w-3 ${checkingDocker ? 'animate-spin' : ''}`} aria-hidden="true" />
            <span>{checkingDocker ? 'Checking...' : 'Re-check Docker'}</span>
          </button>
        </div>
      )}

      {!canInspect && (
        <div className="flex items-center gap-2 border-b border-amber-200 bg-amber-50 px-5 py-2.5 text-xs font-semibold text-amber-950">
          <Lock className="h-4 w-4 shrink-0 text-amber-700" aria-hidden="true" />
          <span>
            Viewer role has read-only access. Scanning URLs, opening screenshots, and verifying evidence are restricted to Officer and Admin accounts.
          </span>
        </div>
      )}

      {scanError && (
        <div
          className="flex items-start gap-2 border-b border-red-200 bg-red-50 px-5 py-3 text-xs font-semibold text-red-900"
          role="alert"
        >
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-red-700" aria-hidden="true" />
          <span>{scanError}</span>
        </div>
      )}

      {loadError && (
        <div
          className="flex items-start gap-2 border-b border-red-200 bg-red-50 px-5 py-3 text-xs font-semibold text-red-900"
          role="alert"
        >
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-red-700" aria-hidden="true" />
          <span>{loadError}</span>
        </div>
      )}

      {/* URL List with Scan button per URL */}
      {scannableUrls.length === 0 ? (
        <div className="px-5 py-4 text-sm text-slate-700">
          No URL or domain indicators in this complaint to inspect.
        </div>
      ) : (
        <div className="divide-y divide-slate-200 border-b border-slate-200">
          {scannableUrls.map((entry) => {
            const latest = latestScanByUrl[entry.url.toLowerCase()]
            const isScanningThis = scanningUrl === entry.url
            return (
              <div
                key={entry.url}
                className="flex flex-wrap items-center justify-between gap-3 px-5 py-3 hover:bg-slate-50"
              >
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <Globe className="h-4 w-4 shrink-0 text-slate-500" aria-hidden="true" />
                    <span className="break-all font-mono text-xs font-bold text-slate-950">
                      {entry.url}
                    </span>
                    {latest?.is_demo_mock && (
                      <span className="rounded border border-amber-300 bg-amber-50 px-2 py-0.5 text-[11px] font-bold text-amber-950">
                        DEMO MOCK
                      </span>
                    )}
                    {latest && !latest.failure_reason && (
                      <span className="rounded border border-emerald-300 bg-emerald-50 px-2 py-0.5 text-[11px] font-bold text-emerald-950">
                        HTTP {latest.http_status ?? 'OK'}
                      </span>
                    )}
                    {latest?.failure_reason === SCANNER_ERROR_STATUS && (
                      <span className="rounded border border-orange-400 bg-orange-50 px-2 py-0.5 text-[11px] font-bold text-orange-950">
                        Scanner error
                      </span>
                    )}
                    {latest?.failure_reason && latest.failure_reason !== SCANNER_ERROR_STATUS && (
                      <span className="rounded border border-rose-300 bg-rose-50 px-2 py-0.5 text-[11px] font-bold text-rose-950">
                        {latest.failure_reason}
                      </span>
                    )}
                  </div>
                </div>

                {canInspect && (
                  <button
                    type="button"
                    onClick={() => handleScanUrl(entry.url)}
                    disabled={Boolean(scanningUrl)}
                    className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-800 px-3.5 py-1.5 text-xs font-bold text-white transition hover:bg-indigo-900 disabled:opacity-60"
                  >
                    {isScanningThis ? (
                      <>
                        <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                        <span>Scanning...</span>
                      </>
                    ) : (
                      <>
                        <ScanSearch className="h-3.5 w-3.5" aria-hidden="true" />
                        <span>{latest ? 'Re-scan' : 'Scan'}</span>
                      </>
                    )}
                  </button>
                )}
              </div>
            )
          })}
        </div>
      )}

      {/* Recorded Scan Results */}
      {loading ? (
        <div className="flex items-center gap-2 px-5 py-4 text-xs font-semibold text-slate-600">
          <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
          <span>Loading recorded scans...</span>
        </div>
      ) : scans.length === 0 ? (
        <div className="px-5 py-4 text-xs font-medium text-slate-600">
          No passive browser inspections have been run for this complaint yet. Click <strong>Scan</strong> beside a URL above to inspect it inside an ephemeral Docker container.
        </div>
      ) : (
        <div className="divide-y divide-slate-200">
          {scans.map((scan) => {
            const screenshotEv = (scan.evidence_items || []).find(
              (ev) => ev.type === 'screenshot',
            )
            const htmlEv = (scan.evidence_items || []).find(
              (ev) => ev.type === 'html',
            )
            const primaryHash =
              screenshotEv?.sha256 ||
              htmlEv?.sha256 ||
              scan.evidence_items?.[0]?.sha256 ||
              null
            const elements = scan.page_elements || {}
            const claims = Array.isArray(elements.suspicious_claims)
              ? elements.suspicious_claims
              : []
            const contacts = Array.isArray(elements.contact_samples)
              ? elements.contact_samples
              : []
            const verifyResult = verifyByScanId[scan.id]
            const isVerifying = verifyingScanId === scan.id
            const isScannerError = scan.failure_reason === SCANNER_ERROR_STATUS
            const scannerMessage =
              scan.scanner_error_message ||
              elements.scanner_message ||
              'Scan could not run: Docker is not running. Start Docker Desktop and click Re-scan.'

            return (
              <article key={scan.id} className="space-y-4 p-5">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="rounded border border-slate-300 bg-slate-100 px-2 py-0.5 font-mono text-[11px] font-bold text-slate-900">
                        Scan #{scan.id}
                      </span>
                      {scan.scheme && (
                        <span className="rounded border border-indigo-200 bg-indigo-50 px-2 py-0.5 font-mono text-[11px] font-bold uppercase text-indigo-900">
                          {scan.scheme}
                        </span>
                      )}
                      {scan.http_status !== null && scan.http_status !== undefined && (
                        <span className="rounded border border-slate-300 bg-white px-2 py-0.5 font-mono text-[11px] font-bold text-slate-900">
                          HTTP {scan.http_status}
                        </span>
                      )}
                      {scan.is_demo_mock && (
                        <span className="rounded border border-amber-300 bg-amber-50 px-2 py-0.5 text-[11px] font-bold text-amber-950">
                          DEMO MOCK
                        </span>
                      )}
                      {isScannerError ? (
                        <span className="inline-flex items-center gap-1 rounded border border-orange-400 bg-orange-50 px-2 py-0.5 text-xs font-bold text-orange-950">
                          <ServerCrash className="h-3.5 w-3.5 text-orange-700" aria-hidden="true" />
                          <span>Scanner error (excluded from scoring & failure stats)</span>
                        </span>
                      ) : scan.failure_reason ? (
                        <span className="inline-flex items-center gap-1 rounded border border-rose-300 bg-rose-50 px-2 py-0.5 text-xs font-bold text-rose-950">
                          <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
                          <span>Failure: {scan.failure_reason}</span>
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 rounded border border-emerald-300 bg-emerald-50 px-2 py-0.5 text-xs font-bold text-emerald-950">
                          <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
                          <span>Captured cleanly</span>
                        </span>
                      )}
                    </div>

                    <p className="text-sm font-bold text-slate-950">
                      {scan.page_title || scan.url}
                    </p>
                  </div>

                  {canInspect && (scan.evidence_items || []).length > 0 && (
                    <button
                      type="button"
                      onClick={() => handleVerifyEvidence(scan.id)}
                      disabled={isVerifying}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-slate-400 bg-white px-3 py-1.5 text-xs font-bold text-slate-900 transition hover:bg-slate-100 disabled:opacity-60"
                    >
                      {isVerifying ? (
                        <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                      ) : (
                        <ShieldCheck className="h-3.5 w-3.5 text-emerald-700" aria-hidden="true" />
                      )}
                      <span>
                        {isVerifying ? 'Verifying...' : 'Verify evidence'}
                      </span>
                    </button>
                  )}
                </div>

                {verifyResult && (
                  <div
                    role="status"
                    className={`flex items-start gap-2 rounded-lg border px-3.5 py-2.5 text-xs font-semibold ${
                      verifyResult.valid
                        ? 'border-emerald-300 bg-emerald-50 text-emerald-950'
                        : 'border-rose-300 bg-rose-50 text-rose-950'
                    }`}
                  >
                    {verifyResult.valid ? (
                      <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-emerald-700" aria-hidden="true" />
                    ) : (
                      <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-rose-700" aria-hidden="true" />
                    )}
                    <div>
                      <p>{verifyResult.message}</p>
                      {Array.isArray(verifyResult.files) && verifyResult.files.length > 0 && (
                        <p className="mt-1 font-mono text-[11px]">
                          Verified artifacts:{' '}
                          {verifyResult.files
                            .map((f) => `${f.filename} (${f.status})`)
                            .join(', ')}
                        </p>
                      )}
                    </div>
                  </div>
                )}

                {isScannerError ? (
                  <div
                    role="status"
                    className="rounded-lg border border-orange-300 bg-orange-50 px-4 py-3 text-xs text-orange-950"
                  >
                    <p className="font-bold">{scannerMessage}</p>
                    <p className="mt-1 text-[11px] text-orange-900">
                      URL: <span className="font-mono">{scan.url}</span> · Recorded:{' '}
                      <span className="font-mono">{formatUtcTimestamp(scan.accessed_at)}</span> · No HTML, text, or evidence hashes were written.
                    </p>
                  </div>
                ) : (
                <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
                  {/* Metadata & Detected Elements */}
                  <div className="space-y-3 lg:col-span-7">
                    <dl className="grid grid-cols-1 gap-2 rounded-lg border border-slate-200 bg-slate-50 p-3 text-xs sm:grid-cols-2">
                      <div>
                        <dt className="font-bold uppercase text-slate-500">Requested URL</dt>
                        <dd className="mt-0.5 break-all font-mono text-slate-900">
                          {scan.url}
                        </dd>
                      </div>
                      <div>
                        <dt className="font-bold uppercase text-slate-500">Final URL</dt>
                        <dd className="mt-0.5 flex items-start gap-1 break-all font-mono text-slate-900">
                          <span>{scan.final_url || '—'}</span>
                          {scan.final_url && (
                            <ExternalLink className="mt-0.5 h-3 w-3 shrink-0 text-slate-400" aria-hidden="true" />
                          )}
                        </dd>
                      </div>
                      <div>
                        <dt className="font-bold uppercase text-slate-500">Timestamp (UTC)</dt>
                        <dd className="mt-0.5 flex items-center gap-1 font-mono text-slate-900">
                          <Clock className="h-3 w-3 text-slate-500" aria-hidden="true" />
                          <span>{formatUtcTimestamp(scan.accessed_at)}</span>
                        </dd>
                      </div>
                      <div>
                        <dt className="font-bold uppercase text-slate-500">Primary SHA-256</dt>
                        <dd className="mt-0.5 flex items-start gap-1 break-all font-mono text-[11px] text-slate-900">
                          <Hash className="mt-0.5 h-3 w-3 shrink-0 text-slate-500" aria-hidden="true" />
                          <span>{primaryHash || 'None (no file stored)'}</span>
                        </dd>
                      </div>
                    </dl>

                    {Array.isArray(scan.redirects) && scan.redirects.length > 0 && (
                      <div className="rounded-lg border border-slate-200 bg-white p-3 text-xs">
                        <p className="font-bold uppercase text-slate-500">
                          Redirect Chain ({scan.redirects.length})
                        </p>
                        <ol className="mt-1 list-inside list-decimal space-y-0.5 font-mono text-[11px] text-slate-800">
                          {scan.redirects.map((hop, idx) => (
                            <li key={`${hop}-${idx}`} className="break-all">
                              {hop}
                            </li>
                          ))}
                        </ol>
                      </div>
                    )}

                    {/* Detected Page Elements */}
                    <div className="rounded-lg border border-slate-200 bg-white p-3">
                      <p className="text-xs font-bold uppercase text-slate-500">
                        Detected Page Elements
                      </p>
                      <div className="mt-2 flex flex-wrap gap-1.5">
                        <span
                          className={`rounded border px-2 py-0.5 text-xs font-bold ${
                            elements.registration_form
                              ? 'border-amber-300 bg-amber-50 text-amber-950'
                              : 'border-slate-200 bg-slate-50 text-slate-500'
                          }`}
                        >
                          Registration form: {elements.registration_form ? 'Yes' : 'No'}
                        </span>
                        <span
                          className={`rounded border px-2 py-0.5 text-xs font-bold ${
                            elements.login_page
                              ? 'border-rose-300 bg-rose-50 text-rose-950'
                              : 'border-slate-200 bg-slate-50 text-slate-500'
                          }`}
                        >
                          Login page: {elements.login_page ? 'Yes' : 'No'}
                        </span>
                        <span
                          className={`rounded border px-2 py-0.5 text-xs font-bold ${
                            elements.payment_page
                              ? 'border-purple-300 bg-purple-50 text-purple-950'
                              : 'border-slate-200 bg-slate-50 text-slate-500'
                          }`}
                        >
                          Payment page: {elements.payment_page ? 'Yes' : 'No'}
                        </span>
                        <span
                          className={`rounded border px-2 py-0.5 text-xs font-bold ${
                            elements.contact_info
                              ? 'border-sky-300 bg-sky-50 text-sky-950'
                              : 'border-slate-200 bg-slate-50 text-slate-500'
                          }`}
                        >
                          Contact info: {elements.contact_info ? 'Yes' : 'No'}
                        </span>
                      </div>

                      {claims.length > 0 && (
                        <div className="mt-2.5">
                          <p className="text-[11px] font-bold uppercase text-rose-800">
                            Suspicious Claims Detected
                          </p>
                          <div className="mt-1 flex flex-wrap gap-1.5">
                            {claims.map((claim) => (
                              <span
                                key={claim}
                                className="rounded border border-rose-300 bg-rose-50 px-2 py-0.5 text-xs font-semibold text-rose-950"
                              >
                                {claim}
                              </span>
                            ))}
                          </div>
                        </div>
                      )}

                      {contacts.length > 0 && (
                        <p className="mt-2 text-xs text-slate-700">
                          <span className="font-semibold">Contacts found:</span>{' '}
                          <span className="font-mono">{contacts.join(', ')}</span>
                        </p>
                      )}
                    </div>

                    {/* Stored Evidence File Hashes */}
                    {(scan.evidence_items || []).length > 0 && (
                      <div className="rounded-lg border border-slate-200 bg-slate-50 p-3 text-xs">
                        <p className="flex items-center gap-1.5 font-bold uppercase text-slate-600">
                          <FileCode2 className="h-3.5 w-3.5" aria-hidden="true" />
                          <span>Preserved Read-Only Evidence Hashes</span>
                        </p>
                        <ul className="mt-1.5 space-y-1 font-mono text-[11px] text-slate-800">
                          {scan.evidence_items.map((ev) => (
                            <li key={ev.id} className="break-all">
                              <span className="font-bold">{ev.filename}</span> ({ev.type}
                              {ev.locked ? ', locked' : ''}): {ev.sha256}
                            </li>
                          ))}
                        </ul>
                      </div>
                    )}
                  </div>

                  {/* Captured Screenshot Preview */}
                  <div className="space-y-2 lg:col-span-5">
                    <p className="text-xs font-bold uppercase text-slate-500">
                      Captured Screenshot
                    </p>
                    {screenshotEv && canInspect ? (
                      <AuthenticatedEvidenceImage
                        scanId={scan.id}
                        evidenceId={screenshotEv.id}
                        token={token}
                        alt={`Screenshot of ${scan.url}`}
                        onSessionExpired={onSessionExpired}
                      />
                    ) : screenshotEv ? (
                      <div className="flex h-44 items-center justify-center rounded-lg border border-slate-200 bg-slate-50 p-4 text-xs font-medium text-slate-600">
                        Screenshot stored (SHA-256: {screenshotEv.sha256.slice(0, 16)}...) — Admin/Officer role required to open.
                      </div>
                    ) : (
                      <div className="flex h-44 items-center justify-center rounded-lg border border-dashed border-slate-300 bg-slate-50 p-4 text-xs font-medium text-slate-600">
                        {scan.failure_reason
                          ? `No screenshot captured (${scan.failure_reason}).`
                          : 'No screenshot recorded.'}
                      </div>
                    )}

                    {scan.visible_text_preview && (
                      <div className="rounded-lg border border-slate-200 bg-slate-50 p-2.5 text-[11px] text-slate-700">
                        <p className="font-bold uppercase text-slate-500">
                          Visible Text Excerpt
                        </p>
                        <p className="mt-1 whitespace-pre-wrap break-words">
                          {scan.visible_text_preview}
                        </p>
                      </div>
                    )}
                  </div>
                </div>
                )}
              </article>
            )
          })}
        </div>
      )}
    </section>
  )
}
