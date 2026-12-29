import { useCallback, useEffect, useState } from 'react'
import {
  AlertOctagon,
  AlertTriangle,
  CreditCard,
  Info,
  Loader2,
  QrCode,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react'
import { apiRequest } from '../api/client'
import InfoTooltip, { FLAG_RULE_TOOLTIPS, RISK_TOOLTIPS } from './InfoTooltip'
import ReviewPanel from './ReviewPanel'
import { t, translateRiskLevel, translateStatus } from '../i18n/translations'

const RISK_LEVEL_META = {
  Critical: {
    badgeClass: 'border-rose-500 bg-rose-600 text-white',
    icon: AlertOctagon,
  },
  High: {
    badgeClass: 'border-orange-500 bg-orange-600 text-white',
    icon: ShieldAlert,
  },
  Medium: {
    badgeClass: 'border-amber-400 bg-amber-400 text-slate-950',
    icon: AlertTriangle,
  },
  Low: {
    badgeClass: 'border-emerald-400 bg-emerald-600 text-white',
    icon: ShieldCheck,
  },
}

const FLAG_CATEGORY_COLORS = {
  domain: 'border-indigo-300 bg-indigo-50 text-indigo-950',
  content: 'border-amber-300 bg-amber-50 text-amber-950',
  payment: 'border-purple-300 bg-purple-50 text-purple-950',
  intel: 'border-rose-300 bg-rose-50 text-rose-950',
}

function getRiskMeta(level) {
  return (
    RISK_LEVEL_META[level] || {
      badgeClass: 'border-slate-400 bg-slate-600 text-white',
      icon: Info,
    }
  )
}

/**
 * Phase 6 Risk Badge, "Why this score?" Breakdown, and Appendix B Payment Card
 * rendered inside the Indicators case view.
 */
export default function RiskAndPaymentPanel({
  complaintPk,
  selectedScanId = null,
  refreshSignal,
  token,
  user,
  lang = 'en',
  onSessionExpired,
  onReviewSaved,
}) {
  const roleKey = (user?.role || 'viewer').toLowerCase()
  const canRescore = roleKey === 'admin' || roleKey === 'officer'

  const [assessment, setAssessment] = useState(null)
  const [loading, setLoading] = useState(false)
  const [rescoring, setRescoring] = useState(false)
  const [errorMsg, setErrorMsg] = useState('')
  const [showNotApplicable, setShowNotApplicable] = useState(false)
  const [flagDecisions, setFlagDecisions] = useState({})

  const syncFlagDecisions = (assessObj) => {
    const next = {}
    for (const f of assessObj?.triggered_flags || []) {
      next[f.rule_id] = f.officer_status || (f.confirmed_by_officer ? 'Confirmed' : 'Pending')
    }
    setFlagDecisions(next)
  }

  const loadRiskAssessment = useCallback(
    async (signal) => {
      if (!complaintPk) {
        setAssessment(null)
        return
      }
      setLoading(true)
      setErrorMsg('')
      try {
        const qs = selectedScanId ? `?scan_id=${encodeURIComponent(selectedScanId)}` : ''
        const data = await apiRequest(`/api/complaints/${complaintPk}/risk${qs}`, {
          method: 'GET',
          token,
          onUnauthorized: onSessionExpired,
          signal,
        })
        const loaded = data?.assessment || null
        setAssessment(loaded)
        syncFlagDecisions(loaded)
      } catch (err) {
        if (err?.name === 'AbortError' || err?.status === 401) return
        setErrorMsg(err?.data?.detail || err?.message || 'Failed to load risk assessment.')
      } finally {
        setLoading(false)
      }
    },
    [complaintPk, selectedScanId, token, onSessionExpired],
  )

  useEffect(() => {
    const controller = new AbortController()
    loadRiskAssessment(controller.signal)
    return () => controller.abort()
  }, [loadRiskAssessment, refreshSignal])

  const handleRescore = async () => {
    if (!canRescore || !assessment?.scan_id || rescoring) return
    setRescoring(true)
    setErrorMsg('')
    try {
      const updated = await apiRequest(`/api/scans/${assessment.scan_id}/score`, {
        method: 'POST',
        token,
        body: { use_llm: 'auto' },
        onUnauthorized: onSessionExpired,
      })
      setAssessment(updated)
      syncFlagDecisions(updated)
    } catch (err) {
      if (err?.status === 401) return
      setErrorMsg(err?.data?.detail || err?.message || 'Failed to re-score scan.')
    } finally {
      setRescoring(false)
    }
  }

  if (!complaintPk) {
    return null
  }

  if (loading && !assessment) {
    return (
      <section className="rounded-xl border border-slate-300 bg-white p-5 shadow-sm">
        <div className="flex items-center gap-2 text-xs font-semibold text-slate-600">
          <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
          <span>Loading payment analysis &amp; risk score...</span>
        </div>
      </section>
    )
  }

  if (!assessment) {
    return (
      <section
        aria-label="Risk assessment"
        className="rounded-xl border border-slate-300 bg-white p-5 shadow-sm"
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h4 className="text-base font-bold text-slate-950">
            Risk Assessment &amp; Payment Analysis
          </h4>
          <span className="rounded border border-slate-300 bg-slate-100 px-2.5 py-0.5 text-xs font-bold text-slate-700">
            Not Scored Yet
          </span>
        </div>
        <p className="mt-2 text-sm text-slate-700">
          Click <strong>Scan</strong> beside a URL in the <strong>Website inspection</strong> section above to generate the weighted risk score, <strong>Why this score?</strong> breakdown, and <strong>Payment</strong> risk table.
        </p>
      </section>
    )
  }

  const meta = getRiskMeta(assessment.level)
  const RiskIcon = meta.icon
  const pay = assessment.payment_table || {}
  const triggered = Array.isArray(assessment.triggered_flags)
    ? assessment.triggered_flags
    : []
  const notApplicable = Array.isArray(assessment.not_applicable_flags)
    ? assessment.not_applicable_flags
    : []
  const extracted = pay.extracted_identifiers || {}

  return (
    <div className="space-y-5">
      {errorMsg && (
        <div
          className="flex items-start gap-2 rounded-xl border border-red-300 bg-red-50 px-4 py-3 text-xs font-semibold text-red-900"
          role="alert"
        >
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-red-700" aria-hidden="true" />
          <span>{errorMsg}</span>
        </div>
      )}

      {/* Risk Badge & "Why this score?" Panel */}
      <section
        aria-label="Why this score"
        className="overflow-hidden rounded-xl border border-slate-300 bg-white shadow-sm"
      >
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 bg-slate-50 px-5 py-4">
          <div className="flex flex-wrap items-center gap-3">
            <span
              data-testid="risk-badge"
              className={`inline-flex items-center gap-2 rounded-lg border px-3.5 py-1.5 text-base font-extrabold shadow-sm ${meta.badgeClass}`}
            >
              <RiskIcon className="h-5 w-5 shrink-0" aria-hidden="true" />
              <span>
                {translateRiskLevel(lang, assessment.level)} {Math.round(assessment.risk_percent)}%
              </span>
            </span>
            <div>
              <h4 className="text-base font-bold text-slate-950">
                Why this score?
              </h4>
              <p className="text-xs font-medium text-slate-600">
                Scan #{assessment.scan_id} · Rules v{assessment.rules_version} (from{' '}
                <code>config/rules.yaml</code>)
              </p>
            </div>
          </div>

          {canRescore && (
            <button
              type="button"
              onClick={handleRescore}
              disabled={rescoring}
              className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-800 px-3.5 py-1.5 text-xs font-bold text-white transition hover:bg-indigo-900 disabled:opacity-60"
            >
              {rescoring ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
              ) : (
                <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
              )}
              <span>{rescoring ? t(lang, 'rescoring') : t(lang, 'rescore')}</span>
            </button>
          )}
        </div>

        {/* Mandatory Recommendation Notice */}
        <div className="flex items-center gap-2 border-b border-amber-200 bg-amber-50 px-5 py-2.5 text-xs font-bold text-amber-950">
          <AlertTriangle className="h-4 w-4 shrink-0 text-amber-700" aria-hidden="true" />
          <span>
            {assessment.recommendation_notice ||
              'Recommendation only — needs officer verification.'}
          </span>
        </div>

        {/* Key Formula Metrics */}
        <div className="grid grid-cols-2 gap-3 border-b border-slate-200 bg-white p-5 sm:grid-cols-3 lg:grid-cols-6">
          <div className="rounded-lg border border-slate-200 bg-slate-50 p-3">
            <p className="text-[11px] font-bold uppercase text-slate-500">Red Flags</p>
            <p className="mt-0.5 font-mono text-lg font-extrabold text-slate-950">
              {assessment.triggered_count}
            </p>
          </div>
          <div className="rounded-lg border border-slate-200 bg-slate-50 p-3">
            <p className="flex items-center gap-1 text-[11px] font-bold uppercase text-slate-500">
              <span>Applicable Criteria</span>
              <InfoTooltip text={RISK_TOOLTIPS.applicableCriteria} label="About applicable criteria" />
            </p>
            <p className="mt-0.5 font-mono text-lg font-extrabold text-slate-950">
              {assessment.applicable_count}
            </p>
          </div>
          <div className="rounded-lg border border-slate-200 bg-slate-50 p-3">
            <p className="flex items-center gap-1 text-[11px] font-bold uppercase text-slate-500">
              <span>Weighted Score</span>
              <InfoTooltip text={RISK_TOOLTIPS.weightedScore} label="About weighted score" />
            </p>
            <p className="mt-0.5 font-mono text-lg font-extrabold text-slate-950">
              {assessment.weighted_score} / {assessment.applicable_weight_sum}
            </p>
          </div>
          <div className="rounded-lg border border-slate-200 bg-slate-50 p-3">
            <p className="flex items-center gap-1 text-[11px] font-bold uppercase text-slate-500">
              <span>Red-Flag %</span>
              <InfoTooltip text={RISK_TOOLTIPS.riskPercent} label="About red-flag percentage" />
            </p>
            <p className="mt-0.5 font-mono text-lg font-extrabold text-slate-950">
              {assessment.risk_percent}%
            </p>
          </div>
          <div className="rounded-lg border border-slate-200 bg-slate-50 p-3">
            <p className="flex items-center gap-1 text-[11px] font-bold uppercase text-slate-500">
              <span>AI Confidence</span>
              <InfoTooltip text={RISK_TOOLTIPS.aiConfidence} label="About AI confidence" />
            </p>
            <p className="mt-0.5 text-base font-extrabold text-slate-950">
              {assessment.confidence}
            </p>
          </div>
          <div className="rounded-lg border border-indigo-200 bg-indigo-50 p-3">
            <p className="flex items-center gap-1 text-[11px] font-bold uppercase text-indigo-700">
              <span>Action Recommended</span>
              <InfoTooltip text={RISK_TOOLTIPS.actionRecommended} label="About recommended action" />
            </p>
            <p className="mt-0.5 text-base font-extrabold text-indigo-950">
              {assessment.action_recommended}
            </p>
          </div>
        </div>

        {/* Suggested Type & Data Completeness Note */}
        <div className="space-y-2 border-b border-slate-200 bg-slate-50/70 px-5 py-3 text-xs text-slate-800">
          <div className="flex flex-wrap gap-4">
            <span>
              <strong>Suggested Website Type:</strong> {assessment.website_type || '—'}
            </span>
            <span>
              <strong>Suggested Fraud Type:</strong> {assessment.fraud_type || '—'}
            </span>
            <span className="inline-flex items-center gap-1">
              <strong>Human Verification:</strong>{' '}
              <span className="font-bold text-amber-900">
                {translateStatus(lang, assessment.human_verification)}
              </span>
              <InfoTooltip text={RISK_TOOLTIPS.humanVerification} label="About human verification" />
            </span>
          </div>
          {assessment.data_completeness_note && (
            <p className="font-medium text-slate-700">
              <strong>Data Completeness:</strong> {assessment.data_completeness_note}
            </p>
          )}
        </div>

        {/* Triggered Flags List */}
        <div className="p-5">
          <h5 className="text-xs font-bold uppercase tracking-wider text-slate-600">
            Triggered Red Flags ({triggered.length}) — Confirm or Reject each flag below
          </h5>
          {triggered.length === 0 ? (
            <p className="mt-2 text-sm text-slate-600">
              No red flags were triggered for the applicable criteria.
            </p>
          ) : (
            <ul className="mt-2.5 divide-y divide-slate-200 rounded-lg border border-slate-200">
              {triggered.map((flag, idx) => {
                const catClass =
                  FLAG_CATEGORY_COLORS[(flag.category || '').toLowerCase()] ||
                  'border-slate-300 bg-slate-100 text-slate-900'
                const flagStatus = flagDecisions[flag.rule_id] || flag.officer_status || 'Pending'
                return (
                  <li key={`${flag.rule_id}-${idx}`} className="px-4 py-2.5 text-xs">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-2">
                        <span
                          className={`rounded border px-2 py-0.5 text-[11px] font-bold uppercase ${catClass}`}
                        >
                          {flag.category}
                        </span>
                        <span className="font-mono font-bold text-slate-950">
                          {flag.rule_id}
                        </span>
                        {FLAG_RULE_TOOLTIPS[flag.rule_id] && (
                          <InfoTooltip
                            text={FLAG_RULE_TOOLTIPS[flag.rule_id]}
                            label={`About ${flag.rule_id}`}
                          />
                        )}
                        <span className="rounded bg-slate-100 px-2 py-0.5 font-mono font-bold text-slate-900">
                          Weight: +{flag.weight}
                        </span>
                      </div>
                      <div className="flex items-center gap-3">
                        <label className="inline-flex cursor-pointer items-center gap-1 font-semibold text-emerald-900">
                          <input
                            type="checkbox"
                            disabled={!canRescore}
                            checked={flagStatus === 'Confirmed'}
                            onChange={(e) =>
                              setFlagDecisions((prev) => ({
                                ...prev,
                                [flag.rule_id]: e.target.checked ? 'Confirmed' : 'Pending',
                              }))
                            }
                            className="h-3.5 w-3.5 rounded border-slate-400 text-emerald-700"
                          />
                          <span>Confirm</span>
                        </label>
                        <label className="inline-flex cursor-pointer items-center gap-1 font-semibold text-rose-900">
                          <input
                            type="checkbox"
                            disabled={!canRescore}
                            checked={flagStatus === 'Rejected'}
                            onChange={(e) =>
                              setFlagDecisions((prev) => ({
                                ...prev,
                                [flag.rule_id]: e.target.checked ? 'Rejected' : 'Pending',
                              }))
                            }
                            className="h-3.5 w-3.5 rounded border-slate-400 text-rose-700"
                          />
                          <span>Reject</span>
                        </label>
                      </div>
                    </div>
                    <p className="mt-1 text-slate-800">{flag.reason}</p>
                  </li>
                )
              })}
            </ul>
          )}

          {/* Not-applicable flags toggle */}
          {notApplicable.length > 0 && (
            <div className="mt-4">
              <button
                type="button"
                onClick={() => setShowNotApplicable((prev) => !prev)}
                className="text-xs font-bold text-indigo-800 hover:underline"
              >
                {showNotApplicable
                  ? `Hide not-applicable flags (${notApplicable.length})`
                  : `Show not-applicable flags (${notApplicable.length})`}
              </button>
              {showNotApplicable && (
                <ul className="mt-2 divide-y divide-slate-200 rounded-lg border border-slate-200 bg-slate-50">
                  {notApplicable.map((naFlag, idx) => (
                    <li
                      key={`${naFlag.rule_id}-na-${idx}`}
                      className="flex flex-wrap items-center justify-between gap-2 px-3.5 py-2 text-xs text-slate-700"
                    >
                      <div>
                        <span className="font-mono font-bold">{naFlag.rule_id}</span>{' '}
                        <span className="text-slate-500">({naFlag.category})</span> —{' '}
                        {naFlag.reason}
                      </div>
                      <span className="font-mono text-[11px] text-slate-500">
                        weight {naFlag.weight} excluded
                      </span>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          )}
        </div>
      </section>

      {/* Appendix B Payment Risk Card */}
      <section
        aria-label="Payment"
        className="overflow-hidden rounded-xl border border-slate-300 bg-white shadow-sm"
      >
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 bg-slate-50 px-5 py-3.5">
          <div className="flex items-center gap-2">
            <CreditCard className="h-4 w-4 text-indigo-800" aria-hidden="true" />
            <h4 className="text-base font-bold text-slate-950">
              Payment Analysis (Appendix B)
            </h4>
          </div>
          <span className="rounded border border-purple-300 bg-purple-50 px-2.5 py-0.5 font-mono text-xs font-bold text-purple-950">
            Payment Risk: {pay.payment_risk_percent ?? 0}%
          </span>
        </div>

        <div className="space-y-4 p-5">
          {/* Appendix B Structured Table */}
          <div className="overflow-x-auto rounded-lg border border-slate-200">
            <table className="min-w-full divide-y divide-slate-200 text-left text-xs">
              <tbody className="divide-y divide-slate-200 bg-white">
                <tr>
                  <th className="w-64 bg-slate-50 px-4 py-2.5 font-bold text-slate-700">
                    Payment Mode
                  </th>
                  <td className="px-4 py-2.5 font-semibold text-slate-950">
                    {pay.payment_mode || 'None Detected'}
                    {Array.isArray(pay.detected_modes) && pay.detected_modes.length > 0 && (
                      <span className="ml-2 text-slate-600">
                        ({pay.detected_modes.join(', ')})
                      </span>
                    )}
                  </td>
                </tr>
                <tr>
                  <th className="bg-slate-50 px-4 py-2.5 font-bold text-slate-700">
                    Payment Gateway
                  </th>
                  <td className="px-4 py-2.5 font-semibold text-slate-950">
                    {pay.payment_gateway || 'Not Identified'}
                    {pay.gateway_name ? ` (${pay.gateway_name})` : ''}
                  </td>
                </tr>
                <tr>
                  <th className="bg-slate-50 px-4 py-2.5 font-bold text-slate-700">
                    Gateway Domain
                  </th>
                  <td className="px-4 py-2.5 font-mono text-slate-900">
                    {pay.gateway_domain || '—'}
                  </td>
                </tr>
                <tr>
                  <th className="bg-slate-50 px-4 py-2.5 font-bold text-slate-700">
                    Beneficiary Information
                  </th>
                  <td className="px-4 py-2.5 font-semibold text-slate-950">
                    {pay.beneficiary_visible ? 'Visible' : 'Not Visible'}
                    {Array.isArray(pay.beneficiaries) && pay.beneficiaries.length > 0
                      ? ` (${pay.beneficiaries.join(', ')})`
                      : ''}
                  </td>
                </tr>
                <tr>
                  <th className="bg-slate-50 px-4 py-2.5 font-bold text-slate-700">
                    Anonymous Payment Indicator
                  </th>
                  <td className="px-4 py-2.5 font-bold text-slate-950">
                    {pay.anonymous_payment ? 'Yes' : 'No'}
                  </td>
                </tr>
                <tr>
                  <th className="bg-slate-50 px-4 py-2.5 font-bold text-slate-700">
                    Suspicious Payment Indicator
                  </th>
                  <td className="px-4 py-2.5 font-bold text-slate-950">
                    {pay.suspicious_payment ? 'Yes' : 'No'}
                  </td>
                </tr>
                <tr>
                  <th className="bg-slate-50 px-4 py-2.5 font-bold text-slate-700">
                    Illegal / Unauthorised Gateway Indicator
                  </th>
                  <td className="px-4 py-2.5 font-bold text-slate-950">
                    {pay.illegal_gateway || 'No'}
                  </td>
                </tr>
                <tr>
                  <th className="bg-slate-50 px-4 py-2.5 font-bold text-slate-700">
                    Number of Payment Red Flags
                  </th>
                  <td className="px-4 py-2.5 font-mono font-bold text-slate-950">
                    {pay.payment_red_flags_count ?? 0}
                  </td>
                </tr>
                <tr>
                  <th className="bg-slate-50 px-4 py-2.5 font-bold text-slate-700">
                    Payment Risk Percentage
                  </th>
                  <td className="px-4 py-2.5 font-mono font-extrabold text-purple-950">
                    {pay.payment_risk_percent ?? 0}%
                  </td>
                </tr>
                <tr>
                  <th className="bg-slate-50 px-4 py-2.5 font-bold text-slate-700">
                    AI Explanation
                  </th>
                  <td className="px-4 py-2.5 text-slate-800">
                    {Array.isArray(pay.ai_explanations) && pay.ai_explanations.length > 0 ? (
                      <ul className="list-inside list-disc space-y-0.5">
                        {pay.ai_explanations.map((line, i) => (
                          <li key={i}>{line}</li>
                        ))}
                      </ul>
                    ) : (
                      'No payment red flags triggered.'
                    )}
                  </td>
                </tr>
                <tr>
                  <th className="bg-slate-50 px-4 py-2.5 font-bold text-slate-700">
                    Human Verification
                  </th>
                  <td className="px-4 py-2.5 font-bold text-amber-900">
                    {pay.human_verification || 'Pending'}
                  </td>
                </tr>
              </tbody>
            </table>
          </div>

          {/* QR / OCR & Extracted Payment Identifiers */}
          <div className="grid grid-cols-1 gap-3 rounded-lg border border-slate-200 bg-slate-50 p-3.5 text-xs md:grid-cols-2">
            <div>
              <p className="font-bold uppercase text-slate-500">
                Extracted Payment Identifiers &amp; Handles
              </p>
              <ul className="mt-1.5 space-y-1 text-slate-800">
                <li>
                  <strong>UPI IDs:</strong>{' '}
                  {Array.isArray(extracted.upi_handle_details) && extracted.upi_handle_details.length > 0
                    ? extracted.upi_handle_details
                        .map((d) => `${d.upi_id} (${d.psp} / ${d.sponsor_bank})`)
                        .join('; ')
                    : 'None'}
                </li>
                <li>
                  <strong>Crypto Wallets:</strong>{' '}
                  <span className="font-mono">
                    {Array.isArray(extracted.crypto_wallets) && extracted.crypto_wallets.length > 0
                      ? extracted.crypto_wallets.join(', ')
                      : 'None'}
                  </span>
                </li>
                <li>
                  <strong>Payment Links:</strong>{' '}
                  <span className="break-all font-mono">
                    {Array.isArray(extracted.payment_links) && extracted.payment_links.length > 0
                      ? extracted.payment_links.join(', ')
                      : 'None'}
                  </span>
                </li>
              </ul>
            </div>

            <div>
              <p className="flex items-center gap-1.5 font-bold uppercase text-slate-500">
                <QrCode className="h-3.5 w-3.5" aria-hidden="true" />
                <span>QR Decoding &amp; OCR ({pay.ocr_status || 'OCR unavailable'})</span>
              </p>
              <ul className="mt-1.5 space-y-1 text-slate-800">
                <li>
                  <strong>QR Payloads:</strong>{' '}
                  <span className="break-all font-mono">
                    {Array.isArray(pay.qr_payloads) && pay.qr_payloads.length > 0
                      ? pay.qr_payloads.map((q) => q.raw).join(' | ')
                      : 'None detected'}
                  </span>
                </li>
                <li>
                  <strong>Image-Only Payment IDs:</strong>{' '}
                  <span className="font-mono">
                    {Array.isArray(extracted.image_only_identifiers) &&
                    extracted.image_only_identifiers.length > 0
                      ? extracted.image_only_identifiers.join(', ')
                      : 'None'}
                  </span>
                </li>
              </ul>
            </div>
          </div>
        </div>
      </section>

      {/* Phase 7 Officer Classification & Human Verification Panel */}
      <ReviewPanel
        assessment={assessment}
        flagDecisions={flagDecisions}
        token={token}
        user={user}
        lang={lang}
        onSessionExpired={onSessionExpired}
        onAssessmentUpdated={(updated) => {
          setAssessment(updated)
          syncFlagDecisions(updated)
          onReviewSaved?.()
        }}
      />
    </div>
  )
}
