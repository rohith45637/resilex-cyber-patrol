import { useEffect, useState } from 'react'
import {
  AlertTriangle,
  Archive,
  CheckCircle2,
  ClipboardCheck,
  Clock,
  Download,
  FileText,
  HelpCircle,
  Loader2,
  Lock,
  Paperclip,
  ShieldCheck,
  XCircle,
} from 'lucide-react'
import { apiRequest } from '../api/client'
import { t, translateStatus } from '../i18n/translations'
import { downloadAuthenticatedFile } from '../utils/download'

function formatUtc(iso) {
  if (!iso) return '—'
  const dt = new Date(iso)
  if (Number.isNaN(dt.getTime())) return String(iso)
  return dt.toISOString().replace('T', ' ').replace(/\.\d{3}Z$/, ' UTC')
}

/**
 * Phase 7 Officer Verification & Human Review Panel:
 * Displays AI Recommendation (with 12-input reasons + 'Recommendation only'),
 * category selector (21 types from config/categories.yaml), supporting evidence attachment,
 * synced red-flag Confirm/Reject decisions, review actions, review history, and
 * the Generate Notice button locked until Confirmed.
 */
export default function ReviewPanel({
  assessment,
  flagDecisions,
  token,
  user,
  lang = 'en',
  onSessionExpired,
  onAssessmentUpdated,
}) {
  const roleKey = (user?.role || 'viewer').toLowerCase()
  const canReview = roleKey === 'admin' || roleKey === 'officer'

  const [categories, setCategories] = useState([])
  const [scanEvidence, setScanEvidence] = useState([])
  const [selectedCategory, setSelectedCategory] = useState('')
  const [remarks, setRemarks] = useState('')
  const [selectedEvidenceIds, setSelectedEvidenceIds] = useState([])
  const [submitting, setSubmitting] = useState(false)
  const [generatingNotice, setGeneratingNotice] = useState(false)
  const [confirmZeroFlagsOpen, setConfirmZeroFlagsOpen] = useState(false)
  const [downloadingKey, setDownloadingKey] = useState('')
  const [generatedNotice, setGeneratedNotice] = useState(null)
  const [errorMsg, setErrorMsg] = useState('')
  const [statusMsg, setStatusMsg] = useState('')

  const scanId = assessment?.scan_id

  useEffect(() => {
    setSelectedCategory(
      assessment?.final_category || assessment?.website_type || '',
    )
    setConfirmZeroFlagsOpen(false)
    setStatusMsg('')
    setErrorMsg('')
  }, [assessment?.scan_id, assessment?.final_category, assessment?.website_type])

  useEffect(() => {
    let active = true
    setGeneratedNotice(null)
    if (!scanId || !canReview) return undefined
    async function loadExistingNotices() {
      try {
        const res = await apiRequest(`/api/notices?scan_id=${scanId}`, {
          method: 'GET',
          token,
          onUnauthorized: onSessionExpired,
        })
        if (active && Array.isArray(res?.items) && res.items.length > 0) {
          setGeneratedNotice(res.items[0])
        }
      } catch {
        // Non-fatal
      }
    }
    loadExistingNotices()
    return () => {
      active = false
    }
  }, [scanId, canReview, token, onSessionExpired])

  useEffect(() => {
    let active = true
    async function loadMeta() {
      try {
        const catRes = await apiRequest('/api/categories', {
          method: 'GET',
          token,
          onUnauthorized: onSessionExpired,
        })
        if (active && Array.isArray(catRes?.items)) {
          setCategories(catRes.items)
        }
      } catch {
        // Non-fatal
      }

      if (!scanId) {
        if (active) setScanEvidence([])
        return
      }
      try {
        const scanRes = await apiRequest(`/api/scans/${scanId}`, {
          method: 'GET',
          token,
          onUnauthorized: onSessionExpired,
        })
        if (active) {
          setScanEvidence(
            Array.isArray(scanRes?.evidence_items) ? scanRes.evidence_items : [],
          )
        }
      } catch {
        if (active) setScanEvidence([])
      }
    }
    loadMeta()
    return () => {
      active = false
    }
  }, [scanId, token, onSessionExpired])

  if (!assessment || !scanId) return null

  const toggleEvidenceId = (evId) => {
    setSelectedEvidenceIds((prev) =>
      prev.includes(evId) ? prev.filter((id) => id !== evId) : [...prev, evId],
    )
  }

  const submitReview = async (action) => {
    if (!canReview || submitting) return
    if (
      (action === 'modify' || action === 'select_category') &&
      !selectedCategory.trim()
    ) {
      setErrorMsg('Select a website category from the list before saving.')
      return
    }
    setSubmitting(true)
    setErrorMsg('')
    setStatusMsg('')

    try {
      const updated = await apiRequest(`/api/scans/${scanId}/review`, {
        method: 'POST',
        token,
        body: {
          action,
          final_category:
            action === 'modify' || action === 'select_category'
              ? selectedCategory.trim()
              : action === 'reject' && remarks.trim()
                ? selectedCategory.trim() || null
                : null,
          remarks: remarks.trim() || null,
          supporting_evidence_ids: selectedEvidenceIds,
          flag_decisions: flagDecisions || {},
        },
        onUnauthorized: onSessionExpired,
      })
      onAssessmentUpdated?.(updated)
      setStatusMsg(
        `Review saved: ${updated.review_status} (Human verification: ${updated.human_verification}).`,
      )
    } catch (err) {
      if (err?.status === 401) return
      setErrorMsg(err?.data?.detail || err?.message || 'Failed to save review.')
    } finally {
      setSubmitting(false)
    }
  }

  const persistedConfirmedFlagsCount = (assessment.triggered_flags || []).filter(
    (f) => f.officer_status === 'Confirmed' || (f.confirmed_by_officer && f.officer_status !== 'Rejected'),
  ).length

  const handleGenerateNotice = async (forceZeroFlags = false) => {
    if (!canReview || !noticeEnabled || generatingNotice) return
    if (persistedConfirmedFlagsCount === 0 && !forceZeroFlags) {
      setConfirmZeroFlagsOpen(true)
      return
    }
    setConfirmZeroFlagsOpen(false)
    setGeneratingNotice(true)
    setErrorMsg('')
    try {
      const res = await apiRequest(`/api/scans/${scanId}/notice`, {
        method: 'POST',
        token,
        onUnauthorized: onSessionExpired,
      })
      setGeneratedNotice(res)
      setStatusMsg(
        `Draft Section 79(3)(b) notice #${res.id} generated (${res.template}).`,
      )
    } catch (err) {
      if (err?.status === 401) return
      setErrorMsg(
        err?.data?.detail || err?.message || 'Failed to generate draft notice.',
      )
    } finally {
      setGeneratingNotice(false)
    }
  }

  const handleDownloadArtifact = async (key, url, fallbackName) => {
    if (!canReview || downloadingKey) return
    setDownloadingKey(key)
    setErrorMsg('')
    try {
      await downloadAuthenticatedFile(url, fallbackName, token, onSessionExpired)
    } catch (err) {
      setErrorMsg(err?.message || 'Download failed.')
    } finally {
      setDownloadingKey('')
    }
  }

  const noticeEnabled = Boolean(assessment.notice_enabled)
  const classificationReasons = Array.isArray(assessment.classification_reasons)
    ? assessment.classification_reasons
    : []
  const reviews = Array.isArray(assessment.reviews) ? assessment.reviews : []

  return (
    <section
      aria-label="Officer human verification and review"
      className="overflow-hidden rounded-xl border border-indigo-300 bg-white shadow-sm"
    >
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-indigo-200 bg-indigo-50/70 px-5 py-3.5">
        <div className="flex items-center gap-2">
          <ClipboardCheck className="h-5 w-5 text-indigo-800" aria-hidden="true" />
          <div>
            <h4 className="text-base font-bold text-slate-950">
              AI Classification &amp; Officer Verification (Phase 7)
            </h4>
            <p className="text-xs font-semibold text-amber-900">
              Recommendation only. Needs officer verification.
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 text-xs font-bold">
          <span className="rounded border border-slate-300 bg-white px-2.5 py-1 text-slate-900">
            Review: {assessment.review_status || 'Pending'}
          </span>
          <span
            className={`rounded border px-2.5 py-1 ${
              assessment.human_verification === 'Confirmed'
                ? 'border-emerald-400 bg-emerald-100 text-emerald-950'
                : assessment.human_verification === 'Rejected'
                  ? 'border-rose-400 bg-rose-100 text-rose-950'
                  : 'border-amber-400 bg-amber-100 text-amber-950'
            }`}
          >
            Human Verification: {assessment.human_verification || 'Pending'}
          </span>
        </div>
      </div>

      <div className="space-y-4 p-5">
        {/* AI Recommendation vs Officer Final Type */}
        <div className="grid grid-cols-1 gap-3 rounded-lg border border-slate-200 bg-slate-50 p-3.5 text-xs md:grid-cols-3">
          <div>
            <p className="font-bold uppercase text-slate-500">AI Website Type (Recommendation)</p>
            <p className="mt-1 text-sm font-bold text-slate-950">
              {assessment.ai_website_type || assessment.website_type || '—'}
            </p>
            <p className="mt-0.5 text-slate-600">
              Fraud Type: <strong>{assessment.fraud_type || '—'}</strong> · AI Confidence:{' '}
              <strong>{assessment.confidence}</strong>
            </p>
          </div>
          <div>
            <p className="font-bold uppercase text-slate-500">Officer Final Category</p>
            <p className="mt-1 text-sm font-bold text-indigo-950">
              {assessment.final_category || 'Pending officer decision'}
            </p>
          </div>
          <div>
            <p className="font-bold uppercase text-slate-500">Classification Signals (12 Inputs)</p>
            {classificationReasons.length > 0 ? (
              <ul className="mt-1 list-inside list-disc space-y-0.5 text-slate-800">
                {classificationReasons.slice(0, 4).map((r, i) => (
                  <li key={i}>{r}</li>
                ))}
              </ul>
            ) : (
              <p className="mt-1 text-slate-600">Evaluated from domain, content, payment &amp; intel rules.</p>
            )}
          </div>
        </div>

        {!canReview && (
          <div className="flex items-center gap-2 rounded-lg border border-amber-300 bg-amber-50 px-3.5 py-2.5 text-xs font-semibold text-amber-950">
            <Lock className="h-4 w-4 shrink-0 text-amber-700" aria-hidden="true" />
            <span>
              Viewer role is read-only. Officer or Admin role is required to confirm, reject, modify categories, or confirm red flags.
            </span>
          </div>
        )}

        {errorMsg && (
          <div
            role="alert"
            className="flex items-start gap-2 rounded-lg border border-red-300 bg-red-50 px-3.5 py-2.5 text-xs font-semibold text-red-900"
          >
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-red-700" aria-hidden="true" />
            <span>{errorMsg}</span>
          </div>
        )}

        {statusMsg && (
          <div
            role="status"
            className="flex items-center gap-2 rounded-lg border border-emerald-300 bg-emerald-50 px-3.5 py-2.5 text-xs font-semibold text-emerald-950"
          >
            <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-700" aria-hidden="true" />
            <span>{statusMsg}</span>
          </div>
        )}

        {/* Officer Controls: Select Category, Remarks, Attach Supporting Evidence */}
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          <div className="space-y-3">
            <div>
              <label
                htmlFor="officer-category-select"
                className="mb-1 block text-xs font-bold uppercase text-slate-700"
              >
                Select Another Category / Modify Classification (21 Types)
              </label>
              <select
                id="officer-category-select"
                disabled={!canReview || submitting}
                value={selectedCategory}
                onChange={(e) => setSelectedCategory(e.target.value)}
                className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 disabled:bg-slate-100"
              >
                <option value="">-- Choose category --</option>
                {categories.map((c) => (
                  <option key={c.id} value={c.name}>
                    {c.name}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label
                htmlFor="officer-remarks-box"
                className="mb-1 block text-xs font-bold uppercase text-slate-700"
              >
                Officer Remarks / Reasoning
              </label>
              <textarea
                id="officer-remarks-box"
                rows={3}
                disabled={!canReview || submitting}
                value={remarks}
                onChange={(e) => setRemarks(e.target.value)}
                placeholder="Document verification findings, justification for modification/rejection, or evidence notes..."
                className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm text-slate-900 disabled:bg-slate-100"
              />
            </div>
          </div>

          <div className="space-y-2 rounded-lg border border-slate-200 bg-slate-50 p-3.5">
            <p className="flex items-center gap-1.5 text-xs font-bold uppercase text-slate-700">
              <Paperclip className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Attach Supporting Evidence from Scan #{scanId}</span>
            </p>
            {scanEvidence.length === 0 ? (
              <p className="text-xs text-slate-600">
                No stored evidence files attached to this scan yet.
              </p>
            ) : (
              <ul className="space-y-1.5 text-xs">
                {scanEvidence.map((ev) => (
                  <li key={ev.id} className="flex items-center gap-2">
                    <input
                      id={`ev-attach-${ev.id}`}
                      type="checkbox"
                      disabled={!canReview || submitting}
                      checked={selectedEvidenceIds.includes(ev.id)}
                      onChange={() => toggleEvidenceId(ev.id)}
                      className="h-4 w-4 rounded border-slate-400 text-indigo-800"
                    />
                    <label htmlFor={`ev-attach-${ev.id}`} className="cursor-pointer font-mono text-slate-800">
                      <span className="font-bold">{ev.filename}</span> ({ev.type}, sha256:{ev.sha256.slice(0, 12)}...)
                    </label>
                  </li>
                ))}
              </ul>
            )}
            <p className="pt-1 text-[11px] text-slate-600">
              Tip: Use the <strong>Confirm / Reject</strong> checkboxes on individual red flags above before saving your decision.
            </p>
          </div>
        </div>

        {/* Review Action Buttons + Locked Generate Notice */}
        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-slate-200 pt-4">
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              disabled={!canReview || submitting}
              onClick={() => submitReview('accept')}
              className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-700 px-3.5 py-2 text-xs font-bold text-white transition hover:bg-emerald-800 disabled:opacity-50"
            >
              {submitting ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <CheckCircle2 className="h-3.5 w-3.5" />}
              <span>Accept AI classification</span>
            </button>

            <button
              type="button"
              disabled={!canReview || submitting}
              onClick={() => submitReview('modify')}
              className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-800 px-3.5 py-2 text-xs font-bold text-white transition hover:bg-indigo-900 disabled:opacity-50"
            >
              <span>Modify / Select another category</span>
            </button>

            <button
              type="button"
              disabled={!canReview || submitting}
              onClick={() => submitReview('reject')}
              className="inline-flex items-center gap-1.5 rounded-lg bg-rose-700 px-3.5 py-2 text-xs font-bold text-white transition hover:bg-rose-800 disabled:opacity-50"
            >
              <XCircle className="h-3.5 w-3.5" />
              <span>Reject</span>
            </button>

            <button
              type="button"
              disabled={!canReview || submitting}
              onClick={() => submitReview('needs_examination')}
              className="inline-flex items-center gap-1.5 rounded-lg border border-amber-500 bg-amber-50 px-3.5 py-2 text-xs font-bold text-amber-950 transition hover:bg-amber-100 disabled:opacity-50"
            >
              <HelpCircle className="h-3.5 w-3.5" />
              <span>Requires Further Examination</span>
            </button>

            <button
              type="button"
              disabled={!canReview || submitting}
              onClick={() => submitReview('benign')}
              className="inline-flex items-center gap-1.5 rounded-lg border border-sky-500 bg-sky-50 px-3.5 py-2 text-xs font-bold text-sky-950 transition hover:bg-sky-100 disabled:opacity-50"
            >
              <ShieldCheck className="h-3.5 w-3.5" />
              <span>Benign / False Positive</span>
            </button>
          </div>

          <div className="flex flex-col items-end gap-1">
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                disabled={!noticeEnabled || !canReview || generatingNotice}
                onClick={() => handleGenerateNotice(false)}
                title={
                  noticeEnabled
                    ? 'Generate Section 79(3)(b) draft notice (DOCX & PDF)'
                    : 'Locked until an Officer or Admin saves a Confirmed review'
                }
                className={`inline-flex items-center gap-1.5 rounded-lg px-4 py-2 text-xs font-bold transition ${
                  noticeEnabled && canReview
                    ? 'bg-slate-900 text-white hover:bg-slate-800 disabled:opacity-60'
                    : 'cursor-not-allowed border border-slate-300 bg-slate-100 text-slate-500'
                }`}
              >
                {generatingNotice ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                ) : noticeEnabled ? (
                  <FileText className="h-3.5 w-3.5" />
                ) : (
                  <Lock className="h-3.5 w-3.5" />
                )}
                <span>{generatingNotice ? 'Generating...' : t(lang, 'generateNotice')}</span>
              </button>

              {noticeEnabled && canReview && (
                <button
                  type="button"
                  disabled={Boolean(downloadingKey)}
                  onClick={() =>
                    handleDownloadArtifact(
                      'zip',
                      `/api/scans/${scanId}/case-zip`,
                      `resilex_case_scan_${scanId}.zip`,
                    )
                  }
                  className="inline-flex items-center gap-1.5 rounded-lg border border-slate-400 bg-white px-3.5 py-2 text-xs font-bold text-slate-900 transition hover:bg-slate-100 disabled:opacity-50"
                >
                  {downloadingKey === 'zip' ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <Archive className="h-3.5 w-3.5" />
                  )}
                  <span>Case ZIP</span>
                </button>
              )}
            </div>
            <span className="text-[11px] text-slate-600">
              {noticeEnabled
                ? 'Unlocked (Confirmed review saved — placeholder Section 79(3)(b) DOCX/PDF & Case ZIP ready).'
                : 'Locked until review is Confirmed.'}
            </span>
          </div>
        </div>

        {confirmZeroFlagsOpen && noticeEnabled && canReview && (
          <div
            role="alertdialog"
            aria-label="Confirm generating notice with zero confirmed red flags"
            className="space-y-3 rounded-lg border border-amber-400 bg-amber-50 p-4 text-xs text-amber-950"
          >
            <div className="flex items-start gap-2">
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-700" aria-hidden="true" />
              <div className="space-y-1">
                <p className="font-bold">
                  Warning: 0 red flags are confirmed for this scan.
                </p>
                <p>
                  No individual red flags are marked Confirmed on the saved review, so the draft notice will list 0 confirmed red flags. Tick <strong>Confirm</strong> on red flags above and re-save your review, or confirm below to proceed anyway.
                </p>
              </div>
            </div>
            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                disabled={generatingNotice}
                onClick={() => handleGenerateNotice(true)}
                className="rounded-lg bg-amber-800 px-3.5 py-1.5 text-xs font-bold text-white transition hover:bg-amber-900 disabled:opacity-60"
              >
                {generatingNotice ? 'Generating...' : 'Confirm & generate with 0 flags'}
              </button>
              <button
                type="button"
                disabled={generatingNotice}
                onClick={() => setConfirmZeroFlagsOpen(false)}
                className="rounded-lg border border-amber-400 bg-white px-3.5 py-1.5 text-xs font-bold text-amber-950 transition hover:bg-amber-100"
              >
                Cancel
              </button>
            </div>
          </div>
        )}

        {generatedNotice && canReview && (
          <div className="space-y-2 rounded-lg border border-indigo-200 bg-indigo-50/60 p-4 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-2">
                <span className="rounded border border-rose-300 bg-rose-50 px-2 py-0.5 font-bold text-rose-900">
                  {generatedNotice.draft_banner}
                </span>
                <span className="font-bold text-slate-950">
                  Notice #{generatedNotice.id} · Template: <code>{generatedNotice.template}</code>
                </span>
                <span className="text-slate-700">
                  Confirmed flags included: <strong>{generatedNotice.confirmed_flags_count}</strong>
                </span>
              </div>

              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  disabled={Boolean(downloadingKey)}
                  onClick={() =>
                    handleDownloadArtifact(
                      'docx',
                      `/api/notices/${generatedNotice.id}/download?format=docx`,
                      generatedNotice.docx_filename,
                    )
                  }
                  className="inline-flex items-center gap-1 rounded border border-slate-400 bg-white px-2.5 py-1 font-bold text-slate-900 hover:bg-slate-100"
                >
                  <Download className="h-3.5 w-3.5" />
                  <span>Download DOCX</span>
                </button>
                <button
                  type="button"
                  disabled={Boolean(downloadingKey)}
                  onClick={() =>
                    handleDownloadArtifact(
                      'pdf',
                      `/api/notices/${generatedNotice.id}/download?format=pdf`,
                      generatedNotice.pdf_filename,
                    )
                  }
                  className="inline-flex items-center gap-1 rounded bg-indigo-800 px-2.5 py-1 font-bold text-white hover:bg-indigo-900"
                >
                  <Download className="h-3.5 w-3.5" />
                  <span>Download PDF</span>
                </button>
              </div>
            </div>
            {generatedNotice.font_warning && (
              <p className="font-semibold text-amber-900">{generatedNotice.font_warning}</p>
            )}
            {generatedNotice.rendered_preview && (
              <pre className="max-h-48 overflow-auto whitespace-pre-wrap rounded border border-slate-300 bg-white p-3 font-mono text-[11px] text-slate-900">
                {generatedNotice.rendered_preview}
              </pre>
            )}
          </div>
        )}

        {/* Saved Review Audit History */}
        {reviews.length > 0 && (
          <div className="border-t border-slate-200 pt-3">
            <h5 className="text-xs font-bold uppercase text-slate-600">
              Saved Officer Review Decisions ({reviews.length})
            </h5>
            <ul className="mt-2 space-y-2 text-xs">
              {reviews.map((rv) => (
                <li
                  key={rv.id}
                  className="rounded-lg border border-slate-200 bg-slate-50 px-3.5 py-2.5"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-bold text-slate-950">
                      {rv.decision} · Final: {rv.final_category || '—'}
                    </span>
                    <span className="flex items-center gap-1 font-mono text-[11px] text-slate-600">
                      <Clock className="h-3 w-3" aria-hidden="true" />
                      <span>
                        {rv.officer} @ {formatUtc(rv.reviewed_at)}
                      </span>
                    </span>
                  </div>
                  {rv.remarks && <p className="mt-1 text-slate-800">Remarks: {rv.remarks}</p>}
                  {rv.supporting_evidence && (
                    <p className="mt-0.5 font-mono text-[11px] text-slate-700">
                      Evidence: {rv.supporting_evidence}
                    </p>
                  )}
                </li>
              ))}
            </ul>
          </div>
        )}
      </div>
    </section>
  )
}
