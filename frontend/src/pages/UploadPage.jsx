import { useCallback, useEffect, useRef, useState } from 'react'
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Cpu,
  Eye,
  FileSpreadsheet,
  FolderSearch,
  Loader2,
  Play,
  RefreshCw,
  Table2,
  UploadCloud,
  X,
} from 'lucide-react'
import { apiRequest } from '../api/client'

const PIPELINE_STAGES = [
  { id: 'validating', label: 'Validating' },
  { id: 'ingesting', label: 'Ingesting' },
  { id: 'regex_extraction', label: 'Regex Extraction' },
  { id: 'llm_extraction', label: 'Local LLM Hard Cases' },
  { id: 'done', label: 'Done' },
]

const STAGE_ORDER = {
  validating: 0,
  ingesting: 1,
  regex_extraction: 2,
  llm_extraction: 3,
  done: 4,
}

function getStageStatus(stageId, job) {
  if (!job) return 'pending'
  if (job.status === 'completed' || job.stage === 'done') {
    return 'completed'
  }
  const currentIdx = STAGE_ORDER[job.stage] ?? 0
  const idx = STAGE_ORDER[stageId] ?? 0
  if (job.status === 'failed' || job.stage === 'failed') {
    if (idx < currentIdx) return 'completed'
    if (idx === currentIdx) return 'failed'
    return 'pending'
  }
  if (idx < currentIdx) return 'completed'
  if (idx === currentIdx) return 'active'
  return 'pending'
}

/**
 * Phase 2 Upload Page:
 * - Drag-and-drop / file picker for .xlsx and .csv
 * - POST /api/ingestion/preview with 5-row preview & editable column mapping
 * - LLM mode toggle (auto / regex only) & Start Analysis calling POST /api/ingestion/upload
 * - Live per-stage progress polling via GET /api/ingestion/jobs/{job_id}
 * - Optional Watch Folder scan calling POST /api/ingestion/watch-scan
 */
export default function UploadPage({
  token,
  user,
  onSessionExpired,
  onIngestionComplete,
  onOpenIndicators,
}) {
  const fileInputRef = useRef(null)
  const pollTimerRef = useRef(null)

  const roleKey = (user?.role || 'viewer').toLowerCase()
  const canUpload = roleKey === 'admin' || roleKey === 'officer'

  const [isDragging, setIsDragging] = useState(false)
  const [selectedFile, setSelectedFile] = useState(null)
  const [previewLoading, setPreviewLoading] = useState(false)
  const [previewError, setPreviewError] = useState('')
  const [preview, setPreview] = useState(null)
  const [mapping, setMapping] = useState({})

  const [llmMode, setLlmMode] = useState('auto')
  const [startingUpload, setStartingUpload] = useState(false)
  const [uploadError, setUploadError] = useState('')
  const [job, setJob] = useState(null)

  const [watchScanning, setWatchScanning] = useState(false)
  const [watchError, setWatchError] = useState('')
  const [watchResult, setWatchResult] = useState(null)

  const stopPolling = useCallback(() => {
    if (pollTimerRef.current) {
      clearTimeout(pollTimerRef.current)
      pollTimerRef.current = null
    }
  }, [])

  useEffect(() => {
    return () => stopPolling()
  }, [stopPolling])

  const pollJob = useCallback(
    async (jobId) => {
      try {
        const data = await apiRequest(`/api/ingestion/jobs/${jobId}`, {
          method: 'GET',
          token,
          onUnauthorized: onSessionExpired,
        })
        setJob(data)
        if (data.status === 'completed') {
          stopPolling()
          if (onIngestionComplete) onIngestionComplete()
          return
        }
        if (data.status === 'failed') {
          stopPolling()
          return
        }
        pollTimerRef.current = setTimeout(() => {
          pollJob(jobId)
        }, 600)
      } catch (err) {
        if (err?.status === 401) {
          stopPolling()
          return
        }
        setUploadError(err?.message || 'Lost connection while polling job progress.')
        stopPolling()
      }
    },
    [token, onSessionExpired, onIngestionComplete, stopPolling],
  )

  const handleFileSelected = async (file) => {
    if (!file || !canUpload) return
    stopPolling()
    setSelectedFile(file)
    setPreviewError('')
    setUploadError('')
    setJob(null)
    setPreviewLoading(true)

    try {
      const formData = new FormData()
      formData.append('file', file)
      const data = await apiRequest('/api/ingestion/preview', {
        method: 'POST',
        body: formData,
        token,
        onUnauthorized: onSessionExpired,
      })
      setPreview(data)
      setMapping(data?.suggested_mapping || {})
    } catch (err) {
      if (err?.status === 401) return
      setPreview(null)
      setMapping({})
      setPreviewError(
        err?.data?.detail ||
          err?.message ||
          'Failed to preview file. Make sure it is a valid .xlsx or .csv file without macros.',
      )
    } finally {
      setPreviewLoading(false)
    }
  }

  const handleReset = () => {
    stopPolling()
    setSelectedFile(null)
    setPreview(null)
    setMapping({})
    setPreviewError('')
    setUploadError('')
    setJob(null)
    if (fileInputRef.current) {
      fileInputRef.current.value = ''
    }
  }

  const handleDrop = (event) => {
    event.preventDefault()
    setIsDragging(false)
    if (!canUpload) return
    const dropped = event.dataTransfer?.files?.[0]
    if (dropped) {
      handleFileSelected(dropped)
    }
  }

  const handleStartAnalysis = async () => {
    if (!selectedFile || !preview || !canUpload) return
    stopPolling()
    setStartingUpload(true)
    setUploadError('')
    setJob(null)

    try {
      const formData = new FormData()
      formData.append('file', selectedFile)
      formData.append('mapping_json', JSON.stringify(mapping))
      formData.append('use_llm', llmMode)

      const started = await apiRequest('/api/ingestion/upload', {
        method: 'POST',
        body: formData,
        token,
        onUnauthorized: onSessionExpired,
      })

      setJob({
        job_id: started.job_id,
        upload_batch: started.upload_batch,
        filename: started.filename,
        status: started.status || 'queued',
        stage: 'validating',
        percent: 5,
        processed_rows: 0,
        total_rows: started.total_rows || preview.total_rows || 0,
        complaints_created: 0,
        complaints_skipped: 0,
        indicators_created: 0,
        error: null,
      })

      pollJob(started.job_id)
    } catch (err) {
      if (err?.status === 401) return
      setUploadError(
        err?.data?.detail ||
          err?.message ||
          'Failed to start complaint ingestion job.',
      )
    } finally {
      setStartingUpload(false)
    }
  }

  const handleWatchScan = async () => {
    if (!canUpload) return
    setWatchScanning(true)
    setWatchError('')
    setWatchResult(null)
    try {
      const data = await apiRequest(
        `/api/ingestion/watch-scan?use_llm=${encodeURIComponent(llmMode)}`,
        {
          method: 'POST',
          token,
          onUnauthorized: onSessionExpired,
        },
      )
      setWatchResult(data)
      if ((data?.complaints_created ?? 0) > 0 && onIngestionComplete) {
        onIngestionComplete()
      }
    } catch (err) {
      if (err?.status === 401) return
      setWatchError(
        err?.data?.detail ||
          err?.message ||
          'Failed to scan watch folder.',
      )
    } finally {
      setWatchScanning(false)
    }
  }

  const isJobRunning =
    job && (job.status === 'queued' || job.status === 'running')

  const unmappedRequired = (preview?.canonical_fields || []).filter(
    (field) => field.required && !mapping[field.key],
  )

  return (
    <div className="mx-auto max-w-6xl space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h2 className="text-2xl font-bold text-slate-950">
            Upload Daily Complaint File
          </h2>
          <p className="mt-1 text-base text-slate-700">
            Import NCRP-style <code>.xlsx</code> or <code>.csv</code> complaint
            files, verify column mappings, and run local indicator extraction.
          </p>
        </div>

        {canUpload && (
          <button
            type="button"
            onClick={handleWatchScan}
            disabled={watchScanning || isJobRunning}
            className="inline-flex items-center gap-2 rounded-lg border border-slate-400 bg-white px-4 py-2.5 text-base font-semibold text-slate-900 transition hover:bg-slate-100 disabled:cursor-not-allowed disabled:opacity-60"
          >
            {watchScanning ? (
              <Loader2 className="h-5 w-5 animate-spin text-indigo-800" aria-hidden="true" />
            ) : (
              <FolderSearch className="h-5 w-5 text-indigo-800" aria-hidden="true" />
            )}
            <span>{watchScanning ? 'Scanning Watch Folder...' : 'Scan Watch Folder'}</span>
          </button>
        )}
      </div>

      {!canUpload && (
        <div
          className="flex items-start gap-3 rounded-xl border border-amber-400 bg-amber-50 p-5 text-amber-950"
          role="note"
        >
          <Eye className="mt-0.5 h-5 w-5 shrink-0 text-amber-800" aria-hidden="true" />
          <div>
            <p className="text-base font-bold">
              Read-Only Access (VIEWER Role)
            </p>
            <p className="mt-1 text-sm text-amber-900">
              Uploading complaint files and scanning the watch folder require an{' '}
              <strong>Officer</strong> or <strong>Admin</strong> account. You can
              browse already ingested complaints and extracted indicators in the{' '}
              <strong>Indicators</strong> tab.
            </p>
          </div>
        </div>
      )}

      {watchError && (
        <div
          className="flex items-start gap-3 rounded-xl border border-red-300 bg-red-50 p-4 text-base text-red-900"
          role="alert"
        >
          <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0" aria-hidden="true" />
          <p>{watchError}</p>
        </div>
      )}

      {watchResult && (
        <section
          aria-label="Watch folder scan results"
          className="rounded-xl border border-indigo-300 bg-indigo-50 p-5 text-indigo-950"
        >
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h3 className="text-lg font-bold">Watch Folder Scan Complete</h3>
              <p className="text-sm text-indigo-900">
                Folder: <code>{watchResult.watch_folder}</code>
              </p>
            </div>
            {watchResult.upload_batches?.length > 0 && onOpenIndicators && (
              <button
                type="button"
                onClick={() => onOpenIndicators(watchResult.upload_batches[0])}
                className="inline-flex items-center gap-2 rounded-lg bg-indigo-800 px-4 py-2 text-sm font-semibold text-white transition hover:bg-indigo-900"
              >
                <span>View Extracted Indicators</span>
                <ArrowRight className="h-4 w-4" aria-hidden="true" />
              </button>
            )}
          </div>
          <div className="mt-4 grid grid-cols-2 gap-3 sm:grid-cols-4">
            <div className="rounded-lg border border-indigo-200 bg-white px-4 py-3">
              <p className="text-xs font-semibold uppercase text-slate-600">Files Scanned</p>
              <p className="mt-1 text-2xl font-bold text-slate-950">{watchResult.scanned_files}</p>
            </div>
            <div className="rounded-lg border border-indigo-200 bg-white px-4 py-3">
              <p className="text-xs font-semibold uppercase text-slate-600">Processed Files</p>
              <p className="mt-1 text-2xl font-bold text-slate-950">{watchResult.processed_files?.length ?? 0}</p>
            </div>
            <div className="rounded-lg border border-indigo-200 bg-white px-4 py-3">
              <p className="text-xs font-semibold uppercase text-slate-600">Complaints Added</p>
              <p className="mt-1 text-2xl font-bold text-emerald-800">{watchResult.complaints_created}</p>
            </div>
            <div className="rounded-lg border border-indigo-200 bg-white px-4 py-3">
              <p className="text-xs font-semibold uppercase text-slate-600">Indicators Found</p>
              <p className="mt-1 text-2xl font-bold text-indigo-800">{watchResult.indicators_created}</p>
            </div>
          </div>
          {watchResult.scanned_files === 0 && (
            <p className="mt-3 text-sm text-indigo-900">
              No pending <code>.xlsx</code> or <code>.csv</code> files found in the watch folder.
            </p>
          )}
          {watchResult.errors?.length > 0 && (
            <ul className="mt-3 space-y-1 text-sm text-red-900">
              {watchResult.errors.map((item, idx) => (
                <li key={`${item.filename}-${idx}`}>
                  <strong>{item.filename}:</strong> {item.error}
                </li>
              ))}
            </ul>
          )}
        </section>
      )}

      {/* Step 1: Dropzone / File Picker */}
      {canUpload && (
        <section
          aria-label="Complaint file selector"
          className="rounded-xl border border-slate-300 bg-white p-6 shadow-sm"
        >
          <div
            onDragOver={(e) => {
              e.preventDefault()
              setIsDragging(true)
            }}
            onDragLeave={() => setIsDragging(false)}
            onDrop={handleDrop}
            className={`flex flex-col items-center justify-center rounded-xl border-2 border-dashed p-8 text-center transition ${
              isDragging
                ? 'border-indigo-700 bg-indigo-50'
                : 'border-slate-300 bg-slate-50 hover:border-indigo-500'
            }`}
          >
            <div className="flex h-14 w-14 items-center justify-center rounded-full bg-indigo-100 text-indigo-800">
              {previewLoading ? (
                <Loader2 className="h-7 w-7 animate-spin" aria-hidden="true" />
              ) : (
                <UploadCloud className="h-7 w-7" aria-hidden="true" />
              )}
            </div>

            <h3 className="mt-4 text-lg font-bold text-slate-950">
              {selectedFile
                ? selectedFile.name
                : 'Drag and drop an XLSX or CSV file here'}
            </h3>
            <p className="mt-1 text-sm text-slate-700">
              Only macro-free <code>.xlsx</code> and UTF-8 <code>.csv</code> files are accepted.
            </p>

            <input
              ref={fileInputRef}
              type="file"
              accept=".xlsx,.csv"
              className="hidden"
              onChange={(e) => {
                const file = e.target.files?.[0]
                if (file) handleFileSelected(file)
              }}
            />

            <div className="mt-5 flex flex-wrap items-center justify-center gap-3">
              <button
                type="button"
                onClick={() => fileInputRef.current?.click()}
                disabled={previewLoading || isJobRunning}
                className="inline-flex items-center gap-2 rounded-lg bg-indigo-800 px-5 py-2.5 text-base font-semibold text-white transition hover:bg-indigo-900 disabled:cursor-not-allowed disabled:opacity-60"
              >
                <FileSpreadsheet className="h-5 w-5" aria-hidden="true" />
                <span>{selectedFile ? 'Choose Another File' : 'Select .xlsx / .csv File'}</span>
              </button>

              {selectedFile && !isJobRunning && (
                <button
                  type="button"
                  onClick={handleReset}
                  className="inline-flex items-center gap-2 rounded-lg border border-slate-400 bg-white px-4 py-2.5 text-base font-semibold text-slate-900 transition hover:bg-slate-100"
                >
                  <X className="h-4 w-4" aria-hidden="true" />
                  <span>Clear</span>
                </button>
              )}
            </div>
          </div>

          {previewError && (
            <div
              className="mt-4 flex items-start gap-3 rounded-xl border border-red-300 bg-red-50 p-4 text-base text-red-900"
              role="alert"
            >
              <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0" aria-hidden="true" />
              <p>{previewError}</p>
            </div>
          )}
        </section>
      )}

      {/* Step 2: Preview Rows & Column Mapping */}
      {canUpload && preview && (
        <div className="space-y-6">
          <section
            aria-label="Preview rows"
            className="rounded-xl border border-slate-300 bg-white p-6 shadow-sm"
          >
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-2.5">
                <Table2 className="h-5 w-5 text-indigo-800" aria-hidden="true" />
                <h3 className="text-xl font-bold text-slate-950">
                  File Preview (First {preview.preview_rows?.length ?? 0} of{' '}
                  {preview.total_rows} Rows)
                </h3>
              </div>
              <span className="rounded-md border border-slate-300 bg-slate-100 px-3 py-1 text-sm font-semibold text-slate-800">
                {preview.file_type.toUpperCase()} &middot; {preview.headers?.length ?? 0} columns
              </span>
            </div>

            <div className="mt-4 overflow-x-auto rounded-lg border border-slate-200">
              <table className="min-w-full divide-y divide-slate-200 text-left text-sm">
                <thead className="bg-slate-50 text-xs font-bold uppercase tracking-wider text-slate-700">
                  <tr>
                    {preview.headers.map((header) => (
                      <th key={header} scope="col" className="whitespace-nowrap px-4 py-3">
                        {header}
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 bg-white">
                  {preview.preview_rows.map((row, rowIdx) => (
                    <tr key={rowIdx} className="hover:bg-slate-50">
                      {preview.headers.map((header) => {
                        const cellVal = row?.[header]
                        return (
                          <td
                            key={header}
                            className="max-w-xs truncate px-4 py-2.5 text-slate-800"
                            title={cellVal !== null && cellVal !== undefined ? String(cellVal) : ''}
                          >
                            {cellVal !== null && cellVal !== undefined && String(cellVal) !== ''
                              ? String(cellVal)
                              : '—'}
                          </td>
                        )
                      })}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>

          {/* Column Mapping & Extraction Options */}
          <section
            aria-label="Column mapping and extraction settings"
            className="rounded-xl border border-slate-300 bg-white p-6 shadow-sm"
          >
            <div className="flex flex-wrap items-start justify-between gap-4">
              <div>
                <h3 className="text-xl font-bold text-slate-950">
                  Confirm Column Mapping
                </h3>
                <p className="mt-1 text-sm text-slate-700">
                  Auto-detected mappings are pre-selected. Adjust any dropdown if
                  your NCRP export uses custom column names.
                </p>
              </div>
              {unmappedRequired.length > 0 && (
                <span className="inline-flex items-center gap-1.5 rounded-lg border border-amber-400 bg-amber-50 px-3 py-1.5 text-sm font-semibold text-amber-950">
                  <AlertTriangle className="h-4 w-4 text-amber-700" aria-hidden="true" />
                  <span>
                    Map required field: {unmappedRequired.map((f) => f.label).join(', ')}
                  </span>
                </span>
              )}
            </div>

            <div className="mt-5 grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3">
              {preview.canonical_fields.map((field) => {
                const selectedVal = mapping[field.key] || ''
                const isMissingRequired = field.required && !selectedVal
                return (
                  <div
                    key={field.key}
                    className={`rounded-lg border p-3.5 ${
                      isMissingRequired
                        ? 'border-amber-400 bg-amber-50/60'
                        : 'border-slate-200 bg-slate-50'
                    }`}
                  >
                    <label
                      htmlFor={`map-${field.key}`}
                      className="flex items-center justify-between gap-2 text-sm font-bold text-slate-900"
                    >
                      <span>{field.label}</span>
                      {field.required && (
                        <span className="rounded bg-indigo-100 px-1.5 py-0.5 text-xs font-bold text-indigo-900">
                          Required
                        </span>
                      )}
                    </label>
                    <select
                      id={`map-${field.key}`}
                      value={selectedVal}
                      disabled={isJobRunning}
                      onChange={(e) => {
                        const nextVal = e.target.value || null
                        setMapping((prev) => ({
                          ...prev,
                          [field.key]: nextVal,
                        }))
                      }}
                      className="mt-2 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm font-medium text-slate-900 focus:border-indigo-700 focus:outline-none disabled:opacity-60"
                    >
                      <option value="">-- Not mapped --</option>
                      {preview.headers.map((header) => (
                        <option key={header} value={header}>
                          {header}
                        </option>
                      ))}
                    </select>
                  </div>
                )
              })}
            </div>

            {/* Extraction Mode & Primary Action */}
            <div className="mt-6 flex flex-wrap items-center justify-between gap-4 border-t border-slate-200 pt-5">
              <div className="space-y-1.5">
                <span className="flex items-center gap-2 text-sm font-bold text-slate-900">
                  <Cpu className="h-4 w-4 text-indigo-800" aria-hidden="true" />
                  <span>Indicator Extraction Mode</span>
                </span>
                <div className="flex flex-wrap items-center gap-3">
                  <label className="inline-flex cursor-pointer items-center gap-2 rounded-lg border border-slate-300 bg-slate-50 px-3.5 py-2 text-sm font-semibold text-slate-900">
                    <input
                      type="radio"
                      name="llm-mode"
                      value="auto"
                      checked={llmMode === 'auto'}
                      disabled={isJobRunning}
                      onChange={() => setLlmMode('auto')}
                      className="h-4 w-4 text-indigo-800"
                    />
                    <span>Auto (Regex + Local LLM for Tamil / Hard Cases)</span>
                  </label>
                  <label className="inline-flex cursor-pointer items-center gap-2 rounded-lg border border-slate-300 bg-slate-50 px-3.5 py-2 text-sm font-semibold text-slate-900">
                    <input
                      type="radio"
                      name="llm-mode"
                      value="never"
                      checked={llmMode === 'never'}
                      disabled={isJobRunning}
                      onChange={() => setLlmMode('never')}
                      className="h-4 w-4 text-indigo-800"
                    />
                    <span>Regex Only (Fast Offline Rules)</span>
                  </label>
                </div>
              </div>

              <button
                type="button"
                onClick={handleStartAnalysis}
                disabled={startingUpload || isJobRunning}
                className="inline-flex items-center gap-2 rounded-lg bg-indigo-800 px-6 py-3 text-base font-bold text-white shadow-sm transition hover:bg-indigo-900 disabled:cursor-not-allowed disabled:opacity-60"
              >
                {startingUpload || isJobRunning ? (
                  <Loader2 className="h-5 w-5 animate-spin" aria-hidden="true" />
                ) : (
                  <Play className="h-5 w-5" aria-hidden="true" />
                )}
                <span>
                  {startingUpload
                    ? 'Starting...'
                    : isJobRunning
                      ? 'Analysis Running...'
                      : 'Start Analysis'}
                </span>
              </button>
            </div>

            {uploadError && (
              <div
                className="mt-4 flex items-start gap-3 rounded-xl border border-red-300 bg-red-50 p-4 text-base text-red-900"
                role="alert"
              >
                <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0" aria-hidden="true" />
                <p>{uploadError}</p>
              </div>
            )}
          </section>
        </div>
      )}

      {/* Step 3: Live Progress per Stage & Summary Counts */}
      {job && (
        <section
          aria-label="Ingestion progress and results"
          className="rounded-xl border border-slate-300 bg-white p-6 shadow-sm"
        >
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div>
              <h3 className="text-xl font-bold text-slate-950">
                {job.status === 'completed'
                  ? 'Analysis Complete'
                  : job.status === 'failed'
                    ? 'Analysis Failed'
                    : 'Running Ingestion & Extraction'}
              </h3>
              <p className="mt-0.5 text-sm text-slate-700">
                Batch: <code>{job.upload_batch}</code> &middot; File:{' '}
                <strong>{job.filename}</strong>
              </p>
            </div>

            <div className="flex items-center gap-3">
              <span className="text-lg font-bold text-indigo-900">
                {job.percent}%
              </span>
              {job.status === 'completed' && onOpenIndicators && (
                <button
                  type="button"
                  onClick={() => onOpenIndicators(job.upload_batch)}
                  className="inline-flex items-center gap-2 rounded-lg bg-emerald-700 px-4 py-2.5 text-base font-semibold text-white transition hover:bg-emerald-800"
                >
                  <span>Open Extracted Indicators</span>
                  <ArrowRight className="h-5 w-5" aria-hidden="true" />
                </button>
              )}
            </div>
          </div>

          {/* Overall progress bar */}
          <div className="mt-4 h-3 w-full overflow-hidden rounded-full bg-slate-200">
            <div
              className={`h-full transition-all duration-300 ${
                job.status === 'failed'
                  ? 'bg-red-600'
                  : job.status === 'completed'
                    ? 'bg-emerald-600'
                    : 'bg-indigo-700'
              }`}
              style={{ width: `${Math.min(100, Math.max(0, job.percent || 0))}%` }}
            />
          </div>

          {/* Per-stage progress tracker */}
          <ol className="mt-5 grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-5">
            {PIPELINE_STAGES.map((stage, idx) => {
              const stageStatus = getStageStatus(stage.id, job)
              return (
                <li
                  key={stage.id}
                  className={`rounded-lg border p-3.5 ${
                    stageStatus === 'completed'
                      ? 'border-emerald-400 bg-emerald-50 text-emerald-950'
                      : stageStatus === 'active'
                        ? 'border-indigo-500 bg-indigo-50 text-indigo-950'
                        : stageStatus === 'failed'
                          ? 'border-red-400 bg-red-50 text-red-950'
                          : 'border-slate-200 bg-slate-50 text-slate-600'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-bold uppercase">
                      Stage {idx + 1}
                    </span>
                    {stageStatus === 'completed' ? (
                      <CheckCircle2 className="h-4 w-4 text-emerald-700" aria-hidden="true" />
                    ) : stageStatus === 'active' ? (
                      <Loader2 className="h-4 w-4 animate-spin text-indigo-700" aria-hidden="true" />
                    ) : stageStatus === 'failed' ? (
                      <AlertTriangle className="h-4 w-4 text-red-700" aria-hidden="true" />
                    ) : (
                      <RefreshCw className="h-3.5 w-3.5 text-slate-400" aria-hidden="true" />
                    )}
                  </div>
                  <p className="mt-1 text-sm font-bold">{stage.label}</p>
                  <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-white/80">
                    <div
                      className={`h-full transition-all duration-300 ${
                        stageStatus === 'completed'
                          ? 'w-full bg-emerald-600'
                          : stageStatus === 'active'
                            ? 'w-2/3 bg-indigo-600'
                            : stageStatus === 'failed'
                              ? 'w-full bg-red-600'
                              : 'w-0'
                      }`}
                    />
                  </div>
                </li>
              )
            })}
          </ol>

          {job.error && (
            <div
              className="mt-4 flex items-start gap-3 rounded-xl border border-red-300 bg-red-50 p-4 text-base text-red-900"
              role="alert"
            >
              <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0" aria-hidden="true" />
              <p>{job.error}</p>
            </div>
          )}

          {/* Summary counts */}
          <div className="mt-5 grid grid-cols-2 gap-4 sm:grid-cols-4">
            <div className="rounded-lg border border-slate-200 bg-slate-50 px-4 py-3">
              <p className="text-xs font-semibold uppercase text-slate-600">
                Processed Rows
              </p>
              <p className="mt-1 text-2xl font-bold text-slate-950">
                {job.processed_rows} / {job.total_rows}
              </p>
            </div>
            <div className="rounded-lg border border-slate-200 bg-slate-50 px-4 py-3">
              <p className="text-xs font-semibold uppercase text-slate-600">
                Complaints Created
              </p>
              <p className="mt-1 text-2xl font-bold text-emerald-800">
                {job.complaints_created}
              </p>
            </div>
            <div className="rounded-lg border border-slate-200 bg-slate-50 px-4 py-3">
              <p className="text-xs font-semibold uppercase text-slate-600">
                Duplicates Skipped
              </p>
              <p className="mt-1 text-2xl font-bold text-slate-800">
                {job.complaints_skipped}
              </p>
            </div>
            <div className="rounded-lg border border-slate-200 bg-slate-50 px-4 py-3">
              <p className="text-xs font-semibold uppercase text-slate-600">
                Indicators Extracted
              </p>
              <p className="mt-1 text-2xl font-bold text-indigo-800">
                {job.indicators_created}
              </p>
            </div>
          </div>
        </section>
      )}
    </div>
  )
}
