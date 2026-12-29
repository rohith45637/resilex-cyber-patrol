import { useCallback, useEffect, useState } from 'react'
import {
  Activity,
  AlertOctagon,
  AlertTriangle,
  Check,
  CheckCircle2,
  ClipboardCheck,
  Database,
  Eye,
  FileSearch,
  FileText,
  FileWarning,
  Globe,
  Inbox,
  LayoutDashboard,
  Lock,
  LogOut,
  Network,
  Radar,
  RefreshCw,
  ScrollText,
  Settings,
  Shield,
  ShieldCheck,
  Upload,
  UserCheck,
} from 'lucide-react'
import { apiRequest } from '../api/client'
import AuditLogView from '../components/AuditLogView'
import HealthBadge from '../components/HealthBadge'
import IndicatorsView from '../components/IndicatorsView'
import LegalFooter from '../components/LegalFooter'
import IntelPage from './IntelPage'
import NoticesPage from './NoticesPage'
import UploadPage from './UploadPage'
import WebsitesPage from './WebsitesPage'

const GUIDED_STEPS = [
  { id: 'upload', label: 'Upload', description: 'Daily complaint file' },
  { id: 'review', label: 'Review', description: 'Inspect findings & risks' },
  { id: 'verify', label: 'Verify', description: 'Officer decision' },
  { id: 'notice', label: 'Notice', description: 'Section 79(3)(b) draft' },
]

const NAV_ITEMS = [
  { id: 'dashboard', label: 'Dashboard', icon: LayoutDashboard },
  { id: 'upload', label: 'Upload', icon: Upload },
  { id: 'indicators', label: 'Indicators', icon: FileSearch },
  { id: 'intel', label: 'Intel', icon: Database, adminOnly: true },
  { id: 'websites', label: 'Websites', icon: Globe },
  { id: 'network', label: 'Network Graph', icon: Network },
  { id: 'notices', label: 'Notices', icon: FileText },
  { id: 'monitoring', label: 'Monitoring', icon: Radar },
  { id: 'audit', label: 'Audit Log', icon: ScrollText },
  { id: 'settings', label: 'Settings', icon: Settings, adminOnly: true },
  { id: 'health', label: 'Health Check', icon: Activity },
]

const PHASE_NOTES = {
  network:
    'Network Graph connecting domains, IPs, and UPI IDs will be added in later phases.',
  monitoring:
    'Periodic domain monitoring and alerts will be added in later phases.',
  settings:
    'Admin settings for YAML rules, categories, and users will be added in later phases.',
}

const ROLE_CONFIG = {
  admin: {
    label: 'ADMIN',
    icon: ShieldCheck,
    badgeClass: 'border-indigo-400 bg-indigo-50 text-indigo-950',
    description: 'Full access: rules, audit verification, officer review, and settings.',
  },
  officer: {
    label: 'OFFICER',
    icon: UserCheck,
    badgeClass: 'border-emerald-400 bg-emerald-50 text-emerald-950',
    description: 'Operational access: case review, notice drafts, exports, and audit verification.',
  },
  viewer: {
    label: 'VIEWER',
    icon: Eye,
    badgeClass: 'border-amber-400 bg-amber-50 text-amber-950',
    description: 'Read-only access: view dashboards and audit entries only.',
  },
}

/**
 * Phase 2 Dashboard with role badge, role-aware labels, live `/api/dashboard/summary`
 * metrics, Upload & Column Mapping page, Indicators view with inline highlights,
 * Audit Log with hash-chain verification, dynamic guided step bar, and legal footer.
 */
export default function DashboardPage({
  user,
  token,
  onSignOut,
  onSessionExpired,
  health,
}) {
  const [activeNav, setActiveNav] = useState('dashboard')
  const [indicatorBatchFilter, setIndicatorBatchFilter] = useState('')
  const [caseComplaintPk, setCaseComplaintPk] = useState(null)
  const [caseScanId, setCaseScanId] = useState(null)
  const [summary, setSummary] = useState(null)
  const [summaryLoading, setSummaryLoading] = useState(true)
  const [summaryError, setSummaryError] = useState('')

  const roleKey = (user?.role || 'viewer').toLowerCase()
  const roleMeta = ROLE_CONFIG[roleKey] || ROLE_CONFIG.viewer
  const RoleIcon = roleMeta.icon
  const isViewer = roleKey === 'viewer'
  const isAdmin = roleKey === 'admin'
  const canUpload = roleKey === 'admin' || roleKey === 'officer'
  const canManageSettings =
    user?.permissions?.can_manage_settings ?? roleKey === 'admin'

  const loadSummary = useCallback(
    async (signal) => {
      setSummaryLoading(true)
      setSummaryError('')
      try {
        const data = await apiRequest('/api/dashboard/summary', {
          method: 'GET',
          token,
          onUnauthorized: onSessionExpired,
          signal,
        })
        setSummary(data)
      } catch (err) {
        if (err?.name === 'AbortError' || err?.status === 401) return
        setSummaryError(
          err?.message || 'Unable to load dashboard summary metrics.',
        )
      } finally {
        setSummaryLoading(false)
      }
    },
    [token, onSessionExpired],
  )

  useEffect(() => {
    if (activeNav !== 'dashboard' && summary !== null) return
    const controller = new AbortController()
    loadSummary(controller.signal)
    return () => controller.abort()
  }, [activeNav, loadSummary, summary])

  const complaintsCount = summary?.complaints_count ?? 0
  const hasComplaints = complaintsCount > 0

  const handleOpenIndicators = useCallback((batch = '') => {
    setIndicatorBatchFilter(batch || '')
    setCaseComplaintPk(null)
    setCaseScanId(null)
    setActiveNav('indicators')
  }, [])

  const handleOpenCaseFromWebsite = useCallback((row) => {
    setIndicatorBatchFilter('')
    setCaseComplaintPk(row?.complaint_pk || null)
    setCaseScanId(row?.scan_id || null)
    setActiveNav('indicators')
  }, [])

  const statCards = [
    {
      id: 'complaints',
      label: "Today's Complaints",
      value: complaintsCount,
      icon: FileWarning,
      helper:
        complaintsCount === 0
          ? 'No complaint files uploaded yet'
          : 'Total complaints ingested & extracted',
    },
    {
      id: 'websites',
      label: 'Websites Found',
      value: summary?.domains_count ?? 0,
      icon: Globe,
      helper:
        (summary?.domains_count ?? 0) === 0
          ? hasComplaints
            ? 'No domains extracted from complaints yet'
            : 'No URLs extracted or scanned yet'
          : `${summary?.scans_count ?? 0} scans recorded · Correlated with local intel`,
    },
    {
      id: 'risks',
      label: 'Critical/High Risks',
      value: summary?.assessments_count ?? 0,
      icon: AlertOctagon,
      helper:
        (summary?.assessments_count ?? 0) === 0
          ? 'No risk assessments generated yet'
          : 'Assessments generated',
    },
    {
      id: 'reviews',
      label: 'Pending Reviews',
      value: summary?.pending_reviews_count ?? 0,
      icon: ClipboardCheck,
      helper: `AI agrees with officer: ${summary?.ai_agreement_agreed ?? 0} of ${summary?.ai_agreement_total ?? 0}`,
    },
  ]

  const currentGuidedStep =
    activeNav === 'upload'
      ? 'upload'
      : activeNav === 'indicators' || hasComplaints
        ? 'review'
        : 'upload'

  return (
    <div className="flex min-h-screen flex-col bg-slate-100 text-slate-900">
      {/* Top application header */}
      <header className="border-b border-slate-300 bg-white px-6 py-4">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-indigo-900 text-white">
              <Shield className="h-5 w-5" aria-hidden="true" />
            </div>
            <div>
              <h1 className="text-xl font-bold text-slate-950">RESILEX</h1>
              <p className="text-sm font-medium text-slate-700">
                Cyber Patrolling Console &middot; Phase 8 Notices &amp; Consolidated Exports
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <HealthBadge
              status={health.status}
              details={health.details}
              onRefresh={health.refresh}
            />

            <div className="flex flex-wrap items-center gap-2 rounded-lg border border-slate-300 bg-slate-50 px-3.5 py-2 text-base font-medium text-slate-900">
              <span>
                Signed in as <span className="font-bold">{user.username}</span>
              </span>
              <span
                className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-0.5 text-xs font-bold tracking-wide ${roleMeta.badgeClass}`}
                aria-label={`Role: ${roleMeta.label}`}
              >
                <RoleIcon className="h-3.5 w-3.5" aria-hidden="true" />
                <span>{roleMeta.label}</span>
              </span>
            </div>

            <button
              type="button"
              onClick={onSignOut}
              className="inline-flex items-center gap-2 rounded-lg border border-slate-400 bg-white px-4 py-2 text-base font-semibold text-slate-900 transition hover:bg-slate-200"
            >
              <LogOut className="h-5 w-5" aria-hidden="true" />
              <span>Sign Out</span>
            </button>
          </div>
        </div>

        {/* Guided step bar: Upload -> Review -> Verify -> Notice */}
        <nav
          aria-label="Investigation workflow steps"
          className="mt-4 border-t border-slate-200 pt-4"
        >
          <ol className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
            {GUIDED_STEPS.map((step, index) => {
              const isCompleted = step.id === 'upload' && hasComplaints && currentGuidedStep === 'review'
              const isCurrent = step.id === currentGuidedStep
              const targetNav =
                step.id === 'upload'
                  ? 'upload'
                  : step.id === 'review'
                    ? 'indicators'
                    : step.id === 'verify'
                      ? 'websites'
                      : step.id === 'notice'
                        ? 'notices'
                        : null
              const content = (
                <>
                  <span
                    className={`flex h-8 w-8 shrink-0 items-center justify-center rounded-full text-base font-bold ${
                      isCompleted
                        ? 'bg-emerald-700 text-white'
                        : isCurrent
                          ? 'bg-indigo-800 text-white'
                          : 'bg-slate-300 text-slate-900'
                    }`}
                  >
                    {isCompleted ? (
                      <Check className="h-4 w-4" aria-hidden="true" />
                    ) : (
                      index + 1
                    )}
                  </span>
                  <div className="min-w-0 text-left">
                    <p className="text-base font-bold leading-tight">
                      {step.label}
                    </p>
                    <p className="truncate text-sm text-slate-700">
                      {step.description}
                    </p>
                  </div>
                </>
              )
              const boxClass = `flex w-full items-center gap-3 rounded-lg border px-4 py-2.5 transition ${
                isCompleted
                  ? 'border-emerald-500 bg-emerald-50 text-emerald-950 hover:bg-emerald-100/70'
                  : isCurrent
                    ? 'border-indigo-700 bg-indigo-50 text-indigo-950'
                    : 'border-slate-300 bg-slate-50 text-slate-800'
              }`

              return (
                <li key={step.id}>
                  {targetNav ? (
                    <button
                      type="button"
                      onClick={() => {
                        if (targetNav === 'indicators') {
                          handleOpenIndicators('')
                        } else {
                          setActiveNav(targetNav)
                        }
                      }}
                      className={`${boxClass} hover:border-indigo-500`}
                    >
                      {content}
                    </button>
                  ) : (
                    <div className={boxClass}>{content}</div>
                  )}
                </li>
              )
            })}
          </ol>
        </nav>
      </header>

      {/* Main layout: sidebar + workspace */}
      <div className="flex flex-1 flex-col md:flex-row">
        <aside
          aria-label="Main navigation"
          className="w-full border-b border-slate-300 bg-white p-4 md:w-64 md:shrink-0 md:border-b-0 md:border-r"
        >
          <ul className="space-y-1.5">
            {NAV_ITEMS.filter((item) => item.id !== 'intel' || isAdmin).map((item) => {
              const Icon = item.icon
              const isActive = activeNav === item.id
              return (
                <li key={item.id}>
                  <button
                    type="button"
                    onClick={() => {
                      if (item.id === 'indicators') {
                        setIndicatorBatchFilter('')
                      }
                      setActiveNav(item.id)
                    }}
                    aria-current={isActive ? 'page' : undefined}
                    className={`flex w-full items-center justify-between gap-2 rounded-lg px-4 py-3 text-left text-base font-semibold transition ${
                      isActive
                        ? 'bg-indigo-800 text-white'
                        : 'text-slate-800 hover:bg-slate-100'
                    }`}
                  >
                    <span className="flex items-center gap-3">
                      <Icon className="h-5 w-5 shrink-0" aria-hidden="true" />
                      <span>{item.label}</span>
                    </span>
                    {item.adminOnly && (
                      <span
                        className={`inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-xs font-bold ${
                          isActive
                            ? 'bg-indigo-700 text-indigo-100'
                            : 'border border-slate-300 bg-slate-100 text-slate-700'
                        }`}
                      >
                        <Lock className="h-3 w-3" aria-hidden="true" />
                        <span>Admin</span>
                      </span>
                    )}
                  </button>
                </li>
              )
            })}
          </ul>
        </aside>

        <main className="flex-1 p-6 md:p-8">
          {isViewer && (
            <div
              className="mx-auto mb-6 flex max-w-6xl items-start gap-3 rounded-xl border border-amber-400 bg-amber-50 p-4 text-amber-950"
              role="note"
            >
              <Eye
                className="mt-0.5 h-5 w-5 shrink-0 text-amber-800"
                aria-hidden="true"
              />
              <div>
                <p className="font-bold">Read-Only Access (VIEWER Role)</p>
                <p className="mt-0.5 text-sm font-medium text-amber-900">
                  You can view dashboard metrics and audit log entries. Officer
                  reviews, notice generation, hash-chain verification, and
                  Admin settings are disabled for Viewer accounts.
                </p>
              </div>
            </div>
          )}

          {activeNav === 'dashboard' && (
            <div className="mx-auto max-w-6xl space-y-8">
              <div className="flex flex-wrap items-start justify-between gap-4">
                <div>
                  <h2 className="text-2xl font-bold text-slate-950">
                    Dashboard
                  </h2>
                  <p className="mt-1 text-base text-slate-700">
                    Overview of daily cyber patrolling complaints, discovered
                    websites, and pending officer reviews.
                  </p>
                </div>

                <button
                  type="button"
                  onClick={() => loadSummary()}
                  disabled={summaryLoading}
                  className="inline-flex items-center gap-2 rounded-lg border border-slate-400 bg-white px-4 py-2 text-base font-semibold text-slate-900 transition hover:bg-slate-100 disabled:opacity-60"
                >
                  <RefreshCw
                    className={`h-4 w-4 ${summaryLoading ? 'animate-spin' : ''}`}
                    aria-hidden="true"
                  />
                  <span>Refresh Summary</span>
                </button>
              </div>

              {summaryError && (
                <div
                  className="flex items-start gap-3 rounded-xl border border-red-300 bg-red-50 p-4 text-base text-red-900"
                  role="alert"
                >
                  <AlertTriangle
                    className="mt-0.5 h-5 w-5 shrink-0"
                    aria-hidden="true"
                  />
                  <p>{summaryError}</p>
                </div>
              )}

              {/* Summary stat cards fetched from GET /api/dashboard/summary */}
              <section
                aria-label="Summary metrics"
                className="grid grid-cols-1 gap-5 sm:grid-cols-2 xl:grid-cols-4"
              >
                {statCards.map((card) => {
                  const Icon = card.icon
                  return (
                    <div
                      key={card.id}
                      className="rounded-xl border border-slate-300 bg-white p-6 shadow-sm"
                    >
                      <div className="flex items-center justify-between gap-3">
                        <p className="text-base font-semibold text-slate-800">
                          {card.label}
                        </p>
                        <Icon
                          className="h-6 w-6 shrink-0 text-indigo-800"
                          aria-hidden="true"
                        />
                      </div>
                      <p className="mt-3 text-4xl font-bold text-slate-950">
                        {summaryLoading && !summary ? '—' : card.value}
                      </p>
                      <p className="mt-2 text-sm text-slate-700">
                        {card.helper}
                      </p>
                    </div>
                  )
                })}
              </section>

              {/* Phase 2 workspace & ingestion status */}
              <section
                aria-label="Workspace and ingestion status"
                className="rounded-xl border border-slate-300 bg-white p-8 text-center shadow-sm"
              >
                <div className="mx-auto flex h-14 w-14 items-center justify-center rounded-full bg-indigo-50 text-indigo-800">
                  {hasComplaints ? (
                    <FileSearch className="h-7 w-7" aria-hidden="true" />
                  ) : (
                    <Inbox className="h-7 w-7" aria-hidden="true" />
                  )}
                </div>
                <h3 className="mt-4 text-xl font-bold text-slate-950">
                  {hasComplaints
                    ? `${complaintsCount} ${complaintsCount === 1 ? 'complaint' : 'complaints'} ingested and extracted`
                    : 'No complaints uploaded yet'}
                </h3>
                <p className="mx-auto mt-2 max-w-2xl text-base text-slate-700">
                  {hasComplaints ? (
                    <>
                      Review extracted URLs, domains, UPI IDs, social handles,
                      and phone numbers in the <strong>Indicators</strong> tab (
                      <strong>{summary?.audit_entries_count ?? 0}</strong> audit{' '}
                      {(summary?.audit_entries_count ?? 0) === 1
                        ? 'entry'
                        : 'entries'}{' '}
                      recorded).
                    </>
                  ) : (
                    <>
                      Upload a daily NCRP <code>.xlsx</code> or <code>.csv</code>{' '}
                      complaint file to extract URLs, UPI IDs, social handles,
                      and phone numbers (
                      <strong>{summary?.audit_entries_count ?? 0}</strong> audit{' '}
                      {(summary?.audit_entries_count ?? 0) === 1
                        ? 'entry'
                        : 'entries'}{' '}
                      recorded).
                    </>
                  )}
                </p>
                <p className="mx-auto mt-2 max-w-xl text-sm text-slate-600">
                  {roleMeta.description}
                </p>
                <div className="mt-5 flex flex-wrap items-center justify-center gap-3">
                  {hasComplaints ? (
                    <>
                      <button
                        type="button"
                        onClick={() => handleOpenIndicators('')}
                        className="inline-flex items-center gap-2 rounded-lg bg-indigo-800 px-5 py-2.5 text-base font-semibold text-white transition hover:bg-indigo-900"
                      >
                        <FileSearch className="h-5 w-5" aria-hidden="true" />
                        <span>Review Indicators</span>
                      </button>
                      {canUpload && (
                        <button
                          type="button"
                          onClick={() => setActiveNav('upload')}
                          className="inline-flex items-center gap-2 rounded-lg border border-slate-400 bg-white px-5 py-2.5 text-base font-semibold text-slate-900 transition hover:bg-slate-100"
                        >
                          <Upload className="h-5 w-5" aria-hidden="true" />
                          <span>Upload Another File</span>
                        </button>
                      )}
                    </>
                  ) : (
                    <>
                      {canUpload ? (
                        <button
                          type="button"
                          onClick={() => setActiveNav('upload')}
                          className="inline-flex items-center gap-2 rounded-lg bg-indigo-800 px-5 py-2.5 text-base font-semibold text-white transition hover:bg-indigo-900"
                        >
                          <Upload className="h-5 w-5" aria-hidden="true" />
                          <span>Upload Complaint File</span>
                        </button>
                      ) : (
                        <button
                          type="button"
                          onClick={() => handleOpenIndicators('')}
                          className="inline-flex items-center gap-2 rounded-lg bg-indigo-800 px-5 py-2.5 text-base font-semibold text-white transition hover:bg-indigo-900"
                        >
                          <FileSearch className="h-5 w-5" aria-hidden="true" />
                          <span>View Indicators</span>
                        </button>
                      )}
                      <button
                        type="button"
                        onClick={() => setActiveNav('audit')}
                        className="inline-flex items-center gap-2 rounded-lg border border-slate-400 bg-white px-5 py-2.5 text-base font-semibold text-slate-900 transition hover:bg-slate-100"
                      >
                        <ScrollText className="h-5 w-5" aria-hidden="true" />
                        <span>Open Audit Log</span>
                      </button>
                    </>
                  )}
                </div>
              </section>
            </div>
          )}

          {activeNav === 'upload' && (
            <UploadPage
              token={token}
              user={user}
              onSessionExpired={onSessionExpired}
              onIngestionComplete={() => loadSummary()}
              onOpenIndicators={handleOpenIndicators}
            />
          )}

          {activeNav === 'indicators' && (
            <IndicatorsView
              token={token}
              user={user}
              onSessionExpired={onSessionExpired}
              initialBatch={indicatorBatchFilter}
              initialComplaintPk={caseComplaintPk}
              initialScanId={caseScanId}
              onGoToUpload={() => setActiveNav('upload')}
              onReviewSaved={() => loadSummary()}
            />
          )}

          {activeNav === 'websites' && (
            <WebsitesPage
              token={token}
              user={user}
              onSessionExpired={onSessionExpired}
              onOpenCase={handleOpenCaseFromWebsite}
            />
          )}

          {activeNav === 'notices' && (
            <NoticesPage
              token={token}
              user={user}
              onSessionExpired={onSessionExpired}
            />
          )}

          {activeNav === 'intel' &&
            (isAdmin ? (
              <IntelPage
                token={token}
                user={user}
                onSessionExpired={onSessionExpired}
                onIntelUpdated={() => loadSummary()}
              />
            ) : (
              <div className="mx-auto max-w-3xl">
                <div
                  className="rounded-xl border border-red-300 bg-white p-8 shadow-sm"
                  role="alert"
                >
                  <div className="flex items-center gap-3">
                    <div className="flex h-11 w-11 items-center justify-center rounded-lg bg-red-100 text-red-800">
                      <Lock className="h-6 w-6" aria-hidden="true" />
                    </div>
                    <div>
                      <h2 className="text-2xl font-bold text-slate-950">
                        Access Denied &mdash; Admin Only
                      </h2>
                      <p className="text-sm font-semibold text-red-800">
                        Role: {roleMeta.label}
                      </p>
                    </div>
                  </div>
                  <p className="mt-4 text-base text-slate-700">
                    Threat Intelligence list management is restricted to{' '}
                    <strong>Admin</strong> accounts.
                  </p>
                  <button
                    type="button"
                    onClick={() => setActiveNav('dashboard')}
                    className="mt-6 rounded-lg bg-indigo-800 px-5 py-2.5 text-base font-semibold text-white transition hover:bg-indigo-900"
                  >
                    Back to Dashboard
                  </button>
                </div>
              </div>
            ))}

          {activeNav === 'audit' && (
            <AuditLogView
              token={token}
              user={user}
              onSessionExpired={onSessionExpired}
            />
          )}

          {activeNav === 'health' && (
            <div className="mx-auto max-w-3xl space-y-6">
              <div>
                <h2 className="text-2xl font-bold text-slate-950">
                  Health Check
                </h2>
                <p className="mt-1 text-base text-slate-700">
                  Live status of the local backend API from <code>/health</code>.
                </p>
              </div>

              <div className="space-y-4 rounded-xl border border-slate-300 bg-white p-6 shadow-sm">
                <div className="flex flex-wrap items-center justify-between gap-4">
                  <HealthBadge
                    status={health.status}
                    details={health.details}
                    onRefresh={health.refresh}
                  />
                  {health.lastChecked && (
                    <span className="text-sm text-slate-700">
                      Last checked: {health.lastChecked.toLocaleTimeString()}
                    </span>
                  )}
                </div>

                {health.status === 'ok' && health.details && (
                  <dl className="grid grid-cols-1 gap-3 border-t border-slate-200 pt-4 sm:grid-cols-2">
                    {Object.entries(health.details).map(([key, val]) => (
                      <div
                        key={key}
                        className="rounded-lg border border-slate-200 bg-slate-50 px-4 py-3"
                      >
                        <dt className="text-sm font-semibold text-slate-700">
                          {key}
                        </dt>
                        <dd className="mt-0.5 flex items-center gap-1.5 text-base font-bold text-slate-950">
                          <CheckCircle2
                            className="h-4 w-4 text-emerald-700"
                            aria-hidden="true"
                          />
                          <span>{String(val)}</span>
                        </dd>
                      </div>
                    ))}
                  </dl>
                )}

                {health.status === 'offline' && (
                  <p className="rounded-lg border border-red-300 bg-red-50 p-4 text-base text-red-900">
                    The local backend API did not respond. Start the FastAPI
                    server and click refresh.
                  </p>
                )}
              </div>
            </div>
          )}

          {activeNav !== 'dashboard' &&
            activeNav !== 'upload' &&
            activeNav !== 'indicators' &&
            activeNav !== 'websites' &&
            activeNav !== 'notices' &&
            activeNav !== 'intel' &&
            activeNav !== 'audit' &&
            activeNav !== 'health' && (
              <div className="mx-auto max-w-3xl">
                <div className="rounded-xl border border-slate-300 bg-white p-8 shadow-sm">
                  <div className="flex flex-wrap items-center gap-3">
                    <h2 className="text-2xl font-bold text-slate-950">
                      {NAV_ITEMS.find((i) => i.id === activeNav)?.label}
                    </h2>
                    {activeNav === 'settings' && (
                      <span className="inline-flex items-center gap-1.5 rounded-md border border-indigo-300 bg-indigo-50 px-2.5 py-1 text-xs font-bold text-indigo-950">
                        <Lock className="h-3.5 w-3.5" aria-hidden="true" />
                        <span>ADMIN ONLY</span>
                      </span>
                    )}
                  </div>

                  <p className="mt-2 text-base text-slate-700">
                    {PHASE_NOTES[activeNav] ||
                      'This screen is part of a later build phase.'}
                  </p>

                  {activeNav === 'settings' && !canManageSettings && (
                    <p
                      className="mt-4 rounded-lg border border-amber-300 bg-amber-50 px-4 py-3 text-sm font-semibold text-amber-950"
                      role="note"
                    >
                      Access Notice: Your current role ({roleMeta.label}) does
                      not have Admin permissions to modify system settings.
                    </p>
                  )}

                  {activeNav !== 'settings' && isViewer && (
                    <p
                      className="mt-4 rounded-lg border border-amber-300 bg-amber-50 px-4 py-3 text-sm font-semibold text-amber-950"
                      role="note"
                    >
                      Viewer Read-Only Notice: When enabled in later phases,
                      review, upload, and notice actions require Officer or
                      Admin access.
                    </p>
                  )}

                  <button
                    type="button"
                    onClick={() => setActiveNav('dashboard')}
                    className="mt-6 rounded-lg bg-indigo-800 px-5 py-2.5 text-base font-semibold text-white transition hover:bg-indigo-900"
                  >
                    Back to Dashboard
                  </button>
                </div>
              </div>
            )}
        </main>
      </div>

      <LegalFooter />
    </div>
  )
}
