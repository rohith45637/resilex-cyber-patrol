import { useCallback, useEffect, useState } from 'react'
import {
  AlertTriangle,
  CheckCircle2,
  Database,
  FolderCog,
  Loader2,
  Lock,
  Plus,
  RefreshCw,
  Save,
  Shield,
  Sliders,
  Unlock,
  UserPlus,
  Users,
} from 'lucide-react'
import { apiRequest } from '../api/client'
import InfoTooltip, { RISK_TOOLTIPS } from '../components/InfoTooltip'
import { t, translateStatus } from '../i18n/translations'

const SUB_TABS = [
  { id: 'rules', icon: Sliders, key: 'settings.tab.rules' },
  { id: 'categories', icon: FolderCog, key: 'settings.tab.categories' },
  { id: 'sources', icon: Database, key: 'settings.tab.sources' },
  { id: 'users', icon: Users, key: 'settings.tab.users' },
]

function formatUtc(iso) {
  if (!iso) return '—'
  const dt = new Date(iso)
  if (Number.isNaN(dt.getTime())) return String(iso)
  return dt.toISOString().replace('T', ' ').replace(/\.\d{3}Z$/, ' UTC')
}

/**
 * Phase 10 Admin Settings Page:
 * Edit YAML flag weights & risk thresholds (rules.yaml), website categories (categories.yaml),
 * blacklist sources (sources.yaml), and local user accounts (without exposing password hashes or secrets).
 */
export default function SettingsPage({
  token,
  user,
  lang = 'en',
  onSessionExpired,
  onSettingsUpdated,
}) {
  const [activeTab, setActiveTab] = useState('rules')
  const [loading, setLoading] = useState(true)
  const [saving, setSaving] = useState(false)
  const [errorMsg, setErrorMsg] = useState('')
  const [statusMsg, setStatusMsg] = useState('')

  const [meta, setMeta] = useState(null)
  const [rulesData, setRulesData] = useState(null)
  const [categoriesData, setCategoriesData] = useState(null)
  const [sourcesData, setSourcesData] = useState(null)
  const [usersList, setUsersList] = useState([])

  // Add-category form state
  const [newCatId, setNewCatId] = useState('')
  const [newCatName, setNewCatName] = useState('')
  const [newCatBenign, setNewCatBenign] = useState(false)
  const [newCatDesc, setNewCatDesc] = useState('')

  // Add-user form state
  const [newUsername, setNewUsername] = useState('')
  const [newUserPassword, setNewUserPassword] = useState('')
  const [newUserRole, setNewUserRole] = useState('officer')
  const [resetPasswords, setResetPasswords] = useState({})

  const loadAll = useCallback(
    async (signal) => {
      setLoading(true)
      setErrorMsg('')
      try {
        const [cfgRes, usersRes] = await Promise.all([
          apiRequest('/api/settings', {
            method: 'GET',
            token,
            onUnauthorized: onSessionExpired,
            signal,
          }),
          apiRequest('/api/settings/users', {
            method: 'GET',
            token,
            onUnauthorized: onSessionExpired,
            signal,
          }),
        ])
        setRulesData(cfgRes?.rules || null)
        setCategoriesData(cfgRes?.categories || null)
        setSourcesData(cfgRes?.sources || null)
        setMeta(cfgRes?.meta || null)
        setUsersList(Array.isArray(usersRes?.items) ? usersRes.items : [])
      } catch (err) {
        if (err?.name === 'AbortError' || err?.status === 401) return
        setErrorMsg(err?.data?.detail || err?.message || 'Failed to load admin settings.')
      } finally {
        setLoading(false)
      }
    },
    [token, onSessionExpired],
  )

  useEffect(() => {
    const controller = new AbortController()
    loadAll(controller.signal)
    return () => controller.abort()
  }, [loadAll])

  const handleSaveRules = async () => {
    if (!rulesData || saving) return
    setSaving(true)
    setErrorMsg('')
    setStatusMsg('')
    try {
      const payload = {
        version: rulesData.version || '1.0',
        levels: {
          low: Number(rulesData.levels.low),
          medium: Number(rulesData.levels.medium),
          high: Number(rulesData.levels.high),
          critical: Number(rulesData.levels.critical),
        },
        actions: rulesData.actions,
        flags: (rulesData.flags || []).map((f) => ({
          id: f.id,
          category: f.category,
          weight: Number(f.weight),
          weak_weight: f.weak_weight !== undefined && f.weak_weight !== null && f.weak_weight !== ''
            ? Number(f.weak_weight)
            : null,
          text: f.text,
        })),
      }
      const res = await apiRequest('/api/settings/rules', {
        method: 'PUT',
        token,
        body: payload,
        onUnauthorized: onSessionExpired,
      })
      setStatusMsg(
        `${res?.message || 'Rules saved.'}${res?.backup_file ? ` Backup: ${res.backup_file}` : ''}`,
      )
      await loadAll()
      if (onSettingsUpdated) onSettingsUpdated()
    } catch (err) {
      setErrorMsg(err?.data?.detail || err?.message || 'Failed to save rules.yaml.')
    } finally {
      setSaving(false)
    }
  }

  const handleSaveCategories = async () => {
    if (!categoriesData || saving) return
    setSaving(true)
    setErrorMsg('')
    setStatusMsg('')
    try {
      const res = await apiRequest('/api/settings/categories', {
        method: 'PUT',
        token,
        body: categoriesData,
        onUnauthorized: onSessionExpired,
      })
      setStatusMsg(
        `${res?.message || 'Categories saved.'}${res?.backup_file ? ` Backup: ${res.backup_file}` : ''}`,
      )
      await loadAll()
      if (onSettingsUpdated) onSettingsUpdated()
    } catch (err) {
      setErrorMsg(err?.data?.detail || err?.message || 'Failed to save categories.yaml.')
    } finally {
      setSaving(false)
    }
  }

  const handleAddCategory = () => {
    const cid = newCatId.trim().toLowerCase()
    const cname = newCatName.trim()
    if (!cid || !cname) {
      setErrorMsg('Category ID and Name are required.')
      return
    }
    setCategoriesData((prev) => ({
      ...(prev || { version: '1.0', categories: [] }),
      categories: [
        ...(prev?.categories || []),
        { id: cid, name: cname, is_benign: newCatBenign, description: newCatDesc.trim() },
      ],
    }))
    setNewCatId('')
    setNewCatName('')
    setNewCatBenign(false)
    setNewCatDesc('')
    setErrorMsg('')
  }

  const handleSaveSources = async () => {
    if (!sourcesData || saving) return
    setSaving(true)
    setErrorMsg('')
    setStatusMsg('')
    try {
      const res = await apiRequest('/api/settings/sources', {
        method: 'PUT',
        token,
        body: sourcesData,
        onUnauthorized: onSessionExpired,
      })
      setStatusMsg(
        `${res?.message || 'Sources saved.'}${res?.backup_file ? ` Backup: ${res.backup_file}` : ''}`,
      )
      await loadAll()
      if (onSettingsUpdated) onSettingsUpdated()
    } catch (err) {
      setErrorMsg(err?.data?.detail || err?.message || 'Failed to save sources.yaml.')
    } finally {
      setSaving(false)
    }
  }

  const handleCreateUser = async (e) => {
    e.preventDefault()
    if (saving) return
    setSaving(true)
    setErrorMsg('')
    setStatusMsg('')
    try {
      const created = await apiRequest('/api/settings/users', {
        method: 'POST',
        token,
        body: {
          username: newUsername.trim(),
          password: newUserPassword,
          role: newUserRole,
          is_active: true,
        },
        onUnauthorized: onSessionExpired,
      })
      setNewUsername('')
      setNewUserPassword('')
      setStatusMsg(`Created user '${created.username}' (${created.role}).`)
      await loadAll()
    } catch (err) {
      setErrorMsg(err?.data?.detail || err?.message || 'Failed to create user.')
    } finally {
      setSaving(false)
    }
  }

  const handleUpdateUser = async (targetUser, patchBody) => {
    if (saving) return
    setSaving(true)
    setErrorMsg('')
    setStatusMsg('')
    try {
      const updated = await apiRequest(`/api/settings/users/${targetUser.id}`, {
        method: 'PATCH',
        token,
        body: patchBody,
        onUnauthorized: onSessionExpired,
      })
      setStatusMsg(`Updated user '${updated.username}'.`)
      if (patchBody.password) {
        setResetPasswords((prev) => ({ ...prev, [targetUser.id]: '' }))
      }
      await loadAll()
    } catch (err) {
      setErrorMsg(err?.data?.detail || err?.message || 'Failed to update user.')
    } finally {
      setSaving(false)
    }
  }

  return (
    <div className="mx-auto max-w-6xl space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <div className="flex items-center gap-2.5">
            <h2 className="text-2xl font-bold text-slate-950">{t(lang, 'settingsTitle')}</h2>
            <span className="inline-flex items-center gap-1 rounded-md border border-indigo-300 bg-indigo-50 px-2 py-0.5 text-xs font-bold text-indigo-950">
              <Lock className="h-3 w-3" aria-hidden="true" />
              <span>{t(lang, 'adminOnly')}</span>
            </span>
          </div>
          <p className="mt-1 text-sm text-slate-700">{t(lang, 'settingsSubtitle')}</p>
          {meta && (
            <p className="mt-1 text-xs text-slate-500">
              Config dir: <code>{meta.config_dir}</code> &middot; Backups stored: {meta.backups_count}
            </p>
          )}
        </div>

        <button
          type="button"
          onClick={() => loadAll()}
          disabled={loading}
          className="inline-flex items-center gap-2 rounded-lg border border-slate-400 bg-white px-4 py-2 text-sm font-semibold text-slate-900 transition hover:bg-slate-100 disabled:opacity-60"
        >
          <RefreshCw className={`h-4 w-4 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
          <span>{t(lang, 'refreshSummary')}</span>
        </button>
      </div>

      {/* Sub-navigation tabs */}
      <div className="flex flex-wrap gap-2 border-b border-slate-300 pb-3">
        {SUB_TABS.map((tab) => {
          const Icon = tab.icon
          const active = activeTab === tab.id
          return (
            <button
              key={tab.id}
              type="button"
              onClick={() => {
                setActiveTab(tab.id)
                setErrorMsg('')
                setStatusMsg('')
              }}
              className={`inline-flex items-center gap-2 rounded-lg px-4 py-2 text-sm font-bold transition ${
                active
                  ? 'bg-indigo-800 text-white shadow-sm'
                  : 'border border-slate-300 bg-white text-slate-800 hover:bg-slate-100'
              }`}
            >
              <Icon className="h-4 w-4" aria-hidden="true" />
              <span>{t(lang, tab.key)}</span>
            </button>
          )
        })}
      </div>

      {errorMsg && (
        <div
          role="alert"
          className="flex items-start gap-2.5 rounded-xl border border-rose-300 bg-rose-50 px-4 py-3 text-sm font-semibold text-rose-900"
        >
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
          <span>{errorMsg}</span>
        </div>
      )}

      {statusMsg && (
        <div
          role="status"
          className="flex items-start gap-2.5 rounded-xl border border-emerald-300 bg-emerald-50 px-4 py-3 text-sm font-semibold text-emerald-950"
        >
          <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-700" aria-hidden="true" />
          <span>{statusMsg}</span>
        </div>
      )}

      {loading && !rulesData ? (
        <div className="flex items-center gap-2 rounded-xl border border-slate-300 bg-white p-8 text-sm font-semibold text-slate-700">
          <Loader2 className="h-5 w-5 animate-spin text-indigo-800" aria-hidden="true" />
          <span>Loading configuration...</span>
        </div>
      ) : (
        <>
          {/* RULES & THRESHOLDS TAB */}
          {activeTab === 'rules' && rulesData && (
            <div className="space-y-6">
              <section className="rounded-xl border border-slate-300 bg-white p-6 shadow-sm">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div>
                    <h3 className="text-lg font-bold text-slate-950">
                      Risk Level Thresholds &amp; Actions (<code>config/rules.yaml</code>)
                    </h3>
                    <p className="text-xs text-slate-600">
                      Must strictly increase: Low &lt; Medium &lt; High &lt; Critical &le; 100.
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={handleSaveRules}
                    disabled={saving}
                    className="inline-flex items-center gap-2 rounded-lg bg-indigo-800 px-4 py-2 text-sm font-bold text-white transition hover:bg-indigo-900 disabled:opacity-60"
                  >
                    <Save className="h-4 w-4" aria-hidden="true" />
                    <span>{saving ? t(lang, 'saving') : t(lang, 'saveSettings')}</span>
                  </button>
                </div>

                <div className="mt-4 grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
                  {['low', 'medium', 'high', 'critical'].map((lvl) => (
                    <div key={lvl} className="rounded-lg border border-slate-200 bg-slate-50 p-3.5">
                      <label className="block text-xs font-bold uppercase text-slate-700">
                        {lvl} min %
                      </label>
                      <input
                        type="number"
                        min={0}
                        max={100}
                        step="1"
                        value={rulesData.levels?.[lvl] ?? 0}
                        onChange={(e) =>
                          setRulesData((prev) => ({
                            ...prev,
                            levels: { ...prev.levels, [lvl]: e.target.value },
                          }))
                        }
                        className="mt-1 w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-sm font-bold text-slate-950"
                      />
                      <label className="mt-2.5 block text-xs font-bold uppercase text-slate-600">
                        Action
                      </label>
                      <input
                        type="text"
                        value={rulesData.actions?.[lvl] ?? ''}
                        onChange={(e) =>
                          setRulesData((prev) => ({
                            ...prev,
                            actions: { ...prev.actions, [lvl]: e.target.value },
                          }))
                        }
                        className="mt-1 w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-sm font-medium text-slate-900"
                      />
                    </div>
                  ))}
                </div>
              </section>

              <section className="rounded-xl border border-slate-300 bg-white p-6 shadow-sm">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-1.5">
                    <h3 className="text-lg font-bold text-slate-950">
                      Red-Flag Weights ({(rulesData.flags || []).length})
                    </h3>
                    <InfoTooltip text={RISK_TOOLTIPS.flagWeight} label="About red-flag weights" />
                  </div>
                  <p className="text-xs text-slate-600">
                    Red-flag descriptions stay in English for standardized notices and audits.
                  </p>
                </div>

                <div className="mt-4 overflow-x-auto">
                  <table className="min-w-full divide-y divide-slate-200 text-left text-xs">
                    <thead className="bg-slate-100 text-[11px] font-bold uppercase text-slate-700">
                      <tr>
                        <th className="px-3 py-2.5">Rule ID</th>
                        <th className="px-3 py-2.5">Group</th>
                        <th className="px-3 py-2.5">Weight</th>
                        <th className="px-3 py-2.5">Weak Wt</th>
                        <th className="px-3 py-2.5">Description (English)</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-200 bg-white">
                      {(rulesData.flags || []).map((flag, idx) => (
                        <tr key={flag.id}>
                          <td className="whitespace-nowrap px-3 py-2 font-mono font-bold text-slate-950">
                            {flag.id}
                          </td>
                          <td className="whitespace-nowrap px-3 py-2 uppercase text-slate-700">
                            {flag.category}
                          </td>
                          <td className="px-3 py-2">
                            <input
                              type="number"
                              min={0}
                              max={100}
                              aria-label={`Weight for ${flag.id}`}
                              value={flag.weight}
                              onChange={(e) => {
                                const val = e.target.value
                                setRulesData((prev) => {
                                  const nextFlags = [...prev.flags]
                                  nextFlags[idx] = { ...nextFlags[idx], weight: val }
                                  return { ...prev, flags: nextFlags }
                                })
                              }}
                              className="w-20 rounded border border-slate-300 px-2 py-1 font-mono font-bold text-slate-950"
                            />
                          </td>
                          <td className="px-3 py-2">
                            {flag.weak_weight !== undefined && flag.weak_weight !== null ? (
                              <input
                                type="number"
                                min={0}
                                max={100}
                                aria-label={`Weak weight for ${flag.id}`}
                                value={flag.weak_weight}
                                onChange={(e) => {
                                  const val = e.target.value
                                  setRulesData((prev) => {
                                    const nextFlags = [...prev.flags]
                                    nextFlags[idx] = { ...nextFlags[idx], weak_weight: val }
                                    return { ...prev, flags: nextFlags }
                                  })
                                }}
                                className="w-20 rounded border border-slate-300 px-2 py-1 font-mono font-bold text-slate-950"
                              />
                            ) : (
                              <span className="text-slate-400">—</span>
                            )}
                          </td>
                          <td className="px-3 py-2">
                            <input
                              type="text"
                              value={flag.text}
                              onChange={(e) => {
                                const val = e.target.value
                                setRulesData((prev) => {
                                  const nextFlags = [...prev.flags]
                                  nextFlags[idx] = { ...nextFlags[idx], text: val }
                                  return { ...prev, flags: nextFlags }
                                })
                              }}
                              className="w-full min-w-[260px] rounded border border-slate-300 px-2 py-1 text-slate-900"
                            />
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </section>
            </div>
          )}

          {/* CATEGORIES TAB */}
          {activeTab === 'categories' && categoriesData && (
            <section className="space-y-5 rounded-xl border border-slate-300 bg-white p-6 shadow-sm">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <h3 className="text-lg font-bold text-slate-950">
                    Website Categories (<code>config/categories.yaml</code>)
                  </h3>
                  <p className="text-xs text-slate-600">
                    Manage classification categories used by the Phase 7 agent and review dropdown.
                  </p>
                </div>
                <button
                  type="button"
                  onClick={handleSaveCategories}
                  disabled={saving}
                  className="inline-flex items-center gap-2 rounded-lg bg-indigo-800 px-4 py-2 text-sm font-bold text-white transition hover:bg-indigo-900 disabled:opacity-60"
                >
                  <Save className="h-4 w-4" aria-hidden="true" />
                  <span>{saving ? t(lang, 'saving') : t(lang, 'saveSettings')}</span>
                </button>
              </div>

              {/* Add new category */}
              <div className="grid grid-cols-1 gap-3 rounded-lg border border-slate-200 bg-slate-50 p-4 md:grid-cols-12">
                <input
                  type="text"
                  placeholder="slug_id (e.g. fake_charity)"
                  value={newCatId}
                  onChange={(e) => setNewCatId(e.target.value)}
                  className="rounded border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs md:col-span-3"
                />
                <input
                  type="text"
                  placeholder="Display Name"
                  value={newCatName}
                  onChange={(e) => setNewCatName(e.target.value)}
                  className="rounded border border-slate-300 bg-white px-2.5 py-1.5 text-xs md:col-span-3"
                />
                <input
                  type="text"
                  placeholder="Description"
                  value={newCatDesc}
                  onChange={(e) => setNewCatDesc(e.target.value)}
                  className="rounded border border-slate-300 bg-white px-2.5 py-1.5 text-xs md:col-span-4"
                />
                <div className="flex items-center justify-between gap-2 md:col-span-2">
                  <label className="inline-flex items-center gap-1 text-xs font-semibold text-slate-800">
                    <input
                      type="checkbox"
                      checked={newCatBenign}
                      onChange={(e) => setNewCatBenign(e.target.checked)}
                    />
                    <span>Benign</span>
                  </label>
                  <button
                    type="button"
                    onClick={handleAddCategory}
                    className="inline-flex items-center gap-1 rounded bg-slate-900 px-2.5 py-1.5 text-xs font-bold text-white hover:bg-slate-800"
                  >
                    <Plus className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>Add</span>
                  </button>
                </div>
              </div>

              <div className="overflow-x-auto">
                <table className="min-w-full divide-y divide-slate-200 text-left text-xs">
                  <thead className="bg-slate-100 text-[11px] font-bold uppercase text-slate-700">
                    <tr>
                      <th className="px-3 py-2">ID</th>
                      <th className="px-3 py-2">Name</th>
                      <th className="px-3 py-2">Benign</th>
                      <th className="px-3 py-2">Description</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200">
                    {(categoriesData.categories || []).map((cat, idx) => (
                      <tr key={cat.id}>
                        <td className="whitespace-nowrap px-3 py-2 font-mono font-bold text-slate-900">
                          {cat.id}
                        </td>
                        <td className="px-3 py-2">
                          <input
                            type="text"
                            value={cat.name}
                            onChange={(e) => {
                              const val = e.target.value
                              setCategoriesData((prev) => {
                                const next = [...prev.categories]
                                next[idx] = { ...next[idx], name: val }
                                return { ...prev, categories: next }
                              })
                            }}
                            className="w-full min-w-[180px] rounded border border-slate-300 px-2 py-1 font-semibold"
                          />
                        </td>
                        <td className="px-3 py-2">
                          <input
                            type="checkbox"
                            checked={Boolean(cat.is_benign)}
                            onChange={(e) => {
                              const checked = e.target.checked
                              setCategoriesData((prev) => {
                                const next = [...prev.categories]
                                next[idx] = { ...next[idx], is_benign: checked }
                                return { ...prev, categories: next }
                              })
                            }}
                          />
                        </td>
                        <td className="px-3 py-2">
                          <input
                            type="text"
                            value={cat.description || ''}
                            onChange={(e) => {
                              const val = e.target.value
                              setCategoriesData((prev) => {
                                const next = [...prev.categories]
                                next[idx] = { ...next[idx], description: val }
                                return { ...prev, categories: next }
                              })
                            }}
                            className="w-full min-w-[280px] rounded border border-slate-300 px-2 py-1"
                          />
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          )}

          {/* SOURCES TAB */}
          {activeTab === 'sources' && sourcesData && (
            <section className="space-y-5 rounded-xl border border-slate-300 bg-white p-6 shadow-sm">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <h3 className="text-lg font-bold text-slate-950">
                    Blacklist Sources (<code>config/sources.yaml</code>)
                  </h3>
                  <p className="text-xs text-slate-600">
                    API credentials live only in <code>.env</code> and are never stored in YAML or displayed in the UI.
                  </p>
                </div>
                <button
                  type="button"
                  onClick={handleSaveSources}
                  disabled={saving}
                  className="inline-flex items-center gap-2 rounded-lg bg-indigo-800 px-4 py-2 text-sm font-bold text-white transition hover:bg-indigo-900 disabled:opacity-60"
                >
                  <Save className="h-4 w-4" aria-hidden="true" />
                  <span>{saving ? t(lang, 'saving') : t(lang, 'saveSettings')}</span>
                </button>
              </div>

              <div className="space-y-3">
                {(sourcesData.sources || []).map((src, idx) => (
                  <div
                    key={src.id}
                    className="rounded-xl border border-slate-200 bg-slate-50 p-4"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-3">
                      <div className="flex items-center gap-3">
                        <label className="inline-flex cursor-pointer items-center gap-2 text-sm font-bold text-slate-950">
                          <input
                            type="checkbox"
                            checked={Boolean(src.enabled)}
                            onChange={(e) => {
                              const checked = e.target.checked
                              setSourcesData((prev) => {
                                const next = [...prev.sources]
                                next[idx] = { ...next[idx], enabled: checked }
                                return { ...prev, sources: next }
                              })
                            }}
                            className="h-4 w-4 rounded border-slate-400 text-indigo-800"
                          />
                          <span>{src.name}</span>
                        </label>
                        <span className="rounded border border-slate-300 bg-white px-2 py-0.5 font-mono text-[11px] font-bold text-slate-700">
                          {src.id} · {src.type}
                        </span>
                      </div>
                      <span
                        className={`rounded-full px-2.5 py-0.5 text-xs font-bold ${
                          src.enabled
                            ? 'bg-emerald-100 text-emerald-900'
                            : 'bg-slate-200 text-slate-700'
                        }`}
                      >
                        {src.enabled ? 'Enabled' : 'Disabled'}
                      </span>
                    </div>

                    <div className="mt-3 grid grid-cols-1 gap-3 text-xs md:grid-cols-3">
                      <div>
                        <label className="font-bold text-slate-600">Display Name</label>
                        <input
                          type="text"
                          value={src.name || ''}
                          onChange={(e) => {
                            const val = e.target.value
                            setSourcesData((prev) => {
                              const next = [...prev.sources]
                              next[idx] = { ...next[idx], name: val }
                              return { ...prev, sources: next }
                            })
                          }}
                          className="mt-1 w-full rounded border border-slate-300 bg-white px-2.5 py-1.5"
                        />
                      </div>
                      <div>
                        <label className="font-bold text-slate-600">Reliability</label>
                        <input
                          type="text"
                          value={src.reliability || ''}
                          onChange={(e) => {
                            const val = e.target.value
                            setSourcesData((prev) => {
                              const next = [...prev.sources]
                              next[idx] = { ...next[idx], reliability: val }
                              return { ...prev, sources: next }
                            })
                          }}
                          className="mt-1 w-full rounded border border-slate-300 bg-white px-2.5 py-1.5"
                        />
                      </div>
                      <div>
                        <label className="font-bold text-slate-600">
                          {src.type === 'local_csv' ? 'Relative Path' : 'Feed URL / Env Var'}
                        </label>
                        <input
                          type="text"
                          value={src.path || src.url || ''}
                          onChange={(e) => {
                            const val = e.target.value
                            setSourcesData((prev) => {
                              const next = [...prev.sources]
                              if (src.type === 'local_csv') {
                                next[idx] = { ...next[idx], path: val }
                              } else {
                                next[idx] = { ...next[idx], url: val }
                              }
                              return { ...prev, sources: next }
                            })
                          }}
                          className="mt-1 w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 font-mono"
                        />
                      </div>
                    </div>
                    {src.notes && (
                      <p className="mt-2 text-xs text-slate-600">{src.notes}</p>
                    )}
                  </div>
                ))}
              </div>
            </section>
          )}

          {/* USERS TAB */}
          {activeTab === 'users' && (
            <div className="space-y-6">
              <section className="rounded-xl border border-slate-300 bg-white p-6 shadow-sm">
                <h3 className="flex items-center gap-2 text-lg font-bold text-slate-950">
                  <UserPlus className="h-5 w-5 text-indigo-800" aria-hidden="true" />
                  <span>Create Local Account</span>
                </h3>
                <p className="mt-1 text-xs text-slate-600">
                  Passwords are hashed with Argon2id on save and never displayed or logged.
                </p>

                <form onSubmit={handleCreateUser} className="mt-4 grid grid-cols-1 gap-3 sm:grid-cols-4">
                  <input
                    type="text"
                    required
                    minLength={3}
                    placeholder="Username"
                    value={newUsername}
                    onChange={(e) => setNewUsername(e.target.value)}
                    className="rounded-lg border border-slate-300 px-3 py-2 text-sm"
                  />
                  <input
                    type="password"
                    required
                    minLength={8}
                    placeholder="Password (min 8 chars)"
                    value={newUserPassword}
                    onChange={(e) => setNewUserPassword(e.target.value)}
                    className="rounded-lg border border-slate-300 px-3 py-2 text-sm"
                  />
                  <select
                    value={newUserRole}
                    onChange={(e) => setNewUserRole(e.target.value)}
                    className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm font-semibold"
                  >
                    <option value="officer">Officer</option>
                    <option value="viewer">Viewer</option>
                    <option value="admin">Admin</option>
                  </select>
                  <button
                    type="submit"
                    disabled={saving}
                    className="inline-flex items-center justify-center gap-2 rounded-lg bg-indigo-800 px-4 py-2 text-sm font-bold text-white hover:bg-indigo-900 disabled:opacity-60"
                  >
                    <UserPlus className="h-4 w-4" aria-hidden="true" />
                    <span>Add User</span>
                  </button>
                </form>
              </section>

              <section className="rounded-xl border border-slate-300 bg-white p-6 shadow-sm">
                <h3 className="flex items-center gap-2 text-lg font-bold text-slate-950">
                  <Shield className="h-5 w-5 text-indigo-800" aria-hidden="true" />
                  <span>User Accounts ({usersList.length})</span>
                </h3>
                <div className="mt-4 overflow-x-auto">
                  <table className="min-w-full divide-y divide-slate-200 text-left text-xs">
                    <thead className="bg-slate-100 text-[11px] font-bold uppercase text-slate-700">
                      <tr>
                        <th className="px-3 py-2.5">Username</th>
                        <th className="px-3 py-2.5">Role</th>
                        <th className="px-3 py-2.5">Status</th>
                        <th className="px-3 py-2.5">Last Login</th>
                        <th className="px-3 py-2.5">Reset Password</th>
                        <th className="px-3 py-2.5">Actions</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-200 bg-white">
                      {usersList.map((u) => {
                        const isSelf = u.username === user?.username
                        const isLocked = Boolean(u.locked_until)
                        return (
                          <tr key={u.id}>
                            <td className="px-3 py-2.5 font-bold text-slate-950">
                              {u.username}{' '}
                              {isSelf && (
                                <span className="ml-1 rounded bg-indigo-100 px-1.5 py-0.5 text-[10px] text-indigo-900">
                                  YOU
                                </span>
                              )}
                            </td>
                            <td className="px-3 py-2.5">
                              <select
                                disabled={isSelf || saving}
                                value={u.role}
                                onChange={(e) => handleUpdateUser(u, { role: e.target.value })}
                                className="rounded border border-slate-300 bg-white px-2 py-1 font-semibold uppercase disabled:bg-slate-100"
                              >
                                <option value="admin">admin</option>
                                <option value="officer">officer</option>
                                <option value="viewer">viewer</option>
                              </select>
                            </td>
                            <td className="px-3 py-2.5">
                              <span
                                className={`rounded-full px-2 py-0.5 font-bold ${
                                  u.is_active
                                    ? 'bg-emerald-100 text-emerald-900'
                                    : 'bg-rose-100 text-rose-900'
                                }`}
                              >
                                {u.is_active ? translateStatus(lang, 'ok') : 'Disabled'}
                              </span>
                              {isLocked && (
                                <span className="ml-1.5 rounded bg-amber-100 px-1.5 py-0.5 font-bold text-amber-900">
                                  Locked ({u.failed_attempts})
                                </span>
                              )}
                            </td>
                            <td className="px-3 py-2.5 font-mono text-slate-600">
                              {formatUtc(u.last_login)}
                            </td>
                            <td className="px-3 py-2.5">
                              <div className="flex items-center gap-1.5">
                                <input
                                  type="password"
                                  placeholder="New password"
                                  value={resetPasswords[u.id] || ''}
                                  onChange={(e) =>
                                    setResetPasswords((prev) => ({
                                      ...prev,
                                      [u.id]: e.target.value,
                                    }))
                                  }
                                  className="w-32 rounded border border-slate-300 px-2 py-1"
                                />
                                <button
                                  type="button"
                                  disabled={!resetPasswords[u.id] || resetPasswords[u.id].length < 8 || saving}
                                  onClick={() =>
                                    handleUpdateUser(u, { password: resetPasswords[u.id] })
                                  }
                                  className="rounded border border-slate-300 bg-slate-100 px-2 py-1 font-bold text-slate-800 hover:bg-slate-200 disabled:opacity-40"
                                >
                                  Set
                                </button>
                              </div>
                            </td>
                            <td className="px-3 py-2.5">
                              <div className="flex flex-wrap gap-1.5">
                                <button
                                  type="button"
                                  disabled={isSelf || saving}
                                  onClick={() => handleUpdateUser(u, { is_active: !u.is_active })}
                                  className="rounded border border-slate-300 bg-white px-2.5 py-1 font-bold text-slate-800 hover:bg-slate-100 disabled:opacity-40"
                                >
                                  {u.is_active ? 'Disable' : 'Enable'}
                                </button>
                                {(isLocked || u.failed_attempts > 0) && (
                                  <button
                                    type="button"
                                    disabled={saving}
                                    onClick={() => handleUpdateUser(u, { unlock: true })}
                                    className="inline-flex items-center gap-1 rounded border border-amber-300 bg-amber-50 px-2 py-1 font-bold text-amber-950 hover:bg-amber-100"
                                  >
                                    <Unlock className="h-3 w-3" aria-hidden="true" />
                                    <span>Unlock</span>
                                  </button>
                                )}
                              </div>
                            </td>
                          </tr>
                        )
                      })}
                    </tbody>
                  </table>
                </div>
              </section>
            </div>
          )}
        </>
      )}
    </div>
  )
}
