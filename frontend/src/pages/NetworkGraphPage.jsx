import { useCallback, useEffect, useRef, useState } from 'react'
import cytoscape from 'cytoscape'
import {
  AlertTriangle,
  ExternalLink,
  Filter,
  Loader2,
  Network,
  RefreshCw,
  Search,
  Share2,
} from 'lucide-react'
import { apiRequest } from '../api/client'
import { t } from '../i18n/translations'

const NODE_TYPE_STYLES = {
  complaint: { color: '#4338ca', shape: 'round-rectangle', label: 'Complaint' },
  domain: { color: '#dc2626', shape: 'ellipse', label: 'Domain' },
  ip: { color: '#0284c7', shape: 'diamond', label: 'IP Address' },
  upi: { color: '#7c3aed', shape: 'hexagon', label: 'UPI ID' },
  payment_gateway: { color: '#9333ea', shape: 'barrel', label: 'Payment / Wallet' },
  phone: { color: '#059669', shape: 'triangle', label: 'Phone / WhatsApp' },
  handle: { color: '#d97706', shape: 'pentagon', label: 'Social Handle' },
  nameserver: { color: '#475569', shape: 'rectangle', label: 'Nameserver' },
  ssl_cert: { color: '#0d9488', shape: 'tag', label: 'SSL Issuer' },
  registrar: { color: '#64748b', shape: 'vee', label: 'Registrar' },
}

/**
 * Phase 9 Infrastructure Graph screen powered by local bundled Cytoscape.js (zero CDN).
 * Displays NetworkX-linked complaints, domains, IPs, UPI IDs, phones, handles, nameservers,
 * SSL certs, and multi-domain clusters from stored database records only.
 */
export default function NetworkGraphPage({
  token,
  lang = 'en',
  onSessionExpired,
  onOpenComplaint,
}) {
  const cyContainerRef = useRef(null)
  const cyInstanceRef = useRef(null)

  const [graphData, setGraphData] = useState(null)
  const [loading, setLoading] = useState(true)
  const [errorMsg, setErrorMsg] = useState('')

  const [searchInput, setSearchInput] = useState('')
  const [debouncedSearch, setDebouncedSearch] = useState('')
  const [nodeTypeFilter, setNodeTypeFilter] = useState('')
  const [clusterOnly, setClusterOnly] = useState(false)
  const [layoutName, setLayoutName] = useState('cose')
  const [selectedNode, setSelectedNode] = useState(null)

  useEffect(() => {
    const timer = setTimeout(() => setDebouncedSearch(searchInput.trim()), 250)
    return () => clearTimeout(timer)
  }, [searchInput])

  const loadGraph = useCallback(
    async (signal) => {
      setLoading(true)
      setErrorMsg('')
      try {
        const params = new URLSearchParams()
        if (debouncedSearch) params.set('search', debouncedSearch)
        if (nodeTypeFilter) params.set('node_type', nodeTypeFilter)
        if (clusterOnly) params.set('cluster_only', 'true')
        const qs = params.toString() ? `?${params.toString()}` : ''
        const res = await apiRequest(`/api/graph${qs}`, {
          method: 'GET',
          token,
          onUnauthorized: onSessionExpired,
          signal,
        })
        setGraphData(res)
      } catch (err) {
        if (err?.name === 'AbortError' || err?.status === 401) return
        setErrorMsg(err?.data?.detail || err?.message || 'Failed to load infrastructure graph.')
      } finally {
        setLoading(false)
      }
    },
    [token, onSessionExpired, debouncedSearch, nodeTypeFilter, clusterOnly],
  )

  useEffect(() => {
    const controller = new AbortController()
    loadGraph(controller.signal)
    return () => controller.abort()
  }, [loadGraph])

  useEffect(() => {
    if (!cyContainerRef.current || !graphData) return

    if (cyInstanceRef.current) {
      cyInstanceRef.current.destroy()
      cyInstanceRef.current = null
    }

    const elements = [
      ...(graphData.nodes || []).map((n) => {
        const meta = NODE_TYPE_STYLES[n.type] || { color: '#334155', shape: 'ellipse' }
        return {
          data: {
            id: n.id,
            label: n.label,
            type: n.type,
            color: meta.color,
            shape: meta.shape,
            is_demo: Boolean(n.is_demo),
            cluster_id: n.cluster_id,
            degree: n.degree,
            metadata: n.metadata || {},
          },
        }
      }),
      ...(graphData.edges || []).map((e) => ({
        data: {
          id: e.id,
          source: e.source,
          target: e.target,
          label: e.label,
          relation: e.relation,
        },
      })),
    ]

    const cy = cytoscape({
      container: cyContainerRef.current,
      elements,
      style: [
        {
          selector: 'node',
          style: {
            'background-color': 'data(color)',
            shape: 'data(shape)',
            label: 'data(label)',
            color: '#0f172a',
            'font-size': 10,
            'font-weight': 700,
            'text-valign': 'bottom',
            'text-margin-y': 4,
            'text-background-color': '#ffffff',
            'text-background-opacity': 0.85,
            'text-background-padding': 2,
            width: 28,
            height: 28,
            'border-width': 2,
            'border-color': '#ffffff',
          },
        },
        {
          selector: 'node[?is_demo]',
          style: {
            'border-style': 'dashed',
            'border-color': '#f59e0b',
            'border-width': 3,
          },
        },
        {
          selector: 'node:selected',
          style: {
            'border-color': '#1e1b4b',
            'border-width': 4,
          },
        },
        {
          selector: 'edge',
          style: {
            width: 1.5,
            'line-color': '#94a3b8',
            'target-arrow-color': '#94a3b8',
            label: 'data(label)',
            'font-size': 8,
            color: '#475569',
            'text-rotation': 'autorotate',
            'curve-style': 'bezier',
          },
        },
      ],
      layout: {
        name: layoutName,
        animate: false,
        fit: true,
        padding: 30,
      },
    })

    cy.on('tap', 'node', (evt) => {
      const nodeData = evt.target.data()
      setSelectedNode(nodeData)
    })

    cyInstanceRef.current = cy
    return () => {
      if (cyInstanceRef.current) {
        cyInstanceRef.current.destroy()
        cyInstanceRef.current = null
      }
    }
  }, [graphData, layoutName])

  const stats = graphData?.stats || {
    total_nodes: 0,
    total_edges: 0,
    cluster_count: 0,
    linked_domains_count: 0,
    demo_nodes_count: 0,
  }
  const clusters = graphData?.clusters || []

  return (
    <div className="mx-auto max-w-7xl space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h2 className="flex items-center gap-2 text-2xl font-bold text-slate-950">
            <Network className="h-6 w-6 text-indigo-800" aria-hidden="true" />
            <span>{t(lang, 'nav.network')}</span>
          </h2>
          <p className="mt-1 text-sm text-slate-700">
            {t(lang, 'networkSubtitle')}
          </p>
        </div>

        <button
          type="button"
          onClick={() => loadGraph()}
          disabled={loading}
          className="inline-flex items-center gap-2 rounded-lg border border-slate-400 bg-white px-4 py-2 text-sm font-semibold text-slate-900 transition hover:bg-slate-100 disabled:opacity-60"
        >
          <RefreshCw className={`h-4 w-4 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
          <span>{t(lang, 'refreshChecks')}</span>
        </button>
      </div>

      {/* Stats Strip */}
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-5">
        <div className="rounded-xl border border-slate-300 bg-white p-4 shadow-sm">
          <p className="text-xs font-bold uppercase text-slate-500">Nodes</p>
          <p className="mt-1 font-mono text-2xl font-extrabold text-slate-950">{stats.total_nodes}</p>
        </div>
        <div className="rounded-xl border border-slate-300 bg-white p-4 shadow-sm">
          <p className="text-xs font-bold uppercase text-slate-500">Connections</p>
          <p className="mt-1 font-mono text-2xl font-extrabold text-slate-950">{stats.total_edges}</p>
        </div>
        <div className="rounded-xl border border-slate-300 bg-white p-4 shadow-sm">
          <p className="text-xs font-bold uppercase text-slate-500">Clusters</p>
          <p className="mt-1 font-mono text-2xl font-extrabold text-indigo-900">{stats.cluster_count}</p>
        </div>
        <div className="rounded-xl border border-slate-300 bg-white p-4 shadow-sm">
          <p className="text-xs font-bold uppercase text-slate-500">Linked Domains</p>
          <p className="mt-1 font-mono text-2xl font-extrabold text-slate-950">{stats.linked_domains_count}</p>
        </div>
        <div className="rounded-xl border border-amber-300 bg-amber-50 p-4 shadow-sm">
          <p className="text-xs font-bold uppercase text-amber-900">DEMO DATA Nodes</p>
          <p className="mt-1 font-mono text-2xl font-extrabold text-amber-950">{stats.demo_nodes_count}</p>
        </div>
      </div>

      {/* Filter & Layout Controls */}
      <section className="grid grid-cols-1 gap-3 rounded-xl border border-slate-300 bg-white p-4 shadow-sm md:grid-cols-12">
        <div className="md:col-span-4">
          <label className="mb-1 flex items-center gap-1 text-xs font-bold uppercase text-slate-600">
            <Search className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Search node / domain / UPI / handle</span>
          </label>
          <input
            type="text"
            value={searchInput}
            onChange={(e) => setSearchInput(e.target.value)}
            placeholder="Filter graph..."
            className="w-full rounded-lg border border-slate-300 px-3 py-1.5 text-sm"
          />
        </div>

        <div className="md:col-span-3">
          <label className="mb-1 flex items-center gap-1 text-xs font-bold uppercase text-slate-600">
            <Filter className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Node Type</span>
          </label>
          <select
            value={nodeTypeFilter}
            onChange={(e) => setNodeTypeFilter(e.target.value)}
            className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-sm"
          >
            <option value="">All Node Types</option>
            {Object.entries(NODE_TYPE_STYLES).map(([k, meta]) => (
              <option key={k} value={k}>
                {meta.label}
              </option>
            ))}
          </select>
        </div>

        <div className="md:col-span-2">
          <label className="mb-1 block text-xs font-bold uppercase text-slate-600">Layout</label>
          <select
            value={layoutName}
            onChange={(e) => setLayoutName(e.target.value)}
            className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-sm font-semibold"
          >
            <option value="cose">Force (COSE)</option>
            <option value="breadthfirst">Hierarchy</option>
            <option value="concentric">Concentric</option>
            <option value="circle">Circle</option>
          </select>
        </div>

        <div className="flex items-end md:col-span-3">
          <label className="inline-flex cursor-pointer items-center gap-2 rounded-lg border border-slate-300 bg-slate-50 px-3 py-1.5 text-xs font-bold text-slate-800">
            <input
              type="checkbox"
              checked={clusterOnly}
              onChange={(e) => setClusterOnly(e.target.checked)}
              className="h-4 w-4 rounded border-slate-400 text-indigo-800"
            />
            <span>Linked Clusters Only</span>
          </label>
        </div>
      </section>

      {errorMsg && (
        <div
          role="alert"
          className="flex items-start gap-2 rounded-xl border border-rose-300 bg-rose-50 px-4 py-3 text-sm font-semibold text-rose-900"
        >
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
          <span>{errorMsg}</span>
        </div>
      )}

      {/* Main Cytoscape Canvas + Inspector */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
        <div className="rounded-xl border border-slate-300 bg-white p-3 shadow-sm lg:col-span-8">
          {/* Legend */}
          <div className="mb-2 flex flex-wrap items-center gap-3 border-b border-slate-200 pb-2 text-[11px] font-semibold text-slate-700">
            {Object.entries(NODE_TYPE_STYLES).map(([key, meta]) => (
              <span key={key} className="inline-flex items-center gap-1.5">
                <span
                  className="inline-block h-2.5 w-2.5 rounded-full"
                  style={{ backgroundColor: meta.color }}
                />
                <span>{meta.label}</span>
              </span>
            ))}
            <span className="ml-auto rounded border border-amber-300 bg-amber-50 px-2 py-0.5 text-[10px] font-bold text-amber-900">
              Dashed Gold Border = DEMO DATA
            </span>
          </div>

          {loading && !graphData ? (
            <div className="flex h-[480px] items-center justify-center gap-2 text-sm font-semibold text-slate-600">
              <Loader2 className="h-5 w-5 animate-spin text-indigo-800" aria-hidden="true" />
              <span>Building infrastructure graph from local database...</span>
            </div>
          ) : stats.total_nodes === 0 ? (
            <div className="flex h-[480px] items-center justify-center px-6 text-center text-sm text-slate-600">
              No stored graph nodes match your filter. Ingest complaints, run correlation, or load sample data on the Dashboard first.
            </div>
          ) : (
            <div
              ref={cyContainerRef}
              aria-label="Infrastructure network graph"
              className="h-[480px] w-full rounded-lg border border-slate-200 bg-slate-50"
            />
          )}
        </div>

        {/* Selected Node Details & Clusters */}
        <div className="space-y-4 lg:col-span-4">
          <section className="rounded-xl border border-slate-300 bg-white p-5 shadow-sm">
            <h3 className="flex items-center gap-2 text-base font-bold text-slate-950">
              <Share2 className="h-4 w-4 text-indigo-800" aria-hidden="true" />
              <span>Node Details</span>
            </h3>
            {!selectedNode ? (
              <p className="mt-3 text-xs text-slate-600">
                Click any node in the graph to inspect linked attributes, risk status, or open the complaint case.
              </p>
            ) : (
              <div className="mt-3 space-y-2.5 text-xs">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="rounded bg-indigo-100 px-2 py-0.5 font-bold uppercase text-indigo-950">
                    {selectedNode.type}
                  </span>
                  {selectedNode.is_demo && (
                    <span className="rounded border border-amber-300 bg-amber-50 px-2 py-0.5 font-bold text-amber-900">
                      DEMO DATA
                    </span>
                  )}
                  {selectedNode.cluster_id && (
                    <span className="font-mono text-slate-500">{selectedNode.cluster_id}</span>
                  )}
                </div>
                <p className="break-all font-mono text-sm font-bold text-slate-950">
                  {selectedNode.label}
                </p>
                <p className="text-slate-600">Connected edges: {selectedNode.degree}</p>
                {selectedNode.metadata && Object.keys(selectedNode.metadata).length > 0 && (
                  <dl className="space-y-1 rounded-lg border border-slate-200 bg-slate-50 p-3">
                    {Object.entries(selectedNode.metadata).map(([k, v]) => (
                      <div key={k} className="flex justify-between gap-2">
                        <dt className="font-semibold text-slate-600">{k}</dt>
                        <dd className="break-all text-right font-mono text-slate-900">
                          {String(v)}
                        </dd>
                      </div>
                    ))}
                  </dl>
                )}
                {selectedNode.type === 'complaint' && selectedNode.metadata?.complaint_pk && (
                  <button
                    type="button"
                    onClick={() => onOpenComplaint?.(selectedNode.metadata.complaint_pk)}
                    className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-800 px-3 py-1.5 text-xs font-bold text-white hover:bg-indigo-900"
                  >
                    <ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>Open Case in Indicators</span>
                  </button>
                )}
              </div>
            )}
          </section>

          <section className="rounded-xl border border-slate-300 bg-white p-5 shadow-sm">
            <h3 className="text-base font-bold text-slate-950">
              Linked Clusters ({clusters.length})
            </h3>
            {clusters.length === 0 ? (
              <p className="mt-2 text-xs text-slate-600">
                No multi-domain or shared-infrastructure clusters detected yet.
              </p>
            ) : (
              <ul className="mt-3 max-h-64 space-y-2.5 overflow-y-auto text-xs">
                {clusters.map((cl) => (
                  <li
                    key={cl.cluster_id}
                    className="rounded-lg border border-slate-200 bg-slate-50 p-3"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono font-bold text-indigo-950">{cl.cluster_id}</span>
                      {cl.has_demo_data && (
                        <span className="rounded border border-amber-300 bg-amber-50 px-1.5 py-0.5 text-[10px] font-bold text-amber-900">
                          DEMO DATA
                        </span>
                      )}
                    </div>
                    <p className="mt-1 text-slate-700">
                      {cl.domain_count} domains · {cl.complaint_count} complaints · {cl.node_count} nodes
                    </p>
                    {cl.shared_indicators.length > 0 && (
                      <p className="mt-1 break-all font-mono text-[11px] text-slate-600">
                        Shared: {cl.shared_indicators.join(', ')}
                      </p>
                    )}
                  </li>
                ))}
              </ul>
            )}
          </section>
        </div>
      </div>
    </div>
  )
}
