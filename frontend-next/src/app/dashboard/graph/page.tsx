'use client'
import { useEffect, useRef, useState, useCallback } from 'react'
import { useSession } from '@/context/SessionContext'
import { Maximize2, RotateCcw, Search, X, Eye, EyeOff, Plus, Minus, Network, GitBranch, Circle, Target, Share2, Sparkles, Box, Layers, Globe, Orbit, Square } from 'lucide-react'
import { useMemo } from 'react'
import Graph3D, { type Graph3DHandle } from '@/components/graph3d/Graph3D'
import { ObjectInspector, Graph3DHint } from '@/components/graph3d/ObjectInspector'
import type { LayoutName } from '@/components/graph3d/engine'
import type { DescNode } from '@/components/graph3d/describe'
import { AnimatedNumber, LiveDot } from '@/components/ui/motion'
import { crimsonGraphStyles, GRAPH_CANVAS_STYLE } from '@/components/graph/theme'
import { GraphLegendCard, NodeDetailsCard, GraphHintCard, type GraphNodeInfo } from '@/components/graph/GraphLegend'

/* ── Layouts ────────────────────────────────────────────────────── */
const LAYOUTS = [
    { value: 'cose', label: 'Force', icon: Share2 },
    { value: 'breadthfirst', label: 'Hierarchy', icon: GitBranch },
    { value: 'circle', label: 'Circle', icon: Circle },
    { value: 'concentric', label: 'Concentric', icon: Target },
]

/** 3D layouts: each one tells a different story about the same graph. */
const LAYOUTS_3D: { value: LayoutName; label: string; icon: typeof Share2 }[] = [
    { value: 'force', label: 'Force', icon: Share2 },
    { value: 'tiers', label: 'Tiers', icon: Layers },
    { value: 'sphere', label: 'Sphere', icon: Globe },
    { value: 'rings', label: 'Rings', icon: Orbit },
]

const COSE_OPTS = {
    nodeRepulsion: () => 520000, idealEdgeLength: () => 95, nodeOverlap: 24,
    edgeElasticity: () => 100, gravity: 0.9, randomize: false, componentSpacing: 80,
}

type NodeInfo = GraphNodeInfo

/* ── Motion layer ────────────────────────────────────────────────
 * Layered on top of the Crimson theme without changing it:
 *  - abusable permissions are drawn as dashes that flow toward their target
 *  - DCs and high-value targets breathe with a slow halo pulse
 *  - the selected node's connections light up and flow
 * Everything is driven by one throttled requestAnimationFrame loop and can be
 * switched off (and is off by default when the OS asks for reduced motion). */
const ABUSABLE_EDGES = new Set(['AdminTo', 'GenericAll', 'GenericWrite', 'WriteDACL', 'WriteOwner', 'ForceChangePassword'])
const DASH = [6, 5]
const DASH_PERIOD = DASH[0] + DASH[1]   // offset wraps at the pattern length for a seamless loop
const MAX_FLOWING_EDGES = 600           // above this, skip the flow effect to keep panning smooth
const FRAME_MS = 33                     // ~30 fps is plenty for ambient motion

// eslint-disable-next-line @typescript-eslint/no-explicit-any
const MOTION_STYLES: any[] = [
    // the pulse is animated per frame, so don't let the theme's 220 ms transition smear it
    { selector: 'node[?isDC], node[?isHvt]', style: { 'transition-property': 'opacity, border-width, border-color, background-opacity' } },
    { selector: 'edge.flow', style: { 'line-style': 'dashed', 'line-dash-pattern': DASH, opacity: 0.7, width: 1.6 } },
    { selector: 'edge.flow-hot', style: { 'line-style': 'dashed', 'line-dash-pattern': DASH, opacity: 1, width: 2.6, 'text-opacity': 1, 'z-index': 98 } },
    // keep the theme's focus states winning over the flow styles above
    { selector: 'edge.hovered', style: { opacity: 1, width: 2.2, 'text-opacity': 1, 'z-index': 99 } },
    { selector: 'edge.dimmed', style: { opacity: 0.04, 'text-opacity': 0 } },
]

/* ── Main ────────────────────────────────────────────────────────── */
function truncate(s: string, max = 22) { return s.length > max ? s.slice(0, max) + '…' : s }

function Stat({ label, value, color }: { label: string; value: number; color?: string }) {
    return (
        <div className="flex flex-col">
            <span className="text-[11px] text-ink-faint">{label}</span>
            <AnimatedNumber value={value} className="text-xl text-ink leading-tight" style={color ? { color } : undefined} />
        </div>
    )
}

export default function GraphPage() {
    const { session } = useSession()
    const containerRef = useRef<HTMLDivElement>(null)
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const cyRef = useRef<any>(null)
    const [layout, setLayout] = useState('cose')
    const [nodeCount, setNodeCount] = useState(0)
    const [edgeCount, setEdgeCount] = useState(0)
    const [typeCounts, setTypeCounts] = useState<Record<string, number>>({})
    const [search, setSearch] = useState('')
    const [matchCount, setMatchCount] = useState<number | null>(null)
    const [selectedNode, setSelectedNode] = useState<NodeInfo | null>(null)
    const [hideOrphans, setHideOrphans] = useState(true)
    const [motion, setMotion] = useState(true)
    const [cyReady, setCyReady] = useState(0)
    const motionRef = useRef(true)
    motionRef.current = motion
    const [view, setView] = useState<'3d' | '2d'>('3d')
    const [layout3d, setLayout3d] = useState<LayoutName>('force')
    const [selected3d, setSelected3d] = useState<string | null>(null)
    const g3Ref = useRef<Graph3DHandle>(null)

    // 3D graph data (memoised so the engine only rebuilds when the scan changes)
    const nodes3d = useMemo(() => (session?.graph?.nodes ?? []).map(n => ({
        id: String(n.id),
        label: String(n.label || n.sam || n.id).replace(/^CN=/i, ''),
        type: String(n.object_type ?? 'Unknown'),
        isDC: !!n.is_domain_controller,
        isHvt: !!n.is_hvt && !n.is_domain_controller,
        isAdmin: !!n.is_admin,
    })), [session])
    const edges3d = useMemo(() => (session?.graph?.edges ?? []).map(e => ({
        source: String(e.source), target: String(e.target), type: String(e.type ?? ''),
    })), [session])
    const nodeMap3d = useMemo(() => new Map<string, DescNode>(nodes3d.map(n => [n.id, n])), [nodes3d])
    const selectedNode3d = selected3d ? nodeMap3d.get(selected3d) ?? null : null
    const selectedPathCount = useMemo(() => {
        if (!selectedNode3d) return 0
        const name = selectedNode3d.label.toUpperCase()
        return (session?.attack_paths ?? []).filter(p => (p.path ?? []).some(x => String(x).toUpperCase() === name)).length
    }, [selectedNode3d, session])

    // Respect the OS "reduce motion" setting (checked after mount to avoid a hydration mismatch).
    useEffect(() => {
        try { if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) setMotion(false) } catch { /* */ }
    }, [])

    useEffect(() => {
        if (view !== '2d' || !session?.graph?.nodes?.length || !containerRef.current) return
        let cancelled = false
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
        let localCy: any = null

        if (cyRef.current) { try { cyRef.current.destroy() } catch { /* */ } cyRef.current = null }
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
        try { const el = containerRef.current as any; if (el._private) delete el._private } catch { /* */ }

        const gn = session.graph.nodes as Record<string, unknown>[]
        const ge = (session.graph.edges ?? []) as Record<string, unknown>[]

        import('cytoscape').then(({ default: Cytoscape }) => {
            if (cancelled || !containerRef.current) return
            // eslint-disable-next-line @typescript-eslint/no-explicit-any
            try { const el2 = containerRef.current as any; if (el2._private) delete el2._private } catch { /* */ }

            // Degree per node (used to size nodes: busier nodes are slightly larger)
            const deg = new Map<string, number>()
            for (const e of ge) {
                deg.set(String(e.source), (deg.get(String(e.source)) ?? 0) + 1)
                deg.set(String(e.target), (deg.get(String(e.target)) ?? 0) + 1)
            }

            // eslint-disable-next-line @typescript-eslint/no-explicit-any
            const elements: any[] = []
            const counts: Record<string, number> = { User: 0, Group: 0, Computer: 0, DC: 0, HVT: 0, Admin: 0 }
            for (const n of gn) {
                const raw = String(n.label ?? n.sam ?? n.id ?? '')
                const isDC = !!(n.is_domain_controller)
                const type = String(n.object_type ?? 'Unknown')
                const isHvt = !!(n.is_hvt) && !isDC
                const isAdmin = !!(n.is_admin)
                if (deg.get(String(n.id))) {
                    if (type in counts) counts[type]++
                    if (isDC) counts.DC++
                    if (isHvt) counts.HVT++
                    if (isAdmin) counts.Admin++
                }
                elements.push({
                    group: 'nodes',
                    data: {
                        id: String(n.id),
                        displayLabel: truncate(raw.replace(/^CN=/i, '')),
                        fullLabel: raw,
                        type, isDC, isHvt, isAdmin,
                        deg: deg.get(String(n.id)) ?? 0,
                    },
                })
            }
            for (let i = 0; i < ge.length; i++) {
                const e = ge[i]
                elements.push({
                    group: 'edges',
                    data: { id: `e${i}`, source: String(e.source), target: String(e.target), etype: String(e.type ?? '') },
                })
            }

            setEdgeCount(ge.length)
            setTypeCounts(counts)

            // Track connected node IDs for orphan filtering
            const connectedIds = new Set<string>()
            for (const e of ge) {
                connectedIds.add(String(e.source))
                connectedIds.add(String(e.target))
            }
            // eslint-disable-next-line @typescript-eslint/no-explicit-any
            const connectedCount = elements.filter((el: any) => el.group === 'nodes' && connectedIds.has(el.data.id)).length
            setNodeCount(connectedCount)

            try {
                localCy = Cytoscape({
                    container: containerRef.current,
                    elements,
                    style: [...crimsonGraphStyles({ labelKey: 'displayLabel', sizeByDegree: true }), ...MOTION_STYLES],
                    // eslint-disable-next-line @typescript-eslint/no-explicit-any
                    layout: { name: 'cose', padding: 80, ...COSE_OPTS, animate: false } as any,
                    userZoomingEnabled: true,
                    wheelSensitivity: 0.2,
                    minZoom: 0.02,
                    maxZoom: 12,
                    boxSelectionEnabled: false,
                    pixelRatio: 'auto',
                })

                // eslint-disable-next-line @typescript-eslint/no-explicit-any
                localCy.on('tap', 'node', (evt: any) => {
                    const node = evt.target
                    const hood = node.closedNeighborhood()
                    localCy.batch(() => {
                        localCy.elements().addClass('dimmed').removeClass('highlighted')
                        hood.removeClass('dimmed').addClass('highlighted')
                        node.removeClass('dimmed').select()
                        localCy.edges().removeClass('flow-hot')
                        if (motionRef.current) hood.edges().addClass('flow-hot')
                    })
                    if (motionRef.current) {
                        localCy.animate({ fit: { eles: hood, padding: 140 } }, { duration: 650, easing: 'ease-in-out-cubic' })
                    }
                    const d = node.data()
                    const relMap = new Map<string, number>()
                    // eslint-disable-next-line @typescript-eslint/no-explicit-any
                    node.connectedEdges().forEach((e: any) => {
                        const t = e.data('etype') || 'Other'
                        relMap.set(t, (relMap.get(t) ?? 0) + 1)
                    })
                    setSelectedNode({
                        id: d.id, label: d.fullLabel || d.displayLabel, type: d.type,
                        isDC: !!d.isDC, isHvt: !!d.isHvt, isAdmin: !!d.isAdmin,
                        degree: node.degree(false), inbound: node.indegree(false), outbound: node.outdegree(false),
                        rels: Array.from(relMap, ([type, count]) => ({ type, count })).sort((a, b) => b.count - a.count),
                    })
                })
                // eslint-disable-next-line @typescript-eslint/no-explicit-any
                localCy.on('tap', (evt: any) => {
                    if (evt.target === localCy) {
                        localCy.elements().removeClass('dimmed highlighted found flow-hot').unselect()
                        setSelectedNode(null)
                        setMatchCount(null)
                    }
                })
                // Hover: show edge labels for the hovered edge / the hovered node's edges
                // eslint-disable-next-line @typescript-eslint/no-explicit-any
                localCy.on('mouseover', 'node', (evt: any) => {
                    if (containerRef.current) containerRef.current.style.cursor = 'pointer'
                    evt.target.addClass('hovered'); evt.target.connectedEdges().addClass('hovered')
                })
                // eslint-disable-next-line @typescript-eslint/no-explicit-any
                localCy.on('mouseout', 'node', (evt: any) => {
                    if (containerRef.current) containerRef.current.style.cursor = 'default'
                    evt.target.removeClass('hovered'); evt.target.connectedEdges().removeClass('hovered')
                })
                // eslint-disable-next-line @typescript-eslint/no-explicit-any
                localCy.on('mouseover', 'edge', (evt: any) => { evt.target.addClass('hovered') })
                // eslint-disable-next-line @typescript-eslint/no-explicit-any
                localCy.on('mouseout', 'edge', (evt: any) => { evt.target.removeClass('hovered') })
                cyRef.current = localCy

                // Remove orphan nodes by default and cache them
                // eslint-disable-next-line @typescript-eslint/no-explicit-any
                const orphans = localCy.nodes().filter((n: any) => n.degree(false) === 0)
                // @ts-ignore
                localCy._orphansCache = localCy.remove(orphans)
                // Re-run the layout on the connected graph only, so removed orphans don't stretch it
                // and the default zoom keeps node labels readable.
                if (orphans.length > 0) {
                    // eslint-disable-next-line @typescript-eslint/no-explicit-any
                    localCy.layout({ name: 'cose', ...COSE_OPTS, animate: false, fit: false } as any).run()
                }

                // Animated entrance: the camera glides in while nodes appear most-important-first
                // (DCs, then high-value targets, admins, busiest nodes), then the edges draw in.
                try {
                    localCy.fit(undefined, 60)
                    if (motionRef.current) {
                        const z = localCy.zoom()
                        localCy.zoom({ level: z * 0.7, renderedPosition: { x: localCy.width() / 2, y: localCy.height() / 2 } })
                        localCy.animate({ fit: { eles: localCy.elements(), padding: 60 } }, { duration: 1000, easing: 'ease-out-cubic' })

                        // eslint-disable-next-line @typescript-eslint/no-explicit-any
                        const rank = (n: any) => (n.data('isDC') ? 0 : n.data('isHvt') ? 1 : n.data('isAdmin') ? 2 : 3)
                        // eslint-disable-next-line @typescript-eslint/no-explicit-any
                        const ordered = localCy.nodes().sort((a: any, b: any) => rank(a) - rank(b) || b.degree(false) - a.degree(false))
                        const span = Math.min(900, ordered.length * 16)
                        const last = Math.max(1, ordered.length - 1)
                        // eslint-disable-next-line @typescript-eslint/no-explicit-any
                        ordered.forEach((n: any, i: number) => {
                            n.style('opacity', 0)
                            n.delay((i / last) * span).animate({ style: { opacity: 1 } },
                                { duration: 360, easing: 'ease-out-cubic', complete: () => n.removeStyle('opacity') })
                        })
                        // eslint-disable-next-line @typescript-eslint/no-explicit-any
                        localCy.edges().forEach((e: any, i: number) => {
                            e.style('opacity', 0)
                            e.delay(span * 0.6 + Math.min(600, i * 5)).animate({ style: { opacity: 0.5 } },
                                { duration: 420, complete: () => e.removeStyle('opacity') })
                        })
                    }
                } catch { /* */ }
                setCyReady(r => r + 1)
            } catch (err) { console.error('[Graph] init:', err) }
        }).catch(err => console.error('[Graph] import:', err))

        return () => {
            cancelled = true
            if (localCy) { try { localCy.destroy() } catch { /* */ } }
            cyRef.current = null
            // eslint-disable-next-line @typescript-eslint/no-explicit-any
            try { const el3 = containerRef.current as any; if (el3?._private) delete el3._private } catch { /* */ }
        }
        // eslint-disable-next-line react-hooks/exhaustive-deps
    }, [session, view])

    // Ambient motion loop: flowing dashes on abusable permissions + a slow halo pulse on DCs / high-value targets.
    useEffect(() => {
        const cy = cyRef.current
        if (!cy) return
        const PULSE_PROPS = 'underlay-opacity underlay-padding'
        if (!motion) {
            try {
                cy.batch(() => {
                    cy.edges().removeClass('flow flow-hot').removeStyle('line-dash-offset')
                    cy.nodes().removeStyle(PULSE_PROPS)
                })
            } catch { /* */ }
            return
        }
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
        const flowEdges = cy.edges().filter((e: any) => ABUSABLE_EDGES.has(e.data('etype')))
        if (flowEdges.length <= MAX_FLOWING_EDGES) flowEdges.addClass('flow')

        let raf = 0
        let last = 0
        const tick = (ts: number) => {
            raf = requestAnimationFrame(tick)
            if (ts - last < FRAME_MS || document.hidden) return
            last = ts
            const offset = -((ts / 26) % DASH_PERIOD)   // decreasing offset = dashes travel toward the target
            const pulse = (Math.sin(ts / 560) + 1) / 2
            try {
                cy.batch(() => {
                    cy.edges('.flow, .flow-hot').style('line-dash-offset', offset)
                    const targets = cy.nodes('[?isDC], [?isHvt]')
                    // selected / search-matched nodes keep the theme's own halo
                    const busy = targets.filter(':selected, .found')
                    busy.removeStyle(PULSE_PROPS)
                    targets.difference(busy).style({ 'underlay-opacity': 0.07 + 0.22 * pulse, 'underlay-padding': 5 + 8 * pulse })
                })
            } catch { cancelAnimationFrame(raf) }   // graph was destroyed
        }
        raf = requestAnimationFrame(tick)
        return () => {
            cancelAnimationFrame(raf)
            try {
                cy.batch(() => {
                    cy.edges().removeStyle('line-dash-offset')
                    cy.nodes().removeStyle(PULSE_PROPS)
                })
            } catch { /* graph may already be destroyed */ }
        }
    }, [motion, cyReady])

    useEffect(() => {
        if (view !== '3d') return
        const deg = new Map<string, number>()
        for (const e of edges3d) { deg.set(e.source, (deg.get(e.source) ?? 0) + 1); deg.set(e.target, (deg.get(e.target) ?? 0) + 1) }
        const counts: Record<string, number> = { User: 0, Group: 0, Computer: 0, DC: 0, HVT: 0, Admin: 0 }
        let connected = 0
        for (const n of nodes3d) {
            if (!deg.get(n.id)) continue
            connected++
            if (n.type in counts) counts[n.type]++
            if (n.isDC) counts.DC++
            if (n.isHvt) counts.HVT++
            if (n.isAdmin) counts.Admin++
        }
        setTypeCounts(counts)
        setEdgeCount(edges3d.length)
        setNodeCount(hideOrphans ? connected : nodes3d.length)
        // eslint-disable-next-line react-hooks/exhaustive-deps
    }, [view, nodes3d, edges3d])

    const handleLayout = useCallback((val: string) => {
        setLayout(val)
        if (!cyRef.current) return
        try {
            // eslint-disable-next-line @typescript-eslint/no-explicit-any
            const anim = motionRef.current
            // eslint-disable-next-line @typescript-eslint/no-explicit-any
            const opts: any = { name: val, animate: anim, animationDuration: 700, animationEasing: 'ease-in-out-cubic', fit: true, padding: 60 }
            if (val === 'cose') {
                // 'end' runs the simulation off-screen, then animates nodes to their final positions
                Object.assign(opts, COSE_OPTS, { animate: anim ? 'end' : false })
            } else if (val === 'breadthfirst') {
                Object.assign(opts, { spacingFactor: 1.8, directed: true, padding: 60 })
            } else if (val === 'concentric') {
                Object.assign(opts, { spacingFactor: 3.0, minNodeSpacing: 100 })
            } else if (val === 'circle') {
                Object.assign(opts, { spacingFactor: 2.8 })
            }
            cyRef.current.layout(opts).run()
        } catch { /* */ }
    }, [])

    const handleSearch = useCallback((q: string) => {
        setSearch(q)
        if (view === '3d') {
            const n = g3Ref.current?.search(q) ?? 0
            setMatchCount(q.trim() ? n : null)
            return
        }
        if (!cyRef.current || !q.trim()) { cyRef.current?.elements().removeClass('found dimmed'); setMatchCount(null); return }
        const lower = q.toLowerCase()
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
        const matched = cyRef.current.nodes().filter((n: any) =>
            (n.data('displayLabel') || '').toLowerCase().includes(lower) ||
            (n.data('fullLabel') || '').toLowerCase().includes(lower)
        )
        setMatchCount(matched.length)
        if (matched.length === 0) return
        cyRef.current.elements().addClass('dimmed').removeClass('found')
        matched.removeClass('dimmed').addClass('found')
        cyRef.current.animate({ fit: { eles: matched, padding: 120 }, duration: 500, easing: 'ease-in-out-cubic' })
    }, [view])

    const handleFit = useCallback(() => {
        if (view === '3d') { g3Ref.current?.fit(); return }
        if (!cyRef.current) return
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
        const connected = cyRef.current.nodes().filter((n: any) => n.degree(false) > 0)
        if (connected.length > 0) cyRef.current.animate({ fit: { eles: connected, padding: 60 }, duration: 500, easing: 'ease-in-out-cubic' })
        else cyRef.current.fit(undefined, 60)
    }, [view])

    const handleReset = useCallback(() => {
        if (view === '3d') { g3Ref.current?.reset(); setSelected3d(null); setSearch(''); setMatchCount(null); return }
        try {
            const cy = cyRef.current
            cy?.elements().removeClass('dimmed highlighted found flow-hot').unselect()
            setSelectedNode(null); setSearch(''); setMatchCount(null)
            if (cy && motionRef.current) cy.animate({ fit: { eles: cy.elements(), padding: 60 } }, { duration: 600, easing: 'ease-in-out-cubic' })
        } catch { /* */ }
    }, [view])

    const handleZoom = useCallback((factor: number) => {
        if (view === '3d') { g3Ref.current?.zoom(factor); return }
        const cy = cyRef.current
        if (!cy) return
        cy.animate({ zoom: { level: cy.zoom() * factor, renderedPosition: { x: cy.width() / 2, y: cy.height() / 2 } } }, { duration: 220, easing: 'ease-out-cubic' })
    }, [view])

    const handleToggleOrphans = useCallback(() => {
        if (view === '3d') {
            const next = !hideOrphans
            setHideOrphans(next)
            setNodeCount(next ? nodes3d.filter(n => edges3d.some(e => e.source === n.id || e.target === n.id)).length : nodes3d.length)
            return
        }
        if (!cyRef.current) return
        const next = !hideOrphans
        setHideOrphans(next)
        if (next) {
            // eslint-disable-next-line @typescript-eslint/no-explicit-any
            const orphans = cyRef.current.nodes().filter((n: any) => n.degree(false) === 0)
            // @ts-ignore
            if (!cyRef.current._orphansCache) cyRef.current._orphansCache = cyRef.current.collection()
            // @ts-ignore
            cyRef.current._orphansCache = cyRef.current._orphansCache.union(cyRef.current.remove(orphans))
        } else {
            // @ts-ignore
            if (cyRef.current._orphansCache) {
                // @ts-ignore
                cyRef.current.add(cyRef.current._orphansCache)
                // @ts-ignore
                cyRef.current._orphansCache = null
            }
        }
        setNodeCount(cyRef.current.nodes().length)
    }, [hideOrphans, view, nodes3d, edges3d])

    const hasData = !!session?.graph?.nodes?.length

    return (
        <div className="flex flex-col lh-fill gap-4">
            {/* Header */}
            <header className="flex flex-wrap items-end gap-x-8 gap-y-3 animate-lh-rise">
                <div>
                    <p className="lh-label lh-eyebrow"><Network size={12} className="text-accent" /> Active Directory</p>
                    <h1 className="lh-page-title">Permission graph</h1>
                </div>
                {hasData && (
                    <div className="flex items-end gap-6 pb-0.5">
                        <Stat label="Nodes" value={nodeCount} />
                        <Stat label="Edges" value={edgeCount} />
                        <Stat label="High-value targets" value={typeCounts.HVT ?? 0} color="#FF4D5E" />
                        <Stat label="Domain controllers" value={typeCounts.DC ?? 0} color="#FF4D5E" />
                    </div>
                )}
            </header>

            {/* Toolbar */}
            <div className="flex flex-wrap items-center gap-2.5 animate-lh-rise" style={{ animationDelay: '60ms' }}>
                <div className="relative w-72">
                    <Search size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-ink-faint pointer-events-none" />
                    <input value={search} onChange={e => handleSearch(e.target.value)}
                        aria-label="Search nodes"
                        placeholder="Search users, groups, computers"
                        className="w-full h-9 rounded-md bg-bg-card border border-bg-border pl-9 pr-16 text-[13px] text-ink placeholder:text-ink-faint focus:outline-none focus:border-accent-border focus:ring-2 focus:ring-accent/20 transition-colors" />
                    {matchCount !== null && (
                        <span className={'absolute right-8 top-1/2 -translate-y-1/2 font-mono text-[11px] ' + (matchCount ? 'text-ok' : 'text-ink-faint')}
                            style={matchCount ? { color: '#54D98C' } : undefined}>
                            {matchCount ? `${matchCount} found` : 'none'}
                        </span>
                    )}
                    {search && <button onClick={() => handleSearch('')} aria-label="Clear search"
                        className="absolute right-2 top-1/2 -translate-y-1/2 p-1 rounded text-ink-faint hover:text-ink"><X size={13} /></button>}
                </div>

                {/* 3D / 2D switch */}
                <div role="radiogroup" aria-label="Graph view" className="flex items-center h-9 p-0.5 rounded-md bg-bg-card border border-bg-border">
                    {([['3d', '3D', Box], ['2d', '2D', Square]] as const).map(([v, label, I]) => {
                        const active = view === v
                        return (
                            <button key={v} role="radio" aria-checked={active}
                                onClick={() => { setView(v); setSelected3d(null); setSelectedNode(null); setSearch(''); setMatchCount(null) }}
                                className={'h-full px-3 rounded-[5px] flex items-center gap-1.5 text-[12px] font-semibold transition-all duration-200 ' +
                                    (active ? 'bg-accent-muted text-accent border border-accent-border' : 'text-ink-muted hover:text-ink border border-transparent')}>
                                <I size={13} /> {label}
                            </button>
                        )
                    })}
                </div>

                {/* Layout segmented control */}
                <div role="radiogroup" aria-label="Graph layout" className="flex items-center h-9 p-0.5 rounded-md bg-bg-card border border-bg-border">
                    {view === '3d' && LAYOUTS_3D.map(l => {
                        const active = layout3d === l.value
                        const I = l.icon
                        return (
                            <button key={l.value} role="radio" aria-checked={active} onClick={() => setLayout3d(l.value)}
                                className={'h-full px-3 rounded-[5px] flex items-center gap-1.5 text-[12px] font-medium transition-all duration-200 ' +
                                    (active ? 'bg-accent-muted text-accent border border-accent-border' : 'text-ink-muted hover:text-ink border border-transparent')}>
                                <I size={13} /> {l.label}
                            </button>
                        )
                    })}
                    {view === '2d' && LAYOUTS.map(l => {
                        const active = layout === l.value
                        const I = l.icon
                        return (
                            <button key={l.value} role="radio" aria-checked={active} onClick={() => handleLayout(l.value)}
                                className={'h-full px-3 rounded-[5px] flex items-center gap-1.5 text-[12px] font-medium transition-all duration-200 ' +
                                    (active ? 'bg-accent-muted text-accent border border-accent-border' : 'text-ink-muted hover:text-ink border border-transparent')}>
                                <I size={13} /> {l.label}
                            </button>
                        )
                    })}
                </div>

                <div className="ml-auto flex items-center gap-2">
                    <button onClick={() => setMotion(m => !m)} aria-pressed={motion}
                        title={motion ? 'Pause graph animations' : 'Play graph animations'}
                        className={'h-9 px-3 rounded-md border text-[12px] font-medium transition-colors flex items-center gap-1.5 ' +
                            (motion ? 'bg-accent-muted text-accent border-accent-border' : 'bg-bg-card border-bg-border text-ink-subtle hover:text-ink hover:border-accent-border hover:bg-bg-raised')}>
                        <Sparkles size={13} /> {motion ? 'Motion on' : 'Motion off'}
                    </button>
                    {[
                        { label: 'Fit', icon: Maximize2, onClick: handleFit },
                        { label: 'Reset', icon: RotateCcw, onClick: handleReset },
                        { label: hideOrphans ? 'Show all' : 'Hide orphans', icon: hideOrphans ? Eye : EyeOff, onClick: handleToggleOrphans },
                    ].map(b => (
                        <button key={b.label} onClick={b.onClick}
                            className="h-9 px-3 rounded-md bg-bg-card border border-bg-border text-[12px] font-medium text-ink-subtle hover:text-ink hover:border-accent-border hover:bg-bg-raised transition-colors flex items-center gap-1.5">
                            <b.icon size={13} /> {b.label}
                        </button>
                    ))}
                </div>
            </div>

            {/* Canvas + side panels */}
            <div className="flex flex-col lg:flex-row gap-4 flex-1 min-h-0">
                <div className="flex-1 min-h-[60vh] lg:min-h-0 rounded-xl border border-bg-border overflow-hidden relative shadow-panel animate-lh-fade"
                    style={GRAPH_CANVAS_STYLE}>
                    {!hasData && (
                        <div className="absolute inset-0 flex flex-col items-center justify-center gap-2 z-10 pointer-events-none">
                            <Network size={28} className="text-ink-faint" />
                            <p className="text-sm text-ink-muted">No graph data yet</p>
                            <p className="text-[12px] text-ink-faint">Run a collection to map users, groups and computers.</p>
                        </div>
                    )}
                    {view === '3d'
                        ? hasData && (
                            <div className="absolute inset-0">
                                <Graph3D ref={g3Ref} nodes={nodes3d} edges={edges3d} layout={layout3d}
                                    motion={motion} hideOrphans={hideOrphans} onSelect={setSelected3d} />
                            </div>
                        )
                        : <div ref={containerRef} className="w-full h-full" />}

                    {hasData && (
                        <>
                            <div className="absolute top-3 left-3 flex items-center gap-2 px-2.5 py-1.5 rounded-md bg-bg-base/80 border border-bg-border backdrop-blur-sm pointer-events-none">
                                <LiveDot color="#54D98C" size={6} />
                                <span className="font-mono text-[11px] text-ink-muted">
                                    {view === '3d' ? `3D ${LAYOUTS_3D.find(l => l.value === layout3d)?.label.toLowerCase()}` : `${LAYOUTS.find(l => l.value === layout)?.label} layout`} · {nodeCount.toLocaleString()} nodes
                                </span>
                            </div>
                            {motion && view === '2d' && (
                                <div className="absolute bottom-3 right-3 max-w-[260px] flex items-start gap-2 px-2.5 py-1.5 rounded-md bg-bg-base/80 border border-bg-border backdrop-blur-sm pointer-events-none animate-lh-fade">
                                    <span className="mt-[7px] w-5 flex-shrink-0 border-t-2 border-dashed" style={{ borderColor: '#FF8A3D' }} />
                                    <span className="text-[11px] text-ink-muted leading-snug">
                                        Moving dashes are permissions an attacker can abuse, flowing toward the target. Pulsing nodes are DCs and high-value targets.
                                    </span>
                                </div>
                            )}
                            <div className="absolute bottom-3 left-3 flex flex-col rounded-md bg-bg-base/80 border border-bg-border backdrop-blur-sm overflow-hidden">
                                <button onClick={() => handleZoom(1.25)} aria-label="Zoom in" className="p-2 text-ink-muted hover:text-ink hover:bg-bg-raised transition-colors"><Plus size={14} /></button>
                                <div className="h-px bg-bg-border" />
                                <button onClick={() => handleZoom(0.8)} aria-label="Zoom out" className="p-2 text-ink-muted hover:text-ink hover:bg-bg-raised transition-colors"><Minus size={14} /></button>
                            </div>
                        </>
                    )}
                </div>

                <aside className={'w-full ' + (view === '3d' ? 'lg:w-80' : 'lg:w-72') + ' flex-shrink-0 lg:overflow-y-auto flex flex-col gap-4 pr-0.5'}>
                    {view === '3d' ? (
                        selectedNode3d
                            ? <ObjectInspector key={selectedNode3d.id} node={selectedNode3d} nodes={nodeMap3d} edges={edges3d}
                                pathCount={selectedPathCount}
                                onFocus={id => g3Ref.current?.focus(id)}
                                onClose={() => { setSelected3d(null); g3Ref.current?.fit() }} />
                            : <Graph3DHint />
                    ) : (
                        <>
                            {selectedNode
                                ? <NodeDetailsCard info={selectedNode} onClose={() => {
                                    setSelectedNode(null); cyRef.current?.elements().removeClass('dimmed highlighted flow-hot').unselect()
                                }} />
                                : <GraphHintCard />}
                            <GraphLegendCard counts={typeCounts} />
                        </>
                    )}
                </aside>
            </div>
        </div>
    )
}
