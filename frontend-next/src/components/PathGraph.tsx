'use client'
import { useEffect, useRef } from 'react'
import type { PathEdge } from '@/lib/api'
import { NODE_COLORS, NODE_SHAPES, EDGE_COLORS, GRAPH_CANVAS_STYLE, crimsonGraphStyles } from '@/components/graph/theme'

export const NODE_STYLES: Record<string, { bg: string; border: string; shape: string }> = {
    User: { bg: '#121A26', border: NODE_COLORS.User, shape: NODE_SHAPES.User },
    Group: { bg: '#1A1326', border: NODE_COLORS.Group, shape: NODE_SHAPES.Group },
    Computer: { bg: '#0B201D', border: NODE_COLORS.Computer, shape: NODE_SHAPES.Computer },
    Unknown: { bg: '#15151B', border: NODE_COLORS.Unknown, shape: NODE_SHAPES.Unknown },
}

export const EDGE_PALETTE: Record<string, string> = { ...EDGE_COLORS }

// eslint-disable-next-line @typescript-eslint/no-explicit-any
function applyHighlight(cy: any, activeEdge: number | null, activeNode: string | null) {
    try {
        const hasFocus = activeEdge !== null || !!activeNode
        const ids = new Set<string>()
        if (activeEdge !== null) {
            const e = cy.getElementById(`pe${activeEdge}`)
            if (e && e.length) { ids.add(e.source().id()); ids.add(e.target().id()) }
        }
        if (activeNode) ids.add(activeNode)
        cy.batch(() => {
            // eslint-disable-next-line @typescript-eslint/no-explicit-any
            cy.edges().forEach((e: any, i: number) => {
                e.removeClass('focus muted')
                if (activeEdge !== null) e.addClass(i === activeEdge ? 'focus' : 'muted')
            })
            // eslint-disable-next-line @typescript-eslint/no-explicit-any
            cy.nodes().forEach((n: any) => {
                n.removeClass('focus')
                if (hasFocus && ids.has(n.id())) n.addClass('focus')
            })
        })
    } catch { /* graph may be mid-destroy */ }
}

/* ── Interactive Cytoscape path graph (Crimson Ops styling) ── */
export function PathGraph({ edges, activeEdge = null, activeNode = null }: {
    edges: PathEdge[]
    /** index into `edges` of the hop to emphasise (walkthrough mode) */
    activeEdge?: number | null
    /** node name to emphasise (entry / impact steps) */
    activeNode?: string | null
}) {
    const containerRef = useRef<HTMLDivElement>(null)
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const cyRef = useRef<any>(null)
    const focusRef = useRef<{ e: number | null; n: string | null }>({ e: activeEdge, n: activeNode })
    focusRef.current = { e: activeEdge, n: activeNode }

    useEffect(() => {
        if (!edges?.length || !containerRef.current) return

        let cancelled = false
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
        let localCy: any = null

        if (cyRef.current) { try { cyRef.current.destroy() } catch { /* */ } cyRef.current = null }
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
        try { const el = containerRef.current as any; if (el._private) delete el._private } catch { /* */ }

        import('cytoscape').then(({ default: Cytoscape }) => {
            if (cancelled || !containerRef.current) return
            // eslint-disable-next-line @typescript-eslint/no-explicit-any
            try { const el2 = containerRef.current as any; if (el2._private) delete el2._private } catch { /* */ }

            // Build unique nodes from edges
            const nodeMap = new Map<string, string>()
            edges.forEach(e => {
                if (!nodeMap.has(e.from)) nodeMap.set(e.from, e.from_type || 'Unknown')
                if (!nodeMap.has(e.to)) nodeMap.set(e.to, e.to_type || 'Unknown')
            })
            const last = edges[edges.length - 1]?.to

            // eslint-disable-next-line @typescript-eslint/no-explicit-any
            const elements: any[] = []
            nodeMap.forEach((type, id) => {
                elements.push({
                    data: {
                        id, label: id, type,
                        // The final hop target is the objective of the path — mark it as the high-value target.
                        isHvt: id === last,
                    }
                })
            })
            edges.forEach((e, i) => {
                elements.push({
                    data: { id: `pe${i}`, source: e.from, target: e.to, etype: e.type },
                })
            })

            try {
                const styles = crimsonGraphStyles({ labelKey: 'label', edgeLabels: 'always' })
                // Path graphs are small: slightly larger nodes and labels for readability.
                styles.push(
                    { selector: 'node', style: { width: 40, height: 40, 'font-size': 12, 'font-family': '"JetBrains Mono", ui-monospace, monospace' } },
                    { selector: 'node[?isHvt]', style: { width: 46, height: 46 } },
                    { selector: 'edge', style: { width: 1.8, opacity: 0.85, 'arrow-scale': 0.9 } },
                    { selector: 'edge.muted', style: { opacity: 0.22 } },
                    { selector: 'edge.focus', style: { opacity: 1, width: 3.5 } },
                )
                localCy = Cytoscape({
                    container: containerRef.current,
                    elements,
                    style: styles,
                    // eslint-disable-next-line @typescript-eslint/no-explicit-any
                    layout: {
                        name: 'breadthfirst',
                        directed: true,
                        padding: 30,
                        spacingFactor: 2.0,
                        avoidOverlap: true,
                        animate: false,
                    } as any,
                    userZoomingEnabled: true,
                    userPanningEnabled: true,
                    boxSelectionEnabled: false,
                    minZoom: 0.3,
                    maxZoom: 5,
                })

                // Delay fit so the flex container has resolved h-full
                requestAnimationFrame(() => {
                    setTimeout(() => {
                        if (localCy && !cancelled) {
                            localCy.resize()
                            localCy.fit(undefined, 40)
                            applyHighlight(localCy, focusRef.current.e, focusRef.current.n)
                            // Staggered entrance: nodes fade in along the path order
                            // eslint-disable-next-line @typescript-eslint/no-explicit-any
                            localCy.elements().forEach((el: any) => { el.style({ opacity: 0 }) })
                            const order = new Map<string, number>()
                            // eslint-disable-next-line @typescript-eslint/no-explicit-any
                            localCy.nodes().forEach((n: any, i: number) => {
                                order.set(n.id(), i)
                                setTimeout(() => {
                                    if (cancelled) return
                                    n.animate({ style: { opacity: 1 } }, {
                                        duration: 260, easing: 'ease-out-cubic',
                                        complete: () => { try { n.removeStyle('opacity') } catch { /* */ } },
                                    })
                                }, i * 110)
                            })
                            // Each edge draws in once both of its endpoints are visible
                            // eslint-disable-next-line @typescript-eslint/no-explicit-any
                            localCy.edges().forEach((e: any) => {
                                const at = Math.max(order.get(e.source().id()) ?? 0, order.get(e.target().id()) ?? 0) * 110 + 140
                                setTimeout(() => {
                                    if (cancelled) return
                                    const target = e.hasClass('muted') ? 0.22 : e.hasClass('focus') ? 1 : 0.85
                                    e.animate({ style: { opacity: target } }, {
                                        duration: 280, easing: 'ease-out-cubic',
                                        complete: () => { try { e.removeStyle('opacity') } catch { /* */ } },
                                    })
                                }, at)
                            })
                        }
                    }, 100)
                })

                cyRef.current = localCy
            } catch (err) { console.error('[PathGraph] init:', err) }
        }).catch(err => console.error('[PathGraph] import:', err))

        return () => {
            cancelled = true
            if (localCy) { try { localCy.destroy() } catch { /* */ } }
            cyRef.current = null
            // eslint-disable-next-line @typescript-eslint/no-explicit-any
            try { const el3 = containerRef.current as any; if (el3?._private) delete el3._private } catch { /* */ }
        }
    }, [edges])

    // Re-apply emphasis whenever the focused step changes.
    useEffect(() => {
        if (cyRef.current) applyHighlight(cyRef.current, activeEdge, activeNode)
    }, [activeEdge, activeNode, edges])

    return (
        <div
            ref={containerRef}
            className="w-full h-full rounded-xl border border-bg-border animate-lh-fade"
            style={{ minHeight: 260, ...GRAPH_CANVAS_STYLE }}
        />
    )
}
