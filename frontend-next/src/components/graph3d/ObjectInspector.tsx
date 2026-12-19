'use client'
// Inspector for the 3D graph: what the clicked object is, why it matters, and every connection in plain words.
import { useMemo, useState } from 'react'
import { X, ArrowUpRight, ArrowDownLeft, ExternalLink, Crosshair, MousePointerClick, Rotate3d } from 'lucide-react'
import { describeNode, describeEdge, isAbusable, type DescNode } from './describe'
import { EDGE_COLORS, NODE_COLORS } from '@/components/graph/theme'

type Edge = { source: string; target: string; type: string }

const TONE: Record<string, string> = { crimson: NODE_COLORS.HVT, orange: NODE_COLORS.Admin, neutral: '#A3A3AE' }
const MAX_ROWS = 30

export function ObjectInspector({ node, nodes, edges, pathCount, onFocus, onClose }: {
    node: DescNode
    nodes: Map<string, DescNode>
    edges: Edge[]
    pathCount: number
    onFocus: (id: string) => void
    onClose: () => void
}) {
    const [showAll, setShowAll] = useState(false)
    const d = describeNode(node)
    const color = node.isDC || node.isHvt ? NODE_COLORS.HVT
        : d.kind === 'user' ? NODE_COLORS.User : d.kind === 'group' ? NODE_COLORS.Group
            : d.kind === 'computer' ? NODE_COLORS.Computer : NODE_COLORS.Unknown

    const rows = useMemo(() => {
        const out: { id: string; other: DescNode; type: string; dir: 'out' | 'in'; text: string; abusable: boolean }[] = []
        for (const e of edges) {
            if (e.source === node.id) {
                const o = nodes.get(e.target); if (!o) continue
                out.push({ id: `o${out.length}`, other: o, type: e.type, dir: 'out', text: describeEdge(e.type, node.label, o.label), abusable: isAbusable(e.type) })
            } else if (e.target === node.id) {
                const o = nodes.get(e.source); if (!o) continue
                out.push({ id: `i${out.length}`, other: o, type: e.type, dir: 'in', text: describeEdge(e.type, o.label, node.label), abusable: isAbusable(e.type) })
            }
        }
        // the dangerous connections first, then by name
        return out.sort((a, b) => Number(b.abusable) - Number(a.abusable) || a.other.label.localeCompare(b.other.label))
    }, [node, nodes, edges])

    const outgoing = rows.filter(r => r.dir === 'out'), incoming = rows.filter(r => r.dir === 'in')
    const takeoverRisk = incoming.filter(r => r.abusable).length

    const Row = ({ r }: { r: (typeof rows)[number] }) => {
        const c = EDGE_COLORS[r.type] ?? EDGE_COLORS.default
        return (
            <li>
                <button onClick={() => onFocus(r.other.id)}
                    className="group w-full text-left rounded-md border border-bg-border bg-bg-base/40 px-2.5 py-2 transition-colors hover:border-accent-border hover:bg-bg-raised">
                    <div className="flex items-center gap-2 mb-1">
                        <span className="font-mono text-[11px] font-semibold px-1.5 py-0.5 rounded"
                            style={{ color: c, background: `${c}1f`, border: `1px solid ${c}55` }}>{r.type}</span>
                        <span className="font-mono text-[12px] text-ink truncate flex-1">{r.other.label}</span>
                        <Crosshair size={12} className="text-ink-faint opacity-0 group-hover:opacity-100 transition-opacity flex-shrink-0" />
                    </div>
                    <p className="text-[11.5px] text-ink-muted leading-snug">{r.text}</p>
                </button>
            </li>
        )
    }

    const section = (title: string, icon: React.ReactNode, list: typeof rows, empty: string) => (
        <div>
            <p className="lh-label flex items-center gap-1.5 mb-2">{icon}{title} <span className="text-ink-faint">({list.length})</span></p>
            {list.length === 0
                ? <p className="text-[12px] text-ink-faint">{empty}</p>
                : <ul className="space-y-1.5">{(showAll ? list : list.slice(0, MAX_ROWS)).map(r => <Row key={r.id} r={r} />)}</ul>}
        </div>
    )

    return (
        <section className="lh-panel p-5 animate-lh-rise flex flex-col gap-4" aria-label={`Details for ${node.label}`}>
            <div className="flex items-start gap-3">
                <span className="mt-1 h-3 w-3 rounded-full flex-shrink-0" style={{ background: color, boxShadow: `0 0 12px ${color}` }} />
                <div className="min-w-0 flex-1">
                    <p className="lh-label">{d.kindLabel}</p>
                    <h3 className="font-mono text-[15px] font-semibold text-ink break-all leading-snug mt-0.5">{node.label}</h3>
                </div>
                <button onClick={onClose} aria-label="Close details" className="p-1 rounded text-ink-faint hover:text-ink hover:bg-bg-raised"><X size={15} /></button>
            </div>

            {d.tags.length > 0 && (
                <div className="flex flex-wrap gap-1.5 -mt-1">
                    {d.tags.map(t => (
                        <span key={t.label} className="text-[11px] font-semibold px-2 py-0.5 rounded-full"
                            style={{ color: TONE[t.tone], background: `${TONE[t.tone]}1a`, border: `1px solid ${TONE[t.tone]}55` }}>{t.label}</span>
                    ))}
                </div>
            )}

            <div>
                <p className="text-[13px] text-ink-subtle leading-relaxed">{d.summary}</p>
                {d.why && <p className="text-[12px] text-ink-muted leading-relaxed mt-2">{d.why}</p>}
            </div>

            <div className="grid grid-cols-3 gap-2">
                {[
                    { k: 'Can reach', v: outgoing.length },
                    { k: 'Reached by', v: incoming.length },
                    { k: 'Attack paths', v: pathCount },
                ].map(s => (
                    <div key={s.k} className="rounded-md border border-bg-border bg-bg-base/40 px-2.5 py-2">
                        <p className="text-[11px] text-ink-faint">{s.k}</p>
                        <p className="font-mono text-[16px] font-semibold text-ink tabular-nums">{s.v}</p>
                    </div>
                ))}
            </div>
            {takeoverRisk > 0 && (
                <p className="text-[12px] leading-snug rounded-md px-2.5 py-2"
                    style={{ color: NODE_COLORS.HVT, background: `${NODE_COLORS.HVT}12`, border: `1px solid ${NODE_COLORS.HVT}40` }}>
                    {takeoverRisk} connection{takeoverRisk === 1 ? '' : 's'} could let another object take this one over.
                </p>
            )}

            {section('What it can do', <ArrowUpRight size={12} />, outgoing, 'It has no outgoing permissions in this scan.')}
            {section('Who can affect it', <ArrowDownLeft size={12} />, incoming, 'Nothing in this scan has rights over it.')}

            {rows.length > MAX_ROWS && !showAll && (
                <button onClick={() => setShowAll(true)} className="text-[12px] text-accent hover:underline self-start">
                    Show all {rows.length} connections
                </button>
            )}

            <button
                onClick={() => window.dispatchEvent(new CustomEvent('open-object-drawer', { detail: node.label }))}
                className="h-9 rounded-md border border-bg-border bg-bg-card text-[12px] font-medium text-ink-subtle hover:text-ink hover:border-accent-border hover:bg-bg-raised transition-colors flex items-center justify-center gap-1.5">
                <ExternalLink size={13} /> Findings and paths for this object
            </button>
        </section>
    )
}

export function Graph3DHint() {
    return (
        <section className="lh-panel p-5 animate-lh-rise">
            <p className="lh-label mb-3">Explore in 3D</p>
            <ul className="space-y-2.5 text-[12.5px] text-ink-muted leading-snug">
                <li className="flex gap-2.5"><Rotate3d size={15} className="text-accent flex-shrink-0 mt-px" />Drag to spin the graph a full 360°. Scroll or pinch to zoom; hold Shift and drag to move.</li>
                <li className="flex gap-2.5"><MousePointerClick size={15} className="text-accent flex-shrink-0 mt-px" />Click any object to see what it is, why it matters and everything it is connected to.</li>
                <li className="flex gap-2.5"><Crosshair size={15} className="text-accent flex-shrink-0 mt-px" />Glowing objects are what attackers aim for. Moving sparks show permissions that can be abused, flowing toward their target.</li>
            </ul>
        </section>
    )
}
