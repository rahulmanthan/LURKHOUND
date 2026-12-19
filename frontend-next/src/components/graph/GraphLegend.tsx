'use client'
// LurkHound — Crimson Ops graph legend + node details cards.
import type { ElementType } from 'react'
import { X, User, Users, Monitor, Server, Shield, ArrowDownLeft, ArrowUpRight, Network, MousePointerClick } from 'lucide-react'
import { NODE_LEGEND, EDGE_LEGEND, EDGE_COLORS, NODE_COLORS } from './theme'

export type GraphNodeInfo = {
    id: string; label: string; type: string
    isDC: boolean; isHvt: boolean; isAdmin: boolean
    degree: number; inbound: number; outbound: number
    rels: { type: string; count: number }[]
}

export function ShapeSwatch({ shape, color, size = 14 }: { shape: string; color: string; size?: number }) {
    const s = size, c = s / 2
    const common = { stroke: color, strokeWidth: 1.6, fill: color + '33' }
    return (
        <svg width={s + 6} height={s + 6} viewBox={`-3 -3 ${s + 6} ${s + 6}`} aria-hidden="true" className="flex-shrink-0">
            {shape === 'circle' && <circle cx={c} cy={c} r={c - 1} {...common} />}
            {shape === 'square' && <rect x={1} y={1} width={s - 2} height={s - 2} rx={3} {...common} />}
            {shape === 'diamond' && <polygon points={`${c},0 ${s},${c} ${c},${s} 0,${c}`} {...common} />}
            {shape === 'star' && (
                <polygon {...common} fill={color + '55'}
                    points={Array.from({ length: 10 }, (_, i) => {
                        const r = i % 2 ? c * 0.45 : c; const a = Math.PI / 5 * i - Math.PI / 2
                        return `${c + r * Math.cos(a)},${c + r * Math.sin(a)}`
                    }).join(' ')} />
            )}
            {shape === 'ring' && <>
                <circle cx={c} cy={c} r={c + 2} fill={color + '22'} stroke="none" />
                <circle cx={c} cy={c} r={c - 1} stroke={color} strokeWidth={2.4} fill={color + '22'} />
            </>}
            {shape === 'outline' && <circle cx={c} cy={c} r={c - 1} stroke={color} strokeWidth={2.4} fill="none" />}
        </svg>
    )
}

export function GraphLegendCard({ counts }: { counts: Record<string, number> }) {
    return (
        <section className="lh-panel p-5 animate-lh-rise" style={{ animationDelay: '120ms' }}>
            <h3 className="lh-label mb-3">Node types</h3>
            <ul className="space-y-2">
                {NODE_LEGEND.map(n => (
                    <li key={n.key} className="flex items-center gap-2.5 text-[13px]">
                        <ShapeSwatch shape={n.shape} color={n.color} />
                        <span className="text-ink-subtle flex-1">{n.label}</span>
                        {counts[n.key] !== undefined && (
                            <span className="font-mono text-[11px] text-ink-faint tabular-nums">{counts[n.key].toLocaleString()}</span>
                        )}
                    </li>
                ))}
            </ul>
            <div className="h-px bg-bg-line my-4" />
            <h3 className="lh-label mb-3">Edge types</h3>
            <ul className="space-y-2.5">
                {EDGE_LEGEND.map(e => {
                    const color = EDGE_COLORS[e.type] ?? EDGE_COLORS.default
                    return (
                        <li key={e.type} className="flex items-center gap-2.5">
                            <svg width="22" height="8" viewBox="0 0 22 8" aria-hidden="true" className="flex-shrink-0">
                                <line x1="0" y1="4" x2="16" y2="4" stroke={color} strokeWidth="2" strokeLinecap="round" />
                                <polygon points="15,0.5 22,4 15,7.5" fill={color} />
                            </svg>
                            <div className="min-w-0">
                                <p className="font-mono text-[12px] text-ink leading-tight">{e.type}</p>
                                <p className="text-[11px] text-ink-faint leading-tight">{e.hint}</p>
                            </div>
                        </li>
                    )
                })}
            </ul>
        </section>
    )
}

const TYPE_ICON: Record<string, ElementType> = { User, Group: Users, Computer: Monitor }
const TYPE_COLOR: Record<string, string> = { User: NODE_COLORS.User, Group: NODE_COLORS.Group, Computer: NODE_COLORS.Computer }

function Tag({ color, children }: { color: string; children: string }) {
    return (
        <span className="inline-flex items-center font-mono text-[11px] font-bold tracking-[0.12em] rounded-md px-2 py-1 border"
            style={{ color, borderColor: color + '55', background: color + '14' }}>{children}</span>
    )
}

export function NodeDetailsCard({ info, onClose }: { info: GraphNodeInfo; onClose: () => void }) {
    const Icon = info.isDC ? Server : (TYPE_ICON[info.type] ?? Shield)
    const color = info.isDC ? NODE_COLORS.DC : (TYPE_COLOR[info.type] ?? NODE_COLORS.Unknown)
    const maxRel = Math.max(1, ...info.rels.map(r => r.count))
    return (
        <section key={info.id} className="lh-panel p-5 animate-lh-rise" style={{ borderColor: color + '40' }}>
            <header className="flex items-start gap-3">
                <span className="w-9 h-9 rounded-md flex items-center justify-center flex-shrink-0 border"
                    style={{ color, borderColor: color + '55', background: color + '14' }}>
                    <Icon size={17} />
                </span>
                <div className="min-w-0 flex-1">
                    <p className="lh-label" style={{ color }}>{info.isDC ? 'Domain controller' : info.type}</p>
                    <p className="font-mono text-[13px] font-semibold text-ink break-all leading-snug mt-1">{info.label}</p>
                </div>
                <button onClick={onClose} aria-label="Close details"
                    className="p-1 rounded-md text-ink-faint hover:text-ink hover:bg-bg-raised transition-colors"><X size={15} /></button>
            </header>

            {(info.isDC || info.isHvt || info.isAdmin) && (
                <div className="flex flex-wrap gap-1.5 mt-3">
                    {info.isDC && <Tag color="#FF4D5E">DOMAIN CONTROLLER</Tag>}
                    {info.isHvt && <Tag color="#FF4D5E">HIGH-VALUE TARGET</Tag>}
                    {info.isAdmin && <Tag color="#FF8A3D">ADMIN</Tag>}
                </div>
            )}

            <div className="grid grid-cols-3 gap-2 mt-4">
                {([
                    ['Total', info.degree, Network],
                    ['Inbound', info.inbound, ArrowDownLeft],
                    ['Outbound', info.outbound, ArrowUpRight],
                ] as const).map(([k, v, I]) => (
                    <div key={k} className="rounded-md bg-bg-raised border border-bg-border px-2.5 py-2">
                        <p className="flex items-center gap-1 text-[11px] text-ink-faint"><I size={11} />{k}</p>
                        <p className="lh-num text-xl text-ink mt-0.5">{v}</p>
                    </div>
                ))}
            </div>

            {info.rels.length > 0 && (
                <div className="mt-4">
                    <p className="lh-label mb-2">Relationships</p>
                    <ul className="space-y-2">
                        {info.rels.map(r => {
                            const c = EDGE_COLORS[r.type] ?? EDGE_COLORS.default
                            return (
                                <li key={r.type}>
                                    <div className="flex items-center justify-between text-[12px]">
                                        <span className="font-mono text-ink-subtle">{r.type}</span>
                                        <span className="font-mono text-ink tabular-nums">{r.count}</span>
                                    </div>
                                    <div className="h-1 rounded-full bg-bg-raised mt-1 overflow-hidden">
                                        <div className="h-full rounded-full animate-lh-bar origin-left"
                                            style={{ width: `${(r.count / maxRel) * 100}%`, background: c }} />
                                    </div>
                                </li>
                            )
                        })}
                    </ul>
                </div>
            )}
        </section>
    )
}

export function GraphHintCard() {
    return (
        <section className="lh-panel p-4 animate-lh-rise flex items-start gap-3">
            <MousePointerClick size={16} className="text-accent flex-shrink-0 mt-0.5" />
            <p className="text-[12px] text-ink-muted leading-relaxed">
                Click a node to trace its connections and see details. Hover an edge to read its relationship.
            </p>
        </section>
    )
}
