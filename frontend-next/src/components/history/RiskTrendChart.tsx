'use client'
// LurkHound — Crimson Ops risk-over-time chart (agent09). Pure SVG, line draws in, crimson area gradient.
import { useId, useState } from 'react'
import type { ScanHistoryEntry } from '@/types'

const W = 1280, H = 340
const PAD = { l: 44, r: 20, t: 18, b: 34 }

function fmtShort(ts: string) {
    const d = new Date(ts)
    if (isNaN(d.getTime())) return ts
    return d.toLocaleDateString(undefined, { month: 'short', day: 'numeric' })
}
function fmtFull(ts: string) {
    const d = new Date(ts)
    if (isNaN(d.getTime())) return ts
    return d.toLocaleString(undefined, { month: 'short', day: 'numeric', year: 'numeric', hour: '2-digit', minute: '2-digit' })
}
export function riskColor(score: number) {
    return score >= 75 ? '#FF4D5E' : score >= 50 ? '#FF8A3D' : score >= 25 ? '#F5B941' : '#54D98C'
}

/** `scans` may be in any order; they are plotted oldest → newest. */
export function RiskTrendChart({ scans }: { scans: ScanHistoryEntry[] }) {
    const gid = useId().replace(/:/g, '')
    const [hover, setHover] = useState<number | null>(null)
    const pts = [...scans].sort((a, b) => new Date(a.timestamp).getTime() - new Date(b.timestamp).getTime())

    if (pts.length < 2) {
        return (
            <div className="flex items-center justify-center h-[200px] rounded-lg border border-dashed border-bg-border text-sm text-ink-muted">
                Run at least two scans to see how your risk score changes over time.
            </div>
        )
    }

    const iw = W - PAD.l - PAD.r, ih = H - PAD.t - PAD.b
    const x = (i: number) => PAD.l + (pts.length === 1 ? iw / 2 : (i / (pts.length - 1)) * iw)
    const y = (v: number) => PAD.t + ih - (Math.max(0, Math.min(100, v)) / 100) * ih
    const line = pts.map((p, i) => `${i ? 'L' : 'M'}${x(i).toFixed(1)},${y(p.risk_score).toFixed(1)}`).join(' ')
    const area = `${line} L${x(pts.length - 1).toFixed(1)},${PAD.t + ih} L${x(0).toFixed(1)},${PAD.t + ih} Z`
    const step = Math.max(1, Math.ceil(pts.length / 7))
    const h = hover != null ? pts[hover] : null

    return (
        <div className="relative">
            <svg viewBox={`0 0 ${W} ${H}`} className="w-full h-auto block" role="img"
                aria-label={`Risk score over ${pts.length} scans, from ${pts[0].risk_score} to ${pts[pts.length - 1].risk_score}`}
                onMouseLeave={() => setHover(null)}>
                <defs>
                    <linearGradient id={`lh-area-${gid}`} x1="0" y1="0" x2="0" y2="1">
                        <stop offset="0%" stopColor="#FF4D5E" stopOpacity="0.28" />
                        <stop offset="100%" stopColor="#FF4D5E" stopOpacity="0" />
                    </linearGradient>
                </defs>

                {[0, 25, 50, 75, 100].map(v => (
                    <g key={v}>
                        <line x1={PAD.l} x2={W - PAD.r} y1={y(v)} y2={y(v)} stroke="#1D1D24" strokeDasharray={v === 0 ? undefined : '3 5'} />
                        <text x={PAD.l - 10} y={y(v) + 4} textAnchor="end" fontSize="11" fill="#8B8B97" fontFamily="JetBrains Mono, monospace">{v}</text>
                    </g>
                ))}
                {pts.map((p, i) => ((i % step === 0 && pts.length - 1 - i >= step * 0.6) || i === pts.length - 1) && (
                    <text key={p.id} x={x(i)} y={H - 10} textAnchor="middle" fontSize="11" fill="#8B8B97" fontFamily="JetBrains Mono, monospace">{fmtShort(p.timestamp)}</text>
                ))}

                <path d={area} fill={`url(#lh-area-${gid})`} className="animate-lh-fade" style={{ animationDelay: '500ms' }} />
                <path d={line} fill="none" stroke="#FF4D5E" strokeWidth="2.25" strokeLinejoin="round" strokeLinecap="round"
                    pathLength={1} strokeDasharray="1" className="animate-lh-draw"
                    style={{ ['--lh-len' as string]: 1, filter: 'drop-shadow(0 0 6px rgba(255,77,94,0.45))' } as React.CSSProperties} />

                {h && hover != null && (
                    <line x1={x(hover)} x2={x(hover)} y1={PAD.t} y2={PAD.t + ih} stroke="#FF4D5E" strokeOpacity="0.35" />
                )}
                {pts.map((p, i) => (
                    <g key={p.id}>
                        <circle cx={x(i)} cy={y(p.risk_score)} r={hover === i ? 5.5 : i === pts.length - 1 ? 4.5 : 3}
                            fill={i === pts.length - 1 || hover === i ? riskColor(p.risk_score) : '#0D0D12'}
                            stroke={riskColor(p.risk_score)} strokeWidth="2"
                            className="animate-lh-fade" style={{ animationDelay: `${700 + i * 30}ms`, transition: 'r .15s' }} />
                        <rect x={x(i) - iw / pts.length / 2} y={PAD.t} width={iw / pts.length} height={ih} fill="transparent"
                            onMouseEnter={() => setHover(i)} />
                    </g>
                ))}
            </svg>
            {h && hover != null && (
                <div className="pointer-events-none absolute top-2 rounded-md border border-bg-border bg-bg-raised/95 backdrop-blur px-3 py-2 shadow-panel"
                    style={{ left: `${(x(hover) / W) * 100}%`, transform: `translateX(${hover > pts.length / 2 ? '-105%' : '5%'})` }}>
                    <p className="font-mono text-[11px] text-ink-faint">Scan #{h.id} · {fmtFull(h.timestamp)}</p>
                    <p className="text-sm text-ink mt-0.5">
                        Risk <span className="lh-num" style={{ color: riskColor(h.risk_score) }}>{h.risk_score}</span>
                        <span className="text-ink-muted"> · {h.findings_count} findings · {h.paths_count} paths</span>
                    </p>
                </div>
            )}
        </div>
    )
}
