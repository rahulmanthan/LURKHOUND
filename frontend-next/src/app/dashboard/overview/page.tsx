'use client'
import { useMemo, useState, useEffect } from 'react'
import { useSession } from '@/context/SessionContext'
import {
    Users, MonitorDot, Shield, GitFork, AlertTriangle, Layers, TrendingUp, TrendingDown, Minus,
    Grid3x3, FileDown, FileText, Crosshair, ArrowUpRight, ShieldCheck, Activity, Download,
} from 'lucide-react'
import { getScans, saveReport, ScanHistoryEntry } from '@/lib/api'
import { useToast } from '@/components/Toast'
import {
    AnimatedNumber, GaugeRing, GrowBar, LiveDot, Panel, SeverityBadge, SEVERITY, usePrefersReducedMotion,
} from '@/components/ui/motion'
import clsx from 'clsx'

/* ─── Palette ─── */
const C = {
    accent: '#FF4D5E', amber: '#F5B941', ok: '#54D98C', high: '#FF8A3D',
    ink: '#ECECF1', muted: '#A3A3AE', faint: '#8B8B97', border: '#1D1D24', card: '#0D0D12',
}

/** Colour band for a 0–100 risk score, matching the gauge legend. */
function scoreBand(score: number) {
    if (score >= 61) return { label: 'HIGH', color: C.accent }
    if (score >= 31) return { label: 'MEDIUM', color: C.amber }
    return { label: 'LOW', color: C.ok }
}

/* ─── Loading skeleton ─── */
function Shimmer({ className }: { className?: string }) {
    return <div className={clsx('lh-shimmer rounded-md bg-bg-raised', className)} />
}

function OverviewSkeleton() {
    return (
        <div className="space-y-6" aria-busy="true" aria-label="Loading overview">
            <div className="lh-panel grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6 divide-x divide-bg-border overflow-hidden">
                {Array.from({ length: 6 }).map((_, i) => (
                    <div key={i} className="p-5 space-y-3">
                        <Shimmer className="h-3 w-20" />
                        <Shimmer className="h-9 w-16" />
                    </div>
                ))}
            </div>
            <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
                <div className="lh-panel p-6 lg:col-span-4 flex flex-col items-center gap-4">
                    <Shimmer className="h-3 w-24 self-start" />
                    <div className="lh-shimmer w-[180px] h-[180px] rounded-full border-[14px] border-bg-raised" />
                    <Shimmer className="h-3 w-48" />
                </div>
                <div className="lh-panel p-6 lg:col-span-8 space-y-4">
                    <Shimmer className="h-3 w-28" />
                    {Array.from({ length: 5 }).map((_, i) => <Shimmer key={i} className="h-10 w-full" />)}
                </div>
            </div>
            <p className="text-sm text-ink-muted font-sans">Loading the latest scan. Your numbers will appear here in a moment.</p>
        </div>
    )
}

/* ─── KPI strip ─── */
const STAT_DEFS = [
    { key: 'total_users', label: 'Users', icon: Users, clr: C.ink },
    { key: 'total_groups', label: 'Groups', icon: Layers, clr: C.ink },
    { key: 'total_computers', label: 'Computers', icon: MonitorDot, clr: C.ink },
    { key: 'privileged_accounts', label: 'Privileged', icon: Shield, clr: C.accent },
    { key: 'attack_paths_found', label: 'Attack paths', icon: GitFork, clr: C.accent },
    { key: 'findings_count', label: 'Findings', icon: AlertTriangle, clr: C.amber },
]

function KpiStrip({ summary }: { summary: Record<string, unknown> }) {
    return (
        <section aria-label="Environment at a glance"
            className="lh-panel grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6 overflow-hidden lh-stagger
                       [&>*]:border-bg-border [&>*]:border-b xl:[&>*]:border-b-0 [&>*:not(:last-child)]:border-r">
            {STAT_DEFS.map(({ key, label, icon: Icon, clr }) => {
                const raw = summary[key]
                const value = typeof raw === 'number' ? raw : Number(raw) || 0
                return (
                    <div key={key} className="group relative px-5 py-5 transition-colors hover:bg-bg-raised/60">
                        <div className="flex items-center gap-2 mb-3">
                            <Icon size={14} style={{ color: clr === C.ink ? C.muted : clr }} aria-hidden="true" />
                            <span className="lh-label">{label}</span>
                        </div>
                        <AnimatedNumber value={value}
                            className="block font-display text-[40px] leading-none font-bold"
                            style={{ color: clr }} />
                        <span aria-hidden="true"
                            className="absolute left-0 bottom-0 h-[2px] w-0 group-hover:w-full transition-all duration-500"
                            style={{ background: clr === C.ink ? C.accent : clr }} />
                    </div>
                )
            })}
        </section>
    )
}

/* ─── Risk score panel ─── */
function RiskPanel({ score, level, scans }: { score: number; level: string; scans: ScanHistoryEntry[] }) {
    const band = scoreBand(score)
    const shownLevel = (level || band.label).toUpperCase()

    // scans come newest-first from the API
    let trend: { text: string; dir: 'up' | 'down' | 'flat' } = {
        text: 'This is the first scan on record, so there is no earlier score to compare against yet.',
        dir: 'flat',
    }
    if (scans.length > 1) {
        const delta = Math.round(scans[0].risk_score - scans[1].risk_score)
        if (delta > 0) trend = { text: `Risk rose by ${delta} point${delta === 1 ? '' : 's'} since the previous scan. Review the new attack paths first.`, dir: 'up' }
        else if (delta < 0) trend = { text: `Risk fell by ${-delta} point${delta === -1 ? '' : 's'} since the previous scan. Recent fixes are working.`, dir: 'down' }
        else trend = { text: 'Risk is unchanged since the previous scan.', dir: 'flat' }
    }
    const TrendIcon = trend.dir === 'up' ? TrendingUp : trend.dir === 'down' ? TrendingDown : Minus
    const trendColor = trend.dir === 'up' ? C.accent : trend.dir === 'down' ? C.ok : C.muted

    return (
        <Panel label="Risk score" meta="0–100" className="lg:col-span-4 flex flex-col">
            <div className="flex flex-col items-center gap-5 flex-1">
                <GaugeRing value={score} size={184} stroke={14} color={band.color}>
                    <AnimatedNumber value={score} className="font-display text-[44px] leading-none font-bold" style={{ color: C.ink }} />
                    <span className="mt-2 font-mono text-[11px] font-bold tracking-[0.16em] px-2 py-0.5 rounded-md border"
                        style={{ color: band.color, borderColor: band.color + '55', background: band.color + '14' }}>
                        {shownLevel}
                    </span>
                </GaugeRing>
                <div className="flex gap-4 font-mono text-[11px] text-ink-muted">
                    <span className="inline-flex items-center gap-1.5"><i className="w-2 h-2 rounded-sm" style={{ background: C.ok }} />LOW 0–30</span>
                    <span className="inline-flex items-center gap-1.5"><i className="w-2 h-2 rounded-sm" style={{ background: C.amber }} />MED 31–60</span>
                    <span className="inline-flex items-center gap-1.5"><i className="w-2 h-2 rounded-sm" style={{ background: C.accent }} />HIGH 61–100</span>
                </div>
                <div className="w-full mt-auto flex items-start gap-3 rounded-md border border-bg-border bg-bg-raised/50 px-4 py-3">
                    <TrendIcon size={16} style={{ color: trendColor }} className="mt-0.5 shrink-0" aria-hidden="true" />
                    <p className="text-[13px] leading-relaxed text-ink-subtle">{trend.text}</p>
                </div>
            </div>
        </Panel>
    )
}

/* ─── Active threats ─── */
type FindingLike = { title: string; severity: string; affected_objects?: string[] }

function ActiveThreats({ findings, total }: { findings: FindingLike[]; total: number }) {
    return (
        <Panel label="Active threats" meta={total ? `TOP ${findings.length} OF ${total}` : undefined}
            className="lg:col-span-8"
            right={<span className="inline-flex items-center gap-2 font-mono text-[11px] text-ink-muted"><LiveDot size={7} />LIVE</span>}>
            {findings.length === 0 ? (
                <div className="flex items-center gap-3 rounded-md border border-bg-border bg-bg-raised/40 px-4 py-6">
                    <ShieldCheck size={20} style={{ color: C.ok }} aria-hidden="true" />
                    <p className="text-sm text-ink-subtle">No findings in this scan. Nothing needs your attention right now.</p>
                </div>
            ) : (
                <div className="overflow-x-auto -mx-2">
                    <table className="w-full text-left border-collapse">
                        <thead>
                            <tr className="border-b border-bg-border">
                                <th className="lh-label font-normal px-2 pb-3 w-[96px]">Severity</th>
                                <th className="lh-label font-normal px-2 pb-3">Finding</th>
                                <th className="lh-label font-normal px-2 pb-3">Affected objects</th>
                                <th className="lh-label font-normal px-2 pb-3 w-[90px] text-right">Status</th>
                            </tr>
                        </thead>
                        <tbody className="lh-stagger">
                            {findings.map((f, i) => {
                                const objs = f.affected_objects ?? []
                                return (
                                    <tr key={i} className="border-b border-bg-line last:border-0 transition-colors hover:bg-bg-raised/60">
                                        <td className="px-2 py-3"><SeverityBadge level={f.severity} /></td>
                                        <td className="px-2 py-3 text-sm text-ink font-medium">{f.title}</td>
                                        <td className="px-2 py-3 font-mono text-[13px] text-accent">
                                            {objs.length ? (
                                                <>
                                                    {objs.slice(0, 2).join(', ')}
                                                    {objs.length > 2 && <span className="text-ink-faint"> +{objs.length - 2} more</span>}
                                                </>
                                            ) : <span className="text-ink-faint">—</span>}
                                        </td>
                                        <td className="px-2 py-3 text-right font-mono text-[11px] tracking-wider text-ink-muted uppercase">
                                            {(f as any).status || 'OPEN'}
                                        </td>
                                    </tr>
                                )
                            })}
                        </tbody>
                    </table>
                </div>
            )}
        </Panel>
    )
}

/* ─── High-value targets ─── */
function HighValueTargets({ admins }: { admins: string[] }) {
    return (
        <Panel label="High-value targets" meta={admins.length ? `${admins.length} DOMAIN ADMIN${admins.length === 1 ? '' : 'S'}` : undefined}
            className="lg:col-span-7">
            {admins.length ? (
                <ul className="lh-stagger max-h-[280px] overflow-y-auto pr-1">
                    {admins.map((da: string) => (
                        <li key={da} className="flex items-center justify-between gap-3 py-3 border-b border-bg-line last:border-0">
                            <div className="flex items-center gap-3 min-w-0">
                                <span className="relative inline-flex w-3 h-3 shrink-0 items-center justify-center rounded-full border"
                                    style={{ borderColor: C.accent + '88' }} aria-hidden="true">
                                    <span className="w-1.5 h-1.5 rounded-full" style={{ background: C.accent }} />
                                </span>
                                <span className="font-mono text-sm text-ink truncate" title={da}>{da}</span>
                            </div>
                            <span className="inline-flex items-center gap-2 font-mono text-[11px] tracking-wider" style={{ color: C.accent }}>
                                <LiveDot size={6} />ACTIVE
                            </span>
                        </li>
                    ))}
                </ul>
            ) : (
                <p className="text-sm text-ink-muted">No domain admin accounts were found in this scan.</p>
            )}
        </Panel>
    )
}

/* ─── Critical paths highlight ─── */
function CriticalPathsCard({ paths }: { paths: { severity: string; source?: string; target?: string }[] }) {
    const total = paths.length
    const crit = paths.filter(p => (p.severity || '').toLowerCase() === 'critical')
    const high = paths.filter(p => (p.severity || '').toLowerCase() === 'high').length
    const pct = total ? Math.round((crit.length / total) * 100) : 0
    const example = crit[0]
    return (
        <section className="lh-panel animate-lh-rise relative overflow-hidden p-6 lg:col-span-5 flex flex-col"
            style={{ background: `radial-gradient(120% 90% at 100% 0%, rgba(255,77,94,0.14), transparent 60%), ${C.card}` }}>
            <header className="flex items-center gap-3 mb-4">
                <Crosshair size={14} style={{ color: C.accent }} aria-hidden="true" />
                <h2 className="lh-label">Critical paths</h2>
                <div className="flex-1" />
                <a href="/dashboard/paths" className="inline-flex items-center gap-1 text-[12px] text-ink-muted hover:text-ink transition-colors">
                    View all <ArrowUpRight size={13} />
                </a>
            </header>
            <div className="flex items-end gap-3">
                <AnimatedNumber value={crit.length} className="font-display text-[44px] leading-none font-bold" style={{ color: C.accent }} />
                <span className="pb-1 text-sm text-ink-muted">of {total} attack path{total === 1 ? '' : 's'} are critical</span>
            </div>
            <div className="mt-4"><GrowBar pct={pct} color={C.accent} height={6} delay={200} /></div>
            <div className="mt-2 flex justify-between font-mono text-[11px] text-ink-muted">
                <span>{pct}% CRITICAL</span>
                <span style={{ color: C.high }}>{high} HIGH</span>
            </div>
            <p className="mt-auto pt-5 text-[13px] leading-relaxed text-ink-subtle">
                {crit.length === 0
                    ? 'No critical attack paths were found. Keep an eye on the high-severity ones below.'
                    : example?.source && example?.target
                        ? <>An attacker can move from <span className="font-mono text-accent">{example.source}</span> to <span className="font-mono text-accent">{example.target}</span>. Break this chain first.</>
                        : 'These paths lead straight to domain control. Break them first.'}
            </p>
        </section>
    )
}

/* ─── Risk trend chart ─── */
function RiskTrend({ scans }: { scans: ScanHistoryEntry[] }) {
    const reduced = usePrefersReducedMotion()
    const [drawn, setDrawn] = useState(false)
    useEffect(() => { const id = requestAnimationFrame(() => setDrawn(true)); return () => cancelAnimationFrame(id) }, [])

    const sorted = [...scans].reverse()
    const maxScore = Math.max(...sorted.map(s => s.risk_score), 100)
    const chartW = 600, chartH = 220
    const padL = 40, padR = 20, padT = 28, padB = 36
    const plotW = chartW - padL - padR
    const plotH = chartH - padT - padB
    const pts = sorted.map((s, i) => ({
        x: padL + (sorted.length > 1 ? (i / (sorted.length - 1)) * plotW : plotW / 2),
        y: padT + plotH - (s.risk_score / maxScore) * plotH,
        score: s.risk_score,
        date: new Date(s.timestamp).toLocaleDateString(undefined, { month: 'short', day: 'numeric' }),
        color: scoreBand(s.risk_score).color,
    }))
    const linePath = pts.map((p, i) => `${i === 0 ? 'M' : 'L'}${p.x},${p.y}`).join(' ')
    const areaPath = `${linePath} L${pts[pts.length - 1].x},${padT + plotH} L${pts[0].x},${padT + plotH} Z`
    const gridLines = [0, 25, 50, 75, 100].filter(v => v <= maxScore)
    const len = pts.reduce((acc, p, i) => i === 0 ? 0 : acc + Math.hypot(p.x - pts[i - 1].x, p.y - pts[i - 1].y), 0) + 1
    const show = drawn || reduced

    return (
        <Panel label={`Risk trend · last ${scans.length} scans`}
            right={<TrendingUp size={14} style={{ color: C.accent }} aria-hidden="true" />}>
            <svg viewBox={`0 0 ${chartW} ${chartH}`} className="w-full h-auto" role="img"
                aria-label={`Risk score over the last ${scans.length} scans, latest ${pts[pts.length - 1].score}`}>
                <defs>
                    <linearGradient id="lhTrendArea" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="0%" stopColor={C.accent} stopOpacity="0.28" />
                        <stop offset="100%" stopColor={C.accent} stopOpacity="0" />
                    </linearGradient>
                </defs>
                {gridLines.map(v => {
                    const y = padT + plotH - (v / maxScore) * plotH
                    return (
                        <g key={v}>
                            <line x1={padL} y1={y} x2={chartW - padR} y2={y} stroke={C.border} strokeWidth="1" />
                            <text x={padL - 8} y={y + 4} textAnchor="end" fill={C.muted} fontSize="11" fontFamily="JetBrains Mono, monospace">{v}</text>
                        </g>
                    )
                })}
                <path d={areaPath} fill="url(#lhTrendArea)"
                    style={{ opacity: show ? 1 : 0, transition: reduced ? 'none' : 'opacity 1s ease 0.6s' }} />
                <path d={linePath} fill="none" stroke={C.accent} strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round"
                    strokeDasharray={len} strokeDashoffset={show ? 0 : len}
                    style={{ transition: reduced ? 'none' : 'stroke-dashoffset 1.4s cubic-bezier(.2,.8,.2,1)', filter: 'drop-shadow(0 0 6px rgba(255,77,94,0.45))' }} />
                {pts.map((p, i) => (
                    <g key={i} style={{ opacity: show ? 1 : 0, transition: reduced ? 'none' : `opacity .4s ease ${0.3 + (i / Math.max(1, pts.length - 1)) * 1.1}s` }}>
                        <circle cx={p.x} cy={p.y} r="4.5" fill={C.card} stroke={p.color} strokeWidth="2" />
                        <text x={p.x} y={p.y - 11} textAnchor="middle" fill={C.ink} fontSize="11" fontWeight="700" fontFamily="Space Grotesk, sans-serif">{p.score}</text>
                        <text x={p.x} y={padT + plotH + 20} textAnchor="middle" fill={C.muted} fontSize="11" fontFamily="JetBrains Mono, monospace">{p.date}</text>
                    </g>
                ))}
            </svg>
        </Panel>
    )
}

/* ─── Path heatmap ─── */
type HeatRow = { type: string; Critical: number; High: number; Medium: number; Low: number }

function PathHeatmap({ rows }: { rows: HeatRow[] }) {
    const sevs = ['Critical', 'High', 'Medium', 'Low'] as const
    const head: Record<string, string> = { Critical: 'CRIT', High: 'HIGH', Medium: 'MED', Low: 'LOW' }
    const colorOf = (s: string) => SEVERITY[s.toLowerCase() as keyof typeof SEVERITY].color
    const globalMax = Math.max(1, ...rows.flatMap(r => sevs.map(s => r[s] || 0)))
    const formatType = (t: string) => t.replace(/_/g, ' ')
    const hex = (a: number) => Math.round(a * 255).toString(16).padStart(2, '0')

    return (
        <Panel label="Attack path heatmap" right={<Grid3x3 size={14} style={{ color: C.accent }} aria-hidden="true" />}>
            <div className="overflow-x-auto">
                <table className="w-full border-collapse">
                    <thead>
                        <tr className="border-b border-bg-border">
                            <th className="lh-label font-normal text-left pb-3 pr-2">Path type</th>
                            {sevs.map(s => (
                                <th key={s} className="pb-3 px-1 text-center font-mono text-[11px] font-bold tracking-[0.14em]" style={{ color: colorOf(s) }}>{head[s]}</th>
                            ))}
                        </tr>
                    </thead>
                    <tbody className="lh-stagger">
                        {rows.map(row => (
                            <tr key={row.type} className="border-b border-bg-line last:border-0">
                                <td className="py-2.5 pr-2 font-mono text-[12px] text-ink-subtle">{formatType(row.type)}</td>
                                {sevs.map(s => {
                                    const val = row[s] || 0
                                    const col = colorOf(s)
                                    const a = val > 0 ? Math.min(0.42, 0.1 + (val / globalMax) * 0.32) : 0
                                    return (
                                        <td key={s} className="py-2 px-1 text-center">
                                            {val > 0 ? (
                                                <span className="inline-flex items-center justify-center min-w-[40px] h-7 px-2 rounded-md font-display text-[13px] font-bold transition-transform hover:-translate-y-0.5"
                                                    style={{ background: col + hex(a), color: col, border: `1px solid ${col}${hex(Math.min(0.6, a + 0.15))}` }}>
                                                    {val}
                                                </span>
                                            ) : (
                                                <span className="text-ink-faint">·</span>
                                            )}
                                        </td>
                                    )
                                })}
                            </tr>
                        ))}
                    </tbody>
                </table>
            </div>
            <p className="mt-4 text-[12px] text-ink-muted">Darker chips mean more paths of that type and severity.</p>
        </Panel>
    )
}

/* ─── Page ─── */
export default function OverviewPage() {
    const { session } = useSession()
    const [scans, setScans] = useState<ScanHistoryEntry[]>([])
    const { addToast } = useToast()

    useEffect(() => { getScans(10).then(setScans).catch(() => {}) }, [])

    const attackPathsForMemo = session?.attack_paths
    // Heatmap data (computed before any early return so hook order stays stable)
    const heatmapData = useMemo<HeatRow[]>(() => {
        const types = new Map<string, Record<string, number>>()
        for (const p of attackPathsForMemo ?? []) {
            const t = p.path_type || 'other'
            if (!types.has(t)) types.set(t, { Critical: 0, High: 0, Medium: 0, Low: 0 })
            types.get(t)![p.severity] = (types.get(t)![p.severity] || 0) + 1
        }
        return Array.from(types.entries()).map(([type, counts]) => ({ type, ...counts } as HeatRow))
    }, [attackPathsForMemo])

    if (!session) return <OverviewSkeleton />

    const { summary, findings, attack_paths } = session
    const topFindings = findings.slice(0, 5)

    return (
        <div className="space-y-6">
            {/* ── Header ── */}
            <header className="flex flex-wrap items-end justify-between gap-4 animate-lh-fade">
                <div>
                    <div className="lh-eyebrow">
                        <LiveDot size={7} color={C.ok} />
                        <span className="lh-label">Latest scan loaded</span>
                    </div>
                    <h1 className="lh-page-title">Security overview</h1>
                    <p className="lh-page-desc">
                        {summary.attack_paths_found
                            ? `${summary.attack_paths_found} attack path${summary.attack_paths_found === 1 ? '' : 's'} and ${summary.findings_count} finding${summary.findings_count === 1 ? '' : 's'} need review.`
                            : 'No attack paths were found in this scan.'}
                    </p>
                </div>
                <span className="inline-flex items-center gap-2 font-mono text-[11px] text-ink-muted">
                    <Activity size={13} aria-hidden="true" />
                    {scans.length} SCAN{scans.length === 1 ? '' : 'S'} ON RECORD
                </span>
            </header>

            {/* ── KPI strip ── */}
            <KpiStrip summary={summary as unknown as Record<string, unknown>} />

            {/* ── Bento: risk + threats ── */}
            <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
                <RiskPanel score={summary.risk_score} level={summary.risk_level} scans={scans} />
                <ActiveThreats findings={topFindings} total={findings.length} />
            </div>

            {/* ── Bento: targets + critical paths ── */}
            <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
                <HighValueTargets admins={summary.domain_admins ?? []} />
                <CriticalPathsCard paths={attack_paths} />
            </div>

            {/* ── Risk trend + heatmap ── */}
            {(scans.length > 1 || heatmapData.length > 0) && (
                <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 items-start">
                    {scans.length > 1 ? <RiskTrend scans={scans} /> : (
                        <Panel label="Risk trend">
                            <p className="text-sm text-ink-muted">Run at least two scans to see how your risk score changes over time.</p>
                        </Panel>
                    )}
                    {heatmapData.length > 0 ? <PathHeatmap rows={heatmapData} /> : (
                        <Panel label="Attack path heatmap">
                            <p className="text-sm text-ink-muted">No attack paths were found, so there is nothing to map yet.</p>
                        </Panel>
                    )}
                </div>
            )}

            {/* ── Export ── */}
            <ReportCard summary={summary as unknown as Record<string, unknown>} onToast={addToast} />
        </div>
    )
}


/* ── Report export card ─────────────────────────────────────────────────── */
const REPORT_PARTS = ['Executive summary', 'Priority actions', 'Findings + PowerShell', 'Attack-path walkthroughs',
    'Privilege tiering', 'ISO · NIST · CIS mapping', 'AD CS', 'Domain configuration', 'ATT&CK appendix']

function ReportCard({ summary, onToast }: { summary: Record<string, unknown>; onToast: (kind: 'success' | 'error' | 'warning', msg: string) => void }) {
    const [busy, setBusy] = useState(false)
    const domain = String(summary.domain ?? '')
    const quick = async () => {
        setBusy(true)
        try { onToast('success', `Saved ${await saveReport('html', domain)}`) }
        catch (e) { onToast('error', e instanceof Error ? e.message : 'Could not download the report') }
        finally { setBusy(false) }
    }
    return (
        <section className="lh-panel relative overflow-hidden p-5 sm:p-6 animate-lh-rise">
            <div className="pointer-events-none absolute inset-x-0 top-0 h-px bg-gradient-to-r from-transparent via-accent/60 to-transparent" />
            <div className="flex flex-col gap-5 lg:flex-row lg:items-center">
                <div className="flex items-start gap-4 lg:w-[40%]">
                    <div className="flex h-12 w-12 flex-shrink-0 items-center justify-center rounded-xl border border-accent-border bg-accent-muted shadow-glow">
                        <FileText size={22} className="text-accent" />
                    </div>
                    <div className="min-w-0">
                        <p className="lh-label">Export</p>
                        <h3 className="font-display text-[20px] font-semibold tracking-tight text-ink">Assessment report</h3>
                        <p className="mt-1 text-[13.5px] leading-relaxed text-ink-muted">
                            A complete write-up of this scan for your team or client: what is exposed, why, and the
                            order to fix it in. HTML, print-ready PDF or JSON.
                        </p>
                    </div>
                </div>
                <ul className="flex flex-1 flex-wrap gap-1.5" aria-label="Report sections">
                    {REPORT_PARTS.map((p, i) => (
                        <li key={p} className="inline-flex items-center gap-1.5 rounded-md border border-bg-border bg-bg-raised px-2.5 py-1 text-[12px] text-ink-subtle">
                            <span className="font-mono text-[11px] text-accent">{String(i + 1).padStart(2, '0')}</span>{p}
                        </li>
                    ))}
                </ul>
                <div className="flex flex-shrink-0 flex-col gap-2 sm:flex-row lg:w-56 lg:flex-col">
                    <button onClick={quick} disabled={busy}
                        className="inline-flex h-10 items-center justify-center gap-2 whitespace-nowrap rounded-md bg-accent sm:flex-1 lg:flex-none px-4 text-[13.5px] font-semibold text-white shadow-glow transition hover:brightness-110 disabled:opacity-60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent/60">
                        <FileDown size={15} /> {busy ? 'Building…' : 'Download HTML'}
                    </button>
                    <button onClick={() => window.dispatchEvent(new Event('lurkhound:open-report'))}
                        className="inline-flex h-10 items-center justify-center gap-2 whitespace-nowrap rounded-md border sm:flex-1 lg:flex-none border-bg-border bg-bg-raised px-4 text-[13.5px] font-medium text-ink-subtle transition hover:border-accent-border hover:text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent/60">
                        <Download size={15} /> PDF, JSON &amp; preview
                    </button>
                </div>
            </div>
        </section>
    )
}
