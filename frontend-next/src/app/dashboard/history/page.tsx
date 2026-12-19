'use client'
import { useState, useEffect, useCallback } from 'react'
import { getScans, diffScans, getLatestDrift, getDriftBetween, testDriftWebhook, ScanHistoryEntry } from '@/lib/api'
import type { DriftReport, DriftAlert } from '@/types'
import {
    Clock, ArrowUp, ArrowDown, Minus, GitCompare, RefreshCw,
    BellRing, Webhook, Send, TrendingUp, TrendingDown, Plus, CheckCircle2, X, Activity,
} from 'lucide-react'
import clsx from 'clsx'
import { AnimatedNumber, Panel, LiveDot } from '@/components/ui/motion'
import { SkeletonPulse } from '@/components/SkeletonLoader'
import { RiskTrendChart, riskColor } from '@/components/history/RiskTrendChart'

/* ── Formatting helpers ───────────────────────────────────────────────────── */

function fmtDate(ts: string) {
    const d = new Date(ts)
    if (isNaN(d.getTime())) return ts
    return d.toLocaleDateString(undefined, { month: 'short', day: 'numeric', year: 'numeric' })
}
function fmtTime(ts: string) {
    const d = new Date(ts)
    if (isNaN(d.getTime())) return ''
    return d.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' })
}
function fmtRelative(ts: string) {
    const d = new Date(ts).getTime()
    if (isNaN(d)) return ''
    const s = Math.round((Date.now() - d) / 1000)
    if (s < 60) return 'just now'
    const m = Math.round(s / 60); if (m < 60) return `${m} min ago`
    const h = Math.round(m / 60); if (h < 24) return `${h} hr ago`
    const dd = Math.round(h / 24); if (dd < 30) return `${dd} day${dd === 1 ? '' : 's'} ago`
    return fmtDate(ts)
}
const riskLabel = (s: number) => s >= 75 ? 'Critical' : s >= 50 ? 'High' : s >= 25 ? 'Medium' : 'Low'

/* ── Small building blocks ────────────────────────────────────────────────── */

function RiskPill({ score }: { score: number }) {
    const color = riskColor(score)
    return (
        <div className="flex flex-col items-end">
            <span className="lh-num text-2xl leading-none" style={{ color }}>{score}</span>
            <span className="font-mono text-[11px] uppercase tracking-[0.14em] mt-1" style={{ color }}>{riskLabel(score)}</span>
        </div>
    )
}

/** Higher risk = worse (crimson, up arrow). Lower = better (green, down arrow). */
function DeltaChip({ value, title }: { value: number; title?: string }) {
    if (value === 0) return (
        <span title={title} className="inline-flex items-center gap-1 rounded-md border border-bg-border bg-bg-raised px-1.5 py-0.5 font-mono text-[11px] text-ink-muted">
            <Minus size={11} aria-hidden="true" /> 0
        </span>
    )
    const worse = value > 0
    return (
        <span title={title}
            className={clsx('inline-flex items-center gap-0.5 rounded-md border px-1.5 py-0.5 font-mono text-[11px] font-semibold',
                worse ? 'text-accent bg-accent-muted border-accent-border' : 'text-ok bg-ok-muted border-ok/30')}>
            {worse ? <ArrowUp size={11} aria-hidden="true" /> : <ArrowDown size={11} aria-hidden="true" />}
            {worse ? `+${value}` : value}
            <span className="sr-only">{worse ? ' risk increased' : ' risk decreased'}</span>
        </span>
    )
}

function StatTile({ label, value, suffix, children, delay = 0 }: {
    label: string; value: number; suffix?: string; children?: React.ReactNode; delay?: number
}) {
    return (
        <div className="lh-panel p-5 animate-lh-rise" style={{ animationDelay: `${delay}ms` }}>
            <p className="lh-label">{label}</p>
            <div className="flex items-baseline gap-2 mt-3">
                <AnimatedNumber value={value} className="text-3xl text-ink" />
                {suffix && <span className="text-sm text-ink-muted">{suffix}</span>}
            </div>
            {children && <div className="mt-2 text-xs text-ink-muted">{children}</div>}
        </div>
    )
}

type DiffResult = {
    risk_delta: number
    new_findings: number
    resolved_findings: number
    new_paths: number
    removed_paths: number
}

/* ── Drift alerts ─────────────────────────────────────────────────────────── */

const ALERT_SEV: Record<string, string> = {
    Critical: '#FF4D5E', High: '#FF8A3D', Medium: '#F5B941', Low: '#54D98C',
}

function AlertSevBadge({ sev }: { sev: string }) {
    const color = ALERT_SEV[sev] ?? '#A3A3AE'
    return (
        <span className="inline-flex items-center justify-center font-mono text-[11px] font-bold uppercase tracking-[0.12em] rounded-md px-2 py-1 min-w-[72px] border flex-shrink-0"
            style={{ color, borderColor: color + '66', background: color + '14' }}>
            {sev}
        </span>
    )
}

function AlertList({ alerts }: { alerts: DriftAlert[] }) {
    const [showAll, setShowAll] = useState(false)
    if (alerts.length === 0) {
        return (
            <p className="flex items-center gap-2 text-sm text-ok">
                <CheckCircle2 size={15} aria-hidden="true" /> No drift between these scans — your security posture is unchanged.
            </p>
        )
    }
    const visible = showAll ? alerts : alerts.slice(0, 15)
    return (
        <div className="space-y-2">
            <div className="space-y-2 lh-stagger">
                {visible.map((a, i) => (
                    <div key={i}
                        className={clsx('flex items-start gap-3 p-3 rounded-md bg-bg-raised border border-bg-border',
                            a.severity === 'Info' && 'opacity-70')}>
                        <AlertSevBadge sev={a.severity} />
                        <div className="min-w-0">
                            <p className="text-sm font-medium text-ink leading-snug">{a.title}</p>
                            {a.detail && <p className="text-xs text-ink-muted leading-relaxed mt-1">{a.detail}</p>}
                        </div>
                    </div>
                ))}
            </div>
            {alerts.length > 15 && (
                <button onClick={() => setShowAll(s => !s)}
                    className="text-xs font-medium text-ink-subtle hover:text-ink rounded-md border border-bg-border px-3 py-1.5 hover:border-accent-border transition-colors">
                    {showAll ? 'Show fewer' : `Show all ${alerts.length} alerts`}
                </button>
            )}
        </div>
    )
}

function DriftPanel({ drift, title, loading }: { drift: DriftReport | null; title: string; loading: boolean }) {
    const [testing, setTesting] = useState(false)
    const [testResult, setTestResult] = useState<string | null>(null)

    const runTest = async () => {
        setTesting(true); setTestResult(null)
        try {
            const r = await testDriftWebhook()
            setTestResult(r.sent ? 'Test notification sent.' : `Not sent: ${r.error ?? 'unknown error'}`)
        } catch (e) {
            setTestResult(e instanceof Error ? e.message : 'Request failed')
        } finally {
            setTesting(false)
        }
    }

    if (loading) return (
        <div className="lh-panel p-6 space-y-3" role="status" aria-label="Checking posture drift">
            <SkeletonPulse className="w-48 h-3.5" />
            <SkeletonPulse className="w-full h-12" />
            <SkeletonPulse className="w-2/3 h-12" />
        </div>
    )
    if (!drift) return null

    const delta = drift.baseline && drift.current ? drift.current.risk_score - drift.baseline.risk_score : 0

    return (
        <Panel label={title}
            right={drift.baseline && drift.current ? (
                <span className={clsx('flex items-center gap-1.5 text-sm font-mono font-semibold',
                    delta > 0 ? 'text-accent' : delta < 0 ? 'text-ok' : 'text-ink-muted')}>
                    {delta > 0 ? <TrendingUp size={14} aria-hidden="true" /> : delta < 0 ? <TrendingDown size={14} aria-hidden="true" /> : <Minus size={14} aria-hidden="true" />}
                    Risk {drift.baseline.risk_score} → {drift.current.risk_score}
                    <DeltaChip value={delta} />
                </span>
            ) : undefined}>
            {drift.baseline && drift.current && (
                <p className="text-xs text-ink-muted -mt-2 mb-4">
                    Baseline <span className="font-mono text-ink-subtle">#{drift.baseline.id}</span> · {fmtDate(drift.baseline.timestamp)} {fmtTime(drift.baseline.timestamp)}
                    <span className="mx-2 text-ink-faint">→</span>
                    Current <span className="font-mono text-ink-subtle">#{drift.current.id}</span> · {fmtDate(drift.current.timestamp)} {fmtTime(drift.current.timestamp)}
                </p>
            )}

            {drift.message ? (
                <p className="text-sm text-ink-muted mb-4">{drift.message}</p>
            ) : (
                <div className="mb-4"><AlertList alerts={drift.alerts} /></div>
            )}

            {/* Webhook status */}
            <div className="flex flex-wrap items-center gap-3 pt-4 border-t border-bg-line">
                <span className={clsx('flex items-center justify-center w-7 h-7 rounded-md border',
                    drift.webhook.configured ? 'text-ok bg-ok-muted border-ok/30' : 'text-ink-faint bg-bg-raised border-bg-border')}>
                    <Webhook size={13} aria-hidden="true" />
                </span>
                {drift.webhook.configured ? (
                    <>
                        <span className="text-xs text-ink-subtle flex-1 min-w-[200px]">
                            {drift.webhook.kind === 'teams' ? 'Microsoft Teams' : drift.webhook.kind === 'generic' ? 'Generic' : 'Slack'} webhook
                            connected — Medium and higher alerts are sent after each scan.
                        </span>
                        <button onClick={runTest} disabled={testing}
                            className="inline-flex items-center gap-1.5 rounded-md border border-bg-border bg-bg-raised px-3 py-1.5 text-xs font-medium text-ink-subtle hover:text-ink hover:border-accent-border transition-colors disabled:opacity-50">
                            <Send size={12} aria-hidden="true" /> {testing ? 'Sending…' : 'Send test notification'}
                        </button>
                    </>
                ) : (
                    <span className="text-xs text-ink-muted flex-1 min-w-[200px]">
                        Webhook not configured. Set <code className="font-mono text-ink-subtle">DRIFT_WEBHOOK_URL</code> (and <code className="font-mono text-ink-subtle">DRIFT_WEBHOOK_KIND=slack|teams|generic</code>) in .env
                        to send Medium and higher alerts after each scan.
                    </span>
                )}
                {testResult && <span className="text-xs text-ink-subtle w-full animate-lh-fade">{testResult}</span>}
            </div>
        </Panel>
    )
}

/* ── Comparison view ──────────────────────────────────────────────────────── */

function CompareSection({ tone, title, items }: {
    tone: 'added' | 'resolved'; title: string; items: { label: string; value: number }[]
}) {
    const added = tone === 'added'
    const color = added ? '#FF4D5E' : '#54D98C'
    const total = items.reduce((s, i) => s + i.value, 0)
    return (
        <div className={clsx('rounded-lg border p-5', added ? 'border-accent-border bg-accent-deep' : 'border-ok/25 bg-ok/[0.04]')}>
            <div className="flex items-center gap-2 mb-4">
                <span className="flex items-center justify-center w-6 h-6 rounded-md" style={{ background: color + '1F', color }}>
                    {added ? <Plus size={13} aria-hidden="true" /> : <CheckCircle2 size={13} aria-hidden="true" />}
                </span>
                <p className="text-sm font-semibold text-ink">{title}</p>
                <span className="ml-auto font-mono text-xs" style={{ color }}>{total} total</span>
            </div>
            <div className="grid grid-cols-2 gap-3">
                {items.map(it => (
                    <div key={it.label} className="rounded-md bg-bg-card border border-bg-border p-3.5">
                        <p className="text-xs text-ink-muted">{it.label}</p>
                        <p className="mt-1.5 flex items-baseline gap-0.5" style={{ color: it.value ? color : '#8B8B97' }}>
                            <span className="lh-num text-2xl">{added ? '+' : '−'}</span>
                            <AnimatedNumber value={it.value} className="text-2xl" />
                        </p>
                    </div>
                ))}
            </div>
        </div>
    )
}

/* ── Page ─────────────────────────────────────────────────────────────────── */

export default function HistoryPage() {
    const [scans, setScans] = useState<ScanHistoryEntry[]>([])
    const [loading, setLoading] = useState(true)
    const [compare, setCompare] = useState<[number, number] | null>(null)
    const [diff, setDiff] = useState<DiffResult | null>(null)
    const [diffLoading, setDiffLoading] = useState(false)

    // Posture drift (latest two scans) + drift for a compared pair
    const [latestDrift, setLatestDrift] = useState<DriftReport | null>(null)
    const [latestDriftLoading, setLatestDriftLoading] = useState(true)
    const [pairDrift, setPairDrift] = useState<DriftReport | null>(null)

    const loadDrift = useCallback(() => {
        setLatestDriftLoading(true)
        getLatestDrift()
            .then(setLatestDrift)
            .catch(() => setLatestDrift(null))
            .finally(() => setLatestDriftLoading(false))
    }, [])

    useEffect(() => {
        setLoading(true)
        getScans(50).then(setScans).catch(() => {}).finally(() => setLoading(false))
        loadDrift()
    }, [loadDrift])

    const refresh = () => {
        getScans(50).then(setScans).catch(() => {})
        loadDrift()
    }

    const handleCompare = async (newerId: number, olderId: number) => {
        setCompare([newerId, olderId])
        setDiffLoading(true)
        setPairDrift(null)
        try {
            // eslint-disable-next-line @typescript-eslint/no-explicit-any
            const result = await diffScans(newerId, olderId) as any
            setDiff({
                risk_delta: (result.new_risk_score ?? 0) - (result.old_risk_score ?? 0),
                new_findings: result.new_findings?.length ?? 0,
                resolved_findings: result.resolved_findings?.length ?? 0,
                new_paths: result.new_paths?.length ?? 0,
                removed_paths: result.removed_paths?.length ?? 0,
            })
        } catch {
            setDiff(null)
        } finally {
            setDiffLoading(false)
        }
        // Drift alerts for the same pair (baseline = older scan, current = newer scan)
        try {
            setPairDrift(await getDriftBetween(olderId, newerId))
        } catch {
            setPairDrift(null)
        }
    }

    const latest = scans[0]
    const prev = scans[1]
    const latestDelta = latest && prev ? latest.risk_score - prev.risk_score : 0
    const avgFindings = scans.length ? Math.round(scans.reduce((s, x) => s + x.findings_count, 0) / scans.length) : 0
    const peak = scans.reduce((m, x) => Math.max(m, x.risk_score), 0)

    return (
        <div className="space-y-6">
            {/* Header */}
            <header className="flex flex-wrap items-end justify-between gap-4 animate-lh-rise">
                <div>
                    <p className="lh-label lh-eyebrow">
                        <LiveDot size={6} /> Posture timeline
                    </p>
                    <h1 className="lh-page-title">Scan history</h1>
                    <p className="lh-page-desc">
                        {loading ? 'Loading scans…' : `${scans.length} scan${scans.length === 1 ? '' : 's'} recorded`}
                        {latest && !loading && <> · last scan {fmtRelative(latest.timestamp)}</>}
                    </p>
                </div>
                <button onClick={refresh}
                    className="inline-flex items-center gap-2 rounded-md border border-bg-border bg-bg-card px-3.5 py-2 text-sm font-medium text-ink-subtle hover:text-ink hover:border-accent-border transition-colors">
                    <RefreshCw size={14} aria-hidden="true" /> Refresh
                </button>
            </header>

            {/* KPI strip */}
            {!loading && scans.length > 0 && (
                <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
                    <StatTile label="Total scans" value={scans.length} delay={0}>Last 50 shown</StatTile>
                    <StatTile label="Current risk" value={latest.risk_score} suffix="/ 100" delay={60}>
                        <span className="inline-flex items-center gap-2">
                            {prev ? <DeltaChip value={latestDelta} title="Change since previous scan" /> : null}
                            {prev ? 'vs previous scan' : riskLabel(latest.risk_score) + ' risk'}
                        </span>
                    </StatTile>
                    <StatTile label="Peak risk" value={peak} suffix="/ 100" delay={120}>Highest score in history</StatTile>
                    <StatTile label="Avg findings" value={avgFindings} suffix="per scan" delay={180}>Across all recorded scans</StatTile>
                </div>
            )}

            {/* Risk over time */}
            {loading ? (
                <div className="lh-panel p-6 space-y-4" role="status" aria-label="Loading risk chart">
                    <SkeletonPulse className="w-40 h-3.5" />
                    <SkeletonPulse className="w-full h-[220px]" />
                </div>
            ) : scans.length > 0 && (
                <Panel label="Risk over time" meta={`${scans.length} SCANS · 0–100 SCALE`}
                    right={<span className="flex items-center gap-1.5 text-xs text-ink-muted"><Activity size={13} className="text-accent" aria-hidden="true" /> Hover a point for details</span>}>
                    <RiskTrendChart scans={scans} />
                </Panel>
            )}

            {/* Posture drift between the two most recent scans */}
            <DriftPanel drift={latestDrift} title="Posture drift · latest two scans" loading={latestDriftLoading} />

            {/* Comparison */}
            {diffLoading && (
                <div className="lh-panel p-6 space-y-4" role="status" aria-label="Comparing scans">
                    <SkeletonPulse className="w-56 h-3.5" />
                    <div className="grid md:grid-cols-2 gap-4">
                        <SkeletonPulse className="h-36" />
                        <SkeletonPulse className="h-36" />
                    </div>
                </div>
            )}
            {diff && compare && !diffLoading && (
                <Panel label="Scan comparison" meta={`#${compare[1]} → #${compare[0]}`} className="border-accent-border"
                    right={
                        <button onClick={() => { setCompare(null); setDiff(null); setPairDrift(null) }} aria-label="Close comparison"
                            className="flex items-center justify-center w-7 h-7 rounded-md text-ink-faint hover:text-ink hover:bg-bg-raised transition-colors">
                            <X size={15} />
                        </button>
                    }>
                    <div className="flex flex-wrap items-center gap-4 mb-5 rounded-lg border border-bg-border bg-bg-raised px-5 py-4">
                        <div>
                            <p className="text-xs text-ink-muted">Risk score change</p>
                            <p className={clsx('lh-num text-4xl mt-1',
                                diff.risk_delta > 0 ? 'text-accent' : diff.risk_delta < 0 ? 'text-ok' : 'text-ink-muted')}>
                                {diff.risk_delta > 0 ? '+' : diff.risk_delta < 0 ? '−' : ''}
                                <AnimatedNumber value={Math.abs(diff.risk_delta)} />
                            </p>
                        </div>
                        <p className="text-sm text-ink-subtle max-w-md">
                            {diff.risk_delta > 0
                                ? `Risk went up by ${diff.risk_delta} points between scan #${compare[1]} and scan #${compare[0]}.`
                                : diff.risk_delta < 0
                                    ? `Risk went down by ${Math.abs(diff.risk_delta)} points between scan #${compare[1]} and scan #${compare[0]}.`
                                    : `Risk score is unchanged between scan #${compare[1]} and scan #${compare[0]}.`}
                        </p>
                    </div>
                    <div className="grid md:grid-cols-2 gap-4 lh-stagger">
                        <CompareSection tone="added" title="Added since previous scan" items={[
                            { label: 'New findings', value: diff.new_findings },
                            { label: 'New attack paths', value: diff.new_paths },
                        ]} />
                        <CompareSection tone="resolved" title="Resolved since previous scan" items={[
                            { label: 'Resolved findings', value: diff.resolved_findings },
                            { label: 'Removed attack paths', value: diff.removed_paths },
                        ]} />
                    </div>
                </Panel>
            )}

            {/* Drift alerts for the compared pair */}
            {pairDrift && compare && (
                <DriftPanel drift={pairDrift} title={`Drift alerts · #${compare[1]} → #${compare[0]}`} loading={false} />
            )}

            {/* Timeline */}
            {loading ? (
                <div className="lh-panel p-6 space-y-3" role="status" aria-label="Loading scan history">
                    {[0, 1, 2, 3].map(i => <SkeletonPulse key={i} className="w-full h-16" />)}
                </div>
            ) : scans.length === 0 ? (
                <div className="lh-panel flex flex-col items-center justify-center py-20 text-center animate-lh-rise">
                    <span className="flex items-center justify-center w-12 h-12 rounded-xl bg-bg-raised border border-bg-border mb-4">
                        <Clock size={22} className="text-ink-faint" aria-hidden="true" />
                    </span>
                    <p className="text-base font-medium text-ink">No scans recorded yet</p>
                    <p className="text-sm text-ink-muted mt-1">Run a discovery scan to start building your posture history.</p>
                </div>
            ) : (
                <Panel label="Scan timeline" meta="NEWEST FIRST">
                    <ol className="relative lh-stagger">
                        <span className="absolute left-[7px] top-3 bottom-3 w-px bg-bg-border" aria-hidden="true" />
                        {scans.map((scan, i) => {
                            const older = scans[i + 1]
                            const delta = older ? scan.risk_score - older.risk_score : null
                            const color = riskColor(scan.risk_score)
                            const selected = compare?.[0] === scan.id
                            return (
                                <li key={scan.id} className="relative pl-8 py-1.5">
                                    <span className="absolute left-0 top-1/2 -translate-y-1/2 flex items-center justify-center w-[15px] h-[15px]" aria-hidden="true">
                                        {i === 0
                                            ? <LiveDot color={color} size={11} />
                                            : <span className="w-[11px] h-[11px] rounded-full border-2 bg-bg-card" style={{ borderColor: color }} />}
                                    </span>
                                    <div className={clsx('group flex flex-wrap items-center gap-x-6 gap-y-3 rounded-lg border px-4 py-3.5 transition-colors',
                                        selected ? 'border-accent-border bg-accent-deep' : 'border-bg-line bg-bg-raised/40 hover:border-bg-border hover:bg-bg-raised')}>
                                        {/* Date */}
                                        <div className="w-[132px] flex-shrink-0">
                                            <p className="text-sm font-medium text-ink">{fmtDate(scan.timestamp)}</p>
                                            <p className="font-mono text-[11px] text-ink-faint mt-0.5">{fmtTime(scan.timestamp)} · #{scan.id}</p>
                                        </div>

                                        {/* Domain */}
                                        <div className="flex-1 min-w-[160px]">
                                            <div className="flex items-center gap-2">
                                                <span className="text-sm font-semibold text-ink truncate">{scan.domain}</span>
                                                {i === 0 && <span className="rounded px-1.5 py-0.5 font-mono text-[11px] font-bold tracking-[0.12em] bg-accent-muted text-accent border border-accent-border">LATEST</span>}
                                            </div>
                                            <p className="font-mono text-[11px] text-ink-faint mt-0.5">DC {scan.dc_ip}</p>
                                        </div>

                                        {/* Counts */}
                                        <div className="flex items-center gap-5">
                                            <div className="text-right">
                                                <p className="lh-num text-lg text-ink leading-none">{scan.findings_count}</p>
                                                <p className="text-[11px] text-ink-muted mt-1">findings</p>
                                            </div>
                                            <div className="text-right">
                                                <p className="lh-num text-lg text-ink leading-none">{scan.paths_count}</p>
                                                <p className="text-[11px] text-ink-muted mt-1">paths</p>
                                            </div>
                                        </div>

                                        {/* Risk + delta */}
                                        <div className="flex items-center gap-3 w-[150px] justify-end">
                                            {delta !== null && <DeltaChip value={delta} title={`Change vs scan #${older!.id}`} />}
                                            <RiskPill score={scan.risk_score} />
                                        </div>

                                        {/* Compare */}
                                        <div className="w-[108px] flex justify-end">
                                            {older && (
                                                <button
                                                    onClick={() => handleCompare(scan.id, older.id)}
                                                    className={clsx('inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1.5 text-xs font-medium transition-all',
                                                        selected
                                                            ? 'border-accent-border text-accent bg-accent-muted'
                                                            : 'border-bg-border text-ink-muted opacity-60 group-hover:opacity-100 focus:opacity-100 hover:text-ink hover:border-accent-border')}
                                                    title={`Compare with scan #${older.id} (diff + drift alerts)`}>
                                                    <GitCompare size={12} aria-hidden="true" /> vs #{older.id}
                                                </button>
                                            )}
                                        </div>
                                    </div>
                                </li>
                            )
                        })}
                    </ol>
                </Panel>
            )}
        </div>
    )
}
