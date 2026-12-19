'use client'
import { useState, useMemo, useEffect, useCallback, type KeyboardEvent } from 'react'
import { useSession } from '@/context/SessionContext'
import { Finding, FindingStatus, updateFindingStatus, getFindingStatuses, exportFindingsCSV } from '@/lib/api'
import { useToast } from '@/components/Toast'
import { EvidenceBox } from '@/components/EvidenceBox'
import {
    ChevronDown, Copy, Check, Search, X,
    ShieldAlert, Terminal, Lightbulb, Wrench, FileSpreadsheet, FileText,
    TrendingDown, CheckCircle2, Inbox, ExternalLink, Target
} from 'lucide-react'
import clsx from 'clsx'
import { AnimatedNumber, GrowBar, LiveDot, SeverityBadge, SEVERITY } from '@/components/ui/motion'

/* ── Constants ───────────────────────────────────────────────────── */
const SEV_ORDER = ['Critical', 'High', 'Medium', 'Low'] as const
type Sev = typeof SEV_ORDER[number]
const SEV_META: Record<Sev, { color: string; bg: string; hint: string }> = {
    Critical: { color: SEVERITY.critical.color, bg: SEVERITY.critical.bg, hint: 'Fix immediately' },
    High: { color: SEVERITY.high.color, bg: SEVERITY.high.bg, hint: 'Fix this week' },
    Medium: { color: SEVERITY.medium.color, bg: SEVERITY.medium.bg, hint: 'Plan a fix' },
    Low: { color: SEVERITY.low.color, bg: SEVERITY.low.bg, hint: 'Track and review' },
}

const STATUS_META: Record<FindingStatus, { label: string; color: string }> = {
    open: { label: 'Open', color: '#FF4D5E' },
    acknowledged: { label: 'Acknowledged', color: '#F5B941' },
    in_progress: { label: 'In progress', color: '#6EA8FF' },
    fixed: { label: 'Fixed', color: '#54D98C' },
    accepted_risk: { label: 'Accepted risk', color: '#B794F6' },
}

const SEVERITIES = ['ALL', ...SEV_ORDER] as const
const STATUS_FILTERS = ['ALL', 'open', 'acknowledged', 'in_progress', 'fixed', 'accepted_risk'] as const

const GRID = 'grid grid-cols-[96px_minmax(0,1fr)_28px] md:grid-cols-[96px_minmax(0,2.4fr)_minmax(0,1.3fr)_minmax(0,1fr)_150px_28px] items-center gap-4'

/* ── Copy button ─────────────────────────────────────────────────── */
function CopyButton({ code }: { code: string }) {
    const [copied, setCopied] = useState(false)
    return (
        <button
            type="button"
            onClick={() => { navigator.clipboard.writeText(code); setCopied(true); setTimeout(() => setCopied(false), 2000) }}
            className="flex items-center gap-1.5 rounded-md px-2 py-1 text-[11px] font-medium text-ink-muted hover:text-ink hover:bg-bg-border/60 transition-colors"
        >
            {copied ? <Check size={12} className="text-[#54D98C]" /> : <Copy size={12} />}
            {copied ? 'Copied' : 'Copy command'}
        </button>
    )
}

/* ── Report section ──────────────────────────────────────────────── */
function ReportSection({ icon, title, color, children }: {
    icon: React.ReactNode; title: string; color: string; children: React.ReactNode
}) {
    return (
        <section>
            <div className="flex items-center gap-2 mb-2">
                <span className="flex h-6 w-6 items-center justify-center rounded-md border" style={{ color, borderColor: color + '40', background: color + '14' }}>
                    {icon}
                </span>
                <h4 className="lh-label !text-ink-subtle">{title}</h4>
            </div>
            <div className="pl-8 text-[14px] leading-relaxed text-ink-subtle">{children}</div>
        </section>
    )
}

/* ── Status select ───────────────────────────────────────────────── */
function StatusSelect({ status, onChange }: { status: FindingStatus; onChange: (s: FindingStatus) => void }) {
    const meta = STATUS_META[status] ?? STATUS_META.open
    return (
        <div className="relative" onClick={e => e.stopPropagation()} onKeyDown={e => e.stopPropagation()}>
            <span className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 h-1.5 w-1.5 rounded-full" style={{ background: meta.color, boxShadow: `0 0 8px ${meta.color}` }} />
            <select
                aria-label="Finding status"
                value={status}
                onChange={e => onChange(e.target.value as FindingStatus)}
                className="w-full appearance-none rounded-md border border-bg-border bg-bg-base pl-6 pr-7 py-1.5 text-[12px] font-medium text-ink-subtle hover:border-ink-faint/50 focus:outline-none focus:border-accent-border transition-colors cursor-pointer"
            >
                {Object.entries(STATUS_META).map(([k, v]) => (
                    <option key={k} value={k}>{v.label}</option>
                ))}
            </select>
            <ChevronDown size={12} className="pointer-events-none absolute right-2 top-1/2 -translate-y-1/2 text-ink-faint" />
        </div>
    )
}

/* ── Finding row ─────────────────────────────────────────────────── */
function FindingRow({ finding, status, onStatusChange, index }: {
    finding: Finding; status: FindingStatus; index: number
    onStatusChange: (id: string, status: FindingStatus) => void
}) {
    const [open, setOpen] = useState(false)
    const sev = (SEV_META[finding.severity as Sev] ?? SEV_META.Low)

    const remediationSteps = useMemo(() => {
        if (!finding.remediation) return []
        return finding.remediation.split('\n').map(l => l.trim()).filter(l => l.length > 0)
    }, [finding.remediation])

    const hasRemediation = !!(finding.remediation || finding.powershell_fix || finding.explanation)
    const objects = finding.affected_objects ?? []
    const mitre = finding.mitre_techniques ?? []
    const resolved = status === 'fixed' || status === 'accepted_risk'

    const toggle = () => setOpen(o => !o)
    const onKey = (e: KeyboardEvent<HTMLDivElement>) => {
        if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); toggle() }
    }

    return (
        <div
            className={clsx(
                'group relative border-b border-bg-line last:border-b-0 animate-lh-rise transition-colors',
                open ? 'bg-bg-raised/60' : 'hover:bg-bg-raised/40'
            )}
            style={{ animationDelay: `${Math.min(index, 12) * 45}ms` }}
        >
            {/* severity rail */}
            <span className={clsx('absolute left-0 top-0 bottom-0 w-[2px] transition-opacity', open ? 'opacity-100' : 'opacity-0 group-hover:opacity-100')}
                style={{ background: sev.color, boxShadow: `0 0 12px ${sev.color}` }} />

            {/* Summary row */}
            <div role="button" tabIndex={0} aria-expanded={open} onClick={toggle} onKeyDown={onKey}
                className={clsx(GRID, 'px-5 py-4 cursor-pointer focus:outline-none focus-visible:ring-1 focus-visible:ring-accent-border rounded-md')}>
                <div><SeverityBadge level={finding.severity} /></div>

                <div className="min-w-0">
                    <p className={clsx('text-[14px] font-medium leading-snug', resolved ? 'text-ink-muted line-through decoration-ink-faint/60' : 'text-ink')}>
                        {finding.title}
                    </p>
                    {!open && finding.description && (
                        <p className="mt-1 text-[12px] text-ink-faint line-clamp-1">{finding.description}</p>
                    )}
                    {/* compact meta for small screens */}
                    <p className="md:hidden mt-1.5 font-mono text-[11px] text-accent truncate">
                        {objects.length} affected {objects.length === 1 ? 'object' : 'objects'}
                    </p>
                </div>

                <div className="hidden md:block min-w-0">
                    {objects.length > 0 ? (
                        <div className="flex items-center gap-2 min-w-0">
                            <span className="font-mono text-[12px] text-accent truncate" title={objects[0]}>{objects[0]}</span>
                            {objects.length > 1 && (
                                <span className="flex-shrink-0 rounded-md border border-accent-border bg-accent-muted px-1.5 py-0.5 font-mono text-[11px] text-accent">
                                    +{objects.length - 1}
                                </span>
                            )}
                        </div>
                    ) : <span className="text-[12px] text-ink-faint">None listed</span>}
                </div>

                <div className="hidden md:flex flex-wrap gap-1.5 min-w-0">
                    {mitre.slice(0, 2).map(t => (
                        <span key={t.id} className="rounded-md border border-bg-border bg-bg-base px-1.5 py-0.5 font-mono text-[11px] text-ink-subtle" title={t.name}>{t.id}</span>
                    ))}
                    {mitre.length > 2 && <span className="font-mono text-[11px] text-ink-faint self-center">+{mitre.length - 2}</span>}
                    {mitre.length === 0 && <span className="text-[12px] text-ink-faint">—</span>}
                </div>

                <div className="hidden md:block">
                    <StatusSelect status={status} onChange={s => onStatusChange(finding.id, s)} />
                </div>

                <ChevronDown size={16} className={clsx('text-ink-faint transition-transform duration-300 justify-self-end', open && 'rotate-180 text-ink')} />
            </div>

            {/* Expanded report */}
            <div className="grid transition-[grid-template-rows] duration-300 ease-out" style={{ gridTemplateRows: open ? '1fr' : '0fr' }}>
                <div className="overflow-hidden">
                    {open && (
                        <div className="px-5 pb-6 pt-1 animate-lh-fade">
                            <div className="md:hidden mb-4"><StatusSelect status={status} onChange={s => onStatusChange(finding.id, s)} /></div>
                            <div className="grid gap-6 lg:grid-cols-[minmax(0,1.15fr)_minmax(0,1fr)]">
                                {/* Left: the report */}
                                <div className="space-y-6 rounded-xl border border-bg-border bg-bg-card p-5">
                                    <div className="flex items-center gap-3">
                                        <span className="lh-label">Finding report</span>
                                        <span className="font-mono text-[11px] text-ink-faint">{finding.id}</span>
                                        {finding.finding_type && <span className="font-mono text-[11px] text-ink-faint">· {finding.finding_type}</span>}
                                    </div>

                                    <ReportSection icon={<Lightbulb size={13} />} title="What it is" color="#F5B941">
                                        <p>{finding.explanation || finding.description}</p>
                                        {finding.explanation && finding.description && (
                                            <p className="mt-2 text-ink-muted">{finding.description}</p>
                                        )}
                                    </ReportSection>

                                    {finding.impact && (
                                        <ReportSection icon={<ShieldAlert size={13} />} title="Why it matters" color={sev.color}>
                                            <p>{finding.impact}</p>
                                        </ReportSection>
                                    )}

                                    {objects.length > 0 && (
                                        <ReportSection icon={<Target size={13} />} title={`Affected objects · ${objects.length}`} color="#FF4D5E">
                                            <div className="flex flex-wrap gap-1.5">
                                                {objects.map(o => (
                                                    <span key={o} className="rounded-md border border-accent-border bg-accent-muted px-2 py-1 font-mono text-[11px] text-accent">{o}</span>
                                                ))}
                                            </div>
                                        </ReportSection>
                                    )}

                                    {mitre.length > 0 && (
                                        <ReportSection icon={<FileText size={13} />} title="MITRE ATT&CK techniques" color="#A3A3AE">
                                            <div className="flex flex-wrap gap-1.5">
                                                {mitre.map(t => (
                                                    <a key={t.id} href={t.url} target="_blank" rel="noreferrer"
                                                        className="inline-flex items-center gap-1.5 rounded-md border border-bg-border bg-bg-base px-2 py-1 text-[12px] text-ink-subtle hover:border-accent-border hover:text-ink transition-colors">
                                                        <span className="font-mono text-accent">{t.id}</span>
                                                        <span>{t.name}</span>
                                                        <ExternalLink size={11} className="text-ink-faint" />
                                                    </a>
                                                ))}
                                            </div>
                                        </ReportSection>
                                    )}

                                    <EvidenceBox evidence={finding.evidence} verify={finding.verify} />
                                </div>

                                {/* Right: the fix */}
                                <div className="rounded-xl border border-[#54D98C]/20 bg-[#54D98C]/[0.04] p-5 space-y-5">
                                    <div className="flex items-center gap-2">
                                        <span className="flex h-6 w-6 items-center justify-center rounded-md border border-[#54D98C]/30 bg-[#54D98C]/10 text-[#54D98C]">
                                            <Wrench size={13} />
                                        </span>
                                        <h4 className="text-[14px] font-semibold text-[#54D98C]">How to fix it</h4>
                                    </div>

                                    {!hasRemediation && (
                                        <p className="text-[13px] text-ink-muted leading-relaxed">
                                            No automated fix guidance is available for this finding yet. Review the affected objects above and remove any permissions they do not need.
                                        </p>
                                    )}

                                    {remediationSteps.length > 0 && (
                                        <ol className="space-y-2.5">
                                            {remediationSteps.map((s, i) => (
                                                <li key={i} className="flex gap-3 text-[13.5px] leading-relaxed text-ink-subtle">
                                                    <span className="mt-0.5 flex h-5 w-5 flex-shrink-0 items-center justify-center rounded-full border border-[#54D98C]/30 bg-[#54D98C]/10 font-mono text-[11px] font-semibold text-[#54D98C]">
                                                        {i + 1}
                                                    </span>
                                                    <span>{s.replace(/^\d+\.\s*/, '')}</span>
                                                </li>
                                            ))}
                                        </ol>
                                    )}

                                    {finding.risk_reduction && (
                                        <div className="flex gap-3 rounded-lg border border-[#54D98C]/15 bg-bg-base/60 p-3">
                                            <TrendingDown size={15} className="mt-0.5 flex-shrink-0 text-[#54D98C]" />
                                            <div>
                                                <p className="lh-label mb-1">What this fix achieves</p>
                                                <p className="text-[13px] leading-relaxed text-ink-subtle">{finding.risk_reduction}</p>
                                            </div>
                                        </div>
                                    )}

                                    {finding.powershell_fix && (
                                        <div className="overflow-hidden rounded-lg border border-bg-border bg-bg-base">
                                            <div className="flex items-center justify-between border-b border-bg-border bg-bg-raised px-3 py-1.5">
                                                <div className="flex items-center gap-1.5">
                                                    <Terminal size={12} className="text-ink-muted" />
                                                    <span className="font-mono text-[11px] font-semibold text-ink-muted">PowerShell</span>
                                                </div>
                                                <CopyButton code={finding.powershell_fix} />
                                            </div>
                                            <pre className="overflow-x-auto whitespace-pre-wrap p-3 font-mono text-[12px] leading-relaxed text-[#54D98C]">
                                                {finding.powershell_fix}
                                            </pre>
                                        </div>
                                    )}
                                </div>
                            </div>
                        </div>
                    )}
                </div>
            </div>
        </div>
    )
}

/* ── Loading skeleton ────────────────────────────────────────────── */
function SkeletonRows() {
    return (
        <div aria-label="Loading findings">
            {Array.from({ length: 5 }).map((_, i) => (
                <div key={i} className={clsx(GRID, 'px-5 py-4 border-b border-bg-line last:border-b-0')}>
                    <div className="lh-shimmer h-6 w-[72px] rounded-md bg-bg-raised" />
                    <div className="space-y-2">
                        <div className="lh-shimmer h-3.5 w-3/4 rounded bg-bg-raised" />
                        <div className="lh-shimmer h-3 w-1/2 rounded bg-bg-raised/70" />
                    </div>
                    <div className="hidden md:block lh-shimmer h-3.5 w-2/3 rounded bg-bg-raised" />
                    <div className="hidden md:block lh-shimmer h-5 w-16 rounded bg-bg-raised" />
                    <div className="hidden md:block lh-shimmer h-7 w-full rounded-md bg-bg-raised" />
                    <div />
                </div>
            ))}
        </div>
    )
}

/* ── Main page ───────────────────────────────────────────────────── */
export default function FindingsPage() {
    const { session } = useSession()
    const [sevFilter, setSevFilter] = useState<string>('ALL')
    const [statusFilter, setStatusFilter] = useState<string>('ALL')
    const [query, setQuery] = useState('')
    const [statuses, setStatuses] = useState<Record<string, FindingStatus>>({})
    const [statusesLoaded, setStatusesLoaded] = useState(false)

    // Load initial statuses
    useEffect(() => {
        if (session) {
            getFindingStatuses().then(setStatuses).catch(() => { }).finally(() => setStatusesLoaded(true))
        } else {
            setStatusesLoaded(true)
        }
    }, [session])

    const { addToast } = useToast()

    const handleStatusChange = useCallback(async (findingId: string, status: FindingStatus) => {
        setStatuses(prev => ({ ...prev, [findingId]: status }))
        try {
            await updateFindingStatus(findingId, status)
            addToast('success', `Finding status updated to ${status.replace('_', ' ')}`)
        } catch {
            addToast('error', 'Failed to update finding status')
        }
    }, [addToast])

    const all = useMemo(() => session?.findings ?? [], [session])

    const findings = useMemo(() => {
        const q = query.trim().toLowerCase()
        return all
            .filter(f => sevFilter === 'ALL' || f.severity === sevFilter)
            .filter(f => statusFilter === 'ALL' || (statuses[f.id] || 'open') === statusFilter)
            .filter(f => !q || [
                f.title, f.description, f.id, f.finding_type,
                ...(f.affected_objects ?? []),
                ...(f.mitre_techniques ?? []).flatMap(t => [t.id, t.name]),
            ].some(v => (v ?? '').toLowerCase().includes(q)))
    }, [all, sevFilter, statusFilter, statuses, query])

    const counts = useMemo(() => ({
        Critical: all.filter(f => f.severity === 'Critical').length,
        High: all.filter(f => f.severity === 'High').length,
        Medium: all.filter(f => f.severity === 'Medium').length,
        Low: all.filter(f => f.severity === 'Low').length,
    }), [all])

    // Progress calculation
    const total = all.length
    const fixedCount = Object.values(statuses).filter(s => s === 'fixed' || s === 'accepted_risk').length
    const pct = total > 0 ? Math.round((fixedCount / total) * 100) : 0
    const openCount = all.filter(f => (statuses[f.id] || 'open') === 'open').length
    const levelsPresent = SEV_ORDER.filter(s => counts[s] > 0).length
    const filtersActive = sevFilter !== 'ALL' || statusFilter !== 'ALL' || query.trim() !== ''

    const summary = total === 0
        ? 'No findings yet. Upload and analyse an Active Directory collection to see issues here.'
        : `${openCount} open ${openCount === 1 ? 'finding' : 'findings'} across ${levelsPresent} severity ${levelsPresent === 1 ? 'level' : 'levels'}. ${fixedCount} of ${total} resolved.`

    const resetFilters = () => { setSevFilter('ALL'); setStatusFilter('ALL'); setQuery('') }

    return (
        <div className="space-y-6">
            {/* Header */}
            <header className="flex flex-col gap-4 md:flex-row md:items-end md:justify-between animate-lh-rise">
                <div>
                    <div className="lh-eyebrow">
                        <LiveDot color={counts.Critical > 0 ? '#FF4D5E' : '#54D98C'} size={7} />
                        <span className="lh-label">Triage · Active Directory</span>
                    </div>
                    <h1 className="lh-page-title">Findings</h1>
                    <p className="lh-page-desc">{summary}</p>
                </div>
                <button
                    type="button"
                    onClick={() => { exportFindingsCSV(session?.findings ?? [], statuses); addToast('success', 'CSV file downloaded') }}
                    disabled={total === 0}
                    className="inline-flex items-center gap-2 self-start md:self-auto rounded-md border border-bg-border bg-bg-card px-3.5 py-2 text-[13px] font-medium text-ink-subtle hover:text-ink hover:border-accent-border hover:bg-bg-raised transition-colors disabled:opacity-40 disabled:pointer-events-none"
                >
                    <FileSpreadsheet size={14} /> Export CSV
                </button>
            </header>

            {/* Severity summary + progress */}
            <div className="grid grid-cols-2 gap-3 lg:grid-cols-5 lh-stagger">
                {SEV_ORDER.map((s, i) => {
                    const m = SEV_META[s]
                    const share = total > 0 ? (counts[s] / total) * 100 : 0
                    const active = sevFilter === s
                    return (
                        <button
                            key={s}
                            type="button"
                            onClick={() => setSevFilter(active ? 'ALL' : s)}
                            aria-pressed={active}
                            className={clsx(
                                'lh-panel group relative overflow-hidden p-5 text-left transition-all duration-200 hover:-translate-y-0.5',
                                active && '!border-transparent'
                            )}
                            style={active ? { boxShadow: `0 0 0 1px ${m.color}88, 0 0 28px ${m.color}22` } : undefined}
                        >
                            <span className="absolute inset-x-0 top-0 h-px" style={{ background: `linear-gradient(90deg, transparent, ${m.color}, transparent)`, opacity: active ? 1 : 0.35 }} />
                            <div className="flex items-center justify-between">
                                <span className="lh-label" style={{ color: m.color }}>{s}</span>
                                <span className="font-mono text-[11px] text-ink-faint">{Math.round(share)}%</span>
                            </div>
                            <AnimatedNumber value={counts[s]} className="mt-3 block text-[40px] leading-none" style={{ color: m.color }} />
                            <p className="mt-1.5 text-[12px] text-ink-muted">{m.hint}</p>
                            <div className="mt-4"><GrowBar pct={share} color={m.color} height={4} delay={200 + i * 80} /></div>
                        </button>
                    )
                })}

                <div className="lh-panel col-span-2 lg:col-span-1 p-5">
                    <div className="flex items-center justify-between">
                        <span className="lh-label">Remediated</span>
                        <CheckCircle2 size={14} className="text-[#54D98C]" />
                    </div>
                    <div className="mt-3 flex items-baseline gap-1">
                        <AnimatedNumber value={pct} className="text-[40px] leading-none text-ink" />
                        <span className="lh-num text-[18px] text-ink-muted">%</span>
                    </div>
                    <p className="mt-1.5 text-[12px] text-ink-muted"><span className="lh-num text-ink-subtle">{fixedCount}</span> of <span className="lh-num text-ink-subtle">{total}</span> fixed or accepted</p>
                    <div className="mt-4"><GrowBar pct={pct} color="#54D98C" height={4} delay={520} /></div>
                </div>
            </div>

            {/* Toolbar */}
            <div className="flex flex-col gap-3 lg:flex-row lg:items-center animate-lh-rise" style={{ animationDelay: '160ms' }}>
                <div role="tablist" aria-label="Filter by severity" className="inline-flex flex-wrap rounded-lg border border-bg-border bg-bg-card p-1">
                    {SEVERITIES.map(s => {
                        const active = sevFilter === s
                        const color = s === 'ALL' ? '#ECECF1' : SEV_META[s].color
                        const n = s === 'ALL' ? total : counts[s]
                        return (
                            <button key={s} type="button" role="tab" aria-selected={active} onClick={() => setSevFilter(s)}
                                className={clsx(
                                    'inline-flex items-center gap-2 rounded-md px-3 py-1.5 text-[12.5px] font-medium transition-all',
                                    active ? 'bg-bg-raised text-ink shadow-panel' : 'text-ink-muted hover:text-ink'
                                )}>
                                {s !== 'ALL' && <span className="h-1.5 w-1.5 rounded-full" style={{ background: color }} />}
                                {s === 'ALL' ? 'All' : s}
                                <span className={clsx('font-mono text-[11px]', active ? 'text-ink-subtle' : 'text-ink-faint')}>{n}</span>
                            </button>
                        )
                    })}
                </div>

                <div className="relative flex-1 min-w-[220px]">
                    <Search size={15} className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-ink-faint" />
                    <input
                        type="search"
                        value={query}
                        onChange={e => setQuery(e.target.value)}
                        placeholder="Search by title, object, finding ID or MITRE technique"
                        aria-label="Search findings"
                        className="w-full rounded-lg border border-bg-border bg-bg-card py-2 pl-9 pr-9 text-[13px] text-ink placeholder:text-ink-faint focus:outline-none focus:border-accent-border focus:ring-2 focus:ring-accent/10 transition-colors"
                    />
                    {query && (
                        <button type="button" onClick={() => setQuery('')} aria-label="Clear search"
                            className="absolute right-2 top-1/2 -translate-y-1/2 rounded p-1 text-ink-faint hover:text-ink hover:bg-bg-raised">
                            <X size={13} />
                        </button>
                    )}
                </div>

                <div className="relative">
                    <select value={statusFilter} onChange={e => setStatusFilter(e.target.value)} aria-label="Filter by status"
                        className="w-full lg:w-48 appearance-none rounded-lg border border-bg-border bg-bg-card py-2 pl-3 pr-8 text-[13px] text-ink-subtle focus:outline-none focus:border-accent-border cursor-pointer">
                        {STATUS_FILTERS.map(s => (
                            <option key={s} value={s}>{s === 'ALL' ? 'All statuses' : STATUS_META[s as FindingStatus]?.label || s}</option>
                        ))}
                    </select>
                    <ChevronDown size={13} className="pointer-events-none absolute right-3 top-1/2 -translate-y-1/2 text-ink-faint" />
                </div>
            </div>

            {/* Findings table */}
            <section className="lh-panel overflow-hidden !p-0 animate-lh-rise" style={{ animationDelay: '220ms' }}>
                <div className="flex items-center justify-between border-b border-bg-border px-5 py-3">
                    <span className="lh-label">Findings list</span>
                    <span className="font-mono text-[11px] text-ink-faint">
                        Showing <span className="text-ink-subtle">{findings.length}</span> of {total}
                    </span>
                </div>

                <div className={clsx(GRID, 'hidden md:grid border-b border-bg-line bg-bg-base/50 px-5 py-2.5')}>
                    <span className="lh-label">Severity</span>
                    <span className="lh-label">Finding</span>
                    <span className="lh-label">Affected objects</span>
                    <span className="lh-label">MITRE</span>
                    <span className="lh-label">Status</span>
                    <span />
                </div>

                {!statusesLoaded ? <SkeletonRows /> : (
                    <div>
                        {findings.map((f, i) => (
                            <FindingRow key={f.id ?? i} finding={f} index={i}
                                status={statuses[f.id] || 'open'}
                                onStatusChange={handleStatusChange} />
                        ))}
                        {findings.length === 0 && (
                            <div className="flex flex-col items-center px-6 py-16 text-center animate-lh-fade">
                                <span className="mb-4 flex h-12 w-12 items-center justify-center rounded-xl border border-bg-border bg-bg-raised text-ink-muted">
                                    <Inbox size={20} />
                                </span>
                                {total === 0 ? (
                                    <>
                                        <p className="text-[15px] font-medium text-ink">No findings to show yet</p>
                                        <p className="mt-1 max-w-md text-[13px] text-ink-muted">
                                            Once an Active Directory collection has been analysed, every misconfiguration and risky permission LurkHound detects will appear here.
                                        </p>
                                    </>
                                ) : (
                                    <>
                                        <p className="text-[15px] font-medium text-ink">No findings match your filters</p>
                                        <p className="mt-1 max-w-md text-[13px] text-ink-muted">
                                            Try a different severity, status or search term. {total} {total === 1 ? 'finding is' : 'findings are'} hidden by the current filters.
                                        </p>
                                        {filtersActive && (
                                            <button type="button" onClick={resetFilters}
                                                className="mt-4 rounded-md border border-accent-border bg-accent-muted px-3 py-1.5 text-[12.5px] font-medium text-accent hover:bg-accent/20 transition-colors">
                                                Clear all filters
                                            </button>
                                        )}
                                    </>
                                )}
                            </div>
                        )}
                    </div>
                )}
            </section>
        </div>
    )
}
