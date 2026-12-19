'use client'
import { useEffect, useMemo, useState } from 'react'
import Link from 'next/link'
import {
    Layers, User, Users, Monitor, HelpCircle, ArrowRight,
    ShieldAlert, ShieldCheck, Search, XCircle, Crown, Server, Laptop, ArrowUpRight,
} from 'lucide-react'
import { getTiering } from '@/lib/api'
import type { TieringReport, TierObject, TierViolation } from '@/lib/api'
import { useSession } from '@/context/SessionContext'
import { AnimatedNumber, GrowBar, SeverityBadge, LiveDot } from '@/components/ui/motion'

const TIER_META: Record<string, {
    label: string; name: string; color: string; tint: string; border: string; blurb: string; Icon: typeof Crown
}> = {
    '0': { label: 'Tier 0', name: 'Domain control', color: '#FF4D5E', tint: 'rgba(255,77,94,0.06)', border: 'rgba(255,77,94,0.30)', blurb: 'Domain controllers, domain admin groups and anything that controls them.', Icon: Crown },
    '1': { label: 'Tier 1', name: 'Servers', color: '#F5B941', tint: 'rgba(245,185,65,0.05)', border: 'rgba(245,185,65,0.26)', blurb: 'Member servers and the administrators who manage them.', Icon: Server },
    '2': { label: 'Tier 2', name: 'Workstations & users', color: '#A3A3AE', tint: 'rgba(163,163,174,0.03)', border: '#1D1D24', blurb: 'Standard users and their workstations.', Icon: Laptop },
}

function TypeIcon({ type }: { type: string }) {
    const cls = 'text-ink-muted flex-shrink-0 mt-0.5'
    if (type === 'User') return <User size={14} className={cls} />
    if (type === 'Group') return <Users size={14} className={cls} />
    if (type === 'Computer') return <Monitor size={14} className={cls} />
    return <HelpCircle size={14} className={cls} />
}

function ViolationRow({ v, index }: { v: TierViolation; index: number }) {
    return (
        <div
            className="group relative rounded-lg border border-bg-border bg-bg-card hover:border-accent-border transition-colors pl-5 pr-4 py-4 animate-lh-rise"
            style={{ animationDelay: `${Math.min(index, 10) * 50}ms` }}
        >
            <span className="absolute left-0 top-3 bottom-3 w-[3px] rounded-r bg-accent" aria-hidden="true" />
            <div className="flex items-center gap-2.5 flex-wrap mb-2.5">
                <SeverityBadge level={v.severity} />
                <span className="inline-flex items-center gap-1 font-mono text-[11px] font-bold tracking-wider rounded-md px-2 py-1 border border-accent-border bg-accent-muted text-accent">
                    TIER {v.source_tier} <ArrowRight size={11} /> TIER {v.target_tier}
                </span>
                <span className="font-mono text-[11px] text-ink-muted rounded-md px-2 py-1 border border-bg-border bg-bg-raised">{v.path_type}</span>
                <Link href="/dashboard/paths" className="ml-auto inline-flex items-center gap-1 text-xs text-ink-subtle hover:text-accent transition-colors">
                    View path <ArrowUpRight size={12} />
                </Link>
            </div>
            <p className="text-sm text-ink leading-relaxed">
                <span className="font-mono font-semibold text-ink">{v.source}</span>
                <span className="text-ink-muted"> (Tier {v.source_tier}) can reach </span>
                <span className="font-mono font-semibold text-accent">{v.target}</span>
                <span className="text-ink-muted"> (Tier {v.target_tier}). {v.target_tier === 0 ? 'Domain control is reachable from a lower tier.' : 'Credentials cross a tier boundary.'}</span>
            </p>
            {v.chain && (
                <p className="text-xs font-mono text-ink-faint truncate mt-2" title={v.chain}>{v.chain}</p>
            )}
        </div>
    )
}

function TierColumn({ tier, objects, total, filter, grand, index }: {
    tier: string; objects: TierObject[]; total: number; filter: string; grand: number; index: number
}) {
    const meta = TIER_META[tier]
    const shown = useMemo(() => {
        const q = filter.trim().toUpperCase()
        if (!q) return objects
        return objects.filter(o => o.name.toUpperCase().includes(q) || o.reason.toUpperCase().includes(q))
    }, [objects, filter])
    const capped = total > objects.length
    const share = grand ? (100 * total) / grand : 0

    return (
        <section
            className="rounded-xl border flex flex-col min-h-0 overflow-hidden shadow-panel animate-lh-rise"
            style={{ borderColor: meta.border, background: `linear-gradient(180deg, ${meta.tint}, rgba(13,13,18,1) 160px)`, animationDelay: `${120 + index * 90}ms` }}
        >
            <header className="px-5 pt-5 pb-4 border-b border-bg-line">
                <div className="flex items-center gap-2.5 mb-3">
                    <span className="inline-flex items-center justify-center w-8 h-8 rounded-md border" style={{ borderColor: meta.border, color: meta.color, background: meta.tint }}>
                        <meta.Icon size={15} />
                    </span>
                    <div className="min-w-0">
                        <p className="font-mono text-[11px] font-bold tracking-[0.16em]" style={{ color: meta.color }}>{meta.label.toUpperCase()}</p>
                        <p className="font-display text-base font-semibold text-ink leading-tight">{meta.name}</p>
                    </div>
                    <span className="ml-auto text-3xl leading-none text-ink"><AnimatedNumber value={total} /></span>
                </div>
                <p className="text-xs text-ink-muted leading-relaxed mb-3">{meta.blurb}</p>
                <GrowBar pct={share} color={meta.color} height={4} delay={250 + index * 90} />
                <p className="text-[11px] text-ink-faint mt-1.5 font-mono">{share.toFixed(1)}% of classified objects</p>
            </header>
            <div className="flex-1 min-h-0 overflow-y-auto max-h-[440px] p-3 space-y-1.5">
                {shown.map(o => (
                    <div key={o.dn} className="flex items-start gap-2.5 px-3 py-2 rounded-md border border-bg-line bg-bg-raised/40 hover:border-bg-border hover:bg-bg-raised transition-colors">
                        <TypeIcon type={o.object_type} />
                        <div className="min-w-0">
                            <p className="text-[13px] font-mono text-ink truncate" title={o.dn}>{o.name}</p>
                            <p className="text-xs text-ink-muted leading-snug mt-0.5">{o.reason}</p>
                        </div>
                    </div>
                ))}
                {shown.length === 0 && (
                    <p className="text-sm text-ink-muted py-8 text-center px-4">
                        {filter ? `No ${meta.label} objects match "${filter}".` : `No objects were classified as ${meta.label}.`}
                    </p>
                )}
            </div>
            {capped && (
                <p className="text-xs text-ink-faint px-5 py-2.5 border-t border-bg-line">Showing the first {objects.length} of {total} objects.</p>
            )}
        </section>
    )
}

function LoadingState() {
    return (
        <div className="space-y-5">
            <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
                {[0, 1, 2, 3].map(i => <div key={i} className="lh-panel lh-shimmer h-28" />)}
            </div>
            <div className="lh-panel lh-shimmer h-48" />
            <div className="grid gap-4 lg:grid-cols-3">
                {[0, 1, 2].map(i => <div key={i} className="lh-panel lh-shimmer h-80" />)}
            </div>
            <p className="text-sm text-ink-muted flex items-center gap-2"><LiveDot size={7} /> Classifying objects into privilege tiers…</p>
        </div>
    )
}

function Kpi({ label, value, sub, color }: { label: string; value: number; sub: string; color?: string }) {
    return (
        <div className="lh-panel px-5 py-4">
            <p className="lh-label mb-2">{label}</p>
            <p className="text-3xl leading-none text-ink" style={{ color }}><AnimatedNumber value={value} /></p>
            <p className="text-xs text-ink-muted mt-2">{sub}</p>
        </div>
    )
}

export default function TieringPage() {
    const { session } = useSession()
    const [report, setReport] = useState<TieringReport | null>(null)
    const [loading, setLoading] = useState(true)
    const [error, setError] = useState<string | null>(null)
    const [filter, setFilter] = useState('')

    useEffect(() => {
        if (!session) return
        let cancelled = false
        setLoading(true); setError(null)
        getTiering()
            .then(r => { if (!cancelled) { setReport(r); setLoading(false) } })
            .catch(e => {
                if (cancelled) return
                setError(e instanceof Error ? e.message : 'Failed to load tiering analysis')
                setLoading(false)
            })
        return () => { cancelled = true }
    }, [session])

    if (!session) {
        return (
            <div className="lh-panel p-10 text-center animate-lh-rise">
                <Layers size={28} className="mx-auto text-ink-faint mb-3" />
                <p className="text-base text-ink">No active session</p>
                <p className="text-sm text-ink-muted mt-1">Run a scan or import data first, then come back to see how privileges are tiered.</p>
            </div>
        )
    }

    const counts = report?.counts ?? { '0': 0, '1': 0, '2': 0 }
    const violations = report?.violations ?? []
    const totalFor = (t: '0' | '1' | '2') => counts[t] ?? (report?.tiers[t]?.length ?? 0)
    const grand = totalFor('0') + totalFor('1') + totalFor('2')

    return (
        <div className="space-y-6 pb-8">
            <header className="animate-lh-rise">
                <p className="lh-label lh-eyebrow"><Layers size={13} className="text-accent" /> Governance · Privilege tiering</p>
                <h1 className="lh-page-title">Privilege tiers</h1>
                <p className="lh-page-desc">
                    Every object is classified into <span className="text-ink-subtle">Tier 0</span> (domain controllers,
                    domain admin groups and anything that can control them), <span className="text-ink-subtle">Tier 1</span>{' '}
                    (servers and service administrators) or <span className="text-ink-subtle">Tier 2</span> (workstations
                    and standard users). An attack path that crosses from a lower tier <em>into Tier 0</em> is a tiering
                    violation — it means domain control is reachable from everyday accounts.
                </p>
            </header>

            {loading && !report && !error && <LoadingState />}
            {error && (
                <div className="lh-panel p-6 flex items-start gap-3 border-accent-border animate-lh-rise">
                    <XCircle size={18} className="text-accent flex-shrink-0 mt-0.5" />
                    <div>
                        <p className="text-sm font-semibold text-ink">We could not load the tiering analysis.</p>
                        <p className="text-sm text-ink-muted mt-1">{error}</p>
                    </div>
                </div>
            )}

            {report && (
                <>
                    <div className="grid grid-cols-2 lg:grid-cols-4 gap-4 lh-stagger">
                        <Kpi label="Tier 0 objects" value={totalFor('0')} color="#FF4D5E" sub="domain control surface" />
                        <Kpi label="Tier 1 objects" value={totalFor('1')} color="#F5B941" sub="servers and their admins" />
                        <Kpi label="Tier 2 objects" value={totalFor('2')} sub="workstations and users" />
                        <Kpi
                            label="Tier violations"
                            value={report.summary.total_violations}
                            color={report.summary.total_violations > 0 ? '#FF4D5E' : '#54D98C'}
                            sub={`${report.summary.critical_violations} critical`}
                        />
                    </div>

                    <section className={`lh-panel p-6 animate-lh-rise ${violations.length > 0 ? 'border-accent-border' : ''}`}>
                        <header className="flex items-center gap-3 mb-4">
                            {violations.length > 0
                                ? <ShieldAlert size={16} className="text-accent" />
                                : <ShieldCheck size={16} className="text-ok" />}
                            <h2 className="lh-label">Paths crossing into Tier 0</h2>
                            {violations.length > 0 && <LiveDot size={7} />}
                            <div className="flex-1" />
                            <span className="text-xs text-ink-muted">
                                <span className="font-mono text-ink">{violations.length}</span> violation{violations.length !== 1 ? 's' : ''}
                            </span>
                        </header>
                        {violations.length > 0 ? (
                            <>
                                <p className="text-sm text-ink-subtle mb-4">
                                    {violations.length === 1 ? 'One path lets' : `${violations.length} paths let`} a lower-tier account reach Tier 0. Fix these first — each one is a route to domain control.
                                </p>
                                <div className="space-y-2.5">
                                    {violations.map((v, i) => <ViolationRow key={`${v.path_index}-${i}`} v={v} index={i} />)}
                                </div>
                            </>
                        ) : (
                            <div className="flex items-center gap-3 rounded-lg border border-bg-border bg-ok-muted px-4 py-3">
                                <ShieldCheck size={18} className="text-ok flex-shrink-0" />
                                <p className="text-sm text-ink">No paths cross from a lower tier into Tier 0. Your tier boundaries held on this scan.</p>
                            </div>
                        )}
                    </section>

                    <div className="flex flex-wrap items-center gap-3">
                        <div className="relative w-80 max-w-full">
                            <Search size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-ink-faint" />
                            <input
                                value={filter}
                                onChange={e => setFilter(e.target.value)}
                                placeholder="Filter objects in all tiers…"
                                className="w-full rounded-md border border-bg-border bg-bg-card pl-9 pr-3 py-2 text-sm text-ink placeholder:text-ink-faint focus:outline-none focus:border-accent-border transition-colors"
                            />
                        </div>
                        <span className="text-xs text-ink-faint"><span className="font-mono text-ink-muted">{grand}</span> objects classified</span>
                    </div>

                    <div className="grid gap-4 lg:grid-cols-3 items-start">
                        {(['0', '1', '2'] as const).map((t, i) => (
                            <TierColumn
                                key={t}
                                tier={t}
                                index={i}
                                grand={grand}
                                objects={report.tiers[t] ?? []}
                                total={totalFor(t)}
                                filter={filter}
                            />
                        ))}
                    </div>

                    <p className="text-xs text-ink-faint px-1">
                        Based on Microsoft&apos;s administrative tiering model: credentials from a higher tier must never
                        be exposed to systems in a lower tier.
                    </p>
                </>
            )}
        </div>
    )
}
