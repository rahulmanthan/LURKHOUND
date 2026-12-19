'use client'
import { Fragment, useEffect, useMemo, useState } from 'react'
import Link from 'next/link'
import clsx from 'clsx'
import {
    ClipboardCheck, ChevronDown, ChevronRight, AlertTriangle,
    CheckCircle2, XCircle, Filter, ShieldCheck, ArrowUpRight,
} from 'lucide-react'
import { getCompliance } from '@/lib/api'
import type { ComplianceReport, ComplianceControl, ComplianceFramework } from '@/lib/api'
import { useSession } from '@/context/SessionContext'
import { AnimatedNumber, GaugeRing, GrowBar, SeverityBadge, LiveDot } from '@/components/ui/motion'

const OK = '#54D98C'
const AMBER = '#F5B941'
const CRIMSON = '#FF4D5E'

function scoreColor(pct: number) {
    if (pct >= 85) return OK
    if (pct >= 60) return AMBER
    return CRIMSON
}

function StatusPill({ status }: { status: 'pass' | 'fail' | 'partial' }) {
    const s = {
        pass: { label: 'PASS', color: OK, bg: 'rgba(84,217,140,0.10)', Icon: CheckCircle2 },
        fail: { label: 'FAIL', color: CRIMSON, bg: 'rgba(255,77,94,0.10)', Icon: XCircle },
        partial: { label: 'PARTIAL', color: AMBER, bg: 'rgba(245,185,65,0.10)', Icon: AlertTriangle },
    }[status]
    return (
        <span className="inline-flex items-center gap-1.5 font-mono text-[11px] font-bold tracking-[0.12em] rounded-md px-2 py-1 border min-w-[70px] justify-center"
            style={{ color: s.color, borderColor: s.color + '55', background: s.bg }}>
            <s.Icon size={12} /> {s.label}
        </span>
    )
}

function KpiTile({ label, value, sub, color, suffix }: { label: string; value: number; sub: string; color?: string; suffix?: string }) {
    return (
        <div className="rounded-xl border border-bg-border bg-bg-raised/50 px-5 py-4">
            <p className="lh-label mb-2">{label}</p>
            <p className="text-3xl leading-none text-ink" style={{ color }}>
                <AnimatedNumber value={value} />{suffix && <span className="lh-num text-xl ml-0.5">{suffix}</span>}
            </p>
            <p className="text-xs text-ink-muted mt-2">{sub}</p>
        </div>
    )
}

function FrameworkCard({ f, active, onSelect, index }: { f: ComplianceFramework; active: boolean; onSelect: () => void; index: number }) {
    const pct = f.total ? Math.round((100 * f.passed) / f.total) : 0
    const color = scoreColor(pct)
    return (
        <button
            onClick={onSelect}
            aria-pressed={active}
            className={clsx(
                'text-left rounded-xl border p-5 transition-all duration-200 bg-bg-card',
                active ? 'border-accent-border shadow-glow' : 'border-bg-border hover:border-accent-border hover:bg-bg-raised/60'
            )}
        >
            <div className="flex items-start gap-3 mb-4">
                <div className="min-w-0 flex-1">
                    <p className="font-display text-base font-semibold text-ink truncate">{f.label}</p>
                    <p className="font-mono text-[11px] text-ink-faint mt-0.5">{f.version}</p>
                </div>
                {active && <span className="font-mono text-[11px] tracking-[0.14em] text-accent border border-accent-border bg-accent-muted rounded-md px-2 py-0.5">VIEWING</span>}
            </div>
            <div className="flex items-baseline gap-2 mb-3">
                <span className="text-3xl leading-none" style={{ color }}><AnimatedNumber value={pct} /></span>
                <span className="lh-num text-lg" style={{ color }}>%</span>
                <span className="text-xs text-ink-muted ml-1">of controls passing</span>
            </div>
            <GrowBar pct={pct} color={color} height={6} delay={150 + index * 90} />
            <div className="flex items-center gap-4 mt-3 text-xs">
                <span className="text-ink-muted"><span className="font-mono font-semibold" style={{ color: OK }}>{f.passed}</span> passing</span>
                <span className="text-ink-muted"><span className="font-mono font-semibold" style={{ color: f.failed > 0 ? CRIMSON : '#8B8B97' }}>{f.failed}</span> failing</span>
                <span className="text-ink-faint ml-auto font-mono">{f.total} total</span>
            </div>
        </button>
    )
}

function ControlRow({ control, index }: { control: ComplianceControl; index: number }) {
    const [open, setOpen] = useState(false)
    const failing = control.status === 'fail'
    return (
        <Fragment>
            <tr
                className={clsx('border-t border-bg-line animate-lh-rise transition-colors', failing ? 'cursor-pointer hover:bg-bg-raised/60' : 'hover:bg-bg-raised/30')}
                style={{ animationDelay: `${Math.min(index, 12) * 35}ms` }}
                onClick={() => failing && setOpen(o => !o)}
                aria-expanded={failing ? open : undefined}
            >
                <td className="py-3.5 pl-5 pr-3 align-top"><StatusPill status={control.status} /></td>
                <td className="py-3.5 px-3 align-top">
                    <span className="font-mono text-xs font-bold text-ink whitespace-nowrap">{control.id}</span>
                </td>
                <td className="py-3.5 px-3 align-top">
                    <p className="text-sm text-ink-subtle leading-snug">{control.name}</p>
                    <p className="text-xs text-ink-faint mt-1">
                        {failing
                            ? `${control.finding_count} finding${control.finding_count !== 1 ? 's' : ''} from this scan break this control.`
                            : 'No mapped finding fired for this control.'}
                    </p>
                </td>
                <td className="py-3.5 px-3 align-top">
                    {failing && control.max_severity ? <SeverityBadge level={control.max_severity} /> : <span className="text-xs text-ink-faint">—</span>}
                </td>
                <td className="py-3.5 px-3 align-top text-right">
                    <span className={clsx('lh-num text-lg', failing ? 'text-ink' : 'text-ink-faint')}>{control.finding_count}</span>
                </td>
                <td className="py-3.5 pr-5 pl-2 align-top w-8">
                    {failing && (open
                        ? <ChevronDown size={15} className="text-ink-muted mt-1" />
                        : <ChevronRight size={15} className="text-ink-muted mt-1" />)}
                </td>
            </tr>
            {failing && open && (
                <tr className="bg-bg-raised/40">
                    <td colSpan={6} className="px-5 pb-4 pt-1">
                        <div className="animate-lh-fade">
                            <p className="lh-label mb-2">Affected objects — findings mapped to {control.id}</p>
                            <div className="flex flex-wrap gap-1.5">
                                {control.finding_ids.map(id => (
                                    <Link
                                        key={id}
                                        href="/dashboard/findings"
                                        className="inline-flex items-center gap-1 font-mono text-[11px] text-ink-subtle rounded-md border border-bg-border bg-bg-card px-2 py-1 hover:border-accent-border hover:text-accent transition-colors"
                                        title="Open the Findings page"
                                    >
                                        {id} <ArrowUpRight size={11} />
                                    </Link>
                                ))}
                            </div>
                        </div>
                    </td>
                </tr>
            )}
        </Fragment>
    )
}

function LoadingState() {
    return (
        <div className="space-y-5">
            <div className="lh-panel lh-shimmer h-[260px]" />
            <div className="grid gap-4 md:grid-cols-3">
                {[0, 1, 2].map(i => <div key={i} className="lh-panel lh-shimmer h-40" />)}
            </div>
            <div className="lh-panel lh-shimmer h-72" />
            <p className="text-sm text-ink-muted flex items-center gap-2"><LiveDot size={7} /> Mapping findings onto compliance controls…</p>
        </div>
    )
}

export default function CompliancePage() {
    const { session } = useSession()
    const [report, setReport] = useState<ComplianceReport | null>(null)
    const [loading, setLoading] = useState(true)
    const [error, setError] = useState<string | null>(null)
    const [activeFw, setActiveFw] = useState<string>('iso27001')
    const [failingOnly, setFailingOnly] = useState(true)

    useEffect(() => {
        if (!session) return
        let cancelled = false
        setLoading(true); setError(null)
        getCompliance()
            .then(r => {
                if (cancelled) return
                setReport(r)
                setLoading(false)
                const first = Object.keys(r.frameworks)[0]
                if (first && !r.frameworks['iso27001']) setActiveFw(first)
                const anyFail = Object.values(r.frameworks).some(f => f.failed > 0)
                setFailingOnly(anyFail)
            })
            .catch(e => {
                if (cancelled) return
                setError(e instanceof Error ? e.message : 'Failed to load compliance report')
                setLoading(false)
            })
        return () => { cancelled = true }
    }, [session])

    const fw = report?.frameworks[activeFw]
    const controls = useMemo(() => {
        if (!fw) return []
        return failingOnly ? fw.controls.filter(c => c.status === 'fail') : fw.controls
    }, [fw, failingOnly])

    const overall = useMemo(() => {
        const fws = Object.values(report?.frameworks ?? {})
        const passed = fws.reduce((a, f) => a + f.passed, 0)
        const failed = fws.reduce((a, f) => a + f.failed, 0)
        const total = fws.reduce((a, f) => a + f.total, 0)
        return { passed, failed, total, pct: total ? Math.round((100 * passed) / total) : 0, frameworks: fws.length }
    }, [report])

    if (!session) {
        return (
            <div className="lh-panel p-10 text-center animate-lh-rise">
                <ClipboardCheck size={28} className="mx-auto text-ink-faint mb-3" />
                <p className="text-base text-ink">No active session</p>
                <p className="text-sm text-ink-muted mt-1">Run a scan or import data first, then come back to see how your domain maps to compliance frameworks.</p>
            </div>
        )
    }

    const gColor = scoreColor(overall.pct)

    return (
        <div className="space-y-6 pb-8">
            <header className="animate-lh-rise">
                <p className="lh-label lh-eyebrow"><ClipboardCheck size={13} className="text-accent" /> Governance · Compliance mapping</p>
                <h1 className="lh-page-title">Compliance posture</h1>
                <p className="lh-page-desc">
                    Findings from this scan mapped onto ISO/IEC 27001:2022, NIST SP 800-53 r5 and CIS Controls v8.
                    Status reflects only what LurkHound can see over LDAP — a &lsquo;pass&rsquo; means no mapped finding
                    fired, not a certified control.
                </p>
            </header>

            {loading && !report && !error && <LoadingState />}
            {error && (
                <div className="lh-panel p-6 flex items-start gap-3 border-accent-border animate-lh-rise">
                    <XCircle size={18} className="text-accent flex-shrink-0 mt-0.5" />
                    <div>
                        <p className="text-sm font-semibold text-ink">We could not load the compliance report.</p>
                        <p className="text-sm text-ink-muted mt-1">{error}</p>
                    </div>
                </div>
            )}

            {report && (
                <>
                    {/* Overall score */}
                    <section className="lh-panel p-6 md:p-8 animate-lh-rise">
                        <div className="flex flex-col lg:flex-row lg:items-center gap-8">
                            <div className="flex items-center gap-6">
                                <GaugeRing value={overall.pct} size={176} stroke={13} color={gColor}>
                                    <span className="text-5xl leading-none text-ink"><AnimatedNumber value={overall.pct} /><span className="text-2xl lh-num text-ink-muted">%</span></span>
                                    <span className="lh-label mt-2">Compliant</span>
                                </GaugeRing>
                                <div className="max-w-xs">
                                    <p className="lh-label mb-1.5">Overall score</p>
                                    <p className="text-lg text-ink font-display font-semibold leading-snug">
                                        {overall.failed === 0
                                            ? 'Every assessed control passes.'
                                            : `${overall.failed} control${overall.failed !== 1 ? 's' : ''} need${overall.failed === 1 ? 's' : ''} attention.`}
                                    </p>
                                    <p className="text-sm text-ink-muted mt-1.5">
                                        {overall.passed} of {overall.total} controls pass across {overall.frameworks} framework{overall.frameworks !== 1 ? 's' : ''}.
                                    </p>
                                </div>
                            </div>
                            <div className="flex-1 grid grid-cols-2 xl:grid-cols-4 gap-3 lh-stagger">
                                <KpiTile label="Passing" value={overall.passed} color={OK} sub="no mapped finding fired" />
                                <KpiTile label="Failing" value={overall.failed} color={overall.failed > 0 ? CRIMSON : '#8B8B97'} sub="at least one finding" />
                                <KpiTile label="Frameworks" value={overall.frameworks} sub="standards mapped" />
                                <KpiTile label="Assessed" value={overall.total} sub="controls checked" />
                            </div>
                        </div>
                    </section>

                    {/* Framework cards */}
                    <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3 lh-stagger">
                        {Object.values(report.frameworks).map((f, i) => (
                            <FrameworkCard key={f.id} f={f} index={i} active={activeFw === f.id} onSelect={() => setActiveFw(f.id)} />
                        ))}
                    </div>

                    {/* Controls table */}
                    {fw && (
                        <section className="lh-panel overflow-hidden animate-lh-rise">
                            <header className="flex flex-wrap items-center gap-3 px-5 py-4 border-b border-bg-line">
                                <h2 className="lh-label">Controls · {fw.label}</h2>
                                <span className="font-mono text-[11px] text-ink-faint tracking-wider">{fw.version}</span>
                                <div className="flex-1" />
                                <span className="text-xs text-ink-muted">
                                    <span className="font-mono text-ink">{controls.length}</span> control{controls.length !== 1 ? 's' : ''} shown
                                </span>
                                <button
                                    onClick={() => setFailingOnly(v => !v)}
                                    className={clsx(
                                        'inline-flex items-center gap-1.5 rounded-md border px-3 py-1.5 text-xs font-medium transition-colors',
                                        failingOnly ? 'border-accent-border bg-accent-muted text-accent' : 'border-bg-border text-ink-subtle hover:text-ink hover:border-ink-faint'
                                    )}
                                >
                                    <Filter size={12} /> {failingOnly ? 'Failing only' : 'All controls'}
                                </button>
                            </header>
                            <div>
                                {controls.length > 0 ? (
                                    <div className="overflow-x-auto">
                                        <table className="w-full text-left">
                                            <thead>
                                                <tr className="lh-label bg-bg-raised/30">
                                                    <th className="font-normal py-3 pl-5 pr-3 w-[110px]">Status</th>
                                                    <th className="font-normal py-3 px-3 w-[120px]">Control</th>
                                                    <th className="font-normal py-3 px-3">What it requires</th>
                                                    <th className="font-normal py-3 px-3 w-[110px]">Severity</th>
                                                    <th className="font-normal py-3 px-3 w-[90px] text-right">Findings</th>
                                                    <th className="w-8" />
                                                </tr>
                                            </thead>
                                            <tbody>
                                                {controls.map((c, i) => <ControlRow key={c.id} control={c} index={i} />)}
                                            </tbody>
                                        </table>
                                    </div>
                                ) : (
                                    <div className="px-6 py-12 text-center border-t border-bg-line">
                                        <ShieldCheck size={28} className="mx-auto mb-3" style={{ color: OK }} />
                                        <p className="text-base text-ink">No failing controls in {fw.label}.</p>
                                        <p className="text-sm text-ink-muted mt-1">Every mapped check passed on this scan.</p>
                                    </div>
                                )}
                            </div>
                        </section>
                    )}

                    {report.unmapped_finding_types.length > 0 && (
                        <div className="rounded-xl border p-4 flex items-start gap-3 animate-lh-rise" style={{ borderColor: 'rgba(245,185,65,0.35)', background: 'rgba(245,185,65,0.05)' }}>
                            <AlertTriangle size={16} className="flex-shrink-0 mt-0.5" style={{ color: AMBER }} />
                            <div>
                                <p className="text-sm text-ink">Some finding types have no control mapping yet, so they are not counted above.</p>
                                <p className="font-mono text-xs text-ink-muted mt-1.5 leading-relaxed">{report.unmapped_finding_types.join(', ')}</p>
                            </div>
                        </div>
                    )}
                </>
            )}
        </div>
    )
}
