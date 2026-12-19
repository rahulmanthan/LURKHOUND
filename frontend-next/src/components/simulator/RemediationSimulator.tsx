'use client'
// Remediation simulator: pick fixes and replay the scan with them applied (moved from the simulator page).
import { useCallback, useEffect, useMemo, useState } from 'react'
import { useSearchParams } from 'next/navigation'
import clsx from 'clsx'
import { FlaskConical, Play, RotateCcw, CheckCircle2, AlertTriangle, Wrench, ShieldCheck, ChevronDown, Route, ListChecks, Loader2, Sparkles } from 'lucide-react'
import { getChokepoints, simulateFixes } from '@/lib/api'
import type { ChokepointResult, SimulationResult, RiskBreakdown } from '@/lib/api'
import { useSession } from '@/context/SessionContext'
import { Panel, SeverityBadge, GrowBar } from '@/components/ui/motion'
import {
    FixCard, KeyStat, RiskBeforeAfter, CompareRow, ShimmerBlock, DeltaChip, levelHex, OK,
} from '@/components/simulator/SimKit'

const COMPONENT_LABELS: Record<string, string> = {
    findings: 'Misconfigurations', paths: 'Attack paths', privilege: 'Privilege sprawl',
}

const criticalOf = (bySev: Record<string, number> | undefined) =>
    bySev ? (bySev.Critical ?? bySev.critical ?? 0) : 0

/** Explains the risk score: three weighted components, the floor rule, and the biggest path drivers. */
function RiskDrivers({ breakdown }: { breakdown: RiskBreakdown }) {
    const comps = Object.entries(breakdown.components) as [string, { score: number; weight: number }][]
    return (
        <Panel label="What drives the risk score" meta={`MODEL v${breakdown.model_version}`}>
            <div className="grid gap-8 lg:grid-cols-2">
                <div className="space-y-4">
                    {comps.map(([key, c], i) => (
                        <div key={key}>
                            <div className="flex items-baseline justify-between text-sm mb-2">
                                <span className="text-ink-subtle">{COMPONENT_LABELS[key] ?? key}</span>
                                <span className="font-mono text-xs text-ink-muted">
                                    <span className="text-ink font-semibold">{c.score}</span>/100 · weight {Math.round(c.weight * 100)}%
                                </span>
                            </div>
                            <GrowBar pct={c.score} delay={i * 120}
                                color={c.score >= 66 ? '#FF4D5E' : c.score >= 33 ? '#F5B941' : '#54D98C'} />
                        </div>
                    ))}
                    {breakdown.floor.value > 0 && (
                        <p className={clsx('text-xs leading-relaxed', breakdown.floor.applied ? 'text-amber' : 'text-ink-muted')}>
                            {breakdown.floor.applied
                                ? `Score raised to a minimum of ${breakdown.floor.value}: ${breakdown.floor.reason.toLowerCase()}.`
                                : `Floor rule (${breakdown.floor.value}) applies but is not needed here.`}
                        </p>
                    )}
                </div>
                <div>
                    <p className="lh-label mb-3">Top path drivers</p>
                    {breakdown.drivers.length === 0 && <p className="text-sm text-ink-muted">No attack paths contribute to the score.</p>}
                    <div className="space-y-2 lh-stagger">
                        {breakdown.drivers.map(d => (
                            <div key={d.source} className="flex items-center gap-3 text-sm">
                                <SeverityBadge level={d.severity} />
                                <span className="font-mono text-xs text-ink truncate">{d.source}</span>
                                <span className="ml-auto text-xs text-ink-muted flex-shrink-0">
                                    {d.ease} · {d.paths} path{d.paths !== 1 ? 's' : ''}
                                </span>
                                {d.by_design && (
                                    <span className="flex-shrink-0 rounded-md border border-amber-border bg-amber-muted px-1.5 py-0.5 text-[11px] font-mono text-amber">by design</span>
                                )}
                            </div>
                        ))}
                    </div>
                </div>
            </div>
        </Panel>
    )
}

export function RemediationSimulator() {
    const { session } = useSession()
    const params = useSearchParams()
    const preselect = params.get('fix')

    const [ck, setCk] = useState<ChokepointResult | null>(null)
    const [loading, setLoading] = useState(true)
    const [error, setError] = useState<string | null>(null)
    const [selected, setSelected] = useState<Set<string>>(new Set())
    const [result, setResult] = useState<SimulationResult | null>(null)
    const [running, setRunning] = useState(false)
    const [runError, setRunError] = useState<string | null>(null)
    const [hardOpen, setHardOpen] = useState(true)

    useEffect(() => {
        let cancelled = false
        getChokepoints()
            .then(d => {
                if (cancelled) return
                setCk(d)
                setLoading(false)
                if (preselect) setSelected(new Set([preselect]))
            })
            .catch(e => {
                if (cancelled) return
                setError(e instanceof Error ? e.message : 'Failed to load fix plan')
                setLoading(false)
            })
        return () => { cancelled = true }
    }, [preselect])

    const toggle = useCallback((id: string) => {
        setResult(null)
        setSelected(prev => {
            const n = new Set(prev)
            if (n.has(id)) n.delete(id); else n.add(id)
            return n
        })
    }, [])

    const planIds = useMemo(() => new Set(ck?.plan.map(p => p.id) ?? []), [ck])
    const others = useMemo(() => (ck?.items ?? []).filter(i => !planIds.has(i.id)), [ck, planIds])
    const hardening = ck?.hardening_items ?? []
    const hardeningIds = useMemo(() => new Set((ck?.hardening_items ?? []).map(h => h.id)), [ck])
    const extraSelected = useMemo(
        () => [...selected].filter(id => !planIds.has(id) && !hardeningIds.has(id) && !(ck?.items ?? []).some(i => i.id === id)),
        [selected, planIds, hardeningIds, ck],
    )
    const hardeningSelected = useMemo(() => [...selected].filter(id => hardeningIds.has(id)).length, [selected, hardeningIds])
    const pathFixSelected = selected.size - hardeningSelected

    const run = async () => {
        setRunning(true); setRunError(null)
        try { setResult(await simulateFixes([...selected])) }
        catch (e) { setRunError(e instanceof Error ? e.message : 'Simulation failed') }
        finally { setRunning(false) }
    }

    if (!session) {
        return (
            <div className="lh-panel p-10 text-center animate-lh-rise">
                <FlaskConical size={28} className="mx-auto text-accent opacity-70" />
                <p className="mt-4 text-base text-ink">There is no active session yet.</p>
                <p className="mt-1 text-sm text-ink-muted">Run a scan or import data first, then come back to test fixes here.</p>
            </div>
        )
    }

    const summary = session.summary
    const riskColor = levelHex(summary.risk_level)

    return (
        <div className="space-y-6 pb-8">
            {/* ── Key figures ── */}
            <div className="grid grid-cols-2 lg:grid-cols-4 gap-4 lh-stagger">
                <KeyStat label="Current risk" value={summary.risk_score} suffix="/100" sub={`${summary.risk_level} level`} color={riskColor} />
                <KeyStat label="Attack paths" value={ck?.totals.paths ?? summary.attack_paths_found} sub="Found in this scan" />
                <KeyStat label="Breakable by fixes" value={ck ? ck.totals.coverable : null}
                    suffix={ck ? `/${ck.totals.paths}` : undefined}
                    sub={`${ck?.totals.fix_items ?? 0} distinct fix actions`} color={OK} />
                <KeyStat label="By design" value={ck ? ck.totals.uncoverable : null}
                    sub="Built-in privileges, not offered as fixes" color="#F5B941" />
            </div>

            {summary.risk_breakdown && <RiskDrivers breakdown={summary.risk_breakdown} />}

            {loading && (
                <div className="grid gap-6 xl:grid-cols-[minmax(0,5fr)_minmax(0,6fr)]">
                    <ShimmerBlock className="h-96" />
                    <ShimmerBlock className="h-96" />
                </div>
            )}
            {error && (
                <div className="lh-panel border-accent-border p-6 text-sm text-ink-subtle">
                    <p className="flex items-center gap-2 font-medium text-accent"><AlertTriangle size={15} /> The fix plan could not be loaded.</p>
                    <p className="mt-1 text-ink-muted">{error}</p>
                </div>
            )}

            {ck && (
                <div className="grid gap-6 xl:grid-cols-[minmax(0,5fr)_minmax(0,6fr)] items-start">
                    {/* ── Left: choose fixes ── */}
                    <div className="space-y-6">
                        <Panel label="Recommended fix plan" meta={`${ck.plan.length} STEPS`}
                            right={
                                <div className="flex gap-2">
                                    <button className="rounded-md border border-bg-border px-2.5 py-1.5 text-xs text-ink-subtle transition-colors hover:border-accent-border hover:text-ink"
                                        onClick={() => { setResult(null); setSelected(new Set(ck.plan.map(p => p.id))) }}>
                                        Select full plan
                                    </button>
                                    <button className="inline-flex items-center gap-1.5 rounded-md border border-bg-border px-2.5 py-1.5 text-xs text-ink-muted transition-colors hover:border-bg-border hover:text-ink"
                                        onClick={() => { setResult(null); setSelected(new Set()) }}>
                                        <RotateCcw size={12} /> Clear
                                    </button>
                                </div>
                            }>
                            {ck.plan.length === 0 && (
                                <p className="text-sm text-ink-muted">No fixable chokepoints were found in this scan, so there is nothing to recommend here.</p>
                            )}
                            <div className="space-y-2.5 lh-stagger">
                                {ck.plan.map(p => {
                                    const on = selected.has(p.id)
                                    return (
                                        <FixCard key={p.id} on={on} onClick={() => toggle(p.id)} rank={p.rank} title={p.label}>
                                            <div className="mt-2.5 flex flex-wrap items-center gap-2">
                                                <span className={clsx('inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-[11px] font-mono font-semibold',
                                                    on ? 'border-ok/40 text-ok' : 'border-accent-border text-accent')}>
                                                    <Route size={11} /> breaks {p.newly_broken} path{p.newly_broken !== 1 ? 's' : ''}
                                                </span>
                                                <span className="text-[11px] text-ink-muted">
                                                    {p.kind === 'edge' ? 'Permission / membership' : 'Configuration'}
                                                </span>
                                                <span className="ml-auto text-[11px] font-mono text-ink-faint">
                                                    {p.cumulative_pct}% cumulative
                                                </span>
                                            </div>
                                            <div className="mt-2">
                                                <GrowBar pct={p.cumulative_pct} height={3} color={on ? OK : '#54D98C88'} />
                                            </div>
                                        </FixCard>
                                    )
                                })}
                            </div>
                            <p className="mt-4 text-xs leading-relaxed text-ink-muted">
                                Fixes are ordered so each one removes the most remaining risk. Critical paths count more.
                            </p>
                        </Panel>

                        {(others.length > 0 || extraSelected.length > 0) && (
                            <Panel label="Other chokepoints" meta={`${others.length} AVAILABLE`}>
                                <div className="space-y-2 lh-stagger">
                                    {others.map(i => (
                                        <FixCard key={i.id} compact on={selected.has(i.id)} onClick={() => toggle(i.id)}
                                            title={<span className="text-[13px]">{i.label}</span>}
                                            right={
                                                <span className="flex-shrink-0 rounded-md border border-bg-border px-1.5 py-0.5 font-mono text-[11px] text-ink-subtle"
                                                    title="Paths this fix breaks">
                                                    {i.paths_broken} path{i.paths_broken !== 1 ? 's' : ''}
                                                </span>
                                            } />
                                    ))}
                                    {extraSelected.map(id => (
                                        <FixCard key={id} compact on onClick={() => toggle(id)}
                                            title={<span className="font-mono text-xs truncate block">{id.split('|').slice(1).join(' · ')}</span>} />
                                    ))}
                                </div>
                            </Panel>
                        )}

                        {hardening.length > 0 && (
                            <section className="lh-panel p-6 animate-lh-rise">
                                <button className="w-full flex items-center gap-3 text-left" onClick={() => setHardOpen(o => !o)}
                                    aria-expanded={hardOpen}>
                                    <ShieldCheck size={15} className="text-accent flex-shrink-0" />
                                    <h2 className="lh-label">Hardening fixes</h2>
                                    <span className="font-mono text-[11px] tracking-wider text-ink-faint">
                                        {hardeningSelected > 0 ? `${hardeningSelected} SELECTED · ` : ''}{hardening.length} AVAILABLE
                                    </span>
                                    <ChevronDown size={15}
                                        className={clsx('ml-auto text-ink-muted transition-transform duration-200 flex-shrink-0', !hardOpen && '-rotate-90')} />
                                </button>
                                {hardOpen && (
                                    <>
                                        <div className="space-y-2 mt-4 lh-stagger">
                                            {hardening.map(h => (
                                                <div key={h.id} title={h.affected.length > 0 ? `Affected: ${h.affected.join(', ')}` : undefined}>
                                                    <FixCard compact on={selected.has(h.id)} onClick={() => toggle(h.id)}
                                                        title={
                                                            <span className="flex items-center gap-2 min-w-0">
                                                                <SeverityBadge level={h.severity} />
                                                                <span className="text-[13px] truncate">{h.label}</span>
                                                            </span>
                                                        }>
                                                        <p className="mt-1.5 text-[11px] text-ink-muted truncate">
                                                            Resolves <span className="font-mono text-ink-subtle">{h.finding_id}</span>
                                                            {h.affected.length > 0 && ` · ${h.affected.length} affected object${h.affected.length !== 1 ? 's' : ''}`}
                                                        </p>
                                                    </FixCard>
                                                </div>
                                            ))}
                                        </div>
                                        <p className="mt-4 text-xs leading-relaxed text-ink-muted">
                                            These fixes resolve findings and lower the risk score. They may not remove attack paths on their own.
                                        </p>
                                    </>
                                )}
                            </section>
                        )}
                    </div>

                    {/* ── Right: result ── */}
                    <div className="space-y-6 xl:sticky xl:top-4">
                        <section className="lh-panel p-5 animate-lh-rise">
                            <div className="flex items-center gap-4">
                                <div className="min-w-0 flex-1">
                                    <p className="lh-label mb-1.5">Selection</p>
                                    <p className="text-base font-medium text-ink">
                                        {selected.size === 0 ? 'Choose one or more fixes on the left'
                                            : hardeningSelected > 0
                                                ? `${selected.size} fix${selected.size !== 1 ? 'es' : ''} selected (${pathFixSelected} path, ${hardeningSelected} hardening)`
                                                : `${selected.size} fix${selected.size !== 1 ? 'es' : ''} selected`}
                                    </p>
                                    <p className="mt-1 text-xs text-ink-muted">Discovery and detection are re-run on a copy of the graph.</p>
                                </div>
                                <button onClick={run} disabled={selected.size === 0 || running}
                                    className="inline-flex items-center gap-2 rounded-md bg-accent px-4 py-2.5 text-sm font-semibold text-white shadow-glow transition-all hover:bg-accent-hover disabled:cursor-not-allowed disabled:opacity-40 disabled:shadow-none">
                                    {running ? <Loader2 size={14} className="animate-spin" /> : <Play size={14} />}
                                    {running ? 'Simulating…' : 'Run simulation'}
                                </button>
                            </div>
                        </section>

                        {runError && (
                            <div className="lh-panel border-accent-border p-5 text-sm">
                                <p className="flex items-center gap-2 font-medium text-accent"><AlertTriangle size={15} /> The simulation did not finish.</p>
                                <p className="mt-1 text-ink-muted">{runError}</p>
                            </div>
                        )}

                        {!result && !running && (
                            <section className="lh-panel flex flex-col items-center justify-center px-8 py-20 text-center animate-lh-fade">
                                <span className="inline-flex h-14 w-14 items-center justify-center rounded-full border border-bg-border bg-bg-raised">
                                    <ShieldCheck size={24} className="text-ink-faint" />
                                </span>
                                <p className="mt-5 text-base font-medium text-ink">Your before and after comparison will appear here.</p>
                                <p className="mt-1.5 max-w-sm text-sm text-ink-muted">
                                    Turn on the fixes you want to test, then press Run simulation to see the risk score and attack paths change.
                                </p>
                            </section>
                        )}
                        {running && (
                            <div className="space-y-4">
                                <ShimmerBlock className="h-64" />
                                <div className="grid grid-cols-3 gap-4">
                                    <ShimmerBlock className="h-28" /><ShimmerBlock className="h-28" /><ShimmerBlock className="h-28" />
                                </div>
                            </div>
                        )}

                        {result && !running && (() => {
                            const critBefore = criticalOf(result.before.paths_by_severity)
                            const critAfter = criticalOf(result.after.paths_by_severity)
                            const pathDelta = result.after.paths - result.before.paths
                            return (
                                <>
                                    <Panel label="Before → After" meta="SIMULATED"
                                        right={<SeverityPair before={result.before.risk_level} after={result.after.risk_level} />}>
                                        <RiskBeforeAfter before={result.before.risk_score} after={result.after.risk_score}
                                            beforeLevel={result.before.risk_level} afterLevel={result.after.risk_level} />
                                        <div className="mt-6 flex flex-wrap items-center justify-center gap-2 text-sm">
                                            {pathDelta < 0 && <DeltaChip delta={pathDelta} unit={`path${pathDelta !== -1 ? 's' : ''}`} big />}
                                            <span className="text-ink-muted">
                                                Risk <span className="font-mono text-ink">{result.before.risk_score}</span> →{' '}
                                                <span className="font-mono font-semibold" style={{ color: levelHex(result.after.risk_level) }}>{result.after.risk_score}</span>
                                                {' · '}{result.paths_eliminated_total} path{result.paths_eliminated_total !== 1 ? 's' : ''} eliminated,{' '}
                                                {result.paths_remaining} remain
                                            </span>
                                        </div>
                                    </Panel>

                                    <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
                                        <CompareRow label="Attack paths" before={result.before.paths} after={result.after.paths}
                                            max={Math.max(result.before.paths, 1)} />
                                        <CompareRow label="Critical paths" before={critBefore} after={critAfter}
                                            max={Math.max(critBefore, 1)} delay={80} />
                                        <CompareRow label="Findings" before={result.before.findings} after={result.after.findings}
                                            max={Math.max(result.before.findings, 1)} delay={160} />
                                    </div>

                                    {result.paths_new.length > 0 && (
                                        <section className="lh-panel border-amber-border bg-amber-muted p-5 animate-lh-rise">
                                            <p className="flex items-center gap-2 text-sm font-semibold text-amber">
                                                <AlertTriangle size={15} /> {result.paths_new.length} new path{result.paths_new.length !== 1 ? 's' : ''} appeared
                                            </p>
                                            <p className="mt-1 text-sm text-ink-muted">
                                                Removing access can open alternative routes. Review them before applying this change.
                                            </p>
                                        </section>
                                    )}

                                    {result.paths_eliminated.length > 0 && (
                                        <Panel label="Paths eliminated" meta={`${result.paths_eliminated_total} TOTAL`}
                                            right={<Sparkles size={14} className="text-ok" />}>
                                            <div className="max-h-72 space-y-1.5 overflow-y-auto pr-1 lh-stagger">
                                                {result.paths_eliminated.slice(0, 40).map((p, i) => (
                                                    <div key={i} className="flex items-center gap-3 rounded-md border border-bg-line bg-bg-raised/40 px-3 py-2">
                                                        <SeverityBadge level={p.severity} />
                                                        <span className="truncate font-mono text-xs text-ink-subtle line-through decoration-ok/60">{p.chain}</span>
                                                    </div>
                                                ))}
                                            </div>
                                            {result.paths_eliminated_total > 40 && (
                                                <p className="mt-3 text-xs text-ink-muted">
                                                    …and {result.paths_eliminated_total - 40} more
                                                </p>
                                            )}
                                        </Panel>
                                    )}

                                    {result.findings_resolved.length > 0 && (
                                        <Panel label="Findings resolved" meta={`${result.findings_resolved.length}`}
                                            right={<ListChecks size={14} className="text-ok" />}>
                                            <div className="space-y-1.5 lh-stagger">
                                                {result.findings_resolved.map(f => (
                                                    <div key={f.id} className="flex items-center gap-3 text-sm text-ink-subtle">
                                                        <CheckCircle2 size={15} className="flex-shrink-0 text-ok" />
                                                        <SeverityBadge level={f.severity} />
                                                        <span className="truncate">{f.title}</span>
                                                    </div>
                                                ))}
                                            </div>
                                        </Panel>
                                    )}

                                    <div className="flex gap-3 rounded-xl border border-bg-line bg-bg-card px-5 py-4 text-xs leading-relaxed text-ink-muted">
                                        <Wrench size={14} className="mt-0.5 flex-shrink-0 text-ink-faint" />
                                        This was simulated on scan-time data. Apply the fixes in your directory, re-scan, and compare
                                        in History to confirm the real result.
                                    </div>
                                </>
                            )
                        })()}
                    </div>
                </div>
            )}
        </div>
    )
}

function SeverityPair({ before, after }: { before: string; after: string }) {
    return (
        <span className="hidden sm:inline-flex items-center gap-2">
            <SeverityBadge level={before} />
            <span className="text-ink-faint">→</span>
            <SeverityBadge level={after} />
        </span>
    )
}
