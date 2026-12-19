'use client'
import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import Link from 'next/link'
import clsx from 'clsx'
import {
    ChevronLeft, ChevronRight, Play, Pause, Download, FlaskConical,
    Eye, Wrench, Crosshair, Gauge, Activity, ListOrdered, Lightbulb, KeyRound,
    LogIn, Flag, CheckCircle2, Info, Keyboard, RotateCcw, Skull, Clock,
} from 'lucide-react'
import { getWalkthrough, downloadSigma } from '@/lib/api'
import type { Walkthrough, WalkthroughStep, PathEdge } from '@/lib/api'
import { EDGE_PALETTE } from '@/components/PathGraph'
import { AttackStage, ReplayTimeline, DefenderLog, useReplayClock, usePrefersReducedMotion } from '@/components/attack-replay/AttackReplay'
import { buildClock, fmtClock, fmtDuration, stepMinutes, type Lookups } from '@/components/attack-replay/model'
import { AnimatedNumber, GrowBar } from '@/components/ui/motion'
import { EvidenceBox } from '@/components/EvidenceBox'
import {
    A04Styles, ChainNode, Connector, MitreChip, SegMeter, crimsonize, nodeStyle,
    CRIMSON, AMBER, ORANGE, OK, type ChainState,
} from '@/components/attack-paths/kit'

/* ── Visual language (Crimson Ops) ──────────────────────────────────────── */
const TACTIC_COLORS: Record<string, string> = {
    'Credential Access': AMBER,
    'Privilege Escalation': CRIMSON,
    'Lateral Movement': ORANGE,
    'Defense Evasion': '#B6A3F0',
    Persistence: '#7FA7D9',
    Impact: CRIMSON,
}
const tacticColor = (t: string) => TACTIC_COLORS[t] ?? '#A3A3AE'

/** Crimson = good for the attacker (easy / quiet), green = good for the defender. */
const dangerColor = (score: number) => (score <= 2 ? CRIMSON : score === 3 ? AMBER : OK)
const visColor = (v: string) => (v === 'high' ? OK : v === 'medium' ? AMBER : CRIMSON)
const easeColor = (e: string) => (e === 'Easy' ? CRIMSON : e === 'Moderate' ? AMBER : OK)

/* ── Small building blocks ──────────────────────────────────────────────── */
function Tile({ icon, label, children, sub, footer, delay = 0 }: {
    icon: React.ReactNode; label: string; children: React.ReactNode; sub?: React.ReactNode; footer?: React.ReactNode; delay?: number
}) {
    return (
        <div className="lh-panel animate-lh-rise p-5 flex flex-col" style={{ animationDelay: `${delay}ms` }}>
            <p className="lh-label flex items-center gap-2">{icon}{label}</p>
            <div className="mt-3 font-display text-[30px] font-bold leading-none tracking-tight">{children}</div>
            {footer && <div className="mt-3.5">{footer}</div>}
            {sub && <p className="text-[12px] text-ink-muted mt-2.5 leading-snug">{sub}</p>}
        </div>
    )
}

function Pill({ label, value, color }: { label: string; value: string; color: string }) {
    return (
        <span className="inline-flex items-center gap-1.5 rounded-md border px-2 py-[3px] text-[11px] font-medium whitespace-nowrap"
            style={{ color, borderColor: `${color}40`, background: `${color}10` }} title={`${label}: ${value}`}>
            <span className="text-ink-muted">{label}</span>
            <span className="font-semibold">{value}</span>
        </span>
    )
}

function SectionLabel({ icon, children, color }: { icon: React.ReactNode; children: React.ReactNode; color?: string }) {
    return (
        <p className="flex items-center gap-2 font-mono text-[11px] font-semibold uppercase tracking-[0.16em] mb-2"
            style={{ color: color ?? '#A3A3AE' }}>
            {icon}{children}
        </p>
    )
}

/* ── Full-chain rendering ────────────────────────────────────────────────── */
/**
 * The whole attack chain — entry point, every hop, and the end result — drawn
 * as one strip. Every segment is clickable; the active step glows, completed
 * steps stay lit, and upcoming steps are dimmed.
 */
function ChainStrip({ steps, active, onSelect, compact = false }: {
    steps: WalkthroughStep[]; active: number; onSelect: (i: number) => void; compact?: boolean
}) {
    if (!steps.length) return null
    const stateOf = (i: number): ChainState => (i === active ? 'active' : i < active ? 'done' : 'todo')
    const iconSize = compact ? 10 : 11

    // Build the chain as a flat list first: node, link, node, link, ...
    // Consecutive steps that end and start on the same object share one node, and the
    // final "impact" step upgrades the last node to the objective instead of repeating it.
    type NodeItem = { kind: 'node'; key: string; type: string; name: string; step: number; state: ChainState
        caption?: string; icon?: React.ReactNode; objective?: boolean }
    type LinkItem = { kind: 'link'; key: string; color: string; label?: string | null; step: number; state: ChainState }
    const items: (NodeItem | LinkItem)[] = []
    const last = () => [...items].reverse().find((x): x is NodeItem => x.kind === 'node')

    steps.forEach((st, i) => {
        const state = stateOf(i)
        if (st.kind === 'edge' && st.to) {
            if (last()?.name !== st.from.name) {
                if (items.length) items.push({ kind: 'link', key: `l${i}a`, color: tacticColor(st.tactic), step: i, state })
                items.push({ kind: 'node', key: `n${i}a`, type: st.from.type, name: st.from.name, step: i,
                    state: state === 'todo' ? 'todo' : 'done',
                    ...(items.length === 0 ? { caption: `Entry · ${nodeStyle(st.from.type).label}`, icon: <LogIn size={iconSize} /> } : {}) })
            }
            items.push({ kind: 'link', key: `l${i}`, color: crimsonize(EDGE_PALETTE[st.edge_type ?? '']), label: st.edge_type, step: i, state })
            items.push({ kind: 'node', key: `n${i}`, type: st.to.type, name: st.to.name, step: i, state })
        } else if (st.kind === 'impact') {
            const name = st.to?.name ?? st.from.name
            const type = st.to?.type ?? st.from.type ?? 'Unknown'
            const objective = { type, name, step: i, state, objective: true,
                caption: `Objective · ${nodeStyle(type).label}`, icon: <Flag size={iconSize} /> }
            const prev = last()
            if (prev && prev.name === name) Object.assign(prev, objective)
            else {
                if (items.length) items.push({ kind: 'link', key: `l${i}`, color: CRIMSON, step: i, state })
                items.push({ kind: 'node', key: `n${i}`, ...objective })
            }
        } else {
            if (last()?.name === st.from.name) return
            if (items.length) items.push({ kind: 'link', key: `l${i}`, color: tacticColor(st.tactic), step: i, state })
            items.push({ kind: 'node', key: `n${i}`, type: st.from.type || 'Unknown', name: st.from.name, step: i, state,
                caption: i === 0 ? `Entry · ${nodeStyle(st.from.type).label}` : `Stage ${st.number}`,
                icon: i === 0 ? <LogIn size={iconSize} /> : <Crosshair size={iconSize} /> })
        }
    })

    return (
        <div className={clsx('flex items-center', compact ? 'flex-nowrap' : 'flex-wrap gap-y-4')}>
            {items.map((it, k) => {
                const delay = compact ? 0 : k * 70
                return it.kind === 'node' ? (
                    <ChainNode key={it.key} type={it.type} name={it.name} caption={it.caption} icon={it.icon}
                        objective={it.objective} state={it.state} compact={compact} delay={delay} onClick={() => onSelect(it.step)} />
                ) : (
                    <Connector key={it.key} color={it.color} label={it.label} dim={it.state === 'todo'} compact={compact}
                        delay={delay} live={it.state !== 'todo'} onClick={() => onSelect(it.step)} />
                )
            })}
        </div>
    )
}

/* ── Expanded step body ─────────────────────────────────────────────────── */
function StepDetail({ step, steps, active, onSelect }: {
    step: WalkthroughStep; steps: WalkthroughStep[]; active: number; onSelect: (i: number) => void
}) {
    const vc = visColor(step.visibility)
    return (
        <div className="a04-slide-in mt-4 pt-4 border-t border-bg-border">
            {/* Where this step sits in the whole chain */}
            <div className="mb-4 overflow-x-auto pt-4 pb-1">
                <ChainStrip steps={steps} active={active} onSelect={onSelect} compact />
            </div>

            <p className="text-[14px] text-ink-subtle leading-relaxed mb-4">{step.summary}</p>

            <div className="grid md:grid-cols-2 gap-3 mb-3 lh-stagger">
                <div className="rounded-lg border border-bg-border bg-bg-raised/60 p-4">
                    <SectionLabel icon={<Crosshair size={12} />} color="#FF6B79">Attacker gains</SectionLabel>
                    <p className="text-[13px] text-ink-subtle leading-relaxed">{step.gains}</p>
                </div>
                <div className="rounded-lg border border-bg-border bg-bg-raised/60 p-4">
                    <SectionLabel icon={<Lightbulb size={12} />} color={AMBER}>Why it works</SectionLabel>
                    <p className="text-[13px] text-ink-subtle leading-relaxed">{step.why}</p>
                </div>
            </div>

            {step.prerequisites.length > 0 && (
                <div className="rounded-lg border border-bg-border bg-bg-raised/60 p-4 mb-3">
                    <SectionLabel icon={<KeyRound size={12} />}>Prerequisites</SectionLabel>
                    <ul className="space-y-1.5">
                        {step.prerequisites.map((p, i) => (
                            <li key={i} className="flex gap-2.5 text-[13px] text-ink-subtle leading-relaxed">
                                <span className="mt-[8px] h-1 w-1 rounded-full bg-ink-faint flex-shrink-0" />{p}
                            </li>
                        ))}
                    </ul>
                </div>
            )}

            <div className="rounded-lg border p-4 mb-3" style={{ borderColor: `${vc}40`, background: `${vc}08` }}>
                <div className="flex items-center justify-between gap-3 mb-3">
                    <SectionLabel icon={<Eye size={12} />}>What defenders would see</SectionLabel>
                    <span className="inline-flex items-center gap-1.5 rounded-md border px-2 py-[3px] text-[11px] font-semibold -mt-2"
                        style={{ color: vc, borderColor: `${vc}55`, background: `${vc}14` }}>
                        <span className="h-1.5 w-1.5 rounded-full" style={{ background: vc }} />
                        {step.visibility === 'high' ? 'Well visible' : step.visibility === 'medium' ? 'Partly visible' : 'Hard to see'}
                    </span>
                </div>
                {step.detection.events.length > 0 ? (
                    <div className="rounded-md border border-bg-border overflow-hidden mb-3">
                        {step.detection.events.map((ev, i) => (
                            <div key={i} className={clsx('grid grid-cols-[88px_minmax(0,1fr)_auto] items-center gap-3 px-3 py-2 bg-bg-base/60',
                                i > 0 && 'border-t border-bg-line')}>
                                <span className="font-mono text-[12px] font-semibold text-ink">{ev.id}</span>
                                <span className="text-[12.5px] text-ink-subtle truncate" title={ev.name}>{ev.name}</span>
                                <span className="font-mono text-[11px] text-ink-faint whitespace-nowrap">{ev.source}</span>
                            </div>
                        ))}
                    </div>
                ) : (
                    <p className="text-[12.5px] text-ink-muted mb-2">No specific log event is generated by this step.</p>
                )}
                {step.detection.notes && (
                    <p className="text-[12px] text-ink-muted leading-relaxed">{step.detection.notes}</p>
                )}
                {step.detection.has_sigma && (
                    <p className="flex items-center gap-1.5 text-[12px] mt-2 font-medium" style={{ color: OK }}>
                        <CheckCircle2 size={13} /> A detection rule for this step is included in the exported Sigma file.
                    </p>
                )}
            </div>

            {(step.evidence || step.verify) && (
                <div className="mb-3">
                    <EvidenceBox evidence={step.evidence} verify={step.verify} title="Evidence for this step" />
                </div>
            )}

            {step.mitre.length > 0 && (
                <div className="flex flex-wrap items-center gap-1.5 mb-3 px-1">
                    <span className="font-mono text-[11px] font-semibold uppercase tracking-[0.16em] text-ink-muted mr-1.5">MITRE ATT&amp;CK</span>
                    {step.mitre.map(id => (
                        <MitreChip key={id} id={id} href={`https://attack.mitre.org/techniques/${id.replace('.', '/')}/`} />
                    ))}
                </div>
            )}

            <div className="rounded-lg border p-4" style={{ borderColor: 'rgba(84,217,140,0.32)', background: 'rgba(84,217,140,0.06)' }}>
                <SectionLabel icon={<Wrench size={12} />} color={OK}>How to fix this step</SectionLabel>
                <p className="text-[13px] text-ink-subtle leading-relaxed">{step.fix.text}</p>
                {step.fix.item_id && !step.fix.by_design && (
                    <div className="flex flex-wrap items-center gap-2 mt-3">
                        {step.fix.item_label && (
                            <span className="text-[11.5px] font-mono text-ink-muted">{step.fix.item_label}</span>
                        )}
                        <Link
                            href={`/dashboard/simulator?fix=${encodeURIComponent(step.fix.item_id)}`}
                            className="ml-auto inline-flex items-center gap-1.5 rounded-md border px-3 py-1.5 text-[12px] font-semibold transition-colors hover:brightness-125"
                            style={{ color: OK, borderColor: 'rgba(84,217,140,0.4)', background: 'rgba(84,217,140,0.10)' }}
                        >
                            <FlaskConical size={13} /> Simulate this fix
                        </Link>
                    </div>
                )}
                {step.fix.by_design && (
                    <p className="text-[12px] text-ink-muted mt-2">
                        This privilege is built into Active Directory by design - fix the access that leads here instead.
                    </p>
                )}
            </div>
        </div>
    )
}

/* ── Main component ─────────────────────────────────────────────────────── */
/**
 * One view for an attack path: the animated replay (where the attacker is and when),
 * the numbered stepper, the full step-by-step detail and the live defender log, all
 * driven by the same step and play controls.
 */
export default function PathWalkthrough({ pathIndex, lookups, severity }: {
    pathIndex: number; edges?: PathEdge[]; lookups?: Lookups; severity?: string
}) {
    const [data, setData] = useState<Walkthrough | null>(null)
    const [loading, setLoading] = useState(true)
    const [error, setError] = useState<string | null>(null)
    const [active, setActive] = useState(0)
    const [playing, setPlaying] = useState(false)
    const [finished, setFinished] = useState(false)
    const [speed, setSpeed] = useState(1)
    const [exporting, setExporting] = useState(false)
    const [exportError, setExportError] = useState<string | null>(null)
    const cardRefs = useRef<(HTMLDivElement | null)[]>([])
    const userMoved = useRef(false)

    useEffect(() => {
        let cancelled = false
        setLoading(true); setError(null); setActive(0); setPlaying(false); setFinished(false); setExportError(null)
        userMoved.current = false
        getWalkthrough(pathIndex)
            .then(d => { if (!cancelled) { setData(d); setLoading(false); setPlaying(true) } })
            .catch(e => {
                if (!cancelled) {
                    setError(e instanceof Error ? e.message : 'Failed to load walkthrough')
                    setLoading(false)
                }
            })
        return () => { cancelled = true }
    }, [pathIndex])

    const steps = useMemo(() => data?.steps ?? [], [data])
    const total = steps.length
    const reduced = usePrefersReducedMotion()
    const { p, t } = useReplayClock({
        active, total, playing, speed, reduced, autoAdvance: true,
        onAdvance: () => setActive(a => Math.min(total - 1, a + 1)),
        onFinish: () => { setPlaying(false); setFinished(true) },
    })
    const clock = useMemo(() => buildClock(steps), [steps])

    /** A step chosen by the user pauses the replay and brings its card into view. */
    const go = useCallback((i: number) => {
        userMoved.current = true
        setPlaying(false); setFinished(false)
        setActive(Math.max(0, Math.min(total - 1, i)))
    }, [total])
    const restart = () => { userMoved.current = false; setActive(0); setFinished(false); setPlaying(true) }
    const togglePlay = () => {
        if (finished || (!playing && active >= total - 1)) return restart()
        userMoved.current = false
        setPlaying(v => !v)
    }

    // Arrow-key navigation.
    useEffect(() => {
        const handler = (e: KeyboardEvent) => {
            const el = e.target as HTMLElement | null
            if (el && ['INPUT', 'SELECT', 'TEXTAREA'].includes(el.tagName)) return
            if (e.key === 'ArrowRight') go(active + 1)
            if (e.key === 'ArrowLeft') go(active - 1)
        }
        window.addEventListener('keydown', handler)
        return () => window.removeEventListener('keydown', handler)
    }, [active, go])

    // Keep the active card in view when the user picks a step (not while the replay plays,
    // so the page doesn't jump away from the animation).
    useEffect(() => {
        if (!userMoved.current) return
        cardRefs.current[active]?.scrollIntoView({ behavior: reduced ? 'auto' : 'smooth', block: 'nearest' })
    }, [active, reduced])

    const step = steps[active]
    const exportRules = async () => {
        setExporting(true); setExportError(null)
        try { await downloadSigma(pathIndex) }
        catch (e) { setExportError(e instanceof Error ? e.message : 'Export failed') }
        finally { setExporting(false) }
    }

    if (loading) {
        return (
            <div className="space-y-4">
                <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
                    {[0, 1, 2, 3].map(i => <div key={i} className="lh-panel lh-shimmer h-[132px]" />)}
                </div>
                <div className="lh-panel lh-shimmer h-[380px]" />
                <div className="lh-panel lh-shimmer h-48" />
                <p className="flex items-center gap-2 px-1 text-[12px] text-ink-muted">
                    <span className="h-1.5 w-1.5 rounded-full bg-accent animate-pulse" /> Reconstructing the attack step by step…
                </p>
            </div>
        )
    }
    if (error || !data) {
        return (
            <div className="lh-panel p-5 flex items-start gap-3 border-accent-border">
                <Info size={16} className="text-accent mt-0.5 flex-shrink-0" />
                <div>
                    <p className="text-[13.5px] font-semibold text-ink">Could not build the walkthrough</p>
                    <p className="text-[12.5px] text-ink-muted mt-1">{error ?? 'unknown error'}</p>
                </div>
            </div>
        )
    }
    if (!total) return null

    const s = data.summary
    const visC = s.visibility_pct >= 70 ? OK : s.visibility_pct >= 40 ? AMBER : CRIMSON
    const progressPct = total > 1 ? (active / (total - 1)) * 100 : 100
    const visibleSteps = steps.filter(x => x.visibility !== 'low').length

    return (
        <div className="space-y-4">
            <A04Styles />

            {/* Summary strip */}
            <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
                <Tile icon={<ListOrdered size={12} />} label="Steps" delay={0}
                    sub={<><span className="text-ink font-semibold">{s.fixable_steps}</span> fixable in the simulator</>}>
                    <AnimatedNumber value={s.steps} className="text-ink" />
                </Tile>
                <Tile icon={<Gauge size={12} />} label="Ease for attacker" delay={60}
                    footer={<SegMeter value={6 - Math.round(s.avg_difficulty)} color={easeColor(s.ease)} delay={300} />}
                    sub={<>Average difficulty <span className="font-mono text-ink">{s.avg_difficulty}</span> / 5</>}>
                    <span style={{ color: easeColor(s.ease) }}>{s.ease}</span>
                </Tile>
                <Tile icon={<Activity size={12} />} label="Noise level" delay={120}
                    footer={<SegMeter value={s.max_noise} color={dangerColor(s.max_noise)} delay={360} />}
                    sub="Loudest single step in the path">
                    <span style={{ color: dangerColor(s.max_noise) }}>{s.noise_label}</span>
                </Tile>
                <Tile icon={<Eye size={12} />} label="Log visibility" delay={180}
                    footer={<GrowBar pct={s.visibility_pct} color={visC} delay={420} />}
                    sub={<><span className="font-mono text-ink">{s.visibility_pct}%</span> of steps leave useful events</>}>
                    <AnimatedNumber value={s.visible_steps} style={{ color: visC }} />
                    <span className="text-[20px] text-ink-faint font-semibold"> / {s.steps}</span>
                </Tile>
            </div>

            {/* Replay: stage + controls + numbered stepper + clock timeline */}
            <section className="lh-panel animate-lh-rise p-4 sm:p-6" style={{ animationDelay: '220ms' }}>
                <header className="flex flex-wrap items-center gap-x-3 gap-y-2 mb-4">
                    <h3 className="lh-label">Attack replay</h3>
                    <span className="font-mono text-[12px] text-ink-muted">
                        Step <span className="text-ink font-semibold">{active + 1}</span> of {total}
                    </span>
                    <span className="hidden md:inline text-[12px] text-ink-faint">Watch it play, or click any object or step to jump to it.</span>
                    <div className="ml-auto flex flex-wrap items-center gap-1.5">
                        <div className="flex items-center rounded-md border border-bg-border bg-bg-base p-0.5">
                            <button className="inline-flex h-8 w-8 items-center justify-center rounded-[7px] text-ink-muted transition-colors hover:bg-bg-raised hover:text-ink disabled:opacity-30 disabled:hover:bg-transparent"
                                onClick={() => go(active - 1)} disabled={active === 0} aria-label="Previous step">
                                <ChevronLeft size={15} />
                            </button>
                            <button
                                className={clsx('inline-flex h-8 items-center gap-1.5 rounded-[7px] px-3 text-[12.5px] font-semibold transition-colors',
                                    playing ? 'bg-accent text-white' : 'bg-accent-muted text-accent hover:bg-accent hover:text-white')}
                                onClick={togglePlay}>
                                {playing ? <><Pause size={13} /> Pause</> : finished ? <><RotateCcw size={13} /> Replay</> : <><Play size={13} /> Play</>}
                            </button>
                            <button className="inline-flex h-8 w-8 items-center justify-center rounded-[7px] text-ink-muted transition-colors hover:bg-bg-raised hover:text-ink disabled:opacity-30 disabled:hover:bg-transparent"
                                onClick={() => go(active + 1)} disabled={active >= total - 1} aria-label="Next step">
                                <ChevronRight size={15} />
                            </button>
                        </div>
                        <button onClick={() => setSpeed(v => (v === 1 ? 2 : v === 2 ? 0.5 : 1))} title="Playback speed"
                            className="h-9 min-w-[52px] rounded-md border border-bg-border bg-bg-raised px-2.5 font-mono text-[12px] font-semibold text-ink-subtle hover:text-ink hover:border-accent-border">
                            {speed}×
                        </button>
                        <button onClick={restart} title="Restart" aria-label="Restart replay"
                            className="inline-flex h-9 w-9 items-center justify-center rounded-md border border-bg-border bg-bg-raised text-ink-muted hover:text-ink hover:border-accent-border">
                            <RotateCcw size={14} />
                        </button>
                        <button className="inline-flex h-9 items-center gap-1.5 rounded-md border border-bg-border bg-bg-raised px-3 text-[12.5px] font-medium text-ink-subtle transition-colors hover:border-accent-border hover:text-ink disabled:opacity-50"
                            onClick={exportRules} disabled={exporting} title="Download Sigma-style detection rules for this path">
                            <Download size={13} /> <span className="hidden sm:inline">{exporting ? 'Exporting…' : 'Detection rules'}</span>
                        </button>
                    </div>
                </header>
                {exportError && <p className="text-[12px] -mt-2 mb-3 text-accent">{exportError}</p>}

                <div className="relative">
                    <AttackStage steps={steps} active={active} p={p} t={t} lookups={lookups} finished={finished} onSelectStep={go} />
                    {finished && (
                        <div className="absolute inset-0 flex items-center justify-center bg-[#070709]/55 backdrop-blur-[2px] animate-lh-fade">
                            <div className="lh-panel a04-node-in max-w-md m-3 p-4 sm:p-6 text-center" style={{ borderColor: `${CRIMSON}66`, boxShadow: `0 20px 60px -20px ${CRIMSON}88` }}>
                                <Skull size={26} className="mx-auto" style={{ color: CRIMSON }} />
                                <p className="mt-3 font-display text-[19px] font-semibold text-ink">
                                    {data.target} {severity === 'Critical' ? 'is compromised' : 'is reached'}
                                </p>
                                <p className="mt-2 text-[13px] text-ink-muted leading-relaxed">
                                    Starting from <span className="font-mono text-ink">{data.source}</span>, an attacker needs about{' '}
                                    <b className="text-ink">{fmtDuration(clock.total)}</b> and <b className="text-ink">{total} step{total !== 1 ? 's' : ''}</b>.{' '}
                                    {visibleSteps === 0 ? 'None of the steps' : `${visibleSteps} of ${total} steps`} would show up clearly in your logs.
                                </p>
                                <div className="mt-4 flex flex-wrap justify-center gap-2">
                                    <button onClick={restart} className="inline-flex h-9 items-center gap-1.5 rounded-md bg-accent px-4 text-[12.5px] font-semibold text-white hover:brightness-110">
                                        <RotateCcw size={13} /> Watch again
                                    </button>
                                    <button onClick={() => { setFinished(false); go(0) }} className="inline-flex h-9 items-center gap-1.5 rounded-md border border-bg-border bg-bg-raised px-4 text-[12.5px] font-semibold text-ink-subtle hover:text-ink">
                                        <ListOrdered size={13} /> Go through the steps
                                    </button>
                                </div>
                            </div>
                        </div>
                    )}
                </div>

                {/* Numbered stepper: what each step is */}
                <div className="mt-5 overflow-x-auto -mx-1 pb-1">
                <div className="relative px-1" style={{ minWidth: Math.max(total, 1) * 92 }}>
                    <div className="absolute top-[17px] h-[2px] rounded-full bg-bg-border"
                        style={{ left: `calc(${50 / Math.max(total, 1)}% )`, right: `calc(${50 / Math.max(total, 1)}% )` }}>
                        <div className="h-full rounded-full transition-[width] duration-700 ease-[cubic-bezier(.2,.8,.2,1)]"
                            style={{ width: `${progressPct}%`, background: `linear-gradient(90deg, ${CRIMSON}66, ${CRIMSON})`, boxShadow: `0 0 10px ${CRIMSON}88` }} />
                    </div>
                    <ol className="relative grid" style={{ gridTemplateColumns: `repeat(${Math.max(total, 1)}, minmax(0, 1fr))` }}>
                        {steps.map((st, i) => {
                            const isActive = i === active
                            const done = i < active
                            return (
                                <li key={st.index} className="flex flex-col items-center text-center px-1 min-w-0">
                                    <button
                                        onClick={() => go(i)}
                                        className={clsx('relative flex h-9 w-9 items-center justify-center rounded-full border-2 font-mono text-[13px] font-bold transition-all duration-300',
                                            isActive ? 'border-accent bg-accent text-white scale-110 shadow-glow'
                                                : done ? 'border-accent bg-accent-deep text-accent'
                                                    : 'border-bg-border bg-bg-base text-ink-muted hover:border-[#3A3A44] hover:text-ink')}
                                        aria-label={`Step ${st.number}: ${st.title}`}
                                        aria-current={isActive ? 'step' : undefined}
                                    >
                                        {isActive && <span className="absolute inset-0 rounded-full animate-lh-ping" style={{ background: `${CRIMSON}55` }} />}
                                        <span className="relative">{done ? <CheckCircle2 size={15} /> : st.number}</span>
                                    </button>
                                    <span className={clsx('mt-2.5 text-[11.5px] leading-snug line-clamp-2 transition-colors',
                                        isActive ? 'text-ink font-semibold' : done ? 'text-ink-subtle' : 'text-ink-faint')} title={st.title}>
                                        {st.title}
                                    </span>
                                    <span className="mt-1 font-mono text-[11px] uppercase tracking-[0.1em] truncate max-w-full" style={{ color: tacticColor(st.tactic) }}>
                                        {st.tactic}
                                    </span>
                                </li>
                            )
                        })}
                    </ol>
                </div>
                </div>

                {/* When each step happens */}
                <div className="mt-4">
                    <ReplayTimeline steps={steps} active={active} p={p} onSelectStep={go} />
                </div>

                <p className="text-[13px] text-ink-muted mt-5 pt-4 border-t border-bg-line leading-relaxed">
                    <span className="font-mono font-semibold" style={{ color: nodeStyle(steps[0]?.from.type).fg }}>{data.source}</span>
                    {' '}compromises{' '}
                    <span className="font-mono font-semibold" style={{ color: '#FF6B79' }}>{data.target}</span>
                    {' '}in <span className="text-ink font-semibold">{s.steps} step{s.steps !== 1 ? 's' : ''}</span>
                    <span className="text-ink-faint"> · </span>about <span className="text-ink font-semibold">{fmtDuration(clock.total)}</span>
                    <span className="text-ink-faint"> · </span>ease for the attacker: <span className="font-semibold" style={{ color: easeColor(s.ease) }}>{s.ease}</span>
                    <span className="text-ink-faint"> · </span>noisiest step: <span className="font-semibold" style={{ color: dangerColor(s.max_noise) }}>{s.noise_label}</span>
                </p>
            </section>

            {/* Step cards + live defender log */}
            <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_380px]">
                <div className="space-y-2.5">
                    {steps.map((st, i) => {
                        const c = tacticColor(st.tactic)
                        const isActive = i === active
                        const done = i < active
                        return (
                            <div key={st.index} ref={el => { cardRefs.current[i] = el }}
                                className={clsx('relative rounded-xl border transition-all duration-300 animate-lh-rise',
                                    isActive ? 'border-accent-border bg-bg-card shadow-glow p-4 sm:p-5' : 'border-bg-border bg-bg-card hover:border-[#2A2A33] hover:bg-bg-raised px-4 sm:px-5 py-3.5')}
                                style={{ animationDelay: `${320 + Math.min(i, 10) * 50}ms` }}>
                                {isActive && <span className="absolute left-0 top-4 bottom-4 w-[3px] rounded-r-full bg-accent" />}
                                <button className="w-full text-left flex items-start gap-3 sm:gap-4" onClick={() => go(i)} aria-expanded={isActive}>
                                    <span className={clsx('mt-0.5 flex h-8 w-8 flex-shrink-0 items-center justify-center rounded-lg border font-mono text-[13px] font-bold transition-colors',
                                        isActive ? 'border-accent bg-accent text-white' : done ? 'border-accent-border bg-accent-deep text-accent' : 'border-bg-border bg-bg-base text-ink-muted')}>
                                        {String(st.number).padStart(2, '0')}
                                    </span>
                                    <div className="min-w-0 flex-1">
                                        <div className="flex items-center gap-1.5 flex-wrap mb-1.5">
                                            <Pill label="Tactic" value={st.tactic} color={c} />
                                            <Pill label="Difficulty" value={st.difficulty.label} color={dangerColor(st.difficulty.score)} />
                                            <Pill label="Noise" value={st.noise.label} color={dangerColor(st.noise.score)} />
                                            <span className="inline-flex items-center gap-1 font-mono text-[11px] text-ink-faint" title="When this step happens and roughly how long it takes">
                                                <Clock size={11} />{fmtClock(clock.start[i])} · ≈{fmtDuration(stepMinutes(st))}
                                            </span>
                                        </div>
                                        <p className={clsx('font-semibold text-ink', isActive ? 'font-display text-[17px]' : 'text-[14px]')}>{st.title}</p>
                                        {!isActive && (
                                            <p className="text-[12.5px] text-ink-muted mt-0.5 line-clamp-1">{st.summary}</p>
                                        )}
                                    </div>
                                    <ChevronRight size={15}
                                        className={clsx('mt-2 text-ink-faint transition-transform duration-300 flex-shrink-0', isActive && 'rotate-90 text-accent')} />
                                </button>
                                {isActive && <StepDetail key={`d${i}`} step={st} steps={steps} active={active} onSelect={go} />}
                            </div>
                        )
                    })}
                </div>

                <div className="xl:sticky xl:top-0 self-start flex flex-col gap-3">
                    {step && (
                        <div key={active} className="a04-slide-in rounded-lg border border-accent-border bg-accent-deep px-3 py-2.5">
                            <p className="font-mono text-[11px] uppercase tracking-[0.14em] text-accent">
                                Step {step.number} of {total} · {fmtClock(clock.start[active])}
                            </p>
                            <p className="text-[13px] font-semibold text-ink mt-0.5 truncate">{step.title}</p>
                        </div>
                    )}
                    <DefenderLog steps={steps} active={active} p={p} />
                    <p className="hidden xl:flex items-start gap-2 text-[12px] text-ink-muted leading-relaxed px-1">
                        <Keyboard size={13} className="mt-0.5 flex-shrink-0 text-ink-faint" />
                        <span>Use <kbd className="font-mono text-[11px] text-ink rounded border border-bg-border bg-bg-raised px-1">←</kbd> / <kbd className="font-mono text-[11px] text-ink rounded border border-bg-border bg-bg-raised px-1">→</kbd> to move through the attack.</span>
                    </p>
                </div>
            </div>

            <p className="flex items-start gap-2 text-[12px] text-ink-faint px-1 leading-relaxed">
                <Info size={13} className="mt-0.5 flex-shrink-0" />
                <span>
                    Difficulty, noise, visibility and timings are documented heuristics, not measurements. Log events assume the
                    matching Windows audit policies are enabled. Crimson favours the attacker, green favours the defender.
                </span>
            </p>
        </div>
    )
}
