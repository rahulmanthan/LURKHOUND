'use client'
// Attack simulator: for every common AD attack technique, whether this environment is exposed, how the attack
// unfolds stage by stage, the (simulated) log records each stage leaves, the Sigma rule that catches it and the fix.
import { useEffect, useMemo, useRef, useState } from 'react'
import clsx from 'clsx'
import {
    ShieldAlert, ShieldCheck, ShieldQuestion, Play, Pause, RotateCcw, SkipForward, Copy, Check, ScrollText,
    Radar, Wrench, Info, ArrowRight, Crosshair, Eye, FlaskConical,
} from 'lucide-react'
import { getAttackSimulation } from '@/lib/api'
import type { AttackSimulation, AttackTechnique, SimulatedEvent, ConsoleStage } from '@/types'
import { SeverityBadge } from '@/components/ui/motion'
import { KeyStat, ShimmerBlock } from '@/components/simulator/SimKit'
import { usePrefersReducedMotion } from '@/components/attack-replay/AttackReplay'

const CRIMSON = '#FF4D5E', AMBER = '#F5B941', OK = '#54D98C'
const VERDICT = {
    exposed: { label: 'Exposed', color: CRIMSON, icon: ShieldAlert },
    unknown: { label: 'Not enough data', color: AMBER, icon: ShieldQuestion },
    not_exposed: { label: 'Not exposed', color: OK, icon: ShieldCheck },
} as const
type Verdict = keyof typeof VERDICT
const STAGE_MS = 3600
/** The workstation the simulated events name as the attacker's machine. */
const hostOf = (t: AttackTechnique) => {
    for (const ev of t.telemetry) {
        for (const v of Object.values(ev.fields)) {
            const m = /<([A-Za-z0-9][A-Za-z0-9-]*)>/.exec(v)
            if (m) return m[1]
        }
    }
    return 'workstation'
}

function VerdictBadge({ v, size = 'md' }: { v: Verdict; size?: 'sm' | 'md' }) {
    const m = VERDICT[v]
    return (
        <span className={clsx('inline-flex items-center gap-1.5 rounded-md border font-semibold whitespace-nowrap',
            size === 'sm' ? 'px-1.5 py-px text-[11px]' : 'px-2 py-[3px] text-[12px]')}
            style={{ color: m.color, borderColor: `${m.color}55`, background: `${m.color}14` }}>
            <m.icon size={size === 'sm' ? 11 : 13} />{m.label}
        </span>
    )
}

function CopyBtn({ text }: { text: string }) {
    const [done, setDone] = useState(false)
    return (
        <button type="button" onClick={() => { navigator.clipboard?.writeText(text); setDone(true); setTimeout(() => setDone(false), 1600) }}
            className="flex items-center gap-1.5 rounded px-2 py-0.5 text-[12px] text-ink-muted hover:bg-bg-border/60 hover:text-ink">
            {done ? <Check size={12} className="text-ok" /> : <Copy size={12} />}{done ? 'Copied' : 'Copy'}
        </button>
    )
}

/** One simulated Windows event, styled like an event-viewer record. */
function EventRecord({ ev, live }: { ev: SimulatedEvent; live: boolean }) {
    return (
        <div className={clsx('overflow-hidden rounded-lg border bg-bg-base transition-all duration-500',
            live ? 'border-accent-border shadow-glow a04-slide-in' : 'border-bg-border')}>
            <div className="flex flex-wrap items-center gap-x-3 gap-y-1 border-b border-bg-border bg-bg-raised px-3 py-2">
                <span className="rounded border border-accent-border bg-accent-muted px-1.5 font-mono text-[12px] font-bold text-accent">{ev.event_id}</span>
                <span className="text-[13px] font-semibold text-ink">{ev.title}</span>
                <span className="ml-auto font-mono text-[11px] text-ink-faint">{ev.channel}</span>
            </div>
            <dl className="divide-y divide-bg-line px-3">
                {Object.entries(ev.fields).map(([k, v]) => (
                    <div key={k} className="grid grid-cols-[minmax(110px,34%)_minmax(0,1fr)] gap-3 py-1.5">
                        <dt className="font-mono text-[12px] text-ink-faint">{k}</dt>
                        <dd className="font-mono text-[12px] text-ink-subtle break-all">{v}</dd>
                    </div>
                ))}
            </dl>
            <p className="flex items-start gap-1.5 border-t border-bg-border bg-bg-raised/50 px-3 py-2 text-[12px] leading-relaxed text-ink-muted">
                <Eye size={12} className="mt-0.5 flex-shrink-0 text-ink-faint" />
                <span><span className="text-ink-subtle">Logged only if:</span> {ev.logged_if}</span>
            </p>
        </div>
    )
}

/** Illustrative attacker console: plain-language actions and masked output built from the scan. */
function AttackConsole({ console: stages, upTo, host, reduced }: { console: ConsoleStage[]; upTo: number; host: string; reduced: boolean }) {
    const shown = stages.filter(s => s.stage <= upTo)
    const lines = shown.flatMap(s => s.lines.map((l, i) => ({ ...l, key: `${s.stage}-${i}`, live: s.stage === upTo })))
    const liveCount = lines.filter(l => l.live).length
    const [typed, setTyped] = useState(reduced ? liveCount : 0)
    const bodyRef = useRef<HTMLDivElement>(null)
    useEffect(() => { setTyped(reduced ? liveCount : 0) }, [upTo, liveCount, reduced])
    useEffect(() => {
        if (typed >= liveCount) return
        const id = setTimeout(() => setTyped(n => n + 1), 380)
        return () => clearTimeout(id)
    }, [typed, liveCount])
    useEffect(() => { bodyRef.current?.scrollTo({ top: bodyRef.current.scrollHeight, behavior: reduced ? 'auto' : 'smooth' }) }, [typed, upTo, reduced])
    let liveSeen = 0
    return (
        <div className="mt-5 overflow-hidden rounded-lg border border-bg-border bg-[#050507]">
            <div className="flex items-center gap-2 border-b border-bg-border bg-bg-raised px-3 py-2">
                <span className="flex gap-1.5">{['#FF5F57', '#FEBC2E', '#28C840'].map(c => <span key={c} className="h-2.5 w-2.5 rounded-full opacity-70" style={{ background: c }} />)}</span>
                <span className="ml-2 font-mono text-[12px] text-ink-muted">attacker@{host.toLowerCase()}</span>
                <span className="ml-auto rounded border border-amber-border bg-amber-muted px-1.5 font-mono text-[11px] text-amber">illustrative</span>
            </div>
            <div ref={bodyRef} className="max-h-[360px] overflow-auto p-4 font-mono text-[12.5px] leading-[1.75]">
                {lines.length === 0 && <p className="text-ink-faint">(nothing yet)</p>}
                {lines.map(l => {
                    if (l.live) { liveSeen += 1; if (liveSeen > typed) return null }
                    return (
                        <div key={l.key} className={clsx(l.kind === 'out' ? 'whitespace-pre' : 'whitespace-pre-wrap', l.live && 'animate-lh-fade')}>
                            {l.kind === 'cmd' && <span className="text-accent"><span className="text-ok">$ </span>{l.text}</span>}
                            {l.kind === 'out' && <span className="text-ink-subtle">{l.text}</span>}
                            {l.kind === 'sim' && <span className="text-amber"><span className="mr-1.5 rounded bg-amber-muted px-1 text-[11px]">simulated</span>{l.text}</span>}
                        </div>
                    )
                })}
                {typed < liveCount && <span className="inline-block h-3.5 w-2 animate-pulse bg-ink-subtle align-middle" />}
            </div>
            <p className="border-t border-bg-border px-3 py-2 text-[12px] leading-relaxed text-ink-faint">
                Actions are described in plain words, not tool commands. Output uses this scan's real accounts and settings; secrets are masked and outcomes LurkHound cannot know are marked simulated.
            </p>
        </div>
    )
}

function TechniqueDetail({ t, onTryFixes }: { t: AttackTechnique; onTryFixes: () => void }) {
    const reduced = usePrefersReducedMotion()
    const total = t.stages.length
    const [stage, setStage] = useState(reduced ? total - 1 : 0)
    const [playing, setPlaying] = useState(!reduced)
    const logRef = useRef<HTMLDivElement>(null)

    useEffect(() => { setStage(reduced ? total - 1 : 0); setPlaying(!reduced) }, [t.id, reduced, total])
    useEffect(() => {
        if (!playing) return
        if (stage >= total - 1) { setPlaying(false); return }
        const id = setTimeout(() => setStage(s => s + 1), STAGE_MS)
        return () => clearTimeout(id)
    }, [playing, stage, total])

    const events = t.telemetry.filter(e => e.stage <= stage + 1)
    const m = VERDICT[t.verdict as Verdict]

    return (
        <div key={t.id} className="space-y-4 animate-lh-fade">
            {/* Header + verdict */}
            <section className="lh-panel relative overflow-hidden p-5 sm:p-6">
                <div className="pointer-events-none absolute inset-x-0 top-0 h-px" style={{ background: `linear-gradient(90deg, transparent, ${m.color}AA, transparent)` }} />
                <div className="flex flex-wrap items-center gap-2 mb-2">
                    <VerdictBadge v={t.verdict as Verdict} />
                    <span className="text-[12px] text-ink-muted">{t.tactic}</span>
                    {t.mitre.map(id => (
                        <a key={id} href={`https://attack.mitre.org/techniques/${id.replace('.', '/')}/`} target="_blank" rel="noreferrer"
                            className="rounded border border-accent-border bg-accent-muted px-1.5 font-mono text-[11px] text-accent hover:brightness-125">{id}</a>
                    ))}
                </div>
                <h2 className="font-display text-[22px] font-semibold tracking-tight text-ink">{t.name}</h2>
                <p className="mt-1.5 text-[14px] leading-relaxed text-ink-subtle max-w-3xl">{t.summary}</p>

                <div className="mt-4 rounded-lg border p-4" style={{ borderColor: `${m.color}40`, background: `${m.color}0A` }}>
                    <p className="text-[13.5px] font-semibold" style={{ color: m.color }}>In this environment</p>
                    <p className="mt-1 text-[13.5px] leading-relaxed text-ink-subtle">{t.verdict_reason}</p>
                    {t.targets.length > 0 && (
                        <div className="mt-3 flex flex-wrap gap-1.5">
                            {t.targets.slice(0, 12).map(x => (
                                <span key={x} className="rounded-md border border-bg-border bg-bg-base px-2 py-0.5 font-mono text-[12px] text-ink-subtle">{x}</span>
                            ))}
                            {t.targets.length > 12 && <span className="text-[12px] text-ink-faint self-center">+{t.targets.length - 12} more</span>}
                        </div>
                    )}
                    {t.notes.map(n => (
                        <p key={n} className="mt-2 flex items-start gap-1.5 text-[12.5px] text-amber"><Info size={13} className="mt-0.5 flex-shrink-0" />{n}</p>
                    ))}
                    {t.related_findings.length > 0 && (
                        <div className="mt-3 border-t border-bg-line pt-3">
                            <p className="lh-label mb-2">Because of these findings</p>
                            <ul className="space-y-1.5">
                                {t.related_findings.map(f => (
                                    <li key={f.id} className="flex items-center gap-2 text-[13px] text-ink-subtle">
                                        <SeverityBadge level={f.severity} />{f.title}
                                    </li>
                                ))}
                            </ul>
                        </div>
                    )}
                </div>
            </section>

            {/* Replay: stages (attacker) beside the logs (defender) */}
            <section className="lh-panel p-5 sm:p-6">
                <header className="flex flex-wrap items-center gap-3 mb-4">
                    <h3 className="lh-label">How it unfolds</h3>
                    <span className="font-mono text-[12px] text-ink-muted">Stage <span className="text-ink font-semibold">{stage + 1}</span> of {total}</span>
                    <div className="ml-auto flex items-center rounded-md border border-bg-border bg-bg-base p-0.5">
                        <button className={clsx('inline-flex h-8 items-center gap-1.5 rounded-[7px] px-3 text-[12.5px] font-semibold transition-colors',
                            playing ? 'bg-accent text-white' : 'bg-accent-muted text-accent hover:bg-accent hover:text-white')}
                            onClick={() => { if (stage >= total - 1) setStage(0); setPlaying(p => !p) }}>
                            {playing ? <><Pause size={13} /> Pause</> : stage >= total - 1 ? <><RotateCcw size={13} /> Replay</> : <><Play size={13} /> Play</>}
                        </button>
                        <button aria-label="Next stage" disabled={stage >= total - 1}
                            className="inline-flex h-8 w-8 items-center justify-center rounded-[7px] text-ink-muted hover:bg-bg-raised hover:text-ink disabled:opacity-30"
                            onClick={() => { setPlaying(false); setStage(s => Math.min(total - 1, s + 1)) }}><SkipForward size={14} /></button>
                    </div>
                </header>

                <div className="grid gap-5 xl:grid-cols-[minmax(0,0.9fr)_minmax(0,1.1fr)]">
                    {/* Attacker side */}
                    <div>
                        <p className="lh-label mb-3 flex items-center gap-1.5 text-accent"><Crosshair size={12} /> Attacker</p>
                        <ol className="relative space-y-3">
                            {t.stages.map((s, i) => {
                                const state = i < stage ? 'done' : i === stage ? 'active' : 'todo'
                                return (
                                    <li key={i}>
                                        <button type="button" onClick={() => { setPlaying(false); setStage(i) }}
                                            className={clsx('w-full text-left rounded-lg border p-3.5 transition-all duration-300',
                                                state === 'active' ? 'border-accent-border bg-accent-deep shadow-glow'
                                                    : state === 'done' ? 'border-bg-border bg-bg-raised/60' : 'border-bg-border bg-bg-base/40 opacity-60')}>
                                            <div className="flex items-center gap-2.5">
                                                <span className={clsx('flex h-6 w-6 flex-shrink-0 items-center justify-center rounded-full border font-mono text-[12px] font-bold',
                                                    state === 'todo' ? 'border-bg-border text-ink-muted' : 'border-accent bg-accent text-white')}>{i + 1}</span>
                                                <span className="text-[14px] font-semibold text-ink">{s.title}</span>
                                            </div>
                                            {state !== 'todo' && (
                                                <div className="mt-2 pl-[34px] space-y-1.5">
                                                    <p className="text-[13px] leading-relaxed text-ink-subtle">{s.detail}</p>
                                                    <p className="text-[12.5px] text-ink-muted"><span className="text-accent">Gains:</span> {s.gain}</p>
                                                </div>
                                            )}
                                        </button>
                                    </li>
                                )
                            })}
                        </ol>
                    </div>

                    {/* Defender side */}
                    <div ref={logRef}>
                        <p className="lh-label mb-3 flex items-center gap-1.5 text-ok"><ScrollText size={12} /> What your logs show</p>
                        {events.length === 0 ? (
                            <p className="rounded-lg border border-dashed border-bg-border px-4 py-6 text-center text-[13px] text-ink-muted">
                                Nothing reaches your logs at this stage.
                            </p>
                        ) : (
                            <div className="space-y-3">
                                {events.map((ev, i) => <EventRecord key={`${ev.event_id}-${i}`} ev={ev} live={ev.stage === stage + 1} />)}
                            </div>
                        )}
                        <p className="mt-3 flex items-start gap-1.5 text-[12px] leading-relaxed text-ink-faint">
                            <Info size={12} className="mt-0.5 flex-shrink-0" />
                            Simulated records built from your account and host names to show what to look for. They are not read from your machines.
                        </p>
                    </div>
                </div>

                {(t.console ?? []).length > 0 && (
                    <AttackConsole console={t.console ?? []} upTo={stage + 1} host={hostOf(t)} reduced={reduced} />
                )}
            </section>

            {/* Detection + fix */}
            <div className="grid gap-4 xl:grid-cols-2">
                <section className="lh-panel p-5 sm:p-6">
                    <h3 className="lh-label mb-3 flex items-center gap-1.5"><Radar size={12} /> Detect it (Sigma)</h3>
                    <div className="overflow-hidden rounded-lg border border-bg-border bg-bg-base">
                        <div className="flex items-center justify-between border-b border-bg-border bg-bg-raised px-3 py-1.5">
                            <span className="font-mono text-[12px] text-ink-muted">{t.id}.yml</span>
                            <CopyBtn text={t.sigma} />
                        </div>
                        <pre className="max-h-[320px] overflow-auto p-3 font-mono text-[12px] leading-relaxed text-ink-subtle">{t.sigma}</pre>
                    </div>
                </section>
                <section className="lh-panel p-5 sm:p-6" style={{ borderColor: 'rgba(84,217,140,0.25)' }}>
                    <h3 className="lh-label mb-3 flex items-center gap-1.5 text-ok"><Wrench size={12} /> Stop it</h3>
                    <ol className="space-y-2.5">
                        {t.fixes.map((f, i) => (
                            <li key={i} className="flex gap-3 text-[13.5px] leading-relaxed text-ink-subtle">
                                <span className="mt-0.5 flex h-5 w-5 flex-shrink-0 items-center justify-center rounded-full border border-ok/30 bg-ok-muted font-mono text-[11px] font-semibold text-ok">{i + 1}</span>
                                {f}
                            </li>
                        ))}
                    </ol>
                    {t.verdict === 'exposed' && (
                        <button onClick={onTryFixes}
                            className="mt-4 inline-flex h-9 items-center gap-2 rounded-md border border-ok/40 bg-ok-muted px-3.5 text-[13px] font-semibold text-ok hover:brightness-125">
                            <FlaskConical size={14} /> Try the fixes in the remediation simulator <ArrowRight size={13} />
                        </button>
                    )}
                </section>
            </div>
        </div>
    )
}

export function AttackSimulator({ onTryFixes }: { onTryFixes: () => void }) {
    const [data, setData] = useState<AttackSimulation | null>(null)
    const [error, setError] = useState<string | null>(null)
    const [filter, setFilter] = useState<'all' | Verdict>('all')
    const [selected, setSelected] = useState<string | null>(null)

    useEffect(() => {
        getAttackSimulation()
            .then(d => { setData(d); setSelected(d.techniques[0]?.id ?? null) })
            .catch(e => setError(e instanceof Error ? e.message : 'Could not load the attack simulation'))
    }, [])

    const list = useMemo(() => (data?.techniques ?? []).filter(t => filter === 'all' || t.verdict === filter), [data, filter])
    const current = data?.techniques.find(t => t.id === selected) ?? null

    if (error) return <div className="lh-panel p-6 text-[13.5px] text-ink-muted">{error}</div>
    if (!data) return <div className="space-y-4"><ShimmerBlock className="h-[110px]" /><ShimmerBlock className="h-[420px]" /></div>

    return (
        <div className="space-y-5">
            <div className="grid grid-cols-2 lg:grid-cols-4 gap-4 lh-stagger">
                <KeyStat label="Exposed" value={data.counts.exposed ?? 0} suffix={`/${data.techniques.length}`} sub="Techniques that would work here" color={CRIMSON} />
                <KeyStat label="Not enough data" value={data.counts.unknown ?? 0} sub="Need permissions or SharpHound data" color={AMBER} />
                <KeyStat label="Not exposed" value={data.counts.not_exposed ?? 0} sub="Blocked by your configuration" color={OK} />
                <div className="lh-panel px-5 py-4">
                    <p className="lh-label mb-2">Data used</p>
                    <p className="flex items-center gap-2 text-[13px] text-ink-subtle">
                        <span className="h-2 w-2 rounded-full" style={{ background: data.acls_collected ? OK : AMBER }} />
                        Permissions {data.acls_collected ? 'collected' : 'not collected'}
                    </p>
                    <p className="mt-1 flex items-center gap-2 text-[13px] text-ink-subtle">
                        <span className="h-2 w-2 rounded-full" style={{ background: data.sharphound ? OK : AMBER }} />
                        SharpHound {data.sharphound ? 'imported' : 'not imported'}
                    </p>
                </div>
            </div>

            <div className="flex flex-col gap-5 lg:flex-row lg:items-start">
                {/* Technique list */}
                <aside className="lg:sticky lg:top-0 lg:w-[320px] xl:w-[340px] flex-shrink-0 space-y-3">
                    <div className="grid grid-cols-2 gap-1 rounded-lg border border-bg-border bg-bg-card p-1" role="tablist" aria-label="Filter techniques">
                        {(['all', 'exposed', 'unknown', 'not_exposed'] as const).map(k => (
                            <button key={k} role="tab" aria-selected={filter === k} onClick={() => setFilter(k)}
                                className={clsx('flex items-center justify-center gap-1 rounded-md px-2 py-1.5 text-[12.5px] font-medium transition-colors whitespace-nowrap',
                                    filter === k ? 'bg-bg-raised text-ink' : 'text-ink-faint hover:text-ink-subtle')}>
                                {k === 'all' ? 'All' : VERDICT[k].label}
                                <span className="ml-1 font-mono text-[11px] text-ink-faint">
                                    {k === 'all' ? data.techniques.length : data.counts[k] ?? 0}
                                </span>
                            </button>
                        ))}
                    </div>
                    <ul className="space-y-2 lg:max-h-[calc(100dvh-330px)] lg:overflow-y-auto lg:pr-1">
                        {list.map(t => {
                            const m = VERDICT[t.verdict as Verdict]
                            const on = t.id === selected
                            return (
                                <li key={t.id}>
                                    <button onClick={() => setSelected(t.id)}
                                        className={clsx('w-full text-left rounded-lg border p-3.5 transition-all',
                                            on ? 'border-accent-border bg-accent-deep shadow-glow' : 'border-bg-border bg-bg-card hover:border-[#2A2A33] hover:bg-bg-raised')}>
                                        <div className="flex items-center gap-2">
                                            <span className="h-2 w-2 flex-shrink-0 rounded-full" style={{ background: m.color, boxShadow: t.verdict === 'exposed' ? `0 0 8px ${m.color}` : 'none' }} />
                                            <span className="text-[14px] font-semibold text-ink truncate">{t.name}</span>
                                        </div>
                                        <div className="mt-1.5 flex items-center gap-2 pl-4">
                                            <VerdictBadge v={t.verdict as Verdict} size="sm" />
                                            <span className="text-[12px] text-ink-faint truncate">{t.tactic}</span>
                                            {t.targets.length > 0 && <span className="ml-auto font-mono text-[11px] text-ink-muted">{t.targets.length} target{t.targets.length !== 1 ? 's' : ''}</span>}
                                        </div>
                                    </button>
                                </li>
                            )
                        })}
                        {list.length === 0 && <li className="px-2 py-4 text-center text-[13px] text-ink-muted">No techniques in this group.</li>}
                    </ul>
                </aside>

                <div className="min-w-0 flex-1">
                    {current ? <TechniqueDetail t={current} onTryFixes={onTryFixes} /> : null}
                </div>
            </div>
        </div>
    )
}
