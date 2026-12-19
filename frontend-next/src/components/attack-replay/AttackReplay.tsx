'use client'
// Animated attack replay pieces used by the attack-path walkthrough: WHERE the attacker is (stage),
// WHEN each step happens (clock timeline) and WHAT DEFENDERS SEE (live log).
import { useEffect, useMemo, useRef, useState } from 'react'
import clsx from 'clsx'
import { Eye, EyeOff, Crosshair, Clock, Skull, Info } from 'lucide-react'
import type { WalkthroughStep } from '@/lib/api'
import { EDGE_COLORS } from '@/components/graph/theme'
import { buildScene, buildClock, fmtClock, fmtDuration, actionLabel, stepMinutes, type Lookups, type Station } from './model'
import { Glyph, glyphColor } from './Glyph'

const CRIMSON = '#FF4D5E', AMBER = '#F5B941', OK = '#54D98C', ORANGE = '#FF8A3D'
const TACTIC: Record<string, string> = {
    'Credential Access': AMBER, 'Privilege Escalation': CRIMSON, 'Lateral Movement': ORANGE,
    'Defense Evasion': '#B6A3F0', Persistence: '#7FA7D9', Impact: CRIMSON, 'Initial Access': '#7FA7D9',
}
const tacticColor = (t: string) => TACTIC[t] ?? '#A3A3AE'
const visColor = (v: string) => (v === 'high' ? OK : v === 'medium' ? AMBER : CRIMSON)
const edgeColor = (t: string | null | undefined) => (t && EDGE_COLORS[t]) || CRIMSON

const TRAVEL_MS = 1300      // token travel / action animation
const DWELL_MS = 2600       // time to read a step before auto-advancing
const easeInOut = (t: number) => (t < 0.5 ? 2 * t * t : 1 - Math.pow(-2 * t + 2, 2) / 2)

export function usePrefersReducedMotion() {
    const [reduced, setReduced] = useState(false)
    useEffect(() => {
        try {
            const mq = window.matchMedia('(prefers-reduced-motion: reduce)')
            setReduced(mq.matches)
            const on = () => setReduced(mq.matches)
            mq.addEventListener?.('change', on)
            return () => mq.removeEventListener?.('change', on)
        } catch { /* */ }
    }, [])
    return reduced
}

/**
 * Drives the animation clock. `p` is the progress (0..1) of the active step's animation;
 * `t` is a running time (s) for ambient effects. With `autoAdvance`, it also moves to the
 * next step after the step has been shown long enough.
 */
export function useReplayClock({ active, total, playing, speed, reduced, autoAdvance, onAdvance, onFinish }: {
    active: number; total: number; playing: boolean; speed: number; reduced: boolean
    autoAdvance?: boolean; onAdvance?: () => void; onFinish?: () => void
}) {
    const [frame, setFrame] = useState({ p: 1, t: 0 })
    const startRef = useRef(0)
    const cbs = useRef({ onAdvance, onFinish })
    cbs.current = { onAdvance, onFinish }

    useEffect(() => { startRef.current = performance.now() }, [active])

    useEffect(() => {
        let raf = 0
        const loop = (now: number) => {
            raf = requestAnimationFrame(loop)
            const el = (now - startRef.current) * speed
            const p = reduced ? 1 : Math.min(1, el / TRAVEL_MS)
            setFrame(f => (f.p === p && reduced ? f : { p, t: reduced ? 0 : now / 1000 }))
            if (autoAdvance && playing && el > TRAVEL_MS + DWELL_MS) {
                startRef.current = now + 1e9   // guard against double-advancing before the next render
                if (active < total - 1) cbs.current.onAdvance?.()
                else cbs.current.onFinish?.()
            }
        }
        raf = requestAnimationFrame(loop)
        return () => cancelAnimationFrame(raf)
    }, [active, total, playing, speed, reduced, autoAdvance])

    useEffect(() => {   // resuming play continues from the current step's end
        if (playing) startRef.current = Math.min(startRef.current, performance.now())
    }, [playing])

    return frame
}

/* ── Stage ─────────────────────────────────────────────────────────────── */

type StageProps = {
    steps: WalkthroughStep[]
    active: number
    p: number
    t: number
    lookups?: Lookups
    height?: number
    finished?: boolean
    onSelectStep?: (i: number) => void
}

/** Width of an element, kept up to date (so the stage is laid out for the real screen size, not scaled). */
function useWidth<T extends HTMLElement>() {
    const ref = useRef<T>(null)
    const [w, setW] = useState(0)
    useEffect(() => {
        if (!ref.current) return
        const ro = new ResizeObserver(([e]) => setW(Math.round(e.contentRect.width)))
        ro.observe(ref.current)
        return () => ro.disconnect()
    }, [])
    return [ref, w] as const
}

export function AttackStage({ steps, active, p, t, lookups, height = 300, finished, onSelectStep }: StageProps) {
    const { stations, moves } = useMemo(() => buildScene(steps, lookups), [steps, lookups])
    const clock = useMemo(() => buildClock(steps), [steps])
    const [boxRef, boxW] = useWidth<HTMLDivElement>()
    const n = stations.length
    // narrow screens: the attack flows top-to-bottom; wide screens: left-to-right
    const vertical = boxW > 0 && boxW < 640 && n > 1
    const W = Math.max(300, boxW || 1000)
    const H = vertical ? Math.max(height, 90 + n * 125) : height
    const pos = useMemo(() => stations.map((_, i) => {
        if (vertical) {
            const y = 85 + (i * (H - 170)) / (n - 1)
            return [W / 2 + Math.sin(i * 1.35) * Math.min(70, W * 0.15), y] as [number, number]
        }
        // leave room for the longest caption under an end station (e.g. "OBJECTIVE · DOMAIN CONTROLLER")
        const margin = Math.min(150, Math.max(118, W * 0.14))
        const x = n === 1 ? W / 2 : margin + (i * (W - 2 * margin)) / (n - 1)
        const y = H / 2 + 8 + (n > 2 ? Math.sin(i * 1.35) * (H * 0.12) : 0)
        return [x, y] as [number, number]
    }), [stations, n, H, W, vertical])

    const links = useMemo(() => moves.map((m, i) => {
        if (m.inPlace) return null
        const [x0, y0] = pos[m.from], [x1, y1] = pos[m.to]
        const bend = 46 * (i % 2 ? -1 : 1)
        const cx = (x0 + x1) / 2 + (vertical ? bend : 0), cy = (y0 + y1) / 2 - (vertical ? 0 : bend)
        return { i, x0, y0, x1, y1, cx, cy, d: `M${x0},${y0} Q${cx},${cy} ${x1},${y1}`, type: steps[i].edge_type ?? steps[i].tactic }
    }), [moves, pos, steps, vertical])

    const bez = (l: NonNullable<(typeof links)[number]>, k: number): [number, number] => {
        const u = 1 - k
        return [u * u * l.x0 + 2 * u * k * l.cx + k * k * l.x1, u * u * l.y0 + 2 * u * k * l.cy + k * k * l.y1]
    }

    const step = steps[active]
    const move = moves[active]
    const k = easeInOut(p)
    const activeLink = links[active]
    const token: [number, number] = !move ? pos[0] : activeLink && p < 1 ? bez(activeLink, k) : pos[move.to]

    // which stations the attacker controls so far
    const reached = new Set<number>([0])
    moves.forEach((m, i) => { if (i < active || (i === active && p >= 1)) reached.add(m.to) })
    const current = move ? (p >= 1 || move.inPlace ? move.to : move.from) : 0
    const objectiveIdx = stations.findIndex(s => s.role === 'objective')
    const won = finished || (active === steps.length - 1 && p >= 1 && objectiveIdx >= 0 && reached.has(objectiveIdx))

    const minutesNow = step ? clock.start[active] + stepMinutes(step) * p : 0
    const uid = useMemo(() => Math.random().toString(36).slice(2, 8), [])

    return (
        <div ref={boxRef} className="relative w-full overflow-hidden rounded-lg border border-bg-line"
            style={{ background: 'radial-gradient(ellipse at 50% 0%, rgba(255,77,94,0.08), transparent 60%), #070709', minHeight: boxW ? undefined : height }}>
            {boxW > 0 && <svg viewBox={`0 0 ${W} ${H}`} width={W} height={H} className="block" role="img"
                aria-label={`Attack replay, step ${active + 1} of ${steps.length}: ${step?.title ?? ''}`}>
                <defs>
                    <pattern id={`grid-${uid}`} width="28" height="28" patternUnits="userSpaceOnUse">
                        <circle cx="1" cy="1" r="1" fill="rgba(236,236,241,0.07)" />
                    </pattern>
                    <radialGradient id={`tok-${uid}`}>
                        <stop offset="0%" stopColor="#fff" />
                        <stop offset="35%" stopColor={CRIMSON} />
                        <stop offset="100%" stopColor={CRIMSON} stopOpacity={0} />
                    </radialGradient>
                </defs>
                <rect width={W} height={H} fill={`url(#grid-${uid})`} />

                {/* links */}
                {links.map(l => {
                    if (!l) return null
                    const c = edgeColor(l.type)
                    const state = l.i < active ? 'done' : l.i === active ? 'active' : 'todo'
                    const mid = bez(l, 0.5)
                    const showLabel = state === 'done' || (state === 'active' && p > 0.35)
                    return (
                        <g key={l.i}>
                            <path d={l.d} fill="none" stroke={state === 'todo' ? '#2A2A33' : `${c}33`} strokeWidth={2}
                                strokeDasharray={state === 'todo' ? '5 7' : undefined} />
                            {state !== 'todo' && (
                                <path d={l.d} fill="none" stroke={c} strokeWidth={state === 'active' ? 3 : 2.2} strokeLinecap="round"
                                    pathLength={1} strokeDasharray="1 1" strokeDashoffset={state === 'active' ? 1 - k : 0}
                                    style={{ filter: `drop-shadow(0 0 6px ${c}aa)` }} />
                            )}
                            {state === 'done' && [0, 0.5].map(o => {
                                const [px, py] = bez(l, (t * 0.45 + o + l.i * 0.13) % 1)
                                return <circle key={o} cx={px} cy={py} r={2.6} fill={c} opacity={0.9} />
                            })}
                            {showLabel && (
                                <g transform={`translate(${mid[0]},${mid[1] - 14})`} opacity={state === 'active' ? Math.min(1, (p - 0.35) * 3) : 0.95}>
                                    <rect x={-l.type.length * 3.6 - 8} y={-11} width={l.type.length * 7.2 + 16} height={20} rx={5}
                                        fill="#0D0D12" stroke={c} strokeOpacity={0.6} />
                                    <text textAnchor="middle" y={3.5} fill={c} fontSize={11} fontWeight={700}
                                        fontFamily='"JetBrains Mono", monospace'>{l.type}</text>
                                </g>
                            )}
                        </g>
                    )
                })}

                {/* stations */}
                {stations.map((s, i) => {
                    const [x, y] = pos[i]
                    const isReached = reached.has(i)
                    const isCurrent = i === current
                    const c = glyphColor(s)
                    const r = s.isDC || s.role === 'objective' ? 22 : 18
                    const firstStep = moves.findIndex(m => m.to === i)
                    const tag = !isReached ? null : i === 0 ? 'FOOTHOLD' : s.role === 'objective' && won ? 'COMPROMISED' : 'CONTROLLED'
                    return (
                        <g key={s.name + i} transform={`translate(${x},${y})`} style={{ cursor: onSelectStep ? 'pointer' : undefined }}
                            onClick={() => onSelectStep?.(Math.max(0, firstStep))}>
                            {isCurrent && [0, 0.5].map(o => {
                                const ph = (t * 0.6 + o) % 1
                                return <circle key={o} r={r + 6 + ph * 26} fill="none" stroke={CRIMSON} strokeOpacity={0.5 * (1 - ph)} strokeWidth={1.5} />
                            })}
                            {isReached && <circle r={r + 7} fill={CRIMSON} fillOpacity={0.08} stroke={CRIMSON} strokeOpacity={0.55} strokeWidth={1.2} />}
                            <g transform={`rotate(${s.type === 'User' || s.isDC ? Math.sin(t * 0.8 + i) * 6 : 0})`}>
                                <Glyph s={s} r={r} uid={`${uid}-${i}`} dim={!isReached && !isCurrent} />
                            </g>
                            {tag && (
                                <g transform={`translate(0,${-r - 20})`}>
                                    <rect x={-tag.length * 3.4 - 7} y={-9} width={tag.length * 6.8 + 14} height={17} rx={8.5}
                                        fill={tag === 'COMPROMISED' ? CRIMSON : '#1A0B0F'} stroke={CRIMSON} strokeOpacity={0.7} />
                                    <text textAnchor="middle" y={3.5} fontSize={9.5} fontWeight={800} letterSpacing={1.2}
                                        fill={tag === 'COMPROMISED' ? '#fff' : '#FF6B79'} fontFamily='"JetBrains Mono", monospace'>{tag}</text>
                                </g>
                            )}
                            <text textAnchor="middle" y={r + 22} fontSize={13} fontWeight={700} fill={isReached || isCurrent ? '#ECECF1' : '#6B6B76'}
                                fontFamily='"JetBrains Mono", monospace'>{s.name.length > 20 ? s.name.slice(0, 19) + '…' : s.name}</text>
                            <text textAnchor="middle" y={r + 37} fontSize={10} letterSpacing={1.4} fill={isReached ? c : '#55555F'}
                                fontFamily='"JetBrains Mono", monospace'>
                                {(i === 0 ? 'ENTRY · ' : s.role === 'objective' ? 'OBJECTIVE · ' : '') + (s.isDC ? 'DOMAIN CONTROLLER' : s.isHvt ? 'HIGH-VALUE' : s.type.toUpperCase())}
                            </text>
                        </g>
                    )
                })}

                {/* in-place action burst (Kerberoast, DCSync, …) */}
                {step && move?.inPlace && p < 1.01 && (() => {
                    const [x, y] = pos[move.to]
                    const c = tacticColor(step.tactic)
                    return (
                        <g transform={`translate(${x},${y})`} pointerEvents="none">
                            {[0, 0.33, 0.66].map(o => {
                                const ph = (k + o) % 1
                                return <circle key={o} r={24 + ph * 46} fill="none" stroke={c} strokeOpacity={0.7 * (1 - ph)} strokeWidth={2} />
                            })}
                            <text textAnchor="middle" y={-46 - k * 18} fontSize={13} fontWeight={800} fill={c} opacity={Math.min(1, p * 3)}
                                fontFamily='"JetBrains Mono", monospace' style={{ filter: `drop-shadow(0 0 6px ${c})` }}>
                                {actionLabel(step).toUpperCase()}
                            </text>
                        </g>
                    )
                })()}

                {/* attacker token with a comet tail */}
                {activeLink && p < 1 && [0.18, 0.12, 0.06].map((d, j) => {
                    const [tx, ty] = bez(activeLink, easeInOut(Math.max(0, p - d)))
                    return <circle key={j} cx={tx} cy={ty} r={4 + j * 1.5} fill={CRIMSON} opacity={0.15 + j * 0.15} />
                })}
                <g transform={`translate(${token[0]},${token[1]})`} pointerEvents="none">
                    <circle r={16} fill={`url(#tok-${uid})`} opacity={0.9} />
                    <circle r={4.5} fill="#fff" />
                </g>

                {/* objective reached */}
                {won && objectiveIdx >= 0 && (() => {
                    const [x, y] = pos[objectiveIdx]
                    return [0, 0.25, 0.5, 0.75].map(o => {
                        const ph = (t * 0.35 + o) % 1
                        return <circle key={o} cx={x} cy={y} r={30 + ph * 90} fill="none" stroke={CRIMSON} strokeOpacity={0.45 * (1 - ph)} strokeWidth={2} />
                    })
                })()}
            </svg>}

            {/* HUD */}
            {step && (
                <div className="pointer-events-none absolute left-2 top-2 sm:left-3 sm:top-3 flex flex-wrap items-center gap-x-2.5 gap-y-0.5 max-w-[70%] rounded-md border border-bg-border bg-bg-base/85 px-2.5 sm:px-3 py-1.5 backdrop-blur-sm">
                    <Clock size={13} className="text-accent" />
                    <span className="font-mono text-[14px] font-bold text-ink tabular-nums">{fmtClock(minutesNow)}</span>
                    <span className="hidden sm:block h-3.5 w-px bg-bg-border" />
                    <span className="font-mono text-[11px] text-ink-muted">Step {active + 1}/{steps.length}</span>
                    <span className="font-mono text-[11px] font-semibold uppercase tracking-[0.1em]" style={{ color: tacticColor(step.tactic) }}>{step.tactic}</span>
                </div>
            )}
            <div className="pointer-events-none absolute right-2 top-2 sm:right-3 sm:top-3 flex items-center gap-2 rounded-md border border-bg-border bg-bg-base/85 px-2.5 sm:px-3 py-1.5 backdrop-blur-sm">
                <Skull size={13} style={{ color: CRIMSON }} />
                <span className="hidden sm:inline font-mono text-[11px] text-ink-muted">Attacker controls</span>
                <span className="font-mono text-[14px] font-bold tabular-nums" style={{ color: CRIMSON }}>{reached.size}</span>
                <span className="font-mono text-[11px] text-ink-faint">/ {stations.length}</span>
            </div>
        </div>
    )
}

/* ── Clock timeline ("when") ───────────────────────────────────────────── */

export function ReplayTimeline({ steps, active, p, onSelectStep }: {
    steps: WalkthroughStep[]; active: number; p: number; onSelectStep?: (i: number) => void
}) {
    const clock = useMemo(() => buildClock(steps), [steps])
    // segment widths grow with the square root of the time a step takes, so long steps (cracking) read as long
    const w = steps.map(st => Math.sqrt(stepMinutes(st)))
    const sum = w.reduce((a, b) => a + b, 0) || 1
    const left = w.map((_, i) => (w.slice(0, i).reduce((a, b) => a + b, 0) / sum) * 100)
    const head = steps.length ? left[active] + (w[active] / sum) * 100 * p : 0
    return (
        <div className="px-1">
            <div className="relative h-14">
                <div className="absolute left-0 right-0 top-[11px] h-[3px] rounded-full bg-bg-border" />
                <div className="absolute left-0 top-[11px] h-[3px] rounded-full"
                    style={{ width: `${head}%`, background: `linear-gradient(90deg, ${CRIMSON}55, ${CRIMSON})`, boxShadow: `0 0 10px ${CRIMSON}88` }} />
                {steps.map((st, i) => {
                    const c = tacticColor(st.tactic)
                    const done = i < active || (i === active && p >= 1)
                    return (
                        <button key={i} onClick={() => onSelectStep?.(i)} title={`${fmtClock(clock.start[i])} · ${st.title} (≈${fmtDuration(stepMinutes(st))})`}
                            className="absolute top-0 -translate-x-1/2 flex flex-col items-center group" style={{ left: `${left[i]}%` }}>
                            <span className={clsx('h-[25px] w-[25px] rounded-full border-2 flex items-center justify-center font-mono text-[11px] font-bold transition-all duration-300',
                                i === active ? 'scale-110' : 'group-hover:scale-110')}
                                style={{
                                    borderColor: c, color: done || i === active ? '#fff' : c,
                                    background: i === active ? c : done ? `${c}55` : '#0D0D12',
                                    boxShadow: i === active ? `0 0 14px ${c}` : undefined,
                                }}>{i + 1}</span>
                            <span className={clsx('mt-1.5 font-mono text-[11px] whitespace-nowrap',
                                i === active ? 'text-ink' : 'text-ink-muted', steps.length > 4 && i !== active && 'hidden md:block')}>{fmtClock(clock.start[i])}</span>
                        </button>
                    )
                })}
                <div className="absolute right-0 top-0 translate-x-1/2 flex flex-col items-center">
                    <span className="h-[25px] w-[25px] rounded-full border-2 border-dashed flex items-center justify-center"
                        style={{ borderColor: CRIMSON }}><Crosshair size={12} style={{ color: CRIMSON }} /></span>
                    <span className="mt-1.5 font-mono text-[11px] text-ink-muted whitespace-nowrap">{fmtClock(clock.total)}</span>
                </div>
                <div className="pointer-events-none absolute top-[4px] -translate-x-1/2 h-[17px] w-[3px] rounded-full bg-white transition-none"
                    style={{ left: `${head}%`, boxShadow: '0 0 8px #fff' }} />
            </div>
            <p className="mt-1 text-[11px] text-ink-faint flex items-center gap-1.5">
                <Info size={11} /> Times are estimates of how long an attacker needs per step, based on its difficulty. Whole attack ≈ {fmtDuration(clock.total)}.
            </p>
        </div>
    )
}

/* ── What happened / how ───────────────────────────────────────────────── */

export function DefenderLog({ steps, active, p, className }: { steps: WalkthroughStep[]; active: number; p: number; className?: string }) {
    const clock = useMemo(() => buildClock(steps), [steps])
    const box = useRef<HTMLDivElement>(null)
    const lines: React.ReactNode[] = []
    steps.forEach((st, i) => {
        if (i > active) return
        const visible = st.detection?.events ?? []
        const revealed = i < active ? visible.length : Math.floor(Math.max(0, (p - 0.25) / 0.75) * (visible.length + 0.999))
        const vc = visColor(st.visibility)
        lines.push(
            <div key={`h${i}`} className="a04-slide-in mt-2 first:mt-0 flex items-center gap-2 font-mono text-[11px]">
                <span className="text-ink-faint">[{fmtClock(clock.start[i])}]</span>
                <span className="font-semibold" style={{ color: tacticColor(st.tactic) }}>step {st.number}</span>
                <span className="truncate text-ink-muted">{st.title}</span>
                <span className="ml-auto flex-shrink-0 rounded px-1.5 py-px text-[11px] font-bold uppercase tracking-wider"
                    style={{ color: vc, background: `${vc}14`, border: `1px solid ${vc}44` }}>
                    {st.visibility === 'high' ? 'visible' : st.visibility === 'medium' ? 'partly visible' : 'hard to see'}
                </span>
            </div>,
        )
        if (!visible.length && (i < active || p > 0.5)) {
            lines.push(
                <div key={`n${i}`} className="a04-slide-in flex items-center gap-2 pl-4 font-mono text-[11.5px]" style={{ color: CRIMSON }}>
                    <EyeOff size={12} /> No log event. This step is invisible to defenders.
                </div>,
            )
        }
        visible.slice(0, revealed).forEach((ev, j) => {
            lines.push(
                <div key={`e${i}-${j}`} className="a04-slide-in flex items-start gap-2 pl-4 font-mono text-[11.5px] leading-snug">
                    <span className="text-ink-faint flex-shrink-0">{fmtClock(clock.start[i] + (j + 1) * 0.5).replace('T+', '+')}</span>
                    <span className="flex-shrink-0 rounded border border-bg-border bg-bg-raised px-1 text-[11px] font-bold text-ink">{ev.id}</span>
                    <span className="text-ink-subtle">{ev.name} <span className="text-ink-faint">· {ev.source}</span></span>
                </div>,
            )
        })
    })
    useEffect(() => { if (box.current) box.current.scrollTop = box.current.scrollHeight }, [lines.length])
    return (
        <section className={clsx('lh-panel p-5 flex flex-col min-h-0', className)}>
            <header className="flex items-center gap-2 mb-3">
                <Eye size={13} className="text-accent" />
                <h3 className="lh-label">What defenders would see</h3>
                <span className="ml-auto flex items-center gap-1.5 font-mono text-[11px] text-ink-faint">
                    <span className="h-1.5 w-1.5 rounded-full animate-pulse" style={{ background: OK }} /> live log
                </span>
            </header>
            <div ref={box} className="flex-1 min-h-[160px] max-h-[320px] overflow-y-auto rounded-lg border border-bg-line bg-[#060608] p-3 space-y-1">
                {lines}
                <span className="inline-block h-3 w-1.5 animate-pulse bg-ink-faint align-middle" aria-hidden="true" />
            </div>
            <p className="mt-2 text-[11px] text-ink-faint">Events assume the matching Windows audit policies are enabled.</p>
        </section>
    )
}

/* ── Self-playing replay (graph view) ──────────────────────────────────── */
