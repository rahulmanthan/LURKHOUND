'use client'
// Crimson Ops building blocks for the remediation simulator.
import type { ReactNode } from 'react'
import clsx from 'clsx'
import { Check, ArrowRight, TrendingDown, TrendingUp, Minus } from 'lucide-react'
import { AnimatedNumber, GaugeRing } from '@/components/ui/motion'

export const LEVEL_HEX: Record<string, string> = {
    critical: '#FF4D5E', high: '#FF8A3D', medium: '#F5B941', low: '#54D98C',
}
export const levelHex = (l?: string) => LEVEL_HEX[(l || '').toLowerCase()] ?? '#A3A3AE'
export const OK = '#54D98C'

/** Custom switch: crimson outline when off, green glow when on. Purely visual; parent handles the click. */
export function FixSwitch({ on, size = 'md' }: { on: boolean; size?: 'sm' | 'md' }) {
    const w = size === 'sm' ? 30 : 36; const h = size === 'sm' ? 18 : 20; const k = h - 6
    return (
        <span aria-hidden="true"
            className="relative inline-flex flex-shrink-0 items-center rounded-full border transition-all duration-300"
            style={{
                width: w, height: h,
                background: on ? 'rgba(84,217,140,0.18)' : 'rgba(255,77,94,0.06)',
                borderColor: on ? 'rgba(84,217,140,0.6)' : 'rgba(255,77,94,0.35)',
                boxShadow: on ? '0 0 12px rgba(84,217,140,0.25)' : 'none',
            }}>
            <span className="absolute top-[2px] flex items-center justify-center rounded-full transition-all duration-300"
                style={{
                    width: k, height: k, left: on ? w - k - 4 : 2,
                    background: on ? OK : '#FF4D5E',
                }}>
                {on && <Check size={k - 4} strokeWidth={3.5} className="text-bg-base" />}
            </span>
        </span>
    )
}

/** Selectable fix card. Whole card is a button with aria-pressed. */
export function FixCard({ on, onClick, title, children, rank, right, compact }: {
    on: boolean; onClick: () => void; title: ReactNode; children?: ReactNode; rank?: number; right?: ReactNode; compact?: boolean
}) {
    return (
        <button type="button" onClick={onClick} aria-pressed={on}
            className={clsx(
                'group w-full text-left rounded-lg border transition-all duration-200 focus:outline-none focus-visible:ring-2 focus-visible:ring-accent/60',
                compact ? 'px-3 py-2.5' : 'px-4 py-3.5',
                on ? 'border-ok/40 bg-ok-muted shadow-[0_0_0_1px_rgba(84,217,140,0.15)]'
                    : 'border-bg-border bg-bg-raised/40 hover:border-accent-border hover:bg-bg-raised',
            )}>
            <div className="flex items-start gap-3">
                {rank !== undefined && (
                    <span className={clsx('mt-0.5 font-mono text-[11px] font-bold w-6 text-center flex-shrink-0 transition-colors',
                        on ? 'text-ok' : 'text-ink-faint')}>
                        {String(rank).padStart(2, '0')}
                    </span>
                )}
                <div className="min-w-0 flex-1">
                    <div className="flex items-start gap-2">
                        <div className={clsx('min-w-0 flex-1', compact ? 'text-[13px]' : 'text-sm', 'font-medium text-ink leading-snug')}>{title}</div>
                        {right}
                    </div>
                    {children}
                </div>
                <span className="mt-0.5"><FixSwitch on={on} size={compact ? 'sm' : 'md'} /></span>
            </div>
        </button>
    )
}

/** Delta chip — green when the change is an improvement. */
export function DeltaChip({ delta, unit, lowerIsBetter = true, big }: { delta: number; unit?: string; lowerIsBetter?: boolean; big?: boolean }) {
    const good = lowerIsBetter ? delta < 0 : delta > 0
    const same = delta === 0
    const color = same ? '#A3A3AE' : good ? OK : '#FF4D5E'
    const Icon = same ? Minus : delta < 0 ? TrendingDown : TrendingUp
    return (
        <span className={clsx('inline-flex items-center gap-1 rounded-md border font-mono font-bold animate-lh-rise',
            big ? 'px-2.5 py-1 text-xs' : 'px-2 py-0.5 text-[11px]')}
            style={{ color, borderColor: color + '55', background: color + '14', boxShadow: good ? `0 0 14px ${color}30` : 'none' }}>
            <Icon size={big ? 13 : 11} />
            {delta > 0 ? '+' : delta < 0 ? '−' : '±'}{Math.abs(delta)}{unit ? ` ${unit}` : ''}
        </span>
    )
}

/** Two gauges side by side: the before → after risk moment. */
export function RiskBeforeAfter({ before, after, beforeLevel, afterLevel }: {
    before: number; after: number; beforeLevel: string; afterLevel: string
}) {
    const delta = after - before
    return (
        <div className="flex flex-col sm:flex-row items-center justify-center gap-6 sm:gap-10">
            <div className="flex flex-col items-center gap-2 opacity-80">
                <GaugeRing value={before} size={150} stroke={11} color={levelHex(beforeLevel)}>
                    <AnimatedNumber value={before} className="text-4xl text-ink" />
                    <span className="lh-label mt-1">Before</span>
                </GaugeRing>
                <span className="text-xs font-medium" style={{ color: levelHex(beforeLevel) }}>{beforeLevel} risk</span>
            </div>
            <div className="flex flex-col items-center gap-2">
                <ArrowRight size={22} className="text-ink-faint hidden sm:block" />
                <DeltaChip delta={delta} unit="pts" big />
            </div>
            <div className="flex flex-col items-center gap-2">
                <GaugeRing value={after} size={150} stroke={11} color={levelHex(afterLevel)}>
                    <AnimatedNumber value={after} className="text-4xl text-ink" />
                    <span className="lh-label mt-1">After</span>
                </GaugeRing>
                <span className="text-xs font-medium" style={{ color: levelHex(afterLevel) }}>{afterLevel} risk</span>
            </div>
        </div>
    )
}

/** Metric row: label, before → after numbers, delta chip and twin bars. */
export function CompareRow({ label, before, after, max, delay = 0 }: {
    label: string; before: number; after: number; max: number; delay?: number
}) {
    const pct = (v: number) => Math.max(v > 0 ? 2 : 0, Math.min(100, (v / (max || 1)) * 100))
    const good = after < before
    const color = after === before ? '#A3A3AE' : good ? OK : '#FF4D5E'
    return (
        <div className="rounded-lg border border-bg-line bg-bg-raised/40 p-4 animate-lh-rise" style={{ animationDelay: `${delay}ms` }}>
            <div className="flex items-center justify-between gap-2 mb-3">
                <p className="text-xs font-medium text-ink-muted">{label}</p>
                <DeltaChip delta={after - before} />
            </div>
            <div className="flex items-baseline gap-2 mb-3">
                <AnimatedNumber value={before} className="text-xl text-ink-faint" />
                <ArrowRight size={13} className="text-ink-faint self-center" />
                <AnimatedNumber value={after} className="text-3xl" style={{ color }} />
            </div>
            <div className="space-y-1.5">
                <div className="h-1.5 rounded-full bg-bg-border overflow-hidden">
                    <div className="h-full rounded-full bg-ink-faint/60 origin-left animate-lh-bar" style={{ width: `${pct(before)}%` }} />
                </div>
                <div className="h-1.5 rounded-full bg-bg-border overflow-hidden">
                    <div className="h-full rounded-full origin-left animate-lh-bar" style={{ width: `${pct(after)}%`, background: color, animationDelay: '200ms' }} />
                </div>
            </div>
        </div>
    )
}

/** Small key-figure tile for the header strip. */
export function KeyStat({ label, value, sub, color, suffix }: {
    label: string; value: number | null; sub?: string; color?: string; suffix?: ReactNode
}) {
    return (
        <div className="lh-panel px-5 py-4">
            <p className="lh-label mb-2">{label}</p>
            <p className="flex items-baseline gap-1 text-3xl leading-none" style={{ color: color ?? '#ECECF1' }}>
                {value === null ? <span className="lh-num text-ink-faint">–</span> : <AnimatedNumber value={value} />}
                {suffix && <span className="lh-num text-lg text-ink-faint">{suffix}</span>}
            </p>
            {sub && <p className="text-xs text-ink-muted mt-2">{sub}</p>}
        </div>
    )
}

/** Shimmer placeholder block. */
export function ShimmerBlock({ className }: { className?: string }) {
    return <div className={clsx('lh-shimmer rounded-xl border border-bg-line bg-bg-card', className)} />
}
