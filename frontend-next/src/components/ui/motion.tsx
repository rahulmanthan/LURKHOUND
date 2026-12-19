'use client'
// LurkHound — Crimson Ops shared motion kit. Every page uses these so motion feels like one product.
import { useEffect, useRef, useState, type ReactNode, type CSSProperties } from 'react'

export function usePrefersReducedMotion() {
    const [reduced, setReduced] = useState(false)
    useEffect(() => {
        const mq = window.matchMedia('(prefers-reduced-motion: reduce)')
        setReduced(mq.matches)
        const on = () => setReduced(mq.matches)
        mq.addEventListener('change', on)
        return () => mq.removeEventListener('change', on)
    }, [])
    return reduced
}

/** Counts up from 0 to `value` with an ease-out curve. Tabular digits so width never jitters. */
export function AnimatedNumber({ value, duration = 1100, decimals = 0, className, style }: {
    value: number; duration?: number; decimals?: number; className?: string; style?: CSSProperties
}) {
    const reduced = usePrefersReducedMotion()
    const [shown, setShown] = useState(reduced ? value : 0)
    const from = useRef(0)
    useEffect(() => {
        if (reduced) { setShown(value); return }
        const start = performance.now(); const a = from.current; let raf = 0
        const tick = (t: number) => {
            const p = Math.min(1, (t - start) / duration)
            const e = 1 - Math.pow(1 - p, 3)
            setShown(a + (value - a) * e)
            if (p < 1) raf = requestAnimationFrame(tick); else from.current = value
        }
        raf = requestAnimationFrame(tick)
        return () => cancelAnimationFrame(raf)
    }, [value, duration, reduced])
    return <span className={'lh-num ' + (className ?? '')} style={style}>{shown.toFixed(decimals)}</span>
}

/** Fade + rise on mount. `delay` in ms for manual staggering. */
export function Reveal({ children, delay = 0, className, as: Tag = 'div' }: {
    children: ReactNode; delay?: number; className?: string; as?: 'div' | 'section' | 'li' | 'tr'
}) {
    return <Tag className={'animate-lh-rise ' + (className ?? '')} style={{ animationDelay: `${delay}ms` }}>{children}</Tag>
}

/** Pulsing live indicator dot. */
export function LiveDot({ color = '#FF4D5E', size = 8 }: { color?: string; size?: number }) {
    return (
        <span className="relative inline-flex" style={{ width: size, height: size }} aria-hidden="true">
            <span className="absolute inset-0 rounded-full animate-lh-ping" style={{ background: color }} />
            <span className="relative rounded-full" style={{ width: size, height: size, background: color }} />
        </span>
    )
}

/** Animated ring gauge (0–100). Stroke draws in on mount. */
export function GaugeRing({ value, size = 190, stroke = 14, color = '#FF4D5E', track = '#1D1D24', children }: {
    value: number; size?: number; stroke?: number; color?: string; track?: string; children?: ReactNode
}) {
    const r = (size - stroke) / 2; const c = 2 * Math.PI * r
    const reduced = usePrefersReducedMotion()
    const [v, setV] = useState(reduced ? value : 0)
    useEffect(() => { const id = requestAnimationFrame(() => setV(value)); return () => cancelAnimationFrame(id) }, [value])
    return (
        <div className="relative inline-flex items-center justify-center" style={{ width: size, height: size }}>
            <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`} role="img" aria-label={`Score ${value} of 100`}>
                <circle cx={size / 2} cy={size / 2} r={r} fill="none" stroke={track} strokeWidth={stroke} />
                <circle cx={size / 2} cy={size / 2} r={r} fill="none" stroke={color} strokeWidth={stroke} strokeLinecap="round"
                    strokeDasharray={`${(Math.max(0, Math.min(100, v)) / 100) * c} ${c}`}
                    transform={`rotate(-90 ${size / 2} ${size / 2})`}
                    style={{ transition: reduced ? 'none' : 'stroke-dasharray 1.3s cubic-bezier(.2,.8,.2,1)', filter: `drop-shadow(0 0 10px ${color}55)` }} />
            </svg>
            <div className="absolute inset-0 flex flex-col items-center justify-center">{children}</div>
        </div>
    )
}

/** Horizontal bar that grows from the left on mount. */
export function GrowBar({ pct, color = '#FF4D5E', height = 6, delay = 0 }: { pct: number; color?: string; height?: number; delay?: number }) {
    return (
        <div className="w-full rounded-full overflow-hidden" style={{ height, background: '#1D1D24' }}>
            <div className="h-full rounded-full origin-left animate-lh-bar" style={{ width: `${Math.max(0, Math.min(100, pct))}%`, background: color, animationDelay: `${delay}ms` }} />
        </div>
    )
}

/** Standard Crimson Ops panel with a mono label header. */
export function Panel({ label, meta, children, className, right }: {
    label?: string; meta?: string; children: ReactNode; className?: string; right?: ReactNode
}) {
    return (
        <section className={'lh-panel p-6 animate-lh-rise ' + (className ?? '')}>
            {(label || right) && (
                <header className="flex items-center gap-3 mb-4">
                    {label && <h2 className="lh-label">{label}</h2>}
                    {meta && <span className="font-mono text-[11px] text-ink-faint tracking-wider">{meta}</span>}
                    <div className="flex-1" />
                    {right}
                </header>
            )}
            {children}
        </section>
    )
}

export const SEVERITY = {
    critical: { label: 'CRITICAL', color: '#FF4D5E', bg: 'rgba(255,77,94,0.10)' },
    high: { label: 'HIGH', color: '#FF8A3D', bg: 'rgba(255,138,61,0.10)' },
    medium: { label: 'MEDIUM', color: '#F5B941', bg: 'rgba(245,185,65,0.10)' },
    low: { label: 'LOW', color: '#54D98C', bg: 'rgba(84,217,140,0.10)' },
} as const

export function SeverityBadge({ level }: { level: string }) {
    const s = SEVERITY[(level || '').toLowerCase() as keyof typeof SEVERITY] ?? SEVERITY.low
    return (
        <span className="inline-flex items-center justify-center font-mono text-[11px] font-bold tracking-[0.12em] rounded-md px-2 py-1 min-w-[72px] border"
            style={{ color: s.color, borderColor: s.color + '66', background: s.bg }}>{s.label}</span>
    )
}
