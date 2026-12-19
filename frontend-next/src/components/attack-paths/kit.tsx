'use client'
// LurkHound — Crimson Ops kit (attack paths + walkthrough)
import { useEffect, useLayoutEffect, useRef, useState, type CSSProperties, type ReactNode } from 'react'
import clsx from 'clsx'
import { User, Users, Monitor, Box, Flag, ScrollText } from 'lucide-react'

/* ── Local keyframes (scoped by the a04- prefix, no global CSS edits) ───── */
export function A04Styles() {
    return (
        <style>{`
@keyframes a04-pulse { 0% { left: 0%; opacity: 0; } 12% { opacity: 1; } 88% { opacity: 1; } 100% { left: 100%; opacity: 0; } }
@keyframes a04-node-in { from { opacity: 0; transform: translateY(6px) scale(.94); } to { opacity: 1; transform: none; } }
@keyframes a04-slide-in { from { opacity: 0; transform: translateX(14px); } to { opacity: 1; transform: none; } }
@keyframes a04-grow { from { transform: scaleX(0); } to { transform: scaleX(1); } }
@keyframes a04-halo { 0%,100% { box-shadow: 0 0 0 1px var(--a04c, #FF4D5E), 0 0 0 4px rgba(255,77,94,.10), 0 10px 30px -10px rgba(255,77,94,.55); } 50% { box-shadow: 0 0 0 1px var(--a04c, #FF4D5E), 0 0 0 7px rgba(255,77,94,.06), 0 10px 36px -8px rgba(255,77,94,.7); } }
.a04-node-in { animation: a04-node-in .5s cubic-bezier(.2,.8,.2,1) both; }
.a04-slide-in { animation: a04-slide-in .42s cubic-bezier(.2,.8,.2,1) both; }
.a04-grow { transform-origin: left; animation: a04-grow .6s cubic-bezier(.2,.8,.2,1) both; }
.a04-halo { animation: a04-halo 2.2s ease-in-out infinite; }
.a04-pulse { animation: a04-pulse 1.9s cubic-bezier(.45,0,.55,1) infinite; }
@media (prefers-reduced-motion: reduce) {
  .a04-node-in, .a04-slide-in, .a04-grow, .a04-halo, .a04-pulse { animation: none !important; }
  .a04-pulse { display: none; }
}
`}</style>
    )
}

/* ── Palettes ──────────────────────────────────────────────────────────── */
export const CRIMSON = '#FF4D5E'
export const AMBER = '#F5B941'
export const ORANGE = '#FF8A3D'
export const OK = '#54D98C'

export type NodeStyle = { fg: string; bg: string; border: string; label: string }
const NODE_STYLES: Record<string, NodeStyle> = {
    User: { fg: '#7FA7D9', bg: '#0B1420', border: '#2E4B6E', label: 'User' },
    Computer: { fg: '#6FD9B4', bg: '#0B1A15', border: '#2C6E5A', label: 'Computer' },
    Group: { fg: '#B6A3F0', bg: '#120F1E', border: '#45396E', label: 'Group' },
    GPO: { fg: '#F5B941', bg: '#1A140A', border: '#6E5326', label: 'GPO' },
    Objective: { fg: '#FF6B79', bg: '#1A0B0F', border: '#6E2C36', label: 'Objective' },
    Unknown: { fg: '#A3A3AE', bg: '#111116', border: '#2A2A33', label: 'Object' },
}
export const nodeStyle = (type: string | undefined | null): NodeStyle => NODE_STYLES[type ?? ''] ?? NODE_STYLES.Unknown

export function NodeIcon({ type, size = 12 }: { type: string; size?: number }) {
    if (type === 'User') return <User size={size} />
    if (type === 'Group') return <Users size={size} />
    if (type === 'Computer') return <Monitor size={size} />
    if (type === 'GPO') return <ScrollText size={size} />
    if (type === 'Objective') return <Flag size={size} />
    return <Box size={size} />
}

/** Old (tailwind-ish) hex → Crimson Ops severity hue so all edge/technique colors feel native. */
export function crimsonize(hex: string | undefined): string {
    const h = (hex ?? '').toLowerCase()
    if (h === '#ef4444') return CRIMSON
    if (h === '#f97316' || h === '#ffb95f') return ORANGE
    if (h === '#eab308') return AMBER
    if (h === '#22c55e') return OK
    if (h === '#86948a' || h === '#64748b' || !h) return '#8B8B97'
    return hex as string
}

/* ── Chain node ────────────────────────────────────────────────────────── */
export type ChainState = 'active' | 'done' | 'todo' | 'static'

export function ChainNode({ type, name, caption, icon, state = 'static', objective, compact, delay = 0, onClick }: {
    type: string; name: string; caption?: string; icon?: ReactNode
    state?: ChainState; objective?: boolean; compact?: boolean; delay?: number; onClick?: () => void
}) {
    const st = objective ? NODE_STYLES.Objective : nodeStyle(type)
    const active = state === 'active'
    const dim = state === 'todo'
    const Tag = onClick ? 'button' : 'div'
    return (
        <Tag
            {...(onClick ? { type: 'button' as const, onClick } : {})}
            title={`${caption ?? st.label}: ${name}`}
            className={clsx(
                'a04-node-in relative text-left rounded-lg border transition-[opacity,transform] duration-300 flex-shrink-0',
                compact ? 'px-2.5 py-1.5 min-w-[96px] max-w-[220px]' : 'px-3.5 py-2.5 min-w-[128px] max-w-[240px]',
                active && 'a04-halo scale-[1.03]',
                dim && 'opacity-45',
                onClick && 'cursor-pointer hover:-translate-y-0.5',
            )}
            style={{
                animationDelay: `${delay}ms`,
                background: st.bg,
                borderColor: active ? CRIMSON : st.border,
                ['--a04c' as string]: CRIMSON,
            } as CSSProperties}
        >
            <span className={clsx('flex items-center gap-1.5 whitespace-nowrap font-mono uppercase font-semibold text-[11px]',
                compact ? 'tracking-[0.08em]' : 'tracking-[0.12em]')} style={{ color: st.fg }}>
                {icon ?? <NodeIcon type={objective ? 'Objective' : type} size={compact ? 10 : 11} />}
                {caption ?? st.label}
            </span>
            <span className={clsx('block font-mono font-semibold text-ink truncate',
                compact ? 'text-[11px] mt-0.5' : 'text-[12.5px] mt-1')}>{name}</span>
            {active && !compact && (
                <span className="absolute -top-1 -right-1 flex h-2.5 w-2.5" aria-hidden="true">
                    <span className="absolute inset-0 rounded-full animate-lh-ping" style={{ background: CRIMSON }} />
                    <span className="relative h-2.5 w-2.5 rounded-full" style={{ background: CRIMSON }} />
                </span>
            )}
        </Tag>
    )
}

/* ── Animated connector with a crimson pulse travelling along it ─────── */
export function Connector({ color = CRIMSON, label, delay = 0, live = true, dim, compact, onClick }: {
    color?: string; label?: string | null; delay?: number; live?: boolean; dim?: boolean; compact?: boolean; onClick?: () => void
}) {
    const LabelTag = onClick ? 'button' : 'span'
    return (
        <div className={clsx('relative flex items-center flex-shrink-0 self-stretch transition-opacity duration-300',
            label ? 'px-2' : (compact ? 'w-[40px] px-1' : 'w-[56px] px-1'), dim && 'opacity-40')}
            // the label floats above the line, so reserve its width (11px mono ≈ 6.7px per character + padding)
            style={label ? { minWidth: Math.max(compact ? 72 : 96, Math.ceil(label.length * 6.7) + 36) } : undefined}>
            {label && (
                // centred by a flex wrapper: the label's entrance animation owns its `transform`
                <span className="pointer-events-none absolute inset-x-0 bottom-[calc(50%+6px)] flex justify-center">
                    <LabelTag
                        {...(onClick ? { type: 'button' as const, onClick } : {})}
                        className={clsx('a04-node-in pointer-events-auto font-mono font-semibold rounded border px-1.5 py-px whitespace-nowrap text-[11px] leading-[16px]',
                            onClick && 'cursor-pointer hover:brightness-125')}
                        style={{ color, borderColor: `${color}55`, background: `${color}14`, animationDelay: `${delay + 120}ms` }}
                    >
                        {label}
                    </LabelTag>
                </span>
            )}
            <div className="relative w-full h-[2px]">
                <div className="a04-grow absolute inset-0 rounded-full"
                    style={{ background: `linear-gradient(90deg, ${color}33, ${color}AA)`, animationDelay: `${delay}ms` }} />
                {live && !dim && (
                    <span className="a04-pulse absolute top-1/2 -translate-y-1/2 -ml-[3px] h-[6px] w-[6px] rounded-full"
                        style={{ background: CRIMSON, boxShadow: `0 0 8px 2px ${CRIMSON}AA`, animationDelay: `${delay + 500}ms` }} />
                )}
                <svg width="7" height="10" viewBox="0 0 7 10" className="absolute -right-[1px] top-1/2 -translate-y-1/2"
                    style={{ fill: color }} aria-hidden="true">
                    <path d="M0 0 L7 5 L0 10 Z" />
                </svg>
            </div>
        </div>
    )
}

const useIsoLayoutEffect = typeof window !== 'undefined' ? useLayoutEffect : useEffect

/* ── Segmented control with a sliding active pill ─────────────────────── */
export function Segmented<T extends string>({ options, value, onChange, size = 'md', className, fill }: {
    options: { id: T; label: string; title?: string; icon?: ReactNode }[]
    value: T; onChange: (v: T) => void; size?: 'sm' | 'md'; className?: string; fill?: boolean
}) {
    const wrap = useRef<HTMLDivElement>(null)
    const btns = useRef<Record<string, HTMLButtonElement | null>>({})
    const [pill, setPill] = useState<{ left: number; top: number; width: number; height: number } | null>(null)

    useIsoLayoutEffect(() => {
        const measure = () => {
            const b = btns.current[value]
            if (!b) return
            setPill({ left: b.offsetLeft, top: b.offsetTop, width: b.offsetWidth, height: b.offsetHeight })
        }
        measure()
        const ro = typeof ResizeObserver !== 'undefined' ? new ResizeObserver(measure) : null
        if (ro && wrap.current) ro.observe(wrap.current)
        return () => ro?.disconnect()
    }, [value, options.length])

    return (
        <div ref={wrap} role="tablist"
            className={clsx('relative flex items-center gap-0.5 p-1 rounded-md bg-bg-base border border-bg-border', className)}>
            {pill && (
                <span aria-hidden="true"
                    className="absolute rounded-[7px] bg-accent-muted border border-accent-border shadow-glow transition-all duration-300 ease-[cubic-bezier(.2,.8,.2,1)]"
                    style={pill} />
            )}
            {options.map(o => (
                <button
                    key={o.id}
                    ref={el => { btns.current[o.id] = el }}
                    role="tab"
                    aria-selected={value === o.id}
                    title={o.title}
                    onClick={() => onChange(o.id)}
                    className={clsx('relative z-10 inline-flex items-center justify-center gap-1.5 rounded-[7px] font-medium whitespace-nowrap transition-colors duration-200',
                        size === 'sm' ? 'px-2 py-1.5 text-[11.5px]' : 'px-3.5 py-2 text-[12.5px]',
                        fill && 'flex-1',
                        value === o.id ? 'text-accent' : 'text-ink-muted hover:text-ink')}
                >
                    {o.icon}{o.label}
                </button>
            ))}
        </div>
    )
}

/* ── Tags ─────────────────────────────────────────────────────────────── */
export function TechniqueTag({ label, color }: { label: string; color: string }) {
    return (
        <span className="inline-flex items-center gap-1.5 rounded-md border px-2 py-[3px] text-[11px] font-semibold whitespace-nowrap"
            style={{ color, borderColor: `${color}40`, background: `${color}12` }}>
            <span className="h-1.5 w-1.5 rounded-full" style={{ background: color }} />
            {label}
        </span>
    )
}

export function MitreChip({ id, href }: { id: string; href?: string }) {
    const cls = 'inline-flex items-center rounded border border-bg-border bg-bg-raised px-1.5 py-0.5 font-mono text-[11px] font-semibold text-ink-subtle tracking-wide'
    return href
        ? <a href={href} target="_blank" rel="noreferrer" className={clsx(cls, 'hover:border-accent-border hover:text-accent transition-colors')}>{id}</a>
        : <span className={cls}>{id}</span>
}

/** Five-segment meter (1..5). */
export function SegMeter({ value, max = 5, color, delay = 0 }: { value: number; max?: number; color: string; delay?: number }) {
    const v = Math.max(0, Math.min(max, Math.round(value)))
    return (
        <div className="flex items-center gap-1" aria-hidden="true">
            {Array.from({ length: max }).map((_, i) => (
                <span key={i} className="a04-grow h-1.5 flex-1 rounded-full"
                    style={{ background: i < v ? color : '#1D1D24', animationDelay: `${delay + i * 70}ms` }} />
            ))}
        </div>
    )
}
