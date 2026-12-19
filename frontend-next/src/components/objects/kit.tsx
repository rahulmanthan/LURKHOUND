'use client'
// Shared Crimson Ops primitives for Objects, OU tree and Object drawer.
import type { ReactNode } from 'react'
import { User, Users, Monitor, Server } from 'lucide-react'

export const TYPE_STYLE: Record<string, { color: string; label: string; Icon: React.ElementType }> = {
    User: { color: '#7FA7D9', label: 'User', Icon: User },
    Group: { color: '#F5B941', label: 'Group', Icon: Users },
    Computer: { color: '#6FD9B4', label: 'Computer', Icon: Monitor },
}

export function typeStyle(t: string) {
    return TYPE_STYLE[t] ?? { color: '#A3A3AE', label: t || 'Object', Icon: Server }
}

/** Square icon chip tinted by object type. */
export function TypeChip({ type, size = 28 }: { type: string; size?: number }) {
    const s = typeStyle(type)
    const Icon = s.Icon
    return (
        <span
            className="inline-flex items-center justify-center rounded-md border flex-shrink-0"
            style={{ width: size, height: size, color: s.color, background: s.color + '14', borderColor: s.color + '40' }}
            aria-hidden="true"
        >
            <Icon size={Math.round(size * 0.5)} strokeWidth={2} />
        </span>
    )
}

export type FlagTone = 'crimson' | 'amber' | 'violet' | 'muted' | 'ok'
const FLAG_TONE: Record<FlagTone, { color: string; bg: string; border: string }> = {
    crimson: { color: '#FF4D5E', bg: 'rgba(255,77,94,0.10)', border: 'rgba(255,77,94,0.40)' },
    amber: { color: '#F5B941', bg: 'rgba(245,185,65,0.10)', border: 'rgba(245,185,65,0.38)' },
    violet: { color: '#B9A3FF', bg: 'rgba(185,163,255,0.10)', border: 'rgba(185,163,255,0.36)' },
    muted: { color: '#A3A3AE', bg: 'rgba(163,163,174,0.08)', border: '#1D1D24' },
    ok: { color: '#54D98C', bg: 'rgba(84,217,140,0.10)', border: 'rgba(84,217,140,0.36)' },
}

/** Compact mono badge used for Privileged / DC / SPN / Disabled flags. */
export function Flag({ tone, children, title }: { tone: FlagTone; children: ReactNode; title?: string }) {
    const t = FLAG_TONE[tone]
    return (
        <span
            title={title}
            className="inline-flex items-center gap-1 font-mono text-[11px] font-bold tracking-[0.1em] uppercase rounded-md px-1.5 py-[3px] border whitespace-nowrap"
            style={{ color: t.color, background: t.bg, borderColor: t.border }}
        >
            {children}
        </span>
    )
}

/** Enabled / disabled status with a coloured dot and plain words. */
export function StatusDot({ enabled }: { enabled: boolean }) {
    const color = enabled ? '#54D98C' : '#8B8B97'
    return (
        <span className="inline-flex items-center gap-2 text-xs whitespace-nowrap" style={{ color: enabled ? '#C9C9D2' : '#8B8B97' }}>
            <span className="w-1.5 h-1.5 rounded-full" style={{ background: color, boxShadow: enabled ? `0 0 8px ${color}99` : 'none' }} />
            {enabled ? 'Enabled' : 'Disabled'}
        </span>
    )
}

/** First RDN of a DN, e.g. "CN=Domain Admins,CN=Users,..." -> "Domain Admins". */
export function rdn(dn: string) {
    return (dn.split(',')[0] ?? dn).replace(/^(CN|OU|DC)=/i, '')
}

/** Section heading used inside drawers / detail panels. */
export function SectionLabel({ children, count }: { children: ReactNode; count?: number }) {
    return (
        <div className="flex items-center gap-2 mb-3">
            <h3 className="lh-label">{children}</h3>
            {count !== undefined && (
                <span className="font-mono text-[11px] text-ink-faint px-1.5 py-0.5 rounded border border-bg-border bg-bg-raised">{count}</span>
            )}
            <div className="flex-1 h-px bg-bg-line" />
        </div>
    )
}
