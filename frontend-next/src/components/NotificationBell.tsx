'use client'
import { useState, useMemo, useRef, useEffect } from 'react'
import { useSession } from '@/context/SessionContext'
import { Bell, AlertTriangle, Route, Shield, X, CheckCircle2 } from 'lucide-react'
import clsx from 'clsx'

export default function NotificationBell() {
    const { session } = useSession()
    const [open, setOpen] = useState(false)
    const ref = useRef<HTMLDivElement>(null)

    // Close on outside click
    useEffect(() => {
        const handler = (e: MouseEvent) => {
            if (ref.current && !ref.current.contains(e.target as Node)) setOpen(false)
        }
        document.addEventListener('mousedown', handler)
        return () => document.removeEventListener('mousedown', handler)
    }, [])

    // Close on Escape
    useEffect(() => {
        const handler = (e: KeyboardEvent) => {
            if (e.key === 'Escape') setOpen(false)
        }
        document.addEventListener('keydown', handler)
        return () => document.removeEventListener('keydown', handler)
    }, [])

    const items = useMemo(() => {
        if (!session) return []
        const list: { icon: any; text: string; color: string; severity?: string }[] = []

        const critFindings = (session.findings || []).filter(f => f.severity === 'Critical')
        const highFindings = (session.findings || []).filter(f => f.severity === 'High')
        const critPaths = (session.attack_paths || []).filter(p => p.severity === 'Critical')

        if (critFindings.length > 0) {
            list.push({ icon: AlertTriangle, text: `${critFindings.length} critical finding(s)`, color: 'text-severity-critical', severity: 'Critical' })
        }
        if (highFindings.length > 0) {
            list.push({ icon: AlertTriangle, text: `${highFindings.length} high-severity finding(s)`, color: 'text-severity-high', severity: 'High' })
        }
        if (critPaths.length > 0) {
            list.push({ icon: Route, text: `${critPaths.length} critical attack path(s)`, color: 'text-severity-critical', severity: 'Critical' })
        }

        // Top 5 urgent items
        for (const f of critFindings.slice(0, 3)) {
            list.push({ icon: Shield, text: f.title, color: 'text-severity-critical' })
        }
        return list
    }, [session])

    const count = items.length
    const summary = items.filter(i => i.severity)
    const urgent = items.filter(i => !i.severity)

    const tone = (sev?: string) => sev === 'High'
        ? { bg: 'rgba(255,138,61,0.12)', bd: 'rgba(255,138,61,0.32)' }
        : { bg: 'rgba(255,77,94,0.12)', bd: 'rgba(255,77,94,0.32)' }

    return (
        <div ref={ref} className="relative">
            <div className="group/tip relative flex items-center justify-center">
                <button
                    onClick={(e) => { e.stopPropagation(); setOpen(o => !o) }}
                    className={clsx(
                        'relative flex h-10 w-10 items-center justify-center rounded-md transition-all duration-200 ease-out',
                        'focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent/60',
                        open ? 'bg-accent-muted text-accent ring-1 ring-inset ring-accent-border' : 'text-ink-muted hover:bg-bg-raised hover:text-ink'
                    )}
                    aria-label="Notifications"
                    aria-expanded={open}
                    aria-haspopup="dialog"
                >
                    <Bell size={17} strokeWidth={1.8} />
                    {count > 0 && (
                        <span className="absolute -top-0.5 -right-0.5 flex">
                            <span className="absolute inset-0 rounded-full bg-accent animate-lh-ping" aria-hidden="true" />
                            <span className="relative flex h-[18px] min-w-[18px] items-center justify-center rounded-full bg-accent px-1 font-display text-[11px] font-bold leading-none text-white tabular-nums ring-2 ring-bg-card">
                                {count > 9 ? '9+' : count}
                            </span>
                        </span>
                    )}
                </button>
                {!open && (
                    <span
                        role="tooltip"
                        className="pointer-events-none absolute left-full top-1/2 z-50 ml-3 -translate-y-1/2 translate-x-[-4px] whitespace-nowrap rounded-md border border-bg-border bg-bg-raised px-2.5 py-1.5 text-[13px] font-medium text-ink shadow-panel opacity-0 transition-all duration-200 ease-out group-hover/tip:translate-x-0 group-hover/tip:opacity-100"
                    >
                        Alerts
                        <span className="ml-2 font-mono text-[11px] text-ink-faint">{count}</span>
                    </span>
                )}
            </div>

            {open && (
                <>
                    {/* Backdrop for mobile / click-away */}
                    <div className="fixed inset-0 z-40" onClick={() => setOpen(false)} />
                    {/* Dropdown — opens to the right of the rail, anchored to the bottom so it never clips */}
                    <div
                        role="dialog"
                        aria-label="Alerts"
                        className="absolute left-full bottom-0 ml-4 w-[340px] max-w-[calc(100vw-5rem)] overflow-hidden rounded-xl border border-bg-border bg-bg-card z-50 animate-lh-rise"
                        style={{ boxShadow: '0 24px 64px -12px rgba(0,0,0,0.75), 0 0 0 1px rgba(255,255,255,0.03) inset' }}
                    >
                        {/* Header */}
                        <div className="flex items-center justify-between border-b border-bg-border px-4 py-3">
                            <div className="flex items-center gap-2.5">
                                <span className="lh-label !text-ink-subtle">Alerts</span>
                                {count > 0 && (
                                    <span className="rounded-full border border-accent-border bg-accent-muted px-2 py-0.5 font-mono text-[11px] font-semibold text-accent tabular-nums">
                                        {count} active
                                    </span>
                                )}
                            </div>
                            <button
                                onClick={() => setOpen(false)}
                                aria-label="Close alerts"
                                className="flex h-7 w-7 items-center justify-center rounded-md text-ink-faint transition-colors hover:bg-bg-raised hover:text-ink"
                            >
                                <X size={14} />
                            </button>
                        </div>

                        <div className="max-h-[360px] overflow-y-auto">
                            {items.length === 0 ? (
                                <div className="flex flex-col items-center gap-2 px-6 py-10 text-center animate-lh-fade">
                                    <CheckCircle2 size={22} className="text-ok" />
                                    <span className="text-sm font-medium text-ink">All clear</span>
                                    <span className="text-[13px] text-ink-muted">No critical or high-severity alerts.</span>
                                </div>
                            ) : (
                                <div className="lh-stagger">
                                    {summary.map((item, i) => {
                                        const Icon = item.icon
                                        const t = tone(item.severity)
                                        return (
                                            <div key={`s${i}`} className="flex items-center gap-3 border-b border-bg-line px-4 py-3 transition-colors duration-200 hover:bg-bg-raised/60 cursor-default">
                                                <span className="flex h-8 w-8 flex-shrink-0 items-center justify-center rounded-md"
                                                    style={{ background: t.bg, border: `1px solid ${t.bd}` }}>
                                                    <Icon size={15} className={item.color} />
                                                </span>
                                                <div className="min-w-0 flex-1">
                                                    <div className="text-[13px] font-medium leading-snug text-ink">{item.text}</div>
                                                    <div className={clsx('mt-0.5 font-mono text-[11px] uppercase tracking-wider', item.color)}>{item.severity}</div>
                                                </div>
                                            </div>
                                        )
                                    })}
                                    {urgent.length > 0 && (
                                        <div className="px-4 pb-1 pt-3"><span className="lh-label">Most urgent</span></div>
                                    )}
                                    {urgent.map((item, i) => {
                                        const Icon = item.icon
                                        return (
                                            <div key={`u${i}`} className="flex items-start gap-3 border-b border-bg-line px-4 py-2.5 last:border-0 transition-colors duration-200 hover:bg-bg-raised/60 cursor-default">
                                                <Icon size={14} className={clsx(item.color, 'mt-0.5 flex-shrink-0')} />
                                                <span className="text-[13px] leading-relaxed text-ink-subtle">{item.text}</span>
                                            </div>
                                        )
                                    })}
                                </div>
                            )}
                        </div>
                    </div>
                </>
            )}
        </div>
    )
}
