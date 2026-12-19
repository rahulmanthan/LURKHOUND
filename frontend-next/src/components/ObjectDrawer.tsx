'use client'
import { useEffect, useMemo, useRef } from 'react'
import { useSession } from '@/context/SessionContext'
import { X, Users, Shield, Crown, Server, Key, ArrowRight, CheckCircle2 } from 'lucide-react'
import { SeverityBadge } from '@/components/ui/motion'
import { TypeChip, Flag, SectionLabel, StatusDot, rdn, typeStyle } from '@/components/objects/kit'

type ObjectDrawerProps = {
    objectName: string | null
    onClose: () => void
}

export default function ObjectDrawer({ objectName, onClose }: ObjectDrawerProps) {
    const { session } = useSession()
    const drawerRef = useRef<HTMLDivElement>(null)

    // Find the object and related info
    const data = useMemo(() => {
        if (!objectName || !session) return null
        const upper = objectName.toUpperCase()
        const allObjs = [...(session.users || []), ...(session.groups || []), ...(session.computers || [])]
        const obj = allObjs.find(o =>
            o.sam_account_name?.toUpperCase() === upper || o.dn?.toUpperCase().includes(upper)
        )
        if (!obj) return null

        const sam = obj.sam_account_name || ''
        const findings = (session.findings || []).filter(f =>
            (f.affected_objects || []).some((a: string) => a.toUpperCase() === sam.toUpperCase())
        )
        const paths = (session.attack_paths || []).filter(p =>
            (p.path || []).some((n: string) => n.toUpperCase() === sam.toUpperCase())
        )

        return { obj, findings, paths }
    }, [objectName, session])

    const open = !!(objectName && data)

    // Close on Escape; move focus into the drawer when it opens
    useEffect(() => {
        if (!open) return
        const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') onClose() }
        window.addEventListener('keydown', onKey)
        drawerRef.current?.focus()
        return () => window.removeEventListener('keydown', onKey)
    }, [open, onClose])

    if (!objectName || !data) return null

    const { obj, findings, paths } = data
    const attrs = obj.attributes || {}
    const ts = typeStyle(obj.object_type)
    const isAdmin = !!attrs.is_admin
    const isDC = !!attrs.is_domain_controller
    const hasSPN = !!attrs.has_spn
    const isDisabled = !!attrs.is_disabled
    const flags = Object.entries(attrs).filter(([, v]) => typeof v === 'boolean' && v)

    const details = ([
        ['Display name', obj.display_name],
        ['Description', obj.description],
        ['Distinguished name', obj.dn],
        ['SID', (obj as any).sid],
    ] as [string, unknown][]).filter(([, v]) => v)

    return (
        <>
            {/* Backdrop */}
            <div className="fixed inset-0 bg-black/60 backdrop-blur-[2px] z-40 animate-lh-fade" onClick={onClose} aria-hidden="true" />

            {/* Drawer */}
            <div
                ref={drawerRef}
                role="dialog"
                aria-modal="true"
                aria-label={`${ts.label} ${obj.sam_account_name}`}
                tabIndex={-1}
                className="fixed right-0 top-0 h-full w-full max-w-[480px] bg-bg-card border-l border-bg-border z-50 overflow-y-auto shadow-panel animate-slide-in outline-none"
                style={{ boxShadow: '-24px 0 60px rgba(0,0,0,0.55)' }}
            >
                <div className="absolute left-0 top-0 bottom-0 w-px bg-gradient-to-b from-accent/60 via-accent/10 to-transparent pointer-events-none" />

                {/* Header */}
                <div className="sticky top-0 bg-bg-card/95 backdrop-blur border-b border-bg-border px-6 pt-5 pb-5 z-10">
                    <div className="flex items-start gap-3.5">
                        <TypeChip type={obj.object_type} size={44} />
                        <div className="min-w-0 flex-1">
                            <p className="lh-label mb-1" style={{ color: ts.color }}>{ts.label}</p>
                            <p className="font-mono text-base font-semibold text-ink break-all leading-snug">{obj.sam_account_name}</p>
                            <div className="flex flex-wrap items-center gap-1.5 mt-2.5">
                                {isAdmin && <Flag tone="crimson"><Crown size={10} />Privileged</Flag>}
                                {isDC && <Flag tone="amber"><Server size={10} />Domain Controller</Flag>}
                                {hasSPN && <Flag tone="violet"><Key size={10} />SPN</Flag>}
                                {obj.object_type !== 'Group' && <span className="ml-1"><StatusDot enabled={!isDisabled} /></span>}
                            </div>
                        </div>
                        <button
                            onClick={onClose}
                            aria-label="Close details panel"
                            className="p-1.5 -mr-1.5 rounded-md text-ink-muted hover:text-ink hover:bg-bg-raised transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent/40"
                        >
                            <X size={17} />
                        </button>
                    </div>

                    {/* Quick counts */}
                    <div className="grid grid-cols-3 gap-2 mt-5">
                        {[
                            { label: 'Groups', value: obj.member_of?.length ?? 0, hot: false },
                            { label: 'Findings', value: findings.length, hot: findings.length > 0 },
                            { label: 'Attack paths', value: paths.length, hot: paths.length > 0 },
                        ].map(s => (
                            <div key={s.label} className="rounded-md border border-bg-line bg-bg-base px-3 py-2">
                                <p className={'lh-num text-lg ' + (s.hot ? 'text-accent' : 'text-ink')}>{s.value}</p>
                                <p className="text-[11px] text-ink-muted">{s.label}</p>
                            </div>
                        ))}
                    </div>
                </div>

                <div className="px-6 py-6 space-y-7 lh-stagger">
                    {/* Properties */}
                    {details.length > 0 && (
                        <section>
                            <SectionLabel>Properties</SectionLabel>
                            <dl className="grid grid-cols-[120px_1fr] gap-x-4">
                                {details.map(([k, v]) => (
                                    <div key={k} className="contents">
                                        <dt className="text-xs text-ink-muted py-2 border-b border-bg-line">{k}</dt>
                                        <dd className={'text-xs py-2 border-b border-bg-line break-all ' + (k === 'Display name' || k === 'Description' ? 'text-ink-subtle' : 'font-mono text-ink-subtle')}>{String(v)}</dd>
                                    </div>
                                ))}
                            </dl>
                        </section>
                    )}

                    {/* Attributes */}
                    <section>
                        <SectionLabel count={flags.length}>Attributes</SectionLabel>
                        {flags.length > 0 ? (
                            <div className="flex flex-wrap gap-1.5">
                                {flags.map(([k]) => (
                                    <span key={k} className="inline-flex items-center gap-1.5 text-[11px] text-ink-subtle px-2 py-1 rounded-md border border-bg-border bg-bg-raised capitalize">
                                        <CheckCircle2 size={11} className="text-accent" />
                                        {k.replace(/^is_/, '').replace(/_/g, ' ')}
                                    </span>
                                ))}
                            </div>
                        ) : (
                            <p className="text-xs text-ink-faint">No notable attributes set.</p>
                        )}
                    </section>

                    {/* Group memberships */}
                    {(obj.member_of?.length ?? 0) > 0 && (
                        <section>
                            <SectionLabel count={obj.member_of!.length}>Member of</SectionLabel>
                            <div className="max-h-48 overflow-y-auto rounded-md border border-bg-line divide-y divide-bg-line">
                                {obj.member_of!.map((dn, i) => (
                                    <div key={i} title={dn} className="flex items-center gap-2.5 px-3 py-2 hover:bg-bg-raised transition-colors">
                                        <Users size={12} className="flex-shrink-0" style={{ color: '#F5B941' }} />
                                        <span className="text-xs text-ink-subtle font-mono truncate">{rdn(dn)}</span>
                                    </div>
                                ))}
                            </div>
                        </section>
                    )}

                    {/* Related findings */}
                    {findings.length > 0 && (
                        <section>
                            <SectionLabel count={findings.length}>Related findings</SectionLabel>
                            <div className="space-y-2">
                                {findings.map((f: any, i: number) => (
                                    <div key={i} className="flex items-center gap-3 p-3 rounded-md border border-bg-line bg-bg-base hover:border-bg-border transition-colors">
                                        <SeverityBadge level={f.severity} />
                                        <span className="text-[13px] text-ink-subtle leading-snug">{f.title}</span>
                                    </div>
                                ))}
                            </div>
                        </section>
                    )}

                    {/* Related attack paths */}
                    {paths.length > 0 && (
                        <section>
                            <SectionLabel count={paths.length}>Attack paths through this object</SectionLabel>
                            <div className="space-y-2">
                                {paths.slice(0, 10).map((p: any, i: number) => (
                                    <div key={i} className="p-3 rounded-md border border-bg-line bg-bg-base">
                                        <div className="flex items-start gap-3">
                                            <SeverityBadge level={p.severity} />
                                            <span className="text-xs font-mono text-ink-subtle break-words leading-relaxed min-w-0">{p.chain}</span>
                                        </div>
                                    </div>
                                ))}
                                {paths.length > 10 && (
                                    <p className="flex items-center gap-1.5 text-xs text-ink-faint pt-1">
                                        <ArrowRight size={11} />{paths.length - 10} more paths not shown
                                    </p>
                                )}
                            </div>
                        </section>
                    )}

                    {findings.length === 0 && paths.length === 0 && (
                        <section className="flex items-center gap-3 p-3 rounded-md border border-bg-line bg-bg-base">
                            <Shield size={14} style={{ color: '#54D98C' }} />
                            <span className="text-xs text-ink-muted">No findings or attack paths reference this object.</span>
                        </section>
                    )}
                </div>
            </div>
        </>
    )
}
