'use client'
// Assessment report export: what the report contains, a live snapshot of the scan,
// and a choice of format (HTML / PDF / JSON) with preview and download.
import { useEffect, useMemo, useState } from 'react'
import clsx from 'clsx'
import {
    X, FileText, FileDown, FileJson, Globe, Eye, Download, Loader2, CheckCircle2, AlertTriangle,
    Gauge, ListChecks, ShieldAlert, Route, Layers, ClipboardCheck, BadgeCheck, Settings2, BookOpen, Lock,
} from 'lucide-react'
import { useSession } from '@/context/SessionContext'
import { fetchReport, saveReport, type ReportFormat } from '@/lib/api'

const SEV = { Critical: '#FF4D5E', High: '#FF8A3D', Medium: '#F5B941', Low: '#54D98C' } as const

const SECTIONS = [
    { icon: Gauge, title: 'Executive summary', desc: 'Risk score, what drives it and the fastest route to Tier 0' },
    { icon: ListChecks, title: 'Priority actions', desc: 'The fixes that close the most attack paths, in order' },
    { icon: ShieldAlert, title: 'Findings', desc: 'Impact, affected objects, ATT&CK, controls, PowerShell fixes' },
    { icon: Route, title: 'Attack paths', desc: 'Every chain, plus step-by-step walkthroughs with log events' },
    { icon: Layers, title: 'Privilege tiering', desc: 'Tier 0/1/2 inventory and tier violations' },
    { icon: ClipboardCheck, title: 'Compliance mapping', desc: 'ISO 27001, NIST 800-53 and CIS v8 coverage' },
    { icon: BadgeCheck, title: 'Certificate services', desc: 'AD CS authorities and risky templates' },
    { icon: Settings2, title: 'Domain configuration', desc: 'Domain settings, password policies, trusts' },
    { icon: BookOpen, title: 'Appendix', desc: 'Techniques observed, methodology, limitations' },
]

const FORMATS: { id: ReportFormat; icon: typeof Globe; label: string; desc: string; tag?: string }[] = [
    { id: 'html', icon: Globe, label: 'HTML', desc: 'Dark, matches the dashboard; prints as clean A4', tag: 'Recommended' },
    { id: 'pdf', icon: FileText, label: 'PDF', desc: 'Print-ready A4 to attach or hand over' },
    { id: 'json', icon: FileJson, label: 'JSON', desc: 'Machine-readable, for SIEM or ticketing' },
]

type Status = { kind: 'idle' } | { kind: 'busy'; what: 'download' | 'preview' } | { kind: 'done'; file: string } | { kind: 'error'; msg: string }

export function ReportDialog({ open, onClose }: { open: boolean; onClose: () => void }) {
    const { session } = useSession()
    const [format, setFormat] = useState<ReportFormat>('html')
    const [status, setStatus] = useState<Status>({ kind: 'idle' })

    useEffect(() => {
        if (!open) return
        setStatus({ kind: 'idle' })
        const h = (e: KeyboardEvent) => { if (e.key === 'Escape') onClose() }
        window.addEventListener('keydown', h)
        return () => window.removeEventListener('keydown', h)
    }, [open, onClose])

    const snap = useMemo(() => {
        const findings = session?.findings ?? []
        const paths = session?.attack_paths ?? []
        const count = (list: { severity?: string }[], s: string) => list.filter(x => x.severity === s).length
        return {
            domain: session?.summary?.domain ?? 'domain',
            risk: session?.summary?.risk_score ?? 0,
            level: session?.summary?.risk_level ?? 'Low',
            findings: findings.length,
            fCrit: count(findings, 'Critical'), fHigh: count(findings, 'High'),
            paths: paths.length, pCrit: count(paths, 'Critical'),
            objects: (session?.users?.length ?? 0) + (session?.groups?.length ?? 0) + (session?.computers?.length ?? 0),
        }
    }, [session])

    if (!open) return null
    const busy = status.kind === 'busy'
    const riskColor = SEV[(snap.level as keyof typeof SEV)] ?? SEV.Low

    const download = async () => {
        setStatus({ kind: 'busy', what: 'download' })
        try { setStatus({ kind: 'done', file: await saveReport(format, snap.domain) }) }
        catch (e) { setStatus({ kind: 'error', msg: e instanceof Error ? e.message : 'Download failed' }) }
    }
    const preview = async () => {
        // open the tab synchronously (inside the click) so pop-up blockers allow it
        const tab = window.open('', '_blank')
        setStatus({ kind: 'busy', what: 'preview' })
        try {
            const blob = await fetchReport('html')
            const url = URL.createObjectURL(new Blob([blob], { type: 'text/html' }))
            if (tab) tab.location.href = url
            else window.open(url, '_blank')
            setTimeout(() => URL.revokeObjectURL(url), 60_000)
            setStatus({ kind: 'idle' })
        } catch (e) {
            tab?.close()
            setStatus({ kind: 'error', msg: e instanceof Error ? e.message : 'Preview failed' })
        }
    }

    return (
        <div className="fixed inset-0 z-[9990] flex items-center justify-center bg-black/60 p-3 sm:p-4 backdrop-blur-md animate-lh-fade" onClick={onClose}>
            <div
                role="dialog"
                aria-modal="true"
                aria-label="Download assessment report"
                onClick={e => e.stopPropagation()}
                className="relative flex max-h-[92vh] w-full max-w-[880px] flex-col overflow-hidden rounded-xl border border-bg-border bg-bg-card shadow-panel animate-lh-rise"
            >
                <div className="absolute inset-x-0 top-0 h-px bg-gradient-to-r from-transparent via-accent/70 to-transparent" />

                {/* Header */}
                <div className="flex items-start justify-between gap-4 px-5 sm:px-7 pt-6 pb-5 border-b border-bg-line">
                    <div className="flex items-center gap-4 min-w-0">
                        <div className="flex h-11 w-11 flex-shrink-0 items-center justify-center rounded-xl border border-accent-border bg-accent-muted shadow-glow">
                            <FileDown size={20} className="text-accent" />
                        </div>
                        <div className="min-w-0">
                            <p className="lh-label">Export</p>
                            <h2 className="font-display text-[22px] font-semibold tracking-tight text-ink leading-tight">Assessment report</h2>
                            <p className="mt-0.5 truncate text-[13px] text-ink-muted">
                                <span className="font-mono text-ink-subtle">{snap.domain}</span> · generated from the scan loaded now
                            </p>
                        </div>
                    </div>
                    <button onClick={onClose} aria-label="Close" className="rounded-md p-1.5 text-ink-faint transition-colors hover:bg-bg-raised hover:text-ink">
                        <X size={18} />
                    </button>
                </div>

                <div className="flex-1 overflow-y-auto px-5 sm:px-7 py-5 space-y-6">
                    {/* Snapshot */}
                    <div className="grid grid-cols-2 md:grid-cols-4 gap-3 lh-stagger">
                        <Snap label="Risk score" value={snap.risk} unit="/100" color={riskColor} sub={`${snap.level} risk`} />
                        <Snap label="Findings" value={snap.findings} sub={<><b style={{ color: SEV.Critical }}>{snap.fCrit}</b> critical · <b style={{ color: SEV.High }}>{snap.fHigh}</b> high</>} />
                        <Snap label="Attack paths" value={snap.paths} sub={<><b style={{ color: SEV.Critical }}>{snap.pCrit}</b> reach Tier 0 critically</>} />
                        <Snap label="Objects" value={snap.objects} sub="users, groups, computers" />
                    </div>

                    <div className="grid gap-6 lg:grid-cols-[minmax(0,1fr)_300px]">
                        {/* Contents */}
                        <section>
                            <h3 className="lh-label mb-3">What the report contains</h3>
                            <ol className="grid gap-2 sm:grid-cols-2">
                                {SECTIONS.map((s, i) => (
                                    <li key={s.title} className="flex gap-3 rounded-lg border border-bg-border bg-bg-raised/60 p-3">
                                        <span className="font-mono text-[12px] font-semibold text-accent pt-0.5 w-5 flex-shrink-0">{String(i + 1).padStart(2, '0')}</span>
                                        <div className="min-w-0">
                                            <p className="flex items-center gap-1.5 text-[13.5px] font-semibold text-ink">
                                                <s.icon size={13} className="text-ink-muted" />{s.title}
                                            </p>
                                            <p className="mt-0.5 text-[12.5px] leading-snug text-ink-muted">{s.desc}</p>
                                        </div>
                                    </li>
                                ))}
                            </ol>
                        </section>

                        {/* Format */}
                        <section>
                            <h3 className="lh-label mb-3">Format</h3>
                            <div role="radiogroup" aria-label="Report format" className="space-y-2">
                                {FORMATS.map(f => {
                                    const on = format === f.id
                                    return (
                                        <button key={f.id} role="radio" aria-checked={on} onClick={() => { setFormat(f.id); setStatus({ kind: 'idle' }) }}
                                            className={clsx('w-full text-left flex items-start gap-3 rounded-lg border p-3.5 transition-colors',
                                                on ? 'border-accent-border bg-accent-deep' : 'border-bg-border bg-bg-raised/60 hover:border-[#2A2A33]')}>
                                            <span className={clsx('mt-0.5 flex h-4 w-4 flex-shrink-0 items-center justify-center rounded-full border-2',
                                                on ? 'border-accent' : 'border-[#3A3A44]')}>
                                                {on && <span className="h-1.5 w-1.5 rounded-full bg-accent" />}
                                            </span>
                                            <div className="min-w-0">
                                                <p className="flex items-center gap-2 text-[14px] font-semibold text-ink">
                                                    <f.icon size={14} className={on ? 'text-accent' : 'text-ink-muted'} />{f.label}
                                                    {f.tag && <span className="rounded border border-ok/30 bg-ok-muted px-1.5 py-px text-[11px] font-semibold text-ok">{f.tag}</span>}
                                                </p>
                                                <p className="mt-0.5 text-[12.5px] leading-snug text-ink-muted">{f.desc}</p>
                                            </div>
                                        </button>
                                    )
                                })}
                            </div>
                            <p className="mt-3 flex items-start gap-2 text-[12px] leading-relaxed text-ink-faint">
                                <Lock size={12} className="mt-0.5 flex-shrink-0" />
                                The report lists weaknesses in your domain. Share it only with people authorised to see them.
                            </p>
                        </section>
                    </div>
                </div>

                {/* Footer */}
                <div className="flex flex-col-reverse sm:flex-row sm:items-center gap-3 border-t border-bg-line bg-bg-base/60 px-5 sm:px-7 py-4">
                    <div className="min-h-[20px] flex-1 text-[13px]" aria-live="polite">
                        {status.kind === 'done' && (
                            <span className="flex items-center gap-2 text-ok"><CheckCircle2 size={15} /> Saved <span className="font-mono text-[12px] text-ink-subtle truncate">{status.file}</span></span>
                        )}
                        {status.kind === 'error' && (
                            <span className="flex items-start gap-2 text-accent"><AlertTriangle size={15} className="mt-0.5 flex-shrink-0" /> {status.msg}</span>
                        )}
                        {status.kind === 'busy' && (
                            <span className="flex items-center gap-2 text-ink-muted"><Loader2 size={15} className="animate-spin" /> Building the report…</span>
                        )}
                    </div>
                    <div className="flex items-center gap-2">
                        <button onClick={preview} disabled={busy}
                            className="inline-flex h-10 flex-1 sm:flex-none items-center justify-center gap-2 rounded-md border border-bg-border bg-bg-raised px-4 text-[13.5px] font-medium text-ink-subtle transition-colors hover:border-accent-border hover:text-ink disabled:opacity-50">
                            <Eye size={15} /> Preview
                        </button>
                        <button onClick={download} disabled={busy}
                            className="inline-flex h-10 flex-1 sm:flex-none items-center justify-center gap-2 whitespace-nowrap rounded-md bg-accent px-5 text-[13.5px] font-semibold text-white shadow-glow transition hover:brightness-110 disabled:opacity-60">
                            {busy && status.what === 'download' ? <Loader2 size={15} className="animate-spin" /> : <Download size={15} />}
                            Download<span className="hidden min-[420px]:inline"> {format.toUpperCase()}</span>
                        </button>
                    </div>
                </div>
            </div>
        </div>
    )
}

function Snap({ label, value, unit, sub, color }: { label: string; value: number; unit?: string; sub: React.ReactNode; color?: string }) {
    return (
        <div className="rounded-lg border border-bg-border bg-bg-raised/60 px-4 py-3">
            <p className="lh-label">{label}</p>
            <p className="mt-1 lh-num text-[26px] leading-none" style={{ color: color ?? '#ECECF1' }}>
                {value}{unit && <span className="ml-0.5 text-[13px] font-medium text-ink-faint">{unit}</span>}
            </p>
            <p className="mt-1.5 text-[12px] text-ink-muted">{sub}</p>
        </div>
    )
}
