'use client'
import { useState, useEffect, useMemo, useRef, useCallback } from 'react'
import { useSession } from '@/context/SessionContext'
import { useRouter } from 'next/navigation'
import { Search, X, User, Users, Monitor, Shield, AlertTriangle, Route, CornerDownLeft, ArrowUp, ArrowDown } from 'lucide-react'
import clsx from 'clsx'

type SearchResult = {
    type: 'object' | 'finding' | 'path' | 'mitre'
    icon: any
    title: string
    subtitle: string
    href?: string
    action?: () => void
}

export default function SearchModal({ open, onClose }: { open: boolean; onClose: () => void }) {
    const { session } = useSession()
    const router = useRouter()
    const [query, setQuery] = useState('')
    const inputRef = useRef<HTMLInputElement>(null)
    const listRef = useRef<HTMLDivElement>(null)
    const [active, setActive] = useState(0)

    useEffect(() => {
        if (open) { setQuery(''); setActive(0); setTimeout(() => inputRef.current?.focus(), 100) }
    }, [open])

    // Keyboard handler
    useEffect(() => {
        const handler = (e: KeyboardEvent) => {
            if ((e.metaKey || e.ctrlKey) && e.key === 'k') { e.preventDefault(); if (!open) onClose() }
            if (e.key === 'Escape' && open) onClose()
        }
        window.addEventListener('keydown', handler)
        return () => window.removeEventListener('keydown', handler)
    }, [open, onClose])

    const results = useMemo<SearchResult[]>(() => {
        if (!query.trim() || !session) return []
        const q = query.toLowerCase()
        const items: SearchResult[] = []

        // Search objects
        const allObjs = [...(session.users || []), ...(session.groups || []), ...(session.computers || [])]
        for (const obj of allObjs) {
            const sam = obj.sam_account_name || ''
            const name = obj.display_name || ''
            if (sam.toLowerCase().includes(q) || name.toLowerCase().includes(q)) {
                const Icon = obj.object_type === 'User' ? User : obj.object_type === 'Group' ? Users : Monitor
                items.push({
                    type: 'object',
                    icon: Icon,
                    title: sam,
                    subtitle: `${obj.object_type} · ${name}`,
                    href: '/dashboard/objects',
                })
            }
            if (items.length >= 20) break
        }

        // Search findings
        for (const f of session.findings || []) {
            if (f.title.toLowerCase().includes(q) || f.description.toLowerCase().includes(q)) {
                items.push({
                    type: 'finding',
                    icon: AlertTriangle,
                    title: f.title,
                    subtitle: `${f.severity} finding`,
                    href: '/dashboard/findings',
                })
            }
            if (items.length >= 25) break
        }

        // Search attack paths
        for (const p of session.attack_paths || []) {
            if (p.chain?.toLowerCase().includes(q) || p.description?.toLowerCase().includes(q)) {
                items.push({
                    type: 'path',
                    icon: Route,
                    title: `${p.source} → ${p.target}`,
                    subtitle: `${p.severity} · ${p.path_type}`,
                    href: '/dashboard/paths',
                })
            }
            if (items.length >= 30) break
        }

        // Search MITRE techniques
        const seenMitre = new Set<string>()
        for (const f of session.findings || []) {
            for (const t of f.mitre_techniques || []) {
                if (seenMitre.has(t.id)) continue
                if (t.id.toLowerCase().includes(q) || t.name.toLowerCase().includes(q)) {
                    seenMitre.add(t.id)
                    items.push({
                        type: 'mitre',
                        icon: Shield,
                        title: `${t.id} — ${t.name}`,
                        subtitle: t.tactic,
                        action: () => window.open(t.url, '_blank'),
                    })
                }
                if (items.length >= 35) break
            }
        }

        return items
    }, [query, session])

    // Group results by type, keeping a flat order for keyboard navigation
    const groups = useMemo(() => {
        const order: SearchResult['type'][] = ['object', 'finding', 'path', 'mitre']
        const flat: SearchResult[] = []
        const out = order
            .map(t => ({ type: t, items: results.filter(r => r.type === t) }))
            .filter(g => g.items.length > 0)
        out.forEach(g => flat.push(...g.items))
        return { list: out, flat }
    }, [results])

    useEffect(() => { setActive(0) }, [query])

    useEffect(() => {
        const el = listRef.current?.querySelector<HTMLElement>(`[data-idx="${active}"]`)
        el?.scrollIntoView({ block: 'nearest' })
    }, [active])

    const choose = useCallback((r: SearchResult) => {
        if (r.action) r.action()
        else if (r.href) router.push(r.href)
        onClose()
    }, [router, onClose])

    const onInputKey = (e: React.KeyboardEvent<HTMLInputElement>) => {
        const n = groups.flat.length
        if (!n) return
        if (e.key === 'ArrowDown') { e.preventDefault(); setActive(a => (a + 1) % n) }
        else if (e.key === 'ArrowUp') { e.preventDefault(); setActive(a => (a - 1 + n) % n) }
        else if (e.key === 'Enter') { e.preventDefault(); const r = groups.flat[active]; if (r) choose(r) }
    }

    if (!open) return null

    let idx = -1
    return (
        <>
            <div className="fixed inset-0 z-50 bg-black/60 backdrop-blur-md animate-lh-fade" onClick={onClose} />
            <div
                role="dialog"
                aria-modal="true"
                aria-label="Search"
                className="fixed left-1/2 top-[12%] z-50 w-[calc(100%-2rem)] max-w-[640px] -translate-x-1/2"
            >
                <div className="animate-lh-rise overflow-hidden rounded-xl border border-bg-border bg-bg-card shadow-panel ring-1 ring-black/40">
                    {/* Search input */}
                    <div className="flex items-center gap-3 border-b border-bg-line px-5">
                        <Search size={18} className="flex-shrink-0 text-accent" />
                        <input
                            ref={inputRef}
                            value={query}
                            onChange={e => setQuery(e.target.value)}
                            onKeyDown={onInputKey}
                            placeholder="Search users, groups, findings, paths, MITRE IDs..."
                            aria-label="Search"
                            className="h-14 flex-1 bg-transparent text-[15px] text-ink outline-none placeholder:text-ink-faint"
                        />
                        <kbd className="hidden items-center rounded-md border border-bg-border bg-bg-raised px-1.5 py-0.5 font-mono text-[11px] text-ink-muted sm:inline-flex">⌘K</kbd>
                        <button onClick={onClose} aria-label="Close search" className="rounded-md p-1 text-ink-faint transition-colors hover:bg-bg-raised hover:text-ink">
                            <X size={16} />
                        </button>
                    </div>

                    {/* Results */}
                    <div ref={listRef} className="max-h-[420px] overflow-y-auto py-2">
                        {!query.trim() && (
                            <div className="px-5 py-10 text-center">
                                <p className="text-sm text-ink-subtle">Search across the whole domain</p>
                                <p className="mt-1 text-xs text-ink-faint">Objects, findings, attack paths and MITRE ATT&CK techniques</p>
                            </div>
                        )}
                        {results.length === 0 && query.trim() && (
                            <div className="px-5 py-10 text-center">
                                <p className="text-sm text-ink-subtle">No results for &ldquo;{query}&rdquo;</p>
                                <p className="mt-1 text-xs text-ink-faint">Try a username, group name or technique ID like T1558</p>
                            </div>
                        )}
                        {groups.list.map(g => (
                            <div key={g.type} className="pb-1">
                                <div className="flex items-center justify-between px-5 pb-1.5 pt-2.5">
                                    <span className="lh-label">{GROUP_LABEL[g.type]}</span>
                                    <span className="lh-num text-[11px] text-ink-faint">{g.items.length}</span>
                                </div>
                                {g.items.map(r => {
                                    idx += 1
                                    const i = idx
                                    const Icon = r.icon
                                    const isActive = i === active
                                    return (
                                        <button
                                            key={i}
                                            data-idx={i}
                                            onMouseMove={() => setActive(i)}
                                            onClick={() => choose(r)}
                                            className={clsx(
                                                'relative mx-2 flex w-[calc(100%-1rem)] items-center gap-3 rounded-md px-3 py-2.5 text-left transition-colors duration-100',
                                                isActive ? 'bg-bg-raised' : 'hover:bg-bg-raised/60'
                                            )}
                                        >
                                            {isActive && <span className="absolute left-0 top-2 bottom-2 w-0.5 rounded-full bg-accent" />}
                                            <span className={clsx(
                                                'flex h-8 w-8 flex-shrink-0 items-center justify-center rounded-md border',
                                                isActive ? 'border-accent-border bg-accent-muted text-accent' : 'border-bg-border bg-bg-base text-ink-muted'
                                            )}>
                                                <Icon size={15} />
                                            </span>
                                            <span className="min-w-0 flex-1">
                                                <span className="block truncate text-sm font-medium text-ink">{r.title}</span>
                                                <span className="block truncate text-xs text-ink-faint">{r.subtitle}</span>
                                            </span>
                                            {isActive
                                                ? <CornerDownLeft size={14} className="flex-shrink-0 text-ink-muted" />
                                                : <span className={clsx('rounded px-1.5 py-0.5 text-[11px] font-medium', TYPE_TONE[r.type])}>{TYPE_NAME[r.type]}</span>}
                                        </button>
                                    )
                                })}
                            </div>
                        ))}
                    </div>

                    {/* Footer hints */}
                    <div className="flex items-center justify-between border-t border-bg-line bg-bg-base/60 px-5 py-2.5 text-[11px] text-ink-faint">
                        <div className="flex items-center gap-4">
                            <span className="inline-flex items-center gap-1.5">
                                <kbd className="inline-flex h-5 w-5 items-center justify-center rounded border border-bg-border bg-bg-raised"><ArrowUp size={11} /></kbd>
                                <kbd className="inline-flex h-5 w-5 items-center justify-center rounded border border-bg-border bg-bg-raised"><ArrowDown size={11} /></kbd>
                                Navigate
                            </span>
                            <span className="inline-flex items-center gap-1.5">
                                <kbd className="inline-flex h-5 w-5 items-center justify-center rounded border border-bg-border bg-bg-raised"><CornerDownLeft size={11} /></kbd>
                                Open
                            </span>
                            <span className="inline-flex items-center gap-1.5">
                                <kbd className="rounded border border-bg-border bg-bg-raised px-1 font-mono">Esc</kbd>
                                Close
                            </span>
                        </div>
                        {groups.flat.length > 0 && <span><span className="lh-num text-ink-muted">{groups.flat.length}</span> results</span>}
                    </div>
                </div>
            </div>
        </>
    )
}

const GROUP_LABEL: Record<SearchResult['type'], string> = {
    object: 'Objects',
    finding: 'Findings',
    path: 'Attack paths',
    mitre: 'MITRE ATT&CK',
}
const TYPE_NAME: Record<SearchResult['type'], string> = {
    object: 'Object',
    finding: 'Finding',
    path: 'Path',
    mitre: 'MITRE',
}
const TYPE_TONE: Record<SearchResult['type'], string> = {
    object: 'bg-bg-raised text-ink-muted',
    finding: 'bg-accent-muted text-accent',
    path: 'bg-[rgba(245,185,65,0.12)] text-[#F5B941]',
    mitre: 'bg-bg-raised text-ink-subtle',
}
