'use client'
import type { OrganizationalUnit, GroupPolicyObject } from '@/types'
import { useState, useMemo, createContext, useContext } from 'react'
import { useSession } from '@/context/SessionContext'
import { ChevronRight, FolderTree, Folder, FolderOpen, Link2, Shield, FileText, Unlink, Users } from 'lucide-react'
import clsx from 'clsx'
import { AnimatedNumber } from '@/components/ui/motion'

/* ── Tree-wide view state (visual selection + per-OU object counts) ── */
const TreeCtx = createContext<{ selected: string | null; select: (dn: string) => void; counts: Map<string, number> }>({
    selected: null, select: () => { }, counts: new Map(),
})

/* ── Tree Node Component ────────────────────────────────────────── */
function OUNode({ ou, depth = 0 }: { ou: OUItem; depth?: number }) {
    const [expanded, setExpanded] = useState(depth < 2)
    const { selected, select, counts } = useContext(TreeCtx)
    const hasChildren = ou.children.length > 0 || ou.linked_gpos.length > 0
    const isSelected = selected === ou.dn
    const objCount = counts.get(ou.dn.toUpperCase()) ?? 0
    const FolderIcon = expanded && hasChildren ? FolderOpen : Folder

    return (
        <div className="relative">
            <div
                role="treeitem"
                aria-expanded={hasChildren ? expanded : undefined}
                aria-selected={isSelected}
                tabIndex={0}
                className={clsx(
                    'relative flex items-center gap-2.5 py-2 pr-3 pl-2 rounded-md cursor-pointer transition-colors duration-150 group outline-none',
                    'focus-visible:ring-2 focus-visible:ring-accent/40',
                    isSelected ? 'bg-accent-muted' : 'hover:bg-bg-raised'
                )}
                onClick={() => { setExpanded(e => !e); select(ou.dn) }}
                onKeyDown={e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); setExpanded(x => !x); select(ou.dn) } }}
            >
                {isSelected && <span className="absolute left-0 top-1.5 bottom-1.5 w-[3px] rounded-r bg-accent" />}
                <span className="w-4 flex items-center justify-center flex-shrink-0">
                    {hasChildren && (
                        <ChevronRight size={14} className={clsx('text-ink-muted transition-transform duration-200', expanded && 'rotate-90')} />
                    )}
                </span>
                <FolderIcon size={15} className="flex-shrink-0" style={{ color: '#F5B941' }} />
                <span className={clsx('text-sm font-medium truncate', isSelected ? 'text-ink' : 'text-ink-subtle group-hover:text-ink')}>{ou.name}</span>
                {ou.description && (
                    <span className="hidden md:inline text-xs text-ink-faint truncate max-w-[260px]">{ou.description}</span>
                )}
                <span className="ml-auto flex items-center gap-1.5 flex-shrink-0">
                    {ou.children.length > 0 && (
                        <span title="Child OUs" className="inline-flex items-center gap-1 font-mono text-[11px] text-ink-muted px-1.5 py-0.5 rounded border border-bg-border bg-bg-base">
                            <Folder size={10} />{ou.children.length}
                        </span>
                    )}
                    {objCount > 0 && (
                        <span title="Users, groups and computers in this OU" className="inline-flex items-center gap-1 font-mono text-[11px] text-ink-muted px-1.5 py-0.5 rounded border border-bg-border bg-bg-base">
                            <Users size={10} />{objCount}
                        </span>
                    )}
                    {ou.linked_gpos.length > 0 && (
                        <span className="inline-flex items-center gap-1 font-mono text-[11px] font-semibold text-accent px-1.5 py-0.5 rounded border border-accent-border bg-accent-muted">
                            <Link2 size={10} />{ou.linked_gpos.length} GPO{ou.linked_gpos.length > 1 ? 's' : ''}
                        </span>
                    )}
                </span>
            </div>
            {expanded && (
                <div className="ml-[17px] pl-3 border-l border-bg-border animate-lh-fade" role="group">
                    {ou.linked_gpos.map((gpo, i) => (
                        <div key={i} className="relative flex items-center gap-2.5 py-1.5 px-2 rounded-md hover:bg-bg-raised transition-colors">
                            <span className="absolute -left-3 top-1/2 w-2.5 h-px bg-bg-border" />
                            <FileText size={13} className="flex-shrink-0" style={{ color: '#7FA7D9' }} />
                            <span className="text-[13px] text-ink-subtle truncate">{gpo.name}</span>
                            {gpo.enforced && (
                                <span className="inline-flex items-center gap-1 font-mono text-[11px] font-bold tracking-[0.1em] text-accent bg-accent-muted px-1.5 py-0.5 rounded border border-accent-border">
                                    <Shield size={9} />
                                    ENFORCED
                                </span>
                            )}
                        </div>
                    ))}
                    {ou.children.map((child, i) => (
                        <div key={i} className="relative">
                            <span className="absolute -left-3 top-[18px] w-2.5 h-px bg-bg-border" />
                            <OUNode ou={child} depth={depth + 1} />
                        </div>
                    ))}
                </div>
            )}
        </div>
    )
}

type LinkedGPO = { name: string; dn: string; enforced: boolean }
type OUItem = { name: string; dn: string; description: string; linked_gpos: LinkedGPO[]; children: OUItem[] }

/* ── Build Tree ─────────────────────────────────────────────────── */
function buildOUTree(ous: OrganizationalUnit[], gpos: GroupPolicyObject[]): OUItem[] {
    // Map GPO DN -> display name
    const gpoDnToName: Record<string, string> = {}
    for (const g of gpos) {
        const dn = (g.dn || '').toUpperCase()
        gpoDnToName[dn] = g.display_name || dn
    }

    // Build flat items
    const items: OUItem[] = ous.map(ou => ({
        name: ou.name || ou.dn,
        dn: ou.dn,
        description: ou.description || '',
        linked_gpos: (ou.linked_gpos || []).map(lg => ({
            name: gpoDnToName[(lg.dn || '').toUpperCase()] || lg.dn,
            dn: lg.dn,
            enforced: lg.enforced || false,
        })),
        children: [],
    }))

    // Build hierarchy from DNs
    const dnMap = new Map<string, OUItem>()
    for (const item of items) dnMap.set(item.dn.toUpperCase(), item)

    const roots: OUItem[] = []
    for (const item of items) {
        const parts = item.dn.split(',')
        const parentDn = parts.slice(1).join(',').toUpperCase()
        const parent = dnMap.get(parentDn)
        if (parent) {
            parent.children.push(item)
        } else {
            roots.push(item)
        }
    }
    return roots
}

function Stat({ label, value, color }: { label: string; value: number; color?: string }) {
    return (
        <div className="lh-panel px-5 py-4">
            <p className="lh-label mb-2">{label}</p>
            <AnimatedNumber value={value} className="text-[28px] leading-none" style={{ color: color ?? '#ECECF1' }} />
        </div>
    )
}

/* ── Main Page ──────────────────────────────────────────────────── */
export default function OUTreePage() {
    const { session } = useSession()
    const ous = useMemo(() => session?.ous ?? [], [session])
    const gpos = useMemo(() => session?.gpos ?? [], [session])
    const [selected, setSelected] = useState<string | null>(null)

    const tree = useMemo(() => buildOUTree(ous, gpos), [ous, gpos])

    // Direct object count per OU (users, groups, computers whose parent DN is the OU)
    const counts = useMemo(() => {
        const m = new Map<string, number>()
        const all = [...(session?.users ?? []), ...(session?.groups ?? []), ...(session?.computers ?? [])]
        for (const o of all) {
            const parent = (o.dn || '').split(',').slice(1).join(',').toUpperCase()
            if (parent) m.set(parent, (m.get(parent) ?? 0) + 1)
        }
        return m
    }, [session])

    // Find which GPOs are linked vs unlinked
    const linkedGpoDns = useMemo(() => {
        const set = new Set<string>()
        for (const ou of ous) {
            for (const lg of (ou.linked_gpos || [])) {
                set.add((lg.dn || '').toUpperCase())
            }
        }
        return set
    }, [ous])

    const gpoItems = useMemo(() => {
        return gpos.map(g => ({
            name: g.display_name || g.dn,
            dn: g.dn,
            linked: linkedGpoDns.has((g.dn || '').toUpperCase()),
            linkedTo: ous
                .filter(ou => (ou.linked_gpos || []).some(lg => (lg.dn || '').toUpperCase() === (g.dn || '').toUpperCase()))
                .map(ou => ou.name || ou.dn),
        }))
    }, [gpos, linkedGpoDns, ous])

    const unlinked = gpoItems.filter(g => !g.linked).length

    return (
        <div className="space-y-6">
            <header className="animate-lh-rise">
                <p className="lh-label lh-eyebrow">Directory structure</p>
                <h1 className="lh-page-title">Organizational units</h1>
                <p className="lh-page-desc">
                    How the domain is organised, and which Group Policy Objects apply where.
                </p>
            </header>

            <div className="grid grid-cols-2 lg:grid-cols-4 gap-4 lh-stagger">
                <Stat label="OUs" value={ous.length} />
                <Stat label="GPOs" value={gpos.length} color="#7FA7D9" />
                <Stat label="Linked GPOs" value={gpos.length - unlinked} color="#54D98C" />
                <Stat label="Unlinked GPOs" value={unlinked} color={unlinked > 0 ? '#F5B941' : '#ECECF1'} />
            </div>

            {/* OU Hierarchy */}
            <section className="lh-panel p-6 animate-lh-rise" style={{ animationDelay: '120ms' }}>
                <header className="flex items-center gap-3 mb-4">
                    <FolderTree size={15} style={{ color: '#F5B941' }} />
                    <h3 className="lh-label">OU hierarchy</h3>
                    <span className="font-mono text-[11px] text-ink-faint">{ous.length} OU{ous.length !== 1 ? 's' : ''} &middot; {gpos.length} GPO{gpos.length !== 1 ? 's' : ''}</span>
                </header>
                {tree.length > 0 ? (
                    <TreeCtx.Provider value={{ selected, select: setSelected, counts }}>
                        <div role="tree" aria-label="Organizational units" className="overflow-x-auto">
                            <div className="min-w-[520px]">
                                {tree.map((root, i) => <OUNode key={i} ou={root} />)}
                            </div>
                        </div>
                    </TreeCtx.Provider>
                ) : (
                    <div className="flex flex-col items-center py-14 text-center gap-3">
                        <div className="w-12 h-12 rounded-xl border border-bg-border bg-bg-raised flex items-center justify-center">
                            <FolderTree size={20} className="text-ink-faint" />
                        </div>
                        <p className="text-sm text-ink-subtle">No OUs found</p>
                        <p className="text-xs text-ink-faint">Connect to a domain to enumerate Organizational Units.</p>
                    </div>
                )}
                {selected && (
                    <div className="mt-4 pt-4 border-t border-bg-line flex items-start gap-3 animate-lh-fade">
                        <span className="lh-label flex-shrink-0 pt-0.5">Selected</span>
                        <span className="font-mono text-xs text-ink-subtle break-all">{selected}</span>
                    </div>
                )}
            </section>

            {/* All GPOs */}
            {gpoItems.length > 0 && (
                <section className="lh-panel p-6 animate-lh-rise" style={{ animationDelay: '180ms' }}>
                    <header className="flex items-center gap-3 mb-4">
                        <FileText size={15} style={{ color: '#7FA7D9' }} />
                        <h3 className="lh-label">All Group Policy Objects</h3>
                        <span className="font-mono text-[11px] text-ink-faint">{gpoItems.length}</span>
                    </header>
                    <div className="lh-stagger">
                        {gpoItems.map((gpo, i) => (
                            <div key={i} className="flex items-center gap-3 py-2.5 px-3 rounded-md hover:bg-bg-raised transition-colors border-b border-bg-line last:border-0">
                                <FileText size={14} className="flex-shrink-0" style={{ color: gpo.linked ? '#7FA7D9' : '#8B8B97' }} />
                                <span className="text-sm text-ink font-medium flex-1 min-w-0 truncate">{gpo.name}</span>
                                {gpo.linked ? (
                                    <span className="inline-flex items-center gap-1.5 text-[11px] font-medium px-2 py-0.5 rounded-md border max-w-[55%] truncate"
                                        style={{ color: '#54D98C', background: 'rgba(84,217,140,0.08)', borderColor: 'rgba(84,217,140,0.3)' }}>
                                        <Link2 size={10} className="flex-shrink-0" />
                                        <span className="truncate">Linked to {gpo.linkedTo.join(', ')}</span>
                                    </span>
                                ) : (
                                    <span className="inline-flex items-center gap-1.5 text-[11px] font-medium px-2 py-0.5 rounded-md border"
                                        style={{ color: '#F5B941', background: 'rgba(245,185,65,0.08)', borderColor: 'rgba(245,185,65,0.3)' }}>
                                        <Unlink size={10} />
                                        Not linked to any OU
                                    </span>
                                )}
                            </div>
                        ))}
                    </div>
                </section>
            )}
        </div>
    )
}
