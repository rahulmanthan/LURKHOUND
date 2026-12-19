'use client'
import { useState, useMemo } from 'react'
import { useSession } from '@/context/SessionContext'
import { ADObject } from '@/lib/api'
import { Search, Monitor, Key, Users, User, X, ChevronRight, Crown, Server } from 'lucide-react'
import clsx from 'clsx'
import { AnimatedNumber } from '@/components/ui/motion'
import { TypeChip, Flag, StatusDot, SectionLabel, rdn, typeStyle } from '@/components/objects/kit'

type Tab = 'users' | 'groups' | 'computers'

function ObjectRow({
    obj, index, isSelected, onClick
}: { obj: ADObject; index: number; isSelected: boolean; onClick: () => void }) {
    const isAdmin = obj.attributes?.is_admin as boolean
    const isDC = obj.attributes?.is_domain_controller as boolean
    const isDisabled = obj.attributes?.is_disabled as boolean
    const hasSPN = obj.attributes?.has_spn as boolean
    const hasStatus = obj.object_type !== 'Group'

    return (
        <tr
            className={clsx(
                'group cursor-pointer border-b border-bg-line transition-colors duration-150 animate-lh-rise',
                isSelected ? 'bg-accent-muted' : 'hover:bg-bg-raised'
            )}
            style={{ animationDelay: `${Math.min(index, 14) * 28}ms` }}
            onClick={onClick}
            aria-selected={isSelected}
        >
            <td className="py-3 pl-5 pr-4 relative">
                {isSelected && <span className="absolute left-0 top-2 bottom-2 w-[3px] rounded-r bg-accent" />}
                <div className="flex items-center gap-3 min-w-0">
                    <TypeChip type={obj.object_type} />
                    <div className="min-w-0">
                        <p className="font-mono text-[13px] font-medium text-ink truncate">{obj.sam_account_name}</p>
                        {obj.display_name && obj.display_name !== obj.sam_account_name && (
                            <p className="text-xs text-ink-faint truncate">{obj.display_name}</p>
                        )}
                    </div>
                </div>
            </td>
            <td className="py-3 px-4">
                <div className="flex gap-1.5 flex-wrap">
                    {isAdmin && <Flag tone="crimson" title="Member of a privileged group"><Crown size={10} />Privileged</Flag>}
                    {isDC && <Flag tone="amber" title="Domain controller — high-value target"><Server size={10} />Domain Controller</Flag>}
                    {hasSPN && <Flag tone="violet" title="Has a service principal name — Kerberoastable"><Key size={10} />SPN</Flag>}
                    {!isAdmin && !isDC && !hasSPN && <span className="text-xs text-ink-faint">—</span>}
                </div>
            </td>
            <td className="py-3 px-4">
                {hasStatus ? <StatusDot enabled={!isDisabled} /> : <span className="text-xs text-ink-faint">—</span>}
            </td>
            <td className="py-3 px-4 text-ink-muted text-xs max-w-[320px]">
                <span className="block truncate">{obj.description ?? '—'}</span>
            </td>
            <td className="py-3 pr-4 w-8">
                <ChevronRight size={14} className={clsx('transition-all', isSelected ? 'text-accent' : 'text-ink-faint opacity-0 group-hover:opacity-100 group-hover:translate-x-0.5')} />
            </td>
        </tr>
    )
}

function KV({ k, v, tone }: { k: string; v: string; tone?: 'yes' | 'no' }) {
    return (
        <div className="flex items-center justify-between gap-4 py-2 border-b border-bg-line last:border-0">
            <dt className="text-xs text-ink-muted flex-shrink-0">{k}</dt>
            <dd className={clsx('font-mono text-xs text-right truncate',
                tone === 'yes' ? 'text-accent font-semibold' : tone === 'no' ? 'text-ink-faint' : 'text-ink')}>{v}</dd>
        </div>
    )
}

function DetailPanel({ obj }: { obj: ADObject }) {
    const boolAttr = (k: string) => (obj.attributes?.[k] ? 'Yes' : 'No')
    const strAttr = (k: string) => String(obj.attributes?.[k] ?? '—')

    const rows: [string, string][] =
        obj.object_type === 'User' ? [
            ['SAM', obj.sam_account_name],
            ['Display Name', obj.display_name ?? '—'],
            ['Admin', boolAttr('is_admin')],
            ['Password Never Expires', boolAttr('is_password_never_expires')],
            ['Disabled', boolAttr('is_disabled')],
            ['Has SPN', boolAttr('has_spn')],
        ] : obj.object_type === 'Computer' ? [
            ['SAM', obj.sam_account_name],
            ['DNS Name', strAttr('dNSHostName')],
            ['OS', strAttr('operatingSystem')],
            ['Domain Controller', boolAttr('is_domain_controller')],
            ['Trusted for Delegation', boolAttr('is_trusted_for_delegation')],
        ] : [
            ['SAM', obj.sam_account_name],
            ['Members', String((obj.members ?? []).length)],
        ]

    const memberOf = obj.member_of ?? []
    const members = obj.members ?? []
    const spns = obj.attributes?.spn_list as string[] | undefined
    const ts = typeStyle(obj.object_type)
    const isAdmin = obj.attributes?.is_admin as boolean
    const isDC = obj.attributes?.is_domain_controller as boolean

    return (
        <div key={obj.dn} className="space-y-6 animate-lh-fade">
            {/* Header */}
            <div className="flex items-start gap-3 pb-5 border-b border-bg-border">
                <TypeChip type={obj.object_type} size={40} />
                <div className="min-w-0 flex-1">
                    <p className="font-mono text-[15px] font-semibold text-ink break-all leading-snug">{obj.sam_account_name}</p>
                    <p className="text-xs mt-0.5" style={{ color: ts.color }}>{ts.label}</p>
                    {(isAdmin || isDC) && (
                        <div className="flex flex-wrap gap-1.5 mt-2">
                            {isAdmin && <Flag tone="crimson"><Crown size={10} />Privileged</Flag>}
                            {isDC && <Flag tone="amber"><Server size={10} />Domain Controller</Flag>}
                        </div>
                    )}
                </div>
            </div>

            <section>
                <SectionLabel>Properties</SectionLabel>
                <dl>
                    {rows.map(([k, v]) => (
                        <KV key={k} k={k} v={v} tone={v === 'Yes' ? 'yes' : v === 'No' ? 'no' : undefined} />
                    ))}
                </dl>
            </section>

            <section>
                <SectionLabel>Distinguished name</SectionLabel>
                <p className="text-xs font-mono text-ink-subtle break-all leading-relaxed rounded-md bg-bg-base border border-bg-line p-3">{obj.dn}</p>
            </section>

            {spns && spns.length > 0 && (
                <section>
                    <SectionLabel count={spns.length}>Service principal names</SectionLabel>
                    <div className="space-y-1.5">
                        {spns.map(s => (
                            <div key={s} className="flex items-center gap-2">
                                <Key size={12} className="flex-shrink-0" style={{ color: '#B9A3FF' }} />
                                <span className="text-xs font-mono break-all" style={{ color: '#CFC2FF' }}>{s}</span>
                            </div>
                        ))}
                    </div>
                </section>
            )}

            {memberOf.length > 0 && (
                <section>
                    <SectionLabel count={memberOf.length}>Member of</SectionLabel>
                    <div className="flex flex-wrap gap-1.5">
                        {memberOf.map(g => (
                            <span key={g} title={g} className="inline-flex items-center gap-1.5 text-[11px] font-mono text-ink-subtle px-2 py-1 rounded-md border border-bg-border bg-bg-raised">
                                <Users size={11} style={{ color: '#F5B941' }} />
                                {rdn(g)}
                            </span>
                        ))}
                    </div>
                </section>
            )}

            {members.length > 0 && (
                <section>
                    <SectionLabel count={members.length}>Members</SectionLabel>
                    <div className="space-y-0.5 max-h-56 overflow-y-auto pr-1">
                        {members.map(m => (
                            <p key={m} title={m} className="flex items-center gap-2 text-xs font-mono text-ink-subtle truncate py-1">
                                <User size={11} className="text-ink-faint flex-shrink-0" />
                                {rdn(m)}
                            </p>
                        ))}
                    </div>
                </section>
            )}
        </div>
    )
}

export default function ObjectsPage() {
    const { session } = useSession()
    const [tab, setTab] = useState<Tab>('users')
    const [search, setSearch] = useState('')
    const [selected, setSelected] = useState<ADObject | null>(null)

    const objects: Record<Tab, ADObject[]> = {
        users: session?.users ?? [],
        groups: session?.groups ?? [],
        computers: session?.computers ?? [],
    }

    const filtered = useMemo(() => {
        const q = search.toLowerCase()
        return objects[tab].filter(o =>
            o.sam_account_name.toLowerCase().includes(q) ||
            (o.display_name ?? '').toLowerCase().includes(q) ||
            (o.description ?? '').toLowerCase().includes(q)
        )
    }, [objects, tab, search])

    const TABS: { id: Tab; label: string; count: number; type: string }[] = [
        { id: 'users', label: 'Users', count: objects.users.length, type: 'User' },
        { id: 'groups', label: 'Groups', count: objects.groups.length, type: 'Group' },
        { id: 'computers', label: 'Computers', count: objects.computers.length, type: 'Computer' },
    ]
    const total = objects.users.length + objects.groups.length + objects.computers.length
    const privileged = objects[tab].filter(o => o.attributes?.is_admin || o.attributes?.is_domain_controller).length

    return (
        <div className="flex flex-col lg:flex-row gap-5 lh-fill">
            {/* Left: list */}
            <div className="flex flex-col flex-1 min-w-0 min-h-[480px]">
                {/* Header */}
                <header className="mb-5 animate-lh-rise">
                    <p className="lh-label lh-eyebrow">Directory inventory</p>
                    <div className="flex items-end justify-between gap-4 flex-wrap">
                        <div>
                            <h1 className="lh-page-title">Object explorer</h1>
                            <p className="lh-page-desc">
                                Every user, group and computer collected from the domain. Select a row to inspect it.
                            </p>
                        </div>
                        <div className="flex items-baseline gap-2">
                            <AnimatedNumber value={total} className="text-3xl text-ink" />
                            <span className="text-xs text-ink-muted">objects total</span>
                        </div>
                    </div>
                </header>

                {/* Tabs + search */}
                <div className="flex flex-col md:flex-row md:items-center gap-3 mb-4 animate-lh-rise" style={{ animationDelay: '60ms' }}>
                    <div role="tablist" aria-label="Object type" className="inline-flex p-1 gap-1 rounded-lg bg-bg-card border border-bg-border">
                        {TABS.map(t => {
                            const active = tab === t.id
                            const color = typeStyle(t.type).color
                            return (
                                <button
                                    key={t.id}
                                    role="tab"
                                    aria-selected={active}
                                    onClick={() => { setTab(t.id); setSelected(null) }}
                                    className={clsx(
                                        'flex items-center gap-2 px-3.5 py-1.5 rounded-md text-sm font-medium transition-all duration-200 border',
                                        active
                                            ? 'bg-bg-raised text-ink border-bg-border shadow-panel'
                                            : 'text-ink-muted border-transparent hover:text-ink'
                                    )}
                                >
                                    <span className="w-1.5 h-1.5 rounded-full" style={{ background: color, opacity: active ? 1 : 0.5 }} />
                                    {t.label}
                                    <AnimatedNumber value={t.count} className={clsx('text-xs font-mono font-medium', active ? 'text-accent' : 'text-ink-faint')} />
                                </button>
                            )
                        })}
                    </div>

                    <div className="relative flex-1 min-w-0">
                        <Search size={15} className="absolute left-3.5 top-1/2 -translate-y-1/2 text-ink-faint pointer-events-none" />
                        <input
                            className="w-full h-10 pl-10 pr-9 rounded-md bg-bg-card border border-bg-border text-sm text-ink placeholder:text-ink-faint outline-none transition-colors focus:border-accent-border focus:ring-2 focus:ring-accent/20"
                            placeholder="Search by account name, display name or description"
                            aria-label="Search objects"
                            value={search}
                            onChange={e => setSearch(e.target.value)}
                        />
                        {search && (
                            <button onClick={() => setSearch('')} aria-label="Clear search"
                                className="absolute right-2 top-1/2 -translate-y-1/2 p-1 rounded text-ink-faint hover:text-ink hover:bg-bg-raised">
                                <X size={13} />
                            </button>
                        )}
                    </div>
                </div>

                {/* Result meta */}
                <div className="flex items-center gap-4 mb-2 px-1 text-xs text-ink-muted">
                    <span>Showing <span className="font-mono text-ink">{filtered.length}</span> of <span className="font-mono text-ink">{objects[tab].length}</span></span>
                    {privileged > 0 && (
                        <span className="inline-flex items-center gap-1.5">
                            <span className="w-1.5 h-1.5 rounded-full bg-accent" />
                            <span className="font-mono text-accent">{privileged}</span> privileged or high-value
                        </span>
                    )}
                </div>

                {/* Table */}
                <div className="lh-panel flex-1 overflow-auto p-0 min-h-[320px] animate-lh-rise" style={{ animationDelay: '120ms' }}>
                    <table className="w-full min-w-[760px] text-left border-collapse">
                        <thead className="sticky top-0 z-10 bg-bg-card/95 backdrop-blur">
                            <tr className="border-b border-bg-border">
                                <th className="lh-label font-medium py-3 pl-5 pr-4">Name</th>
                                <th className="lh-label font-medium py-3 px-4">Risk flags</th>
                                <th className="lh-label font-medium py-3 px-4">Status</th>
                                <th className="lh-label font-medium py-3 px-4">Description</th>
                                <th className="w-8" />
                            </tr>
                        </thead>
                        <tbody key={tab}>
                            {filtered.map((obj, i) => (
                                <ObjectRow
                                    key={obj.dn}
                                    obj={obj}
                                    index={i}
                                    isSelected={selected?.dn === obj.dn}
                                    onClick={() => setSelected(obj)}
                                />
                            ))}
                            {filtered.length === 0 && (
                                <tr>
                                    <td colSpan={5} className="py-16">
                                        <div className="flex flex-col items-center gap-2 text-center">
                                            <Search size={22} className="text-ink-faint" />
                                            <p className="text-sm text-ink-subtle">No objects match this filter</p>
                                            <p className="text-xs text-ink-faint">Try a shorter search or switch object type.</p>
                                        </div>
                                    </td>
                                </tr>
                            )}
                        </tbody>
                    </table>
                </div>
            </div>

            {/* Right: detail panel */}
            <aside className="w-full lg:w-[340px] flex-shrink-0">
                <div className="lh-panel h-full overflow-y-auto p-6 relative animate-lh-rise" style={{ animationDelay: '180ms' }}>
                    <span className="absolute left-0 top-6 bottom-6 w-px bg-gradient-to-b from-transparent via-accent/50 to-transparent" />
                    {selected ? (
                        <DetailPanel obj={selected} />
                    ) : (
                        <div className="flex flex-col items-center justify-center h-full min-h-[240px] text-center gap-3">
                            <div className="w-12 h-12 rounded-xl border border-bg-border bg-bg-raised flex items-center justify-center">
                                <Monitor size={20} className="text-ink-faint" />
                            </div>
                            <p className="text-sm font-medium text-ink-subtle">No object selected</p>
                            <p className="text-xs text-ink-faint max-w-[220px]">Pick a row from the table to see its properties, memberships and service names.</p>
                        </div>
                    )}
                </div>
            </aside>
        </div>
    )
}
