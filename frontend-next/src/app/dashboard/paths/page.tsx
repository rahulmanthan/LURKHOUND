'use client'
import { useState, useMemo, useEffect } from 'react'
import { useSession } from '@/context/SessionContext'
import { AttackPath, AttackerProfile, getProfiles, getRankedPaths } from '@/lib/api'
import { ChevronDown, ArrowRight, Route, Crosshair, ExternalLink, AlertTriangle, Layers } from 'lucide-react'
import clsx from 'clsx'
import PathWalkthrough from '@/components/PathWalkthrough'
import type { Lookups } from '@/components/attack-replay/model'
import { AnimatedNumber, SeverityBadge, SEVERITY } from '@/components/ui/motion'
import {
    A04Styles, Segmented, TechniqueTag, MitreChip, nodeStyle,
    CRIMSON, ORANGE, AMBER,
} from '@/components/attack-paths/kit'

// Path type → label & color (Crimson Ops severity hues)
const PATH_META: Record<string, { label: string; color: string }> = {
    dcsync_risk: { label: 'DCSync / Golden Ticket', color: CRIMSON },
    admin_to_dc: { label: 'Admin to DC', color: CRIMSON },
    admin_to_workstation: { label: 'Lateral Movement', color: ORANGE },
    kerberoast_escalation: { label: 'Kerberoasting', color: AMBER },
    generic_all_abuse: { label: 'GenericAll Abuse', color: CRIMSON },
    write_dacl_abuse: { label: 'WriteDACL Abuse', color: ORANGE },
    write_owner_abuse: { label: 'WriteOwner Abuse', color: ORANGE },
    generic_write_abuse: { label: 'GenericWrite Abuse', color: AMBER },
    nested_group_da_escalation: { label: 'Nested Group to DA', color: ORANGE },
    user_to_domain_admin: { label: 'Privilege Escalation', color: CRIMSON },
    unconstrained_delegation: { label: 'Unconstrained Delegation', color: AMBER },
    stale_privileged_credential: { label: 'Stale Credentials', color: ORANGE },
    constrained_delegation: { label: 'Constrained Delegation', color: AMBER },
    rbcd_abuse: { label: 'RBCD', color: ORANGE },
    gpo_abuse: { label: 'GPO Abuse', color: CRIMSON },
    adcs_esc1: { label: 'AD CS ESC1', color: CRIMSON },
    adcs_esc2: { label: 'AD CS ESC2', color: ORANGE },
    adcs_esc3: { label: 'AD CS ESC3', color: ORANGE },
    adcs_esc4: { label: 'AD CS ESC4', color: CRIMSON },
    adcs_esc5: { label: 'AD CS ESC5', color: CRIMSON },
    adcs_esc6: { label: 'AD CS ESC6', color: CRIMSON },
    adcs_esc7: { label: 'AD CS ESC7', color: CRIMSON },
    adcs_esc8: { label: 'AD CS ESC8', color: ORANGE },
}

/** Shown until /api/profiles answers (and kept if it never does). */
const FALLBACK_PROFILES: AttackerProfile[] = [
    { id: 'balanced', label: 'Balanced', description: 'Default ranking from the scan: severity first, then exploit cost.' },
    { id: 'stealthy', label: 'Stealthy', description: 'Prefers quiet paths that generate few log events, even over louder critical ones.' },
    { id: 'smash_and_grab', label: 'Smash and grab', description: 'Prefers the fastest, easiest route in and ignores how much noise it makes.' },
    { id: 'opportunistic', label: 'Opportunistic', description: 'Prefers short paths that start from ordinary, low-privilege accounts.' },
]

const sevColor = (sev: string) => SEVERITY[(sev || '').toLowerCase() as keyof typeof SEVERITY]?.color ?? '#8B8B97'
const easeHue = (e?: string) => (e === 'Easy' ? CRIMSON : e === 'Moderate' ? AMBER : e ? '#54D98C' : '#8B8B97')

function PathTypeBadge({ pathType }: { pathType: string }) {
    const m = PATH_META[pathType]
    if (!m) return null
    return <TechniqueTag label={m.label} color={m.color} />
}

/* ── Main page ───────────────────────────────────────────────── */
const ALL_TYPES = [
    { value: 'ALL', label: 'All techniques' },
    ...Object.entries(PATH_META).map(([v, m]) => ({ value: v, label: m.label })),
]
const SEVERITIES = ['ALL', 'Critical', 'High', 'Medium', 'Low']

export default function PathsPage() {
    const { session } = useSession()
    const [sevFilter, setSevFilter] = useState('ALL')
    const [typeFilter, setTypeFilter] = useState('ALL')
    const [selected, setSelected] = useState<AttackPath | null>(null)
    const [profiles, setProfiles] = useState<AttackerProfile[]>(FALLBACK_PROFILES)
    const [profile, setProfile] = useState('balanced')
    const [ranked, setRanked] = useState<AttackPath[] | null>(null)
    const [profileError, setProfileError] = useState<string | null>(null)

    useEffect(() => {
        let cancelled = false
        getProfiles()
            .then(d => { if (!cancelled && d.profiles?.length) setProfiles(d.profiles) })
            .catch(() => { /* keep the fallback list */ })
        return () => { cancelled = true }
    }, [])

    useEffect(() => {
        let cancelled = false
        setProfileError(null)
        if (profile === 'balanced') { setRanked(null); return }
        getRankedPaths(profile)
            .then(d => { if (!cancelled) setRanked(d.attack_paths) })
            .catch(e => {
                if (!cancelled) {
                    setRanked(null)
                    setProfileError(e instanceof Error ? e.message : 'Profile ranking failed')
                }
            })
        return () => { cancelled = true }
    }, [profile])

    const basePaths = useMemo(() => session?.attack_paths ?? [], [session])
    const paths = ranked ?? basePaths
    // Walkthrough API addresses a path by its position in the ORIGINAL scan list,
    // not the filtered or profile-ranked one — match re-ranked paths back by chain.
    const selectedIndex = useMemo(() => {
        if (!selected) return -1
        const direct = basePaths.indexOf(selected)
        if (direct >= 0) return direct
        return basePaths.findIndex(p => p.chain === selected.chain)
    }, [selected, basePaths])

    const filtered = useMemo(() => paths.filter(p =>
        (sevFilter === 'ALL' || p.severity === sevFilter) &&
        (typeFilter === 'ALL' || p.path_type === typeFilter)
    ), [paths, sevFilter, typeFilter])

    // Severity counts for the chips (respect the technique filter only, so chips stay meaningful)
    const sevCounts = useMemo(() => {
        const c: Record<string, number> = { ALL: 0, Critical: 0, High: 0, Medium: 0, Low: 0 }
        paths.forEach(p => {
            if (typeFilter !== 'ALL' && p.path_type !== typeFilter) return
            c.ALL++
            if (p.severity in c) c[p.severity]++
        })
        return c
    }, [paths, typeFilter])

    const activeProfile = profiles.find(pr => pr.id === profile)

    const lookups = useMemo<Lookups>(() => {
        const dcs = new Set<string>(), hvts = new Set<string>()
        for (const n of session?.graph?.nodes ?? []) {
            const names = [n.sam, n.label].filter(Boolean).map(x => String(x).toUpperCase())
            if (n.is_domain_controller) names.forEach(x => dcs.add(x))
            if (n.is_hvt) names.forEach(x => hvts.add(x))
        }
        return { isDC: name => dcs.has(name.toUpperCase()), isHvt: name => hvts.has(name.toUpperCase()) }
    }, [session])

    return (
        <div className="flex flex-col lg:flex-row gap-5 lg:gap-6 lh-fill font-sans">
            <A04Styles />

            {/* ── Left: list ─────────────────────────────────── */}
            <aside className="w-full lg:w-[340px] xl:w-[372px] flex-shrink-0 flex flex-col min-h-0">
                <header className="animate-lh-rise mb-5">
                    <p className="lh-label lh-eyebrow"><Route size={12} className="text-accent" /> Investigation</p>
                    <div className="flex items-end justify-between">
                        <h1 className="lh-page-title">Attack paths</h1>
                        <div className="text-right leading-none">
                            <AnimatedNumber value={filtered.length} className="text-[28px] text-ink" />
                            <span className="ml-1.5 text-[12px] text-ink-muted">of {paths.length}</span>
                        </div>
                    </div>
                </header>

                {/* Attacker profile */}
                <section className="animate-lh-rise mb-4" style={{ animationDelay: '60ms' }}>
                    <p className="lh-label mb-2">Rank as attacker</p>
                    <Segmented
                        size="sm"
                        fill
                        className="!grid grid-cols-2"
                        value={profile}
                        onChange={setProfile}
                        options={profiles.map(pr => ({ id: pr.id, label: pr.label, title: pr.description }))}
                    />
                    <p key={profile} className="animate-lh-fade text-[12px] text-ink-muted mt-2 leading-relaxed min-h-[36px]">
                        {activeProfile?.description}
                    </p>
                    {profileError && (
                        <p className="flex items-center gap-1.5 text-[12px] mt-1 text-accent">
                            <AlertTriangle size={12} /> {profileError}
                        </p>
                    )}
                </section>

                {/* Filters */}
                <section className="animate-lh-rise mb-4 space-y-2.5" style={{ animationDelay: '120ms' }}>
                    <div className="flex flex-wrap gap-1.5" role="group" aria-label="Filter by severity">
                        {SEVERITIES.map(s => {
                            const on = sevFilter === s
                            const c = s === 'ALL' ? '#ECECF1' : sevColor(s)
                            return (
                                <button
                                    key={s}
                                    onClick={() => setSevFilter(s)}
                                    aria-pressed={on}
                                    className={clsx('inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 text-[11.5px] font-medium transition-all duration-200',
                                        on ? 'text-ink' : 'border-bg-border bg-bg-card text-ink-muted hover:text-ink hover:border-[#2A2A33]')}
                                    style={on ? { borderColor: `${c}66`, background: `${c}14` } : undefined}
                                >
                                    {s !== 'ALL' && <span className="h-1.5 w-1.5 rounded-full" style={{ background: c }} />}
                                    {s === 'ALL' ? 'All' : s}
                                    <span className="font-mono text-[11px] text-ink-faint tabular-nums">{sevCounts[s] ?? 0}</span>
                                </button>
                            )
                        })}
                    </div>
                    <div className="relative">
                        <Layers size={13} className="absolute left-3 top-1/2 -translate-y-1/2 text-ink-faint pointer-events-none" />
                        <select
                            value={typeFilter}
                            onChange={e => setTypeFilter(e.target.value)}
                            aria-label="Filter by technique"
                            className="w-full appearance-none rounded-md border border-bg-border bg-bg-card pl-8 pr-8 py-2 text-[12.5px] text-ink-subtle outline-none transition-colors hover:border-[#2A2A33] focus:border-accent-border"
                        >
                            {ALL_TYPES.map(t => <option key={t.value} value={t.value}>{t.label}</option>)}
                        </select>
                        <ChevronDown size={14} className="absolute right-3 top-1/2 -translate-y-1/2 text-ink-faint pointer-events-none" />
                    </div>
                </section>

                {/* Cards */}
                <div className="flex-1 min-h-0 max-h-[46vh] lg:max-h-none overflow-y-auto space-y-2 pr-1 -mr-1 pb-4">
                    {filtered.map((p, i) => {
                        const isSel = selected === p
                        const sc = sevColor(p.severity)
                        const src = nodeStyle(p.edges?.[0]?.from_type ?? 'User')
                        return (
                            <button
                                key={`${profile}-${sevFilter}-${typeFilter}-${i}`}
                                onClick={() => { setSelected(p) }}
                                className={clsx(
                                    'group animate-lh-rise relative w-full text-left rounded-xl border p-4 pl-[18px] transition-all duration-200 overflow-hidden',
                                    isSel
                                        ? 'border-accent-border bg-accent-deep shadow-glow'
                                        : 'border-bg-border bg-bg-card hover:border-[#2A2A33] hover:bg-bg-raised',
                                )}
                                style={{ animationDelay: `${Math.min(i, 14) * 40}ms` }}
                            >
                                <span className={clsx('absolute left-0 top-3 bottom-3 w-[3px] rounded-r-full transition-opacity',
                                    isSel ? 'opacity-100' : 'opacity-50 group-hover:opacity-80')}
                                    style={{ background: isSel ? CRIMSON : sc }} />
                                <div className="flex items-center gap-2 mb-2.5 flex-wrap">
                                    <SeverityBadge level={p.severity} />
                                    <PathTypeBadge pathType={p.path_type} />
                                </div>
                                <div className="flex items-center gap-2 mb-2 text-[11.5px]">
                                    {p.ease && (
                                        <span className="font-semibold" style={{ color: easeHue(p.ease) }}>{p.ease}</span>
                                    )}
                                    {p.ease && <span className="text-ink-faint">·</span>}
                                    <span className="text-ink-muted">
                                        {p.length === 0 ? 'Configuration risk' : `${p.length} hop${p.length !== 1 ? 's' : ''}`}
                                    </span>
                                    {p.profile_score != null && profile !== 'balanced' && (
                                        <span className="ml-auto font-mono text-[11px] text-ink-muted rounded border border-bg-border px-1.5 py-0.5">
                                            score <span className="text-ink">{p.profile_score}</span>
                                        </span>
                                    )}
                                </div>
                                <div className="flex items-center gap-2 mb-2 min-w-0">
                                    <span className="font-mono text-[12.5px] font-semibold truncate max-w-[45%]" style={{ color: src.fg }}>{p.source}</span>
                                    <ArrowRight size={12} className={clsx('flex-shrink-0', isSel ? 'text-accent' : 'text-ink-faint')} />
                                    <span className="font-mono text-[12.5px] font-semibold truncate" style={{ color: '#FF6B79' }}>{p.target}</span>
                                </div>
                                <p className="text-[12px] text-ink-muted line-clamp-2 leading-relaxed">{p.description}</p>
                                {p.mitre_techniques?.length > 0 && (
                                    <div className="flex gap-1.5 mt-3 flex-wrap">
                                        {p.mitre_techniques.slice(0, 3).map(t => <MitreChip key={t.id} id={t.id} />)}
                                        {p.mitre_techniques.length > 3 && (
                                            <span className="text-[11px] font-mono text-ink-faint self-center">+{p.mitre_techniques.length - 3}</span>
                                        )}
                                    </div>
                                )}
                            </button>
                        )
                    })}
                    {filtered.length === 0 && (
                        <div className="animate-lh-fade flex flex-col items-center justify-center h-44 rounded-xl border border-dashed border-bg-border text-center px-6">
                            <Crosshair size={18} className="text-ink-faint" />
                            <p className="mt-2 text-[13px] text-ink-subtle">No paths match these filters</p>
                            <p className="mt-0.5 text-[12px] text-ink-faint">Try a different severity or technique.</p>
                        </div>
                    )}
                </div>
            </aside>

            {/* ── Right: detail ──────────────────────────────── */}
            <main className="flex-1 min-w-0 lg:overflow-y-auto flex flex-col gap-4 pb-6">
                {selected ? (
                    <div key={selected.chain + profile} className="flex flex-col gap-4">
                        {/* Header + Description */}
                        <section className="lh-panel animate-lh-rise relative overflow-hidden p-4 sm:p-6">
                            <div className="pointer-events-none absolute inset-x-0 top-0 h-px"
                                style={{ background: `linear-gradient(90deg, transparent, ${sevColor(selected.severity)}AA, transparent)` }} />
                            <div className="flex flex-wrap items-start gap-4">
                                <div className="min-w-0 flex-1">
                                    <div className="flex items-center gap-2 flex-wrap mb-3">
                                        <SeverityBadge level={selected.severity} />
                                        <PathTypeBadge pathType={selected.path_type} />
                                        <span className="font-mono text-[11px] text-ink-muted rounded-md border border-bg-border px-2 py-[3px]">
                                            {selected.length === 0 ? 'Configuration risk' : `${selected.length}-hop path`}
                                        </span>
                                        {selected.ease && (
                                            <span className="text-[11.5px] font-semibold" style={{ color: easeHue(selected.ease) }}>
                                                {selected.ease} for attacker
                                            </span>
                                        )}
                                    </div>
                                    <h2 className="flex items-center gap-2.5 flex-wrap font-mono text-[17px] font-semibold leading-snug">
                                        <span style={{ color: nodeStyle(selected.edges?.[0]?.from_type ?? 'User').fg }}>{selected.source}</span>
                                        <ArrowRight size={16} className="text-accent" />
                                        <span style={{ color: '#FF6B79' }}>{selected.target}</span>
                                    </h2>
                                    <p className="mt-3 text-[14px] text-ink-subtle leading-relaxed max-w-3xl">{selected.description}</p>
                                </div>
                            </div>
                        </section>

                        {selectedIndex >= 0 && (
                            <PathWalkthrough key={selectedIndex} pathIndex={selectedIndex} lookups={lookups} severity={selected.severity} />
                        )}

                            {/* MITRE ATT&CK */}
                            {selected.mitre_techniques?.length > 0 && (
                                <section className="lh-panel animate-lh-rise p-6" style={{ animationDelay: '180ms' }}>
                                    <header className="flex items-center gap-3 mb-4">
                                        <h3 className="lh-label">MITRE ATT&amp;CK</h3>
                                        <span className="font-mono text-[11px] text-ink-faint">{selected.mitre_techniques.length} technique{selected.mitre_techniques.length !== 1 ? 's' : ''}</span>
                                    </header>
                                    <div className="grid gap-2.5 lg:grid-cols-2 lh-stagger">
                                        {selected.mitre_techniques.map(t => (
                                            <a
                                                key={t.id}
                                                href={t.url}
                                                target="_blank"
                                                rel="noreferrer"
                                                className="group flex items-start gap-3 rounded-lg border border-bg-border bg-bg-raised p-3.5 transition-colors hover:border-accent-border"
                                            >
                                                <MitreChip id={t.id} />
                                                <div className="min-w-0 flex-1">
                                                    <p className="flex items-center gap-1.5 text-[13.5px] font-semibold text-ink group-hover:text-accent transition-colors">
                                                        {t.name}
                                                        <ExternalLink size={11} className="opacity-0 group-hover:opacity-100 transition-opacity" />
                                                    </p>
                                                    <p className="text-[11px] font-mono uppercase tracking-[0.12em] text-ink-faint mt-0.5">{t.tactic}</p>
                                                    <p className="text-[12.5px] text-ink-muted mt-1.5 line-clamp-2 leading-relaxed">{t.description}</p>
                                                </div>
                                            </a>
                                        ))}
                                    </div>
                                </section>
                            )}
                    </div>
                ) : (
                    <div className="lh-panel animate-lh-fade flex-1 flex flex-col items-center justify-center text-center p-10">
                        <div className="relative flex h-14 w-14 items-center justify-center rounded-xl border border-accent-border bg-accent-deep">
                            <span className="absolute inset-0 rounded-xl animate-lh-ping" style={{ background: 'rgba(255,77,94,0.10)' }} />
                            <GitForkIcon />
                        </div>
                        <p className="mt-5 font-display text-[18px] font-semibold text-ink">Pick a path to investigate</p>
                        <p className="mt-1.5 text-[13px] text-ink-muted max-w-sm leading-relaxed">
                            Select an attack path from the list to see the full chain, how an attacker would walk it,
                            and what defenders would see at each step.
                        </p>
                    </div>
                )}
            </main>
        </div>
    )
}

function GitForkIcon() {
    return (
        <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="#FF4D5E" strokeWidth="2"
            strokeLinecap="round" strokeLinejoin="round" className="relative">
            <circle cx="12" cy="18" r="3" /><circle cx="6" cy="6" r="3" /><circle cx="18" cy="6" r="3" />
            <path d="M18 9v2c0 .6-.4 1-1 1H7c-.6 0-1-.4-1-1V9" /><line x1="12" y1="12" x2="12" y2="15" />
        </svg>
    )
}
