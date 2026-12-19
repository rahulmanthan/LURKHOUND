'use client'
import { useState, useEffect } from 'react'
import {
    X, Shield, GitFork, Cpu, Network, Upload, Play, Boxes, BadgeCheck, FlaskConical, Layers, BellRing,
    FileText, KeyRound, Lock, Server, Eye, ExternalLink, Swords,
} from 'lucide-react'
import PantherIcon from '@/components/PantherIcon'

// Generated from the backend's technique mappings (mitre_mapping.py, adcs_kb.py, walkthrough_kb.py, exposure.py).
const MITRE_COVERAGE: { id: string; name: string; tactic: string }[] = [
    { id: "T1003", name: "OS Credential Dumping", tactic: "Credential Access" },
    { id: "T1003.001", name: "OS Credential Dumping: LSASS Memory", tactic: "Credential Access" },
    { id: "T1003.006", name: "OS Credential Dumping: DCSync", tactic: "Credential Access" },
    { id: "T1021", name: "Remote Services", tactic: "Lateral Movement" },
    { id: "T1021.002", name: "Remote Services: SMB/Windows Admin Shares", tactic: "Lateral Movement" },
    { id: "T1021.006", name: "Remote Services: Windows Remote Management", tactic: "Lateral Movement" },
    { id: "T1069", name: "Permission Groups Discovery", tactic: "Discovery" },
    { id: "T1069.002", name: "Permission Groups Discovery: Domain Groups", tactic: "Discovery" },
    { id: "T1078", name: "Valid Accounts", tactic: "Defense Evasion" },
    { id: "T1078.002", name: "Valid Accounts: Domain Accounts", tactic: "Defense Evasion" },
    { id: "T1078.003", name: "Valid Accounts: Local Accounts", tactic: "Defense Evasion" },
    { id: "T1087", name: "Account Discovery", tactic: "Discovery" },
    { id: "T1087.002", name: "Account Discovery: Domain Account", tactic: "Discovery" },
    { id: "T1098", name: "Account Manipulation", tactic: "Persistence" },
    { id: "T1098.001", name: "Account Manipulation: Additional Cloud Credentials", tactic: "Persistence" },
    { id: "T1110", name: "Brute Force", tactic: "Credential Access" },
    { id: "T1134", name: "Access Token Manipulation", tactic: "Defense Evasion" },
    { id: "T1134.005", name: "Access Token Manipulation: SID-History Injection", tactic: "Defense Evasion" },
    { id: "T1136", name: "Create Account", tactic: "Persistence" },
    { id: "T1136.002", name: "Create Account: Domain Account", tactic: "Persistence" },
    { id: "T1187", name: "Forced Authentication", tactic: "Credential Access" },
    { id: "T1207", name: "Rogue Domain Controller", tactic: "Defense Evasion" },
    { id: "T1210", name: "Exploitation of Remote Services", tactic: "Lateral Movement" },
    { id: "T1222", name: "File and Directory Permissions Modification", tactic: "Defense Evasion" },
    { id: "T1222.001", name: "File and Directory Permissions Modification: Windows", tactic: "Defense Evasion" },
    { id: "T1482", name: "Domain Trust Discovery", tactic: "Discovery" },
    { id: "T1484", name: "Domain Policy Modification", tactic: "Defense Evasion" },
    { id: "T1484.001", name: "Domain Policy Modification: Group Policy Object Modification", tactic: "Defense Evasion" },
    { id: "T1550", name: "Use Alternate Authentication Material", tactic: "Defense Evasion" },
    { id: "T1550.002", name: "Use Alternate Authentication Material: Pass the Hash", tactic: "Defense Evasion" },
    { id: "T1550.003", name: "Use Alternate Authentication Material: Pass the Ticket", tactic: "Defense Evasion" },
    { id: "T1552", name: "Unsecured Credentials", tactic: "Credential Access" },
    { id: "T1557", name: "Adversary-in-the-Middle", tactic: "Credential Access" },
    { id: "T1558", name: "Steal or Forge Kerberos Tickets", tactic: "Credential Access" },
    { id: "T1558.001", name: "Steal or Forge Kerberos Tickets: Golden Ticket", tactic: "Credential Access" },
    { id: "T1558.003", name: "Steal or Forge Kerberos Tickets: Kerberoasting", tactic: "Credential Access" },
    { id: "T1558.004", name: "Steal or Forge Kerberos Tickets: AS-REP Roasting", tactic: "Credential Access" },
    { id: "T1574", name: "Hijack Execution Flow", tactic: "Defense Evasion" },
    { id: "T1649", name: "Steal or Forge Authentication Certificates", tactic: "Credential Access" },
]

const TACTIC_COLOR: Record<string, string> = {
    'Credential Access': '#F5B941', 'Privilege Escalation': '#FF4D5E', 'Lateral Movement': '#FF8A3D',
    'Defense Evasion': '#B6A3F0', Persistence: '#7FA7D9', Discovery: '#54D98C',
}

const CAPABILITIES = [
    { icon: Network, title: 'Real ACL collection', desc: 'Parses security descriptors: GenericAll, WriteDACL, DCSync, gMSA and LAPS readers, RBCD, delegation' },
    { icon: Upload, title: 'SharpHound import', desc: 'Collected sessions and local admins (HasSession, AdminTo, CanRDP, PSRemote, DCOM) instead of guesses' },
    { icon: GitFork, title: 'Attack paths', desc: 'Every route to Tier 0, ranked by how easy each step is to abuse, re-rankable by attacker profile' },
    { icon: Play, title: 'Attack replay', desc: 'Animated hop-by-hop walkthrough with timing, log events and the fix for each step' },
    { icon: Boxes, title: '3D permission graph', desc: 'A distinct shape per object type; click any object for what it is and what it connects to' },
    { icon: BadgeCheck, title: 'AD CS (ESC1–ESC9, ESC13–ESC15)', desc: 'Certificate template, CA and certificate-mapping misconfigurations that hand out domain admin' },
    { icon: Eye, title: 'Evidence for every claim', desc: 'The exact permission entry or attribute behind each finding and step, plus a read-only command to confirm it' },
    { icon: Swords, title: 'Attack simulator', desc: 'Every common AD attack checked against your scan: exposed or not, how it unfolds, the log records it leaves, Sigma rules and fixes' },
    { icon: FlaskConical, title: 'Remediation simulator', desc: 'Apply fixes to a copy of the graph and watch paths and the risk score drop' },
    { icon: Layers, title: 'Tiering & compliance', desc: 'Tier 0/1/2 violations, ISO 27001, NIST 800-53 and CIS v8 mapping' },
    { icon: BellRing, title: 'Drift alerts', desc: 'Scan-over-scan changes with optional Slack, Teams or webhook notifications' },
    { icon: FileText, title: 'Reports & exports', desc: 'Assessment report (HTML, PDF, JSON), Sigma rules, BloodHound JSON' },
]

const SECURITY = [
    { icon: KeyRound, title: 'Operator login', desc: 'Every API route and the live scan channel need the operator token; the browser keeps it in an HttpOnly cookie.' },
    { icon: Lock, title: 'Verified encryption to AD', desc: 'LDAPS or StartTLS with the domain controller certificate checked by default; plaintext binds are refused.' },
    { icon: Shield, title: 'No stored secrets', desc: 'Domain passwords are used once to bind and never written to disk or logs.' },
    { icon: Server, title: 'Local by default', desc: 'The API listens on 127.0.0.1 unless you choose otherwise; session ids are redacted from logs.' },
    { icon: Eye, title: 'Read-only', desc: 'LurkHound only reads the directory. Nothing is exploited and nothing is changed.' },
]

const SHORTCUTS = [
    { keys: ['Ctrl', 'K'], action: 'Search objects, paths and findings' },
    { keys: ['Ctrl', 'E'], action: 'Open the report export' },
    { keys: ['←', '→'], action: 'Step through an attack path' },
    { keys: ['Esc'], action: 'Close dialogs and drawers' },
]

const STATS = [
    [String(MITRE_COVERAGE.length), 'ATT&CK techniques'],
    ['57', 'finding types'],
    ['27', 'attack edge types'],
    ['3', 'compliance frameworks'],
] as const

type Tab = 'about' | 'capabilities' | 'security' | 'mitre' | 'shortcuts'

export function AboutModal({ open, onClose }: { open: boolean; onClose: () => void }) {
    const [tab, setTab] = useState<Tab>('about')

    useEffect(() => {
        if (!open) return
        const h = (e: KeyboardEvent) => { if (e.key === 'Escape') onClose() }
        window.addEventListener('keydown', h)
        return () => window.removeEventListener('keydown', h)
    }, [open, onClose])

    if (!open) return null

    const TABS: [Tab, string, number?][] = [
        ['about', 'Overview'], ['capabilities', 'Capabilities', CAPABILITIES.length], ['security', 'Security'],
        ['mitre', 'ATT&CK', MITRE_COVERAGE.length], ['shortcuts', 'Shortcuts'],
    ]
    const byTactic = MITRE_COVERAGE.reduce<Record<string, typeof MITRE_COVERAGE>>((acc, t) => {
        (acc[t.tactic] ||= []).push(t); return acc
    }, {})

    return (
        <div className="fixed inset-0 z-[9990] flex items-center justify-center bg-black/60 p-3 sm:p-4 backdrop-blur-md animate-lh-fade" onClick={onClose}>
            <div
                role="dialog"
                aria-modal="true"
                aria-label="About LurkHound"
                onClick={e => e.stopPropagation()}
                className="relative flex max-h-[88vh] w-full max-w-[720px] flex-col overflow-hidden rounded-xl border border-bg-border bg-bg-card shadow-panel animate-lh-rise"
            >
                <div className="absolute inset-x-0 top-0 h-px bg-gradient-to-r from-transparent via-accent/70 to-transparent" />

                {/* Header */}
                <div className="flex items-start justify-between gap-4 px-5 sm:px-7 pb-5 pt-6">
                    <div className="flex items-center gap-4 min-w-0">
                        <div className="flex h-12 w-12 flex-shrink-0 items-center justify-center rounded-xl border border-accent-border bg-accent-muted shadow-glow">
                            <PantherIcon size={24} className="text-accent" />
                        </div>
                        <div className="min-w-0">
                            <div className="flex items-center gap-2">
                                <h2 className="font-display text-[22px] font-bold tracking-[0.08em] text-ink">LURKHOUND</h2>
                                <span className="rounded-md border border-bg-border bg-bg-raised px-1.5 py-0.5 font-mono text-[11px] text-ink-muted">v1.0.0</span>
                            </div>
                            <p className="mt-0.5 text-[13.5px] text-ink-muted">Active Directory attack-path discovery and remediation</p>
                        </div>
                    </div>
                    <button onClick={onClose} aria-label="Close" className="rounded-md p-1.5 text-ink-faint transition-colors hover:bg-bg-raised hover:text-ink">
                        <X size={18} />
                    </button>
                </div>

                {/* Tabs */}
                <div className="flex gap-1 overflow-x-auto border-b border-bg-line px-3 sm:px-5" role="tablist">
                    {TABS.map(([key, label, count]) => (
                        <button
                            key={key}
                            role="tab"
                            aria-selected={tab === key}
                            onClick={() => setTab(key)}
                            className={`relative whitespace-nowrap px-3 py-2.5 text-[13.5px] font-medium transition-colors ${tab === key ? 'text-ink' : 'text-ink-faint hover:text-ink-subtle'}`}
                        >
                            {label}
                            {count != null && <span className="lh-num ml-1.5 text-[11px] text-ink-faint">{count}</span>}
                            {tab === key && <span className="absolute inset-x-3 -bottom-px h-0.5 rounded-full bg-accent" />}
                        </button>
                    ))}
                </div>

                {/* Content */}
                <div key={tab} className="flex-1 overflow-y-auto px-5 sm:px-7 py-5 animate-lh-fade">
                    {tab === 'about' && (
                        <div className="space-y-5">
                            <p className="text-[14px] leading-relaxed text-ink-subtle">
                                LurkHound reads your Active Directory, builds a permission graph and shows every route an
                                attacker could take from an ordinary account to domain control. Each route comes with an
                                animated replay, the Windows events it would leave behind and the change that closes it,
                                ranked so the few fixes that remove the most risk come first.
                            </p>
                            <div className="grid grid-cols-2 sm:grid-cols-4 divide-x divide-bg-border rounded-lg border border-bg-border bg-bg-base py-3.5">
                                {STATS.map(([v, l]) => (
                                    <div key={l} className="px-3 text-center">
                                        <p className="lh-num font-display text-[22px] font-semibold text-ink">{v}</p>
                                        <p className="text-[12px] text-ink-faint">{l}</p>
                                    </div>
                                ))}
                            </div>
                            <div>
                                <p className="lh-label mb-2.5">How it works</p>
                                <ol className="grid gap-2 sm:grid-cols-4">
                                    {[
                                        ['Collect', 'LDAP over TLS, or import SharpHound'],
                                        ['Graph', 'Memberships, ACLs, sessions, delegation, AD CS'],
                                        ['Analyse', 'Paths to Tier 0, findings, tiering, compliance'],
                                        ['Fix', 'Simulate, prioritise and export the report'],
                                    ].map(([t, d], i) => (
                                        <li key={t} className="rounded-lg border border-bg-border bg-bg-raised p-3">
                                            <p className="font-mono text-[11px] text-accent">{String(i + 1).padStart(2, '0')}</p>
                                            <p className="mt-0.5 text-[13.5px] font-semibold text-ink">{t}</p>
                                            <p className="mt-0.5 text-[12.5px] leading-snug text-ink-muted">{d}</p>
                                        </li>
                                    ))}
                                </ol>
                            </div>
                            <div className="flex flex-wrap items-center gap-x-4 gap-y-1 border-t border-bg-line pt-4 text-[12.5px] text-ink-faint">
                                <span className="flex items-center gap-2"><Cpu size={13} /> FastAPI · Python 3.10+ · Next.js 16 · TypeScript</span>
                                <span>Windows &amp; Linux</span>
                            </div>
                        </div>
                    )}
                    {tab === 'capabilities' && (
                        <ul className="grid gap-2.5 sm:grid-cols-2 lh-stagger">
                            {CAPABILITIES.map(c => (
                                <li key={c.title} className="flex gap-3 rounded-lg border border-bg-border bg-bg-raised p-3.5 transition-colors hover:border-accent-border">
                                    <c.icon size={16} className="mt-0.5 flex-shrink-0 text-accent" />
                                    <div>
                                        <p className="text-[13.5px] font-semibold text-ink">{c.title}</p>
                                        <p className="mt-0.5 text-[12.5px] leading-snug text-ink-muted">{c.desc}</p>
                                    </div>
                                </li>
                            ))}
                        </ul>
                    )}
                    {tab === 'security' && (
                        <ul className="space-y-2.5 lh-stagger">
                            {SECURITY.map(c => (
                                <li key={c.title} className="flex gap-3 rounded-lg border border-bg-border bg-bg-raised p-3.5">
                                    <span className="flex h-8 w-8 flex-shrink-0 items-center justify-center rounded-md border border-ok/30 bg-ok-muted">
                                        <c.icon size={15} className="text-ok" />
                                    </span>
                                    <div>
                                        <p className="text-[13.5px] font-semibold text-ink">{c.title}</p>
                                        <p className="mt-0.5 text-[13px] leading-relaxed text-ink-muted">{c.desc}</p>
                                    </div>
                                </li>
                            ))}
                        </ul>
                    )}
                    {tab === 'mitre' && (
                        <div className="space-y-5">
                            <p className="text-[13px] text-ink-muted">Techniques LurkHound can attribute to its findings and attack-path steps, grouped by primary tactic.</p>
                            {Object.entries(byTactic).sort((a, b) => b[1].length - a[1].length).map(([tactic, list]) => (
                                <div key={tactic}>
                                    <p className="mb-2 flex items-center gap-2 text-[12px] font-semibold uppercase tracking-[0.12em]" style={{ color: TACTIC_COLOR[tactic] ?? '#A3A3AE' }}>
                                        <span className="h-1.5 w-1.5 rounded-full" style={{ background: TACTIC_COLOR[tactic] ?? '#A3A3AE' }} />
                                        {tactic} <span className="font-mono text-ink-faint">{list.length}</span>
                                    </p>
                                    <ul className="divide-y divide-bg-line rounded-lg border border-bg-border">
                                        {list.map(t => (
                                            <li key={t.id}>
                                                <a href={`https://attack.mitre.org/techniques/${t.id.replace('.', '/')}/`} target="_blank" rel="noreferrer"
                                                    className="group flex items-center gap-3 px-3 py-2 transition-colors hover:bg-bg-raised">
                                                    <span className="w-[82px] flex-shrink-0 rounded-md border border-accent-border bg-accent-muted px-2 py-0.5 text-center font-mono text-[11.5px] font-medium text-accent">{t.id}</span>
                                                    <span className="flex-1 text-[13px] text-ink-subtle group-hover:text-ink">{t.name}</span>
                                                    <ExternalLink size={12} className="text-ink-faint opacity-0 transition-opacity group-hover:opacity-100" />
                                                </a>
                                            </li>
                                        ))}
                                    </ul>
                                </div>
                            ))}
                        </div>
                    )}
                    {tab === 'shortcuts' && (
                        <ul className="divide-y divide-bg-line">
                            {SHORTCUTS.map(s => (
                                <li key={s.action} className="flex items-center justify-between gap-4 py-3">
                                    <span className="text-[14px] text-ink-subtle">{s.action}</span>
                                    <span className="flex gap-1">
                                        {s.keys.map(k => (
                                            <kbd key={k} className="min-w-[30px] rounded-md border border-bg-border bg-bg-raised px-2 py-1 text-center font-mono text-[12px] text-ink-muted">{k}</kbd>
                                        ))}
                                    </span>
                                </li>
                            ))}
                        </ul>
                    )}
                </div>

                {/* Footer */}
                <div className="flex flex-wrap items-center justify-between gap-2 border-t border-bg-line bg-bg-base/60 px-5 sm:px-7 py-3 text-[12px] text-ink-faint">
                    <span>For authorised security assessments only</span>
                    <span>LurkHound Team</span>
                </div>
            </div>
        </div>
    )
}
