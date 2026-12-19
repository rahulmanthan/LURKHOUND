'use client'
import { Suspense } from 'react'
import { useRouter, useSearchParams } from 'next/navigation'
import clsx from 'clsx'
import { Swords, FlaskConical } from 'lucide-react'
import { useSession } from '@/context/SessionContext'
import { LiveDot } from '@/components/ui/motion'
import { AttackSimulator } from '@/components/simulator/AttackSimulator'
import { RemediationSimulator } from '@/components/simulator/RemediationSimulator'

const TABS = [
    { id: 'attack', label: 'Attack simulator', icon: Swords },
    { id: 'remediation', label: 'Remediation simulator', icon: FlaskConical },
] as const
type Tab = typeof TABS[number]['id']

function SimulatorInner() {
    const { session } = useSession()
    const params = useSearchParams()
    const router = useRouter()
    // "Simulate this fix" links (?fix=...) open the remediation tab
    const tab: Tab = params.get('tab') === 'remediation' || params.get('fix') ? 'remediation' : 'attack'
    const go = (t: Tab) => router.replace(t === 'attack' ? '/dashboard/simulator' : '/dashboard/simulator?tab=remediation', { scroll: false })

    return (
        <div className="space-y-6 pb-8">
            <header className="animate-lh-rise">
                <div className="lh-eyebrow">
                    <LiveDot color="#FF4D5E" size={6} />
                    <span className="lh-label">Purple-team lab · nothing runs against your network</span>
                </div>
                <h1 className="lh-page-title flex items-center gap-3">
                    <span className="inline-flex h-9 w-9 items-center justify-center rounded-lg border border-accent-border bg-accent-muted">
                        {tab === 'attack' ? <Swords size={18} className="text-accent" /> : <FlaskConical size={18} className="text-accent" />}
                    </span>
                    {tab === 'attack' ? 'Attack Simulator' : 'Remediation Simulator'}
                </h1>
                <p className="lh-page-desc">
                    {tab === 'attack'
                        ? 'Every common Active Directory attack, checked against this scan: whether it would work here and through which accounts, how it unfolds step by step, what it leaves in your logs, how to detect it and how to stop it.'
                        : 'Pick the fixes you are considering and see how many attack paths disappear and how far the risk score drops, before you change anything. Everything runs on a copy of the scan data.'}
                </p>
                <div className="mt-5 inline-flex rounded-lg border border-bg-border bg-bg-card p-1" role="tablist" aria-label="Simulator">
                    {TABS.map(t => (
                        <button key={t.id} role="tab" aria-selected={tab === t.id} onClick={() => go(t.id)}
                            className={clsx('inline-flex items-center gap-2 rounded-md px-3.5 py-2 text-[13.5px] font-medium transition-colors',
                                tab === t.id ? 'bg-bg-raised text-ink shadow-panel' : 'text-ink-faint hover:text-ink-subtle')}>
                            <t.icon size={14} className={tab === t.id ? 'text-accent' : ''} />{t.label}
                        </button>
                    ))}
                </div>
            </header>

            {!session ? (
                <div className="lh-panel p-10 text-center animate-lh-rise">
                    <Swords size={28} className="mx-auto text-accent opacity-70" />
                    <p className="mt-4 text-base text-ink">There is no active session yet.</p>
                    <p className="mt-1 text-sm text-ink-muted">Run a scan or import data first, then come back here.</p>
                </div>
            ) : tab === 'attack'
                ? <AttackSimulator onTryFixes={() => go('remediation')} />
                : <RemediationSimulator />}
        </div>
    )
}

export default function SimulatorPage() {
    return (
        <Suspense fallback={<div className="lh-shimmer h-64 rounded-xl border border-bg-line bg-bg-card" />}>
            <SimulatorInner />
        </Suspense>
    )
}
