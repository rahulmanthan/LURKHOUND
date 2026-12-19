'use client'
import { useState, useEffect, useCallback, ReactNode } from 'react'
import { X, Shield, GitFork, AlertTriangle, Crosshair, ArrowLeft, ArrowRight } from 'lucide-react'
import PantherIcon from '@/components/PantherIcon'

const STEPS = [
    {
        title: 'Welcome to LurkHound',
        desc: 'Your Active Directory reconnaissance and attack-path discovery dashboard.',
        icon: PantherIcon,
    },
    {
        title: 'Enter Credentials',
        desc: 'Provide your AD domain, DC IP, username and password to begin enumeration.',
        icon: Shield,
    },
    {
        title: 'Explore Attack Paths',
        desc: 'Visualize privilege escalation chains from users to high-value targets.',
        icon: GitFork,
    },
    {
        title: 'Review Findings',
        desc: 'Identify misconfigurations and get step-by-step remediation guidance with PowerShell commands.',
        icon: AlertTriangle,
    },
    {
        title: 'Take Action',
        desc: 'Track remediation progress, export reports, and compare scan results over time.',
        icon: Crosshair,
    },
]

export function OnboardingTour({ children }: { children: ReactNode }) {
    const [step, setStep] = useState(-1) // -1 = not started / dismissed
    const [dismissed, setDismissed] = useState(true)

    useEffect(() => {
        const seen = localStorage.getItem('lurkhound_onboarded')
        if (!seen) {
            setStep(0)
            setDismissed(false)
        }
    }, [])

    const next = useCallback(() => {
        if (step >= STEPS.length - 1) {
            localStorage.setItem('lurkhound_onboarded', '1')
            setDismissed(true)
            setStep(-1)
        } else {
            setStep(s => s + 1)
        }
    }, [step])

    const back = useCallback(() => {
        setStep(s => Math.max(0, s - 1))
    }, [])

    const skip = useCallback(() => {
        localStorage.setItem('lurkhound_onboarded', '1')
        setDismissed(true)
        setStep(-1)
    }, [])

    useEffect(() => {
        if (dismissed || step < 0) return
        const h = (e: KeyboardEvent) => {
            if (e.key === 'Escape') skip()
            else if (e.key === 'ArrowRight') next()
            else if (e.key === 'ArrowLeft') back()
        }
        window.addEventListener('keydown', h)
        return () => window.removeEventListener('keydown', h)
    }, [dismissed, step, next, back, skip])

    if (dismissed || step < 0) return <>{children}</>

    const current = STEPS[step]
    const Icon = current.icon
    const last = step >= STEPS.length - 1

    return (
        <>
            {children}
            {/* Overlay */}
            <div className="fixed inset-0 z-[9998] flex items-center justify-center bg-black/65 p-4 backdrop-blur-md animate-lh-fade">
                {/* Soft spotlight behind the card */}
                <div aria-hidden="true" className="pointer-events-none absolute left-1/2 top-1/2 h-[520px] w-[520px] -translate-x-1/2 -translate-y-1/2 rounded-full"
                    style={{ background: 'radial-gradient(closest-side, rgba(255,77,94,0.14), transparent)' }} />

                <div role="dialog" aria-modal="true" aria-label={current.title}
                    className="relative w-full max-w-[440px] overflow-hidden rounded-xl border border-bg-border bg-bg-card shadow-panel animate-lh-rise">
                    {/* Progress bar */}
                    <div className="h-0.5 w-full bg-bg-raised">
                        <div className="h-full bg-accent transition-all duration-500 ease-out"
                            style={{ width: `${((step + 1) / STEPS.length) * 100}%`, boxShadow: '0 0 10px rgba(255,77,94,0.6)' }} />
                    </div>

                    <div className="flex items-center justify-between px-6 pt-5">
                        <span className="text-xs font-medium text-ink-faint">
                            Step <span className="lh-num text-ink-subtle">{step + 1}</span> of <span className="lh-num">{STEPS.length}</span>
                        </span>
                        <button onClick={skip} aria-label="Close tour"
                            className="rounded-md p-1 text-ink-faint transition-colors hover:bg-bg-raised hover:text-ink">
                            <X size={16} />
                        </button>
                    </div>

                    <div key={step} className="px-6 pb-6 pt-4 animate-lh-rise">
                        <div className="relative mb-5 flex h-14 w-14 items-center justify-center rounded-xl border border-accent-border bg-accent-muted text-accent shadow-glow">
                            <Icon size={26} className="text-accent" />
                        </div>
                        <h3 className="font-display text-xl font-semibold text-ink">{current.title}</h3>
                        <p className="mt-2 text-sm leading-relaxed text-ink-muted">{current.desc}</p>
                    </div>

                    <div className="flex items-center justify-between border-t border-bg-line px-6 py-4">
                        {/* Step dots */}
                        <div className="flex items-center gap-1.5" aria-hidden="true">
                            {STEPS.map((_, i) => (
                                <span key={i}
                                    className="h-1.5 rounded-full transition-all duration-300"
                                    style={{
                                        width: i === step ? 20 : 6,
                                        background: i === step ? '#FF4D5E' : i < step ? 'rgba(255,77,94,0.45)' : '#1D1D24',
                                    }} />
                            ))}
                        </div>

                        <div className="flex items-center gap-2">
                            {step === 0 ? (
                                <button onClick={skip}
                                    className="h-9 rounded-md px-3 text-[13px] font-medium text-ink-muted transition-colors hover:bg-bg-raised hover:text-ink">
                                    Skip tour
                                </button>
                            ) : (
                                <button onClick={back}
                                    className="inline-flex h-9 items-center gap-1.5 rounded-md border border-bg-border px-3 text-[13px] font-medium text-ink-subtle transition-colors hover:border-[#2A2A33] hover:text-ink">
                                    <ArrowLeft size={14} />
                                    Back
                                </button>
                            )}
                            <button onClick={next}
                                className="inline-flex h-9 items-center gap-1.5 rounded-md bg-accent px-4 text-[13px] font-semibold text-white shadow-glow transition-all duration-200 hover:brightness-110">
                                {last ? 'Get started' : 'Next'}
                                {!last && <ArrowRight size={14} />}
                            </button>
                        </div>
                    </div>
                </div>
            </div>
        </>
    )
}
