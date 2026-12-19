'use client'
import { useState, useEffect, useCallback } from 'react'
import Sidebar from '@/components/Sidebar'
import SearchModal from '@/components/SearchModal'
import ObjectDrawer from '@/components/ObjectDrawer'
import { ErrorBoundary } from '@/components/ErrorBoundary'
import { ToastProvider } from '@/components/Toast'
import { AboutModal } from '@/components/AboutModal'
import { ReportDialog } from '@/components/ReportDialog'
import { OnboardingTour } from '@/components/OnboardingTour'
import { useSession } from '@/context/SessionContext'
import { Info, Search, Lock, Activity } from 'lucide-react'
import PantherIcon from '@/components/PantherIcon'
import { LiveDot } from '@/components/ui/motion'

export default function DashboardShell({ children }: { children: React.ReactNode }) {
    const { session } = useSession()
    const [searchOpen, setSearchOpen] = useState(false)
    const [drawerNode, setDrawerNode] = useState<any>(null)
    const [aboutOpen, setAboutOpen] = useState(false)
    const [reportOpen, setReportOpen] = useState(false)

    const openSearch = useCallback(() => setSearchOpen(true), [])

    useEffect(() => {
        const handler = (e: KeyboardEvent) => {
            if ((e.metaKey || e.ctrlKey) && e.key === 'k') {
                e.preventDefault()
                setSearchOpen(true)
            }
            if ((e.metaKey || e.ctrlKey) && e.key === 'e') {
                e.preventDefault()
                setReportOpen(true)
            }
            if (e.key === 'Escape') {
                setSearchOpen(false)
                setDrawerNode(null)
                setAboutOpen(false)
                setReportOpen(false)
            }
        }
        window.addEventListener('keydown', handler)
        return () => window.removeEventListener('keydown', handler)
    }, [])

    // Report dialog can be opened from any page (e.g. the overview's export card)
    useEffect(() => {
        const open = () => setReportOpen(true)
        window.addEventListener('lurkhound:open-report', open)
        return () => window.removeEventListener('lurkhound:open-report', open)
    }, [])

    // Global event for opening drawer from anywhere
    useEffect(() => {
        const handler = (e: Event) => {
            const detail = (e as CustomEvent).detail
            setDrawerNode(detail)
        }
        window.addEventListener('open-object-drawer', handler)
        return () => window.removeEventListener('open-object-drawer', handler)
    }, [])

    const domain = session?.summary?.domain || 'N/A'
    const ip = session?.summary?.dc_ip || 'N/A'
    const riskScore = session?.summary?.risk_score ?? null

    const threat = riskScore === null ? null
        : riskScore >= 70 ? { word: 'CRITICAL_THREAT', label: 'Critical', color: '#FF4D5E', bg: 'rgba(255,77,94,0.10)', bd: 'rgba(255,77,94,0.38)' }
            : riskScore >= 40 ? { word: 'ELEVATED', label: 'Elevated', color: '#F5B941', bg: 'rgba(245,185,65,0.10)', bd: 'rgba(245,185,65,0.38)' }
                : { word: 'NOMINAL', label: 'Nominal', color: '#54D98C', bg: 'rgba(84,217,140,0.10)', bd: 'rgba(84,217,140,0.38)' }

    return (
        <ToastProvider>
            <OnboardingTour>
                <div className="flex h-screen overflow-hidden bg-bg-base">
                    <Sidebar onSearch={openSearch} onAbout={() => setAboutOpen(true)} onReport={() => setReportOpen(true)} />

                    <div className="flex-1 ml-[72px] flex flex-col min-h-0 min-w-0 dashboard-main">
                        {/* ── Top bar ── */}
                        <header
                            className="relative z-20 flex h-14 flex-shrink-0 items-center gap-2 sm:gap-4 border-b border-bg-border bg-bg-base/85 px-3 sm:px-6 backdrop-blur-md animate-lh-fade"
                        >
                            <div className="flex items-center gap-2.5">
                                <span className="flex h-7 w-7 items-center justify-center rounded-[8px] bg-accent"
                                    style={{ boxShadow: '0 4px 14px -4px rgba(255,77,94,0.6)' }}>
                                    <PantherIcon size={16} className="text-[#070709]" eyeColor="#FF4D5E" />
                                </span>
                                <span className="hidden sm:inline font-display text-[15px] font-bold uppercase tracking-[0.18em] text-ink">
                                    LurkHound
                                </span>
                            </div>

                            <div className="hidden sm:block h-5 w-px bg-bg-border" />

                            <div className="flex min-w-0 items-center gap-2 font-mono text-[12px] uppercase tracking-wider">
                                <span className="truncate text-ink-subtle">{domain}</span>
                                <span className="text-ink-faint">//</span>
                                <span className="text-ink-muted">{ip}</span>
                            </div>

                            <div className="flex-1" />

                            {/* Quick search */}
                            <button
                                onClick={openSearch}
                                className="hidden md:flex h-9 w-72 shrink-0 items-center gap-2.5 rounded-md border border-bg-border bg-bg-card px-3 text-[13px] text-ink-faint
                                    transition-all duration-200 hover:border-accent-border hover:text-ink-muted focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent/60"
                            >
                                <Search size={14} />
                                <span className="flex-1 truncate whitespace-nowrap text-left">Search objects, paths…</span>
                                <kbd className="rounded border border-bg-border bg-bg-raised px-1.5 py-0.5 font-mono text-[11px] text-ink-muted">Ctrl K</kbd>
                            </button>

                            {/* About button */}
                            <button onClick={() => setAboutOpen(true)}
                                title="About LurkHound"
                                aria-label="About LurkHound"
                                className="flex h-9 w-9 items-center justify-center rounded-md text-ink-muted transition-colors duration-200 hover:bg-bg-raised hover:text-ink">
                                <Info size={16} />
                            </button>

                            {/* Threat level */}
                            {threat && riskScore !== null && (
                                <div
                                    className="flex h-9 items-center gap-2.5 rounded-full px-3.5 font-mono text-[12px] font-semibold uppercase tracking-[0.14em] animate-lh-fade"
                                    style={{ color: threat.color, background: threat.bg, border: `1px solid ${threat.bd}` }}
                                    title={`Risk score ${riskScore}/100 — ${threat.label}`}
                                >
                                    <LiveDot color={threat.color} size={7} />
                                    <span className="hidden sm:inline">{threat.word}</span>
                                    <span className="h-3.5 w-px" style={{ background: threat.bd }} />
                                    <span className="font-display text-[13px] tracking-normal tabular-nums">{riskScore}</span>
                                </div>
                            )}
                        </header>

                        {/* ── Main content ── */}
                        <main className="flex-1 overflow-y-auto">
                            <div className="mx-auto w-full max-w-[1680px] px-3 py-4 sm:px-6 sm:py-6 animate-lh-fade">
                                <ErrorBoundary>
                                    {children}
                                </ErrorBoundary>
                            </div>
                        </main>

                        {/* ── Status bar ── */}
                        <footer className="flex h-9 flex-shrink-0 items-center justify-between gap-4 border-t border-bg-border bg-bg-card/80 px-3 sm:px-6 font-mono text-[11px] uppercase tracking-[0.12em] text-ink-muted">
                            <div className="flex min-w-0 items-center gap-2.5">
                                <LiveDot color="#54D98C" size={6} />
                                <span className="truncate">
                                    <span className="text-ok">SYSTEM_READY</span>
                                    <span className="text-ink-faint"> // </span>
                                    <span className="text-ink-subtle">SECURE_CONNECTION_ESTABLISHED</span>
                                </span>
                            </div>
                            <div className="hidden sm:flex items-center gap-5">
                                <span className="flex items-center gap-1.5">
                                    <Activity size={12} className="text-ink-faint" />
                                    Latency <span className="text-ink tabular-nums">14 ms</span>
                                </span>
                                <span className="h-3 w-px bg-bg-border" />
                                <span className="flex items-center gap-1.5">
                                    <Lock size={12} className="text-ink-faint" />
                                    Encryption <span className="text-ink">AES-256</span>
                                </span>
                            </div>
                        </footer>
                    </div>

                    {searchOpen && <SearchModal open={searchOpen} onClose={() => setSearchOpen(false)} />}
                    {drawerNode && <ObjectDrawer objectName={drawerNode} onClose={() => setDrawerNode(null)} />}
                    <AboutModal open={aboutOpen} onClose={() => setAboutOpen(false)} />
                    <ReportDialog open={reportOpen} onClose={() => setReportOpen(false)} />
                </div>
            </OnboardingTour>
        </ToastProvider>
    )
}
