'use client'
import { usePathname, useRouter } from 'next/navigation'
import Link from 'next/link'
import {
    LayoutGrid, Search, Network, GitFork, AlertTriangle,
    FolderTree, Power, FileDown, Download, Sun, Moon, Clock, Info, Swords,
    Layers, ClipboardCheck
} from 'lucide-react'
import { downloadBloodHoundExport } from '@/lib/api'
import PantherIcon from '@/components/PantherIcon'
import { useSession } from '@/context/SessionContext'
import NotificationBell from '@/components/NotificationBell'
import clsx from 'clsx'
import { useState, useEffect, type ReactNode } from 'react'

const navItems = [
    { href: '/dashboard/overview', icon: LayoutGrid, label: 'Overview' },
    { href: '/dashboard/objects', icon: Search, label: 'Objects' },
    { href: '/dashboard/graph', icon: Network, label: 'Graph' },
    { href: '/dashboard/paths', icon: GitFork, label: 'Paths' },
    { href: '/dashboard/simulator', icon: Swords, label: 'Attack simulator' },
    { href: '/dashboard/findings', icon: AlertTriangle, label: 'Findings' },
    { href: '/dashboard/tiering', icon: Layers, label: 'Privilege Tiers' },
    { href: '/dashboard/compliance', icon: ClipboardCheck, label: 'Compliance' },
    { href: '/dashboard/ou-tree', icon: FolderTree, label: 'OU Tree' },
    { href: '/dashboard/history', icon: Clock, label: 'History' },
]

/* Geometry of the nav rail — used to slide the active indicator.
   On short screens (laptops at 900px or less) the rail tightens so every item fits without scrolling. */
function useRailGeometry() {
    const [compact, setCompact] = useState(false)
    useEffect(() => {
        const on = () => setCompact(window.innerHeight < 960)
        on()
        window.addEventListener('resize', on)
        return () => window.removeEventListener('resize', on)
    }, [])
    return compact ? { ITEM: 34, GAP: 3, compact } : { ITEM: 40, GAP: 6, compact }
}

/* Readable hover/focus label that floats to the right of a rail icon. */
function RailTip({ label, hint, children }: { label: string; hint?: string; children: ReactNode }) {
    return (
        <div className="group/tip relative flex items-center justify-center">
            {children}
            <span
                role="tooltip"
                className="pointer-events-none absolute left-full top-1/2 z-50 ml-3 -translate-y-1/2 translate-x-[-4px] whitespace-nowrap
                    rounded-md border border-bg-border bg-bg-raised px-2.5 py-1.5 text-[13px] font-medium text-ink shadow-panel
                    opacity-0 transition-all duration-200 ease-out
                    group-hover/tip:translate-x-0 group-hover/tip:opacity-100
                    group-focus-within/tip:translate-x-0 group-focus-within/tip:opacity-100"
            >
                {label}
                {hint && <span className="ml-2 font-mono text-[11px] text-ink-faint">{hint}</span>}
            </span>
        </div>
    )
}

const railBtnBase =
    'relative flex items-center justify-center rounded-md text-ink-muted transition-all duration-200 ease-out ' +
    'hover:bg-bg-raised hover:text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent/60'

export default function Sidebar({ onSearch, onAbout, onReport }: { onSearch: () => void; onAbout?: () => void; onReport?: () => void }) {
    const pathname = usePathname()
    const { ITEM, GAP, compact } = useRailGeometry()
    const railBtn = clsx(railBtnBase, compact ? 'h-[34px] w-9' : 'h-10 w-10')
    const router = useRouter()
    const { session } = useSession()
    const [theme, setTheme] = useState('dark')

    useEffect(() => {
        const saved = localStorage.getItem('lurkhound_theme') || 'dark'
        setTheme(saved)
        document.documentElement.setAttribute('data-theme', saved)
    }, [])

    useEffect(() => {
        document.documentElement.setAttribute('data-theme', theme)
        localStorage.setItem('lurkhound_theme', theme)
    }, [theme])

    const logout = () => {
        router.push('/')
    }

    const activeIndex = navItems.findIndex(item => pathname.startsWith(item.href))
    const risk = session?.summary?.risk_score
    const riskTone = risk == null ? null
        : risk >= 70 ? { fg: '#FF4D5E', bg: 'rgba(255,77,94,0.12)', bd: 'rgba(255,77,94,0.35)', word: 'Critical' }
            : risk >= 40 ? { fg: '#F5B941', bg: 'rgba(245,185,65,0.12)', bd: 'rgba(245,185,65,0.35)', word: 'Elevated' }
                : { fg: '#54D98C', bg: 'rgba(84,217,140,0.12)', bd: 'rgba(84,217,140,0.35)', word: 'Low' }

    return (
        <nav
            className="sidebar !rounded-none !border-bg-border bg-bg-card/95 backdrop-blur-md animate-lh-fade"
            style={{ width: 72 }}
            aria-label="Main navigation"
        >
            {/* Logo mark */}
            <div className={clsx('flex items-center justify-center max-md:hidden', compact ? 'pt-3 pb-2.5' : 'pt-5 pb-4')}>
                <Link
                    href="/dashboard/overview"
                    aria-label="LurkHound home"
                    className="group flex h-10 w-10 items-center justify-center rounded-md bg-accent shadow-glow
                        transition-transform duration-300 ease-out hover:scale-105"
                    style={{ boxShadow: '0 0 0 1px rgba(255,77,94,0.45), 0 8px 24px -6px rgba(255,77,94,0.55)' }}
                >
                    <PantherIcon size={22} className="text-[#070709]" eyeColor="#FF4D5E" />
                </Link>
            </div>

            <div className={clsx('mx-auto h-px w-8 bg-bg-border max-md:hidden', compact ? 'mb-2' : 'mb-3')} />

            {/* Nav items */}
            <div className="flex flex-1 flex-col items-center px-3">
                <div className="relative flex flex-col items-center max-md:flex-row" style={{ gap: GAP }}>
                    {/* Sliding active indicator (left bar) */}
                    {activeIndex >= 0 && (
                        <span
                            aria-hidden="true"
                            className="absolute -left-3 w-[3px] max-md:hidden rounded-r-full bg-accent transition-transform duration-300 ease-[cubic-bezier(.2,.8,.2,1)]"
                            style={{
                                top: 0,
                                height: 20,
                                transform: `translateY(${activeIndex * (ITEM + GAP) + (ITEM - 20) / 2}px)`,
                                boxShadow: '0 0 12px rgba(255,77,94,0.7)',
                            }}
                        />
                    )}
                    {navItems.map(item => {
                        const active = pathname.startsWith(item.href)
                        return (
                            <RailTip key={item.href} label={item.label}>
                                <Link
                                    href={item.href}
                                    title={item.label}
                                    aria-label={item.label}
                                    aria-current={active ? 'page' : undefined}
                                    className={clsx(
                                        railBtn,
                                        active && '!bg-accent-muted !text-accent ring-1 ring-inset ring-accent-border'
                                    )}
                                >
                                    <item.icon size={18} strokeWidth={active ? 2.2 : 1.8} />
                                </Link>
                            </RailTip>
                        )
                    })}
                </div>

                {/* Separator */}
                <div className={clsx('h-px w-8 bg-bg-border max-md:hidden', compact ? 'my-2' : 'my-3')} />

                {/* Actions */}
                <div className="flex flex-col items-center max-md:flex-row" style={{ gap: GAP }}>
                    <RailTip label="Search" hint="Ctrl K">
                        <button onClick={onSearch} title="Search (Ctrl+K)" aria-label="Search" className={railBtn}>
                            <Search size={17} strokeWidth={1.8} />
                        </button>
                    </RailTip>
                    <RailTip label="Download report" hint="Ctrl E">
                        <button
                            onClick={() => onReport?.()}
                            title="Download Report"
                            aria-label="Download report"
                            className={railBtn}
                        >
                            <FileDown size={17} strokeWidth={1.8} />
                        </button>
                    </RailTip>
                    <RailTip label="Export to BloodHound">
                        <button
                            onClick={() => downloadBloodHoundExport()}
                            title="Export BloodHound"
                            aria-label="Export to BloodHound"
                            className={railBtn}
                        >
                            <Download size={17} strokeWidth={1.8} />
                        </button>
                    </RailTip>
                </div>
            </div>

            {/* Bottom section */}
            <div className={clsx('flex flex-col items-center px-3', compact ? 'pb-3' : 'pb-5')} style={{ gap: GAP }}>
                <NotificationBell />

                {/* Risk score chip */}
                {risk != null && riskTone && (
                    <RailTip label={`Risk score ${risk} / 100`} hint={riskTone.word}>
                        <div
                            title={`Risk: ${risk}/100`}
                            className="my-1 flex h-7 w-11 items-center justify-center rounded-md font-display text-[13px] font-bold tabular-nums transition-colors"
                            style={{ background: riskTone.bg, color: riskTone.fg, border: `1px solid ${riskTone.bd}` }}
                        >
                            {risk}
                        </div>
                    </RailTip>
                )}

                {/* About */}
                {onAbout && (
                    <RailTip label="About LurkHound">
                        <button onClick={onAbout} title="About LurkHound" aria-label="About LurkHound" className={railBtn}>
                            <Info size={17} strokeWidth={1.8} />
                        </button>
                    </RailTip>
                )}

                {/* Theme toggle */}
                <RailTip label={theme === 'dark' ? 'Light theme' : 'Dark theme'}>
                    <button
                        onClick={() => setTheme(t => t === 'dark' ? 'light' : 'dark')}
                        title="Toggle Theme"
                        aria-label="Toggle theme"
                        className={railBtn}
                    >
                        {theme === 'dark' ? <Sun size={17} strokeWidth={1.8} /> : <Moon size={17} strokeWidth={1.8} />}
                    </button>
                </RailTip>

                {/* Disconnect */}
                <RailTip label="Disconnect">
                    <button
                        onClick={logout}
                        title="Disconnect"
                        aria-label="Disconnect"
                        className={clsx(railBtn, '!text-accent/80 hover:!bg-accent-muted hover:!text-accent')}
                    >
                        <Power size={17} strokeWidth={2} />
                    </button>
                </RailTip>
            </div>
        </nav>
    )
}
