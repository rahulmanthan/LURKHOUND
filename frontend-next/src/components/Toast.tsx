'use client'
import { createContext, useContext, useState, useCallback, ReactNode } from 'react'
import { AlertTriangle, CheckCircle2, Info, XCircle, X } from 'lucide-react'

type ToastType = 'success' | 'error' | 'warning' | 'info'
type Toast = { id: string; type: ToastType; message: string; duration?: number }
type ToastCtx = { addToast: (type: ToastType, message: string, duration?: number) => void }

const ToastContext = createContext<ToastCtx>({ addToast: () => {} })
export const useToast = () => useContext(ToastContext)

const ICONS: Record<ToastType, React.ElementType> = {
    success: CheckCircle2, error: XCircle, warning: AlertTriangle, info: Info,
}
// Crimson Ops palette: success green, error crimson, warning amber, info neutral.
const COLORS: Record<ToastType, { color: string; tint: string; title: string }> = {
    success: { color: '#54D98C', tint: 'rgba(84,217,140,0.12)', title: 'Success' },
    error: { color: '#FF4D5E', tint: 'rgba(255,77,94,0.12)', title: 'Error' },
    warning: { color: '#F5B941', tint: 'rgba(245,185,65,0.12)', title: 'Warning' },
    info: { color: '#C9C9D2', tint: 'rgba(201,201,210,0.08)', title: 'Notice' },
}

export function ToastProvider({ children }: { children: ReactNode }) {
    const [toasts, setToasts] = useState<Toast[]>([])

    const addToast = useCallback((type: ToastType, message: string, duration = 4000) => {
        const id = Math.random().toString(36).slice(2)
        setToasts(prev => [...prev, { id, type, message, duration }])
        if (duration > 0) setTimeout(() => setToasts(p => p.filter(t => t.id !== id)), duration)
    }, [])

    const dismiss = useCallback((id: string) => {
        setToasts(prev => prev.filter(t => t.id !== id))
    }, [])

    return (
        <ToastContext.Provider value={{ addToast }}>
            {children}
            <style>{`
                @keyframes lh-toast-in { from { opacity: 0; transform: translateY(14px) scale(.98); } to { opacity: 1; transform: none; } }
                @keyframes lh-toast-drain { from { transform: scaleX(1); } to { transform: scaleX(0); } }
                @media (prefers-reduced-motion: reduce) { .lh-toast, .lh-toast-bar { animation: none !important; } }
            `}</style>
            {/* Toast container */}
            <div className="fixed bottom-5 right-5 z-[9999] flex flex-col gap-2.5 pointer-events-none w-[calc(100vw-2.5rem)] sm:w-auto"
                style={{ maxWidth: 400 }} role="region" aria-label="Notifications" aria-live="polite">
                {toasts.map(t => {
                    const Icon = ICONS[t.type]
                    const c = COLORS[t.type]
                    return (
                        <div key={t.id}
                            role={t.type === 'error' ? 'alert' : 'status'}
                            className="lh-toast pointer-events-auto relative overflow-hidden flex items-start gap-3 pl-4 pr-3 py-3.5 rounded-xl bg-bg-raised border border-bg-border shadow-panel sm:min-w-[320px]"
                            style={{ animation: 'lh-toast-in .35s cubic-bezier(.2,.8,.2,1) both' }}>
                            <span className="absolute left-0 top-0 bottom-0 w-[3px]" style={{ background: c.color }} aria-hidden="true" />
                            <span className="flex items-center justify-center w-7 h-7 rounded-md flex-shrink-0"
                                style={{ background: c.tint, color: c.color }} aria-hidden="true">
                                <Icon size={15} />
                            </span>
                            <div className="flex-1 min-w-0 pt-0.5">
                                <p className="font-mono text-[11px] font-semibold uppercase tracking-[0.14em]" style={{ color: c.color }}>{c.title}</p>
                                <p className="text-[13px] text-ink mt-0.5 leading-snug break-words">{t.message}</p>
                            </div>
                            <button onClick={() => dismiss(t.id)} aria-label="Dismiss notification"
                                className="flex items-center justify-center w-6 h-6 rounded-md text-ink-faint hover:text-ink hover:bg-bg-border transition-colors flex-shrink-0">
                                <X size={14} />
                            </button>
                            {(t.duration ?? 0) > 0 && (
                                <span className="lh-toast-bar absolute left-0 right-0 bottom-0 h-[2px] origin-left" aria-hidden="true"
                                    style={{ background: c.color, opacity: 0.7, animation: `lh-toast-drain ${t.duration}ms linear both` }} />
                            )}
                        </div>
                    )
                })}
            </div>
        </ToastContext.Provider>
    )
}
