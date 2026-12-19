'use client'
import React, { createContext, useContext, useState, useCallback, ReactNode, useEffect } from 'react'
import { SessionData, getSessionId, clearSessionId } from '@/lib/api'

type SessionCtx = {
    session: SessionData | null
    setSession: (s: SessionData | null) => void
    clear: () => void
}

const Ctx = createContext<SessionCtx>({
    session: null,
    setSession: () => { },
    clear: () => { },
})

export function SessionProvider({ children }: { children: ReactNode }) {
    const [session, setSession] = useState<SessionData | null>(null)
    const [loading, setLoading] = useState(true)

    useEffect(() => {
        const id = getSessionId()
        if (id && !session) {
            fetch(`/api/data/${id}`)
                .then(r => r.ok ? r.json() : Promise.reject())
                .then(data => setSession({ session_id: id, ...data }))
                .catch(() => clearSessionId())
                .finally(() => setLoading(false))
        } else {
            setLoading(false)
        }
    }, [session])

    const clear = useCallback(() => {
        setSession(null)
        clearSessionId()
    }, [])

    if (loading) {
        return (
            <div className="flex flex-col items-center justify-center gap-4 h-screen w-screen bg-bg-base">
                <span className="relative inline-flex h-3 w-3" aria-hidden="true">
                    <span className="absolute inset-0 rounded-full bg-accent animate-lh-ping" />
                    <span className="relative h-3 w-3 rounded-full bg-accent" />
                </span>
                <p className="font-mono text-[12px] tracking-[0.16em] uppercase text-ink-muted">Restoring secure session…</p>
            </div>
        )
    }

    return <Ctx.Provider value={{ session, setSession, clear }}>{children}</Ctx.Provider>
}

export const useSession = () => useContext(Ctx)
