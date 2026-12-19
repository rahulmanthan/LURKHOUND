'use client'
// Operator access gate: every API call needs the LurkHound access token. The browser
// trades it once for an HttpOnly cookie, so the token is never stored in page scripts.
import { useCallback, useEffect, useState } from 'react'
import { KeyRound, Loader2, ShieldCheck, Terminal } from 'lucide-react'

export const AUTH_REQUIRED_EVENT = 'lurkhound:auth-required'

export default function AccessGate({ children }: { children: React.ReactNode }) {
    const [state, setState] = useState<'checking' | 'ok' | 'locked'>('checking')
    const [token, setToken] = useState('')
    const [busy, setBusy] = useState(false)
    const [error, setError] = useState<string | null>(null)

    const check = useCallback(async () => {
        try {
            const r = await fetch('/api/auth/status', { cache: 'no-store' })
            const d = r.ok ? await r.json() : { authenticated: false }
            setState(d.authenticated ? 'ok' : 'locked')
        } catch {
            setState('ok')   // backend unreachable: let the page show its own "backend not running" message
        }
    }, [])

    useEffect(() => {
        check()
        const onLocked = () => setState('locked')
        window.addEventListener(AUTH_REQUIRED_EVENT, onLocked)
        return () => window.removeEventListener(AUTH_REQUIRED_EVENT, onLocked)
    }, [check])

    const submit = async (e: React.FormEvent) => {
        e.preventDefault()
        setBusy(true); setError(null)
        try {
            const r = await fetch('/api/auth/login', {
                method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ token: token.trim() }),
            })
            if (!r.ok) {
                const d = await r.json().catch(() => ({}))
                throw new Error(d?.detail ?? `Login failed (${r.status})`)
            }
            setToken('')
            window.location.reload()   // reload so every page fetches its data with the new cookie
        } catch (err) {
            setError(err instanceof Error ? err.message : 'Login failed')
            setBusy(false)
        }
    }

    return (
        <>
            {children}
            {state === 'locked' && (
                <div className="fixed inset-0 z-[10000] flex items-center justify-center bg-black/75 p-4 backdrop-blur-md" role="dialog"
                    aria-modal="true" aria-labelledby="lh-gate-title">
                    <form onSubmit={submit} className="w-full max-w-[440px] rounded-xl border border-bg-border bg-bg-card p-6 sm:p-7 shadow-panel">
                        <div className="flex items-center gap-3">
                            <span className="flex h-10 w-10 items-center justify-center rounded-lg border border-accent-border bg-accent-deep">
                                <KeyRound size={18} className="text-accent" />
                            </span>
                            <div>
                                <h2 id="lh-gate-title" className="font-display text-[18px] font-semibold text-ink">Access token required</h2>
                                <p className="text-[12.5px] text-ink-muted">LurkHound protects its API so only you can read your results.</p>
                            </div>
                        </div>
                        <div className="mt-5 rounded-lg border border-bg-border bg-bg-base/60 p-3 text-[12.5px] text-ink-muted leading-relaxed">
                            <p className="flex items-start gap-2"><Terminal size={14} className="mt-0.5 flex-shrink-0 text-ink-faint" />
                                <span>Copy the token from the <b className="text-ink">backend window</b> (it is printed when the backend starts), or from the file <code className="font-mono text-[11.5px] text-ink">data/api_token</code>.</span>
                            </p>
                        </div>
                        <label className="mt-5 block">
                            <span className="lh-label">Access token</span>
                            <input type="password" autoFocus autoComplete="current-password" value={token} onChange={e => setToken(e.target.value)}
                                className="mt-2 w-full h-11 rounded-md border border-bg-border bg-bg-base px-3 font-mono text-[13px] text-ink outline-none focus:border-accent-border focus:ring-2 focus:ring-accent/20"
                                placeholder="Paste the token" />
                        </label>
                        {error && <p className="mt-2 text-[12.5px] text-accent" role="alert">{error}</p>}
                        <button type="submit" disabled={busy || !token.trim()}
                            className="mt-5 inline-flex h-11 w-full items-center justify-center gap-2 rounded-md bg-accent text-[13.5px] font-semibold text-white transition hover:brightness-110 disabled:opacity-50">
                            {busy ? <Loader2 size={15} className="animate-spin" /> : <ShieldCheck size={15} />} Unlock LurkHound
                        </button>
                        <p className="mt-3 text-[11.5px] text-ink-faint text-center">You stay signed in on this browser for 12 hours.</p>
                    </form>
                </div>
            )}
        </>
    )
}
