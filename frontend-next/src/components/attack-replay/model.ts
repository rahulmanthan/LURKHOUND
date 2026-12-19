// Attack replay model: turns walkthrough steps into a scene (stations the attacker
// moves between) and an estimated clock ("when" each step happens).
import type { WalkthroughStep } from '@/lib/api'

export type StationRole = 'entry' | 'hop' | 'objective'
export type Station = { name: string; type: string; role: StationRole; isDC: boolean; isHvt: boolean }
/** For every step: where the attacker is before (`from`) and after (`to`) it. Same index = action in place. */
export type Move = { from: number; to: number; inPlace: boolean }

export type Lookups = { isDC?: (name: string) => boolean; isHvt?: (name: string) => boolean }

export function buildScene(steps: WalkthroughStep[], lookups: Lookups = {}): { stations: Station[]; moves: Move[] } {
    const mk = (name: string, type: string, role: StationRole): Station => ({
        name, type: type || 'Unknown', role,
        isDC: !!lookups.isDC?.(name), isHvt: !!lookups.isHvt?.(name),
    })
    const stations: Station[] = []
    const moves: Move[] = []
    if (!steps.length) return { stations, moves }
    stations.push(mk(steps[0].from.name, steps[0].from.type, 'entry'))
    let cur = 0
    for (const st of steps) {
        const dest = st.kind === 'edge' ? st.to : st.kind === 'impact' ? st.to : null
        if (dest && dest.name && dest.name !== stations[cur].name) {
            const existing = stations.findIndex(s => s.name === dest.name)
            const idx = existing >= 0 && existing > cur ? existing : (stations.push(mk(dest.name, dest.type, 'hop')), stations.length - 1)
            moves.push({ from: cur, to: idx, inPlace: false })
            cur = idx
        } else {
            moves.push({ from: cur, to: cur, inPlace: true })
        }
    }
    const last = stations[stations.length - 1]
    if (stations.length > 1 || steps.some(s => s.kind === 'impact')) last.role = 'objective'
    return { stations, moves }
}

/** Heuristic time an attacker needs per step, by difficulty (1 trivial … 5 very hard). Minutes. */
const MINUTES_BY_DIFFICULTY: Record<number, number> = { 1: 2, 2: 10, 3: 45, 4: 240, 5: 1440 }

export function stepMinutes(st: WalkthroughStep) {
    return MINUTES_BY_DIFFICULTY[st.difficulty?.score] ?? 30
}

/** Cumulative clock: start[i] = minutes elapsed when step i begins; total = end of the attack. */
export function buildClock(steps: WalkthroughStep[]) {
    const start: number[] = []
    let t = 0
    for (const st of steps) { start.push(t); t += stepMinutes(st) }
    return { start, total: t }
}

export function fmtClock(min: number): string {
    const m = Math.max(0, Math.round(min))
    if (m < 60) return `T+0:${String(m).padStart(2, '0')}`
    if (m < 24 * 60) return `T+${Math.floor(m / 60)}:${String(m % 60).padStart(2, '0')}`
    const d = Math.floor(m / 1440), h = Math.floor((m % 1440) / 60)
    return `T+${d}d ${h}h`
}

export function fmtDuration(min: number): string {
    const m = Math.max(1, Math.round(min))
    if (m < 60) return `${m} min`
    if (m < 24 * 60) { const h = m / 60; return `${h < 10 ? h.toFixed(1).replace(/\.0$/, '') : Math.round(h)} h` }
    const d = m / 1440
    return `${d < 10 ? d.toFixed(1).replace(/\.0$/, '') : Math.round(d)} days`
}

/** Short verb for an in-place action, shown as a burst label on the stage. */
export function actionLabel(st: WalkthroughStep): string {
    const k = st.key || ''
    if (k.includes('kerberoast')) return 'Kerberoast'
    if (k.includes('dcsync')) return 'DCSync'
    if (k.includes('dc_takeover')) return 'Take over DC'
    if (k.includes('domain_admin')) return 'Domain Admin'
    if (k.includes('capture')) return 'Capture tickets'
    if (k.includes('impersonate') || k.includes('s4u') || k.includes('ticket')) return 'Impersonate'
    if (k.includes('control')) return 'Gain control'
    if (k.includes('persist')) return 'Persist'
    if (k.includes('adcs')) return 'Forge certificate'
    if (k.includes('gpo')) return 'Push policy'
    if (k.includes('pivot')) return 'Harvest creds'
    return st.edge_type || st.tactic
}
