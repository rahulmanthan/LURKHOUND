// LurkHound 3D graph engine — a small dependency-free renderer on a 2D canvas.
//
// Every directory object is drawn as its own lit, slowly spinning solid
// (sphere = user, cube = group, octahedron = computer, star = domain controller,
// gem = domain, pyramid = GPO / other). Status is shown with motion instead of a
// legend: high-value targets glow and pulse, admin accounts carry an orbit ring.
// The whole scene can be orbited 360° (drag), zoomed (wheel) and panned (shift+drag).
// Permissions an attacker can abuse carry particles that flow toward their target.

import { CUBE, OCTA, TETRA, STAR, ICOSA, hexToRgb, rgba, type Shape } from './geometry'

export type Kind = 'dc' | 'domain' | 'group' | 'user' | 'computer' | 'gpo' | 'unknown'
export type LayoutName = 'force' | 'tiers' | 'sphere' | 'rings'
export type InNode = { id: string; label: string; type: string; isDC: boolean; isHvt: boolean; isAdmin: boolean }
export type InEdge = { source: string; target: string; type: string }
type RGB = [number, number, number]
type Cam = { yaw: number; pitch: number; dist: number; tx: number; ty: number; tz: number }

export const KIND_INFO: Record<Kind, { shape: Shape | 'sphere'; size: number; label: string }> = {
    dc: { shape: STAR, size: 15, label: 'Domain controller' },
    domain: { shape: ICOSA, size: 15, label: 'Domain' },
    group: { shape: CUBE, size: 8.5, label: 'Group' },
    user: { shape: 'sphere', size: 7, label: 'User' },
    computer: { shape: OCTA, size: 8, label: 'Computer' },
    gpo: { shape: TETRA, size: 8, label: 'Group Policy object' },
    unknown: { shape: TETRA, size: 6.5, label: 'Other object' },
}

export function kindOf(n: { type: string; isDC: boolean }): Kind {
    if (n.isDC) return 'dc'
    switch (n.type) {
        case 'Domain': return 'domain'
        case 'Group': return 'group'
        case 'User': return 'user'
        case 'Computer': return 'computer'
        case 'GPO': return 'gpo'
        default: return 'unknown'
    }
}

/** Permissions that are not just structure: an attacker can act on them. */
export const ABUSABLE = new Set([
    'AdminTo', 'GenericAll', 'GenericWrite', 'WriteDACL', 'WriteOwner', 'ForceChangePassword', 'HasSession',
    'CanRDP', 'CanPSRemote', 'ExecuteDCOM', 'AddMember', 'AddSelf', 'AllExtendedRights', 'ReadLAPSPassword',
    'ReadGMSAPassword', 'AddKeyCredentialLink', 'WriteSPN', 'Owns', 'DCSync', 'AllowedToAct', 'AllowedToDelegate',
    'WriteAccountRestrictions',
])

type N = InNode & {
    kind: Kind; color: RGB; size: number; degree: number; rank: number; visible: boolean
    x: number; y: number; z: number; vx: number; vy: number; vz: number
    fromX: number; fromY: number; fromZ: number; toX: number; toY: number; toZ: number
    spin: number; spinV: number; tilt: number; phase: number
    // per-frame projection
    px: number; py: number; pz: number; s: number; r: number
}
type E = { s: N; t: N; type: string; color: RGB; abusable: boolean; phase: number }

export type EngineOptions = {
    nodeColors: { User: string; Group: string; Computer: string; DC: string; HVT: string; Admin: string; Unknown: string }
    edgeColors: Record<string, string>
    background: string
    onSelect?: (id: string | null) => void
}

const FOV = (50 * Math.PI) / 180
const LIGHT: [number, number, number] = (() => { const v = [-0.45, 0.65, -0.6]; const l = Math.hypot(...v); return v.map(c => c / l) as [number, number, number] })()
const ease = (t: number) => (t < 0.5 ? 4 * t * t * t : 1 - Math.pow(-2 * t + 2, 3) / 2)
const clamp = (v: number, a: number, b: number) => Math.max(a, Math.min(b, v))

export class Graph3DEngine {
    private canvas: HTMLCanvasElement
    private ctx: CanvasRenderingContext2D
    private opts: EngineOptions
    private dpr = 1
    private w = 0
    private h = 0
    private nodes: N[] = []
    private edges: E[] = []
    private byId = new Map<string, N>()
    private adj = new Map<N, { e: E; other: N }[]>()

    private cam: Cam = { yaw: 0.7, pitch: 0.38, dist: 700, tx: 0, ty: 0, tz: 0 }
    private camAnim: { from: Cam; to: Cam; t0: number; dur: number } | null = null
    private vel = { yaw: 0, pitch: 0 }
    private followFit = true           // keep the graph framed while the force layout settles

    private motion = true
    private hideOrphans = true
    private layout: LayoutName = 'force'
    private simAlpha = 0
    private tween: { t0: number; dur: number } | null = null

    private selected: N | null = null
    private hovered: N | null = null
    private neighbors = new Set<N>()
    private hot = new Set<E>()
    private matches: Set<N> | null = null

    private raf = 0
    private last = 0
    private time = 0
    private now = 0
    private lastInteract = 0
    private dirty = true
    private drag: { x: number; y: number; moved: boolean; shift: boolean; id: number } | null = null
    private pointer = { x: -1, y: -1, inside: false }
    private touches = new Map<number, { x: number; y: number }>()   // active pointers, for pinch-to-zoom
    private pinch: { d: number; dist: number } | null = null
    private ro: ResizeObserver
    private nodeRGB: Record<string, RGB>
    private edgeRGB: Record<string, RGB>

    constructor(canvas: HTMLCanvasElement, opts: EngineOptions) {
        this.canvas = canvas
        const ctx = canvas.getContext('2d')
        if (!ctx) throw new Error('Canvas 2D is not available')
        this.ctx = ctx
        this.opts = opts
        this.nodeRGB = Object.fromEntries(Object.entries(opts.nodeColors).map(([k, v]) => [k, hexToRgb(v)]))
        this.edgeRGB = Object.fromEntries(Object.entries(opts.edgeColors).map(([k, v]) => [k, hexToRgb(v)]))

        this.ro = new ResizeObserver(() => this.resize())
        this.ro.observe(canvas.parentElement ?? canvas)
        this.resize()

        canvas.addEventListener('pointerdown', this.onDown)
        canvas.addEventListener('pointermove', this.onMove)
        canvas.addEventListener('pointerup', this.onUp)
        canvas.addEventListener('pointercancel', this.onUp)
        canvas.addEventListener('pointerleave', this.onLeave)
        canvas.addEventListener('wheel', this.onWheel, { passive: false })
        canvas.addEventListener('dblclick', this.onDbl)
        canvas.style.touchAction = 'none'
        canvas.style.cursor = 'grab'
        this.raf = requestAnimationFrame(this.frame)
    }

    destroy() {
        cancelAnimationFrame(this.raf)
        this.ro.disconnect()
        const c = this.canvas
        c.removeEventListener('pointerdown', this.onDown)
        c.removeEventListener('pointermove', this.onMove)
        c.removeEventListener('pointerup', this.onUp)
        c.removeEventListener('pointercancel', this.onUp)
        c.removeEventListener('pointerleave', this.onLeave)
        c.removeEventListener('wheel', this.onWheel)
        c.removeEventListener('dblclick', this.onDbl)
    }

    // ── Data & settings ───────────────────────────────────────────────────────

    setData(inNodes: InNode[], inEdges: InEdge[]) {
        const prev = this.byId
        this.byId = new Map()
        this.nodes = inNodes.map((n, i) => {
            const kind = kindOf(n)
            const old = prev.get(n.id)
            const colorKey = n.isDC ? 'DC' : n.isHvt ? 'HVT' : kind === 'user' ? 'User' : kind === 'group' ? 'Group'
                : kind === 'computer' ? 'Computer' : kind === 'domain' ? 'DC' : 'Unknown'
            const node: N = {
                ...n, kind, color: this.nodeRGB[colorKey] ?? this.nodeRGB.Unknown, size: KIND_INFO[kind].size,
                degree: 0, rank: 0, visible: true,
                x: old?.x ?? (Math.random() - 0.5) * 40, y: old?.y ?? (Math.random() - 0.5) * 40, z: old?.z ?? (Math.random() - 0.5) * 40,
                vx: 0, vy: 0, vz: 0, fromX: 0, fromY: 0, fromZ: 0, toX: 0, toY: 0, toZ: 0,
                spin: (i * 1.7) % (Math.PI * 2), spinV: 0.35 + ((i * 37) % 10) / 25, tilt: 0.3 + ((i * 13) % 7) / 10,
                phase: (i * 0.618) % 1, px: 0, py: 0, pz: 1, s: 1, r: 1,
            }
            this.byId.set(n.id, node)
            return node
        })
        this.edges = []
        this.adj = new Map(this.nodes.map(n => [n, []]))
        inEdges.forEach((e, i) => {
            const s = this.byId.get(e.source), t = this.byId.get(e.target)
            if (!s || !t || s === t) return
            const edge: E = {
                s, t, type: e.type, color: this.edgeRGB[e.type] ?? this.edgeRGB.default,
                abusable: ABUSABLE.has(e.type), phase: (i * 0.37) % 1,
            }
            this.edges.push(edge)
            s.degree++; t.degree++
            this.adj.get(s)!.push({ e: edge, other: t })
            this.adj.get(t)!.push({ e: edge, other: s })
        })
        for (const n of this.nodes) {
            n.size = KIND_INFO[n.kind].size * (1 + Math.min(0.6, Math.sqrt(n.degree) / 10))
            n.rank = n.kind === 'dc' || n.kind === 'domain' || n.isHvt ? 0 : n.isAdmin ? 1 : n.kind === 'unknown' || n.kind === 'gpo' ? 3 : 2
        }
        this.applyVisibility()
        this.selected = null; this.neighbors.clear(); this.hot.clear(); this.matches = null
        this.followFit = true
        this.cam.dist = 1400                 // start far away; the camera glides in as the layout assembles
        this.runLayout(true)
    }

    setMotion(on: boolean) { this.motion = on; this.dirty = true }

    setHideOrphans(hide: boolean) {
        this.hideOrphans = hide
        this.applyVisibility()
        if (this.layout !== 'force') this.runLayout(false); else { this.simAlpha = Math.max(this.simAlpha, 0.3) }
        this.dirty = true
    }

    setLayout(name: LayoutName) {
        if (name === this.layout) return
        this.layout = name
        this.runLayout(false)
    }

    // ── Camera controls ───────────────────────────────────────────────────────

    fit(animate = true, subset?: N[]) {
        const vis = subset ?? this.nodes.filter(n => n.visible)
        if (!vis.length) return
        let cx = 0, cy = 0, cz = 0
        for (const n of vis) { cx += n.x; cy += n.y; cz += n.z }
        cx /= vis.length; cy /= vis.length; cz /= vis.length
        let r = 0
        for (const n of vis) r = Math.max(r, Math.hypot(n.x - cx, n.y - cy, n.z - cz) + n.size * 2)
        const aspect = this.w && this.h ? Math.min(1, this.w / this.h) : 1
        const dist = clamp((Math.max(r, 40) / Math.sin(FOV / 2)) / aspect * 1.05, 120, 6000)
        this.flyTo({ tx: cx, ty: cy, tz: cz, dist }, animate ? 800 : 0)
    }

    zoom(factor: number) {
        this.flyTo({ dist: clamp(this.cam.dist / factor, 60, 8000) }, 260)
        this.touch()
    }

    reset() {
        this.select(null)
        this.matches = null
        this.flyTo({ yaw: 0.7, pitch: 0.38 }, 0)
        this.fit(true)
    }

    /** Select a node and fly the camera to it (used by the inspector's connection list). */
    focus(id: string) {
        const n = this.byId.get(id)
        if (!n) return
        if (!n.visible) { n.visible = true }
        this.select(n)
        this.touch()
    }

    /** Highlight nodes whose name contains `q`; returns the number of matches. */
    search(q: string): number {
        const s = q.trim().toLowerCase()
        if (!s) { this.matches = null; this.dirty = true; return 0 }
        const found = this.nodes.filter(n => n.visible && n.label.toLowerCase().includes(s))
        this.matches = found.length ? new Set(found) : null
        if (found.length) this.fit(true, found)
        this.dirty = true
        return found.length
    }

    // ── Internals: layout ─────────────────────────────────────────────────────

    private applyVisibility() {
        for (const n of this.nodes) n.visible = !this.hideOrphans || n.degree > 0
    }

    private runLayout(initial: boolean) {
        const vis = this.nodes.filter(n => n.visible)
        if (this.layout === 'force') {
            this.tween = null
            this.simAlpha = initial ? 1 : 0.6
            if (!this.motion) {           // no animation: settle immediately
                while (this.simAlpha > 0) this.simTick()
                this.fit(false)
            }
            this.dirty = true
            return
        }
        this.simAlpha = 0
        const targets = this.layoutTargets(vis)
        for (const n of vis) {
            const t = targets.get(n)!
            n.fromX = n.x; n.fromY = n.y; n.fromZ = n.z
            n.toX = t[0]; n.toY = t[1]; n.toZ = t[2]
        }
        if (this.motion) this.tween = { t0: this.now, dur: 1100 }
        else {
            for (const n of vis) { n.x = n.toX; n.y = n.toY; n.z = n.toZ }
            this.fit(false)
        }
        this.followFit = true
        this.dirty = true
    }

    private layoutTargets(vis: N[]): Map<N, [number, number, number]> {
        const out = new Map<N, [number, number, number]>()
        const sorted = [...vis].sort((a, b) => a.rank - b.rank || b.degree - a.degree)
        if (this.layout === 'sphere') {
            const R = Math.max(90, Math.sqrt(sorted.length) * 26)
            const golden = Math.PI * (3 - Math.sqrt(5))
            sorted.forEach((n, i) => {
                const y = sorted.length === 1 ? 0 : 1 - (2 * (i + 0.5)) / sorted.length
                const r = Math.sqrt(1 - y * y), th = i * golden
                out.set(n, [Math.cos(th) * r * R, y * R, Math.sin(th) * r * R])
            })
            return out
        }
        const levels: N[][] = [[], [], [], []]
        for (const n of sorted) levels[n.rank].push(n)
        if (this.layout === 'tiers') {
            // Tier 0 floats on top, ordinary objects below: privilege is literally "higher".
            const used = levels.filter(l => l.length)
            used.forEach((lvl, li) => {
                const y = ((used.length - 1) / 2 - li) * 120
                const R = lvl.length === 1 ? 0 : Math.max(50, (lvl.length * 30) / (2 * Math.PI))
                lvl.forEach((n, i) => {
                    const a = (i / lvl.length) * Math.PI * 2 + li * 0.5
                    out.set(n, [Math.cos(a) * R, y, Math.sin(a) * R])
                })
            })
            return out
        }
        // rings: crown jewels in the centre, everything else orbiting outward
        let radius = 0
        levels.forEach((lvl, li) => {
            if (!lvl.length) return
            const need = (lvl.length * 30) / (2 * Math.PI)
            radius = li === 0 && lvl.length === 1 ? 0 : Math.max(radius + 90, need)
            lvl.forEach((n, i) => {
                const a = (i / lvl.length) * Math.PI * 2
                out.set(n, [Math.cos(a) * radius, -li * 26 + Math.sin(a * 3) * 14, Math.sin(a) * radius])
            })
        })
        return out
    }

    private simTick() {
        const vis = this.nodes.filter(n => n.visible)
        const a = this.simAlpha
        const REP = 9000, L = 72, KS = 0.045, G = 0.012
        const repel = (p: N, q: N) => {
            const dx = p.x - q.x, dy = p.y - q.y, dz = p.z - q.z
            const d2 = dx * dx + dy * dy + dz * dz + 0.01
            if (d2 > 360000) return
            const f = (REP / d2) * a, inv = f / Math.sqrt(d2)
            p.vx += dx * inv; p.vy += dy * inv; p.vz += dz * inv
            q.vx -= dx * inv; q.vy -= dy * inv; q.vz -= dz * inv
        }
        if (vis.length <= 700) {
            for (let i = 0; i < vis.length; i++) for (let j = i + 1; j < vis.length; j++) repel(vis[i], vis[j])
        } else {
            // large graphs: only repel nearby nodes (spatial hash) to stay fast
            const C = 150, grid = new Map<string, N[]>()
            const key = (x: number, y: number, z: number) => `${Math.floor(x / C)},${Math.floor(y / C)},${Math.floor(z / C)}`
            for (const n of vis) { const k = key(n.x, n.y, n.z); (grid.get(k) ?? grid.set(k, []).get(k)!).push(n) }
            for (const n of vis) {
                const gx = Math.floor(n.x / C), gy = Math.floor(n.y / C), gz = Math.floor(n.z / C)
                for (let ix = -1; ix <= 1; ix++) for (let iy = -1; iy <= 1; iy++) for (let iz = -1; iz <= 1; iz++) {
                    for (const m of grid.get(`${gx + ix},${gy + iy},${gz + iz}`) ?? []) if (m !== n && n.id < m.id) repel(n, m)
                }
            }
        }
        for (const e of this.edges) {
            if (!e.s.visible || !e.t.visible) continue
            const dx = e.t.x - e.s.x, dy = e.t.y - e.s.y, dz = e.t.z - e.s.z
            const d = Math.sqrt(dx * dx + dy * dy + dz * dz) || 0.01
            const f = ((d - L) * KS * a) / d
            e.s.vx += dx * f; e.s.vy += dy * f; e.s.vz += dz * f
            e.t.vx -= dx * f; e.t.vy -= dy * f; e.t.vz -= dz * f
        }
        for (const n of vis) {
            n.vx -= n.x * G * a; n.vy -= n.y * G * a; n.vz -= n.z * G * a
            n.vx *= 0.6; n.vy *= 0.6; n.vz *= 0.6
            const sp = Math.hypot(n.vx, n.vy, n.vz)
            if (sp > 30) { n.vx *= 30 / sp; n.vy *= 30 / sp; n.vz *= 30 / sp }
            n.x += n.vx; n.y += n.vy; n.z += n.vz
        }
        this.simAlpha *= 0.985
        if (this.simAlpha < 0.01) this.simAlpha = 0
    }

    // ── Internals: selection & camera ─────────────────────────────────────────

    private select(n: N | null) {
        this.selected = n
        this.neighbors.clear(); this.hot.clear()
        if (n) {
            for (const { e, other } of this.adj.get(n) ?? []) { this.neighbors.add(other); this.hot.add(e) }
            this.flyTo({ tx: n.x, ty: n.y, tz: n.z, dist: clamp(Math.min(this.cam.dist, 340), 160, 340) }, 850)
        }
        this.followFit = false
        this.opts.onSelect?.(n ? n.id : null)
        this.dirty = true
    }

    private flyTo(to: Partial<Cam>, dur: number) {
        const target = { ...this.cam, ...to }
        if (dur <= 0) { Object.assign(this.cam, target); this.camAnim = null; this.dirty = true; return }
        this.camAnim = { from: { ...this.cam }, to: target, t0: this.now, dur }
        this.dirty = true
    }

    private touch() { this.lastInteract = this.now; this.followFit = false }

    // ── Input ─────────────────────────────────────────────────────────────────

    private local(e: PointerEvent | WheelEvent | MouseEvent) {
        const r = this.canvas.getBoundingClientRect()
        return { x: e.clientX - r.left, y: e.clientY - r.top }
    }

    private onDown = (e: PointerEvent) => {
        const p = this.local(e)
        this.touches.set(e.pointerId, p)
        if (this.touches.size === 2) {   // second finger: switch from rotate to pinch-zoom
            const [a, b] = [...this.touches.values()]
            this.pinch = { d: Math.hypot(a.x - b.x, a.y - b.y) || 1, dist: this.cam.dist }
            this.drag = null
            return
        }
        this.drag = { x: p.x, y: p.y, moved: false, shift: e.shiftKey || e.button === 2, id: e.pointerId }
        this.canvas.setPointerCapture(e.pointerId)
        this.vel = { yaw: 0, pitch: 0 }
        this.touch()
    }

    private onMove = (e: PointerEvent) => {
        const p = this.local(e)
        this.pointer = { x: p.x, y: p.y, inside: true }
        if (this.touches.has(e.pointerId)) this.touches.set(e.pointerId, p)
        if (this.pinch && this.touches.size >= 2) {
            const [a, b] = [...this.touches.values()]
            const d = Math.hypot(a.x - b.x, a.y - b.y) || 1
            this.cam.dist = clamp(this.pinch.dist * (this.pinch.d / d), 60, 8000)
            this.camAnim = null
            this.touch(); this.dirty = true
            return
        }
        if (this.drag) {
            const dx = p.x - this.drag.x, dy = p.y - this.drag.y
            if (Math.abs(dx) + Math.abs(dy) > 3) this.drag.moved = true
            if (this.drag.moved) {
                if (this.drag.shift) {
                    // pan along the camera's screen axes
                    const k = this.cam.dist / 700
                    const cy = Math.cos(this.cam.yaw), sy = Math.sin(this.cam.yaw)
                    this.cam.tx -= dx * k * cy; this.cam.tz += dx * k * sy
                    this.cam.ty += dy * k
                } else {
                    this.vel.yaw = -dx * 0.006
                    this.vel.pitch = dy * 0.006
                    this.cam.yaw += this.vel.yaw
                    this.cam.pitch = clamp(this.cam.pitch + this.vel.pitch, -1.45, 1.45)
                }
                this.camAnim = null
                this.drag.x = p.x; this.drag.y = p.y
                this.canvas.style.cursor = 'grabbing'
            }
            this.touch()
        }
        this.dirty = true
    }

    private onUp = (e: PointerEvent) => {
        this.touches.delete(e.pointerId)
        if (this.touches.size < 2) this.pinch = null
        if (!this.drag) return
        const wasClick = !this.drag.moved
        try { this.canvas.releasePointerCapture(this.drag.id) } catch { /* */ }
        this.drag = null
        this.canvas.style.cursor = this.hovered ? 'pointer' : 'grab'
        if (wasClick) {
            const p = this.local(e)
            const hit = this.pick(p.x, p.y)
            this.select(hit && hit === this.selected ? null : hit)
        }
    }

    private onLeave = (e: PointerEvent) => {
        if (e.pointerType === 'mouse') { this.pointer.inside = false; this.hovered = null; this.dirty = true }
    }

    private onWheel = (e: WheelEvent) => {
        e.preventDefault()
        this.cam.dist = clamp(this.cam.dist * Math.exp(e.deltaY * 0.0012), 60, 8000)
        this.camAnim = null
        this.touch()
        this.dirty = true
    }

    private onDbl = () => { this.select(null); this.fit(true) }

    private pick(x: number, y: number): N | null {
        let best: N | null = null
        for (const n of this.nodes) {
            if (!n.visible || n.pz <= 1) continue
            const d = Math.hypot(n.px - x, n.py - y)
            if (d <= n.r + 6 && (!best || n.pz < best.pz)) best = n
        }
        return best
    }

    // ── Frame loop ────────────────────────────────────────────────────────────

    private resize() {
        const host = this.canvas.parentElement ?? this.canvas
        const r = host.getBoundingClientRect()
        this.dpr = Math.min(2, window.devicePixelRatio || 1)
        this.w = Math.max(1, r.width); this.h = Math.max(1, r.height)
        this.canvas.width = Math.round(this.w * this.dpr)
        this.canvas.height = Math.round(this.h * this.dpr)
        this.canvas.style.width = `${this.w}px`
        this.canvas.style.height = `${this.h}px`
        this.dirty = true
    }

    private frame = (ts: number) => {
        this.raf = requestAnimationFrame(this.frame)
        this.now = ts
        const dt = Math.min(0.05, (ts - (this.last || ts)) / 1000)
        this.last = ts
        const coasting = Math.abs(this.vel.yaw) + Math.abs(this.vel.pitch) > 1e-4 && !this.drag
        const busy = this.motion || this.simAlpha > 0 || this.tween || this.camAnim || coasting || this.dirty
        if (!busy || document.hidden) return
        this.dirty = false
        if (this.motion) this.time += dt

        // layout progress
        if (this.simAlpha > 0) { this.simTick(); if (this.simAlpha > 0.3) this.simTick() }
        if (this.tween) {
            const p = clamp((ts - this.tween.t0) / this.tween.dur, 0, 1), k = ease(p)
            for (const n of this.nodes) if (n.visible) {
                n.x = n.fromX + (n.toX - n.fromX) * k; n.y = n.fromY + (n.toY - n.fromY) * k; n.z = n.fromZ + (n.toZ - n.fromZ) * k
            }
            if (p >= 1) this.tween = null
        }
        // keep the scene framed while it assembles, until the user takes over
        if (this.followFit && (this.simAlpha > 0 || this.tween) && !this.camAnim) {
            const vis = this.nodes.filter(n => n.visible)
            if (vis.length) {
                let cx = 0, cy = 0, cz = 0
                for (const n of vis) { cx += n.x; cy += n.y; cz += n.z }
                cx /= vis.length; cy /= vis.length; cz /= vis.length
                let r = 0
                for (const n of vis) r = Math.max(r, Math.hypot(n.x - cx, n.y - cy, n.z - cz) + n.size * 2)
                const aspect = Math.min(1, this.w / this.h)
                const want = clamp((Math.max(r, 40) / Math.sin(FOV / 2)) / aspect * 1.05, 120, 6000)
                this.cam.tx += (cx - this.cam.tx) * 0.08; this.cam.ty += (cy - this.cam.ty) * 0.08; this.cam.tz += (cz - this.cam.tz) * 0.08
                this.cam.dist += (want - this.cam.dist) * 0.06
            }
        }
        // camera animation, inertia, idle auto-rotation
        if (this.camAnim) {
            const { from, to, t0, dur } = this.camAnim
            const k = ease(clamp((ts - t0) / dur, 0, 1))
            for (const key of ['yaw', 'pitch', 'dist', 'tx', 'ty', 'tz'] as const) this.cam[key] = from[key] + (to[key] - from[key]) * k
            if (k >= 1) this.camAnim = null
        } else if (coasting) {
            this.cam.yaw += this.vel.yaw
            this.cam.pitch = clamp(this.cam.pitch + this.vel.pitch, -1.45, 1.45)
            this.vel.yaw *= 0.92; this.vel.pitch *= 0.92
        }
        if (this.motion && !this.drag && !this.selected && ts - this.lastInteract > 2500) this.cam.yaw += 0.12 * dt
        if (this.motion) for (const n of this.nodes) n.spin += n.spinV * dt

        this.draw()
    }

    // ── Rendering ─────────────────────────────────────────────────────────────

    private f() { return (this.h / 2) / Math.tan(FOV / 2) }

    /** World → view space (camera at the origin looking down +z). */
    private view(x: number, y: number, z: number): [number, number, number] {
        const c = this.cam
        const px = x - c.tx, py = y - c.ty, pz = z - c.tz
        const cy = Math.cos(c.yaw), sy = Math.sin(c.yaw)
        const x1 = px * cy - pz * sy, z1 = px * sy + pz * cy
        const cp = Math.cos(c.pitch), sp = Math.sin(c.pitch)
        return [x1, py * cp - z1 * sp, py * sp + z1 * cp + c.dist]
    }

    private toScreen(v: [number, number, number]): [number, number] {
        const f = this.f()
        return [this.w / 2 + (v[0] * f) / v[2], this.h / 2 - (v[1] * f) / v[2]]
    }

    private draw() {
        const ctx = this.ctx
        ctx.setTransform(this.dpr, 0, 0, this.dpr, 0, 0)
        ctx.clearRect(0, 0, this.w, this.h)
        const f = this.f()

        // project node centres
        let zMin = Infinity, zMax = -Infinity
        for (const n of this.nodes) {
            if (!n.visible) continue
            const v = this.view(n.x, n.y, n.z)
            n.pz = v[2]
            if (v[2] <= 1) continue
            n.s = f / v[2]
            n.px = this.w / 2 + v[0] * n.s
            n.py = this.h / 2 - v[1] * n.s
            n.r = n.size * n.s
            zMin = Math.min(zMin, v[2]); zMax = Math.max(zMax, v[2])
        }
        const fog = (z: number) => (zMax - zMin < 1 ? 1 : clamp(1.15 - ((z - zMin) / (zMax - zMin)) * 0.75, 0.3, 1))

        this.drawFloor()

        const focus = this.selected !== null || this.matches !== null
        const nodeLit = (n: N) =>
            this.selected ? n === this.selected || this.neighbors.has(n) : this.matches ? this.matches.has(n) : true

        // edges
        ctx.lineCap = 'round'
        for (const e of this.edges) {
            if (!e.s.visible || !e.t.visible || e.s.pz <= 1 || e.t.pz <= 1) continue
            const isHot = this.hot.has(e)
            const lit = this.selected ? isHot : this.matches ? this.matches.has(e.s) && this.matches.has(e.t) : true
            const base = e.type === 'MemberOf' ? 0.22 : e.abusable ? 0.5 : 0.32
            const alpha = (isHot ? 0.95 : lit ? base : 0.035) * fog((e.s.pz + e.t.pz) / 2)
            ctx.strokeStyle = rgba(e.color, alpha)
            ctx.lineWidth = isHot ? 2.2 : e.abusable ? 1.3 : 0.9
            ctx.beginPath(); ctx.moveTo(e.s.px, e.s.py); ctx.lineTo(e.t.px, e.t.py); ctx.stroke()
            // arrowhead just outside the target
            const dx = e.t.px - e.s.px, dy = e.t.py - e.s.py, len = Math.hypot(dx, dy)
            if (len > 28 && (lit || isHot)) {
                const ux = dx / len, uy = dy / len, hx = e.t.px - ux * (e.t.r + 4), hy = e.t.py - uy * (e.t.r + 4), s = isHot ? 7 : 5
                ctx.fillStyle = rgba(e.color, Math.min(1, alpha * 1.4))
                ctx.beginPath(); ctx.moveTo(hx, hy)
                ctx.lineTo(hx - ux * s - uy * s * 0.55, hy - uy * s + ux * s * 0.55)
                ctx.lineTo(hx - ux * s + uy * s * 0.55, hy - uy * s - ux * s * 0.55)
                ctx.closePath(); ctx.fill()
            }
        }

        // particles: an attacker's "flow" along abusable permissions (all edges of the selected node)
        if (this.motion) {
            ctx.globalCompositeOperation = 'lighter'
            let budget = 900
            for (const e of this.edges) {
                if (budget <= 0) break
                const isHot = this.hot.has(e)
                if (!(isHot || (e.abusable && !focus))) continue
                if (!e.s.visible || !e.t.visible || e.s.pz <= 1 || e.t.pz <= 1) continue
                const len = Math.hypot(e.t.x - e.s.x, e.t.y - e.s.y, e.t.z - e.s.z) || 1
                const count = isHot ? 3 : 2
                for (let i = 0; i < count; i++) {
                    const t = ((this.time * 55) / len + e.phase + i / count) % 1
                    const v = this.view(e.s.x + (e.t.x - e.s.x) * t, e.s.y + (e.t.y - e.s.y) * t, e.s.z + (e.t.z - e.s.z) * t)
                    if (v[2] <= 1) continue
                    const [sx, sy] = this.toScreen(v)
                    const r = (isHot ? 2.6 : 1.8) * Math.max(0.6, f / v[2])
                    // soft halo + bright core (two plain circles: much cheaper than a gradient per spark)
                    ctx.fillStyle = rgba(e.color, 0.22)
                    ctx.beginPath(); ctx.arc(sx, sy, r * 2.6, 0, Math.PI * 2); ctx.fill()
                    ctx.fillStyle = rgba(e.color, 0.95, 1.35)
                    ctx.beginPath(); ctx.arc(sx, sy, r, 0, Math.PI * 2); ctx.fill()
                    budget--
                }
            }
            ctx.globalCompositeOperation = 'source-over'
        }

        // nodes, far to near
        const order = this.nodes.filter(n => n.visible && n.pz > 1).sort((a, b) => b.pz - a.pz)
        const few = order.length <= 140
        for (const n of order) {
            const lit = nodeLit(n)
            const a = (lit ? 1 : 0.12) * fog(n.pz)
            this.drawNode(n, a)
            const showLabel = n === this.hovered || n === this.selected || (this.selected && this.neighbors.has(n))
                || (this.matches?.has(n)) || (!focus && (n.rank === 0 || (few && n.r >= 3.2) || n.r >= 7))
            if (showLabel && lit) this.drawLabel(n, a)
        }

        // hover
        if (this.pointer.inside && !this.drag) {
            const h = this.pick(this.pointer.x, this.pointer.y)
            if (h !== this.hovered) { this.hovered = h; this.canvas.style.cursor = h ? 'pointer' : 'grab' }
            if (h) this.drawTooltip(h)
        }
    }

    private drawFloor() {
        const vis = this.nodes.filter(n => n.visible)
        if (!vis.length) return
        let minY = Infinity, cx = 0, cz = 0
        for (const n of vis) { minY = Math.min(minY, n.y); cx += n.x; cz += n.z }
        cx /= vis.length; cz /= vis.length
        const y = minY - 70, ctx = this.ctx
        ctx.lineWidth = 1
        for (let ring = 1; ring <= 4; ring++) {
            const R = ring * 110
            ctx.strokeStyle = `rgba(255,77,94,${0.075 - ring * 0.012})`
            ctx.beginPath()
            let started = false
            for (let k = 0; k <= 64; k++) {
                const a = (k / 64) * Math.PI * 2
                const v = this.view(cx + Math.cos(a) * R, y, cz + Math.sin(a) * R)
                if (v[2] <= 1) { started = false; continue }
                const [sx, sy] = this.toScreen(v)
                if (!started) { ctx.moveTo(sx, sy); started = true } else ctx.lineTo(sx, sy)
            }
            ctx.stroke()
        }
        ctx.strokeStyle = 'rgba(236,236,241,0.035)'
        for (let k = 0; k < 12; k++) {
            const a = (k / 12) * Math.PI * 2
            const v0 = this.view(cx, y, cz), v1 = this.view(cx + Math.cos(a) * 440, y, cz + Math.sin(a) * 440)
            if (v0[2] <= 1 || v1[2] <= 1) continue
            const [x0, y0] = this.toScreen(v0), [x1, y1] = this.toScreen(v1)
            ctx.beginPath(); ctx.moveTo(x0, y0); ctx.lineTo(x1, y1); ctx.stroke()
        }
    }

    private drawNode(n: N, alpha: number) {
        const ctx = this.ctx
        const pulse = this.motion ? (Math.sin(this.time * 2.2 + n.phase * 6.28) + 1) / 2 : 0.5
        const isSel = n === this.selected, isHov = n === this.hovered

        // glow for high-value targets, DCs and the selected object
        if (n.isHvt || n.kind === 'dc' || n.kind === 'domain' || isSel) {
            const R = n.r * (2.4 + (isSel ? 0.8 : pulse * 0.9))
            const g = this.ctx.createRadialGradient(n.px, n.py, n.r * 0.6, n.px, n.py, R)
            const c: RGB = isSel ? [236, 236, 241] : n.color
            g.addColorStop(0, rgba(c, (isSel ? 0.35 : 0.18 + pulse * 0.2) * alpha))
            g.addColorStop(1, rgba(c, 0))
            ctx.fillStyle = g
            ctx.beginPath(); ctx.arc(n.px, n.py, R, 0, Math.PI * 2); ctx.fill()
        }

        if (n.r < 2.2) {   // far away: a simple dot is enough
            ctx.fillStyle = rgba(n.color, alpha)
            ctx.beginPath(); ctx.arc(n.px, n.py, Math.max(1, n.r), 0, Math.PI * 2); ctx.fill()
            return
        }

        // orbit rings: admin accounts get one, domain controllers two
        const rings = n.kind === 'dc' ? 2 : n.isAdmin ? 1 : 0
        for (let i = 0; i < rings; i++) this.drawRing(n, alpha, i, 'back')

        const shape = KIND_INFO[n.kind].shape
        const bright = isSel || isHov ? 1.35 : 1
        if (shape === 'sphere') this.drawSphere(n, alpha, bright)
        else this.drawSolid(n, shape, alpha, bright)

        for (let i = 0; i < rings; i++) this.drawRing(n, alpha, i, 'front')

        if (isSel) {
            ctx.strokeStyle = `rgba(236,236,241,${0.85 * alpha})`
            ctx.lineWidth = 1.5
            ctx.setLineDash([4, 4]); ctx.lineDashOffset = -this.time * 20
            ctx.beginPath(); ctx.arc(n.px, n.py, n.r * 1.9, 0, Math.PI * 2); ctx.stroke()
            ctx.setLineDash([])
        }
    }

    private drawSphere(n: N, alpha: number, bright: number) {
        const ctx = this.ctx, r = n.r
        const g = ctx.createRadialGradient(n.px - r * 0.35, n.py - r * 0.4, r * 0.1, n.px, n.py, r)
        g.addColorStop(0, rgba(n.color, alpha, 1.55 * bright))
        g.addColorStop(0.55, rgba(n.color, 0.9 * alpha, 0.75 * bright))
        g.addColorStop(1, rgba(n.color, 0.85 * alpha, 0.3 * bright))
        ctx.fillStyle = g
        ctx.beginPath(); ctx.arc(n.px, n.py, r, 0, Math.PI * 2); ctx.fill()
        // a rotating meridian so the sphere visibly spins
        ctx.strokeStyle = rgba(n.color, 0.45 * alpha, 1.4)
        ctx.lineWidth = 1
        ctx.beginPath(); ctx.ellipse(n.px, n.py, Math.max(0.5, r * Math.abs(Math.cos(n.spin))), r, 0, 0, Math.PI * 2); ctx.stroke()
        ctx.strokeStyle = rgba(n.color, 0.9 * alpha, 1.2 * bright)
        ctx.beginPath(); ctx.arc(n.px, n.py, r, 0, Math.PI * 2); ctx.stroke()
    }

    private drawSolid(n: N, shape: Shape, alpha: number, bright: number) {
        const ctx = this.ctx
        const cs = Math.cos(n.spin), ss = Math.sin(n.spin), ct = Math.cos(n.tilt), st = Math.sin(n.tilt)
        const center = this.view(n.x, n.y, n.z)
        const vv = shape.verts.map(([x, y, z]) => {
            const x1 = x * cs + z * ss, z1 = -x * ss + z * cs          // spin around the object's own axis
            const y2 = y * ct - z1 * st, z2 = y * st + z1 * ct           // tilt so the spin reads as 3D
            return this.view(n.x + x1 * n.size, n.y + y2 * n.size, n.z + z2 * n.size)
        })
        const faces: { pts: [number, number][]; depth: number; light: number }[] = []
        for (const face of shape.faces) {
            const a = vv[face[0]], b = vv[face[1]], c = vv[face[2]]
            let nx = (b[1] - a[1]) * (c[2] - a[2]) - (b[2] - a[2]) * (c[1] - a[1])
            let ny = (b[2] - a[2]) * (c[0] - a[0]) - (b[0] - a[0]) * (c[2] - a[2])
            let nz = (b[0] - a[0]) * (c[1] - a[1]) - (b[1] - a[1]) * (c[0] - a[0])
            const fc = [0, 1, 2].map(k => face.reduce((s, i) => s + vv[i][k], 0) / face.length)
            // orient the normal outward (all solids are convex around their centre)
            if (nx * (fc[0] - center[0]) + ny * (fc[1] - center[1]) + nz * (fc[2] - center[2]) < 0) { nx = -nx; ny = -ny; nz = -nz }
            if (nx * fc[0] + ny * fc[1] + nz * fc[2] >= 0) continue     // facing away from the camera
            const l = Math.hypot(nx, ny, nz) || 1
            const light = Math.max(0, (nx * LIGHT[0] + ny * LIGHT[1] + nz * LIGHT[2]) / l)
            if (face.some(i => vv[i][2] <= 1)) continue
            faces.push({ pts: face.map(i => this.toScreen(vv[i])), depth: fc[2], light })
        }
        faces.sort((p, q) => q.depth - p.depth)
        ctx.lineJoin = 'round'
        for (const fa of faces) {
            ctx.beginPath()
            fa.pts.forEach(([x, y], i) => (i ? ctx.lineTo(x, y) : ctx.moveTo(x, y)))
            ctx.closePath()
            ctx.fillStyle = rgba(n.color, 0.78 * alpha, (0.28 + 0.95 * fa.light) * bright)
            ctx.fill()
            ctx.strokeStyle = rgba(n.color, 0.95 * alpha, 1.3 * bright)
            ctx.lineWidth = 1
            ctx.stroke()
        }
    }

    private drawRing(n: N, alpha: number, idx: number, half: 'back' | 'front') {
        const ctx = this.ctx
        const R = n.size * (1.75 + idx * 0.35)
        const tilt = 1.15 + idx * 0.7, rot = this.time * (0.9 + idx * 0.4) + n.phase * 6
        const ct = Math.cos(tilt), st = Math.sin(tilt), cr = Math.cos(rot), sr = Math.sin(rot)
        const color: RGB = n.kind === 'dc' && idx === 1 ? n.color : this.nodeRGB.Admin
        const center = this.view(n.x, n.y, n.z)
        ctx.strokeStyle = rgba(color, (half === 'front' ? 0.85 : 0.35) * alpha)
        ctx.lineWidth = half === 'front' ? 1.4 : 1
        ctx.beginPath()
        let pen = false
        for (let k = 0; k <= 48; k++) {
            const a = (k / 48) * Math.PI * 2
            let x = Math.cos(a) * R, y = 0, z = Math.sin(a) * R
            const y1 = y * ct - z * st, z1 = y * st + z * ct; y = y1; z = z1
            const x2 = x * cr + z * sr, z2 = -x * sr + z * cr; x = x2; z = z2
            const v = this.view(n.x + x, n.y + y, n.z + z)
            const front = v[2] < center[2]
            if ((half === 'front') !== front || v[2] <= 1) { pen = false; continue }
            const [sx, sy] = this.toScreen(v)
            if (!pen) { ctx.moveTo(sx, sy); pen = true } else ctx.lineTo(sx, sy)
        }
        ctx.stroke()
    }

    private drawLabel(n: N, alpha: number) {
        const ctx = this.ctx
        const size = n.rank === 0 ? 12 : 11
        ctx.font = `${n.rank === 0 ? 700 : 600} ${size}px Inter, "Segoe UI", system-ui, sans-serif`
        ctx.textAlign = 'center'
        ctx.textBaseline = 'top'
        const text = n.label.length > 24 ? n.label.slice(0, 23) + '…' : n.label
        const y = n.py + n.r * (n.kind === 'dc' ? 1.5 : 1.25) + 6
        ctx.lineWidth = 3
        ctx.strokeStyle = this.opts.background
        ctx.globalAlpha = alpha
        ctx.strokeText(text, n.px, y)
        ctx.fillStyle = n.rank === 0 ? '#ECECF1' : '#C9C9D2'
        ctx.fillText(text, n.px, y)
        ctx.globalAlpha = 1
    }

    private drawTooltip(n: N) {
        const ctx = this.ctx
        const tags = [KIND_INFO[n.kind].label]
        if (n.isHvt && n.kind !== 'dc') tags.push('high-value target')
        if (n.isAdmin) tags.push('privileged')
        const title = n.label, sub = `${tags.join(' · ')} · ${n.degree} connection${n.degree === 1 ? '' : 's'} · click for details`
        ctx.font = '600 12px Inter, "Segoe UI", system-ui, sans-serif'
        const w1 = ctx.measureText(title).width
        ctx.font = '400 11px Inter, "Segoe UI", system-ui, sans-serif'
        const w2 = ctx.measureText(sub).width
        const w = Math.max(w1, w2) + 20, h = 42
        let x = this.pointer.x + 14, y = this.pointer.y + 14
        if (x + w > this.w - 6) x = this.pointer.x - w - 14
        if (y + h > this.h - 6) y = this.pointer.y - h - 14
        ctx.fillStyle = 'rgba(13,13,18,0.94)'
        ctx.strokeStyle = rgba(n.color, 0.55)
        ctx.lineWidth = 1
        ctx.beginPath()
        if (typeof ctx.roundRect === 'function') ctx.roundRect(x, y, w, h, 7); else ctx.rect(x, y, w, h)
        ctx.fill(); ctx.stroke()
        ctx.textAlign = 'left'; ctx.textBaseline = 'top'
        ctx.fillStyle = '#ECECF1'
        ctx.font = '600 12px Inter, "Segoe UI", system-ui, sans-serif'
        ctx.fillText(title, x + 10, y + 7)
        ctx.fillStyle = '#A3A3AE'
        ctx.font = '400 11px Inter, "Segoe UI", system-ui, sans-serif'
        ctx.fillText(sub, x + 10, y + 24)
    }
}
