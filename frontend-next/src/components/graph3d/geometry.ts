// LurkHound 3D graph — shapes and small vector helpers (no dependencies).
// Each kind of directory object gets its own solid so it can be recognised without a legend.

export type V3 = [number, number, number]
export type Shape = { verts: V3[]; faces: number[][] }

const unit = (v: V3): V3 => {
    const l = Math.hypot(v[0], v[1], v[2]) || 1
    return [v[0] / l, v[1] / l, v[2] / l]
}
const scale = (vs: V3[], s: number): V3[] => vs.map(v => [v[0] * s, v[1] * s, v[2] * s])

/** Groups: a cube — a "box" that holds members. */
export const CUBE: Shape = {
    verts: scale([[-1, -1, -1], [1, -1, -1], [1, 1, -1], [-1, 1, -1], [-1, -1, 1], [1, -1, 1], [1, 1, 1], [-1, 1, 1]], 0.78),
    faces: [[0, 1, 2, 3], [4, 5, 6, 7], [0, 1, 5, 4], [2, 3, 7, 6], [1, 2, 6, 5], [0, 3, 7, 4]],
}

/** Computers: an elongated octahedron — the 3D version of the old diamond. */
export const OCTA: Shape = {
    verts: [[1, 0, 0], [-1, 0, 0], [0, 1.3, 0], [0, -1.3, 0], [0, 0, 1], [0, 0, -1]],
    faces: [[0, 2, 4], [4, 2, 1], [1, 2, 5], [5, 2, 0], [0, 3, 4], [4, 3, 1], [1, 3, 5], [5, 3, 0]],
}

const TETRA_V: V3[] = [[1, 1, 1], [1, -1, -1], [-1, 1, -1], [-1, -1, 1]]
const TETRA_F = [[0, 1, 2], [0, 1, 3], [0, 2, 3], [1, 2, 3]]

/** GPOs and unknown principals: a tetrahedron. */
export const TETRA: Shape = { verts: scale(TETRA_V, 0.75), faces: TETRA_F }

/** Domain controllers: a star tetrahedron (two interlocked tetrahedra) — the 3D star. */
export const STAR: Shape = {
    verts: scale([...TETRA_V, ...TETRA_V.map(v => [-v[0], -v[1], -v[2]] as V3)], 0.8),
    faces: [...TETRA_F, ...TETRA_F.map(f => f.map(i => i + 4))],
}

const T = (1 + Math.sqrt(5)) / 2
/** High-value targets and the domain itself: an icosahedron "gem". */
export const ICOSA: Shape = {
    verts: ([
        [-1, T, 0], [1, T, 0], [-1, -T, 0], [1, -T, 0], [0, -1, T], [0, 1, T],
        [0, -1, -T], [0, 1, -T], [T, 0, -1], [T, 0, 1], [-T, 0, -1], [-T, 0, 1],
    ] as V3[]).map(unit),
    faces: [
        [0, 11, 5], [0, 5, 1], [0, 1, 7], [0, 7, 10], [0, 10, 11], [1, 5, 9], [5, 11, 4], [11, 10, 2], [10, 7, 6], [7, 1, 8],
        [3, 9, 4], [3, 4, 2], [3, 2, 6], [3, 6, 8], [3, 8, 9], [4, 9, 5], [2, 4, 11], [6, 2, 10], [8, 6, 7], [9, 8, 1],
    ],
}

export function hexToRgb(hex: string): [number, number, number] {
    const h = hex.replace('#', '')
    const n = parseInt(h.length === 3 ? h.split('').map(c => c + c).join('') : h, 16)
    return [(n >> 16) & 255, (n >> 8) & 255, n & 255]
}

export const rgba = (c: [number, number, number], a: number, k = 1) =>
    `rgba(${Math.min(255, Math.round(c[0] * k))},${Math.min(255, Math.round(c[1] * k))},${Math.min(255, Math.round(c[2] * k))},${a})`
