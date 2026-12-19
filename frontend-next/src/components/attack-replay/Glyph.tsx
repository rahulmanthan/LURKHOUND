// SVG glyphs for the attack replay — the same shape language as the 3D graph:
// sphere = user, cube = group, diamond = computer, star = domain controller,
// gem = high-value target, pyramid = GPO, certificate = AD CS object.
import type { Station } from './model'

export const GLYPH_COLORS = {
    User: '#7FA7D9', Group: '#C78DFF', Computer: '#3BF0D1', GPO: '#F5B941',
    DC: '#FF4D5E', HVT: '#FF4D5E', Cert: '#F5B941', Unknown: '#A3A3AE',
}

export function glyphColor(s: Station): string {
    if (s.isDC) return GLYPH_COLORS.DC
    if (s.isHvt) return GLYPH_COLORS.HVT
    if (s.type.startsWith('Cert')) return GLYPH_COLORS.Cert
    return (GLYPH_COLORS as Record<string, string>)[s.type] ?? GLYPH_COLORS.Unknown
}

/** Draws the station's object centred on (0,0), about `r` in radius. */
export function Glyph({ s, r, uid, dim }: { s: Station; r: number; uid: string; dim: boolean }) {
    const c = glyphColor(s)
    const op = dim ? 0.38 : 1
    const grad = `g-${uid}`
    const defs = (
        <defs>
            <radialGradient id={grad} cx="35%" cy="30%" r="75%">
                <stop offset="0%" stopColor="#ffffff" stopOpacity={0.55} />
                <stop offset="35%" stopColor={c} stopOpacity={0.95} />
                <stop offset="100%" stopColor={c} stopOpacity={0.25} />
            </radialGradient>
        </defs>
    )
    if (s.isDC) {
        const pts = Array.from({ length: 10 }, (_, i) => {
            const rr = i % 2 ? r * 0.46 : r * 1.08, a = (Math.PI / 5) * i - Math.PI / 2
            return `${(rr * Math.cos(a)).toFixed(1)},${(rr * Math.sin(a)).toFixed(1)}`
        }).join(' ')
        return <g opacity={op}>{defs}<polygon points={pts} fill={`url(#${grad})`} stroke={c} strokeWidth={1.6} strokeLinejoin="round" /></g>
    }
    if (s.isHvt) {   // gem: hexagon with facets
        const hex = Array.from({ length: 6 }, (_, i) => { const a = (Math.PI / 3) * i - Math.PI / 2; return [r * Math.cos(a), r * Math.sin(a)] })
        return (
            <g opacity={op}>{defs}
                <polygon points={hex.map(p => p.join(',')).join(' ')} fill={`url(#${grad})`} stroke={c} strokeWidth={1.6} />
                {hex.map((p, i) => <line key={i} x1={0} y1={0} x2={p[0]} y2={p[1]} stroke={c} strokeOpacity={0.45} strokeWidth={0.8} />)}
            </g>
        )
    }
    switch (s.type) {
        case 'User':
            return (
                <g opacity={op}>{defs}
                    <circle r={r * 0.92} fill={`url(#${grad})`} stroke={c} strokeWidth={1.5} />
                    <ellipse rx={r * 0.35} ry={r * 0.92} fill="none" stroke={c} strokeOpacity={0.4} strokeWidth={0.8} />
                </g>
            )
        case 'Group': {   // isometric cube: lit top, mid left, dark right
            const k = r * 0.9, h = k * 0.58
            return (
                <g opacity={op} stroke={c} strokeWidth={1.3} strokeLinejoin="round">
                    <polygon points={`0,${-k} ${k},${-k + h} 0,${-k + 2 * h} ${-k},${-k + h}`} fill={c} fillOpacity={0.75} />
                    <polygon points={`${-k},${-k + h} 0,${-k + 2 * h} 0,${k} ${-k},${k - h}`} fill={c} fillOpacity={0.45} />
                    <polygon points={`${k},${-k + h} 0,${-k + 2 * h} 0,${k} ${k},${k - h}`} fill={c} fillOpacity={0.22} />
                </g>
            )
        }
        case 'Computer':
            return (
                <g opacity={op} stroke={c} strokeWidth={1.3} strokeLinejoin="round">
                    <polygon points={`0,${-r * 1.1} ${r * 0.85},0 0,${r * 1.1} ${-r * 0.85},0`} fill={c} fillOpacity={0.25} />
                    <polygon points={`0,${-r * 1.1} ${r * 0.85},0 0,0`} fill={c} fillOpacity={0.7} />
                    <polygon points={`0,${-r * 1.1} ${-r * 0.85},0 0,0`} fill={c} fillOpacity={0.45} />
                </g>
            )
        case 'GPO':
            return (
                <g opacity={op} stroke={c} strokeWidth={1.3} strokeLinejoin="round">
                    <polygon points={`0,${-r} ${r * 0.95},${r * 0.75} ${-r * 0.95},${r * 0.75}`} fill={c} fillOpacity={0.3} />
                    <polygon points={`0,${-r} ${r * 0.95},${r * 0.75} 0,${r * 0.35}`} fill={c} fillOpacity={0.7} />
                </g>
            )
        default:
            if (s.type.startsWith('Cert')) {
                return (
                    <g opacity={op} stroke={c} strokeWidth={1.3}>
                        <rect x={-r * 0.95} y={-r * 0.75} width={r * 1.9} height={r * 1.35} rx={3} fill={c} fillOpacity={0.2} />
                        <line x1={-r * 0.6} y1={-r * 0.35} x2={r * 0.5} y2={-r * 0.35} strokeOpacity={0.7} />
                        <line x1={-r * 0.6} y1={-r * 0.05} x2={r * 0.2} y2={-r * 0.05} strokeOpacity={0.7} />
                        <circle cx={r * 0.45} cy={r * 0.55} r={r * 0.32} fill={c} fillOpacity={0.8} />
                    </g>
                )
            }
            return (
                <g opacity={op}>{defs}
                    <polygon stroke={c} strokeWidth={1.4} fill={`url(#${grad})`}
                        points={Array.from({ length: 6 }, (_, i) => { const a = (Math.PI / 3) * i; return `${r * Math.cos(a)},${r * Math.sin(a)}` }).join(' ')} />
                </g>
            )
    }
}
