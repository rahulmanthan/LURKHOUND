// LurkHound — Crimson Ops graph theme.
// Shared by the Permission graph page and PathGraph so nodes/edges look identical everywhere.
import type { CSSProperties } from 'react'

export const GRAPH_BG = '#070709'

export const NODE_COLORS = {
    User: '#7FA7D9',     // steel blue
    Group: '#C78DFF',    // violet
    Computer: '#3BF0D1', // teal
    DC: '#FF4D5E',       // crimson star
    HVT: '#FF4D5E',      // crimson ring + glow
    Admin: '#FF8A3D',    // orange border accent
    Unknown: '#8B8B97',
} as const

export const NODE_SHAPES: Record<string, string> = {
    User: 'ellipse',
    Group: 'round-rectangle',
    Computer: 'diamond',
    Unknown: 'ellipse',
}

/** Edge colours by relationship type. Thin, low-opacity lines; the colour tells the story. */
export const EDGE_COLORS: Record<string, string> = {
    MemberOf: '#5E6E8C',            // muted grey-blue: structural, least dangerous
    AdminTo: '#FF4D5E',             // crimson: direct admin rights
    GenericAll: '#FF8A3D',          // orange: full control
    GenericWrite: '#FF8A3D',
    WriteDACL: '#F5B941',           // amber: permission tampering
    WriteOwner: '#F5B941',
    ForceChangePassword: '#FF6B8B', // rose: credential takeover
    StaleCredential: '#8B8B97',
    // collected from security descriptors / SharpHound
    HasSession: '#E879F9',          // fuchsia: credentials exposed on a host
    CanRDP: '#38BDF8',              // sky: remote access
    CanPSRemote: '#38BDF8',
    ExecuteDCOM: '#38BDF8',
    AddMember: '#C78DFF',           // violet: group control
    AddSelf: '#C78DFF',
    AllExtendedRights: '#FF8A3D',
    Owns: '#F5B941',
    WriteSPN: '#F5B941',
    ReadLAPSPassword: '#FACC15',    // yellow: readable secrets
    ReadGMSAPassword: '#FACC15',
    AddKeyCredentialLink: '#FB7185',
    DCSync: '#FF2D55',              // bright crimson: domain-wide credential theft
    AllowedToAct: '#2DD4BF',        // teal: delegation
    AllowedToDelegate: '#2DD4BF',
    WriteAccountRestrictions: '#2DD4BF',
    default: '#4A4A57',
}

export const NODE_LEGEND = [
    { key: 'User', label: 'User', color: NODE_COLORS.User, shape: 'circle' },
    { key: 'Group', label: 'Group', color: NODE_COLORS.Group, shape: 'square' },
    { key: 'Computer', label: 'Computer', color: NODE_COLORS.Computer, shape: 'diamond' },
    { key: 'DC', label: 'Domain controller', color: NODE_COLORS.DC, shape: 'star' },
    { key: 'HVT', label: 'High-value target', color: NODE_COLORS.HVT, shape: 'ring' },
    { key: 'Admin', label: 'Admin account', color: NODE_COLORS.Admin, shape: 'outline' },
] as const

export const EDGE_LEGEND = [
    { type: 'MemberOf', hint: 'Group membership' },
    { type: 'AdminTo', hint: 'Local admin rights' },
    { type: 'GenericAll', hint: 'Full control' },
    { type: 'GenericWrite', hint: 'Can modify attributes' },
    { type: 'WriteDACL', hint: 'Can change permissions' },
    { type: 'WriteOwner', hint: 'Can take ownership' },
    { type: 'ForceChangePassword', hint: 'Can reset password' },
    { type: 'HasSession', hint: 'User signed in here (credentials exposed)' },
    { type: 'CanRDP', hint: 'Remote Desktop / remote access' },
    { type: 'AddMember', hint: 'Can add group members' },
    { type: 'ReadLAPSPassword', hint: 'Can read a stored password' },
    { type: 'DCSync', hint: 'Can copy every password hash' },
    { type: 'AllowedToAct', hint: 'Delegation / impersonation' },
] as const

const LABEL_FONT = 'Inter, "Segoe UI", system-ui, sans-serif'
const MONO_FONT = '"JetBrains Mono", ui-monospace, monospace'

/**
 * Cytoscape stylesheet. Node data keys used: type, isDC, isHvt, isAdmin, deg (optional), displayLabel|label.
 * Edge data key: etype. Classes: .highlighted, .dimmed, .found, .hovered, .focus.
 */
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export function crimsonGraphStyles(opts: { labelKey?: string; sizeByDegree?: boolean; edgeLabels?: 'hover' | 'always' } = {}): any[] {
    const labelKey = opts.labelKey ?? 'displayLabel'
    const edgeLabelsAlways = opts.edgeLabels === 'always'
    const typed = (['User', 'Group', 'Computer'] as const).map(t => ({
        selector: `node[type="${t}"]`,
        style: {
            shape: NODE_SHAPES[t],
            'border-color': NODE_COLORS[t],
            'background-color': NODE_COLORS[t],
        },
    }))
    const edgeTypes = Object.entries(EDGE_COLORS).filter(([k]) => k !== 'default').map(([t, c]) => ({
        selector: `edge[etype="${t}"]`,
        style: { 'line-color': c, 'target-arrow-color': c, color: c },
    }))
    return [
        {
            selector: 'node',
            style: {
                shape: 'ellipse',
                width: opts.sizeByDegree ? 'mapData(deg, 0, 24, 24, 44)' : 34,
                height: opts.sizeByDegree ? 'mapData(deg, 0, 24, 24, 44)' : 34,
                'background-color': NODE_COLORS.Unknown,
                'background-opacity': 0.16,
                'border-width': 1.75,
                'border-color': NODE_COLORS.Unknown,
                'border-opacity': 1,
                label: `data(${labelKey})`,
                'font-family': LABEL_FONT,
                'font-size': 13,
                'font-weight': 500,
                color: '#C9C9D2',
                'text-valign': 'bottom',
                'text-halign': 'center',
                'text-margin-y': 6,
                'text-max-width': '130px',
                'text-wrap': 'ellipsis',
                'text-outline-width': 2.5,
                'text-outline-color': GRAPH_BG,
                'text-outline-opacity': 1,
                'min-zoomed-font-size': 5,
                'transition-property': 'opacity, border-width, border-color, background-opacity, underlay-opacity',
                'transition-duration': 220,
                'overlay-opacity': 0,
            },
        },
        ...typed,
        {
            selector: 'node[?isAdmin]',
            style: { 'border-color': NODE_COLORS.Admin, 'border-width': 2.5 },
        },
        {
            selector: 'node[?isHvt]',
            style: {
                'border-color': NODE_COLORS.HVT, 'border-width': 3,
                'underlay-color': NODE_COLORS.HVT, 'underlay-padding': 7, 'underlay-opacity': 0.16, 'underlay-shape': 'ellipse',
                color: '#ECECF1', 'font-weight': 600,
            },
        },
        {
            selector: 'node[?isDC]',
            style: {
                shape: 'star', width: 54, height: 54,
                'background-color': NODE_COLORS.DC, 'background-opacity': 0.28,
                'border-color': NODE_COLORS.DC, 'border-width': 2.5,
                'underlay-color': NODE_COLORS.DC, 'underlay-padding': 9, 'underlay-opacity': 0.18, 'underlay-shape': 'ellipse',
                color: '#ECECF1', 'font-weight': 700, 'font-size': 12,
            },
        },
        {
            selector: 'edge',
            style: {
                width: 1.1,
                'curve-style': 'bezier',
                'line-color': EDGE_COLORS.default,
                'target-arrow-color': EDGE_COLORS.default,
                'target-arrow-shape': 'triangle',
                'arrow-scale': 0.7,
                opacity: 0.42,
                label: 'data(etype)',
                'font-family': MONO_FONT,
                'font-size': 10,
                'font-weight': 600,
                color: '#C9C9D2',
                'text-opacity': edgeLabelsAlways ? 1 : 0,
                'text-rotation': 'autorotate',
                'text-background-color': GRAPH_BG,
                'text-background-opacity': 0.92,
                'text-background-padding': '3px',
                'text-background-shape': 'roundrectangle',
                'min-zoomed-font-size': 6,
                'transition-property': 'opacity, width, text-opacity',
                'transition-duration': 220,
                'overlay-opacity': 0,
            },
        },
        ...edgeTypes,
        { selector: 'edge[etype="MemberOf"]', style: { opacity: 0.3 } },
        { selector: 'edge[etype="AdminTo"]', style: { width: 1.6, opacity: 0.6 } },
        // Interaction states
        { selector: 'node.highlighted', style: { opacity: 1, 'background-opacity': 0.3, color: '#ECECF1' } },
        { selector: 'edge.highlighted', style: { opacity: 0.95, width: 2, 'text-opacity': 1 } },
        { selector: 'edge.hovered', style: { opacity: 1, width: 2.2, 'text-opacity': 1, 'z-index': 99 } },
        { selector: 'node.hovered', style: { 'border-width': 3, color: '#ECECF1' } },
        { selector: 'node.dimmed', style: { opacity: 0.1 } },
        { selector: 'edge.dimmed', style: { opacity: 0.04, 'text-opacity': 0 } },
        {
            selector: 'node:selected',
            style: {
                'border-width': 3, 'border-color': '#ECECF1',
                'background-opacity': 0.4, color: '#FFFFFF', 'font-weight': 600,
                'underlay-color': '#FF4D5E', 'underlay-padding': 10, 'underlay-opacity': 0.25, 'underlay-shape': 'ellipse',
            },
        },
        {
            selector: 'node.found',
            style: {
                opacity: 1, 'border-width': 3, 'border-color': '#54D98C',
                'underlay-color': '#54D98C', 'underlay-padding': 10, 'underlay-opacity': 0.25, 'underlay-shape': 'ellipse',
                color: '#ECECF1',
            },
        },
        // PathGraph walkthrough emphasis
        { selector: 'node.focus', style: { 'border-width': 3.5, color: '#FFFFFF', 'underlay-color': '#FF4D5E', 'underlay-padding': 9, 'underlay-opacity': 0.22, 'underlay-shape': 'ellipse' } },
        { selector: 'edge.focus', style: { opacity: 1, width: 3.5, 'text-opacity': 1, 'z-index': 99 } },
        { selector: 'edge.muted', style: { opacity: 0.18 } },
    ]
}

/** CSS background for graph canvases: near-black with a subtle dot grid and a faint crimson vignette. */
export const GRAPH_CANVAS_STYLE: CSSProperties = {
    backgroundColor: GRAPH_BG,
    backgroundImage:
        'radial-gradient(circle at 50% 0%, rgba(255,77,94,0.06), transparent 55%), radial-gradient(rgba(236,236,241,0.07) 1px, transparent 1px)',
    backgroundSize: '100% 100%, 22px 22px',
}
