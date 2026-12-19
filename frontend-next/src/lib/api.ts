// lib/api.ts — API client matching the actual FastAPI backend

// ── Types (re-exported from shared types module) ──────────────────────────────

export type {
    ADObject,
    PathEdge,
    MitreTechnique,
    AttackPath,
    Finding,
    FindingStatus,
    GraphNode,
    GraphEdge,
    GraphData,
    Summary,
    SessionData,
    ScanHistoryEntry,
    Walkthrough,
    WalkthroughStep,
    StepEvent,
    ChokepointItem,
    ChokepointPlanStep,
    ChokepointResult,
    SimulationResult,
    SimulatedPath,
    Posture,
    RiskBreakdown,
    AttackSimulation,
    AttackTechnique,
    SimulatedEvent,
} from '@/types'

import type {
    SessionData,
    Finding,
    FindingStatus,
    ScanHistoryEntry,
    GraphData,
    Summary,
    Walkthrough,
    ChokepointResult,
    SimulationResult,
    AttackSimulation,
} from '@/types'

// ── Session ID storage (in-memory, not localStorage) ─────────────────────────

let _sessionId: string | null = null
export const getSessionId = () => {
    if (_sessionId) return _sessionId
    if (typeof window !== 'undefined') {
        const stored = sessionStorage.getItem('lurkhound_session_id')
        if (stored) _sessionId = stored
    }
    return _sessionId
}

export const setSessionId = (id: string | null) => {
    _sessionId = id
    if (typeof window !== 'undefined') {
        if (id) {
            sessionStorage.setItem('lurkhound_session_id', id)
        } else {
            sessionStorage.removeItem('lurkhound_session_id')
        }
    }
}

export const clearSessionId = () => { setSessionId(null) }

// ── Core fetch ────────────────────────────────────────────────────────────────

/** The API answers 401 + code "operator_auth_required" until the browser has logged in; show the access gate. */
function notifyIfLocked(status: number, body: unknown) {
    if (status === 401 && typeof window !== 'undefined' && (body as { code?: string } | null)?.code === 'operator_auth_required') {
        window.dispatchEvent(new Event('lurkhound:auth-required'))
    }
}

async function apiFetch<T>(path: string, init?: RequestInit): Promise<T> {
    const resp = await fetch(`/api${path}`, {
        headers: { 'Content-Type': 'application/json', ...(init?.headers ?? {}) },
        ...init,
    })
    if (!resp.ok) {
        const body = await resp.json().catch(() => ({ detail: resp.statusText }))
        notifyIfLocked(resp.status, body)
        throw new Error(body?.detail ?? `HTTP ${resp.status}`)
    }
    return resp.json() as Promise<T>
}

// ── Endpoints ─────────────────────────────────────────────────────────────────

export async function login(payload: {
    dc_ip: string
    domain: string
    username: string
    password: string
    use_ldaps: boolean
}): Promise<SessionData> {
    // Step 1: authenticate and get session_id
    const auth = await apiFetch<{ success: boolean; session_id: string; message: string; summary: Summary }>(
        '/authenticate',
        { method: 'POST', body: JSON.stringify(payload) }
    )
    setSessionId(auth.session_id)

    // Step 2: fetch all data in one bundle request
    const currentId = getSessionId()
    const data = await apiFetch<Omit<SessionData, 'session_id'>>(`/data/${currentId}`)

    return { session_id: currentId!, ...data }
}

export async function logout(): Promise<void> {
    const currentId = getSessionId();
    if (currentId) {
        await apiFetch(`/logout/${_sessionId}`, { method: 'POST' }).catch(() => { })
        clearSessionId()
    }
}

export async function checkHealth(): Promise<{ status: string }> {
    return apiFetch<{ status: string }>('/health')  // note: /health is at root in main.py
}

// ── Phase 2: Scan History ─────────────────────────────────────────────────────

export async function getScans(limit = 50): Promise<ScanHistoryEntry[]> {
    const res = await apiFetch<{ scans: ScanHistoryEntry[] }>(`/scans?limit=${limit}`)
    return res.scans
}

export async function getScan(scanId: number): Promise<Record<string, unknown>> {
    return apiFetch(`/scans/${scanId}`)
}

export async function diffScans(id1: number, id2: number): Promise<Record<string, unknown>> {
    return apiFetch(`/scans/diff/${id1}/${id2}`)
}

// ── Phase 2: Shortest Path ────────────────────────────────────────────────────

export async function getShortestPath(source: string, target: string, mode: 'hops' | 'weighted' = 'hops'): Promise<{
    path: string[]; edges: { from: string; to: string; type: string; label: string }[];
    length: number; message?: string; mode?: string; cost?: number
}> {
    return apiFetch(`/path/${_sessionId}?source=${encodeURIComponent(source)}&target=${encodeURIComponent(target)}&mode=${mode}`)
}

// ── Walkthrough, chokepoints & what-if simulation ────────────────────────────

export async function getWalkthrough(index: number): Promise<Walkthrough> {
    return apiFetch(`/walkthrough/${getSessionId()}?index=${index}`)
}

export async function downloadSigma(index: number): Promise<void> {
    const resp = await fetch(`/api/walkthrough/${getSessionId()}/sigma?index=${index}`)
    if (!resp.ok) throw new Error(`Detection rule export failed (${resp.status})`)
    const blob = await resp.blob()
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `lurkhound_path_${index + 1}_detections.yml`
    a.style.display = 'none'
    document.body.appendChild(a)
    a.click()
    setTimeout(() => { document.body.removeChild(a); URL.revokeObjectURL(url) }, 100)
}

export async function getChokepoints(): Promise<ChokepointResult> {
    return apiFetch(`/chokepoints/${getSessionId()}`)
}

export async function getAttackSimulation(): Promise<AttackSimulation> {
    return apiFetch(`/attack-sim/${getSessionId()}`)
}

export async function simulateFixes(fixes: string[]): Promise<SimulationResult> {
    return apiFetch(`/simulate/${getSessionId()}`, { method: 'POST', body: JSON.stringify({ fixes }) })
}

// ── Phase 3: Report Export ────────────────────────────────────────────────────

export async function downloadReport(format: 'html' | 'json' = 'html'): Promise<void> {
    try {
        const resp = await fetch(`/api/report/${_sessionId}?format=${format}`)
        if (!resp.ok) {
            const errText = await resp.text().catch(() => resp.statusText)
            console.error('Report download failed:', resp.status, errText)
            alert(`Report download failed: ${resp.status} ${errText}`)
            return
        }
        const blob = await resp.blob()
        const url = URL.createObjectURL(blob)
        const a = document.createElement('a')
        a.href = url
        a.download = format === 'html' ? 'ad_security_report.html' : 'ad_security_report.json'
        a.style.display = 'none'
        document.body.appendChild(a)
        a.click()
        setTimeout(() => {
            document.body.removeChild(a)
            URL.revokeObjectURL(url)
        }, 100)
    } catch (err) {
        console.error('Report download error:', err)
        alert('Failed to download report. Make sure the backend server is running.')
    }
}

export type ReportFormat = 'html' | 'pdf' | 'json'

/** Fetch the assessment report for the current session. Throws with a readable message on failure. */
export async function fetchReport(format: ReportFormat): Promise<Blob> {
    const sid = getSessionId()
    if (!sid) throw new Error('No scan is loaded.')
    const resp = await fetch(`/api/report/${sid}?format=${format}`)
    if (!resp.ok) {
        let detail = resp.statusText
        let body: unknown = null
        try { body = await resp.json(); detail = (body as { detail?: string })?.detail || detail } catch { /* not JSON */ }
        notifyIfLocked(resp.status, body)
        throw new Error(resp.status === 501 ? detail : `The server could not build the report (${resp.status}). ${detail}`)
    }
    return resp.blob()
}

/** Download the report and return the file name it was saved under. */
export async function saveReport(format: ReportFormat, domain?: string): Promise<string> {
    const blob = await fetchReport(format)
    const safe = (domain || 'domain').replace(/[^A-Za-z0-9._-]+/g, '_')
    const stamp = new Date().toISOString().slice(0, 10)
    const name = `LurkHound_${safe}_${stamp}.${format}`
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url; a.download = name; a.style.display = 'none'
    document.body.appendChild(a); a.click()
    setTimeout(() => { document.body.removeChild(a); URL.revokeObjectURL(url) }, 100)
    return name
}

// ── Phase 3: BloodHound Export ────────────────────────────────────────────────

export async function downloadBloodHoundExport(): Promise<void> {
    try {
        const resp = await fetch(`/api/export/bloodhound/${_sessionId}`)
        if (!resp.ok) {
            const errText = await resp.text().catch(() => resp.statusText)
            console.error('BloodHound export failed:', resp.status, errText)
            alert(`BloodHound export failed: ${resp.status} ${errText}`)
            return
        }
        const blob = await resp.blob()
        const url = URL.createObjectURL(blob)
        const a = document.createElement('a')
        a.href = url
        a.download = 'bloodhound_export.json'
        a.style.display = 'none'
        document.body.appendChild(a)
        a.click()
        setTimeout(() => {
            document.body.removeChild(a)
            URL.revokeObjectURL(url)
        }, 100)
    } catch (err) {
        console.error('BloodHound export error:', err)
        alert('Failed to export BloodHound data. Make sure the backend server is running.')
    }
}

// ── Phase 4: Finding Status ───────────────────────────────────────────────────

export async function getFindingStatuses(): Promise<Record<string, FindingStatus>> {
    const res = await apiFetch<{ statuses: Record<string, FindingStatus> }>(`/finding-status/${_sessionId}`)
    return res.statuses
}

export async function updateFindingStatus(findingId: string, status: FindingStatus): Promise<void> {
    await apiFetch(`/finding-status/${_sessionId}`, {
        method: 'POST',
        body: JSON.stringify({ finding_id: findingId, status }),
    })
}

// ── CSV Export ──────────────────────────────────────────────────────────────────

export function exportFindingsCSV(findings: Finding[], statuses: Record<string, FindingStatus>): void {
    const headers = ['Severity', 'Title', 'Description', 'Affected Objects', 'Status', 'MITRE IDs', 'Finding Type']
    const rows = findings.map(f => [
        f.severity,
        `"${(f.title || '').replace(/"/g, '""')}"`,
        `"${(f.description || '').replace(/"/g, '""')}"`,
        `"${(f.affected_objects || []).join('; ')}"`,
        statuses[f.id] || 'open',
        `"${(f.mitre_techniques || []).map(t => t.id).join(', ')}"`,
        f.finding_type,
    ])
    const csv = [headers.join(','), ...rows.map(r => r.join(','))].join('\n')
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `lurkhound_findings_${new Date().toISOString().slice(0, 10)}.csv`
    a.style.display = 'none'
    document.body.appendChild(a)
    a.click()
    setTimeout(() => { document.body.removeChild(a); URL.revokeObjectURL(url) }, 100)
}

// ── PDF Report download ─────────────────────────────────────────────────────────

export async function downloadPDFReport(): Promise<void> {
    try {
        const resp = await fetch(`/api/report/${_sessionId}?format=pdf`)
        if (!resp.ok) {
            const errText = await resp.text().catch(() => resp.statusText)
            throw new Error(errText)
        }
        const blob = await resp.blob()
        const url = URL.createObjectURL(blob)
        const a = document.createElement('a')
        a.href = url
        a.download = 'ad_security_report.pdf'
        a.style.display = 'none'
        document.body.appendChild(a)
        a.click()
        setTimeout(() => { document.body.removeChild(a); URL.revokeObjectURL(url) }, 100)
    } catch (err) {
        console.error('PDF download error:', err)
        throw err
    }
}


// ── Compliance, tiering, drift, attacker profiles (new features) ──────────────

export type {
    ComplianceReport,
    ComplianceFramework,
    ComplianceControl,
    TieringReport,
    TierObject,
    TierViolation,
    DriftReport,
    DriftAlert,
    AttackerProfile,
    HardeningFixItem,
} from '@/types'

import type {
    ComplianceReport,
    TieringReport,
    DriftReport,
    AttackerProfile,
} from '@/types'
import type { AttackPath } from '@/types'

/** Findings mapped onto ISO 27001 / NIST 800-53 / CIS v8 controls. */
export async function getCompliance(): Promise<ComplianceReport> {
    return apiFetch(`/compliance/${getSessionId()}`)
}

/** Tier 0/1/2 classification and tier-crossing attack paths. */
export async function getTiering(): Promise<TieringReport> {
    return apiFetch(`/tiering/${getSessionId()}`)
}

/** Available attacker profiles for path re-ranking. */
export async function getProfiles(): Promise<{ profiles: AttackerProfile[] }> {
    return apiFetch(`/profiles`)
}

/** Attack paths re-ranked for an attacker profile ('balanced' returns scan order). */
export async function getRankedPaths(profile: string): Promise<{ attack_paths: AttackPath[]; count: number; profile: string }> {
    return apiFetch(`/attack-paths/${getSessionId()}?profile=${encodeURIComponent(profile)}`)
}

/** Drift between the two most recent scans of the current domain. */
export async function getLatestDrift(domain?: string): Promise<DriftReport> {
    const q = domain ? `?domain=${encodeURIComponent(domain)}` : ''
    return apiFetch(`/drift/latest${q}`)
}

/** Drift between two specific scans. */
export async function getDriftBetween(id1: number, id2: number): Promise<DriftReport> {
    return apiFetch(`/drift/${id1}/${id2}`)
}

/** Send a test notification to the configured Slack/Teams webhook. */
export async function testDriftWebhook(): Promise<{ sent: boolean; error?: string }> {
    return apiFetch(`/drift/webhook-test`, { method: 'POST' })
}

// ── SharpHound import ──────────────────────────────────────────────────────────

/**
 * Upload a SharpHound collection (.zip or JSON files). Goes through the Next.js proxy;
 * if the proxy refuses a large body, retries straight against the backend on port 9000.
 */
export async function importSharpHound(files: File[]): Promise<{ session_id: string; summary: Summary }> {
    const body = () => {
        const fd = new FormData()
        files.forEach(f => fd.append('files', f, f.name))
        return fd
    }
    let resp: Response | null = null
    try {
        resp = await fetch('/api/import/sharphound', { method: 'POST', body: body() })
    } catch { /* network/proxy error: fall through to the direct attempt */ }
    if (!resp || resp.status === 413) {
        resp = await fetch(`${window.location.protocol}//${window.location.hostname}:9000/api/import/sharphound`,
            { method: 'POST', body: body(), credentials: 'include' })
    }
    const data = await resp.json().catch(() => ({ detail: resp?.statusText }))
    if (!resp.ok) {
        notifyIfLocked(resp.status, data)
        throw new Error(data?.detail ?? `Import failed (${resp.status})`)
    }
    setSessionId(data.session_id)
    return data
}
