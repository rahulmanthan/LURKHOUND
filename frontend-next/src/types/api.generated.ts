// AUTO-GENERATED from backend/schemas.py by backend/scripts/generate_ts_types.py.
// Do not edit by hand: change the Pydantic models, then run
//     python backend/scripts/generate_ts_types.py
// A backend test fails when this file is out of date.
/* eslint-disable */

export type FindingStatus = "open" | "acknowledged" | "in_progress" | "fixed" | "accepted_risk"

export type ADObject = {
    dn: string
    sam_account_name: string
    display_name?: string | null
    object_type: string
    sid?: string | null
    description?: string | null
    attributes: Record<string, unknown>
    member_of?: string[]
    members?: string[]
}

export type OrganizationalUnit = {
    dn: string
    name?: string
    description?: string | null
    linked_gpos?: GpoLink[]
}

export type GroupPolicyObject = {
    dn: string
    display_name?: string
    gpc_path?: string | null
    flags?: string | null
}

export type Trust = {
    name?: string
    trust_partner?: string
    trust_direction?: string
    trust_type?: string
    sid_filtering_disabled?: boolean
    trust_scope?: string | null
    sid_history_allowed?: boolean | null
}

export type PasswordPolicy = {
    name: string
    is_default?: boolean
    min_length?: number
    history_length?: number
    lockout_threshold?: number
    complexity_enabled?: boolean
    applies_to?: string[]
    precedence?: number | null
}

export type AclEntry = {
    source: string
    target: string
    permission: string
    source_type?: string
    target_type?: string
    source_name?: string | null
    target_name?: string | null
}

export type MitreTechnique = {
    id: string
    name: string
    tactic: string
    url: string
    description: string
}

/** What an edge or finding was derived from (kind: ace | owner | attribute | sharphound | gplink | inferred). */
export type Evidence = {
    kind: string
    ace?: string | null
    sid?: string | null
    mask?: string | null
    object_type?: string | null
    inherited?: boolean | null
    object?: string | null
    attribute?: string | null
    value?: string | null
    right?: string | null
    via?: string | null
    note?: string | null
}

export type PathEdge = {
    from: string
    from_type: string
    to: string
    to_type: string
    type: string
    label?: string
    from_dn?: string | null
    to_dn?: string | null
    inferred?: boolean | null
    evidence?: Evidence | null
}

export type AttackPath = {
    path: string[]
    path_dns: string[]
    edges: PathEdge[]
    chain: string
    severity: string
    description: string
    mitre_techniques: MitreTechnique[]
    length: number
    source: string
    target: string
    target_type: string
    path_type: string
    /** Sum of step difficulties: lower is easier for an attacker */
    exploit_cost?: number | null
    ease?: string | null
    /** Score under the selected attacker profile (lower = more attractive) */
    profile_score?: number | null
}

export type Finding = {
    id: string
    title: string
    severity: string
    description: string
    impact: string
    affected_objects: string[]
    finding_type: string
    mitre_techniques: MitreTechnique[]
    /** Fix guidance (numbered steps) */
    remediation?: string | null
    /** Ready-to-run PowerShell */
    powershell_fix?: string | null
    /** What the weakness is */
    explanation?: string | null
    /** What fixing it achieves */
    risk_reduction?: string | null
    /** The data the finding rests on */
    evidence?: Evidence[] | null
    /** Read-only command to confirm the finding */
    verify?: string | null
}

export type GraphNode = {
    id: string
    label: string
    object_type: string
    sam: string
    is_hvt: boolean
    is_admin: boolean
    is_domain_controller: boolean
    is_privileged: boolean
}

export type GraphEdge = {
    source: string
    target: string
    type: string
    label: string
    weight: number
    /** Guessed (e.g. admin rights from Domain Admins membership), not collected */
    inferred?: boolean
}

export type GraphData = {
    nodes: GraphNode[]
    edges: GraphEdge[]
}

export type RiskBreakdown = {
    model_version: number
    score: number
    level: string
    components: RiskComponents
    floor: RiskFloor
    drivers: RiskDriver[]
}

export type Summary = {
    total_users: number
    total_groups: number
    total_computers: number
    privileged_accounts: number
    domain_admins: string[]
    attack_paths_found: number
    findings_count: number
    risk_score: number
    risk_level: string
    risk_breakdown?: RiskBreakdown | null
    domain: string
    dc_ip: string
}

/** Everything the dashboard needs for one session, in a single response. */
export type DataBundle = {
    users: ADObject[]
    groups: ADObject[]
    computers: ADObject[]
    attack_paths: AttackPath[]
    findings: Finding[]
    graph: GraphData
    summary: Summary
    gpos?: GroupPolicyObject[]
    ous?: OrganizationalUnit[]
    trusts?: Trust[]
    password_policies?: PasswordPolicy[]
}

export type StepEvent = {
    id: string
    name: string
    source: string
}

export type WalkthroughStep = {
    index: number
    number: number
    kind: "entry" | "edge" | "impact"
    key: string
    title: string
    tactic: string
    edge_type: string | null
    from: StepObject
    to: StepObject | null
    summary: string
    gains: string
    why: string
    prerequisites: string[]
    difficulty: Score
    noise: Score
    visibility: "low" | "medium" | "high"
    detection: StepDetection
    mitre: string[]
    fix: StepFix
    evidence?: Evidence | null
    inferred?: boolean
    verify?: string
}

export type Walkthrough = {
    index: number | null
    path_type: string
    severity: string
    source: string
    target: string
    description: string
    summary: WalkthroughSummary
    steps: WalkthroughStep[]
}

export type ChokepointItem = {
    id: string
    kind: "edge" | "config"
    label: string
    from: string
    to: string
    edge_type: string | null
    path_type: string
    config_kind: string | null
    paths_broken: number
    critical_paths: number
    weighted_score: number
}

export type ChokepointPlanStep = {
    rank: number
    id: string
    label: string
    kind: "edge" | "config"
    edge_type: string | null
    path_type: string
    newly_broken: number
    cumulative_broken: number
    cumulative_pct: number
}

export type HardeningFixItem = {
    id: string
    kind: "finding"
    label: string
    finding_id: string
    finding_type: string
    severity: string
    affected: string[]
}

export type ChokepointResult = {
    totals: ChokepointTotals
    items: ChokepointItem[]
    plan: ChokepointPlanStep[]
    /** Fixes that resolve findings (they may not break paths) */
    hardening_items?: HardeningFixItem[]
}

export type Posture = {
    risk_score: number
    risk_level: string
    paths: number
    findings: number
    paths_by_severity: Record<string, number>
}

export type SimulatedPath = {
    chain: string
    severity: string
    path_type: string
    source: string
    target: string
}

export type SimulationResult = {
    applied: AppliedFix[]
    before: Posture
    after: Posture
    delta: PostureDelta
    paths_eliminated: SimulatedPath[]
    paths_eliminated_total: number
    paths_remaining: number
    paths_new: SimulatedPath[]
    findings_resolved: ResolvedFinding[]
}

export type ComplianceControl = {
    id: string
    name: string
    status: "fail" | "pass"
    max_severity: string | null
    finding_ids: string[]
    finding_count: number
}

export type ComplianceFramework = {
    id: string
    label: string
    version: string
    controls: ComplianceControl[]
    failed: number
    passed: number
    total: number
}

export type ComplianceReport = {
    frameworks: Record<string, ComplianceFramework>
    /** finding id → framework id → control ids */
    finding_controls: Record<string, Record<string, string[]>>
    unmapped_finding_types: string[]
}

export type TierObject = {
    name: string
    dn: string
    object_type: string
    tier: number
    reason: string
}

export type TierViolation = {
    path_index: number
    source: string
    source_tier: number
    target: string
    target_tier: number
    severity: string
    chain: string
    path_type: string
}

export type TieringReport = {
    tiers: Record<string, TierObject[]>
    counts: Record<string, number>
    violations: TierViolation[]
    summary: TieringSummary
}

export type AttackStage = {
    title: string
    detail: string
    gain: string
}

/** A simulated log record (not read from the environment) showing what the attack leaves behind. */
export type SimulatedEvent = {
    stage: number
    event_id: string
    channel: string
    title: string
    fields: Record<string, string>
    logged_if: string
}

export type ConsoleLine = {
    kind: "cmd" | "out" | "sim"
    text: string
}

/** Illustrative attacker console for one stage: plain-language actions, masked output. */
export type ConsoleStage = {
    stage: number
    lines: ConsoleLine[]
}

export type RelatedFinding = {
    id: string
    title: string
    severity: string
}

export type AttackTechnique = {
    id: string
    name: string
    tactic: string
    mitre: string[]
    summary: string
    stages: AttackStage[]
    fixes: string[]
    verdict: "exposed" | "not_exposed" | "unknown"
    verdict_reason: string
    targets: string[]
    related_findings: RelatedFinding[]
    notes: string[]
    telemetry: SimulatedEvent[]
    console?: ConsoleStage[]
    sigma: string
}

export type AttackSimulation = {
    techniques: AttackTechnique[]
    counts: Record<string, number>
    acls_collected: boolean
    sharphound: boolean
}

export type DriftAlert = {
    severity: string
    kind: string
    title: string
    detail: string
}

export type DriftReport = {
    baseline: DriftScanRef | null
    current: DriftScanRef | null
    alerts: DriftAlert[]
    webhook: WebhookInfo
    message?: string | null
}

export type WebhookTestResult = {
    sent: boolean
    error?: string | null
}

export type AttackerProfile = {
    id: string
    label: string
    description: string
}

export type ProfilesResponse = {
    profiles: AttackerProfile[]
}

export type RankedPaths = {
    attack_paths: AttackPath[]
    count: number
    profile: string
}

export type ScanHistoryEntry = {
    id: number
    domain: string
    dc_ip: string
    timestamp: string
    risk_score: number
    risk_level: string
    paths_count: number
    findings_count: number
}

export type ScanList = {
    scans: ScanHistoryEntry[]
}

/** A stored scan. Stored data from older versions is passed through untyped. */
export type ScanRecord = {
    id: number
    domain: string
    dc_ip: string
    timestamp: string
    risk_score: number
    risk_level: string
    paths_count: number
    findings_count: number
    summary?: Record<string, unknown>
    attack_paths?: Record<string, unknown>[]
    findings?: Record<string, unknown>[]
}

export type ScanDiff = {
    scan1: ScanRef
    scan2: ScanRef
    old_risk_score: number
    new_risk_score: number
    risk_score_delta: number
    new_findings: Record<string, unknown>[]
    resolved_findings: Record<string, unknown>[]
    new_paths: Record<string, unknown>[]
    resolved_paths: Record<string, unknown>[]
    new_findings_count: number
    resolved_findings_count: number
    new_paths_count: number
    resolved_paths_count: number
}

export type Health = {
    status: string
    service: string
    version: string
}

export type AuthStatus = {
    authenticated: boolean
}

export type SessionCreated = {
    success: boolean
    session_id: string
    summary: Summary
    message?: string | null
}

export type Message = {
    success: boolean
    message: string
}

export type UserList = {
    users: ADObject[]
    count: number
}

export type GroupList = {
    groups: ADObject[]
    count: number
}

export type ComputerList = {
    computers: ADObject[]
    count: number
}

export type AclList = {
    acls: AclEntry[]
    count: number
}

export type FindingList = {
    findings: Finding[]
    count: number
}

export type ObjectDetail = {
    object: ADObject
    related_findings: Finding[]
    related_paths: AttackPath[]
}

export type ShortestPath = {
    path: string[]
    path_ids?: string[]
    edges: ShortestPathEdge[]
    length: number
    mode?: string | null
    cost?: number | null
    message?: string | null
}

export type FindingStatuses = {
    statuses: Record<string, "open" | "acknowledged" | "in_progress" | "fixed" | "accepted_risk">
}

export type FindingStatusUpdated = {
    success: boolean
    finding_id: string
    status: "open" | "acknowledged" | "in_progress" | "fixed" | "accepted_risk"
}

export type GpoLink = {
    dn: string
    enforced?: boolean
}

export type RiskComponents = {
    findings: FindingsComponent
    paths: PathsComponent
    privilege: PrivilegeComponent
}

export type RiskFloor = {
    applied: boolean
    value: number
    reason: string
}

export type RiskDriver = {
    source: string
    severity: string
    ease: string
    paths: number
    by_design: boolean
    weight: number
}

export type StepObject = {
    name: string
    type: string
}

export type Score = {
    score: number
    label: string
}

export type StepDetection = {
    events: StepEvent[]
    notes: string
    has_sigma: boolean
}

export type StepFix = {
    text: string
    item_id: string | null
    item_label: string | null
    by_design: boolean
}

export type WalkthroughSummary = {
    steps: number
    exploit_cost: number
    avg_difficulty: number
    ease: string
    max_noise: number
    noise_label: string
    visible_steps: number
    visibility_pct: number
    fixable_steps: number
}

export type ChokepointTotals = {
    paths: number
    coverable: number
    uncoverable: number
    fix_items: number
}

export type AppliedFix = {
    id: string
    label: string
}

export type PostureDelta = {
    risk: number
    paths: number
    findings: number
}

export type ResolvedFinding = {
    id: string
    title: string
    severity: string
}

export type TieringSummary = {
    total_violations: number
    critical_violations: number
}

export type DriftScanRef = {
    id: number
    timestamp: string
    risk_score: number
}

export type WebhookInfo = {
    configured: boolean
    kind: string | null
}

export type ScanRef = {
    id: number
    timestamp: string | null
    risk_score: number | null
}

export type ShortestPathEdge = {
    from: string
    to: string
    type: string
    label?: string
}

export type FindingsComponent = {
    score: number
    weight: number
    by_severity: Record<string, number>
}

export type PathsComponent = {
    score: number
    weight: number
    total: number
    distinct_sources: number
}

export type PrivilegeComponent = {
    score: number
    weight: number
    domain_admins: number
    privileged_accounts: number
}
