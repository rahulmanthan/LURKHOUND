"""
API response models — the single definition of LurkHound's data shapes
======================================================================
Every JSON endpoint declares one of these as its `response_model`, so FastAPI
validates what the backend sends. The frontend's TypeScript types are GENERATED
from this file (scripts/generate_ts_types.py → frontend-next/src/types/api.generated.ts),
and a test fails if the generated file is stale, so the two sides cannot drift apart.

Conventions
-----------
* `extra="allow"`: fields not declared here still pass through (internal or newer fields),
  but only declared fields are part of the typed contract.
* A field with a default is optional; `Optional[X]` means it may also be null.
* Endpoints use `response_model_exclude_unset=True`, so a missing field stays missing
  instead of being filled with a default.
"""
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field


class Model(BaseModel):
    model_config = ConfigDict(extra="allow")


# ── Directory objects ─────────────────────────────────────────────────────────

class ADObject(Model):
    dn: str
    sam_account_name: str
    display_name: Optional[str] = None
    object_type: str
    sid: Optional[str] = None
    description: Optional[str] = None
    attributes: Dict[str, Any]
    member_of: List[str] = []
    members: List[str] = []


class GpoLink(Model):
    dn: str
    enforced: bool = False


class OrganizationalUnit(Model):
    dn: str
    name: str = ""
    description: Optional[str] = None
    linked_gpos: List[GpoLink] = []


class GroupPolicyObject(Model):
    dn: str
    display_name: str = ""
    gpc_path: Optional[str] = None
    flags: Optional[str] = None


class Trust(Model):
    name: str = ""
    trust_partner: str = ""
    trust_direction: str = ""
    trust_type: str = ""
    sid_filtering_disabled: bool = False
    trust_scope: Optional[str] = None
    sid_history_allowed: Optional[bool] = None


class PasswordPolicy(Model):
    name: str
    is_default: bool = False
    min_length: int = 0
    history_length: int = 0
    lockout_threshold: int = 0
    complexity_enabled: bool = False
    applies_to: List[str] = []
    precedence: Optional[int] = None


class AclEntry(Model):
    source: str
    target: str
    permission: str
    source_type: str = "Unknown"
    target_type: str = "Unknown"
    source_name: Optional[str] = None
    target_name: Optional[str] = None


# ── Attack paths & findings ───────────────────────────────────────────────────

class MitreTechnique(Model):
    id: str
    name: str
    tactic: str
    url: str
    description: str


class Evidence(Model):
    """What an edge or finding was derived from (kind: ace | owner | attribute | sharphound | gplink | inferred)."""
    kind: str
    ace: Optional[str] = None
    sid: Optional[str] = None
    mask: Optional[str] = None
    object_type: Optional[str] = None
    inherited: Optional[bool] = None
    object: Optional[str] = None
    attribute: Optional[str] = None
    value: Optional[str] = None
    right: Optional[str] = None
    via: Optional[str] = None
    note: Optional[str] = None
    model_config = ConfigDict(extra="allow")


class PathEdge(Model):
    from_: str = Field(alias="from")
    from_type: str
    to: str
    to_type: str
    type: str
    label: str = ""
    from_dn: Optional[str] = None
    to_dn: Optional[str] = None
    inferred: Optional[bool] = None
    evidence: Optional[Evidence] = None
    model_config = ConfigDict(extra="allow", populate_by_name=True)


class AttackPath(Model):
    path: List[str]
    path_dns: List[str]
    edges: List[PathEdge]
    chain: str
    severity: str
    description: str
    mitre_techniques: List[MitreTechnique]
    length: int
    source: str
    target: str
    target_type: str
    path_type: str
    exploit_cost: Optional[int] = Field(None, description="Sum of step difficulties: lower is easier for an attacker")
    ease: Optional[str] = None
    profile_score: Optional[float] = Field(None, description="Score under the selected attacker profile (lower = more attractive)")


class Finding(Model):
    id: str
    title: str
    severity: str
    description: str
    impact: str
    affected_objects: List[str]
    finding_type: str
    mitre_techniques: List[MitreTechnique]
    remediation: Optional[str] = Field(None, description="Fix guidance (numbered steps)")
    powershell_fix: Optional[str] = Field(None, description="Ready-to-run PowerShell")
    explanation: Optional[str] = Field(None, description="What the weakness is")
    risk_reduction: Optional[str] = Field(None, description="What fixing it achieves")
    evidence: Optional[List[Evidence]] = Field(None, description="The data the finding rests on")
    verify: Optional[str] = Field(None, description="Read-only command to confirm the finding")


FindingStatus = Literal["open", "acknowledged", "in_progress", "fixed", "accepted_risk"]


# ── Graph ────────────────────────────────────────────────────────────────────

class GraphNode(Model):
    id: str
    label: str
    object_type: str
    sam: str
    is_hvt: bool
    is_admin: bool
    is_domain_controller: bool
    is_privileged: bool


class GraphEdge(Model):
    source: str
    target: str
    type: str
    label: str
    weight: float
    inferred: bool = Field(False, description="Guessed (e.g. admin rights from Domain Admins membership), not collected")


class GraphData(Model):
    nodes: List[GraphNode]
    edges: List[GraphEdge]


# ── Risk & summary ───────────────────────────────────────────────────────────

class FindingsComponent(Model):
    score: float
    weight: float
    by_severity: Dict[str, int]


class PathsComponent(Model):
    score: float
    weight: float
    total: int
    distinct_sources: int


class PrivilegeComponent(Model):
    score: float
    weight: float
    domain_admins: int
    privileged_accounts: int


class RiskComponents(Model):
    findings: FindingsComponent
    paths: PathsComponent
    privilege: PrivilegeComponent


class RiskFloor(Model):
    applied: bool
    value: float
    reason: str


class RiskDriver(Model):
    source: str
    severity: str
    ease: str
    paths: int
    by_design: bool
    weight: float


class RiskBreakdown(Model):
    model_version: int
    score: int
    level: str
    components: RiskComponents
    floor: RiskFloor
    drivers: List[RiskDriver]


class Summary(Model):
    total_users: int
    total_groups: int
    total_computers: int
    privileged_accounts: int
    domain_admins: List[str]
    attack_paths_found: int
    findings_count: int
    risk_score: int
    risk_level: str
    risk_breakdown: Optional[RiskBreakdown] = None
    domain: str
    dc_ip: str


class DataBundle(Model):
    """Everything the dashboard needs for one session, in a single response."""
    users: List[ADObject]
    groups: List[ADObject]
    computers: List[ADObject]
    attack_paths: List[AttackPath]
    findings: List[Finding]
    graph: GraphData
    summary: Summary
    gpos: List[GroupPolicyObject] = []
    ous: List[OrganizationalUnit] = []
    trusts: List[Trust] = []
    password_policies: List[PasswordPolicy] = []


# ── Walkthrough ──────────────────────────────────────────────────────────────

class StepEvent(Model):
    id: str
    name: str
    source: str


class StepObject(Model):
    name: str
    type: str


class Score(Model):
    score: int
    label: str


class StepDetection(Model):
    events: List[StepEvent]
    notes: str
    has_sigma: bool


class StepFix(Model):
    text: str
    item_id: Optional[str]
    item_label: Optional[str]
    by_design: bool


class WalkthroughStep(Model):
    index: int
    number: int
    kind: Literal["entry", "edge", "impact"]
    key: str
    title: str
    tactic: str
    edge_type: Optional[str]
    from_: StepObject = Field(alias="from")
    to: Optional[StepObject]
    summary: str
    gains: str
    why: str
    prerequisites: List[str]
    difficulty: Score
    noise: Score
    visibility: Literal["low", "medium", "high"]
    detection: StepDetection
    mitre: List[str]
    fix: StepFix
    evidence: Optional[Evidence] = None
    inferred: bool = False
    verify: str = ""
    model_config = ConfigDict(extra="allow", populate_by_name=True)


class WalkthroughSummary(Model):
    steps: int
    exploit_cost: int
    avg_difficulty: float
    ease: str
    max_noise: int
    noise_label: str
    visible_steps: int
    visibility_pct: int
    fixable_steps: int


class Walkthrough(Model):
    index: Optional[int]
    path_type: str
    severity: str
    source: str
    target: str
    description: str
    summary: WalkthroughSummary
    steps: List[WalkthroughStep]


# ── Chokepoints & simulation ─────────────────────────────────────────────────

class ChokepointItem(Model):
    id: str
    kind: Literal["edge", "config"]
    label: str
    from_: str = Field(alias="from")
    to: str
    edge_type: Optional[str]
    path_type: str
    config_kind: Optional[str]
    paths_broken: int
    critical_paths: int
    weighted_score: float
    model_config = ConfigDict(extra="allow", populate_by_name=True)


class ChokepointPlanStep(Model):
    rank: int
    id: str
    label: str
    kind: Literal["edge", "config"]
    edge_type: Optional[str]
    path_type: str
    newly_broken: int
    cumulative_broken: int
    cumulative_pct: int


class ChokepointTotals(Model):
    paths: int
    coverable: int
    uncoverable: int
    fix_items: int


class HardeningFixItem(Model):
    id: str
    kind: Literal["finding"]
    label: str
    finding_id: str
    finding_type: str
    severity: str
    affected: List[str]


class ChokepointResult(Model):
    totals: ChokepointTotals
    items: List[ChokepointItem]
    plan: List[ChokepointPlanStep]
    hardening_items: List[HardeningFixItem] = Field([], description="Fixes that resolve findings (they may not break paths)")


class Posture(Model):
    risk_score: int
    risk_level: str
    paths: int
    findings: int
    paths_by_severity: Dict[str, int]


class SimulatedPath(Model):
    chain: str
    severity: str
    path_type: str
    source: str
    target: str


class AppliedFix(Model):
    id: str
    label: str


class PostureDelta(Model):
    risk: int
    paths: int
    findings: int


class ResolvedFinding(Model):
    id: str
    title: str
    severity: str


class SimulationResult(Model):
    applied: List[AppliedFix]
    before: Posture
    after: Posture
    delta: PostureDelta
    paths_eliminated: List[SimulatedPath]
    paths_eliminated_total: int
    paths_remaining: int
    paths_new: List[SimulatedPath]
    findings_resolved: List[ResolvedFinding]


# ── Compliance, tiering, drift, profiles ─────────────────────────────────────

class ComplianceControl(Model):
    id: str
    name: str
    status: Literal["fail", "pass"]
    max_severity: Optional[str]
    finding_ids: List[str]
    finding_count: int


class ComplianceFramework(Model):
    id: str
    label: str
    version: str
    controls: List[ComplianceControl]
    failed: int
    passed: int
    total: int


class ComplianceReport(Model):
    frameworks: Dict[str, ComplianceFramework]
    finding_controls: Dict[str, Dict[str, List[str]]] = Field(..., description="finding id → framework id → control ids")
    unmapped_finding_types: List[str]


class TierObject(Model):
    name: str
    dn: str
    object_type: str
    tier: int
    reason: str


class TierViolation(Model):
    path_index: int
    source: str
    source_tier: int
    target: str
    target_tier: int
    severity: str
    chain: str
    path_type: str


class TieringSummary(Model):
    total_violations: int
    critical_violations: int


class TieringReport(Model):
    tiers: Dict[str, List[TierObject]]
    counts: Dict[str, int]
    violations: List[TierViolation]
    summary: TieringSummary


class AttackStage(Model):
    title: str
    detail: str
    gain: str


class SimulatedEvent(Model):
    """A simulated log record (not read from the environment) showing what the attack leaves behind."""
    stage: int
    event_id: str
    channel: str
    title: str
    fields: Dict[str, str]
    logged_if: str


class ConsoleLine(Model):
    kind: Literal["cmd", "out", "sim"]
    text: str


class ConsoleStage(Model):
    """Illustrative attacker console for one stage: plain-language actions, masked output."""
    stage: int
    lines: List[ConsoleLine]


class RelatedFinding(Model):
    id: str
    title: str
    severity: str


class AttackTechnique(Model):
    id: str
    name: str
    tactic: str
    mitre: List[str]
    summary: str
    stages: List[AttackStage]
    fixes: List[str]
    verdict: Literal["exposed", "not_exposed", "unknown"]
    verdict_reason: str
    targets: List[str]
    related_findings: List[RelatedFinding]
    notes: List[str]
    telemetry: List[SimulatedEvent]
    console: List[ConsoleStage] = []
    sigma: str


class AttackSimulation(Model):
    techniques: List[AttackTechnique]
    counts: Dict[str, int]
    acls_collected: bool
    sharphound: bool


class DriftAlert(Model):
    severity: str
    kind: str
    title: str
    detail: str


class DriftScanRef(Model):
    id: int
    timestamp: str
    risk_score: int


class WebhookInfo(Model):
    configured: bool
    kind: Optional[str]


class DriftReport(Model):
    baseline: Optional[DriftScanRef]
    current: Optional[DriftScanRef]
    alerts: List[DriftAlert]
    webhook: WebhookInfo
    message: Optional[str] = None


class WebhookTestResult(Model):
    sent: bool
    error: Optional[str] = None


class AttackerProfile(Model):
    id: str
    label: str
    description: str


class ProfilesResponse(Model):
    profiles: List[AttackerProfile]


class RankedPaths(Model):
    attack_paths: List[AttackPath]
    count: int
    profile: str


# ── Scan history ─────────────────────────────────────────────────────────────

class ScanHistoryEntry(Model):
    id: int
    domain: str
    dc_ip: str
    timestamp: str
    risk_score: int
    risk_level: str
    paths_count: int
    findings_count: int


class ScanList(Model):
    scans: List[ScanHistoryEntry]


class ScanRecord(ScanHistoryEntry):
    """A stored scan. Stored data from older versions is passed through untyped."""
    summary: Dict[str, Any] = {}
    attack_paths: List[Dict[str, Any]] = []
    findings: List[Dict[str, Any]] = []


class ScanRef(Model):
    id: int
    timestamp: Optional[str]
    risk_score: Optional[int]


class ScanDiff(Model):
    scan1: ScanRef
    scan2: ScanRef
    old_risk_score: int
    new_risk_score: int
    risk_score_delta: int
    new_findings: List[Dict[str, Any]]
    resolved_findings: List[Dict[str, Any]]
    new_paths: List[Dict[str, Any]]
    resolved_paths: List[Dict[str, Any]]
    new_findings_count: int
    resolved_findings_count: int
    new_paths_count: int
    resolved_paths_count: int


# ── Small responses ──────────────────────────────────────────────────────────

class Health(Model):
    status: str
    service: str
    version: str


class RootInfo(Model):
    service: str
    ui: str
    docs: str


class AuthStatus(Model):
    authenticated: bool


class SessionCreated(Model):
    success: bool
    session_id: str
    summary: Summary
    message: Optional[str] = None


class Message(Model):
    success: bool
    message: str


class UserList(Model):
    users: List[ADObject]
    count: int


class GroupList(Model):
    groups: List[ADObject]
    count: int


class ComputerList(Model):
    computers: List[ADObject]
    count: int


class AclList(Model):
    acls: List[AclEntry]
    count: int


class FindingList(Model):
    findings: List[Finding]
    count: int


class ObjectDetail(Model):
    object: ADObject
    related_findings: List[Finding]
    related_paths: List[AttackPath]


class ShortestPathEdge(Model):
    from_: str = Field(alias="from")
    to: str
    type: str
    label: str = ""
    model_config = ConfigDict(extra="allow", populate_by_name=True)


class ShortestPath(Model):
    path: List[str]
    path_ids: List[str] = []
    edges: List[ShortestPathEdge]
    length: int
    mode: Optional[str] = None
    cost: Optional[int] = None
    message: Optional[str] = None


class FindingStatuses(Model):
    statuses: Dict[str, FindingStatus]


class FindingStatusUpdated(Model):
    success: bool
    finding_id: str
    status: FindingStatus


# Everything exported to TypeScript, in output order. Nested models are found automatically.
TS_EXPORTS: List[Any] = [
    ADObject, OrganizationalUnit, GroupPolicyObject, Trust, PasswordPolicy, AclEntry,
    MitreTechnique, Evidence, PathEdge, AttackPath, Finding, GraphNode, GraphEdge, GraphData,
    RiskBreakdown, Summary, DataBundle, StepEvent, WalkthroughStep, Walkthrough,
    ChokepointItem, ChokepointPlanStep, HardeningFixItem, ChokepointResult, Posture, SimulatedPath, SimulationResult,
    ComplianceControl, ComplianceFramework, ComplianceReport, TierObject, TierViolation, TieringReport,
    AttackStage, SimulatedEvent, ConsoleLine, ConsoleStage, RelatedFinding, AttackTechnique, AttackSimulation,
    DriftAlert, DriftReport, WebhookTestResult, AttackerProfile, ProfilesResponse, RankedPaths,
    ScanHistoryEntry, ScanList, ScanRecord, ScanDiff, Health, AuthStatus, SessionCreated, Message,
    UserList, GroupList, ComputerList, AclList, FindingList, ObjectDetail, ShortestPath,
    FindingStatuses, FindingStatusUpdated,
]
TS_ALIASES: Dict[str, Any] = {"FindingStatus": FindingStatus}
