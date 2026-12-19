/**
 * Shared TypeScript types for the LurkHound frontend.
 *
 * The API types are GENERATED from the backend's Pydantic models (backend/schemas.py)
 * into ./api.generated.ts, so the frontend and backend cannot drift apart.
 * To change a shape: edit backend/schemas.py, then run
 *     python backend/scripts/generate_ts_types.py
 */
import type { DataBundle } from './api.generated'

export type {
    ADObject, OrganizationalUnit, GroupPolicyObject, GpoLink, Trust, PasswordPolicy, AclEntry,
    Evidence, PathEdge, MitreTechnique, AttackPath, Finding, FindingStatus,
    GraphNode, GraphEdge, GraphData, Summary, RiskBreakdown, DataBundle,
    ScanHistoryEntry, ScanRecord, ScanDiff,
    StepEvent, WalkthroughStep, Walkthrough,
    ChokepointItem, ChokepointPlanStep, ChokepointResult, HardeningFixItem,
    Posture, SimulatedPath, SimulationResult,
    ComplianceControl, ComplianceFramework, ComplianceReport,
    TierObject, TierViolation, TieringReport,
    AttackStage, SimulatedEvent, ConsoleLine, ConsoleStage, RelatedFinding, AttackTechnique, AttackSimulation,
    DriftAlert, DriftReport, WebhookTestResult,
    AttackerProfile, ProfilesResponse, RankedPaths,
    SessionCreated, ShortestPath, ObjectDetail,
} from './api.generated'

/** The data bundle for one session, plus the id the frontend addresses it by. */
export type SessionData = DataBundle & { session_id: string }
