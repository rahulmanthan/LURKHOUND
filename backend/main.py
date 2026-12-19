"""
FastAPI Main Application — Active Directory Attack-Path Discovery Mapper
"""
import logging
import re
from fastapi.encoders import jsonable_encoder
import sys
import os
import secrets
import asyncio
import time
import ipaddress
from contextlib import asynccontextmanager
from typing import Dict, Any, List

from fastapi import FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect, Query, UploadFile, File
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, HTMLResponse, PlainTextResponse
import uvicorn

try:
    from slowapi import Limiter, _rate_limit_exceeded_handler
    from slowapi.util import get_remote_address
    from slowapi.errors import RateLimitExceeded
    _HAS_SLOWAPI = True
except ImportError:
    _HAS_SLOWAPI = False

# Add backend directory to path
sys.path.insert(0, os.path.dirname(__file__))

from models import AuthRequest, SimulationRequest
import schemas as S
from auth import authenticate, get_base_dn, close_connection
from ldap_enum import run_full_enumeration
from normalizer import normalize_all
from graph_builder import build_graph, get_hvt_nodes, get_domain_controllers, graph_to_dict
from attack_paths import run_full_discovery, find_weighted_shortest_path, edge_abuse_cost
from walkthrough import build_walkthrough, export_sigma
from simulation import chokepoints as compute_chokepoints, simulate as run_simulation
from misconfig_detector import run_all_detections
from remediation import enrich_findings_with_remediation
from scan_history import save_scan, list_scans, get_scan, diff_scans
from report_generator import generate_html_report, generate_json_report
from bloodhound_io import export_bloodhound, import_bloodhound
from risk import calculate_risk_score, calculate_risk_breakdown
from compliance import build_compliance
from tiering import analyze_tiering
from profiles import rank_paths, list_profiles as list_attacker_profiles
import drift
from config import API_PORT, API_HOST, LOG_LEVEL, SESSION_TTL_MINUTES, CORS_ORIGINS, LDAP_TLS_VERIFY
import security

# AD CS support is optional at import time (module registers its knowledge base on import).
try:
    import adcs as _adcs
except ImportError:  # pragma: no cover
    _adcs = None

# Configure logging
logging.basicConfig(
    level=getattr(logging, LOG_LEVEL.upper(), logging.INFO),
    format="%(asctime)s [%(levelname)s] %(name)s — %(message)s",
    handlers=[logging.StreamHandler()]
)
logger = logging.getLogger(__name__)

# In-memory session store — NO persistent storage of credentials
# Session holds: enumeration results, graph, findings (not credentials)
SESSION_STORE: Dict[str, Any] = {}


async def _session_reaper():
    """Background task that removes sessions older than SESSION_TTL_MINUTES."""
    while True:
        await asyncio.sleep(60)  # check every minute
        now = time.time()
        ttl_seconds = SESSION_TTL_MINUTES * 60
        expired = [sid for sid, data in SESSION_STORE.items()
                   if now - data.get('_created_at', now) > ttl_seconds]
        for sid in expired:
            del SESSION_STORE[sid]
            # Also clean up FINDING_STATUS_STORE to prevent memory leak
            FINDING_STATUS_STORE.pop(sid, None)
            logger.info(f"Session {sid[:8]}... expired and cleared (TTL={SESSION_TTL_MINUTES}m)")


@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("🚀 AD Attack-Path Discovery Mapper starting...")
    logger.info(f"Session TTL: {SESSION_TTL_MINUTES} minutes")
    security.install_log_redaction()
    token = security.get_api_token()
    logger.info("=" * 64)
    logger.info("  LurkHound access token (paste it into the browser when asked):")
    logger.info(f"    {token}")
    logger.info(f"  Source: {security.token_source()}")
    logger.info("=" * 64)
    if not LDAP_TLS_VERIFY:
        logger.warning("⚠️  LDAP_TLS_VERIFY=false — the domain controller's certificate is NOT verified, so a "
                       "machine-in-the-middle could capture your domain credentials. Use LDAP_CA_FILE instead.")
    reaper_task = asyncio.create_task(_session_reaper())
    yield
    reaper_task.cancel()
    SESSION_STORE.clear()
    FINDING_STATUS_STORE.clear()
    logger.info("🛑 Server shutting down. Session data cleared.")


app = FastAPI(
    title="AD Attack-Path Discovery Mapper",
    description="Active Directory security analysis — LDAP enumeration, permission graph, attack path discovery.",
    version="1.0.0",
    lifespan=lifespan,
)

# Rate limiting (requires slowapi: pip install slowapi)
if _HAS_SLOWAPI:
    limiter = Limiter(key_func=get_remote_address)
    app.state.limiter = limiter
    app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)
else:
    limiter = None
    logger.warning("slowapi not installed — rate limiting disabled. Install with: pip install slowapi")

# Operator authentication for every route. Added before CORS so CORS stays the outer layer
# (preflight requests and 401 responses still carry the right CORS headers).
app.add_middleware(security.OperatorAuthMiddleware)

app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["*"],
)


# ── SSRF Protection ──────────────────────────────────────────────────────────

_BLOCKED_NETWORKS = [
    ipaddress.ip_network('127.0.0.0/8'),       # Loopback
    ipaddress.ip_network('169.254.0.0/16'),     # Link-local / cloud metadata
    ipaddress.ip_network('0.0.0.0/8'),          # Current network
    ipaddress.ip_network('::1/128'),            # IPv6 loopback
]


def _validate_dc_ip(ip_str: str) -> str:
    """Validate dc_ip is a legitimate, non-loopback, non-metadata IP address."""
    try:
        addr = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        # Might be a hostname — allow but warn
        if any(c in ip_str for c in ['/', '\\', '..', '%']):
            raise HTTPException(status_code=400, detail="Invalid DC address format")
        return ip_str.strip()
    for net in _BLOCKED_NETWORKS:
        if addr in net:
            raise HTTPException(
                status_code=400,
                detail=f"DC IP {ip_str} is a blocked address (loopback/link-local/metadata). "
                       f"Provide a valid domain controller IP."
            )
    return str(addr)


# ── Shared Analysis Pipeline ─────────────────────────────────────────────────

def _extract_domain_admins(users: List[Dict], groups: List[Dict]) -> List[str]:
    """Extract domain admin usernames using O(n) DN→user map instead of O(n²) nested loop."""
    dn_to_sam: Dict[str, str] = {u['dn']: u.get('sam_account_name', '') for u in users}
    domain_admins = []
    for group in groups:
        if 'domain admins' in group.get('sam_account_name', '').lower():
            for member_dn in group.get('members', []):
                sam = dn_to_sam.get(member_dn)
                if sam:
                    domain_admins.append(sam)
    return domain_admins


def _run_ad_pipeline(normalized: Dict, domain: str, dc_ip: str) -> Dict[str, Any]:
    """
    Shared analysis pipeline used by both REST and WebSocket endpoints.
    Eliminates code duplication between api_authenticate and ws_enumerate.
    Returns a complete session dict ready for SESSION_STORE.
    """
    users = normalized['users']
    groups = normalized['groups']
    computers = normalized['computers']

    # Build graph
    G = build_graph(normalized)

    # Discover attack paths
    hvts = get_hvt_nodes(G)
    dcs = get_domain_controllers(G)
    attack_path_list = run_full_discovery(
        G, hvts + dcs,
        gpos=normalized.get('gpos', []),
        ous=normalized.get('ous', []),
    )

    # Detect misconfigurations and enrich with remediation (called ONCE)
    findings = run_all_detections(
        G, users, groups, computers,
        password_policies=normalized.get('password_policies', []),
        trusts=normalized.get('trusts', []),
        domain_info=normalized.get('domain_info', {}),
    )

    # AD CS (certificate services) detections and paths
    adcs_data = None
    if _adcs is not None and normalized.get('adcs'):
        try:
            adcs_data = _adcs.normalize_adcs(normalized['adcs'])
            findings.extend(_adcs.run_adcs_detections(adcs_data, users, groups))
            attack_path_list.extend(_adcs.detect_adcs_paths(adcs_data, users, groups))
            _sev = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
            attack_path_list.sort(key=lambda p: (_sev.get(p.get("severity"), 4),
                                                 p.get("exploit_cost", 99), p.get("length", 0)))
            findings.sort(key=lambda f: _sev.get(f.get('severity'), 4))
        except Exception as exc:
            logger.error(f"AD CS analysis failed: {exc}", exc_info=True)

    findings = enrich_findings_with_remediation(findings, domain=domain)

    # Build domain summary using O(n) lookup
    domain_admins = _extract_domain_admins(users, groups)

    risk_breakdown = calculate_risk_breakdown(findings, attack_path_list, users, domain_admins)
    risk_score, risk_level = risk_breakdown["score"], risk_breakdown["level"]

    summary = {
        "total_users": len(users),
        "total_groups": len(groups),
        "total_computers": len(computers),
        "privileged_accounts": len([u for u in users if u.get('attributes', {}).get('is_admin')]),
        "domain_admins": domain_admins,
        "attack_paths_found": len(attack_path_list),
        "findings_count": len(findings),
        "risk_score": risk_score,
        "risk_level": risk_level,
        "risk_breakdown": risk_breakdown,
        "domain": domain,
        "dc_ip": dc_ip,
    }

    return {
        "_created_at": time.time(),
        "users": users,
        "groups": groups,
        "computers": computers,
        "acls": normalized.get('acls', []),
        "attack_paths": attack_path_list,
        "findings": findings,
        "summary": summary,
        "graph": graph_to_dict(G),
        "_graph_obj": G,  # Cache graph object to avoid rebuild on /api/path/
        "gpos": normalized.get('gpos', []),
        "ous": normalized.get('ous', []),
        "trusts": normalized.get('trusts', []),
        "password_policies": normalized.get('password_policies', []),
        "domain_info": normalized.get('domain_info', {}),
        "adcs": adcs_data,
    }


def _validate_string_input(value: str, field_name: str, max_len: int = 256) -> str:
    """Sanitize string inputs to prevent injection."""
    if not value or not value.strip():
        raise HTTPException(status_code=400, detail=f"{field_name} cannot be empty")
    value = value.strip()
    if len(value) > max_len:
        raise HTTPException(status_code=400, detail=f"{field_name} exceeds maximum length")
    # Block obvious injection characters in usernames
    if field_name in ("username", "domain") and any(c in value for c in ['<', '>', '&', '"', "'"]):
        raise HTTPException(status_code=400, detail=f"Invalid characters in {field_name}")
    return value


@app.get("/", response_model=S.RootInfo, response_model_exclude_unset=True)
async def root():
    """The UI is the Next.js app in frontend-next (http://localhost:3000)."""
    return JSONResponse({"service": "LurkHound API", "ui": "http://localhost:3000", "docs": "/docs"})


# ── Operator login (exchange the access token for an HttpOnly cookie) ───────

_login_limiter = security.LoginLimiter()


@app.post("/api/auth/login", response_model=S.AuthStatus, response_model_exclude_unset=True)
async def auth_login(request: Request):
    client = request.client.host if request.client else "unknown"
    if _login_limiter.blocked(client):
        raise HTTPException(status_code=429, detail="Too many failed attempts. Wait a few minutes and try again.")
    try:
        body = await request.json()
    except Exception:
        body = {}
    token = str((body or {}).get("token", "")).strip()
    if not security.token_matches(token):
        _login_limiter.failed(client)
        raise HTTPException(status_code=401, detail="That access token is not valid.")
    _login_limiter.succeeded(client)
    resp = JSONResponse({"authenticated": True})
    resp.set_cookie(security.COOKIE_NAME, token, max_age=security.COOKIE_MAX_AGE, httponly=True,
                    samesite="strict", secure=request.url.scheme == "https", path="/")
    return resp


@app.get("/api/auth/status", response_model=S.AuthStatus, response_model_exclude_unset=True)
async def auth_status(request: Request):
    cred = security.credentials_from_headers(request.scope.get("headers", []))
    return {"authenticated": security.token_matches(cred)}


@app.post("/api/auth/logout", response_model=S.AuthStatus, response_model_exclude_unset=True)
async def auth_logout():
    resp = JSONResponse({"authenticated": False})
    resp.delete_cookie(security.COOKIE_NAME, path="/")
    return resp


@app.get("/health", response_model=S.Health, response_model_exclude_unset=True)
async def health_check():
    """Health check endpoint."""
    return {"status": "healthy", "service": "AD Attack-Path Mapper", "version": "1.0.0"}


@app.post("/api/authenticate", response_model=S.SessionCreated, response_model_exclude_unset=True)
async def api_authenticate(request: AuthRequest, req: Request = None):
    """
    Authenticate to Active Directory.
    Returns session_id for subsequent API calls.
    Credentials are NEVER stored — only the resulting connection data.
    """
    # Rate limiting (if slowapi is available)
    if limiter and req:
        try:
            await limiter._check_request_limit(req, api_authenticate, [("5/minute", None)])
        except Exception:
            pass  # Graceful degradation if rate limiting fails

    # Input validation + SSRF protection
    dc_ip = _validate_dc_ip(_validate_string_input(request.dc_ip, "dc_ip", 64))
    username = _validate_string_input(request.username, "username", 128)
    domain = _validate_string_input(request.domain, "domain", 128)
    password = request.password  # Not logged, not stored

    logger.info(f"Authentication attempt: {username}@{domain} -> {dc_ip}")

    success, conn, message = authenticate(
        dc_ip=dc_ip,
        username=username,
        password=password,
        domain=domain,
        use_ldaps=request.use_ldaps
    )

    # Clear password immediately
    password = None  # noqa

    if not success:
        raise HTTPException(status_code=401, detail=message)

    # Generate a session ID (not tied to credentials)
    session_id = secrets.token_hex(32)

    # Run enumeration immediately after auth
    try:
        base_dn = get_base_dn(domain)
        raw_data = run_full_enumeration(conn, base_dn)
        close_connection(conn)  # Close LDAP connection — done with auth

        normalized = normalize_all(raw_data)

        # Use shared pipeline (eliminates duplication + fixes double-enrich bug)
        session_data = _run_ad_pipeline(normalized, domain, dc_ip)
        SESSION_STORE[session_id] = session_data

        logger.info(f"Session {session_id[:8]}... created. "
                    f"{len(session_data['users'])} users, {len(session_data['groups'])} groups, "
                    f"{len(session_data['computers'])} computers, "
                    f"{len(session_data['attack_paths'])} paths, {len(session_data['findings'])} findings")

        # Auto-save to scan history
        try:
            scan_id = save_scan(SESSION_STORE[session_id])
            SESSION_STORE[session_id]["scan_id"] = scan_id
            drift.notify_after_scan(scan_id)
        except Exception as e:
            logger.warning(f"Failed to save scan history: {e}")

        return {
            "success": True,
            "session_id": session_id,
            "message": f"Successfully enumerated {domain}",
            "summary": session_data["summary"]
        }

    except Exception as e:
        close_connection(conn)
        logger.error(f"Enumeration failed: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=f"Enumeration failed: {str(e)}")


def _get_session(session_id: str) -> Dict:
    """Retrieve session data or raise 401."""
    if not session_id or session_id not in SESSION_STORE:
        raise HTTPException(status_code=401, detail="Invalid or expired session. Please authenticate.")
    return SESSION_STORE[session_id]


@app.get("/api/summary/{session_id}", response_model=S.Summary, response_model_exclude_unset=True)
async def get_summary(session_id: str):
    """Get the domain overview summary."""
    session = _get_session(session_id)
    return session["summary"]


@app.get("/api/users/{session_id}", response_model=S.UserList, response_model_exclude_unset=True)
async def get_users(session_id: str):
    """Get all enumerated users with details."""
    session = _get_session(session_id)
    return {"users": session["users"], "count": len(session["users"])}


@app.get("/api/groups/{session_id}", response_model=S.GroupList, response_model_exclude_unset=True)
async def get_groups(session_id: str):
    """Get all enumerated groups with members."""
    session = _get_session(session_id)
    return {"groups": session["groups"], "count": len(session["groups"])}


@app.get("/api/computers/{session_id}", response_model=S.ComputerList, response_model_exclude_unset=True)
async def get_computers(session_id: str):
    """Get all enumerated computer objects."""
    session = _get_session(session_id)
    return {"computers": session["computers"], "count": len(session["computers"])}


@app.get("/api/acls/{session_id}", response_model=S.AclList, response_model_exclude_unset=True)
async def get_acls(session_id: str):
    """Get all ACL relationships."""
    session = _get_session(session_id)
    return {"acls": session["acls"], "count": len(session["acls"])}


@app.get("/api/attack-paths/{session_id}", response_model=S.RankedPaths, response_model_exclude_unset=True)
async def get_attack_paths(session_id: str, profile: str = Query("balanced")):
    """All discovered attack paths, optionally re-ranked for an attacker profile."""
    session = _get_session(session_id)
    try:
        ranked = rank_paths(session["attack_paths"], profile)
    except KeyError:
        raise HTTPException(status_code=400, detail=f"Unknown attacker profile: {profile}")
    return {"attack_paths": ranked, "count": len(ranked), "profile": profile}


@app.get("/api/profiles", response_model=S.ProfilesResponse, response_model_exclude_unset=True)
async def api_profiles():
    """Attacker profiles available for path re-ranking."""
    return list_attacker_profiles()


@app.get("/api/compliance/{session_id}", response_model=S.ComplianceReport, response_model_exclude_unset=True)
async def api_compliance(session_id: str):
    """Findings mapped onto ISO 27001 / NIST 800-53 / CIS v8 controls."""
    session = _get_session(session_id)
    return build_compliance(session.get("findings", []))


@app.get("/api/attack-sim/{session_id}", response_model=S.AttackSimulation)
async def api_attack_sim(session_id: str):
    """Which attack techniques this environment is exposed to, how they unfold, what they log and how to detect them."""
    from attack_sim import simulate_attacks
    return simulate_attacks(_get_session(session_id))


@app.get("/api/tiering/{session_id}", response_model=S.TieringReport, response_model_exclude_unset=True)
async def api_tiering(session_id: str):
    """Tier 0/1/2 classification and tier-crossing attack paths."""
    session = _get_session(session_id)
    return analyze_tiering(session.get("users", []), session.get("groups", []),
                           session.get("computers", []), session.get("_graph_obj"),
                           session.get("attack_paths", []))


@app.get("/api/drift/latest", response_model=S.DriftReport, response_model_exclude_unset=True)
async def api_drift_latest(domain: str = Query(None)):
    """Drift alerts between the two most recent scans."""
    return drift.latest_drift(domain)


@app.get("/api/drift/{id1}/{id2}", response_model=S.DriftReport, response_model_exclude_unset=True)
async def api_drift_between(id1: int, id2: int):
    """Drift alerts between two specific scans."""
    return drift.drift_report(id1, id2)


@app.post("/api/drift/webhook-test", response_model=S.WebhookTestResult, response_model_exclude_unset=True)
async def api_drift_webhook_test():
    """Send a test notification to the configured Slack/Teams webhook."""
    return drift.test_webhook()


@app.get("/api/findings/{session_id}", response_model=S.FindingList, response_model_exclude_unset=True)
async def get_findings(session_id: str):
    """Get all misconfigurations with remediation guidance."""
    session = _get_session(session_id)
    return {
        "findings": session["findings"],
        "count": len(session["findings"])
    }


@app.get("/api/graph/{session_id}", response_model=S.GraphData, response_model_exclude_unset=True)
async def get_graph(session_id: str):
    """Get the permission graph as nodes/edges for visualization."""
    session = _get_session(session_id)
    return session["graph"]


@app.get("/api/data/{session_id}", response_model=S.DataBundle, response_model_exclude_unset=True)
async def get_full_data(session_id: str):
    """
    Return all session data in a single response for the Next.js frontend.
    Avoids multiple sequential fetches.
    """
    session = _get_session(session_id)
    return {
        "users":        session["users"],
        "groups":       session["groups"],
        "computers":    session["computers"],
        "attack_paths": session["attack_paths"],
        "findings":     session["findings"],
        "graph":        session["graph"],
        "summary":      session["summary"],
        # Phase 1 data
        "gpos":              session.get("gpos", []),
        "ous":               session.get("ous", []),
        "trusts":            session.get("trusts", []),
        "password_policies": session.get("password_policies", []),
    }


@app.get("/api/object/{session_id}/{object_name}", response_model=S.ObjectDetail, response_model_exclude_unset=True)
async def get_object_detail(session_id: str, object_name: str):
    """Get detailed information about a specific AD object by name."""
    session = _get_session(session_id)
    name_upper = object_name.upper()

    for obj in session["users"] + session["groups"] + session["computers"]:
        sam = obj.get('sam_account_name', '').upper()
        if sam == name_upper or name_upper in obj.get('dn', '').upper():
            # Find related findings
            related_findings = [
                f for f in session["findings"]
                if obj.get('sam_account_name', '') in f.get('affected_objects', [])
            ]
            # Find paths involving this object
            related_paths = [
                p for p in session["attack_paths"]
                if obj.get('sam_account_name', '') in p.get('path', [])
            ]
            return {
                "object": obj,
                "related_findings": related_findings,
                "related_paths": related_paths,
            }

    raise HTTPException(status_code=404, detail=f"Object '{object_name}' not found")


@app.post("/api/logout/{session_id}", response_model=S.Message, response_model_exclude_unset=True)
async def logout(session_id: str):
    """Clear session data."""
    if session_id in SESSION_STORE:
        del SESSION_STORE[session_id]
        FINDING_STATUS_STORE.pop(session_id, None)
        logger.info(f"Session {session_id[:8]}... cleared")
    return {"success": True, "message": "Session cleared"}


@app.get("/api/mitre-techniques", response_model=Dict[str, S.MitreTechnique], response_model_exclude_unset=True)
async def get_mitre_techniques():
    """Get the full MITRE technique lookup table."""
    from mitre_mapping import MITRE_TECHNIQUES
    return MITRE_TECHNIQUES


# ── Phase 2: Scan History (Feature 2) ─────────────────────────────────────────

@app.get("/api/scans", response_model=S.ScanList, response_model_exclude_unset=True)
async def api_list_scans(limit: int = Query(50, ge=1, le=200)):
    """List recent scan history."""
    return {"scans": list_scans(limit=limit)}


@app.get("/api/scans/{scan_id}", response_model=S.ScanRecord, response_model_exclude_unset=True)
async def api_get_scan(scan_id: int):
    """Get a specific scan by ID."""
    scan = get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    return scan


@app.get("/api/scans/diff/{id1}/{id2}", response_model=S.ScanDiff, response_model_exclude_unset=True)
async def api_diff_scans(id1: int, id2: int):
    """Compare two scans and return differences."""
    result = diff_scans(id1, id2)
    if "error" in result:
        raise HTTPException(status_code=404, detail=result["error"])
    return result


# ── Phase 2: Shortest Path Calculator (Feature 15) ─────────────────────────

@app.get("/api/path/{session_id}", response_model=S.ShortestPath, response_model_exclude_unset=True)
async def get_shortest_path(session_id: str, source: str = Query(...), target: str = Query(...),
                            mode: str = Query("hops", pattern="^(hops|weighted)$")):
    """Calculate shortest path between two objects."""
    import networkx as nx
    session = _get_session(session_id)

    # Use cached graph object if available, otherwise rebuild from JSON
    G = session.get("_graph_obj")
    if G is None:
        graph_data = session["graph"]
        G = nx.DiGraph()
        for node in graph_data["nodes"]:
            G.add_node(node["id"], **node)
        for edge in graph_data["edges"]:
            G.add_edge(edge["source"], edge["target"], **edge)
        session["_graph_obj"] = G  # Cache for subsequent calls

    # Find source/target nodes by SAM name
    source_upper = source.upper()
    target_upper = target.upper()
    src_id = tgt_id = None
    for n, data in G.nodes(data=True):
        sam = data.get('sam', '').upper()
        if sam == source_upper:
            src_id = n
        if sam == target_upper:
            tgt_id = n

    if not src_id:
        raise HTTPException(status_code=404, detail=f"Source '{source}' not found")
    if not tgt_id:
        raise HTTPException(status_code=404, detail=f"Target '{target}' not found")

    try:
        if mode == "weighted":
            path_nodes = find_weighted_shortest_path(G, src_id, tgt_id)
            if path_nodes is None:
                raise nx.NetworkXNoPath()
        else:
            path_nodes = nx.shortest_path(G, source=src_id, target=tgt_id)
        edges = []
        for i in range(len(path_nodes) - 1):
            s, t = path_nodes[i], path_nodes[i + 1]
            edata = G.edges[s, t] if G.has_edge(s, t) else {}
            edges.append({
                "from": G.nodes[s].get('sam', s),
                "to": G.nodes[t].get('sam', t),
                "type": edata.get('edge_type') or edata.get('type', ''),
                "label": edata.get('label', ''),
            })
        return {
            "path": [G.nodes[n].get('sam', n) for n in path_nodes],
            "path_ids": path_nodes,
            "edges": edges,
            "length": len(path_nodes) - 1,
            "mode": mode,
            "cost": sum(edge_abuse_cost(G.edges[path_nodes[i], path_nodes[i + 1]])
                        for i in range(len(path_nodes) - 1)),
        }
    except nx.NetworkXNoPath:
        return {"path": [], "edges": [], "length": -1, "message": "No path found"}
    except nx.NodeNotFound as e:
        raise HTTPException(status_code=404, detail=str(e))


# ── Attack walkthrough, chokepoints & what-if simulation ─────────────────────

def _path_by_index(session: Dict, index: int) -> Dict:
    paths = session.get("attack_paths", [])
    if index < 0 or index >= len(paths):
        raise HTTPException(status_code=404, detail=f"Attack path {index} not found")
    return paths[index]


@app.get("/api/walkthrough/{session_id}", response_model=S.Walkthrough, response_model_exclude_unset=True)
def api_walkthrough(session_id: str, index: int = Query(..., ge=0)):
    """Step-by-step explanation of one attack path (how it happens, what defenders see, how to fix)."""
    session = _get_session(session_id)
    return build_walkthrough(_path_by_index(session, index), index=index, G=session.get("_graph_obj"))


@app.get("/api/walkthrough/{session_id}/sigma")
def api_walkthrough_sigma(session_id: str, index: int = Query(..., ge=0)):
    """Sigma-style detection rules for every step of one attack path."""
    session = _get_session(session_id)
    return PlainTextResponse(export_sigma(_path_by_index(session, index)), media_type="text/yaml")


@app.get("/api/chokepoints/{session_id}", response_model=S.ChokepointResult, response_model_exclude_unset=True)
def api_chokepoints(session_id: str):
    """Rank fixes by how many attack paths they break and return a greedy fix plan."""
    session = _get_session(session_id)
    return compute_chokepoints(
        session.get("attack_paths", []), G=session.get("_graph_obj"),
        findings=session.get("findings", []),
        users=session.get("users", []), groups=session.get("groups", []),
        computers=session.get("computers", []),
        domain_info=session.get("domain_info", {}),
    )


@app.post("/api/simulate/{session_id}", response_model=S.SimulationResult, response_model_exclude_unset=True)
def api_simulate(session_id: str, body: SimulationRequest):
    """What-if: apply fixes to a copy of the graph and re-run discovery + detection."""
    session = _get_session(session_id)
    try:
        return run_simulation(session, body.fixes, _extract_domain_admins)
    except KeyError as exc:
        raise HTTPException(status_code=400, detail=f"Unknown fix item: {exc.args[0]}")
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc))


# ── Phase 3: Report Export (Feature 1) ─────────────────────────────────────

@app.get("/api/report/{session_id}")
async def get_report(session_id: str, format: str = Query("html")):
    """Generate a downloadable security assessment report (html, pdf or json)."""
    from fastapi.responses import Response
    session = _get_session(session_id)
    domain = re.sub(r"[^A-Za-z0-9._-]+", "_", str(session.get("summary", {}).get("domain") or "report"))
    try:
        if format == "json":
            return JSONResponse(content=jsonable_encoder(generate_json_report(session)))
        if format == "pdf":
            return Response(
                content=_render_pdf(generate_html_report(session, for_pdf=True)),
                media_type="application/pdf",
                headers={"Content-Disposition": f'attachment; filename="ad_security_report_{domain}.pdf"'},
            )
        return HTMLResponse(
            content=generate_html_report(session),
            headers={"Content-Disposition": f'attachment; filename="ad_security_report_{domain}.html"'},
        )
    except HTTPException:
        raise
    except Exception as exc:  # log the real cause; tell the browser what failed instead of a bare 500
        logger.exception("Report generation failed (format=%s)", format)
        raise HTTPException(status_code=500, detail=f"Report generation failed ({format}): {type(exc).__name__}: {exc}")


def _render_pdf(html_content: str) -> bytes:
    """WeasyPrint when it works (Linux/macOS), xhtml2pdf otherwise (Windows without GTK)."""
    try:
        from weasyprint import HTML as WeasyprintHTML
        return WeasyprintHTML(string=html_content).write_pdf()
    except (ImportError, OSError):
        pass
    try:
        from xhtml2pdf import pisa
    except ImportError:
        raise HTTPException(status_code=501, detail="PDF export needs a PDF engine. Install one with: pip install xhtml2pdf "
                                                    "(or download the HTML report and print it to PDF from the browser).")
    from io import BytesIO
    out = BytesIO()
    result = pisa.CreatePDF(BytesIO(html_content.encode("utf-8")), dest=out, encoding="utf-8")
    if result.err:
        raise RuntimeError(f"xhtml2pdf reported {result.err} error(s) while laying out the report")
    return out.getvalue()


# ── Phase 3: BloodHound Import/Export (Feature 4) ─────────────────────────

@app.get("/api/export/bloodhound/{session_id}")
async def export_bloodhound_data(session_id: str):
    """Export session data to BloodHound-compatible JSON."""
    session = _get_session(session_id)
    bh_data = export_bloodhound(session)
    return JSONResponse(
        content=bh_data,
        headers={"Content-Disposition": 'attachment; filename="bloodhound_export.json"'}
    )


def _session_from_import(raw_data: Dict[str, Any], source: str) -> Dict[str, Any]:
    normalized = normalize_all(raw_data)
    domain = next((d.get("name") for d in normalized.get("domains", []) if d.get("name")), None) or "Imported"
    session_id = secrets.token_hex(32)
    session_data = _run_ad_pipeline(normalized, domain, source)
    SESSION_STORE[session_id] = session_data
    try:
        scan_id = save_scan(session_data)
        session_data["scan_id"] = scan_id
        drift.notify_after_scan(scan_id)
    except Exception as e:
        logger.warning(f"Failed to save imported scan to history: {e}")
    return {"success": True, "session_id": session_id, "summary": session_data["summary"]}


@app.post("/api/import/bloodhound", response_model=S.SessionCreated, response_model_exclude_unset=True)
async def import_bloodhound_data(request: Request):
    """Import BloodHound / SharpHound JSON (one document, a list of them, or the old combined shape)."""
    from sharphound_import import SharpHoundImportError
    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid JSON")
    try:
        raw_data = import_bloodhound(body)
    except SharpHoundImportError as e:
        raise HTTPException(status_code=400, detail=str(e))
    return _session_from_import(raw_data, "BloodHound import")


MAX_UPLOAD_BYTES = 512 * 1024 * 1024


@app.post("/api/import/sharphound", response_model=S.SessionCreated, response_model_exclude_unset=True)
async def import_sharphound(files: List[UploadFile] = File(...)):
    """Import a SharpHound collection: the .zip it produces, or one or more of its JSON files.
    SharpHound adds what LDAP cannot see: real local admins, logged-on sessions and remote-access rights."""
    from sharphound_import import SharpHoundImportError, load_archive, parse_json, import_documents
    docs: List[Dict[str, Any]] = []
    total = 0
    for f in files[:200]:
        chunks = []
        while True:
            chunk = await f.read(1024 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_UPLOAD_BYTES:
                raise HTTPException(status_code=413, detail="The upload is larger than 512 MB.")
            chunks.append(chunk)
        data = b"".join(chunks)
        try:
            if data[:2] == b"PK" or (f.filename or "").lower().endswith(".zip"):
                docs.extend(load_archive(data))
            else:
                docs.append(parse_json(data, f.filename or "file"))
        except SharpHoundImportError as e:
            raise HTTPException(status_code=400, detail=str(e))
    try:
        raw_data = await asyncio.to_thread(import_documents, docs)
    except SharpHoundImportError as e:
        raise HTTPException(status_code=400, detail=str(e))
    return await asyncio.to_thread(_session_from_import, raw_data, "SharpHound import")


# ── Phase 2: WebSocket Progress (Feature 5) ─────────────────────────────

@app.websocket("/ws/enumerate")
async def ws_enumerate(websocket: WebSocket):
    """WebSocket endpoint for real-time staged progress notifications."""
    await websocket.accept()
    try:
        data = await asyncio.wait_for(websocket.receive_json(), timeout=30)
        dc_ip = _validate_dc_ip(data.get("dc_ip", ""))
        username = data.get("username", "")
        password = data.get("password", "")
        domain = data.get("domain", "")
        use_ldaps = data.get("use_ldaps", True)

        await websocket.send_json({"stage": "auth", "progress": 5, "message": "Authenticating..."})
        success, conn, message = await asyncio.to_thread(
            authenticate, dc_ip=dc_ip, username=username, password=password, domain=domain, use_ldaps=use_ldaps)
        password = None
        data = None   # drop the message that carried the password

        if not success:
            await websocket.send_json({"stage": "error", "progress": 0, "message": message})
            await websocket.close()
            return

        await websocket.send_json({"stage": "auth", "progress": 10, "message": "Authenticated. Starting enumeration..."})
        base_dn = get_base_dn(domain)

        # The same complete collection as the REST endpoint (permissions, delegation, LAPS, domain
        # settings, AD CS), run off the event loop; progress messages are relayed as they arrive.
        loop = asyncio.get_running_loop()
        queue: asyncio.Queue = asyncio.Queue()

        def progress(stage: str, pct: int, msg: str) -> None:
            loop.call_soon_threadsafe(queue.put_nowait, {"stage": stage, "progress": pct, "message": msg})

        job = asyncio.create_task(asyncio.to_thread(run_full_enumeration, conn, base_dn, progress))
        while not job.done() or not queue.empty():
            try:
                await websocket.send_json(await asyncio.wait_for(queue.get(), timeout=0.25))
            except asyncio.TimeoutError:
                pass
        try:
            raw_data = job.result()
        finally:
            close_connection(conn)
        await websocket.send_json({"stage": "extra", "progress": 68, "message": "LDAP enumeration complete"})

        await websocket.send_json({"stage": "normalize", "progress": 70, "message": "Normalizing data..."})
        normalized = normalize_all(raw_data)

        await websocket.send_json({"stage": "analyze", "progress": 80, "message": "Running analysis pipeline..."})

        # Use shared pipeline (eliminates 100+ lines of duplicated code)
        session_id = secrets.token_hex(32)
        session_data = _run_ad_pipeline(normalized, domain, dc_ip)
        SESSION_STORE[session_id] = session_data

        try:
            scan_id = save_scan(SESSION_STORE[session_id])
            SESSION_STORE[session_id]["scan_id"] = scan_id
            drift.notify_after_scan(scan_id)
        except Exception:
            pass

        await websocket.send_json({
            "stage": "complete", "progress": 100,
            "message": "Enumeration complete",
            "session_id": session_id,
            "summary": session_data["summary"],
        })

    except WebSocketDisconnect:
        logger.info("WebSocket client disconnected")
    except asyncio.TimeoutError:
        logger.warning("WebSocket connection timed out waiting for credentials")
        try:
            await websocket.send_json({"stage": "error", "progress": 0, "message": "Connection timed out"})
        except Exception:
            pass
    except Exception as e:
        logger.error(f"WebSocket enumeration error: {e}", exc_info=True)
        try:
            await websocket.send_json({"stage": "error", "progress": 0, "message": str(e)})
        except Exception:
            pass


# ── Remediation Status (Feature 3 — backend portion) ─────────────────────

# In-memory finding status tracking per session
FINDING_STATUS_STORE: Dict[str, Dict[str, str]] = {}

@app.get("/api/finding-status/{session_id}", response_model=S.FindingStatuses, response_model_exclude_unset=True)
async def get_finding_statuses(session_id: str):
    """Get all finding statuses for a session."""
    _get_session(session_id)  # validate session exists
    return {"statuses": FINDING_STATUS_STORE.get(session_id, {})}


@app.post("/api/finding-status/{session_id}", response_model=S.FindingStatusUpdated, response_model_exclude_unset=True)
async def update_finding_status(session_id: str, request: Request):
    """Update the status of a specific finding."""
    _get_session(session_id)
    body = await request.json()
    finding_id = body.get("finding_id", "")
    status = body.get("status", "open")
    if status not in ("open", "acknowledged", "in_progress", "fixed", "accepted_risk"):
        raise HTTPException(status_code=400, detail="Invalid status")
    if session_id not in FINDING_STATUS_STORE:
        FINDING_STATUS_STORE[session_id] = {}
    FINDING_STATUS_STORE[session_id][finding_id] = status
    return {"success": True, "finding_id": finding_id, "status": status}


if __name__ == "__main__":
    uvicorn.run(
        "main:app",
        host=API_HOST,
        port=API_PORT,
        reload=False,
        log_level=LOG_LEVEL
    )
