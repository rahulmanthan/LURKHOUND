<p align="center">
  <img src="https://img.shields.io/badge/python-3.10%2B-blue?logo=python&logoColor=white" />
  <img src="https://img.shields.io/badge/FastAPI-0.110%2B-009688?logo=fastapi&logoColor=white" />
  <img src="https://img.shields.io/badge/Next.js-16-black?logo=next.js&logoColor=white" />
  <img src="https://img.shields.io/badge/TypeScript-5-3178C6?logo=typescript&logoColor=white" />
  <img src="https://img.shields.io/badge/License-MIT-green" />
</p>

# LURKHOUND

[![CI](https://github.com/rahul07890-dev/LURKHOUND/actions/workflows/ci.yml/badge.svg)](https://github.com/rahul07890-dev/LURKHOUND/actions/workflows/ci.yml)

**Active Directory Attack-Path Discovery Mapper**

A Windows-hosted, web-based security analysis dashboard for post-compromise AD reconnaissance. LURKHOUND performs LDAP-based enumeration, builds a permission graph, discovers privilege escalation attack paths, detects misconfigurations, and generates PowerShell remediation guidance, all tagged with MITRE ATT&CK techniques.

---

## Key Features

- **LDAP Enumeration** - Users, groups, computers, OUs, GPOs and real ACLs (parsed security descriptors, DCSync rights, gMSA/LAPS readers, RBCD and constrained delegation) over LDAPS or StartTLS, with certificate checking on by default
- **Attack Path Discovery** - BFS/DFS engine finds privilege escalation chains to Domain Admin
- **Misconfiguration Detection** - ACL abuse, DA sprawl, Kerberoastable accounts, nested group abuse
- **Interactive Dashboard** - Dark glassmorphism UI with risk gauges, graphs, and real-time search
- **3D Permission Graph** - Every object type has its own rotating 3D shape (users, groups, computers, DCs, domains, GPOs); click one to see what it is and what it connects to. A 2D Cytoscape view is still available
- **Attack Replay** - The attack paths page animates each path step by step: who moves where, how, and how long it would plausibly take, with the Windows events a defender would see
- **Attack Simulator** - 22 AD attacks (Kerberoasting, targeted Kerberoasting, AS-REP roasting, password spraying, permission takeover, DCSync, delegation, AD CS, GPO abuse, lateral movement, pass-the-hash with shared local admins, LAPS and gMSA password reads, DnsAdmins DLL load, operator group abuse, silver and golden tickets, trust SID-history abuse, Entra Connect sync accounts, credentials in attributes, shadow credentials, anonymous enumeration) checked against the scan: exposed / not exposed / not enough data, through which accounts and because of which findings, an animated stage-by-stage replay beside simulated Windows event records using your own account and host names, the Sigma rule and audit setting needed to catch it, and the fix. Nothing is executed against the network and no attack-tool commands are shown
- **Remediation Engine** - Copy-ready PowerShell commands for every finding
- **MITRE ATT&CK Mapping** - 30 unique technique IDs covering every finding and attack path
- **Scan History** - Track and compare enumeration results over time
- **SharpHound Import** - Drag in a SharpHound CE zip or JSON files to get *collected* sessions and local admin rights (HasSession, AdminTo, CanRDP, CanPSRemote, ExecuteDCOM) instead of guessed ones
- **BloodHound Export** - Export the graph as BloodHound JSON
- **Operator Login** - Every API route and the WebSocket require an operator token; the browser keeps it in an HttpOnly cookie
- **Shortest Path Calculator** - Find shortest privilege escalation path between any two AD objects
- **Finding Status Tracking** - Track remediation status (open/acknowledged/in_progress/fixed/accepted_risk)
- **Attack Walkthrough** - Step-by-step explanation of how each path unfolds: what the attacker gains, why it works, prerequisites, the Windows events defenders would see, and how to fix it
- **Chokepoint Analysis & What-If Simulator** - Find the few fixes that break the most attack paths, then replay the graph with those fixes applied to see the new risk score
- **Exploit-Cost Ranking** - Paths are ranked by how easy they are to abuse (documented per-step difficulty), not just by hop count
- **Assessment Report** - One click (or Ctrl+E) opens the export: an HTML/PDF/JSON report with an executive summary, prioritised fix plan, findings with PowerShell fixes and control mappings, attack-path walkthroughs, tiering, AD CS, domain configuration and an ATT&CK appendix. The HTML matches the dashboard and prints as clean A4
- **Detection Rule Export** - Download Sigma-style rules for every step of a path
- **Baseline Hardening Checks** - LAPS coverage, MachineAccountQuota, krbtgt password age, Protected Users, delegable privileged accounts, risky account flags, end-of-life operating systems and domain functional level
- **Explainable Risk Model (v2)** - The score is broken into findings, attack paths and privilege sprawl, weighted by how easy each path is to abuse, with a visible list of what drives it
- **AD CS Detection (ESC1-ESC9, ESC13-ESC15)** - Certificate template and CA misconfigurations: enrollee-supplied subjects, any-purpose EKUs, enrollment agents, template/CA ACL abuse, SAN flag, web enrollment, missing security extension (ESC9), group-linked issuance policies (ESC13), weak explicit certificate mappings (ESC14) and v1-template policy injection (ESC15). ESC10/ESC11 depend on DC and CA registry settings that LDAP cannot read
- **Account Hygiene** - Passwords in description fields (masked in reports), RC4/DES Kerberos on service accounts, stale and never-used accounts, adminCount leftovers, enabled Guest, year-old admin passwords, SID history
- **Dangerous Built-in Groups** - DnsAdmins, standing Schema/Enterprise Admins, Pre-Windows 2000 Compatible Access with everyone/anonymous, Entra Connect sync accounts, populated Account/Server/Print/Backup Operators
- **Trusts & GPO Routes** - SID-filtering rules per trust type and direction, trust attack paths, and GPO edit rights followed into every object of the linked OUs
- **Accurate Permissions** - Deny entries are evaluated in Windows order, AdminSDHolder rights are propagated to every protected account, and the default rights of built-in operator groups are not reported as attacks
- **Evidence & Read-only Verification** - Every finding and attack-path step shows the permission entry or attribute it rests on, and a read-only PowerShell command to confirm it on a DC. LurkHound never runs attacks
- **Compliance Mapping** - Every finding mapped onto ISO/IEC 27001:2022, NIST SP 800-53 r5 and CIS Controls v8 (`/dashboard/compliance`)
- **Privilege Tiering** - Tier 0/1/2 classification with alerts for paths that cross from a lower tier into Tier 0 (`/dashboard/tiering`)
- **Drift Alerts & Webhooks** - Scan-over-scan drift (new paths, new findings, risk jumps, new privileged accounts) with optional Slack/Teams notifications
- **Attacker Profiles** - Re-rank attack paths the way a stealthy, smash-and-grab or opportunistic attacker would choose them
- **Hardening Fixes in the Simulator** - Select fixes like "add these accounts to Protected Users" or "rotate krbtgt" and watch the findings and risk score drop
- **Full-Chain Walkthrough** - The redesigned walkthrough shows the entire attack chain (entry, every hop, end result) with the current step highlighted

---

## Project Structure

```
LURKHOUND/
├── backend/                  # FastAPI backend (Python) — one focused module per concern
│   ├── main.py               # REST API, auth middleware, session store, endpoints
│   ├── config.py             # .env loader (API host/port, LDAP TLS, token)
│   ├── security.py           # Operator-token auth, login rate-limit, log redaction
│   ├── schemas.py            # Pydantic models — the single source of the API's data shape
│   ├── scripts/              # generate_ts_types.py -> frontend/src/types/api.generated.ts
│   │
│   │   # ── Collection (read-only, over LDAPS/StartTLS, or imported) ──
│   ├── auth.py  ldap_enum.py  acl_collect.py  acl_rights.py  sd_parser.py
│   ├── adcs_ldap.py  trust_rules.py  sharphound_import.py  bloodhound_io.py
│   │
│   │   # ── Analysis (permission graph, paths, findings) ──
│   ├── normalizer.py  graph_builder.py  attack_paths.py  misconfig_detector.py
│   ├── hardening.py  hygiene.py  exposure.py  adcs.py  tiering.py  risk.py
│   ├── drift.py  profiles.py  simulation.py  attack_sim.py  compliance.py
│   │
│   │   # ── Explanation, evidence & output ──
│   ├── walkthrough.py  walkthrough_kb.py  evidence.py  mitre_mapping.py
│   ├── remediation.py  fixitems.py  hardening_fixes.py  report_generator.py
│   └── scan_history.py       # SQLite scan history (gitignored at runtime)
│
├── frontend-next/            # Next.js 16 + TypeScript dashboard
│   └── src/
│       ├── app/
│       │   ├── page.tsx              # Landing / operator login
│       │   └── dashboard/            # overview, objects, paths, graph (3D), findings,
│       │       │                     #   simulator (attack + remediation), compliance,
│       │       │                     #   tiering, ou-tree, history
│       │       └── ...
│       ├── components/               # grouped UI: graph3d/, attack-replay/, attack-paths/,
│       │   │                         #   simulator/, graph/, objects/, history/, ui/
│       │   └── ...                   # AccessGate, EvidenceBox, ReportDialog, SharpHoundImport, ...
│       ├── context/                  # SessionContext
│       ├── lib/api.ts                # API client
│       └── types/
│           ├── api.generated.ts      # GENERATED from backend/schemas.py (do not edit)
│           └── index.ts              # re-exports + app-only types
│
├── tests/                    # Pytest suite (collection, paths, findings, AD CS, trusts,
│                             #   hygiene, attack chains, attack simulator, API contract, ...)
├── sample_data/              # marvel_sample.json — offline demo dataset
├── data/                     # runtime SQLite + api_token (gitignored)
├── requirements.txt          # Python dependencies
├── start.sh / start.ps1 / start.bat   # one-command launchers (backend + frontend)
├── .env.example              # documented configuration template
├── LICENSE
└── README.md
```

---

## Prerequisites

| Requirement | Version |
|---|---|
| Python | 3.10+ |
| Node.js | 18+ (for Next.js frontend) |
| pip | Latest |
| Network access | To your Domain Controller |
| LDAPS (port 636) | Must be enabled on DC |
| Valid domain account | Read access to AD is sufficient |

---

## Setup & Run

### Option A: Quick Start (Windows)

Use the included launcher script:

```powershell
# PowerShell
.\start.ps1
```

```batch
:: CMD
start.bat
```

### Option B: Quick Start (Linux/macOS)

```bash
chmod +x start.sh
./start.sh
```

### Option C: Manual Setup

#### 1. Install Python Dependencies

```bash
cd LURKHOUND
pip install -r requirements.txt
# for running the tests:
pip install -r requirements-dev.txt
```

#### 2. Install Frontend Dependencies

```bash
cd frontend-next
npm install
```

#### 3. Configure Environment

Create a `.env` file in the project root (see `.env.example`):

```env
API_PORT=9000
LOG_LEVEL=info
SESSION_TTL_MINUTES=30
CORS_ORIGINS=http://localhost:3000,http://127.0.0.1:3000,http://localhost:9000,http://127.0.0.1:9000
API_HOST=127.0.0.1          # bind address; use 0.0.0.0 only behind a firewall

# Operator token. Leave unset to have one generated into data/api_token (printed at startup).
LURKHOUND_API_TOKEN=

# LDAP TLS: certificate checking is ON by default
LDAP_TLS_VERIFY=true
LDAP_CA_FILE=               # PEM file of your AD CA (certutil -ca.cert, then certutil -encode)
LDAP_TLS_VALID_NAMES=       # extra names the DC certificate may carry, e.g. DC01.corp.local
LDAP_ALLOW_PLAINTEXT_BIND=false

# Optional: drift alert webhook (Slack incoming webhook, Teams connector, or any JSON endpoint)
# Alerts of Medium+ severity are posted automatically after each scan.
DRIFT_WEBHOOK_URL=
DRIFT_WEBHOOK_KIND=slack   # slack | teams | generic
```

#### 4. Start the Backend

```bash
cd backend
python main.py
```

Server starts at `http://localhost:9000`

#### 5. Start the Frontend

```bash
cd frontend-next
npm run dev
```

Dashboard opens at `http://localhost:3000`

### 6. Connect to Your Domain

Fill in the login form:
- **DC IP:** Your domain controller IP
- **Domain:** Your AD domain (e.g., `MARVEL.local`)
- **Username:** Domain account with read access
- **Password:** Domain account password
- **LDAPS:** Enabled (port 636)

Click **Connect & Enumerate** — the system will authenticate, enumerate all AD objects, build the permission graph, and display results.

The first time you open the dashboard it asks for the **operator token**. It is printed in the backend console at startup (and stored in `data/api_token` unless you set `LURKHOUND_API_TOKEN`).

**"The domain controller's certificate could not be verified"?** Either point `LDAP_CA_FILE` at your AD CA certificate in PEM form (recommended), or, in a throwaway lab only, set `LDAP_TLS_VERIFY=false`. Restart the backend after changing `.env`.

### 7. Import SharpHound Data (optional, recommended)

LDAP alone cannot see logged-on sessions or local administrators. Run SharpHound CE on a domain-joined host, then drop the resulting zip (or its JSON files) onto **Import SharpHound** on the start page, or POST it to `/api/import/sharphound` as multipart `files`. Collected AdminTo edges replace the guessed ones.

---

## Security Design

| Principle | Implementation |
|---|---|
| Zero credential storage | Passwords cleared immediately after authentication |
| In-memory only | No database writes of credentials |
| LDAPS encryption | All AD communication over TLS (LDAPS or StartTLS); certificates verified by default; simple binds refused on unencrypted connections |
| Operator authentication | Token required on every route and the WebSocket; HttpOnly SameSite=Strict cookie; login rate-limited; session ids redacted from logs |
| Local by default | Backend binds to 127.0.0.1 unless `API_HOST` says otherwise |
| Input validation | All API inputs sanitized; SSRF protection on DC IP |
| Session-based | Session tokens via Authorization header, never in URL paths |
| Rate limiting | Authentication endpoint rate-limited to prevent brute-force |

---

## Dashboard Pages

### 1. Domain Overview
- Total Users / Groups / Computers / Privileged Accounts
- Risk Score gauge (0–100)
- Score breakdown on the Simulator page: component scores, floor rule and the biggest path drivers
- Domain Admins list
- Risk trend chart over time
- Top 5 critical findings preview
- Quick search across all objects

### 2. Object Explorer
- Browse Users, Groups, Computers
- Filter and search objects
- Detailed view: memberships, permissions, SPNs
- Slide-out drawer with cross-references to findings and attack paths

### 3. Attack Path Viewer
- **Attack replay** (graph view): an animated stage shows the attacker moving hop by hop, with a timeline of how long each step plausibly takes and a defender log of the events it leaves behind
- Step-by-step chain: `User → [MemberOf] → Group → [AdminTo] → DC`
- Severity classification (Critical / High / Medium / Low)
- Filter by severity and path type
- MITRE ATT&CK technique tags per path
- Paths ranked within each severity by exploit cost (easy-to-abuse first)
- **Attacker profiles**: re-rank the path list as a *stealthy* operator (avoids noisy, well-logged steps), a *smash-and-grab* attacker (fastest easy win) or an *opportunistic* one (short paths from ordinary accounts) would choose targets
- **Step-by-step walkthrough** (toggle above the path): the **entire attack chain** — entry point, every hop and the end result — stays visible with the current step highlighted; below it, a timeline explains each step with tactic, difficulty / noise pills, attacker gain, why it works, prerequisites, defender log events, MITRE links and a fix. A synced graph highlights the current hop; use Play or the arrow keys to step through. Export Sigma-style detection rules for the path.

### 4. Permission Graph
- Full interactive permission graph, in 3D by default (each object type is a distinct rotating shape) or 2D
- Click an object for a plain-language description, what it can do and who can affect it
- Severity-colored nodes and edges
- Zoom, pan, and node selection
- Orphan node filtering

### 5. Findings & Remediation
- Expandable finding cards with severity badges
- Impact and description per finding
- Step-by-step remediation guidance
- Copy-ready PowerShell remediation commands
- MITRE ATT&CK tagging
- Finding status tracking (open/acknowledged/in_progress/fixed/accepted_risk)

### 6. OU Tree View
- Hierarchical Organizational Unit browser
- Collapse/expand OU branches
- Object counts per OU

### 7. Scan History & Drift Alerts
- Historical scan results comparison
- Track changes in risk score over time
- Side-by-side diff between scans
- **Posture drift**: the latest two scans are diffed into alerts — new attack paths, new findings, risk-score jumps, new privileged accounts — and any compared pair shows the same alert list
- **Webhooks**: set `DRIFT_WEBHOOK_URL` (and `DRIFT_WEBHOOK_KIND=slack|teams|generic`) in `.env` and alerts of Medium+ severity are posted automatically after each scan; a test button is on the History page

### 8. Baseline Hardening Checks
Configuration-hygiene findings that make attacks easier, all derived from LDAP data:

| Check | What it flags |
|-------|---------------|
| LAPS coverage | Non-DC computers with no Windows LAPS / legacy LAPS password management |
| MachineAccountQuota | Ordinary users may create computer accounts (quota > 0) |
| krbtgt password age | Over 180 days (High) or 730 days (Critical) since rotation |
| Protected Users | Enabled privileged accounts that are not members of the group |
| Delegable admins | Privileged accounts not marked "sensitive and cannot be delegated" |
| Risky account flags | Password-not-required, reversible encryption, DES-only Kerberos |
| End-of-life OS | Windows 2000/XP/Vista/7/8 and Server 2003/2008/2012 (Critical if a DC) |
| Functional level | Below Windows Server 2012 R2 |

A check only runs when its data was collected: missing data means *unknown*, never *vulnerable*. LAPS is probed with separate filter queries so a schema without LAPS cannot break computer enumeration.

**Not covered (not visible over LDAP):** LDAP signing, channel binding, SMB signing and NTLM restrictions live in GPO / registry state and need a host- or GPO-level check.

Each finding ships with an explanation, step-by-step fix, PowerShell and MITRE mapping.

### 9. Risk Model v2
`score = 0.40 x findings + 0.50 x attack paths + 0.10 x privilege sprawl`, then a floor rule.

- **Findings:** severity-weighted with diminishing returns (no hard cap at three criticals).
- **Attack paths:** weighted by severity and ease of abuse, grouped by starting principal (ten routes from one account count far less than ten accounts). Paths that start from built-in privileged principals are discounted to 30%.
- **Privilege sprawl:** only privileged accounts beyond a small baseline are penalised.
- **Floor:** an *easy* Critical path from an ordinary account guarantees at least 50; any Critical path from an ordinary account, at least 35.
- All constants are named in `backend/risk.py`. `calculate_risk_score()` keeps its signature; `calculate_risk_breakdown()` returns the full explanation.

> Scores from model v2 are not comparable with scans stored by earlier versions.

### 10. AD CS Detection (ESC1-ESC8)
Certificate Services misconfigurations detected from the Configuration naming context:

| ESC | What it flags |
|-----|---------------|
| ESC1 | Enabled auth-capable template where the enrollee supplies the subject and low-privileged principals can enroll |
| ESC2 | Any-purpose / no-EKU templates enrollable by low-privileged principals |
| ESC3 | Enrollment-agent templates enrollable by low-privileged principals |
| ESC4 | Low-privileged write control (GenericAll / WriteDacl / WriteOwner / WriteProperty) over a template |
| ESC5 | Low-privileged write control over the CA object itself |
| ESC6 | `EDITF_ATTRIBUTESUBJECTALTNAME2` (user-specified SAN) enabled on the CA |
| ESC7 | Low-privileged ManageCA / ManageCertificates rights on the CA |
| ESC8 | CA web enrollment enabled (NTLM relay exposure) |

Template and CA ACLs are read from binary security descriptors (`sd_parser.py`). The ESC6 flag and web-enrollment state are **not visible over plain LDAP** on live scans — they are reported only when collectable (e.g. imported or sample data); missing data is *unknown*, never *vulnerable*. Each ESC finding ships with remediation (certutil / PowerShell), MITRE mapping (T1649), a walkthrough and a simulator fix.

### 11. Compliance Mapping
Every finding is mapped onto **ISO/IEC 27001:2022**, **NIST SP 800-53 r5** and **CIS Controls v8** at `/dashboard/compliance`: per-framework control lists with pass/fail status, the findings behind each failing control, and severity rollups. A *pass* means no mapped finding fired in this scan — not a certified control assessment.

### 12. Privilege Tiering
`/dashboard/tiering` classifies every object into the Microsoft tiering model — **Tier 0** (domain control: DCs, DA/EA/privileged groups and anything that can take control of them, computed to a fixed point), **Tier 1** (servers and their admins), **Tier 2** (workstations and standard users) — and flags every attack path that crosses from a lower tier **into Tier 0** as a tiering violation.

### 13. Remediation Simulator
- Ranked chokepoints: which single permission, membership or setting breaks the most paths (critical paths weigh more)
- Greedy fix plan with cumulative coverage ("these 5 fixes remove 86% of fixable paths")
- What-if run: applies the selected fixes to a **copy** of the scan-time graph, re-runs path discovery and misconfiguration detection, and shows before/after risk, paths and findings. Nothing is changed in the directory
- Built-in privileges (Domain Admins, the built-in Administrator, DC delegation) are marked *by design* and never suggested as fixes
- **Hardening fixes**: finding-based fixes (add privileged accounts to Protected Users, rotate krbtgt, set MachineAccountQuota to 0, clear risky account flags, mark admins non-delegable, enforce password expiry, raise the functional level) are selectable alongside path fixes — they resolve findings and lower the risk score even when no path breaks
- Warns when removing access exposes an alternative path

> Difficulty, noise and visibility ratings are documented heuristics (see `backend/walkthrough_kb.py`), and event IDs assume the matching Windows audit policies are enabled. Results are a model of the scan-time data; re-scan after remediating to verify.

---

## Detection Coverage

| Category | Detections |
|---|---|
| **ACL Abuse** | GenericAll, WriteDACL, WriteOwner, GenericWrite |
| **Privilege Escalation** | User → Group → Domain Admin paths |
| **Lateral Movement** | AdminTo relationships, local admin rights |
| **Domain Admin Sprawl** | Excessive DA group membership |
| **Nested Group Abuse** | Over-privileged nested group chains |
| **Credential Risk** | Kerberoastable admin accounts, passwords never expire |
| **Delegation** | Unconstrained, constrained, and RBCD delegation abuse |
| **GPO Abuse** | Write access to GPOs linked to privileged OUs |
| **Trust Risk** | SID filtering disabled on trust relationships |
| **AD CS (ESC1-ESC8)** | Vulnerable certificate templates, CA ACLs, SAN flag, web enrollment |

---

## MITRE ATT&CK Coverage

30 unique technique IDs mapped across all detections:

| Technique | Name |
|---|---|
| T1003 | OS Credential Dumping |
| T1003.006 | DCSync |
| T1021.002 | Remote Services: SMB/Windows Admin Shares |
| T1069.002 | Permission Groups Discovery: Domain Groups |
| T1078.002 | Valid Accounts: Domain Accounts |
| T1087.002 | Account Discovery: Domain Account |
| T1098 | Account Manipulation |
| T1110 | Brute Force |
| T1187 | Forced Authentication |
| T1207 | Rogue Domain Controller |
| T1222 | File and Directory Permissions Modification |
| T1484 | Domain Policy Modification |
| T1484.001 | Group Policy Modification |
| T1550.002 | Use Alternate Authentication Material: Pass the Hash |
| T1550.003 | Use Alternate Authentication Material: Pass the Ticket |
| T1558 | Steal or Forge Kerberos Tickets |
| T1558.003 | Kerberoasting |
| T1649 | Steal or Forge Authentication Certificates |
| T1557 | Adversary-in-the-Middle |

---

## Testing with Sample Data

A mock MARVEL.local dataset is provided in `sample_data/marvel_sample.json` with:
- 7 users (including Tony Stark, Natasha Romanoff, Peter Parker)
- 10 groups (Domain Admins, AVENGERS-IT, HelpDesk, etc.)
- 3 computers (DC, WORKSTATION01, WORKSTATION02)
- 4 ACL entries (WriteDACL, GenericAll, GenericWrite, WriteOwner)
- Intentional misconfigurations for demo purposes
- An `adcs` block with a vulnerable CA (SAN flag + web enrollment) and templates demonstrating ESC1 and ESC4

You can also import SharpHound CE output via `/api/import/sharphound` (zip or JSON), or older BloodHound JSON via `/api/import/bloodhound`.

---

## REST API Reference

| Endpoint | Method | Description |
|---|---|---|
| `/api/authenticate` | POST | Authenticate & enumerate AD |
| `/api/summary/{sid}` | GET | Domain overview summary |
| `/api/users/{sid}` | GET | All user objects |
| `/api/groups/{sid}` | GET | All group objects |
| `/api/computers/{sid}` | GET | All computer objects |
| `/api/acls/{sid}` | GET | All ACL relationships |
| `/api/attack-paths/{sid}?profile=stealthy` | GET | Attack paths with MITRE tags; optional attacker-profile re-ranking |
| `/api/findings/{sid}` | GET | Misconfigurations + remediation |
| `/api/graph/{sid}` | GET | Permission graph (nodes/edges) |
| `/api/data/{sid}` | GET | All session data in one response |
| `/api/path/{sid}?source=X&target=Y&mode=hops\|weighted` | GET | Shortest path between objects (fewest hops, or lowest exploit cost) |
| `/api/walkthrough/{sid}?index=N` | GET | Step-by-step walkthrough of attack path N |
| `/api/walkthrough/{sid}/sigma?index=N` | GET | Sigma-style detection rules for attack path N (YAML) |
| `/api/chokepoints/{sid}` | GET | Fixes ranked by paths broken, plus a greedy fix plan |
| `/api/simulate/{sid}` | POST | What-if: `{"fixes": [ids]}` returns before/after posture |
| `/api/finding-status/{sid}` | GET/POST | Finding remediation status |
| `/api/object/{sid}/{name}` | GET | Single object detail |
| `/api/report/{sid}?format=html` | GET | Generate security report |
| `/api/scans` | GET | List all scan records |
| `/api/scans/{id}` | GET | Get specific scan |
| `/api/scans/diff/{id1}/{id2}` | GET | Compare two scans |
| `/api/compliance/{sid}` | GET | Findings mapped to ISO 27001 / NIST 800-53 / CIS v8 |
| `/api/tiering/{sid}` | GET | Tier 0/1/2 classification + tier-crossing violations |
| `/api/profiles` | GET | Available attacker profiles |
| `/api/drift/latest` | GET | Drift alerts between the two most recent scans |
| `/api/drift/{id1}/{id2}` | GET | Drift alerts between two specific scans |
| `/api/drift/webhook-test` | POST | Send a test notification to the configured webhook |
| `/api/export/bloodhound/{sid}` | GET | Export BloodHound JSON |
| `/api/import/bloodhound` | POST | Import BloodHound JSON |
| `/api/import/sharphound` | POST | Import a SharpHound CE zip or JSON files (multipart) |
| `/api/auth/login` | POST | Exchange the operator token for a session cookie |
| `/api/auth/status` | GET | Whether the browser is logged in |
| `/api/auth/logout` | POST | Clear the cookie |
| `/api/mitre-techniques` | GET | MITRE technique lookup |
| `/api/logout/{sid}` | POST | Clear session |
| `/ws/enumerate` | WebSocket | Real-time enumeration progress |

> **Note:** Session IDs should be provided via the `Authorization: Bearer <session_id>` header for security. URL path parameters are supported for backward compatibility.

---

## Architecture

```
┌──────────────────────────────────────────────────────────┐
│                     Browser (Client)                     │
│  ┌─────────────────────────────────────────────────────┐ │
│  │  Next.js 16 Frontend  (TypeScript + Tailwind CSS)   │ │
│  │  ── Landing Page ── Dashboard ── Graph Viewer ──    │ │
│  └────────────────────────┬────────────────────────────┘ │
└───────────────────────────┼──────────────────────────────┘
                            │ REST API (JSON) + WebSocket
┌───────────────────────────┼──────────────────────────────┐
│                    FastAPI Backend                       │
│  ┌────────────┐  ┌────────────────┐  ┌───────────────┐   │
│  │  auth.py   │  │  ldap_enum.py  │  │ normalizer.py │   │
│  └─────┬──────┘  └───────┬────────┘  └──────┬────────┘   │
│        │                 │                   │           │
│  ┌─────▼─────────────────▼───────────────────▼────────┐  │
│  │              graph_builder.py (NetworkX)           │  │
│  └─────────────────────┬──────────────────────────────┘  │
│                        │                                 │
│  ┌─────────────────────▼──────────────────────────────┐  │
│  │  attack_paths.py │ misconfig_detector.py │ risk.py │  │
│  └─────────────────────┬──────────────────────────────┘  │
│                        │                                 │
│  ┌─────────────────────▼──────────────────────────────┐  │
│  │  remediation.py │ mitre_mapping.py │ report_gen.py │  │
│  └────────────────────────────────────────────────────┘  │
└──────────────────────────────────────────────────────────┘
                            │ LDAPS (636)
                ┌───────────▼───────────┐
                │   Domain Controller   │
                │   Active Directory    │
                └───────────────────────┘
```

---

## Known Limitations

- **Single-threaded pipeline:** Enumeration runs synchronously. Only one enumeration can execute at a time per server instance. For large ADs (1,000+ users), enumeration may take 30–60 seconds.
- **In-memory sessions:** Each session stores complete enumeration results in memory. Large ADs with extensive ACLs may consume significant RAM.
- **Lab-scale validation:** Performance metrics are validated against the 7-user MARVEL.local environment. Enterprise-scale validation (10,000+ objects) has not been performed.
- **No multi-domain/forest support:** Currently supports single-domain enumeration.
- **Platform dependencies:** PDF export via weasyprint may have GTK dependency issues on Windows (xhtml2pdf fallback is available).

---

## Important Notes

- **This tool does NOT perform:** LLMNR poisoning, SMB relay, NTLM relay, or hash cracking
- **Starting assumption:** Valid domain credentials are already available
- **LDAPS certificate:** Verified by default. Use `LDAP_CA_FILE` for an internal CA; `LDAP_TLS_VERIFY=false` is for disposable labs only
- **Scope:** Designed for small-to-medium AD environments (up to ~500 objects)
- **Platform:** Runs on Windows and Linux; tested with Python 3.11

---

## Tech Stack

| Layer | Technology |
|---|---|
| **Backend** | Python 3.11, FastAPI, Uvicorn |
| **AD Communication** | ldap3 (LDAPS / NTLM) |
| **Graph Engine** | NetworkX |
| **Frontend** | Next.js 16, TypeScript, Tailwind CSS |
| **Visualization** | Cytoscape.js |
| **Data Models** | Pydantic v2 |
| **Database** | SQLite (scan history only) |
| **Testing** | pytest |
| **Containerization** | Docker |

---

## License

This project is licensed under the [MIT License](LICENSE).

---

<p align="center">
  <b>LURKHOUND</b> — Sniff out every attack path in your Active Directory.
</p>

---

## Development: Shared API Types

The backend's Pydantic models in `backend/schemas.py` are the single definition of the API's data. The frontend's types in `frontend-next/src/types/api.generated.ts` are generated from them:

```bash
python backend/scripts/generate_ts_types.py          # regenerate
python backend/scripts/generate_ts_types.py --check  # fail if out of date
```

The test suite runs the same check, so a backend model change without regenerating fails `pytest`.
