"""
Attack simulation (purple-team view)
====================================
For each common Active Directory attack technique this module answers, from the scan data alone:

* is this environment exposed to it, through which accounts / objects, and because of which findings
* how the attack unfolds, stage by stage, in plain language (no tool commands)
* what it leaves in the Windows logs: SIMULATED event records filled in with the environment's own
  account and host names, so defenders know exactly what to hunt for
* the Sigma rule that detects it and the audit setting that must be on for the event to exist
* how to fix it

Nothing here runs against the directory; verdicts are derived from the collected data.
"""
from typing import Any, Callable, Dict, List, Optional, Tuple

EXPOSED, NOT_EXPOSED, UNKNOWN = "exposed", "not_exposed", "unknown"
CONTROL_EDGES = {"GenericAll", "GenericWrite", "WriteDACL", "WriteOwner", "Owns", "ForceChangePassword",
                 "AddMember", "AddSelf", "AllExtendedRights", "WriteSPN", "AddKeyCredentialLink"}
BUILTIN_NAMES = {"domain admins", "enterprise admins", "administrators", "domain controllers", "system",
                 "enterprise domain controllers", "schema admins", "key admins", "enterprise key admins"}


# ── context ──────────────────────────────────────────────────────────────────

class Ctx:
    def __init__(self, session: Dict[str, Any]):
        self.s = session
        self.users = session.get("users", []) or []
        self.groups = session.get("groups", []) or []
        self.computers = session.get("computers", []) or []
        self.findings = session.get("findings", []) or []
        self.paths = session.get("attack_paths", []) or []
        self.G = session.get("_graph_obj")
        self.summary = session.get("summary", {}) or {}
        self.domain = str(self.summary.get("domain") or "CORP.LOCAL").upper()
        self.netbios = self.domain.split(".")[0]
        dcs = [c for c in self.computers if (c.get("attributes") or {}).get("is_domain_controller")]
        ws = [c for c in self.computers if not (c.get("attributes") or {}).get("is_domain_controller")]
        self.dc = _name(dcs[0]).rstrip("$") if dcs else "DC01"
        self.workstation = _name(ws[0]).rstrip("$") if ws else "WS01"
        ordinary = [u for u in self.users if _enabled(u) and not _a(u).get("is_admin") and _name(u).upper() not in ("GUEST", "KRBTGT")]
        self.ordinary_user = _name(ordinary[0]) if ordinary else "jdoe"
        self.acls_collected = bool(self.G is not None and any(
            d.get("edge_type") in CONTROL_EDGES | {"DCSync"} for _u, _v, d in self.G.edges(data=True)))
        self.sharphound = bool(self.G is not None and any(
            d.get("edge_type") == "HasSession" or (d.get("edge_type") == "AdminTo" and not d.get("inferred"))
            for _u, _v, d in self.G.edges(data=True)))

    def findings_of(self, *types: str) -> List[Dict[str, Any]]:
        return [f for f in self.findings if f.get("finding_type") in types]

    def edges(self, *types: str):
        if self.G is None:
            return []
        return [(u, v, d) for u, v, d in self.G.edges(data=True) if d.get("edge_type") in types]

    def sam(self, node: str) -> str:
        return str((self.G.nodes.get(node, {}) if self.G is not None else {}).get("sam") or node)

    def node(self, n: str) -> Dict[str, Any]:
        return self.G.nodes.get(n, {}) if self.G is not None else {}

    def builtin(self, n: str) -> bool:
        d = self.node(n)
        return (self.sam(n).lower() in BUILTIN_NAMES or d.get("is_domain_controller")
                or str(d.get("sid", "")).endswith("-500"))


def _a(o: Dict) -> Dict:
    return o.get("attributes") or {}


def _name(o: Dict) -> str:
    return str(o.get("sam_account_name") or o.get("dn") or "?")


def _enabled(o: Dict) -> bool:
    return not _a(o).get("is_disabled")


def _ev(stage: int, event_id: str, channel: str, title: str, fields: Dict[str, str], logged_if: str) -> Dict[str, Any]:
    return {"stage": stage, "event_id": event_id, "channel": channel, "title": title,
            "fields": fields, "logged_if": logged_if}


def _result(verdict: str, reason: str, targets: List[str], findings: List[Dict], extra: Optional[List[str]] = None):
    return {"verdict": verdict, "verdict_reason": reason, "targets": sorted(dict.fromkeys(targets))[:25],
            "related_findings": [{"id": f["id"], "title": f["title"], "severity": f["severity"]} for f in findings][:8],
            "notes": extra or []}


# ── techniques ───────────────────────────────────────────────────────────────

def _kerberoast(c: Ctx):
    spn = [u for u in c.users if _enabled(u) and _a(u).get("has_spn") and _name(u).upper() != "KRBTGT"]
    priv = [u for u in spn if _a(u).get("is_admin")]
    fnd = c.findings_of("acl_permission_abuse", "kerberoastable_user", "kerberoastable_admin", "kerberos_rc4_service")
    if spn:
        res = _result(EXPOSED, (f"{len(spn)} enabled account(s) have a service principal name"
                                + (f", {len(priv)} of them privileged" if priv else "") + ". Any domain user can request their tickets."),
                      [_name(u) for u in spn], fnd)
    else:
        res = _result(NOT_EXPOSED, "No enabled user account has a service principal name.", [], [])
    t = _name(priv[0] if priv else spn[0]) if spn else "SVC_SQL"
    res["telemetry"] = [
        _ev(1, "4769", "Security", "A Kerberos service ticket was requested",
            {"TargetUserName": f"{c.ordinary_user}@{c.domain}", "ServiceName": t, "TicketEncryptionType": "0x17 (RC4-HMAC)",
             "TicketOptions": "0x40810000", "IpAddress": f"::ffff:<{c.workstation}>", "Status": "0x0"},
            "Audit Kerberos Service Ticket Operations (Success) on domain controllers"),
    ]
    res["sigma"] = """title: Kerberoasting - RC4 service ticket for a user account
logsource: {product: windows, service: security}
detection:
  selection:
    EventID: 4769
    TicketEncryptionType: '0x17'
    Status: '0x0'
  filter_machine_and_krbtgt:
    ServiceName|endswith: '$'
  filter_krbtgt:
    ServiceName: 'krbtgt'
  condition: selection and not filter_machine_and_krbtgt and not filter_krbtgt
level: high
tags: [attack.credential_access, attack.t1558.003]"""
    return res


def _asrep(c: Ctx):
    hit = [u for u in c.users if _enabled(u) and _a(u).get("is_asrep_roastable")]
    fnd = c.findings_of("asrep_roastable")
    res = (_result(EXPOSED, f"{len(hit)} account(s) do not require Kerberos pre-authentication.", [_name(u) for u in hit], fnd)
           if hit else _result(NOT_EXPOSED, "Every enabled account requires Kerberos pre-authentication.", [], []))
    t = _name(hit[0]) if hit else "SVC_LEGACY"
    res["telemetry"] = [
        _ev(1, "4768", "Security", "A Kerberos authentication ticket (TGT) was requested",
            {"TargetUserName": t, "TargetDomainName": c.netbios, "PreAuthType": "0 (none)",
             "TicketEncryptionType": "0x17 (RC4-HMAC)", "IpAddress": f"::ffff:<{c.workstation}>", "Status": "0x0"},
            "Audit Kerberos Authentication Service (Success) on domain controllers"),
    ]
    res["sigma"] = """title: AS-REP roasting - TGT issued without pre-authentication
logsource: {product: windows, service: security}
detection:
  selection:
    EventID: 4768
    PreAuthType: '0'
    Status: '0x0'
  condition: selection
level: high
tags: [attack.credential_access, attack.t1558.004]"""
    return res


def _spray(c: Ctx):
    pols = [p for p in (c.s.get("password_policies") or []) if p.get("is_default", True)]
    if not pols:
        res = _result(UNKNOWN, "The password policy was not collected.", [], [])
    else:
        p = pols[0]
        lock, length = int(p.get("lockout_threshold") or 0), int(p.get("min_length") or 0)
        fnd = c.findings_of("weak_password_policy")
        if lock == 0:
            res = _result(EXPOSED, f"Accounts never lock out (lockout threshold 0), so passwords can be guessed without limit. Minimum length {length}.",
                          ["Default Domain Policy"], fnd)
        elif length < 12 or lock > 10:
            res = _result(EXPOSED, f"Lockout after {lock} attempts with a {length}-character minimum: a few common passwords per account per window go unnoticed.",
                          ["Default Domain Policy"], fnd)
        else:
            res = _result(NOT_EXPOSED, f"Lockout after {lock} attempts and a {length}-character minimum make spraying slow and noisy.", [], fnd)
    res["telemetry"] = [
        _ev(1, "4771", "Security", "Kerberos pre-authentication failed",
            {"TargetUserName": c.ordinary_user, "Status": "0x18 (bad password)", "IpAddress": f"::ffff:<{c.workstation}>",
             "Note": "repeated for many different accounts from one source within minutes"},
            "Audit Kerberos Authentication Service (Failure) on domain controllers"),
        _ev(1, "4625", "Security", "An account failed to log on",
            {"TargetUserName": c.ordinary_user, "LogonType": "3", "Status": "0xC000006D", "SubStatus": "0xC000006A",
             "WorkstationName": c.workstation}, "Audit Logon (Failure)"),
    ]
    res["sigma"] = """title: Password spraying - one source, many accounts failing
logsource: {product: windows, service: security}
detection:
  selection:
    EventID: [4771, 4625]
  timeframe: 10m
  condition: selection | count(TargetUserName) by IpAddress > 10
level: medium
tags: [attack.credential_access, attack.t1110.003]"""
    return res


def _acl_chain(c: Ctx):
    chains = [p for p in c.paths if p.get("path_type") in ("user_to_domain_admin", "nested_group_da_escalation")
              and any(e.get("type") in CONTROL_EDGES for e in p.get("edges") or [])]
    fnd = c.findings_of("generic_all_on_user", "generic_all_on_group", "write_dacl", "write_owner", "generic_write",
                        "broad_group_rights", "shadow_admin")
    if chains:
        res = _result(EXPOSED, f"{len(chains)} route(s) from ordinary accounts to Tier 0 use object permissions.",
                      [p["chain"] for p in chains], fnd)
    elif not c.acls_collected:
        res = _result(UNKNOWN, "Permissions were not collected in this scan (rescan with an account that can read security descriptors).", [], fnd)
    else:
        res = _result(NOT_EXPOSED, "No ordinary account can reach Tier 0 through object permissions.", [], fnd)
    victim = next((e["to"] for p in chains for e in p["edges"] if e.get("type") in CONTROL_EDGES), "TSTARK")
    actor = chains[0]["source"] if chains else c.ordinary_user
    res["telemetry"] = [
        _ev(1, "4724", "Security", "An attempt was made to reset an account's password",
            {"SubjectUserName": actor, "TargetUserName": victim, "TargetDomainName": c.netbios},
            "Audit User Account Management (Success)"),
        _ev(1, "5136", "Security", "A directory service object was modified",
            {"SubjectUserName": actor, "ObjectDN": f"CN={victim},CN=Users,...", "AttributeLDAPDisplayName": "member / servicePrincipalName / nTSecurityDescriptor",
             "OperationType": "%%14674 (value added)"},
            "Audit Directory Service Changes (Success) + a SACL on the object"),
        _ev(2, "4728", "Security", "A member was added to a security-enabled global group",
            {"SubjectUserName": actor, "MemberName": f"CN={actor},...", "TargetUserName": "Domain Admins"},
            "Audit Security Group Management (Success)"),
    ]
    res["sigma"] = """title: Privileged group membership change by a non-admin
logsource: {product: windows, service: security}
detection:
  selection:
    EventID: [4728, 4732, 4756]
    TargetUserName: ['Domain Admins', 'Enterprise Admins', 'Administrators', 'Schema Admins']
  filter_known_admins:
    SubjectUserName|startswith: 'adm-'   # adjust to your admin naming
  condition: selection and not filter_known_admins
level: high
tags: [attack.persistence, attack.privilege_escalation, attack.t1098]"""
    return res


def _dcsync(c: Ctx):
    direct = sorted({c.sam(u) for u, _v, _d in c.edges("DCSync") if not c.builtin(u)})
    chains = [p for p in c.paths if p.get("path_type") in ("user_to_domain_admin", "nested_group_da_escalation", "kerberoast_escalation")]
    fnd = c.findings_of("dcsync_rights", "entra_connect_accounts")
    if direct:
        res = _result(EXPOSED, f"{len(direct)} non-DC principal(s) hold replication rights directly.", direct, fnd)
    elif chains:
        res = _result(EXPOSED, f"Not directly, but {len(chains)} attack route(s) end at Domain Admins, who can replicate.",
                      sorted({p['source'] for p in chains}), fnd)
    else:
        res = _result(NOT_EXPOSED, "Only domain controllers and the built-in admin groups can replicate, and no route leads there.", [], fnd)
    actor = direct[0] if direct else "ADMINISTRATOR"
    res["telemetry"] = [
        _ev(1, "4662", "Security", "An operation was performed on an object",
            {"SubjectUserName": actor, "ObjectServer": "DS", "ObjectType": "domainDNS",
             "Properties": "{1131f6ad-9c07-11d1-f79f-00c04fc2dcd2} DS-Replication-Get-Changes-All",
             "AccessMask": "0x100 (Control Access)", "Source": f"<{c.workstation}> - not a domain controller"},
            "Audit Directory Service Access (Success) + SACL on the domain root (present by default)"),
    ]
    res["sigma"] = """title: DCSync - directory replication requested by a non-DC account
logsource: {product: windows, service: security}
detection:
  selection:
    EventID: 4662
    Properties|contains: ['1131f6aa-9c07-11d1-f79f-00c04fc2dcd2', '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2']
  filter_dcs:
    SubjectUserName|endswith: '$'
  condition: selection and not filter_dcs
level: critical
tags: [attack.credential_access, attack.t1003.006]"""
    return res


def _delegation(c: Ctx):
    uncon = [_name(x) for x in c.computers + c.users if _enabled(x) and _a(x).get("is_trusted_for_delegation")
             and not _a(x).get("is_domain_controller")]
    con = sorted({c.sam(u) for u, _v, _d in c.edges("AllowedToDelegate")})
    rbcd_writers = sorted({c.sam(u) for u, v, d in c.edges("GenericAll", "GenericWrite", "WriteAccountRestrictions")
                           if c.node(v).get("object_type") == "Computer" and not c.builtin(u)})
    maq = (c.s.get("domain_info") or {}).get("machine_account_quota")
    fnd = c.findings_of("unconstrained_delegation", "privileged_delegable", "machine_account_quota")
    targets = [f"unconstrained: {n}" for n in uncon] + [f"constrained: {n}" for n in con] + [f"can set RBCD: {n}" for n in rbcd_writers]
    if targets:
        res = _result(EXPOSED, "Delegation settings let these accounts obtain tickets as other users.", targets, fnd,
                      [f"MachineAccountQuota is {maq}: any user can create the computer account RBCD abuse needs."] if maq else [])
    elif not c.acls_collected:
        res = _result(UNKNOWN, "No risky delegation settings found; write rights on computers were not collected.", [], fnd)
    else:
        res = _result(NOT_EXPOSED, "No non-DC account is trusted for delegation and nobody can configure it.", [], fnd)
    res["telemetry"] = [
        _ev(1, "4741", "Security", "A computer account was created",
            {"SubjectUserName": c.ordinary_user, "TargetUserName": "NEWPC01$", "Note": "created by an ordinary user (MachineAccountQuota)"},
            "Audit Computer Account Management (Success)"),
        _ev(1, "5136", "Security", "A directory service object was modified",
            {"SubjectUserName": c.ordinary_user, "ObjectDN": f"CN={c.workstation},...",
             "AttributeLDAPDisplayName": "msDS-AllowedToActOnBehalfOfOtherIdentity"},
            "Audit Directory Service Changes (Success) + SACL on computer objects"),
        _ev(2, "4769", "Security", "A Kerberos service ticket was requested",
            {"TargetUserName": "NEWPC01$", "ServiceName": f"{c.workstation}$", "TransmittedServices": "S4U2Proxy for ADMINISTRATOR",
             "TicketEncryptionType": "0x12"}, "Audit Kerberos Service Ticket Operations (Success)"),
    ]
    res["sigma"] = """title: Resource-based constrained delegation configured
logsource: {product: windows, service: security}
detection:
  selection:
    EventID: 5136
    AttributeLDAPDisplayName: 'msDS-AllowedToActOnBehalfOfOtherIdentity'
  condition: selection
level: high
tags: [attack.privilege_escalation, attack.t1134]"""
    return res


def _adcs(c: Ctx):
    fnd = [f for f in c.findings if str(f.get("finding_type", "")).startswith("adcs_esc")]
    adcs = c.s.get("adcs") or {}
    if fnd:
        res = _result(EXPOSED, f"{len(fnd)} certificate-services weakness(es) let users obtain certificates for other accounts.",
                      [f["title"].split(": ", 1)[-1] for f in fnd], fnd)
    elif adcs.get("checked"):
        res = _result(NOT_EXPOSED, "Certificate templates and CAs were checked; no abusable configuration found.", [], [])
    else:
        res = _result(UNKNOWN, "No certificate authority found, or AD CS could not be read.", [], [])
    tmpl = next((f["affected_objects"][-1] for f in fnd if f.get("affected_objects")), "USER")
    res["telemetry"] = [
        _ev(1, "4886", "Security (CA server)", "Certificate Services received a certificate request",
            {"Requester": f"{c.netbios}\\{c.ordinary_user}", "CertificateTemplate": tmpl, "SubjectAltName": "upn=administrator@" + c.domain.lower()},
            "CA auditing on (certutil -setreg CA\\AuditFilter 127) + Audit Certification Services"),
        _ev(1, "4887", "Security (CA server)", "Certificate Services approved a request and issued a certificate",
            {"Requester": f"{c.netbios}\\{c.ordinary_user}", "Subject": "CN=Administrator", "CertificateTemplate": tmpl},
            "As above"),
        _ev(2, "4768", "Security", "A Kerberos TGT was requested",
            {"TargetUserName": "Administrator", "PreAuthType": "16 (PKINIT, certificate)", "CertIssuerName": f"{c.netbios}-CA",
             "IpAddress": f"::ffff:<{c.workstation}>"}, "Audit Kerberos Authentication Service (Success)"),
    ]
    res["sigma"] = """title: Certificate issued where requester and subject differ (ESC1-style)
logsource: {product: windows, service: security}
detection:
  selection:
    EventID: 4887
  condition: selection   # enrich: alert when the SAN/UPN does not belong to the Requester
level: high
tags: [attack.credential_access, attack.t1649]"""
    return res


def _gpo(c: Ctx):
    gp = [p for p in c.paths if p.get("path_type") == "gpo_abuse"
          or any(e.get("type") == "GPOControls" for e in p.get("edges") or [])]
    if gp:
        res = _result(EXPOSED, f"{len(gp)} principal(s) can edit a GPO that applies to privileged objects.", [p["chain"] for p in gp], [])
    elif not c.acls_collected:
        res = _result(UNKNOWN, "GPO permissions were not collected in this scan.", [], [])
    else:
        res = _result(NOT_EXPOSED, "Nobody outside the admin groups can edit a GPO linked to privileged objects.", [], [])
    actor = gp[0]["source"] if gp else c.ordinary_user
    res["telemetry"] = [
        _ev(1, "5136", "Security", "A directory service object was modified",
            {"SubjectUserName": actor, "ObjectClass": "groupPolicyContainer", "AttributeLDAPDisplayName": "versionNumber / gPCMachineExtensionNames"},
            "Audit Directory Service Changes (Success) + SACL on the Policies container"),
        _ev(2, "4698", "Security", "A scheduled task was created",
            {"SubjectUserName": "SYSTEM", "TaskName": "\\<new task from Group Policy>", "Computer": c.dc},
            "Audit Other Object Access Events (Success) on the targets"),
    ]
    res["sigma"] = """title: Group Policy object changed
logsource: {product: windows, service: security}
detection:
  selection:
    EventID: 5136
    ObjectClass: 'groupPolicyContainer'
  condition: selection
level: medium
tags: [attack.privilege_escalation, attack.t1484.001]"""
    return res


def _lateral(c: Ctx):
    sessions = sorted({f"{c.sam(u)} has {c.sam(v)} signed in" for u, v, d in c.edges("HasSession")
                       if c.node(v).get("is_admin") and not c.node(u).get("is_domain_controller")})
    admin_ws = sorted({f"{c.sam(u)} is admin on {c.sam(v)}" for u, v, d in c.edges("AdminTo")
                       if not d.get("inferred") and not c.builtin(u)})
    fnd = c.findings_of("privileged_session_exposure", "laps_missing")
    if sessions or admin_ws:
        res = _result(EXPOSED, "Ordinary accounts are local admins where privileged accounts sign in.", sessions + admin_ws, fnd)
    elif not c.sharphound:
        res = _result(UNKNOWN, "Sessions and local administrators are only visible with SharpHound data. Import it on the start page.",
                      [], fnd, ["LAPS is missing on some computers, which makes one stolen local admin password work everywhere."]
                      if c.findings_of("laps_missing") else [])
    else:
        res = _result(NOT_EXPOSED, "No privileged sessions on hosts that ordinary accounts administer.", [], fnd)
    res["telemetry"] = [
        _ev(1, "4624", "Security (target host)", "An account was successfully logged on",
            {"TargetUserName": c.ordinary_user, "LogonType": "3", "AuthenticationPackageName": "NTLM",
             "WorkstationName": c.workstation, "Computer": c.workstation}, "Audit Logon (Success)"),
        _ev(1, "7045", "System (target host)", "A service was installed in the system",
            {"ServiceName": "<random 8 characters>", "ImagePath": "%COMSPEC% /Q /c ...", "AccountName": "LocalSystem"},
            "Always logged"),
        _ev(2, "10", "Sysmon (target host)", "Process accessed LSASS memory",
            {"TargetImage": "C:\\Windows\\system32\\lsass.exe", "GrantedAccess": "0x1010", "SourceImage": "<unusual process>"},
            "Sysmon with a ProcessAccess rule for lsass.exe"),
    ]
    res["sigma"] = """title: LSASS memory access by an unusual process
logsource: {product: windows, category: process_access}
detection:
  selection:
    TargetImage|endswith: '\\\\lsass.exe'
    GrantedAccess|contains: ['0x1010', '0x1410', '0x1fffff']
  filter_known:
    SourceImage|endswith: ['\\\\MsMpEng.exe', '\\\\wmiprvse.exe']
  condition: selection and not filter_known
level: high
tags: [attack.credential_access, attack.t1003.001]"""
    return res


def _cred_attrs(c: Ctx):
    fnd = c.findings_of("password_in_description")
    res = (_result(EXPOSED, "Passwords are readable in account descriptions by every domain user.",
                   fnd[0]["affected_objects"], fnd) if fnd
           else _result(NOT_EXPOSED, "No passwords found in description fields.", [], []))
    acct = fnd[0]["affected_objects"][0] if fnd else "SVC_BACKUP"
    res["telemetry"] = [
        _ev(1, "1644", "Directory Service (DC)", "LDAP search (expensive/inefficient query)",
            {"Client": f"<{c.workstation}>", "Filter": "(description=*pass*)", "Note": "only with field engineering logging enabled"},
            "Registry: 15 Field Engineering = 5 on DCs (verbose, enable briefly)"),
        _ev(2, "4624", "Security", "An account was successfully logged on",
            {"TargetUserName": acct, "LogonType": "3", "WorkstationName": c.workstation, "Note": "service account signing in from a workstation"},
            "Audit Logon (Success)"),
    ]
    res["sigma"] = """title: Service account interactive or network logon from a workstation
logsource: {product: windows, service: security}
detection:
  selection:
    EventID: 4624
    TargetUserName|startswith: ['svc', 'sql', 'SVC', 'SQL']
    LogonType: [2, 3, 10]
  filter_servers:
    WorkstationName|startswith: 'SRV'   # adjust to your server naming
  condition: selection and not filter_servers
level: medium
tags: [attack.initial_access, attack.t1078.002]"""
    return res


def _shadow_creds(c: Ctx):
    writers = sorted({f"{c.sam(u)} → {c.sam(v)}" for u, v, _d in c.edges("AddKeyCredentialLink", "GenericAll", "GenericWrite")
                      if not c.builtin(u) and c.node(v).get("object_type") in ("User", "Computer")})
    if writers:
        res = _result(EXPOSED, "These principals can add a key credential to accounts and log on as them.", writers, [])
    elif not c.acls_collected:
        res = _result(UNKNOWN, "Permissions were not collected in this scan.", [], [])
    else:
        res = _result(NOT_EXPOSED, "Nobody outside the admin groups can write msDS-KeyCredentialLink.", [], [])
    res["telemetry"] = [
        _ev(1, "5136", "Security", "A directory service object was modified",
            {"SubjectUserName": c.ordinary_user, "AttributeLDAPDisplayName": "msDS-KeyCredentialLink", "OperationType": "%%14674 (value added)"},
            "Audit Directory Service Changes (Success) + SACL on user/computer objects"),
        _ev(2, "4768", "Security", "A Kerberos TGT was requested",
            {"TargetUserName": "<victim>", "PreAuthType": "16 (PKINIT)", "CertIssuerName": "<self-signed key, no CA>"},
            "Audit Kerberos Authentication Service (Success)"),
    ]
    res["sigma"] = """title: Shadow credentials - msDS-KeyCredentialLink written
logsource: {product: windows, service: security}
detection:
  selection:
    EventID: 5136
    AttributeLDAPDisplayName: 'msDS-KeyCredentialLink'
  filter_whfb:
    SubjectUserName|endswith: '$'   # Windows Hello provisioning by the device itself
  condition: selection and not filter_whfb
level: high
tags: [attack.credential_access, attack.t1556]"""
    return res


def _golden(c: Ctx):
    chains = [p for p in c.paths if p.get("path_type") in ("user_to_domain_admin", "nested_group_da_escalation", "kerberoast_escalation")
              or str(p.get("path_type", "")).startswith("adcs_esc")]
    krb = c.findings_of("krbtgt_password_age")
    if chains:
        res = _result(EXPOSED, "Domain compromise is reachable, after which the krbtgt key gives unlimited persistence.",
                      sorted({p["source"] for p in chains}), krb)
    else:
        res = _result(NOT_EXPOSED, "No route from ordinary accounts reaches domain compromise, the prerequisite for a golden ticket.", [], krb)
    if krb:
        res["notes"].append(krb[0]["title"] + ": a krbtgt key stolen in the past still works until it is rotated twice.")
    res["telemetry"] = [
        _ev(2, "4769", "Security", "A Kerberos service ticket was requested",
            {"TargetUserName": "Administrator", "ServiceName": c.dc + "$", "Note": "no matching 4768 (TGT request) for this logon session",
             "TicketEncryptionType": "0x17"}, "Audit Kerberos Service Ticket Operations (Success)"),
        _ev(2, "4624", "Security", "An account was successfully logged on",
            {"TargetUserName": "Administrator", "LogonType": "3", "TargetDomainName": "<often blank or wrong case>"},
            "Audit Logon (Success)"),
    ]
    res["sigma"] = """title: Possible forged Kerberos ticket - service ticket without a TGT request
logsource: {product: windows, service: security}
detection:
  tgs:
    EventID: 4769
  tgt:
    EventID: 4768
  condition: tgs and not tgt   # correlate per account and source within the ticket lifetime
level: high
tags: [attack.credential_access, attack.t1558.001]"""
    return res


# (id, name, tactic, MITRE, summary, stages [(title, what happens, what the attacker gains)], fix, function)
TECHNIQUES: List[Tuple[str, str, str, List[str], str, List[Tuple[str, str, str]], List[str], Callable[[Ctx], Dict]]] = [
    ("kerberoasting", "Kerberoasting", "Credential Access", ["T1558.003"],
     "Any domain user asks for a service ticket for an account with a service principal name and cracks its password offline.",
     [("Find service accounts", "The attacker lists accounts that have a service principal name - an ordinary LDAP query.", "A list of crackable accounts"),
      ("Request their service tickets", "For each one the attacker asks the DC for a service ticket. Part of it is encrypted with the account's password.", "Encrypted ticket blobs"),
      ("Crack offline", "The tickets are cracked on the attacker's own hardware. Nothing more reaches your network.", "The service account's password")],
     ["Give service accounts 25+ character random passwords or convert them to gMSAs.",
      "Enable AES only (msDS-SupportedEncryptionTypes = 24) and reset the password.",
      "Remove service principal names that are no longer used; keep service accounts out of admin groups."], _kerberoast),
    ("asrep_roasting", "AS-REP roasting", "Credential Access", ["T1558.004"],
     "Accounts that skip Kerberos pre-authentication hand out data encrypted with their password to anyone who asks.",
     [("Find accounts without pre-authentication", "The attacker queries for the 'Do not require Kerberos preauthentication' flag.", "Target accounts"),
      ("Ask for a TGT", "The DC replies without checking who is asking, with a part encrypted using the account's password.", "Encrypted reply"),
      ("Crack offline", "The reply is cracked away from your network.", "The account's password")],
     ["Turn the 'Do not require Kerberos preauthentication' flag off.", "Use long random passwords for any account that truly needs it."], _asrep),
    ("password_spraying", "Password spraying", "Credential Access", ["T1110.003"],
     "One or two common passwords are tried against every account, staying under the lockout limit.",
     [("Collect account names", "Every domain user can list all accounts.", "Thousands of targets"),
      ("Try a common password everywhere", "Seasonal or company-name passwords are tried once per account, then the attacker waits out the lockout window.", "Valid credentials for weak-password users")],
     ["Set a lockout threshold (5-10) and a 14+ character minimum.", "Block common and breached passwords (Entra Password Protection or similar).", "Require MFA for remote access."], _spray),
    ("acl_takeover", "Permission-based takeover", "Privilege Escalation", ["T1098", "T1222.001"],
     "Misplaced object permissions let an ordinary account reset a password, add itself to a group or rewrite permissions, step by step up to Domain Admins.",
     [("Find a writable object", "Permissions are readable by every user, so the attacker can map the same paths LurkHound found.", "A route to Tier 0"),
      ("Take over the next object", "The attacker uses the permission: resets a password, adds a member or grants itself full control.", "Control of the next account or group"),
      ("Repeat until Domain Admins", "Each hop gives the rights for the next.", "Domain Admin rights")],
     ["Remove the permissions shown in the attack paths, starting with the first actions of the Priority list.",
      "Turn on SACL auditing for Tier 0 objects and privileged groups."], _acl_chain),
    ("dcsync", "DCSync", "Credential Access", ["T1003.006"],
     "An account with replication rights asks a DC to replicate password data, exactly like another DC would.",
     [("Obtain replication rights", "Through a non-default grant, or by first becoming Domain Admin.", "The right to replicate"),
      ("Request replication", "The DC sends the password hashes of any account, including krbtgt.", "Every password hash in the domain")],
     ["Remove replication rights from everything that is not a DC.", "Alert on 4662 replication requests from non-DC accounts."], _dcsync),
    ("delegation", "Kerberos delegation abuse", "Privilege Escalation", ["T1134", "T1558"],
     "Delegation settings let a service, or a computer account the attacker creates, obtain tickets as other users, including admins.",
     [("Get a delegating account", "Through a host with delegation, or by creating a computer and writing resource-based delegation onto a target.", "An account allowed to impersonate"),
      ("Request tickets as an admin", "The KDC issues a service ticket for the target in an administrator's name.", "Admin access to the target host")],
     ["Set MachineAccountQuota to 0.", "Remove unconstrained delegation from non-DCs.",
      "Mark admin accounts 'sensitive and cannot be delegated' or add them to Protected Users."], _delegation),
    ("adcs_abuse", "Certificate abuse (AD CS)", "Credential Access", ["T1649"],
     "A misconfigured certificate template or CA issues a logon certificate for an account the requester does not own.",
     [("Request a certificate naming an admin", "The template lets the requester choose the subject, or a CA setting allows it.", "A certificate for an admin account"),
      ("Log on with the certificate", "The DC accepts the certificate for Kerberos logon (PKINIT).", "A ticket as that admin; it survives password changes")],
     ["Fix the templates and CA settings listed in the related findings.", "Turn on CA auditing and alert on mismatched requester and subject."], _adcs),
    ("gpo_abuse", "Group Policy abuse", "Privilege Escalation", ["T1484.001"],
     "Edit rights on a GPO linked to privileged computers or users let an attacker push a task or script to all of them.",
     [("Edit the GPO", "The attacker adds a scheduled task or startup script to a GPO they can modify.", "Code that will run on every linked object"),
      ("Wait for policy refresh", "Linked computers apply it within about 90 minutes, as SYSTEM.", "SYSTEM on the targets, including DCs if linked there")],
     ["Restrict GPO edit rights to Tier 0 admins for GPOs linked to Tier 0 OUs.", "Alert on changes to those GPOs."], _gpo),
    ("lateral_movement", "Lateral movement & credential theft", "Lateral Movement", ["T1021.002", "T1003.001"],
     "Local admin rights on a computer where a privileged user is signed in let the attacker take that user's credentials from memory.",
     [("Get local admin on a host", "Through reused local passwords (no LAPS) or admin rights granted to ordinary accounts.", "SYSTEM on the host"),
      ("Steal credentials from memory", "The attacker reads credentials of signed-in users from LSASS.", "Hashes or tickets of the privileged user"),
      ("Reuse them", "The stolen credentials are used against other hosts or the DC.", "Privileged access elsewhere")],
     ["Deploy LAPS everywhere.", "Keep Tier 0 accounts off workstations (deny logon rights by GPO).", "Enable Credential Guard and LSA protection."], _lateral),
    ("credentials_in_attributes", "Credentials in directory attributes", "Credential Access", ["T1552"],
     "Passwords written into description or info fields are readable by every domain user.",
     [("Search descriptions", "An ordinary LDAP query lists every description field.", "Passwords written there"),
      ("Sign in with them", "The found password is used directly.", "Access as that account")],
     ["Reset the affected passwords and clear the fields.", "Store service credentials in a vault or use gMSAs."], _cred_attrs),
    ("shadow_credentials", "Shadow credentials", "Credential Access", ["T1556"],
     "Write access to an account's msDS-KeyCredentialLink lets an attacker add their own key and log on as that account.",
     [("Add a key credential", "The attacker writes a public key of their own to the victim account.", "A way to authenticate as the victim"),
      ("Log on with the key", "Kerberos PKINIT accepts the key.", "A ticket (and NT hash) of the victim")],
     ["Remove write access to msDS-KeyCredentialLink from non-admin principals.", "Alert on changes to the attribute."], _shadow_creds),
    ("golden_ticket", "Golden ticket persistence", "Persistence", ["T1558.001"],
     "After domain compromise, the stolen krbtgt key lets an attacker forge Kerberos tickets for any account for years.",
     [("Compromise the domain", "Through any of the routes above.", "Domain Admin"),
      ("Take the krbtgt key", "Via DCSync or a DC backup.", "The key that signs every Kerberos ticket"),
      ("Forge tickets at will", "The attacker creates tickets for any account, even after passwords are reset.", "Long-term, hard-to-see persistence")],
     ["Close the routes to domain compromise first.", "Rotate the krbtgt password twice (with a pause in between) after any suspected compromise and at least yearly."], _golden),
]


def simulate_attacks(session: Dict[str, Any]) -> Dict[str, Any]:
    c = Ctx(session)
    out = []
    for tid, name, tactic, mitre, summary, stages, fixes, fn in TECHNIQUES:
        try:
            r = fn(c)
        except Exception as exc:  # one technique failing must not break the page
            r = _result(UNKNOWN, f"Could not evaluate: {type(exc).__name__}", [], [])
            r["telemetry"], r["sigma"] = [], ""
        try:
            r["console"] = _console(tid, c, r)
        except Exception:
            r["console"] = []
        out.append({
            "id": tid, "name": name, "tactic": tactic, "mitre": mitre, "summary": summary,
            "stages": [{"title": t, "detail": d, "gain": g} for t, d, g in stages],
            "fixes": fixes, **r,
        })
    order = {EXPOSED: 0, UNKNOWN: 1, NOT_EXPOSED: 2}
    out.sort(key=lambda t: order[t["verdict"]])
    counts = {v: sum(1 for t in out if t["verdict"] == v) for v in (EXPOSED, UNKNOWN, NOT_EXPOSED)}
    return {"techniques": out, "counts": counts, "acls_collected": c.acls_collected, "sharphound": c.sharphound}


# ── Attacker console (illustrative) ──────────────────────────────────────────
# Each stage gets terminal-style lines. Commands are plain-language descriptions of the action,
# never real tool syntax. Output uses the scan's own data; secrets are always masked and anything
# LurkHound cannot know (whether a password cracks, whether a ticket is accepted) is marked simulated.

MASK = "\u2588" * 12


def _cmd(text: str) -> Dict[str, str]:
    return {"kind": "cmd", "text": text}


def _out(text: str) -> Dict[str, str]:
    return {"kind": "out", "text": text}


def _sim(text: str) -> Dict[str, str]:
    return {"kind": "sim", "text": text}


def _rid(o: Dict) -> str:
    return str(o.get("sid", "")).rsplit("-", 1)[-1] or "?"


EXTRA_CONSOLE: Dict[str, Callable[["Ctx", Dict[str, Any]], Dict[int, List[Dict[str, str]]]]] = {}


def _console(tid: str, c: Ctx, r: Dict[str, Any]) -> List[Dict[str, Any]]:
    if tid in EXTRA_CONSOLE:
        return [{"stage": k, "lines": v} for k, v in sorted(EXTRA_CONSOLE[tid](c, r).items())]
    d = c.domain
    users = [u for u in c.users if _enabled(u)]
    exposed = r["verdict"] == EXPOSED
    st: Dict[int, List[Dict[str, str]]] = {}

    if tid == "kerberoasting":
        spn = [u for u in users if _a(u).get("has_spn") and _name(u).upper() != "KRBTGT"]
        st[1] = [_cmd(f"# as {c.ordinary_user}: list enabled accounts that have a service principal name")] + (
            [_out(f"{_name(u):<16} {(_a(u).get('servicePrincipalName') or ['?'])[0]:<34} {'admin' if _a(u).get('is_admin') else ''}") for u in spn]
            or [_out("(no accounts found)")])
        st[2] = [_cmd(f"# request a service ticket for each of the {len(spn)} account(s), asking for RC4")] + [
            _out(f"$krb5tgs$23$*{_name(u)}${d}${(_a(u).get('servicePrincipalName') or ['?'])[0]}*${MASK}...") for u in spn[:5]]
        st[3] = [_cmd("# crack the tickets offline on the attacker's own machine")] + [
            _sim(f"{_name(u)}: password recovered -> {MASK}  (only if it is in a wordlist; LurkHound never cracks)") for u in spn[:5]]
    elif tid == "asrep_roasting":
        hit = [u for u in users if _a(u).get("is_asrep_roastable")]
        st[1] = [_cmd("# list accounts with 'Do not require Kerberos preauthentication'")] + (
            [_out(_name(u)) for u in hit] or [_out("(no accounts found)")])
        st[2] = [_cmd(f"# ask the DC ({c.dc}) for a TGT for each, without credentials")] + [
            _out(f"$krb5asrep$23${_name(u)}@{d}:{MASK}...") for u in hit[:5]]
        st[3] = [_cmd("# crack offline")] + [_sim(f"{_name(u)}: password recovered -> {MASK}") for u in hit[:5]]
    elif tid == "password_spraying":
        pol = next(iter(c.s.get("password_policies") or []), {})
        st[1] = [_cmd("# list every enabled user account"), _out(f"{len(users)} accounts: " + ", ".join(_name(u) for u in users[:8]))]
        st[2] = [_cmd(f"# try one common password against all {len(users)} accounts, then wait for the lockout window"),
                 _out(f"lockout threshold: {pol.get('lockout_threshold', '?')}   minimum length: {pol.get('min_length', '?')}")] + [
            _sim(f"{len(users)} attempts, 0 accounts locked out" if str(pol.get("lockout_threshold", "")) == "0"
                 else "one attempt per account per window keeps every account below the lockout limit"),
            _sim(f"valid password found for {MASK} (only if someone uses a common password)")]
    elif tid == "acl_takeover":
        chains = [p for p in c.paths if p.get("path_type") in ("user_to_domain_admin", "nested_group_da_escalation")
                  and any(e.get("type") in CONTROL_EDGES for e in p.get("edges") or [])]
        p = chains[0] if chains else None
        st[1] = [_cmd(f"# as {p['source'] if p else c.ordinary_user}: map who can change what (readable by every user)"),
                 _out(p["chain"] if p else "(no route found)")]
        lines = []
        for e in (p["edges"] if p else []):
            if e.get("type") == "MemberOf":
                lines += [_cmd(f"# {e['from']} already inherits the rights of {e['to']}"), _out("(no action needed)")]
            else:
                lines += [_cmd(f"# use {e['type']} on {e['to']}"),
                          _sim({"ForceChangePassword": f"password of {e['to']} reset -> {MASK}",
                                "GenericAll": f"full control used on {e['to']}: password reset -> {MASK}",
                                "GenericWrite": f"service principal name added to {e['to']} -> its ticket can now be cracked",
                                "WriteDACL": f"new permission entry written on {e['to']}: full control for the attacker",
                                "WriteOwner": f"owner of {e['to']} changed to the attacker",
                                "AddMember": f"attacker added to {e['to']}"}.get(e["type"], f"{e['type']} used on {e['to']}"))]
        st[2] = lines or [_out("(no route found)")]
        st[3] = [_cmd("# check the new group membership"),
                 _sim(f"{p['source'] if p else '?'} is now effectively a member of {p['target'] if p else 'DOMAIN ADMINS'}")]
    elif tid == "dcsync":
        direct = sorted({c.sam(u) for u, _v, _d in c.edges("DCSync") if not c.builtin(u)})
        if direct:
            actor = direct[0]
            st[1] = [_cmd("# confirm replication rights on the domain root"),
                     _out(f"{actor}: DS-Replication-Get-Changes, DS-Replication-Get-Changes-All")]
        else:
            actor = "a Domain Admin"
            st[1] = [_cmd("# confirm replication rights on the domain root"),
                     _out("only the DCs and the built-in admin groups hold them"),
                     _sim(f"reached by becoming Domain Admin first, e.g. via: {', '.join(r['targets'][:3])}" if exposed
                          else "no route to Domain Admins found")]
        st[2] = [_cmd(f"# as {actor}: ask {c.dc} to replicate account secrets like another DC would")] + [
            _out(f"{d.split('.')[0]}\\{_name(u)}:{_rid(u)}:aad3b435b51404eeaad3b435b51404ee:{MASK}{MASK[:8]}:::")
            for u in (c.users[:6])] + [_out(f"... {len(c.users)} accounts total, including krbtgt (hashes masked)")]
    elif tid == "delegation":
        maq = (c.s.get("domain_info") or {}).get("machine_account_quota", "?")
        st[1] = [_cmd(f"# as {c.ordinary_user}: create a computer account (MachineAccountQuota = {maq})"),
                 _sim("NEWPC01$ created with password " + MASK) if str(maq) not in ("0", "?") else _out("refused: quota is 0"),
                 _cmd(f"# write resource-based delegation on {c.workstation} for NEWPC01$"),
                 _sim(f"msDS-AllowedToActOnBehalfOfOtherIdentity on {c.workstation} = NEWPC01$" if exposed else "access denied (no write rights found)")]
        st[2] = [_cmd(f"# as NEWPC01$: request a ticket to {c.workstation} in the name of Administrator"),
                 _sim(f"service ticket for Administrator @ cifs/{c.workstation.lower()}.{d.lower()} -> {MASK}" if exposed else "not possible here")]
    elif tid == "adcs_abuse":
        tmpl = next((f["affected_objects"][-1] for f in c.findings_of(*[f"adcs_esc{i}" for i in (1, 2, 3, 4, 6, 9, 13, 15)])
                     if f.get("affected_objects")), None)
        st[1] = [_cmd(f"# as {c.ordinary_user}: request a certificate from template {tmpl or '?'} naming administrator@{d.lower()} as subject"),
                 _sim(f"certificate issued, request ID {MASK[:4]}, saved to administrator.pfx" if exposed else "request denied / no vulnerable template")]
        st[2] = [_cmd(f"# log on to {c.dc} with the certificate (PKINIT)"),
                 _sim(f"TGT for administrator@{d} obtained; NT hash {MASK}{MASK[:8]}" if exposed else "not possible here")]
    elif tid == "gpo_abuse":
        gp = next((p for p in c.paths if p.get("path_type") == "gpo_abuse"
                   or any(e.get("type") == "GPOControls" for e in p.get("edges") or [])), None)
        st[1] = [_cmd(f"# as {gp['source'] if gp else c.ordinary_user}: add a scheduled task to the GPO"),
                 _sim(f"{gp['chain'] if gp else 'no editable GPO linked to privileged objects'}")]
        st[2] = [_cmd("# wait for the next policy refresh (about 90 minutes)"),
                 _sim(f"task ran as SYSTEM on {c.dc}" if gp else "not possible here")]
    elif tid == "lateral_movement":
        st[1] = [_cmd(f"# as {c.ordinary_user}: check where this account is local administrator"),
                 _out("\n".join(t for t in r["targets"][:5]) or ("unknown - import SharpHound data to see sessions and local admins"
                                                               if r["verdict"] == UNKNOWN else "(nowhere)"))]
        st[2] = [_cmd(f"# on {c.workstation}: read credentials of signed-in users from memory"),
                 _sim(f"{d.split('.')[0]}\\<signed-in admin>  NT hash {MASK}{MASK[:8]}" if exposed else "not possible here")]
        st[3] = [_cmd(f"# reuse them against {c.dc}"), _sim("logon succeeded" if exposed else "not possible here")]
    elif tid == "credentials_in_attributes":
        f = next(iter(c.findings_of("password_in_description")), None)
        st[1] = [_cmd(f"# as {c.ordinary_user}: read the description field of every account")] + (
            [_out(f"{ev.get('object')}: {ev.get('value')}") for ev in (f.get("evidence") or [])] if f else [_out("(no passwords found)")])
        st[2] = [_cmd(f"# sign in as {(f['affected_objects'][0] if f else '?')} with that password"),
                 _sim("logon succeeded (if the password is still current)" if f else "not possible here")]
    elif tid == "shadow_credentials":
        t = (r["targets"] or ["? -> ?"])[0].split(" \u2192 ")
        st[1] = [_cmd(f"# as {t[0]}: add a key credential of our own to {t[-1]}"),
                 _sim(f"msDS-KeyCredentialLink on {t[-1]} += key {MASK[:6]}" if exposed else "access denied")]
        st[2] = [_cmd(f"# log on as {t[-1]} with that key (PKINIT)"),
                 _sim(f"TGT for {t[-1]} obtained; NT hash {MASK}{MASK[:8]}" if exposed else "not possible here")]
    elif tid == "golden_ticket":
        st[1] = [_cmd("# reach Domain Admin through any route above"),
                 _out(", ".join(r["targets"][:5]) or "(no route found)")]
        st[2] = [_cmd(f"# replicate the krbtgt secret from {c.dc}"),
                 _sim(f"krbtgt NT hash {MASK}{MASK[:8]}" if exposed else "not possible here")]
        st[3] = [_cmd("# forge a ticket for any account, valid until krbtgt is rotated twice"),
                 _sim(f"ticket for Administrator@{d}, lifetime 10 years" if exposed else "not possible here")]
    return [{"stage": k, "lines": v} for k, v in sorted(st.items())]


# ══ Additional techniques ═══════════════════════════════════════════════════

LAPS_NOTE = "LAPS attribute GUIDs differ per forest: look them up with Get-ADObject in the schema and put them in the rule."


def _no_dir(c: Ctx) -> bool:
    return not c.users and not c.groups


def _group_members(c: Ctx, name: str) -> Optional[List[str]]:
    g = next((g for g in c.groups if _name(g).lower() == name), None)
    return None if g is None else [str(m).split(",")[0].split("=", 1)[-1] for m in g.get("members") or []]


def _targeted_kerberoast(c: Ctx):
    hits = sorted({f"{c.sam(u)} → {c.sam(v)}" for u, v, _d in c.edges("WriteSPN", "GenericWrite", "GenericAll")
                   if not c.builtin(u) and c.node(v).get("object_type") == "User" and not c.node(u).get("is_admin")})
    if hits:
        res = _result(EXPOSED, "These principals can add a service principal name to another user and Kerberoast it.", hits, [])
    elif not c.acls_collected:
        res = _result(UNKNOWN, "Permissions were not collected in this scan.", [], [])
    else:
        res = _result(NOT_EXPOSED, "Nobody outside the admin groups can write service principal names on users.", [], [])
    victim = hits[0].split(" → ")[-1] if hits else "TSTARK"
    res["telemetry"] = [
        _ev(1, "4738", "Security", "A user account was changed",
            {"SubjectUserName": hits[0].split(" → ")[0] if hits else c.ordinary_user, "TargetUserName": victim,
             "ServicePrincipalNames": f"fake/{victim.lower()}.{c.domain.lower()}"}, "Audit User Account Management (Success)"),
        _ev(2, "4769", "Security", "A Kerberos service ticket was requested",
            {"ServiceName": victim, "TicketEncryptionType": "0x17 (RC4-HMAC)", "IpAddress": f"::ffff:<{c.workstation}>"},
            "Audit Kerberos Service Ticket Operations (Success)"),
    ]
    res["sigma"] = """title: Service principal name added to a user account
logsource: {product: windows, service: security}
detection:
  selection:
    EventID: 5136
    AttributeLDAPDisplayName: 'servicePrincipalName'
    ObjectClass: 'user'
  condition: selection
level: high
tags: [attack.credential_access, attack.t1558.003]"""
    return res


def _laps_read(c: Ctx):
    readers = sorted({f"{c.sam(u)} → {c.sam(v)}" for u, v, _d in c.edges("ReadLAPSPassword") if not c.builtin(u)})
    if readers:
        res = _result(EXPOSED, "These principals can read local administrator passwords managed by LAPS.", readers,
                      c.findings_of("laps_password_readers"))
    elif not c.acls_collected:
        res = _result(UNKNOWN, "Permissions were not collected in this scan.", [], [])
    else:
        res = _result(NOT_EXPOSED, "Only the admin groups can read LAPS passwords"
                      + (" (and LAPS is not deployed on every computer - see pass-the-hash)." if c.findings_of("laps_missing") else "."), [], [])
    host = readers[0].split(" → ")[-1] if readers else c.workstation
    res["telemetry"] = [
        _ev(1, "4662", "Security", "An operation was performed on an object",
            {"SubjectUserName": readers[0].split(" → ")[0] if readers else c.ordinary_user, "ObjectType": "computer",
             "ObjectName": host, "Properties": "{<ms-Mcs-AdmPwd / msLAPS-Password schema GUID>}", "AccessMask": "0x10 (Read Property)"},
            "Audit Directory Service Access + a SACL auditing reads of the LAPS attribute on computer OUs"),
    ]
    res["sigma"] = """title: LAPS password read by an unexpected account
logsource: {product: windows, service: security}
detection:
  selection:
    EventID: 4662
    Properties|contains: '<LAPS attribute schemaIDGUID>'   # """ + LAPS_NOTE + """
  filter_expected:
    SubjectUserName: ['<your LAPS admin group members>']
  condition: selection and not filter_expected
level: high
tags: [attack.credential_access, attack.t1552]"""
    return res


def _gmsa_read(c: Ctx):
    readers = sorted({f"{c.sam(u)} → {c.sam(v)}" for u, v, _d in c.edges("ReadGMSAPassword") if not c.builtin(u)})
    if readers:
        res = _result(EXPOSED, "These principals can retrieve managed service account passwords.", readers, [])
    elif not c.acls_collected:
        res = _result(UNKNOWN, "gMSA password readers were not collected in this scan.", [], [])
    else:
        res = _result(NOT_EXPOSED, "No unexpected principal can read a gMSA password.", [], [])
    res["telemetry"] = [
        _ev(1, "4662", "Security", "An operation was performed on an object",
            {"SubjectUserName": readers[0].split(" → ")[0] if readers else c.ordinary_user, "ObjectType": "msDS-GroupManagedServiceAccount",
             "Properties": "{e362ed86-b728-0842-b27d-2dea7a9df218} msDS-ManagedPassword", "AccessMask": "0x10 (Read Property)"},
            "Audit Directory Service Access + SACL on the gMSA objects"),
    ]
    res["sigma"] = """title: gMSA password retrieved
logsource: {product: windows, service: security}
detection:
  selection:
    EventID: 4662
    Properties|contains: 'e362ed86-b728-0842-b27d-2dea7a9df218'
  filter_hosts:
    SubjectUserName|endswith: '$'   # the servers that run the service
  condition: selection and not filter_hosts
level: high
tags: [attack.credential_access, attack.t1555]"""
    return res


def _dnsadmins(c: Ctx):
    members = _group_members(c, "dnsadmins")
    if _no_dir(c):
        res = _result(UNKNOWN, "No group data in this scan.", [], [])
    elif members:
        res = _result(EXPOSED, "Members of DnsAdmins can make the DNS service on a DC load a DLL as SYSTEM.", members,
                      c.findings_of("dnsadmins_members"))
    else:
        res = _result(NOT_EXPOSED, "DnsAdmins is empty" if members is not None else "No DnsAdmins group (DNS not AD-integrated)", [], [])
    res["telemetry"] = [
        _ev(1, "541", "DNS Server (DC)", "The setting serverlevelplugindll was set",
            {"Setting": "ServerLevelPluginDll", "Value": "\\\\<attacker share>\\<file>.dll", "Computer": c.dc},
            "DNS Server audit log (Microsoft-Windows-DNSServer/Audit), on by default on 2016+"),
        _ev(2, "770", "DNS Server (DC)", "The DNS server loaded a plugin DLL",
            {"PluginDll": "\\\\<attacker share>\\<file>.dll", "Computer": c.dc}, "DNS Server operational log"),
    ]
    res["sigma"] = """title: DNS server plugin DLL configured
logsource: {product: windows, service: dns-server-audit}
detection:
  selection:
    EventID: 541
    Setting|contains: 'serverlevelplugindll'
  condition: selection
level: critical
tags: [attack.persistence, attack.privilege_escalation, attack.t1574]"""
    return res


def _operator_groups(c: Ctx):
    found = {g: _group_members(c, g) for g in ("account operators", "server operators", "backup operators", "print operators")}
    pop = {g: m for g, m in found.items() if m}
    if _no_dir(c):
        res = _result(UNKNOWN, "No group data in this scan.", [], [])
    elif pop:
        res = _result(EXPOSED, "Members of the built-in operator groups can take over domain controllers without being Domain Admins.",
                      [f"{g.title()}: {m}" for g, ms in pop.items() for m in ms], c.findings_of("operator_group_members"))
    else:
        res = _result(NOT_EXPOSED, "Account, Server, Backup and Print Operators are all empty.", [], [])
    grp, member = (next(iter(pop.items())) if pop else ("backup operators", ["<member>"]))
    res["telemetry"] = [
        _ev(1, "4624", "Security (DC)", "An account was successfully logged on",
            {"TargetUserName": member[0], "LogonType": "3", "Computer": c.dc}, "Audit Logon (Success)"),
        _ev(1, "4672", "Security (DC)", "Special privileges assigned to new logon",
            {"SubjectUserName": member[0], "PrivilegeList": "SeBackupPrivilege, SeRestorePrivilege" if "backup" in grp
             else "SeLoadDriverPrivilege / service control"}, "Audit Special Logon (Success)"),
        _ev(2, "4697", "Security (DC)", "A service was installed in the system",
            {"SubjectUserName": member[0], "ServiceFileName": "<changed binary path>"}, "Audit Security System Extension (Success)"),
    ]
    res["sigma"] = """title: Operator group member signs in to a domain controller
logsource: {product: windows, service: security}
detection:
  selection:
    EventID: 4672
    PrivilegeList|contains: ['SeBackupPrivilege', 'SeRestorePrivilege', 'SeLoadDriverPrivilege']
  filter_system:
    SubjectUserName|endswith: '$'
  condition: selection and not filter_system   # limit to DCs in your SIEM
level: high
tags: [attack.privilege_escalation, attack.t1078.002]"""
    return res


def _silver_ticket(c: Ctx):
    spn = [u for u in c.users if _enabled(u) and _a(u).get("has_spn") and _name(u).upper() != "KRBTGT"]
    leaked = [x for f in c.findings_of("password_in_description") for x in f.get("affected_objects") or []]
    if spn:
        res = _result(EXPOSED, "Once a service account's password is cracked or leaked, tickets for its services can be forged without the DC.",
                      sorted({_name(u) for u in spn} | set(leaked)), c.findings_of("password_in_description"))
    elif _no_dir(c):
        res = _result(UNKNOWN, "No account data in this scan.", [], [])
    else:
        res = _result(NOT_EXPOSED, "No user service accounts whose password could be cracked offline.", [], [])
    svc = _name(spn[0]) if spn else "SVC_SQL"
    res["telemetry"] = [
        _ev(2, "4624", "Security (service host)", "An account was successfully logged on",
            {"TargetUserName": "Administrator", "LogonType": "3", "AuthenticationPackageName": "Kerberos",
             "Note": f"to a service run by {svc}, with NO matching 4769 on any DC"}, "Audit Logon (Success) on the service host"),
    ]
    res["sigma"] = """title: Possible silver ticket - Kerberos logon without a DC-issued service ticket
logsource: {product: windows, service: security}
detection:
  logon:
    EventID: 4624
    AuthenticationPackageName: 'Kerberos'
    LogonType: 3
  condition: logon   # correlate: no 4769 for this account and service on any DC in the ticket lifetime
level: medium
tags: [attack.credential_access, attack.t1558.002]"""
    return res


def _pass_the_hash(c: Ctx):
    f = c.findings_of("laps_missing")
    if f:
        res = _result(EXPOSED, "Computers without LAPS usually share one local Administrator password, so one stolen hash opens all of them.",
                      f[0].get("affected_objects") or [], f)
    elif any((_a(x).get("laps_checked")) for x in c.computers):
        res = _result(NOT_EXPOSED, "Every non-DC computer has a LAPS-managed local Administrator password.", [], [])
    else:
        res = _result(UNKNOWN, "LAPS coverage could not be read in this scan.", [], [])
    res["telemetry"] = [
        _ev(2, "4624", "Security (other hosts)", "An account was successfully logged on",
            {"TargetUserName": "Administrator", "TargetDomainName": "<host name - a local account>", "LogonType": "3",
             "AuthenticationPackageName": "NTLM", "WorkstationName": c.workstation}, "Audit Logon (Success)"),
        _ev(2, "4776", "Security (other hosts)", "The computer attempted to validate the credentials for an account",
            {"TargetUserName": "Administrator", "Workstation": c.workstation, "Status": "0x0"}, "Audit Credential Validation"),
    ]
    res["sigma"] = """title: Local Administrator network logon over NTLM (pass-the-hash pattern)
logsource: {product: windows, service: security}
detection:
  selection:
    EventID: 4624
    LogonType: 3
    AuthenticationPackageName: 'NTLM'
    TargetUserName: 'Administrator'
  filter_domain:
    TargetDomainName: '""" + c.netbios + """'
  condition: selection and not filter_domain
level: high
tags: [attack.lateral_movement, attack.t1550.002]"""
    return res


def _trust_abuse(c: Ctx):
    tp = [p for p in c.paths if p.get("path_type") == "trust_sid_history"]
    trusts = c.s.get("trusts") or []
    if tp:
        res = _result(EXPOSED, "A trusted domain's admins can forge membership of this domain's admin groups (no SID filtering).",
                      [p["chain"] for p in tp], c.findings_of("trust_no_sid_filtering"))
    elif trusts:
        res = _result(NOT_EXPOSED, f"{len(trusts)} trust(s) found; SID filtering blocks injected SIDs or their accounts cannot sign in here.",
                      [t.get("trust_partner") or t.get("name", "?") for t in trusts], c.findings_of("trust_bidirectional"))
    else:
        res = _result(NOT_EXPOSED, "This domain has no trusts.", [], [])
    partner = (tp[0]["source"] if tp else "PARTNER.COM")
    res["telemetry"] = [
        _ev(1, "4769", "Security", "A Kerberos service ticket was requested",
            {"TargetUserName": f"<account>@{partner}", "ServiceName": f"krbtgt/{c.domain}", "Note": "inter-realm referral from the trusted domain"},
            "Audit Kerberos Service Ticket Operations (Success)"),
        _ev(1, "4675", "Security", "SIDs were filtered",
            {"TargetAccount": f"<account>@{partner}", "FilteredSIDs": f"S-1-5-21-…-519 (Enterprise Admins)",
             "Note": "appears only when filtering WORKS - its absence on a trust without filtering is the problem"},
            "Audit Kerberos Service Ticket Operations"),
    ]
    res["sigma"] = """title: SIDs filtered on a trust (attempted SID history injection)
logsource: {product: windows, service: security}
detection:
  selection:
    EventID: 4675
  condition: selection
level: high
tags: [attack.privilege_escalation, attack.t1134.005]"""
    return res


def _entra_connect(c: Ctx):
    f = c.findings_of("entra_connect_accounts")
    if f:
        res = _result(EXPOSED, "Whoever controls the Entra Connect server holds an account that can replicate every password hash.",
                      f[0].get("affected_objects") or [], f)
    elif _no_dir(c):
        res = _result(UNKNOWN, "No account data in this scan.", [], [])
    else:
        res = _result(NOT_EXPOSED, "No Entra (Azure AD) Connect sync account found.", [], [])
    acct = (f[0]["affected_objects"][0] if f else "MSOL_0123456789ab")
    res["telemetry"] = [
        _ev(2, "4662", "Security (DC)", "An operation was performed on an object",
            {"SubjectUserName": acct, "Properties": "{1131f6ad-9c07-11d1-f79f-00c04fc2dcd2} DS-Replication-Get-Changes-All",
             "Source": "<a host that is NOT the Entra Connect server>"}, "Audit Directory Service Access (Success)"),
        _ev(1, "4624", "Security (DC)", "An account was successfully logged on",
            {"TargetUserName": acct, "LogonType": "3", "WorkstationName": c.workstation}, "Audit Logon (Success)"),
    ]
    res["sigma"] = """title: Entra Connect sync account used outside the sync server
logsource: {product: windows, service: security}
detection:
  selection:
    EventID: 4624
    TargetUserName|startswith: ['MSOL_', 'AAD_']
  filter_sync_server:
    IpAddress: '<Entra Connect server IP>'
  condition: selection and not filter_sync_server
level: critical
tags: [attack.credential_access, attack.t1003.006]"""
    return res


def _anon_enum(c: Ctx):
    f = c.findings_of("pre2000_compatible_access")
    if f and f[0].get("severity") == "High":
        res = _result(EXPOSED, "Anonymous or Everyone membership in Pre-Windows 2000 Compatible Access lets unauthenticated sessions list the directory.",
                      f[0].get("affected_objects") or [], f)
    elif _no_dir(c):
        res = _result(UNKNOWN, "No group data in this scan.", [], [])
    else:
        res = _result(NOT_EXPOSED, "Anonymous sessions cannot enumerate users and groups"
                      + (" (Authenticated Users are in the legacy group: every account can still read broadly)." if f else "."), [], f)
    res["telemetry"] = [
        _ev(1, "4624", "Security (DC)", "An account was successfully logged on",
            {"TargetUserName": "ANONYMOUS LOGON", "LogonType": "3", "AuthenticationPackageName": "NTLM",
             "IpAddress": "<outside the domain>"}, "Audit Logon (Success)"),
    ]
    res["sigma"] = """title: Anonymous logon to a domain controller
logsource: {product: windows, service: security}
detection:
  selection:
    EventID: 4624
    TargetUserName: 'ANONYMOUS LOGON'
    LogonType: 3
  condition: selection   # restrict to DCs in your SIEM
level: medium
tags: [attack.discovery, attack.t1087.002]"""
    return res


# ── consoles for the additional techniques ──

def _con_targeted(c: Ctx, r):
    t = (r["targets"] or ["? → TSTARK"])[0].split(" → ")
    ok = r["verdict"] == EXPOSED
    return {1: [_cmd(f"# as {t[0]}: add a service principal name to {t[-1]}"),
                _sim(f"servicePrincipalName on {t[-1]} = fake/{t[-1].lower()}" if ok else "access denied")],
            2: [_cmd(f"# request its service ticket (RC4), then remove the SPN again"),
                _out(f"$krb5tgs$23$*{t[-1]}${c.domain}$fake/{t[-1].lower()}*${MASK}..." if ok else "(nothing)"),
                _sim(f"{t[-1]}: password recovered -> {MASK} (only if weak)" if ok else "not possible here")]}


def _con_laps(c: Ctx, r):
    t = (r["targets"] or ["? → ?"])[0].split(" → ")
    ok = r["verdict"] == EXPOSED
    return {1: [_cmd(f"# as {t[0]}: read the managed local Administrator password of {t[-1]}"),
                _out(f"{t[-1]}  ms-Mcs-AdmPwd / msLAPS-Password = {MASK}" if ok else "access denied")],
            2: [_cmd(f"# sign in to {t[-1]} as its local Administrator"), _sim("logon succeeded" if ok else "not possible here")]}


def _con_gmsa(c: Ctx, r):
    t = (r["targets"] or ["? → ?"])[0].split(" → ")
    ok = r["verdict"] == EXPOSED
    return {1: [_cmd(f"# as {t[0]}: read msDS-ManagedPassword of {t[-1]}"),
                _out(f"{t[-1]}  NT hash derived from the blob: {MASK}{MASK[:8]}" if ok else "access denied")],
            2: [_cmd(f"# use it to act as {t[-1]}"), _sim("authenticated as the gMSA" if ok else "not possible here")]}


def _con_dns(c: Ctx, r):
    m = (r["targets"] or ["<member>"])[0]
    ok = r["verdict"] == EXPOSED
    return {1: [_cmd(f"# as {m} (DnsAdmins): point the DNS service on {c.dc} at a plugin DLL"),
                _sim("ServerLevelPluginDll set" if ok else "access denied")],
            2: [_cmd(f"# restart the DNS service on {c.dc}"), _sim(f"DLL loaded inside dns.exe as SYSTEM on {c.dc}" if ok else "not possible here")]}


def _con_ops(c: Ctx, r):
    who = (r["targets"] or ["<group>: <member>"])[0]
    ok = r["verdict"] == EXPOSED
    return {1: [_cmd(f"# as {who.split(': ')[-1]}: sign in to {c.dc} with the group's built-in rights"),
                _sim("logon allowed (operators may log on to DCs by default)" if ok else "not possible here")],
            2: [_cmd("# use the group's privilege: back up the directory database, or change a service on the DC"),
                _sim(f"copy of NTDS.dit and SYSTEM hive taken -> all hashes {MASK}" if ok and "Backup" in who
                     else ("service binary path changed -> runs as SYSTEM" if ok else "not possible here"))]}


def _con_silver(c: Ctx, r):
    svc = next((t for t in r["targets"]), "SVC_SQL")
    ok = r["verdict"] == EXPOSED
    return {1: [_cmd(f"# obtain the password/hash of {svc} (Kerberoasting or a leaked description)"),
                _sim(f"{svc} NT hash {MASK}{MASK[:8]}" if ok else "not possible here")],
            2: [_cmd(f"# forge a service ticket for {svc}'s service in the name of Administrator, offline"),
                _sim(f"ticket accepted by the service run by {svc}; no DC was contacted" if ok else "not possible here")]}


def _con_pth(c: Ctx, r):
    hosts = r["targets"][:4]
    ok = r["verdict"] == EXPOSED
    return {1: [_cmd(f"# take the local Administrator hash from {hosts[0] if hosts else c.workstation}"),
                _sim(f"Administrator:500:{MASK}{MASK[:8]}" if ok else "not possible here")],
            2: [_cmd("# try that hash against every other computer without LAPS")] + (
                [_sim(f"{h}: logon succeeded (same password)") for h in hosts] if ok else [_out("not possible here")])}


def _con_trust(c: Ctx, r):
    ok = r["verdict"] == EXPOSED
    partner = (r["targets"] or ["PARTNER.COM"])[0].split(" ")[0]
    return {1: [_cmd(f"# from a compromised {partner}: forge a ticket whose SID history holds {c.domain}'s Enterprise Admins SID"),
                _sim("ticket created" if ok else "SID filtering removes the extra SIDs")],
            2: [_cmd(f"# use it against {c.dc}"), _sim(f"admin access to {c.domain}" if ok else "not possible here")]}


def _con_entra(c: Ctx, r):
    acct = (r["targets"] or ["MSOL_…"])[0]
    ok = r["verdict"] == EXPOSED
    return {1: [_cmd("# gain admin on the Entra Connect server and read the sync account's stored credentials"),
                _sim(f"{acct} password -> {MASK}" if ok else "not possible here")],
            2: [_cmd(f"# as {acct}: replicate secrets from {c.dc}"),
                _sim(f"{c.netbios}\\krbtgt:502:aad3b435b51404eeaad3b435b51404ee:{MASK}{MASK[:8]}:::" if ok else "not possible here")]}


def _con_anon(c: Ctx, r):
    ok = r["verdict"] == EXPOSED
    return {1: [_cmd(f"# without any account: open a null session to {c.dc} and list users and groups")] + (
        [_out(f"{len(c.users)} users, {len(c.groups)} groups: " + ", ".join(_name(u) for u in c.users[:6]))] if ok
        else [_out("access denied")])}


TECHNIQUES += [
    ("targeted_kerberoasting", "Targeted Kerberoasting", "Credential Access", ["T1558.003"],
     "Write access to another user lets an attacker give it a service principal name, request its ticket and crack the password.",
     [("Give the victim an SPN", "The attacker adds a made-up service principal name to an account they can write to.", "A crackable target of their choice"),
      ("Request and crack its ticket", "As in Kerberoasting, the ticket is cracked offline; the SPN is removed to hide the change.", "The victim's password")],
     ["Remove GenericWrite / write-SPN rights on users from non-admin principals.", "Alert on servicePrincipalName changes to user accounts."],
     _targeted_kerberoast),
    ("laps_read", "LAPS password read", "Credential Access", ["T1552"],
     "Accounts allowed to read LAPS passwords become local administrator of those computers.",
     [("Read the managed password", "An ordinary LDAP read of the LAPS attribute.", "The local Administrator password"),
      ("Sign in as local admin", "The password works on that computer.", "Full control of the host")],
     ["Limit LAPS password readers to a small, named group per tier.", "Audit reads of the LAPS attributes."], _laps_read),
    ("gmsa_read", "gMSA password read", "Credential Access", ["T1555"],
     "Principals allowed to retrieve a group managed service account's password can act as that service account.",
     [("Read msDS-ManagedPassword", "Allowed principals can ask the DC for the current password.", "The gMSA's credentials"),
      ("Act as the service account", "Everything the gMSA can do is now available.", "The gMSA's rights")],
     ["Allow only the servers that run the service to retrieve the password (PrincipalsAllowedToRetrieveManagedPassword)."], _gmsa_read),
    ("dnsadmins", "DnsAdmins DLL load", "Privilege Escalation", ["T1574"],
     "Members of DnsAdmins can make the DNS service on a domain controller load a DLL of their choice, which runs as SYSTEM.",
     [("Configure a plugin DLL", "The DNS server setting ServerLevelPluginDll is pointed at an attacker-controlled file.", "Code waiting to run on a DC"),
      ("Restart DNS", "When the service restarts, the DLL runs inside dns.exe as SYSTEM.", "SYSTEM on a domain controller")],
     ["Empty DnsAdmins; manage DNS through delegated zone permissions instead.", "Alert on DNS server events 541 and 770."], _dnsadmins),
    ("operator_groups", "Built-in operator group abuse", "Privilege Escalation", ["T1078.002", "T1003.003"],
     "Account, Server, Backup and Print Operators may log on to DCs and hold privileges that lead to domain control.",
     [("Sign in to a DC", "Operator groups have that right by default.", "A session on a domain controller"),
      ("Use the group's privilege", "Backup Operators copy the directory database; Server Operators change a service to run their code.", "Every password hash, or SYSTEM on the DC")],
     ["Remove all members from the operator groups.", "Treat any remaining member as Tier 0."], _operator_groups),
    ("silver_ticket", "Silver ticket", "Credential Access", ["T1558.002"],
     "With a service account's password hash, an attacker forges service tickets for its services without involving a DC.",
     [("Get the service account's hash", "By Kerberoasting it or finding its password elsewhere.", "The key that protects its tickets"),
      ("Forge a ticket offline", "A ticket for any user, including Administrator, is built without asking a DC.", "Admin access to that service, invisible to the DCs")],
     ["Use gMSAs or 25+ character random passwords for service accounts.", "Enable PAC validation where possible and rotate service passwords."], _silver_ticket),
    ("pass_the_hash", "Pass-the-hash with a shared local admin", "Lateral Movement", ["T1550.002"],
     "Without LAPS, computers often share one local Administrator password; its hash from one machine opens all the others.",
     [("Take the local admin hash", "From any one compromised computer.", "A reusable credential"),
      ("Reuse it everywhere", "The same hash logs on to every computer with the same password.", "Admin on many computers at once")],
     ["Deploy Windows LAPS to every computer.", "Block network logon for local accounts (deny 'Access this computer from the network' for Local account)."],
     _pass_the_hash),
    ("trust_abuse", "Trust SID-history abuse", "Privilege Escalation", ["T1134.005", "T1482"],
     "Without SID filtering, a compromised trusted domain can forge tickets that make its accounts admins in this domain.",
     [("Control the trusted domain", "Through any compromise of that domain.", "Its krbtgt or trust key"),
      ("Forge a ticket with extra SIDs", "The ticket claims membership of this domain's Enterprise or Domain Admins.", "Admin rights here")],
     ["Enable SID filtering (quarantine) on external trusts; keep SID history disabled on forest trusts.", "Remove trusts that are no longer needed."],
     _trust_abuse),
    ("entra_connect", "Entra Connect sync account abuse", "Credential Access", ["T1003.006"],
     "The Entra (Azure AD) Connect sync account can replicate password hashes; its credentials live on the sync server.",
     [("Compromise the sync server", "Any admin on the Entra Connect server can read the stored credentials.", "The sync account's password"),
      ("Replicate secrets", "The sync account performs a DCSync.", "Every password hash")],
     ["Protect the Entra Connect server like a domain controller (Tier 0).", "Alert when the sync account signs in from anywhere else."],
     _entra_connect),
    ("anonymous_enum", "Anonymous directory enumeration", "Discovery", ["T1087.002"],
     "Legacy settings let unauthenticated sessions list users and groups, giving an outsider the target list for spraying.",
     [("List the directory without an account", "A null session to a DC returns users and groups.", "Every account name and group")],
     ["Remove Anonymous Logon and Everyone from Pre-Windows 2000 Compatible Access.", "Keep anonymous LDAP and null sessions disabled."],
     _anon_enum),
]

EXTRA_CONSOLE.update({
    "targeted_kerberoasting": _con_targeted, "laps_read": _con_laps, "gmsa_read": _con_gmsa, "dnsadmins": _con_dns,
    "operator_groups": _con_ops, "silver_ticket": _con_silver, "pass_the_hash": _con_pth, "trust_abuse": _con_trust,
    "entra_connect": _con_entra, "anonymous_enum": _con_anon,
})
