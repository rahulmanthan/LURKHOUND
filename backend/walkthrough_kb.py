"""
Walkthrough Knowledge Base
==========================
Curated, *conceptual* descriptions of each step an attack path can contain.

Design rules
------------
* Defensive framing: every entry explains WHAT is abused, WHY it works, what a
  defender would SEE in the logs and how to FIX it. No tool names, no commands.
* Data only (no logic) so it can be reviewed and extended like documentation.
* Difficulty / noise values are documented HEURISTICS (1 = easiest / quietest,
  5 = hardest / loudest). They drive the exploit-cost ranking of attack paths.
* Event IDs assume the relevant Advanced Audit Policy categories are enabled
  (Account Management, DS Access, Kerberos Service Ticket Operations,
  Logon/Logoff, Detailed File Share). `visibility` says how reliably a step
  shows up under a typical, reasonably-configured audit policy.

Placeholders usable in text fields: {src} {tgt} {edge} {src_type} {tgt_type}
"""
from typing import Dict, List, Any

DIFFICULTY_LABELS = {1: "Trivial", 2: "Easy", 3: "Moderate", 4: "Hard", 5: "Very hard"}
NOISE_LABELS = {1: "Silent", 2: "Quiet", 3: "Moderate", 4: "Loud", 5: "Very loud"}

# Per-edge abuse cost used for weighted shortest-path search and path ranking.
# Lower = easier for an attacker. Mirrors the `difficulty` of EDGE_STEPS below.
EDGE_ABUSE_COST: Dict[str, int] = {
    "MemberOf": 1,
    "AdminTo": 2,
    "GenericAll": 2,
    "ForceChangePassword": 2,
    "GenericWrite": 3,
    "HasPermission": 3,
    "WriteDACL": 3,
    "WriteOwner": 4,
    "StaleCredential": 3,
}
DEFAULT_EDGE_COST = 3


def _ev(event_id: str, name: str, source: str = "Security") -> Dict[str, str]:
    return {"id": event_id, "name": name, "source": source}


def _sigma(title: str, description: str, detection: Dict[str, Any],
           level: str = "high", tags: List[str] = None,
           service: str = "security") -> Dict[str, Any]:
    return {
        "title": title,
        "description": description,
        "logsource": {"product": "windows", "service": service},
        "detection": detection,
        "level": level,
        "tags": tags or [],
        "falsepositives": ["Legitimate administration - validate against change records"],
    }


# ── Edge step templates ──────────────────────────────────────────────────────
EDGE_STEPS: Dict[str, Dict[str, Any]] = {
    "MemberOf": {
        "title": "Inherit rights through group membership",
        "tactic": "Privilege Escalation",
        "summary": ("{src} is a member of {tgt}, so it inherits every right granted to {tgt}. "
                    "No exploit is needed - the access already exists."),
        "gains": "All permissions and rights granted to {tgt}, including anything nested above it.",
        "why": ("Windows builds an access token from the union of all group memberships, and nested "
                "groups are flattened. Indirect membership is exactly as powerful as direct membership."),
        "prereqs": ["Control of the {src} account or a session running as it"],
        "difficulty": 1, "noise": 1, "visibility": "low",
        "events": [
            _ev("4728", "Member added to security-enabled global group (only when membership changes)"),
            _ev("4732", "Member added to security-enabled local group (only when membership changes)"),
            _ev("4756", "Member added to security-enabled universal group (only when membership changes)"),
        ],
        "detect_notes": ("Using an existing membership generates no event. Detection value comes from "
                         "alerting on changes to privileged groups and from regular membership reviews."),
        "fix": ("Remove {src} from {tgt} if it is not required, flatten nested privileged groups and "
                "review privileged membership on a schedule."),
        "mitre": ["T1078", "T1069.002"],
        "sigma": _sigma(
            "Member Added To Privileged Domain Group",
            "Detects additions to well-known privileged groups.",
            {"selection": {"EventID": [4728, 4732, 4756],
                           "TargetUserName|contains": ["Domain Admins", "Enterprise Admins",
                                                       "Schema Admins", "Administrators"]},
             "condition": "selection"},
            tags=["attack.privilege_escalation", "attack.t1098"]),
    },
    "AdminTo": {
        "title": "Gain administrative access to {tgt}",
        "tactic": "Lateral Movement",
        "summary": ("{src} holds local administrator rights on {tgt}, so it can administer that machine "
                    "remotely using standard Windows management channels."),
        "gains": ("Full control of {tgt}: run code as SYSTEM and reach credential material of any "
                  "account that has recently signed in to the host."),
        "why": ("Local administrators can interact with the host's security subsystem, so credentials of "
                "other users present on the machine may be exposed. Reused admin accounts turn one host "
                "into a stepping stone to the next."),
        "prereqs": ["Valid credentials or ticket for {src}", "Network path to {tgt} (SMB / RPC / WinRM)"],
        "difficulty": 2, "noise": 3, "visibility": "high",
        "events": [
            _ev("4624", "Network or remote-interactive logon on the target (logon type 3 / 10)"),
            _ev("4672", "Special privileges assigned to new logon"),
            _ev("5145", "Network share accessed (ADMIN$ / C$)"),
            _ev("7045", "New service installed", "System"),
        ],
        "detect_notes": ("Alert on administrator logons to hosts outside the account's normal tier, and on "
                         "ADMIN$ / C$ access from workstations."),
        "fix": ("Remove unnecessary local admin rights, deploy LAPS for unique local admin passwords, and "
                "enforce tiering so Tier 0 accounts never sign in to lower-tier machines."),
        "mitre": ["T1021.002", "T1078"],
        "sigma": _sigma(
            "Administrative Share Accessed Over The Network",
            "Detects access to ADMIN$ or C$ shares, a common marker of remote administration.",
            {"selection": {"EventID": 5145,
                           "ShareName|endswith": ["\\ADMIN$", "\\C$"]},
             "filter": {"SubjectUserName|endswith": "$"},
             "condition": "selection and not filter"},
            level="medium", tags=["attack.lateral_movement", "attack.t1021.002"]),
    },
    "GenericAll": {
        "title": "Take full control of {tgt}",
        "tactic": "Privilege Escalation",
        "summary": ("{src} has GenericAll over {tgt}, which grants every right on the object: changing its "
                    "attributes, resetting credentials and editing who else may access it."),
        "gains": ("Complete control of the {tgt_type} {tgt}: edit attributes, reset credentials (users), "
                  "change membership (groups) or configure delegation (computers)."),
        "why": ("GenericAll is the union of all object rights. It is commonly granted by accident through "
                "delegation wizards or inherited from a parent container."),
        "prereqs": ["Control of {src}", "LDAP access to a domain controller (normally open to any domain user)"],
        "difficulty": 2, "noise": 3, "visibility": "medium",
        "events": [
            _ev("5136", "Directory object modified (needs SACL auditing on the object)"),
            _ev("4738", "User account changed"),
            _ev("4724", "Password reset attempted"),
            _ev("4728", "Member added to global group"),
        ],
        "detect_notes": ("Directory-object changes are only logged when auditing is enabled on that object. "
                         "Turn on SACLs for Tier 0 objects and privileged groups."),
        "fix": ("Remove GenericAll for {src} on {tgt} (or fix the inherited entry at the parent OU) and "
                "grant only the specific rights that are actually required."),
        "mitre": ["T1098"],
        "sigma": _sigma(
            "Sensitive Attribute Changed On Directory Object",
            "Detects modification of attributes frequently abused after gaining object control.",
            {"selection": {"EventID": 5136,
                           "AttributeLDAPDisplayName": ["servicePrincipalName", "scriptPath",
                                                        "msDS-KeyCredentialLink", "member"]},
             "condition": "selection"},
            tags=["attack.persistence", "attack.t1098"]),
    },
    "GenericWrite": {
        "title": "Modify attributes on {tgt}",
        "tactic": "Privilege Escalation",
        "summary": "{src} can write most non-protected attributes of {tgt}.",
        "gains": ("Ability to alter attributes that influence authentication or execution, such as service "
                  "principal names, logon scripts or alternative credential attributes."),
        "why": ("Writable attributes can make an account roastable, attach a script to its logon or add an "
                "extra credential, none of which requires knowing the current password."),
        "prereqs": ["Control of {src}", "LDAP access to a domain controller"],
        "difficulty": 3, "noise": 3, "visibility": "medium",
        "events": [
            _ev("5136", "Directory object modified (servicePrincipalName, scriptPath, msDS-KeyCredentialLink)"),
            _ev("4738", "User account changed"),
        ],
        "detect_notes": "Watch writes to authentication-related attributes on privileged accounts.",
        "fix": ("Remove GenericWrite for {src} on {tgt}; if delegation is needed, grant property-specific "
                "rights instead of a blanket write."),
        "mitre": ["T1098"],
        "sigma": None,
    },
    "WriteDACL": {
        "title": "Rewrite the access list of {tgt}",
        "tactic": "Privilege Escalation",
        "summary": ("{src} may modify the DACL of {tgt}, so it can grant itself (or anyone) any permission "
                    "over that object."),
        "gains": ("A two-stage gain: first edit the DACL to grant new rights, then use them - effectively "
                  "equivalent to full control of {tgt}."),
        "why": ("Control of the DACL is control of every permission on the object. WriteDACL is full control "
                "that simply has not been exercised yet."),
        "prereqs": ["Control of {src}", "LDAP access to a domain controller"],
        "difficulty": 3, "noise": 4, "visibility": "medium",
        "events": [
            _ev("5136", "Directory object modified (nTSecurityDescriptor)"),
            _ev("4662", "Operation performed on an object (WRITE_DAC; needs SACL)"),
        ],
        "detect_notes": "Enable SACL auditing for DACL writes on Tier 0 objects, AdminSDHolder and the domain root.",
        "fix": ("Remove WriteDACL for {src} on {tgt}. Audit ACLs on privileged objects and AdminSDHolder and "
                "enable auditing for permission changes."),
        "mitre": ["T1222.001"],
        "sigma": _sigma(
            "Directory Object Security Descriptor Modified",
            "Detects DACL changes on directory objects.",
            {"selection": {"EventID": 5136, "AttributeLDAPDisplayName": "nTSecurityDescriptor"},
             "condition": "selection"},
            tags=["attack.defense_evasion", "attack.t1222.001"]),
    },
    "WriteOwner": {
        "title": "Take ownership of {tgt}",
        "tactic": "Privilege Escalation",
        "summary": ("{src} can set the owner of {tgt}. Owners can always edit the DACL, so ownership leads to "
                    "full control in two further steps."),
        "gains": "Ownership of {tgt}, followed by the ability to rewrite its permissions.",
        "why": ("Ownership implicitly grants the right to change the DACL, so WriteOwner is a slower route to "
                "the same outcome as WriteDACL."),
        "prereqs": ["Control of {src}", "LDAP access to a domain controller"],
        "difficulty": 4, "noise": 4, "visibility": "medium",
        "events": [
            _ev("5136", "Directory object modified (owner in nTSecurityDescriptor)"),
            _ev("4662", "Operation performed on an object (WRITE_OWNER; needs SACL)"),
        ],
        "detect_notes": "Ownership changes on privileged objects should be rare; alert on every one.",
        "fix": "Remove WriteOwner for {src} on {tgt} and reset the object's owner to an administrative group.",
        "mitre": ["T1222.001"],
        "sigma": None,
    },
    "ForceChangePassword": {
        "title": "Reset the password of {tgt}",
        "tactic": "Privilege Escalation",
        "summary": "{src} can reset the password of {tgt} without knowing the current one.",
        "gains": "Control of the {tgt} account and everything it can access.",
        "why": ("The Reset Password right exists for helpdesk delegation. Granted over privileged accounts it "
                "becomes a direct takeover route."),
        "prereqs": ["Control of {src}", "Reach to a domain controller (LDAP / SAMR)"],
        "difficulty": 2, "noise": 4, "visibility": "high",
        "events": [
            _ev("4724", "An attempt was made to reset an account's password"),
            _ev("4738", "User account changed"),
        ],
        "detect_notes": "A reset of a privileged account by anyone other than the expected admin group is high-signal.",
        "fix": ("Remove the Reset Password right over privileged accounts and scope helpdesk delegation to "
                "standard users only."),
        "mitre": ["T1098"],
        "sigma": _sigma(
            "Password Reset On Privileged Account",
            "Detects password resets; tune with a privileged-account list.",
            {"selection": {"EventID": 4724}, "condition": "selection"},
            level="medium", tags=["attack.persistence", "attack.t1098"]),
    },
    "HasPermission": {
        "title": "Use delegated permission on {tgt}",
        "tactic": "Privilege Escalation",
        "summary": "{src} holds a delegated permission ({edge}) on {tgt}.",
        "gains": "Whatever the delegated permission allows on {tgt}.",
        "why": "Delegated permissions are cumulative and are rarely reviewed after they are granted.",
        "prereqs": ["Control of {src}"],
        "difficulty": 3, "noise": 3, "visibility": "medium",
        "events": [_ev("5136", "Directory object modified (needs SACL auditing)")],
        "detect_notes": "Review delegated permissions on privileged objects periodically.",
        "fix": "Remove the delegated permission for {src} on {tgt} if it is not required.",
        "mitre": ["T1098"],
        "sigma": None,
    },
    # Used when an edge points at a GPO.
    "GPOWrite": {
        "title": "Modify the Group Policy Object {tgt}",
        "tactic": "Defense Evasion",
        "summary": ("{src} holds {edge} on the GPO {tgt}, so it can change policy that applies to every "
                    "machine or user in the OUs the GPO is linked to."),
        "gains": "The ability to push configuration or code to all objects under the linked OUs.",
        "why": ("Group Policy is the domain's built-in distribution channel. Whoever can edit a GPO can "
                "reach every object it applies to without touching those objects directly."),
        "prereqs": ["Control of {src}", "Write access to the GPO object and its SYSVOL folder"],
        "difficulty": 2, "noise": 3, "visibility": "high",
        "events": [
            _ev("5136", "Directory object modified (groupPolicyContainer)"),
            _ev("5145", "Network share accessed (SYSVOL policy files written)"),
            _ev("4670", "Permissions on an object were changed"),
        ],
        "detect_notes": "Alert on GPO version-number changes and SYSVOL writes outside the change window.",
        "fix": ("Remove edit rights for {src} on {tgt}, restrict GPO editing to administrators and monitor "
                "GPO changes."),
        "mitre": ["T1484.001"],
        "sigma": _sigma(
            "Group Policy Object Modified",
            "Detects changes to Group Policy Container objects.",
            {"selection": {"EventID": 5136, "ObjectClass": "groupPolicyContainer"},
             "condition": "selection"},
            tags=["attack.defense_evasion", "attack.t1484.001"]),
    },
}


# ── Virtual / follow-up steps used by path-type playbooks ────────────────────
STAGE_STEPS: Dict[str, Dict[str, Any]] = {
    "kerberoast_entry": {
        "title": "Request and crack a service ticket for {src}",
        "tactic": "Credential Access",
        "summary": ("{src} has a service principal name (SPN), so any authenticated domain user can request a "
                    "service ticket for it and attempt to recover its password offline."),
        "gains": "The plaintext password of {src} if it is weak enough to crack - no lockout, no interaction.",
        "why": ("Kerberos service tickets are encrypted with a key derived from the service account's "
                "password, and the directory issues them to any authenticated user. Success depends entirely "
                "on password strength and the encryption type in use."),
        "prereqs": ["Any valid domain account", "Network access to a domain controller"],
        "difficulty": 4, "noise": 2, "visibility": "medium",
        "events": [_ev("4769", "Kerberos service ticket requested (look for RC4 encryption type 0x17 and bursts of requests)")],
        "detect_notes": ("Requests look like normal Kerberos traffic; detection relies on RC4 usage, request "
                         "volume per account, and honey-SPN accounts."),
        "fix": ("Remove SPNs from privileged accounts, migrate services to gMSA, enforce 25+ character "
                "passwords and require AES-only Kerberos."),
        "mitre": ["T1558.003"],
        "sigma": _sigma(
            "Suspicious Kerberos RC4 Service Ticket Request",
            "Detects RC4 service ticket requests for user-account SPNs (Kerberoasting indicator).",
            {"selection": {"EventID": 4769, "TicketEncryptionType": "0x17", "Status": "0x0"},
             "filter": {"ServiceName|endswith": "$"},
             "condition": "selection and not filter"},
            tags=["attack.credential_access", "attack.t1558.003"]),
        "fix_item": True,
    },
    "dc_takeover": {
        "title": "Control of the domain controller {tgt}",
        "tactic": "Impact",
        "summary": ("Administrative access to {tgt} means control of the directory database and the ability "
                    "to read or change any account in the domain."),
        "gains": "Domain-wide control: every account, secret and policy is reachable from here.",
        "why": ("Domain controllers hold the authoritative copy of all credentials. Anyone administering one "
                "effectively administers the whole domain."),
        "prereqs": ["Administrative rights on {tgt}"],
        "difficulty": 2, "noise": 4, "visibility": "high",
        "events": [
            _ev("4624", "Logon to the domain controller by a non-Tier-0 account"),
            _ev("4672", "Special privileges assigned to new logon"),
            _ev("7045", "New service installed on a domain controller", "System"),
        ],
        "detect_notes": "Any interactive or remote administrative logon to a DC outside the Tier 0 admin group is critical.",
        "fix": ("Limit who can administer domain controllers to a small Tier 0 group and use privileged "
                "access workstations."),
        "mitre": ["T1078.002"],
        "sigma": None,
    },
    "dcsync": {
        "title": "Replicate domain credential data",
        "tactic": "Credential Access",
        "summary": ("With administrative control of {tgt}, {src} can ask a domain controller to replicate "
                    "directory secrets, as another DC would."),
        "gains": ("Password hashes for every domain account, including the krbtgt account, which underpins "
                  "forged-ticket persistence."),
        "why": ("Directory replication is a legitimate protocol. Any account holding the replication rights - "
                "or able to grant them to itself - can request secret data exactly like a DC."),
        "prereqs": ["Replication rights on the domain, or administrative control of a DC"],
        "difficulty": 2, "noise": 4, "visibility": "high",
        "events": [
            _ev("4662", "Replication extended rights exercised (needs DS Access auditing)"),
            _ev("4624", "Logon that precedes replication requests"),
        ],
        "detect_notes": ("Replication requests from any account that is not a domain controller machine "
                         "account are almost always malicious."),
        "fix": ("Restrict replication rights to domain controllers, monitor non-DC replication requests, "
                "and rotate the krbtgt password twice after suspected exposure."),
        "mitre": ["T1003.006"],
        "sigma": _sigma(
            "Directory Replication By Non-DC Account (DCSync Indicator)",
            "Detects replication rights being exercised by accounts that are not domain controllers.",
            {"selection": {"EventID": 4662,
                           "Properties|contains": ["1131f6aa-9c07-11d1-f79f-00c04fc2dcd2",
                                                   "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2",
                                                   "89e95b76-444d-4c62-991a-0facbeda640c"]},
             "filter": {"SubjectUserName|endswith": "$"},
             "condition": "selection and not filter"},
            tags=["attack.credential_access", "attack.t1003.006"]),
    },
    "credential_pivot": {
        "title": "Harvest credentials on {tgt} and pivot",
        "tactic": "Credential Access",
        "summary": ("Admin rights on {tgt} expose credentials of other users who have signed in, which "
                    "enables the next hop."),
        "gains": "Credentials or tickets of any account recently active on {tgt}.",
        "why": ("Windows caches authentication material for signed-in users. A local administrator can "
                "reach that material, so a single compromised host often exposes higher-privilege accounts."),
        "prereqs": ["Administrative rights on {tgt}", "A privileged user has signed in recently"],
        "difficulty": 3, "noise": 3, "visibility": "medium",
        "events": [
            _ev("4624", "New logons from {tgt} to other hosts (type 3 / 9)"),
            _ev("4648", "Logon attempted using explicit credentials"),
            _ev("4688", "Process creation (command-line auditing)"),
        ],
        "detect_notes": "Look for one host authenticating to many peers within a short window.",
        "fix": ("Deploy LAPS, enforce tiering, enable Credential Guard and put privileged accounts in Protected Users."),
        "mitre": ["T1550.002", "T1078"],
        "sigma": None,
    },
    "acl_followup": {
        "title": "Use the new control to reach higher privilege",
        "tactic": "Privilege Escalation",
        "summary": ("Control of {tgt} is used to move closer to privileged access - for example by changing "
                    "membership, resetting credentials or configuring delegation, depending on what {tgt} is."),
        "gains": "A foothold on a more privileged object or account.",
        "why": "Directory object control composes: each object an attacker controls may hold rights over another.",
        "prereqs": ["Completed the previous step"],
        "difficulty": 2, "noise": 3, "visibility": "medium",
        "events": [_ev("5136", "Directory object modified"), _ev("4728", "Member added to global group")],
        "detect_notes": "Correlate several directory changes by the same account within a short window.",
        "fix": "Break the chain at its earliest permission edge - see the fix on the previous step.",
        "mitre": ["T1098"],
        "sigma": None,
    },
    "domain_admin": {
        "title": "Reach {tgt}",
        "tactic": "Impact",
        "summary": ("{tgt} sits at the top of the privilege hierarchy. Reaching it means control over every "
                    "domain-joined system and the directory itself."),
        "gains": "Full administrative control of the domain.",
        "why": "Membership of the top-tier groups is, by design, unrestricted administrative authority.",
        "prereqs": ["Completed the previous steps"],
        "difficulty": 1, "noise": 3, "visibility": "high",
        "events": [
            _ev("4728", "Member added to privileged global group"),
            _ev("4672", "Special privileges assigned to new logon"),
        ],
        "detect_notes": "Any new member of the top-tier groups should raise an immediate alert.",
        "fix": ("Reduce membership of {tgt} to the minimum, use just-in-time elevation and review nested "
                "groups regularly."),
        "mitre": ["T1078.002"],
        "sigma": None,
    },
    "gpo_impact": {
        "title": "Policy propagates to the linked OUs",
        "tactic": "Impact",
        "summary": ("At the next policy refresh every object under the linked OUs applies the modified "
                    "policy, giving the attacker configuration or code-execution reach across them."),
        "gains": "Control over many machines or users at once, without touching them individually.",
        "why": "Clients trust policy that arrives from the domain, so no extra exploit is needed.",
        "prereqs": ["Modified GPO linked to an OU with privileged objects"],
        "difficulty": 1, "noise": 3, "visibility": "medium",
        "events": [_ev("4688", "Unexpected process creation on affected hosts"),
                   _ev("7045", "New service or scheduled task from policy", "System")],
        "detect_notes": "Compare GPO contents against a known-good baseline and alert on drift.",
        "fix": "Unlink or lock down the GPO and restore it from a known-good backup.",
        "mitre": ["T1484.001"],
        "sigma": None,
    },
    # ── Unconstrained delegation ─────────────────────────────────────────────
    "unc_control": {
        "title": "Gain administrative control of {src}",
        "tactic": "Lateral Movement",
        "summary": ("{src} is trusted for unconstrained delegation. An attacker who obtains local "
                    "administrator rights on it can reach tickets that are cached on the host."),
        "gains": "Access to the host's ticket cache.",
        "why": ("Unconstrained delegation tells the domain to send a forwardable ticket-granting ticket "
                "to the service, where it sits in memory."),
        "prereqs": ["Local administrator rights on {src}"],
        "difficulty": 3, "noise": 3, "visibility": "medium",
        "events": [_ev("4624", "Administrative logon to {src}"), _ev("4672", "Special privileges assigned")],
        "detect_notes": "Treat delegation-enabled hosts as Tier 0 assets and alert on any non-Tier-0 admin logon.",
        "fix": ("Disable unconstrained delegation on {src}, or migrate to constrained / resource-based "
                "delegation and treat the host as Tier 0 until then."),
        "mitre": ["T1558"],
        "sigma": None,
        "fix_item": True,
    },
    "unc_capture": {
        "title": "Wait for - or induce - privileged authentication to {src}",
        "tactic": "Credential Access",
        "summary": ("Any account that authenticates to a service on {src} leaves a forwardable ticket "
                    "behind, including domain controllers and administrators that are induced to connect."),
        "gains": "Forwardable tickets for privileged accounts.",
        "why": "Delegation caches the caller's identity so the service can act for them anywhere in the domain.",
        "prereqs": ["Control of {src}", "A privileged account or system authenticates to {src}"],
        "difficulty": 3, "noise": 3, "visibility": "medium",
        "events": [_ev("4624", "Network logon to {src} by a domain controller machine account or admin"),
                   _ev("4769", "Service ticket requests that target {src}")],
        "detect_notes": "A DC machine account authenticating to a non-DC host is a strong indicator.",
        "fix": "Mark privileged accounts 'Account is sensitive and cannot be delegated' or add them to Protected Users.",
        "mitre": ["T1558"],
        "sigma": None,
    },
    "unc_impersonate": {
        "title": "Reuse a captured ticket to act as a privileged account",
        "tactic": "Impact",
        "summary": "A captured forwardable ticket proves identity to services across the domain until it expires.",
        "gains": "Impersonation of the captured account, up to Domain Admin if a DC or admin was captured.",
        "why": "Kerberos services accept a valid ticket without re-checking the password.",
        "prereqs": ["A captured ticket for a privileged account"],
        "difficulty": 2, "noise": 3, "visibility": "medium",
        "events": [_ev("4768", "Ticket-granting ticket requested"), _ev("4624", "Logon using a reused ticket from an unusual host")],
        "detect_notes": "Look for the same account authenticating from two hosts at once.",
        "fix": "Remove unconstrained delegation and enforce shorter ticket lifetimes for privileged accounts.",
        "mitre": ["T1550.003"],
        "sigma": None,
    },
    # ── Constrained delegation ───────────────────────────────────────────────
    "con_control": {
        "title": "Gain control of {src}",
        "tactic": "Lateral Movement",
        "summary": ("{src} is configured for constrained delegation, so control of it (or of its service "
                    "account) allows it to act on behalf of other users to the listed services."),
        "gains": "The delegation rights of {src}.",
        "why": "Delegation rights belong to the account, so whoever controls the account inherits them.",
        "prereqs": ["Administrative rights on {src} or control of its service account"],
        "difficulty": 3, "noise": 3, "visibility": "medium",
        "events": [_ev("4624", "Administrative logon to {src}"), _ev("4742", "Computer account changed")],
        "detect_notes": "Alert on changes to msDS-AllowedToDelegateTo and on non-Tier-0 admin logons to the host.",
        "fix": "Clear unnecessary delegation targets on {src} and treat the host as Tier 0 while it has them.",
        "mitre": ["T1550.003"],
        "sigma": None,
        "fix_item": True,
    },
    "con_s4u": {
        "title": "Obtain service tickets on behalf of other users",
        "tactic": "Credential Access",
        "summary": ("Constrained delegation lets {src} request service tickets for other users to the listed "
                    "services, without those users being present."),
        "gains": "Service tickets as any user that is not marked sensitive, including administrators.",
        "why": ("Protocol transition allows a service to request a ticket for a user without that user's "
                "credentials. Service-name restrictions are weaker than they appear."),
        "prereqs": ["Control of {src}"],
        "difficulty": 3, "noise": 3, "visibility": "medium",
        "events": [_ev("4769", "Service ticket requested with transited-services data populated")],
        "detect_notes": "Baseline which accounts legitimately request delegated tickets and alert on deviations.",
        "fix": "Mark privileged accounts as sensitive and non-delegable; prefer resource-based delegation with tight scope.",
        "mitre": ["T1550.003"],
        "sigma": None,
    },
    "con_impact": {
        "title": "Access the delegated service as a privileged user",
        "tactic": "Impact",
        "summary": "The delegated service accepts the ticket, giving privileged access to that service and often its host.",
        "gains": "Privileged access to the services listed in the delegation configuration.",
        "why": "The target service trusts tickets issued by the domain and cannot tell they were obtained via delegation.",
        "prereqs": ["Service tickets for a privileged user"],
        "difficulty": 2, "noise": 3, "visibility": "medium",
        "events": [_ev("4624", "Logon to the delegated service by a privileged account from an unexpected host")],
        "detect_notes": "Correlate privileged logons with the source host and ticket origin.",
        "fix": "Reduce delegation scope and require the privileged accounts to be non-delegable.",
        "mitre": ["T1550.003"],
        "sigma": None,
    },
    # ── RBCD ─────────────────────────────────────────────────────────────────
    "rbcd_control": {
        "title": "Control a principal trusted by {src}",
        "tactic": "Privilege Escalation",
        "summary": ("{src} has resource-based constrained delegation configured: the principals listed in its "
                    "delegation attribute may act on behalf of users toward {src}."),
        "gains": "The delegation rights of any listed principal.",
        "why": "RBCD is controlled by an attribute on the resource itself, so whoever can write that attribute decides who is trusted.",
        "prereqs": ["Control of a principal listed in the delegation attribute, or write access to the attribute"],
        "difficulty": 3, "noise": 3, "visibility": "medium",
        "events": [_ev("5136", "msDS-AllowedToActOnBehalfOfOtherIdentity modified")],
        "detect_notes": "Alert on every change to the delegation attribute; there are few legitimate ones.",
        "fix": "Clear the RBCD configuration on {src} unless required, and restrict who can write the attribute.",
        "mitre": ["T1550.003"],
        "sigma": _sigma(
            "Resource-Based Constrained Delegation Attribute Modified",
            "Detects writes to msDS-AllowedToActOnBehalfOfOtherIdentity.",
            {"selection": {"EventID": 5136,
                           "AttributeLDAPDisplayName": "msDS-AllowedToActOnBehalfOfOtherIdentity"},
             "condition": "selection"},
            tags=["attack.privilege_escalation", "attack.t1550.003"]),
        "fix_item": True,
    },
    "rbcd_ticket": {
        "title": "Obtain service tickets for a privileged user to {src}",
        "tactic": "Credential Access",
        "summary": "A trusted principal can request tickets to {src} on behalf of any non-protected user.",
        "gains": "Tickets to {src} as a privileged user.",
        "why": "The resource trusts its configured principals to assert user identity.",
        "prereqs": ["Control of a trusted principal"],
        "difficulty": 3, "noise": 3, "visibility": "medium",
        "events": [_ev("4769", "Service ticket requested with transited-services data populated")],
        "detect_notes": "Baseline normal delegation traffic and alert on new principal-to-resource pairs.",
        "fix": "Mark privileged accounts as sensitive and non-delegable.",
        "mitre": ["T1550.003"],
        "sigma": None,
    },
    "rbcd_impact": {
        "title": "Administrative access to {src}",
        "tactic": "Impact",
        "summary": "With a ticket for a privileged user, {src} treats the caller as that user.",
        "gains": "Administrative control of {src} and any credentials stored on it.",
        "why": "Access decisions follow the identity in the ticket.",
        "prereqs": ["Service ticket for a privileged user to {src}"],
        "difficulty": 2, "noise": 3, "visibility": "medium",
        "events": [_ev("4624", "Privileged logon to {src} from an unexpected host"), _ev("4672", "Special privileges assigned")],
        "detect_notes": "Alert on administrator logons that don't originate from approved admin workstations.",
        "fix": "Remove the delegation and limit administrative logons to approved hosts.",
        "mitre": ["T1550.003"],
        "sigma": None,
    },
    # ── Stale privileged credential ──────────────────────────────────────────
    "stale_capture": {
        "title": "Capture the credentials of {src}",
        "tactic": "Credential Access",
        "summary": "Credentials of {src} can be exposed through phishing, reuse, cracking or theft from a compromised host.",
        "gains": "A valid privileged credential.",
        "why": "Privileged accounts are high-value, so they are specifically targeted by every credential-theft technique.",
        "prereqs": ["Any route to the account's credentials"],
        "difficulty": 3, "noise": 2, "visibility": "medium",
        "events": [_ev("4624", "Logon by {src} from an unusual host or at an unusual time"),
                   _ev("4625", "Failed logons against {src}")],
        "detect_notes": "Baseline normal logon sources for privileged accounts.",
        "fix": "Protect privileged accounts with MFA and restrict where they can sign in.",
        "mitre": ["T1078.002", "T1110"],
        "sigma": None,
    },
    "stale_persist": {
        "title": "Keep using the credential indefinitely",
        "tactic": "Persistence",
        "summary": ("Because {src}'s password never expires, a stolen credential stays valid until somebody "
                    "notices and resets it, turning a short window into a long one."),
        "gains": "Long-lived, low-noise privileged access.",
        "why": "There is no forced rotation to invalidate a stolen secret.",
        "prereqs": ["A valid credential for {src}"],
        "difficulty": 1, "noise": 1, "visibility": "low",
        "events": [_ev("4738", "User account changed (password-never-expires flag)"),
                   _ev("4624", "Logon by {src} over a long period from changing locations")],
        "detect_notes": "Review accounts with the flag set and alert on new flag assignments.",
        "fix": "Clear 'Password never expires' on {src}; move service accounts to gMSA, which rotate automatically.",
        "mitre": ["T1078.002"],
        "sigma": None,
        "fix_item": True,
    },
}

# Path-type playbooks: which stage templates come before / after the edge steps.
# `config_only` paths have no graph edges, so the playbook supplies every step.
PLAYBOOKS: Dict[str, Dict[str, Any]] = {
    "kerberoast_escalation": {"entry": ["kerberoast_entry"], "edges": True, "impact": []},
    "dcsync_risk": {"entry": [], "edges": True, "impact": ["dcsync"]},
    "admin_to_dc": {"entry": [], "edges": True, "impact": ["dc_takeover"]},
    "admin_to_workstation": {"entry": [], "edges": True, "impact": ["credential_pivot"]},
    "generic_all_abuse": {"entry": [], "edges": True, "impact": ["acl_followup"]},
    "write_dacl_abuse": {"entry": [], "edges": True, "impact": ["acl_followup"]},
    "write_owner_abuse": {"entry": [], "edges": True, "impact": ["acl_followup"]},
    "generic_write_abuse": {"entry": [], "edges": True, "impact": ["acl_followup"]},
    "nested_group_da_escalation": {"entry": [], "edges": True, "impact": ["domain_admin"]},
    "user_to_domain_admin": {"entry": [], "edges": True, "impact": ["domain_admin"]},
    "gpo_abuse": {"entry": [], "edges": True, "impact": ["gpo_impact"]},
    "unconstrained_delegation": {"entry": ["unc_control", "unc_capture", "unc_impersonate"], "edges": False, "impact": []},
    "constrained_delegation": {"entry": ["con_control", "con_s4u", "con_impact"], "edges": False, "impact": []},
    "rbcd_abuse": {"entry": ["rbcd_control", "rbcd_ticket", "rbcd_impact"], "edges": False, "impact": []},
    "stale_privileged_credential": {"entry": ["stale_capture", "stale_persist"], "edges": False, "impact": []},
}

# Generic fallbacks so an unknown path type still renders.
DEFAULT_PLAYBOOK = {"entry": [], "edges": True, "impact": []}


# ── Relationships collected from security descriptors and SharpHound ─────────
# (local admins, sessions, remote-access rights, fine-grained ACL rights, DCSync)

EDGE_STEPS.update({
    "HasSession": {
        "title": "Steal {tgt}'s credentials from {src}",
        "tactic": "Credential Access",
        "summary": ("{tgt} is signed in on {src}. Anyone who controls {src} can read the logon session's "
                    "credential material from memory and act as {tgt}."),
        "gains": "The identity of {tgt}: its password hash or Kerberos tickets, usable from anywhere on the network.",
        "why": ("Windows keeps credential material for signed-in users in LSASS memory so they can reach network "
                "resources without retyping a password. A local administrator can read that memory."),
        "prereqs": ["Administrative control of {src}", "{tgt} signed in (interactive, RDP, service or scheduled task)"],
        "difficulty": 2, "noise": 3, "visibility": "medium",
        "events": [
            _ev("10", "Process access to lsass.exe (Sysmon)", "Sysmon"),
            _ev("4624", "Logon of {tgt} on {src} (the exposure itself)"),
            _ev("4648", "Logon using explicit credentials from {src}"),
        ],
        "detect_notes": ("Alert on any process opening LSASS with read access, and on Tier 0 accounts signing in "
                         "to workstations or member servers at all."),
        "fix": ("Keep {tgt} off {src}: enforce admin tiering (deny logon rights for Tier 0 accounts on lower tiers), "
                "add privileged users to Protected Users and enable Credential Guard / LSA protection on {src}."),
        "mitre": ["T1003.001", "T1550.002"],
        "sigma": _sigma(
            "LSASS Memory Access",
            "Detects processes opening LSASS with rights that allow credential theft.",
            {"selection": {"EventID": 10, "TargetImage|endswith": "\\lsass.exe",
                           "GrantedAccess|contains": ["0x1010", "0x1410", "0x1438", "0x143a", "0x1fffff"]},
             "condition": "selection"},
            service="sysmon", tags=["attack.credential_access", "attack.t1003.001"]),
    },
    "CanRDP": {
        "title": "Sign in to {tgt} with Remote Desktop",
        "tactic": "Lateral Movement",
        "summary": "{src} is allowed to open a Remote Desktop session on {tgt}.",
        "gains": "An interactive session on {tgt} as {src}, a foothold for local privilege escalation or credential theft.",
        "why": "Membership of Remote Desktop Users (or an equivalent policy) grants interactive remote logon to the host.",
        "prereqs": ["Credentials of {src}", "Network access to {tgt} on port 3389"],
        "difficulty": 2, "noise": 3, "visibility": "high",
        "events": [_ev("4624", "Logon type 10 (RemoteInteractive) on {tgt}"), _ev("1149", "RDP user authentication succeeded", "TerminalServices")],
        "detect_notes": "Baseline who normally uses RDP to {tgt} and alert on new source accounts or hosts.",
        "fix": "Remove {src} from Remote Desktop Users on {tgt} (or the GPO that grants it); allow RDP only from admin workstations.",
        "mitre": ["T1021.001"],
        "sigma": _sigma(
            "Remote Desktop Logon",
            "Detects RemoteInteractive logons for review against an allow-list.",
            {"selection": {"EventID": 4624, "LogonType": 10}, "condition": "selection"},
            level="low", tags=["attack.lateral_movement", "attack.t1021.001"]),
    },
    "CanPSRemote": {
        "title": "Run PowerShell remotely on {tgt}",
        "tactic": "Lateral Movement",
        "summary": "{src} may connect to {tgt} with PowerShell Remoting (WinRM).",
        "gains": "Code execution on {tgt} as {src}.",
        "why": "Remote Management Users (or explicit WinRM rights) allow remote shell sessions without full admin rights.",
        "prereqs": ["Credentials of {src}", "Network access to {tgt} on 5985/5986"],
        "difficulty": 2, "noise": 3, "visibility": "high",
        "events": [_ev("4624", "Network logon on {tgt}"), _ev("91", "WinRM session created", "WinRM"), _ev("4104", "PowerShell script block logged", "PowerShell")],
        "detect_notes": "Enable PowerShell script-block logging and alert on WinRM sessions from non-admin workstations.",
        "fix": "Remove {src} from Remote Management Users on {tgt} and restrict WinRM to administrative hosts.",
        "mitre": ["T1021.006"],
        "sigma": None,
    },
    "ExecuteDCOM": {
        "title": "Run code on {tgt} through DCOM",
        "tactic": "Lateral Movement",
        "summary": "{src} holds Distributed COM launch and activation rights on {tgt}.",
        "gains": "Remote code execution on {tgt} as {src}.",
        "why": "Members of Distributed COM Users can instantiate COM objects remotely, several of which run commands.",
        "prereqs": ["Credentials of {src}", "RPC access to {tgt}"],
        "difficulty": 3, "noise": 3, "visibility": "medium",
        "events": [_ev("4624", "Network logon on {tgt}"), _ev("4688", "Process created by a DCOM server (e.g. mmc.exe, excel.exe)")],
        "detect_notes": "Alert on command interpreters spawned by DCOM host processes.",
        "fix": "Remove {src} from Distributed COM Users on {tgt}.",
        "mitre": ["T1021.003"],
        "sigma": None,
    },
    "AddMember": {
        "title": "Add an account to {tgt}",
        "tactic": "Privilege Escalation",
        "summary": "{src} can write the member list of {tgt}, so it can add itself or any account it controls.",
        "gains": "Every right held by {tgt}, for any account the attacker chooses.",
        "why": "Write access to the 'member' attribute is delegated for help-desk work and is often broader than intended.",
        "prereqs": ["Control of {src}", "LDAP access to a domain controller"],
        "difficulty": 1, "noise": 3, "visibility": "high",
        "events": [_ev("4728", "Member added to security-enabled global group"), _ev("4732", "Member added to local group"),
                   _ev("4756", "Member added to universal group")],
        "detect_notes": "Group-membership changes are logged by default; alert on any change to privileged groups.",
        "fix": "Remove {src}'s write access to the members of {tgt}; manage privileged groups only from Tier 0.",
        "mitre": ["T1098"],
        "sigma": _sigma(
            "Member Added To Privileged Domain Group",
            "Detects additions to well-known privileged groups.",
            {"selection": {"EventID": [4728, 4732, 4756],
                           "TargetUserName|contains": ["Domain Admins", "Enterprise Admins", "Schema Admins", "Administrators"]},
             "condition": "selection"},
            tags=["attack.privilege_escalation", "attack.t1098"]),
    },
    "AddSelf": {
        "title": "Join {tgt}",
        "tactic": "Privilege Escalation",
        "summary": "{src} has the validated right to add itself to {tgt}.",
        "gains": "Membership of {tgt} and every right it holds.",
        "why": "The 'Add/remove self as member' right lets a principal change its own membership without wider control.",
        "prereqs": ["Control of {src}"],
        "difficulty": 1, "noise": 3, "visibility": "high",
        "events": [_ev("4728", "Member added to security-enabled global group"), _ev("4756", "Member added to universal group")],
        "detect_notes": "Self-additions show the same account as subject and member in the event.",
        "fix": "Remove the 'Add/remove self as member' right for {src} on {tgt}.",
        "mitre": ["T1098"],
        "sigma": None,
    },
    "AllExtendedRights": {
        "title": "Use every extended right on {tgt}",
        "tactic": "Privilege Escalation",
        "summary": "{src} holds all extended rights on {tgt}, including resetting its password and reading confidential attributes.",
        "gains": "Takeover of {tgt}: reset its password, or read secrets such as a LAPS password if {tgt} is a computer.",
        "why": "'All extended rights' is a catch-all permission that includes User-Force-Change-Password and confidential reads.",
        "prereqs": ["Control of {src}"],
        "difficulty": 2, "noise": 3, "visibility": "medium",
        "events": [_ev("4724", "Password reset attempted"), _ev("4662", "Operation performed on an object (needs auditing)")],
        "detect_notes": "Password resets by accounts outside the help desk, and confidential-attribute reads, deserve review.",
        "fix": "Replace 'All extended rights' for {src} on {tgt} with the single right actually needed, or remove it.",
        "mitre": ["T1098"],
        "sigma": None,
    },
    "ReadLAPSPassword": {
        "title": "Read the local administrator password of {tgt}",
        "tactic": "Credential Access",
        "summary": "{src} may read the LAPS-managed local administrator password stored for {tgt}.",
        "gains": "Local administrator access to {tgt}.",
        "why": "LAPS stores each computer's admin password in the directory; whoever can read that attribute is an admin of the host.",
        "prereqs": ["Control of {src}", "LDAP access to a domain controller"],
        "difficulty": 1, "noise": 2, "visibility": "low",
        "events": [_ev("4662", "Read of ms-Mcs-AdmPwd / msLAPS-Password (needs auditing on the attribute)")],
        "detect_notes": "Enable auditing of LAPS password reads; legitimate reads are rare and come from the help desk.",
        "fix": "Limit LAPS password readers on {tgt}'s OU to a small, named admin group.",
        "mitre": ["T1552"],
        "sigma": None,
    },
    "ReadGMSAPassword": {
        "title": "Read the password of the managed service account {tgt}",
        "tactic": "Credential Access",
        "summary": "{src} is allowed to retrieve the current password of the group-managed service account {tgt}.",
        "gains": "The identity of {tgt} and everything it can access.",
        "why": "gMSA passwords are rotated automatically but are readable by every principal listed in msDS-GroupMSAMembership.",
        "prereqs": ["Control of {src}"],
        "difficulty": 1, "noise": 2, "visibility": "low",
        "events": [_ev("4662", "Read of msDS-ManagedPassword (needs auditing)")],
        "detect_notes": "Only the hosts that run the service should ever read the password.",
        "fix": "Restrict PrincipalsAllowedToRetrieveManagedPassword on {tgt} to the computers that run the service.",
        "mitre": ["T1555"],
        "sigma": None,
    },
    "AddKeyCredentialLink": {
        "title": "Add a key credential to {tgt} (shadow credentials)",
        "tactic": "Credential Access",
        "summary": "{src} can write msDS-KeyCredentialLink on {tgt}, then authenticate as {tgt} with a key it controls.",
        "gains": "A Kerberos ticket and the NTLM hash of {tgt}, without changing its password.",
        "why": "Windows Hello for Business key trust lets a key in msDS-KeyCredentialLink be used for PKINIT logon.",
        "prereqs": ["Control of {src}", "A domain controller that supports PKINIT (Windows Server 2016+)"],
        "difficulty": 2, "noise": 2, "visibility": "low",
        "events": [_ev("5136", "msDS-KeyCredentialLink modified (needs auditing)"), _ev("4768", "Kerberos TGT requested with certificate (PKINIT)")],
        "detect_notes": "Changes to msDS-KeyCredentialLink outside Windows Hello enrolment are highly suspicious.",
        "fix": "Remove {src}'s write access to msDS-KeyCredentialLink on {tgt}.",
        "mitre": ["T1556"],
        "sigma": _sigma(
            "Key Credential Link Modified",
            "Detects writes to msDS-KeyCredentialLink, used by shadow-credential attacks.",
            {"selection": {"EventID": 5136, "AttributeLDAPDisplayName": "msDS-KeyCredentialLink"}, "condition": "selection"},
            tags=["attack.credential_access", "attack.t1556"]),
    },
    "WriteSPN": {
        "title": "Make {tgt} Kerberoastable",
        "tactic": "Credential Access",
        "summary": "{src} can set a service principal name on {tgt}, then request a ticket for it and crack it offline.",
        "gains": "The password of {tgt} if it can be cracked.",
        "why": "Any account with an SPN can have service tickets requested for it; the ticket is encrypted with its password.",
        "prereqs": ["Control of {src}", "A weak or guessable password on {tgt}"],
        "difficulty": 3, "noise": 2, "visibility": "medium",
        "events": [_ev("5136", "servicePrincipalName modified (needs auditing)"), _ev("4769", "Kerberos service ticket requested")],
        "detect_notes": "SPN changes on user accounts are rare; alert on them.",
        "fix": "Remove {src}'s write access to servicePrincipalName on {tgt} and give {tgt} a long random password.",
        "mitre": ["T1558.003"],
        "sigma": None,
    },
    "Owns": {
        "title": "Use ownership of {tgt}",
        "tactic": "Privilege Escalation",
        "summary": "{src} owns {tgt}. Owners can always rewrite an object's permissions, then grant themselves full control.",
        "gains": "Full control of {tgt} after editing its permissions.",
        "why": "The owner of a Windows object implicitly holds WriteDACL on it.",
        "prereqs": ["Control of {src}"],
        "difficulty": 2, "noise": 3, "visibility": "medium",
        "events": [_ev("5136", "nTSecurityDescriptor modified (needs auditing)")],
        "detect_notes": "Permission changes on privileged objects should be rare and planned.",
        "fix": "Make Domain Admins (or the right admin group) the owner of {tgt} instead of {src}.",
        "mitre": ["T1222.001"],
        "sigma": None,
    },
    "DCSync": {
        "title": "Copy every password hash from {tgt} (DCSync)",
        "tactic": "Credential Access",
        "summary": "{src} holds the directory replication rights on {tgt}, so it can ask a domain controller for every account's secrets.",
        "gains": "Password hashes of every account, including krbtgt (forged Golden Tickets).",
        "why": "Replicating Directory Changes (All) is how domain controllers sync; any holder can request the same data.",
        "prereqs": ["Control of {src}", "Network access to a domain controller"],
        "difficulty": 1, "noise": 4, "visibility": "high",
        "events": [_ev("4662", "Replication extended rights exercised (needs DS Access auditing)")],
        "detect_notes": "Replication requests from accounts that are not domain controllers are almost always malicious.",
        "fix": "Remove the replication rights (Replicating Directory Changes / All) granted to {src} on the domain.",
        "mitre": ["T1003.006"],
        "sigma": _sigma(
            "Directory Replication By Non-DC Account (DCSync Indicator)",
            "Detects replication rights being exercised by accounts that are not domain controllers.",
            {"selection": {"EventID": 4662,
                           "Properties|contains": ["1131f6aa-9c07-11d1-f79f-00c04fc2dcd2", "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"]},
             "filter": {"SubjectUserName|endswith": "$"},
             "condition": "selection and not filter"},
            tags=["attack.credential_access", "attack.t1003.006"]),
    },
    "AllowedToAct": {
        "title": "Impersonate any user to {tgt} (resource-based delegation)",
        "tactic": "Privilege Escalation",
        "summary": "{src} is trusted by {tgt} to act on behalf of other users, so it can obtain tickets to {tgt} as any user.",
        "gains": "Administrator-level access to services on {tgt}.",
        "why": "msDS-AllowedToActOnBehalfOfOtherIdentity on {tgt} names principals allowed to use S4U2Proxy to it.",
        "prereqs": ["Control of {src} (an account with an SPN, e.g. a computer account)"],
        "difficulty": 3, "noise": 2, "visibility": "low",
        "events": [_ev("4769", "Service ticket requested with S4U2Proxy (Transited Services set)")],
        "detect_notes": "S4U2Proxy to a host from an unexpected service account deserves review.",
        "fix": "Clear msDS-AllowedToActOnBehalfOfOtherIdentity on {tgt}, or limit it to the intended service account.",
        "mitre": ["T1550.003"],
        "sigma": None,
    },
    "AllowedToDelegate": {
        "title": "Impersonate users to {tgt} (constrained delegation)",
        "tactic": "Privilege Escalation",
        "summary": "{src} is configured for constrained delegation to {tgt}, so it can request tickets to {tgt} as other users.",
        "gains": "Access to {tgt}'s services as any user that is not protected from delegation.",
        "why": "With protocol transition, the delegating account can obtain a ticket for any user without that user's involvement.",
        "prereqs": ["Control of {src}"],
        "difficulty": 3, "noise": 2, "visibility": "low",
        "events": [_ev("4769", "Service ticket requested with S4U2Proxy")],
        "detect_notes": "Review S4U activity for delegation-enabled accounts.",
        "fix": "Remove {tgt} from {src}'s delegation list or switch off protocol transition; mark privileged accounts as sensitive.",
        "mitre": ["T1550.003"],
        "sigma": None,
    },
    "WriteAccountRestrictions": {
        "title": "Configure delegation on {tgt}",
        "tactic": "Privilege Escalation",
        "summary": "{src} can write {tgt}'s account restrictions, including who may delegate to it (resource-based delegation).",
        "gains": "The ability to set up delegation to {tgt} and then impersonate any user to it.",
        "why": "The User-Account-Restrictions property set includes msDS-AllowedToActOnBehalfOfOtherIdentity.",
        "prereqs": ["Control of {src}", "A principal with an SPN (any domain user can usually create a computer account)"],
        "difficulty": 3, "noise": 3, "visibility": "medium",
        "events": [_ev("5136", "msDS-AllowedToActOnBehalfOfOtherIdentity modified (needs auditing)")],
        "detect_notes": "Writes to the RBCD attribute are rare outside deliberate configuration.",
        "fix": "Remove {src}'s write access to account restrictions on {tgt}, and set MachineAccountQuota to 0.",
        "mitre": ["T1098"],
        "sigma": None,
    },
})

EDGE_STEPS.update({
    "GPOControls": {
        "title": "Push a policy change to {tgt} through the linked GPO",
        "tactic": "Privilege Escalation",
        "summary": ("{src} is linked to the OU that contains {tgt}. Whoever can edit {src} can add a scheduled "
                    "task, startup script or local administrator through it, and {tgt} applies it at the next "
                    "policy refresh (about every 90 minutes, or at restart)."),
        "gains": "Code execution as SYSTEM on {tgt}, or control of the account {tgt}.",
        "why": "Group Policy is trusted configuration: clients apply whatever a linked GPO contains.",
        "prereqs": ["Edit rights on {src} (previous step)", "Write access to the GPO folder in SYSVOL"],
        "difficulty": 2, "noise": 3, "visibility": "medium",
        "events": [_ev("5136", "Group Policy object modified (with directory auditing)"),
                   _ev("4698", "Scheduled task created (on the target)")],
        "detect_notes": "Alert on changes to GPOs linked to Tier 0 OUs, especially Domain Controllers.",
        "fix": "Limit who can edit {src}; never link a GPO that ordinary admins can edit to an OU holding Tier 0 objects.",
        "mitre": ["T1484.001"],
        "sigma": None,
    },
    "SIDHistoryTrust": {
        "title": "Forge privileged SIDs across the trust from {src}",
        "tactic": "Privilege Escalation",
        "summary": ("{tgt} trusts {src} without filtering SID history. An attacker who controls {src} can mint a "
                    "ticket for one of its accounts whose SID history contains {tgt}'s Enterprise Admins or "
                    "Domain Admins SID, and {tgt} accepts it."),
        "gains": "Domain Admin (or Enterprise Admin) rights in {tgt}.",
        "why": "Without SID filtering, a trusting domain honours every SID the trusted domain puts in the ticket.",
        "prereqs": ["Control of {src} (its krbtgt key or a DC)"],
        "difficulty": 3, "noise": 2, "visibility": "low",
        "events": [_ev("4769", "Service ticket requested with a referral from the trusted domain")],
        "detect_notes": "Hard to see; monitor sign-ins from the trusted domain to Tier 0 systems.",
        "fix": "Enable SID filtering (quarantine) on external trusts and keep SID history disabled on forest trusts. Inside a forest, treat every domain as Tier 0.",
        "mitre": ["T1134.005", "T1482"],
        "sigma": None,
    },
})

EDGE_ABUSE_COST.update({
    "GPOControls": 3, "SIDHistoryTrust": 3,
    "HasSession": 2, "CanRDP": 2, "CanPSRemote": 2, "ExecuteDCOM": 3, "AddMember": 1, "AddSelf": 1,
    "AllExtendedRights": 2, "ReadLAPSPassword": 1, "ReadGMSAPassword": 1, "AddKeyCredentialLink": 2,
    "WriteSPN": 4, "Owns": 3, "DCSync": 1, "AllowedToAct": 3, "AllowedToDelegate": 3, "WriteAccountRestrictions": 3,
})

PLAYBOOKS["dcsync_rights"] = {"entry": [], "edges": True, "impact": []}
