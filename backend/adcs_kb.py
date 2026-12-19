"""
AD CS knowledge base (ESC1-ESC8)
================================
Walkthrough stage templates, playbooks, MITRE techniques, remediation templates
and simulator config-appliers for the Active Directory Certificate Services
misconfigurations detected in adcs.py.

Importing this module SELF-REGISTERS everything into the existing knowledge
bases (walkthrough_kb, mitre_mapping, remediation, fixitems) by mutating their
module-level dicts, exactly like hardening_remediation does for the baseline
hardening checks.
"""
from typing import Any, Callable, Dict, List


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
        "falsepositives": ["Legitimate certificate management - validate against change records"],
    }


# ── Walkthrough stage templates ──────────────────────────────────────────────

ADCS_STAGE_STEPS: Dict[str, Dict[str, Any]] = {
    "adcs_enroll": {
        "title": "Enroll in template {tgt} with an attacker-chosen identity",
        "tactic": "Credential Access",
        "summary": ("{src} is allowed to enroll in certificate template {tgt}, which lets the requester "
                    "supply the subject. The attacker requests a certificate naming a privileged account "
                    "(for example a domain admin) as the subject alternative name."),
        "gains": "A valid certificate that authenticates as any chosen account, including Tier 0 accounts.",
        "why": ("The template sets ENROLLEE_SUPPLIES_SUBJECT and requires no manager approval or authorized "
                "signatures, so the CA signs whatever identity the requester puts in the request."),
        "prereqs": ["Any account covered by {src}", "Network access to an enterprise CA"],
        "difficulty": 2, "noise": 2, "visibility": "medium",
        "events": [
            _ev("4886", "Certificate Services received a certificate request"),
            _ev("4887", "Certificate Services approved a certificate request and issued a certificate"),
        ],
        "detect_notes": ("Enable CA audit (certutil -setreg CA\\AuditFilter 127). Alert on issued certificates "
                         "whose SAN does not match the requesting account."),
        "fix": ("Remove ENROLLEE_SUPPLIES_SUBJECT from {tgt}, require manager approval, and restrict who can "
                "enroll. Audit issued certificates for mismatched SANs."),
        "mitre": ["T1649"],
        "sigma": _sigma(
            "Certificate Issued With Subject Alternative Name Mismatch",
            "Detects certificate requests where the requester differs from the subject alternative name (ESC1 indicator).",
            {"selection": {"EventID": [4886, 4887]},
             "condition": "selection"},
            tags=["attack.credential_access", "attack.t1649"]),
        "fix_item": True,
    },
    "adcs_any_purpose": {
        "title": "Enroll in {tgt} for an any-purpose certificate",
        "tactic": "Credential Access",
        "summary": ("Template {tgt} issues certificates with the Any Purpose EKU (or no EKU at all), so a "
                    "certificate from it can be used for client authentication, code signing or even to act "
                    "as a subordinate signing certificate."),
        "gains": "A certificate valid for client authentication as {src} that never expires with the password.",
        "why": ("EKU-less and Any Purpose certificates are accepted wherever any specific usage is required, "
                "including PKINIT logon, so the template grants far more than intended."),
        "prereqs": ["Any account covered by {src}", "Network access to an enterprise CA"],
        "difficulty": 2, "noise": 2, "visibility": "medium",
        "events": [
            _ev("4886", "Certificate Services received a certificate request"),
            _ev("4887", "Certificate Services approved a certificate request and issued a certificate"),
        ],
        "detect_notes": "Review issued certificates from broad-EKU templates; alert on first use of a template.",
        "fix": "Scope {tgt} to the exact EKUs required and require manager approval for broad templates.",
        "mitre": ["T1649"],
        "sigma": None,
        "fix_item": True,
    },
    "adcs_agent": {
        "title": "Obtain an enrollment-agent certificate from {tgt}",
        "tactic": "Credential Access",
        "summary": ("Template {tgt} issues Certificate Request Agent certificates to {src}. An enrollment "
                    "agent can request certificates ON BEHALF OF other users - including privileged ones."),
        "gains": "The ability to mint logon certificates for arbitrary users via on-behalf-of requests.",
        "why": ("The enrollment-agent EKU exists for helpdesk smart-card flows; without manager approval and "
                "agent restrictions on the CA, it is an impersonation primitive."),
        "prereqs": ["Any account covered by {src}", "A second template that accepts agent-signed requests"],
        "difficulty": 3, "noise": 2, "visibility": "medium",
        "events": [
            _ev("4886", "Certificate Services received a certificate request"),
            _ev("4887", "Certificate Services approved a certificate request and issued a certificate"),
        ],
        "detect_notes": "Alert on any issuance from enrollment-agent templates and on on-behalf-of requests.",
        "fix": ("Disable or restrict {tgt}, require manager approval, and configure enrollment-agent "
                "restrictions on the CA."),
        "mitre": ["T1649"],
        "sigma": None,
        "fix_item": True,
    },
    "adcs_template_write": {
        "title": "Rewrite certificate template {tgt}",
        "tactic": "Privilege Escalation",
        "summary": ("{src} holds write control over template {tgt} and can edit its settings: enable "
                    "ENROLLEE_SUPPLIES_SUBJECT, add a client-authentication EKU and drop approval "
                    "requirements, turning it into an ESC1 template on demand."),
        "gains": "A template the attacker fully controls - equivalent to a certificate for any account.",
        "why": ("Template objects live in the Configuration partition and are just directory objects; "
                "whoever can write them defines what the CA will sign."),
        "prereqs": ["Control of an account with write rights over {tgt}"],
        "difficulty": 2, "noise": 2, "visibility": "medium",
        "events": [_ev("5136", "A directory service object was modified (template attributes)")],
        "detect_notes": ("Audit the Certificate Templates container and alert on 5136 events touching "
                         "msPKI-* attributes."),
        "fix": "Remove the write ACE for {src} from {tgt}; only Tier 0 PKI admins should edit templates.",
        "mitre": ["T1649"],
        "sigma": _sigma(
            "Certificate Template Object Modified",
            "Detects modifications of pKICertificateTemplate objects (ESC4 indicator).",
            {"selection": {"EventID": 5136, "ObjectClass": "pKICertificateTemplate"},
             "condition": "selection"},
            tags=["attack.privilege_escalation", "attack.t1649"]),
        "fix_item": True,
    },
    "adcs_pki_object_write": {
        "title": "Take control of PKI object {tgt}",
        "tactic": "Privilege Escalation",
        "summary": ("{src} has write control over the CA object {tgt} in the Configuration partition. "
                    "Controlling CA objects allows publishing rogue templates or tampering with NTAuth "
                    "trust, compromising certificate trust domain-wide."),
        "gains": "Control over what the enterprise PKI trusts and publishes.",
        "why": ("The directory objects under Public Key Services define which CAs and templates the whole "
                "forest trusts; write access there is Tier 0 access."),
        "prereqs": ["Control of an account with write rights over {tgt}"],
        "difficulty": 3, "noise": 2, "visibility": "medium",
        "events": [_ev("5136", "A directory service object was modified (PKI container)")],
        "detect_notes": "Audit CN=Public Key Services and alert on any ACL or attribute change.",
        "fix": "Remove non-Tier-0 write ACEs from {tgt} and the Public Key Services container.",
        "mitre": ["T1649"],
        "sigma": None,
        "fix_item": True,
    },
    "adcs_san_flag": {
        "title": "CA {tgt} accepts requester-supplied SANs for every template",
        "tactic": "Privilege Escalation",
        "summary": ("The CA {tgt} has EDITF_ATTRIBUTESUBJECTALTNAME2 enabled, so ANY certificate request "
                    "can carry an extra SAN - even from templates that do not allow supplying a subject. "
                    "Any enrollable template becomes an impersonation vector."),
        "gains": "Certificates for arbitrary accounts from any template the attacker can enroll in.",
        "why": ("With this registry flag set, the CA honours a SAN passed as a request attribute, bypassing "
                "every template-level subject control."),
        "prereqs": ["Any account that can enroll in any template on {tgt}"],
        "difficulty": 2, "noise": 2, "visibility": "medium",
        "events": [_ev("4887", "Certificate issued (SAN differs from requester)")],
        "detect_notes": "Compare requester and SAN in CA audit events; the flag itself can be audited with certutil.",
        "fix": ("Clear the flag: certutil -setreg policy\\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2, then "
                "restart certsvc."),
        "mitre": ["T1649"],
        "sigma": None,
        "fix_item": True,
    },
    "adcs_ca_admin": {
        "title": "Abuse CA management rights on {tgt}",
        "tactic": "Privilege Escalation",
        "summary": ("{src} holds ManageCA (or ManageCertificates) on CA {tgt}. ManageCA can enable the "
                    "requester-supplied-SAN flag or publish new templates; ManageCertificates can approve "
                    "pending requests, defeating manager approval."),
        "gains": "The ability to reconfigure the CA into an ESC1/ESC6-equivalent state or approve rogue requests.",
        "why": ("CA officer and administrator roles are security boundaries; granting them to ordinary "
                "accounts hands over the PKI's issuance policy."),
        "prereqs": ["Control of an account covered by {src}"],
        "difficulty": 2, "noise": 2, "visibility": "medium",
        "events": [_ev("4882", "The security permissions for Certificate Services changed")],
        "detect_notes": "Audit CA role changes (4882) and configuration changes (4885/4890).",
        "fix": "Remove ManageCA/ManageCertificates from {src} on {tgt}; restrict CA roles to Tier 0 PKI admins.",
        "mitre": ["T1649"],
        "sigma": None,
        "fix_item": True,
    },
    "adcs_relay": {
        "title": "Relay NTLM authentication to the web enrollment endpoint of {tgt}",
        "tactic": "Credential Access",
        "summary": ("CA {tgt} exposes HTTP web enrollment, which accepts NTLM and is not protected by "
                    "channel binding. An attacker who coerces a machine account (for example a DC via "
                    "PetitPotam-style coercion) can relay it to the endpoint and enroll as that machine."),
        "gains": "A certificate for a relayed machine account - a DC certificate means domain compromise.",
        "why": ("HTTP enrollment endpoints accept NTLM without Extended Protection for Authentication by "
                "default, making the classic NTLM-relay primitive mint real credentials."),
        "prereqs": ["Network position to coerce and relay NTLM", "Web enrollment reachable over HTTP"],
        "difficulty": 3, "noise": 3, "visibility": "medium",
        "events": [
            _ev("4624", "Network logon to the CA host from an unusual source"),
            _ev("4887", "Certificate issued to a machine account via web enrollment"),
        ],
        "detect_notes": "Alert on machine-account certificate requests through the web endpoint and on coercion patterns (4624/4648 bursts).",
        "fix": ("Disable web enrollment if unused; otherwise require HTTPS with Extended Protection for "
                "Authentication and disable NTLM on the endpoint."),
        "mitre": ["T1557", "T1649"],
        "sigma": _sigma(
            "Possible NTLM Relay To AD CS Web Enrollment",
            "Detects certificate issuance to machine accounts shortly after network logons to the CA host (ESC8 indicator).",
            {"selection": {"EventID": 4887},
             "condition": "selection"},
            level="medium",
            tags=["attack.credential_access", "attack.t1557"]),
        "fix_item": True,
    },
    "adcs_oid_group": {
        "title": "Enroll in {tgt} to pick up a group through its issuance policy",
        "tactic": "Privilege Escalation",
        "summary": ("{src} enrolls in a template whose issuance policy is linked to a group "
                    "(msDS-OIDToGroupLink). When the certificate is used to log on, the KDC adds that group "
                    "to the Kerberos ticket."),
        "gains": "The linked group's rights for as long as the certificate is valid, with no membership change to notice.",
        "why": "Authentication mechanism assurance turns issuance policies into group SIDs in the logon token.",
        "prereqs": ["Any account covered by {src}", "Network access to an enterprise CA"],
        "difficulty": 2, "noise": 2, "visibility": "low",
        "events": [_ev("4887", "Certificate issued from a template with a group-linked issuance policy"),
                   _ev("4768", "TGT requested with certificate pre-authentication")],
        "detect_notes": "Group membership changes do not appear; watch certificate issuance from templates with linked policies.",
        "fix": "Remove the msDS-OIDToGroupLink, or restrict enrollment on {tgt} to the people the linked group is meant for.",
        "mitre": ["T1649", "T1078.002"],
        "sigma": _sigma("Certificate Issued From Group-Linked Template",
                        "Detects issuance from templates whose issuance policy maps to a group (ESC13).",
                        {"selection": {"EventID": 4887}, "condition": "selection"},
                        level="medium", tags=["attack.privilege_escalation", "attack.t1649"]),
        "fix_item": True,
    },
    "adcs_policy_inject": {
        "title": "Request a v1 certificate from {tgt} with an injected Client Authentication policy",
        "tactic": "Credential Access",
        "summary": ("{tgt} is a schema version 1 template that lets the requester choose the subject. On a CA "
                    "without the November 2024 update, the requester adds the Client Authentication application "
                    "policy to the request and names a privileged account as the subject."),
        "gains": "A logon certificate for any account, although the template was never meant for authentication.",
        "why": "Version 1 templates let the request's application policies override the template's EKUs (CVE-2024-49019).",
        "prereqs": ["Any account covered by {src}", "A CA without the November 2024 security update"],
        "difficulty": 2, "noise": 2, "visibility": "medium",
        "events": [_ev("4886", "Certificate Services received a certificate request"),
                   _ev("4887", "Certificate issued")],
        "detect_notes": "Alert on certificates from server-only templates that carry Client Authentication.",
        "fix": "Install the November 2024 CA update, clear 'Supply in the request' on {tgt} or duplicate it as a v2+ template.",
        "mitre": ["T1649"],
        "sigma": _sigma("Client Authentication Certificate From V1 Template",
                        "Detects issued certificates whose application policy differs from the template (ESC15).",
                        {"selection": {"EventID": 4887}, "condition": "selection"},
                        level="medium", tags=["attack.credential_access", "attack.t1649"]),
        "fix_item": True,
    },
    "adcs_authenticate": {
        "title": "Authenticate with the forged certificate",
        "tactic": "Impact",
        "summary": ("The attacker uses the obtained certificate with PKINIT to get a Kerberos TGT (or "
                    "LDAPS Schannel logon) as the impersonated account - typically a domain administrator. "
                    "The certificate stays valid even if the victim changes their password."),
        "gains": "A Kerberos TGT / logon session as the impersonated account; with a DA subject, full domain control.",
        "why": ("Active Directory trusts certificates chained to the enterprise CA for authentication. The "
                "forged identity inside the certificate is accepted at face value."),
        "prereqs": ["The certificate obtained in the previous step"],
        "difficulty": 2, "noise": 2, "visibility": "medium",
        "events": [
            _ev("4768", "Kerberos TGT requested with certificate pre-authentication (PKINIT)"),
        ],
        "detect_notes": ("Alert on 4768 events with CertificateInformation populated for accounts that do not "
                         "normally use smart cards."),
        "fix": ("Revoke the rogue certificate, then fix the template/CA misconfiguration that allowed it. "
                "Consider enabling strong certificate mapping enforcement."),
        "mitre": ["T1649", "T1550"],
        "sigma": _sigma(
            "PKINIT Logon For Account Without Smart Card",
            "Detects certificate-based Kerberos pre-authentication for accounts that normally use passwords.",
            {"selection": {"EventID": 4768, "PreAuthType": "16"},
             "condition": "selection"},
            tags=["attack.credential_access", "attack.t1649"]),
    },
}


# ── Playbooks (all AD CS paths are configuration-style, no graph edges) ──────

ADCS_PLAYBOOKS: Dict[str, Dict[str, Any]] = {
    "adcs_esc1": {"entry": ["adcs_enroll"], "edges": False, "impact": ["adcs_authenticate"]},
    "adcs_esc2": {"entry": ["adcs_any_purpose"], "edges": False, "impact": ["adcs_authenticate"]},
    "adcs_esc3": {"entry": ["adcs_agent"], "edges": False, "impact": ["adcs_authenticate"]},
    "adcs_esc4": {"entry": ["adcs_template_write", "adcs_enroll"], "edges": False, "impact": ["adcs_authenticate"]},
    "adcs_esc5": {"entry": ["adcs_pki_object_write"], "edges": False, "impact": ["adcs_authenticate"]},
    "adcs_esc6": {"entry": ["adcs_san_flag", "adcs_enroll"], "edges": False, "impact": ["adcs_authenticate"]},
    "adcs_esc7": {"entry": ["adcs_ca_admin"], "edges": False, "impact": ["adcs_authenticate"]},
    "adcs_esc8": {"entry": ["adcs_relay"], "edges": False, "impact": ["adcs_authenticate"]},
    "adcs_esc13": {"entry": ["adcs_oid_group"], "edges": False, "impact": []},
    "adcs_esc15": {"entry": ["adcs_policy_inject"], "edges": False, "impact": ["adcs_authenticate"]},
}


# ── MITRE techniques ─────────────────────────────────────────────────────────

ADCS_TECHNIQUES: Dict[str, Dict[str, str]] = {
    "T1649": {
        "id": "T1649", "name": "Steal or Forge Authentication Certificates",
        "tactic": "Credential Access",
        "url": "https://attack.mitre.org/techniques/T1649/",
        "description": "Adversaries may steal or forge certificates used for authentication, including abusing AD CS certificate templates and enrollment services.",
    },
    "T1557": {
        "id": "T1557", "name": "Adversary-in-the-Middle",
        "tactic": "Credential Access, Collection",
        "url": "https://attack.mitre.org/techniques/T1557/",
        "description": "Adversaries may position themselves between networked devices to relay or capture authentication material, such as NTLM relay to AD CS web enrollment.",
    },
    "T1550": {
        "id": "T1550", "name": "Use Alternate Authentication Material",
        "tactic": "Defense Evasion, Lateral Movement",
        "url": "https://attack.mitre.org/techniques/T1550/",
        "description": "Adversaries may authenticate with stolen or forged material (tickets, certificates) instead of account passwords.",
    },
}

ADCS_FINDING_TECHNIQUES: Dict[str, List[str]] = {
    "adcs_esc1": ["T1649"],
    "adcs_esc2": ["T1649"],
    "adcs_esc3": ["T1649"],
    "adcs_esc4": ["T1649", "T1098"],
    "adcs_esc5": ["T1649", "T1098"],
    "adcs_esc6": ["T1649"],
    "adcs_esc7": ["T1649", "T1098"],
    "adcs_esc8": ["T1557", "T1649"],
    "adcs_esc9": ["T1649"],
    "adcs_esc13": ["T1649", "T1078.002"],
    "adcs_esc15": ["T1649"],
}

ADCS_PATH_TECHNIQUES: Dict[str, List[str]] = {
    "adcs_esc1": ["T1649", "T1550"],
    "adcs_esc2": ["T1649", "T1550"],
    "adcs_esc3": ["T1649", "T1550"],
    "adcs_esc4": ["T1649", "T1098", "T1550"],
    "adcs_esc5": ["T1649", "T1098"],
    "adcs_esc6": ["T1649", "T1550"],
    "adcs_esc7": ["T1649", "T1098"],
    "adcs_esc8": ["T1557", "T1649", "T1550"],
    "adcs_esc13": ["T1649", "T1078.002"],
    "adcs_esc15": ["T1649", "T1550"],
}


# ── Remediation templates (same schema as hardening_remediation) ─────────────

ADCS_REMEDIATION: Dict[str, Dict[str, str]] = {
    "adcs_esc9": {
        "explanation": "Certificates without the SID security extension are mapped to accounts by UPN or DNS name, which can be changed.",
        "fix_guidance": ("1. Clear CT_FLAG_NO_SECURITY_EXTENSION (0x80000) from msPKI-Enrollment-Flag on the template.\n"
                         "2. Make sure every DC enforces strong certificate mapping (StrongCertificateBindingEnforcement = 2).\n"
                         "3. Review who can write userPrincipalName / dNSHostName on privileged accounts."),
        "powershell": ("$t = Get-ADObject -SearchBase (\"CN=Certificate Templates,CN=Public Key Services,CN=Services,\" + (Get-ADRootDSE).configurationNamingContext) -Filter {cn -eq '{target}'} -Properties msPKI-Enrollment-Flag\n"
                       "Set-ADObject $t -Replace @{'msPKI-Enrollment-Flag' = ($t.'msPKI-Enrollment-Flag' -band (-bnot 0x80000))}\n"
                       "# On each DC: reg query HKLM\\SYSTEM\\CurrentControlSet\\Services\\Kdc /v StrongCertificateBindingEnforcement"),
        "risk_reduction": "Certificates are bound to the account's SID and cannot be redirected by renaming another account.",
    },
    "adcs_esc13": {
        "explanation": "An issuance policy linked to a group puts that group in the token of anyone who logs on with the certificate.",
        "fix_guidance": ("1. Remove msDS-OIDToGroupLink from the issuance policy, or\n"
                         "2. Limit enrollment on the template to the people the linked group is intended for, and require approval."),
        "powershell": ("Get-ADObject -SearchBase (\"CN=OID,CN=Public Key Services,CN=Services,\" + (Get-ADRootDSE).configurationNamingContext) "
                       "-LDAPFilter '(msDS-OIDToGroupLink=*)' -Properties msDS-OIDToGroupLink, displayName\n"
                       "# Remove the link (replace with the OID object's DN)\n"
                       "Set-ADObject 'CN=…,CN=OID,CN=Public Key Services,CN=Services,CN=Configuration,DC=…' -Clear msDS-OIDToGroupLink"),
        "risk_reduction": "Enrolling no longer grants group rights.",
    },
    "adcs_esc15": {
        "explanation": "Version 1 templates with a requester-supplied subject accept injected application policies on unpatched CAs (CVE-2024-49019).",
        "fix_guidance": ("1. Install the November 2024 security update on every CA.\n"
                         "2. Clear 'Supply in the request' on the template, or replace it with a duplicated (v2+) template.\n"
                         "3. Restrict enrollment to the servers that need it."),
        "powershell": ("$t = Get-ADObject -SearchBase (\"CN=Certificate Templates,CN=Public Key Services,CN=Services,\" + (Get-ADRootDSE).configurationNamingContext) -Filter {cn -eq '{target}'} -Properties msPKI-Certificate-Name-Flag\n"
                       "Set-ADObject $t -Replace @{'msPKI-Certificate-Name-Flag' = ($t.'msPKI-Certificate-Name-Flag' -band (-bnot 0x1))}"),
        "risk_reduction": "Removes a route to logon certificates for any account.",
    },
    "adcs_esc1": {
        "explanation": (
            "The template issues authentication-capable certificates while letting the requester choose the "
            "subject, with no approval step. Anyone who can enroll can mint a certificate for any account."
        ),
        "fix_guidance": (
            "1. Open Certificate Templates (certtmpl.msc) and edit the template.\n"
            "2. On the Subject Name tab select 'Build from this Active Directory information' "
            "(clears ENROLLEE_SUPPLIES_SUBJECT).\n"
            "3. If requester-supplied subjects are genuinely required, enable 'CA certificate manager approval' "
            "on the Issuance Requirements tab and restrict Enroll to a small, dedicated group.\n"
            "4. Re-publish the template and revoke certificates already issued with mismatched SANs."
        ),
        "powershell": (
            "# Clear ENROLLEE_SUPPLIES_SUBJECT (bit 0x1) on the template object\n"
            "$t = Get-ADObject -SearchBase (\"CN=Certificate Templates,CN=Public Key Services,CN=Services,\" + (Get-ADRootDSE).configurationNamingContext) -Filter {cn -eq '{target}'} -Properties msPKI-Certificate-Name-Flag\n"
            "Set-ADObject $t -Replace @{'msPKI-Certificate-Name-Flag' = ($t.'msPKI-Certificate-Name-Flag' -band (-bnot 0x1))}\n"
            "# Audit existing issued certificates on the CA\n"
            "certutil -view -restrict \"CertificateTemplate={target}\" -out \"RequesterName,CommonName,NotAfter\""
        ),
        "risk_reduction": "Removes a one-step route from any domain user to a certificate for any account.",
    },
    "adcs_esc2": {
        "explanation": (
            "The template issues Any Purpose (or EKU-less) certificates with no approval. Such certificates "
            "are accepted for client authentication and more, far beyond the template's intended use."
        ),
        "fix_guidance": (
            "1. Edit the template's Extensions tab and scope Application Policies to the exact EKUs needed "
            "(e.g. Client Authentication only).\n"
            "2. Enable CA certificate manager approval for any template that must keep broad EKUs.\n"
            "3. Restrict Enroll permissions to the group that operates the service."
        ),
        "powershell": (
            "# Inspect the template's EKU list\n"
            "Get-ADObject -SearchBase (\"CN=Certificate Templates,CN=Public Key Services,CN=Services,\" + (Get-ADRootDSE).configurationNamingContext) -Filter {cn -eq '{target}'} -Properties pKIExtendedKeyUsage | Select -Expand pKIExtendedKeyUsage\n"
            "# Then scope EKUs in certtmpl.msc and require manager approval"
        ),
        "risk_reduction": "Certificates from the template can no longer be repurposed for authentication.",
    },
    "adcs_esc3": {
        "explanation": (
            "The template issues Certificate Request Agent certificates to low-privileged principals. An "
            "enrollment agent can request logon certificates on behalf of other users."
        ),
        "fix_guidance": (
            "1. Disable the template unless the smart-card helpdesk flow is actively used.\n"
            "2. If needed, require CA certificate manager approval and restrict Enroll tightly.\n"
            "3. Configure 'Enrollment Agent Restrictions' on the CA so agents can only act for specific "
            "templates and groups."
        ),
        "powershell": (
            "# Un-publish the template from the CA (removes it from the issuable set)\n"
            "Remove-CATemplate -Name '{target}' -Force\n"
            "# Review enrollment-agent restrictions\n"
            "certutil -getreg CA\\EnrollmentAgentRights"
        ),
        "risk_reduction": "Stops low-privileged users from minting on-behalf-of logon certificates.",
    },
    "adcs_esc4": {
        "explanation": (
            "A low-privileged principal holds write control over the certificate template object and can "
            "reconfigure it into an ESC1-style template at will."
        ),
        "fix_guidance": (
            "1. Open the template's Security tab and remove Write/Full Control for the low-privileged principal.\n"
            "2. Limit template administration to Tier 0 PKI admins.\n"
            "3. Enable auditing (5136) on the Certificate Templates container."
        ),
        "powershell": (
            "# Review the template's ACL\n"
            "$cfg = (Get-ADRootDSE).configurationNamingContext\n"
            "(Get-Acl (\"AD:CN={target},CN=Certificate Templates,CN=Public Key Services,CN=Services,\" + $cfg)).Access | Format-Table IdentityReference,ActiveDirectoryRights"
        ),
        "risk_reduction": "Template settings can no longer be weakened by non-PKI-admin accounts.",
    },
    "adcs_esc5": {
        "explanation": (
            "A low-privileged principal has write control over a PKI object (CA / Public Key Services "
            "container). Controlling these objects subverts certificate trust for the whole forest."
        ),
        "fix_guidance": (
            "1. Remove the write ACE from the CA object and the Public Key Services container.\n"
            "2. Treat all PKI objects, the CA host and its admins as Tier 0.\n"
            "3. Audit changes under CN=Public Key Services."
        ),
        "powershell": (
            "$cfg = (Get-ADRootDSE).configurationNamingContext\n"
            "(Get-Acl (\"AD:CN=Public Key Services,CN=Services,\" + $cfg)).Access | Format-Table IdentityReference,ActiveDirectoryRights"
        ),
        "risk_reduction": "Prevents rogue CA/template publication and NTAuth tampering.",
    },
    "adcs_esc6": {
        "explanation": (
            "EDITF_ATTRIBUTESUBJECTALTNAME2 is enabled on the CA, so every request may carry a requester-"
            "chosen SAN regardless of template settings. Any enrollable template becomes an impersonation path."
        ),
        "fix_guidance": (
            "1. Clear the flag on the CA and restart the service.\n"
            "2. Revoke and re-issue any certificates whose SAN does not match the requester.\n"
            "3. If SAN override is required for a workflow, use a dedicated, approval-gated template instead."
        ),
        "powershell": (
            "# On the CA host\n"
            "certutil -setreg policy\\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2\n"
            "Restart-Service certsvc"
        ),
        "risk_reduction": "Requests can no longer smuggle an arbitrary identity past template subject rules.",
    },
    "adcs_esc7": {
        "explanation": (
            "A low-privileged principal holds ManageCA or ManageCertificates on the CA. ManageCA can re-enable "
            "ESC6; ManageCertificates can approve pending (rogue) requests."
        ),
        "fix_guidance": (
            "1. Open the CA's properties > Security and remove the role from the principal.\n"
            "2. Keep CA Administrator and Certificate Manager roles on dedicated Tier 0 PKI accounts only.\n"
            "3. Audit 4882 (CA security changed) events."
        ),
        "powershell": (
            "# Review current CA security (run on the CA host)\n"
            "certutil -getreg CA\\Security\n"
            "# Remove the offending role via certsrv.msc > CA properties > Security"
        ),
        "risk_reduction": "Removes the ability to silently reconfigure the CA or approve rogue requests.",
    },
    "adcs_esc8": {
        "explanation": (
            "The CA exposes HTTP(S) web enrollment that accepts NTLM without channel binding, enabling NTLM "
            "relay of coerced machine accounts into real certificates."
        ),
        "fix_guidance": (
            "1. Uninstall the web enrollment role if it is not used.\n"
            "2. Otherwise enforce HTTPS and enable Extended Protection for Authentication (EPA) on the "
            "CertSrv IIS application, and disable NTLM on the endpoint.\n"
            "3. Also mitigate coercion sources (PetitPotam KB5005413 guidance)."
        ),
        "powershell": (
            "# On the CA host: require EPA + SSL on the web enrollment application\n"
            "Import-Module WebAdministration\n"
            "Set-WebConfigurationProperty -Filter 'system.webServer/security/authentication/windowsAuthentication' -Location 'Default Web Site/CertSrv' -Name extendedProtection.tokenChecking -Value Require\n"
            "Set-WebConfigurationProperty -Filter 'system.webServer/security/access' -Location 'Default Web Site/CertSrv' -Name sslFlags -Value Ssl"
        ),
        "risk_reduction": "Closes the NTLM-relay route from network coercion to domain-level certificates.",
    },
}


# ── Simulator config appliers ────────────────────────────────────────────────

_WRITE_RIGHTS = {"GenericAll", "WriteDacl", "WriteOwner", "WriteProperty", "GenericWrite"}
_CA_ADMIN_RIGHTS = {"ManageCA", "ManageCertificates"}

_PRIVILEGED_SID_SUFFIXES = ("-512", "-519", "-518", "-500", "-516")
_PRIVILEGED_SIDS = {"S-1-5-18", "S-1-5-32-544"}
_PRIVILEGED_NAMES = {
    "domain admins", "enterprise admins", "schema admins", "administrators",
    "administrator", "system", "local system", "domain controllers",
    "enterprise domain controllers", "cert publishers",
}


def _ace_is_privileged(ace: Dict[str, Any]) -> bool:
    """SID/name-only privilege test (no directory lookup)."""
    sid = str(ace.get("sid", "") or "").upper()
    name = str(ace.get("principal", "") or "").lower()
    if sid in _PRIVILEGED_SIDS or any(sid.endswith(s) for s in _PRIVILEGED_SID_SUFFIXES):
        return True
    return name in _PRIVILEGED_NAMES


def _dn_eq(a: Any, b: Any) -> bool:
    return str(a or "").strip().upper() == str(b or "").strip().upper()


def _find_template(adcs: Dict[str, Any], dn: str):
    for t in (adcs or {}).get("templates", []):
        if _dn_eq(t.get("dn"), dn) or _dn_eq(t.get("name"), dn):
            return t
    return None


def _find_ca(adcs: Dict[str, Any], dn: str):
    for ca in (adcs or {}).get("cas", []):
        if _dn_eq(ca.get("dn"), dn) or _dn_eq(ca.get("name"), dn):
            return ca
    return None


def _strip_dangerous_aces(security: Dict[str, Any], dangerous: set) -> None:
    aces = (security or {}).get("aces", [])
    security["aces"] = [
        a for a in aces
        if _ace_is_privileged(a) or not (set(a.get("rights", [])) & dangerous)
    ]


def _apply_security_extension(ctx: Dict[str, Any], dn: str) -> None:
    t = _find_template(ctx.get("adcs") or {}, dn)
    if t is not None:
        t["enrollment_flag"] = int(t.get("enrollment_flag") or 0) & ~0x80000


def _apply_oid_link(ctx: Dict[str, Any], dn: str) -> None:
    adcs = ctx.get("adcs") or {}
    t = _find_template(adcs, dn)
    if t is not None:
        for oid in t.get("issuance_policies") or []:
            (adcs.get("oid_group_links") or {}).pop(oid, None)


def _apply_supply_subject(ctx: Dict[str, Any], dn: str) -> None:
    t = _find_template(ctx.get("adcs") or {}, dn)
    if t is not None:
        t["enrollee_supplies_subject"] = False


def _apply_any_purpose(ctx: Dict[str, Any], dn: str) -> None:
    t = _find_template(ctx.get("adcs") or {}, dn)
    if t is not None:
        t["ekus"] = ["1.3.6.1.5.5.7.3.2"]  # scope to client authentication only
        t["requires_manager_approval"] = True


def _apply_agent_template(ctx: Dict[str, Any], dn: str) -> None:
    t = _find_template(ctx.get("adcs") or {}, dn)
    if t is not None:
        t["enabled"] = False


def _apply_template_acl(ctx: Dict[str, Any], dn: str) -> None:
    t = _find_template(ctx.get("adcs") or {}, dn)
    if t is not None and isinstance(t.get("security"), dict):
        _strip_dangerous_aces(t["security"], _WRITE_RIGHTS)


def _apply_ca_acl(ctx: Dict[str, Any], dn: str) -> None:
    ca = _find_ca(ctx.get("adcs") or {}, dn)
    if ca is not None and isinstance(ca.get("security"), dict):
        _strip_dangerous_aces(ca["security"], _WRITE_RIGHTS | _CA_ADMIN_RIGHTS)


def _apply_san_flag(ctx: Dict[str, Any], dn: str) -> None:
    ca = _find_ca(ctx.get("adcs") or {}, dn)
    if ca is not None:
        ca["user_specified_san_enabled"] = False


def _apply_web_enrollment(ctx: Dict[str, Any], dn: str) -> None:
    ca = _find_ca(ctx.get("adcs") or {}, dn)
    if ca is not None:
        ca["web_enrollment"] = False


ADCS_CONFIG_APPLIERS: Dict[str, Callable[[Dict[str, Any], str], None]] = {
    "adcs_supply_subject": _apply_supply_subject,
    "adcs_any_purpose": _apply_any_purpose,
    "adcs_agent_template": _apply_agent_template,
    "adcs_template_acl": _apply_template_acl,
    "adcs_ca_acl": _apply_ca_acl,
    "adcs_san_flag": _apply_san_flag,
    "adcs_web_enrollment": _apply_web_enrollment,
    "adcs_security_extension": _apply_security_extension,
    "adcs_oid_link": _apply_oid_link,
}

CONFIG_LABELS: Dict[str, str] = {
    "adcs_supply_subject": "Stop template {name} accepting requester-supplied subjects",
    "adcs_any_purpose": "Scope the EKUs of template {name} and require approval",
    "adcs_agent_template": "Disable enrollment-agent template {name}",
    "adcs_template_acl": "Remove low-privileged write access from template {name}",
    "adcs_ca_acl": "Remove low-privileged control over CA {name}",
    "adcs_san_flag": "Disable requester-supplied SANs on CA {name}",
    "adcs_web_enrollment": "Disable (or harden) web enrollment on CA {name}",
    "adcs_security_extension": "Put the security extension back on template {name}",
    "adcs_oid_link": "Unlink the issuance policy of template {name} from its group",
}


# ── Self-registration ────────────────────────────────────────────────────────

import walkthrough_kb  # noqa: E402
import mitre_mapping  # noqa: E402
import remediation  # noqa: E402
import fixitems  # noqa: E402

walkthrough_kb.STAGE_STEPS.update(ADCS_STAGE_STEPS)
walkthrough_kb.PLAYBOOKS.update(ADCS_PLAYBOOKS)

for _tid, _tech in ADCS_TECHNIQUES.items():
    mitre_mapping.MITRE_TECHNIQUES.setdefault(_tid, _tech)
mitre_mapping.FINDING_TO_TECHNIQUES.update(ADCS_FINDING_TECHNIQUES)
mitre_mapping.PATH_TYPE_TECHNIQUES.update(ADCS_PATH_TECHNIQUES)

remediation.REMEDIATION_TEMPLATES.update(ADCS_REMEDIATION)

# fixitems.CONFIG_APPLIERS is added by the simulator-fixes work stream; register
# tolerantly so import order and partial integration cannot break anything.
if hasattr(fixitems, "CONFIG_APPLIERS"):
    fixitems.CONFIG_APPLIERS.update(ADCS_CONFIG_APPLIERS)
