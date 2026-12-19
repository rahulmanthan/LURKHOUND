"""
Evidence and read-only verification
===================================
LurkHound does not run attacks. Instead every attack-path step and finding says what it was
derived from (the permission entry, attribute or default it rests on) and gives a read-only
command an administrator can run to confirm it independently. Nothing here changes the directory.
"""
from typing import Any, Dict, List, Optional

ACL_EDGES = {"GenericAll", "GenericWrite", "WriteDACL", "WriteOwner", "Owns", "ForceChangePassword", "AddMember",
             "AddSelf", "AllExtendedRights", "AddKeyCredentialLink", "WriteSPN", "ReadLAPSPassword",
             "WriteAccountRestrictions", "DCSync", "HasPermission"}


def _q(s: Any) -> str:
    """Single-quote for PowerShell."""
    return "'" + str(s or "").replace("'", "''") + "'"


def _id(name: str) -> str:
    """The account part of an identity reference."""
    return str(name or "").split("\\")[-1].split("@")[0]


def edge_evidence(edge_type: str, src_dn: str, tgt_dn: str, data: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Evidence for one graph edge: collected if the collector recorded it, otherwise derived."""
    if data.get("evidence"):
        return dict(data["evidence"])
    if edge_type == "MemberOf":
        if data.get("inferred"):
            return {"kind": "inferred", "note": "Every account is implicitly a member of this built-in group."}
        return {"kind": "attribute", "object": tgt_dn, "attribute": "member", "value": src_dn}
    if edge_type == "AdminTo" and data.get("inferred"):
        return {"kind": "inferred", "note": ("Windows default, not collected: Domain Admins are local administrators "
                                             "of every domain-joined computer and Administrators of the DCs. "
                                             "Import SharpHound data for the real local administrators.")}
    if edge_type in ("HasSession", "AdminTo", "CanRDP", "CanPSRemote", "ExecuteDCOM"):
        return {"kind": "sharphound", "note": "Collected from the computer by SharpHound at scan time."}
    return None


def verify_command(edge_type: str, src: str, tgt: str, tgt_dn: str = "", ev: Optional[Dict[str, Any]] = None) -> str:
    """A read-only PowerShell command (ActiveDirectory module) that shows the same fact."""
    ev = ev or {}
    obj = ev.get("object") or tgt_dn
    if edge_type == "MemberOf":
        return f"Get-ADGroupMember -Identity {_q(tgt)} -Recursive | Where-Object SamAccountName -eq {_q(_id(src))}"
    if edge_type == "DCSync":
        return ("(Get-Acl \"AD:$((Get-ADDomain).DistinguishedName)\").Access | Where-Object { $_.ObjectType -in "
                "'1131f6aa-9c07-11d1-f79f-00c04fc2dcd2','1131f6ad-9c07-11d1-f79f-00c04fc2dcd2' -and "
                f"$_.IdentityReference -like {_q('*' + _id(src))} }} | Select-Object IdentityReference, ActiveDirectoryRights, ObjectType")
    if edge_type in ACL_EDGES and obj:
        return (f"(Get-Acl {_q('AD:' + str(obj))}).Access | Where-Object IdentityReference -like {_q('*' + _id(src))} | "
                "Select-Object IdentityReference, AccessControlType, ActiveDirectoryRights, ObjectType, IsInherited")
    if edge_type == "AdminTo":
        return f"Invoke-Command -ComputerName {_q(tgt)} {{ Get-LocalGroupMember -Group Administrators }}"
    if edge_type == "HasSession":
        return f"query user /server:{src}   # session of {tgt}; it only shows while the user is signed in"
    if edge_type == "CanRDP":
        return f"Invoke-Command -ComputerName {_q(tgt)} {{ Get-LocalGroupMember -Group 'Remote Desktop Users' }}"
    if edge_type == "CanPSRemote":
        return f"Invoke-Command -ComputerName {_q(tgt)} {{ Get-LocalGroupMember -Group 'Remote Management Users' }}"
    if edge_type == "AllowedToDelegate":
        return f"Get-ADObject -Filter \"SamAccountName -eq '{_id(src)}'\" -Properties msDS-AllowedToDelegateTo"
    if edge_type == "AllowedToAct":
        return (f"Get-ADComputer {_q(_id(tgt).rstrip('$'))} -Properties msDS-AllowedToActOnBehalfOfOtherIdentity | "
                "Select-Object -ExpandProperty msDS-AllowedToActOnBehalfOfOtherIdentity")
    if edge_type == "ReadGMSAPassword":
        return f"Get-ADServiceAccount {_q(_id(tgt).rstrip('$'))} -Properties PrincipalsAllowedToRetrieveManagedPassword"
    if edge_type == "GPOControls":
        return f"Get-GPInheritance -Target {_q(ev.get('object') or '')}"
    if edge_type == "SIDHistoryTrust":
        return "Get-ADTrust -Filter * | Select-Object Name, Direction, IntraForest, ForestTransitive, SIDFilteringQuarantined, SIDFilteringForestAware"
    return ""


# Read-only checks for findings that do not carry their own `verify` (hygiene.py findings do).
FINDING_VERIFY: Dict[str, str] = {
    "domain_admin_member": "Get-ADGroupMember 'Domain Admins' -Recursive | Select-Object SamAccountName",
    "domain_admin_sprawl": "Get-ADGroupMember 'Domain Admins' -Recursive | Select-Object SamAccountName",
    "kerberoastable_user": "Get-ADUser -Filter 'ServicePrincipalName -like \"*\"' -Properties ServicePrincipalName | Select-Object SamAccountName, ServicePrincipalName",
    "kerberoastable_admin": "Get-ADUser -Filter 'ServicePrincipalName -like \"*\" -and AdminCount -eq 1' -Properties ServicePrincipalName",
    "asrep_roastable": "Get-ADUser -Filter 'DoesNotRequirePreAuth -eq $true' | Select-Object SamAccountName",
    "password_never_expires": "Get-ADUser -Filter 'PasswordNeverExpires -eq $true -and Enabled -eq $true' | Select-Object SamAccountName",
    "laps_missing": "Get-ADComputer -Filter * -Properties ms-Mcs-AdmPwdExpirationTime, msLAPS-PasswordExpirationTime | Select-Object Name, ms-Mcs-AdmPwdExpirationTime, msLAPS-PasswordExpirationTime",
    "machine_account_quota": "Get-ADObject (Get-ADDomain).DistinguishedName -Properties ms-DS-MachineAccountQuota",
    "krbtgt_password_age": "Get-ADUser krbtgt -Properties PasswordLastSet",
    "privileged_not_protected": "Get-ADGroupMember 'Protected Users'",
    "privileged_delegable": "Get-ADUser -Filter 'AdminCount -eq 1' -Properties AccountNotDelegated | Select-Object SamAccountName, AccountNotDelegated",
    "weak_password_policy": "Get-ADDefaultDomainPasswordPolicy",
    "stale_computers": "Search-ADAccount -AccountInactive -TimeSpan 90.00:00:00 -ComputersOnly | Select-Object Name, LastLogonDate",
    "stale_disabled_member": "Get-ADUser -Filter 'Enabled -eq $false' -Properties MemberOf | Where-Object MemberOf | Select-Object SamAccountName, MemberOf",
    "unconstrained_delegation": "Get-ADComputer -Filter 'TrustedForDelegation -eq $true -and PrimaryGroupID -ne 516' | Select-Object Name",
    "dcsync_rights": verify_command("DCSync", "", ""),
    "operator_group_members": "'Account Operators','Server Operators','Backup Operators','Print Operators' | ForEach-Object { Get-ADGroupMember $_ }",
    "trust_no_sid_filtering": verify_command("SIDHistoryTrust", "", ""),
    "trust_bidirectional": verify_command("SIDHistoryTrust", "", ""),
}
_ACL_FINDINGS = {"generic_all_on_user", "generic_all_on_group", "write_dacl", "write_owner", "generic_write",
                 "acl_permission_abuse"}


def add_finding_verification(findings: List[Dict[str, Any]]) -> None:
    """Attach a read-only `verify` command to findings that have none."""
    for f in findings:
        if f.get("verify"):
            continue
        ft = f.get("finding_type", "")
        aff = f.get("affected_objects") or []
        if ft in _ACL_FINDINGS and len(aff) >= 2:
            f["verify"] = (f"(Get-Acl \"AD:$((Get-ADObject -Filter \"Name -eq '{_id(aff[-1])}'\").DistinguishedName)\").Access | "
                           f"Where-Object IdentityReference -like {_q('*' + _id(aff[0]))}")
        elif ft in FINDING_VERIFY:
            f["verify"] = FINDING_VERIFY[ft]
