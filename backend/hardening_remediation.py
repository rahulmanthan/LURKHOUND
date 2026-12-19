"""Remediation templates for the baseline hardening findings (see hardening.py)."""

HARDENING_REMEDIATION = {
    "laps_missing": {
        "explanation": (
            "Without LAPS, local administrator passwords are usually identical across machines or rarely changed. "
            "LAPS gives every computer a unique, automatically rotated local admin password stored in the directory."
        ),
        "fix_guidance": (
            "1. Use Windows LAPS (built into current Windows updates) rather than legacy LAPS where possible.\n"
            "2. Extend the schema once and grant computers permission to write their own password.\n"
            "3. Configure the 'Configure password backup directory' policy (Active Directory) via GPO.\n"
            "4. Restrict who can read the stored passwords to the smallest possible group."
        ),
        "powershell": (
            "# Windows LAPS: extend the schema (run once as a Schema Admin)\n"
            "Update-LapsADSchema\n"
            "# Let computers in an OU write their own password\n"
            "Set-LapsADComputerSelfPermission -Identity 'OU=Workstations,DC=yourdomain,DC=local'\n"
            "# Then enable the LAPS policy through Group Policy and verify with:\n"
            "Get-LapsADPassword -Identity '{source}' -AsPlainText"
        ),
        "risk_reduction": "Stops one stolen local admin password from working on every other machine.",
    },
    "machine_account_quota": {
        "explanation": (
            "ms-DS-MachineAccountQuota lets ordinary users create computer accounts. Attackers use those accounts "
            "as controlled principals in delegation and relay attacks."
        ),
        "fix_guidance": (
            "1. Set the quota to 0.\n"
            "2. Delegate the right to join computers to a dedicated provisioning group or service account.\n"
            "3. Review existing computer accounts created by non-admin users (ms-DS-CreatorSID)."
        ),
        "powershell": (
            "# Disallow computer-account creation by ordinary users\n"
            "Set-ADDomain -Identity (Get-ADDomain) -Replace @{'ms-DS-MachineAccountQuota'='0'}"
        ),
        "risk_reduction": "Removes a free, low-privilege way to obtain a controlled computer account.",
    },
    "krbtgt_password_age": {
        "explanation": (
            "The krbtgt secret signs all Kerberos tickets. If it has never been rotated since a compromise, forged "
            "tickets stay valid. It must be reset twice, with replication time in between, because AD keeps the "
            "previous value."
        ),
        "fix_guidance": (
            "1. Plan the rotation: it is safe but will invalidate existing tickets once the second reset is done.\n"
            "2. Reset the krbtgt password, wait for replication and at least the maximum ticket lifetime (default 10 hours).\n"
            "3. Reset it a second time.\n"
            "4. Repeat on a schedule (for example every 180 days). Microsoft's New-KrbtgtKeys.ps1 script automates this safely."
        ),
        "powershell": (
            "# Preferred: use Microsoft's New-KrbtgtKeys.ps1 (checks replication health first).\n"
            "# Manual single reset (repeat after replication and ticket lifetime have passed):\n"
            "Set-ADAccountPassword -Identity 'krbtgt' -Reset -NewPassword "
            "(ConvertTo-SecureString -String ([guid]::NewGuid().ToString() + 'Aa1!') -AsPlainText -Force)"
        ),
        "risk_reduction": "Invalidates any forged or stolen tickets signed with the old krbtgt secret.",
    },
    "privileged_not_protected": {
        "explanation": (
            "Members of Protected Users cannot authenticate with NTLM or weak Kerberos ciphers, cannot be delegated, "
            "and get four-hour TGTs. This removes several credential-theft techniques for admin accounts."
        ),
        "fix_guidance": (
            "1. Confirm the domain functional level is Windows Server 2012 R2 or higher.\n"
            "2. Add personal admin accounts to Protected Users.\n"
            "3. Do NOT add service accounts or computer accounts; test break-glass accounts first.\n"
            "4. Make sure admins sign in with Kerberos (by name, not IP address)."
        ),
        "powershell": (
            "# Add a privileged account to Protected Users\n"
            "Add-ADGroupMember -Identity 'Protected Users' -Members '{source}'"
        ),
        "risk_reduction": "Blocks NTLM relay/pass-the-hash and delegation abuse against the most valuable accounts.",
    },
    "privileged_delegable": {
        "explanation": (
            "Accounts not flagged as sensitive can be impersonated by any service that holds delegation rights, "
            "so delegation misconfigurations lead directly to administrator access."
        ),
        "fix_guidance": (
            "1. Tick 'Account is sensitive and cannot be delegated' on every privileged account.\n"
            "2. Prefer adding them to Protected Users, which also prevents delegation."
        ),
        "powershell": (
            "# Mark an account as sensitive (not delegable)\n"
            "Set-ADUser -Identity '{source}' -AccountNotDelegated $true"
        ),
        "risk_reduction": "Makes delegation-based impersonation of privileged accounts impossible.",
    },
    "passwd_notreqd": {
        "explanation": "The PASSWD_NOTREQD flag allows an account to have an empty password even if policy forbids it.",
        "fix_guidance": (
            "1. Clear the flag on every account that has it.\n"
            "2. Reset the password on each affected account, because it may already be empty."
        ),
        "powershell": (
            "Set-ADAccountControl -Identity '{source}' -PasswordNotRequired $false\n"
            "# Then force a password reset\n"
            "Set-ADUser -Identity '{source}' -ChangePasswordAtLogon $true"
        ),
        "risk_reduction": "Removes accounts that may be accessible without any password.",
    },
    "reversible_encryption": {
        "explanation": "Reversible encryption stores a recoverable form of the password, equivalent to plaintext for anyone with directory access.",
        "fix_guidance": (
            "1. Clear the flag on every affected account.\n"
            "2. Reset the passwords afterwards, because the stored value may already be exposed.\n"
            "3. Make sure the domain policy 'Store passwords using reversible encryption' is Disabled."
        ),
        "powershell": (
            "Set-ADAccountControl -Identity '{source}' -AllowReversiblePasswordEncryption $false\n"
            "Set-ADUser -Identity '{source}' -ChangePasswordAtLogon $true"
        ),
        "risk_reduction": "Prevents password recovery from the directory database.",
    },
    "des_only_kerberos": {
        "explanation": "DES-only Kerberos keys can be broken in hours, exposing the account's secret.",
        "fix_guidance": (
            "1. Clear the DES-only flag.\n"
            "2. Reset the password so modern AES keys are generated.\n"
            "3. Check applications that genuinely depend on DES before changing production accounts."
        ),
        "powershell": (
            "Set-ADAccountControl -Identity '{source}' -UseDESKeyOnly $false\n"
            "Set-ADUser -Identity '{source}' -ChangePasswordAtLogon $true"
        ),
        "risk_reduction": "Removes trivially crackable Kerberos keys.",
    },
    "eol_operating_system": {
        "explanation": "Operating systems past end of support no longer receive security fixes, so known flaws stay exploitable forever.",
        "fix_guidance": (
            "1. Upgrade or retire each system; prioritise domain controllers and servers.\n"
            "2. Until then, isolate the systems on a restricted network segment.\n"
            "3. Remove them from privileged groups and block their administrative access to supported systems."
        ),
        "powershell": (
            "# List end-of-life systems\n"
            "Get-ADComputer -Filter * -Properties OperatingSystem |\n"
            "  Where-Object { $_.OperatingSystem -match 'Windows (XP|Vista|7|8)|Server (2003|2008|2012)' } |\n"
            "  Select-Object Name, OperatingSystem"
        ),
        "risk_reduction": "Removes the easiest, best-documented entry points into the network.",
    },
    "low_functional_level": {
        "explanation": "A low domain functional level prevents modern security features such as Protected Users and authentication policy silos.",
        "fix_guidance": (
            "1. Make sure all domain controllers run a supported Windows Server version.\n"
            "2. Raise the domain functional level. This cannot be rolled back, so test and back up first."
        ),
        "powershell": (
            "# Irreversible - verify all DCs first\n"
            "Set-ADDomainMode -Identity (Get-ADDomain) -DomainMode Windows2016Domain"
        ),
        "risk_reduction": "Unlocks modern credential-theft protections.",
    },
}

HARDENING_TECHNIQUES = {
    "T1078.003": {
        "id": "T1078.003", "name": "Valid Accounts: Local Accounts",
        "tactic": "Defense Evasion, Persistence, Privilege Escalation, Initial Access",
        "url": "https://attack.mitre.org/techniques/T1078/003/",
        "description": "Adversaries may use credentials of local accounts, which are often shared across many systems.",
    },
    "T1136.002": {
        "id": "T1136.002", "name": "Create Account: Domain Account",
        "tactic": "Persistence",
        "url": "https://attack.mitre.org/techniques/T1136/002/",
        "description": "Adversaries may create a domain account to maintain access to victim systems.",
    },
    "T1210": {
        "id": "T1210", "name": "Exploitation of Remote Services",
        "tactic": "Lateral Movement",
        "url": "https://attack.mitre.org/techniques/T1210/",
        "description": "Adversaries may exploit remote services to gain unauthorized access to internal systems.",
    },
}

HARDENING_FINDING_TECHNIQUES = {
    "laps_missing": ["T1078.003", "T1550.002"],
    "machine_account_quota": ["T1136.002"],
    "krbtgt_password_age": ["T1558.001"],
    "privileged_not_protected": ["T1550.002", "T1558"],
    "privileged_delegable": ["T1550.003", "T1558"],
    "passwd_notreqd": ["T1078.002", "T1110"],
    "reversible_encryption": ["T1003"],
    "des_only_kerberos": ["T1558"],
    "eol_operating_system": ["T1210"],
    "low_functional_level": [],
}
