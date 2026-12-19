// Plain-language descriptions for the 3D graph inspector: what an object is,
// why it matters, and what each connection lets one object do to another.
import { kindOf, KIND_INFO, ABUSABLE } from './engine'

export type DescNode = { id: string; label: string; type: string; isDC: boolean; isHvt: boolean; isAdmin: boolean }

const WELL_KNOWN: Record<string, string> = {
    'DOMAIN ADMINS': 'Full administrators of the domain. Any member controls every computer and account in it.',
    'ENTERPRISE ADMINS': 'Administrators of the whole forest, the most powerful group in Active Directory.',
    'SCHEMA ADMINS': 'Can change the Active Directory schema itself. Should normally be empty.',
    'ADMINISTRATORS': 'Built-in administrators of the domain controllers, equivalent to Domain Admins.',
    'ACCOUNT OPERATORS': 'Can create and change most users and groups. An often-overlooked route to Domain Admin.',
    'BACKUP OPERATORS': 'Can back up domain controllers, which includes copying the password database.',
    'SERVER OPERATORS': 'Can sign in to and manage domain controllers, including their services.',
    'PRINT OPERATORS': 'Can load printer drivers on domain controllers, a known route to running code there.',
    'GROUP POLICY CREATOR OWNERS': 'Can create Group Policy objects that may later apply to many machines.',
    'DNSADMINS': 'Can make the DNS service load code. DNS often runs on domain controllers.',
    'DOMAIN CONTROLLERS': 'Every domain controller in the domain.',
    'READ-ONLY DOMAIN CONTROLLERS': 'Read-only domain controllers, which keep a limited copy of the directory.',
    'ENTERPRISE READ-ONLY DOMAIN CONTROLLERS': 'Read-only domain controllers across the forest.',
    'PROTECTED USERS': 'Members get extra protection against credential theft: no NTLM, no delegation, short-lived tickets.',
    'DOMAIN USERS': 'Every user in the domain. Any right given to this group is given to everyone.',
    'DOMAIN COMPUTERS': 'Every computer joined to the domain.',
    'DOMAIN GUESTS': 'Guest accounts of the domain. Should have no meaningful rights.',
    'GUESTS': 'Built-in guests group. Should have no meaningful rights.',
    'USERS': 'Built-in local users group.',
    'REMOTE DESKTOP USERS': 'Can sign in with Remote Desktop wherever this group is allowed.',
    'CERT PUBLISHERS': 'Can publish certificates to the directory.',
    'DENIED RODC PASSWORD REPLICATION GROUP': 'Accounts whose passwords are never cached on read-only domain controllers.',
    'ALLOWED RODC PASSWORD REPLICATION GROUP': 'Accounts whose passwords may be cached on read-only domain controllers.',
    'PRE-WINDOWS 2000 COMPATIBLE ACCESS': 'A legacy group that can give wide read access to the directory.',
    'KEY ADMINS': 'Can manage key credentials, which can be abused to sign in as other accounts.',
    'ENTERPRISE KEY ADMINS': 'Can manage key credentials across the forest, which can be abused to sign in as other accounts.',
    'KRBTGT': 'Signs every Kerberos ticket in the domain. Its key lets an attacker forge tickets for anyone (a Golden Ticket).',
    'ADMINISTRATOR': 'The built-in domain administrator account.',
    'GUEST': 'The built-in guest account. Should stay disabled.',
}

const BY_KIND = {
    dc: "A domain controller. It holds the directory database and every account's password hash, so whoever controls it controls the whole domain.",
    domain: 'The domain itself. Rights over it, such as DCSync, mean full compromise.',
    group: 'A security group. Its members inherit every right granted to it.',
    user: 'A user account. Its connections show what it can reach and who can take it over.',
    computer: 'A domain-joined computer. Admin access to it exposes the credentials of anyone signed in there.',
    gpo: 'A Group Policy object. Whoever can edit it can run code on every computer it applies to.',
    unknown: 'An object referenced by a permission that was not part of the main collection.',
} as const

export function describeNode(n: DescNode) {
    const kind = kindOf(n)
    const known = WELL_KNOWN[n.label.toUpperCase()]
    const tags: { label: string; tone: 'crimson' | 'orange' | 'neutral' }[] = []
    if (n.isDC) tags.push({ label: 'Domain controller', tone: 'crimson' })
    else if (n.isHvt) tags.push({ label: 'High-value target', tone: 'crimson' })
    if (n.isAdmin) tags.push({ label: 'Privileged', tone: 'orange' })
    let why = ''
    if (n.isDC || n.isHvt) why = 'Attackers aim for this object: reaching it usually means owning the domain.'
    else if (n.isAdmin) why = 'This account has elevated rights, so stealing its credentials is a big step for an attacker.'
    else if (kind === 'computer') why = 'Admin rights on this computer would expose any credentials cached on it.'
    else if (kind === 'group') why = 'Anyone added to this group immediately gains all of its rights.'
    return {
        kind,
        kindLabel: KIND_INFO[kind].label,
        summary: known ?? BY_KIND[kind],
        why,
        tags,
    }
}

const EDGE_SENTENCES: Record<string, string> = {
    MemberOf: '{from} is a member of {to} and inherits all of its rights.',
    AdminTo: '{from} is a local administrator on {to}.',
    GenericAll: '{from} has full control of {to}.',
    GenericWrite: '{from} can change most attributes of {to}.',
    WriteDACL: '{from} can rewrite the permissions on {to} and grant itself full control.',
    WriteOwner: '{from} can take ownership of {to}, then change its permissions.',
    Owns: '{from} owns {to} and can change its permissions.',
    ForceChangePassword: "{from} can reset {to}'s password without knowing the old one.",
    HasSession: '{to} is signed in on {from}, so its credentials can be stolen from that machine.',
    CanRDP: '{from} can sign in to {to} with Remote Desktop.',
    CanPSRemote: '{from} can run PowerShell remotely on {to}.',
    ExecuteDCOM: '{from} can run code on {to} through DCOM.',
    AddMember: '{from} can add members to {to}.',
    AddSelf: '{from} can add itself to {to}.',
    AllExtendedRights: '{from} has all extended rights on {to}, such as resetting passwords and reading LAPS.',
    ReadLAPSPassword: '{from} can read the local administrator password of {to}.',
    ReadGMSAPassword: '{from} can read the password of the managed service account {to}.',
    AddKeyCredentialLink: '{from} can add a key credential to {to} and sign in as it (shadow credentials).',
    WriteSPN: '{from} can give {to} a service name, which makes its password crackable offline.',
    DCSync: '{from} can copy every password hash out of {to} (DCSync).',
    AllowedToAct: '{from} can impersonate any user to services on {to} (resource-based delegation).',
    AllowedToDelegate: '{from} can impersonate users to {to} (constrained delegation).',
    WriteAccountRestrictions: '{from} can configure delegation on {to}.',
    HasPermission: '{from} holds a permission on {to}.',
}

export function describeEdge(type: string, from: string, to: string): string {
    const tpl = EDGE_SENTENCES[type] ?? `{from} has ${type} on {to}.`
    return tpl.replace('{from}', from).replace('{to}', to)
}

export const isAbusable = (type: string) => ABUSABLE.has(type)
