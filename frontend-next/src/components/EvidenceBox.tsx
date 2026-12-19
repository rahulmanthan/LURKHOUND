'use client'
// What a finding or attack-path step rests on, and a read-only command to confirm it yourself.
import { useState } from 'react'
import { Check, Copy, FileSearch, Info, ShieldQuestion } from 'lucide-react'
import type { Evidence } from '@/types'

const KNOWN_GUIDS: Record<string, string> = {
    '00299570-246d-11d0-a768-00aa006e0529': 'User-Force-Change-Password',
    'bf9679c0-0de6-11d0-a285-00aa003049e2': 'member',
    'f3a64788-5306-11d1-a9c5-0000f80367c1': 'servicePrincipalName',
    '5b47d60f-6090-40b2-9f37-2a4de88f3063': 'msDS-KeyCredentialLink',
    '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2': 'DS-Replication-Get-Changes',
    '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2': 'DS-Replication-Get-Changes-All',
    '0e10c968-78fb-11d2-90d4-00c04f79dc55': 'Certificate-Enrollment',
    'a05b8cc2-17bc-4802-a710-e7c15ab866a2': 'Certificate-AutoEnrollment',
    '3f78c3e5-f79a-46bd-a0b8-9d18116ddc79': 'msDS-AllowedToActOnBehalfOfOtherIdentity',
    '4c164200-20c0-11d0-a768-00aa006e0529': 'User-Account-Restrictions',
}

function Row({ k, v, mono = true }: { k: string; v: React.ReactNode; mono?: boolean }) {
    return (
        <div className="grid grid-cols-[120px_minmax(0,1fr)] gap-3 py-1.5 border-t border-bg-line first:border-t-0">
            <span className="text-[12px] text-ink-faint">{k}</span>
            <span className={mono ? 'font-mono text-[12px] text-ink-subtle break-all' : 'text-[12.5px] text-ink-subtle'}>{v}</span>
        </div>
    )
}

function Item({ ev }: { ev: Evidence }) {
    if (ev.kind === 'inferred' || (!ev.object && !ev.attribute && ev.note)) {
        return (
            <p className="flex items-start gap-2 rounded-md border border-amber-border bg-amber-muted px-3 py-2 text-[12.5px] leading-relaxed text-amber">
                <ShieldQuestion size={14} className="mt-0.5 flex-shrink-0" />
                <span><b>Inferred, not collected.</b> {ev.note}</span>
            </p>
        )
    }
    const guid = (ev.object_type || '').toLowerCase()
    return (
        <div className="rounded-md border border-bg-border bg-bg-base/60 px-3 py-1.5">
            {ev.kind === 'ace' && <>
                <Row k="Permission entry" v={<span className={ev.ace === 'Deny' ? 'text-ok' : 'text-accent'}>{ev.ace}{ev.via ? ` · via ${ev.via}` : ''}</span>} mono={false} />
                {ev.object && <Row k="On object" v={ev.object} />}
                {ev.sid && <Row k="Principal SID" v={ev.sid} />}
                {ev.mask && <Row k="Access mask" v={ev.mask} />}
                <Row k="Applies to" v={guid ? `${KNOWN_GUIDS[guid] ?? 'property / right'} (${guid})` : 'all properties and rights'} />
                <Row k="Inherited" v={ev.inherited ? 'yes, from a parent container' : 'no, set on the object'} mono={false} />
            </>}
            {ev.kind === 'owner' && <>
                <Row k="Owner" v={ev.sid ?? ''} />
                <Row k="Meaning" v="The owner can always rewrite the object's permissions." mono={false} />
            </>}
            {ev.kind === 'sharphound' && <>
                <Row k="Source" v="SharpHound collection" mono={false} />
                {ev.right && <Row k="Right" v={ev.right} />}
                {ev.sid && <Row k="Principal SID" v={ev.sid} />}
                {ev.inherited != null && <Row k="Inherited" v={ev.inherited ? 'yes' : 'no'} mono={false} />}
                {ev.note && <Row k="Note" v={ev.note} mono={false} />}
            </>}
            {(ev.kind === 'attribute' || ev.kind === 'gplink') && <>
                {ev.object && <Row k="Object" v={ev.object} />}
                {ev.attribute && <Row k="Attribute" v={ev.attribute} />}
                {ev.value && <Row k="Value" v={ev.value} />}
            </>}
        </div>
    )
}

export function EvidenceBox({ evidence, verify, title = 'Evidence' }: {
    evidence?: Evidence | Evidence[] | null; verify?: string | null; title?: string
}) {
    const [copied, setCopied] = useState(false)
    const items = (Array.isArray(evidence) ? evidence : evidence ? [evidence] : []).filter(Boolean) as Evidence[]
    if (!items.length && !verify) return null
    const shown = items.slice(0, 6)
    return (
        <div className="rounded-lg border border-bg-border bg-bg-raised/60 p-4">
            <p className="lh-label mb-2.5 flex items-center gap-1.5"><FileSearch size={12} /> {title}</p>
            {shown.length > 0 ? (
                <div className="space-y-2">{shown.map((ev, i) => <Item key={i} ev={ev} />)}</div>
            ) : (
                <p className="flex items-start gap-2 text-[12.5px] text-ink-muted">
                    <Info size={13} className="mt-0.5 flex-shrink-0" />
                    The raw entry was not stored for this scan (older scan or imported file). The command below shows it live.
                </p>
            )}
            {items.length > shown.length && <p className="mt-2 text-[12px] text-ink-faint">+{items.length - shown.length} more</p>}
            {verify && (
                <div className="mt-3 overflow-hidden rounded-md border border-bg-border bg-bg-base">
                    <div className="flex items-center justify-between border-b border-bg-border bg-bg-raised px-3 py-1.5">
                        <span className="text-[12px] font-medium text-ink-muted">Confirm it yourself <span className="text-ink-faint">· read-only PowerShell</span></span>
                        <button type="button"
                            onClick={() => { navigator.clipboard?.writeText(verify); setCopied(true); setTimeout(() => setCopied(false), 1800) }}
                            className="flex items-center gap-1.5 rounded px-2 py-0.5 text-[12px] text-ink-muted hover:bg-bg-border/60 hover:text-ink">
                            {copied ? <Check size={12} className="text-ok" /> : <Copy size={12} />}{copied ? 'Copied' : 'Copy'}
                        </button>
                    </div>
                    <pre className="overflow-x-auto whitespace-pre-wrap break-all p-3 font-mono text-[12px] leading-relaxed text-ink-subtle">{verify}</pre>
                </div>
            )}
        </div>
    )
}
