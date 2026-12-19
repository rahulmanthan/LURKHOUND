'use client'
// Import a SharpHound collection: adds what LDAP cannot see (local admins, sessions, remote-access rights).
import { useRef, useState } from 'react'
import { Upload, Loader2, FileArchive } from 'lucide-react'
import { importSharpHound } from '@/lib/api'

export default function SharpHoundImport({ disabled, onImported, onError }: {
    disabled?: boolean
    onImported: (sessionId: string) => void
    onError: (msg: string) => void
}) {
    const input = useRef<HTMLInputElement>(null)
    const [busy, setBusy] = useState<string | null>(null)
    const [drag, setDrag] = useState(false)

    const run = async (list: FileList | null) => {
        const files = Array.from(list ?? []).filter(f => /\.(zip|json)$/i.test(f.name))
        if (!files.length) { onError('Choose the .zip that SharpHound produced, or its .json files.'); return }
        setBusy(files.length === 1 ? files[0].name : `${files.length} files`)
        try {
            const r = await importSharpHound(files)
            onImported(r.session_id)
        } catch (e) {
            onError(e instanceof Error ? e.message : 'Import failed')
            setBusy(null)
        } finally {
            if (input.current) input.current.value = ''
        }
    }

    return (
        <div
            onDragOver={e => { e.preventDefault(); if (!disabled && !busy) setDrag(true) }}
            onDragLeave={() => setDrag(false)}
            onDrop={e => { e.preventDefault(); setDrag(false); if (!disabled && !busy) run(e.dataTransfer.files) }}
            className={'rounded-lg border border-dashed p-4 transition-colors ' +
                (drag ? 'border-accent bg-accent-deep' : 'border-bg-border bg-bg-card/60 hover:border-accent-border')}>
            <input ref={input} type="file" accept=".zip,.json" multiple className="hidden" onChange={e => run(e.target.files)} />
            <button type="button" disabled={disabled || !!busy} onClick={() => input.current?.click()}
                className="flex w-full items-center gap-3 text-left disabled:opacity-60">
                <span className="flex h-10 w-10 flex-shrink-0 items-center justify-center rounded-lg border border-bg-border bg-bg-raised">
                    {busy ? <Loader2 size={17} className="animate-spin text-accent" /> : <FileArchive size={17} className="text-accent" />}
                </span>
                <span className="min-w-0 flex-1">
                    <span className="block text-[13.5px] font-semibold text-ink">
                        {busy ? `Importing ${busy}…` : 'Import a SharpHound collection'}
                    </span>
                    <span className="block text-[12px] text-ink-muted leading-snug">
                        Drop the .zip here or click to choose. Adds what LDAP cannot see: local admins, signed-in sessions and RDP rights.
                    </span>
                </span>
                {!busy && <Upload size={15} className="flex-shrink-0 text-ink-faint" />}
            </button>
        </div>
    )
}
