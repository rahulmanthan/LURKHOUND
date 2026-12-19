'use client'
import React, { Component, ReactNode } from 'react'
import { AlertTriangle, RotateCcw, ChevronRight } from 'lucide-react'

type Props = { children: ReactNode; fallbackMessage?: string }
type State = { hasError: boolean; error: Error | null }

export class ErrorBoundary extends Component<Props, State> {
    constructor(props: Props) {
        super(props)
        this.state = { hasError: false, error: null }
    }

    static getDerivedStateFromError(error: Error): State {
        return { hasError: true, error }
    }

    componentDidCatch(error: Error, info: React.ErrorInfo) {
        console.error('[ErrorBoundary]', error, info.componentStack)
    }

    render() {
        if (this.state.hasError) {
            const err = this.state.error
            return (
                <div className="flex items-center justify-center min-h-[320px] px-6 py-10">
                    <section role="alert" aria-live="assertive"
                        className="lh-panel w-full max-w-lg p-7 animate-lh-rise">
                        <div className="flex items-start gap-4">
                            <div className="w-11 h-11 rounded-lg bg-accent-muted border border-accent-border flex items-center justify-center flex-shrink-0">
                                <AlertTriangle size={20} className="text-accent" aria-hidden="true" />
                            </div>
                            <div className="min-w-0 flex-1">
                                <p className="lh-label mb-1.5">View error</p>
                                <h2 className="font-display text-lg font-semibold text-ink leading-snug">
                                    {this.props.fallbackMessage || 'Something went wrong loading this view'}
                                </h2>
                                <p className="text-sm text-ink-muted mt-1.5 leading-relaxed">
                                    Your data is safe. Retry to reload this section — if it keeps failing, check that the LurkHound backend is running.
                                </p>
                            </div>
                        </div>

                        <details className="group mt-5 rounded-md border border-bg-border bg-bg-raised">
                            <summary className="flex items-center gap-2 cursor-pointer select-none px-3.5 py-2.5 text-xs font-medium text-ink-subtle hover:text-ink list-none [&::-webkit-details-marker]:hidden">
                                <ChevronRight size={14} className="transition-transform group-open:rotate-90" aria-hidden="true" />
                                Technical details
                            </summary>
                            <pre className="px-3.5 pb-3 pt-1 font-mono text-[11px] leading-relaxed text-ink-muted whitespace-pre-wrap break-words max-h-48 overflow-auto">
                                {(err?.name ? err.name + ': ' : '') + (err?.message || 'An unexpected error occurred.')}
                            </pre>
                        </details>

                        <div className="flex justify-end mt-5">
                            <button
                                onClick={() => this.setState({ hasError: false, error: null })}
                                className="inline-flex items-center gap-2 rounded-md bg-accent px-4 py-2 text-sm font-semibold text-white hover:bg-accent-hover transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-accent focus-visible:ring-offset-2 focus-visible:ring-offset-bg-base"
                            >
                                <RotateCcw size={14} aria-hidden="true" /> Try again
                            </button>
                        </div>
                    </section>
                </div>
            )
        }

        return this.props.children
    }
}
