'use client'
// LurkHound — Crimson Ops skeletons. Raised blocks with a slow crimson sweep (.lh-shimmer).

export function SkeletonPulse({ className = '' }: { className?: string }) {
    return (
        <div aria-hidden="true"
            className={`lh-shimmer rounded-md bg-bg-raised border border-bg-line ${className}`} />
    )
}

/** Skeleton for a stat card */
export function SkeletonStatCard() {
    return (
        <div className="lh-panel p-5 animate-lh-fade" role="status" aria-label="Loading metric">
            <div className="flex items-center gap-2 mb-4">
                <SkeletonPulse className="w-4 h-4 rounded" />
                <SkeletonPulse className="w-20 h-3" />
            </div>
            <SkeletonPulse className="w-24 h-9 mb-2.5" />
            <SkeletonPulse className="w-16 h-3" />
        </div>
    )
}

/** Skeleton for a finding card */
export function SkeletonFindingCard() {
    return (
        <div className="lh-panel p-5 space-y-3.5 animate-lh-fade" role="status" aria-label="Loading finding">
            <div className="flex items-center gap-3">
                <SkeletonPulse className="w-[72px] h-6" />
                <SkeletonPulse className="flex-1 h-4" />
                <SkeletonPulse className="w-10 h-4" />
            </div>
            <SkeletonPulse className="w-3/4 h-3" />
            <SkeletonPulse className="w-1/2 h-3" />
        </div>
    )
}

/** Skeleton for the risk gauge */
export function SkeletonGauge() {
    return (
        <div className="flex flex-col items-center gap-4 py-6 animate-lh-fade" role="status" aria-label="Loading risk score">
            <div className="lh-shimmer relative w-44 h-44 rounded-full border-[14px] border-bg-raised">
                <div className="absolute inset-0 flex flex-col items-center justify-center gap-2">
                    <SkeletonPulse className="w-14 h-8" />
                    <SkeletonPulse className="w-10 h-2.5" />
                </div>
            </div>
            <SkeletonPulse className="w-32 h-3" />
        </div>
    )
}

/** Skeleton for a list row */
export function SkeletonRow() {
    return (
        <div className="flex items-center gap-3 py-2.5 border-b border-bg-line last:border-b-0 animate-lh-fade" role="status" aria-label="Loading row">
            <SkeletonPulse className="w-2.5 h-2.5 rounded-full flex-shrink-0" />
            <SkeletonPulse className="flex-1 h-4" />
            <SkeletonPulse className="w-14 h-5" />
        </div>
    )
}
