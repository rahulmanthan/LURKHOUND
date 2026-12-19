import DashboardShell from './DashboardShell'

/**
 * The dashboard is a client-side app: the session lives in the browser and all
 * data is fetched from the local FastAPI backend after the page loads. There is
 * nothing for the server to prerender, so instant-navigation validation is
 * switched off for this segment. (`instant` must be exported from a Server
 * Component, which is why the UI lives in DashboardShell.)
 */
export const instant = false

export default function DashboardLayout({ children }: { children: React.ReactNode }) {
    return <DashboardShell>{children}</DashboardShell>
}
