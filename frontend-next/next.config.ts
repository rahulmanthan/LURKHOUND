import type { NextConfig } from 'next'

const nextConfig: NextConfig = {
    async rewrites() {
        return [
            // Proxy all /api/* calls to the Python FastAPI backend
            {
                source: '/api/:path*',
                destination: 'http://localhost:9000/api/:path*',
            },
            // Also proxy /health which lives at root in FastAPI
            {
                source: '/health',
                destination: 'http://localhost:9000/health',
            },
        ]
    },
    experimental: {
        cacheComponents: true,
        // The dashboard pages are client-rendered and load their data in the
        // browser, so only validate segments that opt in with `export const instant`.
        instantInsights: {
            validationLevel: 'manual-warning',
        },
    },
}

export default nextConfig
