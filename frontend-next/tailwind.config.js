/** @type {import('tailwindcss').Config} */
// LurkHound — Crimson Ops design system
module.exports = {
    content: ['./src/**/*.{js,ts,jsx,tsx}'],
    theme: {
        extend: {
            fontFamily: {
                sans: ['Inter', 'system-ui', 'sans-serif'],
                display: ['Space Grotesk', 'Inter', 'sans-serif'],
                mono: ['JetBrains Mono', 'ui-monospace', 'monospace'],
            },
            colors: {
                bg: {
                    base: '#070709',
                    card: '#0D0D12',
                    raised: '#15151B',
                    border: '#1D1D24',
                    line: '#17171D',
                },
                ink: {
                    DEFAULT: '#ECECF1',
                    muted: '#A3A3AE',
                    subtle: '#C9C9D2',
                    faint: '#8B8B97',
                },
                accent: {
                    DEFAULT: '#FF4D5E',
                    hover: '#FF6B79',
                    deep: '#160B0E',
                    muted: 'rgba(255,77,94,0.12)',
                    border: 'rgba(255,77,94,0.32)',
                },
                amber: {
                    DEFAULT: '#F5B941',
                    muted: 'rgba(245,185,65,0.12)',
                    border: 'rgba(245,185,65,0.32)',
                },
                ok: { DEFAULT: '#54D98C', muted: 'rgba(84,217,140,0.12)' },
                severity: {
                    critical: '#FF4D5E',
                    high: '#FF8A3D',
                    medium: '#F5B941',
                    low: '#54D98C',
                },
            },
            borderRadius: { sm: '6px', md: '10px', lg: '14px', xl: '18px' },
            letterSpacing: { tactical: '0.16em', wide2: '0.2em' },
            boxShadow: {
                glow: '0 0 0 1px rgba(255,77,94,0.25), 0 8px 32px -8px rgba(255,77,94,0.35)',
                panel: '0 1px 0 0 rgba(255,255,255,0.03) inset, 0 12px 40px -12px rgba(0,0,0,0.6)',
            },
            keyframes: {
                'lh-rise': { from: { opacity: '0', transform: 'translateY(10px)' }, to: { opacity: '1', transform: 'none' } },
                'lh-fade': { from: { opacity: '0' }, to: { opacity: '1' } },
                'lh-sweep': { from: { transform: 'translateX(-100%)' }, to: { transform: 'translateX(100%)' } },
                'lh-ping': { '0%': { transform: 'scale(1)', opacity: '0.7' }, '100%': { transform: 'scale(2.6)', opacity: '0' } },
                'lh-bar': { from: { transform: 'scaleX(0)' }, to: { transform: 'scaleX(1)' } },
                'lh-draw': { from: { strokeDashoffset: 'var(--lh-len, 1000)' }, to: { strokeDashoffset: '0' } },
            },
            animation: {
                'lh-rise': 'lh-rise 0.55s cubic-bezier(0.2,0.8,0.2,1) both',
                'lh-fade': 'lh-fade 0.4s ease-out both',
                'lh-sweep': 'lh-sweep 2.4s ease-in-out infinite',
                'lh-ping': 'lh-ping 1.6s cubic-bezier(0,0,0.2,1) infinite',
                'lh-bar': 'lh-bar 0.9s cubic-bezier(0.2,0.8,0.2,1) both',
                'lh-draw': 'lh-draw 1.2s cubic-bezier(0.2,0.8,0.2,1) both',
            },
        },
    },
    plugins: [],
}
