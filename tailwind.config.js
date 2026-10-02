/**
 * Tailwind configuration for the MalGuard dashboard.
 *
 * This file replaces the runtime `tailwind.config = {...}` object that
 * `base.html` and `login.html` used to assign to the Play CDN script
 * (roadmap FE-14). The theme below is that object, verbatim, so the compiled
 * stylesheet is visually identical to what the CDN produced -- including the
 * custom `brand` and `surface` palettes, which the templates reference as
 * `bg-brand-600`, `text-surface-900` and so on.
 *
 * Rebuild with the pinned version in `docs/frontend/OFFLINE_ASSET_INVENTORY.md`:
 *
 *     npx tailwindcss@3.4.17 -c tailwind.config.js \
 *         -i malguard/dashboard/static/css/malguard.src.css \
 *         -o malguard/dashboard/static/css/app.css --minify
 *
 * The build is deterministic: same config + same templates => same bytes.
 * If you change a template's utility classes, rebuild or the new class will
 * have no styles -- the Play CDN used to find them by watching the live DOM at
 * runtime, which is exactly the behaviour FE-14 removed.
 */
module.exports = {
  content: [
    './malguard/dashboard/templates/**/*.html',
    './malguard/dashboard/static/js/**/*.js',
  ],
  theme: {
    extend: {
      fontFamily: { sans: ['Inter', 'system-ui', 'sans-serif'] },
      colors: {
        brand: {
          50: '#eff6ff', 100: '#dbeafe', 200: '#bfdbfe', 300: '#93c5fd',
          400: '#60a5fa', 500: '#3b82f6', 600: '#2563eb', 700: '#1d4ed8',
          800: '#1e40af', 900: '#1e3a8a',
        },
        surface: {
          50: '#f8fafc', 100: '#f1f5f9', 200: '#e2e8f0', 300: '#cbd5e1',
          400: '#94a3b8', 500: '#64748b', 600: '#475569', 700: '#334155',
          800: '#1e293b', 900: '#0f172a',
        },
      },
    },
  },
  plugins: [],
};
