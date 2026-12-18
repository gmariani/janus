import { defineConfig, type Plugin } from 'vite';
import react from '@vitejs/plugin-react';

/** When the site was built, as the footer shows it: 2-November-2026 (as on .chimera). */
const built = new Date();
const BUILD_DATE = `${built.getDate()}-${built.toLocaleString('en-US', { month: 'long' })}-${built.getFullYear()}`;

/** Writes build/built.txt, which index.php reads for the footer's "Last built on". */
const buildDate = (): Plugin => ({
    name: 'janus-build-date',
    apply: 'build',
    generateBundle() {
        this.emitFile({ type: 'asset', fileName: 'built.txt', source: BUILD_DATE });
    },
});

// index.php is the HTML page; Vite only bundles the script it loads.
// Development: `npm run serve` (PHP on :8001) + `npm run dev` (Vite on :5174),
// with APP_ENV=development and VITE_DEV_SERVER=http://localhost:5174 in .env.
export default defineConfig({
    plugins: [react(), buildDate()],
    resolve: {
        // msgreader's iconv-lite needs Node's Buffer; the browser's TextDecoder does the same job.
        // A full path: the dev server's dependency pre-bundling reads a leading "/" as the disk's root, not the project's.
        alias: { 'iconv-lite': decodeURIComponent(new URL('./frontend/src/lib/iconv-shim.ts', import.meta.url).pathname) },
    },
    // Relative asset URLs so the site works from a sub-directory (e.g. /janus/).
    base: './',
    build: {
        outDir: 'build',
        emptyOutDir: true,
        manifest: true,
        rolldownOptions: {
            input: 'frontend/src/main.tsx',
        },
    },
    server: {
        port: 5174,
        strictPort: true,
        origin: 'http://localhost:5174',
        cors: { origin: 'http://localhost:8001' },
    },
});
