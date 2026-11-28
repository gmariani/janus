import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

// index.php is the HTML page; Vite only bundles the script it loads.
// Development: `npm run serve` (PHP on :8000) + `npm run dev` (Vite on :5173),
// with APP_ENV=development and VITE_DEV_SERVER=http://localhost:5173 in .env.
export default defineConfig({
    plugins: [react()],
    resolve: {
        // msgreader's iconv-lite needs Node's Buffer; the browser's TextDecoder does the same job.
        // A full path: the dev server's dependency pre-bundling reads a leading "/" as the disk's root, not the project's.
        alias: { 'iconv-lite': decodeURIComponent(new URL('./frontend/src/lib/iconv-shim.ts', import.meta.url).pathname) },
    },
    // Relative asset URLs so the site works from a sub-directory (e.g. /projects/janus/).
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
        port: 5173,
        strictPort: true,
        origin: 'http://localhost:5173',
        cors: { origin: 'http://localhost:8000' },
    },
});
