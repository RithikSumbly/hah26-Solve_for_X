// Writes public/favicon.svg from the same geometry function the WebGL hero and the header mark use.
import { createServer } from 'vite';
import fs from 'node:fs';
const server = await createServer({ server: { middlewareMode: true }, appType: 'custom', logLevel: 'error' });
const m = await server.ssrLoadModule('/src/gl/antibody-geom.ts');
fs.writeFileSync(new URL('../public/favicon.svg', import.meta.url), m.markSvg(64) + '\n');
await server.close();
console.log('favicon.svg written');
