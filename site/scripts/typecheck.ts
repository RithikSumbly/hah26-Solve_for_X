// npm run typecheck (also the first step of npm run build).
//
// The site imports the engine's TypeScript sources (@engine/*), so tsc checks them under the site's
// tsconfig. The site's two lint flags, noUnusedLocals and noUnusedParameters, are not in the engine's own
// tsconfig (engine/tsconfig.json), so an unused variable in engine code would fail the site's build for a
// rule the engine does not follow. This wrapper keeps every error in site code, keeps every real type error
// in engine code (they would break the bundle), and reports, without failing, only the unused-name
// diagnostics in engine files.

import { spawnSync } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const site = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const tsc = path.join(site, 'node_modules', '.bin', 'tsc');
const r = spawnSync(tsc, ['--noEmit', '-p', 'tsconfig.json', '--pretty', 'false'], { cwd: site, encoding: 'utf8' });
if (r.error) {
  console.error(`typecheck: could not run tsc: ${r.error.message}`);
  process.exit(1);
}
const lines = `${r.stdout ?? ''}${r.stderr ?? ''}`.split('\n').filter((l) => l.trim());
/** Unused declarations, imports and parameters (the two lint flags), by diagnostic code. */
const UNUSED = /error TS(6133|6138|6192|6196|6198|6199|6205):/;
const isEngine = (l: string) => /^\.\.[\\/]engine[\\/]/.test(l);
const engineLint = lines.filter((l) => isEngine(l) && UNUSED.test(l));
const errors = lines.filter((l) => !engineLint.includes(l));
for (const l of engineLint) console.log(`typecheck: engine lint, not the site's rule (left to the engine): ${l}`);
if (errors.length) {
  for (const l of errors) console.error(l);
  process.exit(1);
}
if (r.status !== 0 && engineLint.length === 0) process.exit(r.status ?? 1);
console.log('typecheck passed');
