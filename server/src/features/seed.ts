import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";
import type { Config } from "../config.ts";
import type { Db } from "../db.ts";
import { FEATURES_DIR } from "./loader.ts";
import { guardedDb, type FeatureDb } from "./sql.ts";

export type SeedHook = (ctx: { feature: string; db: FeatureDb; cfg: Readonly<Config> }) => void | Promise<void>;

/**
 * `main.ts seed` runs `features/<name>/seed.ts` (default export: a SeedHook) for every feature folder that has one, so demo data
 * comes from the feature and the demo script never changes. A hook sees the same guarded database a feature gets (its own
 * `<name>_` tables writable), so it runs only for a feature whose migrations have been applied (the service has booted once).
 */
export async function runFeatureSeeds(db: Db, cfg: Config, say: (s: string) => void = console.log): Promise<void> {
  for (const d of fs.readdirSync(FEATURES_DIR, { withFileTypes: true }).filter((x) => x.isDirectory() && !x.name.startsWith("_")).sort((a, b) => (a.name < b.name ? -1 : 1))) {
    const file = path.join(FEATURES_DIR, d.name, "seed.ts");
    if (!fs.existsSync(file)) continue;
    const applied = (() => { try { return !!db.prepare("SELECT 1 FROM feature_migrations WHERE feature=? LIMIT 1").get(d.name); } catch { return false; } })();
    if (!applied) { say(`Seed for ${d.name} skipped: start the service once so its tables exist, then run seed again.`); continue; }
    const mod = (await import(pathToFileURL(file).href)) as { default?: SeedHook };
    if (typeof mod.default !== "function") { say(`Seed for ${d.name} skipped: seed.ts has no default export.`); continue; }
    await mod.default({ feature: d.name, db: guardedDb(db, d.name), cfg: Object.freeze({ ...cfg }) });
    say(`Seeded ${d.name}.`);
  }
}
