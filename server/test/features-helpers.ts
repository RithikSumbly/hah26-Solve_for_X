import { createApiKey, type Role } from "../src/auth.ts";
import type { Config } from "../src/config.ts";
import type { FeatureRuntime } from "../src/features/loader.ts";
import { makeApp, type MakeOpts } from "./helpers.ts";

/**
 * The helper wave builders use. `names` lists the feature folders to load (null: every folder, as production does);
 * the example template is loaded too, and a feature route that changes state without a ledger entry fails (strict).
 * `asPerson(name, role)` returns request headers for a named person, on a bearer key until sessions exist.
 */
export async function makeFeatureApp(names: string[] | null, over: Partial<Config> = {}, opts: MakeOpts = {}) {
  const t = await makeApp({ features: names, featuresExample: true, featuresStrict: true, ...over }, opts);
  const features = (t.app as unknown as { features: FeatureRuntime }).features;
  const people = new Map<string, Record<string, string>>();
  return {
    ...t,
    features,
    /** Headers for a named person with a role. One key per person, so asking twice for a name returns the same person. */
    asPerson(name: string, role: Role = "analyst"): Record<string, string> {
      const known = people.get(`${name}/${role}`);
      if (known) return known;
      const key = createApiKey(t.db, role, name, { person: name });
      const h = { authorization: `Bearer ${key}` };
      people.set(`${name}/${role}`, h);
      return h;
    },
    /** Every ledger entry of the given kinds (default all): `{seq, kind, data}`. */
    ledgerKinds(kinds?: string[]): { seq: number; kind: string; data: Record<string, unknown> }[] {
      const rows = t.db.prepare("SELECT json FROM ledger ORDER BY seq").all() as { json: string }[];
      return rows.map((r) => JSON.parse(r.json) as { seq: number; kind: string; data: Record<string, unknown> }).filter((e) => !kinds || kinds.includes(e.kind));
    },
  };
}
