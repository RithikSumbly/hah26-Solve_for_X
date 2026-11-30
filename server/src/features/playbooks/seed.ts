/** Demo data: one playbook that enriches, notifies and contains a host in the Sandbox EDR. Added only when it does not exist. */
import { randomBytes } from "node:crypto";
import type { FeatureDb } from "../runtime.ts";
import { sha, validateSteps } from "./lib.ts";

export const DEMO_PLAYBOOK = "Contain a host (Sandbox EDR)";

const seed = ({ db }: { db: FeatureDb }): void => {
  if (db.prepare("SELECT 1 x FROM playbooks_playbook WHERE tenant_id='default' AND name=?").get(DEMO_PLAYBOOK)) return;
  const v = validateSteps([{ type: "enrich", lookup: "entity_risk" }, { type: "notify", message: "A host is being contained in the Sandbox EDR." }, { type: "contain" }]);
  if (!v.ok) throw new Error(v.message);
  const steps = JSON.stringify(v.steps);
  const at = new Date().toISOString();
  const id = `pb_${randomBytes(6).toString("hex")}`;
  db.prepare("INSERT INTO playbooks_playbook (tenant_id, id, name, description, steps, owner, enabled, version, sha256, created_at, updated_at) VALUES ('default',?,?,?,?,?,1,1,?,?,?)")
    .run(id, DEMO_PLAYBOOK, "Reads the host's risk, queues one notification, then isolates the host in the Sandbox EDR after two different approvers confirm. The Sandbox EDR is the sandbox's containment target.", steps, "Seeded playbook", sha(steps), at, at);
};
export default seed;
