/**
 * The shim that registers the console's original flat pages with the registry. They keep their static sidebar links in
 * index.html and their routes here; nothing in them was edited to be registered. New pages do not touch this file: they are a
 * folder under pages/ with an index.ts (see registry.ts).
 */
import type { PageModule } from "./registry.ts";
import { overview } from "./overview.ts";
import { incidents } from "./incidents.ts";
import { approvals } from "./approvals.ts";
import { sensors } from "./sensors.ts";
import { settings } from "./settings.ts";
import { live } from "./legacy.ts";
import { detections } from "./detections.ts";
import { events } from "./events.ts";
import { audit } from "./audit.ts";
import { integrations } from "./integrations.ts";

export const core: PageModule[] = [
  { page: overview, routes: ["overview"] },
  { page: incidents, routes: ["incidents"] },
  { page: detections, routes: ["detections", "rings"] },
  { page: approvals, routes: ["approvals"] },
  { page: events, routes: ["events"] },
  { page: live, routes: ["live", "response"] },
  { page: audit, routes: ["audit", "ledger", "integrity"] },
  { page: integrations, routes: ["integrations"] },
  { page: sensors, routes: ["sensors"] },
  { page: settings, routes: ["settings"] },
];

/** The live response stage is still drawn by main.ts; it is reached from an incident and from Incidents. */
export const LEGACY: Record<string, string> = { live: "response" };
