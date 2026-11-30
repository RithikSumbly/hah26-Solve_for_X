/**
 * The page registry. PAGES, ROUTES, the sidebar and each role's landing page are built from one place:
 *  - the original flat pages, through the shim in core.ts;
 *  - every folder `pages/<name>/index.ts` found by the glob below, which exports
 *      `{ page, routes, nav?, landing?, feature? }` (see PageModule).
 * Adding a page is adding a folder. Nothing else changes: not this file, not main.ts, not index.html, not styles.css.
 * A folder whose name starts with `_` (the template) is registered only when VITE_PAGES_EXAMPLE=1.
 */
import type { Page } from "./ui.ts";
import { core, LEGACY } from "./core.ts";

export type Role = "viewer" | "analyst" | "approver" | "admin";
export type NavGroup = "Work" | "Investigate" | "Detect" | "Operate" | "Admin";
export const NAV_GROUPS: NavGroup[] = ["Work", "Investigate", "Detect", "Operate", "Admin"];

export interface NavSpec {
  group: NavGroup;
  label: string;
  /** Sort order inside the group. */
  order: number;
  /** Roles that see the link. */
  roles: Role[];
  /** A count shown beside the label, from the console's state; null or 0 hides it. */
  badge?: (S: any) => number | null;
  /** SVG path data (20 by 20, stroke only) for the link's icon; a dot when omitted. */
  icon?: string;
}

export interface PageModule {
  page: Page;
  /** Hash segments that open the page: `#/<route>/...`. The first is the page's own id. */
  routes: string[];
  nav?: NavSpec | null;
  /** Roles whose landing page this is (the first visible page that lists the role wins; else the console's default). */
  landing?: Role[];
  /** The server feature that must be active (`/v1/status.features`) for the page to appear and be reachable. */
  feature?: string;
}

const found = import.meta.glob("./*/index.ts", { eager: true }) as Record<string, { page?: Page; routes?: string[]; nav?: NavSpec | null; landing?: Role[]; feature?: string }>;
const example = (import.meta as unknown as { env?: Record<string, string> }).env?.VITE_PAGES_EXAMPLE === "1";

const discovered: PageModule[] = [];
for (const [path, m] of Object.entries(found).sort(([a], [b]) => (a < b ? -1 : 1))) {
  const dir = path.split("/")[1]!;
  if (dir === "kit" || !m.page) continue; // the kit has an index.ts and no page
  if (dir.startsWith("_") && !example) continue;
  if (!Array.isArray(m.routes) || !m.routes.length) throw new Error(`pages/${dir}/index.ts must export routes: string[].`);
  discovered.push({ page: m.page, routes: m.routes, ...(m.nav !== undefined ? { nav: m.nav } : {}), ...(m.landing ? { landing: m.landing } : {}), ...(m.feature ? { feature: m.feature } : {}) });
}

const modules: PageModule[] = [...core, ...discovered];

export const PAGES: Record<string, Page> = {};
/** Hash segment to page id; the first consoles' hashes still resolve. */
export const ROUTES: Record<string, string> = {};
for (const m of modules) {
  if (PAGES[m.page.id]) throw new Error(`Two pages claim the id ${m.page.id}.`);
  PAGES[m.page.id] = m.page;
  for (const r of m.routes) {
    if (ROUTES[r]) throw new Error(`Two pages claim the route ${r}.`);
    ROUTES[r] = r === "response" ? "live" : m.page.id;
  }
  ROUTES[m.page.id] ??= m.page.id;
}
export { LEGACY };

export interface FeatureStatus { name: string; state: string }
const featureOn = (m: PageModule, features: FeatureStatus[] | null) => !m.feature || !features || features.some((f) => f.name === m.feature && f.state === "active");

/** Where each role lands: a viewer (the CISO, an auditor) on Overview, an analyst on Incidents, an approver on Approvals, unless a page says otherwise. */
export function landing(role: string, features: FeatureStatus[] | null = null): string {
  const r = role as Role;
  for (const m of modules) if (m.landing?.includes(r) && featureOn(m, features)) return `#/${m.routes[0]}`;
  return role === "analyst" ? "#/incidents" : role === "approver" ? "#/approvals" : "#/overview";
}

export interface NavItem { id: string; href: string; label: string; group: NavGroup; icon: string; badge: (S: any) => number | null }

/** Sidebar entries for pages found by the glob: this role may see them and their server feature is present. The original links are static HTML. */
export function navFor(role: string, features: FeatureStatus[] | null): NavItem[] {
  const out: NavItem[] = [];
  for (const m of modules) {
    if (!m.nav || !m.nav.roles.includes(role as Role) || !featureOn(m, features)) continue;
    out.push({ id: m.page.id, href: `#/${m.routes[0]}`, label: m.nav.label, group: m.nav.group, icon: m.nav.icon ?? "M10 8.5a1.5 1.5 0 1 0 0.01 0", badge: m.nav.badge ?? (() => null) });
  }
  const g = (x: NavItem) => NAV_GROUPS.indexOf(x.group);
  const order = new Map(modules.map((m) => [m.page.id, m.nav?.order ?? 0]));
  return out.sort((a, b) => g(a) - g(b) || order.get(a.id)! - order.get(b.id)!);
}

/** Whether a route's page may be opened now: its server feature must be active. */
export function reachable(pageId: string, features: FeatureStatus[] | null): boolean {
  const m = modules.find((x) => x.page.id === pageId);
  return !m || featureOn(m, features);
}
