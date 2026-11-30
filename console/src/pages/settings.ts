/** Settings: the service's effective configuration, read only. Read from GET /v1/settings. */
import { type Page, esc, fmt, once, setHTML, empty, NOT_YET } from "./ui.ts";

const v = (x: unknown): string => {
  if (x === null || x === undefined) return `<span class="faint">Not set</span>`;
  if (typeof x === "boolean") return x ? "On" : "Off";
  if (typeof x === "number") return fmt(x);
  if (Array.isArray(x)) return x.length ? esc(x.join(", ")) : `<span class="faint">None</span>`;
  if (typeof x === "object") return Object.entries(x as Record<string, unknown>).map(([k, y]) => `${esc(label(k))} ${v(y)}`).join("; ");
  return esc(x);
};
const words = (k: string) => k.replace(/_/g, " ").replace(/([a-z])([A-Z])/g, "$1 $2").toLowerCase().replace(/\bs$/, "s").replace(/\bms\b/, "ms").replace(/^./, (c) => c.toUpperCase());

/** Readable labels for the configuration keys that read badly as raw words. */
const LABELS: Record<string, string> = { ttl_s: "Approval lifetime, seconds", ticket_pattern: "Change ticket format (pattern)", dwell_s: "Dwell, seconds", sha256: "Group fingerprint (SHA-256)", min_span_s: "Minimum span, seconds", min_reason_chars: "Minimum reason length, characters", source: "Source" };
const VALUES: Record<string, string> = { DEFAULT_GATE: "Engine default gate", "engine DEFAULT_GATE": "Engine default gate" };
const label = (k: string) => LABELS[k] ?? words(k);

function block(title: string, line: string, obj: any): string {
  if (!obj) return `<section class="block"><h2>${esc(title)}</h2><p class="dim">${esc(NOT_YET)}</p></section>`;
  return `<section class="block"><h2>${esc(title)}</h2><dl class="facts wide">${Object.entries(obj).map(([k, x]) => `<dt>${esc(label(k))}</dt><dd class="mono">${typeof x === "string" && VALUES[x] ? esc(VALUES[x]!) : title === "Shadow evidence before promotion" && k === "enabled" && x === false ? "Not required here" : v(x)}</dd>`).join("")}</dl>${line ? `<p class="note">${esc(line)}</p>` : ""}</section>`;
}

const SECTIONS: [string, string, string][] = [
  ["gate", "Release gate", "Every candidate rule must pass these checks before shadow. This is the engine's default gate, the one in force."],
  ["shadow_evidence", "Shadow evidence before promotion", "What a rule must show in shadow before it can move to canary."],
  ["canary", "Canary", "How long a rule dwells in canary, and on which hosts."],
  ["approvals", "Approvals", "What a person must give to approve enforce."],
  ["budgets", "Time budgets", ""],
  ["ledger", "Audit ledger", ""],
  ["dedup", "Deduplication", ""],
  ["ingest", "Ingest", ""],
  ["limits", "Limits", ""],
  ["workers", "Workers", ""],
  ["streams", "Streams", ""],
  ["storage", "Storage", ""],
  ["webhook", "Webhook", "The URL and secret are never shown."],
  ["tls", "TLS", ""],
];

export const settings: Page = {
  id: "settings",
  title: "Settings",
  render(root, ctx) {
    const d = ctx.S.settings;
    once(root, `<header class="page-head"><h1>Settings</h1></header><div id="st-body"></div>`);
    if (!d) { setHTML("#st-body", `<p class="dim">Reading the configuration from the service.</p>`, root); return; }
    if (d.unavailable) { setHTML("#st-body", empty(d.status === 404 ? NOT_YET : `The service refused: ${d.message}`), root); return; }
    setHTML("#st-body", `<div class="settings">${SECTIONS.filter(([k]) => k in d).map(([k, t, l]) => block(t, l, d[k])).join("")}</div>
      <p class="note">Read only. These values come from the service's environment, so changing one is a restart, and the change is not written to the ledger. A value that decides what may reach enforce should be changed through the organisation's own change process.</p>`, root);
  },
};
