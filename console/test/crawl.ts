/**
 * Console crawl: opens every page route as every role and reports what is broken. Report only; it fixes nothing.
 *
 *   npm run crawl     starts its own demo in demo mode (service 8951, console dev port 5251, unused unless needed), lets the demo's
 *                     own replay of the recorded attack finish, signs in as viewer, analyst, approver and admin through e2e.ts's
 *                     `signIn`, visits every route in the registry plus the first detail page of each list, and writes
 *                     notes/e2e/console-crawl.md. Screenshots (1280 by 800) go outside the repo: CRAWL_SHOTS, default
 *                     the scratchpad folder named below. Exit code 0 when there is no 5xx and no uncaught error, else 1.
 *
 * The demo is started with e2e.ts's own `startDemo` (this crawl keeps the demo's shadow traffic and replay control on and waits up to
 * 8 minutes); `launch` and `signIn` are imported too.
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import type { Page } from "puppeteer-core";

// e2e.ts reads these when it loads, so they are set before the import.
process.env.E2E_PORT = process.env.CRAWL_PORT ?? "8951";
process.env.E2E_CONSOLE_PORT = process.env.CRAWL_CONSOLE_PORT ?? "5251";
process.env.E2E_DEMO = "1";
const { launch, signIn, CONSOLE_URL, sleep, startDemo: startE2eDemo } = await import("./e2e.ts");
const startDemo = () => startE2eDemo({ shadowTraffic: true, replayControl: true, timeoutMs: 480_000 });

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
const PORT = process.env.E2E_PORT;
// Screenshots go to the system temporary folder unless CRAWL_SHOTS names another; they never go into the repository.
const SHOTS = process.env.CRAWL_SHOTS ?? path.join(os.tmpdir(), "mithridate-crawl-shots");
const REPORT = path.join(root, "notes", "e2e", "console-crawl.md");

const ROLES: { role: string; person: string }[] = [
  { role: "viewer", person: "viewer@soc.example" },
  { role: "analyst", person: "alice@soc.example" },
  { role: "approver", person: "bob@soc.example" },
  { role: "admin", person: "dana@soc.example" },
];

/** Every route segment the registry knows: core.ts's list and each pages/<name>/index.ts `routes` export (folders starting with _ and kit excluded). */
function routesFromSource(): string[] {
  const pages = path.join(root, "console", "src", "pages");
  const out: string[] = [];
  const core = fs.readFileSync(path.join(pages, "core.ts"), "utf8");
  for (const m of core.matchAll(/routes:\s*\[([^\]]*)\]/g)) for (const r of m[1]!.matchAll(/"([^"]+)"/g)) out.push(r[1]!);
  for (const d of fs.readdirSync(pages, { withFileTypes: true })) {
    if (!d.isDirectory() || d.name.startsWith("_") || d.name === "kit") continue;
    const f = path.join(pages, d.name, "index.ts");
    if (!fs.existsSync(f)) continue;
    const m = /export const routes\s*(?::[^=]+)?=\s*\[([^\]]*)\]/.exec(fs.readFileSync(f, "utf8"));
    if (m) for (const r of m[1]!.matchAll(/"([^"]+)"/g)) out.push(r[1]!);
  }
  return [...new Set(out)];
}

type Kind = "5xx" | "4xx" | "refusal unreadable" | "console error" | "console warning" | "uncaught" | "failed request" | "rendering text" | "stuck loading" | "empty main" | "sign-in" | "crash";
interface Issue { page: string; role: string; kind: Kind; seen: string; line: string }
const issues: Issue[] = [];
const cells = new Map<string, string[]>(); // page -> per role cell
const pageNames: string[] = [];
let pagesVisited = 0;

const READABLE = /refus|not available|not allowed|only (an?|the) |may not|cannot|can't|permission|not permitted|needs? (an?|the) |ask (an?|your)/i;

async function visit(page: Page, role: string, name: string, hash: string, bucket: { cur: Issue[]; refusals: string[] }): Promise<string> {
  bucket.cur = [];
  bucket.refusals = [];
  const mine = bucket.cur;
  const add = (kind: Kind, seen: string, line: string) => mine.push({ page: name, role, kind, seen, line });
  await page.evaluate((h) => { location.hash = h; }, hash);
  await sleep(1200);
  // Stuck loading: the kit's loading line, or a bare "Loading", still shown after 10 seconds.
  const loadingNow = () => page.evaluate(() => { const t = (document.getElementById("view") as HTMLElement | null)?.innerText ?? ""; return /(^|\n)\s*(Reading .{1,60} from the service\.?|Loading[^\n]{0,40})\s*(\n|$)/.test(t); });
  const end = Date.now() + 10_000;
  let loading = await loadingNow();
  while (loading && Date.now() < end) { await sleep(500); loading = await loadingNow(); }
  if (loading) add("stuck loading", "Still on a loading state after 10 seconds.", "");
  const info = await page.evaluate(() => {
    const v = document.getElementById("view") as HTMLElement | null;
    const text = v?.innerText ?? "";
    return { text, hash: location.hash, empty: !!v?.querySelector(".empty"), len: text.trim().length };
  });
  if (info.len < 20 && !info.empty) add("empty main", `The main area has ${info.len} characters of text and no empty-state message.`, "");
  const bad: string[] = [];
  if (/\bundefined\b/.test(info.text)) bad.push("undefined");
  if (/\bNaN\b/.test(info.text)) bad.push("NaN");
  if (/\[object Object\]/.test(info.text)) bad.push("[object Object]");
  if (/Invalid Date/.test(info.text)) bad.push("Invalid Date");
  if (info.text.split(/[\n\t]/).some((l) => l.trim() === "null" || /:\s*null$/.test(l.trim()))) bad.push("null as a value");
  for (const b of bad) {
    const ctx = info.text.split("\n").find((l) => l.includes(b === "null as a value" ? "null" : b)) ?? "";
    add("rendering text", `The page shows ${b}: "${ctx.trim().slice(0, 100)}"`, "");
  }
  // A refusal the role is expected to get (403, 404, 409) must read as one.
  if (bucket.refusals.length && !READABLE.test(info.text)) add("refusal unreadable", `The service answered ${[...new Set(bucket.refusals.map((r) => r.split(" ")[0]))].join(", ")} and no readable refusal is on the page.`, bucket.refusals[0]!);
  fs.mkdirSync(path.join(SHOTS, role), { recursive: true });
  await page.screenshot({ path: path.join(SHOTS, role, `${name}.png`) });
  issues.push(...mine);
  pagesVisited++;
  const redirected = info.hash !== hash ? ` (went to ${info.hash})` : "";
  const kinds = [...new Set(mine.map((i) => i.kind))];
  const cell = kinds.length ? kinds.join(", ") : "OK";
  return cell + redirected;
}

async function crawlRole(browser: Awaited<ReturnType<typeof launch>>, r: { role: string; person: string }, routes: string[]): Promise<void> {
  const ctx = await browser.createBrowserContext();
  const page = await ctx.newPage();
  await page.setViewport({ width: 1280, height: 800 });
  const bucket = { cur: [] as Issue[], refusals: [] as string[] };
  let curName = "(sign-in)";
  const push = (kind: Kind, seen: string, line: string) => bucket.cur.push({ page: curName, role: r.role, kind, seen, line });
  page.on("console", (m) => {
    const t = m.type();
    const text = m.text();
    if (/^Failed to load resource/.test(text)) return; // the response handler records it with its URL
    if (t === "error") push("console error", text.slice(0, 200), `console.error ${m.location().url ?? ""}`);
    else if (t === "warn") push("console warning", text.slice(0, 200), `console.warn ${m.location().url ?? ""}`);
  });
  page.on("pageerror", (e) => push("uncaught", String((e as Error).message).slice(0, 200), "pageerror"));
  page.on("requestfailed", (q) => {
    const err = q.failure()?.errorText ?? "";
    if (/stream/.test(q.url()) || /ERR_ABORTED/.test(err)) return;
    push("failed request", `${q.method()} ${new URL(q.url()).pathname} ${err}`, `${q.method()} ${q.url()}`);
  });
  page.on("response", (q) => {
    const s = q.status();
    if (s < 400 || /stream/.test(q.url())) return;
    const u = new URL(q.url());
    const line = `${s} ${q.request().method()} ${u.pathname}${u.search}`;
    if (s >= 500) push("5xx", line, line);
    else if (s === 403 || s === 404 || s === 409) bucket.refusals.push(line);
    else push("4xx", line, line);
  });
  try {
    await signIn(page, r.person);
  } catch (e) {
    issues.push({ page: "(sign-in)", role: r.role, kind: "sign-in", seen: `Could not sign in as ${r.person}: ${String((e as Error).message).split("\n")[0]}`, line: "" });
    for (const p of pageNames) cells.get(p)!.push("sign-in failed");
    await ctx.close();
    return;
  }
  await sleep(1000);
  for (const route of routes) {
    curName = route;
    let c: string;
    try { c = await visit(page, r.role, route, `#/${route}`, bucket); } catch (e) {
      issues.push({ page: route, role: r.role, kind: "crash", seen: String((e as Error).message).split("\n")[0]!, line: "" });
      c = "crash";
    }
    cells.get(route)!.push(c);
    // The first detail page of the list, when the list has a row link (or a clickable row).
    const first = await page.evaluate((rt) => {
      const v = document.getElementById("view")!;
      const a = [...v.querySelectorAll<HTMLAnchorElement>("a[href]")].map((x) => x.getAttribute("href") ?? "").find((h) => h.startsWith(`#/${rt}/`) && h.length > rt.length + 3 && !h.includes("?"));
      if (a) return a;
      return v.querySelector("[data-go]")?.getAttribute("data-go")?.startsWith(`#/${rt}/`) ? v.querySelector("[data-go]")!.getAttribute("data-go") : null;
    }, route).catch(() => null);
    if (first) {
      const dn = `${route}-detail`;
      if (!cells.has(dn)) { cells.set(dn, []); pageNames.push(dn); }
      curName = dn;
      let dc: string;
      try { dc = await visit(page, r.role, dn, first, bucket); } catch (e) {
        issues.push({ page: dn, role: r.role, kind: "crash", seen: String((e as Error).message).split("\n")[0]!, line: first });
        dc = "crash";
      }
      // Cells line up by role index: pad roles that had no detail page.
      const arr = cells.get(dn)!;
      while (arr.length < ROLES.findIndex((x) => x.role === r.role)) arr.push("no row");
      arr.push(dc);
    }
  }
  await ctx.close();
}

const startedAt = new Date();
const t0 = Date.now();
fs.mkdirSync(SHOTS, { recursive: true });
const routes = routesFromSource();
for (const r of routes) { cells.set(r, []); pageNames.push(r); }
let demoCode: number | null | "not started" = "not started";
let scratchGone = false;
let scratch = "";
let fatal = "";
const demo = await startDemo().catch((e) => { fatal = String(e.message ?? e); return null; });
if (demo) {
  scratch = demo.scratch;
  console.log(`demo ready on ${CONSOLE_URL}; ${routes.length} routes`);
  const browser = await launch();
  try {
    for (const r of ROLES) { console.log(`crawling as ${r.role}`); await crawlRole(browser, r, routes); }
  } catch (e) { fatal = String((e as Error).message ?? e); } finally {
    await browser.close();
    demoCode = await demo.stop();
    scratchGone = !!scratch && !fs.existsSync(scratch);
  }
}

const secs = Math.round((Date.now() - t0) / 1000);
const count = (k: Kind) => issues.filter((i) => i.kind === k).length;
const kindsAll: Kind[] = ["5xx", "uncaught", "crash", "sign-in", "refusal unreadable", "stuck loading", "empty main", "rendering text", "console error", "failed request", "4xx", "console warning"];
const esc = (s: string) => s.replace(/\|/g, "\\|").replace(/\n/g, " ");
let md = `# Console crawl\n\nRun at ${startedAt.toISOString()} (took ${secs} s). Demo mode on port ${PORT}. ${pagesVisited} page visits (${pageNames.length} pages by 4 roles, minus pages a role could not open), screenshots outside the repo in ${SHOTS}/<role>/<page>.png.\n\n`;
if (fatal) md += `The crawl stopped early: ${esc(fatal)}\n\n`;
md += `Demo stop: exit ${demoCode}; scratch directory ${scratchGone ? "gone" : "NOT gone"}.\n\n## Pages by role\n\n| Page | ${ROLES.map((r) => r.role).join(" | ")} |\n|---|${ROLES.map(() => "---").join("|")}|\n`;
for (const p of pageNames) { const c = cells.get(p)!; md += `| ${p} | ${ROLES.map((_, i) => esc(c[i] ?? "no row")).join(" | ")} |\n`; }
md += `\n## Issue counts\n\n${kindsAll.map((k) => `- ${k}: ${count(k)}`).join("\n")}\n\n## Issues\n\n`;
if (!issues.length) md += "None.\n";
for (const k of kindsAll) for (const i of issues.filter((x) => x.kind === k)) md += `- ${i.kind}: ${i.page} as ${i.role}. ${esc(i.seen)}${i.line ? ` (${esc(i.line)})` : ""}\n`;
fs.mkdirSync(path.dirname(REPORT), { recursive: true });
fs.writeFileSync(REPORT, md);
console.log(`wrote ${REPORT}: ${pagesVisited} visits, ${issues.length} issues in ${secs} s`);
const bad = count("5xx") + count("uncaught") + count("crash") + count("sign-in") > 0 || !!fatal || demoCode !== 0 || !scratchGone;
process.exit(bad ? 1 : 0);
