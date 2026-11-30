/**
 * End-to-end harness for the console (puppeteer-core driving Chrome, with a virtual WebAuthn authenticator).
 *
 *   npm run e2e         starts its own demo (deploy/demo/demo.mjs --passkeys, ports 8931 and 5231), two people sign in with
 *                       passkeys from their invites and complete a two-person approval, then stops the demo with SIGINT and
 *                       checks that the scratch directory is gone and console/.env.local was never written.
 *   E2E_DEMO=1          the same flow in demo mode (people are switched, the step-up is the demo's confirmation).
 *   E2E_PORT=8941 E2E_CONSOLE_PORT=5241   other ports for the demo it starts.
 *   E2E_ATTACH=1        runs against a demo you already started instead (CONSOLE_URL, default http://localhost:8931).
 *
 * `signIn(page, person)` is the one function another spec uses to become someone: in demo mode it picks the person; with passkeys it
 * redeems the person's invite once (the virtual authenticator answers the prompt) and signs in with the passkey afterwards.
 */
import { spawn, type ChildProcess } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import puppeteer, { type Browser, type CDPSession, type Page } from "puppeteer-core";

/** E2E_PORT / E2E_CONSOLE_PORT move the demo off 8931 / 5231; E2E_DEMO=1 runs demo mode (people switched, no passkeys). */
const PORT = process.env.E2E_PORT ?? "8931";
const DEMO_MODE = process.env.E2E_DEMO === "1";
export const CONSOLE_URL = process.env.CONSOLE_URL ?? `http://localhost:${PORT}`;
const CHROME = process.env.CHROME ?? "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";

export async function launch(): Promise<Browser> {
  return puppeteer.launch({ executablePath: CHROME, headless: true, args: ["--no-first-run", "--no-default-browser-check"] });
}

/** A software authenticator on the page, so WebAuthn needs no hardware and no prompt. Returns the CDP session and its id. */
export async function attachAuthenticator(page: Page): Promise<{ client: CDPSession; authenticatorId: string }> {
  const client = await page.createCDPSession();
  await client.send("WebAuthn.enable", { enableUI: false });
  const { authenticatorId } = await client.send("WebAuthn.addVirtualAuthenticator", {
    options: { protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true },
  });
  return { client, authenticatorId };
}

export type Person = "viewer" | "alice" | "bob" | "carol";
const FULL: Record<string, string> = { viewer: "viewer@soc.example", alice: "alice@soc.example", bob: "bob@soc.example", carol: "carol@soc.example" };
/** Invite links by person, filled by `startDemo` (or by a spec that was handed them). A redeemed invite is not used twice. */
export const invites = new Map<string, string>();
const redeemed = new Set<string>();

/** Becomes `person` in the page, which must have an authenticator attached when the demo uses passkeys. */
export async function signIn(page: Page, person: Person | string): Promise<void> {
  const full = FULL[person] ?? person;
  const invite = invites.get(full);
  if (!(invite && !redeemed.has(full))) await page.goto(`${CONSOLE_URL}/#/`, { waitUntil: "domcontentloaded" });
  if (invite && !redeemed.has(full)) {
    redeemed.add(full);
    await page.goto(invite.replace(/^https?:\/\/[^/]+/, CONSOLE_URL), { waitUntil: "domcontentloaded" });
    await page.waitForSelector("[data-redeem]", { timeout: 15_000 });
    await page.click("[data-redeem]");
  } else {
    await page.waitForSelector("[data-signin],[data-demo]", { timeout: 15_000 });
    const demo = await page.$(`[data-demo="${full}"]`);
    if (demo) await demo.click();
    else await page.click("[data-signin]");
  }
  await page.waitForFunction((p) => document.querySelector("#who b, #actor")?.textContent?.includes(p) || (document.querySelector("#actor") as HTMLSelectElement | null)?.value === p, { timeout: 20_000 }, full);
}

export interface Seen { errors: string[] }
/** Collects what should fail a run: console errors, uncaught exceptions, failed requests (except streams), and 5xx answers. */
export function watchErrors(page: Page): Seen {
  const seen: Seen = { errors: [] };
  page.on("console", (m) => { if (m.type() === "error") seen.errors.push(`console: ${m.text()}${m.location().url ? ` at ${m.location().url}` : ""}`); });
  page.on("pageerror", (e) => seen.errors.push(`pageerror: ${(e as Error).message}`));
  page.on("requestfailed", (r) => { if (!/stream/.test(r.url())) seen.errors.push(`requestfailed: ${r.url()} ${r.failure()?.errorText}`); });
  page.on("response", (r) => { if (r.status() >= 500) seen.errors.push(`5xx: ${r.url()}`); });
  return seen;
}

let failed = 0;
export function step(name: string, ok: boolean, detail = ""): void {
  if (!ok) failed++;
  console.log(`${ok ? "ok  " : "FAIL"} ${name}${detail ? ` (${detail})` : ""}`);
}
export const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");

/**
 * Starts the demo with passkeys (no replay control), waits for the invites and for the replay to open a response.
 * The crawl uses it too, with the demo's own shadow traffic and replay control left on and a longer wait.
 */
export async function startDemo(o: { shadowTraffic?: boolean; replayControl?: boolean; timeoutMs?: number } = {}): Promise<{ child: ChildProcess; scratch: string; stop: () => Promise<number | null> }> {
  const timeoutMs = o.timeoutMs ?? 240_000;
  const child = spawn(process.execPath, [path.join(root, "deploy", "demo", "demo.mjs"), ...(DEMO_MODE ? [] : ["--passkeys"]), "--port", PORT, "--console-port", process.env.E2E_CONSOLE_PORT ?? "5231", "--delay", "0", "--report-delay", "0", ...(o.shadowTraffic ? [] : ["--no-shadow-traffic"]), ...(o.replayControl ? [] : ["--no-replay-control"])], { cwd: root, stdio: ["ignore", "pipe", "pipe"] });
  let out = "";
  let scratch = "";
  const ready = new Promise<void>((res, rej) => {
    const on = (d: Buffer) => {
      out += d.toString();
      scratch = /Scratch directory (\S+)/.exec(out)?.[1] ?? scratch;
      for (const m of out.matchAll(/Invite for (\S+): (\S+)/g)) invites.set(m[1]!, m[2]!);
      if (/Running\. Ctrl-C/.test(out)) res();
    };
    child.stdout!.on("data", on); child.stderr!.on("data", on);
    child.on("exit", (c) => rej(new Error(`the demo exited early (${c}): ${out.slice(-400)}`)));
    setTimeout(() => rej(new Error(`the demo was not ready in ${Math.round(timeoutMs / 60_000)} minutes: ${out.slice(-400)}`)), timeoutMs);
  });
  await ready;
  const stop = () => new Promise<number | null>((res) => { child.removeAllListeners("exit"); child.on("exit", (c) => res(c)); child.kill("SIGINT"); });
  return { child, scratch, stop };
}

async function smoke(): Promise<void> {
  const attach = process.env.E2E_ATTACH === "1";
  const demo = attach ? null : await startDemo();
  if (demo && !DEMO_MODE) step("the demo started with passkeys and printed five invites (the four people and the admin who manages them)", invites.size === 5, `${invites.size} invites`);
  if (demo && DEMO_MODE) step("the demo started in demo mode (no invites)", invites.size === 0);
  const browser = await launch();
  try {
    const A = await browser.createBrowserContext();
    const B = await browser.createBrowserContext();
    const alice = await A.newPage();
    const bob = await B.newPage();
    const seenA = watchErrors(alice);
    const seenB = watchErrors(bob);
    for (const p of [alice, bob]) { await p.setViewport({ width: 1440, height: 900 }); await attachAuthenticator(p); }
    await signIn(alice, "alice");
    step(DEMO_MODE ? "alice was switched to and is signed in" : "alice registered a passkey from her invite and is signed in", true);
    await signIn(bob, "bob");
    step(DEMO_MODE ? "bob was switched to and is signed in" : "bob registered a passkey from his invite and is signed in", true);
    // The replay opened a response and the service made a rule in shadow.
    const api = (p: Page, url: string) => p.evaluate(async (u) => { const r = await fetch(u, { credentials: "same-origin" }); return { status: r.status, body: await r.json().catch(() => null) }; }, url);
    let rule = "";
    for (let i = 0; i < 180 && !rule; i++) {
      const r = await api(alice, "/v1/rules");
      rule = (r.body?.rules ?? []).find((x: any) => !x.retired && x.ring === "shadow")?.id ?? "";
      if (!rule) await sleep(2000);
    }
    step("the service built a rule from the replayed attack", !!rule, rule);
    await alice.goto(`${CONSOLE_URL}/#/detections/${rule}?tab=rollout`, { waitUntil: "domcontentloaded" });
    await alice.waitForSelector(`[data-promote="${rule}"]:not([disabled])`, { timeout: 30_000 });
    await alice.click(`[data-promote="${rule}"]`);
    await alice.waitForFunction((id) => /In canary\. Promoted by alice@soc\.example/.test(document.querySelector(`.voice[data-rule="${id}"]`)?.textContent ?? ""), { timeout: 30_000 }, rule);
    step("alice (analyst) moved the rule to canary as herself", true);
    // Alice cannot approve her own promotion: the control is disabled and says why.
    await alice.goto(`${CONSOLE_URL}/#/approvals/${rule}`, { waitUntil: "domcontentloaded" });
    await alice.waitForSelector(`[data-hold="approve"]`, { timeout: 30_000 });
    step("alice's approve control is disabled", await alice.$eval(`[data-hold="approve"]`, (b) => (b as HTMLButtonElement).disabled));
    // Bob approves with a fresh passkey confirmation: hold to approve, then the step-up prompt answered by his authenticator.
    await bob.goto(`${CONSOLE_URL}/#/approvals/${rule}`, { waitUntil: "domcontentloaded" });
    await bob.waitForSelector(`[data-hold="approve"]:not([disabled])`, { timeout: 30_000 });
    await bob.type(`[name="reason-enforce-${rule}"]`, "Canary clean and the shadow record shows no normal activity matched.");
    await bob.type(`[name="ticket-${rule}"]`, "CHG-4242");
    const hold = (await bob.$(`[data-hold="approve"]`))!;
    await hold.scrollIntoView();
    const box = (await hold.boundingBox())!;
    await bob.mouse.move(box.x + box.width / 2, box.y + box.height / 2);
    await bob.mouse.down();
    await sleep(1700);
    await bob.mouse.up();
    try {
      await bob.waitForFunction(() => /In enforce\. Approved and presented by bob@soc\.example/.test(document.body.textContent ?? ""), { timeout: 40_000 });
    } catch (e) {
      const said = await bob.evaluate(() => [...document.querySelectorAll(".voice")].map((v) => v.textContent).join(" | ") + " || " + (document.getElementById("stepup")?.textContent ?? ""));
      console.log(`bob's page said: ${said}`);
      throw e;
    }
    step(DEMO_MODE ? "bob (a second person) approved with the demo's confirmation and the rule is in enforce" : "bob (a second person) approved with a passkey confirmation and the rule is in enforce", true);
    if (DEMO_MODE) {
      const su = (await api(bob, "/v1/ledger?kind=identity.stepup_issued&limit=50")).body?.entries ?? [];
      step("the ledger records the step-up as a demo confirmation", su.length > 0 && su.every((e: any) => e.data?.method === "demo"), su.map((e: any) => e.data?.method).join(","));
    }
    const led = await api(bob, "/v1/ledger?from=0&limit=500");
    const kinds = (led.body?.entries ?? []).map((e: any) => e.kind);
    step("the ledger holds the step-up and the approval", kinds.includes("identity.stepup_consumed") && kinds.includes("approval.issued") && kinds.includes("rule.promote"));
    const promote = [...(led.body?.entries ?? [])].reverse().find((e: any) => e.kind === "rule.promote");
    step("the enforce entry names bob, the approver, as the person who acted", String(promote?.data?.actor).includes("bob@soc.example") && String(promote?.data?.approver).includes("bob@soc.example"), String(promote?.data?.actor));
    step("the whole ledger chain verifies", (await api(bob, "/v1/ledger/verify")).body?.ok === true);
    let cp: any = null;
    for (let i = 0; i < 20 && !cp?.cosigned; i++) { cp = (await api(bob, "/v1/log/checkpoint")).body; if (!cp?.cosigned) await sleep(500); }
    step("the log checkpoint is cosigned by the witness process", cp?.cosigned === true && cp?.witness_configured === true, JSON.stringify({ cosigned: cp?.cosigned, witness_configured: cp?.witness_configured }));
    // Sign out everywhere ends the sessions.
    await alice.goto(`${CONSOLE_URL}/#/account`, { waitUntil: "domcontentloaded" });
    await alice.waitForSelector("[data-all]", { timeout: 20_000 });
    await alice.click("[data-all]");
    await sleep(1500);
    const after = await alice.evaluate(async () => (await fetch("/v1/me", { credentials: "same-origin" })).status);
    step("alice signed out everywhere and her session is dead", after === 401, String(after));
    step("bob is unaffected", (await api(bob, "/v1/me")).status === 200);
    const ign = (l: string[]) => l.filter((e) => !/401|stream|403|409/.test(e));
    step("no console error, failed request or 5xx", ign(seenA.errors).length === 0 && ign(seenB.errors).length === 0, [...ign(seenA.errors), ...ign(seenB.errors)].slice(0, 3).join(" | "));
  } finally {
    await browser.close();
    if (demo) {
      const code = await demo.stop();
      step("the demo stopped on SIGINT", code === 0, String(code));
      step("the scratch directory is gone", !!demo.scratch && !fs.existsSync(demo.scratch), demo.scratch);
      step("console/.env.local was never written", !fs.existsSync(path.join(root, "console", ".env.local")));
    }
  }
  process.exit(failed ? 1 : 0); // the demo's pipes can keep node alive after a clean stop
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) await smoke();
