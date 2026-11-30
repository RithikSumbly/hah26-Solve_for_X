/**
 * One rule: Summary, Evidence (its certificate as a lab report), Rollout (rings, who promoted and approved, when),
 * Operate, Export. The two-person rule is stated before anyone holds, and the service enforces it either way.
 */
import { api } from "../api.ts";
import { openCertificate, reportHTML } from "../certificate.ts";
import { conditionsFromYaml, nameBehaviour } from "../behaviour.ts";
import { type Ctx, esc, fmt, once, setHTML, tabs, stepper, tag, empty, when, ago, agoEl, pct, download, personOf, cap } from "./ui.ts";
import { behaviourOf, needsNext, proofOf, ringWord } from "./shared.ts";
import { coverageLine, exportLinks, featureOn, loadCoverage } from "./rulecoverage.ts";
import { huntPanel, loadHunt, moreHits, refreshHunt } from "./rulehunt.ts";
import { cannotApprove, holdButton, loadDetail, loadPromotes, operate, promoteCanary, promoterOf, retrohunt, voiceLine } from "./actions.ts";

const TABS: [string, string][] = [["summary", "Summary"], ["evidence", "Evidence"], ["rollout", "Rollout"], ["operate", "Operate"], ["export", "Export"]];
const aRole = (role: string) => `${/^[aeiou]/i.test(role) ? "an" : "a"} ${role}`;
const verifyCache = new Map<string, string>();
const verifying = new Set<string>();
const exported = new Map<string, string>();

function bindsOf(r: any): string[] {
  const y = r?.certificate?.body?.rule?.yaml;
  return y ? nameBehaviour(conditionsFromYaml(y), "", "").binds : [];
}

function verify(certId: string | null, ctx: Ctx, again = false) {
  if (!certId || (verifying.has(certId) && !again)) return;
  verifying.add(certId);
  if (again) verifyCache.delete(certId);
  api(`/v1/certificates/${encodeURIComponent(certId)}/verify`).then((v) => {
    verifyCache.set(certId, `${v.valid ? "Signature valid" : "Signature does not verify"} (${v.reason}). ${v.bound_to_rule ? "Bound to the stored rule text" : "Not bound to the stored rule text"} (${v.binding}). Checked ${new Date(v.checked_at).toLocaleTimeString("en-GB", { hour12: false })}, key ${v.key_id}.`);
    ctx.schedule();
  }).catch((e) => { verifyCache.set(certId, e?.message ?? "The service did not answer."); ctx.schedule(); });
}

/** The decision a person owes this rule now: move it to canary, or hold to approve enforce. Shared with the approvals inbox. */
export function decisionPanel(S: any, rule: any, detail: any, inbox = false): string {
  const id = esc(rule.id);
  const ring = ringWord(rule);
  const hist: any[] = detail?.rule?.history ?? [];
  const actor = S.people.find((p: any) => p.id === S.actor);
  const voice = voiceLine(S, rule.id);
  const dwell = S.status?.budgets?.canary_dwell_s ?? 0;
  const ttl = S.status?.budgets?.approval_ttl_s ?? 900;
  if (rule.retired) return voice ? `<div class="decision">${voice}</div>` : "";
  if (ring === "shadow") {
    const can = !actor ? "" : /^(analyst|approver|admin)$/.test(actor.role) ? "" : `${actor.label} is ${aRole(actor.role)}. Moving a rule to canary needs an analyst or above.`;
    return `<div class="decision"><h3 class="sub">Move to canary</h3>
      <p class="note">Canary alerts for ${esc(rule.canary_group?.description ?? S.status?.canary_group?.description ?? "the canary group")} and records everywhere else. The reason goes in the signed ledger.</p>
      <div class="form"><label class="wide">Reason<textarea name="reason-canary-${id}" rows="2" placeholder="What the shadow record shows"></textarea></label></div>
      <div class="actions"><button class="btn gold" type="button" data-promote="${id}" ${can ? 'disabled aria-describedby="promote-hint"' : ""}>Move to canary as ${esc(actor?.label ?? S.actor)}</button>${can ? `<p class="hold-hint" id="promote-hint">${esc(can)}</p>` : ""}</div>${voice}</div>`;
  }
  if (ring === "canary") {
    const by = promoterOf(hist);
    const cannot = cannotApprove(S, hist);
    const since = rule.canary_group?.since ? Math.max(0, Math.floor((Date.now() - Date.parse(rule.canary_group.since)) / 1000)) : 0;
    const issued = (detail?.approvals ?? []).filter((a: any) => a.status === "issued");
    return `<div class="decision"><h3 class="sub">${inbox ? "Decision" : "Approve enforce"}</h3>
      <p class="note">The approver is a different person from ${esc(by?.actor ?? "the person who promoted it")}. The approval is signed, works once and expires after ${fmt(ttl)} s; The approver presents it after confirming with a passkey. ${dwell ? `Required dwell in canary: ${fmt(dwell)} s.` : ""}${issued.length ? ` ${fmt(issued.length)} already issued.` : ""}</p>
      <div class="form"><label>Reason<textarea name="reason-enforce-${id}" rows="2" placeholder="What canary showed"></textarea></label><label>Change ticket<input name="ticket-${id}" placeholder="CHG-1234" autocomplete="off" /></label></div>
      <div class="actions">${holdButton(id, `Hold to approve as ${esc(actor?.label ?? S.actor)}`, cannot)}${cannot ? `<p class="hold-hint" id="hold-hint-${id}">${esc(cannot)}</p>` : ""}</div>${voice}
      <p class="faint small" data-since="${since}">In canary for <span class="num" data-canary-since="${esc(rule.canary_group?.since ?? "")}">${fmt(since)}</span> s.</p></div>`;
  }
  return voice ? `<div class="decision">${voice}</div>` : "";
}

/** Counts the seconds in canary without redrawing the card, so a reason being typed is never lost. */
setInterval(() => {
  for (const el of document.querySelectorAll<HTMLElement>("[data-canary-since]")) {
    const s = el.dataset.canarySince;
    if (s) el.textContent = fmt(Math.max(0, Math.floor((Date.now() - Date.parse(s)) / 1000)));
  }
}, 1000);

function proofStrip(r: any): string {
  const p = proofOf(r);
  const f = (href: string, n: string, label: string, note: string) => `<a class="fig" href="${href}"><span class="fig-n num">${n}</span><span class="fig-l">${esc(label)}</span><span class="fig-w">${note}</span></a>`;
  const ev = `#/detections/${esc(r.id)}?tab=evidence`;
  return `<div class="figs proof">
    ${f(ev, p.certified ? "Verifies" : p.certified === false ? "Fails" : "...", "Certificate", p.certified ? "It covers the stored rule text." : esc(p.certCheck))}
    ${f(ev, p.dose ? `${fmt(p.dose.caught)} of ${fmt(p.dose.tested)}` : "...", "Variants caught", p.dose?.held ? `Held-out family ${esc(p.dose.held.family)}: ${fmt(p.dose.held.caught)} of ${fmt(p.dose.held.tested)}.` : "Fresh variants of the attack.")}
    ${f(ev, p.self ? `${fmt(p.self.hits)} of ${fmt(p.self.events)}` : "...", "Normal events fired on", p.self?.upper95 != null ? `Upper 95% bound ${(p.self.upper95 * 1e4).toFixed(2)} per 10k (${esc(p.self.method)}).` : "Held-out normal activity.")}
    ${f(ev, p.coverage ? fmt(p.coverage.delta) : "...", "Events only this rule catches", p.coverage ? `Of those SigmaHQ's ${fmt(p.coverage.rules)} rules miss.` : "")}
    ${p.cost ? f(ev, `${(p.cost.share * 100).toFixed(3)}%`, "Added runtime", "Against the whole existing ruleset, measured here.") : ""}
  </div>`;
}

function summaryTab(S: any, r: any, detail: any): string {
  const h = r.hits ?? {};
  const nx = needsNext(r, S);
  const rh = r.retrohunt;
  return `${proofStrip(r)}
    <h3 class="sub">What it binds</h3>${bindsOf(r).length ? `<ul class="binds-list mono">${bindsOf(r).map((b) => `<li>${esc(b)}</li>`).join("")}</ul>` : `<p class="dim">The certificate's rule text is not loaded.</p>`}
    <h3 class="sub">Matches</h3><dl class="facts wide">
      <dt>In shadow</dt><dd class="mono">${fmt(h.shadow ?? 0)} <span class="faint">recorded, no alert</span></dd>
      <dt>In canary</dt><dd class="mono">${fmt(h.canary ?? 0)}</dd><dt>In enforce</dt><dd class="mono">${fmt(h.enforce ?? 0)}</dd>
      <dt>Over stored history</dt><dd>${rh ? `Retrohunt ${esc(rh.status)}: <span class="mono">${fmt(rh.hits?.total ?? 0)}</span> hits in <span class="mono">${fmt(rh.events_scanned ?? 0)}</span> events, ${fmt(rh.hits?.seed_incident ?? 0)} from the incident itself and ${fmt(rh.hits?.self_outside_seed ?? 0)} on other normal activity. It never alerts.` : "No retrohunt has run."}</dd></dl>
    <h3 class="sub">What it needs from a person</h3>${nx ? `<p><span class="who">${esc(nx.who)}</span> ${esc(nx.what)} <a href="#/detections/${esc(r.id)}?tab=rollout">Open the rollout</a></p>` : `<p class="dim">Nothing. It is enforced for every host.</p>`}
    ${r.response_id ? `<p class="dim">Grown by incident <a class="mono" href="#/incidents/${esc(r.response_id)}">${esc(r.response_id)}</a>.</p>` : ""}
    ${r.paused || r.pinned ? `<p class="dim">This rule is ${r.paused ? "paused" : "pinned"} at ${esc(ringWord(r))}.</p>` : ""}`;
}

function evidenceTab(S: any, r: any, ctx: Ctx): string {
  const certId = r.certificate_id ?? null;
  if (!r.certificate) return empty("The certificate is not loaded yet.");
  verify(certId, ctx);
  const cached = verifyCache.get(certId ?? "");
  const rh = r.retrohunt;
  const body = reportHTML(r.certificate, certId).replace("Checking the signature with the service.", esc(cached ?? "Checking the signature with the service.")).replace(/<h2>Certificate[^<]*<\/h2>/, "");
  return `<div class="actions" style="margin:0 0 6px"><button class="btn" type="button" data-verify="${esc(r.id)}">Verify again</button><button class="btn" type="button" data-cert-open="${esc(r.id)}">Open as a sheet</button></div>
    <article class="report inline">${body}</article>
    ${rh ? `<h3 class="sub">Retrohunt over stored history</h3><dl class="facts wide">
      <dt>Scanned</dt><dd class="mono">${fmt(rh.events_scanned)} events up to entry ${fmt(rh.through_seq)}, ${esc(String(rh.engine_version ?? ""))}</dd>
      <dt>Prefilter</dt><dd class="mono">${esc(rh.prefilter?.mode ?? "")}, ${fmt(rh.prefilter_candidates ?? 0)} candidates. ${esc(rh.prefilter?.reason ?? "")}</dd>
      <dt>Hits</dt><dd class="mono">${fmt(rh.hits?.total ?? 0)}: ${fmt(rh.hits?.by_disposition?.self ?? 0)} self, ${fmt(rh.hits?.by_disposition?.known ?? 0)} known, ${fmt(rh.hits?.by_disposition?.foreign ?? 0)} foreign</dd>
      <dt>Hosts</dt><dd class="mono">${(rh.hosts?.top ?? []).map((h: any) => `${esc(h.host)} (${fmt(h.hits)})`).join(", ") || "none"}</dd>
      <dt>Run</dt><dd>${esc(rh.trigger)}, by ${esc(personOf(rh.requested_by ?? ""))}, ${agoEl(rh.finished_at)}${rh.blocks_promotion ? `. <b>It blocks promotion.</b>` : ""}</dd></dl>` : ""}`;
}

function rolloutTab(S: any, r: any, detail: any): string {
  const hist: any[] = detail?.rule?.history ?? [];
  const ring = ringWord(r);
  const created = hist.find((h) => h.action === "created");
  const toCanary = [...hist].reverse().find((h) => h.action === "promote" && h.to_ring === "canary");
  const toEnforce = [...hist].reverse().find((h) => h.action === "promote" && h.to_ring === "enforce");
  const step = (name: string, text: string, h: any) => `<li class="${ringWord(r) === name ? "here" : ""}"><b>${esc(cap(name))}</b><span>${text}</span>${h ? `<span class="faint small" title="${esc(h.ts)}">${esc(when(h.ts))}${h.reason ? `. ${esc(h.reason)}` : ""}</span>` : ""}</li>`;
  const approvals: any[] = detail?.approvals ?? [];
  const ev = [...(S.ledgerPromotes ?? [])].reverse().find((e: any) => e.data?.target === r.id && e.data?.to === "canary")?.data?.shadow_evidence;
  const word = (s: string) => ({ used: "Presented, rule enforced", revoked: "Withdrawn", expired: "Expired unused", issued: "Issued, waiting" } as Record<string, string>)[s] ?? s;
  return `<ol class="rolllog">
      ${step("shadow", created ? `Created by ${esc(personOf(created.actor))}. Records every match, alerts no one.` : "Records every match, alerts no one.", created)}
      ${step("canary", toCanary ? `Promoted by ${esc(personOf(toCanary.actor))}. Alerts for the canary group only.` : "Not reached. A person promotes it from shadow.", toCanary)}
      ${step("enforce", toEnforce ? `${personOf(toEnforce.actor) === personOf(toEnforce.approver ?? "") ? `Approved and moved to enforce by ${esc(personOf(toEnforce.actor))}` : `Approved by ${esc(personOf(toEnforce.approver ?? ""))}, moved to enforce by ${esc(personOf(toEnforce.actor))}`}${toEnforce.ticket ? `, ticket ${esc(toEnforce.ticket)}` : ""}. Alerts for every host.` : "Not reached. A second person approves it.", toEnforce)}
    </ol>
    ${decisionPanel(S, r, detail)}
    ${ev ? `<h3 class="sub">Shadow evidence at promotion</h3><dl class="facts wide">${Object.entries(ev).filter(([k, v]) => typeof v === "number" && !/seq/.test(k)).slice(0, 8).map(([k, v]) => `<dt>${esc(k.replace(/_/g, " "))}</dt><dd class="mono">${esc(fmt(v as number))}</dd>`).join("")}</dl><p class="note">Counted by the service and recorded in the signed ledger entry for the promotion. ${Number((ev as any).min_events ?? 0) === 0 ? "The shadow-evidence gate was off for this promotion." : `The gate asked for at least ${fmt(Number((ev as any).min_events))} distinct events and at most ${fmt(Number((ev as any).max_hits ?? 0))} false-positive hits.`}</p>` : ""}
    <h3 class="sub">Approvals for this rule</h3>${approvals.length ? `<table class="grid"><thead><tr><th>Outcome</th><th>Approver</th><th>Presented by</th><th>Ticket</th><th>Issued</th><th>Expires</th></tr></thead><tbody>${approvals.map((a) => `<tr><td>${tag(a.status === "used" ? "enforce" : a.status === "issued" ? "canary" : "", word(a.status))}</td><td>${esc(personOf(a.approver))}</td><td>${esc(personOf(a.used_by ?? ""))}</td><td class="mono">${esc(a.ticket ?? "")}</td><td title="${esc(a.issued_at)}">${agoEl(a.issued_at)}</td><td title="${esc(a.expires_at)}">${esc(when(a.expires_at))}</td></tr>`).join("")}</tbody></table>` : `<p class="dim">No approval has been issued for this rule.</p>`}
    <h3 class="sub">History</h3>${hist.length ? `<ol class="history">${hist.map((h) => `<li><span class="mono dim">${esc(when(h.ts))}<br>${esc(h.from_ring ?? "")}${h.from_ring ? " to " : ""}${esc(h.to_ring ?? "")}</span><span><span class="who">${esc(cap(h.action))} by ${esc(personOf(h.actor))}${h.approver ? `, approved by ${esc(personOf(h.approver))}` : ""}</span>${h.ticket ? ` <span class="mono dim">${esc(h.ticket)}</span>` : ""}<br><span class="why">${esc(h.reason ?? "")}</span></span></li>`).join("")}</ol>` : `<p class="dim">Reading the history.</p>`}`;
}

function operateTab(S: any, r: any): string {
  const id = esc(r.id);
  const actor = S.people.find((p: any) => p.id === S.actor);
  const role = actor?.role ?? "viewer";
  const ring = ringWord(r);
  const approver = /^(approver|admin)$/.test(role);
  const analyst = approver || role === "analyst";
  const need = (op: string): string => {
    if (!analyst) return `${actor?.label ?? "This person"} is ${aRole(role)}, who reads and changes nothing.`;
    if (op === "restore" && !approver) return `${actor?.label} is ${aRole(role)}. Restoring a retired rule needs an approver.`;
    if ((op === "pause" || op === "rollback") && ring === "enforce" && !approver) return `${actor?.label} is ${aRole(role)}. Changing a rule in enforce needs an approver.`;
    return "";
  };
  const b = (op: string, label: string) => { const n = need(op); return `<button class="btn" type="button" data-op="${op}" data-rule="${id}" ${n ? `disabled title="${esc(n)}"` : ""}>${label}</button>`; };
  const hints = ["restore", "pause", "rollback", "pin"].map(need).filter(Boolean);
  const btns = r.retired ? b("restore", "Restore to shadow") : `${b("pause", r.paused ? "Resume" : "Pause")}${b("pin", r.pinned ? "Unpin" : `Pin at ${esc(ring)}`)}${b("rollback", ring === "shadow" ? "Retire" : "Roll back one ring")}`;
  return `<div class="form"><label class="wide">Reason, recorded in the signed ledger<textarea name="ops-reason-${id}" rows="2" placeholder="Why"></textarea></label></div>
    <div class="actions">${btns}</div>${hints[0] ? `<p class="hold-hint">${esc(hints[0])}</p>` : ""}
    ${voiceLine(S, r.id)}
    ${huntPanel(r.id, analyst)}
    <p class="note">${r.paused ? "Paused: it matches nothing until resumed. " : ""}${r.pinned ? `Pinned: it stays at ${esc(ring)} until unpinned. ` : ""}Pause, pin, roll back and restore are the service's own calls as the person chosen at the top; the service refuses what that person's role may not do.</p>`;
}

function exportTab(S: any, r: any): string {
  const id = esc(r.id);
  return `<div class="actions" style="margin-top:0"><button class="btn" type="button" data-export="sigma" data-rule="${id}">Download Sigma</button><button class="btn" type="button" data-export="ads" data-rule="${id}">Download ADS</button></div>
    <p class="note" id="ex-say" role="status">${esc(exported.get(r.id) ?? "")}</p>
    <p class="note">Sigma is the rule as YAML, for any SIEM that reads it. ADS is the alerting and detection strategy write-up, with the dose and the normal-activity result.</p>
    ${coverageLine(S, r.id)}${exportLinks(S, r.id)}`;
}

export function renderRule(root: HTMLElement, ctx: Ctx, from: "detections" | "approvals") {
  const S = ctx.S;
  const id = ctx.args[0]!;
  once(root, `<nav class="crumbs"><a href="#/${from}">${from === "approvals" ? "Approvals" : "Detections"}</a> / <span class="mono">${esc(id)}</span></nav>
    <div id="r-head"></div><div id="r-tabs"></div><div id="r-body" class="tabbody"></div>`);
  const detail = S.details.get(id);
  const listed = S.rules.find((x: any) => x.id === id);
  const rule = detail?.rule ? { ...listed, ...detail.rule } : listed;
  if (!rule) {
    setHTML("#r-head", S.rules.length || detail?.error ? `<header class="page-head"><h1>${esc(detail?.error ?? "This rule is not in the service.")}</h1></header>` : `<header class="page-head"><h1>Reading the rule from the service.</h1></header>`, root);
    setHTML("#r-tabs", "", root); setHTML("#r-body", "", root);
    return;
  }
  const tab = TABS.some(([k]) => k === ctx.query.get("tab")) ? ctx.query.get("tab")! : from === "approvals" ? "rollout" : "summary";
  const ring = ringWord(rule);
  const hist: any[] = detail?.rule?.history ?? [];
  const last = hist[hist.length - 1];
  const sub = ring === "shadow" ? "Recorded, never alerted. A person moves it to canary."
    : ring === "canary" ? `Alerting for the canary group, shadow everywhere else.${promoterOf(hist) ? ` Promoted to canary by ${promoterOf(hist)!.actor}.` : ""} A different person approves enforce.`
    : ring === "enforce" ? "Alerting for every host. Approved by one person, promoted by another." : "Retired. Kept, and reversible by an approver.";
  const certText = rule.certificate_id ? verifyCache.get(rule.certificate_id) : "";
  setHTML("#r-head", `<header class="rule-head"><h1>${esc(behaviourOf(rule))}</h1><p class="faint">${esc(String(rule.title ?? ""))}</p>
    <div class="rule-state">${stepper(ring, !!rule.retired)}<p>${esc(sub)}${last ? ` <span class="faint">Last change ${agoEl(last.ts)}, ${esc(last.action)} by ${esc(personOf(last.actor))}.</span>` : ""}</p></div>
    ${featureOn(S, "transparency") ? `<div class="actions"><button class="btn" type="button" data-tlog="verify" data-rule="${esc(rule.id)}">Verify proof</button></div>` : ""}<div class="meta mono dim"><span>${esc(rule.id)}</span><span>sha256 ${esc(String(rule.rule_sha256 ?? "").slice(0, 16))}</span><span>certificate ${esc(rule.certificate_id)} ${rule.certificate_verified ? "verifies" : "does not verify"}</span>${certText ? "" : ""}</div></header>`, root);
  setHTML("#r-tabs", tabs(`#/${from}/${encodeURIComponent(id)}`, TABS, tab), root);
  if (tab === "operate") loadHunt(ctx, id);
  if (tab === "export") loadCoverage(ctx, id);
  const body = tab === "summary" ? summaryTab(S, rule, detail) : tab === "evidence" ? evidenceTab(S, rule, ctx) : tab === "rollout" ? rolloutTab(S, rule, detail) : tab === "operate" ? operateTab(S, rule) : exportTab(S, rule);
  setHTML("#r-body", body, root);
}

/** Entering a rule reads its history and approvals, and the promotions the ledger recorded. */
export function enterRule(ctx: Ctx) {
  const id = ctx.args[0];
  if (!id) return;
  void loadDetail(ctx.S, id, ctx.schedule);
  void loadPromotes(ctx.S, ctx.schedule);
}

document.addEventListener("click", (e) => {
  const t = e.target as HTMLElement;
  const S = (window as any).__mithridate?.S;
  if (!S) return;
  const schedule = (window as any).__mithridate.schedule as () => void;
  const val = (n: string, id: string) => document.querySelector<HTMLTextAreaElement>(`[name="${n}-${CSS.escape(id)}"]`)?.value.trim() ?? "";
  const pr = t.closest<HTMLButtonElement>("button[data-promote]");
  if (pr) { pr.disabled = true; void promoteCanary(S, pr.dataset.promote!, val("reason-canary", pr.dataset.promote!), schedule).finally(() => { pr.disabled = false; }); return; }
  const op = t.closest<HTMLButtonElement>("button[data-op]");
  if (op) { const id = op.dataset.rule!; op.disabled = true; void operate(S, id, op.dataset.op!, val("ops-reason", id), schedule).finally(() => { op.disabled = false; }); return; }
  const rh = t.closest<HTMLButtonElement>("button[data-retro]");
  if (rh) { rh.disabled = true; const hc = { schedule } as Ctx; void retrohunt(S, rh.dataset.retro!, schedule).finally(() => { rh.disabled = false; refreshHunt(hc, rh.dataset.retro!); }); return; }
  const hm = t.closest<HTMLButtonElement>("button[data-hits-more]");
  if (hm) { void moreHits({ schedule } as Ctx, hm.dataset.hitsMore!); return; }
  const co = t.closest<HTMLElement>("[data-cert-open]");
  if (co) { const r = S.rules.find((x: any) => x.id === co.dataset.certOpen); if (r?.certificate) openCertificate(r.certificate, r.certificate_id, co); return; }
  const vf = t.closest<HTMLElement>("[data-verify]");
  if (vf) { const r = S.rules.find((x: any) => x.id === vf.dataset.verify); if (r?.certificate_id) verify(r.certificate_id, { schedule } as Ctx, true); return; }
  const ex = t.closest<HTMLButtonElement>("button[data-export]");
  if (ex) {
    const k = ex.dataset.export!, id = ex.dataset.rule!;
    ex.disabled = true;
    api<string>(`/v1/rules/${encodeURIComponent(id)}/${k}`).then((text) => {
      const s = typeof text === "string" ? text : JSON.stringify(text, null, 2);
      download(`${id}.${k === "sigma" ? "yml" : "md"}`, s, k === "sigma" ? "application/yaml" : "text/markdown");
      exported.set(id, `${k === "sigma" ? "Sigma" : "ADS"} downloaded, ${fmt(s.length)} characters.`);
    }).catch((err) => exported.set(id, `Not exported. ${(err as Error).message}`)).finally(() => { ex.disabled = false; schedule(); });
  }
});
void empty;
void pct;
