/**
 * Approvals: the human-in-the-loop centre. Each request is a card that states the exact action and its parameters,
 * the rule's proof, who has signed and who still must, and when an approval expires. Below: approvals issued and
 * not yet presented, then every decision. The list is read as an approver, since only approvers may list.
 */
import { type Ctx, type Page, esc, fmt, count, once, setHTML, head, empty, ago, agoEl, when, ringOf, personOf, tag, pct, short } from "./ui.ts";
import { behaviourOf, proofOf, ringWord } from "./shared.ts";
import { promoterOf, loadDetail, voiceLine } from "./actions.ts";
import { renderRule, enterRule, decisionPanel } from "./rule.ts";

function card(S: any, r: any): string {
  const dt = S.details.get(r.id);
  const hist: any[] = dt?.rule?.history ?? [];
  const by = promoterOf(hist);
  const p = proofOf(r);
  const issued: any[] = (S.approvalsAll?.list ?? []).filter((a: any) => a.rule_id === r.id && a.status === "issued");
  const settings = S.settings && !S.settings.unavailable ? S.settings : null;
  const since = r.canary_group?.since;
  const cert = r.certificate?.bodySha256 ?? "";
  const dwell = S.status?.budgets?.canary_dwell_s ?? 0;
  return `<article class="ask" aria-labelledby="ask-${esc(r.id)}">
    <header><h3 id="ask-${esc(r.id)}"><a href="#/approvals/${esc(r.id)}">${esc(behaviourOf(r))}</a></h3><span class="mono faint">${esc(r.id)}</span></header>
    <div class="ask-cols">
      <div>
        <h4>The action</h4>
        <dl class="facts wide">
          <dt>Action</dt><dd><b>Move to enforce.</b> It alerts for every host, not only the canary group.</dd>
          <dt>Rule</dt><dd class="mono">${esc(r.id)} · sha256 ${esc(short(r.rule_sha256, 16))}</dd>
          <dt>Certificate</dt><dd class="mono">${esc(r.certificate_id)} · sha256 ${esc(short(cert, 16))}</dd>
          <dt>Canary group</dt><dd>${esc(r.canary_group?.description ?? S.status?.canary_group?.description ?? "Not recorded")}</dd>
          <dt>In canary</dt><dd class="mono">${since ? `since ${esc(when(since))}` : "..."}${dwell ? `, dwell required ${fmt(dwell)} s` : ""}</dd>
          <dt>Canary hits</dt><dd class="mono">${fmt(r.hits?.canary ?? 0)} <span class="faint">in canary</span>, ${fmt(r.hits?.shadow ?? 0)} <span class="faint">in shadow</span></dd>
          <dt>Needed</dt><dd>A reason${settings?.approvals?.min_reason_chars ? ` of at least ${fmt(settings.approvals.min_reason_chars)} characters` : ""}${settings?.approvals?.ticket_pattern ? `, and a change ticket that matches the pattern shown in <a href="#/settings">Settings</a>` : ""}.</dd>
        </dl>
      </div>
      <div>
        <h4>The proof</h4>
        <dl class="facts wide">
          <dt>Certificate</dt><dd>${p.certified ? "Verifies, and covers the stored rule." : "<b>Does not verify.</b> Do not approve."}</dd>
          <dt>Dose</dt><dd class="mono">${p.dose ? `${fmt(p.dose.caught)} of ${fmt(p.dose.tested)} variants${p.dose.held ? `, held-out ${esc(p.dose.held.family)} ${esc(pct(p.dose.held.recall, 0))}` : ""}` : "..."}</dd>
          <dt>Normal activity</dt><dd class="mono">${p.self ? `fired on ${fmt(p.self.hits)} of ${fmt(p.self.events)} events` : "..."}</dd>
          <dt>New over SigmaHQ</dt><dd class="mono">${p.coverage ? `${fmt(p.coverage.delta)} events` : "..."}</dd>
        </dl>
        <h4>Who has signed</h4>
        <ol class="signers">
          <li class="signed"><b>${esc(by?.actor ?? "Not recorded")}</b> moved it to canary${by ? `, ${agoEl(by.ts)}` : ""}.</li>
          ${issued.map((a) => `<li class="signed"><b>${esc(personOf(a.approver))}</b> approved enforce${a.ticket ? ` (${esc(a.ticket)})` : ""}. Expires in <span class="num" data-until="${esc(a.expires_at)}"></span>. An analyst presents it once.</li>`).join("")}
          ${issued.length ? "" : `<li class="owed"><b>An approver</b> other than ${esc(by?.actor ?? "the person who promoted it")} must approve. Still owed.</li>`}
        </ol>
      </div>
    </div>
    ${decisionPanel(S, r, dt, true)}
  </article>`;
}

export const approvals: Page = {
  id: "approvals",
  title: "Approvals",
  enter(ctx) { enterRule(ctx); },
  render(root, ctx) {
    if (ctx.args[0]) { renderRule(root, ctx, "approvals"); return; }
    const S = ctx.S;
    once(root, `<header class="page-head"><h1 id="a-h"></h1></header>
      <div id="a-voice"></div>
      <section class="block"><h2>Waiting for a decision</h2><div id="a-wait"></div></section>
      <section class="block"><h2>Issued, not yet presented</h2><div id="a-issued"></div></section>
      <section class="block"><h2>Decided</h2><div id="a-done"></div></section>`);
    const canary = S.rules.filter((r: any) => !r.retired && ringOf(r) === "canary");
    for (const r of canary) { const d = S.details.get(r.id); if (!d || Date.now() - d.at > 5000) { S.details.set(r.id, { ...(d ?? {}), at: Date.now() }); void loadDetail(S, r.id, ctx.schedule); } }
    const h = root.querySelector<HTMLElement>("#a-h")!;
    const t = canary.length ? `${count(canary.length, "rule")} in canary ${canary.length === 1 ? "waits" : "wait"} for an approver.` : "Nothing waits for an approver.";
    if (h.textContent !== t) h.textContent = t;
    // A decided rule leaves the waiting list, so what the last action did is said here, with a way to the rule.
    const said = S.voice?.rule && !canary.some((r: any) => r.id === S.voice.rule) ? voiceLine(S, S.voice.rule) : "";
    setHTML("#a-voice", said ? `${said}<p class="note"><a href="#/detections/${esc(S.voice.rule)}?tab=rollout">Open the rule's rollout</a></p>` : "", root);
    setHTML("#a-wait", canary.length ? canary.map((r: any) => card(S, r)).join("") : `<p class="dim">No rule is in canary. A rule reaches canary when an analyst promotes it from shadow in <a href="#/detections">Detections</a>, and only then can an approver decide enforce.</p>`, root);
    if (!S.approvalsAll) {
      const msg = S.approvalsError || "Reading approvals from the service.";
      setHTML("#a-issued", `<p class="dim">${esc(msg)}</p>`, root);
      setHTML("#a-done", `<p class="dim">${esc(msg)}</p>`, root);
      return;
    }
    const list = S.approvalsAll.list as any[];
    const issued = list.filter((a) => a.status === "issued");
    const done = list.filter((a) => a.status !== "issued");
    setHTML("#a-issued", issued.length ? `<table class="grid"><thead><tr><th>Rule</th><th>Approver</th><th>Ticket</th><th>Reason</th><th>Expires in</th></tr></thead><tbody>${issued.map((a) => `<tr class="link" data-go="#/approvals/${esc(a.rule_id)}"><td class="mono"><a href="#/approvals/${esc(a.rule_id)}">${esc(a.rule_id)}</a></td><td>${esc(personOf(a.approver))}</td><td class="mono">${esc(a.ticket ?? "")}</td><td>${esc(a.reason ?? "")}</td><td class="num" title="${esc(a.expires_at)}"><span data-until="${esc(a.expires_at)}"></span></td></tr>`).join("")}</tbody></table>`
      : `<p class="dim">${count(0, "approval")} waiting to be presented.</p>`, root);
    const word = (s: string) => ({ used: "Presented, rule enforced", revoked: "Withdrawn", expired: "Expired unused" } as Record<string, string>)[s] ?? s;
    setHTML("#a-done", done.length ? `<table class="grid"><thead><tr><th>Rule</th><th>Outcome</th><th>Approver</th><th>Presented by</th><th>Reason</th><th>Ticket</th><th>Issued</th></tr></thead><tbody>${done.map((a) => `<tr class="link" data-go="#/detections/${esc(a.rule_id)}?tab=rollout">
        <td class="mono"><a href="#/detections/${esc(a.rule_id)}?tab=rollout">${esc(a.rule_id)}</a></td><td>${tag(a.status === "used" ? "enforce" : "", word(a.status))}${a.revoked_reason ? `<br><span class="faint small">${esc(a.revoked_reason)}</span>` : ""}</td>
        <td>${esc(personOf(a.approver))}</td><td>${esc(personOf(a.used_by ?? ""))}</td><td>${esc(a.reason ?? "")}</td><td class="mono">${esc(a.ticket ?? "")}</td><td title="${esc(a.issued_at)}">${esc(ago(a.issued_at))}</td></tr>`).join("")}</tbody></table>
        <p class="note">Read as ${esc(S.approvalsAll.as.label)}, ${fmt(list.length)} approval${list.length === 1 ? "" : "s"} in all.</p>`
      : `<p class="dim">No approval has been decided yet.</p>`, root);
    void head; void empty; void ringWord;
  },
};
