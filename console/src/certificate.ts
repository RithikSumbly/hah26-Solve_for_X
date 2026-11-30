import { api, ApiError } from "./api.ts";
import { openDrawer } from "./pages/kit/drawer.ts";

const esc = (s: unknown) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);
const pct = (x: number | null | undefined) => (x == null ? "" : `${(x * 100).toFixed(1)}%`);

/** A certificate read like a lab report: specimen, dose, survival, signature. Values in Martian Mono, the verdict in Newsreader. */
export function reportHTML(cert: any, certId: string | null, headingId = ""): string {
  const b = cert.body ?? {};
  const checks: any[] = b.gate?.checks ?? [];
  const mutant = checks.find((c) => c.name === "mutant recall");
  const fp = checks.find((c) => c.name === "holdout false positives");
  const failed = checks.filter((c) => !c.pass);
  const m = /Dosed with ([\d,]+) fresh variants.*Survived ([\d,]+)/.exec(mutant?.detail ?? "");
  const verdict = b.gate?.verdict === "shadow"
    ? `${m ? `Dosed with ${m[1]} variants. Survived ${m[2]}.` : ""} ${fp ? `Fired on ${fp.value.replace(/ of /, " of ")} held-out benign events.` : ""} Released to shadow.`
    : `Not deployed. ${failed[0]?.detail ?? (b.gate?.reasons ?? [])[0] ?? ""}`;
  const fam: any[] = b.metrics?.mutants?.perFamily ?? [];
  const sel = b.selection ?? {};
  return `
      <h2${headingId ? ` id="${headingId}"` : ""}>Certificate${certId ? ` ${esc(certId)}` : ""} for ${esc(b.rule?.title ?? "")}</h2>
      <p class="verdict-line">${esc(verdict.trim())}</p>
      <p class="mono dim" id="cert-verify" style="margin-top:14px">Checking the signature with the service.</p>
      <section><h3>Specimen</h3><dl class="kv">
        <dt>Rule</dt><dd>${esc(b.rule?.id)}</dd>
        <dt>Rule sha256</dt><dd>${esc(b.rule?.sha256)}</dd>
        <dt>Incident sha256</dt><dd>${esc(b.incident?.sha256)}</dd>
        <dt>Incident</dt><dd>${esc(b.incident?.events)} events, seed ${esc((b.incident?.seedEventIds ?? []).join(", "))}, ${esc(b.incident?.policy ?? "")}, ${esc(b.incident?.source ?? "")}</dd>
        <dt>Self</dt><dd>${esc(b.corpus?.self?.events ?? "")} benign training events · ruleset ${esc(b.corpus?.rulesetRules ?? "")} SigmaHQ rules</dd>
        <dt>Engine</dt><dd>${esc(b.engine?.name)} ${esc(b.engine?.version)} · model ${esc(b.model?.id ?? "none")}</dd>
        <dt>Issued</dt><dd>${esc(b.time)}</dd>
      </dl></section>
      <section><h3>Dose</h3>
        <table class="dose"><thead><tr><th>Family</th><th>Tested</th><th>Caught</th><th>Survival</th><th>SigmaHQ caught</th></tr></thead><tbody>
        ${fam.map((f) => `<tr><td>${esc(f.family)}${f.heldOut ? " (held out)" : ""}</td>${f.applicable ? `<td>${esc(f.tested)}</td><td>${esc(f.caught)}</td><td><span class="bar-in" style="width:${Math.round((f.recall ?? 0) * 80)}px"></span> ${esc(pct(f.recall))}</td><td>${esc(f.sigmahqCaught)}</td>` : `<td class="n" colspan="4">${esc(f.note ?? "Does not apply.")}</td>`}</tr>`).join("")}
        </tbody></table></section>
      <section><h3>Survival</h3><dl class="kv">
        <dt>Candidates</dt><dd>${esc(sel.candidatesBorn ?? "")} born over ${esc(sel.generations ?? "")} generations · ${esc(sel.destroyedSelf ?? 0)} destroyed for touching self · ${esc(sel.destroyedInvalid ?? 0)} invalid</dd>
        ${checks.map((c) => `<dt>${esc(c.name)}</dt><dd>${c.pass ? "passed" : "failed"} · ${esc(c.value)} against ${esc(c.threshold)} · ${esc(c.detail)}</dd>`).join("")}
      </dl></section>
      <section><h3>Signature</h3><dl class="kv">
        <dt>Algorithm</dt><dd>${esc(cert.alg ?? "Ed25519")}</dd>
        <dt>Key id</dt><dd>${esc(cert.keyId ?? "")}</dd>
        <dt>Public key</dt><dd>${esc(cert.publicKey)}</dd>
        <dt>Body sha256</dt><dd>${esc(cert.bodySha256)}</dd>
        <dt>Signature</dt><dd>${esc(cert.signature)}</dd>
      </dl></section>
      <section><h3>Rule text</h3><pre class="yaml">${esc(b.rule?.yaml ?? "")}</pre></section>
`;
}

/** Asks the service to verify the signature and the binding to the stored rule, and says the answer in `out`. */
export function verifyInto(out: HTMLElement, certId: string | null) {
  if (!certId) { out.textContent = "Not yet stored as a rule, so the service has nothing to verify against."; return; }
  api(`/v1/certificates/${encodeURIComponent(certId)}/verify`).then((v) => {
    out.textContent = `${v.valid ? "Signature valid" : "Signature does not verify"} (${v.reason}). ${v.bound_to_rule ? "Bound to the stored rule text" : "Not bound to the stored rule text"} (${v.binding}). Checked ${new Date(v.checked_at).toLocaleTimeString("en-GB", { hour12: false })}, key ${v.key_id}.`;
  }).catch((e) => { out.textContent = e instanceof ApiError ? e.message : "The service did not answer."; });
}

export function openCertificate(cert: any, certId: string | null, opener: HTMLElement) {
  const d = openDrawer(reportHTML(cert, certId, "sheet-title"), opener, { closeLabel: "Close the certificate" });
  verifyInto(d.root.querySelector<HTMLElement>("#cert-verify")!, certId);
}
