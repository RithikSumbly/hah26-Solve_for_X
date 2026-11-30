/** The bar above a table when rows are picked (the Events page's "Report an incident" bar): what it does, a reason, one button. */
import { esc } from "./text.ts";

export interface BulkBar {
  /** Bold lead-in, then the sentence. */
  title: string;
  body: string;
  /** Rows picked now. */
  picked: number;
  /** "Hand in 3 events" when something is picked, else the idle label. */
  label(n: number): string;
  idleLabel: string;
  /** Marks the bar open (the route asked for it). */
  on?: boolean;
  /** Attribute the page's click handler looks for, for example `data-report`. */
  attr: string;
  /** When set, the button is disabled and this sentence says why and who can. */
  cannot?: string;
  /** The service's last answer, already escaped, shown under the button. */
  said?: string;
  saidRefused?: boolean;
  /** A reason box, recorded in the ledger. */
  reasonName?: string;
  reasonLabel?: string;
  reasonPlaceholder?: string;
}

export function bulkBar(b: BulkBar): string {
  const disabled = !!b.cannot || b.picked === 0;
  return `<div class="reportbar ${b.on ? "on" : ""}"><div><b>${esc(b.title)}</b> ${esc(b.body)}</div>
    ${b.reasonName ? `<div class="form"><label class="wide">${esc(b.reasonLabel ?? "Reason, recorded in the signed ledger")}<textarea name="${esc(b.reasonName)}" rows="2" placeholder="${esc(b.reasonPlaceholder ?? "")}"></textarea></label></div>` : ""}
    <div class="actions"><button class="btn gold" type="button" ${b.attr} ${disabled ? "disabled" : ""}${b.cannot ? ' aria-describedby="bulk-hint"' : ""}>${esc(b.picked ? b.label(b.picked) : b.idleLabel)}</button>${b.cannot ? `<p class="hold-hint" id="bulk-hint">${esc(b.cannot)}</p>` : ""}</div>
    ${b.said ? `<p class="voice ${b.saidRefused ? "refused" : ""}" role="status">${b.said}</p>` : ""}</div>`;
}
