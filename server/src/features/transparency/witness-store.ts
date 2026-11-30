/**
 * The service's side of a witness: an HTTP client for a witness that runs as its own process (`cli.ts witness serve`, with its own key
 * directory that the service never opens). The service pins the witness's verifier key and verifies every cosigned note it gets back
 * (manager.ts); this module only carries the request. The witness itself lives in witness-server.ts, which the service does not import.
 */
import { WitnessError } from "mithridate-transparency";

export interface CosignInput { checkpoint: string; oldSize: number; proof: string[] }
export interface Cosigner {
  /** Verifier-key string clients pin for this witness. */
  vkey: string;
  cosign(req: CosignInput): Promise<{ note: string }>;
}

/** Loopback hosts, the only place plain http is accepted. */
const LOOPBACK = new Set(["127.0.0.1", "::1", "[::1]", "localhost"]);

/** The witness URL is https, or http to loopback only: a cosignature that crosses a network in clear text proves nothing about who answered. */
export function checkWitnessUrl(raw: string): string {
  let u: URL;
  try { u = new URL(raw); } catch { throw new Error(`The witness URL ${JSON.stringify(raw.slice(0, 80))} is not a URL.`); }
  if (u.protocol === "https:") return raw;
  if (u.protocol === "http:" && LOOPBACK.has(u.hostname)) return raw;
  throw new Error("The witness URL must be https, or http to localhost (127.0.0.1) only: a witness reached over plain http across a network cannot be trusted. Put TLS in front of it.");
}

/** The service's handle on a witness that runs elsewhere: POST /cosign. A refusal comes back as a WitnessError with the kind. */
export class RemoteWitness implements Cosigner {
  readonly vkey: string;
  private readonly url: string;
  constructor(url: string, vkey: string) { this.url = checkWitnessUrl(url).replace(/\/+$/, ""); this.vkey = vkey; }

  async cosign(req: CosignInput): Promise<{ note: string }> {
    let r: Response;
    try {
      r = await fetch(`${this.url}/cosign`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(req), signal: AbortSignal.timeout(10_000), redirect: "error" });
    } catch (e) {
      throw new WitnessUnreachable(`The witness at ${this.url} did not answer: ${(e as Error).message}`);
    }
    const j = (await r.json().catch(() => null)) as { note?: string; kind?: string; message?: string; latest_size?: number } | null;
    if (r.ok && typeof j?.note === "string" && j.note.length > 0 && j.note.length < 20_000) return { note: j.note };
    if (j?.kind) throw new WitnessError(j.kind as WitnessError["kind"], j.message ?? "The witness refused.", j.latest_size);
    throw new WitnessUnreachable(`The witness at ${this.url} answered ${r.status}.`);
  }
}

/** The witness could not be reached or answered badly: nothing was refused, nothing was cosigned. The log keeps its last cosigned checkpoint. */
export class WitnessUnreachable extends Error {}


