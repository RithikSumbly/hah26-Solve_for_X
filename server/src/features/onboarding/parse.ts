/**
 * Streams a JSONL file from disk, one line at a time, and maps each record (map.ts). Memory stays bounded: a line longer
 * than `maxLine` is rejected without being held, and events are handed to `onBatch` in groups.
 */
import fs from "node:fs";
import { Tally, eventIdOf, flatten, mapRecord } from "./map.ts";

export interface StoredEvent { seq: number; id: string; json: string }
export class ParseStop extends Error {}

export async function parseJsonl(file: string, o: {
  source: string; importId: string; maxLine: number; maxEvents: number; maxField: number; tally: Tally;
  onBatch(batch: StoredEvent[]): void;
}): Promise<void> {
  const { tally } = o;
  let line = 0, seq = 0;
  let batch: StoredEvent[] = [];
  const flush = () => { if (batch.length) { o.onBatch(batch); batch = []; } };
  const handle = (text: string) => {
    const trimmed = text.trim();
    if (!trimmed) return; // a blank line is not a record, but it still counts as a line
    let rec: unknown;
    try { rec = JSON.parse(trimmed); } catch { tally.reject(line, "Not valid JSON.", trimmed); return; }
    const flat = flatten(rec);
    if (!flat) { tally.reject(line, "Not a JSON object.", trimmed); return; }
    const m = mapRecord(flat, o.maxField);
    if (m.kind === "reject") { tally.reject(line, m.reason, trimmed); return; }
    if (m.kind === "not_process") { tally.skip(m.eid, m.why); return; }
    if (seq >= o.maxEvents) throw new ParseStop(`The file holds more than ${o.maxEvents} process-creation events, the limit for one import (MITHRIDATE_F_ONBOARDING_MAX_EVENTS).`);
    const ordinal = `${o.importId}/${seq}`;
    const id = eventIdOf(o.source, ordinal);
    const ev = { id, ...m.event, _source: o.source, _label: "unknown" };
    tally.accept(flat, m);
    batch.push({ seq, id, json: JSON.stringify(ev) });
    seq++;
    if (batch.length >= 1000) flush();
  };

  let carry: Buffer[] = [];
  let carryLen = 0;
  let overlong = false;
  const dec = new TextDecoder("utf-8", { fatal: false });
  const endLine = () => {
    line++;
    if (overlong) {
      tally.reject(line, `Line longer than ${o.maxLine} bytes.`, "");
      overlong = false;
    } else if (carryLen) {
      handle(dec.decode(Buffer.concat(carry, carryLen)));
    }
    carry = []; carryLen = 0;
  };
  for await (const chunk of fs.createReadStream(file, { highWaterMark: 256 * 1024 }) as AsyncIterable<Buffer>) {
    let start = 0;
    while (start < chunk.length) {
      const nl = chunk.indexOf(10, start);
      const end = nl < 0 ? chunk.length : nl;
      if (!overlong) {
        carryLen += end - start;
        if (carryLen > o.maxLine) { overlong = true; carry = []; carryLen = 0; }
        else if (end > start) carry.push(chunk.subarray(start, end));
      }
      if (nl < 0) break;
      endLine();
      start = nl + 1;
    }
  }
  endLine();
  flush();
}
