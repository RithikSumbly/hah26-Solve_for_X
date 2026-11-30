import { describe, expect, it } from "vitest";
import { b64encode, utf8ToBytes } from "../src/bytes.ts";
import { openCheckpoint } from "../src/checkpoint.ts";
import { TransparencyLog } from "../src/log.ts";
import { openNote, parseVkey, signNote, ed25519Signer, splitNote } from "../src/note.ts";
import { Witness, WitnessError } from "../src/witness.ts";
import { leafData, testKey } from "./helpers.ts";

const ORIGIN = "mithridate.example/log";
function setup() {
  const log = new TransparencyLog({ origin: ORIGIN, secretKey: testKey(1).secretKey });
  const w = new Witness({ name: "mithridate.example/witness-1", secretKey: testKey(50).secretKey, logs: [{ origin: ORIGIN, vkey: log.vkey }], now: () => 1_700_000_000 });
  return { log, w };
}
const grow = (log: TransparencyLog, from: number, to: number) => { for (let i = from; i < to; i++) log.append(leafData(i)); };

describe("signed notes and checkpoints", () => {
  it("round-trips, and a changed byte of text or signature fails", () => {
    const { log } = setup();
    grow(log, 0, 5);
    const note = log.signedCheckpoint();
    const v = parseVkey(log.vkey);
    const opened = openCheckpoint(note, [v], ORIGIN);
    expect(opened.checkpoint.size).toBe(5);
    expect(() => openNote(note.replace("\n5\n", "\n6\n"), [v])).toThrow(/invalid signature/);
    const sig = splitNote(note).signatures[0]!;
    expect(sig.name).toBe(log.keyName);
    expect(() => openCheckpoint(note, [v], "other/origin")).toThrow(/origin/);
    // Unknown signer only: no verifiable signature.
    expect(() => openNote(note, [parseVkey(new Witness({ name: "w", secretKey: testKey(9).secretKey, logs: [] }).vkey)])).toThrow(/no verifiable/);
  });
  it("rejects malformed notes and checkpoints", () => {
    const k = ed25519Signer("k", testKey(3).secretKey);
    expect(() => signNote("no newline", [k])).toThrow();
    expect(() => openNote("text\n", [])).toThrow();
    const bad = signNote("origin\n01\nAAAA\n", [k]);
    expect(() => openCheckpoint(bad, [parseVkey("k+" + "00000000" + "+AA==")])).toThrow();
  });
});

describe("witness", () => {
  it("cosigns first contact and a consistent extension; clients see the cosignature", () => {
    const { log, w } = setup();
    grow(log, 0, 5);
    const r1 = w.cosign({ checkpoint: log.signedCheckpoint(), oldSize: 0, proof: [] });
    grow(log, 5, 12);
    const r2 = w.cosign({ checkpoint: log.signedCheckpoint(), oldSize: 5, proof: log.consistencyProof(5, 12).hashes });
    const opened = openCheckpoint(r2.note, [parseVkey(log.vkey), parseVkey(w.vkey)], ORIGIN);
    expect(opened.verified.map((v) => v.name)).toEqual([log.keyName, w.name]);
    expect(opened.verified[1]!.timestamp).toBe(1_700_000_000);
    expect(r1.cosignatureLine.startsWith("— mithridate.example/witness-1 ")).toBe(true);
    expect(w.latestSize(ORIGIN)).toBe(12);
  });
  it("is idempotent for the same checkpoint and survives a restart via state()", () => {
    const { log, w } = setup();
    grow(log, 0, 4);
    const cp = log.signedCheckpoint();
    w.cosign({ checkpoint: cp, oldSize: 0, proof: [] });
    w.cosign({ checkpoint: cp, oldSize: 4, proof: [] });
    const w2 = new Witness({ name: w.name, secretKey: testKey(50).secretKey, logs: [{ origin: ORIGIN, vkey: log.vkey }], state: JSON.parse(JSON.stringify(w.state())) });
    grow(log, 4, 9);
    expect(() => w2.cosign({ checkpoint: log.signedCheckpoint(), oldSize: 4, proof: log.consistencyProof(4, 9).hashes })).not.toThrow();
  });
  const kind = (f: () => unknown): string => { try { f(); return "ok"; } catch (e) { return e instanceof WitnessError ? e.kind : "other:" + (e as Error).message; } };
  it("refuses a rewritten history (split view), a bad proof, a rollback, a wrong old size, a foreign key and an unknown origin", () => {
    const { log, w } = setup();
    grow(log, 0, 6);
    w.cosign({ checkpoint: log.signedCheckpoint(), oldSize: 0, proof: [] });

    // Same key signs a forked history of the same size: split view.
    const fork = new TransparencyLog({ origin: ORIGIN, secretKey: testKey(1).secretKey });
    for (let i = 0; i < 6; i++) fork.append(utf8ToBytes(i === 2 ? "tampered" : `mithridate-test-leaf-${i}`));
    expect(kind(() => w.cosign({ checkpoint: fork.signedCheckpoint(), oldSize: 6, proof: [] }))).toBe("split-view");

    // Longer forked history: consistency fails.
    for (let i = 6; i < 10; i++) fork.append(leafData(i));
    expect(kind(() => w.cosign({ checkpoint: fork.signedCheckpoint(), oldSize: 6, proof: fork.consistencyProof(6, 10).hashes }))).toBe("inconsistent");

    // Honest extension with a corrupted proof element.
    grow(log, 6, 10);
    const proof = log.consistencyProof(6, 10).hashes;
    const bad = [b64encode(new Uint8Array(32)), ...proof.slice(1)];
    expect(kind(() => w.cosign({ checkpoint: log.signedCheckpoint(), oldSize: 6, proof: bad }))).toBe("inconsistent");

    // Wrong old size reports the witness's latest.
    expect(kind(() => w.cosign({ checkpoint: log.signedCheckpoint(), oldSize: 3, proof }))).toBe("size-mismatch");

    // Rollback to a smaller size.
    expect(kind(() => w.cosign({ checkpoint: log.signedCheckpoint(4), oldSize: 6, proof: [] }))).toBe("rollback");

    // Key it does not trust for this origin.
    const rogue = new TransparencyLog({ origin: ORIGIN, secretKey: testKey(200).secretKey });
    grow(rogue, 0, 7);
    expect(kind(() => w.cosign({ checkpoint: rogue.signedCheckpoint(), oldSize: 6, proof: [] }))).toBe("bad-signature");

    const other = new TransparencyLog({ origin: "elsewhere/log", secretKey: testKey(1).secretKey });
    grow(other, 0, 2);
    expect(kind(() => w.cosign({ checkpoint: other.signedCheckpoint(), oldSize: 0, proof: [] }))).toBe("unknown-origin");

    // State unchanged by every refusal; the honest extension still works.
    expect(w.latestSize(ORIGIN)).toBe(6);
    expect(kind(() => w.cosign({ checkpoint: log.signedCheckpoint(), oldSize: 6, proof }))).toBe("ok");
  });
});
