// C2SP tlog-checkpoint: the note text is "<origin>\n<size>\n<base64 root>\n[extension lines...]".
import { b64decode, b64encode } from "./bytes.ts";
import { addSignatures, openNote, signNote, type NoteSigner, type NoteVerifier, type OpenedNote } from "./note.ts";

export interface Checkpoint {
  origin: string;
  size: number;
  rootHash: Uint8Array;
  extensions: string[];
}

export function formatCheckpointText(cp: Checkpoint): string {
  if (!cp.origin || cp.origin.includes("\n")) throw new Error("origin must be one non-empty line");
  if (!Number.isSafeInteger(cp.size) || cp.size < 0) throw new Error("bad tree size");
  if (cp.rootHash.length !== 32) throw new Error("root hash must be 32 bytes");
  for (const e of cp.extensions) if (!e || e.includes("\n")) throw new Error("extension lines must be non-empty single lines");
  return `${cp.origin}\n${cp.size}\n${b64encode(cp.rootHash)}\n${cp.extensions.map((e) => e + "\n").join("")}`;
}

export function parseCheckpointText(text: string): Checkpoint {
  if (!text.endsWith("\n")) throw new Error("checkpoint must end in a newline");
  const lines = text.slice(0, -1).split("\n");
  if (lines.length < 3) throw new Error("checkpoint needs origin, size and root hash lines");
  const [origin, sizeLine, rootLine, ...extensions] = lines as [string, string, string, ...string[]];
  if (!origin) throw new Error("empty origin");
  if (!/^(0|[1-9][0-9]*)$/.test(sizeLine)) throw new Error("tree size must be a decimal integer without leading zeros");
  const size = Number(sizeLine);
  if (!Number.isSafeInteger(size)) throw new Error("tree size too large");
  const rootHash = b64decode(rootLine);
  if (rootHash.length !== 32) throw new Error("root hash must be 32 bytes");
  if (extensions.some((e) => e === "")) throw new Error("empty extension line");
  return { origin, size, rootHash, extensions };
}

export function signCheckpoint(cp: Checkpoint, signer: NoteSigner): string {
  return signNote(formatCheckpointText(cp), [signer]);
}

export function cosignCheckpoint(note: string, cosigner: NoteSigner): string {
  return addSignatures(note, [cosigner]);
}

export interface OpenedCheckpoint extends OpenedNote { checkpoint: Checkpoint }

/** Parse and verify a signed checkpoint against known verifiers (log key and any witness keys). */
export function openCheckpoint(note: string, verifiers: NoteVerifier[], expectedOrigin?: string): OpenedCheckpoint {
  const opened = openNote(note, verifiers);
  const checkpoint = parseCheckpointText(opened.text);
  if (expectedOrigin !== undefined && checkpoint.origin !== expectedOrigin) throw new Error(`checkpoint origin ${checkpoint.origin} is not ${expectedOrigin}`);
  return { ...opened, checkpoint };
}
