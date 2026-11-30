/**
 * Free text written by people into the audit trail (reasons, tickets) is normalised and checked
 * before it is stored: no control or format characters (NUL, CR/LF, zero-width, bidi overrides),
 * no broken Unicode, and a reason must carry real visible content. These checks are linear in the
 * input (capped at 500 characters) and safe on the request thread.
 */

export interface TextOk { ok: true; value: string }
export interface TextBad { ok: false; message: string }

const FORBIDDEN = /[\p{Cc}\p{Cf}\p{Co}\p{Cn}\p{Zl}\p{Zp}]/u;

function describe(ch: string): string {
  const cp = ch.codePointAt(0)!;
  return `U+${cp.toString(16).toUpperCase().padStart(4, "0")}`;
}

/** Characters that print: not whitespace, not a separator. */
export function visibleLength(s: string): number {
  let n = 0;
  for (const ch of s) if (!/[\s\p{Z}]/u.test(ch)) n++;
  return n;
}

export function cleanText(raw: unknown, what: string, opts: { min?: number; max?: number; required?: boolean } = {}): TextOk | TextBad | null {
  if (raw === undefined || raw === null || raw === "") {
    if (opts.required) return { ok: false, message: `Rejected. A ${what} is required.` };
    return null;
  }
  if (typeof raw !== "string") return { ok: false, message: `Rejected. The ${what} must be text.` };
  if (!raw.isWellFormed()) return { ok: false, message: `Rejected. The ${what} contains broken Unicode.` };
  const s = raw.normalize("NFC").trim();
  const bad = FORBIDDEN.exec(s);
  if (bad) return { ok: false, message: `Rejected. The ${what} contains an invisible or control character (${describe(bad[0])}). Write it as plain text.` };
  const max = opts.max ?? 500;
  if (s.length > max) return { ok: false, message: `Rejected. The ${what} is over ${max} characters.` };
  const min = opts.min ?? 0;
  if (visibleLength(s) < min) return { ok: false, message: `Rejected. The ${what} needs at least ${min} visible characters; it had ${visibleLength(s)}.` };
  if (s === "" && opts.required) return { ok: false, message: `Rejected. A ${what} is required.` };
  return { ok: true, value: s };
}

export function checkTicket(raw: unknown, pattern: string): TextOk | TextBad {
  const t = cleanText(raw, "change ticket", { max: 64, required: true });
  if (!t || !t.ok) return t ?? { ok: false, message: "Rejected. A change ticket is required." };
  if (!new RegExp(pattern, "u").test(t.value)) {
    return { ok: false, message: `Rejected. The change ticket does not look like a ticket id (expected a pattern like CHG-1234).` };
  }
  return t;
}

/** Escapes text that a markdown renderer could turn into HTML or an active link. Code fences are left alone. */
export function escapeMarkdownOutsideCode(md: string): string {
  let inFence = false;
  return md
    .split("\n")
    .map((line) => {
      if (/^\s*```/.test(line)) {
        inFence = !inFence;
        return line;
      }
      if (inFence) return line;
      return line
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/\]\(\s*(javascript|data|vbscript|file):/gi, "]\\($1:");
    })
    .join("\n");
}
