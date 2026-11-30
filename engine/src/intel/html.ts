// Deterministic HTML to text conversion for a saved advisory page. Keeps where <code> and <pre>
// text sits and where each heading starts, so command lines can be found by structure and given
// exact offsets into the text that is saved and hashed next to the raw page.
import type { ReportText } from "./types.ts";

const NAMED: Record<string, string> = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", nbsp: " ", ndash: "–", mdash: "—", lsquo: "‘", rsquo: "’", ldquo: "“", rdquo: "”", hellip: "…" };

export function decodeEntities(s: string): string {
  return s.replace(/&(#x[0-9a-fA-F]+|#[0-9]+|[a-zA-Z]+);/g, (m, e: string) => {
    if (e[0] === "#") {
      const cp = e[1] === "x" || e[1] === "X" ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10);
      if (!Number.isFinite(cp) || cp <= 0 || cp > 0x10ffff) return m;
      return String.fromCodePoint(cp);
    }
    return NAMED[e] ?? m;
  });
}

const BLOCK = new Set(["p", "div", "li", "ul", "ol", "br", "tr", "table", "section", "article", "h1", "h2", "h3", "h4", "h5", "h6", "pre", "blockquote", "dt", "dd", "hr"]);
const HEADINGS = new Set(["h1", "h2", "h3", "h4"]);
const SKIP = new Set(["script", "style", "noscript", "svg", "head", "nav", "footer", "form"]);

/** Plain text of the page's <main> (or whole body when there is none). No-break spaces become spaces. */
export function htmlToReport(html: string): ReportText {
  const mainAt = html.search(/<main[\s>]/i);
  const src = mainAt >= 0 ? html.slice(mainAt) : html;
  const out: string[] = [];
  let len = 0;
  const codeSpans: { start: number; end: number }[] = [];
  const sections: { start: number; title: string }[] = [];
  let skipDepth = 0;
  let skipTag = "";
  let codeDepth = 0;
  let preDepth = 0;
  let codeStart = -1;
  let headingStart = -1;
  let headingBuf = "";
  const push = (t: string) => {
    if (!t) return;
    out.push(t);
    len += t.length;
    if (headingStart >= 0) headingBuf += t;
  };
  const lastChar = () => (out.length ? out[out.length - 1]![out[out.length - 1]!.length - 1] : "\n");
  // A tag needs a later ">" and a comment a later "-->"; once none is left, a "<" can only be text. Without this a page of
  // "<a<a<a..." or "<!--<!--..." would scan to the end from every "<" (quadratic), so the pattern drops the alternatives that cannot match.
  const lastGt = src.lastIndexOf(">"), lastClose = src.lastIndexOf("-->");
  const TAG = "<(\\/?)([a-zA-Z][a-zA-Z0-9]*)\\b[^>]*?(\\/?)>", COMMENT = "<!--[\\s\\S]*?-->", TEXT = "([^<]+|<)";
  const res = new Map<string, RegExp>();
  const reFor = (pos: number): RegExp => {
    const k = `${pos <= lastGt ? "t" : ""}${pos <= lastClose ? "c" : ""}`;
    let r = res.get(k);
    if (!r) { r = new RegExp([k.includes("t") ? TAG : "(?!)()()()", k.includes("c") ? COMMENT : "(?!)", TEXT].join("|"), "g"); res.set(k, r); }
    return r;
  };
  let m: RegExpExecArray | null;
  let pos = 0;
  for (;;) {
    const re = reFor(pos);
    re.lastIndex = pos;
    m = re.exec(src);
    if (!m) break;
    pos = re.lastIndex > m.index ? re.lastIndex : m.index + 1;

    if (m[4] !== undefined) {
      if (skipDepth > 0) continue;
      let t = decodeEntities(m[4]).replace(/ /g, " ");
      if (preDepth === 0) t = t.replace(/\s+/g, " ");
      if (preDepth === 0 && t === " " && (lastChar() === " " || lastChar() === "\n")) continue;
      if (preDepth === 0 && (lastChar() === "\n" || lastChar() === " ") && t.startsWith(" ")) t = t.slice(1);
      push(t);
      continue;
    }
    if (m[2] === undefined) continue; // comment
    const closing = m[1] === "/";
    const tag = m[2].toLowerCase();
    if (skipDepth > 0) {
      if (tag === skipTag) skipDepth += closing ? -1 : m[3] === "/" ? 0 : 1;
      continue;
    }
    if (!closing && SKIP.has(tag) && m[3] !== "/") {
      skipDepth = 1;
      skipTag = tag;
      continue;
    }
    if (tag === "code" || tag === "pre") {
      if (!closing) {
        if (codeDepth === 0) codeStart = len;
        codeDepth++;
        if (tag === "pre") preDepth++;
      } else if (codeDepth > 0) {
        codeDepth--;
        if (tag === "pre" && preDepth > 0) preDepth--;
        if (codeDepth === 0 && codeStart >= 0) {
          if (len > codeStart) codeSpans.push({ start: codeStart, end: len });
          codeStart = -1;
        }
      }
      if (tag === "pre") push("\n");
      continue;
    }
    if (BLOCK.has(tag)) {
      if (HEADINGS.has(tag)) {
        if (!closing) {
          if (lastChar() !== "\n") push("\n");
          headingStart = len;
          headingBuf = "";
        } else if (headingStart >= 0) {
          const title = headingBuf.replace(/\s+/g, " ").trim();
          if (title) sections.push({ start: headingStart, title });
          headingStart = -1;
          headingBuf = "";
          push("\n");
        }
        continue;
      }
      if (lastChar() !== "\n") push("\n");
    } else if ((tag === "td" || tag === "th") && closing) {
      // A tab keeps table cells apart: the parser reads each cell on its own.
      push("\t");
    }
  }
  const text = out.join("");
  return { text, codeSpans, sections };
}

/** A plain-text report (no markup): fenced ``` blocks and `inline` runs count as code. */
export function textToReport(raw: string): ReportText {
  const text = raw.replace(/\r\n?/g, "\n").replace(/ /g, " ");
  const codeSpans: { start: number; end: number }[] = [];
  const fence = /^```[^\n]*\n([\s\S]*?)^```/gm;
  let m: RegExpExecArray | null;
  while ((m = fence.exec(text))) {
    const start = m.index + m[0].indexOf("\n") + 1;
    codeSpans.push({ start, end: start + m[1]!.length });
  }
  const sections: { start: number; title: string }[] = [];
  const head = /^#{1,4}\s+(.+)$/gm;
  while ((m = head.exec(text))) sections.push({ start: m.index, title: m[1]!.trim() });
  return { text, codeSpans, sections };
}
