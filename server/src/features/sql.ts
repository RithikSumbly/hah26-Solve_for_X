/**
 * A small SQL tokenizer and two checks built on it. It is not a SQL parser: it only has to be strict enough that
 * anything it does not understand is refused. Used by the migration lint and by the read-only database guard.
 */
import type { Db } from "../db.ts";

export type Tok = { t: "word" | "ident" | "str" | "num" | "punct" | "param"; v: string };

/** Splits SQL into tokens. Strings become one `str` token, comments vanish, quoted identifiers keep their text. */
export function tokenize(sql: string): Tok[] | null {
  const out: Tok[] = [];
  let i = 0;
  const n = sql.length;
  while (i < n) {
    const c = sql[i]!;
    if (/\s/.test(c)) { i++; continue; }
    if (c === "-" && sql[i + 1] === "-") { while (i < n && sql[i] !== "\n") i++; continue; }
    if (c === "/" && sql[i + 1] === "*") { const e = sql.indexOf("*/", i + 2); if (e < 0) return null; i = e + 2; continue; }
    if (c === "'") {
      let j = i + 1;
      for (;;) {
        if (j >= n) return null;
        if (sql[j] === "'") { if (sql[j + 1] === "'") { j += 2; continue; } break; }
        j++;
      }
      out.push({ t: "str", v: sql.slice(i + 1, j) });
      i = j + 1;
      continue;
    }
    if (c === '"' || c === "`" || c === "[") {
      const close = c === "[" ? "]" : c;
      const e = sql.indexOf(close, i + 1);
      if (e < 0) return null;
      out.push({ t: "ident", v: sql.slice(i + 1, e).toLowerCase() });
      i = e + 1;
      continue;
    }
    if (/[A-Za-z_]/.test(c)) {
      let j = i + 1;
      while (j < n && /[A-Za-z0-9_$]/.test(sql[j]!)) j++;
      out.push({ t: "word", v: sql.slice(i, j).toLowerCase() });
      i = j;
      continue;
    }
    if (/[0-9]/.test(c)) {
      let j = i + 1;
      while (j < n && /[0-9a-fA-FxX.eE]/.test(sql[j]!)) j++;
      out.push({ t: "num", v: sql.slice(i, j) });
      i = j;
      continue;
    }
    if (c === "?" || c === ":" || c === "@" || c === "$") {
      let j = i + 1;
      while (j < n && /[A-Za-z0-9_]/.test(sql[j]!)) j++;
      out.push({ t: "param", v: sql.slice(i, j) });
      i = j;
      continue;
    }
    out.push({ t: "punct", v: c });
    i++;
  }
  return out;
}

/** Splits tokens at `;`. */
export function statements(toks: Tok[]): Tok[][] {
  const out: Tok[][] = [[]];
  for (const k of toks) {
    if (k.t === "punct" && k.v === ";") out.push([]);
    else out[out.length - 1]!.push(k);
  }
  return out.filter((s) => s.length > 0);
}

const name = (k: Tok | undefined): string | null => (k && (k.t === "word" || k.t === "ident") ? k.v : null);
const w = (k: Tok | undefined, ...vs: string[]) => !!k && k.t === "word" && vs.includes(k.v);

/**
 * Migration lint (spec 1A.4): a migration may only `CREATE TABLE IF NOT EXISTS`, `CREATE [UNIQUE] INDEX IF NOT EXISTS` and
 * `ALTER TABLE ... ADD COLUMN` on objects prefixed `<feature>_`. No DROP, no UPDATE or DELETE, no trigger, no view, no
 * `CREATE TABLE ... AS SELECT`, no foreign key to a table outside the prefix. Returns the problems found (empty: clean).
 */
export function lintMigration(feature: string, sql: string): string[] {
  const prefix = `${feature}_`;
  const toks = tokenize(sql);
  if (!toks) return ["The SQL could not be read (an unterminated string, comment or quoted name)."];
  const problems: string[] = [];
  const stmts = statements(toks);
  if (!stmts.length) problems.push("The file holds no statement.");
  for (const s of stmts) {
    const head = s.slice(0, 6).map((k) => k.v).join(" ");
    const owned = (nm: string | null, what: string) => { if (!nm || !nm.startsWith(prefix)) problems.push(`${what} must be named ${prefix}<name> (found ${nm ?? "none"}).`); };
    if (w(s[0], "create") && w(s[1], "table")) {
      if (!(w(s[2], "if") && w(s[3], "not") && w(s[4], "exists"))) { problems.push(`CREATE TABLE needs IF NOT EXISTS (${head}).`); continue; }
      owned(name(s[5]), "A table");
      if (s.some((k, i) => w(k, "as") && w(s[i + 1], "select"))) problems.push("CREATE TABLE ... AS SELECT is not allowed.");
      s.forEach((k, i) => { if (w(k, "references")) owned(name(s[i + 1]), "A foreign key target"); });
      for (const bad of ["trigger", "virtual", "attach", "pragma"]) if (s.some((k) => w(k, bad))) problems.push(`${bad.toUpperCase()} is not allowed.`);
    } else if (w(s[0], "create") && (w(s[1], "index") || (w(s[1], "unique") && w(s[2], "index")))) {
      const o = w(s[1], "unique") ? 3 : 2;
      if (!(w(s[o], "if") && w(s[o + 1], "not") && w(s[o + 2], "exists"))) { problems.push(`CREATE INDEX needs IF NOT EXISTS (${head}).`); continue; }
      owned(name(s[o + 3]), "An index");
      const on = s.findIndex((k, i) => i > o + 3 && w(k, "on"));
      owned(on > 0 ? name(s[on + 1]) : null, "The indexed table");
    } else if (w(s[0], "alter") && w(s[1], "table")) {
      owned(name(s[2]), "A table");
      const col = w(s[4], "column") ? s[5] : s[4];
      const okAdd = w(s[3], "add") && !!col && (col.t === "ident" || (col.t === "word" && !["constraint", "primary", "unique", "check", "foreign", "column"].includes(col.v)));
      if (!okAdd) problems.push("ALTER TABLE may only ADD COLUMN.");
      s.forEach((k, i) => { if (w(k, "references")) owned(name(s[i + 1]), "A foreign key target"); });
      if (s.some((k) => w(k, "rename", "drop"))) problems.push("ALTER TABLE may not RENAME or DROP.");
    } else {
      problems.push(`Only CREATE TABLE IF NOT EXISTS, CREATE INDEX IF NOT EXISTS and ALTER TABLE ... ADD COLUMN are allowed (found ${head}).`);
    }
  }
  return problems;
}

/** The kinds of statement a feature may prepare at run time. */
const WRITE_KEYWORDS = new Set(["insert", "update", "delete", "replace"]);

/**
 * What the database handle a feature gets may do: read anything (except key secrets), write only tables prefixed
 * `<feature>_`, never change the schema, never open a transaction by hand (use `ctx.store.tx`), never attach a file.
 * Returns null when the statement is allowed, else the reason.
 */
export function guardStatement(feature: string, sql: string): string | null {
  const prefix = `${feature}_`;
  const toks = tokenize(sql);
  if (!toks) return "The SQL could not be read.";
  const stmts = statements(toks);
  if (stmts.length !== 1) return "One statement per prepare.";
  const s = stmts[0]!;
  const first = s[0]!;
  if (first.t !== "word") return "Not a statement.";
  const touchesKeys = s.some((k) => name(k) === "api_keys");
  if (touchesKeys && s.some((k) => k.t === "word" && ["hash", "salt", "seal"].includes(k.v) || (k.t === "punct" && k.v === "*"))) return "Key secrets (hash, salt, seal) are not readable from a feature.";
  if (first.v === "select") {
    // A SELECT cannot write. A function that loads code is the one thing left to refuse.
    if (s.some((k) => k.t === "word" && k.v === "load_extension")) return "load_extension is not allowed.";
    return null;
  }
  if (first.v === "with") {
    if (s.some((k) => k.t === "word" && WRITE_KEYWORDS.has(k.v))) return "A WITH statement may only read.";
    return null;
  }
  if (!WRITE_KEYWORDS.has(first.v)) return `${first.v.toUpperCase()} is not allowed from a feature. Schema changes are migrations; transactions are ctx.store.tx.`;
  let target: string | null = null;
  if (first.v === "insert" || first.v === "replace") {
    const i = s.findIndex((k) => w(k, "into"));
    target = i > 0 ? name(s[i + 1]) : null;
  } else if (first.v === "update") {
    let i = 1;
    if (w(s[i], "or")) i += 2;
    target = name(s[i]);
  } else {
    const i = s.findIndex((k) => w(k, "from"));
    target = i > 0 ? name(s[i + 1]) : null;
  }
  if (!target || !target.startsWith(prefix)) return `A feature writes only tables named ${prefix}<name> (this statement writes ${target ?? "an unknown table"}).`;
  return null;
}

/** The handle a feature gets as `ctx.db`: `prepare` only, every statement checked once, when it is prepared. */
export interface FeatureDb { prepare: Db["prepare"] }
export function guardedDb(db: Db, feature: string): FeatureDb {
  return {
    prepare(sql: string) {
      const why = guardStatement(feature, sql);
      if (why) throw new Error(`Feature ${feature}: ${why}`);
      return db.prepare(sql);
    },
  };
}
