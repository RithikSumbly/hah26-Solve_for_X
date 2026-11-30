"""Common query AST and the offline evaluator.

AST nodes (tuples):
  ("and", [n...]) ("or", [n...]) ("not", n) ("true",) ("false",)
  ("leaf", field, kind, arg, ci)
     kind "parts"    arg = [("lit", s) | ("*",) | ("?",), ...]      glob / equality / contains / startswith / endswith
     kind "esqllike" arg = raw pattern after string unescape; ES|QL LIKE (backslash escapes the next char in strict mode)
     kind "regex"    arg = (pattern, anchored)                         anchored = whole-value match (Lucene regex family)
     kind "null"     arg = True (field absent/empty)  or False (field present, i.e. exists)
     ci: True (matcher is case-insensitive), False (case-sensitive) or "norm" (case-insensitive only because the field is
         a lowercase-normalised keyword, the Elastic ".caseless" convention)

Modes:
  strict   the documented behaviour of the target product as we model it (case rules, LIKE escapes, anchored Lucene regex).
  intended Sigma's meaning: text matches case-insensitive, regex unanchored and case-sensitive, backslash literal in ES|QL LIKE.
"""
import re

LIT, ANY, ONE = "lit", "*", "?"


def lit(s):
    return [(LIT, s)]


def contains(s):
    return [(ANY,), (LIT, s), (ANY,)]


def startswith(s):
    return [(LIT, s), (ANY,)]


def endswith(s):
    return [(ANY,), (LIT, s)]


def parts_to_regex(parts):
    out = []
    for p in parts:
        if p[0] == LIT:
            out.append(re.escape(p[1]))
        elif p[0] == ANY:
            out.append(".*")
        else:
            out.append(".")
    return "".join(out)


def esql_like_parts(raw, strict):
    parts, buf, i = [], [], 0

    def flush():
        if buf:
            parts.append((LIT, "".join(buf)))
            buf.clear()

    while i < len(raw):
        c = raw[i]
        if c == "\\" and strict and i + 1 < len(raw):
            buf.append(raw[i + 1])
            i += 2
            continue
        if c == "*":
            flush(); parts.append((ANY,))
        elif c == "?":
            flush(); parts.append((ONE,))
        else:
            buf.append(c)
        i += 1
    flush()
    return parts


def pyre(pat, flags=0):
    """Compile a PCRE/RE2/Lucene-style pattern with Python re. Inline global flags that are not at the start (allowed by PCRE) are hoisted."""
    try:
        return re.compile(pat, flags)
    except re.error as ex:
        if "global flags" in str(ex):
            fl = "".join(sorted(set("".join(re.findall(r"\(\?([aiLmsux]+)\)", pat)))))
            return re.compile(("(?" + fl + ")" if fl else "") + re.sub(r"\(\?[aiLmsux]+\)", "", pat), flags)
        raise


class Table:
    """Events as a column store. Every predicate result is an int bitmask over event positions."""

    def __init__(self, rows, caseless_fields=()):
        self.n = len(rows)
        self.all = (1 << self.n) - 1
        self.rows = rows
        self.caseless = set(caseless_fields)
        self._cols = {}
        self._derived = {}
        self._cache = {}

    def register_derived(self, name, fn):
        """Derived columns (SPL rex/eval) are per query: drop anything cached under this name from an earlier rule."""
        self._derived[name] = fn  # fn(table) -> dict value->mask
        self._cols.pop(name, None)
        for k in [k for k in self._cache if k[0] == name or k == ("low", name)]:
            del self._cache[k]

    def col(self, field):
        """dict value -> mask of events holding it; absent/empty values are not stored. Caseless fields are lowercased."""
        if field in self._cols:
            return self._cols[field]
        if field in self._derived:
            c = self._derived[field](self)
        else:
            c = {}
            low = field in self.caseless
            for i, r in enumerate(self.rows):
                v = r.get(field)
                if v is None or v == "":
                    continue
                v = str(v)
                if low:
                    v = v.lower()
                c[v] = c.get(v, 0) | (1 << i)
        self._cols[field] = c
        return c

    def present(self, field):
        m = 0
        for mask in self.col(field).values():
            m |= mask
        return m

    def lcol(self, field):
        """Lowercased column (values merged), cached."""
        k = ("low", field)
        if k not in self._cache:
            out = {}
            for v, mask in self.col(field).items():
                lv = v.lower()
                out[lv] = out.get(lv, 0) | mask
            self._cache[k] = out
        return self._cache[k]

    def leaf(self, field, kind, arg, ci, mode, dialect):
        """Resolve the effective matcher for this mode first, so strict and intended share work whenever they agree."""
        strict = mode == "strict"
        if kind == "null":
            key = (field, "null", arg)
        elif kind == "regex":
            pat, anchored = arg
            if strict:
                key = (field, "regex", pat, ci is True, anchored)
            else:
                key = (field, "regex", pat, False, False)
        else:
            if kind == "esqllike":
                parts = esql_like_parts(arg, strict)
                ci_eff = (not strict) or ci is True
            else:
                parts = arg
                ci_eff = (not strict) or ci is True or ci == "norm"
            if field in self.caseless and strict and ci is False and dialect != "esql":
                ci_eff = True
            if parts == [(LIT, "")]:
                key = (field, "null", True)
            else:
                key = (field, "parts", repr(parts), ci_eff)
        r = self._cache.get(key)
        if r is None:
            r = self._compute(key, parts if key[1] == "parts" else None)
            self._cache[key] = r
        return r

    def _compute(self, key, parts):
        field, kind = key[0], key[1]
        if kind == "null":
            pres = self.present(field)
            return (self.all & ~pres) if key[2] else pres
        if kind == "regex":
            _, _, pat, ic, anchored = key
            rx = pyre(pat, re.IGNORECASE if ic else 0)
            f = rx.fullmatch if anchored else rx.search
            m = 0
            for v, mask in self.col(field).items():
                if f(v):
                    m |= mask
            return m
        ci_eff = key[3]
        col = self.lcol(field) if ci_eff else self.col(field)
        shape = [p[0] for p in parts]
        lits = [p[1] for p in parts if p[0] == LIT]
        t = (lits[0].lower() if ci_eff else lits[0]) if lits else ""
        if shape == [LIT]:
            test = lambda v: v == t
        elif shape == [ANY, LIT, ANY]:
            test = lambda v: t in v
        elif shape == [LIT, ANY]:
            test = lambda v: v.startswith(t)
        elif shape == [ANY, LIT]:
            test = lambda v: v.endswith(t)
        elif shape == [ANY]:
            return self.present(field)
        else:
            rx = re.compile(parts_to_regex(parts), re.DOTALL | (re.IGNORECASE if ci_eff else 0))
            test = lambda v: rx.fullmatch(v) is not None
        m = 0
        for v, mask in col.items():
            if test(v):
                m |= mask
        return m


def evaluate(node, table, mode, dialect):
    t = node[0]
    if t == "leaf":
        return table.leaf(node[1], node[2], node[3], node[4], mode, dialect)
    if t == "and":
        m = table.all
        for c in node[1]:
            m &= evaluate(c, table, mode, dialect)
            if not m:
                break
        return m
    if t == "or":
        m = 0
        for c in node[1]:
            m |= evaluate(c, table, mode, dialect)
            if m == table.all:
                break
        return m
    if t == "not":
        return table.all & ~evaluate(node[1], table, mode, dialect)
    if t == "true":
        return table.all
    if t == "false":
        return 0
    raise ValueError(f"bad node {t}")


def mask_ids(mask, ids):
    out, i = [], 0
    while mask:
        low = mask & -mask
        i = low.bit_length() - 1
        out.append(ids[i])
        mask ^= low
    return out


def fields_of(node, acc=None):
    acc = set() if acc is None else acc
    if node[0] == "leaf":
        acc.add(node[1])
    elif node[0] in ("and", "or"):
        for c in node[1]:
            fields_of(c, acc)
    elif node[0] == "not":
        fields_of(node[1], acc)
    return acc


def mutate_ast(node):
    """Negative control: prefix every literal (and regex) so each positive condition must stop matching."""
    t = node[0]
    if t == "leaf":
        _, f, kind, arg, ci = node
        if kind == "parts":
            return ("leaf", f, kind, [(p[0], "QQ" + p[1]) if p[0] == LIT else p for p in arg], ci)
        if kind == "esqllike":
            return ("leaf", f, kind, "QQ" + arg, ci)
        if kind == "regex":
            return ("leaf", f, kind, ("QQ" + arg[0], arg[1]), ci)
        return node
    if t in ("and", "or"):
        return (t, [mutate_ast(c) for c in node[1]])
    if t == "not":
        return ("not", mutate_ast(node[1]))
    return node
