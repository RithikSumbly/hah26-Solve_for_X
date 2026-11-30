"""Parsers for the query subset that pySigma emits, one per language. Anything outside the subset raises Unsupported
(reported as "not checked", never guessed)."""
import re

from .qast import ANY, LIT, ONE, contains, endswith, lit, startswith


class Unsupported(Exception):
    pass


def tokenize(text, spec):
    pos, out = 0, []
    rx = re.compile("|".join(f"(?P<{k}>{v})" for k, v in spec))
    while pos < len(text):
        m = rx.match(text, pos)
        if not m:
            raise Unsupported(f"cannot tokenize at {text[pos:pos+30]!r}")
        pos = m.end()
        if m.lastgroup == "ws":
            continue
        out.append((m.lastgroup, m.group()))
    out.append(("eof", ""))
    return out


class P:
    def __init__(self, toks):
        self.t, self.i = toks, 0

    @property
    def cur(self):
        return self.t[self.i]

    def peek(self, k=1):
        return self.t[min(self.i + k, len(self.t) - 1)]

    def next(self):
        tok = self.t[self.i]
        self.i += 1
        return tok

    def accept(self, kind, val=None):
        k, v = self.cur
        if k == kind and (val is None or v.lower() == val.lower()):
            self.i += 1
            return v
        return None

    def expect(self, kind, val=None):
        v = self.accept(kind, val)
        if v is None:
            raise Unsupported(f"expected {val or kind}, got {self.cur[1]!r}")
        return v

    def kw(self, word):
        k, v = self.cur
        return k in ("id", "word") and v.lower() == word


def unescape(raw, extra=None):
    """Remove surrounding quotes and resolve the escapes the three products share: backslash-backslash and backslash-quote."""
    s, out, i = raw[1:-1], [], 0
    while i < len(s):
        c = s[i]
        if c == "\\" and i + 1 < len(s):
            n = s[i + 1]
            if n in '\\"':
                out.append(n); i += 2; continue
            if extra and n in extra:
                out.append(extra[n]); i += 2; continue
            out.append(c); i += 1; continue
        out.append(c); i += 1
    return "".join(out)


def conj(xs):
    return xs[0] if len(xs) == 1 else ("and", xs)


def disj(xs):
    return xs[0] if len(xs) == 1 else ("or", xs)


# --------------------------------------------------------------------------------------------- SPL
SPL_SPEC = [("ws", r"\s+"), ("str", r'"(?:[^"\\]|\\.)*"'), ("pipe", r"\|"), ("lp", r"\("), ("rp", r"\)"), ("comma", r","),
            ("op", r"!=|<=|>=|=|<|>"), ("word", r'[^\s()|,=!<>"]+')]


def spl_glob(raw):
    """Splunk string value to glob parts: * is a wildcard, backslash-star a literal star, backslash-backslash a backslash."""
    parts, buf, i = [], [], 0
    while i < len(raw):
        c = raw[i]
        if c == "\\" and i + 1 < len(raw) and raw[i + 1] in '\\*"':
            buf.append(raw[i + 1]); i += 2; continue
        if c == "*":
            if buf:
                parts.append((LIT, "".join(buf))); buf = []
            parts.append((ANY,))
        else:
            buf.append(c)
        i += 1
    if buf:
        parts.append((LIT, "".join(buf)))
    return parts


def parse_spl(text):
    """Returns (ast, derived) where derived is a list of (name, spec) for rex/eval stages."""
    p = P(tokenize(text, SPL_SPEC))
    derived = []

    def value():
        k, v = p.next()
        if k == "str":
            return spl_glob(raw_str(v)), raw_str(v)
        if k == "word":
            return spl_glob(v), v
        raise Unsupported(f"bad SPL value {v!r}")

    def raw_str(v):  # keep backslash pairs for spl_glob to resolve, only strip quotes
        return v[1:-1]

    def atom():
        if p.accept("lp"):
            e = expr()
            p.expect("rp")
            return e
        k, v = p.next()
        if k == "word" and v == "OR":
            raise Unsupported("SPL dangling OR at the start of a search stage: pySigma-backend-splunk output that Splunk would reject or read as a keyword (not evaluated)")
        if k != "word":
            raise Unsupported(f"unexpected SPL token {v!r}")
        if p.cur[0] == "op":
            op = p.next()[1]
            parts, raw = value()
            if op in ("<", ">", "<=", ">="):
                raise Unsupported("SPL numeric comparison")
            if parts == [(ANY,)]:
                leaf = ("leaf", v, "null", False, True)
            else:
                leaf = ("leaf", v, "parts", parts, True)
            return leaf if op == "=" else ("not", leaf)
        if p.kw("in"):
            p.next(); p.expect("lp")
            items = []
            while True:
                parts, _ = value()
                items.append(("leaf", v, "parts", parts, True))
                if not p.accept("comma"):
                    break
            p.expect("rp")
            return disj(items)
        raise Unsupported(f"bare SPL keyword search term {v!r}")

    def not_term():
        if p.kw("not"):
            p.next()
            return ("not", not_term())
        return atom()

    def or_term():
        xs = [not_term()]
        while p.kw("or"):
            p.next()
            xs.append(not_term())
        return disj(xs)

    def expr():
        xs = []
        while True:
            if p.cur[0] in ("eof", "rp", "pipe"):
                break
            if p.kw("and"):
                p.next(); continue
            xs.append(or_term())
        if not xs:
            raise Unsupported("empty SPL expression")
        return conj(xs)  # Splunk: NOT, then OR, then (implicit) AND

    root = expr()
    stages = [root]
    while p.accept("pipe"):
        name = p.expect("word").lower()
        if name == "regex":
            f = p.expect("word"); op = p.expect("op"); s = p.expect("str")
            leaf = ("leaf", f, "regex", (unescape(s), False), False)
            stages.append(leaf if op == "=" else ("not", leaf))
        elif name == "rex":
            p.expect("word", "field"); p.expect("op", "="); f = p.expect("word"); s = unescape(p.expect("str"))
            m = re.match(r"\(\?<(\w+)>", s)
            if not m:
                raise Unsupported("rex without a named capture")
            derived.append(("rex", m.group(1), f, re.sub(r"\(\?<(\w+)>", r"(?P<\1>", s)))
        elif name == "eval":
            nm = p.expect("word"); p.expect("op", "=")
            p.expect("word", "if"); p.expect("lp"); p.expect("word", "isnotnull"); p.expect("lp"); src = p.expect("word"); p.expect("rp")
            p.expect("comma"); t = p.expect("str"); p.expect("comma"); fs = p.expect("str"); p.expect("rp")
            if (t, fs) != ('"true"', '"false"'):
                raise Unsupported("unrecognised SPL eval")
            derived.append(("flag", nm, src, None))
        elif name == "search":
            stages.append(expr())
        else:
            raise Unsupported(f"SPL stage '{name}'")
    if p.cur[0] != "eof":
        raise Unsupported(f"trailing SPL tokens at {p.cur[1]!r}")
    return conj(stages), derived


# --------------------------------------------------------------------------------------------- KQL
KQL_SPEC = [("ws", r"\s+"), ("str", r'"(?:[^"\\]|\\.)*"'), ("lp", r"\("), ("rp", r"\)"), ("comma", r","), ("pipe", r"\|"),
            ("op", r"==|!=|=~|!~|<=|>=|<|>"), ("id", r"[A-Za-z_][A-Za-z_0-9]*~?"), ("num", r"-?\d+(?:\.\d+)?")]


def parse_kql(text):
    p = P(tokenize(text, KQL_SPEC))
    p.expect("id")  # table
    p.expect("pipe")
    if not p.kw("where"):
        raise Unsupported("KQL stage other than where")
    p.next()

    def sval():
        k, v = p.next()
        if k == "str":
            return unescape(v, {"n": "\n", "t": "\t", "r": "\r"})
        if k == "num":
            return v
        raise Unsupported(f"bad KQL literal {v!r}")

    def atom():
        if p.accept("lp"):
            e = expr(); p.expect("rp"); return e
        if p.kw("not"):
            p.next(); p.expect("lp"); e = expr(); p.expect("rp"); return ("not", e)
        if p.cur[0] == "id" and p.cur[1] in ("isnull", "isnotnull", "isempty", "isnotempty") and p.peek()[0] == "lp":
            fn = p.next()[1]; p.expect("lp"); f = p.expect("id"); p.expect("rp")
            return ("leaf", f, "null", fn in ("isnull", "isempty"), True)
        f = p.expect("id")
        k, v = p.cur
        if k == "op":
            p.next(); val = sval()
            if v == "==":
                return ("leaf", f, "parts", lit(val), False)
            if v == "=~":
                return ("leaf", f, "parts", lit(val), True)
            if v == "!=":
                return ("not", ("leaf", f, "parts", lit(val), False))
            if v == "!~":
                return ("not", ("leaf", f, "parts", lit(val), True))
            raise Unsupported(f"KQL operator {v}")
        if k == "id":
            w = v.lower(); p.next()
            neg = False
            if w.startswith("!"):
                neg = True
            if w in ("contains", "startswith", "endswith", "has"):
                val = sval()
                mk = {"contains": contains, "has": contains, "startswith": startswith, "endswith": endswith}[w]
                if w == "has":
                    raise Unsupported("KQL has (term match) is not emulated")
                return ("leaf", f, "parts", mk(val), True)
            if w in ("contains_cs", "startswith_cs", "endswith_cs"):
                val = sval()
                mk = {"contains_cs": contains, "startswith_cs": startswith, "endswith_cs": endswith}[w]
                return ("leaf", f, "parts", mk(val), False)
            if w == "matches":
                p.expect("id", "regex"); val = sval()
                return ("leaf", f, "regex", (val, False), False)
            if w in ("in", "in~"):
                p.expect("lp")
                xs = []
                while True:
                    xs.append(("leaf", f, "parts", lit(sval()), w == "in~"))
                    if not p.accept("comma"):
                        break
                p.expect("rp")
                return disj(xs)
        raise Unsupported(f"KQL construct near {p.cur[1]!r}")

    def and_():
        xs = [atom()]
        while p.kw("and"):
            p.next(); xs.append(atom())
        return conj(xs)

    def expr():
        xs = [and_()]
        while p.kw("or"):
            p.next(); xs.append(and_())
        return disj(xs)

    e = expr()
    if p.cur[0] != "eof":
        raise Unsupported(f"trailing KQL tokens at {p.cur[1]!r}")
    return e


# --------------------------------------------------------------------------------------------- ES|QL
ESQL_SPEC = [("ws", r"\s+"), ("str", r'"(?:[^"\\]|\\.)*"'), ("lp", r"\("), ("rp", r"\)"), ("comma", r","), ("pipe", r"\|"),
             ("op", r"==|!=|<=|>=|<|>"), ("id", r"[A-Za-z_@][A-Za-z_0-9.@*]*"), ("num", r"-?\d+(?:\.\d+)?"), ("star", r"\*")]
ESQL_ESC = {"n": "\n", "t": "\t", "r": "\r"}


def esql_string(raw, product="ES|QL"):
    """ES|QL and EQL string literal: documented escapes only; anything else is reported, not guessed."""
    s, out, i = raw[1:-1], [], 0
    while i < len(s):
        c = s[i]
        if c == "\\":
            if i + 1 >= len(s):
                raise Unsupported("dangling backslash in ES|QL string")
            n = s[i + 1]
            if n in '\\"':
                out.append(n)
            elif n in ESQL_ESC:
                out.append(ESQL_ESC[n])
            else:
                raise Unsupported(f"{product} string literal has escape backslash+{n!r}, outside the documented escape set (backslash, quote, n, r, t): the backend output may be rejected by the product")
            i += 2
            continue
        out.append(c); i += 1
    return "".join(out)


def parse_esql(text):
    p = P(tokenize(text, ESQL_SPEC))
    p.expect("id", "from")
    while p.cur[0] != "pipe":  # from * metadata _id, _index, _version
        if p.cur[0] == "eof":
            raise Unsupported("ES|QL without where")
        p.next()
    p.expect("pipe")
    if not p.kw("where"):
        raise Unsupported("ES|QL stage other than where")
    p.next()

    def sval():
        k, v = p.next()
        if k == "str":
            return esql_string(v)
        if k == "num":
            return v
        if k == "id":
            raise Unsupported(f"field-to-field comparison ({v}) is not emulated")
        raise Unsupported(f"bad ES|QL literal {v!r}")

    def atom():
        if p.accept("lp"):
            e = expr(); p.expect("rp"); return e
        if p.kw("not"):
            p.next(); return ("not", atom())
        k, v = p.cur
        if k == "id" and v.lower() in ("ends_with", "starts_with") and p.peek()[0] == "lp":
            p.next(); p.expect("lp"); f = p.expect("id"); p.expect("comma"); val = sval(); p.expect("rp")
            mk = endswith if v.lower() == "ends_with" else startswith
            return ("leaf", f, "parts", mk(val), False)
        f = p.expect("id")
        k, v = p.cur
        if k == "op":
            p.next()
            if p.kw("null"):
                p.next()
                return ("leaf", f, "null", v == "==", True)
            val = sval()
            leaf = ("leaf", f, "parts", lit(val), False)
            if v == "==":
                return leaf
            if v == "!=":
                return ("not", leaf)
            raise Unsupported(f"ES|QL operator {v}")
        if k == "id":
            w = v.lower(); p.next()
            neg = False
            if w == "is":
                n = p.kw("not")
                if n:
                    p.next()
                p.expect("id", "null")
                return ("leaf", f, "null", not n, True)
            if w == "not":
                neg = True; w = p.expect("id").lower()
            if w == "like":
                node = ("leaf", f, "esqllike", sval(), False)
            elif w == "rlike":
                node = ("leaf", f, "regex", (sval(), True), False)
            elif w == "in":
                p.expect("lp"); xs = []
                while True:
                    xs.append(("leaf", f, "parts", lit(sval()), False))
                    if not p.accept("comma"):
                        break
                p.expect("rp"); node = disj(xs)
            else:
                raise Unsupported(f"ES|QL construct {w}")
            return ("not", node) if neg else node
        raise Unsupported(f"ES|QL construct near {p.cur[1]!r}")

    def and_():
        xs = [atom()]
        while p.kw("and"):
            p.next(); xs.append(atom())
        return conj(xs)

    def expr():
        xs = [and_()]
        while p.kw("or"):
            p.next(); xs.append(and_())
        return disj(xs)

    e = expr()
    if p.cur[0] != "eof":
        raise Unsupported(f"trailing ES|QL tokens at {p.cur[1]!r}")
    return e


# --------------------------------------------------------------------------------------------- EQL
EQL_SPEC = [("ws", r"\s+"), ("rstr", r'\?"[^"]*"'), ("str", r'"(?:[^"\\]|\\.)*"'), ("lp", r"\("), ("rp", r"\)"), ("comma", r","),
            ("op", r"==|!=|<=|>=|<|>|:"), ("id", r"\??[A-Za-z_@][A-Za-z_0-9.@*]*~?"), ("num", r"-?\d+(?:\.\d+)?")]


def eql_glob(s):
    parts, buf = [], []
    for c in s:
        if c in "*?":
            if buf:
                parts.append((LIT, "".join(buf))); buf = []
            parts.append((ANY,) if c == "*" else (ONE,))
        else:
            buf.append(c)
    if buf:
        parts.append((LIT, "".join(buf)))
    return parts


def parse_eql(text):
    p = P(tokenize(text, EQL_SPEC))
    p.expect("id", "any"); p.expect("id", "where")

    def sval():
        k, v = p.next()
        if k == "str":
            return esql_string(v, "EQL")
        if k == "rstr":
            return v[2:-1]
        if k == "num":
            return v
        raise Unsupported(f"bad EQL literal {v!r}")

    def values():
        if p.accept("lp"):
            xs = []
            while True:
                xs.append(sval())
                if not p.accept("comma"):
                    break
            p.expect("rp")
            return xs
        return [sval()]

    def atom():
        if p.accept("lp"):
            e = expr(); p.expect("rp"); return e
        if p.kw("not"):
            p.next(); return ("not", atom())
        f = p.expect("id").lstrip("?")
        k, v = p.cur
        if k == "op":
            p.next()
            if p.kw("null"):
                p.next()
                return ("leaf", f, "null", v == "==", True)
            vals = values()
            if v == ":":
                return disj([("leaf", f, "parts", eql_glob(x), True) for x in vals])
            node = disj([("leaf", f, "parts", lit(x), False) for x in vals])
            if v == "==":
                return node
            if v == "!=":
                return ("not", node)
            raise Unsupported(f"EQL operator {v}")
        if k == "id":
            w = v.lower(); p.next()
            if w in ("like", "like~"):
                vals = values()
                return disj([("leaf", f, "parts", eql_glob(x), w.endswith("~")) for x in vals])
            if w in ("regex", "regex~"):
                vals = values()
                return disj([("leaf", f, "regex", (x, True), w.endswith("~")) for x in vals])
            if w in ("in", "in~"):
                vals = values()
                return disj([("leaf", f, "parts", lit(x), w.endswith("~")) for x in vals])
        raise Unsupported(f"EQL construct near {p.cur[1]!r}")

    def and_():
        xs = [atom()]
        while p.kw("and"):
            p.next(); xs.append(atom())
        return conj(xs)

    def expr():
        xs = [and_()]
        while p.kw("or"):
            p.next(); xs.append(and_())
        return disj(xs)

    e = expr()
    if p.cur[0] != "eof":
        raise Unsupported(f"trailing EQL tokens at {p.cur[1]!r}")
    return e


# --------------------------------------------------------------------------------------------- Lucene
def parse_lucene(text):
    s, n = text, len(text)
    pos = [0]

    def ws():
        while pos[0] < n and s[pos[0]] in " \t\r\n":
            pos[0] += 1

    def word_at(w):
        ws()
        e = pos[0] + len(w)
        if s[pos[0]:e] == w and (e >= n or s[e] in " \t\r\n("):
            return True
        return False

    def eat(w):
        if word_at(w):
            pos[0] += len(w)
            return True
        return False

    def term():
        """A Lucene term with backslash escapes; * and ? are wildcards. Returns glob parts."""
        parts, buf = [], []
        while pos[0] < n:
            c = s[pos[0]]
            if c == "\\" and pos[0] + 1 < n:
                buf.append(s[pos[0] + 1]); pos[0] += 2; continue
            if c in " \t\r\n()":
                break
            if c in "*?":
                if buf:
                    parts.append((LIT, "".join(buf))); buf = []
                parts.append((ANY,) if c == "*" else (ONE,)); pos[0] += 1; continue
            buf.append(c); pos[0] += 1
        if buf:
            parts.append((LIT, "".join(buf)))
        if not parts:
            raise Unsupported("empty Lucene term")
        return parts

    def quoted():
        pos[0] += 1
        buf = []
        while pos[0] < n and s[pos[0]] != '"':
            if s[pos[0]] == "\\" and pos[0] + 1 < n:
                buf.append(s[pos[0] + 1]); pos[0] += 2; continue
            buf.append(s[pos[0]]); pos[0] += 1
        pos[0] += 1
        return [(LIT, "".join(buf))] if buf else [(LIT, "")]

    def regex():
        pos[0] += 1
        buf = []
        while pos[0] < n and s[pos[0]] != "/":
            if s[pos[0]] == "\\" and pos[0] + 1 < n:
                nx = s[pos[0] + 1]
                buf.append("/" if nx == "/" else "\\" + nx); pos[0] += 2; continue
            buf.append(s[pos[0]]); pos[0] += 1
        pos[0] += 1
        return "".join(buf)

    def fieldname():
        m = re.compile(r"[A-Za-z_@][A-Za-z_0-9.@]*").match(s, pos[0])
        if not m:
            raise Unsupported(f"Lucene syntax near {s[pos[0]:pos[0]+25]!r}")
        pos[0] = m.end()
        return m.group()

    def value_for(f):
        ws()
        c = s[pos[0]] if pos[0] < n else ""
        if c == "(":
            pos[0] += 1
            e = group(f)
            ws()
            if s[pos[0]:pos[0] + 1] != ")":
                raise Unsupported("unbalanced Lucene value group")
            pos[0] += 1
            return e
        if c == "/":
            return ("leaf", f, "regex", (regex(), True), False)
        if c == '"':
            return ("leaf", f, "parts", quoted(), "norm")
        return ("leaf", f, "parts", term(), "norm")

    def group(f):  # field:(a OR b ...) values
        xs = [gand(f)]
        while eat("OR"):
            xs.append(gand(f))
        return disj(xs)

    def gand(f):
        xs = [gnot(f)]
        while eat("AND"):
            xs.append(gnot(f))
        return conj(xs)

    def gnot(f):
        if eat("NOT"):
            return ("not", gnot(f))
        ws()
        if s[pos[0]:pos[0] + 1] == "(":
            pos[0] += 1; e = group(f); ws(); pos[0] += 1; return e
        return value_for(f)

    def atom():
        ws()
        if s[pos[0]:pos[0] + 1] == "(":
            pos[0] += 1; e = expr(); ws()
            if s[pos[0]:pos[0] + 1] != ")":
                raise Unsupported("unbalanced Lucene parentheses")
            pos[0] += 1; return e
        if eat("NOT"):
            return ("not", atom())
        if s.startswith("_exists_:", pos[0]):
            pos[0] += 9
            return ("leaf", fieldname(), "null", False, True)
        f = fieldname()
        if s[pos[0]:pos[0] + 1] != ":":
            raise Unsupported("Lucene term without field")
        pos[0] += 1
        return value_for(f)

    def and_():
        xs = [atom()]
        while eat("AND"):
            xs.append(atom())
        return conj(xs)

    def expr():
        xs = [and_()]
        while eat("OR"):
            xs.append(and_())
        return disj(xs)

    e = expr()
    ws()
    if pos[0] != n:
        raise Unsupported(f"trailing Lucene text {s[pos[0]:pos[0]+25]!r}")
    return e
