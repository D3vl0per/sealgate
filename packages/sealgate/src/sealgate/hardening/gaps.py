# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
# ruff: noqa: PLR0911, PLR0912, PLR0915, PLR2004
"""Gap accounting, collected INSIDE the sandboxed worker.

A PDF reader finds objects through the cross-reference and never looks at the bytes between
them. Comments, stray tokens, junk and objects that no xref section points at are invisible to
every reader, so they can carry hidden data. The walker accounts positively: it accepts only
what a strict reader consumes on the chain (startxref, then /Prev and /XRefStm of each
section), namely

  the header line;
  the objects the chain places at top level (an in-use row's offset must land on a header
  with the row's object number);
  each chain xref table, the trailer right after it, one "startxref N" right after each
  chain section (N a section offset, each once; 0 once, for a linearized first page) and one
  %%EOF right after that;
  inside an object stream, the header pairs of the members the chain places there and their
  regions.

Everything else is counted:

  commentBytes     comment bytes, except the "%PDF-x.y" header and the accepted %%EOF markers
  strayBytes       any other byte that is not part of an accepted structure: objects, tables,
                   trailers and startxref lines off the chain, zero-count xref subsections,
                   in-use rows that place nothing (20 bytes each), bytes past a stream's
                   /Length, object stream pairs that no chain row names (with every byte of
                   their region) or that point past the stream
  whitespaceBytes  whitespace beyond the first two bytes of each run, plus every whitespace
                   byte inside a hex string (it carries no value there)
  whitespaceKinds  whitespace bytes seen, by byte value (hex): the profile learns which
                   values the producer writes
  trailerBytes     the largest chain trailer or xref stream dictionary (readers see it, but
                   keys nobody uses carry data)
  freeEntries      the most free rows (f, type 0) in one section of the chain

Stream bodies are skipped by their /Length. Bytes after the last %%EOF are the tail, which
intake and TAIL_MISMATCH cover. The result holds counts only.

The scan runs against a CPU budget (`Budget`). Past it `BudgetExceeded` is raised and the
caller records the gap facts as not collected, which is a finding of its own. Every pattern
is linear: numbers are matched atomically and numbers converted with int() have at most 20
digits.
"""

import hashlib
import re
import time
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

WS = b" \t\r\n\x0c\x00"
_W = rb"[ \t\r\n\x0c\x00]"
_R = rb"[^ \t\r\n\x0c\x00()<>\[\]{}/%]"  # a regular character
# each token carries the whitespace before it, so a whitespace run costs no match of its own
_TOKEN = re.compile(
    rb"(?P<ws>" + _W + rb"*)(?:"
    rb"(?P<comment>%[^\r\n]*)"
    rb"|(?P<dopen><<)|(?P<dclose>>>)"
    rb"|(?P<hex><[0-9A-Fa-f \t\r\n\x0c\x00]*>)"
    rb"|(?P<lit>\()"
    rb"|(?P<aopen>\[)|(?P<aclose>\])"
    rb"|(?P<name>/" + _R + rb"*)"
    # atomic: a long digit run followed by a letter fails in one step instead of giving the
    # digits back one by one (quadratic on 16k digits)
    rb"|(?P<num>[+-]?(?>\d+(?:\.\d*)?|\.\d+)(?!" + _R + rb"))"
    rb"|(?P<kw>" + _R + rb"+)"
    rb"|(?P<other>.)"
    rb")?",
    re.S,
)
_HEX_WS = re.compile(_W + rb"+")
# inside a dictionary or array most tokens need no handling: a run of names, numbers, value
# keywords, plain literal strings and brackets is taken in one match; only its brackets are
# looked at one by one
_BULK = re.compile(  # each item atomic and the run possessive: no backtracking at all
    rb"(?>" + _W + rb"*(?:<<|>>|\[|\]|/" + _R + rb"*"
    rb"|\([^()\\ \t\r\n\x0c\x00<>\[\]]*\)"  # a literal string with no whitespace, bracket or escape
    rb"|(?>[+-]?(?:\d+(?:\.\d*)?|\.\d+)|R|true|false|null)(?!" + _R + rb")))++"
)
_BRACKET = re.compile(rb"<<|>>|\[|\]")
# the tokens of a bulk run with the whitespace before each (separator spellings)
_SEP_TOK = re.compile(
    rb"(" + _W + rb"*)(<<|>>|\[|\]|/" + _R + rb"*|\([^()\\ \t\r\n\x0c\x00<>\[\]]*\)"
    rb"|(?>[+-]?(?:\d+(?:\.\d*)?|\.\d+))(?!" + _R + rb")|" + _R + rb"+)"
)
MAX_SEP_CONTEXTS = 256  # token-pair contexts kept per scan; more share one context
MAX_SEP_SPELLINGS = 8  # whitespace spellings kept per context; more count by bytes ("*")


def token_class(tok: bytes) -> str:
    """The class of a token for separator contexts: brackets as themselves, n (name), # (number),
    s (string), R, v (true, false, null), % (comment), the top-level keywords by name, k (any
    other word, a content operator for example)."""
    c = tok[:1]
    if tok in (b"<<", b">>", b"[", b"]"):
        return tok[:1].decode()
    if c in {b"<", b"("}:
        return "s"
    if c == b"/":
        return "n"
    if c == b"%":
        return "%"
    if c in b"0123456789+-.":
        return "#"
    if tok == b"R":
        return "R"
    if tok in (b"true", b"false", b"null"):
        return "v"
    if tok in TOP_KEYWORDS:
        return tok.decode()
    return "k"


class Separators:
    """Whitespace spellings between tokens, by context (the classes of the token before and
    after): a producer writes one spelling per context, so another one is room for data."""

    def __init__(self, operators: bool = False) -> None:
        self.prev = "^"
        self.seps: dict[str, Counter[bytes]] = {}
        self.since = 0  # tokens since the last line end: where a producer wraps long arrays
        self.operators = operators  # content: an operator is its own class
        self.line = 0  # offset where the current line starts
        self.cols: dict[str, dict[bytes, list[int]]] = {}  # column range of each spelling
        self.extra = 0  # separator bytes beyond one per run

    def add(self, cls: str, run: bytes, tok: bytes = b"", at: int = -1) -> None:
        if self.operators and cls == "k" and len(tok) <= 3:
            cls = tok.decode("latin-1")
        self.extra += max(0, len(run) - 1)
        ctx = self.prev + "|" + cls
        if cls == "#" and self.prev == "#":
            ctx += "@" + str(min(self.since, 32))
        self.since = 0 if (b"\n" in run or b"\r" in run) else self.since + 1
        self.prev = cls
        if ctx not in self.seps and len(self.seps) >= MAX_SEP_CONTEXTS:
            ctx = "*|*"
        c = self.seps.setdefault(ctx, Counter())
        if run in c or len(c) < MAX_SEP_SPELLINGS:
            c[run] += 1
            if at >= 0:  # the column where the separator starts: a producer wraps by width
                col = at - self.line
                rng = self.cols.setdefault(ctx, {}).setdefault(run, [col, col])
                rng[0], rng[1] = min(rng[0], col), max(rng[1], col)
        else:
            c[b"*"] += max(1, len(run))
        if at >= 0:
            nl = max(run.rfind(b"\n"), run.rfind(b"\r"))
            if nl >= 0:
                self.line = at + nl + 1

    def result(self) -> dict[str, dict[str, int]]:
        return {
            ctx: {r.hex() if r != b"*" else "*": n for r, n in c.items()}
            for ctx, c in sorted(self.seps.items())
        }

    def columns(self) -> dict[str, dict[str, list[int]]]:
        return {ctx: {r.hex(): v for r, v in c.items()} for ctx, c in sorted(self.cols.items())}


def merge_separators(a: dict, b: dict) -> dict:
    out = {k: dict(v) for k, v in a.items()}
    for ctx, c in b.items():
        t = out.setdefault(ctx, {})
        for r, n in c.items():
            t[r] = t.get(r, 0) + n
    return out


def merge_columns(a: dict, b: dict) -> dict:
    out = {k: {r: list(v) for r, v in c.items()} for k, c in a.items()}
    for ctx, c in b.items():
        t = out.setdefault(ctx, {})
        for r, (lo, hi) in c.items():
            cur = t.setdefault(r, [lo, hi])
            cur[0], cur[1] = min(cur[0], lo), max(cur[1], hi)
    return out


def separator_misfit(seps: dict, cols: dict, learned: dict) -> int:
    """Bytes of whitespace spellings the learned contexts do not have (an empty spelling that
    should have been a separator, or the reverse, counts one byte), plus one per spelling
    written at a column outside the learned range (a line wrapped early or late).
    `learned`: {ctx: {spelling: [lowest column, highest column]}}."""
    bad = 0
    for ctx, c in seps.items():
        ok = learned.get(ctx, {})
        for r, n in c.items():
            if r == "*":
                bad += n
            elif r not in ok:
                bad += max(1, len(r) // 2) * n
            elif len(ok) > 1 and not ctx.startswith("stream|"):
                # where the producer both wraps and does not, the column decides: a line end
                # well before the learned wrap column, or none well past it, is a choice
                lo, hi = (cols.get(ctx) or {}).get(r, ok[r])
                if _is_eol(r):
                    bad += 1 if lo < ok[r][0] - COLUMN_SLACK else 0
                elif hi > ok[r][1] + COLUMN_SLACK:
                    bad += 1
    return bad


COLUMN_SLACK = 8  # columns a wrap may move with the width of the values before it


def _is_eol(spelling_hex: str) -> bool:
    b = bytes.fromhex(spelling_hex)
    return b"\n" in b or b"\r" in b


_WS_LONG = re.compile(_W + rb"{3,}")
_WS_BYTES = tuple(bytes([b]) for b in WS)
_LIT_STOP = re.compile(rb"[\\()]")
# spelling: bytes a canonical writer would not need (see `spelling_excess`)
_SPELL = re.compile(rb"\([^()]*\)|/(" + _R + rb"*)|[+-]?(?>\d+(?:\.\d*)?|\.\d+)")
_NAME_ESC = re.compile(rb"#([0-9A-Fa-f]{2})")
_OCTAL = re.compile(rb"[0-7]{1,3}")
_DELIMS = b"()<>[]{}/%#"
_HEADER = re.compile(rb"%PDF-\d\.\d")
_EOF_LINE = re.compile(rb"%%EOF")
# numbers read with int() are at most 20 digits: Python refuses to convert more than 4300
_LENGTH = re.compile(
    rb"/Length(?!" + _R + rb")" + _W + rb"*(\d{1,20})(?![0-9])(?:" + _W + rb"+(\d{1,10})" + _W + rb"+R)?"
)
_ENDSTREAM = re.compile(_W + rb"*endstream")
_OBJ_AT = re.compile(_W + rb"*(\d{1,20})" + _W + rb"+(\d{1,10})" + _W + rb"+obj(?!" + _R + rb")")
_XREF_AT = re.compile(_W + rb"*xref(?!" + _R + rb")")
_TRAILER = re.compile(_W + rb"*trailer" + _W + rb"*<<")
# xref table syntax (ISO 32000-1, 7.5.4): "xref" EOL, then subsections of "start count" EOL
# and exactly `count` entries of 20 bytes each
_XREF_EOL = re.compile(rb"\r\n|\r|\n| \r\n| \n| \r")
_XREF_SUB = re.compile(rb"(\d{1,10}) (\d{1,10})(?:\r\n|\r|\n| \r\n| \n| \r)")
# 20-byte entries; also the 19-byte "n\n" / "n\r" form some writers use (qpdf accepts it): the
# end of line is a fixed byte either way, so the variant carries no data
_XREF_ENTRY = re.compile(rb"(\d{10}) (\d{5}) ([nf])(?: \r| \n|\r\n|\r|\n)")
VALUE_KEYWORDS = {b"R", b"true", b"false", b"null"}
TOP_KEYWORDS = {b"xref", b"trailer", b"startxref", b"endobj", b"stream", b"obj"}
MAX_DEPTH = 256  # deeper nesting counts as stray bytes
MAX_SECTIONS = 1000  # xref sections followed in one chain
CHECK_EVERY = 2048  # tokens between two looks at the CPU clock
LengthOf = Callable[[int, int], int | None]
Token = tuple[str, int, int]


class BudgetExceeded(Exception):
    """The gap scan used up its CPU time."""


class Budget:
    """A deadline in process CPU seconds, shared by every scan of one document."""

    def __init__(self, cpu_s: float) -> None:
        self.deadline = time.process_time() + cpu_s

    def check(self) -> None:
        if time.process_time() > self.deadline:
            raise BudgetExceeded


UNLIMITED = Budget(float("inf"))


def number_excess(tok: bytes) -> int:
    """Bytes of a number beyond its canonical spelling: a plus sign, leading zeros of the
    integer part (one zero before a point stays), trailing zeros of the fraction and a point
    with no fraction."""
    s = tok[1:] if tok[:1] in b"+-" else tok
    extra = 1 if tok[:1] == b"+" else 0
    whole, _, frac = s.partition(b".")
    canon = len(whole.lstrip(b"0") or (b"0" if not frac.rstrip(b"0") or whole else b""))
    frac = frac.rstrip(b"0")
    canon += 1 + len(frac) if frac else 0
    return len(s) - max(1, canon) + extra


def name_excess(tok: bytes) -> int:
    """Bytes of #xx escapes in a name that stand for a regular printable character (the
    character itself would do)."""
    n = 0
    for m in _NAME_ESC.finditer(tok):
        v = int(m.group(1), 16)
        if 33 <= v < 127 and bytes([v]) not in _DELIMS:
            n += 2
    return n


class _Lexer:
    """Significant tokens of a byte range; whitespace and comments are counted, not returned."""

    def __init__(self, data: bytes, start: int, end: int, line_start_eof: bool, budget: Budget) -> None:
        self.d = data
        self.pos = start
        self.end = end
        self.eof_markers = line_start_eof
        self.budget = budget
        self.ticks = 0
        self.buf: list[Token] = []
        self.comment = 0
        self.stray = 0
        self.spelling = 0
        self.name_esc = 0  # #xx escapes in names that stand for a plain character
        self.hex_ws = 0  # whitespace inside hex strings
        self.comments = hashlib.sha256()  # comment contents in file order (not %%EOF markers)
        self.ws_excess = 0
        self.runs: Counter[bytes] = Counter()  # whitespace runs of up to 4 bytes, by content
        self.kinds: Counter[int] = Counter()  # whitespace bytes of longer runs, by value
        self.seps = Separators()

    def _ws(self, run: bytes) -> None:
        if len(run) <= 4:
            self.runs[run] += 1
        else:
            for b in set(run):
                self.kinds[b] += run.count(b)

    def _bulk(self, s: int, e: int) -> None:
        d = self.d
        self.ticks += 1
        if self.ticks % CHECK_EVERY == 0:
            self.budget.check()
        for b in _WS_BYTES:
            n = d.count(b, s, e)
            if n:
                self.kinds[b[0]] += n
        for m in _WS_LONG.finditer(d, s, e):
            self.ws_excess += m.end() - m.start() - 2
        for m in _SEP_TOK.finditer(d, s, e):
            self.seps.add(token_class(m.group(2)), m.group(1), m.group(2), m.start())
        for m in _SPELL.finditer(d, s, e):
            tok = m.group()
            if tok[:1] == b"/":
                x = name_excess(tok)
                self.spelling += x
                self.name_esc += x // 2
            elif tok[:1] != b"(":
                self.spelling += number_excess(tok)

    def _brackets(self, stack: list[str], s: int, e: int) -> int:
        """Nest the brackets of a bulk run; returns where the run ends (early, when the outer
        value closes)."""
        for b in _BRACKET.finditer(self.d, s, e):
            tok = b.group()
            if tok in (b"<<", b"["):
                if len(stack) >= MAX_DEPTH:
                    self.stray += len(tok)
                else:
                    stack.append("dopen" if tok == b"<<" else "aopen")
                continue
            if (tok == b">>") == (stack[-1] == "dopen"):
                stack.pop()
                if not stack:
                    return b.end()
            else:
                self.stray += len(tok)
        return e

    def _lex(self) -> Token | None:
        d = self.d
        while self.pos < self.end:
            self.ticks += 1
            if self.ticks % CHECK_EVERY == 0:
                self.budget.check()
            m = _TOKEN.match(d, self.pos, self.end)
            if m is None:  # cannot happen: the pattern matches the empty string
                self.stray += 1
                self.pos += 1
                continue
            kind, e = m.lastgroup, m.end()
            w = m.end("ws") - self.pos
            if w:
                self.ws_excess += w - 2 if w > 2 else 0
                self._ws(d[self.pos : self.pos + w])
            if kind is None or kind == "ws":
                self.pos = e
                continue
            s = m.start(kind)
            self.seps.add(
                token_class(d[s : min(e, s + 9)]) if kind != "other" else "k", d[s - w : s], d[s:e], s - w
            )
            if kind == "comment":
                self.pos = e
                at_line = s == 0 or d[s - 1 : s] in (b"\r", b"\n")
                if self.eof_markers and at_line and _EOF_LINE.match(d, s):
                    self.comment += e - s - 5
                    self.comments.update(d[s + 5 : e] + b"\n")
                    return ("eof", s, e)
                self.comment += e - s
                self.comments.update(d[s:e] + b"\n")
                continue
            if kind == "hex" and e - s > 2:
                for run in _HEX_WS.findall(d, s + 1, e - 1):  # no value inside a hex string
                    self.ws_excess += len(run)
                    self.hex_ws += len(run)
                    self._ws(run)
            elif kind == "lit":
                e = self._literal_end(s)
            elif kind == "num":
                self.spelling += number_excess(d[s:e])
            elif kind == "name" and b"#" in d[s:e]:
                x = name_excess(d[s:e])
                self.spelling += x
                self.name_esc += x // 2
            self.pos = e
            return (kind, s, e)
        return None

    def _literal_end(self, s: int) -> int:
        depth, i = 0, s
        while True:
            m = _LIT_STOP.search(self.d, i, self.end)
            if m is None:
                return self.end
            c = m.group()
            if c == b"\\":
                i = m.end() + 1
                self.spelling += self._escape_excess(m.end())
                if self.d[m.end() : m.end() + 2] == b"\r\n":
                    i += 1
                elif self.d[m.end() : m.end() + 1].isdigit():
                    o = _OCTAL.match(self.d, m.end())
                    i = o.end() if o is not None else i
                continue
            depth += 1 if c == b"(" else -1
            i = m.end()
            if depth == 0:
                return i

    def _escape_excess(self, at: int) -> int:
        """Bytes of the escape starting after the backslash at `at - 1` that a plain spelling
        would not need: a line continuation (no data at all), an octal escape of a printable
        character, a backslash before a character that needs none."""
        c = self.d[at : at + 1]
        if c in (b"\r", b"\n"):
            return 3 if self.d[at : at + 2] == b"\r\n" else 2
        if c and c in b"01234567":
            m = _OCTAL.match(self.d, at)
            v = int(m.group(), 8) if m is not None else 0
            return len(m.group()) if m is not None and 32 <= v < 127 and bytes([v]) not in b"()\\" else 0
        return 1 if c and c not in b"nrtbf()\\" else 0

    def next(self) -> Token | None:
        return self.buf.pop(0) if self.buf else self._lex()

    def peek(self, k: int) -> list[Token]:
        while len(self.buf) < k:
            t = self._lex()
            if t is None:
                break
            self.buf.append(t)
        return self.buf[:k]

    def push(self, t: Token) -> None:
        self.buf.insert(0, t)

    def here(self) -> int:
        """Offset of the next unread token (or of the scan position)."""
        return self.buf[0][1] if self.buf else self.pos

    def word(self, t: Token | None) -> bytes:
        return self.d[t[1] : t[2]] if t is not None and t[0] == "kw" else b""

    def value(self, first: Token | None = None) -> tuple[int, int] | None:
        """Read one value; returns its span, or None (token pushed back) when none starts here."""
        t = first if first is not None else self.next()
        if t is None:
            return None
        kind, s, e = t
        if kind == "kw" and self.word(t) not in VALUE_KEYWORDS:
            self.push(t)
            return None
        if kind == "num":
            nxt = self.peek(2)
            if len(nxt) == 2 and nxt[0][0] == "num" and self.word(nxt[1]) == b"R":
                self.buf = self.buf[2:]
                return s, nxt[1][2]
            return s, e
        if kind not in ("dopen", "aopen"):
            return s, e
        stack = [kind]
        while stack:
            if not self.buf:
                m = _BULK.match(self.d, self.pos, self.end)
                if m is not None:
                    stop = self._brackets(stack, self.pos, m.end())
                    self._bulk(self.pos, stop)
                    self.pos = stop
                    if not stack:
                        return s, stop
            t = self.next()
            if t is None:
                return s, self.end
            k = t[0]
            if k in ("dopen", "aopen"):
                if len(stack) >= MAX_DEPTH:
                    self.stray += t[2] - t[1]
                    continue
                stack.append(k)
            elif k in ("dclose", "aclose"):
                if (k == "dclose") == (stack[-1] == "dopen"):
                    stack.pop()
                else:
                    self.stray += t[2] - t[1]
            elif k == "kw" and self.word(t) not in VALUE_KEYWORDS:
                if self.word(t) in TOP_KEYWORDS:  # unterminated container: let the caller resync
                    self.push(t)
                    return s, t[1]
                self.stray += t[2] - t[1]
            elif k == "eof":  # unterminated container: let the caller resync
                self.push(t)
                return s, t[1]
            elif k == "other":
                self.stray += t[2] - t[1]
        return s, t[2]

    def skip_value_or_token(self, t: Token) -> None:
        """Count a value (or a single token) that has no place here as stray bytes."""
        span = self.value(t)
        if span is None:
            self.next()
            self.stray += t[2] - t[1]
        else:
            self.stray += span[1] - span[0]

    def result(self) -> dict[str, object]:
        kinds = Counter(self.kinds)
        for run, n in self.runs.items():
            for b in run:
                kinds[b] += n
        return {
            "commentBytes": self.comment,
            "strayBytes": self.stray,
            "whitespaceBytes": self.ws_excess,
            "whitespaceKinds": {f"{b:02x}": n for b, n in sorted(kinds.items())},
            "spellingBytes": self.spelling,
            "nameEscapes": self.name_esc,
            "hexWhitespace": self.hex_ws,
            "separators": self.seps.result(),
            "separatorColumns": self.seps.columns(),
        }


# ---------------------------------------------------------------- the xref chain
@dataclass
class Xref:
    """The sections of the chain, newest first, and what they say.

    `rows` holds every row as (section index, object number, type, field 2, field 3):
    type 1 (offset, generation), type 2 (object stream, index), type 0 (free). `tables` maps
    the offset of each chain "xref" keyword to its section index, `stream_objs` the header
    offset of each chain xref stream to its section index, `sections` holds every offset
    (startxref, /Prev, /XRefStm value) that led to a readable section. `via_xrefstm` holds
    the section indexes reached through /XRefStm."""

    rows: list[tuple[int, int, int, int, int]] = field(default_factory=list)
    tables: dict[int, int] = field(default_factory=dict)
    stream_objs: dict[int, int] = field(default_factory=dict)
    sections: set[int] = field(default_factory=set)
    via_xrefstm: set[int] = field(default_factory=set)
    count: int = 0  # sections read

    @property
    def free(self) -> int:
        return sum(1 for r in self.rows if r[2] == 0)


def parse_table(
    data: bytes, pos: int, end: int, budget: Budget = UNLIMITED
) -> tuple[list[tuple[int, int, int, bytes]], int, int]:
    """A classic xref table from just after the "xref" keyword: (entries as (object number,
    offset, generation, n or f), end of the well-formed part, bytes of zero-count
    subsections)."""
    entries: list[tuple[int, int, int, bytes]] = []
    m = _XREF_EOL.match(data, pos, end)
    if m is None:
        return entries, pos, 0
    pos, empty = m.end(), 0
    while True:
        budget.check()
        m = _XREF_SUB.match(data, pos, end)
        if m is None:
            return entries, pos, empty
        first, count = int(m.group(1)), int(m.group(2))
        if count == 0:
            empty += m.end() - pos
            pos = m.end()
            continue
        at = m.end()
        for i in range(count):
            e = _XREF_ENTRY.match(data, at, end)
            if e is None:
                return entries, at, empty  # what follows is not an entry: the caller counts it
            entries.append((first + i, int(e.group(1)), int(e.group(2)), e.group(3)))
            at = e.end()
        pos = at


XrefStream = Callable[[int, int], tuple[list[tuple[int, int, int, int]], list[int]] | None]
"""Rows of the xref stream object (num, gen) as (object number, type, field 2, field 3), and
its /Prev values; None when it is not a readable xref stream."""


def xref_chain(data: bytes, start: int, read_stream: XrefStream, budget: Budget = UNLIMITED) -> Xref:
    """Follow startxref, then for each classic section its /XRefStm and then its /Prev, and for
    each xref stream its /Prev, newest first, the way a reader does."""
    out = Xref()
    todo: list[tuple[int, bool]] = [(start, False)]
    seen: set[int] = set()
    while todo and len(seen) < MAX_SECTIONS:
        off, via = todo.pop()
        if off in seen or not 0 <= off < len(data):
            continue
        seen.add(off)
        budget.check()
        sec = out.count
        m = _XREF_AT.match(data, off)
        if m is not None:
            out.tables[m.end() - 4] = sec  # where the keyword starts
            out.sections.add(off)
            out.count += 1
            entries, pos, _ = parse_table(data, m.end(), len(data), budget)
            for num, o, gen, kind in entries:
                out.rows.append((sec, num, 1, o, gen) if kind == b"n" else (sec, num, 0, o, gen))
            t = _TRAILER.match(data, pos)
            if t is not None:
                keys = _top_level_ints(data, t.end() - 2, (b"/Prev", b"/XRefStm"), budget)
                if b"/Prev" in keys:
                    todo.append((keys[b"/Prev"], False))
                if b"/XRefStm" in keys:  # read right after its table, before /Prev
                    todo.append((keys[b"/XRefStm"], True))
            continue
        m = _OBJ_AT.match(data, off)
        if m is None or len(m.group(1)) > 20:
            continue
        got = read_stream(int(m.group(1)), int(m.group(2)))
        if got is None:
            continue
        rows, prevs = got
        out.sections.add(off)
        out.stream_objs[m.start(1)] = sec
        out.count += 1
        if via:
            out.via_xrefstm.add(sec)
        for num, kind, f2, f3 in rows:
            out.rows.append((sec, num, kind if kind in (1, 2) else 0, f2, f3))
        todo += [(p, False) for p in prevs[:1]]
    return out


def _top_level_ints(data: bytes, at: int, keys: tuple[bytes, ...], budget: Budget) -> dict[bytes, int]:
    """Direct integer values of `keys` in the dictionary at `at`, top-level keys only (a
    reader ignores the same keys in a nested dictionary). A repeated key keeps its last value,
    as qpdf does; an indirect or malformed value is left out."""
    lx = _Lexer(data, at, len(data), False, budget)
    if (t := lx.next()) is None or t[0] != "dopen":
        return {}
    out: dict[bytes, int] = {}
    while (t := lx.next()) is not None and t[0] != "dclose":
        if t[0] != "name":
            if lx.value(t) is None:
                return out
            continue
        key = data[t[1] : t[2]]
        nxt = lx.peek(3)
        is_ref = len(nxt) >= 3 and nxt[1][0] == "num" and lx.word(nxt[2]) == b"R"
        if key in keys and nxt and nxt[0][0] == "num" and not is_ref:
            v = data[nxt[0][1] : nxt[0][2]]
            if v.isdigit() and len(v) <= 20:
                out[key] = int(v)
            else:
                out.pop(key, None)
        if lx.value() is None:
            return out
    return out


def _stream_length(data: bytes, span: tuple[int, int], length_of: LengthOf) -> int | None:
    """/Length of the stream dictionary at `span`, read as a top-level key with the lexer (a
    "/Length" inside a string or a nested dictionary is not it); an indirect value goes
    through `length_of`."""
    lx = _Lexer(data, span[0], span[1], False, UNLIMITED)
    if (t := lx.next()) is None or t[0] != "dopen":
        return None
    out = None
    while (t := lx.next()) is not None and t[0] != "dclose":
        if t[0] != "name":
            if lx.value(t) is None:
                return out
            continue
        nxt = lx.peek(3)
        if data[t[1] : t[2]] == b"/Length" and nxt and nxt[0][0] == "num":
            v = data[nxt[0][1] : nxt[0][2]]
            ref = len(nxt) >= 3 and nxt[1][0] == "num" and lx.word(nxt[2]) == b"R"
            g = data[nxt[1][1] : nxt[1][2]] if ref else b""
            if not (v.isdigit() and len(v) <= 20 and len(g) <= 10):
                out = None
            elif ref:
                out = length_of(int(v), int(g))
            else:
                out = int(v)
        if lx.value() is None:
            return out
    return out


# ---------------------------------------------------------------- the file walk
def _object_header(lx: _Lexer, t: Token) -> bool:
    if t[0] != "num":
        return False
    nxt = lx.peek(2)
    return len(nxt) == 2 and nxt[0][0] == "num" and lx.word(nxt[1]) == b"obj"


def _skip_stream(lx: _Lexer, kw_end: int, length: int | None) -> None:
    """Skip a stream body of `length` bytes. When the data does not end there (no length, or
    "endstream" does not follow), the body runs to the next "endstream" and the bytes past
    the length count as stray."""
    d = lx.d
    body = kw_end + (
        2 if d[kw_end : kw_end + 2] == b"\r\n" else 1 if d[kw_end : kw_end + 1] in b"\r\n" else 0
    )
    lx.buf.clear()
    if (
        length is not None
        and length >= 0
        and body + length <= lx.end
        and _ENDSTREAM.match(d, body + length, lx.end)
    ):
        lx.pos = body + length
        return
    at = d.find(b"endstream", body, lx.end)  # a wrong /Length is a parser warning elsewhere
    at = at if at != -1 else lx.end
    start = body + length if length is not None and 0 <= length <= at - body else body
    gap = d[start:at]
    # bytes no reader decodes (one end of line before the keyword is allowed)
    lx.stray += len(gap) - (2 if gap.endswith(b"\r\n") else 1 if gap[-1:] in b"\r\n" else 0)
    lx.pos = at


def _object(
    lx: _Lexer, length: Callable[[tuple[int, int]], int | None]
) -> tuple[tuple[int, int] | None, bool]:
    """Read "N G obj", one value, an optional stream and "endobj". Returns the value's span
    and whether "endobj" closed the object. `length(dict span)` gives the stream length."""
    lx.next()
    lx.next()  # generation and "obj"
    span = lx.value()
    first, in_stream = span, False
    while True:
        t = lx.next()
        if t is None:
            return first, False
        w = lx.word(t)
        if w == b"endobj":
            return first, True
        if w == b"stream" and span is not None:
            _skip_stream(lx, t[2], length(span))
            span, in_stream = None, True
            continue
        if w == b"endstream" and in_stream:
            in_stream = False
            continue
        if t[0] == "eof" or w in (b"xref", b"trailer", b"startxref") or _object_header(lx, t):
            lx.push(t)  # missing endobj
            return first, False
        lx.skip_value_or_token(t)


ROW_BYTES = 20  # what one xref row that places nothing counts as
Effective = dict[int, tuple[int, int, int]]
"""What the reader uses per object number: (1, offset, 0) or (2, object stream, index)."""


@dataclass
class Placement:
    """How each chain row is used. `active`, `superseded`, `shadow`: header offset of a top-level
    body -> (object number, generation). Members (index, object number) per object stream
    likewise. `bad_rows`: in-use rows that land on no header of their object."""

    active: dict[int, tuple[int, int]] = field(default_factory=dict)
    superseded: dict[int, tuple[int, int]] = field(default_factory=dict)
    shadow: dict[int, tuple[int, int]] = field(default_factory=dict)
    members: dict[int, set[tuple[int, int]]] = field(default_factory=dict)
    old_members: dict[int, set[tuple[int, int]]] = field(default_factory=dict)
    bad_rows: int = 0
    lead: int = 0  # whitespace bytes between a row's offset and the header it lands on


def _header_at(data: bytes, off: int, num: int, end: int) -> tuple[int, int] | None:
    """(header offset, generation) when `off` (or up to 63 whitespace bytes before it) holds
    the header of object `num`."""
    m = _OBJ_AT.match(data, off, min(end, off + 96)) if 0 <= off < end else None
    if m is None or m.start(1) - off >= 64 or int(m.group(1)) != num:
        return None
    return m.start(1), int(m.group(2))


def place(data: bytes, xref: Xref, effective: Effective, end: int) -> Placement:
    """Classify every in-use row of the chain against what the reader uses (`effective`,
    qpdf's own table):

      active      the row the reader uses for its object
      superseded  an older section's row for an object a newer section redefines (the old body
                  of an incremental update)
      shadow      any other row: a second row for the object in the section that defines it,
                  or a row that places at top level an object the reader takes from an
                  object stream of the same or an older section (an older section's top-level
                  body that a newer section moved into an object stream is superseded)

    Readers use the first row per object in newest-first order; qpdf's table settles the
    precedence questions (type 2 against type 1, hybrid files)."""
    out = Placement()
    newest: dict[int, int] = {}
    eff_sec: dict[int, int] = {}  # the newest section that holds the reader's row
    for sec, num, kind, a, b in xref.rows:
        newest.setdefault(num, sec)
        if effective.get(num) == (kind, a, b if kind == 2 else 0):
            eff_sec.setdefault(num, sec)
    listed: set[tuple[int, int]] = set()
    for sec, num, kind, a, b in xref.rows:
        again = (sec, num) in listed  # a second row for one object in one section
        listed.add((sec, num))
        if kind == 0:
            out.bad_rows += again
            continue
        eff = effective.get(num)
        here = (kind, a, b if kind == 2 else 0)
        if again:
            role = "shadow"
        elif eff == here:
            role = "active"
        elif sec == newest[num]:
            role = "shadow"
        elif kind == 1 and eff is not None and eff[0] == 2:
            # an older top-level body the reader now takes from an object stream: supersession
            # when a newer section moved it there, a shadow when the same or an older one did
            role = "superseded" if num in eff_sec and sec > eff_sec[num] else "shadow"
        else:
            role = "superseded"
        if kind == 2:
            if role == "shadow":
                out.bad_rows += 1
            else:
                target = out.members if role == "active" else out.old_members
                target.setdefault(a, set()).add((b, num))
            continue
        hdr = _header_at(data, a, num, end)
        if hdr is None:
            out.bad_rows += 1
            continue
        out.lead += hdr[0] - a  # a writer points at the header itself: the rest is a choice
        getattr(out, role)[hdr[0]] = (num, hdr[1])
    for num, (kind, a, b) in effective.items():  # rows qpdf found on its own (a repaired table)
        if kind == 1 and (hdr := _header_at(data, a, num, end)) is not None:
            if hdr[0] not in out.active:
                out.shadow.pop(hdr[0], None)
                out.superseded.pop(hdr[0], None)
                out.active[hdr[0]] = (num, hdr[1])
        elif kind == 2:
            out.members.setdefault(a, set()).add((b, num))
    for off in xref.stream_objs:  # the chain's xref streams themselves
        m = _OBJ_AT.match(data, off)
        if m is not None and off not in out.active:
            out.shadow.pop(off, None)
            out.superseded.pop(off, None)
            out.active[off] = (int(m.group(1)), int(m.group(2)))
    return out


def walk(  # noqa: PLR0913 (the reader's view comes in as keywords)
    data: bytes,
    end: int,
    length_of: LengthOf,
    xref: Xref | None = None,
    budget: Budget = UNLIMITED,
    *,
    effective: Effective | None = None,
    stream_len: LengthOf | None = None,
) -> dict[str, object]:
    """Gap counts for data[:end] (end: just after the last %%EOF marker), by positive
    accounting against the reader's view (`effective`, qpdf's table, and `stream_len`, qpdf's
    raw length of a placed stream): the header line, the bodies the reader uses, each chain
    xref table with its trailer right after it, closed by one "startxref N" and one %%EOF,
    one "startxref N" after an xref stream. Old bodies of incremental updates count as
    supersededBytes; everything else counts as comment, stray or whitespace bytes. Without
    `xref` (tests only) every structure is accepted where it stands."""
    lx = _Lexer(data, 0, end, True, budget)
    m = _HEADER.match(data)
    if m is not None:
        lx.pos = m.end()
    pl = place(data, xref, effective or {}, end) if xref is not None else Placement()
    lx.stray += pl.bad_rows * ROW_BYTES
    used: set[int] = set()  # chain tables already seen
    used_sx: set[int] = set()  # startxref values already seen
    trailer_bytes = superseded = empty_bytes = 0
    old_bodies: set[str] = set()  # hashes of the superseded bodies
    expect = ""  # the structure that may follow: "trailer", "startxref" or "eof"
    pending = 0  # bytes of a chain table and trailer not yet closed by startxref and %%EOF
    while True:
        t = lx.next()
        if t is None:
            break
        exp, expect = expect, ""
        w = lx.word(t)
        if pending and (exp, w if t[0] != "eof" else b"%%EOF") not in (
            ("trailer", b"trailer"),
            ("startxref", b"startxref"),
            ("eof", b"%%EOF"),
        ):
            lx.stray, pending = lx.stray + pending, 0  # a section nothing closes
        if t[0] == "eof":
            if exp != "eof" and xref is not None:
                lx.comment += 5  # an end marker that closes nothing is a comment
            pending = 0
            continue
        if _object_header(lx, t):
            start = t[1]
            nxt = lx.peek(2)
            num, gen = data[t[1] : t[2]], data[nxt[0][1] : nxt[0][2]]
            role = (
                "active"
                if xref is None
                else ("active" if start in pl.active else "superseded" if start in pl.superseded else "stray")
            )

            def length(
                span: tuple[int, int], role: str = role, num: bytes = num, gen: bytes = gen
            ) -> int | None:
                """The declared /Length, which must be where the reader ends the stream:
                when qpdf reads another length (or the declared one cannot be read), the
                walk ends the data at the declared length or at the start of the body, and
                the rest up to "endstream" is stray."""
                declared = _stream_length(data, span, length_of)
                if role == "active" and stream_len is not None and len(num) <= 20 and len(gen) <= 10:
                    n = stream_len(int(num), int(gen))
                    if n is not None and n != declared:
                        return min(n, declared) if declared is not None else None
                return declared

            saved = (lx.comment, lx.stray, lx.ws_excess, lx.spelling)
            span, closed = _object(lx, length)
            size = lx.here() - start
            if role != "active" or not closed:  # the whole body is counted as one
                lx.comment, lx.stray, lx.ws_excess, lx.spelling = saved
                if role == "superseded" and closed:
                    superseded += size
                    old_bodies.add(hashlib.sha256(data[start : lx.here()]).hexdigest()[:32])
                else:  # never seen by a reader, or not closed by endobj
                    lx.stray += size
            elif xref is not None and start in xref.stream_objs and span is not None:
                trailer_bytes += span[1] - span[0]
                expect = "startxref"
        elif w == b"xref":
            lx.buf.clear()
            _, pos, empty = parse_table(data, t[2], end, budget)
            on_chain = xref is None or (t[1] in xref.tables and t[1] not in used)
            used.add(t[1])
            if on_chain:
                empty_bytes += empty  # a zero-count subsection is never needed
            else:
                lx.stray += pos - t[1]
            lx.pos = pos
            if on_chain:
                expect, pending = "trailer", pos - t[1] if xref is not None else 0
        elif w == b"trailer":
            nxt = lx.peek(1)
            span = lx.value() if nxt and nxt[0][0] == "dopen" else None
            stop = span[1] if span is not None else t[2]
            if exp == "trailer" or xref is None:
                trailer_bytes += stop - t[1]
                expect = "startxref"
                if xref is not None:
                    pending = (pending or 0) + stop - t[1]
            else:
                lx.stray += stop - t[1]
        elif w == b"startxref":
            nxt = lx.peek(1)
            stop, ok = t[2], xref is None
            if nxt and nxt[0][0] == "num":
                lx.next()
                stop = nxt[0][2]
                v = data[nxt[0][1] : stop]
                if xref is not None and exp == "startxref" and v.isdigit() and len(v) <= 20:
                    n = int(v)
                    # the first-page section of a linearized file ends with "startxref 0"
                    ok = (n in xref.sections or n == 0) and n not in used_sx
                    used_sx.add(n)
            if ok:
                expect = "eof"
            else:
                lx.stray += stop - t[1]
                lx.stray, pending = lx.stray + pending, 0
        else:
            lx.skip_value_or_token(t)
    lx.stray += pending
    out = lx.result()
    out["trailerBytes"] = trailer_bytes
    out["freeEntries"] = xref.free if xref is not None else 0
    out["sections"] = xref.count if xref is not None else 0
    out["supersededBytes"] = superseded
    out["supersededSha"] = sorted(old_bodies)
    out["emptySubsectionBytes"] = empty_bytes
    out["commentSha"] = lx.comments.hexdigest()
    return out


# ---------------------------------------------------------------- decoded resources
def syntax_gaps(buf: bytes, budget: Budget = UNLIMITED, *, content: bool = False) -> dict[str, Any]:
    """Comment bytes and extra whitespace in a decoded PostScript-like stream (a CMap, or with
    `content` a content stream, whose inline image data between ID and EI is skipped: it is
    accounted as image data): every token is taken as it is, only what sits between tokens
    is counted."""
    lx = _Lexer(buf, 0, len(buf), False, budget)
    while (t := lx.next()) is not None:
        if content and t[0] == "kw" and buf[t[1] : t[2]] == b"ID":
            m = _INLINE_END.search(buf, t[2] + 1)
            lx.buf.clear()
            lx.pos = m.end() if m is not None else len(buf)
    return {
        "commentBytes": lx.comment,
        "whitespaceBytes": lx.ws_excess,
        "commentSha": lx.comments.hexdigest()[:32] if lx.comment else "",
    }


_INLINE_END = re.compile(_W + rb"EI(?!" + _R + rb")")


def content_separators(buf: bytes, budget: Budget = UNLIMITED) -> dict[str, Any]:
    """Separator spellings of a decoded content stream (see Separators). Inline image data
    (between ID and EI) is skipped."""
    lx = _Lexer(buf, 0, len(buf), False, budget)
    lx.seps.operators = True
    while True:
        t = lx.next()
        if t is None:
            break
        if t[0] == "kw" and buf[t[1] : t[2]] == b"ID":
            m = _INLINE_END.search(buf, t[2] + 1)
            lx.buf.clear()
            lx.pos = m.end() if m is not None else len(buf)
            lx.seps.prev = "k"
    return {
        "separators": lx.seps.result(),
        "separatorColumns": lx.seps.columns(),
        "extraBytes": lx.seps.extra + lx.comment,  # whitespace beyond one byte per run, comments
    }


# ---------------------------------------------------------------- object streams
def objstm_gaps(  # noqa: PLR0913 (old members come in as a keyword)
    buf: bytes,
    n: int,
    first: int,
    members: set[tuple[int, int]] | None = None,
    budget: Budget = UNLIMITED,
    *,
    old: set[tuple[int, int]] | None = None,
) -> dict[str, object]:
    """Gap counts inside a decoded object stream: a header of 2N integers, then N objects
    at the offsets the header names, each region holding exactly one value.

    `members` holds the (index, object number) pairs the xref chain places in this stream.
    A header pair outside it is invisible to readers: the pair and the region it names count
    as stray. `old` holds pairs an older section placed here that a newer one redefines: their
    regions count as supersededBytes. A member the chain places here that the header does not
    list counts as one stray row. Without `members` those checks are skipped."""
    first = max(0, min(first, len(buf)))
    lx = _Lexer(buf, 0, first, False, budget)
    nums: list[Token] = []
    while True:
        t = lx.next()
        if t is None:
            break
        if t[0] == "num" and len(nums) < 2 * max(0, n) and buf[t[1] : t[2]].isdigit() and t[2] - t[1] <= 20:
            nums.append(t)
        else:
            lx.stray += t[2] - t[1]
    shown: set[int] = set()  # region offsets that a listed entry names
    hidden: set[int] = set()
    stale: set[int] = set()
    found: set[tuple[int, int]] = set()
    for i, (a, b) in enumerate(zip(nums[0::2], nums[1::2], strict=False)):
        off = first + int(buf[b[1] : b[2]])
        pair = (i, int(buf[a[1] : a[2]]))
        if off > len(buf):  # names nothing a reader can load: the pair is data
            lx.stray += (a[2] - a[1]) + (b[2] - b[1])
            continue
        found.add(pair)
        if members is None or pair in members:
            shown.add(off)
        elif old is not None and pair in old:
            stale.add(off)
        else:
            lx.stray += (a[2] - a[1]) + (b[2] - b[1])
            hidden.add(off)
    offsets = sorted(shown | hidden | stale | {first})
    out = lx.result()
    if members is not None:  # rows for slots the stream does not hold
        out = add(out, {"strayBytes": ROW_BYTES * len(members - found)})
    for a, b in zip(offsets, [*offsets[1:], len(buf)], strict=True):
        if a in stale and a not in shown:
            out = add(
                out, {"supersededBytes": b - a, "supersededSha": [hashlib.sha256(buf[a:b]).hexdigest()[:32]]}
            )
            continue
        if a not in shown:  # no member of the chain starts here: every byte is unaccounted
            out = add(out, {"strayBytes": b - a})
            continue
        rx = _Lexer(buf, a, b, False, budget)
        rx.value()
        while True:
            t = rx.next()
            if t is None:
                break
            rx.skip_value_or_token(t)
        out = add(out, rx.result())
    return out


def add(a: dict[str, object], b: dict[str, object]) -> dict[str, object]:
    """Sum two gap records; whitespaceKinds is summed per byte value, hash lists are joined."""
    out: dict[str, object] = {}
    for k in {*a, *b}:
        x, y = a.get(k), b.get(k)
        if k == "whitespaceKinds":
            c: Counter[str] = Counter(x if isinstance(x, dict) else {})
            c.update(y if isinstance(y, dict) else {})
            out[k] = dict(sorted(c.items()))
        elif k == "separators":
            out[k] = merge_separators(x if isinstance(x, dict) else {}, y if isinstance(y, dict) else {})
        elif k == "separatorColumns":
            out[k] = merge_columns(x if isinstance(x, dict) else {}, y if isinstance(y, dict) else {})
        elif isinstance(x, list) or isinstance(y, list):  # hash lists: the union
            out[k] = sorted({*(x if isinstance(x, list) else []), *(y if isinstance(y, list) else [])})
        else:
            out[k] = (x if isinstance(x, int) else 0) + (y if isinstance(y, int) else 0)
    return out
