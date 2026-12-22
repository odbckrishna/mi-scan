"""A tiny evaluator for the formulas MI-Scan writes, so the tests can check them without Excel or LibreOffice.

Supports: numbers, strings, TRUE/FALSE, cell, range and whole-column references (also on other sheets, quoted
or not), + - * / & = <> < > <= >= with array broadcasting, and SUM, SUMPRODUCT, COUNTA, COUNTIF, COUNTIFS,
IFERROR. Text comparisons ignore case, as in Excel.
"""

from __future__ import annotations

import re

from openpyxl.utils import column_index_from_string, range_boundaries


class XlError(Exception):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


_TOKEN = re.compile(r"""
    (?P<ws>\s+)
  | (?P<str>"(?:[^"]|"")*")
  | (?P<ref>(?:'(?:[^']|'')+'!|[A-Za-z_][A-Za-z0-9_.]*!)?\$?[A-Z]{1,3}(?:\$?[0-9]+)?(?::\$?[A-Z]{1,3}(?:\$?[0-9]+)?)?(?![A-Za-z0-9_(]))
  | (?P<num>[0-9]+(?:\.[0-9]+)?(?:[eE][-+]?[0-9]+)?)
  | (?P<func>[A-Z][A-Z0-9.]*)\(
  | (?P<bool>TRUE|FALSE)(?![A-Za-z0-9_(])
  | (?P<op><>|<=|>=|[-+*/&=<>(),])
""", re.X)


def tokenize(formula: str) -> list[tuple[str, str]]:
    out, pos = [], 0
    while pos < len(formula):
        m = _TOKEN.match(formula, pos)
        if not m:
            raise ValueError(f"Cannot read formula at {formula[pos:pos + 20]!r}: {formula}")
        pos = m.end()
        kind = m.lastgroup
        if kind != "ws":
            out.append((kind, m.group(kind)))
    return out


def _flat(v):
    return v if isinstance(v, list) else [v]


def _num(v):
    if isinstance(v, XlError):
        raise v
    if v is None or v == "":
        return 0
    if isinstance(v, bool):
        return 1 if v else 0
    if isinstance(v, (int, float)):
        return v
    try:
        return float(v)
    except ValueError:
        raise XlError("#VALUE!") from None


def _cmp(a, b, op: str) -> bool:
    if isinstance(a, XlError):
        raise a
    if isinstance(b, XlError):
        raise b
    # empty cells compare as "" with text and as 0 with numbers
    if a is None:
        a = "" if isinstance(b, str) else 0
    if b is None:
        b = "" if isinstance(a, str) else 0
    rank = lambda x: 2 if isinstance(x, bool) else 1 if isinstance(x, str) else 0  # noqa: E731
    if rank(a) != rank(b):
        ra, rb = rank(a), rank(b)
        return {"=": False, "<>": True, "<": ra < rb, ">": ra > rb, "<=": ra < rb, ">=": ra > rb}[op]
    if isinstance(a, str):
        a, b = a.lower(), b.lower()
    return {"=": a == b, "<>": a != b, "<": a < b, ">": a > b, "<=": a <= b, ">=": a >= b}[op]


def _binary(a, b, fn):
    if isinstance(a, list) or isinstance(b, list):
        la, lb = _flat(a), _flat(b)
        n = max(len(la), len(lb))
        if len(la) == 1:
            la = la * n
        if len(lb) == 1:
            lb = lb * n
        if len(la) != len(lb):
            raise XlError("#VALUE!")
        return [_safe(fn, x, y) for x, y in zip(la, lb)]
    return fn(a, b)


def _safe(fn, x, y):
    try:
        return fn(x, y)
    except XlError as e:
        return e


def _div(a, b):
    b = _num(b)
    if b == 0:
        raise XlError("#DIV/0!")
    return _num(a) / b


def _criteria(crit):
    """A COUNTIF criterion as a test function."""
    if isinstance(crit, str):
        m = re.match(r"^(<>|<=|>=|=|<|>)?(.*)$", crit, re.S)
        op, value = m.group(1) or "=", m.group(2)
        if any(ch in value for ch in "*?~"):
            raise NotImplementedError("wildcards are not used by MI-Scan")
        try:
            target = float(value)
        except ValueError:
            target = value

        def test(cell, op=op, target=target):
            if op == "<>" and cell is None:
                return True
            if op == "=" and value == "":
                return cell is None or cell == ""
            if cell is None:
                return False
            if isinstance(target, float):
                if isinstance(cell, (int, float)) and not isinstance(cell, bool):
                    return _cmp(cell, target, op)
                try:
                    return _cmp(float(cell), target, op) if isinstance(cell, str) else op == "<>"
                except ValueError:
                    return op == "<>"
            if isinstance(cell, (int, float)) and not isinstance(cell, bool):
                return op == "<>"
            return _cmp(str(cell), target, op)
        return test
    return lambda cell: cell is not None and _cmp(cell, crit, "=")


class Evaluator:
    def __init__(self, wb):
        self.wb = wb
        self.cache: dict[tuple[str, str], object] = {}
        self.active: set[tuple[str, str]] = set()

    # -- references
    def cell(self, sheet: str, coord: str):
        key = (sheet, coord)
        if key in self.cache:
            return self.cache[key]
        ws = self.wb[sheet]
        value = ws[coord].value
        if isinstance(value, str) and value.startswith("=") and ws[coord].data_type == "f":
            if key in self.active:
                raise XlError("#CIRCULAR!")
            self.active.add(key)
            try:
                value = self.evaluate(value, sheet)
            finally:
                self.active.discard(key)
        self.cache[key] = value
        return value

    def ref(self, text: str, sheet: str):
        if "!" in text:
            sheet_part, text = text.rsplit("!", 1)
            sheet = sheet_part[1:-1].replace("''", "'") if sheet_part.startswith("'") else sheet_part
        text = text.replace("$", "")
        ws = self.wb[sheet]
        if ":" not in text:
            return self.cell(sheet, text)
        a, b = text.split(":")
        if a.isalpha() and b.isalpha():  # whole column(s)
            c1, c2 = column_index_from_string(a), column_index_from_string(b)
            r1, r2 = 1, ws.max_row
        else:
            c1, r1, c2, r2 = range_boundaries(text)
        out = []
        for r in range(r1, r2 + 1):
            for c in range(c1, c2 + 1):
                coord = f"{ws.cell(row=r, column=c).column_letter}{r}"
                out.append(self.cell(sheet, coord))
        return out

    # -- parsing and evaluation
    def evaluate(self, formula: str, sheet: str):
        # A reference to another formula cell evaluates that formula in the middle of this one: keep this one's
        # parsing state and give it back afterwards.
        saved = (getattr(self, "tokens", None), getattr(self, "pos", 0), getattr(self, "sheet", None))
        self.tokens = tokenize(formula[1:] if formula.startswith("=") else formula)
        self.pos = 0
        self.sheet = sheet
        try:
            value = self._comparison()
            if self.pos != len(self.tokens):
                raise ValueError(f"Unexpected {self.tokens[self.pos]} in {formula}")
        except XlError as e:
            return e
        finally:
            self.tokens, self.pos, self.sheet = saved
        return value

    def _peek(self):
        return self.tokens[self.pos] if self.pos < len(self.tokens) else (None, None)

    def _take(self):
        tok = self.tokens[self.pos]
        self.pos += 1
        return tok

    def _comparison(self):
        left = self._concat()
        while self._peek()[1] in ("=", "<>", "<", ">", "<=", ">="):
            op = self._take()[1]
            right = self._concat()
            left = _binary(left, right, lambda a, b, op=op: _cmp(a, b, op))
        return left

    def _concat(self):
        left = self._additive()
        while self._peek()[1] == "&":
            self._take()
            right = self._additive()
            left = _binary(left, right, lambda a, b: f"{'' if a is None else a}{'' if b is None else b}")
        return left

    def _additive(self):
        left = self._term()
        while self._peek()[1] in ("+", "-"):
            op = self._take()[1]
            right = self._term()
            left = _binary(left, right, (lambda a, b: _num(a) + _num(b)) if op == "+" else (lambda a, b: _num(a) - _num(b)))
        return left

    def _term(self):
        left = self._unary()
        while self._peek()[1] in ("*", "/"):
            op = self._take()[1]
            right = self._unary()
            left = _binary(left, right, (lambda a, b: _num(a) * _num(b)) if op == "*" else _div)
        return left

    def _unary(self):
        if self._peek()[1] == "-":
            self._take()
            v = self._unary()
            return [-_num(x) for x in v] if isinstance(v, list) else -_num(v)
        if self._peek()[1] == "+":
            self._take()
        return self._primary()

    def _primary(self):
        kind, text = self._take()
        if kind == "num":
            return float(text) if "." in text or "e" in text.lower() else int(text)
        if kind == "str":
            return text[1:-1].replace('""', '"')
        if kind == "bool":
            return text == "TRUE"
        if kind == "ref":
            return self.ref(text, self.sheet)
        if text == "(":
            v = self._comparison()
            if self._take()[1] != ")":
                raise ValueError("missing )")
            return v
        if kind == "func":
            args = []
            if self._peek()[1] != ")":
                while True:
                    start = self.pos
                    try:
                        args.append(self._comparison())
                    except XlError as e:
                        if text != "IFERROR":
                            raise
                        args.append(e)
                        self._skip_arg(start)
                    if self._peek()[1] == ",":
                        self._take()
                        continue
                    break
            if self._take()[1] != ")":
                raise ValueError(f"missing ) after {text}")
            return self._call(text, args)
        raise ValueError(f"Unexpected token {text!r}")

    def _skip_arg(self, start: int) -> None:
        depth = 0
        while self.pos < len(self.tokens):
            t = self.tokens[self.pos][1]
            if depth == 0 and t in (",", ")"):
                return
            if t == "(" or self.tokens[self.pos][0] == "func":
                depth += 1
            elif t == ")":
                depth -= 1
            self.pos += 1

    def _call(self, name: str, args: list):
        if name == "IFERROR":
            first = args[0]
            if isinstance(first, XlError):
                return args[1]
            if isinstance(first, list):
                return [args[1] if isinstance(x, XlError) else x for x in first]
            return first
        for a in args:
            if isinstance(a, XlError):
                raise a
        if name == "SUM":
            total = 0
            for a in args:
                for x in _flat(a):
                    if isinstance(x, XlError):
                        raise x
                    if not isinstance(a, list) or (isinstance(x, (int, float)) and not isinstance(x, bool)):
                        total += _num(x)  # in a range only numbers count; a single value is converted
            return total
        if name == "SUMPRODUCT":
            arrays = [_flat(a) for a in args]
            n = len(arrays[0])
            if any(len(a) != n for a in arrays):
                raise XlError("#VALUE!")
            total = 0
            for i in range(n):
                p = 1
                for a in arrays:
                    x = a[i]
                    if isinstance(x, XlError):
                        raise x
                    p *= x if isinstance(x, (int, float)) and not isinstance(x, bool) else 0
                total += p
            return total
        if name == "COUNTA":
            return sum(1 for a in args for x in _flat(a) if x is not None)
        if name == "COUNTIF":
            test = _criteria(args[1])
            return sum(1 for x in _flat(args[0]) if test(x))
        if name == "COUNTIFS":
            pairs = [(_flat(args[i]), _criteria(args[i + 1])) for i in range(0, len(args), 2)]
            n = len(pairs[0][0])
            if any(len(r) != n for r, _ in pairs):
                raise XlError("#VALUE!")
            return sum(1 for i in range(n) if all(test(r[i]) for r, test in pairs))
        raise NotImplementedError(name)


def evaluate_workbook(wb) -> dict[tuple[str, str], object]:
    """Every formula cell's value: {(sheet, coordinate): value}."""
    ev = Evaluator(wb)
    out = {}
    for ws in wb.worksheets:
        for row in ws.iter_rows():
            for c in row:
                if isinstance(c.value, str) and c.value.startswith("=") and c.data_type == "f":
                    out[(ws.title, c.coordinate)] = ev.cell(ws.title, c.coordinate)
    return out
