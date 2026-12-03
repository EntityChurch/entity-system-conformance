"""CBOR diagnostic notation (RFC 8949 §8): a parser and an emitter, written for this suite.

Parsed: integers, floats (decimal, exponent, NaN, Infinity, -Infinity), "text" with JSON-style escapes,
h'hex' (whitespace and /comments/ allowed inside), b64'..', true false null undefined simple(n),
[arrays], {maps}, tags n(value), /comments/ and # line comments, and adjacent text-string concatenation
is NOT supported (RFC 8949 §8 does not define it).
"""

import base64
import math

from .cbor import Undefined, Simple, Tag


class DiagError(ValueError):
    pass


class _P:
    def __init__(self, s):
        self.s = s
        self.i = 0

    def ws(self):
        s = self.s
        while self.i < len(s):
            c = s[self.i]
            if c in " \t\r\n,":
                # commas are separators; the structural parser checks them itself
                if c == ",":
                    return
                self.i += 1
            elif c == "/":
                j = s.find("/", self.i + 1)
                if j < 0:
                    raise DiagError("unterminated comment at %d" % self.i)
                self.i = j + 1
            elif c == "#":
                j = s.find("\n", self.i)
                self.i = len(s) if j < 0 else j + 1
            else:
                return

    def peek(self):
        self.ws()
        return self.s[self.i] if self.i < len(self.s) else ""

    def expect(self, ch):
        if self.peek() != ch:
            raise DiagError("expected %r at %d, got %r" % (ch, self.i, self.s[self.i:self.i + 20]))
        self.i += 1

    def value(self):
        c = self.peek()
        s = self.s
        if c == "[":
            self.i += 1
            out = []
            if self.peek() == "]":
                self.i += 1
                return out
            while True:
                out.append(self.value())
                c = self.peek()
                if c == ",":
                    self.i += 1
                    if self.peek() == "]":  # tolerate a trailing comma
                        self.i += 1
                        return out
                    continue
                self.expect("]")
                return out
        if c == "{":
            self.i += 1
            out = {}
            if self.peek() == "}":
                self.i += 1
                return out
            while True:
                k = self.value()
                self.expect(":")
                v = self.value()
                if k in out:
                    raise DiagError("duplicate key %r" % (k,))
                out[k] = v
                c = self.peek()
                if c == ",":
                    self.i += 1
                    if self.peek() == "}":
                        self.i += 1
                        return out
                    continue
                self.expect("}")
                return out
        if c == '"':
            return self.text()
        if s.startswith("h'", self.i):
            self.i += 2
            j = s.find("'", self.i)
            if j < 0:
                raise DiagError("unterminated h''")
            body = s[self.i:j]
            self.i = j + 1
            hexchars = []
            k = 0
            while k < len(body):
                ch = body[k]
                if ch == "/":
                    e = body.find("/", k + 1)
                    k = e + 1
                    continue
                if not ch.isspace():
                    hexchars.append(ch)
                k += 1
            return bytes.fromhex("".join(hexchars))
        if s.startswith("b64'", self.i):
            self.i += 4
            j = s.find("'", self.i)
            body = "".join(s[self.i:j].split())
            self.i = j + 1
            body = body.replace("-", "+").replace("_", "/")
            return base64.b64decode(body + "=" * (-len(body) % 4))
        for word, val in (("true", True), ("false", False), ("null", None), ("undefined", Undefined),
                          ("NaN", math.nan), ("Infinity", math.inf), ("-Infinity", -math.inf)):
            if s.startswith(word, self.i) and not (s[self.i + len(word):self.i + len(word) + 1].isalnum()):
                self.i += len(word)
                return val
        if s.startswith("simple(", self.i):
            self.i += 7
            n = self.number()
            self.expect(")")
            return Simple(n)
        if c == "-" or c.isdigit():
            n = self.number()
            if isinstance(n, int) and self.peek() == "(":
                self.i += 1
                v = self.value()
                self.expect(")")
                return Tag(n, v)
            return n
        raise DiagError("unexpected %r at %d" % (s[self.i:self.i + 20], self.i))

    def number(self):
        self.ws()
        s = self.s
        j = self.i
        if j < len(s) and s[j] in "+-":
            j += 1
        if s.startswith("0x", j):
            k = j + 2
            while k < len(s) and s[k] in "0123456789abcdefABCDEF":
                k += 1
            v = int(s[self.i:k].replace("0x", ""), 16) if s[self.i] != "-" else -int(s[j + 2:k], 16)
            self.i = k
            return v
        k = j
        isfloat = False
        while k < len(s) and (s[k].isdigit() or s[k] in ".eE" or (s[k] in "+-" and s[k - 1] in "eE")):
            if s[k] in ".eE":
                isfloat = True
            k += 1
        tok = s[self.i:k]
        if tok in ("", "-", "+"):
            raise DiagError("bad number at %d" % self.i)
        self.i = k
        return float(tok) if isfloat else int(tok)

    def text(self):
        s = self.s
        self.i += 1
        out = []
        while True:
            if self.i >= len(s):
                raise DiagError("unterminated string")
            c = s[self.i]
            if c == '"':
                self.i += 1
                return "".join(out)
            if c == "\\":
                e = s[self.i + 1]
                self.i += 2
                if e == "u":
                    cp = int(s[self.i:self.i + 4], 16)
                    self.i += 4
                    if 0xD800 <= cp < 0xDC00 and s.startswith("\\u", self.i):
                        lo = int(s[self.i + 2:self.i + 6], 16)
                        self.i += 6
                        cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00)
                    out.append(chr(cp))
                else:
                    out.append({"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f",
                                '"': '"', "\\": "\\", "/": "/"}[e])
            else:
                out.append(c)
                self.i += 1


def parse(text):
    p = _P(text)
    v = p.value()
    p.ws()
    if p.i != len(p.s):
        raise DiagError("trailing content at %d" % p.i)
    return v


# ---------------------------------------------------------------- emitter

def _str(s):
    out = ['"']
    for ch in s:
        o = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch == "\n":
            out.append("\\n")
        elif o < 0x20 or o == 0x7F:
            out.append("\\u%04x" % o)
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _float(x):
    if math.isnan(x):
        return "NaN"
    if math.isinf(x):
        return "Infinity" if x > 0 else "-Infinity"
    r = repr(x)
    if "." not in r and "e" not in r and "inf" not in r:
        r += ".0"
    return r


def emit(v, indent=0, width=100):
    """Diagnostic notation for v; multi-line for containers that do not fit `width`."""
    one = _emit1(v)
    if len(one) + indent <= width or not isinstance(v, (list, dict)) or not v:
        return one
    pad = " " * (indent + 2)
    if isinstance(v, list):
        inner = (",\n").join(pad + emit(x, indent + 2, width) for x in v)
        return "[\n" + inner + "\n" + " " * indent + "]"
    inner = (",\n").join(pad + _emit1(k) + ": " + emit(val, indent + 2, width) for k, val in v.items())
    return "{\n" + inner + "\n" + " " * indent + "}"


def _emit1(v):
    if v is True:
        return "true"
    if v is False:
        return "false"
    if v is None:
        return "null"
    if v is Undefined:
        return "undefined"
    if isinstance(v, Simple):
        return "simple(%d)" % v.n
    if isinstance(v, Tag):
        return "%d(%s)" % (v.n, _emit1(v.value))
    if isinstance(v, int):
        return str(v)
    if isinstance(v, float):
        return _float(v)
    if isinstance(v, (bytes, bytearray)):
        return "h'" + bytes(v).hex() + "'"
    if isinstance(v, str):
        return _str(v)
    if isinstance(v, (list, tuple)):
        return "[" + ", ".join(_emit1(x) for x in v) + "]"
    if isinstance(v, dict):
        return "{" + ", ".join(_emit1(k) + ": " + _emit1(x) for k, x in v.items()) + "}"
    raise TypeError("no diagnostic notation for %r" % type(v))
