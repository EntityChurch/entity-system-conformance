"""Canonical CBOR (ECF) encoder and a strict decoder, written from the pinned text.

Sources: ENTITY-CBOR-ENCODING.md 1.17 §3, §4.1 (rules 1-6, 4a), §6.3 (tags), §9.2; ENTITY-CORE-PROTOCOL.md
0.8.3.40 §1.3 (length-first key order, RFC 8949 §4.2.3) and §4.7 / §4.11 (well-formed vs not canonical).

Python value model:
  int, bytes, str, list, dict, bool, None, float       -- the ECF value space
  Undefined, Simple(n), Tag(n, v)                       -- decoded only, never canonical
"""

import math
import struct


class CBORError(Exception):
    """Not well-formed (RFC 8949 §3)."""


class NonCanonical(CBORError):
    """Well-formed CBOR that is not ECF (§4.7's non_canonical_ecf class)."""


class _UndefinedType:
    _inst = None

    def __new__(cls):
        if cls._inst is None:
            cls._inst = super().__new__(cls)
        return cls._inst

    def __repr__(self):
        return "undefined"


Undefined = _UndefinedType()


class Simple:
    def __init__(self, n):
        self.n = n

    def __eq__(self, o):
        return isinstance(o, Simple) and o.n == self.n

    def __hash__(self):
        return hash(("simple", self.n))

    def __repr__(self):
        return "simple(%d)" % self.n


class Tag:
    def __init__(self, n, value):
        self.n = n
        self.value = value

    def __eq__(self, o):
        return isinstance(o, Tag) and o.n == self.n and o.value == self.value

    def __hash__(self):
        return hash(("tag", self.n))

    def __repr__(self):
        return "%d(%r)" % (self.n, self.value)


# ---------------------------------------------------------------- encoder

def _head(major, n):
    if n < 0:
        raise ValueError("negative length/argument")
    if n < 24:
        return bytes([(major << 5) | n])
    if n < 0x100:
        return bytes([(major << 5) | 24, n])
    if n < 0x10000:
        return bytes([(major << 5) | 25]) + n.to_bytes(2, "big")
    if n < 0x100000000:
        return bytes([(major << 5) | 26]) + n.to_bytes(4, "big")
    if n < 0x10000000000000000:
        return bytes([(major << 5) | 27]) + n.to_bytes(8, "big")
    raise ValueError("integer out of the 64-bit range (bignums are tags, not ECF)")


def _float(x):
    if math.isnan(x):
        return b"\xf9\x7e\x00"  # Rule 4a canonical NaN
    for fmt, ib in ((">e", 0xF9), (">f", 0xFA)):
        try:
            packed = struct.pack(fmt, x)
        except (OverflowError, struct.error):
            continue
        back = struct.unpack(fmt, packed)[0]
        if back == x and math.copysign(1.0, back) == math.copysign(1.0, x):
            return bytes([ib]) + packed
    return b"\xfb" + struct.pack(">d", x)


def encode(v):
    """ECF bytes of v."""
    out = bytearray()
    _enc(v, out)
    return bytes(out)


def _enc(v, out):
    if v is True:
        out += b"\xf5"
    elif v is False:
        out += b"\xf4"
    elif v is None:
        out += b"\xf6"
    elif isinstance(v, int):
        if v >= 0:
            out += _head(0, v)
        else:
            out += _head(1, -1 - v)
    elif isinstance(v, float):
        out += _float(v)
    elif isinstance(v, (bytes, bytearray)):
        out += _head(2, len(v)) + bytes(v)
    elif isinstance(v, str):
        b = v.encode("utf-8")
        out += _head(3, len(b)) + b
    elif isinstance(v, (list, tuple)):
        out += _head(4, len(v))
        for x in v:
            _enc(x, out)
    elif isinstance(v, dict):
        items = [(encode(k), val) for k, val in v.items()]
        items.sort(key=lambda kv: (len(kv[0]), kv[0]))  # §1.3: length-first, then bytewise
        for i in range(1, len(items)):
            if items[i][0] == items[i - 1][0]:
                raise ValueError("duplicate map key")
        out += _head(5, len(items))
        for kb, val in items:
            out += kb
            _enc(val, out)
    elif isinstance(v, RawCBOR):
        out += v.data
    elif v is Undefined:
        out += b"\xf7"
    elif isinstance(v, Simple):
        out += bytes([0xE0 | v.n]) if v.n < 24 else bytes([0xF8, v.n])
    elif isinstance(v, Tag):
        out += _head(6, v.n)
        _enc(v.value, out)
    else:
        raise TypeError("no ECF encoding for %r" % type(v))


class RawCBOR:
    """Pre-encoded bytes spliced verbatim (used only to build deliberately malformed inputs)."""

    def __init__(self, data):
        self.data = bytes(data)


def key_order(encoded_keys):
    """§1.3 canonical order of a list of encoded map keys."""
    return sorted(encoded_keys, key=lambda b: (len(b), b))


# ---------------------------------------------------------------- decoder

class _Reader:
    def __init__(self, data, max_depth):
        self.d = data
        self.i = 0
        self.max_depth = max_depth
        self.violations = []  # non-canonical findings, in order

    def take(self, n):
        if self.i + n > len(self.d):
            raise CBORError("truncated")
        b = self.d[self.i:self.i + n]
        self.i += n
        return b

    def nc(self, why):
        self.violations.append(why)


def _arg(r, ai):
    if ai < 24:
        return ai, True
    if ai == 24:
        n = r.take(1)[0]
        return n, n >= 24
    if ai == 25:
        n = int.from_bytes(r.take(2), "big")
        return n, n >= 0x100
    if ai == 26:
        n = int.from_bytes(r.take(4), "big")
        return n, n >= 0x10000
    if ai == 27:
        n = int.from_bytes(r.take(8), "big")
        return n, n >= 0x100000000
    raise CBORError("reserved additional information %d" % ai)


def _item(r, depth):
    if depth > r.max_depth:
        raise CBORError("nesting depth exceeds %d" % r.max_depth)
    ib = r.take(1)[0]
    major, ai = ib >> 5, ib & 0x1F
    if major in (0, 1):
        if ai == 31:
            raise CBORError("indefinite integer")
        n, minimal = _arg(r, ai)
        if not minimal:
            r.nc("non-minimal integer")
        return n if major == 0 else -1 - n
    if major in (2, 3):
        if ai == 31:
            r.nc("indefinite-length string")
            chunks = []
            while True:
                if r.i >= len(r.d):
                    raise CBORError("truncated")
                if r.d[r.i] == 0xFF:
                    r.i += 1
                    break
                c = _item(r, depth + 1)
                if (major == 2) != isinstance(c, bytes):
                    raise CBORError("bad chunk in indefinite string")
                chunks.append(c)
            return b"".join(chunks) if major == 2 else "".join(chunks)
        n, minimal = _arg(r, ai)
        if not minimal:
            r.nc("non-minimal length")
        b = r.take(n)
        if major == 2:
            return bytes(b)
        try:
            return b.decode("utf-8")
        except UnicodeDecodeError:
            r.nc("invalid UTF-8")
            return b.decode("utf-8", "surrogateescape")
    if major == 4:
        if ai == 31:
            r.nc("indefinite-length array")
            out = []
            while True:
                if r.i >= len(r.d):
                    raise CBORError("truncated")
                if r.d[r.i] == 0xFF:
                    r.i += 1
                    return out
                out.append(_item(r, depth + 1))
        n, minimal = _arg(r, ai)
        if not minimal:
            r.nc("non-minimal length")
        if n > len(r.d) - r.i:
            raise CBORError("truncated")
        return [_item(r, depth + 1) for _ in range(n)]
    if major == 5:
        indefinite = ai == 31
        if indefinite:
            r.nc("indefinite-length map")
            n = None
        else:
            n, minimal = _arg(r, ai)
            if not minimal:
                r.nc("non-minimal length")
            if n > len(r.d) - r.i:
                raise CBORError("truncated")
        out = {}
        prev = None
        count = 0
        while True:
            if indefinite:
                if r.i >= len(r.d):
                    raise CBORError("truncated")
                if r.d[r.i] == 0xFF:
                    r.i += 1
                    break
            elif count == n:
                break
            start = r.i
            k = _item(r, depth + 1)
            kb = r.d[start:r.i]
            if prev is not None:
                if kb == prev:
                    r.nc("duplicate map key")
                elif (len(kb), kb) < (len(prev), prev):
                    r.nc("map keys out of order")
            prev = kb
            v = _item(r, depth + 1)
            try:
                if k in out:
                    r.nc("duplicate map key")
                out[k] = v
            except TypeError:
                raise CBORError("unhashable map key")
            count += 1
        return out
    if major == 6:
        if ai == 31:
            raise CBORError("indefinite tag")
        n, minimal = _arg(r, ai)
        r.nc("tag %d" % n)
        return Tag(n, _item(r, depth + 1))
    # major 7
    if ai < 20:
        r.nc("unassigned simple value")
        return Simple(ai)
    if ai == 20:
        return False
    if ai == 21:
        return True
    if ai == 22:
        return None
    if ai == 23:
        r.nc("undefined")
        return Undefined
    if ai == 24:
        n = r.take(1)[0]
        if n < 32:
            raise CBORError("simple value below 32 in two bytes")
        r.nc("unassigned simple value")
        return Simple(n)
    if ai in (25, 26, 27):
        raw = r.take({25: 2, 26: 4, 27: 8}[ai])
        x = struct.unpack({25: ">e", 26: ">f", 27: ">d"}[ai], raw)[0]
        if bytes([ib]) + raw != _float(x):
            r.nc("non-shortest or non-canonical float")
        return x
    if ai == 31:
        raise CBORError("unexpected break")
    raise CBORError("reserved simple encoding")


def decode_report(data, max_depth=64):
    """Decode one item covering all of data. Returns (value, violations). Raises CBORError if not
    well-formed."""
    r = _Reader(bytes(data), max_depth)
    v = _item(r, 1)
    if r.i != len(r.d):
        raise CBORError("trailing bytes after the item")
    return v, r.violations


def decode(data, max_depth=64):
    """Strict ECF decode: raises NonCanonical on the first violation."""
    v, viol = decode_report(data, max_depth)
    if viol:
        raise NonCanonical(viol[0])
    return v
