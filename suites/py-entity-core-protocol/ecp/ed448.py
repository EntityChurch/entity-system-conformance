"""Ed448 (RFC 8032 §5.2), pure Python 3 stdlib, written from the RFC: sign and verify for the pure variant, empty
context. Affine arithmetic with inversion by Fermat; slow and simple, which is the point."""

import hashlib

P = 2 ** 448 - 2 ** 224 - 1
D = P - 39081                                    # d = -39081
L = 2 ** 446 - 13818066809895115352007386748515426880336692474882178609894547503885
BX = 224580040295924300187604334099896036246789641632564134246125461686950415467406032909029192869357953282578032075146446173674602635247710
BY = 298819210078481492676017930443930673437544040154080242095928241372331506189835876003536878655418784733982303233503462500531545062832660
B = (BX, BY)
O = (0, 1)
N = 57                                           # octets in a key, half a signature


def _inv(x):
    return pow(x, P - 2, P)


def add(p1, p2):
    (x1, y1), (x2, y2) = p1, p2
    t = D * x1 * x2 * y1 * y2 % P
    return ((x1 * y2 + y1 * x2) * _inv(1 + t) % P, (y1 * y2 - x1 * x2) * _inv(1 - t) % P)


def mul(k, pt):
    q = O
    while k:
        if k & 1:
            q = add(q, pt)
        pt = add(pt, pt)
        k >>= 1
    return q


def on_curve(pt):
    x, y = pt
    return (x * x + y * y - 1 - D * x * x * y * y) % P == 0


def encode(pt):
    x, y = pt
    return (y | ((x & 1) << 455)).to_bytes(N, "little")


def decode(b):
    if len(b) != N:
        return None
    v = int.from_bytes(b, "little")
    sign, y = v >> 455, v & ((1 << 455) - 1)
    if y >= P:
        return None
    u, w = (y * y - 1) % P, (D * y * y - 1) % P
    x2 = u * _inv(w) % P
    x = pow(x2, (P + 1) // 4, P)
    if x * x % P != x2:
        return None
    if x == 0 and sign:
        return None
    if x & 1 != sign:
        x = P - x
    return (x, y)


def _h(*parts):
    return hashlib.shake_256(b"SigEd448" + bytes([0, 0]) + b"".join(parts)).digest(114)


def _expand(seed):
    h = bytearray(hashlib.shake_256(seed).digest(114))
    a = h[:N]
    a[0] &= 0xFC
    a[56] = 0
    a[55] |= 0x80
    return int.from_bytes(a, "little"), bytes(h[N:])


def public_key(seed):
    s, _ = _expand(seed)
    return encode(mul(s, B))


def sign(seed, msg):
    s, prefix = _expand(seed)
    a = encode(mul(s, B))
    r = int.from_bytes(_h(prefix, msg), "little") % L
    rb = encode(mul(r, B))
    k = int.from_bytes(_h(rb, a, msg), "little") % L
    return rb + ((r + k * s) % L).to_bytes(N, "little")


def verify(pub, msg, sig):
    if len(sig) != 2 * N:
        return False
    a, r = decode(pub), decode(sig[:N])
    s = int.from_bytes(sig[N:], "little")
    if a is None or r is None or s >= L:
        return False
    k = int.from_bytes(_h(sig[:N], pub, msg), "little") % L
    return mul(4 * s, B) == add(mul(4, r), mul(4 * k, a))
