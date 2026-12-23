"""Ed25519, from RFC 8032 §5.1, with the strict verification ENTITY-CORE-PROTOCOL.md 0.8.3.40 §7.3 fixes.

Signing is §5.1.6 (deterministic). Verification is §5.1.7 with exactly these refusals (§7.3):
S >= L; a non-canonical encoding of A or R (y >= p, or x = 0 with the sign bit set) or one that decodes to no
point; A or R of small order ([8]P is the identity); and the cofactorless equation [S]B = R + [k]A failing.
SHA-512 is hashlib's (stdlib); everything else is here.
"""

import hashlib

p = 2 ** 255 - 19
L = 2 ** 252 + 27742317777372353535851937790883648493
d = (-121665 * pow(121666, p - 2, p)) % p
SQRT_M1 = pow(2, (p - 1) // 4, p)


def _sha512(b):
    return hashlib.sha512(b).digest()


# extended coordinates (X, Y, Z, T), x = X/Z, y = Y/Z, x*y = T/Z
def _add(P, Q):
    A = (P[1] - P[0]) * (Q[1] - Q[0]) % p
    B = (P[1] + P[0]) * (Q[1] + Q[0]) % p
    C = 2 * P[3] * Q[3] * d % p
    D = 2 * P[2] * Q[2] % p
    E, F, G, H = B - A, D - C, D + C, B + A
    return (E * F % p, G * H % p, F * G % p, E * H % p)


def _mul(s, P):
    Q = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            Q = _add(Q, P)
        P = _add(P, P)
        s >>= 1
    return Q


def _equal(P, Q):
    return (P[0] * Q[2] - Q[0] * P[2]) % p == 0 and (P[1] * Q[2] - Q[1] * P[2]) % p == 0


def _is_identity(P):
    return P[0] % p == 0 and (P[1] - P[2]) % p == 0


def _recover_x(y, sign):
    if y >= p:
        return None
    x2 = (y * y - 1) * pow(d * y * y + 1, p - 2, p) % p
    if x2 == 0:
        if sign:
            return None
        return 0
    x = pow(x2, (p + 3) // 8, p)
    if (x * x - x2) % p != 0:
        x = x * SQRT_M1 % p
    if (x * x - x2) % p != 0:
        return None
    if (x & 1) != sign:
        x = p - x
    return x


def point_decompress(s):
    """None when the 32 bytes are not a canonical encoding of a curve point."""
    if len(s) != 32:
        return None
    y = int.from_bytes(s, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, x * y % p)


def point_compress(P):
    zinv = pow(P[2], p - 2, p)
    x = P[0] * zinv % p
    y = P[1] * zinv % p
    return int.to_bytes(y | ((x & 1) << 255), 32, "little")


G_Y = 4 * pow(5, p - 2, p) % p
G = (_recover_x(G_Y, 0), G_Y, 1, _recover_x(G_Y, 0) * G_Y % p)


def _expand(secret):
    if len(secret) != 32:
        raise ValueError("Ed25519 secret key is 32 bytes")
    h = _sha512(secret)
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a, h[32:]


def public_key(secret):
    a, _ = _expand(secret)
    return point_compress(_mul(a, G))


def sign(secret, msg):
    a, prefix = _expand(secret)
    A = point_compress(_mul(a, G))
    r = int.from_bytes(_sha512(prefix + msg), "little") % L
    R = point_compress(_mul(r, G))
    k = int.from_bytes(_sha512(R + A + msg), "little") % L
    S = (r + k * a) % L
    return R + int.to_bytes(S, 32, "little")


def _small_order(P):
    return _is_identity(_mul(8, P))


def verify(public, msg, signature):
    """§7.3 strict verification. Returns True or False; never raises on bad input."""
    if not isinstance(public, (bytes, bytearray)) or not isinstance(signature, (bytes, bytearray)):
        return False
    if len(public) != 32 or len(signature) != 64:
        return False
    A = point_decompress(bytes(public))
    if A is None:
        return False
    Rb = bytes(signature[:32])
    R = point_decompress(Rb)
    if R is None:
        return False
    S = int.from_bytes(signature[32:], "little")
    if S >= L:
        return False
    if _small_order(A) or _small_order(R):
        return False
    k = int.from_bytes(_sha512(Rb + bytes(public) + msg), "little") % L
    return _equal(_mul(S, G), _add(R, _mul(k, A)))


# ---- constructions the suite needs to build deliberately non-conformant or edge signatures (check-set §3.10
# CORE-SIGNATURE-STRICT-1); every one is computed here from RFC 8032 §5.1, never copied.

IDENTITY_ENC = b"\x01" + bytes(31)          # the neutral point (0, 1), encoded


def secret_scalar(secret):
    """a: the clamped scalar of an RFC 8032 secret key (§5.1.5)."""
    return _expand(secret)[0]


def k_full(Rb, Ab, msg):
    """k as RFC 8032 §5.1.7 step 2 states it: the 64-octet SHA-512 digest as an integer, not reduced."""
    return int.from_bytes(_sha512(Rb + Ab + msg), "little")


def base_mul(s):
    return point_compress(_mul(s, G))


def order8_point():
    """A point of order exactly 8: [L]P for a curve point P lies in the 8-torsion; keep one whose [4] is not the
    identity."""
    y = 2
    while True:
        y += 1
        for sign in (0, 1):
            x = _recover_x(y, sign)
            if x is None:
                continue
            P = (x, y, 1, x * y % p)
            T = _mul(L, P)
            if not _is_identity(_mul(4, T)) and _is_identity(_mul(8, T)):
                return T


def add_enc(Pb, Q):
    return point_compress(_add(point_decompress(Pb), Q))


NONCANON_IDENTITY = (p + 1).to_bytes(32, "little")   # y = p + 1: the neutral point, its y not below p


def no_point_enc():
    """32 bytes, y below p and sign 0, for which no x is on the curve (§7.3, "decodes to no point")."""
    y = 2
    while _recover_x(y, 0) is not None:
        y += 1
    return y.to_bytes(32, "little")


def order8_enc():
    return point_compress(order8_point())


def equation_holds(Ab, msg, signature, cofactor=1):
    """Whether [c·S]B = [c]R + [c·k]A, decoding A and R leniently (y reduced mod p, small order allowed): the
    suite's own check that a refused construction is refused for the reason its arm names, and for no other."""
    def lenient(b):
        y = int.from_bytes(b, "little")
        sign, y = y >> 255, (y & ((1 << 255) - 1)) % p
        x = _recover_x(y, sign)
        return None if x is None else (x, y, 1, x * y % p)
    A, R = lenient(Ab), lenient(signature[:32])
    if A is None or R is None:
        return False
    S = int.from_bytes(signature[32:], "little") % L
    k = int.from_bytes(_sha512(bytes(signature[:32]) + bytes(Ab) + msg), "little") % L
    return _equal(_mul(cofactor, _mul(S, G)), _mul(cofactor, _add(R, _mul(k, A))))
