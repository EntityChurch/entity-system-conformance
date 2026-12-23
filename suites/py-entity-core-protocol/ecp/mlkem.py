"""ML-KEM-768 (FIPS 203), written from the standard for the `ecs` binding's `e1` and `ekem1` tokens: KeyGen and
Decaps (the initiator's half), the encapsulation-key check of §7.2, and Encaps (for the round-trip test and for the
responder side of nothing — the suite is never a responder). Pure Python; not constant-time (ephemeral test keys).
Algorithm numbers are FIPS 203's."""

import hashlib
import secrets

N, Q, K, ETA1, ETA2, DU, DV = 256, 3329, 3, 2, 2, 10, 4


def _bitrev7(i):
    return int("{:07b}".format(i)[::-1], 2)


ZETAS = [pow(17, _bitrev7(i), Q) for i in range(128)]
GAMMAS = [pow(17, 2 * _bitrev7(i) + 1, Q) for i in range(128)]


# ---------------------------------------------------------------- hashes (§4.1)
def G(b):
    d = hashlib.sha3_512(b).digest()
    return d[:32], d[32:]


def H(b):
    return hashlib.sha3_256(b).digest()


def J(b):
    return hashlib.shake_256(b).digest(32)


def PRF(eta, s, b):
    return hashlib.shake_256(s + bytes([b])).digest(64 * eta)


# ---------------------------------------------------------------- encoding (§4.2.1)
def byte_encode(f, d):
    x = 0
    for i, a in enumerate(f):
        x |= (a & ((1 << d) - 1)) << (d * i)
    return x.to_bytes(32 * d, "little")


def byte_decode(b, d):
    x = int.from_bytes(b, "little")
    m = Q if d == 12 else (1 << d)
    return [((x >> (d * i)) & ((1 << d) - 1)) % m for i in range(N)]


def compress(x, d):
    return (((x << d) + Q // 2) // Q) % (1 << d)


def decompress(y, d):
    return (y * Q + (1 << (d - 1))) >> d


# ---------------------------------------------------------------- sampling (§4.2.2)
def sample_ntt(b):
    """Algorithm 7, over SHAKE128(b). The XOF is read by asking for a longer prefix when one is not enough."""
    n = 840
    while True:
        s = hashlib.shake_128(b).digest(n)
        a, j = [], 0
        while len(a) < N and j + 3 <= len(s):
            c0, c1, c2 = s[j], s[j + 1], s[j + 2]
            d1, d2 = c0 + 256 * (c1 % 16), c1 // 16 + 16 * c2
            if d1 < Q:
                a.append(d1)
            if d2 < Q and len(a) < N:
                a.append(d2)
            j += 3
        if len(a) == N:
            return a
        n *= 2


def sample_cbd(b, eta):
    """Algorithm 8."""
    x = int.from_bytes(b, "little")
    f = []
    for i in range(N):
        bits = x >> (2 * i * eta)
        u = sum((bits >> j) & 1 for j in range(eta))
        v = sum((bits >> (eta + j)) & 1 for j in range(eta))
        f.append((u - v) % Q)
    return f


# ---------------------------------------------------------------- NTT (§4.3)
def ntt(f):
    f = list(f)
    i, ln = 1, 128
    while ln >= 2:
        for start in range(0, N, 2 * ln):
            z = ZETAS[i]
            i += 1
            for j in range(start, start + ln):
                t = z * f[j + ln] % Q
                f[j + ln] = (f[j] - t) % Q
                f[j] = (f[j] + t) % Q
        ln //= 2
    return f


def ntt_inv(f):
    f = list(f)
    i, ln = 127, 2
    while ln <= 128:
        for start in range(0, N, 2 * ln):
            z = ZETAS[i]
            i -= 1
            for j in range(start, start + ln):
                t = f[j]
                f[j] = (t + f[j + ln]) % Q
                f[j + ln] = z * (f[j + ln] - t) % Q
        ln *= 2
    return [x * 3303 % Q for x in f]


def mul_ntt(f, g):
    """Algorithms 11, 12."""
    h = [0] * N
    for i in range(128):
        a0, a1, b0, b1 = f[2 * i], f[2 * i + 1], g[2 * i], g[2 * i + 1]
        h[2 * i] = (a0 * b0 + a1 * b1 * GAMMAS[i]) % Q
        h[2 * i + 1] = (a0 * b1 + a1 * b0) % Q
    return h


def _add(f, g):
    return [(a + b) % Q for a, b in zip(f, g)]


def _sub(f, g):
    return [(a - b) % Q for a, b in zip(f, g)]


def _matrix(rho):
    return [[sample_ntt(rho + bytes([j, i])) for j in range(K)] for i in range(K)]


# ---------------------------------------------------------------- K-PKE (§5)
def kpke_keygen(d):
    """Algorithm 13."""
    rho, sigma = G(d + bytes([K]))
    A = _matrix(rho)
    nonce = 0
    s, e = [], []
    for _ in range(K):
        s.append(sample_cbd(PRF(ETA1, sigma, nonce), ETA1)); nonce += 1
    for _ in range(K):
        e.append(sample_cbd(PRF(ETA1, sigma, nonce), ETA1)); nonce += 1
    sh, eh = [ntt(x) for x in s], [ntt(x) for x in e]
    th = []
    for i in range(K):
        acc = eh[i]
        for j in range(K):
            acc = _add(acc, mul_ntt(A[i][j], sh[j]))
        th.append(acc)
    ek = b"".join(byte_encode(t, 12) for t in th) + rho
    dk = b"".join(byte_encode(x, 12) for x in sh)
    return ek, dk


def kpke_encrypt(ek, m, r):
    """Algorithm 14."""
    th = [byte_decode(ek[384 * i:384 * (i + 1)], 12) for i in range(K)]
    A = _matrix(ek[384 * K:])
    nonce = 0
    y, e1 = [], []
    for _ in range(K):
        y.append(sample_cbd(PRF(ETA1, r, nonce), ETA1)); nonce += 1
    for _ in range(K):
        e1.append(sample_cbd(PRF(ETA2, r, nonce), ETA2)); nonce += 1
    e2 = sample_cbd(PRF(ETA2, r, nonce), ETA2)
    yh = [ntt(x) for x in y]
    u = []
    for i in range(K):
        acc = [0] * N
        for j in range(K):
            acc = _add(acc, mul_ntt(A[j][i], yh[j]))
        u.append(_add(ntt_inv(acc), e1[i]))
    mu = [decompress(b, 1) for b in byte_decode(m, 1)]
    acc = [0] * N
    for j in range(K):
        acc = _add(acc, mul_ntt(th[j], yh[j]))
    v = _add(_add(ntt_inv(acc), e2), mu)
    c1 = b"".join(byte_encode([compress(x, DU) for x in p], DU) for p in u)
    return c1 + byte_encode([compress(x, DV) for x in v], DV)


def kpke_decrypt(dk, c):
    """Algorithm 15."""
    n1 = 32 * DU
    u = [[decompress(x, DU) for x in byte_decode(c[n1 * i:n1 * (i + 1)], DU)] for i in range(K)]
    v = [decompress(x, DV) for x in byte_decode(c[n1 * K:], DV)]
    sh = [byte_decode(dk[384 * i:384 * (i + 1)], 12) for i in range(K)]
    acc = [0] * N
    for j in range(K):
        acc = _add(acc, mul_ntt(sh[j], ntt(u[j])))
    w = _sub(v, ntt_inv(acc))
    return byte_encode([compress(x, 1) for x in w], 1)


# ---------------------------------------------------------------- ML-KEM (§6, §7)
EK_LEN, DK_LEN, CT_LEN = 384 * K + 32, 768 * K + 96, 32 * (DU * K + DV)


def keygen(d=None, z=None):
    """Algorithms 16, 19: (ek, dk)."""
    d = d if d is not None else secrets.token_bytes(32)
    z = z if z is not None else secrets.token_bytes(32)
    ek, dk_pke = kpke_keygen(d)
    return ek, dk_pke + ek + H(ek) + z


def ek_check(ek):
    """§7.2's encapsulation-key check: 1,184 bytes, and ByteEncode12(ByteDecode12(ek[0:1152])) = ek[0:1152]."""
    if len(ek) != EK_LEN:
        return False
    return all(byte_encode(byte_decode(ek[384 * i:384 * (i + 1)], 12), 12) == ek[384 * i:384 * (i + 1)]
               for i in range(K))


def encaps(ek, m=None):
    """Algorithms 17, 20: (shared key, ciphertext)."""
    m = m if m is not None else secrets.token_bytes(32)
    key, r = G(m + H(ek))
    return key, kpke_encrypt(ek, m, r)


def decaps(dk, c):
    """Algorithms 18, 21, with implicit rejection."""
    dk_pke, ek = dk[:384 * K], dk[384 * K:768 * K + 32]
    h, z = dk[768 * K + 32:768 * K + 64], dk[768 * K + 64:]
    m = kpke_decrypt(dk_pke, c)
    key, r = G(m + h)
    if kpke_encrypt(ek, m, r) != c:
        return J(z + c)
    return key
