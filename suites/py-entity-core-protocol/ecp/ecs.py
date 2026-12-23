"""The `ecs` channel binding (ENTITY-CHANNEL-ECS.md 1.2), as an initiator over TCP.

    flight 1:  offer ‖ len16(M1) ‖ M1        offer = "ECS" 0x01 ‖ n ‖ n × (len ‖ suite name)
    flight 2:  0x00 ‖ len16(M2) ‖ M2 ‖ T…  |  k (retry under offer[k])  |  0xFF, then close
    suite:     Noise_NNhfs_25519+MLKEM768_ChaChaPoly_SHA256     -> e, e1     <- e, ee, ekem1
    prologue:  "entity-core-session/1" ‖ offer, and ‖ k after a retry
    T = len16 ‖ ChaCha20-Poly1305(type ‖ body), AD empty, nonce = the count of messages in that direction
    binding value = h, the final handshake hash

Noise (revision 34) §5's symmetric state, with this binding's KEM tokens (§2). Primitives: x25519.py (RFC 7748),
chachapoly.py (RFC 8439), mlkem.py (FIPS 203), each tested against its published vectors.
"""

import hashlib
import hmac
import secrets
import time

from . import chachapoly, mlkem, plain, x25519

SUITE = b"Noise_NNhfs_25519+MLKEM768_ChaChaPoly_SHA256"
PROLOGUE = b"entity-core-session/1"
MAGIC = b"ECS\x01"
M1_LEN, M2_LEN = 32 + mlkem.EK_LEN, 32 + mlkem.CT_LEN + 16 + 16
MAX_DATA = 65518
DATA, CLOSE = plain.DATA, plain.CLOSE


def offer_bytes(names):
    out = bytearray(MAGIC + bytes([len(names)]))
    for n in names:
        out += bytes([len(n)]) + n
    return bytes(out)


def _nonce(n):
    return b"\x00" * 4 + n.to_bytes(8, "little")


class Cipher:
    """Noise CipherState over ChaChaPoly."""

    def __init__(self, k=None):
        self.k, self.n = k, 0

    def seal(self, pt, ad=b""):
        if self.k is None:
            return pt
        c = chachapoly.seal(self.k, _nonce(self.n), pt, ad)
        self.n += 1
        return c

    def open(self, c, ad=b""):
        if self.k is None:
            return c
        p = chachapoly.open_(self.k, _nonce(self.n), c, ad)
        self.n += 1
        return p


def _hkdf(ck, ikm, n):
    tk = hmac.new(ck, ikm, hashlib.sha256).digest()
    o1 = hmac.new(tk, b"\x01", hashlib.sha256).digest()
    o2 = hmac.new(tk, o1 + b"\x02", hashlib.sha256).digest()
    return (o1, o2) if n == 2 else (o1, o2, hmac.new(tk, o2 + b"\x03", hashlib.sha256).digest())


class Symmetric:
    """Noise SymmetricState (§5.2)."""

    def __init__(self, name):
        self.h = name.ljust(32, b"\x00") if len(name) <= 32 else hashlib.sha256(name).digest()
        self.ck = self.h
        self.c = Cipher()

    def mix_hash(self, d):
        self.h = hashlib.sha256(self.h + d).digest()

    def mix_key(self, ikm):
        self.ck, k = _hkdf(self.ck, ikm, 2)
        self.c = Cipher(k)

    def encrypt_and_hash(self, pt):
        c = self.c.seal(pt, self.h)
        self.mix_hash(c)
        return c

    def decrypt_and_hash(self, c):
        p = self.c.open(c, self.h)
        self.mix_hash(c)
        return p

    def split(self):
        k1, k2 = _hkdf(self.ck, b"", 2)
        return Cipher(k1), Cipher(k2)


class HandshakeFailed(Exception):
    pass


class Initiator:
    """One NNhfs handshake as the initiator: m1() then read_m2(M2). Fresh ephemerals per instance (§2); `keys`
    reuses another instance's, only for the suite's self-check that a changed prologue fails a tag."""

    def __init__(self, prologue, keys=None):
        self.sym = Symmetric(SUITE)
        self.sym.mix_hash(prologue)
        if keys is None:
            self.e = secrets.token_bytes(32)
            self.ek, self.dk = mlkem.keygen()
        else:
            self.e, self.ek, self.dk = keys

    def keys(self):
        return self.e, self.ek, self.dk

    def m1(self):
        e_pub = x25519.public(self.e)
        self.sym.mix_hash(e_pub)                       # e
        c = self.sym.encrypt_and_hash(self.ek)         # e1: no key yet, so in the clear, into h
        return e_pub + c + self.sym.encrypt_and_hash(b"")

    def read_m2(self, m2):
        if len(m2) != M2_LEN:
            raise HandshakeFailed("M2 is %d bytes, not %d" % (len(m2), M2_LEN))
        re = m2[:32]
        self.sym.mix_hash(re)                          # e
        dh = x25519.x25519(self.e, re)                 # ee
        if dh == bytes(32):
            raise HandshakeFailed("all-zero X25519 output")
        self.sym.mix_key(dh)
        try:
            ct = self.sym.decrypt_and_hash(m2[32:32 + mlkem.CT_LEN + 16])   # ekem1
            self.sym.mix_key(mlkem.decaps(self.dk, ct))
            payload = self.sym.decrypt_and_hash(m2[32 + mlkem.CT_LEN + 16:])
        except chachapoly.TagError as e:
            raise HandshakeFailed("M2: %s" % e)
        if payload:
            raise HandshakeFailed("M2 payload is not empty")
        send, recv = self.sym.split()
        return self.sym.h, send, recv


class Channel(plain.Channel):
    """The ecs channel: the exchange, then protected transport messages and the frame stream above them.
    `offer` is the list of suite names sent; the suite's own is offered alone unless an item says otherwise."""

    def __init__(self, addr, offer=None, timeout=5.0, r_i=None, first_m1=None):
        super().__init__(addr, r_i=b"", timeout=timeout)
        self.offer = offer if offer is not None else [SUITE]
        self.first_m1 = first_m1        # M1 bytes sent under an unsupported offer[0] (skipped by its len16)
        self.prologue = None            # the prologue the completed handshake ran under
        self.m2 = None                  # the M2 it processed, and the handshake that processed it
        self.hs = None
        self.send_c = self.recv_c = None
        self.flight2 = None             # what the responder answered: ('ok',) | ('retry', k) | ('none',) | ...
        self.retried = False
        self.protection_failed = False

    def _flight1(self, prologue):
        """M1 is built under this suite whatever offer[0] names: under an unsupported offer[0] the responder skips
        it by its len16 (§2), so only its length is read."""
        hs = Initiator(prologue)
        m1 = hs.m1()
        return hs, len(m1).to_bytes(2, "big") + m1

    def open(self, deadline):
        offer = offer_bytes(self.offer)
        prologue = PROLOGUE + offer
        hs, f1 = self._flight1(prologue)
        if self.first_m1 is not None:
            f1 = len(self.first_m1).to_bytes(2, "big") + self.first_m1
        self.conn.send(offer + f1)
        b = self.conn.read_exact(1, deadline)
        if b is None:
            self.flight2 = ("eof",) if self.conn.eof else ("timeout",)
            return False
        if 0x01 <= b[0] <= 0x0F:
            k = b[0]
            self.flight2 = ("retry", k)
            if k >= len(self.offer) or self.offer[k] != SUITE:
                return False
            self.retried = True
            prologue = prologue + bytes([k])
            hs, f1 = self._flight1(prologue)
            self.conn.send(f1)
            b = self.conn.read_exact(1, deadline)
            if b is None or b[0] != 0x00:
                self.flight2 = ("after-retry", b)
                return False
        elif b[0] == 0xFF:
            self.flight2 = ("none",)
            return False
        elif b[0] != 0x00:
            self.flight2 = ("byte", b[0])
            return False
        n = self.conn.read_exact(2, deadline)
        m2 = self.conn.read_exact(int.from_bytes(n, "big"), deadline) if n is not None else None
        if m2 is None:
            self.flight2 = ("truncated M2",)
            return False
        self.prologue, self.m2, self.hs = prologue, m2, hs
        try:
            self.binding, self.send_c, self.recv_c = hs.read_m2(m2)
        except HandshakeFailed as e:
            self.flight2 = ("failed", str(e))
            return False
        self.flight2 = self.flight2 if self.retried else ("ok",)
        return True

    # -- transport messages (§3)
    def protect(self, mtype, body=b""):
        c = self.send_c.seal(bytes([mtype]) + body)
        return len(c).to_bytes(2, "big") + c

    def seal_frame(self, cbor_bytes, close_after=False):
        """The protected transport messages carrying one frame, each a separate T, consuming their nonces."""
        stream = plain.frame(cbor_bytes)
        out = [self.protect(DATA, stream[i:i + MAX_DATA]) for i in range(0, max(len(stream), 1), MAX_DATA)]
        if close_after:
            out.append(self.protect(CLOSE))
        return out

    def send_frame(self, cbor_bytes, close_after=False):
        return self.conn.send(b"".join(self.seal_frame(cbor_bytes, close_after)))

    def send_close(self):
        return self.conn.send(self.protect(CLOSE))

    def _pump(self, deadline):
        # as plain.Channel._pump: nothing is consumed until the whole T is in; truncated only at the stream's end
        hdr = self.conn.peek(2, deadline)
        if hdr is None:
            if self.conn.eof and self.conn.buf:
                self.malformed.append("truncated transport message")
                self.conn.buf.clear()
            return "eof" if self.conn.eof else "timeout"
        n = int.from_bytes(hdr, "big")
        if n < 17:
            del self.conn.buf[:2]
            self.malformed.append("ciphertext of %d bytes (17 at least)" % n)
            return "malformed"
        whole = self.conn.peek(2 + n, deadline)
        if whole is None:
            if self.conn.eof:
                self.malformed.append("truncated transport message")
                self.conn.buf.clear()
                return "eof"
            return "timeout"
        del self.conn.buf[:2 + n]
        c = whole[2:]
        try:
            m = self.recv_c.open(c)
        except chachapoly.TagError:
            self.protection_failed = True
            self.malformed.append("a transport message failed to decrypt")
            return "malformed"
        self.messages_seen += 1
        if self.peer_closed:
            self.after_close_bytes += 2 + n
            self.malformed.append("message after the peer's CLOSE")
        t, body = m[0], m[1:]
        if t == DATA:
            self.fstream += body
            return "data"
        if t == CLOSE:
            if body:
                self.malformed.append("CLOSE with a body")
            self.peer_closed = True
            return "close"
        self.malformed.append("unknown transport type 0x%02x" % t)
        return "malformed"
