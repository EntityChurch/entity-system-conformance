"""AEAD_CHACHA20_POLY1305 (RFC 8439 §2.3, §2.4, §2.5, §2.6, §2.8), written from the RFC for the `ecs` binding's
cipher states. Pure Python: slow, and correct against the RFC's vectors (tests/test_substrate.py)."""

import hmac
import struct

MASK = 0xFFFFFFFF


def _rotl(v, c):
    return ((v << c) & MASK) | (v >> (32 - c))


def _block(key_words, counter, nonce_words):
    s = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574] + key_words + [counter & MASK] + nonce_words
    x = list(s)
    for _ in range(10):
        for a, b, c, d in ((0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15),
                           (0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14)):
            x[a] = (x[a] + x[b]) & MASK; x[d] = _rotl(x[d] ^ x[a], 16)
            x[c] = (x[c] + x[d]) & MASK; x[b] = _rotl(x[b] ^ x[c], 12)
            x[a] = (x[a] + x[b]) & MASK; x[d] = _rotl(x[d] ^ x[a], 8)
            x[c] = (x[c] + x[d]) & MASK; x[b] = _rotl(x[b] ^ x[c], 7)
    return struct.pack("<16I", *((x[i] + s[i]) & MASK for i in range(16)))


def chacha20(key, counter, nonce, data):
    """§2.4: data XOR the keystream from block `counter` on."""
    kw = list(struct.unpack("<8I", key))
    nw = list(struct.unpack("<3I", nonce))
    out = bytearray(len(data))
    for i in range(0, len(data), 64):
        ks = _block(kw, counter + i // 64, nw)
        chunk = data[i:i + 64]
        out[i:i + len(chunk)] = (int.from_bytes(chunk, "little") ^ int.from_bytes(ks[:len(chunk)], "little")
                                 ).to_bytes(len(chunk), "little")
    return bytes(out)


def poly1305(key, msg):
    """§2.5."""
    r = int.from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key[16:32], "little")
    p = (1 << 130) - 5
    acc = 0
    for i in range(0, len(msg), 16):
        n = int.from_bytes(msg[i:i + 16] + b"\x01", "little")
        acc = (acc + n) * r % p
    return ((acc + s) & ((1 << 128) - 1)).to_bytes(16, "little")


def _mac_data(aad, ct):
    pad = lambda b: b"\x00" * (-len(b) % 16)
    return aad + pad(aad) + ct + pad(ct) + struct.pack("<QQ", len(aad), len(ct))


def seal(key, nonce, plaintext, aad=b""):
    """§2.8: ciphertext ‖ 16-byte tag."""
    otk = chacha20(key, 0, nonce, bytes(32))
    ct = chacha20(key, 1, nonce, plaintext)
    return ct + poly1305(otk, _mac_data(aad, ct))


class TagError(Exception):
    pass


def open_(key, nonce, sealed, aad=b""):
    """§2.8 decryption: the plaintext, or TagError; nothing is decrypted before the tag verifies."""
    if len(sealed) < 16:
        raise TagError("shorter than a tag")
    ct, tag = sealed[:-16], sealed[-16:]
    otk = chacha20(key, 0, nonce, bytes(32))
    if not hmac.compare_digest(poly1305(otk, _mac_data(aad, ct)), tag):
        raise TagError("tag does not verify")
    return chacha20(key, 1, nonce, ct)
