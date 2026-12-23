"""Entities, content hashes, peer-ids, envelope names, signatures — ENTITY-CORE-PROTOCOL.md 0.8.4 §1.1-§1.5,
§3.1-§3.5, §7.1-§7.4, §8.5; ENTITY-CBOR-ENCODING.md §5.3."""

import hashlib

from . import cbor, ed25519

B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"  # §8.5
KEY_TYPE_CODES = {"ed25519": 1, "ed448": 2, "ml-dsa-65": 3, "slh-dsa-sha2-128s": 4, "ml-dsa-44": 5,
                  "ml-dsa-87": 6, "falcon-512": 7, "slh-dsa-sha2-192s": 8, "secp256k1": 9, "p-256": 10,
                  "experimental-test": 0xFE}  # §1.5 two-layer table
CANONICAL_HASH_TYPE = {1: 0, 2: 1, 3: 1, 4: 0, 5: 1, 6: 1, 7: 1, 8: 1, 9: 0, 10: 0, 0xFE: 1}  # §1.5
PUBKEY_LEN = {1: 32, 2: 57, 3: 1952, 4: 32, 5: 1312, 6: 2592, 7: 897, 8: 48, 9: 33, 10: 33, 0xFE: 64}
# §1.5 key_type seed table at 0.8.4: ALLOCATED means listed with a status other than Reserved (§5.2
# is_canonical_peer_id) — Production 0x01, Validated 0x02, Allocated 0x03, Experimental 0xF0-0xFD and 0xFE.
# HAS_DECLARED_FORM is the canonical-form table (reserved codes included, §5.2 has_declared_form).
ALLOCATED_KEY_TYPES = {0x01, 0x02, 0x03, 0xFE} | set(range(0xF0, 0xFE))
HAS_DECLARED_FORM = set(CANONICAL_HASH_TYPE)
# §1.2 hash-format digest widths for allocated (non-reserved) codes the suite knows
FORMAT_DIGEST = {0x00: 32, 0x01: 48, 0x03: 32}


# ---------------------------------------------------------------- varint, base58

def varint(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def read_varint(b, i=0):
    """(value, next index) or None when malformed (§7.3: minimal, at most nine bytes)."""
    n = 0
    shift = 0
    start = i
    while True:
        if i >= len(b) or i - start >= 9:
            return None
        c = b[i]
        n |= (c & 0x7F) << shift
        i += 1
        if not c & 0x80:
            break
        shift += 7
    if i - start > 1 and b[i - 1] == 0:
        return None
    return n, i


def b58encode(b):
    n = int.from_bytes(b, "big")
    out = []
    while n:
        n, r = divmod(n, 58)
        out.append(B58[r])
    pad = len(b) - len(b.lstrip(b"\x00"))
    return "1" * pad + "".join(reversed(out))


def b58decode(s):
    """bytes, or None if s holds a character outside the Bitcoin alphabet."""
    n = 0
    for ch in s:
        k = B58.find(ch)
        if k < 0:
            return None
        n = n * 58 + k
    pad = len(s) - len(s.lstrip("1"))
    body = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    return b"\x00" * pad + body


def peer_id_from_parts(key_type, hash_type, digest):
    return b58encode(varint(key_type) + varint(hash_type) + digest)


def derive_peer_id(public_key, key_type_code=1):
    """§7.4 derive_peer_id, canonical form per §1.5."""
    ht = CANONICAL_HASH_TYPE[key_type_code]
    digest = public_key if ht == 0 else hashlib.sha256(public_key).digest()
    return peer_id_from_parts(key_type_code, ht, digest)


def decode_peer_id(p):
    """§7.4 decode_peer_id: (key_type, hash_type, digest) or None."""
    if not isinstance(p, str):
        return None
    b = b58decode(p)
    if b is None:
        return None
    a = read_varint(b, 0)
    if a is None:
        return None
    kt, i = a
    c = read_varint(b, i)
    if c is None:
        return None
    ht, j = c
    digest = b[j:]
    if not digest:
        return None
    return kt, ht, digest


def is_canonical_peer_id(p):
    """§5.2 / §1.5: decodes, key_type allocated, canonical hash_type, the digest length that hash_type fixes."""
    t = decode_peer_id(p)
    if t is None:
        return False
    kt, ht, digest = t
    if kt not in ALLOCATED_KEY_TYPES or kt not in CANONICAL_HASH_TYPE or CANONICAL_HASH_TYPE[kt] != ht:
        return False
    want = PUBKEY_LEN[kt] if ht == 0 else 32
    return len(digest) == want


def peer_id_of(peer_entity_data):
    """§7.4 peer_id_of over a system/peer's data, or None."""
    if not isinstance(peer_entity_data, dict):
        return None
    kt = peer_entity_data.get("key_type")
    pk = peer_entity_data.get("public_key")
    code = KEY_TYPE_CODES.get(kt) if isinstance(kt, str) else None
    if code is None or not isinstance(pk, bytes):
        return None
    return derive_peer_id(pk, code)


# ---------------------------------------------------------------- hashes and entities

def content_hash(etype, data, fmt=0x00):
    """§7.1; fmt other than 0x00 only for building deliberate mutations (its digest is still SHA-256)."""
    return varint(fmt) + hashlib.sha256(cbor.encode({"type": etype, "data": data})).digest()


def entity(etype, data, fmt=0x00):
    return {"type": etype, "data": data, "content_hash": content_hash(etype, data, fmt)}


def hash_binds(ent):
    """True when ent is an entity map whose content_hash is the floor hash of its {type, data}."""
    if not isinstance(ent, dict) or set(ent.keys()) != {"type", "data", "content_hash"}:
        return False
    if not isinstance(ent["type"], str):
        return False
    try:
        return ent["content_hash"] == content_hash(ent["type"], ent["data"])
    except (TypeError, ValueError):
        return False


def hash_format(h):
    """The leading varint of a system/hash, or None."""
    if not isinstance(h, bytes):
        return None
    a = read_varint(h, 0)
    return None if a is None else a[0]


def envelope_name(root_hash, included_keys):
    """ENTITY-CBOR-ENCODING.md §5.3: 0x00 ‖ SHA-256(ECF([root.content_hash, key_1, ...])) with keys in §4.1 order."""
    keys = cbor.key_order([cbor.encode(k) for k in included_keys])
    pre = cbor._head(4, 1 + len(keys)) + cbor.encode(root_hash) + b"".join(keys)
    return b"\x00" + hashlib.sha256(pre).digest()


def name_of(env):
    return envelope_name(env["root"]["content_hash"], list(env.get("included", {}).keys()))


def make_envelope(root, included_entities=()):
    env = {"root": root}
    inc = {}
    for e in included_entities:
        inc[e["content_hash"]] = e
    if inc:
        env["included"] = inc
    return env


# ---------------------------------------------------------------- identity

class Identity:
    """An Ed25519 identity the suite holds: key, its system/peer entity (§3.5, floor hash), its peer-id."""

    def __init__(self, seed):
        self.seed = seed
        self.public = ed25519.public_key(seed)
        self.peer = entity("system/peer", {"public_key": self.public, "key_type": "ed25519"})
        self.hash = self.peer["content_hash"]
        self.peer_id = derive_peer_id(self.public, 1)

    def sign_hash(self, h):
        return ed25519.sign(self.seed, h)

    def signature_entity(self, target, signer=None, sig=None):
        """A system/signature over `target` (§3.5, §7.3); signer and bytes may be overridden for mutations."""
        if sig is None:
            sig = self.sign_hash(target)
        return entity("system/signature", {"target": target, "signer": signer or self.hash, "signature": sig})


def signature_verifies(target_hash, signer_hash, signer_entity, included):
    """§5.2 signature_verifies: ANY signature in included with this target and signer verifies under the
    signer entity's key. signer_entity is a system/peer entity (or its data)."""
    data = signer_entity.get("data", signer_entity) if isinstance(signer_entity, dict) else None
    if not isinstance(data, dict) or data.get("key_type") != "ed25519":
        return False
    pk = data.get("public_key")
    for _, e in (included or {}).items():
        if isinstance(e, dict) and e.get("type") == "system/signature" and isinstance(e.get("data"), dict):
            sd = e["data"]
            if sd.get("target") == target_hash and sd.get("signer") == signer_hash:
                if isinstance(sd.get("signature"), bytes) and ed25519.verify(pk, target_hash, sd["signature"]):
                    return True
    return False


# ---------------------------------------------------------------- the two registries (§1.2, §1.5), as computed

# §1.2's table: the digest function and width of each code the suite computes under
DIGEST_OF = {0x00: (hashlib.sha256, 32), 0x01: (hashlib.sha384, 48)}
KEY_TYPE_STRING = {v: k for k, v in KEY_TYPE_CODES.items()}       # §1.5 two-layer table, code -> string


def content_hash_under(etype, data, code):
    """§1.2 content_hash(entity): varint(code) + the code's digest of ECF({type, data})."""
    fn, _ = DIGEST_OF[code]
    return varint(code) + fn(cbor.encode({"type": etype, "data": data})).digest()


def interpret(h, supported=(0x00, 0x01)):
    """§1.2 format-code interpretation of a system/hash: None when accepted, else (status, code)."""
    a = read_varint(h, 0) if isinstance(h, bytes) else None
    if a is None:
        return 400, "invalid_request"                              # §7.3: not a minimal varint
    code, i = a
    if code not in supported:
        return 400, "unsupported_content_hash_format"
    if len(h) - i != DIGEST_OF[code][1]:
        return 400, "unsupported_content_hash_format"              # §1.2: length must match the code
    return None


def construct_peer_id(public_key, key_type_code, hash_type=None):
    """A peer-id, only in the one form §1.5 admits; raises ValueError for any other (§1.5 One form per key_type)."""
    if key_type_code not in CANONICAL_HASH_TYPE or key_type_code not in ALLOCATED_KEY_TYPES:
        raise ValueError("key_type %d has no canonical form" % key_type_code)
    ht = CANONICAL_HASH_TYPE[key_type_code]
    if hash_type is not None and hash_type != ht:
        raise ValueError("hash_type %d is not key_type %d's canonical form" % (hash_type, key_type_code))
    return derive_peer_id(public_key, key_type_code)


def peer_entity(public_key, key_type, code=0x00):
    """The system/peer identity entity, pinned to the floor (§4.5a item 1a); raises ValueError under any other code."""
    if code != 0x00:
        raise ValueError("a system/peer is authored under 0x00 only (§4.5a item 1a)")
    return entity("system/peer", {"public_key": public_key, "key_type": key_type})


def chain_freeze_holds(link_hashes):
    """§5.3 cap-chain format-code freeze over the links' own content hashes (no re-signing event is modelled)."""
    return len({hash_format(h) for h in link_hashes}) == 1
