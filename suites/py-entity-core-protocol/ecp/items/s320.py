"""Check-set §3.20 — format codes and key types: the two registries, as a peer presents them and as they are computed.

Three items are driven over the wire. The rest are computations over §1.2 and §1.5's registries, run by the suite
against its own codec (peer_attributable=False): the corpus `test-vectors/crypto-agility/agility-vectors.cbor`, or the
tables themselves. Their `oracle_check` is provenance only, never agreement about a peer. `model.interpret`,
`model.construct_peer_id` and `model.chain_freeze_holds` are used by these items alone: an item over one of them
shows that the suite computes the rule, not that its wire path rests on it. CORE-PEER-HASH-BASIS-1's arms (i) and
(t) are computed the same way and are joined to no check.
"""

import hashlib
import os

from .. import cbor, chain, ed448, model, paths, session as S
from . import Result, arms_result, ctl, item
from .s32 import _ff, _auth, a0_control, first_frame, run_arm, score_refusal

SEC = "3.20"
VECTORS = os.path.join(paths.SPEC_DIR, "test-vectors", "crypto-agility", "agility-vectors.cbor")
FX_KEY = b"\xaa" * 64                       # the corpus fixture's synthetic key (§1.5, 0xFE)


def _vectors():
    with open(VECTORS, "rb") as f:
        return {v["id"]: v for v in cbor.decode(f.read())}


def _arm(name, ok, obs):
    return (name, "PASS" if ok else "FAIL", obs)


def _refused(fn, *a):
    try:
        fn(*a)
        return False
    except ValueError:
        return True


# ================================================================ over the wire

def _identity(env):
    pr = S.the_proof(env)
    pp = pr.get("data", {}).get("peer_id") if pr else None
    return pp, S.find_identity(env, pp)


def _j_key_type_string(env, s):
    pp, c = _identity(env)
    if c is None:
        return False, "no system/peer candidate derives the proof's peer_id"
    t = model.decode_peer_id(pp)
    kt = c["data"]["key_type"]
    want = model.KEY_TYPE_STRING.get(t[0]) if t else None
    if not isinstance(kt, str) or kt != want:
        return False, "key_type %r; the code the peer_id encodes names %r" % (kt, want)
    return True, "key_type is the text %r" % kt


@item("CORE-KEYTYPE-STRING-1", SEC, "format_agility/key_type_string_1")
def key_type_string(ctx):
    def as_int(m, s):
        _, c = _identity(m)
        c["data"]["key_type"] = 1
        S.rehash(c)
        S.rekey(m)

    def capital(m, s):
        _, c = _identity(m)
        c["data"]["key_type"] = "Ed25519"
        S.rehash(c)
        S.rekey(m)
    return _ff(ctx, _j_key_type_string, [("a_integer", as_int), ("b_not_lowercase", capital)],
               "the identity entity's key_type is its canonical text string")


def _j_prefix(env, s):
    pr = S.the_proof(env)
    pp = pr.get("data", {}).get("peer_id") if pr else None
    t = model.decode_peer_id(pp)
    if t is None:
        return False, "the proof's peer_id does not decode"
    kt, ht, digest = t
    cands = [e for e in (env.get("included") or {}).values()
             if isinstance(e, dict) and e.get("type") == "system/peer" and isinstance(e.get("data"), dict)]
    for c in cands:
        code = model.KEY_TYPE_CODES.get(c["data"].get("key_type"))
        pk = c["data"].get("public_key")
        if code is None or not isinstance(pk, bytes):
            continue
        want_ht = model.CANONICAL_HASH_TYPE.get(code)
        want_d = pk if want_ht == 0 else hashlib.sha256(pk).digest()
        if kt == code and ht == want_ht and digest == want_d:
            return True, "key_type %#x, hash_type %#x, digest per the canonical form" % (kt, ht)
    return False, "decoded (%#x, %#x, %d bytes) matches no identity candidate's canonical form" % (kt, ht, len(digest))


@item("CORE-KEYTYPE-PREFIX-1", SEC, "format_agility/key_type_prefix_1")
def key_type_prefix(ctx):
    def respell(prefix, digest_of):
        def mut(m, s):
            pr = S.the_proof(m)
            kt, ht, d = model.decode_peer_id(pr["data"]["peer_id"])
            pr["data"]["peer_id"] = model.b58encode(prefix + digest_of(d))
            S.rehash(pr)
            S.rekey(m)
        return mut
    return _ff(ctx, _j_prefix, [("a_key_type_02", respell(b"\x02\x00", lambda d: d)),
                                ("b_sha256_form", respell(b"\x01\x01", lambda d: hashlib.sha256(d).digest()))],
               "the peer_id is varint(key_type) ‖ varint(canonical hash_type) ‖ digest")


@item("CORE-AUTHN-PEERID-KEYTYPE-1", SEC, "format_agility/agility_unknown_1 (arm fd), "
      "session_layer/session_authenticate_wide_key_type_peer_id_400_unsupported (arms w2, w3, w9, w10)")
def authn_peer_id_key_type(ctx):
    digest = model.varint(0x01) + hashlib.sha256(ctx.ident.public).digest()
    fd = model.b58encode(model.varint(0xFD) + digest)
    r, _ = run_arm(ctx, _auth(ctx, peer_id=fd))
    out, obs = score_refusal(r, 400, "unsupported_key_type")
    if out == "FAIL" and isinstance(r, S.Response) and r.status == 401 and r.code == "identity_mismatch":
        out, obs["note"] = "inconclusive", "401 identity_mismatch: the peer verifies 0xFD by local agreement (§1.2)"
    arms = [("fd", out, obs)]
    # key-type varints wider than one byte: three that decode (§7.4 checks no form) and name no allocated key type,
    # step 7; and one of ten bytes, which does not decode (§7.3 One encoding), step 4
    for name, code, want in (("w2", model.varint(382), (400, "unsupported_key_type")),
                             ("w3", model.varint(16384), (400, "unsupported_key_type")),
                             ("w9", model.varint(1 << 56), (400, "unsupported_key_type")),
                             ("w10", b"\x80" * 9 + b"\x01", (400, "invalid_request"))):
        r, _ = run_arm(ctx, _auth(ctx, peer_id=model.b58encode(code + digest)))
        o_, ob = score_refusal(r, *want)
        arms.append((name, o_, dict(ob, key_type_varint=code.hex())))
    ok, cobs = a0_control(ctx)
    return arms_result(arms, ctl(True, ok, {"A0": cobs}),
                       "a peer_id encoding a key type the responder does not verify: 400 unsupported_key_type")


# ================================================================ computed: the corpus

@item("CORE-KEYTYPE-ED448-1", SEC, "crypto_agility/key_type_ed448_1", peer_attributable=False)
def key_type_ed448(ctx):
    v = _vectors()
    seed = v["key-type-ed448.1.pubkey"]["input"]
    pk = ed448.public_key(seed)
    pid = model.peer_id_from_parts(2, 1, hashlib.sha256(pk).digest())
    data = {"key_type": "ed448", "public_key": pk}
    e3 = v["key-type-ed448.3.system_peer_entity"]
    msg = v["key-type-ed448.4.signature"]["input"]["message"]
    sig = ed448.sign(seed, msg)
    arms = [_arm("pubkey", pk == v["key-type-ed448.1.pubkey"]["canonical"], {"pubkey": pk.hex()}),
            _arm("peer_id", pid == v["key-type-ed448.2.peer_id"]["canonical_base58"], {"peer_id": pid}),
            _arm("entity", cbor.encode(data) == e3["canonical_data_cbor"]
                 and model.peer_entity(pk, "ed448")["content_hash"] == e3["canonical_content_hash"], {}),
            _arm("signature", sig == v["key-type-ed448.4.signature"]["canonical"] and ed448.verify(pk, msg, sig),
                 {"signature": sig.hex()})]
    flipped = bytes([seed[0] ^ 1]) + seed[1:]
    differed = not ed448.verify(pk, msg[:-1] + bytes([msg[-1] ^ 1]), sig) and ed448.public_key(flipped) != pk
    return arms_result(arms, ctl(True, differed, {"altered_message_and_flipped_seed_refused": differed}),
                       "Ed448: key, peer_id, identity entity and signature equal the corpus")


@item("CORE-HASHFORMAT-SHA384-1", SEC, "crypto_agility/hash_format_sha_384_1", peer_attributable=False)
def hash_format_sha384(ctx):
    v = _vectors()
    etype, data = "primitive/string", "entity-core"
    h = model.content_hash_under(etype, data, 0x01)
    want = b"\x01" + hashlib.sha384(cbor.encode({"type": etype, "data": data})).digest()
    fx = v["hash-format-sha-384.1.inherited_sha256_pin"]
    arms = [_arm("c", h == want and len(h) == 49 and model.interpret(h) is None, {"hash": h.hex()}),
            _arm("f", model.peer_entity(FX_KEY, "experimental-test")["content_hash"] == fx["canonical_content_hash"], {}),
            _arm("p", _refused(model.peer_entity, FX_KEY, "experimental-test", 0x01), {})]
    h0 = model.content_hash_under(etype, data, 0x00)
    differed = model.interpret(h[:-1]) is not None and h0 != h and len(h0) == 33
    return arms_result(arms, ctl(True, differed, {"short_refused_and_0x00_differs": differed}),
                       "0x01 is SHA-384, 49 bytes, and a system/peer is never authored under it")


@item("CORE-VARINT-MULTIBYTE-1", SEC, "crypto_agility/varint_multibyte_1", peer_attributable=False)
def varint_multibyte(ctx):
    v = _vectors()["varint-multibyte.1"]
    m = v["input_format_code_varint"] + bytes(32)
    arms = [_arm("m", model.read_varint(m)[0] == v["input_decoded_integer"]
                 and model.interpret(m) == (v["expected_status"], v["expected_error_code"]), {"interpret": model.interpret(m)}),
            _arm("n", model.interpret(b"\x80\x00" + bytes(32)) == (400, "invalid_request"), {})]
    ok = model.interpret(b"\x00" + bytes(32)) is None
    return arms_result(arms, ctl(True, ok, {"floor_accepted": ok}), "two-byte format codes decode; 128 is unsupported")


@item("CORE-VARINT-RESERVED-FF-1", SEC, "crypto_agility/varint_reserved_ff_1", peer_attributable=False)
def varint_reserved_ff(ctx):
    v = _vectors()
    k = model.b58encode(v["varint-reserved-ff.1.key_type"]["input_key_type_varint"] + b"\x01" + bytes(32))
    hv = v["varint-reserved-ff.2.hash_format"]
    h = hv["input_format_code_varint"] + bytes(32)
    arms = [_arm("k", _refused(model.construct_peer_id, bytes(32), 255) and not model.is_canonical_peer_id(k), {}),
            _arm("h", model.interpret(h) == (hv["expected_status"], hv["expected_error_code"]), {"interpret": model.interpret(h)})]
    ok = model.is_canonical_peer_id(model.construct_peer_id(ctx.ident.public, 1)) and model.interpret(b"\x00" + bytes(32)) is None
    return arms_result(arms, ctl(True, ok, {"ed25519_and_floor_accepted": ok}), "255 is no key_type and no format code")


@item("CORE-FORMAT-CODE-INTERPRETATION-1", SEC, "format_agility/format_code_interpretation_1", peer_attributable=False)
def format_code_interpretation(ctx):
    v = _vectors()["format-code-interpretation.1"]
    h = v["input_format_code_byte"] + bytes(32)
    ok = model.interpret(h) == (v["expected_status"], v["expected_error_code"])
    ctl_ok = model.interpret(b"\x00" + bytes(32)) is None and model.interpret(b"\x01" + bytes(48)) is None
    return Result("PASS" if ok else "FAIL", "0x42 is an interpretation error: unsupported_content_hash_format",
                  {"interpret": model.interpret(h)}, ctl(True, ctl_ok, {"0x00_and_0x01_accepted": ctl_ok}))


@item("CORE-AGILITY-ENTITY-1", SEC, "format_agility/agility_entity_1", peer_attributable=False)
def agility_entity(ctx):
    fx = _vectors()["hash-format-sha-384.1.inherited_sha256_pin"]
    e = model.peer_entity(FX_KEY, "experimental-test")
    t = model.decode_peer_id(model.construct_peer_id(FX_KEY, 0xFE))
    ok = (e["data"]["key_type"] == "experimental-test" and e["content_hash"] == fx["canonical_content_hash"]
          and t == (254, 1, hashlib.sha256(FX_KEY).digest()))
    alt = model.content_hash("system/peer", {"public_key": FX_KEY, "key_type": 254})
    return Result("PASS" if ok else "FAIL", "the experimental-test identity entity and peer_id",
                  {"content_hash": e["content_hash"].hex(), "peer_id": t and [t[0], t[1]]},
                  ctl(True, alt != e["content_hash"], {"integer_key_type_hash_differs": alt != e["content_hash"]}))


# ================================================================ computed: the tables

@item("CORE-AGILITY-DECODE-1", SEC, "format_agility/agility_decode_1", peer_attributable=False)
def agility_decode(ctx):
    pid = model.construct_peer_id(FX_KEY, 0xFE)
    t = model.decode_peer_id(pid)
    ok = t is not None and t[:2] == (254, 1) and len(t[2]) == 32 and model.is_canonical_peer_id(pid)
    raw = model.b58decode(pid)
    fixed = (raw[0], raw[1], raw[2:])                  # the same bytes read as fixed one-byte fields
    differed = fixed != t and len(fixed[2]) == 33
    return Result("PASS" if ok else "FAIL", "a two-byte key_type varint decodes", {"decoded": t and [t[0], t[1]]},
                  ctl(True, differed, {"fixed_width_split": [fixed[0], fixed[1], len(fixed[2])]}))


@item("CORE-AGILITY-CANONICAL-1", SEC, "format_agility/agility_canonical_1", peer_attributable=False)
def agility_canonical(ctx):
    pk = ctx.ident.public
    e = model.decode_peer_id(model.construct_peer_id(pk, 1))
    x = model.decode_peer_id(model.construct_peer_id(FX_KEY, 0xFE))
    i = model.peer_id_from_parts(0xFE, 0x00, FX_KEY)
    arms = [_arm("e", e == (1, 0, pk), {}), _arm("x", x is not None and x[1] == 1, {}),
            _arm("i", not model.is_canonical_peer_id(i), {})]
    alt = model.peer_id_from_parts(1, 1, hashlib.sha256(pk).digest())
    return arms_result(arms, ctl(True, not model.is_canonical_peer_id(alt), {"ed25519_sha256_form_canonical": model.is_canonical_peer_id(alt)}),
                       "the canonical hash_type is the table's")


@item("CORE-LEGACY-MINT-1", SEC, "format_agility/legacy_mint_1", peer_attributable=False)
def legacy_mint(ctx):
    pk = ctx.ident.public
    j = model.peer_id_from_parts(1, 1, hashlib.sha256(pk).digest())
    arms = [_arm("c", _refused(model.construct_peer_id, pk, 1, 0x01), {}),
            _arm("j", not model.is_canonical_peer_id(j), {})]
    canon = model.construct_peer_id(pk, 1)
    ok = canon == ctx.ident.peer_id and model.is_canonical_peer_id(canon)
    return arms_result(arms, ctl(True, ok, {"canonical_constructed": ok}),
                       "the SHA-256 form of an Ed25519 key is not constructed and not a peer-id")


@item("CORE-AGILITY-PATTERN-1", SEC, "format_agility/agility_pattern_1", peer_attributable=False)
def agility_pattern(ctx):
    x = model.construct_peer_id(FX_KEY, 0xFE)
    r = chain.canonicalize("system/validate/agility-pattern-1", x)
    a = chain.canonicalize("/%s/system/x" % x, ctx.ident.peer_id)
    arms = [_arm("r", r == "/%s/system/validate/agility-pattern-1" % x, {"r": r}),
            _arm("a", a == "/%s/system/x" % x, {"a": a})]
    own = chain.canonicalize("system/validate/agility-pattern-1", ctx.ident.peer_id)
    return arms_result(arms, ctl(True, own != r, {"own_frame": own}),
                       "a peer-relative pattern resolves into a 0xFE peer's namespace; an absolute one passes through")


@item("CORE-CAP-FREEZE-1", SEC, "format_agility/cap_freeze_1", peer_attributable=False)
def cap_freeze(ctx):
    me = ctx.ident.peer_id
    root = {"granter": ctx.ident.hash, "grantee": ctx.ident.hash, "grants": [], "created_at": 0}
    r0 = model.content_hash("system/capability", root)
    leaf = dict(root, parent=r0)
    x = [r0, model.content_hash_under("system/capability", leaf, 0x01)]
    g1 = model.content_hash_under("system/peer", ctx.ident.peer["data"], 0x01)
    s = [r0, model.content_hash("system/capability", dict(leaf, grantee=g1))]
    ok = not model.chain_freeze_holds(x)
    return Result("PASS" if ok else "FAIL", "a chain whose links' own hashes cross format codes is refused",
                  {"link_formats": [model.hash_format(h) for h in x], "peer": me},
                  ctl(True, model.chain_freeze_holds(s), {"target_under_0x01_not_refused": model.chain_freeze_holds(s)}))


@item("CORE-PEER-HASH-BASIS-1", SEC, "peer_canonicalization/peer_canon_1_content_hash_invariance (arm w)")
def peer_hash_basis(ctx):
    def judge(env):
        _, c = _identity(env)
        if c is None:
            return False, "no identity candidate"
        ok = set(c["data"]) == {"public_key", "key_type"} and \
            c["content_hash"] == model.content_hash("system/peer", c["data"])
        return ok, "data %s, floor hash binds" % sorted(c["data"])
    s, ev = first_frame(ctx)
    try:
        if ev[0] != "frame":
            w, wobs, differed = "FAIL", {"event": ev[0]}, None
        else:
            ok, why = judge(s.first)
            w, wobs = ("PASS" if ok else "FAIL"), {"judgement": why}
            m = S.deep(s.first)
            _, c = _identity(m)
            if c is not None:
                c["data"]["peer_id"] = ctx.ident.peer_id
                S.rehash(c)
                S.rekey(m)
            differed = not judge(m)[0]
    finally:
        s.close()
    pk = ctx.ident.public
    h = model.peer_entity(pk, "ed25519")["content_hash"]
    spellings = [model.construct_peer_id(pk, 1), model.peer_id_from_parts(1, 1, hashlib.sha256(pk).digest())]
    # the identity-form spelling carries the key, so the entity rebuilt from it is the same entity, the same hash
    i_ok = model.content_hash("system/peer", {"public_key": model.decode_peer_id(spellings[0])[2],
                                              "key_type": "ed25519"}) == h and spellings[0] != spellings[1]
    three = model.entity("system/peer", {"public_key": pk, "key_type": "ed25519", "peer_id": spellings[0]})
    t_ok = model.hash_binds(three) and three["content_hash"] != h
    arms = [("w", w, wobs), _arm("i", i_ok, {"identity_hash": h.hex()}), _arm("t", t_ok, {"three_field_hash": three["content_hash"].hex()})]
    return arms_result(arms, ctl(differed is not None, differed, {"peer_id_member_added_judged_failing": differed},
                                 None if differed is not None else "no first frame to mutate"),
                       "the identity hash is a function of {public_key, key_type} alone")
