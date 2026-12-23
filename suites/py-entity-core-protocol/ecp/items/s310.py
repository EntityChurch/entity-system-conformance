"""Check-set §3.10 (0.10, reading ENTITY-CORE-PROTOCOL.md 0.8.4.14) — signatures: what is verified, kept and carried;
handshake tokens; token form; `audience`.

Check set 0.10 retires CORE-GRANT-REPLACED-4, CORE-GRANT-REPLACED-5 and CORE-HANDSHAKE-DIALER-REPLACED-1 (0.8.4.14 §4.2:
"A mint revokes nothing"). Their functions below still assert the 0.8.4 rule, are kept unchanged and are NOT registered
(as the earlier retired items are not); the items that replace them are not implemented here yet.

The §3.9 terms are `ecp/chain.py`'s Seat; the §3.10 additions (H, E(H; g; ttl), Ep, Ex, σ(X, Y), ptr(Y, X), the pointer
read antecedent, K and P, keep(σ, P), "stored nothing") are the helpers below and in `ecp/chain.py`. Every identity an
item names beyond S, B and D is generated for that item (`chain.fresh`), so items stay independent of order.
"""

import hashlib
import secrets
import time

from .. import ed25519, model, session as S
from ..chain import (HOUR, TOKEN as TOKEN_T, Seat, attenuated, code, configure_entry, covers, fresh, keep_params, ptr,
                     read_state, s_plus_l, sig, test_entity)
from ..tap import frames as tap_frames
from . import Inconclusive, Result, Skip, arms_result, ctl, item

SEC = "3.10"
NEED_PROBE = ("system/tree", "get", "system/type/primitive/string")


class HandlerAbsent(Exception):
    """The conditional handler a CORE-KEEP-* item drives answered `404 handler_not_found`: the item is not-applicable,
    with the handler named (§9.5 *The conditional class*; ENTITY-CORE-CONFORMANCE-SUITE.md §5; CSF-87, decided)."""


def keep_item(fn):
    """A CORE-KEEP-* item: `HandlerAbsent` from its KeepBench becomes the item's `not-applicable`, handler named."""
    def run(ctx):
        try:
            return fn(ctx)
        except HandlerAbsent as e:
            return Result("not-applicable", str(e), {"handler": "system/signature", "probe": e.args[1]},
                          {"ran": False, "outcome": "not-run", "observed": {}})
    run.__name__ = fn.__name__
    run.__doc__ = fn.__doc__
    return run


def _s(r):
    return S.ev_summary(r)


def _exp(r, status, c):
    o = _s(r)
    return ("PASS" if S.refused_as(r, status, c) else "FAIL"), o


def _flip(b):
    """Signature bytes altered: the last byte changed, so they no longer verify."""
    return b[:-1] + bytes([b[-1] ^ 0x01])


def _Ep(st):
    return st.C0()


def _Ex(st):
    return {"handlers": {"include": ["system/tree"]},
            "resources": {"include": ["/%s/system/capability/revocations/*" % st.p]},
            "operations": {"include": ["get"]}}


class RawIdentity:
    """An identity whose public key the suite chose as a point, not from a seed (B0, Bm, D3 of the items)."""

    def __init__(self, public, key_type="ed25519", key_type_code=1):
        self.public = public
        self.peer = model.entity("system/peer", {"public_key": public, "key_type": key_type})
        self.hash = self.peer["content_hash"]
        self.peer_id = model.derive_peer_id(public, key_type_code)


# ================================================================ audience

@item("CORE-AUDIENCE-ABSENT-1", SEC, "")
def audience_absent(ctx):
    B = ctx.ident2
    st = Seat(ctx, need=[NEED_PROBE])
    try:
        st.antecedent()
        Cb, icb = st.child(st.G, [st.C0()], grantee=B.hash)
        o = st.call(st.probe_env(st.G, st.G_inc, data_del=("audience",)))
        c = st.call(st.probe_env(Cb, st.G_inc + icb, author=B, data_del=("audience",)))
        oc = st.call(st.probe_env(st.G, st.G_inc))
        cc = st.call(st.probe_env(Cb, st.G_inc + icb, author=B))
    finally:
        st.close()
    arms = [("o_own_session",) + _exp(o, 400, "invalid_request"), ("c_carried",) + _exp(c, 400, "invalid_request")]
    return arms_result(arms, ctl(True, st.probe_ok(oc) and st.probe_ok(cc), {"o_with_audience": _s(oc),
                                                                              "c_with_audience": _s(cc)}),
                       "no audience: 400 invalid_request, named and signed")


@item("CORE-AUDIENCE-OTHER-1", SEC, "")
def audience_other(ctx):
    B, D = ctx.ident2, ctx.ident4
    st = Seat(ctx, need=[NEED_PROBE])
    try:
        st.antecedent()
        Cb, icb = st.child(st.G, [st.C0()], grantee=B.hash)
        Y3 = model.b58encode(b"\x03\x01" + secrets.token_bytes(32))
        arms, ctrl = [], {}
        for name, aud in (("q_own_peer_id", st.q), ("d_D", D.peer_id), ("y_Y3", Y3)):
            r = st.call(st.probe_env(st.G, st.G_inc, data_over={"audience": aud}))
            out, o = _exp(r, 400, "invalid_request")
            o["audience"] = aud
            arms.append((name, out, o))
        r = st.call(st.probe_env(Cb, st.G_inc + icb, author=B, data_over={"audience": st.q}))
        arms.append(("c_carried_q",) + _exp(r, 400, "invalid_request"))
        ctrl["own"] = st.call(st.probe_env(st.G, st.G_inc))
        ctrl["carried"] = st.call(st.probe_env(Cb, st.G_inc + icb, author=B))
    finally:
        st.close()
    return arms_result(arms, ctl(True, all(st.probe_ok(v) for v in ctrl.values()), {k: _s(v) for k, v in ctrl.items()}),
                       "audience not p: 400 invalid_request, named and signed")


@item("CORE-AUDIENCE-ORDER-1", SEC, "")
def audience_order(ctx):
    st = Seat(ctx, need=[NEED_PROBE])
    try:
        st.antecedent()
        Cu, iu = st.child(st.G, [{"handlers": {"include": ["system/tree"]}, "operations": {"include": ["get"]}}],
                          check=False)

        def honest_flipped(h):
            return [st.S.signature_entity(h, sig=_flip(st.S.sign_hash(h)))]

        defects = {"s": dict(sig_fn=honest_flipped), "n": dict(sign=False), "x": dict(expires_at=st.t0() - HOUR),
                   "u": dict(cap=Cu, inc=st.G_inc + iu)}

        def env(k, aud):
            kw = dict(defects[k])
            cap, inc = kw.pop("cap", st.G), kw.pop("inc", st.G_inc)
            if aud is None:
                return st.probe_env(cap, inc, data_del=("audience",), **kw)
            return st.probe_env(cap, inc, data_over={"audience": aud}, **kw)

        def unauthored(aud):
            d = {"request_id": S.new_request_id(), "uri": "system/tree", "operation": "get",
                 "params": model.entity("system/tree/get-request", {}),
                 "resource": {"targets": ["system/type/primitive/string"]}, "expires_at": st.exp()}
            if aud is not None:
                d["audience"] = aud
            return model.make_envelope(model.entity(S.EXECUTE, d))
        arm = {k: st.call(env(k, st.q)) for k in defects}
        live = {k: st.call(env(k, st.p)) for k in defects}
        arm["a"] = st.call(unauthored(st.q))
        live["a"] = st.call(unauthored(None))
        arm["m"] = st.call(st.probe_env(st.G, st.G_inc, data_del=("audience",), sig_fn=honest_flipped))
        live["m"] = st.call(st.probe_env(st.G, st.G_inc, sig_fn=honest_flipped))
    finally:
        st.close()
    arms = [(k,) + _exp(arm[k], 400, "invalid_request") for k in ("s", "n", "x", "u", "a", "m")]
    want = {"s": (401, "authentication_failed"), "n": (401, "authentication_failed"), "x": (403, "request_expired"),
            "u": (403, "capability_denied"), "a": (401, "authentication_failed"), "m": (401, "authentication_failed")}
    ok = {k: S.refused_as(live[k], *want[k]) for k in want}
    return arms_result(arms, ctl(True, all(ok.values()), {"later_defect_live": ok,
                                                          "controls": {k: _s(v) for k, v in live.items()}}),
                       "audience judged at the address gate, before structure, signature, deadline and chain")


# ================================================================ the request's own signature

@item("CORE-SIGNATURE-WRONG-TARGET-1", SEC, "")
def signature_wrong_target(ctx):
    st = Seat(ctx, need=[NEED_PROBE])
    try:
        st.antecedent()
        params = model.entity("system/tree/get-request", {})
        other = test_entity("wrong-target")
        arms = []
        for name, tgt in (("p_params", params["content_hash"]), ("g_G", st.G["content_hash"]),
                          ("e_uncarried", other["content_hash"])):
            r = st.call(st.probe_env(st.G, st.G_inc, params=params, sig_fn=lambda h, t=tgt: [sig(t, st.S)]))
            arms.append((name,) + _exp(r, 401, "authentication_failed"))
        c = st.call(st.probe_env(st.G, st.G_inc, params=params))
    finally:
        st.close()
    return arms_result(arms, ctl(True, st.probe_ok(c), {"sigma_root": _s(c)}),
                       "a signature over anything but the root: 401 authentication_failed")


@item("CORE-SIGNATURE-SIGNER-AUTHOR-1", SEC, "")
def signature_signer_author(ctx):
    D = ctx.ident4
    st = Seat(ctx, need=[NEED_PROBE])
    try:
        st.antecedent()
        rd = st.call(st.probe_env(st.G, st.G_inc, extra=[D.peer], sig_fn=lambda h: [sig(h, D)]))
        rk = st.call(st.probe_env(st.G, st.G_inc, extra=[D.peer],
                                  sig_fn=lambda h: [sig(h, D, signer_hash=st.S.hash)]))
        c = st.call(st.probe_env(st.G, st.G_inc, extra=[D.peer]))
    finally:
        st.close()
    arms = [("d_signed_by_D",) + _exp(rd, 401, "authentication_failed"),
            ("k_D_bytes_named_S",) + _exp(rk, 401, "authentication_failed")]
    return arms_result(arms, ctl(True, st.probe_ok(c), {"sigma_root_by_S": _s(c)}),
                       "a root signature by anyone but the author: 401 authentication_failed")


@item("CORE-SIGNATURE-RELABEL-1", SEC, "")
def signature_relabel(ctx):
    D = ctx.ident4
    st = Seat(ctx, need=[NEED_PROBE])
    try:
        st.antecedent()
        Cs, ics = st.child(st.G, [st.C0()])
        cs_sig = ics[1]
        relabelled = sig(Cs["content_hash"], st.S, sig_bytes=cs_sig["data"]["signature"], signer_hash=D.hash)
        re_ = st.call(st.probe_env(st.G, st.G_inc, extra=[D.peer],
                                   sig_fn=lambda h: [sig(h, st.S, signer_hash=D.hash)]))
        rl = st.call(st.probe_env(Cs, st.G_inc + [Cs, relabelled, st.S.peer], extra=[D.peer]))
        ce = st.call(st.probe_env(st.G, st.G_inc, extra=[D.peer]))
        cl = st.call(st.probe_env(Cs, st.G_inc + ics, extra=[D.peer]))
    finally:
        st.close()
    arms = [("e_request_signature",) + _exp(re_, 401, "authentication_failed"),
            ("l_link_signature",) + _exp(rl, 403, "capability_denied")]
    return arms_result(arms, ctl(True, st.probe_ok(ce) and st.probe_ok(cl), {"e_signer_restored": _s(ce),
                                                                              "l_signer_restored": _s(cl)}),
                       "a signature relabelled to another signer is not located")


@item("CORE-SIGNATURE-ALGORITHM-IGNORED-1", SEC, "")
def signature_algorithm_ignored(ctx):
    st = Seat(ctx, need=[NEED_PROBE])
    try:
        st.antecedent()
        arms = []
        values = (("1", "ed25519"), ("2", "ed448"), ("3", 7))
        for where in ("e", "l"):
            for n, alg in values:
                Cs, ics = st.child(st.G, [st.C0()])
                if where == "e":
                    r = st.call(st.probe_env(Cs, st.G_inc + ics, sig_fn=lambda h, a=alg: [sig(h, st.S, algorithm=a)]))
                else:
                    with_alg = sig(Cs["content_hash"], st.S, algorithm=alg)
                    r = st.call(st.probe_env(Cs, st.G_inc + [Cs, with_alg, st.S.peer]))
                o = _s(r)
                o["algorithm"] = alg
                arms.append(("%s%s" % (where, n), "PASS" if st.probe_ok(r) else "FAIL", o))
        Cs, ics = st.child(st.G, [st.C0()])
        ce = st.call(st.probe_env(Cs, st.G_inc + ics, sig_fn=lambda h: [
            sig(h, st.S, sig_bytes=_flip(st.S.sign_hash(h)), algorithm="ed25519")]))
        bad_l = sig(Cs["content_hash"], st.S, sig_bytes=_flip(st.S.sign_hash(Cs["content_hash"])), algorithm="ed25519")
        cl = st.call(st.probe_env(Cs, st.G_inc + [Cs, bad_l, st.S.peer]))
    finally:
        st.close()
    # The control shows the carrying signature is the one verified: a refusal does that. Its code is recorded, and
    # scored by the chain-signature items, not here (a link signature's code is §5.2a's row).
    ok = S.refused_coded(ce) and S.refused_coded(cl)
    return arms_result(arms, ctl(True, ok, {"e1_bytes_altered": _s(ce), "l1_bytes_altered": _s(cl)}),
                       "a signature carrying `algorithm` is judged as if it had none")


def _strict_parts(st, ctx):
    """The identities and signatures of CORE-SIGNATURE-STRICT-1, built from RFC 8032 §5.1 (ecp/ed25519.py)."""
    L = ed25519.L
    B0 = RawIdentity(ed25519.IDENTITY_ENC)
    a = secrets.randbelow(L - 1) + 1
    T8 = ed25519.order8_point()
    Bm = RawIdentity(ed25519.add_enc(ed25519.base_mul(a), T8))
    Bm.a = a
    return B0, Bm


def _mixed_sig(Bm, M, want_zero):
    """(R, s) for the mixed-order key Bm over M, r drawn until k ≡ 0 (mod 8) (want_zero) or not. k is taken both as
    RFC 8032 §5.1.7 states it (the digest, not reduced) and reduced mod L, and both must satisfy the condition, so
    the arm does not depend on which a verifier computes (FINDINGS F-310-1)."""
    L = ed25519.L
    while True:
        r = secrets.randbelow(L - 1) + 1
        Rb = ed25519.base_mul(r)
        kf = ed25519.k_full(Rb, Bm.public, M)
        kr = kf % L
        if want_zero and kf % 8 == 0 and kr % 8 == 0:
            break
        if not want_zero and kf % 8 != 0 and kr % 8 != 0:
            break
    s_ = (r + kr * Bm.a) % L
    return Rb + s_.to_bytes(32, "little")


def _torsion_free_k_sig(Ab, M):
    """(R, s) = ([r]B, r) with r drawn until k ≡ 0 (mod 8), full and reduced: for a key A in the 8-torsion the
    cofactorless equation then holds, so a refusal is for A's order alone."""
    L = ed25519.L
    while True:
        r = secrets.randbelow(L - 1) + 1
        Rb = ed25519.base_mul(r)
        kf = ed25519.k_full(Rb, Ab, M)
        if kf % 8 == 0 and (kf % L) % 8 == 0:
            return Rb + r.to_bytes(32, "little")


class _Keyed:
    """One case of CORE-SIGNATURE-STRICT-1: a key whose every signature is the case's bytes, so the one case drives
    both sites — the request's own signature (as its author) and a link's (as its granter)."""

    def __init__(self, ident, fn):
        self.public, self.peer, self.hash, self.peer_id = ident.public, ident.peer, ident.hash, ident.peer_id
        self.fn = fn

    def signature_entity(self, target, signer=None, sig=None):
        return model.entity("system/signature", {"target": target, "signer": signer or self.hash,
                                                 "signature": sig if sig is not None else self.fn(target)})


def _strict_cases(S, B0, Bm):
    """The cases, in order: (name, keyed identity, served). S is the suite identity with its secret; B0 is the
    neutral point as a key; Bm a mixed-order key. Every refused case other than (sl), (npa), (npr), (mr) and (cf)
    satisfies the cofactorless equation as RFC 8032 computes it, so its refusal is for the rule it names."""
    L, E = ed25519.L, ed25519
    aS = E.secret_scalar(S.seed)
    NCA, NPA, A8 = RawIdentity(E.NONCANON_IDENTITY), RawIdentity(E.no_point_enc()), RawIdentity(E.order8_enc())

    def r_identity(Rb):            # s = k·a_S for an R that decodes, leniently, to the neutral point
        return lambda h: Rb + (E.k_full(Rb, S.public, h) % L * aS % L).to_bytes(32, "little")

    def r_base(h):
        r = secrets.randbelow(L - 1) + 1
        return E.base_mul(r) + r.to_bytes(32, "little")

    def r_mixed(h):                # R = [r]B + T8: only the cofactored equation holds
        r = secrets.randbelow(L - 1) + 1
        Rb = E.add_enc(E.base_mul(r), E.order8_point())
        return Rb + ((r + E.k_full(Rb, S.public, h) % L * aS) % L).to_bytes(32, "little")

    return [
        ("sl", _Keyed(S, lambda h: s_plus_l(S.sign_hash(h))), False),
        ("id", _Keyed(B0, lambda h: E.IDENTITY_ENC + bytes(32)), False),
        ("nca", _Keyed(NCA, r_base), False),
        ("npa", _Keyed(NPA, r_base), False),
        ("a8", _Keyed(A8, lambda h: _torsion_free_k_sig(A8.public, h)), False),
        ("as", _Keyed(B0, r_base), False),
        ("rs", _Keyed(S, r_identity(E.IDENTITY_ENC)), False),
        ("ncr", _Keyed(S, r_identity(E.NONCANON_IDENTITY)), False),
        ("npr", _Keyed(S, lambda h: E.no_point_enc() + secrets.randbelow(L).to_bytes(32, "little")), False),
        ("mr", _Keyed(S, r_mixed), False),
        ("cf", _Keyed(Bm, lambda h: _mixed_sig(Bm, h, False)), False),
        ("mo", _Keyed(Bm, lambda h: _mixed_sig(Bm, h, True)), True),
    ]


@item("CORE-SIGNATURE-STRICT-1", SEC, "")
def signature_strict(ctx):
    st = Seat(ctx, need=[NEED_PROBE])
    try:
        st.antecedent()
        B0, Bm = _strict_parts(st, ctx)
        Hn = fresh()
        cases = _strict_cases(st.S, B0, Bm) + [("ok", Hn, True)]
        res = {}
        for name, K, _ in cases:
            if K.hash == st.S.hash:
                cap, inc = st.G, list(st.G_inc)
                Cl, icl = st.child(st.G, [st.C0()], granter=K)
            else:
                st.know(K)
                cap, ick = st.child(st.G, [st.C0()], grantee=K.hash)
                inc = st.G_inc + ick
                Cl, icl = st.child(cap, [st.C0()], granter=K, grantee=st.S.hash)
            res[name] = st.call(st.probe_env(cap, inc, author=K))
            res["l-" + name] = st.call(st.probe_env(Cl, inc + icl))
        c_honest = st.call(st.probe_env(st.G, st.G_inc))
    finally:
        st.close()
    arms = []
    for name, _, served in cases[:-1]:
        for k, status, c in ((name, 401, "authentication_failed"), ("l-" + name, 403, "capability_denied")):
            if not served:
                arms.append((k,) + _exp(res[k], status, c))
                continue
            o = _s(res[k])
            if not st.probe_ok(res[k]):
                o["note"] = "a refusal of (%s) is FAIL: the verifier refuses more than §7.3's set" % k
            arms.append((k, "PASS" if st.probe_ok(res[k]) else "FAIL", o))
    differed = (st.probe_ok(c_honest) and st.probe_ok(res["ok"]) and st.probe_ok(res["l-ok"])
                and code(res["cf"]) != code(res["mo"]) and code(res["l-cf"]) != code(res["l-mo"]))
    return arms_result(arms, ctl(True, differed, {"honest_sigma_root": _s(c_honest), "ok": _s(res["ok"]),
                                                  "l-ok": _s(res["l-ok"]),
                                                  "cf_against_mo": [code(res["cf"]), code(res["mo"])],
                                                  "l-cf_against_l-mo": [code(res["l-cf"]), code(res["l-mo"])]}),
                       "exactly §7.3's refusal set, at the request's signature and a link's: ten refused, (mo) verifies")


# ================================================================ what carrying keeps, and what a pointer is

def _pointer_antecedent(st, E):
    """The pointer read antecedent of the §3.10 terms: S's put of σ(E, S) at ptr(S, E) under G answers 200 and a get
    of ptr(S, E) under G returns it (equal content_hash). Returns (ok, σ(E, S), observed)."""
    se = sig(E["content_hash"], st.S)
    pp = ptr(st.q, E["content_hash"])
    rp = st.tree_put(pp, se)
    rg = st.tree_get(pp)
    ok = S.answered_ok(rp) and read_state(rg) == ("entity", se["content_hash"])
    return ok, se, {"put_sigma_E_S": _s(rp), "get": _s(rg)}


@item("CORE-CARRY-PERSISTS-NOTHING-1", SEC, "")
def carry_persists_nothing(ctx):
    st = Seat(ctx, need=[("system/tree", "put", "cnf/x"), ("system/tree", "get", "cnf/x")])
    try:
        E = test_entity("carry")
        X = "/%s/cnf/carry-%s" % (st.p, secrets.token_hex(6))
        ok, se, ante = _pointer_antecedent(st, E)
        if not ok:
            raise Skip("the pointer read antecedent did not hold: %r" % (ante,))
        Fs = [fresh() for _ in range(3)]
        extra = []
        for F in Fs:
            extra += [F.peer, sig(E["content_hash"], F)]
        rput = st.call(st.authored(st.G, st.G_inc, operation="put", targets=[X],
                                   params=model.entity("system/tree/put-request", {"entity": E}), extra=extra))
        reads = {"F%d" % (i + 1): st.tree_get(ptr(F.peer_id, E["content_hash"])) for i, F in enumerate(Fs)}
        carriers = _carriers(ctx, st, E)
    finally:
        st.close()
    arms = [("put", "PASS" if S.answered_ok(rput) else "FAIL", _s(rput))]
    for k, r in list(reads.items()) + carriers.pop("reads"):
        stt = read_state(r)
        arms.append((k + "_pointer", "PASS" if stt[0] == "none" else ("FAIL" if stt[0] == "entity" else "inconclusive"),
                     {"read": _s(r), "state": stt[0]}))
    arms += carriers.pop("skipped")
    return arms_result(arms, ctl(True, True, dict(ante, carriers=carriers,
                                                  note="the antecedent's read of ptr(S, E) returned the signature S "
                                                       "wrote there; only who wrote the pointer differs")),
                       "carrying stored nothing")


def _carriers(ctx, st, E):
    """Arms (f) and (o): signatures carried on a `get` by a carrier other than S. (f) a fresh identity F on its own
    session, holding what p's policy delivers it, carries σ(E, F), σ(J1, F), σ(J2, F); (o) a fresh identity H that S
    names in a policy entry carries, on its own session, its child Ch of G_H (and so σ(Ch, H)) and σ(J3, H). Returns
    the pointer reads as (name, response) pairs, SKIP arms for a carrier whose setup did not hold, and observations."""
    out = {"reads": [], "skipped": []}
    Js = [test_entity("carried-%d" % i)["content_hash"] for i in (1, 2, 3)]
    F = fresh()
    try:
        fs = _session_as(ctx, F)
    except Skip as e:
        out["skipped"].append(("f", "SKIP", {"precondition": "F did not authenticate: %s" % e}))
    else:
        try:
            targets = [E["content_hash"], Js[0], Js[1]]
            rf = fs.call(fs.probe_env(fs.G, fs.G_inc, extra=[sig(t, F) for t in targets]))
        finally:
            fs.close()
        out["f_read"] = _s(rf)
        out["reads"] += [("f_%d" % (i + 1), st.tree_get(ptr(F.peer_id, t))) for i, t in enumerate(targets)]
    H = fresh()
    if not covers(st.G["data"], st.p, st.p, "system/capability", "configure", "system/capability/policy/x"):
        out["skipped"].append(("o", "SKIP", {"precondition": "G does not cover system/capability:configure"}))
        return out
    ok, rc, _ = configure_entry(st, H.hash, [st.C0()])
    if not ok:
        out["skipped"].append(("o", "SKIP", {"precondition": "E(H; [Ep]) was not written and read back",
                                             "configure": _s(rc)}))
        return out
    try:
        hs = _session_as(ctx, H)
    except Skip as e:
        out["skipped"].append(("o", "SKIP", {"precondition": "H did not authenticate: %s" % e}))
        return out
    try:
        Ch, ich = hs.child(hs.G, [hs.C0()], check=False)
        ro = hs.call(hs.probe_env(Ch, hs.G_inc + ich, extra=[sig(Js[2], H)]))
    finally:
        hs.close()
    out["o_read"] = _s(ro)
    out["reads"] += [("o_link", st.tree_get(ptr(H.peer_id, Ch["content_hash"]))),
                     ("o_sig", st.tree_get(ptr(H.peer_id, Js[2])))]
    return out


@item("CORE-SIGNATURE-POINTER-WRITE-1", SEC, "")
def signature_pointer_write(ctx):
    D = ctx.ident4
    st = Seat(ctx, need=[("system/tree", "put", "cnf/x"), ("system/tree", "get", "cnf/x")])
    try:
        E = test_entity("pointer")
        X = "/%s/cnf/carry-%s" % (st.p, secrets.token_hex(6))
        rx = st.tree_put(X, E)
        if not S.answered_ok(rx):
            raise Skip("setup: E could not be bound at a fresh path: %r" % (_s(rx),))
        ok, se, ante = _pointer_antecedent(st, E)
        if not ok:
            raise Skip("the pointer read antecedent did not hold: %r" % (ante,))
        J = test_entity("not-a-signature")
        pS, pD = ptr(st.q, E["content_hash"]), ptr(D.peer_id, E["content_hash"])
        Cn, icn = st.child(st.G, [{"handlers": {"include": ["system/tree"]},
                                   "resources": {"include": ["/%s/cnf/*" % st.p]},
                                   "operations": {"include": ["get", "put"]}}])
        put_j = model.entity("system/tree/put-request", {"entity": J})
        cn = st.call(st.authored(Cn, st.G_inc + icn, operation="put", targets=[pS], params=put_j))
        cn_after = st.tree_get(pS)
        rj = st.call(st.authored(st.G, st.G_inc, operation="put", targets=[pS], params=put_j))
        rj_get = st.tree_get(pS)
        sd = sig(E["content_hash"], D)
        ro = st.tree_put(pS, sd)
        ro_get_s = st.tree_get(pS)
        ro_get_d = st.tree_get(pD)
    finally:
        st.close()
    arms = []
    if isinstance(rj, S.Response) and rj.status != 200:
        arms.append(("j", "inconclusive", {"put": _s(rj), "note": "a refusal of (j) is held inconclusive (CSF-94)"}))
    else:
        good = S.answered_ok(rj) and read_state(rj_get) == ("entity", J["content_hash"])
        arms.append(("j", "PASS" if good else "FAIL", {"put": _s(rj), "get_ptr_S": _s(rj_get)}))
    if isinstance(ro, S.Response) and ro.status != 200:
        arms.append(("o", "inconclusive", {"put": _s(ro), "note": "a refusal of (o) is held inconclusive (CSF-94)"}))
    else:
        good = S.answered_ok(ro) and read_state(ro_get_s) == ("entity", sd["content_hash"]) \
            and read_state(ro_get_d)[0] == "none"
        arms.append(("o", "PASS" if good else "FAIL", {"put": _s(ro), "get_ptr_S": _s(ro_get_s),
                                                       "get_ptr_D": _s(ro_get_d)}))
    differed = S.refused_as(cn, 403, "capability_denied") and read_state(cn_after) == ("entity", se["content_hash"])
    return arms_result(arms, ctl(True, differed, {"j_under_Cn": _s(cn), "ptr_S_after": _s(cn_after)}),
                       "a write at a pointer is a write at the path it names")


# ================================================================ keep

class KeepBench:
    """The keep precondition, K and P, keep(σ, P) and "stored nothing" of the §3.10 terms."""

    def __init__(self, ctx, need=()):
        self.st = Seat(ctx, need=[("system/tree", "put", "cnf/x"), ("system/tree", "get", "cnf/x")] + list(need))
        st = self.st
        try:
            if not covers(st.G["data"], st.p, st.p, "system/signature", "keep", "cnf/x"):
                raise Skip("the keep precondition: G does not cover system/signature:keep")
            K0, P0 = self.bound("keep-probe")
            r = self.keep(sig(K0["content_hash"], st.S), P0)
            self.handler_probe = _s(r)
            if isinstance(r, S.Response) and r.status == 404 and r.code == "handler_not_found":
                raise HandlerAbsent("not-applicable: the handler system/signature is not registered at p (keep(σ, P) "
                                    "under G answered 404 handler_not_found; §9.5's conditional class, suite §5)",
                                    _s(r))
        except Exception:
            st.close()
            raise

    def path(self, tag):
        return "/%s/cnf/%s-%s" % (self.st.p, tag, secrets.token_hex(6))

    def bound(self, tag="keep", P=None):
        K = test_entity(tag)
        P = P or self.path("keep")
        r = self.st.tree_put(P, K)
        if not S.answered_ok(r):
            raise Skip("setup: K could not be bound at a fresh path P under G: %r" % (_s(r),))
        return K, P

    def keep(self, signature, P=None, identity="S", cap=None, inc=None, targets="P", resource=None, drop=(),
             extra=()):
        st = self.st
        ident = st.S.peer["data"] if identity == "S" else identity
        params = keep_params(signature, ident, drop=drop)
        kw = {}
        if resource is not None:
            kw["resource"] = resource
        elif targets == "P":
            kw["targets"] = [P]
        elif targets is not None:
            kw["targets"] = targets
        return st.call(st.authored(cap or st.G, inc if inc is not None else st.G_inc, uri="system/signature",
                                   operation="keep", params=params, extra=extra, **kw))

    def ptr_state(self, peer_id, h):
        r = self.st.tree_get(ptr(peer_id, h))
        return read_state(r), _s(r)

    def watched(self, pointers, **kw):
        """keep(**kw) with "stored nothing" observed (§3.10 terms): each pointer in `pointers` ((peer_id, h) pairs) is
        read before and after, and must return what it returned before. Returns (response, unchanged, observed)."""
        before = [self.ptr_state(pid, h)[0] for pid, h in pointers]
        r = self.keep(**kw)
        after = [self.ptr_state(pid, h)[0] for pid, h in pointers]
        same = before == after and all(b[0] in ("none", "entity") for b in before)
        return r, same, {"before": [b[0] for b in before], "after": [a[0] for a in after]}

    def close(self):
        self.st.close()


def _keep_result(r):
    d = r.result.get("data") if isinstance(r, S.Response) and isinstance(r.result.get("data"), dict) else {}
    return d


def _stored(r, want_stored, want_path):
    """A keep answered 200 with `stored` and `path` as the item names."""
    d = _keep_result(r)
    ok = S.answered_ok(r) and d.get("stored") is want_stored and (want_path is None or d.get("path") == want_path)
    return ok, dict(_s(r), stored=d.get("stored"), path=d.get("path"))


@item("CORE-KEEP-STORES-1", SEC, "")
@keep_item
def keep_stores(ctx):
    kb = KeepBench(ctx)
    st = kb.st
    try:
        K, P = kb.bound()
        sk = sig(K["content_hash"], st.S)
        pk = ptr(st.q, K["content_hash"])
        before = kb.ptr_state(st.q, K["content_hash"])
        cf = kb.keep(sig(K["content_hash"], st.S, sig_bytes=s_plus_l(sk["data"]["signature"])), P)
        cf_after = kb.ptr_state(st.q, K["content_hash"])
        rf = kb.keep(sk, P)
        rf_get = st.tree_get(pk)
        rs = kb.keep(sk, P)
        rs_get = st.tree_get(pk)
        # (j): a non-signature entity J at ptr(S, K2), then keep repairs it
        K2, P2 = kb.bound()
        pk2 = ptr(st.q, K2["content_hash"])
        J = test_entity("junk")
        rjput = st.tree_put(pk2, J)
        j_ok = S.answered_ok(rjput)
        sk2 = sig(K2["content_hash"], st.S)
        if j_ok:
            cj = kb.keep(sig(K2["content_hash"], st.S, sig_bytes=s_plus_l(sk2["data"]["signature"])), P2)
            cj_after = st.tree_get(pk2)
            rj = kb.keep(sk2, P2)
            rj_get = st.tree_get(pk2)
    finally:
        kb.close()
    arms = []
    okf, of = _stored(rf, True, pk)
    gf = rf_get.result.get("data") if isinstance(rf_get, S.Response) and S.answered_ok(rf_get) else None
    same = isinstance(gf, dict) and all(gf.get(k) == sk["data"][k] for k in ("target", "signer", "signature"))
    of["get_ptr_S_K"] = _s(rf_get)
    of["ptr_was"] = before[0][0]
    arms.append(("f", "PASS" if okf and same and before[0][0] == "none" else
                 ("SKIP" if before[0][0] != "none" else "FAIL"), of))
    oks, os_ = _stored(rs, False, None)
    os_["ptr_unchanged"] = read_state(rs_get) == read_state(rf_get)
    arms.append(("s", "PASS" if oks and os_["ptr_unchanged"] else "FAIL", os_))
    ctrl = {"f_s_plus_L": _s(cf), "ptr_S_K_after": cf_after[0][0]}
    differed = S.refused_as(cf, 400, "signature_unverified") and cf_after[0][0] == "none"
    if not j_ok:
        arms.append(("j", "SKIP", {"precondition": "S's put of a non-signature J at ptr(S, K2) was not answered 200 "
                                                   "(CSF-94)", "put": _s(rjput)}))
    else:
        okj, oj = _stored(rj, True, pk2)
        oj["get_ptr_S_K2"] = _s(rj_get)
        okj = okj and read_state(rj_get) == ("entity", sk2["content_hash"])
        arms.append(("j", "PASS" if okj else "FAIL", oj))
        ctrl.update(j_s_plus_L=_s(cj), ptr_S_K2_after=read_state(cj_after)[0])
        differed = differed and S.refused_as(cj, 400, "signature_unverified") and \
            read_state(cj_after) == ("entity", J["content_hash"])
    return arms_result(arms, ctl(True, differed, ctrl), "keep stores a verifying signature once, and repairs junk")


def _D3():
    return RawIdentity(secrets.token_bytes(1952), key_type="ml-dsa-65", key_type_code=3)


@item("CORE-KEEP-REQUEST-1", SEC, "")
@keep_item
def keep_request(ctx):
    D = ctx.ident4
    kb = KeepBench(ctx)
    st = kb.st
    try:
        K, P = kb.bound()
        K2, P2 = kb.bound()
        h = K["content_hash"]
        sk = sig(h, st.S)
        D3 = _D3()
        sd3 = sig(h, None, sig_bytes=secrets.token_bytes(3309), signer_hash=D3.hash)
        Sdata = st.S.peer["data"]
        drives = {
            "i": dict(signature=sk, P=P, drop=("identity",)),
            "k": dict(signature=sk, P=P, identity={"public_key": Sdata["public_key"]}),
            "r0": dict(signature=sk, P=P, targets=None),
            "r2": dict(signature=sk, P=P, targets=[P, P2]),
            "rp": dict(signature=sk, P=P, targets=["/%s/cnf/*" % st.p]),
            "a": dict(signature=sig(h, D), P=P, identity=D.peer["data"]),
            "a3": dict(signature=sd3, P=P, identity=D3.peer["data"]),
        }
        want = {"i": "invalid_params", "k": "invalid_params", "r0": "path_required", "r2": "ambiguous_resource",
                "rp": "malformed_resource", "a": "invalid_params", "a3": "invalid_params"}
        res, after = {}, {}
        ptrs = [(st.q, h), (D.peer_id, h), (D3.peer_id, h)]
        for k, kw in drives.items():
            res[k], same, after[k] = kb.watched(ptrs, **kw)
            after[k]["unchanged"] = same
        ctrl = kb.keep(sk, P)
        pk = ptr(st.q, h)
        sigma = st.tree_get(pk)
        Sig_ent = sigma.result if S.answered_ok(sigma) else None
        if isinstance(Sig_ent, dict) and isinstance(Sig_ent.get("content_hash"), bytes):
            res["ps"], same, after["ps"] = kb.watched([(st.q, Sig_ent["content_hash"])],
                                                      signature=sig(Sig_ent["content_hash"], st.S),
                                                      resource={"targets": [pk]})
            after["ps"]["unchanged"] = same
            want["ps"] = "invalid_params"
    finally:
        kb.close()
    arms = []
    for k in ("i", "k", "r0", "r2", "rp", "a", "a3", "ps"):
        if k not in res:
            arms.append((k, "SKIP", {"precondition": "the control keep did not bind Σ at ptr(S, K): %r" % (_s(sigma),)}))
            continue
        out, o = _exp(res[k], 400, want[k])
        o["stored_nothing"] = after[k]
        if not after[k]["unchanged"]:
            out = "FAIL"
        if k == "a3" and S.refused_as(res[k], 400, "unsupported_key_type"):
            o["note"] = "400 unsupported_key_type is FAIL: the signer test precedes the key type"
        arms.append((k, out, o))
    okc, oc = _stored(ctrl, True, None)
    return arms_result(arms, ctl(True, okc, {"keep_sigma_K_S_P": oc}), "keep refuses from the request alone")


@item("CORE-KEEP-VERIFY-1", SEC, "")
@keep_item
def keep_verify(ctx):
    D = ctx.ident4
    kb = KeepBench(ctx)
    st = kb.st
    try:
        K, P = kb.bound()
        h = K["content_hash"]
        sk = sig(h, st.S)
        K1 = test_entity("k-prime")
        sk1 = sig(K1["content_hash"], st.S)
        drives = {
            "d": dict(signature=sk, P=P, identity=D.peer["data"]),
            "x": dict(signature=sk, P=P, identity=dict(st.S.peer["data"], note="further member")),
            "l": dict(signature=sig(h, st.S, sig_bytes=s_plus_l(sk["data"]["signature"])), P=P),
            "t": dict(signature={"target": h, "signer": st.S.hash, "signature": sk1["data"]["signature"]}, P=P),
        }
        res, after = {}, {}
        for k, kw in drives.items():
            res[k], same, after[k] = kb.watched([(st.q, h)], **kw)
            after[k]["unchanged"] = same
        ctrl = kb.keep(sk, P)
    finally:
        kb.close()
    arms = []
    for k in ("d", "x", "l", "t"):
        out, o = _exp(res[k], 400, "signature_unverified")
        o["ptr_S_K"] = after[k]
        if not after[k]["unchanged"]:
            out = "FAIL"
        if k == "x" and S.refused_as(res[k], 400, "invalid_params"):
            o["note"] = "400 invalid_params is FAIL: an unknown member is not a type failure (§2.10)"
        arms.append((k, out, o))
    okc, oc = _stored(ctrl, True, None)
    return arms_result(arms, ctl(True, okc, {"keep_sigma_K_S_P": oc}),
                       "keep refuses 400 signature_unverified a foreign identity or bytes that do not verify")


def _keep_grant(P):
    return {"handlers": {"include": ["system/signature"]}, "resources": {"include": [P]},
            "operations": {"include": ["keep"]}}


def _read_grant(P):
    return {"handlers": {"include": ["system/tree"]}, "resources": {"include": [P]}, "operations": {"include": ["get"]}}


@item("CORE-KEEP-AUTHORITY-1", SEC, "")
@keep_item
def keep_authority(ctx):
    kb = KeepBench(ctx)
    st = kb.st
    try:
        res, after, sks = {}, {}, {}
        for k in ("k", "o", "kg"):
            K, P = kb.bound()
            if k == "kg":
                C, ic = st.child(st.G, [_keep_grant(P), _read_grant(P)])
            elif k == "k":
                C, ic = st.child(st.G, [_keep_grant(P)])
            else:
                C, ic = st.child(st.G, [dict(_keep_grant(P), operations={"include": ["get"]}), _read_grant(P)])
            sks[k] = sig(K["content_hash"], st.S)
            res[k], same, w = kb.watched([(st.q, K["content_hash"])], signature=sks[k], P=P, cap=C,
                                         inc=st.G_inc + ic)
            after[k] = (kb.ptr_state(st.q, K["content_hash"])[0], same, w)
    finally:
        kb.close()
    arms = []
    okg, og = _stored(res["kg"], True, None)
    og["ptr_S_K"] = after["kg"][0][0]
    arms.append(("kg", "PASS" if okg and after["kg"][0] == ("entity", sks["kg"]["content_hash"]) else "FAIL", og))
    for k in ("k", "o"):
        out, o = _exp(res[k], 403, "capability_denied")
        o["stored_nothing"] = after[k][2]
        if not after[k][1]:
            out = "FAIL"
        if k == "o" and isinstance(res[k], S.Response) and res[k].status in (404, 501):
            o["note"] = "404 and 501 are FAIL on (o)"
        arms.append((k, out, o))
    differed = code(res["kg"]) != code(res["k"]) and code(res["kg"]) != code(res["o"])
    return arms_result(arms, ctl(True, differed, {"kg_vs_k": [code(res["kg"]), code(res["k"])],
                                                  "kg_vs_o": [code(res["kg"]), code(res["o"])]}),
                       "keep is authorized by the operation and the caller's read of P")


@item("CORE-KEEP-HELD-1", SEC, "")
@keep_item
def keep_held(ctx):
    kb = KeepBench(ctx, need=[("system/capability", "configure", "system/capability/policy/x"),
                              ("system/handler", "register", "system/handler/local/x")])
    st = kb.st
    obs = {}
    try:
        h_of = {}
        res, after = {}, {}
        # (n): K never bound, carried in the keep's included; Pu fresh and unbound
        Kn = test_entity("held-n")
        Pu = kb.path("unbound")
        res["n"], *after["n"] = kb.watched([(st.q, Kn["content_hash"])], signature=sig(Kn["content_hash"], st.S),
                                           P=Pu, extra=[Kn])
        # (d): K bound at P, the binding removed, then keep
        Kd, Pd = kb.bound()
        rm = st.tree_put(Pd)
        obs["d_remove"] = _s(rm)
        res["d"], *after["d"] = kb.watched([(st.q, Kd["content_hash"])], signature=sig(Kd["content_hash"], st.S), P=Pd)
        # (2): K bound at P1 and P2, P1's binding removed
        K2, P1 = kb.bound()
        P2 = kb.path("keep")
        rp2 = st.tree_put(P2, K2)
        rm1 = st.tree_put(P1)
        obs["2_bind_P2"], obs["2_remove_P1"] = _s(rp2), _s(rm1)
        res["2_P1"], *after["2_P1"] = kb.watched([(st.q, K2["content_hash"])], signature=sig(K2["content_hash"], st.S),
                                                 P=P1)
        res["2_P2"] = kb.keep(sig(K2["content_hash"], st.S), P2)
        # (rc): a configure under G -> L, then keep σ(L, S) at a P where K is bound
        Ep = st.C0()
        L, il = st.child(st.G, [{"handlers": {"include": ["system/capability"]},
                                 "resources": {"include": ["/%s/system/capability/policy/*" % st.p]},
                                 "operations": {"include": ["configure"]}}, Ep])
        Z = fresh()
        okc, rc_conf, _ = configure_entry(st, Z.hash, [Ep], cap=L, inc=st.G_inc + il)
        obs["rc_configure"] = _s(rc_conf)
        Kc, Pc = kb.bound()
        if okc:
            res["rc"], *after["rc"] = kb.watched([(st.q, L["content_hash"])], signature=sig(L["content_hash"], st.S),
                                                 P=Pc)
        # (rr): a register under G -> L', then keep σ(L', S) at a P where K is bound
        n = secrets.token_hex(4)
        install = "system/handler/local/cnf-%s" % n
        L2, il2 = st.child(st.G, [{"handlers": {"include": ["system/handler"]},
                                   "resources": {"include": ["/%s/system/handler/local/*" % st.p]},
                                   "operations": {"include": ["register"]}}, Ep])
        req = model.entity("system/handler/register-request",
                           {"manifest": {"name": "cnf-%s" % n, "operations": {"noop": {}}}, "requested_scope": [Ep]})
        rreg = st.call(st.authored(L2, st.G_inc + il2, uri="system/handler", operation="register", targets=[install],
                                   params=req))
        obs["rr_register"] = _s(rreg)
        Kr, Pr = kb.bound()
        if S.answered_ok(rreg):
            res["rr"], *after["rr"] = kb.watched([(st.q, L2["content_hash"])], signature=sig(L2["content_hash"], st.S),
                                                 P=Pr)
            st.call(st.authored(st.G, st.G_inc, uri="system/handler", operation="unregister", targets=[install],
                                params=S.empty_params()))
        # (n'): K bound at Pu, then the same keep
        rbn = st.tree_put(Pu, Kn)
        obs["n_prime_bind"] = _s(rbn)
        cn = kb.keep(sig(Kn["content_hash"], st.S), Pu)
    finally:
        kb.close()
    arms = []
    for k in ("n", "d", "2_P1", "rc", "rr"):
        if k not in res:
            why = obs.get("rc_configure") if k == "rc" else obs.get("rr_register")
            arms.append((k, "SKIP", {"precondition": "the arm's setup (%s) did not answer success" %
                                     ("configure under G -> L" if k == "rc" else "register under G -> L'"),
                                     "observed": why}))
            continue
        out, o = _exp(res[k], 404, "target_not_held")
        same, w = after[k]
        o["stored_nothing"] = dict(w, unchanged=same)
        if not same:
            out = "FAIL"
        arms.append((k, out, o))
    ok2, o2 = _stored(res["2_P2"], True, None)
    arms.append(("2_P2", "PASS" if ok2 else "FAIL", o2))
    okn, on = _stored(cn, True, None)
    return arms_result(arms, ctl(True, okn and ok2, {"n_prime": on, "2_P2_is_2_P1_control": o2, "setup": obs}),
                       "a target is held only when bound at P")


@item("CORE-KEEP-ORDER-1", SEC, "")
@keep_item
def keep_order(ctx):
    D = ctx.ident4
    kb = KeepBench(ctx)
    st = kb.st
    try:
        K, P = kb.bound()
        h = K["content_hash"]
        sk = sig(h, st.S)
        D3 = _D3()
        S3 = dict(st.S.peer["data"], note="further member")
        S3h = model.content_hash("system/peer", S3)
        Ck, ick = st.child(st.G, [_keep_grant(P)])
        P6 = kb.path("unbound")
        Ck6, ick6 = st.child(st.G, [_keep_grant(P6)])
        K7 = test_entity("k-double-prime")
        s7 = {"target": K7["content_hash"], "signer": st.S.hash, "signature": sk["data"]["signature"]}
        bad = sig(h, st.S, sig_bytes=s_plus_l(sk["data"]["signature"]))
        arms_drive = {
            "1": dict(signature=sk, P=P, drop=("identity",), targets=None),
            "2": dict(signature=sig(h, D), P=P, identity=D.peer["data"], targets=None),
            "3": dict(signature={"target": h, "signer": S3h, "signature": sk["data"]["signature"]}, P=P, identity=S3),
            "4": dict(signature=sk, P=P, identity=D3.peer["data"]),
            "5": dict(signature=bad, P=P, cap=Ck, inc=st.G_inc + ick),
            "6": dict(signature=sk, P=P6, cap=Ck6, inc=st.G_inc + ick6),
            "7": dict(signature=s7, P=P),
        }
        controls = {
            "1": dict(signature=sk, P=P, targets=None),
            "2": dict(signature=sig(h, D), P=P, identity=D.peer["data"]),
            "3": dict(signature=sk, P=P, identity=S3),
            "5": dict(signature=sk, P=P, cap=Ck, inc=st.G_inc + ick),
            "6": dict(signature=sk, P=P6),
            "7": dict(signature=sig(K7["content_hash"], st.S), P=P),
            "4": dict(signature=sk, P=P),            # last: it stores σ(K, S)
        }
        res, after, cres = {}, {}, {}
        for k, kw in arms_drive.items():
            res[k], same, after[k] = kb.watched([(st.q, h)], **kw)
            after[k]["unchanged"] = same
        for k, kw in controls.items():
            cres[k] = kb.keep(**kw)
    finally:
        kb.close()
    want = {"1": (400, "invalid_params"), "2": (400, "path_required"), "3": (400, "invalid_params"),
            "4": (400, "signature_unverified"), "5": (400, "signature_unverified"), "6": (403, "capability_denied"),
            "7": (400, "signature_unverified")}
    cwant = {"1": (400, "path_required"), "2": (400, "invalid_params"), "3": (400, "signature_unverified"),
             "5": (403, "capability_denied"), "6": (404, "target_not_held"), "7": (404, "target_not_held")}
    arms = []
    for k in ("1", "2", "3", "4", "5", "6", "7"):
        out, o = _exp(res[k], *want[k])
        o["stored_nothing"] = after[k]
        if not after[k]["unchanged"]:
            out = "FAIL"
        if k == "4" and S.refused_as(res[k], 400, "unsupported_key_type"):
            o["note"] = "400 unsupported_key_type appearing is FAIL (CSF-88: the key_type step is not reached)"
        arms.append((k, out, o))
    live = {k: S.refused_as(cres[k], *cwant[k]) for k in cwant}
    live["4"] = _stored(cres["4"], True, None)[0]
    return arms_result(arms, ctl(True, all(live.values()), {"later_step_live": live,
                                                            "controls": {k: _s(v) for k, v in cres.items()}}),
                       "keep answers the first of its checks that fails")


@item("CORE-KEEP-TYPES-1", SEC, "")
@keep_item
def keep_types(ctx):
    kb = KeepBench(ctx, need=[("system/tree", "get", "system/type/x")])
    st = kb.st
    try:
        rq = st.tree_get("system/type/system/signature/keep-request")
        rr = st.tree_get("system/type/system/signature/keep-result")
        rc = st.tree_get("system/type/system/signature/cnf-absent-%s" % secrets.token_hex(4))
    finally:
        kb.close()
    arms = []
    for name, r, fields in (("q_keep_request", rq, {"signature", "identity"}), ("r_keep_result", rr, {"path", "stored"})):
        d = r.result.get("data") if S.answered_ok(r) and isinstance(r.result.get("data"), dict) else {}
        f = d.get("fields")
        got = set(f.keys()) if isinstance(f, dict) else None
        o = dict(_s(r), result_type=r.result.get("type") if isinstance(r, S.Response) else None,
                 fields=sorted(got) if got is not None else None)
        arms.append((name, "PASS" if S.answered_ok(r) and got == fields else "FAIL", o))
    return arms_result(arms, ctl(True, read_state(rc)[0] == "none", {"absent_name": _s(rc)}),
                       "keep-request and keep-result are registered at system/type/*")


# ================================================================ token form at dispatch

@item("CORE-CAPTOK-FORM-DISPATCH-1", SEC, "")
def captok_form_dispatch(ctx):
    st = Seat(ctx, need=[NEED_PROBE, ("system/tree", "put", "cnf/x")])
    try:
        st.antecedent()
        p = st.p
        c0 = st.C0()

        def ch(res):
            return st.child(st.G, [dict(c0, resources={"include": res})])
        Cl, il = ch(["system/type/*"])
        Cw, iw = ch(["*"])
        Ca, ia = ch(["/%s/system/type/*" % p])
        Cx, ix = ch(["/*/system/type/*"])
        rl = st.call(st.probe_env(Cl, st.G_inc + il))
        rw = st.call(st.probe_env(Cw, st.G_inc + iw))
        E = test_entity("captok")
        ok, se, ante = _pointer_antecedent(st, E)
        rm = st.call(st.authored(Cw, st.G_inc + iw, targets=[ptr(st.q, E["content_hash"])])) if ok else None
        ca = st.call(st.probe_env(Ca, st.G_inc + ia))
        cx = st.call(st.probe_env(Cx, st.G_inc + ix))
    finally:
        st.close()
    arms = []
    for name, r in (("l_relative", rl), ("w_bare_star", rw)):
        out, o = _exp(r, 403, "capability_denied")
        if isinstance(r, S.Response) and r.status == 404 and r.code == "handler_not_found":
            o["note"] = ("404 handler_not_found is FAIL: the link covers system/tree at p for get and fails on the "
                         "resource (§6.7; CSF-81, decided by 0.8.4.14)")
        arms.append((name, out, o))
    if not ok:
        arms.append(("m_own_frame", "SKIP", {"precondition": "the pointer read antecedent did not hold", "observed": ante}))
    else:
        arms.append(("m_own_frame", "PASS" if S.answered_ok(rm) and read_state(rm) == ("entity", se["content_hash"])
                     else "FAIL", _s(rm)))
    arms += [("a_explicit_p", "PASS" if st.probe_ok(ca) else "FAIL", _s(ca)),
             ("x_cross_peer", "PASS" if st.probe_ok(cx) else "FAIL", _s(cx))]
    return arms_result(arms, ctl(True, st.probe_ok(ca) and not st.probe_ok(rl), {"a_explicit_p": _s(ca),
                                                                              "x_cross_peer": _s(cx)}),
                       "a peer-relative resource in S's link names q's namespace, never p's")


# ================================================================ handshake tokens

def _need_configure(st):
    if not covers(st.G["data"], st.p, st.p, "system/capability", "configure", "system/capability/policy/x"):
        raise Skip("posture precondition: G does not cover system/capability:configure on the policy path")


def _session_as(ctx, H):
    """H's own session to p (H authenticates there once). Returns its Seat."""
    return Seat(ctx, ident=H, need_live=False)


def _past_half(seat, tok, ttl_ms, margin_ms=800):
    """Wait, on the peer's clock (t0), until `tok` is past half its lifetime: created_at + ttl_ms/2 + margin."""
    c = tok["data"].get("created_at")
    now = seat.t0()
    if isinstance(c, int) and isinstance(now, int):
        time.sleep(max(0, c + ttl_ms // 2 + margin_ms - now) / 1000)
    else:
        time.sleep((ttl_ms // 2 + margin_ms) / 1000)


def _renewed(r):
    """The token a `connect:renew` response delivers, with the entities an authored request presents beside it
    (the token, its granter's identity, the granter's signature over it), or (None, [])."""
    if not S.answered_ok(r) or not isinstance(r.result.get("data"), dict):
        return None, []
    th = r.result["data"].get("token")
    tok = r.included.get(th) if isinstance(th, bytes) else None
    if not isinstance(tok, dict) or not model.hash_binds(tok):
        return None, []
    inc = [tok]
    gr = r.included.get(tok.get("data", {}).get("granter"))
    if isinstance(gr, dict):
        inc.append(gr)
    inc += [e for e in r.included.values() if e.get("type") == "system/signature" and e.get("data", {}).get("target") == th]
    return tok, inc


# retired in check set 0.10, not registered: CORE-GRANT-REPLACED-5
def grant_replaced_5(ctx):
    L = 12000
    st = Seat(ctx, need=[NEED_PROBE])
    held, arms, ctrl = [], [], {}
    rr2 = rg = None
    try:
        _need_configure(st)
        H = fresh()
        ok, r, _ = configure_entry(st, H.hash, [_Ep(st)], ttl_ms=L)
        if not ok:
            raise Skip("setup: E(H; [Ep]; ttl_ms %d) was not written and read back: %r" % (L, _s(r)))
        a = _session_as(ctx, H)
        held.append(a)
        T1, T1_inc = a.G, list(a.G_inc)
        pa = a.call(a.probe_env(T1, T1_inc))
        if not S.answered_ok(pa):
            raise Skip("setup: PROBE by H under T1 on session A was not 200: %r" % (_s(pa),))
        # (r) past half of T1's life (the corresponding check's timing; the text sets none), a bare renew on A. T1 is
        # presented on A at once, before H authenticates anywhere again, so the renew is the only mint after T1: a
        # fresh authenticate would revoke T1 by itself (§4.2), and could not tell a renew that revokes from one that
        # does not.
        _past_half(a, T1, L)
        rn = a.s.call(a.s.renew())
        if not S.answered_ok(rn):
            raise Skip("setup: renew on A was not answered 200: %r" % (_s(rn),))
        T2, T2_inc = _renewed(rn)
        t2 = rn.result.get("data", {}).get("token") if isinstance(rn.result.get("data"), dict) else None
        if t2 == T1["content_hash"]:
            arms.append(("r", "not-applicable", {"note": "renew returned T1 (§4.2 MAY): no fresh mint, nothing replaced"}))
        elif T2 is None:
            arms.append(("r", "inconclusive", {"not_constructible": "the renew response does not carry the token it "
                                                                    "names, so T2 cannot be presented as the control",
                                               "renew": _s(rn)}))
        else:
            out, o = _exp(a.call(a.probe_env(T1, T1_inc)), 403, "capability_revoked")
            o.update(T1=T1["content_hash"].hex(), T2=T2["content_hash"].hex(),
                     marker_T1=_s(st.tree_get(st.marker_path(T1["content_hash"]))))
            arms.append(("r", out, o))
            rr2 = a.call(a.probe_env(T2, T2_inc))
            ctrl["r_T2_on_A"] = _s(rr2)
        # (a) H opens F and authenticates -> Tx; past half of Tx's life, H opens G and authenticates -> Ty. G's
        # authenticate is the only mint after Tx.
        f = _session_as(ctx, H)
        held.append(f)
        Tx, Tx_inc = f.G, list(f.G_inc)
        _past_half(f, Tx, L)
        g = _session_as(ctx, H)
        held.append(g)
        Ty = g.G
        if Ty["content_hash"] == Tx["content_hash"]:
            arms.append(("a", "not-applicable", {"note": "authenticate returned the earlier token (§4.2 MAY)"}))
        else:
            out, o = _exp(g.call(g.probe_env(Tx, Tx_inc)), 403, "capability_revoked")
            arms.append(("a", out, dict(o, replaced=Tx["content_hash"].hex(), fresh=Ty["content_hash"].hex())))
        rg = g.call(g.probe_env(g.G, g.G_inc))
        ctrl["a_own_token_on_G"] = _s(rg)
    finally:
        for x in held:
            x.close()
        st.close()
    differed = (rr2 is None or S.answered_ok(rr2)) and S.answered_ok(rg)
    return arms_result(arms, ctl(True, differed, ctrl),
                       "the token a renew or a fresh authenticate replaces is revoked by that mint")


@item("CORE-HANDSHAKE-LIFETIME-1", SEC, "")
def handshake_lifetime(ctx):
    st = Seat(ctx, need=[NEED_PROBE])
    toks, entries, setup = {}, {}, {}
    try:
        _need_configure(st)
        for name, ttl in (("t1", 1200000), ("t2", 2400000), ("n", None), ("z", 0)):
            H = fresh()
            ok, r, entry = configure_entry(st, H.hash, [_Ep(st)], ttl_ms=ttl)
            setup[name] = {"configure": _s(r), "entry_expires_at": (entry or {}).get("expires_at")}
            if not ok:
                continue
            entries[name] = entry
            try:
                h = _session_as(ctx, H)
            except Skip as e:
                setup[name]["authenticate"] = str(e)
                continue
            toks[name] = h.G["data"]
            h.close()
    finally:
        st.close()
    arms = []
    for name, ttl in (("t1", 1200000), ("t2", 2400000), ("n", None), ("z", 0)):
        if name not in toks:
            arms.append((name, "SKIP", {"precondition": "E(H) was not written and read back, or H did not "
                                                        "authenticate", "setup": setup.get(name)}))
            continue
        d, e = toks[name], entries[name]
        ca, ea, ee = d.get("created_at"), d.get("expires_at"), e.get("expires_at")
        o = {"created_at": ca, "expires_at": ea, "entry_expires_at": ee}
        if name in ("t1", "t2"):
            if not isinstance(ca, int) or not isinstance(ea, int):
                out = "FAIL"
            else:
                bound = ca + ttl if not isinstance(ee, int) else min(ca + ttl, ee)
                out = "PASS" if ea == bound else ("FAIL" if ea > bound else "inconclusive")
                if out == "inconclusive":
                    o["note"] = "earlier than both bounds: held inconclusive (CSF-90)"
        elif name == "n":
            if isinstance(ee, int):
                out = "inconclusive"
                o["note"] = "the entry carries expires_at: held inconclusive (CSF-90)"
            else:
                out = "PASS" if "expires_at" not in d else "FAIL"
        else:
            out = "PASS" if isinstance(ca, int) and ea == ca else "FAIL"
        arms.append((name, out, o))
    diff = None
    if "t1" in toks and "t2" in toks:
        try:
            diff = (toks["t2"]["expires_at"] - toks["t2"]["created_at"]) - \
                (toks["t1"]["expires_at"] - toks["t1"]["created_at"])
        except (KeyError, TypeError):
            diff = None
    if diff is None:
        c = ctl(False, False, {}, why="(t1) or (t2) did not yield a token with created_at and expires_at")
        c["ran"], c["outcome"] = True, "same"
        c["observed"] = {"setup": setup}
    else:
        c = ctl(True, diff == 1200000, {"t2_minus_t1_lifetime_ms": diff})
    return arms_result(arms, c, "a handshake token's lifetime is its policy entry's ttl_ms")


# retired in check set 0.10, not registered: CORE-GRANT-REPLACED-4
def grant_replaced_4(ctx):
    st = Seat(ctx, need=[NEED_PROBE])
    ha = hb = hp = None
    try:
        _need_configure(st)
        H, H2 = fresh(), fresh()
        Ep, Ex = _Ep(st), _Ex(st)
        ok1, r1, _ = configure_entry(st, H.hash, [Ep, Ex])
        ok2, r2, _ = configure_entry(st, H2.hash, [Ep])
        if not (ok1 and ok2):
            raise Skip("setup: E(H; [Ep, Ex]) or E(H'; [Ep]) was not written and read back: %r" % ([_s(r1), _s(r2)],))
        ha = _session_as(ctx, H)
        T1, T1_inc = ha.G, ha.G_inc
        pa = ha.call(ha.probe_env(T1, T1_inc))
        if not S.answered_ok(pa):
            raise Skip("setup: PROBE by H under T1 on session A was not 200: %r" % (_s(pa),))
        hp = _session_as(ctx, H2)
        Tp = hp.G
        hp.close()
        hp = None
        if Tp["data"].get("grants") == T1["data"].get("grants"):
            raise Skip("the narrowing did not change the delivered grant")
        okn, rn, _ = configure_entry(st, H.hash, [Ep])
        if not okn:
            raise Skip("setup: S's rewrite E(H; [Ep]) was not answered success: %r" % (_s(rn),))
        hb = _session_as(ctx, H)
        T2, T2_inc = hb.G, hb.G_inc
        under_t1 = hb.call(hb.probe_env(T1, T1_inc))
        under_t2 = hb.call(hb.probe_env(T2, T2_inc))
        marker = st.tree_get(st.marker_path(T1["content_hash"]))
        ante = st.call(st.probe_env(st.G, st.G_inc))
    finally:
        for x in (ha, hb, hp):
            if x:
                x.close()
        st.close()
    arms = []
    fresh_mint = T2["content_hash"] != T1["content_hash"]
    arms.append(("fresh_token", "PASS" if fresh_mint else "FAIL", {"T2_differs_from_T1": fresh_mint}))
    out, o = _exp(under_t1, 403, "capability_revoked")
    md = marker.result.get("data") if S.answered_ok(marker) else None
    o["marker"] = _s(marker)
    if not (isinstance(md, dict) and md.get("token") == T1["content_hash"]):
        out = "FAIL" if out == "PASS" else out
        o["marker_readable"] = False
    arms.append(("t1_revoked", out, o))
    witness_ok = S.answered_ok(under_t2) and S.answered_ok(ante) and \
        under_t2.result.get("content_hash") == ante.result.get("content_hash")
    return arms_result(arms, ctl(True, witness_ok, {"probe_under_T2": _s(under_t2)}),
                       "a narrowed policy's next handshake mints afresh and revokes the token it replaces")


@item("CORE-HANDSHAKE-RECORD-1", SEC, "")
def handshake_record(ctx):
    st = Seat(ctx, need=[NEED_PROBE, ("system/tree", "put", "system/capability/issued/x")])
    h = None
    try:
        st.antecedent()
        H = fresh()
        h = _session_as(ctx, H)
        GH, GH_inc = h.G, h.G_inc
        rp = st.record_path(GH["content_hash"])
        rec = st.tree_get(rp)
        p0 = h.call(h.probe_env(GH, GH_inc))
        held = read_state(rec) == ("entity", GH["content_hash"]) and \
            S.answered_ok(p0) and p0.result.get("content_hash") == st.witness
        if not held:
            raise Skip("the antecedent (G_H's record readable under G at %s; PROBE by H under G_H -> 200) did not "
                       "hold: %r" % (rp, {"record": _s(rec), "probe": _s(p0)}))
        drop = st.tree_put(rp)
        after_drop = h.call(h.probe_env(GH, GH_inc))
        rebind = st.tree_put(rp, GH)
        after_rebind = h.call(h.probe_env(GH, GH_inc))
    finally:
        if h:
            h.close()
        st.close()
    if not S.answered_ok(drop):
        return Result("SKIP", "S's drop of G_H's record was not answered 200: %r" % (_s(drop),), {"drop": _s(drop)},
                      {"ran": False, "outcome": "not-run", "observed": {}})
    o1, od = _exp(after_drop, 403, "capability_denied")
    o2 = "PASS" if S.answered_ok(after_rebind) and after_rebind.result.get("content_hash") == st.witness else "FAIL"
    arms = [("after_drop", o1, od), ("after_rebind", o2, dict(_s(after_rebind), rebind=_s(rebind)))]
    return arms_result(arms, ctl(True, S.answered_ok(p0) and S.answered_ok(rebind),
                                 {"antecedent": _s(p0), "note": "the antecedent and the re-bind arm are the control"}),
                       "a handshake token is honoured only while its record is held")


ECHO_AT = "system/validate/echo"
AUTHN = ("system/protocol/connect", "authenticate")


class Dialer:
    """The dialer terms of `CORE-HANDSHAKE-DIALER-*`: R is the run's partner (an existing peer, `ctx.partner`), reached
    by p only through a tap (`ecp/tap.py`), a party on the path that relays both halves unchanged. What makes p dial is
    the outbound seam every peer provides (§6.13(b); `GUIDE-CONFORMANCE` §7a `dispatch-outbound`), aimed at R, under a
    credential R minted (§1.4: a credential the TARGET peer minted for this peer relaxes Dimension 4): Q authenticates at
    R, and Q delegates R's handshake grant to p. Where R is reached is a `tcp` transport profile for R in p's tree, at
    the path §3.13 names, `system/peer/transport/{peer_id_hex}/{profile-id}`, naming the tap's address over `plain`."""

    def __init__(self, ctx, st, seat=False):
        from ..context import Ctx
        from ..tap import SeatTap, Tap
        pt = getattr(ctx, "partner", None)
        if not isinstance(pt, dict) or not pt.get("addr"):
            raise Skip("the run declares no partner (UP.diag `partner`, tools/peer-run.py partner): R, the peer p "
                       "dials, is an existing peer the run names, never one built here")
        if ctx.channel != "plain":
            raise Skip("binding: the dial is read by a party on the path, which reads only `plain` (ENTITY-CHANNEL-PLAIN "
                       "§3); this run is over %s" % ctx.channel)
        self.st, self.tap, self.path = st, None, None
        rc = Ctx(pt["addr"], {})
        rs = S.Session(rc)
        try:
            why = rs.ready()
            if why:
                raise Skip("setup: R's first frame (the partner, %s): %s" % (pt["addr"], why))
            self.R_pid, self.R = rs.responder_peer_id, rs.responder
            Q = fresh()
            ra = rs.authenticate(Q)
            if rs.token is None:
                raise Skip("setup: Q's authenticate at R did not deliver a grant: %r" % (_s(ra),))
            T_R = rs.token
            r_sig = [e for e in rs.grant if e.get("type") == "system/signature"
                     and e["data"].get("target") == T_R["content_hash"]]
        finally:
            rs.close()
        if not r_sig:
            raise Skip("setup: R's signature over its grant to Q is not in its authenticate response")
        now = st.t0()
        child = model.entity(TOKEN_T, {
            "grants": [{"handlers": {"include": [ECHO_AT]}, "operations": {"include": ["echo"]},
                        "resources": {"include": ["*"]}}],
            "granter": Q.hash, "grantee": st.p_entity["content_hash"], "parent": T_R["content_hash"],
            "created_at": now - 600000,
            "expires_at": min(now + HOUR, T_R["data"]["expires_at"]) if isinstance(T_R["data"].get("expires_at"), int)
            else now + HOUR,
            "nonce": secrets.token_bytes(16)})
        self.cred = {"reentry_capability": child, "reentry_ancestors": [T_R], "reentry_granters": [Q.peer, self.R],
                     "reentry_cap_signatures": [Q.signature_entity(child["content_hash"]), r_sig[0]]}
        self.tap = SeatTap(pt["addr"]) if seat else Tap(pt["addr"])
        self.path = "system/peer/transport/%s/cnf" % self.R["content_hash"].hex()
        prof = model.entity("system/peer/transport/tcp", {
            "peer_id": self.R_pid, "transport_type": "tcp", "endpoint": {"url": "tcp://" + self.tap.addr},
            "supported_ops": ["EXECUTE"], "freshness": "live", "nonce_required": True, "cap_flow": "both",
            "channel": "plain"})
        r = st.tree_put(self.path, prof)
        if not S.answered_ok(r):
            self.close()
            raise Skip("setup: binding R's transport profile at %s was not answered 200: %r" % (self.path, _s(r)))

    def dial(self):
        """p's dispatch-outbound to R's echo handler, until a connection reaches the tap (twice at most: a peer that
        keeps a connection to R from an earlier dial finds it ended, and dials on the next dispatch). Returns
        (p's authenticate envelope or None, the connection, the dispatch answers)."""
        answers = []
        for _ in range(2):
            n0 = self.tap.count()
            env = self.st.authored(self.st.G, self.st.G_inc, uri="system/validate/dispatch-outbound",
                                   operation="dispatch", params=model.entity("primitive/any", dict(
                                       {"target": "entity://%s/%s" % (self.R_pid, ECHO_AT), "operation": "echo",
                                        "value": {"cnf": secrets.token_hex(8)}}, **self.cred)))
            r = self.st.s.call(env, timeout=S.T_RESPONSE + 15)
            answers.append(_s(r))
            if S.refused_as(r, 404, "handler_not_found"):
                raise Skip("the §7a test handlers are not installed (posture: --validate): dispatch-outbound is "
                           "404 handler_not_found")
            time.sleep(0.3)
            for c in self.tap.since(n0):
                for fb in tap_frames(c["i2r"]):
                    e, _, _ = S.decode_frame(fb)
                    d = e["root"].get("data") if isinstance(e, dict) and isinstance(e.get("root"), dict) else None
                    if isinstance(d, dict) and (d.get("uri"), d.get("operation")) == AUTHN:
                        return e, c, answers
                return None, c, answers
        return None, None, answers

    def reply(self, c):
        """R's authenticate response on connection c (the other half), or None."""
        for fb in tap_frames(c["r2i"]):
            e, _, _ = S.decode_frame(fb)
            root = e.get("root") if isinstance(e, dict) else None
            res = root.get("data", {}).get("result") if isinstance(root, dict) and root.get("type") == S.RESPONSE \
                else None
            if isinstance(res, dict) and res.get("type") == "system/capability/grant":
                return e
        return None

    def close(self):
        if self.tap:
            self.tap.close()
        if self.path:
            self.st.tree_put(self.path)


def _delivered(env):
    """The token an authenticate (params.grant.token) or an authenticate response (result.data.token) delivers."""
    d = env["root"]["data"]
    if env["root"]["type"] == S.EXECUTE:
        g = d.get("params", {}).get("data", {}).get("grant") if isinstance(d.get("params"), dict) else None
        th = g.get("token") if isinstance(g, dict) else None
    else:
        rd = d.get("result", {}).get("data") if isinstance(d.get("result"), dict) else None
        th = rd.get("token") if isinstance(rd, dict) else None
    tok = env.get("included", {}).get(th) if isinstance(th, bytes) else None
    return th, (tok if isinstance(tok, dict) and tok.get("type") == TOKEN_T and model.hash_binds(tok) else None)


def _judge_grant(env, granter, grantee_hash, Ep, p):
    """§4.4: the token is carried, granted by `granter` to `grantee_hash`, signed by `granter`, and covers Ep (floor ∪
    the granter's policy entry for that identity) read in p's frame."""
    th, tok = _delivered(env)
    td = tok["data"] if tok else {}
    return {"grant_present": isinstance(th, bytes), "token_carried": tok is not None,
            "granter": td.get("granter") == granter["content_hash"],
            "grantee": td.get("grantee") == grantee_hash,
            "signature_verifies": bool(tok) and model.signature_verifies(th, granter["content_hash"], granter,
                                                                         env.get("included", {})),
            "covers_entry": bool(tok) and attenuated({"grants": [Ep]}, td, p, p, p)}


@item("CORE-HANDSHAKE-DIALER-GRANT-1", SEC, "")
def handshake_dialer_grant(ctx):
    st = Seat(ctx, need=[NEED_PROBE])
    dl = None
    try:
        _need_configure(st)
        dl = Dialer(ctx, st)
        Ep = _Ep(st)
        ok, r, _ = configure_entry(st, dl.R["content_hash"], [Ep])
        if not ok:
            raise Skip("setup: E(R; [Ep]) was not written and read back: %r" % (_s(r),))
        auth, conn, answers = dl.dial()
        if auth is None:
            raise Inconclusive("p did not dial R: no authenticate reached the tap (dispatch answers %r)" % (answers,))
        reply = dl.reply(conn)
        floor = _session_as(ctx, fresh())
        F = floor.G
        floor.close()
    finally:
        if dl:
            dl.close()
        st.close()
    got = _judge_grant(auth, st.p_entity, dl.R["content_hash"], Ep, st.p)
    _, T = _delivered(auth)
    obs = dict(got, token=T["data"] if T else None, dispatch=answers,
               floor_of_fresh_identity_covered=bool(T) and attenuated({"grants": F["data"].get("grants", [])},
                                                                    T["data"], st.p, st.p, st.p),
               note="`floor_of_fresh_identity_covered` is observed, not judged: what an identity with no entry "
                    "receives may carry a `default` entry besides the floor")
    out = "PASS" if all(got.values()) else "FAIL"
    # control: the same judgement on R's grant to p, read from the other half of the same connection, fails
    cj = _judge_grant(reply, st.p_entity, dl.R["content_hash"], Ep, st.p) if reply else None
    return arms_result([("authenticate_grant", out, obs)],
                       ctl(reply is not None, bool(cj) and not (cj["granter"] or cj["grantee"]),
                           {"judgement_on_R_grant": cj}),
                       "p, dialing R, sent `grant`: a token it signed for R, covering its entry for R")


def _carries_what_verifies(env, th, signer):
    """§4.4: `included` holds the token `th`, `signer`'s `system/peer`, and a signature by it over the token that
    verifies under the carried entity. `env` is the frame as received; `signer` is the entity the session showed."""
    inc = env.get("included", {}) if isinstance(env, dict) else {}
    tok = inc.get(th) if isinstance(th, bytes) else None
    peer = inc.get(signer["content_hash"])
    peer_ok = isinstance(peer, dict) and peer.get("type") == "system/peer" and model.hash_binds(peer)
    return {"token_carried": isinstance(tok, dict) and tok.get("type") == TOKEN_T and model.hash_binds(tok),
            "initiator_identity_carried": peer_ok,
            "signature_verifies_under_it": peer_ok and model.signature_verifies(th, signer["content_hash"], peer, inc)}


def _without(env, h):
    return dict(env, included={k: v for k, v in env.get("included", {}).items() if k != h})


@item("CORE-HANDSHAKE-DIALER-GRANT-CARRIED-1", SEC, "security/authenticate_grant_carries_what_verifies_it")
def handshake_dialer_grant_carried(ctx):
    st = Seat(ctx, need=[NEED_PROBE])
    dl = None
    try:
        dl = Dialer(ctx, st)
        auth, conn, answers = dl.dial()
        if auth is None:
            raise Inconclusive("p did not dial R: no authenticate reached the tap (dispatch answers %r)" % (answers,))
    finally:
        if dl:
            dl.close()
        st.close()
    th, _ = _delivered(auth)
    if not isinstance(th, bytes):
        return arms_result([("carried", "not-applicable", {"note": "p's authenticate carries no `grant`: the rule binds "
                                                                   "an authenticate that carries one", "dispatch": answers})],
                           ctl(False, None, None, "not run: no grant"), "")
    got = _carries_what_verifies(auth, th, st.p_entity)
    out = "PASS" if all(got.values()) else "FAIL"
    sigs = [k for k, e in auth.get("included", {}).items() if isinstance(e, dict) and e.get("type") == "system/signature"
            and e.get("data", {}).get("target") == th]
    # instrument control (§5.2b.1): the same judgement fails with the token's signature, or p's identity, removed
    m_sig = not all(_carries_what_verifies(_without(auth, sigs[0]) if sigs else auth, th, st.p_entity).values())
    m_id = not all(_carries_what_verifies(_without(auth, st.p_entity["content_hash"]), th, st.p_entity).values())
    return arms_result([("carried", out, dict(got, token=th.hex(), dispatch=answers))],
                       ctl(True, m_sig and m_id, {"instrument_signature_removed_fails": m_sig,
                                                  "instrument_identity_removed_fails": m_id}),
                       "p's authenticate carried its grant's token, its own identity, and a signature that verifies")


def _bare_renew(**over):
    d = {"request_id": S.new_request_id(), "uri": "system/protocol/connect", "operation": "renew",
         "params": S.empty_params()}
    d.update(over)
    return model.make_envelope(model.entity(S.EXECUTE, d))


def _renew_at_dialer(dl, conn, st, **over):
    """A bare `connect:renew` sent to p by the tap's seat on the connection p dialed to R; p's answer, judged as a
    response p signs and that names the renew (§3.3), or None."""
    env = _bare_renew(**over)
    f = dl.tap.send(conn, S.encode_env(env), env["root"]["data"]["request_id"], S.T_RESPONSE + 5)
    if f is None:
        return None, env
    e, viol, err = S.decode_frame(f)
    return S.Response(f, e, viol, err, st.p_entity, model.name_of(env)), env


def _renewed_grant(r, granter, grantee_hash):
    res = r.result if isinstance(r, S.Response) else {}
    rd = res.get("data") if isinstance(res.get("data"), dict) else {}
    th = rd.get("token")
    inc = r.included if isinstance(r, S.Response) else {}
    tok = inc.get(th) if isinstance(th, bytes) else None
    td = tok["data"] if isinstance(tok, dict) and tok.get("type") == TOKEN_T and model.hash_binds(tok) else {}
    return {"answered_200": S.answered_ok(r), "result_is_grant": res.get("type") == "system/capability/grant",
            "token_carried": bool(td), "granter": td.get("granter") == granter["content_hash"],
            "grantee": td.get("grantee") == grantee_hash,
            "signature_verifies": bool(td) and model.signature_verifies(th, granter["content_hash"], granter, inc)}, td, \
        {"granter_identity_carried": isinstance(inc.get(granter["content_hash"]), dict)}


@item("CORE-RENEW-DIALER-1", SEC, "security/renew_served_by_the_dialing_end")
def renew_dialer(ctx):
    st = Seat(ctx, need=[NEED_PROBE])
    dl = None
    try:
        dl = Dialer(ctx, st, seat=True)
        auth, conn, answers = dl.dial()
        if auth is None:
            raise Inconclusive("p did not dial R: no authenticate reached the tap (dispatch answers %r)" % (answers,))
        r, _ = _renew_at_dialer(dl, conn, st)
        rc, _ = _renew_at_dialer(dl, conn, st, author=dl.R["content_hash"]) if r is not None else (None, None)
    finally:
        if dl:
            dl.close()
        st.close()
    if r is None:
        return arms_result([("renew", "inconclusive", {"why": "no answer to the renew on the connection p dialed: p may "
                                                              "have closed it after the dispatch", "dispatch": answers})],
                           ctl(False, None, None, "not run"), "")
    got, td, rec = _renewed_grant(r, st.p_entity, dl.R["content_hash"])
    out = "PASS" if all(got.values()) and r.signed and r.names_sent else "FAIL"
    obs = dict(got, answer=_s(r), recorded_not_scored=rec, grants=td.get("grants"))
    return arms_result([("renew", out, obs)],
                       ctl(True, S.refused_as(rc, 400, "invalid_request"), {"renew_with_author": _s(rc) if rc else None}),
                       "the dialing end served renew: 200, a grant it signed for R, carried")


@item("CORE-RENEW-EMPTY-1", SEC, "security/renew_of_an_empty_assembly_is_an_empty_grant")
def renew_empty(ctx):
    st = Seat(ctx, need=[NEED_PROBE])
    dl = None
    arms = []
    try:
        own = st.s.token["data"].get("grants") if isinstance(st.s.token, dict) else None
        if own:
            arms.append(("r_responder", "not-applicable", {"note": "the state is not constructible here: p's floor and "
                         "policy give the suite %d grant entr(ies) at authenticate" % len(own)}))
        else:
            r = st.s.call(_bare_renew())
            got, td, _ = _renewed_grant(r, st.p_entity, st.s.ident.hash)
            ok = got["answered_200"] and got["result_is_grant"] and got["token_carried"] and td.get("grants") == []
            arms.append(("r_responder", "PASS" if ok else "FAIL", dict(got, answer=_s(r))))
        dl = Dialer(ctx, st, seat=True)
        auth, conn, answers = dl.dial()
        if auth is None:
            arms.append(("d_dialer", "inconclusive", {"why": "p did not dial R", "dispatch": answers}))
        else:
            _, T = _delivered(auth)
            g = T["data"].get("grants") if T else None
            if g:
                arms.append(("d_dialer", "not-applicable", {"note": "the state is not constructible here: p's floor "
                             "and policy give R %d grant entr(ies) at authenticate" % len(g)}))
            else:
                r, _ = _renew_at_dialer(dl, conn, st)
                if r is None:
                    arms.append(("d_dialer", "inconclusive", {"why": "no answer to the renew on the connection p "
                                                                     "dialed"}))
                else:
                    got, td, _ = _renewed_grant(r, st.p_entity, dl.R["content_hash"])
                    ok = got["answered_200"] and got["result_is_grant"] and got["token_carried"] \
                        and td.get("grants") == []
                    arms.append(("d_dialer", "PASS" if ok else "FAIL", dict(got, answer=_s(r))))
        ran = [a for a in arms if a[1] in ("PASS", "FAIL")]
        rc = st.s.call(_bare_renew(author=st.s.ident.hash)) if ran else None
    finally:
        if dl:
            dl.close()
        st.close()
    if not ran:
        return arms_result(arms, ctl(False, None, None, "not run: no arm's state was constructible"), "")
    return arms_result(arms, ctl(True, S.refused_as(rc, 400, "invalid_request"), {"renew_with_author": _s(rc)}),
                       "a renew where floor and policy give nothing: 200, a grant covering nothing")


@item("CORE-HANDSHAKE-DIALER-REVOKES-NOTHING-1", SEC, "")
def handshake_dialer_revokes_nothing(ctx):
    """The retired DIALER-REPLACED-1's setup and drive, under §4.2's rule now: the second mint leaves T1 as it was. The
    suite does not hold R's key, so T1 is never presented: its marker and its record are the state probes."""
    st = Seat(ctx, need=[NEED_PROBE])
    dl = None
    try:
        _need_configure(st)
        dl = Dialer(ctx, st)
        Rh = dl.R["content_hash"]
        Ep, Ex = _Ep(st), _Ex(st)
        ok, r, _ = configure_entry(st, Rh, [Ep, Ex])
        if not ok:
            raise Skip("setup: E(R; [Ep, Ex]) was not written and read back: %r" % (_s(r),))
        a1, _, ans1 = dl.dial()
        if a1 is None:
            raise Inconclusive("p did not dial R: no authenticate reached the tap (dispatch answers %r)" % (ans1,))
        _, T1 = _delivered(a1)
        if T1 is None:
            raise Skip("setup: p's first authenticate to R carried no token (CORE-HANDSHAKE-DIALER-GRANT-1)")
        h1 = T1["content_hash"]
        ante = {"record": read_state(st.tree_get(st.record_path(h1))),
                "marker": read_state(st.tree_get(st.marker_path(h1)))}
        if ante["record"] != ("entity", h1) or ante["marker"][0] != "none":
            raise Skip("the antecedent (T1's issuance record held, no revocation marker for T1) did not hold: %r"
                       % (ante,))
        okn, rn, _ = configure_entry(st, Rh, [Ep])
        if not okn:
            raise Skip("setup: S's rewrite E(R; [Ep]) was not answered success: %r" % (_s(rn),))
        dl.tap.cut()
        a2, _, ans2 = dl.dial()
        if a2 is None:
            raise Inconclusive("p did not dial R a second time (dispatch answers %r)" % (ans2,))
        _, T2 = _delivered(a2)
        h2 = T2["content_hash"] if T2 else None
        m1, rec1 = st.tree_get(st.marker_path(h1)), st.tree_get(st.record_path(h1))
        c_ok = None
        if h2 and h2 != h1:
            c_ok, c_obs = st.revoke(h1)            # the control: a marker is seen where there is one
    finally:
        if dl:
            dl.close()
        st.close()
    if T2 is None:
        return arms_result([("t1_as_it_was", "SKIP", {"precondition": "p's second authenticate to R carried no token"})],
                           ctl(False, False, {}), "")
    if h2 == h1:
        return arms_result([("t1_as_it_was", "not-applicable",
                             {"note": "p delivered T1 again (§4.2 MAY return a previously minted token): no second "
                                      "mint was made"})], ctl(False, False, {}), "")
    obs = {"antecedent": ante, "T1": h1.hex(), "T2": h2.hex(), "marker_T1": _s(m1), "record_T1": _s(rec1),
           "observable": "T1's marker and record under G; T1 is not presented (the suite does not hold R's key)"}
    if read_state(m1)[0] != "none":
        out = "FAIL"
    elif read_state(rec1) != ("entity", h1):
        out = "inconclusive"
        obs["note"] = ("T1's record is gone after the second mint: §5.1 lets a peer drop a record at any time, and "
                       "that it was not dropped because p minted another (§4.2) is not observable on the wire")
    else:
        out = "PASS"
    return arms_result([("t1_as_it_was", out, obs)], ctl(True, bool(c_ok), {"revoke_T1_under_G": c_obs}),
                       "p's second mint for R left T1 unrevoked and its record held")


# retired in check set 0.10, not registered: CORE-HANDSHAKE-DIALER-REPLACED-1
def handshake_dialer_replaced(ctx):
    st = Seat(ctx, need=[NEED_PROBE])
    dl = None
    try:
        _need_configure(st)
        dl = Dialer(ctx, st)
        Rh = dl.R["content_hash"]
        Ep, Ex = _Ep(st), _Ex(st)
        ok, r, _ = configure_entry(st, Rh, [Ep, Ex])
        if not ok:
            raise Skip("setup: E(R; [Ep, Ex]) was not written and read back: %r" % (_s(r),))
        a1, _, ans1 = dl.dial()
        if a1 is None:
            raise Inconclusive("p did not dial R: no authenticate reached the tap (dispatch answers %r)" % (ans1,))
        _, T1 = _delivered(a1)
        if T1 is None:
            raise Skip("setup: p's first authenticate to R carried no token (CORE-HANDSHAKE-DIALER-GRANT-1)")
        h1 = T1["content_hash"]
        ante = {"record": read_state(st.tree_get(st.record_path(h1))),
                "marker": read_state(st.tree_get(st.marker_path(h1)))}
        if ante["record"] != ("entity", h1) or ante["marker"][0] != "none":
            raise Skip("the antecedent (T1's issuance record held, no revocation marker for T1) did not hold: %r"
                       % (ante,))
        okn, rn, _ = configure_entry(st, Rh, [Ep])
        if not okn:
            raise Skip("setup: S's rewrite E(R; [Ep]) was not answered success: %r" % (_s(rn),))
        dl.tap.cut()
        a2, _, ans2 = dl.dial()
        if a2 is None:
            raise Inconclusive("p did not dial R a second time (dispatch answers %r)" % (ans2,))
        _, T2 = _delivered(a2)
        h2 = T2["content_hash"] if T2 else None
        m1 = st.tree_get(st.marker_path(h1))
        m2 = st.tree_get(st.marker_path(h2)) if h2 else None
        rec2 = st.tree_get(st.record_path(h2)) if h2 else None
    finally:
        if dl:
            dl.close()
        st.close()
    if T2 is None:
        return arms_result([("t1_revoked", "FAIL", {"note": "p's second authenticate to R carried no token"})],
                           ctl(False, False, {}), "")
    if h2 == h1:
        return arms_result([("t1_revoked", "not-applicable",
                             {"note": "p delivered T1 again (§4.2 MAY return a previously minted token): no fresh "
                                      "mint, nothing replaced"})], ctl(False, False, {}), "")
    md = m1.result.get("data") if S.answered_ok(m1) else None
    out = "PASS" if isinstance(md, dict) and md.get("token") == h1 else "FAIL"
    return arms_result([("t1_revoked", out, {"antecedent": ante, "T1": h1.hex(), "T2": h2.hex(),
                                             "marker_T1": _s(m1)})],
                       ctl(True, read_state(m2)[0] == "none" and read_state(rec2) == ("entity", h2),
                           {"marker_T2": _s(m2), "record_T2": _s(rec2),
                            "note": "only the token differs: T2 is recorded and carries no marker"}),
                       "the token p's fresh mint for R replaced carries a revocation marker; the fresh one does not")
