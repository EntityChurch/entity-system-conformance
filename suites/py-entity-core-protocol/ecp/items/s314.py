"""Check-set §3.14 (0.10, reading ENTITY-CORE-PROTOCOL.md 0.8.4.14) — multi-granter roots.

The §3.14 terms: E (ctx.ident3) and F (fresh), b and d, id(X), C0g, the co-signing seam and sig_p(h), MR(signers; K;
signed by …), Record h, and R0 with its antecedent.

**The co-signing seam.** The posture declares it as data, or there is none (check-set §3.14 terms, finding CSF-109).
This suite reads a member `co_signing_seam` of the peer's posture record (`UP.diag`'s `posture`): `{kind: "k", seed:
h'<32 bytes>'}` is seam (k), p launched with an identity key the suite holds as p's operator; the suite then signs
sig_p(h) with that key, after checking that its identity hash is p's. Seam (o), an operator exchange, is not
implemented by this suite. Where no seam this suite can use is declared, every arm that needs sig_p is SKIP, named
"co-signing seam not declared", never not-applicable.
"""

import secrets

from .. import ed25519, model, session as S
from ..chain import HOUR, MIN, TOKEN, Seat, code, fresh, read_state, respell, sig
from . import Result, Skip, arms_result, ctl, item

SEC = "3.14"
NEED_PROBE = ("system/tree", "get", "system/type/primitive/string")
NO_SEAM = "co-signing seam not declared"


def _s(r):
    return S.ev_summary(r)


def _exp(r, status, c):
    return ("PASS" if S.refused_as(r, status, c) else "FAIL"), _s(r)


class P:
    """p as a signer: its identity entity, and sig_p through the seam when one is declared."""

    def __init__(self, st, seam):
        self.peer = st.p_entity
        self.hash = st.p_entity["content_hash"]
        self.peer_id = st.p
        self.seam = seam

    def sign_hash(self, h):
        if self.seam is None:
            raise Skip(NO_SEAM)
        return self.seam.sign_hash(h)


def seam_of(ctx, st):
    """The declared co-signing seam (module docstring), as an Identity whose hash is p's, or None."""
    pos = ctx.posture or {}
    s = pos.get("co_signing_seam")
    if not isinstance(s, dict) or s.get("kind") != "k" or not isinstance(s.get("seed"), bytes) or len(s["seed"]) != 32:
        return None
    ident = model.Identity(s["seed"])
    if ident.hash != st.p_entity["content_hash"]:
        raise Skip("the declared co-signing seam's key is not p's identity key")
    return ident


class MS:
    def __init__(self, ctx, need=()):
        self.ctx = ctx
        self.st = Seat(ctx, need=[NEED_PROBE] + list(need))
        try:
            self.seam = seam_of(ctx, self.st)
        except Exception:
            self.st.close()
            raise
        self.p = P(self.st, self.seam)
        self.B, self.D, self.E = ctx.ident2, ctx.ident4, ctx.ident3
        self.C0g = self.st.C0()

    def MR(self, signers, K, signed_by, grants=None, parent=None, extra_sigs=(), drop_sig_of=(), **over):
        """MR(signers; K; signed by …): (root, the entities a request under it carries). `signed_by` entries are
        signer objects (p's sig_p needs the seam), or ready-made signature entities."""
        st = self.st
        d = {"grants": grants or [self.C0g],
             "granter": {"signers": [x if isinstance(x, bytes) else x.hash for x in signers], "threshold": K},
             "grantee": st.S.hash, "created_at": st.t0() - 10 * MIN, "expires_at": st.t0() + HOUR,
             "nonce": secrets.token_bytes(16)}
        if parent is not None:
            d["parent"] = parent
        d.update(over)
        root = model.entity(TOKEN, d)
        h = root["content_hash"]
        inc = [root]
        for x in signers:
            if not isinstance(x, bytes):
                inc.append(x.peer)
        for x in signed_by:
            if isinstance(x, dict):
                inc.append(x)
            else:
                if x in drop_sig_of:
                    continue
                inc.append(sig(h, None, sig_bytes=x.sign_hash(h), signer_hash=x.hash))
                inc.append(x.peer)
        inc += list(extra_sigs)
        return root, inc

    def record(self, root):
        return self.st.tree_put(self.st.record_path(root["content_hash"]), root)

    def probe(self, cap, inc, **kw):
        return self.st.call(self.st.probe_env(cap, inc, **kw))

    def r0(self):
        """R0 = MR(p, B, D; 2; signed by p, B), recorded, and its antecedent."""
        R0, i0 = self.MR([self.p, self.B, self.D], 2, [self.p, self.B])
        rec = self.record(R0)
        a = self.probe(R0, i0)
        if not self.st.probe_ok(a):
            raise Skip("R0 not established: %r" % ({"record": _s(rec), "probe": _s(a)},))
        return R0, i0

    def close(self):
        self.st.close()


def _needs_seam(ms):
    if ms.seam is None:
        ms.close()
        raise Skip(NO_SEAM + " (CSF-109): every arm of this item needs sig_p")


def _deny_without_control(arms, why):
    """Deny arms driven without the seam: a FAIL stands; otherwise the item is SKIP, its controls needing sig_p."""
    oc = [a[1] for a in arms]
    if "FAIL" in oc:
        return arms_result(arms, ctl(False, False, {}, why=why), "", "deny arms failing: ")
    obs = {a[0]: {"outcome": a[1], "observed": a[2]} for a in arms}
    return Result("SKIP", NO_SEAM + " (CSF-109): the deny arms ran and are recorded; " + why, obs,
                  {"ran": False, "outcome": "not-run", "observed": {"reason": why}})


# ================================================================ what a K-of-N root authorizes

@item("CORE-MULTISIG-ACCEPT-1", SEC, "")
def multisig_accept(ctx):
    ms = MS(ctx, need=[("system/tree", "put", "system/capability/issued/x")])
    _needs_seam(ms)
    st, p, B, D = ms.st, ms.p, ms.B, ms.D
    try:
        st.antecedent()
        roots = {"a": ([p, B, D], 2, [p, B]), "b": ([B, D, p], 2, [D, p]), "c": ([p, B], 2, [p, B]),
                 "d": ([p, B, D], 2, [p, B, D])}
        res, ctrl, recs = {}, {}, {}
        for k, (sg, K, by) in roots.items():
            R, inc = ms.MR(sg, K, by)
            recs[k] = ms.record(R)
            res[k] = ms.probe(R, inc)
            sp = sig(R["content_hash"], None, sig_bytes=p.sign_hash(R["content_hash"]), signer_hash=p.hash)
            ctrl[k] = ms.probe(R, [e for e in inc if e["content_hash"] != sp["content_hash"]])
        R0, i0 = ms.MR([p, B, D], 2, [p, B])
        rec0 = ms.record(R0)
        recs.update(e=rec0, x1=rec0, x2=rec0)
        sb = sig(R0["content_hash"], B)
        ctrl["a_without_B"] = ms.probe(R0, [e for e in i0 if e["content_hash"] != sb["content_hash"]])
        Ce, ice = st.child(R0, [ms.C0g], check=False)
        res["e"] = ms.probe(Ce, i0 + ice)
        genuine = {x.hash: sig(R0["content_hash"], None, sig_bytes=x.sign_hash(R0["content_hash"]),
                               signer_hash=x.hash)["content_hash"] for x in (p, B)}
        for k, before in (("x1", True), ("x2", False)):
            extra = []
            for x in (p, B):
                while True:
                    bad = sig(R0["content_hash"], None, sig_bytes=secrets.token_bytes(64), signer_hash=x.hash)
                    if (bad["content_hash"] < genuine[x.hash]) == before:
                        break
                extra.append(bad)
            res[k] = ms.probe(R0, i0 + extra)
            # the control: the altered candidates kept, the genuine sig_p removed (a peer that counts a candidate
            # naming p without verifying it answers this 200)
            sp0 = sig(R0["content_hash"], None, sig_bytes=p.sign_hash(R0["content_hash"]), signer_hash=p.hash)
            ctrl[k] = ms.probe(R0, [e for e in i0 if e["content_hash"] != sp0["content_hash"]] + extra)
        sp0 = sig(R0["content_hash"], None, sig_bytes=p.sign_hash(R0["content_hash"]), signer_hash=p.hash)
        ctrl["e"] = ms.probe(Ce, [e for e in i0 if e["content_hash"] != sp0["content_hash"]] + ice)
    finally:
        ms.close()
    arms = []
    for k in ("a", "b", "c", "d", "x1", "x2", "e"):
        if not S.answered_ok(recs[k]):
            # Terms: Record h is "answered 200"; an arm expecting 200 under an unrecorded root measures the record
            arms.append((k, "SKIP", {"precondition": "Record h not established", "record": _s(recs[k]),
                                     "probe": _s(res[k])}))
            ctrl.pop(k, None)
            continue
        arms.append((k, "PASS" if st.probe_ok(res[k]) else "FAIL", _s(res[k])))
    if not S.answered_ok(rec0):
        ctrl.pop("a_without_B", None)
    ok = all(S.refused_as(v, 403, "capability_denied") for v in ctrl.values())
    return arms_result(arms, ctl(True, ok, {k: _s(v) for k, v in ctrl.items()}),
                       "a well-formed K-of-N root p co-signed, at threshold and recorded, authorizes")


@item("CORE-KEYTYPE-MULTI-1", SEC, "security/keytype_multi_granter_unverifiable_signer_not_counted")
def keytype_multi(ctx):
    """§1.5 Where this binds: "Where a verdict counts signers (a multi-granter, §5.5), a signer whose key_type the peer
    does not verify is not counted, and nothing is refused for it." MR(U, p, B; 2), U listed first, signed by U, p, B."""
    from .s311 import unverified
    ms = MS(ctx, need=[("system/tree", "put", "system/capability/issued/x")])
    _needs_seam(ms)
    st, p, B = ms.st, ms.p, ms.B
    try:
        st.antecedent()
        U = unverified(st)
        R, inc = ms.MR([U, p, B], 2, [p, B])
        sU = U.signature_entity(R["content_hash"])
        rec = ms.record(R)
        r = ms.probe(R, inc + [sU])
        sb = sig(R["content_hash"], B)
        rc = ms.probe(R, [e for e in inc if e["content_hash"] != sb["content_hash"]] + [sU])
    finally:
        ms.close()
    if not S.answered_ok(rec):
        return Result("SKIP", "precondition: Record h not established", {"record": _s(rec)},
                      {"ran": False, "outcome": "not-run", "observed": {}})
    ok = st.probe_ok(r)
    return Result("PASS" if ok else "FAIL", "the unverifiable signer is not counted, and p and B meet the threshold"
                  if ok else "a 2-of-3 root met by p and B, beside a signer of a key type the peer does not verify, "
                  "was not admitted", dict(_s(r), key_type=U.key_type),
                  ctl(True, S.refused_as(rc, 403, "capability_denied"), {"without_B": _s(rc)}))


# ================================================================ what a multi-granter must be (M3)

@item("CORE-MULTISIG-FORM-1", SEC, "")
def multisig_form(ctx):
    ms = MS(ctx, need=[("system/tree", "put", "system/capability/issued/x")])
    _needs_seam(ms)
    p, B, D = ms.p, ms.B, ms.D
    try:
        ms.st.antecedent()
        ms.r0()
        forms = {"n1": ([p], 1, [p]), "dup": ([p, B, B], 2, [p, B]), "k0": ([p, B, D], 0, [p]),
                 "k1": ([p, B, D], 1, [p]), "kN": ([p, B, D], 4, [p, B, D])}
        res, recs = {}, {}
        for k, (sg, K, by) in forms.items():
            R, inc = ms.MR(sg, K, by)
            recs[k] = ms.record(R)
            res[k] = ms.probe(R, inc)
        R0, i0 = ms.MR([p, B, D], 2, [p, B])
        ms.record(R0)
        c = ms.probe(R0, i0)
    finally:
        ms.close()
    arms = []
    for k in ("n1", "dup", "k0", "k1", "kN"):
        r = res[k]
        o = dict(_s(r), record_write=_s(recs[k]))
        if S.refused_as(r, 403, "capability_denied") and not S.answered_ok(recs[k]):
            # Terms: p refused Record h (§3.6 permits an M3 check at store), so the issuance record step (§5.2 step
            # 4b) gives this root the same 403: a peer that tests M3 only at store answers alike
            out, o["note"] = "inconclusive", "refusal attributable to the record step"
        elif S.refused_as(r, 403, "capability_denied"):
            out = "PASS"
        elif isinstance(r, S.Response) and r.status == 403 and r.code == "capability_denied" and r.signed:
            out, o["note"] = "inconclusive", "an unnamed 403 capability_denied is held inconclusive (CSF-110)"
        else:
            out = "FAIL"
        arms.append((k, out, o))
    return arms_result(arms, ctl(True, ms.st.probe_ok(c), {"R0": _s(c)}), "an M3-invalid multi-granter: 403")


@item("CORE-MULTISIG-ROOT-ONLY-1", SEC, "")
def multisig_root_only(ctx):
    ms = MS(ctx, need=[("system/tree", "put", "system/capability/issued/x")])
    _needs_seam(ms)
    st, p, B, D = ms.st, ms.p, ms.B, ms.D
    try:
        st.antecedent()
        ms.r0()
        L, il = ms.MR([p, B, D], 2, [p, B], parent=st.G["content_hash"])
        Cl, icl = st.child(L, [ms.C0g], check=False)
        rl = ms.probe(L, st.G_inc + il)
        ri = ms.probe(Cl, st.G_inc + il + icl)
        L2, il2 = ms.MR([p, B, D], 2, [p, B])
        ms.record(L2)
        Cl2, icl2 = st.child(L2, [ms.C0g], check=False)
        cl = ms.probe(L2, il2)
        ci = ms.probe(Cl2, il2 + icl2)
    finally:
        ms.close()
    arms = []
    for k, r in (("l", rl), ("i", ri)):
        # the emitted answer is the obligation (§5.2: "MUST emit the first failing step's code"); M3 and linkage
        # both give it, and which of them ran first is not observable and not asked
        arms.append((k, "PASS" if S.refused_as(r, 403, "capability_denied") else "FAIL", _s(r)))
    return arms_result(arms, ctl(True, st.probe_ok(cl) and st.probe_ok(ci), {"l_prime": _s(cl), "i_prime": _s(ci)}),
                       "a multi-granter link with a parent: 403")


@item("CORE-MULTISIG-FORM-ORDER-1", SEC, "")
def multisig_form_order(ctx):
    ms = MS(ctx, need=[("system/tree", "put", "system/capability/issued/x")])
    st, p, B, D = ms.st, ms.p, ms.B, ms.D
    arms = []
    try:
        st.antecedent()
        X2 = respell(secrets.token_bytes(33))
        signed = [B] + ([p] if ms.seam is not None else [])
        Rf, irf = ms.MR([B, p, X2], 1, signed)
        Rf2, irf2 = ms.MR([B, p, X2], 2, signed)
        rf2 = ms.probe(Rf2, irf2)
        rf = ms.probe(Rf, irf)
        if not S.refused_as(rf2, 400, "unsupported_content_hash_format"):
            arms.append(("f", "SKIP", {"precondition": "format control not established", "f_prime": _s(rf2),
                                       "f": _s(rf)}))
        else:
            out, o = _exp(rf, 403, "capability_denied")
            if S.refused_as(rf, 400, "unsupported_content_hash_format"):
                # 0.8.4.14 §5.2: the structural pass (M3) precedes the format pass (CSF-111, decided)
                o["note"] = "400 unsupported_content_hash_format: the format pass ran before M3"
            arms.append(("f", out, o))
        if ms.seam is None:
            for k in ("ms", "is"):
                arms.append((k, "SKIP", {"precondition": NO_SEAM + " (CSF-109): the R0 antecedent needs sig_p"}))
            c_r0 = None
        else:
            ms.r0()
            Rk, irk = ms.MR([p, B, D], 1, [])
            ms.record(Rk)
            rms = ms.probe(Rk, irk + [p.peer, B.peer])
            bad = [sig(Rk["content_hash"], None, sig_bytes=secrets.token_bytes(64), signer_hash=x.hash) for x in (p, B)]
            ris = ms.probe(Rk, irk + bad + [p.peer, B.peer])
            for k, r in (("ms", rms), ("is", ris)):
                out, o = _exp(r, 403, "capability_denied")
                o["note"] = "scored; does not discriminate the order (the item)"
                arms.append((k, out, o))
            R0, i0 = ms.MR([p, B, D], 2, [p, B])
            ms.record(R0)
            c_r0 = ms.probe(R0, i0)
    finally:
        ms.close()
    c = {"f_prime": _s(rf2)}
    ok_f = S.refused_as(rf2, 400, "unsupported_content_hash_format") and code(rf) != code(rf2)
    ok = ok_f
    # each arm by its own control (contract rule 7): (f) by (f'), (ms) and (is) by R0
    per = {"f": "differed" if ok_f else "same"}
    if c_r0 is not None:
        c["R0"] = _s(c_r0)
        ok_r0 = st.probe_ok(c_r0)
        ok = ok and ok_r0
        per.update({k: "differed" if ok_r0 else "same" for k in ("ms", "is")})
    return arms_result(arms, ctl(True, ok, c), "M3 before the constituent signatures and the signers' format",
                       arm_controls=per)


# ================================================================ how many must sign (M4)

def _second_sig(ident, h):
    """A second valid Ed25519 signature by `ident` over h, with another nonce point R (RFC 8032 §5.1.6 with r drawn
    at random instead of derived)."""
    L = ed25519.L
    a = ed25519.secret_scalar(ident.seed)
    r = secrets.randbelow(L - 1) + 1
    Rb = ed25519.base_mul(r)
    k = ed25519.k_full(Rb, ident.public, h) % L
    return Rb + ((r + k * a) % L).to_bytes(32, "little")


@item("CORE-MULTISIG-THRESHOLD-1", SEC, "")
def multisig_threshold(ctx):
    ms = MS(ctx, need=[("system/tree", "put", "system/capability/issued/x")])
    _needs_seam(ms)
    st, p, B, D, E = ms.st, ms.p, ms.B, ms.D, ms.E
    try:
        st.antecedent()
        ms.r0()
        res, ctrl = {}, {}

        def run(k, sg, K, by, extra=(), ctl_by=None, ctl_extra=()):
            R, inc = ms.MR(sg, K, by, extra_sigs=extra)
            ms.record(R)
            res[k] = ms.probe(R, inc)
            Rc_inc = list(inc)
            for x in ctl_by or ():
                Rc_inc += [sig(R["content_hash"], x), x.peer]
            Rc_inc = [e for e in Rc_inc if e["content_hash"] not in {y["content_hash"] for y in ctl_extra}]
            ctrl[k] = ms.probe(R, Rc_inc)
            return R
        run("p1", [p, B, D], 2, [p], ctl_by=[B])
        run("k3", [p, B, D], 3, [p, B], ctl_by=[D])
        R, inc = ms.MR([p, B, D], 3, [p, B])
        dbl = sig(R["content_hash"], None, sig_bytes=_second_sig(B, R["content_hash"]), signer_hash=B.hash)
        ms.record(R)
        res["dbl"] = ms.probe(R, inc + [dbl])
        ctrl["dbl"] = ms.probe(R, inc + [dbl, sig(R["content_hash"], D), D.peer])
        R, inc = ms.MR([p, B, D], 2, [p, E])
        ms.record(R)
        res["out"] = ms.probe(R, inc)
        se = sig(R["content_hash"], E)
        ctrl["out"] = ms.probe(R, [e for e in inc if e["content_hash"] != se["content_hash"]] +
                               [sig(R["content_hash"], B), B.peer])
        R, inc = ms.MR([p, B, D], 2, [p])
        badB = sig(R["content_hash"], None, sig_bytes=secrets.token_bytes(64), signer_hash=B.hash)
        ms.record(R)
        res["bad"] = ms.probe(R, inc + [badB, B.peer])
        ctrl["bad"] = ms.probe(R, inc + [sig(R["content_hash"], B), B.peer])
        # (w): a write under a below-threshold root, and its state probe
        W = {"handlers": {"include": ["system/tree"]}, "resources": {"include": ["/%s/cnf/ms/*" % st.p]},
             "operations": {"include": ["get", "put"]}}
        path = "cnf/ms/%s" % secrets.token_hex(6)
        X = st.S.peer
        Rw, iw = ms.MR([p, B, D], 2, [p], grants=[W])
        ms.record(Rw)
        put = model.entity("system/tree/put-request", {"entity": X})
        res["w"] = st.call(st.authored(Rw, iw, operation="put", targets=[path], params=put))
        rb = st.tree_get(path)
        Rw2, iw2 = ms.MR([p, B, D], 2, [p, B], grants=[W])
        ms.record(Rw2)
        ctrl["w"] = st.call(st.authored(Rw2, iw2, operation="put", targets=[path], params=put))
        rb2 = st.tree_get(path)
    finally:
        ms.close()
    arms = []
    for k in ("p1", "k3", "dbl", "out", "bad"):
        arms.append((k,) + _exp(res[k], 403, "capability_denied"))
    out, o = _exp(res["w"], 403, "capability_denied")
    o["read_back"] = read_state(rb)[0]
    if read_state(rb) == ("entity", X["content_hash"]):
        out = "FAIL"
    arms.append(("w", out, o))
    ok = all(st.probe_ok(ctrl[k]) for k in ("p1", "k3", "dbl", "out", "bad")) and S.answered_ok(ctrl["w"]) and \
        read_state(rb2) == ("entity", X["content_hash"])
    return arms_result(arms, ctl(True, ok, {k: _s(v) for k, v in ctrl.items()}),
                       "fewer than K distinct listed signers authorize nothing")


# ================================================================ the local peer among the signers (M6)

@item("CORE-MULTISIG-LOCAL-LISTED-1", SEC, "")
def multisig_local_listed(ctx):
    ms = MS(ctx, need=[("system/tree", "put", "system/capability/issued/x")])
    st, p, B, D, E = ms.st, ms.p, ms.B, ms.D, ms.E
    try:
        st.antecedent()
        R, inc = ms.MR([E, B, D], 2, [E, B])
        rec = ms.record(R)
        rnl = ms.probe(R, inc + [p.peer])
        arms = [("nl",) + _exp(rnl, 403, "capability_denied")]
        arms[0][2]["record_write"] = _s(rec)
        if ms.seam is None:
            return _deny_without_control(arms, "(nc) and the control (R0) need sig_p")
        rnc = ms.probe(R, inc + [sig(R["content_hash"], None, sig_bytes=p.sign_hash(R["content_hash"]),
                                     signer_hash=p.hash), p.peer])
        arms.append(("nc",) + _exp(rnc, 403, "capability_denied"))
        R0, i0 = ms.MR([p, B, D], 2, [p, B])
        ms.record(R0)
        c = ms.probe(R0, i0)
    finally:
        ms.close()
    return arms_result(arms, ctl(True, st.probe_ok(c), {"R0": _s(c)}), "a K-of-N root that does not list p is refused")


@item("CORE-MULTISIG-LOCAL-SIGNED-1", SEC, "")
def multisig_local_signed(ctx):
    ms = MS(ctx, need=[("system/tree", "put", "system/capability/issued/x")])
    st, p, B, D = ms.st, ms.p, ms.B, ms.D
    try:
        st.antecedent()
        Rl, il = ms.MR([p, B, D], 2, [B, D])
        ms.record(Rl)
        rls = ms.probe(Rl, il)
        F = fresh()
        Rg, ig = ms.MR([p, F], 2, [F])
        forged = sig(Rg["content_hash"], None, sig_bytes=F.sign_hash(Rg["content_hash"]), signer_hash=p.hash)
        ms.record(Rg)
        rfg = ms.probe(Rg, ig + [forged])
        rb = st.tree_get("/%s/system/signature/%s" % (st.p, Rg["content_hash"].hex()))
        arms = [("ls",) + _exp(rls, 403, "capability_denied")]
        out, o = _exp(rfg, 403, "capability_denied")
        o["pointer_read"] = _s(rb)
        if read_state(rb) == ("entity", forged["content_hash"]):
            out = "FAIL"
        arms.append(("fg", out, o))
        if ms.seam is None:
            return _deny_without_control(arms, "the controls ((ls) and (fg) with sig_p) need sig_p")
        spl = sig(Rl["content_hash"], None, sig_bytes=p.sign_hash(Rl["content_hash"]), signer_hash=p.hash)
        cls = ms.probe(Rl, il + [spl])
        spg = sig(Rg["content_hash"], None, sig_bytes=p.sign_hash(Rg["content_hash"]), signer_hash=p.hash)
        cfg = ms.probe(Rg, ig + [spg])
    finally:
        ms.close()
    return arms_result(arms, ctl(True, st.probe_ok(cls) and st.probe_ok(cfg), {"ls_with_sig_p": _s(cls),
                                                                                "fg_with_sig_p": _s(cfg)}),
                       "a root listing p is refused unless p's signature over it verifies")


# ================================================================ root trust, the issuance record, and the frame

@item("CORE-ROOT-OFF-PROTOCOL-RECORD-1", SEC, "")
def root_off_protocol_record(ctx):
    ms = MS(ctx, need=[("system/tree", "put", "system/capability/issued/x")])
    _needs_seam(ms)
    st, p, B, D = ms.st, ms.p, ms.B, ms.D
    try:
        st.antecedent()
        Mo, imo = ms.MR([p, B, D], 2, [p, B])
        d = {"grants": [ms.C0g], "granter": p.hash, "grantee": st.S.hash, "created_at": st.t0() - 10 * MIN,
             "expires_at": st.t0() + HOUR, "nonce": secrets.token_bytes(16)}
        So = model.entity(TOKEN, d)
        iso = [So, sig(So["content_hash"], None, sig_bytes=p.sign_hash(So["content_hash"]), signer_hash=p.hash), p.peer]
        res = {}
        for k, R, inc in (("m", Mo, imo), ("s", So, iso)):
            first = ms.probe(R, inc)
            rec = ms.record(R)
            mid = ms.probe(R, inc)
            drop = st.tree_put(st.record_path(R["content_hash"]))
            last = ms.probe(R, inc)
            res[k] = (first, rec, mid, drop, last)
    finally:
        ms.close()
    arms = []
    for k in ("m", "s"):
        first, rec, mid, drop, last = res[k]
        ok = S.refused_as(first, 403, "capability_denied") and st.probe_ok(mid) and \
            S.refused_as(last, 403, "capability_denied")
        arms.append((k, "PASS" if ok else "FAIL", {"unrecorded": _s(first), "record": _s(rec), "recorded": _s(mid),
                                                   "drop": _s(drop), "dropped": _s(last)}))
    return arms_result(arms, ctl(True, all(st.probe_ok(res[k][2]) for k in res),
                                 {"note": "the recorded state is each unrecorded arm's control"}),
                       "an off-protocol root is refused until recorded, then honoured")


@item("CORE-MULTISIG-FRAME-1", SEC, "")
def multisig_frame(ctx):
    ms = MS(ctx, need=[("system/tree", "put", "system/capability/issued/x")])
    _needs_seam(ms)
    st, p, B, D = ms.st, ms.p, ms.B, ms.D
    try:
        st.antecedent()
        ms.r0()
        E1 = {"handlers": {"include": ["system/capability"]}, "resources": {"include": []},
              "operations": {"include": ["request"]}}
        ask = {"handlers": {"include": ["system/tree"]}, "resources": {"include": ["/%s/system/type/*" % st.p]},
               "operations": {"include": ["get"]}}

        def gr(res):
            return {"handlers": {"include": ["system/tree"]}, "resources": {"include": [res]},
                    "operations": {"include": ["get"]}}

        def drive(res):
            Mf, imf = ms.MR([B, p, D], 2, [p, B], grants=[gr(res)])
            ms.record(Mf)
            Cf, icf = st.child(Mf, [ms.C0g], check=False)
            Mm, imm = ms.MR([B, p, D], 2, [p, B], grants=[E1, gr(res)])
            ms.record(Mm)
            rm = st.call(st.authored(Mm, imm, uri="system/capability", operation="request",
                                     params=model.entity("system/capability/request", {"grants": [ask]})))
            return ms.probe(Mf, imf), ms.probe(Cf, imf + icf), rm
        d, c, m = drive("system/type/*")
        d1, c1, m1 = drive("/%s/system/type/*" % B.peer_id)
        d2, _, _ = drive("/%s/system/type/*" % D.peer_id)
    finally:
        ms.close()
    from ..chain import issued_token
    tok = issued_token(m)
    g0 = tok["data"]["grants"][0].get("resources", {}).get("include") if tok else None
    arms = [("d", "PASS" if st.probe_ok(d) else "FAIL", _s(d)), ("c", "PASS" if st.probe_ok(c) else "FAIL", _s(c)),
            ("m", "PASS" if tok is not None and g0 == ["/%s/system/type/*" % st.p] else "FAIL",
             dict(_s(m), grants0_resources_include=g0))]
    live = {"d_prime": S.refused_as(d1, 403, "capability_denied"), "c_prime": S.refused_as(c1, 403, "capability_denied"),
            "d_double_prime": S.refused_as(d2, 403, "capability_denied"),
            "m_prime": S.refused_as(m1, 403, "scope_exceeds_authority")}
    return arms_result(arms, ctl(True, all(live.values()), {"controls": live}),
                       "a multi-sig root's resources are read in the evaluating peer's frame")
