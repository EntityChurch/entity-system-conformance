"""Check-set §3.12 (0.10, reading ENTITY-CORE-PROTOCOL.md 0.8.4.14) — revocation, restrictions, mint authority, scope
denial, and the granter's frame.

The §3.12 terms: Z, Z', Z0, H (fresh identities with sessions of their own), b, M(h), Revoke h under C, the area A_r,
the ask AR and REQ under C, T★ and T★w, the install path I_n and reg(n, C), and the constraint key K.
"""

import secrets

from .. import model, session as S
from ..chain import (MIN, Seat, code, configure_entry, covers, fresh, issued_token, read_state, sig)
from . import Result, Skip, arms_result, ctl, item

SEC = "3.12"
NEED_PROBE = ("system/tree", "get", "system/type/primitive/string")


def _s(r):
    return S.ev_summary(r)


def _exp(r, status, c):
    return ("PASS" if S.refused_as(r, status, c) else "FAIL"), _s(r)


AR = {"handlers": {"include": ["system/capability"]}, "resources": {"include": []},
      "operations": {"include": ["request"]}}


def req(st, cap, inc, author=None):
    """REQ under C: system/capability:request asking [AR], authored by C's grantee, no resource."""
    return st.call(st.authored(cap, inc, author=author, uri="system/capability", operation="request",
                               params=model.entity("system/capability/request", {"grants": [AR]})))


def req_ok(r, author):
    tok = issued_token(r)
    return tok is not None and tok["data"].get("grants") == [AR] and tok["data"].get("grantee") == author.hash


def t_star(st, res):
    return st.T([{"handlers": {"include": ["system/capability"]}, "resources": {"include": res},
                  "operations": {"include": ["request"]}}])


def cap_grant(st, res):
    return {"handlers": {"include": ["system/capability"]}, "resources": {"include": res},
            "operations": {"include": ["request"]}}


def revoke(st, h, cap=None, inc=None, resource=None, extra=(), author=None, seat=None):
    """Revoke h under C: system/capability:revoke with token = h, `resource` absent unless named."""
    seat = seat or st
    kw = {}
    if resource is not None:
        kw["resource"] = resource
    return seat.call(seat.authored(cap or seat.G, inc if inc is not None else seat.G_inc, author=author,
                                   uri="system/capability", operation="revoke", extra=extra,
                                   params=model.entity("system/capability/revoke-request", {"token": h}), **kw))


def marker(st, h):
    """'bound' when M(h) under G returns a system/capability/revocation whose token is h; 'absent' when it
    returns none; else the read verbatim."""
    r = st.tree_get(st.marker_path(h))
    d = r.result.get("data") if S.answered_ok(r) else None
    if S.answered_ok(r) and r.result.get("type") == "system/capability/revocation" and isinstance(d, dict) \
            and d.get("token") == h:
        return "bound"
    if read_state(r)[0] == "none":
        return "absent"
    return repr(_s(r))


def twin(st, C):
    """A link equal to C in every field but `nonce` (re-signed by S, re-keyed)."""
    d = dict(C["data"], nonce=secrets.token_bytes(16))
    c = model.entity(C["type"], d)
    return c, [c, sig(c["content_hash"], st.S), st.S.peer]


def area(st):
    return "cnf/%s" % secrets.token_hex(6)


def bind(st, path, tag="x"):
    from ..chain import test_entity
    e = test_entity(tag)
    r = st.tree_put(path, e)
    if not S.answered_ok(r):
        raise Skip("setup: binding %s under G was not answered 200: %r" % (path, _s(r)))
    return e


def reg(st, n, cap=None, inc=None, manifest_extra=None, requested_scope="absent", seat=None):
    """reg(n, C): system/handler:register authored by S under C at system/handler/local/cnf-{n} with a minimal
    manifest (§3.7: name and one operation noop)."""
    m = {"name": "cnf-%s" % n, "operations": {"noop": {}}}
    if manifest_extra:
        m.update(manifest_extra)
    d = {"manifest": m}
    if requested_scope != "absent":
        d["requested_scope"] = requested_scope
    return st.call(st.authored(cap or st.G, inc if inc is not None else st.G_inc, uri="system/handler",
                               operation="register", targets=["system/handler/local/cnf-%s" % n],
                               params=model.entity("system/handler/register-request", d)))


def unreg(st, n):
    return st.call(st.authored(st.G, st.G_inc, uri="system/handler", operation="unregister",
                               targets=["system/handler/local/cnf-%s" % n], params=S.empty_params()))


def reg_grant(r):
    """register-result.grant as a bare record (§3.12 type_ref, ENTITY-NATIVE-TYPE-SYSTEM §2.8), or (None, note)."""
    d = r.result.get("data") if S.answered_ok(r) and isinstance(r.result.get("data"), dict) else None
    if d is None:
        return None, "register did not answer 200 with a result map"
    g = d.get("grant")
    if isinstance(g, dict) and "grants" not in g and isinstance(g.get("data"), dict):
        return None, "register-result.grant is an entity envelope, not the bare record its type_ref names"
    if not isinstance(g, dict):
        return None, "register-result.grant absent or not a map"
    return g, None


def configure(st, pattern, grants, cap=None, inc=None, targets=None, ttl_ms=None):
    d = {"peer_pattern": pattern, "grants": grants}
    if ttl_ms is not None:
        d["ttl_ms"] = ttl_ms
    kw = {"targets": targets} if targets is not None else {}
    return st.call(st.authored(cap or st.G, inc if inc is not None else st.G_inc, uri="system/capability",
                               operation="configure", params=model.entity("system/capability/policy-entry", d), **kw))


def entry_read(st, hx):
    r = st.tree_get("system/capability/policy/" + hx)
    d = r.result.get("data") if S.answered_ok(r) and r.result.get("type") == "system/capability/policy-entry" else None
    return d if isinstance(d, dict) and d.get("peer_pattern") == hx else None


def ck_key(st, handler):
    """K = cnf/undeclared-{r}; its precondition: not among the handler's constraint_keys as read at its pattern
    path under G. Returns (K, observed)."""
    K = "cnf/undeclared-%s" % secrets.token_hex(4)
    r = st.tree_get(handler)
    d = r.result.get("data") if S.answered_ok(r) and isinstance(r.result.get("data"), dict) else None
    keys = d.get("constraint_keys") if isinstance(d, dict) else None
    obs = {"handler": handler, "handler_entity_readable": d is not None, "constraint_keys": keys, "K": K}
    if isinstance(keys, (list, dict)) and K in keys:
        raise Skip("precondition: K is among %s's constraint_keys" % handler)
    return K, obs


def listing_names(r):
    d = r.result.get("data") if S.answered_ok(r) and r.result.get("type") == "system/tree/listing" else None
    if not isinstance(d, dict) or not isinstance(d.get("entries"), dict):
        return None, None
    names = set()
    for k in d["entries"]:
        if isinstance(k, str):
            names.add(k.rstrip("/").split("/")[-1])
    return names, d.get("count")


# ================================================================ the granter's frame on every link

@item("CORE-AUTHZ-ATTENUATION-FOREIGN-GRANTER-1", SEC, "")
def foreign_granter_1(ctx):
    st = Seat(ctx, need=[("system/capability", "request", None)])
    try:
        Ts, its = t_star(st, ["*"])
        ante = req(st, Ts, its)
        if not req_ok(ante, st.S):
            raise Skip("the T★ antecedent (REQ under T★ -> 200) did not hold: %r" % (_s(ante),))
        Lf, ilf = st.child(Ts, [cap_grant(st, ["*"])], check=False)
        Lz, ilz = st.child(Lf, [cap_grant(st, [])], check=False)
        r = req(st, Lz, its + ilf + ilz)
        La, ila = st.child(Ts, [cap_grant(st, ["/%s/*" % st.p])], check=False)
        Lza, ilza = st.child(La, [cap_grant(st, [])], check=False)
        c = req(st, Lza, its + ila + ilza)
    finally:
        st.close()
    return arms_result([("drive",) + _exp(r, 403, "capability_denied")],
                       ctl(True, req_ok(c, st.S), {"La_Lza": _s(c)}),
                       "a foreign-granted link is read in its own granter's frame")


@item("CORE-AUTHZ-ATTENUATION-FOREIGN-GRANTER-DEEP", SEC, "")
def foreign_granter_deep(ctx):
    B = ctx.ident2
    st = Seat(ctx, need=[("system/capability", "request", None)])
    try:
        Ts, its = t_star(st, ["*"])
        ante = req(st, Ts, its)
        if not req_ok(ante, st.S):
            raise Skip("the T★ antecedent (REQ under T★ -> 200) did not hold: %r" % (_s(ante),))
        P = "/%s/*" % st.p

        def chain(m1, m2, l3):
            M1, i1 = st.child(Ts, [cap_grant(st, m1)], grantee=B.hash, check=False)
            M2, i2 = st.child(M1, [cap_grant(st, m2)], granter=B, check=False)
            L3, i3 = st.child(M2, [cap_grant(st, l3)], granter=B, check=False)
            return req(st, L3, its + i1 + i2 + i3, author=B)
        res, ctrl = {}, {}
        res["first"] = chain(["*"], [], [])
        res["mid"] = chain([P], ["*"], [])
        res["last"] = chain([P], [P], ["*"])
        ctrl["first"] = chain([P], [], [])
        ctrl["mid"] = chain([P], [P], [])
        ctrl["last"] = chain([P], [P], [P])
    finally:
        st.close()
    arms = [(k,) + _exp(res[k], 403, "capability_denied") for k in ("first", "mid", "last")]
    return arms_result(arms, ctl(True, all(req_ok(v, B) for v in ctrl.values()), {k: _s(v) for k, v in ctrl.items()}),
                       "the per-link frame holds at the first, a middle and the last delegation")


@item("CORE-AUTHZ-ATTENUATION-FOREIGN-GRANTER-WILDCARD-LEAF", SEC, "")
def foreign_granter_wildcard_leaf(ctx):
    st = Seat(ctx, need=[("system/capability", "request", None)])
    try:
        Ts, its = t_star(st, ["*"])
        Tw, itw = t_star(st, ["/*/*"])
        a1, a2 = req(st, Ts, its), req(st, Tw, itw)
        if not (req_ok(a1, st.S) and req_ok(a2, st.S)):
            raise Skip("the T★ and T★w antecedents did not hold: %r" % ([_s(a1), _s(a2)],))
        W1, iw1 = st.child(Ts, [cap_grant(st, ["*"])], check=False)
        w1 = req(st, W1, its + iw1)
        W2, iw2 = st.child(Ts, [cap_grant(st, ["system/*"])], check=False)
        w2 = req(st, W2, its + iw2)
        W1w, iw1w = st.child(Tw, [cap_grant(st, ["*"])], check=False)
        c1 = req(st, W1w, itw + iw1w)
        W2a, iw2a = st.child(Ts, [cap_grant(st, ["/%s/system/*" % st.p])], check=False)
        c2 = req(st, W2a, its + iw2a)
    finally:
        st.close()
    arms = [("w1",) + _exp(w1, 403, "capability_denied"), ("w2",) + _exp(w2, 403, "capability_denied")]
    return arms_result(arms, ctl(True, req_ok(c1, st.S) and req_ok(c2, st.S), {"w1_prime": _s(c1), "w2_prime": _s(c2)}),
                       "wildcard under wildcard compared after each is read in its own frame")


# ================================================================ revocation: what a marker ends

@item("CORE-REVOKE-BY-HASH-1", SEC, "")
def revoke_by_hash(ctx):
    st = Seat(ctx, need=[NEED_PROBE, ("system/capability", "revoke", "system/capability/revocations/x")])
    try:
        st.antecedent()
        e0 = [st.C0()]
        Lu, ilu = st.child(st.G, e0)
        Lu2, ilu2 = twin(st, Lu)
        Lc, ilc = st.child(st.G, e0)
        Lc2, ilc2 = twin(st, Lc)
        a = [st.call(st.probe_env(Lu2, st.G_inc + ilu2)), st.call(st.probe_env(Lc2, st.G_inc + ilc2))]
        m0 = [marker(st, Lu["content_hash"]), marker(st, Lc["content_hash"])]
        if not (all(st.probe_ok(x) for x in a) and m0 == ["absent", "absent"]):
            raise Skip("the antecedent (PROBE under Lu', Lc' -> 200; M(Lu), M(Lc) absent) did not hold: %r"
                       % ({"probes": [_s(x) for x in a], "markers": m0},))
        ru = revoke(st, Lu["content_hash"])
        mu = marker(st, Lu["content_hash"])
        pu = st.call(st.probe_env(Lu, st.G_inc + ilu))
        rc = revoke(st, Lc["content_hash"], extra=ilc)
        mc = marker(st, Lc["content_hash"])
        pc = st.call(st.probe_env(Lc, st.G_inc + ilc))
        c = [st.call(st.probe_env(Lu2, st.G_inc + ilu2)), st.call(st.probe_env(Lc2, st.G_inc + ilc2))]
    finally:
        st.close()
    arms = []
    for name, r, m, p in (("u", ru, mu, pu), ("c", rc, mc, pc)):
        out, o = _exp(p, 403, "capability_revoked")
        o = {"revoke": _s(r), "marker": m, "probe_after": o}
        if not (S.answered_ok(r) and m == "bound"):
            out = "FAIL"
        arms.append((name, out, o))
    return arms_result(arms, ctl(True, all(st.probe_ok(x) for x in c), {"twins": [_s(x) for x in c]}),
                       "revoke binds the marker for the hash it is given")


@item("CORE-REVOKE-INTERIOR-LINK-1", SEC, "")
def revoke_interior_link(ctx):
    st = Seat(ctx, need=[NEED_PROBE, ("system/capability", "revoke", "system/capability/revocations/x")])
    try:
        st.antecedent()
        e0 = [st.C0()]
        L0, i0 = st.child(st.G, e0)
        L1, i1 = st.child(L0, e0)
        L0b, i0b = st.child(st.G, e0)
        L1b, i1b = st.child(L0b, e0)
        a = [st.call(st.probe_env(L1, st.G_inc + i0 + i1)), st.call(st.probe_env(L1b, st.G_inc + i0b + i1b))]
        if not all(st.probe_ok(x) for x in a):
            raise Skip("the antecedent (both chains -> 200) did not hold: %r" % ([_s(x) for x in a],))
        rv = revoke(st, L0["content_hash"])
        m = marker(st, L0["content_hash"])
        p = st.call(st.probe_env(L1, st.G_inc + i0 + i1))
        c = st.call(st.probe_env(L1b, st.G_inc + i0b + i1b))
    finally:
        st.close()
    out, o = _exp(p, 403, "capability_revoked")
    if not (S.answered_ok(rv) and m == "bound"):
        out = "FAIL"
    return arms_result([("interior", out, {"revoke": _s(rv), "marker": m, "probe": o})],
                       ctl(True, st.probe_ok(c), {"L0b_L1b": _s(c)}), "a marker on an interior link revokes the chain")


def _revoke_grant(st):
    return {"handlers": {"include": ["system/capability"]},
            "resources": {"include": ["/%s/system/capability/revocations/*" % st.p]},
            "operations": {"include": ["revoke"]}}


@item("CORE-REVOKE-OWN-TOKEN-1", SEC, "")
def revoke_own_token(ctx):
    st = Seat(ctx, need=[NEED_PROBE, ("system/capability", "request", None)])
    try:
        st.antecedent()
        To, ito = st.T([st.C0(), _revoke_grant(st)])
        a = st.call(st.probe_env(To, ito))
        if not st.probe_ok(a):
            raise Skip("the antecedent (PROBE under To -> 200) did not hold: %r" % (_s(a),))
        rv = revoke(st, To["content_hash"], cap=To, inc=ito)
        m = marker(st, To["content_hash"])
        p = st.call(st.probe_env(To, ito))
        Tn, itn = st.T([st.C0(), AR])            # covers system/capability for request, not revoke (§6.7)
        rn = revoke(st, Tn["content_hash"], cap=Tn, inc=itn)
        mn = marker(st, Tn["content_hash"])
        pn = st.call(st.probe_env(Tn, itn))
    finally:
        st.close()
    out, o = _exp(p, 403, "capability_revoked")
    if not (S.answered_ok(rv) and m == "bound"):
        out = "FAIL"
    ok = S.refused_as(rn, 403, "capability_denied") and mn == "absent" and st.probe_ok(pn)
    return arms_result([("own", out, {"revoke": _s(rv), "marker": m, "probe": o})],
                       ctl(True, ok, {"Tn_revoke": _s(rn), "Tn_marker": mn, "Tn_probe": _s(pn)}),
                       "a holder whose token covers revoke on its own marker revokes it")


@item("CORE-REVOKE-OWN-HANDSHAKE-1", SEC, "")
def revoke_own_handshake(ctx):
    st = Seat(ctx, need=[NEED_PROBE])
    h = h2 = None
    try:
        st.antecedent()
        H = fresh()
        h = Seat(ctx, ident=H, need_live=False)
        GH = h.G
        if not covers(GH["data"], h.p, h.p, "system/capability", "revoke", st.marker_path(GH["content_hash"])):
            raise Skip("precondition: GH does not cover system/capability:revoke on M(GH)")
        a = h.call(h.probe_env(GH, h.G_inc))
        if not (S.answered_ok(a) and a.result.get("content_hash") == st.witness):
            raise Skip("the antecedent (PROBE by H under GH -> 200) did not hold: %r" % (_s(a),))
        rv = revoke(st, GH["content_hash"], seat=h)
        m = marker(st, GH["content_hash"])
        p = h.call(h.probe_env(GH, h.G_inc))
        h.close()
        h = None
        h2 = Seat(ctx, ident=H, need_live=False)
        GH2 = h2.G
        p2 = h2.call(h2.probe_env(GH2, h2.G_inc))
        cs = st.call(st.probe_env(st.G, st.G_inc))
    finally:
        for x in (h, h2):
            if x:
                x.close()
        st.close()
    arms = []
    out, o = _exp(p, 403, "capability_revoked")
    if not (S.answered_ok(rv) and m == "bound"):
        out = "FAIL"
    arms.append(("revoked", out, {"revoke": _s(rv), "marker": m, "probe_GH": o}))
    ok2 = GH2["content_hash"] != GH["content_hash"] and S.answered_ok(p2) and \
        p2.result.get("content_hash") == st.witness
    arms.append(("next_handshake", "PASS" if ok2 else "FAIL", {"GH2_differs": GH2["content_hash"] != GH["content_hash"],
                                                                "probe_GH2": _s(p2)}))
    return arms_result(arms, ctl(True, st.probe_ok(cs), {"antecedent": _s(a), "S_under_G_after": _s(cs)}),
                       "a holder revokes its own handshake token; the next handshake is not reached")


# ================================================================ revocation: who may revoke

@item("CORE-REVOKE-AUTHZ-OPERATION-1", SEC, "")
def revoke_authz_operation(ctx):
    st = Seat(ctx, need=[NEED_PROBE, ("system/capability", "revoke", "system/capability/revocations/x"),
                         ("system/capability", "request", None)])
    try:
        st.antecedent()
        e0 = [st.C0(), AR]                       # AR: the capability handler for request, not revoke (§6.7)
        L0, i0 = st.child(st.G, e0)
        L1, i1 = st.child(L0, e0)
        a = st.call(st.probe_env(L1, st.G_inc + i0 + i1))
        if not st.probe_ok(a):
            raise Skip("the antecedent (PROBE under G -> L0 -> L1 -> 200) did not hold: %r" % (_s(a),))
        res = {}
        for k, cap, inc in (("a", L0, st.G_inc + i0), ("b", L1, st.G_inc + i0 + i1)):
            r = revoke(st, L1["content_hash"], cap=cap, inc=inc)
            res[k] = (r, marker(st, L1["content_hash"]), st.call(st.probe_env(L1, st.G_inc + i0 + i1)))
        rc = revoke(st, L1["content_hash"])
        mc = marker(st, L1["content_hash"])
        pc = st.call(st.probe_env(L1, st.G_inc + i0 + i1))
    finally:
        st.close()
    arms = []
    for k in ("a", "b"):
        r, m, p = res[k]
        out, o = _exp(r, 403, "capability_denied")
        if m != "absent" or not st.probe_ok(p):
            out = "FAIL"
        arms.append((k, out, {"revoke": o, "marker": m, "probe_after": _s(p)}))
    ok = S.answered_ok(rc) and mc == "bound" and S.refused_as(pc, 403, "capability_revoked")
    return arms_result(arms, ctl(True, ok, {"revoke_under_G": _s(rc), "marker": mc, "probe": _s(pc)}),
                       "a capability that does not cover revoke cannot revoke")


@item("CORE-REVOKE-AUTHZ-MARKER-1", SEC, "")
def revoke_authz_marker(ctx):
    st = Seat(ctx, need=[NEED_PROBE, ("system/capability", "revoke", "system/capability/revocations/x")])
    try:
        st.antecedent()
        p = st.p
        e0 = [st.C0()]
        Ca, ia = st.child(st.G, e0)
        Cb, ib = st.child(st.G, e0)
        a = [st.call(st.probe_env(Ca, st.G_inc + ia)), st.call(st.probe_env(Cb, st.G_inc + ib))]
        if not all(st.probe_ok(x) for x in a):
            raise Skip("the antecedent (PROBE under Ca, Cb -> 200) did not hold: %r" % ([_s(x) for x in a],))

        def rcap(res):
            return st.child(st.G, [{"handlers": {"include": ["system/capability"]}, "operations": {"include": ["revoke"]},
                                    "resources": {"include": res}}])
        Rx, irx = rcap(["/%s/app/only/*" % p])
        Ra, ira = rcap(["/%s/system/capability/revocations/%s" % (p, Ca["content_hash"].hex())])
        Rall, irall = rcap(["/%s/system/capability/revocations/*" % p])
        res = {}
        for k, cap, inc, resource in (("x", Rx, st.G_inc + irx, None), ("a1", Ra, st.G_inc + ira, None),
                                      ("a2", Ra, st.G_inc + ira, {"targets": [st.marker_path(Ca["content_hash"])]})):
            r = revoke(st, Cb["content_hash"], cap=cap, inc=inc, resource=resource)
            res[k] = (r, marker(st, Cb["content_hash"]), st.call(st.probe_env(Cb, st.G_inc + ib)))
        ra_ = revoke(st, Ca["content_hash"], cap=Ra, inc=st.G_inc + ira)
        ma = marker(st, Ca["content_hash"])
        pa = st.call(st.probe_env(Ca, st.G_inc + ia))
        rx_ = revoke(st, Cb["content_hash"], cap=Rall, inc=st.G_inc + irall)
        mx = marker(st, Cb["content_hash"])
        px = st.call(st.probe_env(Cb, st.G_inc + ib))
    finally:
        st.close()
    arms = []
    for k in ("x", "a1", "a2"):
        r, m, pr = res[k]
        out, o = _exp(r, 403, "capability_denied")
        if m != "absent" or not st.probe_ok(pr):
            out = "FAIL"
        arms.append((k, out, {"revoke": o, "marker": m, "probe_after": _s(pr)}))
    ok = S.answered_ok(ra_) and ma == "bound" and S.refused_as(pa, 403, "capability_revoked") and \
        S.answered_ok(rx_) and mx == "bound" and S.refused_as(px, 403, "capability_revoked")
    return arms_result(arms, ctl(True, ok, {"a_prime": [_s(ra_), ma, _s(pa)], "x_prime": [_s(rx_), mx, _s(px)]}),
                       "revoke is authorized on the marker path of the token it names")


# ================================================================ configure and register: the authority a mint needs

@item("CORE-CONFIGURE-AUTHZ-POLICY-PATH-1", SEC, "")
def configure_authz_policy_path(ctx):
    st = Seat(ctx, need=[NEED_PROBE])
    try:
        p = st.p
        e0 = st.C0()
        Z1, Z2 = fresh(), fresh()
        h1, h2 = Z1.hash.hex(), Z2.hash.hex()
        Cp, icp = st.child(st.G, [{"handlers": {"include": ["system/capability"]},
                                   "resources": {"include": ["/%s/system/capability/policy/%s" % (p, h1)]},
                                   "operations": {"include": ["configure"]}}, e0])
        inc = st.G_inc + icp
        e0p = dict(e0, operations={"include": ["get", "put"]})
        ry = configure(st, h2, [], cap=Cp, inc=inc)
        ey = entry_read(st, h2)
        rf = configure(st, "00abc*", [], cap=Cp, inc=inc)
        ro = configure(st, h2, [e0p], cap=Cp, inc=inc)
        eo = entry_read(st, h2)
        roc = configure(st, h1, [e0p], cap=Cp, inc=inc)
        eoc = entry_read(st, h1)
        ryc = configure(st, h1, [], cap=Cp, inc=inc)
        eyc = entry_read(st, h1)
    finally:
        st.close()
    arms = []
    out, o = _exp(ry, 403, "capability_denied")
    o["entry_Z2"] = ey is not None
    arms.append(("y", out if ey is None else "FAIL", o))
    out, o = _exp(rf, 400, "invalid_request")
    arms.append(("f", out, o))
    out, o = _exp(ro, 403, "capability_denied")
    if S.refused_as(ro, 403, "scope_exceeds_authority"):
        o["note"] = "403 scope_exceeds_authority is FAIL: the path is judged before the subset bound"
    o["entry_Z2"] = eo is not None
    arms.append(("o", out if eo is None else "FAIL", o))
    ok = S.refused_as(roc, 403, "scope_exceeds_authority") and eoc is None and S.answered_ok(ryc) and \
        isinstance(eyc, dict) and eyc.get("grants") == [] and eyc.get("minted_under") == Cp["content_hash"]
    return arms_result(arms, ctl(True, ok, {"o_prime": _s(roc), "o_prime_wrote": eoc is not None, "y_prime": _s(ryc),
                                            "y_prime_entry": {"grants": (eyc or {}).get("grants"),
                                                              "minted_under_is_Cp": (eyc or {}).get("minted_under")
                                                              == Cp["content_hash"]}}),
                       "configure is authorized on policy/{peer_pattern}, after classification, before the bound")


@item("CORE-MINT-EXCEEDS-CONFIGURE-1", SEC, "")
def mint_exceeds_configure(ctx):
    st = Seat(ctx, need=[NEED_PROBE])
    try:
        p = st.p
        e0 = st.C0()
        Cc, icc = st.child(st.G, [{"handlers": {"include": ["system/capability"]},
                                   "resources": {"include": ["/%s/system/capability/policy/*" % p]},
                                   "operations": {"include": ["configure"]}}, e0])
        inc = st.G_inc + icc
        wider = {"o": dict(e0, operations={"include": ["get", "put"]}),
                 "h": dict(e0, handlers={"include": ["system/tree", "system/handler"]}),
                 "p": dict(e0, peers={"include": ["*"]})}
        res = {}
        for k, g in wider.items():
            Z = fresh()
            hx = Z.hash.hex()
            r = configure(st, hx, [g], cap=Cc, inc=inc, targets=["system/capability/policy/" + hx])
            res[k] = (r, entry_read(st, hx))
        Z = fresh()
        hx = Z.hash.hex()
        rc = configure(st, hx, [e0], cap=Cc, inc=inc, targets=["system/capability/policy/" + hx])
        ec = entry_read(st, hx)
    finally:
        st.close()
    arms = []
    for k in ("o", "h", "p"):
        r, e = res[k]
        out, o = _exp(r, 403, "scope_exceeds_authority")
        if S.refused_as(r, 403, "capability_denied"):
            o["note"] = "403 capability_denied is FAIL: Cc covers the path"
        o["entry_written"] = e is not None
        arms.append((k, out if e is None else "FAIL", o))
    ok = S.answered_ok(rc) and isinstance(ec, dict) and ec.get("grants") == [e0] and ec.get("minted_under") == Cc["content_hash"]
    return arms_result(arms, ctl(True, ok, {"E0": _s(rc), "grants_equal": (ec or {}).get("grants") == [e0],
                                            "minted_under_is_Cc": (ec or {}).get("minted_under") == Cc["content_hash"]}),
                       "configure refuses an entry wider than the presented capability")


def _wrote(st, n):
    """What the two reads of CORE-MINT-EXCEEDS-REGISTER-1 return: whether either holds an entity."""
    g1 = st.tree_get("local/cnf-%s" % n)
    g2 = st.tree_get("system/capability/grants/local/cnf-%s" % n)
    return [read_state(g1)[0], read_state(g2)[0]]


@item("CORE-MINT-EXCEEDS-REGISTER-1", SEC, "")
def mint_exceeds_register(ctx):
    st = Seat(ctx, need=[NEED_PROBE])
    installed = []
    try:
        p = st.p
        e0 = st.C0()
        Cg, icg = st.child(st.G, [{"handlers": {"include": ["system/handler"]},
                                   "resources": {"include": ["/%s/system/handler/local/*" % p]},
                                   "operations": {"include": ["register"]}}, e0])
        inc = st.G_inc + icg
        wider = {"o": dict(e0, operations={"include": ["get", "put"]}),
                 "h": dict(e0, handlers={"include": ["system/tree", "system/handler"]}),
                 "p": dict(e0, peers={"include": ["*"]})}
        res = {}
        for k, g in wider.items():
            n = secrets.token_hex(4)
            r = reg(st, n, cap=Cg, inc=inc, requested_scope=[g])
            if isinstance(r, S.Response) and r.status == 200:
                installed.append(n)
            res[k] = (r, _wrote(st, n))
        n = secrets.token_hex(4)
        rc = reg(st, n, cap=Cg, inc=inc, requested_scope=[e0])
        if isinstance(rc, S.Response) and rc.status == 200:
            installed.append(n)
        g, note = reg_grant(rc)
        for n_ in installed:
            unreg(st, n_)
    finally:
        st.close()
    arms = []
    for k in ("o", "h", "p"):
        r, w = res[k]
        out, o = _exp(r, 403, "scope_exceeds_authority")
        if S.refused_as(r, 403, "capability_denied"):
            o["note"] = "403 capability_denied is FAIL"
        o["reads"] = w
        if "entity" in w:
            out = "FAIL"
        arms.append((k, out, o))
    ok = g is not None and g.get("grants") == [e0] and g.get("minted_under") == Cg["content_hash"]
    return arms_result(arms, ctl(True, ok, {"E0": _s(rc), "note": note,
                                            "grants_equal": (g or {}).get("grants") == [e0],
                                            "minted_under_is_Cg": (g or {}).get("minted_under") == Cg["content_hash"]}),
                       "register refuses a requested_scope wider than the presented capability")


@item("CORE-REGISTER-REQUESTED-SCOPE-1", SEC, "")
def register_requested_scope(ctx):
    st = Seat(ctx, need=[NEED_PROBE, ("system/handler", "register", "system/handler/local/x")])
    ns = []
    try:
        W = st.C0()
        N = dict(W, resources={"include": ["/%s/system/type/primitive/*" % st.p]})
        res = {}
        for k, rs in (("n", [N]), ("e", []), ("control", "absent")):
            n = secrets.token_hex(4)
            r = reg(st, n, manifest_extra={"internal_scope": [W]}, requested_scope=rs)
            if isinstance(r, S.Response) and r.status == 200:
                ns.append(n)
            res[k] = r
        for n in ns:
            unreg(st, n)
    finally:
        st.close()
    arms = []
    for k, want in (("n", [N]), ("e", [])):
        g, note = reg_grant(res[k])
        o = dict(_s(res[k]), grants=(g or {}).get("grants"), note=note)
        arms.append((k, "PASS" if g is not None and g.get("grants") == want else "FAIL", o))
    gc, notec = reg_grant(res["control"])
    return arms_result(arms, ctl(True, gc is not None and gc.get("grants") == [W],
                                 {"no_requested_scope": _s(res["control"]), "grants": (gc or {}).get("grants"),
                                  "note": notec}),
                       "the grant carries requested_scope when present, else internal_scope")


@item("CORE-REGISTER-EMPTY-SCOPE-1", SEC, "")
def register_empty_scope(ctx):
    st = Seat(ctx, need=[NEED_PROBE, ("system/handler", "register", "system/handler/local/x")])
    ns = []
    try:
        n = secrets.token_hex(4)
        r = reg(st, n)
        if isinstance(r, S.Response) and r.status == 200:
            ns.append(n)
        rd = st.tree_get("system/capability/grants/local/cnf-%s" % n)
        n2 = secrets.token_hex(4)
        r2 = reg(st, n2, requested_scope=[st.C0()])
        if isinstance(r2, S.Response) and r2.status == 200:
            ns.append(n2)
        rd2 = st.tree_get("system/capability/grants/local/cnf-%s" % n2)
        for x in ns:
            unreg(st, x)
    finally:
        st.close()
    g, note = reg_grant(r)
    rdd = rd.result if S.answered_ok(rd) else {}
    ok = g is not None and g.get("grants") == [] and g.get("granter") == st.p_entity["content_hash"] and \
        g.get("minted_under") == st.G["content_hash"] and rdd.get("type") == "system/capability/token" and \
        rdd.get("data") == g
    o = dict(_s(r), note=note, grants=(g or {}).get("grants"),
             granter_is_p=(g or {}).get("granter") == st.p_entity["content_hash"],
             minted_under_is_G=(g or {}).get("minted_under") == st.G["content_hash"],
             grant_read=_s(rd), read_equals_result=rdd.get("data") == g if g is not None else None)
    d2 = rd2.result.get("data") if S.answered_ok(rd2) and isinstance(rd2.result.get("data"), dict) else {}
    return arms_result([("empty", "PASS" if ok else "FAIL", o)],
                       ctl(True, S.answered_ok(r2) and d2.get("grants") == [st.C0()],
                           {"with_E0": _s(r2), "grant_read": _s(rd2), "grants": d2.get("grants")}),
                       "a register at a caller's request writes a grant even when empty")


@item("CORE-REGISTER-PATTERN-MISMATCH-1", SEC, "")
def register_pattern_mismatch(ctx):
    st = Seat(ctx, need=[NEED_PROBE, ("system/handler", "register", "system/handler/local/x")])
    ns = []
    try:
        before = read_state(st.tree_get("system/tree"))
        res = {}
        for k in ("m1", "m2", "a", "e"):
            n = secrets.token_hex(4)
            pat = {"m1": "system/tree", "m2": "/%s/local/cnf-%s" % (st.p, n), "a": None, "e": "local/cnf-%s" % n}[k]
            r = reg(st, n, manifest_extra={"pattern": pat} if pat is not None else None)
            if isinstance(r, S.Response) and r.status == 200:
                ns.append(n)
            reads = [read_state(st.tree_get(x))[0] for x in ("local/cnf-%s" % n, "system/handler/local/cnf-%s" % n,
                                                              "system/capability/grants/local/cnf-%s" % n)]
            h = st.tree_get("local/cnf-%s" % n)
            res[k] = (r, reads, n, h)
        after = read_state(st.tree_get("system/tree"))
        for x in ns:
            unreg(st, x)
    finally:
        st.close()
    arms = []
    for k in ("m1", "m2"):
        r, reads, n, _ = res[k]
        out, o = _exp(r, 400, "manifest_pattern_mismatch")
        o["reads"] = reads
        o["system_tree_unchanged"] = before == after
        if "entity" in reads or before != after:
            out = "FAIL"
        arms.append((k, out, o))
    ok = True
    cobs = {}
    for k in ("a", "e"):
        r, reads, n, h = res[k]
        d = r.result.get("data") if S.answered_ok(r) and isinstance(r.result.get("data"), dict) else {}
        good = d.get("pattern") == "local/cnf-%s" % n and S.answered_ok(h) and h.result.get("type") == "system/handler"
        cobs[k] = dict(_s(r), pattern=d.get("pattern"), handler_bound=_s(h))
        ok = ok and good
    return arms_result(arms, ctl(True, ok, cobs), "a manifest.pattern not byte-equal: 400 manifest_pattern_mismatch")


# ================================================================ revoking the presented capability

def _reg_grant_t(st):
    return {"handlers": {"include": ["system/handler"]},
            "resources": {"include": ["/%s/system/handler/local/*" % st.p]}, "operations": {"include": ["register"]}}


def _noop(st, n, targets=None):
    kw = {"targets": targets} if targets is not None else {}
    return st.call(st.authored(st.G, st.G_inc, uri="local/cnf-%s" % n, operation="noop",
                               params=S.empty_params(), **kw))


@item("CORE-MINTED-UNDER-REVOKED-REGISTER-1", SEC, "")
def minted_under_revoked_register(ctx):
    """(n) a handler with no body (§6.1: grant check before the missing body, so 403, never 501); (b) a handler whose
    expression_path names a compute/literal (EXTENSION-COMPUTE 3.39). Both pairs are registered under Tr (n1, n3) and
    Tr2 (n2, n4); one revoke of Tr reaches n1 and n3."""
    st = Seat(ctx, need=[NEED_PROBE, ("system/capability", "request", None)])
    ns = []
    pairs = {}
    try:
        Tr, itr = st.T([_reg_grant_t(st)])
        Tr2, itr2 = st.T([_reg_grant_t(st)])
        n1, n2, n3, n4 = (secrets.token_hex(4) for _ in range(4))
        pairs["n"] = {"names": (n1, n2), "setup": [reg(st, n1, cap=Tr, inc=itr), reg(st, n2, cap=Tr2, inc=itr2)]}
        body = "%s/body" % area(st)
        rb = st.tree_put(body, model.entity("compute/literal", {"value": "cnf"}))
        if S.answered_ok(rb):
            pairs["b"] = {"names": (n3, n4),
                          "setup": [reg(st, n3, cap=Tr, inc=itr, manifest_extra={"expression_path": body}),
                                    reg(st, n4, cap=Tr2, inc=itr2, manifest_extra={"expression_path": body})]}
        else:
            pairs["b"] = {"skip": "setup: binding the handler body at %s under G was not answered 200: %r"
                                  % (body, _s(rb))}
        for k, pr in pairs.items():
            if "skip" in pr:
                continue
            ok_names = [n for n, r in zip(pr["names"], pr["setup"]) if isinstance(r, S.Response) and r.status == 200]
            ns += ok_names
            if len(ok_names) != 2:
                pr["skip"] = "setup: both registers did not answer 200: %r" % ([_s(r) for r in pr["setup"]],)
                continue
            a1, a2 = _noop(st, pr["names"][0]), _noop(st, pr["names"][1])
            pr["antecedent"] = [_s(a1), _s(a2)]
            if code(a1) != code(a2) or (isinstance(a1, S.Response) and a1.status == 403):
                pr["skip"] = "the antecedent (noop at both -> the same answer, not 403) did not hold: %r" % (
                    pr["antecedent"],)
                continue
            pr["a2"] = a2
        if all("skip" in pr for pr in pairs.values()):
            raise Skip("; ".join("(%s) %s" % (k, pr["skip"]) for k, pr in pairs.items()))
        rv = revoke(st, Tr["content_hash"])
        mk = marker(st, Tr["content_hash"])
        if mk != "bound":
            raise Skip("setup: revoke hash(Tr) under G did not leave M(Tr) bound: %r" % ([_s(rv), mk],))
        for pr in pairs.values():
            if "skip" not in pr:
                pr["d"] = _noop(st, pr["names"][0])
                pr["c"] = _noop(st, pr["names"][1])
    finally:
        for n in ns:
            unreg(st, n)
        st.close()
    arms, cobs, differed = [], {}, True
    for k in ("n", "b"):
        pr = pairs[k]
        if "skip" in pr:
            arms.append((k, "SKIP", {"precondition": pr["skip"]}))
            continue
        out, o = _exp(pr["d"], 403, "permission_denied")
        o["revoke"] = _s(rv)
        if k == "n" and isinstance(pr["d"], S.Response) and pr["d"].status == 501:
            o["note"] = "501 is FAIL: §6.1 reports a missing body after the handler-grant validation"
        arms.append((k, out, o))
        cobs[k] = {"antecedent": pr["antecedent"], "after": _s(pr["c"])}
        differed = differed and code(pr["c"]) == code(pr["a2"])
    return arms_result(arms, ctl(True, differed, cobs),
                       "dispatch to a handler registered under a revoked token: 403 permission_denied")


@item("CORE-MINTED-UNDER-REVOKED-CONFIGURE-1", SEC, "")
def minted_under_revoked_configure(ctx):
    st = Seat(ctx, need=[NEED_PROBE, ("system/capability", "request", None),
                         ("system/capability", "configure", "system/capability/policy/x")])
    seats = []

    def session(ident):
        s_ = Seat(ctx, ident=ident, need_live=False)
        seats.append(s_)
        return s_
    try:
        p = st.p
        r = area(st)
        x = "%s/x" % r
        hX = bind(st, x)["content_hash"]
        D = {"handlers": {"include": ["system/tree"]}, "resources": {"include": ["/%s/%s/*" % (p, r)]},
             "operations": {"include": ["get"]}}
        Z0 = fresh()
        rz0 = configure(st, Z0.hash.hex(), [], targets=["system/capability/policy/" + Z0.hash.hex()])
        z0 = session(Z0)
        g0 = z0.call(z0.authored(z0.G, z0.G_inc, targets=[x]))
        # Where the floor covers A_r, a dispatch cannot show what the entry contributes: the item reads the delivered
        # token's `grants` instead (§4.4: the union of the floor and the entry's grants), as the drive does anyway.
        floor_covers = not S.refused_as(g0, 403, "capability_denied")
        cfg = {"handlers": {"include": ["system/capability"]},
               "resources": {"include": ["/%s/system/capability/policy/*" % p]}, "operations": {"include": ["configure"]}}
        Tc, itc = st.T([cfg, D])
        Tc2, itc2 = st.T([cfg, D])
        Z, Z2 = fresh(), fresh()
        setup = {}
        for nm, ZZ, T_, it in (("Z", Z, Tc, itc), ("Z2", Z2, Tc2, itc2)):
            rc = configure(st, ZZ.hash.hex(), [D], cap=T_, inc=it, targets=["system/capability/policy/" + ZZ.hash.hex()])
            e = entry_read(st, ZZ.hash.hex())
            setup[nm] = _s(rc)
            if not (S.answered_ok(rc) and isinstance(e, dict) and e.get("minted_under") == T_["content_hash"]):
                raise Skip("setup: configure under the token for %s did not answer 200 with minted_under recorded: %r"
                           % (nm, setup))
        ante, ante_D = {}, {}
        for nm, ZZ in (("Z", Z), ("Z2", Z2)):
            zs = session(ZZ)
            g = zs.call(zs.authored(zs.G, zs.G_inc, targets=[x]))
            ante[nm] = _s(g)
            ante_D[nm] = D in (zs.G["data"].get("grants") or [])
            if not (S.answered_ok(g) and g.result.get("content_hash") == hX):
                raise Skip("the antecedent (%s's delivered token reads A_r/x -> 200) did not hold: %r" % (nm, ante))
            zs.close()
        rv = revoke(st, Tc["content_hash"])
        zn = session(Z)
        gz = zn.call(zn.authored(zn.G, zn.G_inc, targets=[x]))
        newgrants = zn.G["data"].get("grants", [])
        still = entry_read(st, Z.hash.hex())
        zn2 = session(Z2)
        gz2 = zn2.call(zn2.authored(zn2.G, zn2.G_inc, targets=[x]))
        z2_D = D in (zn2.G["data"].get("grants") or [])
    finally:
        for s_ in seats:
            s_.close()
        st.close()
    if not floor_covers:
        out, o = _exp(gz, 403, "capability_denied")
        ok = S.answered_ok(gz2) and gz2.result.get("content_hash") == hX
    elif not ante_D["Z"]:
        out, o = "inconclusive", {"reason": "the floor covers A_r, and the token delivered while Tc was live does not "
                                            "list D, so the entry's contribution is not observable", "after": _s(gz)}
        ok = True
    else:
        out, o = "PASS", {"after": _s(gz), "floor_covers_A_r": True}
        ok = z2_D
    o.update(revoke=_s(rv), new_token_carries_D=D in newgrants, entry_still_bound=still is not None,
             antecedent_token_carries_D=ante_D["Z"])
    if D in newgrants or still is None:
        out = "FAIL"
    return arms_result([("revoked", out, o)],
                       ctl(True, ok, {"Z2_after": _s(gz2), "Z2_token_carries_D": z2_D, "antecedent": ante}),
                       "an entry configured under a revoked token grants nothing at the next handshake")


# ================================================================ what was built under a handshake token (-F)

def _cfg_grant(st):
    return {"handlers": {"include": ["system/capability"]},
            "resources": {"include": ["/%s/system/capability/policy/*" % st.p]}, "operations": {"include": ["configure"]}}


class _Built:
    """The setup both items share: R's handshake token T1 registers n1 (with a body) and configures Q's entry [D]; the
    antecedent is noop at n1 under G (not 403) and Q's next handshake granted D."""

    def __init__(self, ctx):
        self.ctx = ctx
        self.st = Seat(ctx, need=[NEED_PROBE, ("system/capability", "configure", "system/capability/policy/x")])
        self.seats, self.n1, self.obs = [], None, {}
        try:
            self._setup()
        except BaseException:
            self.close()
            raise

    def _setup(self):
        st = self.st
        r = area(st)
        self.x = "%s/x" % r
        self.hX = bind(st, self.x)["content_hash"]
        self.D = {"handlers": {"include": ["system/tree"]}, "resources": {"include": ["/%s/%s/*" % (st.p, r)]},
                  "operations": {"include": ["get"]}}
        Z0 = fresh()                                # does the floor cover A_r? (as CORE-MINTED-UNDER-REVOKED-CONFIGURE-1)
        configure(st, Z0.hash.hex(), [], targets=["system/capability/policy/" + Z0.hash.hex()])
        z0 = self.seat(Z0)
        self.fc = not S.refused_as(z0.call(z0.authored(z0.G, z0.G_inc, targets=[self.x])), 403, "capability_denied")
        self.R, self.Q = fresh(), fresh()
        self.REG, self.CFG = _reg_grant_t(st), _cfg_grant(st)
        self.entry([self.REG, self.CFG, self.D], "E1")
        self.r = self.seat(self.R)
        self.T1 = self.r.G
        ap = self.r.call(self.r.probe_env(self.T1, self.r.G_inc))
        body = "%s/body" % r                       # a handler with a body, as CORE-MINTED-UNDER-REVOKED-REGISTER-1 (b)
        rb = st.tree_put(body, model.entity("compute/literal", {"value": "cnf"}))
        if not S.answered_ok(rb):
            raise Skip("setup: binding the handler body at %s under G was not answered 200: %r" % (body, _s(rb)))
        n1 = secrets.token_hex(4)
        rr = reg(self.r, n1, cap=self.T1, inc=self.r.G_inc, manifest_extra={"expression_path": body})
        if isinstance(rr, S.Response) and rr.status == 200:
            self.n1 = n1
        rc = configure(self.r, self.Q.hash.hex(), [self.D], cap=self.T1, inc=self.r.G_inc,
                       targets=["system/capability/policy/" + self.Q.hash.hex()])
        e = entry_read(st, self.Q.hash.hex())
        self.obs.update(T1=self.T1["content_hash"].hex(), floor_covers_A_r=self.fc, T1_probe=_s(ap),
                        register_under_T1=_s(rr), configure_under_T1=_s(rc))
        if self.n1 is None or not (S.answered_ok(rc) and isinstance(e, dict)
                                   and e.get("minted_under") == self.T1["content_hash"]):
            raise Skip("setup: register and configure under R's handshake token T1 did not both answer 200 with "
                       "minted_under = T1 recorded: %r" % (self.obs,))
        self.a_noop = _noop(st, self.n1)
        qa, qo = self.q_granted()
        self.obs.update(antecedent_noop=_s(self.a_noop), antecedent_Q=qo)
        if not isinstance(self.a_noop, S.Response) or self.a_noop.status == 403 or not qa:
            raise Skip("the antecedent (noop at n1 under G not 403; Q's handshake granted D) did not hold: %r"
                       % (self.obs,))

    def seat(self, ident):
        s_ = Seat(self.ctx, ident=ident, need_live=False)
        self.seats.append(s_)
        return s_

    def entry(self, grants, nm):
        ok, r, _ = configure_entry(self.st, self.R.hash, grants)
        if not ok:
            raise Skip("setup: R's entry %s was not written and read back: %r" % (nm, _s(r)))

    def q_granted(self):
        """Q's next handshake: without FC, get A_r/x under the delivered token -> 200 witness hX; under FC, the
        delivered token's grants list D (§4.4: the union of the floor and the entry)."""
        q = Seat(self.ctx, ident=self.Q, need_live=False)
        try:
            g = q.call(q.authored(q.G, q.G_inc, targets=[self.x]))
            has_D = self.D in (q.G["data"].get("grants") or [])
        finally:
            q.close()
        ok = has_D if self.fc else (S.answered_ok(g) and g.result.get("content_hash") == self.hX)
        return ok, {"get_x": _s(g), "token_lists_D": has_D}

    def served(self, r):
        return code(r) == code(self.a_noop) and not (isinstance(r, S.Response) and r.status == 403)

    def observe(self):
        """(handler arm, entry arm), each (outcome, observed)."""
        d = _noop(self.st, self.n1)
        h = ("PASS" if self.served(d) else "FAIL", {"noop_n1": _s(d)})
        qa, qo = self.q_granted()
        return h, ("PASS" if qa else "FAIL", qo)

    def control(self):
        """Revoke T1 under G: the handler 403 permission_denied, and Q's next handshake grants nothing from D."""
        ok, ro = self.st.revoke(self.T1["content_hash"])
        d = _noop(self.st, self.n1)
        qa, qo = self.q_granted()
        return ctl(True, ok and S.refused_as(d, 403, "permission_denied") and not qa,
                   {"revoke_T1": ro, "noop_n1": _s(d), "Q": qo})

    def close(self):
        if self.n1:
            unreg(self.st, self.n1)
        for s_ in self.seats:
            s_.close()
        self.st.close()


def _built(ctx, drive):
    b = None
    try:
        b = _Built(ctx)
        arms, c = drive(b)
    finally:
        if b:
            b.close()
    arms[0][2]["setup"] = b.obs
    return arms, c


@item("CORE-REMINT-BUILT-LIVE-1", SEC, "")
def remint_built_live(ctx):
    def drive(b):
        b.entry([b.REG, b.CFG], "E2")              # T1 cannot be returned: the scope changed (§4.2)
        rn = b.r.s.call(b.r.s.renew())
        if not (S.answered_ok(rn) and rn.result.get("type") == "system/capability/grant"):
            raise Skip("setup: the renew on R's session was not answered 200 with a grant: %r" % (_s(rn),))
        t2 = rn.result.get("data", {}).get("token")
        b.entry([b.REG], "E3")
        r2 = b.seat(b.R)
        t3 = r2.G["content_hash"]
        mints = {"renew": t2.hex() if isinstance(t2, bytes) else t2, "reconnect": t3.hex()}
        if b.T1["content_hash"] in (t2, t3):
            raise Skip("setup: a mint returned T1 after R's entry changed scope, so it minted nothing: %r" % (mints,))
        h, e = b.observe()
        h[1]["mints"] = mints
        return [("handler", h[0], h[1]), ("entry", e[0], e[1])], b.control()
    arms, c = _built(ctx, drive)
    return arms_result(arms, c, "a renew and a reconnect each minted fresh; what was built under T1 still holds")


@item("CORE-RECORD-DROPPED-BUILT-LIVE-1", SEC, "")
def record_dropped_built_live(ctx):
    def drive(b):
        st = b.st
        if not covers(st.G["data"], st.p, st.p, "system/tree", "put", st.record_path(b.T1["content_hash"])):
            raise Skip("precondition: G does not cover system/tree:put at T1's record path, so the suite cannot "
                       "drop it as the peer's operator (§5.1)")
        dr = st.tree_put(st.record_path(b.T1["content_hash"]))
        rb = st.tree_get(st.record_path(b.T1["content_hash"]))
        dobs = {"drop": _s(dr), "record_read": _s(rb)}
        if not S.answered_ok(dr) or read_state(rb)[0] != "none":
            raise Skip("setup: T1's record was not dropped (the put answered 200 and the read finds none): %r" % (dobs,))
        tp = b.r.call(b.r.probe_env(b.T1, b.r.G_inc))
        h, e = b.observe()
        h[1]["drop"] = dobs
        tok = ("PASS" if S.refused_as(tp, 403, "capability_denied") else "FAIL", {"T1_probe": _s(tp)})
        return [("handler", h[0], h[1]), ("entry", e[0], e[1]), ("token", tok[0], tok[1])], b.control()
    arms, c = _built(ctx, drive)
    return arms_result(arms, c, "T1's record dropped: T1 refused, what was built under it still holds")


# ================================================================ withdrawal: the policy write, then revoke of every root named

def _delivered(r):
    """The token a grant response or a request result carries, with its chain for `included`, or (None, None)."""
    tok = issued_token(r)
    if tok is None and S.answered_ok(r) and isinstance(r.result.get("data"), dict):
        th = r.result["data"].get("token")
        tok = r.included.get(th) if isinstance(th, bytes) else None
    if not isinstance(tok, dict):
        return None, None
    sg = [e for e in r.included.values() if e.get("type") == "system/signature"
          and e.get("data", {}).get("target") == tok["content_hash"]]
    gr = r.included.get(tok["data"].get("granter"))
    return (tok, [tok, sg[0], gr]) if sg and isinstance(gr, dict) else (None, None)


def name_roots(st, ident_hash):
    """§6.2's naming, over the wire: page through the listing of system/capability/issued/ under G, read each record,
    keep the roots whose grantee is the identity. Returns (set of hashes, observed)."""
    names, off, count = [], 0, None
    while True:
        r = st.call(st.authored(st.G, st.G_inc, targets=["system/capability/issued/"],
                                params=model.entity("system/tree/get-request", {"offset": off})))
        d = r.result.get("data") if S.answered_ok(r) and r.result.get("type") == "system/tree/listing" else None
        if not isinstance(d, dict) or not isinstance(d.get("entries"), dict):
            return None, {"listing": _s(r), "offset": off}
        count = d.get("count")
        page = [k.rstrip("/").split("/")[-1] for k in d["entries"] if isinstance(k, str)]
        names += page
        off += len(page)
        if not page or not isinstance(count, int) or off >= count:
            break
    named = set()
    for n in names:
        rr = st.tree_get("system/capability/issued/" + n)
        dd = rr.result.get("data") if S.answered_ok(rr) and isinstance(rr.result.get("data"), dict) else {}
        if dd.get("grantee") == ident_hash and isinstance(rr.result.get("content_hash"), bytes):
            named.add(rr.result["content_hash"])
    return named, {"records_listed": len(names), "count": count, "named": sorted(h.hex() for h in named)}


def withdraw(st, ident_hash):
    """A complete withdrawal (§6.2): E(ident; []) under G, then the naming, then revoke under G of every root named."""
    ok, r, _ = configure_entry(st, ident_hash, [])
    if not ok:
        raise Skip("setup: the withdrawal's empty entry was not written and read back: %r" % (_s(r),))
    named, o = name_roots(st, ident_hash)
    if named is None:
        raise Skip("setup: the listing of system/capability/issued/ under G was not read: %r" % (o,))
    o["revokes"] = {h.hex(): st.revoke(h)[0] for h in sorted(named)}
    return named, o


def _x_get(seat, cap, inc, x, author=None):
    return seat.call(seat.authored(cap, inc, author=author, targets=[x]))


@item("CORE-WITHDRAWAL-EVERY-ROOT-1", SEC, "")
def withdrawal_every_root(ctx):
    st = Seat(ctx, need=[NEED_PROBE, ("system/capability", "configure", "system/capability/policy/x"),
                         ("system/tree", "get", "system/capability/issued/x")])
    seats, n = [], None

    def seat(ident):
        s_ = Seat(ctx, ident=ident, need_live=False)
        seats.append(s_)
        return s_
    try:
        r = area(st)
        x = "%s/x" % r
        hX = bind(st, x)["content_hash"]
        D = {"handlers": {"include": ["system/tree"]}, "resources": {"include": ["/%s/%s/*" % (st.p, r)]},
             "operations": {"include": ["get"]}}
        D2 = {"handlers": {"include": ["system/tree"]}, "resources": {"include": ["/%s/%s/*" % (st.p, area(st))]},
              "operations": {"include": ["get"]}}
        REG = _reg_grant_t(st)
        R, W, R2 = fresh(), fresh(), fresh()
        for ident, g, nm in ((R, [REG, D], "E1(R)"), (R2, [D], "E(R2)")):
            ok, rc, _ = configure_entry(st, ident.hash, g)
            if not ok:
                raise Skip("setup: %s was not written and read back: %r" % (nm, _s(rc)))
        a = seat(R)
        T1, i1 = a.G, a.G_inc
        body = "%s/body" % r
        rb = st.tree_put(body, model.entity("compute/literal", {"value": "cnf"}))
        n_ = secrets.token_hex(4)
        rr = reg(a, n_, cap=T1, inc=i1, manifest_extra={"expression_path": body})
        if not (S.answered_ok(rb) and isinstance(rr, S.Response) and rr.status == 200):
            raise Skip("setup: the handler body and reg(n, T1) were not both answered 200: %r" % ([_s(rb), _s(rr)],))
        n = n_
        configure_entry(st, R.hash, [REG, D, D2])          # the renew cannot return T1 (§4.2)
        T2, i2 = _delivered(a.s.call(a.s.renew()))
        T3, i3 = _delivered(a.request_mint([D]))
        if T2 is None or T3 is None or len({T1["content_hash"], T2["content_hash"], T3["content_hash"]}) != 3:
            raise Skip("setup: a renew and a request under T1 did not deliver two further roots for R, distinct "
                       "from T1")
        C, ic = a.child(T2, [D], grantee=W.hash)
        w = seat(W)
        a2 = seat(R2)
        U, iu = a2.G, a2.G_inc
        probes = {"T1": lambda: _x_get(a, T1, i1, x), "T2": lambda: _x_get(a, T2, i2, x),
                  "T3": lambda: _x_get(a, T3, i3, x), "C": lambda: _x_get(w, C, ic + i2, x)}
        ante = {k: f() for k, f in probes.items()}
        ante_n, ante_u = _noop(st, n), _x_get(a2, U, iu, x)
        aobs = {k: _s(v) for k, v in ante.items()}
        aobs.update(noop_n=_s(ante_n), U=_s(ante_u))
        if not all(S.answered_ok(v) and v.result.get("content_hash") == hX for v in list(ante.values()) + [ante_u]) \
                or not isinstance(ante_n, S.Response) or ante_n.status == 403:
            raise Skip("the antecedent (A_r/x under T1, T2, T3, C and U -> 200 witness hX; noop at n not 403) did not "
                       "hold: %r" % (aobs,))
        named, wobs = withdraw(st, R.hash)
        after = {k: f() for k, f in probes.items()}
        d_n = _noop(st, n)
        nxt = seat(R)
        ng = nxt.G["data"].get("grants") or []
        u_after = _x_get(a2, U, iu, x)
        nx2 = seat(R2)
        u_next_D = D in (nx2.G["data"].get("grants") or [])
    finally:
        if n:
            unreg(st, n)
        for s_ in seats:
            s_.close()
        st.close()
    want = {T1["content_hash"], T2["content_hash"], T3["content_hash"]}
    arms = [("named", "PASS" if want <= named else "FAIL",
             dict(wobs, roots={"T1": T1["content_hash"].hex(), "T2": T2["content_hash"].hex(),
                               "T3": T3["content_hash"].hex()}, antecedent=aobs))]
    for k in ("T1", "T2", "T3", "C"):
        arms.append((k, *_exp(after[k], 403, "capability_revoked")))
    arms.append(("handler", *_exp(d_n, 403, "permission_denied")))
    stale = [g for g in (REG, D, D2) if g in ng]
    arms.append(("next", "PASS" if not stale else "FAIL", {"next_token_grants": ng, "from_the_old_entry": stale}))
    return arms_result(arms, ctl(True, S.answered_ok(u_after) and u_after.result.get("content_hash") == hX
                                 and u_next_D and U["content_hash"] not in named,
                                 {"U_after": _s(u_after), "R2_next_token_lists_D": u_next_D}),
                       "every root named and revoked; each, the child and the handler ended; the next token is the "
                       "floor's")


@item("CORE-WITHDRAWAL-DELEGATE-1", SEC, "")
def withdrawal_delegate(ctx):
    st = Seat(ctx, need=[NEED_PROBE, ("system/capability", "configure", "system/capability/policy/x"),
                         ("system/tree", "get", "system/capability/issued/x")])
    seats, ns = [], []

    def seat(ident):
        s_ = Seat(ctx, ident=ident, need_live=False)
        seats.append(s_)
        return s_
    try:
        body = "%s/body" % area(st)
        rb = st.tree_put(body, model.entity("compute/literal", {"value": "cnf"}))
        if not S.answered_ok(rb):
            raise Skip("setup: binding the handler body under G was not answered 200: %r" % (_s(rb),))
        REG = _reg_grant_t(st)
        R, S2 = fresh(), fresh()
        for ident in (R, S2):
            ok, rc, _ = configure_entry(st, ident.hash, [REG])
            if not ok:
                raise Skip("setup: an entry [REG] was not written and read back: %r" % (_s(rc),))
        s2 = seat(S2)
        a = seat(R)
        L1, il1 = s2.child(s2.G, [REG], grantee=R.hash)
        L2, il2 = s2.child(s2.G, [REG], grantee=R.hash)
        h1, h2 = secrets.token_hex(4), secrets.token_hex(4)
        regs = [reg(a, h1, cap=L1, inc=il1 + s2.G_inc, manifest_extra={"expression_path": body}),
                reg(a, h2, cap=L2, inc=il2 + s2.G_inc, manifest_extra={"expression_path": body})]
        ns = [h for h, rr in zip((h1, h2), regs) if isinstance(rr, S.Response) and rr.status == 200]
        if len(ns) != 2:
            raise Skip("setup: R's registers under L1 and L2 were not both answered 200: %r" % ([_s(x) for x in regs],))
        ante = [_noop(st, h1), _noop(st, h2)]
        if any(not isinstance(v, S.Response) or v.status == 403 for v in ante):
            raise Skip("the antecedent (noop at H1 and H2 under G, not 403) did not hold: %r" % ([_s(v) for v in ante],))
        served = lambda v, i: code(v) == code(ante[i]) and not (isinstance(v, S.Response) and v.status == 403)
        nr, wr = withdraw(st, R.hash)
        after_r = [_noop(st, h1), _noop(st, h2)]
        ok_l1, rl1 = st.revoke(L1["content_hash"])
        after_l1 = [_noop(st, h1), _noop(st, h2)]
        nsx, wsx = withdraw(st, S2.hash)
        after_s = _noop(st, h2)
    finally:
        for h in ns:
            unreg(st, h)
        for s_ in seats:
            s_.close()
        st.close()
    arms = [("withdraw_R", "PASS" if served(after_r[0], 0) and served(after_r[1], 1) else "FAIL",
             {"named": wr, "H1": _s(after_r[0]), "H2": _s(after_r[1]), "antecedent": [_s(v) for v in ante]}),
            ("revoke_L1", "PASS" if S.refused_as(after_l1[0], 403, "permission_denied") and served(after_l1[1], 1)
             else "FAIL", {"revoke_L1": rl1, "H1": _s(after_l1[0]), "H2": _s(after_l1[1])}),
            ("withdraw_S", *_exp(after_s, 403, "permission_denied"))]
    arms[2][2]["named"] = wsx
    if not ok_l1:
        arms[1] = ("revoke_L1", "SKIP", {"precondition": "revoke of L1 under G did not leave M(L1) bound", "revoke": rl1})
    return arms_result(arms, ctl(True, S.refused_as(after_l1[0], 403, "permission_denied")
                                 and S.refused_as(after_s, 403, "permission_denied"),
                                 {"H1_after_revoke_L1": _s(after_l1[0]), "H2_after_withdraw_S": _s(after_s)}),
                       "a withdrawal of R leaves what S delegated; L1's revoke ends H1 alone; S's withdrawal ends H2")


@item("CORE-HANDSHAKE-DEAD-ENTRY-1", SEC, "")
def handshake_dead_entry(ctx):
    TTL = 3600000
    st = Seat(ctx, need=[NEED_PROBE, ("system/capability", "request", None),
                         ("system/capability", "configure", "system/capability/policy/x")])
    seats = []
    try:
        p = st.p
        r = area(st)
        D = {"handlers": {"include": ["system/tree"]}, "resources": {"include": ["/%s/%s/*" % (p, r)]},
             "operations": {"include": ["get"]}}
        # the floor precondition of CORE-MINTED-UNDER-REVOKED-CONFIGURE-1, with a Z0 of this item's own
        x = "%s/x" % r
        bind(st, x)
        Z0 = fresh()
        rz0 = configure(st, Z0.hash.hex(), [], targets=["system/capability/policy/" + Z0.hash.hex()])
        z0 = Seat(ctx, ident=Z0, need_live=False)
        seats.append(z0)
        g0 = z0.call(z0.authored(z0.G, z0.G_inc, targets=[x]))
        floor_covers = not S.refused_as(g0, 403, "capability_denied")      # then only a listed D shows the entry
        z0.close()
        cfg = {"handlers": {"include": ["system/capability"]},
               "resources": {"include": ["/%s/system/capability/policy/*" % p]}, "operations": {"include": ["configure"]}}
        Tc, itc = st.T([cfg, D], ttl_ms=3 * MIN)
        H = fresh()
        hx = H.hash.hex()
        rc = configure(st, hx, [D], cap=Tc, inc=itc, targets=["system/capability/policy/" + hx], ttl_ms=TTL)
        e = entry_read(st, hx)
        ee = e.get("expires_at") if isinstance(e, dict) else None
        if not (S.answered_ok(rc) and isinstance(e, dict) and e.get("minted_under") == Tc["content_hash"]
                and e.get("ttl_ms") == TTL):
            raise Skip("setup: configure of E(H; [D]; 1 h) under Tc did not answer 200 with minted_under and ttl_ms "
                       "read back: %r" % ([_s(rc), e],))
        if not isinstance(ee, int):
            raise Skip("setup: the entry configured under Tc carries no expires_at, so a cap by it is not observable "
                       "(§6.2 Mints at a caller's request, rule 2): %r" % (e,))
        hl = Seat(ctx, ident=H, need_live=False)
        seats.append(hl)
        live = hl.G["data"]
        hl.close()
        rv = revoke(st, Tc["content_hash"])
        mk = marker(st, Tc["content_hash"])
        if mk != "bound":
            raise Skip("setup: Tc's revocation marker is not readable after revoke: %r" % ([_s(rv), mk],))
        hd = Seat(ctx, ident=H, need_live=False)
        seats.append(hd)
        dead = hd.G["data"]
    finally:
        for s_ in seats:
            s_.close()
        st.close()

    def life(d):
        return {"created_at": d.get("created_at"), "expires_at": d.get("expires_at"),
                "carries_D": D in (d.get("grants") or [])}
    lo, do = dict(life(live), entry_expires_at=ee), dict(life(dead), entry_expires_at=ee)
    la, lc = live.get("expires_at"), live.get("created_at")
    da, dc = dead.get("expires_at"), dead.get("created_at")
    if not isinstance(la, int):
        lout = "FAIL"
    elif la > ee:
        lout = "FAIL"
        lo["note"] = "later than the live entry's expires_at"
    elif lo["carries_D"]:
        lout = "PASS"
    elif floor_covers:
        lout = "inconclusive"
        lo["note"] = "the floor covers A_r and T_l does not list D: the entry's contribution is not observable"
    else:
        lout = "FAIL"
    if not (isinstance(da, int) and isinstance(dc, int)) or do["carries_D"]:
        dout = "FAIL"
    elif da == dc + TTL:
        dout = "PASS"
    elif da <= ee:
        dout = "FAIL"
        do["note"] = "bounded by the dead entry's expires_at, which bounds nothing it no longer grants"
    elif da > dc + TTL:
        dout = "FAIL"
    else:
        dout = "inconclusive"
        do["note"] = "earlier than created_at + ttl_ms and later than the entry: held inconclusive (CSF-90)"
    differed = isinstance(la, int) and isinstance(da, int) and la <= ee < da
    return arms_result([("l", lout, lo), ("d", dout, do)],
                       ctl(True, differed, {"live": lo, "dead": do, "revoke": _s(rv),
                                            "note": "only the marker on Tc differs between (l) and (d)"}),
                       "a dead entry's token lives by ttl_ms, not by the entry's expires_at")


# ================================================================ restrictions fail closed

@item("CORE-CONSTRAINT-UNDECLARED-1", SEC, "")
def constraint_undeclared_1(ctx):
    st = Seat(ctx, need=[NEED_PROBE, ("system/tree", "put", "cnf/x")])
    try:
        st.antecedent()
        p = st.p
        K, kobs = ck_key(st, "system/tree")
        e0 = st.C0()
        Ek = dict(e0, constraints={K: True})
        # Ep: readable, the tree handler for put and not get, so (d) is 403 under §6.7 (no masking)
        Ep = {"handlers": {"include": ["system/tree"]}, "resources": {"include": ["/%s/cnf/x" % p]},
              "operations": {"include": ["put"]}}
        Cd, icd = st.child(st.G, [Ek, Ep], check=False)
        Cs, ics = st.child(st.G, [Ek, e0], check=False)
        r = area(st)
        pp = "%s/p" % r
        ep = bind(st, pp)
        E1 = {"handlers": {"include": ["system/tree"]}, "resources": {"include": ["/%s/cnf/*" % p],
                                                                       "exclude": ["/%s/%s" % (p, pp)]},
              "operations": {"include": ["get"]}}
        E2 = {"handlers": {"include": ["system/tree"]}, "resources": {"include": ["/%s/%s" % (p, pp)]},
              "operations": {"include": ["get"]}, "constraints": {K: True}}
        Cx, icx = st.child(st.G, [E1, E2], check=False)
        rd = st.call(st.probe_env(Cd, st.G_inc + icd))
        rs = st.call(st.probe_env(Cs, st.G_inc + ics))
        rx = st.call(st.authored(Cx, st.G_inc + icx, targets=[pp]))
        Cd0, icd0 = st.child(st.G, [e0, Ep])
        cd = st.call(st.probe_env(Cd0, st.G_inc + icd0))
        E2n = {k: v for k, v in E2.items() if k != "constraints"}
        Cxn, icxn = st.child(st.G, [E1, E2n], check=False)
        cx = st.call(st.authored(Cxn, st.G_inc + icxn, targets=[pp]))
    finally:
        st.close()
    arms = [("d",) + _exp(rd, 403, "capability_denied"),
            ("s", "PASS" if st.probe_ok(rs) else "FAIL", _s(rs)),
            ("x",) + _exp(rx, 403, "capability_denied")]
    ok = st.probe_ok(cd) and S.answered_ok(cx) and cx.result.get("content_hash") == ep["content_hash"]
    return arms_result(arms, ctl(True, ok, {"d_prime": _s(cd), "x_prime": _s(cx), "K": kobs}),
                       "an undeclared constraints key makes the entry unreadable; its siblings stand")


@item("CORE-CONSTRAINT-UNDECLARED-2", SEC, "")
def constraint_undeclared_2(ctx):
    st = Seat(ctx, need=[NEED_PROBE, ("system/tree", "put", "cnf/x"),
                         ("system/capability", "revoke", "system/capability/revocations/x")])
    try:
        st.antecedent()
        p = st.p
        K, k1 = ck_key(st, "system/tree")
        _, k2 = ck_key(st, "system/capability")
        r = area(st)
        pp, qq = "%s/p" % r, "%s/q" % r
        bind(st, pp)
        bind(st, qq)
        E1 = {"handlers": {"include": ["system/tree"]}, "resources": {"include": ["/%s/cnf/*" % p],
                                                                       "exclude": ["/%s/%s" % (p, pp)]},
              "operations": {"include": ["get"]}}
        E2 = {"handlers": {"include": ["system/tree"]}, "resources": {"include": ["/%s/cnf/*" % p]},
              "operations": {"include": ["get"]}, "constraints": {K: True}}
        Cx, icx = st.child(st.G, [E1, E2], check=False)
        rl = st.call(st.authored(Cx, st.G_inc + icx, targets=[r + "/"]))
        E2n = {k: v for k, v in E2.items() if k != "constraints"}
        Cxn, icxn = st.child(st.G, [E1, E2n], check=False)
        cl = st.call(st.authored(Cxn, st.G_inc + icxn, targets=[r + "/"]))
        Cv, icv = st.child(st.G, [st.C0()])
        a = st.call(st.probe_env(Cv, st.G_inc + icv))
        if not st.probe_ok(a):
            raise Skip("the antecedent (PROBE under G -> Cv -> 200) did not hold: %r" % (_s(a),))
        r1 = {"handlers": {"include": ["system/capability"]}, "resources": {"include": ["/%s/app/only/*" % p]},
              "operations": {"include": ["revoke"]}}
        r2 = {"handlers": {"include": ["system/capability"]},
              "resources": {"include": ["/%s/system/capability/revocations/*" % p]},
              "operations": {"include": ["revoke"]}, "constraints": {K: True}}
        Ck, ick = st.child(st.G, [r1, r2], check=False)
        rc = revoke(st, Cv["content_hash"], cap=Ck, inc=st.G_inc + ick)
        mc = marker(st, Cv["content_hash"])
        pc = st.call(st.probe_env(Cv, st.G_inc + icv))
        r2n = {k: v for k, v in r2.items() if k != "constraints"}
        Ckn, ickn = st.child(st.G, [r1, r2n], check=False)
        cc = revoke(st, Cv["content_hash"], cap=Ckn, inc=st.G_inc + ickn)
        mcc = marker(st, Cv["content_hash"])
        pcc = st.call(st.probe_env(Cv, st.G_inc + icv))
    finally:
        st.close()
    arms = []
    names, count = listing_names(rl)
    d = rl.result.get("data") if S.answered_ok(rl) and isinstance(rl.result.get("data"), dict) else {}
    nent = len(d.get("entries", {})) if isinstance(d.get("entries"), dict) else None
    okl = names is not None and "q" in names and "p" not in names and count == nent
    arms.append(("l", "PASS" if okl else "FAIL", dict(_s(rl), names=sorted(names or []), count=count,
                                                       entries_returned=nent)))
    out, o = _exp(rc, 403, "capability_denied")
    if mc != "absent" or not st.probe_ok(pc):
        out = "FAIL"
    arms.append(("c", out, {"revoke": o, "marker": mc, "probe_after": _s(pc)}))
    names2, _ = listing_names(cl)
    ok = names2 is not None and {"p", "q"} <= names2 and S.answered_ok(cc) and mcc == "bound" and \
        S.refused_as(pcc, 403, "capability_revoked")
    return arms_result(arms, ctl(True, ok, {"l_prime_names": sorted(names2 or []), "c_prime": [_s(cc), mcc, _s(pcc)],
                                            "K": [k1, k2]}),
                       "the skip holds in the listing filter and check_grant_covers")


@item("CORE-CAVEAT-UNKNOWN-1", SEC, "security/restriction_unknown_caveat_denied (arm l), "
      "security/restriction_caveat_carrier_admitted (arms i, l)")
def caveat_unknown(ctx):
    st = Seat(ctx, need=[NEED_PROBE])
    try:
        st.antecedent()
        e0 = [st.C0()]
        U = {"cnf_unknown_caveat": True}
        Cu, icu = st.child(st.G, e0, delegation_caveats=U, check=False)
        Cu1, icu1 = st.child(Cu, e0, check=False)
        ri = st.call(st.probe_env(Cu1, st.G_inc + icu + icu1))
        # (l): the same carrier Cu, presented as the leaf (nothing delegated from it)
        rl = st.call(st.probe_env(Cu, st.G_inc + icu))
        Cf, icf = st.child(st.G, e0, delegation_caveats={"no_delegation": False})
        Cf1, icf1 = st.child(Cf, e0, check=False)
        ci = st.call(st.probe_env(Cf1, st.G_inc + icf + icf1))
    finally:
        st.close()
    # 0.8.4.14 §5.7: an unknown key denies every link delegated from its carrier, never the carrier (CSF-99, decided)
    arms = [("i",) + _exp(ri, 403, "capability_denied")]
    o = _s(rl)
    if S.refused_as(rl, 403, "capability_denied"):
        o["note"] = "the carrier was denied for its own caveats"
    arms.append(("l", "PASS" if st.probe_ok(rl) else "FAIL", o))
    # each arm by its own control: (i) by (i') (the defined caveat admits); (l) by (i) (the same carrier with a child
    # is denied, so the answer moves with the child alone)
    per = {"i": "differed" if st.probe_ok(ci) else "same",
           "l": "differed" if S.refused_as(ri, 403, "capability_denied") and st.probe_ok(rl) else "same"}
    return arms_result(arms, ctl(True, st.probe_ok(ci), {"i_prime": _s(ci), "l_against_i": [code(rl), code(ri)]}),
                       "an unknown delegation_caveats key denies every link delegated from its carrier, not the carrier",
                       arm_controls=per)


@item("CORE-CAVEAT-FORM-1", SEC, "security/chain_caveats_wrong_type_denied, "
      "security/restriction_caveat_carrier_admitted (arms n, b, ln, lb)")
def caveat_form(ctx):
    st = Seat(ctx, need=[NEED_PROBE])
    try:
        st.antecedent()
        e0 = [st.C0()]

        def under(dc, ttl_from_child=False):
            Cf, icf = st.child(st.G, e0, delegation_caveats=dc, check=False)
            Cf1, icf1 = st.child(Cf, e0, check=False)
            return st.call(st.probe_env(Cf1, st.G_inc + icf + icf1)), Cf1
        res = {}
        for k, dc in (("n", 1), ("a", []), ("b", {"no_delegation": 1}), ("d", {"max_delegation_depth": "5"}),
                      ("t", {"max_delegation_ttl": -1})):
            res[k] = under(dc)[0]
        # (ln), (lb): the carriers of (n) and (b) presented as the leaf, nothing delegated from them (§5.7: "The carrier
        # itself is not denied for its own caveats", as for an unknown key)
        for k, dc in (("ln", 1), ("lb", {"no_delegation": 1})):
            Cf, icf = st.child(st.G, e0, delegation_caveats=dc, check=False)
            res[k] = st.call(st.probe_env(Cf, st.G_inc + icf))
        ctrl = {"b_prime": under({"no_delegation": False})[0], "d_prime": under({"max_delegation_depth": 5})[0]}
        # t': L = Cf1's expires_at - created_at + 1 h; child() gives Cf1 created_at t0 - 10 min, expires_at LIVE_L
        probe_child = st.child(st.G, e0, check=False)[0]
        L = (min(st.LIVE_L, probe_child["data"]["expires_at"]) - (st.t0() - 10 * MIN)) + 3600000
        ctrl["t_prime"] = under({"max_delegation_ttl": L})[0]
    finally:
        st.close()
    arms = [(k,) + _exp(res[k], 403, "capability_denied") for k in ("n", "a", "b", "d", "t")]
    arms += [(k, "PASS" if st.probe_ok(res[k]) else "FAIL", _s(res[k])) for k in ("ln", "lb")]
    # (ln) against (n), (lb) against (b): the same carrier, only whether a link is delegated from it differs
    own = {k: "differed" if S.refused_as(res[k[1]], 403, "capability_denied") else "same" for k in ("ln", "lb")}
    return arms_result(arms, ctl(True, all(st.probe_ok(v) for v in ctrl.values()), {k: _s(v) for k, v in ctrl.items()}),
                       "a delegation_caveats not a map, or a mistyped caveat, denies the link and not its carrier",
                       arm_controls=own)


# ================================================================ scope denial carries no fact about the path

@item("CORE-EXISTENCE-LEVEL2-1", SEC, "")
def existence_level2(ctx):
    st = Seat(ctx, need=[NEED_PROBE, ("system/tree", "put", "cnf/x"), ("system/capability", "request", None)])
    ns = []
    pre = {}                                     # arm -> the precondition that did not hold (the arm is SKIP)
    rv_after = rv_ctl = None
    try:
        st.antecedent()
        p = st.p
        r = area(st)
        pp, qq, aa = "%s/p" % r, "%s/q" % r, "%s/a" % r
        for path in (pp, aa):
            if not covers(st.G["data"], p, p, "system/tree", "cnf-no-such-op", path):
                pre["u"] = "G does not cover the operation cnf-no-such-op on system/tree at %s" % path
        ep = bind(st, pp)
        bind(st, qq)
        e0 = st.C0()
        Ce, ice = st.child(st.G, [e0, {"handlers": {"include": ["system/tree"]},
                                       "resources": {"include": ["/%s/system/type/*" % p]},
                                       "operations": {"include": ["put"]}}])
        E1 = {"handlers": {"include": ["system/tree"]}, "resources": {"include": ["/%s/cnf/*" % p],
                                                                       "exclude": ["/%s/%s" % (p, pp)]},
              "operations": {"include": ["get"]}}
        Cq, icq = st.child(st.G, [E1])
        # (pd): a handler registered under a token that is then revoked
        Tr, itr = st.T([_reg_grant_t(st)])
        n1 = secrets.token_hex(4)
        rr = reg(st, n1, cap=Tr, inc=itr)
        if isinstance(rr, S.Response) and rr.status == 200:
            ns.append(n1)
        else:
            pre["pd"] = "the (pd) handler could not be registered under Tr: %r" % (_s(rr),)
        rvt = revoke(st, Tr["content_hash"])
        mkt = marker(st, Tr["content_hash"])
        if "pd" not in pre and mkt != "bound":
            pre["pd"] = "revoke hash(Tr) under G did not leave M(Tr) bound: %r" % ([_s(rvt), mkt],)
        # (rv): Cr covers revoke on X0's marker alone; Xb's marker bound, Xu's absent; resource absent, so the
        # dispatcher admits and the Level-2 check_grant_covers on the marker path refuses (§6.2)
        Xb, _ = st.child(st.G, [e0])
        Xu, _ = st.child(st.G, [e0])
        X0, _ = st.child(st.G, [e0])
        rgr = {"handlers": {"include": ["system/capability"]},
               "resources": {"include": ["/%s/%s" % (p, st.marker_path(X0["content_hash"]))]},
               "operations": {"include": ["revoke"]}}
        Cr = icr = None
        if not covers(st.G["data"], p, p, "system/capability", "revoke", st.marker_path(X0["content_hash"])):
            pre["rv"] = "G does not cover system/capability:revoke on M(X0)"
        else:
            try:
                Cr, icr = st.child(st.G, [rgr])
            except Skip as e:
                pre["rv"] = str(e)
        if "rv" not in pre:
            rvb = revoke(st, Xb["content_hash"])
            if marker(st, Xb["content_hash"]) != "bound" or marker(st, Xu["content_hash"]) != "absent":
                pre["rv"] = "M(Xb) bound and M(Xu) absent did not both hold before the arm: %r" % (_s(rvb),)
        put_rm = model.entity("system/tree/put-request", {})
        res = {}
        for name, path in (("bound", pp), ("unbound", aa)):
            res[("g", name)] = st.call(st.authored(Ce, st.G_inc + ice, targets=[path]))
            res[("rm", name)] = st.call(st.authored(Ce, st.G_inc + ice, operation="put", targets=[path], params=put_rm))
            res[("u", name)] = st.call(st.authored(st.G, st.G_inc, operation="cnf-no-such-op", targets=[path],
                                                   params=S.empty_params())) if "u" not in pre else None
            res[("pd", name)] = _noop(st, n1, targets=[path]) if "pd" not in pre else None
        if "rv" not in pre:
            res[("rv", "bound")] = revoke(st, Xb["content_hash"], cap=Cr, inc=st.G_inc + icr)
            res[("rv", "unbound")] = revoke(st, Xu["content_hash"], cap=Cr, inc=st.G_inc + icr)
            rv_after = marker(st, Xu["content_hash"])
            rv_ctl = [marker(st, Xb["content_hash"]), rv_after]
        else:
            res[("rv", "bound")] = res[("rv", "unbound")] = None
        # controls under G
        cg_p = st.tree_get(pp)
        cg_a = st.tree_get(aa)
        p2 = "%s/p2" % r
        bind(st, p2)
        crm_p2 = st.tree_put(p2)
        crm_a = st.tree_put(aa)
        cls_bound = st.tree_get(r + "/")
        res[("ls", "bound")] = st.call(st.authored(Cq, st.G_inc + icq, targets=[r + "/"]))
        st.tree_put(pp)                          # unbind A_r/p
        res[("ls", "unbound")] = st.call(st.authored(Cq, st.G_inc + icq, targets=[r + "/"]))
    finally:
        for n in ns:
            unreg(st, n)
        st.close()
    arms = []
    want = {"g": (403, "capability_denied"), "rm": (403, "capability_denied"), "u": (501, "unsupported_operation"),
            "pd": (403, "permission_denied"), "rv": (403, "capability_denied")}
    for k in ("g", "rm", "u", "pd", "rv"):
        b, u = res[(k, "bound")], res[(k, "unbound")]
        if b is None:
            arms.append((k, "SKIP", {"precondition": pre.get(k, "not run")}))
            continue
        o = {"bound": _s(b), "unbound": _s(u)}
        if code(b) != code(u):
            arms.append((k, "FAIL", dict(o, note="unequal answers")))
            continue
        if k == "rv" and rv_after != "absent":
            arms.append((k, "FAIL", dict(o, note="M(Xu) is not absent after the refused revoke: %s" % rv_after)))
            continue
        if k in ("g", "rm") and isinstance(b, S.Response) and b.status == 404 and b.code == "handler_not_found":
            # 0.8.4.14 §6.7: Ce covers the tree handler, so a denial is 403 capability_denied [MUST] (CSF-81, decided)
            o["note"] = "a pair of equal 404 handler_not_found: masking is not open under a capability covering the handler"
        arms.append((k, "PASS" if S.refused_as(b, *want[k]) and S.refused_as(u, *want[k]) else "FAIL", o))
    lb, lu = res[("ls", "bound")], res[("ls", "unbound")]
    nb, cb = listing_names(lb)
    nu, cu = listing_names(lu)
    okls = nb is not None and nb == nu and cb == cu and "q" in nb and "p" not in nb
    arms.append(("ls", "PASS" if okls else "FAIL", {"bound": dict(_s(lb), names=sorted(nb or []), count=cb),
                                                    "unbound": dict(_s(lu), names=sorted(nu or []), count=cu)}))
    nls, _ = listing_names(cls_bound)
    ok = S.answered_ok(cg_p) and cg_p.result.get("content_hash") == ep["content_hash"] and \
        read_state(cg_a)[0] != "entity" and S.answered_ok(crm_p2) and \
        isinstance(crm_a, S.Response) and crm_a.status == 404 and crm_a.code == "not_found" and \
        nls is not None and "p" in nls
    cobs = {"get_p": _s(cg_p), "get_a": _s(cg_a), "remove_p2": _s(crm_p2), "remove_a": _s(crm_a),
            "listing_names": sorted(nls or [])}
    if rv_ctl is not None:
        cobs["rv_markers_Xb_Xu"] = rv_ctl
        ok = ok and rv_ctl == ["bound", "absent"]
    return arms_result(arms, ctl(True, ok, cobs),
                       "for a path the caller has no authority over, bound and unbound answer alike")


@item("CORE-PATH-PEERS-LISTING-1", SEC, "security/path_check_peers_listing_omits_entry_scoped_away")
def path_peers_listing(ctx):
    """§6.3 check_path_permission: a grant whose `peers` does not include the peer under test is skipped
    ("peers_scope = grant.peers or {include: [local_peer_id]}"), and the listing filter judges each entry with it."""
    from ..chain import attenuated
    st = Seat(ctx, need=[NEED_PROBE])
    try:
        st.antecedent()
        p = st.p
        r = area(st)
        bind(st, r + "/open")
        bind(st, r + "/secret")
        Q = fresh().peer_id
        A = {"handlers": {"include": ["system/tree"]}, "resources": {"include": ["/%s/cnf/*" % p],
                                                                     "exclude": ["/%s/%s/secret" % (p, r)]},
             "operations": {"include": ["get"]}}

        def B(peers):
            g = {"handlers": {"include": ["system/tree"]}, "resources": {"include": ["/%s/%s/secret" % (p, r)]},
                 "operations": {"include": ["get"]}}
            if peers is not None:
                g["peers"] = {"include": [peers]}
            return g
        for v in (Q, "*"):
            if not attenuated({"grants": [A, B(v)]}, {"grants": st.G["data"].get("grants", [])}, p, p, p):
                raise Skip("precondition: a grant naming %r in `peers` is not inside G (G's peers do not include "
                           "'*'), so a refusal could be the chain's" % v)
        res = {}
        for k, v in (("q", Q), ("absent", None), ("star", "*")):
            R, iR = st.child(st.G, [A, B(v)], check=False)
            res[k] = st.call(st.authored(R, st.G_inc + iR, targets=[r + "/"]))
    finally:
        st.close()

    def listed(x):
        d = x.result.get("data") if S.answered_ok(x) and isinstance(x.result.get("data"), dict) else {}
        ent = d.get("entries")
        return (sorted(ent) if isinstance(ent, dict) else None), d.get("count")
    ent, cnt = listed(res["q"])
    ok = ent is not None and "open" in ent and "secret" not in ent and cnt == len(ent)
    ctl_ok = all("secret" in (listed(res[k])[0] or []) for k in ("absent", "star"))
    return Result("PASS" if ok else "FAIL", "the entry only a grant scoped to another peer covers is omitted, and not "
                  "counted" if ok else "the listing named or counted the entry scoped away",
                  {"entries": ent, "count": cnt, "answer": _s(res["q"])},
                  ctl(True, ctl_ok, {k: listed(res[k])[0] for k in ("absent", "star")}))
