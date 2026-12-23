"""Check-set §3.12, the rule-4 group (check set 0.12, reading ENTITY-CORE-PROTOCOL.md 0.8.5) — what the presented
chain's delegation caveats bind when p mints because a caller asked: `request`, `configure`, `register`, and the
handshake under an entry a caller configured (§6.2 *Mints at a caller's request* rule 4, §5.7 `mint_caveats`, §4.4).

The group's terms: E_req, E_conf, E_reg; L(X, g; v); Ask(X, C; ttl); dcd(T); Named(X); X's handshake token; and the
two preconditions (G carries no `delegation_caveats`; G covers the operation an item's leaf names).
"""

import secrets

from .. import model, session as S
from ..chain import Seat, covers, fresh, issued_token, read_state
from . import Skip, arms_result, ctl, item
from .s312 import _delivered, name_roots, reg, reg_grant, unreg

SEC = "3.12"
NEED_PROBE = ("system/tree", "get", "system/type/primitive/string")
W_ALLOW = 60000      # §3.13's W allowance (ms), as s313 declares it


def _s(r):
    return S.ev_summary(r)


class N:
    """The rule-4 group's terms over one Seat."""

    def __init__(self, ctx, need=()):
        self.ctx = ctx
        self.st = Seat(ctx, need=[NEED_PROBE] + list(need))
        st = self.st
        if "delegation_caveats" in st.G["data"]:
            st.close()
            raise Skip("precondition: G carries delegation_caveats %r, so the group's arithmetic is not the links' "
                       "alone" % (st.G["data"]["delegation_caveats"],))
        p = st.p
        self.E0 = st.C0()
        self.E_req = {"handlers": {"include": ["system/capability"]}, "resources": {"include": []},
                      "operations": {"include": ["request"]}}
        self.E_conf = {"handlers": {"include": ["system/capability"]},
                       "resources": {"include": ["/%s/system/capability/policy/*" % p]},
                       "operations": {"include": ["configure"]}}
        self.E_reg = {"handlers": {"include": ["system/handler"]},
                      "resources": {"include": ["/%s/system/handler/local/*" % p]},
                      "operations": {"include": ["register"]}}
        self.seats = []

    def L(self, X, g, v=None, parent=None, parent_inc=None):
        """L(X, g; v): a child of `parent` (G by default) granted by S, grantee X, grants g, DC(v) where v is given.
        Returns (link, the chain's `included`)."""
        st = self.st
        parent = parent or st.G
        kw = {"delegation_caveats": v} if v is not None else {}
        c, ic = st.child(parent, g, grantee=X.hash, **kw)
        return c, (parent_inc if parent_inc is not None else st.G_inc) + ic

    def ask(self, X, link, ttl=None):
        c, inc = link
        d = {"grants": [self.E0]}
        if ttl is not None:
            d["ttl_ms"] = ttl
        return self.st.call(self.st.authored(c, inc, author=X, uri="system/capability", operation="request",
                                             params=model.entity("system/capability/request", d)))

    def probe(self, X, chain_cap, inc):
        return self.st.call(self.st.probe_env(chain_cap, inc, author=X))

    def configure(self, X, grants, link):
        c, inc = link
        d = {"peer_pattern": X.hash.hex(), "grants": grants}
        return self.st.call(self.st.authored(c, inc, uri="system/capability", operation="configure",
                                             params=model.entity("system/capability/policy-entry", d)))

    def entry(self, X):
        r = self.st.tree_get("system/capability/policy/" + X.hash.hex())
        d = r.result.get("data") if S.answered_ok(r) and r.result.get("type") == "system/capability/policy-entry" \
            else None
        return (d if isinstance(d, dict) else None), r

    def handshake(self, X):
        """X's handshake token, from a session of X's own; (None, why) where the handshake is not established."""
        try:
            h = Seat(self.ctx, ident=X, need_live=False)
        except Skip as e:
            return None, str(e)
        self.seats.append(h)
        return h.G, None

    def need(self, *ops):
        for (handler, op, target) in ops:
            if not covers(self.st.G["data"], self.st.p, self.st.p, handler, op, target):
                raise Skip("precondition: G does not cover %s:%s at %s" % (handler, op, target))

    def close(self):
        for h in self.seats:
            h.close()
        self.st.close()


NEED_CONF = ("system/capability", "configure", "system/capability/policy/x")
NEED_REG = ("system/handler", "register", "system/handler/local/x")


def dcd(tok):
    """dcd(T): max_delegation_depth in T's delegation_caveats, or the string 'absent'."""
    if not isinstance(tok, dict):
        return None
    dc = tok.get("data", {}).get("delegation_caveats")
    if not isinstance(dc, dict) or "max_delegation_depth" not in dc:
        return "absent"
    return dc["max_delegation_depth"]


def _life(tok):
    d = tok.get("data", {}) if isinstance(tok, dict) else {}
    return d.get("created_at"), d.get("expires_at")


def _exp(r, status, c):
    return ("PASS" if S.refused_as(r, status, c) else "FAIL"), _s(r)


def _named_empty(st, X):
    named, o = name_roots(st, X.hash)
    if named is None:
        return "inconclusive", dict(o, note="the naming could not list system/capability/issued/")
    return ("PASS" if not named else "FAIL"), o


# ================================================================ refused: request, configure, register

@item("CORE-MINT-CAVEAT-REQUEST-REFUSED-1", SEC, "capability/caveat_mint_request_under_no_delegation_refused")
def mint_caveat_request_refused(ctx):
    n = N(ctx)
    try:
        X, X0 = fresh(), fresh()
        r = n.ask(X, n.L(X, [n.E_req, n.E0], {"no_delegation": True}))
        nr = _named_empty(n.st, X)
        rc = n.ask(X0, n.L(X0, [n.E_req, n.E0]))
        tc = issued_token(rc)
        named0, _ = name_roots(n.st, X0.hash)
    finally:
        n.close()
    out, o = _exp(r, 403, "capability_denied")
    if S.refused_as(r, 403, "scope_exceeds_authority"):
        o["note"] = "403 scope_exceeds_authority is FAIL: the ask is inside the leaf, and rule 4 is judged first"
    ok = tc is not None and tc["data"].get("grants") == [n.E0] and bool(named0) and tc["content_hash"] in named0
    return arms_result([("n", out, o), ("nr", nr[0], nr[1])],
                       ctl(True, ok, {"control": _s(rc), "named": bool(named0)}),
                       "a request under a no_delegation leaf is 403 capability_denied and mints nothing")


@item("CORE-MINT-CAVEAT-CONFIGURE-REFUSED-1", SEC, "capability/caveat_mint_configure_under_no_delegation_refused")
def mint_caveat_configure_refused(ctx):
    n = N(ctx)
    try:
        n.need(NEED_CONF)
        X, X0 = fresh(), fresh()
        S_ = n.st.S
        r = n.configure(X, [n.E0], n.L(S_, [n.E_conf, n.E0], {"no_delegation": True}))
        e, re_ = n.entry(X)
        rc = n.configure(X0, [n.E0], n.L(S_, [n.E_conf, n.E0]))
        e0, _ = n.entry(X0)
    finally:
        n.close()
    out, o = _exp(r, 403, "capability_denied")
    arms = [("n", out, o), ("nw", "PASS" if e is None else "FAIL", {"read": _s(re_)})]
    ok = S.answered_ok(rc) and isinstance(e0, dict) and e0.get("grants") == [n.E0]
    return arms_result(arms, ctl(True, ok, {"control": _s(rc), "entry_written": e0 is not None}),
                       "a configure under a no_delegation leaf is 403 capability_denied and writes no entry")


@item("CORE-MINT-CAVEAT-REGISTER-REFUSED-1", SEC, "capability/caveat_mint_register_under_no_delegation_refused")
def mint_caveat_register_refused(ctx):
    n = N(ctx)
    st = n.st
    installed = []
    try:
        n.need(NEED_REG)
        Ln, inc_n = n.L(st.S, [n.E_reg, n.E0], {"no_delegation": True})
        L0, inc_0 = n.L(st.S, [n.E_reg, n.E0])
        n1, n2, n3 = (secrets.token_hex(4) for _ in range(3))
        r1 = reg(st, n1, cap=Ln, inc=inc_n, requested_scope=[n.E0])
        if isinstance(r1, S.Response) and r1.status == 200:
            installed.append(n1)
        reads = [read_state(st.tree_get(p))[0] for p in ("local/cnf-%s" % n1, "system/handler/local/cnf-%s" % n1,
                                                          "system/capability/grants/local/cnf-%s" % n1)]
        r2 = reg(st, n2, cap=Ln, inc=inc_n, requested_scope=[])
        if isinstance(r2, S.Response) and r2.status == 200:
            installed.append(n2)
        r3 = reg(st, n3, cap=L0, inc=inc_0, requested_scope=[n.E0])
        if isinstance(r3, S.Response) and r3.status == 200:
            installed.append(n3)
        for n_ in installed:
            unreg(st, n_)
    finally:
        n.close()
    out, o = _exp(r1, 403, "capability_denied")
    o["reads"] = reads
    if "entity" in reads:
        out = "FAIL"
    arms = [("n", out, o), ("e", "PASS" if S.answered_ok(r2) else "FAIL", _s(r2))]
    return arms_result(arms, ctl(True, S.answered_ok(r3), {"control": _s(r3)}),
                       "a register under a no_delegation leaf is refused and writes nothing; an empty scope is not")


# ================================================================ the depth a mint carries

def _child_chain(st, X, tok, tok_inc, depth, E0):
    """`depth` links below a token, each granted and signed by X to X with grants [E0]. Returns (leaf, included)."""
    cap, inc = tok, list(tok_inc)
    for _ in range(depth):
        c, ic = st.child(cap, [E0], granter=X, grantee=X.hash)
        cap, inc = c, inc + ic
    return cap, inc


@item("CORE-MINT-CAVEAT-DEPTH-CARRIED-1", SEC, "capability/caveat_mint_request_carries_the_depth_that_remains")
def mint_caveat_depth_carried(ctx):
    n = N(ctx)
    st = n.st
    try:
        st.antecedent()
        X2, X1, X0 = fresh(), fresh(), fresh()
        st.know(X2, X1, X0)
        toks = {}
        for k, X, v in (("2", X2, {"max_delegation_depth": 2}), ("1", X1, {"max_delegation_depth": 1}),
                        ("0", X0, None)):
            r = n.ask(X, n.L(X, [n.E_req, n.E0], v))
            t, ti = _delivered(r)
            if t is None:
                raise Skip("setup: Ask(X%s, L%s) did not mint: %r" % (k, k, _s(r)))
            toks[k] = (t, ti)
        T2, T1, T0 = toks["2"], toks["1"], toks["0"]
        c2 = n.probe(X2, *_child_chain(st, X2, T2[0], T2[1], 1, n.E0))
        g2 = n.probe(X2, *_child_chain(st, X2, T2[0], T2[1], 2, n.E0))
        c1 = n.probe(X1, *_child_chain(st, X1, T1[0], T1[1], 1, n.E0))
        g0 = n.probe(X0, *_child_chain(st, X0, T0[0], T0[1], 2, n.E0))
    finally:
        n.close()
    d2, d1, d0 = dcd(T2[0]), dcd(T1[0]), dcd(T0[0])
    arms = [("d2", "PASS" if d2 == 1 else "FAIL", {"dcd": d2}),
            ("d1", "PASS" if d1 == 0 else "FAIL", {"dcd": d1}),
            ("c2", "PASS" if st.probe_ok(c2) else "FAIL", _s(c2))]
    for k, r in (("g2", g2), ("c1", c1)):
        out, o = _exp(r, 403, "capability_denied")
        arms.append((k, out, o))
    return arms_result(arms, ctl(True, d0 == "absent" and st.probe_ok(g0), {"dcd": d0, "grandchild": _s(g0)}),
                       "the minted token carries the depth that remains, and its delegates are bounded by it")


def _ancestor(ctx, depth_a, want_a):
    n = N(ctx)
    st = n.st
    try:
        st.antecedent()
        X, Xb, X0 = fresh(), fresh(), fresh()

        def chain(v, Y):
            M, mi = n.L(st.S, [n.E_req, n.E0], v)
            return n.L(Y, [n.E_req, n.E0], parent=M, parent_inc=mi)
        ra = n.ask(X, chain({"max_delegation_depth": depth_a}, X))
        lb = chain({"max_delegation_depth": 1}, Xb)
        pb = n.probe(Xb, *lb)
        rb = n.ask(Xb, lb)
        rc = n.ask(X0, chain(None, X0))
    finally:
        n.close()
    ta, tc = issued_token(ra), issued_token(rc)
    arms = [("a", "PASS" if ta is not None and dcd(ta) == want_a else "FAIL", dict(_s(ra), dcd=dcd(ta))),
            ("b", "PASS" if st.probe_ok(pb) and S.refused_as(rb, 403, "capability_denied") else "FAIL",
             {"probe": _s(pb), "ask": _s(rb)})]
    return arms, ctl(True, tc is not None and dcd(tc) == "absent", dict(_s(rc), dcd=dcd(tc)))


@item("CORE-MINT-CAVEAT-DEPTH-ANCESTOR-1", SEC, "capability/caveat_mint_request_depth_from_an_ancestor")
def mint_caveat_depth_ancestor_1(ctx):
    arms, c = _ancestor(ctx, 2, 0)
    return arms_result(arms, c, "an ancestor's max_delegation_depth bounds the mint by its hops (2 - 2)")


@item("CORE-MINT-CAVEAT-DEPTH-ANCESTOR-2", SEC,
      "capability/caveat_mint_request_depth_from_an_ancestor_above_the_floor")
def mint_caveat_depth_ancestor_2(ctx):
    arms, c = _ancestor(ctx, 3, 1)
    return arms_result(arms, c, "an ancestor's max_delegation_depth bounds the mint by its hops (3 - 2)")


# ================================================================ the ttl clamp

@item("CORE-MINT-CAVEAT-TTL-CLAMP-1", SEC, "capability/caveat_mint_request_lifetime_within_the_ttl")
def mint_caveat_ttl_clamp(ctx):
    n = N(ctx)
    try:
        X, X0 = fresh(), fresh()
        r = n.ask(X, n.L(X, [n.E_req, n.E0], {"max_delegation_ttl": 60000}), ttl=600000)
        rc = n.ask(X0, n.L(X0, [n.E_req, n.E0]), ttl=600000)
    finally:
        n.close()
    t, tc = issued_token(r), issued_token(rc)
    c, e = _life(t)
    dc = (t or {}).get("data", {}).get("delegation_caveats")
    carries_ttl = isinstance(dc, dict) and "max_delegation_ttl" in dc
    ok = t is not None and isinstance(c, int) and e == c + 60000 and not carries_ttl
    cc, ec = _life(tc)
    return arms_result([("t", "PASS" if ok else "FAIL", dict(_s(r), created_at=c, expires_at=e,
                                                             delegation_caveats=dc))],
                       ctl(True, isinstance(cc, int) and isinstance(ec, int) and ec > cc + 60000 or
                           (tc is not None and ec is None), {"control": _s(rc), "created_at": cc, "expires_at": ec}),
                       "the mint is clamped to the leaf's max_delegation_ttl and does not carry it")


@item("CORE-MINT-CAVEAT-TTL-OVERFLOW-1", SEC, "capability/caveat_mint_request_under_a_ttl_past_the_range_admits")
def mint_caveat_ttl_overflow(ctx):
    """§5.6 rule 3 over §6.2 step 4's ttl_in_force term: created_at + (2^64 - 1) is not representable, so the term is
    dropped, never saturated; the mint is what it is under no caveat, and carries none (§5.7 mint_caveats)."""
    n = N(ctx)
    try:
        X, X0, Xc = fresh(), fresh(), fresh()
        r = n.ask(X, n.L(X, [n.E_req, n.E0], {"max_delegation_ttl": 2 ** 64 - 1}), ttl=600000)
        r0 = n.ask(X0, n.L(X0, [n.E_req, n.E0]), ttl=600000)
        rc = n.ask(Xc, n.L(Xc, [n.E_req, n.E0], {"max_delegation_ttl": 60000}), ttl=600000)
    finally:
        n.close()
    t, t0, tc = issued_token(r), issued_token(r0), issued_token(rc)
    (c, e), (c0, e0), (cc, ec) = _life(t), _life(t0), _life(tc)
    life = lambda a, b: (b - a) if isinstance(a, int) and isinstance(b, int) else None
    L, L0, Lc = life(c, e), life(c0, e0), life(cc, ec)
    dc = (t or {}).get("data", {}).get("delegation_caveats", "absent")
    ok = t is not None and t0 is not None and L == L0 and e != 2 ** 64 - 1 and dc == "absent"
    o = dict(_s(r), created_at=c, expires_at=e, lifetime=L, uncaveated_lifetime=L0, delegation_caveats=dc)
    if e == 2 ** 64 - 1:
        o["note"] = "saturated to 2^64 - 1: §5.6 rule 3 drops the term, never saturates it"
    return arms_result([("o", "PASS" if ok else "FAIL", o)],
                       ctl(True, tc is not None and Lc == 60000 and L0 is not None and L0 > 60000,
                           {"caveat_60000": _s(rc), "lifetime": Lc, "uncaveated_lifetime": L0}),
                       "a max_delegation_ttl whose sum overflows contributes no ceiling, and is not carried")


@item("CORE-MINT-CAVEAT-TTL-EXPIRED-1", SEC, "capability/caveat_mint_request_left_with_no_lifetime_is_capability_expired")
def mint_caveat_ttl_expired(ctx):
    n = N(ctx)
    try:
        X, X6 = fresh(), fresh()
        r = n.ask(X, n.L(X, [n.E_req, n.E0], {"max_delegation_ttl": 0}))
        zr = _named_empty(n.st, X)
        rc = n.ask(X6, n.L(X6, [n.E_req, n.E0], {"max_delegation_ttl": 60000}))
    finally:
        n.close()
    out, o = _exp(r, 403, "capability_expired")
    if S.refused_as(r, 403, "capability_denied"):
        o["note"] = "403 capability_denied is FAIL: no caveat of the chain denies a child"
    tc = issued_token(rc)
    cc, ec = _life(tc)
    return arms_result([("z", out, o), ("zr", zr[0], zr[1])],
                       ctl(True, tc is not None and isinstance(cc, int) and isinstance(ec, int) and ec <= cc + 60000,
                           {"control": _s(rc), "created_at": cc, "expires_at": ec}),
                       "a mint the ttl clamp leaves with no lifetime is 403 capability_expired")


# ================================================================ the handshake under a configured entry

@item("CORE-MINT-CAVEAT-HANDSHAKE-DEPTH-1", SEC, "capability/caveat_mint_handshake_under_a_configured_entry_carries_its_depth")
def mint_caveat_handshake_depth(ctx):
    n = N(ctx)
    try:
        n.need(NEED_CONF)
        X, X0 = fresh(), fresh()
        for Y, v in ((X, {"max_delegation_depth": 2}), (X0, None)):
            r = n.configure(Y, [n.E0], n.L(n.st.S, [n.E_conf, n.E0], v))
            if not S.answered_ok(r):
                raise Skip("setup: configure for a fresh identity was not 200: %r" % (_s(r),))
        e, _ = n.entry(X)
        hx, why = n.handshake(X)
        h0, why0 = n.handshake(X0)
    finally:
        n.close()
    if hx is None or h0 is None:
        raise Skip("setup: a handshake under the configured entry was not established: %s" % (why or why0))
    arms = [("h", "PASS" if dcd(hx) == 1 else "FAIL", {"dcd": dcd(hx)}),
            ("e", "PASS" if isinstance(e, dict) and "delegation_caveats" not in e else "FAIL",
             {"entry_members": sorted(e) if isinstance(e, dict) else None})]
    return arms_result(arms, ctl(True, dcd(h0) == "absent", {"dcd": dcd(h0)}),
                       "the handshake token carries the depth the configuring chain leaves")


@item("CORE-MINT-CAVEAT-HANDSHAKE-DENIED-1", SEC, "capability/caveat_mint_handshake_under_a_denying_chain_carries_depth_zero")
def mint_caveat_handshake_denied(ctx):
    n = N(ctx)
    try:
        n.need(NEED_CONF)
        X, X0 = fresh(), fresh()
        rw = n.configure(X, [], n.L(n.st.S, [n.E_conf, n.E0], {"no_delegation": True}))
        e, _ = n.entry(X)
        hx, why = n.handshake(X)
        h0, why0 = n.handshake(X0)
    finally:
        n.close()
    if h0 is None:
        raise Skip("setup: a fresh identity's handshake was not established: %s" % why0)
    arms = [("w", "PASS" if S.answered_ok(rw) and isinstance(e, dict) and e.get("grants") == [] else "FAIL",
             {"configure": _s(rw), "entry_grants": (e or {}).get("grants")}),
            ("h", "PASS" if hx is not None else "FAIL", {"why": why}),
            ("z", "PASS" if hx is not None and dcd(hx) == 0 else "FAIL", {"dcd": dcd(hx)})]
    return arms_result(arms, ctl(True, dcd(h0) == "absent", {"dcd": dcd(h0)}),
                       "an empty entry under a denying chain is written, and its handshake carries depth 0")


@item("CORE-MINT-CAVEAT-HELD-ONLY-1", SEC, "capability/caveat_mint_ttl_clamp_binds_what_is_held_never_the_entry")
def mint_caveat_held_only(ctx):
    n = N(ctx)
    st = n.st
    installed = []
    try:
        n.need(NEED_CONF, NEED_REG)
        g = [n.E_reg, n.E_conf, n.E0]
        res = {}
        for k, X, v in (("t", fresh(), {"max_delegation_ttl": 60000}), ("0", fresh(), None)):
            link = n.L(st.S, g, v)
            nm = secrets.token_hex(4)
            rr = reg(st, nm, cap=link[0], inc=link[1], requested_scope=[n.E0])
            if isinstance(rr, S.Response) and rr.status == 200:
                installed.append(nm)
            sent = st.t0()
            rc = n.configure(X, [n.E0], link)
            e, _ = n.entry(X)
            h, why = n.handshake(X)
            res[k] = (rr, sent, rc, e, h, why)
        for nm in installed:
            unreg(st, nm)
    finally:
        n.close()

    def grant_life(rr):
        gr, note = reg_grant(rr)
        return (gr.get("created_at"), gr.get("expires_at")) if gr else (None, None), note

    rr, sent, rc, e, h, why = res["t"]
    (gc, ge), note = grant_life(rr)
    arms = [("r", "PASS" if S.answered_ok(rr) and isinstance(gc, int) and isinstance(ge, int) and ge <= gc + 60000
             else "FAIL", dict(_s(rr), created_at=gc, expires_at=ge, note=note))]
    ee = (e or {}).get("expires_at")
    e_ok = S.answered_ok(rc) and isinstance(e, dict) and (ee is None or (isinstance(ee, int) and isinstance(sent, int)
                                                                       and ee > sent + 60000 + W_ALLOW))
    arms.append(("e", "PASS" if e_ok else "FAIL", {"configure": _s(rc), "entry_expires_at": ee, "sent": sent}))
    hc, he = _life(h)
    arms.append(("h", "PASS" if h is not None and isinstance(hc, int) and isinstance(he, int) and he <= hc + 60000
                 else "FAIL", {"created_at": hc, "expires_at": he, "why": why}))
    rr0, _, _, _, h0, _ = res["0"]
    (gc0, ge0), _ = grant_life(rr0)
    hc0, he0 = _life(h0)

    def unclamped(c, e_):
        return e_ is None or (isinstance(c, int) and isinstance(e_, int) and e_ > c + 60000)
    ok = S.answered_ok(rr0) and unclamped(gc0, ge0) and h0 is not None and unclamped(hc0, he0)
    return arms_result(arms, ctl(True, ok, {"grant": [gc0, ge0], "handshake": [hc0, he0]}),
                       "max_delegation_ttl clamps a handler's grant and a handshake token, not the entry")
