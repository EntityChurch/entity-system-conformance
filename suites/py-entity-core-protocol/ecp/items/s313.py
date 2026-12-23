"""Check-set §3.13 (0.10, reading ENTITY-CORE-PROTOCOL.md 0.8.4.14) — the capability handler: `request`, `delegate`,
`configure`, `revoke`.

The §3.13 terms: E_cap, E_get, E_put; fresh identities B1.. and Z1.. (never authenticated); hex(X), b58(X); Cb(X);
Pol(X, e) and Unpol(X); Ask(X, a, ttl); Read(path); the issued token; the fallback antecedent; the entry-expiry
precondition; and the window W. Every configure here is sent with `resource` absent: §6.2 authorizes it on the
path it writes whatever `EXECUTE.resource` carries.
"""

import hashlib
import secrets

from .. import model, session as S
from ..chain import MIN, Seat, attenuated, code, fresh, issued_token, read_state
from .s312 import marker, revoke

ZERO_HASH = b"\x00" * 33          # §3.7: 0x00 followed by 32 bytes of 0x00
from . import Result, Skip, arms_result, ctl, item

SEC = "3.13"
NEED_PROBE = ("system/tree", "get", "system/type/primitive/string")
W_ALLOW = 60000      # the window W's allowance (ms) for the suite's estimate of p's clock; declared in README


def _s(r):
    return S.ev_summary(r)


def _exp(r, status, c):
    return ("PASS" if S.refused_as(r, status, c) else "FAIL"), _s(r)


class Cap:
    """The §3.13 terms over one Seat."""

    def __init__(self, ctx, need=()):
        self.st = Seat(ctx, need=[NEED_PROBE] + list(need))
        st = self.st
        self.p = st.p
        self.E_cap = {"handlers": {"include": ["system/capability"]}, "resources": {"include": []},
                      "operations": {"include": ["request"]}}
        self.E_get = st.C0()
        self.E_put = dict(self.E_get, operations={"include": ["get", "put"]})

    def hexof(self, X):
        return X.hash.hex()

    def Cb(self, X, **kw):
        st = self.st
        c, ic = st.child(st.G, [self.E_cap, self.E_put], grantee=X.hash, **kw)
        return c, st.G_inc + ic

    def request(self, grants="absent", ttl=None, cap=None, inc=None, author=None, extra_data=None):
        st = self.st
        d = {}
        if grants != "absent":
            d["grants"] = grants
        if ttl is not None:
            d["ttl_ms"] = ttl
        if extra_data:
            d.update(extra_data)
        return st.call(st.authored(cap or st.G, inc if inc is not None else st.G_inc, author=author,
                                   uri="system/capability", operation="request",
                                   params=model.entity("system/capability/request", d)))

    def ask(self, X, a, ttl=None, cb=None):
        c, inc = cb or self.Cb(X)
        return self.request(a, ttl=ttl, cap=c, inc=inc, author=X)

    def configure(self, pattern, e=None, cap=None, inc=None, drop_grants=False):
        st = self.st
        d = {"peer_pattern": pattern}
        d.update(e if e is not None else {"grants": []})
        if drop_grants:
            d.pop("grants", None)
        return st.call(st.authored(cap or st.G, inc if inc is not None else st.G_inc, uri="system/capability",
                                   operation="configure", params=model.entity("system/capability/policy-entry", d)))

    def pol(self, X, e):
        r = self.configure(self.hexof(X), e)
        if not S.answered_ok(r):
            raise Skip("setup: Pol(%s…, %r) was not answered 200: %r" % (self.hexof(X)[:10], e, _s(r)))
        return r

    def read_entry(self, pattern):
        r = self.st.tree_get("system/capability/policy/" + pattern)
        d = r.result.get("data") if S.answered_ok(r) and r.result.get("type") == "system/capability/policy-entry" \
            else None
        return (d if isinstance(d, dict) else None), r

    def fallback(self):
        B0 = fresh()
        r = self.ask(B0, [self.E_get])
        if not grants_are(r, [self.E_get]):
            raise Skip("the fallback does not admit E_get: %r" % (_s(r),))
        return r

    def close(self):
        self.st.close()


def grants_are(r, want):
    tok = issued_token(r)
    return tok is not None and tok["data"].get("grants") == want


def tok_of(r):
    return issued_token(r)


def _b58(X):
    return X.peer_id


# ================================================================ request: what it answers

def _result_shape(r):
    """(ok, observed) for CORE-CAP-REQUEST-RESULT-1's expectation."""
    res = r.result if isinstance(r, S.Response) else {}
    th = res.get("data", {}).get("token") if isinstance(res.get("data"), dict) else None
    ent = r.included.get(th) if isinstance(r, S.Response) and isinstance(th, bytes) else None
    ok = isinstance(r, S.Response) and r.status == 200 and r.signed and r.names_sent and \
        res.get("type") == "system/capability/grant" and isinstance(th, bytes) and isinstance(ent, dict) and \
        ent.get("type") == "system/capability/token" and ent.get("content_hash") == th
    return ok, {"result_type": res.get("type"), "token_is_bytes": isinstance(th, bytes),
                "included_has_token": isinstance(ent, dict)}


def _refused_no_token(r):
    if not isinstance(r, S.Response) or r.status != 400:
        return False
    if r.result.get("type") == "system/capability/grant":
        return False
    return not any(isinstance(e, dict) and e.get("type") == "system/capability/token" for e in r.included.values())


@item("CORE-CAP-REQUEST-RESULT-1", SEC, "")
def cap_request_result(ctx):
    c = Cap(ctx)
    try:
        c.st.antecedent()
        r = c.request([c.E_get])
        rc = c.request()
    finally:
        c.close()
    ok, o = _result_shape(r)
    return arms_result([("result", "PASS" if ok else "FAIL", dict(_s(r), **o))],
                       ctl(True, _refused_no_token(rc), {"grants_absent": _s(rc)}),
                       "a system/capability/grant naming the issued token, carried in included")


@item("CORE-CAP-REQUEST-INCLUDED-1", SEC, "")
def cap_request_included(ctx):
    c = Cap(ctx)
    try:
        c.st.antecedent()
        r = c.request([c.E_get])
        rc = c.request()
    finally:
        c.close()
    tok = tok_of(r)
    arms = []
    if tok is None:
        return Result("FAIL", "request did not issue a token: %r" % (_s(r),), {"request": _s(r)},
                      ctl(True, _refused_no_token(rc), {"grants_absent": _s(rc)}))
    g = tok["data"].get("granter")
    has_s = any(isinstance(e, dict) and e.get("type") == "system/signature" and isinstance(e.get("data"), dict)
                and e["data"].get("target") == tok["content_hash"] and e["data"].get("signer") == g
                for e in r.included.values())
    has_i = any(isinstance(e, dict) and e.get("type") == "system/peer" and e.get("content_hash") == g
                for e in r.included.values())
    arms = [("s_signature", "PASS" if has_s else "FAIL", {"found": has_s}),
            ("i_identity", "PASS" if has_i else "FAIL", {"found": has_i})]
    return arms_result(arms, ctl(True, _refused_no_token(rc), {"grants_absent": _s(rc)}),
                       "the result carries the token's signature and its granter's identity")


def _signed_checks(tok, included, p_entity):
    """CORE-CAP-REQUEST-SIGNED-1's three assertions over a token and what is carried beside it."""
    no_parent = tok["data"].get("parent") is None
    granter_p = tok["data"].get("granter") == p_entity["content_hash"]
    verifies = model.signature_verifies(tok["content_hash"], p_entity["content_hash"], p_entity, included)
    return {"no_parent": no_parent, "granter_is_p": granter_p, "p_signature_verifies": verifies}


@item("CORE-CAP-REQUEST-SIGNED-1", SEC, "")
def cap_request_signed(ctx):
    c = Cap(ctx)
    try:
        c.st.antecedent()
        r = c.request([c.E_get])
        tok = tok_of(r)
        if tok is None:
            raise Skip("setup: request did not issue a token: %r" % (_s(r),))
        child, ich = c.st.child(tok, [c.E_get], check=False)
    finally:
        c.close()
    checks = _signed_checks(tok, r.included, c.st.p_entity)
    inc_child = {e["content_hash"]: e for e in ich}
    mine = _signed_checks(child, inc_child, c.st.p_entity)
    out = "PASS" if all(checks.values()) else "FAIL"
    # the item's control: the same assertions applied to the suite's own child(token) MUST each fail (nothing sent)
    return Result(out, "the issued token is a root granted and signed by p" if out == "PASS" else
                  "not a root granted and signed by p: %r" % checks, checks,
                  ctl(True, not any(mine.values()), {"own_child_assertions": mine}))


def _narrower(tok_grants, ask, p):
    """Whether the token's grants are a strict subset of the ask (the suite's §5.6 reading; used only to choose
    between FAIL and the item's inconclusive)."""
    if not isinstance(tok_grants, list):
        return False
    return attenuated({"grants": tok_grants}, {"grants": ask}, p, p, p) and tok_grants != ask


@item("CORE-CAP-REQUEST-GRANTS-EXACT-1", SEC, "")
def cap_request_grants_exact(ctx):
    c = Cap(ctx)
    try:
        c.st.antecedent()
        asks = {"n": [c.E_get], "w": [c.E_put], "2": [c.E_get, c.E_cap]}
        res = {k: c.request(a) for k, a in asks.items()}
    finally:
        c.close()
    arms = []
    got = {}
    for k, a in asks.items():
        tok = tok_of(res[k])
        g = tok["data"].get("grants") if tok else None
        got[k] = g
        o = dict(_s(res[k]), grants=g)
        if tok is None:
            out = "FAIL"
        elif g == a:
            out = "PASS"
        elif _narrower(g, a, c.p):
            out, o["note"] = "inconclusive", "narrower than the ask: held inconclusive (CSF-102)"
        else:
            out = "FAIL"
        arms.append((k, out, o))
    differed = got["n"] is not None and got["w"] is not None and got["n"] != got["w"]
    return arms_result(arms, ctl(True, differed, {"n_vs_w_grants_differ": differed}),
                       "the issued token grants exactly what was asked")


@item("CORE-CAP-REQUEST-NONCE-1", SEC, "")
def cap_request_nonce(ctx):
    c = Cap(ctx)
    try:
        c.st.antecedent()
        ra = c.request([c.E_get])
        rb = c.request([c.E_get])
        rs = c.request([c.E_get], extra_data={"nonce": bytes(16)})
    finally:
        c.close()
    ta, tb, ts = tok_of(ra), tok_of(rb), tok_of(rs)

    def n16(t):
        n = t["data"].get("nonce") if t else None
        return isinstance(n, bytes) and len(n) == 16
    arms = []
    for k, t, r in (("a", ta, ra), ("b", tb, rb), ("s", ts, rs)):
        arms.append((k, "PASS" if t is not None and n16(t) else "FAIL", dict(_s(r), nonce_16_bytes=n16(t))))
    fresh_ab = ta is not None and tb is not None and ta["data"].get("nonce") != tb["data"].get("nonce") and \
        ta["content_hash"] != tb["content_hash"]
    arms.append(("a_vs_b_fresh", "PASS" if fresh_ab else "FAIL", {"nonces_and_hashes_differ": fresh_ab}))
    not_ours = ts is not None and ts["data"].get("nonce") != bytes(16)
    arms.append(("s_minter_chose", "PASS" if not_ours else "FAIL", {"nonce_is_not_the_request_s": not_ours}))
    return arms_result(arms, ctl(True, fresh_ab and not_ours, {"note": "(a) against (b), and (s) against (a)"}),
                       "every request mint carries a fresh 16-byte nonce the peer chose")


# ================================================================ request: the issuance record

@item("CORE-CAP-REQUEST-RECORD-1", SEC, "")
def cap_request_record(ctx):
    c = Cap(ctx, need=[("system/tree", "get", "system/capability/issued/x")])
    st = c.st
    try:
        st.antecedent()
        T, it = st.T([c.E_get])
        rec = st.tree_get(st.record_path(T["content_hash"]))
        ch, ich = st.child(T, [c.E_get])
        rc = st.tree_get(st.record_path(ch["content_hash"]))
        pr = st.call(st.probe_env(T, it)) if read_state(rec) != ("entity", T["content_hash"]) else None
    finally:
        c.close()
    stt = read_state(rec)
    o = {"record_read": _s(rec)}
    if stt == ("entity", T["content_hash"]):
        out = "PASS"
    elif pr is not None and S.refused_as(pr, 403, "capability_denied"):
        out, o["note"] = "inconclusive", "no record, and PROBE under T 403 capability_denied: the §5.1 MAY drop"
    else:
        out = "FAIL"
        o["probe_under_T"] = _s(pr) if pr is not None else None
    arms = [("record", out, o)]
    cst = read_state(rc)
    arms.append(("c_child", "PASS" if cst[0] == "none" else ("FAIL" if cst[0] == "entity" else "inconclusive"),
                 {"child_record_read": _s(rc)}))
    return arms_result(arms, ctl(True, stt[0] != cst[0], {"root": stt[0], "child": cst[0]}),
                       "request binds its token's issuance record, and none for a child")


# ================================================================ request: the ceilings

@item("CORE-CAP-REQUEST-POLICY-CEILING-1", SEC, "")
def cap_request_policy_ceiling(ctx):
    c = Cap(ctx)
    try:
        B1 = fresh()
        c.pol(B1, {"grants": [c.E_get]})
        r = c.ask(B1, [c.E_put])
        rc = c.ask(B1, [c.E_get])
    finally:
        c.close()
    out, o = _exp(r, 403, "scope_exceeds_authority")
    if S.refused_as(r, 403, "capability_denied"):
        o["note"] = "403 capability_denied is FAIL: Cb(B1) covers the dispatch"
    return arms_result([("ceiling", out, o)], ctl(True, grants_are(rc, [c.E_get]), {"ask_E_get": _s(rc)}),
                       "outside the policy entry: 403 scope_exceeds_authority")


def _lifetime(r):
    t = tok_of(r)
    if t is None:
        return None, None, None
    return t["data"].get("created_at"), t["data"].get("expires_at"), t


@item("CORE-CAP-REQUEST-CLAMP-1", SEC, "")
def cap_request_clamp(ctx):
    c = Cap(ctx)
    try:
        B2 = fresh()
        c.pol(B2, {"grants": [c.E_get]})
        cb = c.Cb(B2)
        E = cb[0]["data"].get("expires_at")
        entry, _ = c.read_entry(c.hexof(B2))
        ee = (entry or {}).get("expires_at")
        if isinstance(ee, int) and isinstance(E, int) and ee < E:
            raise Skip("the entry-expiry precondition: the entry's expires_at is earlier than E (CSF-103)")
        ro = c.ask(B2, [c.E_get], ttl=2592000000, cb=cb)
        rs = c.ask(B2, [c.E_get], ttl=60000, cb=cb)
    finally:
        c.close()
    ca, ea, _ = _lifetime(ro)
    out = "PASS" if S.answered_ok(ro) and ea == E else "FAIL"
    cs, es, _ = _lifetime(rs)
    return arms_result([("o", out, dict(_s(ro), expires_at=ea, E=E))],
                       ctl(True, isinstance(cs, int) and es == cs + 60000, {"s": _s(rs), "created_at": cs, "expires_at": es}),
                       "an over-long ttl_ms is clamped to the presented capability's expires_at")


@item("CORE-CAP-REQUEST-POLICY-TTL-1", SEC, "")
def cap_request_policy_ttl(ctx):
    c = Cap(ctx)
    try:
        B3 = fresh()
        c.pol(B3, {"grants": [c.E_get], "ttl_ms": 600000})
        entry, _ = c.read_entry(c.hexof(B3))
        cb = c.Cb(B3)
        rl = c.ask(B3, [c.E_get], ttl=7200000, cb=cb)
        ra = c.ask(B3, [c.E_get], cb=cb)
        rs = c.ask(B3, [c.E_get], ttl=60000, cb=cb)
    finally:
        c.close()
    ee = (entry or {}).get("expires_at")
    arms = []
    for k, r in (("l", rl), ("a", ra)):
        ca, ea, _ = _lifetime(r)
        o = dict(_s(r), created_at=ca, expires_at=ea)
        if isinstance(ee, int) and isinstance(ca, int) and ee < ca + 600000:
            arms.append((k, "SKIP", dict(o, precondition="the entry-expiry precondition (CSF-103)")))
            continue
        arms.append((k, "PASS" if isinstance(ca, int) and ea == ca + 600000 else "FAIL", o))
    cs, es, _ = _lifetime(rs)
    return arms_result(arms, ctl(True, isinstance(cs, int) and es == cs + 60000, {"s": _s(rs), "created_at": cs,
                                                                                "expires_at": es}),
                       "the entry's ttl_ms is a ceiling, exactly")


@item("CORE-CAP-REQUEST-TTL-OVERFLOW-1", SEC, "")
def cap_request_ttl_overflow(ctx):
    c = Cap(ctx)
    try:
        if "expires_at" in c.st.G["data"] and c.st.G["data"]["expires_at"] is not None:
            raise Skip("G expires, so no term can be the only one")
        B4 = fresh()
        cb4 = c.Cb(B4, omit=("expires_at",))
        c.pol(B4, {"grants": [c.E_get]})
        entry, _ = c.read_entry(c.hexof(B4))
        if entry is None or entry.get("expires_at") is not None:
            raise Skip("the entry's read-back carries expires_at, or is not readable (CSF-103)")
        r = c.ask(B4, [c.E_get], ttl=2 ** 64 - 1, cb=cb4)
        rc = c.ask(B4, [c.E_get], ttl=60000, cb=cb4)
    finally:
        c.close()
    ca, ea, t = _lifetime(r)
    o = dict(_s(r), expires_at=ea)
    out = "PASS" if t is not None and ea is None else "FAIL"
    if ea == 2 ** 64 - 1:
        o["note"] = "saturated: FAIL"
    cs, es, _ = _lifetime(rc)
    return arms_result([("overflow", out, o)], ctl(True, isinstance(cs, int) and es == cs + 60000,
                                                   {"ttl_60000": _s(rc), "created_at": cs, "expires_at": es}),
                       "an overflowing ttl_ms contributes no ceiling")


@item("CORE-CAP-REQUEST-TTL-ZERO-1", SEC, "")
def cap_request_ttl_zero(ctx):
    c = Cap(ctx)
    try:
        c.st.antecedent()
        r = c.request([c.E_get], ttl=0)
        rc = c.request([c.E_get], ttl=60000)
    finally:
        c.close()
    ca, ea, t = _lifetime(r)
    o = dict(_s(r), created_at=ca, expires_at=ea)
    # 0.8.4.14 §6.2 step 4: an expires_at not later than created_at refuses the mint, 403 capability_expired (CSF-85,
    # decided). The refusal carries no token; a 200 is FAIL whatever its expires_at.
    no_token = isinstance(r, S.Response) and not any(
        isinstance(e, dict) and e.get("type") == "system/capability/token" for e in r.included.values())
    out = "PASS" if S.refused_as(r, 403, "capability_expired") and no_token else "FAIL"
    if t is not None:
        o["note"] = "a token was minted for ttl_ms: 0"
    cs, es, _ = _lifetime(rc)
    return arms_result([("zero", out, o)], ctl(True, isinstance(cs, int) and es == cs + 60000,
                                               {"ttl_60000": _s(rc), "created_at": cs, "expires_at": es}),
                       "ttl_ms: 0 is an empty mint, refused 403 capability_expired")


# ================================================================ form refusals

def _form_out(r):
    if isinstance(r, S.Response) and r.status == 400 and r.signed and r.names_sent:
        if r.code == "invalid_request":
            return "PASS", None
        if r.code == "invalid_params":
            return "inconclusive", "400 invalid_params is held inconclusive (CSF-104)"
    return "FAIL", None


@item("CORE-CAP-MINT-GRANTS-FORM-1", SEC, "")
def cap_mint_grants_form(ctx):
    c = Cap(ctx)
    st = c.st
    try:
        st.antecedent()
        e = c.E_get
        no_ops = {k: v for k, v in e.items() if k != "operations"}
        str_h = dict(e, handlers={"include": "system/tree"})
        forms = {"1": "absent", "2": {"e": e}, "3": [no_ops], "4": [str_h]}
        res = {}
        for k, g in forms.items():
            res["r" + k] = c.request(g)
        Cx, icx = st.child(st.G, [c.E_cap])
        res["r5"] = c.request([no_ops], cap=Cx, inc=st.G_inc + icx)
        reads = {}
        for k, g in forms.items():
            Z = fresh()
            if g == "absent":
                res["c" + k] = c.configure(Z.hash.hex(), {}, drop_grants=True)
            else:
                res["c" + k] = c.configure(Z.hash.hex(), {"grants": g})
            reads["c" + k] = c.read_entry(Z.hash.hex())[0]
        rr = c.request([e])
        Zc = fresh()
        rcc = c.configure(Zc.hash.hex(), {"grants": [e]})
        rce = c.read_entry(Zc.hash.hex())[0]
    finally:
        c.close()
    arms = []
    for k in ("r1", "r2", "r3", "r4", "r5", "c1", "c2", "c3", "c4"):
        out, note = _form_out(res[k])
        o = _s(res[k])
        if note:
            o["note"] = note
        if k in reads:
            o["entry_written"] = reads[k] is not None
            if reads[k] is not None:
                out = "FAIL"
        arms.append((k, out, o))
    ok = grants_are(rr, [e]) and S.answered_ok(rcc) and rce is not None
    return arms_result(arms, ctl(True, ok, {"r": _s(rr), "c": _s(rcc), "c_written": rce is not None}),
                       "a malformed grants: 400 invalid_request, before the subset bound, nothing written")


@item("CORE-CAP-REQUEST-NEVER-MATCH-1", SEC, "")
def cap_request_never_match(ctx):
    c = Cap(ctx)
    st = c.st
    try:
        st.antecedent()
        e = c.E_get
        un = "*/cnf/x"
        asks = {"ri": dict(e, resources={"include": [un]}),
                "re": dict(e, resources=dict(e["resources"], exclude=[un])),
                "hi": dict(e, handlers={"include": [un]})}
        res = {k: c.request([g]) for k, g in asks.items()}
        w = dict(e, resources=dict(e["resources"], exclude=["/*/cnf/x"]))
        rw = c.request([w])
    finally:
        c.close()
    arms = [(k,) + _exp(res[k], 400, "invalid_path") for k in asks]
    ok = grants_are(rw, [w])
    return arms_result(arms, ctl(True, ok, {"w": _s(rw), "w_grants_as_asked": ok}),
                       "a request whose handlers or resources pattern cannot match: 400 invalid_path")


@item("CORE-CAP-DELEGATE-REMOTE-1", SEC, "")
def cap_delegate_remote(ctx):
    c = Cap(ctx)
    st = c.st
    try:
        st.antecedent()
        gd = dict(c.E_cap, operations={"include": ["request", "delegate"]})
        Cd, icd = st.child(st.G, [gd])

        def deleg(cap, inc):
            params = model.entity("system/capability/delegate-request",
                                  {"parent": cap["content_hash"], "grants": cap["data"]["grants"]})
            return st.call(st.authored(cap, st.G_inc + inc, uri="system/capability", operation="delegate",
                                       params=params))
        r = deleg(Cd, icd)
        rr = c.request([c.E_cap], cap=Cd, inc=st.G_inc + icd)
        Cn, icn = st.child(st.G, [c.E_cap])
        rd = deleg(Cn, icn)
    finally:
        c.close()
    out, o = _exp(r, 501, "unsupported_operation")
    ok = grants_are(rr, [c.E_cap]) and S.refused_as(rd, 403, "capability_denied")
    return arms_result([("remote", out, o)], ctl(True, ok, {"r_request_under_Cd": _s(rr), "d_without_delegate": _s(rd)}),
                       "a remote caller's delegate: 501 unsupported_operation")


@item("CORE-CAP-DELEGATE-ZERO-PARENT-1", SEC, "")
def cap_delegate_zero_parent(ctx):
    c = Cap(ctx)
    st = c.st
    try:
        st.antecedent()
        gd = dict(c.E_cap, operations={"include": ["request", "delegate"]})
        Cd, icd = st.child(st.G, [gd])
        params = model.entity("system/capability/delegate-request", {"parent": ZERO_HASH, "grants": Cd["data"]["grants"]})
        r = st.call(st.authored(Cd, st.G_inc + icd, uri="system/capability", operation="delegate", params=params))
        # (g): grants absent — the gate precedes every judgement of params.data (CSF-101, decided)
        params_g = model.entity("system/capability/delegate-request", {"parent": Cd["content_hash"]})
        rg = st.call(st.authored(Cd, st.G_inc + icd, uri="system/capability", operation="delegate", params=params_g))
        rr = c.request([c.E_cap], cap=Cd, inc=st.G_inc + icd)
        Cr, icr = st.child(st.G, [c.E_cap])
        rc = st.call(st.authored(Cr, st.G_inc + icr, uri="system/capability", operation="delegate", params=params))
    finally:
        c.close()
    arms = []
    for k, x in (("z", r), ("g", rg)):
        o = {"answer": _s(x), "code_recorded": code(x)}
        if isinstance(x, S.Response) and 400 <= x.status < 500:
            o["note"] = "a 4xx: the params were judged ahead of the same-peer gate (§5.2's order; CSF-101, decided)"
        arms.append((k, "PASS" if S.refused_as(x, 501, "unsupported_operation") else "FAIL", o))
    ok = grants_are(rr, [c.E_cap]) and S.refused_as(rc, 403, "capability_denied")
    return arms_result(arms, ctl(True, ok, {"c_delegate_under_Cr": _s(rc), "r_request_under_Cd": _s(rr)}),
                       "a remote caller's defective delegate: the same-peer gate, 501 unsupported_operation")


# ================================================================ configure: classification, and what it writes

@item("CORE-CAP-CONFIGURE-PATTERN-INVALID-1", SEC, "")
def cap_configure_pattern_invalid(ctx):
    c = Cap(ctx)
    st = c.st
    try:
        st.antecedent()
        Z = fresh()
        hx = c.hexof(Z)
        vals = {"a": "00abc*", "b": _b58(Z)[:12] + "*", "c": "*", "d": hx + "/x", "e": "",
                "f": "00" + secrets.token_hex(31), "g": "01" + secrets.token_hex(32), "h": hx.upper()}
        res, reads = {}, {}
        for k, v in vals.items():
            res[k] = c.configure(v)
            if k in ("f", "g", "h"):
                reads[k] = c.read_entry(v)[0]
        Zn, Zm = fresh(), fresh()
        Cn, icn = st.child(st.G, [{"handlers": {"include": ["system/capability"]},
                                   "resources": {"include": ["/%s/system/capability/policy/%s" % (c.p, c.hexof(Zn))]},
                                   "operations": {"include": ["configure"]}}])
        res["o"] = c.configure("00abc*", cap=Cn, inc=st.G_inc + icn)
        Zy1, Zy2 = fresh(), fresh()
        y1 = c.configure(c.hexof(Zy1))
        y1r = c.read_entry(c.hexof(Zy1))[0]
        y2 = c.configure(_b58(Zy2))
        y2r = c.read_entry(_b58(Zy2))[0]
        on = c.configure(c.hexof(Zn), cap=Cn, inc=st.G_inc + icn)
        om = c.configure(c.hexof(Zm), cap=Cn, inc=st.G_inc + icn)
    finally:
        c.close()
    arms = []
    for k in ("a", "b", "c", "d", "e", "f", "g", "h", "o"):
        out, o = _exp(res[k], 400, "invalid_request")
        if k == "o" and S.refused_as(res[k], 403, "capability_denied"):
            o["note"] = "403 capability_denied is FAIL: classification precedes the path's authority"
        if k in reads:
            o["entry_written"] = reads[k] is not None
            if reads[k] is not None:
                out = "FAIL"
        arms.append((k, out, o))
    arms += [("y1", "PASS" if S.answered_ok(y1) and y1r is not None else "FAIL", dict(_s(y1), entry_written=y1r is not None)),
             ("y2", "PASS" if S.answered_ok(y2) and y2r is not None else "FAIL", dict(_s(y2), entry_written=y2r is not None))]
    ok = S.answered_ok(on) and S.refused_as(om, 403, "capability_denied")
    return arms_result(arms, ctl(True, ok, {"o_hex_Zn_under_Cn": _s(on), "o_hex_Zm_under_Cn": _s(om)}),
                       "a peer_pattern in none of the three forms: 400 invalid_request")


@item("CORE-CAP-CONFIGURE-PATTERN-KEYTYPE-1", SEC, "")
def cap_configure_pattern_keytype(ctx):
    c = Cap(ctx)
    st = c.st
    try:
        st.antecedent()
        res, reads = {}, {}
        Za, Zb = fresh(), fresh()
        vals = {"a": model.b58encode(b"\x01\x01" + hashlib.sha256(Za.public).digest()),
                "b": model.b58encode(b"\x01\x00" + Zb.public + b"\x00"),
                "c": model.b58encode(b"\x04\x00" + secrets.token_bytes(32))}
        for k, v in vals.items():
            res[k] = c.configure(v)
            reads[k] = c.read_entry(v)[0]
        Zy = fresh()
        y1 = c.configure(_b58(Zy))
        y1r = c.read_entry(_b58(Zy))[0]
        v2 = model.b58encode(b"\x03\x01" + secrets.token_bytes(32))
        y2 = c.configure(v2)
        y2r = c.read_entry(v2)[0]
    finally:
        c.close()
    arms = []
    for k in ("a", "b", "c"):
        out, o = _exp(res[k], 400, "unsupported_key_type")
        if S.refused_as(res[k], 400, "invalid_request"):
            o["note"] = "400 invalid_request is FAIL"
        o["entry_written"] = reads[k] is not None
        if reads[k] is not None:
            out = "FAIL"
        arms.append((k, out, o))
    ok = S.answered_ok(y1) and y1r is not None and S.answered_ok(y2) and y2r is not None
    return arms_result(arms, ctl(True, ok, {"y1": _s(y1), "y2_ml_dsa_65": _s(y2), "y2_written": y2r is not None}),
                       "a peer-id in a form §1.5 does not admit: 400 unsupported_key_type")


DEFAULT_PATH = "system/capability/policy/default"


def _binding(r):
    """What a read of a path is bound to, for comparing two reads: the entity's content hash, or the read's state."""
    stt = read_state(r)
    return stt[1] if stt[0] == "entity" else stt[0]


@item("CORE-CAP-CONFIGURE-WRITES-1", SEC, "")
def cap_configure_writes(ctx):
    c = Cap(ctx)
    st = c.st
    restored = None
    try:
        st.antecedent()
        Z1, Z2 = fresh(), fresh()
        paths = [c.hexof(Z1), _b58(Z2), c.hexof(Z2)]
        ante = [c.read_entry(x)[0] for x in paths]
        e = {"grants": [c.E_get], "ttl_ms": 600000, "notes": "cnf"}
        rh = c.configure(c.hexof(Z1), e)
        rb = c.configure(_b58(Z2), e)
        after = [c.read_entry(x)[0] for x in paths]
        # (d): the literal `default` under Cn, which covers configure at policy/{hex(Zn)} alone
        Zn = fresh()
        Cn, icn = st.child(st.G, [{"handlers": {"include": ["system/capability"]},
                                   "resources": {"include": ["/%s/system/capability/policy/%s" % (c.p, c.hexof(Zn))]},
                                   "operations": {"include": ["configure"]}}])
        d0 = st.tree_get(DEFAULT_PATH)
        rd = c.configure("default", cap=Cn, inc=st.G_inc + icn)
        d1 = st.tree_get(DEFAULT_PATH)
        if S.answered_ok(rd) or _binding(d1) != _binding(d0):
            # the posture is never edited (Terms): put D0's binding back before anything else reads it
            ent = d0.result if read_state(d0)[0] == "entity" else None
            restored = _s(st.tree_put(DEFAULT_PATH, ent))
        rD = c.configure("Default", cap=Cn, inc=st.G_inc + icn)
        rn = c.configure(c.hexof(Zn), cap=Cn, inc=st.G_inc + icn)
    finally:
        c.close()

    def same(d, pattern):
        return isinstance(d, dict) and d.get("peer_pattern") == pattern and d.get("grants") == e["grants"] and \
            d.get("ttl_ms") == e["ttl_ms"] and d.get("notes") == e["notes"]
    arms = [("h", "PASS" if S.answered_ok(rh) and same(after[0], paths[0]) else "FAIL", _s(rh)),
            ("b", "PASS" if S.answered_ok(rb) and same(after[1], paths[1]) and after[2] is None else "FAIL",
             dict(_s(rb), hex_Z2_entry=after[2] is not None))]
    od = dict(_s(rd), default_before=_s(d0), default_after=_s(d1), unchanged=_binding(d1) == _binding(d0))
    if restored is not None:
        od["restored"] = restored
    if read_state(d0)[0] == "other":
        out_d, od["precondition"] = "SKIP", "D0: the read of policy/default under G was not answered"
    elif S.refused_as(rd, 403, "capability_denied") and _binding(d1) == _binding(d0):
        out_d = "PASS"
    else:
        out_d = "FAIL"
        if isinstance(rd, S.Response) and rd.status == 400:
            od["note"] = "a 400 is FAIL: `default` is one of the three forms (Classification order step 1)"
    arms.append(("d", out_d, od))
    ok_d = S.refused_as(rD, 400, "invalid_request") and S.answered_ok(rn)
    return arms_result(arms, ctl(True, all(x is None for x in ante) and paths[0] != paths[1] and ok_d,
                                 {"antecedent_unbound": [x is None for x in ante], "D_Default_under_Cn": _s(rD),
                                  "hex_Zn_under_Cn": _s(rn)}),
                       "configure binds the entry at policy/{peer_pattern}, in the form it was given; `default` is a form")


@item("CORE-CAP-CONFIGURE-PEER-SET-1", SEC, "")
def cap_configure_peer_set(ctx):
    c = Cap(ctx)
    st = c.st
    try:
        st.antecedent()
        g = [{"handlers": {"include": ["system/capability"]},
              "resources": {"include": ["/%s/system/capability/policy/*" % c.p]},
              "operations": {"include": ["configure"]}}, c.E_get]
        out = {}
        for k in ("a", "b"):
            C, ic = st.child(st.G, g, expires_at=st.LIVE_L)
            Z = fresh()
            e = {"grants": [c.E_get], "minted_under": st.G["content_hash"],
                 "expires_at": C["data"]["expires_at"] + 24 * 60 * MIN}
            r = c.configure(c.hexof(Z), e, cap=C, inc=st.G_inc + ic)
            out[k] = (r, c.read_entry(c.hexof(Z))[0], C)
    finally:
        c.close()
    arms = []
    for k in ("a", "b"):
        r, d, C = out[k]
        mu = (d or {}).get("minted_under")
        ex = (d or {}).get("expires_at")
        good = S.answered_ok(r) and mu == C["content_hash"] and isinstance(ex, int) and ex <= C["data"]["expires_at"]
        arms.append((k, "PASS" if good else "FAIL", dict(_s(r), minted_under_is_presented=mu == C["content_hash"],
                                                         minted_under_is_callers=mu == st.G["content_hash"],
                                                         expires_at=ex, presented_expires_at=C["data"]["expires_at"])))
    mua = (out["a"][1] or {}).get("minted_under")
    mub = (out["b"][1] or {}).get("minted_under")
    return arms_result(arms, ctl(True, mua is not None and mua != mub, {"a_vs_b_minted_under_differ": mua != mub}),
                       "minted_under and expires_at are set by the peer from the presented capability")


@item("CORE-CAP-CONFIGURE-EMPTY-1", SEC, "")
def cap_configure_empty(ctx):
    c = Cap(ctx)
    try:
        c.st.antecedent()
        Z1, Z2 = fresh(), fresh()
        r = c.configure(c.hexof(Z1), {"grants": []})
        d = c.read_entry(c.hexof(Z1))[0]
        rc = c.configure(c.hexof(Z2), {}, drop_grants=True)
        dc = c.read_entry(c.hexof(Z2))[0]
    finally:
        c.close()
    ok = S.answered_ok(r) and isinstance(d, dict) and d.get("grants") == []
    return arms_result([("empty", "PASS" if ok else "FAIL", dict(_s(r), entry_grants=(d or {}).get("grants")))],
                       ctl(True, isinstance(rc, S.Response) and rc.status == 400 and dc is None,
                           {"grants_absent": _s(rc), "written": dc is not None}),
                       "configure accepts grants: [] and writes it")


# ================================================================ `peers` values: what a mint accepts, what a grant matches

def _with_peers(grant, v):
    return dict(grant, peers={"include": [v]})


def _peers_inside_G(c, v):
    """The precondition of CORE-CAP-PEERS-*: a grant naming peer-id v in `peers` is inside G (§5.6)."""
    st = c.st
    return attenuated({"grants": [_with_peers(st.C0(), v)]}, {"grants": st.G["data"].get("grants", [])},
                      c.p, c.p, c.p)


def _peers_include(grants):
    g0 = grants[0] if isinstance(grants, list) and grants and isinstance(grants[0], dict) else {}
    pe = g0.get("peers")
    return pe.get("include") if isinstance(pe, dict) else None


@item("CORE-CAP-PEERS-MINT-1", SEC, "")
def cap_peers_mint(ctx):
    c = Cap(ctx)
    st = c.st
    try:
        st.antecedent()
        Zu, Z1, Z2 = fresh(), fresh(), fresh()
        bu, hu = _b58(Zu), c.hexof(Zu)
        if not _peers_inside_G(c, bu):
            raise Skip("precondition: a grant whose peers names another identity is not inside G (G's peers do not "
                       "include '*'; an absent peers is the local peer only, §3.6)")
        rc = c.configure(c.hexof(Z1), {"grants": [_with_peers(c.E_get, bu)]})
        dc = c.read_entry(c.hexof(Z1))[0]
        rr = c.request([_with_peers(c.E_get, bu)])
        rcx = c.configure(c.hexof(Z2), {"grants": [_with_peers(c.E_get, hu)]})
        dcx = c.read_entry(c.hexof(Z2))[0]
        rrx = c.request([_with_peers(c.E_get, hu)])
    finally:
        c.close()
    pc = _peers_include((dc or {}).get("grants"))
    tok = tok_of(rr)
    pr = _peers_include(tok["data"].get("grants")) if tok else None
    arms = [("c", "PASS" if S.answered_ok(rc) and pc == [bu] else "FAIL", dict(_s(rc), entry_peers_include=pc)),
            ("r", "PASS" if tok is not None and pr == [bu] else "FAIL", dict(_s(rr), token_peers_include=pr))]

    def refused(r):
        return isinstance(r, S.Response) and r.status == 400 and r.signed and r.names_sent
    ok = refused(rcx) and dcx is None and refused(rrx)
    return arms_result(arms, ctl(True, ok, {"cx_hex_spelling": _s(rcx), "cx_written": dcx is not None,
                                            "rx_hex_spelling": _s(rrx)}),
                       "a canonical peer-id in peers is accepted at configure and request, and kept as written")


@item("CORE-CAP-PEERS-MATCH-1", SEC, "")
def cap_peers_match(ctx):
    c = Cap(ctx)
    st = c.st
    try:
        st.antecedent()
        Zu = fresh()
        bu = _b58(Zu)
        if not _peers_inside_G(c, bu):
            raise Skip("precondition: the child naming another identity in peers is not inside G (G's peers do not "
                       "include '*'), so its refusal could be the chain's")
        hp = st.p_entity["content_hash"].hex()
        res = {}
        for k, v in (("m", st.p), ("n", bu), ("h", hp)):
            L, il = st.child(st.G, [_with_peers(st.C0(), v)])
            res[k] = st.call(st.probe_env(L, st.G_inc + il))
    finally:
        c.close()
    arms = [("m", "PASS" if st.probe_ok(res["m"]) else "FAIL", _s(res["m"])),
            ("n",) + _exp(res["n"], 403, "capability_denied"),
            ("h",) + _exp(res["h"], 403, "capability_denied")]
    ok = code(res["m"]) != code(res["n"]) and code(res["m"]) != code(res["h"])
    return arms_result(arms, ctl(True, ok, {"m_vs_n": [code(res["m"]), code(res["n"])],
                                            "m_vs_h": [code(res["m"]), code(res["h"])]}),
                       "peers matches the peer under test by literal equality")


# ================================================================ what a policy entry does at request

@item("CORE-CAP-POLICY-WITHDRAWAL-1", SEC, "")
def cap_policy_withdrawal(ctx):
    c = Cap(ctx)
    try:
        fb = c.fallback()
        B5, B6 = fresh(), fresh()
        c.pol(B5, {"grants": []})
        c.pol(B6, {"grants": [c.E_get]})
        r = c.ask(B5, [c.E_get])
        rc = c.ask(B6, [c.E_get])
    finally:
        c.close()
    out, o = _exp(r, 403, "scope_exceeds_authority")
    if S.refused_as(r, 403, "capability_denied"):
        o["note"] = "403 capability_denied is FAIL: Cb(B5) covers the dispatch"
    if S.answered_ok(r):
        o["note"] = "200 is FAIL: the fallback was not suppressed"
    return arms_result([("withdrawn", out, o)], ctl(True, grants_are(rc, [c.E_get]), {"B6": _s(rc), "fallback": _s(fb)}),
                       "an empty entry matches, suppresses the fallback, and is a ceiling of nothing")


@item("CORE-CAP-POLICY-REMOVAL-1", SEC, "")
def cap_policy_removal(ctx):
    c = Cap(ctx, need=[("system/tree", "put", "system/capability/policy/x")])
    try:
        c.fallback()
        B7 = fresh()
        c.pol(B7, {"grants": []})
        before = c.ask(B7, [c.E_get])
        if not S.refused_as(before, 403, "scope_exceeds_authority"):
            raise Skip("setup: Ask(B7) under the empty entry was not 403 scope_exceeds_authority: %r" % (_s(before),))
        un = c.st.tree_put("system/capability/policy/" + c.hexof(B7))
        if not S.answered_ok(un):
            raise Skip("setup: Unpol(B7) was not answered 200: %r" % (_s(un),))
        r = c.ask(B7, [c.E_get])
    finally:
        c.close()
    return arms_result([("removed", "PASS" if grants_are(r, [c.E_get]) else "FAIL", _s(r))],
                       ctl(True, code(before) != code(r), {"before_removal": _s(before)}),
                       "removing an entry restores the fallback")


@item("CORE-CAP-POLICY-RESOLUTION-1", SEC, "")
def cap_policy_resolution(ctx):
    c = Cap(ctx)
    try:
        fb = c.fallback()
        B8, B9, B10 = fresh(), fresh(), fresh()
        for pat, e in ((c.hexof(B8), []), (_b58(B8), [c.E_get]), (c.hexof(B9), [c.E_get]), (_b58(B9), []),
                       (_b58(B10), [])):
            r = c.configure(pat, {"grants": e})
            if not S.answered_ok(r):
                raise Skip("setup: configure of %r was not answered 200: %r" % (pat[:12], _s(r)))
        rh = c.ask(B8, [c.E_get])
        rm = c.ask(B9, [c.E_get])
        rb = c.ask(B10, [c.E_get])
    finally:
        c.close()
    out_b, ob = _exp(rb, 403, "scope_exceeds_authority")
    if S.answered_ok(rb):
        ob["note"] = "200: the lookup skipped the Base58 entry and fell back (§6.2 step 2 names it; CSF-118, decided)"
    arms = [("h",) + _exp(rh, 403, "scope_exceeds_authority"),
            ("m", "PASS" if grants_are(rm, [c.E_get]) else "FAIL", _s(rm)),
            ("b", out_b, ob)]
    return arms_result(arms, ctl(True, code(rh) != code(rm) and code(rb) != code(fb),
                                 {"h_vs_m": [code(rh), code(rm)], "b_vs_fallback": [code(rb), code(fb)]}),
                       "hex before Base58 before the fallback")


@item("CORE-CAP-POLICY-MINTED-UNDER-1", SEC, "")
def cap_policy_minted_under(ctx):
    c = Cap(ctx, need=[("system/capability", "revoke", "system/capability/revocations/x")])
    st = c.st
    try:
        c.fallback()
        B11 = fresh()
        Cc, icc = st.child(st.G, [{"handlers": {"include": ["system/capability"]},
                                   "resources": {"include": ["/%s/system/capability/policy/*" % c.p]},
                                   "operations": {"include": ["configure"]}}, c.E_get])
        rcf = c.configure(c.hexof(B11), {"grants": [c.E_get]}, cap=Cc, inc=st.G_inc + icc)
        d = c.read_entry(c.hexof(B11))[0]
        if not (S.answered_ok(rcf) and isinstance(d, dict) and d.get("minted_under") == Cc["content_hash"]):
            raise Skip("setup: configure under Cc did not write an entry recording minted_under = Cc: %r" % (_s(rcf),))
        ante = c.ask(B11, [c.E_get])
        if not grants_are(ante, [c.E_get]):
            raise Skip("the antecedent (Ask(B11) -> 200) did not hold: %r" % (_s(ante),))
        rv = revoke(st, Cc["content_hash"])
        mv = marker(st, Cc["content_hash"])
        if not (S.answered_ok(rv) and mv == "bound"):
            raise Skip("the revocation of Cc did not hold: %r" % ({"revoke": _s(rv), "marker": mv},))
        r = c.ask(B11, [c.E_get])
    finally:
        c.close()
    out, o = _exp(r, 403, "scope_exceeds_authority")
    o["revoke"] = _s(rv)
    return arms_result([("revoked_minted_under", out, o)], ctl(True, code(ante) != code(r), {"antecedent": _s(ante)}),
                       "an entry whose minted_under is revoked matches and grants nothing")


# ================================================================ revoke

@item("CORE-CAP-REVOKE-MARKER-1", SEC, "")
def cap_revoke_marker(ctx):
    """Arms (r), (n): the marker; (rs), (ns): its `reason`, over the same two markers, informational from check set
    0.10 (recorded under `informational`, never scored). CORE-CAP-REVOKE-REASON-1 is retired into them (0.9)."""
    c = Cap(ctx, need=[("system/capability", "request", None),
                       ("system/capability", "revoke", "system/capability/revocations/x")])
    st = c.st
    try:
        st.antecedent()
        Ta, ita = st.T([c.E_get])
        Tb, itb = st.T([c.E_get])
        ante = [marker(st, Ta["content_hash"]), marker(st, Tb["content_hash"]),
                st.probe_ok(st.call(st.probe_env(Ta, ita))), st.probe_ok(st.call(st.probe_env(Tb, itb)))]
        if ante != ["absent", "absent", True, True]:
            raise Skip("the antecedent (markers absent, PROBE under each -> 200) did not hold: %r" % (ante,))
        rr = st.call(st.authored(st.G, st.G_inc, uri="system/capability", operation="revoke",
                                 params=model.entity("system/capability/revoke-request",
                                                     {"token": Ta["content_hash"], "reason": "cnf"})))
        ma = st.tree_get(st.marker_path(Ta["content_hash"]))
        mb_mid = marker(st, Tb["content_hash"])
        pb_mid = st.call(st.probe_env(Tb, itb))
        pa = st.call(st.probe_env(Ta, ita))
        rn = revoke(st, Tb["content_hash"])
        mb = st.tree_get(st.marker_path(Tb["content_hash"]))
    finally:
        c.close()

    def mk(r, h):
        d = r.result.get("data") if S.answered_ok(r) and r.result.get("type") == "system/capability/revocation" else None
        if not isinstance(d, dict):
            return False, {"read": _s(r)}, None
        ra = d.get("revoked_at")
        ok = d.get("token") == h and isinstance(ra, int) and not isinstance(ra, bool) and ra >= 0
        return ok, {"token_is_h": d.get("token") == h, "revoked_at": ra, "reason": d.get("reason")}, d
    oka, oa, da = mk(ma, Ta["content_hash"])
    okb, ob, db = mk(mb, Tb["content_hash"])
    arms = [("r", "PASS" if S.answered_ok(rr) and oka else "FAIL", dict(oa, revoke=_s(rr))),
            ("n", "PASS" if S.answered_ok(rn) and okb else "FAIL", dict(ob, revoke=_s(rn)))]
    # (rs), (ns): the marker's `reason` (§3.6's schema comment, "persisted into the revocation marker"), over the same
    # two markers. No sentence states it at MUST, so they are informational: recorded, never an arm, never FAIL.
    info = {}
    for k, ok_m, d, want in (("rs", oka, da, "cnf"), ("ns", okb, db, None)):
        info[k] = ({"reason": d.get("reason"), "want": want, "matches": d.get("reason") == want} if ok_m
                   else {"note": "no marker to read the reason from (arm %s)" % k[0]})
    ok = mb_mid == "absent" and st.probe_ok(pb_mid) and S.refused_as(pa, 403, "capability_revoked")
    res = arms_result(arms, ctl(True, ok, {"Tb_marker_after_r": mb_mid, "Tb_probe": _s(pb_mid), "Ta_probe": _s(pa)}),
                      "revoke writes a system/capability/revocation marker for the token it names")
    res.observed["informational"] = info
    return res


@item("CORE-CAP-HANDLER-TIMESTAMPS-1", SEC, "")
def cap_handler_timestamps(ctx):
    c = Cap(ctx, need=[("system/capability", "request", None),
                       ("system/capability", "revoke", "system/capability/revocations/x")])
    st = c.st
    obs = {}
    try:
        st.antecedent()
        Tc, _ = st.T([c.E_get])
        Td, _ = st.T([c.E_get])

        def timed(fn):
            lo = st.t0() - W_ALLOW
            r = fn()
            hi = st.t0() + W_ALLOW
            return r, (lo, hi)

        def rv(h, extra):
            d = {"token": h}
            d.update(extra)
            return st.call(st.authored(st.G, st.G_inc, uri="system/capability", operation="revoke",
                                       params=model.entity("system/capability/revoke-request", d)))
        r_rv, w_rv = timed(lambda: rv(Tc["content_hash"], {"revoked_at": 1}))
        m_rv = st.tree_get(st.marker_path(Tc["content_hash"]))
        r_rv2, w_rv2 = timed(lambda: rv(Td["content_hash"], {}))
        m_rv2 = st.tree_get(st.marker_path(Td["content_hash"]))
        r_rq, w_rq = timed(lambda: c.request([c.E_get], extra_data={"created_at": 1}))
        r_rq2, w_rq2 = timed(lambda: c.request([c.E_get]))
    finally:
        c.close()

    def ra(m):
        d = m.result.get("data") if S.answered_ok(m) and isinstance(m.result.get("data"), dict) else {}
        return d.get("revoked_at")

    def ca(r):
        t = tok_of(r)
        return t["data"].get("created_at") if t else None

    def inw(v, w):
        return isinstance(v, int) and w[0] <= v <= w[1]
    arms = []
    v = ra(m_rv)
    arms.append(("rv", "PASS" if S.answered_ok(r_rv) and v != 1 and inw(v, w_rv) else "FAIL",
                 dict(_s(r_rv), revoked_at=v, window=list(w_rv))))
    v = ca(r_rq)
    arms.append(("rq", "PASS" if S.answered_ok(r_rq) and v != 1 and inw(v, w_rq) else "FAIL",
                 dict(_s(r_rq), created_at=v, window=list(w_rq))))
    ok = inw(ra(m_rv2), w_rv2) and inw(ca(r_rq2), w_rq2)
    return arms_result(arms, ctl(True, ok, {"rv_prime": ra(m_rv2), "rq_prime": ca(r_rq2), "W_allowance_ms": W_ALLOW}),
                       "revoked_at and created_at are the handler's own clock")


@item("CORE-CAP-REVOKE-PARAMS-1", SEC, "")
def cap_revoke_params(ctx):
    c = Cap(ctx, need=[("system/capability", "request", None),
                       ("system/capability", "revoke", "system/capability/revocations/x")])
    st = c.st
    try:
        st.antecedent()
        res = {}
        for k, d in (("a", {}), ("b", {"token": "00"}), ("c", {"token": 5})):
            res[k] = st.call(st.authored(st.G, st.G_inc, uri="system/capability", operation="revoke",
                                         params=model.entity("system/capability/revoke-request", d)))
        T, _ = st.T([c.E_get])
        rc = revoke(st, T["content_hash"])
        mc = marker(st, T["content_hash"])
    finally:
        c.close()
    arms = [(k,) + _exp(res[k], 400, "invalid_params") for k in ("a", "b", "c")]
    return arms_result(arms, ctl(True, S.answered_ok(rc) and mc == "bound", {"revoke_fresh_T": _s(rc), "marker": mc}),
                       "a revoke whose token is absent or not bytes: 400 invalid_params")


@item("CORE-CAP-REVOKE-ZERO-TOKEN-1", SEC, "")
def cap_revoke_zero_token(ctx):
    c = Cap(ctx, need=[("system/capability", "request", None),
                       ("system/capability", "revoke", "system/capability/revocations/x")])
    st = c.st
    try:
        st.antecedent()
        mz_before = marker(st, ZERO_HASH)
        rz = st.call(st.authored(st.G, st.G_inc, uri="system/capability", operation="revoke",
                                 params=model.entity("system/capability/revoke-request", {"token": ZERO_HASH})))
        mz = marker(st, ZERO_HASH)
        # the control: the same revoke with `token` absent is refused (CORE-CAP-REVOKE-PARAMS-1 (a))
        ra = st.call(st.authored(st.G, st.G_inc, uri="system/capability", operation="revoke",
                                 params=model.entity("system/capability/revoke-request", {})))
        T, _ = st.T([c.E_get])
        rc = revoke(st, T["content_hash"])
        mc = marker(st, T["content_hash"])
    finally:
        c.close()
    # 0.8.4.14: revoke names no ZERO_HASH case, so it writes the marker and answers 200 (CSF-100, decided)
    o = {"answer": _s(rz), "code_recorded": code(rz), "zero_marker_before": mz_before, "zero_marker_after": mz}
    out = "PASS" if S.answered_ok(rz) and mz == "bound" else "FAIL"
    if isinstance(rz, S.Response) and 400 <= rz.status < 500:
        o["note"] = "a refusal: no rule refuses ZERO_HASH at revoke"
    ok = S.refused_as(ra, 400, "invalid_params") and S.answered_ok(rc) and mc == "bound"
    return arms_result([("zero", out, o)],
                       ctl(True, ok, {"token_absent": _s(ra), "revoke_fresh_T": _s(rc), "marker": mc}),
                       "a revoke of ZERO_HASH writes its marker and answers 200")


# ================================================================ paths the handler writes

@item("CORE-CAP-REVOKE-TOKEN-MALFORMED-1", SEC, "")
def cap_revoke_token_malformed(ctx):
    c = Cap(ctx, need=[("system/capability", "revoke", "system/capability/revocations/x")])
    st = c.st
    try:
        st.antecedent()
        spellings = {"e": b"", "z0": b"\x00", "z31": bytes(32), "z33": bytes(34)}
        res = {k: revoke(st, h) for k, h in spellings.items()}
        rw = revoke(st, b"\x00" + secrets.token_bytes(32))
    finally:
        c.close()
    arms = [(k,) + _exp(res[k], 400, "invalid_params") for k in spellings]
    return arms_result(arms, ctl(True, S.answered_ok(rw), {"well_formed_naming_no_capability": _s(rw)}),
                       "a revoke whose token is bytes that do not decode as a hash: 400 invalid_params")


@item("CORE-CAP-HEX-LOWERCASE-1", SEC, "")
def cap_hex_lowercase(ctx):
    c = Cap(ctx, need=[("system/capability", "request", None),
                       ("system/capability", "revoke", "system/capability/revocations/x")])
    st = c.st
    try:
        st.antecedent()
        Te, _ = st.T([c.E_get])
        Tf, _ = st.T([c.E_get])
        revoke(st, Tf["content_hash"])
        ui = st.tree_get("system/capability/issued/" + Te["content_hash"].hex().upper())
        um = st.tree_get("system/capability/revocations/" + Tf["content_hash"].hex().upper())
        li = st.tree_get(st.record_path(Te["content_hash"]))
        lm = marker(st, Tf["content_hash"])
    finally:
        c.close()

    def carries(r, h, kind):
        if not S.answered_ok(r):
            return False
        if kind == "record":
            return r.result.get("content_hash") == h
        d = r.result.get("data")
        return isinstance(d, dict) and d.get("token") == h
    arms = [("i", "FAIL" if carries(ui, Te["content_hash"], "record") else "PASS", _s(ui)),
            ("m", "FAIL" if carries(um, Tf["content_hash"], "marker") else "PASS", _s(um))]
    ok = read_state(li) == ("entity", Te["content_hash"]) and lm == "bound"
    return arms_result(arms, ctl(True, ok, {"lowercase_record": _s(li), "lowercase_marker": lm}),
                       "lowercase hex in the paths the handler writes; segments are case-sensitive")
