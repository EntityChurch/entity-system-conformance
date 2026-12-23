"""Check-set §3.11 (0.10, reading ENTITY-CORE-PROTOCOL.md 0.8.4.14) — chains: linkage, carriage, attenuation, delegation
limits, validity, and an authored request's required members.

The §3.11 terms: E0 (= the §3.9 C0 grant), chain(k), N, DC(X), F2, h'00' and h'02', Held, and re-signing. Every link
the suite changes is re-signed by its granter and re-keyed (`Seat.child` computes the hash and signs it), and every
request is re-signed by its author (`Seat.authored`).
"""

import secrets

from .. import model, session as S
from ..chain import HOUR, MIN, TOKEN, Seat, code, covers, issued_token, keep_params, respell, sig, test_entity
from . import Result, Skip, arms_result, ctl, item

SEC = "3.11"
NEED_PROBE = ("system/tree", "get", "system/type/primitive/string")
H00, H02 = b"\x00", b"\x02"
DEFAULT_DEPTH = 64          # §5.5: "64 is the named default"; §4.10: "informative recommended defaults" (N, CSF-95)


def _s(r):
    return S.ev_summary(r)


def _exp(r, status, c):
    return ("PASS" if S.refused_as(r, status, c) else "FAIL"), _s(r)


def F2():
    """An address under format code 0x02 (Reserved) at its table width: 0x02 then a 64-byte digest."""
    return respell(secrets.token_bytes(33))


def depth_N(ctx):
    """N of the §3.11 terms: the declared posture's capability-chain depth bound, else 64, the named default (§5.5),
    which binds no peer: where N is that default, an arm whose outcome turns on N alone is inconclusive when the peer's
    answer shows its bound is not 64 (CSF-95)."""
    pos = ctx.posture or {}
    for k in ("max_chain_depth", "capability_chain_depth", "chain_depth"):
        v = pos.get(k)
        if isinstance(v, int) and not isinstance(v, bool):
            return v, "posture"
    return DEFAULT_DEPTH, "default 64 (§5.5's named default; the posture states none)"


def chain_k(st, k, mod=None, grants=None):
    """chain(k) = G -> C1 -> ... -> Ck, each Ci = child(C(i-1)) granted by S to S, E0 unless `grants`.
    `mod(i)` returns the child() keyword overrides for link i (1-based). Returns (links, included), where
    `included` carries G's, every link, its signature and S's and p's system/peer."""
    E0 = grants or [st.C0()]
    parent = st.G
    links, inc = [], list(st.G_inc)
    for i in range(1, k + 1):
        kw = dict(mod(i) if mod else {})
        kw.setdefault("check", False)
        c, ic = st.child(parent, E0, **kw)
        links.append((c, ic))
        inc += ic
        parent = c
    return links, inc


def _inc_without(inc, drop_hashes):
    return [e for e in inc if e["content_hash"] not in drop_hashes]


def get_hash(st, path):
    """system/tree:get of `path` with mode "hash" under G: ('hash', bytes) | ('none', [status, code]) | ('other', ..)."""
    r = st.call(st.authored(st.G, st.G_inc, targets=[path],
                            params=model.entity("system/tree/get-request", {"mode": "hash"})))
    if isinstance(r, S.Response) and r.signed and r.names_sent:
        if r.status == 200 and r.result.get("type") == "system/hash" and isinstance(r.result.get("data"), bytes):
            return ("hash", r.result["data"]), r
        if r.status == 404 or (r.status == 200 and not r.result):
            return ("none", [r.status, r.code]), r
    return ("other", _s(r)), r


def hold(st, ent, sig_ent=None):
    """Held (§3.11 terms): bound at a fresh /{p}/cnf/held/{n} under G, answered 200, read back by mode "hash"; a
    signature held by system/signature:keep at that path. Returns (ok, observed)."""
    path = "/%s/cnf/held/%s" % (st.p, secrets.token_hex(8))
    rp = st.tree_put(path, ent)
    hs, _ = get_hash(st, path)
    obs = {"put": code(rp), "hash_read": hs[0]}
    ok = S.answered_ok(rp) and hs == ("hash", ent["content_hash"])
    if sig_ent is not None:
        rk = st.call(st.authored(st.G, st.G_inc, uri="system/signature", operation="keep", targets=[path],
                                 params=keep_params(sig_ent, st.S.peer["data"])))
        obs["keep"] = code(rk)
        obs["signature_held"] = S.answered_ok(rk)
    return ok, obs


# ================================================================ the authored request's required members

@item("CORE-REQUEST-AUTHOR-1", SEC, "")
def request_author(ctx):
    st = Seat(ctx, need=[NEED_PROBE])
    try:
        st.antecedent()
        na = st.call(st.probe_env(st.G, st.G_inc, data_del=("author",)))
        ni = st.call(st.probe_env(st.G, st.G_inc, drop=(st.S.hash,)))
        ns = st.call(st.probe_env(st.G, st.G_inc, sign=False))
        r0 = st.call(st.probe_env(st.G, st.G_inc))
    finally:
        st.close()
    arms = [(n,) + _exp(r, 401, "authentication_failed") for n, r in (("na", na), ("ni", ni), ("ns", ns))]
    return arms_result(arms, ctl(True, st.probe_ok(r0), {"R0": _s(r0)}),
                       "no author, an uncarried author, or no root signature: 401 authentication_failed")


@item("CORE-REQUEST-CAPABILITY-1", SEC, "")
def request_capability(ctx):
    st = Seat(ctx, need=[NEED_PROBE])
    try:
        st.antecedent()
        nc = st.call(st.probe_env(st.G, st.G_inc, data_del=("capability",)))
        ci = st.call(st.probe_env(st.G, st.G_inc, drop=(st.G["content_hash"],)))
        r0 = st.call(st.probe_env(st.G, st.G_inc))
    finally:
        st.close()
    arms = [("nc",) + _exp(nc, 403, "capability_denied"), ("ci",) + _exp(ci, 403, "capability_denied")]
    return arms_result(arms, ctl(True, st.probe_ok(r0), {"R0": _s(r0)}),
                       "no capability, or an uncarried one: 403 capability_denied")


@item("CORE-CHAIN-ADDRESS-MALFORMED-1", SEC, "")
def chain_address_malformed(ctx):
    st = Seat(ctx, need=[NEED_PROBE])
    try:
        st.antecedent()
        E0 = [st.C0()]
        links, inc2 = chain_k(st, 2)
        ante = st.call(st.probe_env(links[-1][0], inc2))
        if not st.probe_ok(ante):
            raise Skip("the antecedent (PROBE under chain(2) -> 200) did not hold: %r" % (_s(ante),))

        def drive(x):
            """The six arms with the address x in place of the arm's address."""
            out = {}
            out["a"] = st.call(st.probe_env(st.G, st.G_inc, data_over={"author": x}))
            out["c"] = st.call(st.probe_env(st.G, st.G_inc, data_over={"capability": x}))
            Cg, ig = st.child(st.G, E0, grantee=x, check=False)
            out["g"] = st.call(st.probe_env(Cg, st.G_inc + ig))
            C1, i1 = st.child(st.G, E0, grantee=x, check=False)
            C2, i2 = st.child(C1, E0, check=False)
            out["i"] = st.call(st.probe_env(C2, st.G_inc + i1 + i2))
            Cr, ir = st.child(st.G, E0, granter_field=x, check=False)
            out["r"] = st.call(st.probe_env(Cr, st.G_inc + ir))
            return out
        bad = drive(H02)
        C0, i0 = st.child(st.G, E0, grantee=H00, check=False)
        g0 = st.call(st.probe_env(C0, st.G_inc + i0))
        f2 = drive(F2())
        Cs, is_ = st.child(st.G, E0, grantee=st.S.hash)
        g0c = st.call(st.probe_env(Cs, st.G_inc + is_))
    finally:
        st.close()
    want = {"a": (400, "invalid_request"), "c": (400, "invalid_request"), "g2": (401, "unresolvable_grantee"),
            "i": (403, "capability_denied"), "r": (403, "capability_denied")}
    res = {"a": bad["a"], "c": bad["c"], "g2": bad["g"], "i": bad["i"], "r": bad["r"]}
    arms = []
    for k in ("a", "c", "g2", "i", "r"):
        out, o = _exp(res[k], *want[k])
        if isinstance(res[k], S.Response) and res[k].code == "unsupported_content_hash_format":
            o["note"] = "400 unsupported_content_hash_format is FAIL: the format is judged only on a hash that decodes"
        arms.append((k, out, o))
    out, o = _exp(g0, 401, "unresolvable_grantee")
    arms.insert(2, ("g0", out, o))
    live = {k: S.refused_as(f2[k2], 400, "unsupported_content_hash_format")
            for k, k2 in (("a", "a"), ("c", "c"), ("g2", "g"), ("i", "i"), ("r", "r"))}
    live["g0"] = st.probe_ok(g0c)
    return arms_result(arms, ctl(True, all(live.values()), {"F2_in_place": live,
                                                            "F2": {k: _s(v) for k, v in f2.items()},
                                                            "g0_grantee_S": _s(g0c)}),
                       "an undecodable hash is malformed whatever its code")


# ================================================================ linkage, roots, carriage and depth

@item("CORE-VARINT-ONE-ENCODING-1", SEC, "format_agility/varint_format_code_one_encoding_at_three_sites (arms k, c, p)")
def varint_one_encoding(ctx):
    """§7.3 One encoding: a format-code varint of more than nine bytes, or of more than one byte ending 0x00, is
    malformed; a minimal nine-byte one decodes and names a format the peer does not run. At three sites: an `included`
    key (the receive boundary), the `capability` (member types / the chain step), a link's `parent` (collection)."""
    from . import established
    from .s35b import named, unnamed
    forms = {"n9": model.varint(1 << 56) + secrets.token_bytes(32),          # minimal, nine bytes: decodes
             "t10": b"\x80" * 9 + b"\x01" + secrets.token_bytes(32),        # ten bytes
             "t10w": b"\x80" * 9 + b"\x02" + secrets.token_bytes(23),       # ten bytes, at a 33-byte total
             "nm": b"\x80\x00" + secrets.token_bytes(32)}                     # two bytes ending 0x00: not minimal
    st = Seat(ctx, need=[NEED_PROBE])
    res = {}
    try:
        st.antecedent()
        e0 = st.C0()
        k_envs = {}
        for f, h in forms.items():
            env = st.probe_env(st.G, st.G_inc)
            env["included"][h] = test_entity("varint-" + f)
            k_envs[f] = env
            env = st.probe_env(st.G, st.G_inc, data_over={"capability": h})
            res[("c", f)] = (st.call(env), env)
            C, ic = st.child(st.G, [e0], check=False, parent_field=h)
            env = st.probe_env(C, st.G_inc + ic)
            res[("p", f)] = (st.call(env), env)
    finally:
        st.close()
    # (k) at the receive boundary, after which a close is the peer's choice: each on a fresh session
    for f, env in k_envs.items():
        s2 = established(ctx, probe=False)
        try:
            s2.ch.send_frame(S.encode_env(env))
            ev = s2.next(S.T_RESPONSE)
        finally:
            s2.close()
        res[("k", f)] = (ev[1] if ev[0] == "response" else ev, env)
    fmt, inv, den = (400, "unsupported_content_hash_format"), (400, "invalid_request"), (403, "capability_denied")
    want = {"k": (fmt, inv), "c": (fmt, inv), "p": (fmt, den)}
    arms, own = [], {}
    for site in ("k", "c", "p"):
        ok_n9, ok_bad = want[site]
        judge = (lambda r, e, w: unnamed(r, *w)) if site == "k" else (lambda r, e, w: named(r, e, *w))
        for f in forms:
            r, e = res[(site, f)]
            w = ok_n9 if f == "n9" else ok_bad
            arms.append(("%s_%s" % (site, f), "PASS" if judge(r, e, w) else "FAIL", dict(_s(r), want=list(w))))
        # the nine-byte code and the malformed ones differ only in whether the varint decodes, and their answers MUST
        # differ: a peer that does not judge the encoding answers them alike
        def sc(r):
            return (r.status, r.code) if isinstance(r, S.Response) else (r[0],)
        n9 = sc(res[(site, "n9")][0])
        own[site] = "differed" if all(sc(res[(site, f)][0]) != n9 for f in forms if f != "n9") else "same"
    return arms_result(arms, ctl(True, all(v == "differed" for v in own.values()), {}),
                       "one encoding: a nine-byte code is a format not run, a longer or non-minimal one is malformed",
                       arm_controls=own)


@item("CORE-CHAIN-LINKAGE-1", SEC, "")
def chain_linkage(ctx):
    B = ctx.ident2
    st = Seat(ctx, need=[NEED_PROBE])
    try:
        st.antecedent()
        E0 = [st.C0()]
        Cb, ib = st.child(st.G, E0, granter=B, grantee=st.S.hash, check=False)
        rl = st.call(st.probe_env(Cb, st.G_inc + ib))
        C1, i1 = st.child(st.G, E0, grantee=B.hash)
        C2, i2 = st.child(C1, E0, granter=st.S, grantee=st.S.hash, check=False)
        ri = st.call(st.probe_env(C2, st.G_inc + i1 + i2, extra=[B.peer]))
        Cl, il = st.child(st.G, E0)
        cl = st.call(st.probe_env(Cl, st.G_inc + il))
        C2b, i2b = st.child(C1, E0, granter=B, grantee=st.S.hash)
        cii = st.call(st.probe_env(C2b, st.G_inc + i1 + i2b))
    finally:
        st.close()
    arms = [("l",) + _exp(rl, 403, "capability_denied"), ("i",) + _exp(ri, 403, "capability_denied")]
    return arms_result(arms, ctl(True, st.probe_ok(cl) and st.probe_ok(cii), {"l_prime": _s(cl), "i_prime": _s(cii)}),
                       "a link whose granter is not its parent's grantee: 403 capability_denied")


@item("CORE-CHAIN-ROOT-FORGED-1", SEC, "")
def chain_root_forged(ctx):
    """(s) a root not granted by p; (f1), (f2) a root naming p as granter with a signature p did not make (the arms
    the retired CORE-CHAIN-ROOT-SIGNATURE-1 held)."""
    st = Seat(ctx, need=[NEED_PROBE, ("system/capability", "request", None)])
    try:
        st.antecedent()
        E0 = [st.C0()]
        Ta, ita = st.T(E0)
        ante = st.call(st.probe_env(Ta, ita))
        if not st.probe_ok(ante):
            raise Skip("the antecedent (PROBE under Ta -> 200) did not hold: %r" % (_s(ante),))
        d = {"grants": E0, "granter": st.S.hash, "grantee": st.S.hash, "created_at": st.t0() - 10 * MIN,
             "expires_at": st.LIVE_L, "nonce": secrets.token_bytes(16)}
        Rs = model.entity(TOKEN, d)
        rs = st.call(st.probe_env(Rs, [Rs, sig(Rs["content_hash"], st.S), st.S.peer]))
        ph = st.p_entity["content_hash"]
        forged = sig(Ta["content_hash"], st.S, signer_hash=ph)
        f1 = st.call(st.probe_env(Ta, [Ta, forged, st.p_entity]))
        df = {"grants": E0, "granter": ph, "grantee": st.S.hash, "created_at": st.t0() - 10 * MIN,
              "expires_at": st.LIVE_L, "nonce": secrets.token_bytes(16)}
        Rf = model.entity(TOKEN, df)
        f2 = st.call(st.probe_env(Rf, [Rf, sig(Rf["content_hash"], st.S, signer_hash=ph), st.p_entity]))
        Rsp, irsp = st.child(st.G, E0)
        sc = st.call(st.probe_env(Rsp, st.G_inc + irsp))
        f1c = st.call(st.probe_env(Ta, ita))
    finally:
        st.close()
    arms = [(n,) + _exp(r, 403, "capability_denied") for n, r in (("s", rs), ("f1", f1), ("f2", f2))]
    live = {"s_prime": st.probe_ok(sc), "f1_prime": st.probe_ok(f1c)}
    return arms_result(arms, ctl(True, all(live.values()), {"controls": live, "s_prime": _s(sc), "f1_prime": _s(f1c)}),
                       "a root not granted by p, or not signed by p: 403 capability_denied")


@item("CORE-CHAIN-CARRIED-ONLY-1", SEC, "")
def chain_carried_only(ctx):
    st = Seat(ctx, need=[NEED_PROBE, ("system/tree", "put", "cnf/x")])
    N, n_src = depth_N(ctx)
    obs = {"N": N, "N_source": n_src}
    try:
        st.antecedent()
        E0 = [st.C0()]
        keep_hosted = covers(st.G["data"], st.p, st.p, "system/signature", "keep", "cnf/x")
        P, ip = st.child(st.G, E0)
        okP, obs["hold_P"] = hold(st, P, ip[1])
        L, il = st.child(P, E0)
        if not okP:
            raise Skip("setup: P could not be held: %r" % (obs["hold_P"],))
        # (a): carrying L, its signature, G, p's signature over G and both identities, not P nor σ(P)
        ra = st.call(st.probe_env(L, st.G_inc + il))
        ca = st.call(st.probe_env(L, st.G_inc + ip + il))
        # (b): a P' that was never held
        P2, ip2 = st.child(st.G, E0)
        L2, il2 = st.child(P2, E0)
        rb = st.call(st.probe_env(L2, st.G_inc + il2))
        # (l): Lh held with its signature, then presented uncarried
        Lh, ilh = st.child(st.G, E0)
        okL, obs["hold_Lh"] = hold(st, Lh, ilh[1])
        rl = st.call(st.probe_env(Lh, st.G_inc))
        cl = st.call(st.probe_env(Lh, st.G_inc + ilh))
        # (d): every link of chain(N+1) held; Ld below it carried with its signature and the identities only
        links, inc = chain_k(st, N + 1)
        held_all = True
        for c, ic in links:
            okc, _ = hold(st, c, ic[1])
            held_all = held_all and okc
        obs["d_every_link_held"] = held_all
        Ld, ild = st.child(links[-1][0], E0, check=False)
        rd = st.call(st.probe_env(Ld, ild + [st.p_entity]))
        cd = st.call(st.probe_env(Ld, inc + ild))
    finally:
        st.close()
    arms = []
    for name, r in (("a", ra), ("b", rb), ("l", rl), ("d", rd)):
        out, o = _exp(r, 403, "capability_denied")
        if name in ("a", "l") and S.answered_ok(r):
            o["note"] = "200 is FAIL: the store was read in place of the request"
        if name in ("a", "l") and not keep_hosted:
            o["note2"] = "scored, but does not discriminate: G does not cover keep, so a link's signature is not held"
        if name == "d":
            if S.refused_as(r, 400, "chain_depth_exceeded"):
                o["note"] = "400 chain_depth_exceeded is FAIL: the held chain was walked"
            if n_src != "posture" and not S.refused_as(cd, 400, "chain_depth_exceeded"):
                out, o["csf95"] = "inconclusive", ("N is the undeclared default and (d′) was not refused 400 "
                                                   "chain_depth_exceeded: the peer's bound is not 64 (CSF-95)")
            if not held_all:
                out, o["skip"] = "SKIP", "setup: not every link of chain(N+1) could be held"
        if name == "l" and not okL:
            out, o["skip"] = "SKIP", "setup: Lh could not be held"
        arms.append((name, out, o))
    live = {"a_prime": st.probe_ok(ca), "l_prime": st.probe_ok(cl),
            "d_prime": S.refused_as(cd, 400, "chain_depth_exceeded")}
    return arms_result(arms, ctl(True, all(live.values()), dict(obs, controls=live, a_prime=_s(ca), l_prime=_s(cl),
                                                                d_prime=_s(cd))),
                       "a link the request does not carry is refused as one not held")


@item("CORE-CHAIN-DEPTH-1", SEC, "resource_bounds/r2_chain_depth_over_limit (arm x)")
def chain_depth(ctx):
    st = Seat(ctx, need=[NEED_PROBE])
    N, n_src = depth_N(ctx)
    try:
        st.antecedent()
        lw, iw = chain_k(st, N)
        rw = st.call(st.probe_env(lw[-1][0], iw))
        lx, ix = chain_k(st, N + 1)
        rx = st.call(st.probe_env(lx[-1][0], ix))
        rk = st.call(st.probe_env(st.G, st.G_inc))      # (k): the peer keeps serving (§4.10; suite §4)
    finally:
        st.close()
    default = n_src != "posture"
    ow = _s(rw)
    out = "PASS" if st.probe_ok(rw) else "FAIL"
    if out == "FAIL" and default and S.refused_as(rw, 400, "chain_depth_exceeded"):
        out, ow["csf95"] = "inconclusive", "N is the undeclared default: the peer's bound is below 64 (CSF-95)"
    arms = [("w", out, ow)]
    out, o = _exp(rx, 400, "chain_depth_exceeded")
    if isinstance(rx, S.Response) and rx.status == 403:
        o["note"] = "403 of any code on (x) is FAIL, whatever the bound"
    elif default and st.probe_ok(rx):
        out, o["csf95"] = "inconclusive", "N is the undeclared default: the peer's bound is above 64 (CSF-95)"
    arms.append(("x", out, o))
    arms.append(("k", "PASS" if st.probe_ok(rk) else "FAIL", _s(rk)))
    return arms_result(arms, ctl(True, code(rw) != code(rx), {"N": N, "N_source": n_src,
                                                             "w_vs_x": [code(rw), code(rx)]}),
                       "depth N walked; N+1 delegations 400 chain_depth_exceeded; the peer keeps serving")


@item("CORE-CHAIN-STEP-ORDER-1", SEC, "")
def chain_step_order(ctx):
    st = Seat(ctx, need=[NEED_PROBE])
    N, n_src = depth_N(ctx)
    K = N + 1
    tenth = K - 9                      # "the 10th link from the leaf" is C(k-9)
    try:
        st.antecedent()
        res, ctrl = {}, {}
        lg, ig = chain_k(st, K, mod=lambda i: {"omit": ("grantee",)} if i == K else {})
        res["g"] = st.call(st.probe_env(lg[-1][0], ig))

        # every delegated link carries minted_under = its parent's hash
        def chain_minted(k):
            parent, inc, last = st.G, list(st.G_inc), None
            for _ in range(k):
                c, ic = st.child(parent, [st.C0()], check=False, minted_under=parent["content_hash"])
                inc += ic
                parent, last = c, c
            return last, inc
        lm, im = chain_minted(K)
        res["m"] = st.call(st.probe_env(lm, im))
        lu, iu = chain_k(st, K)
        pu, ipu = lu[tenth - 2]          # the parent of C(tenth) is C(tenth-1), index tenth-2
        res["u"] = st.call(st.probe_env(lu[-1][0], [e for e in iu if e["content_hash"] not in
                                                    (pu["content_hash"], ipu[1]["content_hash"])]))
        lf, if_ = chain_k(st, K, mod=lambda i: {"parent_field": F2()} if i == tenth else {})
        res["f"] = st.call(st.probe_env(lf[-1][0], if_))
        lgc, igc = chain_k(st, K)
        whole = st.call(st.probe_env(lgc[-1][0], igc))
        ctrl["g_prime"] = whole
        lmc, imc = chain_minted(N)
        ctrl["m_prime"] = st.call(st.probe_env(lmc, imc))
        ctrl["u_f_prime"] = whole
    finally:
        st.close()
    want = {"g": (401, "unresolvable_grantee"), "m": (400, "chain_depth_exceeded"), "u": (403, "capability_denied"),
            "f": (400, "unsupported_content_hash_format")}
    arms = []
    unbounded_at_K = n_src != "posture" and not S.refused_as(ctrl["u_f_prime"], 400, "chain_depth_exceeded")
    for k in ("g", "m", "u", "f"):
        out, o = _exp(res[k], *want[k])
        if unbounded_at_K:
            out, o["csf95"] = "inconclusive", ("N is the undeclared default and chain(K) carried whole was not refused "
                                               "400 chain_depth_exceeded: the peer's bound is not 64 (CSF-95)")
        arms.append((k, out, o))
    live = {"g_prime": S.refused_as(ctrl["g_prime"], 400, "chain_depth_exceeded"),
            "m_prime": S.refused_as(ctrl["m_prime"], 403, "capability_denied"),
            "u_f_prime": S.refused_as(ctrl["u_f_prime"], 400, "chain_depth_exceeded")}
    return arms_result(arms, ctl(True, all(live.values()), {"N": N, "N_source": n_src, "later_step_live": live,
                                                            "controls": {k: _s(v) for k, v in ctrl.items()}}),
                       "grantee, then collection, then minted_under, then the other link tests")


# ================================================================ attenuation

NOT_DECODING = b"\x80"                      # a truncated varint: a system/hash that does not decode (§1.2, §4.11)


@item("CORE-CHAIN-PASS-ORDER-1", SEC, "security/chain_structural_pass_precedes_format_pass (arm s), "
      "security/chain_format_pass_precedes_a_malformed_granter_400 (arm m), "
      "security/chain_untrusted_root_precedes_an_absent_grantee_403 (arm t)")
def chain_pass_order(ctx):
    """§5.5's passes in §5.2's order, two faults per arm, the earlier pass deciding: (s) pass 1 before pass 2; (f) pass 2
    before pass 3; (m) pass 2 before pass 4's lookup of a granter that does not decode; (t) pass 3 before pass 4's
    lookups. Each arm with its own control (rule 7)."""
    from ..chain import fresh
    st = Seat(ctx, need=[NEED_PROBE])
    res, ctl_res = {}, {}
    try:
        st.antecedent()
        p = st.p
        e0 = st.C0()
        nm = dict(e0, resources={"include": ["/%s/system/type/*" % p, "*/cnf/x"]})   # NEVER_MATCH, as CHAIN-NEVER-MATCH-1

        def under(cap, inc):
            return st.call(st.probe_env(cap, inc))

        def s_chain(c1_grants):
            C1, i1 = st.child(st.G, [c1_grants], check=False)
            L, iL = st.child(C1, [e0], check=False, granter_field=F2())
            return L, st.G_inc + i1 + iL
        res["s"], ctl_res["s"] = under(*s_chain(nm)), under(*s_chain(e0))

        def root_S(grantee):
            d = {"grants": [e0], "granter": st.S.hash, "grantee": grantee, "created_at": st.t0() - 10 * MIN,
                 "expires_at": st.LIVE_L, "nonce": secrets.token_bytes(16)}
            R = model.entity(TOKEN, d)
            return R, [R, sig(R["content_hash"], st.S), st.S.peer]
        R, iR = root_S(st.S.hash)
        Lf, iLf = st.child(R, [e0], check=False, granter_field=F2())
        Lf2, iLf2 = st.child(R, [e0], check=False)
        res["f"], ctl_res["f"] = under(Lf, iR + iLf), under(Lf2, iR + iLf2)

        def m_chain(c1_grantee):
            C1, i1 = st.child(st.G, [e0], check=False, grantee=c1_grantee)
            L, iL = st.child(C1, [e0], check=False, granter_field=NOT_DECODING)
            return L, st.G_inc + i1 + iL
        res["m"], ctl_res["m"] = under(*m_chain(F2())), under(*m_chain(st.S.hash))

        Y = fresh()
        Rt, iRt = root_S(Y.hash)
        Lt, iLt = st.child(Rt, [e0], granter=Y, grantee=st.S.hash, check=False)
        iLt = [x for x in iLt if x["content_hash"] != Y.peer["content_hash"]]       # Y never carried
        res["t"] = under(Lt, iRt + iLt)
        C1, i1 = st.child(st.G, [e0], grantee=Y.hash, check=False)
        Lc, iLc = st.child(C1, [e0], granter=Y, grantee=st.S.hash, check=False)
        ctl_res["t"] = under(Lc, st.G_inc + i1 + iLc)
    finally:
        st.close()
    fmt, den = (400, "unsupported_content_hash_format"), (403, "capability_denied")
    want = {"s": (den, fmt), "f": (fmt, den), "m": (fmt, den), "t": (den, None)}
    arms, own = [], {}
    for k in ("s", "f", "m", "t"):
        w, wc = want[k]
        out, o = _exp(res[k], *w)
        if k == "t" and S.refused_as(res[k], 401, "unresolvable_grantee"):
            o = dict(o, note="401 unresolvable_grantee: grantees were resolved ahead of the passes (§5.5: pass 4)")
        arms.append((k, out, o))
        c = ctl_res[k]
        own[k] = "differed" if (S.refused_as(c, *wc) if wc else st.probe_ok(c)) else "same"
    return arms_result(arms, ctl(True, all(v == "differed" for v in own.values()),
                                 {k: _s(v) for k, v in ctl_res.items()}),
                       "the earlier pass decides in each pair", arm_controls=own)


@item("CORE-CHAIN-TIME-PASS-1", SEC, "capability/chain_unrepresentable_time_is_pass_1_after_collection (arm c)")
def chain_time_pass(ctx):
    """§5.2's chain step, §5.6 ingest: a temporal field that is not a primitive/uint is refused in pass 1, after the
    chain is collected and before pass 2; it is never validity, which follows scope and handler resolution. Two faults
    per arm, each arm with its own control (one fault removed)."""
    st = Seat(ctx, need=[NEED_PROBE])
    res, ctl_res = {}, {}
    try:
        st.antecedent()
        e0 = st.C0()

        def under(cap, inc, **kw):
            return st.call(st.probe_env(cap, inc, **kw))
        # (c) collection first: the negative link's own `parent` is under a format the peer does not run
        Xc, ic = st.child(st.G, [e0], check=False, expires_at=-1, parent_field=F2())
        Xc0, ic0 = st.child(st.G, [e0], check=False, expires_at=-1)
        res["c"], ctl_res["c"] = under(Xc, st.G_inc + ic), under(Xc0, st.G_inc + ic0)

        # (p) pass 1 before pass 2: the negative link is interior; the leaf's granter is under an unrun format
        def p_chain(**c1):
            C1, i1 = st.child(st.G, [e0], check=False, **c1)
            L, iL = st.child(C1, [e0], check=False, granter_field=F2())
            return L, st.G_inc + i1 + iL
        res["p"], ctl_res["p"] = under(*p_chain(expires_at=-1)), under(*p_chain())

        # (v) not validity: at a path resource admission refuses (after the chain step, before handler resolution,
        # scope and validity), a negative field is the chain's; an expired one is not
        bad = ["system/type/cnf\u0001x"]
        Xv, iv = st.child(st.G, [e0], check=False, expires_at=-1)
        Xe, ie = st.child(st.G, [e0], check=False, created_at=st.t0() - 20 * MIN, expires_at=st.t0() - 10 * MIN)
        res["v"], ctl_res["v"] = under(Xv, st.G_inc + iv, targets=bad), under(Xe, st.G_inc + ie, targets=bad)
    finally:
        st.close()
    want = {"c": (400, "unsupported_content_hash_format"), "p": (403, "capability_denied"),
            "v": (403, "capability_denied")}
    wctl = {"c": (403, "capability_denied"), "p": (400, "unsupported_content_hash_format"),
            "v": (400, "invalid_path")}
    arms, own = [], {}
    for k in ("c", "p", "v"):
        out, o = _exp(res[k], *want[k])
        if k == "v" and S.refused_as(res[k], 400, "invalid_path"):
            o = dict(o, note="400 invalid_path: the field was read after resource admission, where validity is (§5.2)")
        arms.append((k, out, o))
        own[k] = "differed" if S.refused_as(ctl_res[k], *wctl[k]) else "same"
    return arms_result(arms, ctl(True, all(v == "differed" for v in own.values()),
                                 {k: _s(v) for k, v in ctl_res.items()}),
                       "the unrepresentable time is pass 1's: after collection, before pass 2, never validity",
                       arm_controls=own)


# ================================================================ a key type the peer does not verify (§1.5)

# §1.5's table, (string, code, public-key bytes): allocated or Reserved codes no floor peer is required to verify, and
# the signature length each algorithm's signatures have. A Reserved key_type is one no peer supports (§1.5).
KEY_TYPES_NOT_FLOOR = (("ml-dsa-65", 3, 1952, 3309), ("ml-dsa-44", 5, 1312, 2420), ("ml-dsa-87", 6, 2592, 4627),
                       ("falcon-512", 7, 897, 666))
UNLISTED_KEY_TYPE = ("cnf-unlisted-key-type", None, 32, 64)   # a string §1.5's table does not list


class Unverifiable:
    """An identity whose key_type the peer does not verify: a system/peer with a key of the algorithm's size, and
    signatures of its length that nothing here can make (the peer refuses the key_type before reading them)."""

    def __init__(self, key_type, code, pk_len, sig_len):
        self.key_type, self.sig_len = key_type, sig_len
        self.peer = model.entity("system/peer", {"public_key": secrets.token_bytes(pk_len), "key_type": key_type})
        self.hash = self.peer["content_hash"]
        self.peer_id = None

    def sign_hash(self, h):
        return secrets.token_bytes(self.sig_len)

    def signature_entity(self, h, sig=None):
        return globals()["sig"](h, None, sig_bytes=sig or self.sign_hash(h), signer_hash=self.hash)


def unverified(st):
    """An Unverifiable under the first key type of KEY_TYPES_NOT_FLOOR the peer's hello does not declare it verifies
    (§4.5: `key_types` defaults to ["ed25519"])."""
    d = (st.s.first or {}).get("root", {}).get("data", {}) if isinstance(st.s.first, dict) else {}
    declared = d.get("key_types") if isinstance(d.get("key_types"), list) else ["ed25519"]
    for kt in KEY_TYPES_NOT_FLOOR:
        if kt[0] not in declared:
            return Unverifiable(*kt)
    raise Skip("precondition: the peer declares it verifies every key type this item would use")


class _Tampered:
    """An Ed25519 identity W whose signatures are 64 random bytes: W is verified, its signature does not verify."""

    def __init__(self, W):
        self.peer, self.hash, self.peer_id = W.peer, W.hash, W.peer_id

    def sign_hash(self, h):
        return secrets.token_bytes(64)

    def signature_entity(self, h, sig=None):
        return globals()["sig"](h, None, sig_bytes=sig or self.sign_hash(h), signer_hash=self.hash)


@item("CORE-KEYTYPE-AUTHOR-1", SEC, "security/keytype_author_unverifiable_400_unsupported_key_type (arms u, x)")
def keytype_author(ctx):
    """§1.5 Where this binds, §5.2 step 2: a request whose author's key_type the peer does not verify."""
    st = Seat(ctx, need=[NEED_PROBE])
    res, ctl_res = {}, {}
    try:
        st.antecedent()
        for k, U in (("u", unverified(st)), ("x", Unverifiable(*UNLISTED_KEY_TYPE))):
            res[k] = st.call(st.probe_env(st.G, st.G_inc, author=U))
            ctl_res[k] = st.call(st.probe_env(st.G, st.G_inc, author=U, drop=(U.hash,)))
            res[k + "_key_type"] = U.key_type
    finally:
        st.close()
    arms, own = [], {}
    for k in ("u", "x"):
        out, o = _exp(res[k], 400, "unsupported_key_type")
        arms.append((k, out, dict(o, key_type=res[k + "_key_type"])))
        own[k] = "differed" if S.refused_as(ctl_res[k], 401, "authentication_failed") else "same"
    return arms_result(arms, ctl(True, all(v == "differed" for v in own.values()),
                                 {k: _s(v) for k, v in ctl_res.items()}),
                       "an author whose key_type the peer does not verify: 400 unsupported_key_type", arm_controls=own)


@item("CORE-KEYTYPE-GRANTER-1", SEC, "security/keytype_granter_unverifiable_400_unsupported_key_type")
def keytype_granter(ctx):
    """§1.5 Where this binds, §5.5 pass 4: a delegating link whose single-sig granter's key_type the peer does not
    verify. Not the root: there root trust denies first (§1.5)."""
    from ..chain import fresh
    st = Seat(ctx, need=[NEED_PROBE])
    try:
        st.antecedent()
        e0 = st.C0()

        def chain_by(X):
            C1, i1 = st.child(st.G, [e0], grantee=X.hash, check=False)
            L, iL = st.child(C1, [e0], granter=X, grantee=st.S.hash, check=False)
            return L, st.G_inc + i1 + iL
        U = unverified(st)
        r = st.call(st.probe_env(*chain_by(U)))
        rc = st.call(st.probe_env(*chain_by(_Tampered(fresh()))))
    finally:
        st.close()
    out, o = _exp(r, 400, "unsupported_key_type")
    return Result(out, "a delegating granter whose key_type the peer does not verify: 400 unsupported_key_type"
                  if out == "PASS" else "not 400 unsupported_key_type", dict(o, key_type=U.key_type),
                  ctl(True, S.refused_as(rc, 403, "capability_denied"), {"ed25519_granter_bad_signature": _s(rc)}))


class NoKeyType(Unverifiable):
    """An identity entity that names no `key_type` string (§1.5): the member absent, or present and not text. Its
    signatures are random bytes; it verifies nothing."""

    def __init__(self, arm):
        d = {"public_key": secrets.token_bytes(32)}
        if arm == "n":
            d["key_type"] = 0                    # present, an unsigned integer: not a string
        self.key_type, self.sig_len = d.get("key_type"), 64
        self.peer = model.entity("system/peer", d)
        self.hash = self.peer["content_hash"]
        self.peer_id = None


@item("CORE-KEYTYPE-ABSENT-AUTHOR-1", SEC, "security/keytype_author_names_no_key_type_401")
def keytype_absent_author(ctx):
    """§1.5, §5.2 step 2: an author whose identity entity names no key_type string verifies nothing: 401."""
    st = Seat(ctx, need=[NEED_PROBE])
    res, ctl_res = {}, {}
    try:
        st.antecedent()
        for k in ("a", "n"):
            res[k] = st.call(st.probe_env(st.G, st.G_inc, author=NoKeyType(k)))
            # the control: the same request, the author's key_type a string §1.5 does not list
            ctl_res[k] = st.call(st.probe_env(st.G, st.G_inc, author=Unverifiable(*UNLISTED_KEY_TYPE)))
    finally:
        st.close()
    arms, own = [], {}
    for k in ("a", "n"):
        out, o = _exp(res[k], 401, "authentication_failed")
        if S.refused_as(res[k], 400, "unsupported_key_type"):
            o = dict(o, note="refused for its key type: §1.5 refuses none for naming no key_type string")
        arms.append((k, out, o))
        own[k] = "differed" if S.refused_as(ctl_res[k], 400, "unsupported_key_type") else "same"
    return arms_result(arms, ctl(True, all(v == "differed" for v in own.values()),
                                 {k: _s(v) for k, v in ctl_res.items()}),
                       "an author naming no key_type string: 401 authentication_failed", arm_controls=own)


@item("CORE-KEYTYPE-ABSENT-GRANTER-1", SEC, "security/keytype_granter_names_no_key_type_403_capability_denied")
def keytype_absent_granter(ctx):
    """§1.5, §5.5: a delegating link whose single-sig granter's identity entity names no key_type string: 403."""
    st = Seat(ctx, need=[NEED_PROBE])
    res, ctl_res = {}, {}
    try:
        st.antecedent()
        e0 = st.C0()

        def chain_by(X):
            C1, i1 = st.child(st.G, [e0], grantee=X.hash, check=False)
            L, iL = st.child(C1, [e0], granter=X, grantee=st.S.hash, check=False)
            return L, st.G_inc + i1 + iL
        for k in ("a", "n"):
            res[k] = st.call(st.probe_env(*chain_by(NoKeyType(k))))
            ctl_res[k] = st.call(st.probe_env(*chain_by(Unverifiable(*UNLISTED_KEY_TYPE))))
    finally:
        st.close()
    arms, own = [], {}
    for k in ("a", "n"):
        out, o = _exp(res[k], 403, "capability_denied")
        if S.refused_as(res[k], 400, "unsupported_key_type"):
            o = dict(o, note="refused for its key type: §1.5 refuses none for naming no key_type string")
        arms.append((k, out, o))
        own[k] = "differed" if S.refused_as(ctl_res[k], 400, "unsupported_key_type") else "same"
    return arms_result(arms, ctl(True, all(v == "differed" for v in own.values()),
                                 {k: _s(v) for k, v in ctl_res.items()}),
                       "a delegating granter naming no key_type string: 403 capability_denied", arm_controls=own)


@item("CORE-CHAIN-LINK-TYPE-1", SEC, "security/chain_presented_entity_of_another_type_403_capability_denied (arm l), "
      "security/chain_parent_link_of_another_type_403_capability_denied (arm m)")
def chain_link_type(ctx):
    """§5.5: "Every entity a chain collects is a `system/capability/token` [MUST]." A token's own fields, signed by its
    granter, under type primitive/any: (l) as the presented capability, (m) as the middle link."""
    st = Seat(ctx, need=[NEED_PROBE])
    try:
        st.antecedent()
        e0 = st.C0()

        def link(t):
            c, _ = st.child(st.G, [e0], check=False)
            X = model.entity(t, c["data"])
            return X, [X, sig(X["content_hash"], st.S), st.S.peer]
        res, ctl_res = {}, {}
        for k, t in (("l", "primitive/any"), ("l_ctl", TOKEN)):
            X, iX = link(t)
            (res if k == "l" else ctl_res)["l"] = st.call(st.probe_env(X, st.G_inc + iX))
        for k, t in (("m", "primitive/any"), ("m_ctl", TOKEN)):
            X, iX = link(t)
            L, iL = st.child(X, [e0], check=False)
            (res if k == "m" else ctl_res)["m"] = st.call(st.probe_env(L, st.G_inc + iX + iL))
    finally:
        st.close()
    arms = [(k,) + _exp(res[k], 403, "capability_denied") for k in ("l", "m")]
    own = {k: "differed" if st.probe_ok(ctl_res[k]) else "same" for k in ("l", "m")}
    return arms_result(arms, ctl(True, all(v == "differed" for v in own.values()),
                                 {k: _s(v) for k, v in ctl_res.items()}),
                       "a link of another type is 403 capability_denied", arm_controls=own)


@item("CORE-CHAIN-ATTENUATION-SCOPE-1", SEC, "")
def chain_attenuation_scope(ctx):
    B = ctx.ident2
    st = Seat(ctx, need=[NEED_PROBE])
    try:
        st.antecedent()
        p = st.p
        e0 = st.C0()
        C1, i1 = st.child(st.G, [e0])
        en = dict(e0, resources={"include": ["/%s/system/type/primitive/*" % p]})
        variants = {
            "h": ([dict(e0, handlers={"include": ["system/tree", "system/handler"]})], False),
            "o": ([dict(e0, operations={"include": ["get", "put"]})], False),
            "r": ([dict(e0, resources={"include": ["/%s/system/*" % p]})], False),
            "p": ([dict(e0, peers={"include": ["*"]})], False),
            "s": ([e0], True), "n": ([en], True), "k": ([e0, en], True),
        }
        res = {}
        for k, (g, adm) in variants.items():
            C2, i2 = st.child(C1, g, check=adm)
            res[k] = st.call(st.probe_env(C2, st.G_inc + i1 + i2))
        C2b, i2b = st.child(C1, [e0], grantee=B.hash)
        res["b"] = st.call(st.probe_env(C2b, st.G_inc + i1 + i2b, author=B))
    finally:
        st.close()
    arms = []
    for k in ("h", "o", "r", "p"):
        arms.append((k,) + _exp(res[k], 403, "capability_denied"))
    for k in ("s", "n", "k", "b"):
        arms.append((k, "PASS" if st.probe_ok(res[k]) else "FAIL", _s(res[k])))
    differed = all(code(res[k]) != code(res["s"]) for k in ("h", "o", "r", "p"))
    return arms_result(arms, ctl(True, differed, {"codes_by_arm": {k: code(res[k]) for k in res}}),
                       "no wider than the parent in every dimension")


@item("CORE-CHAIN-ATTENUATION-EXCLUDE-1", SEC, "")
def chain_attenuation_exclude(ctx):
    st = Seat(ctx, need=[NEED_PROBE])
    try:
        st.antecedent()
        p = st.p
        X1 = {"handlers": {"include": ["system/*"], "exclude": ["system/capability"]},
              "resources": {"include": ["/%s/system/type/*" % p], "exclude": ["/%s/system/type/primitive/bool" % p]},
              "operations": {"include": ["get", "put"], "exclude": ["put"]}}
        C1, i1 = st.child(st.G, [X1])
        ante = st.call(st.probe_env(C1, st.G_inc + i1))
        if not st.probe_ok(ante):
            raise Skip("the antecedent (PROBE under G -> C1 with X1 -> 200) did not hold: %r" % (_s(ante),))

        def drop_ex(dim):
            g = dict(X1)
            g[dim] = {"include": X1[dim]["include"]}
            return g
        moved = dict(X1, resources={"include": ["/%s/system/type/primitive/string" % p]})
        variants = {"h": [drop_ex("handlers")], "r": [drop_ex("resources")], "o": [drop_ex("operations")],
                    "s": [X1, moved]}
        res = {}
        for k, g in variants.items():
            C2, i2 = st.child(C1, g, check=False)
            res[k] = st.call(st.probe_env(C2, st.G_inc + i1 + i2))
        C2c, i2c = st.child(C1, [X1])
        cc = st.call(st.probe_env(C2c, st.G_inc + i1 + i2c))
        add = dict(X1, resources={"include": X1["resources"]["include"],
                                  "exclude": X1["resources"]["exclude"] + ["/%s/system/type/primitive/int" % p]})
        C2a, i2a = st.child(C1, [add])
        ca = st.call(st.probe_env(C2a, st.G_inc + i1 + i2a))
        # (wd): the parent's resources exclude widened to every peer's `bool` (§5.6: "or widen one")
        wid = dict(X1, resources={"include": X1["resources"]["include"],
                                  "exclude": ["/*/system/type/primitive/bool"]})
        C2w, i2w = st.child(C1, [wid], check=False)
        cw = st.call(st.probe_env(C2w, st.G_inc + i1 + i2w))
    finally:
        st.close()
    arms = [(k,) + _exp(res[k], 403, "capability_denied") for k in ("h", "r", "o", "s")]
    return arms_result(arms, ctl(True, st.probe_ok(cc) and st.probe_ok(ca) and st.probe_ok(cw),
                                 {"c_X1": _s(cc), "a_added_exclude": _s(ca), "wd_widened_exclude": _s(cw)}),
                       "a child inherits every exclude of the parent scope that covers it")


@item("CORE-CHAIN-ATTENUATION-EXPIRY-1", SEC, "")
def chain_attenuation_expiry(ctx):
    st = Seat(ctx, need=[NEED_PROBE])
    try:
        st.antecedent()
        e0 = [st.C0()]
        E1 = st.LIVE_L
        C1, i1 = st.child(st.G, e0, expires_at=E1)
        Ca, ia = st.child(C1, e0, expires_at=E1 + 1, check=False)
        ra = st.call(st.probe_env(Ca, st.G_inc + i1 + ia))
        Cn, in_ = st.child(C1, e0, omit=("expires_at",), check=False)
        rn = st.call(st.probe_env(Cn, st.G_inc + i1 + in_))
        Ce, ie = st.child(C1, e0, expires_at=E1)
        ce = st.call(st.probe_env(Ce, st.G_inc + i1 + ie))
        cn = None
        if "expires_at" not in st.G["data"]:
            C1n, i1n = st.child(st.G, e0, omit=("expires_at",))
            C2n, i2n = st.child(C1n, e0, omit=("expires_at",))
            cn = st.call(st.probe_env(C2n, st.G_inc + i1n + i2n))
    finally:
        st.close()
    arms = [("a",) + _exp(ra, 403, "capability_denied"), ("n",) + _exp(rn, 403, "capability_denied")]
    c = {"e_equal": _s(ce)}
    ok = st.probe_ok(ce)
    if cn is not None:
        c["n_prime"] = _s(cn)
        ok = ok and st.probe_ok(cn)
    else:
        c["n_prime"] = "not driven: G carries expires_at (the item: only constructible at a posture whose G has none)"
    return arms_result(arms, ctl(True, ok, c), "a child may not outlive its parent")


@item("CORE-CHAIN-ATTENUATION-ALLOWANCES-1", SEC, "")
def chain_attenuation_allowances(ctx):
    st = Seat(ctx, need=[NEED_PROBE])
    try:
        st.antecedent()
        e0 = st.C0()
        have = set()
        for g in st.G["data"].get("grants", []):
            if isinstance(g, dict) and isinstance(g.get("allowances"), dict):
                have |= set(g["allowances"])
        k = "cnf-allowance"
        while k in have:
            k += "-x"
        withk = dict(e0, allowances={k: 1})
        empty = dict(e0, allowances={})
        Cl, il = st.child(st.G, [withk], check=False)
        rl = st.call(st.probe_env(Cl, st.G_inc + il))
        C1, i1 = st.child(st.G, [e0])
        C2, i2 = st.child(C1, [withk], check=False)
        ri = st.call(st.probe_env(C2, st.G_inc + i1 + i2))
        ctrl = {}
        Cl0, il0 = st.child(st.G, [e0])
        ctrl["l_removed"] = st.call(st.probe_env(Cl0, st.G_inc + il0))
        Cle, ile = st.child(st.G, [empty], check=False)
        ctrl["l_empty"] = st.call(st.probe_env(Cle, st.G_inc + ile))
        C20, i20 = st.child(C1, [e0])
        ctrl["i_removed"] = st.call(st.probe_env(C20, st.G_inc + i1 + i20))
        C2e, i2e = st.child(C1, [empty], check=False)
        ctrl["i_empty"] = st.call(st.probe_env(C2e, st.G_inc + i1 + i2e))
    finally:
        st.close()
    arms = [("l",) + _exp(rl, 403, "capability_denied"), ("i",) + _exp(ri, 403, "capability_denied")]
    return arms_result(arms, ctl(True, all(st.probe_ok(v) for v in ctrl.values()), {k: _s(v) for k, v in ctrl.items()}),
                       "a child may not add an allowances key")


@item("CORE-AUTHZ-GRANT-UNREADABLE-1", SEC, "")
def authz_grant_unreadable(ctx):
    st = Seat(ctx, need=[NEED_PROBE, ("system/capability", "request", None)])
    try:
        st.antecedent()
        e0 = st.C0()
        E1 = {"handlers": {"include": ["system/capability"]}, "resources": {"include": []},
              "operations": {"include": ["request"]}}
        Cq, iq = st.child(st.G, [E1, e0])
        ante = st.request_mint([e0], cap=Cq, inc=st.G_inc + iq)
        tok = issued_token(ante)
        if tok is None or tok["data"].get("grants") != [e0]:
            raise Skip("the antecedent (request [E0] under Cq -> 200, issued grants equal [E0]) did not hold: %r"
                       % (_s(ante),))
        arms_g = {"o": {k: v for k, v in e0.items() if k != "operations"},
                  "h": {k: v for k, v in e0.items() if k != "handlers"},
                  "nl": dict(e0, operations=None), "c": dict(e0, constraints=5), "c2": dict(e0, constraints=[]),
                  "a": dict(e0, allowances="x")}
        res = {}
        for k, g in arms_g.items():
            C, ic = st.child(st.G, [g], check=False)
            res[k] = st.call(st.probe_env(C, st.G_inc + ic))
        E1n = {k: v for k, v in E1.items() if k != "resources"}
        Cqn, iqn = st.child(st.G, [E1n, e0], check=False)
        res["rn"] = st.request_mint([e0], cap=Cqn, inc=st.G_inc + iqn)
        ctrl = {}
        for k, g in (("e0", e0), ("c_prime", dict(e0, constraints={})), ("a_prime", dict(e0, allowances={}))):
            C, ic = st.child(st.G, [g], check=False)
            ctrl[k] = st.call(st.probe_env(C, st.G_inc + ic))
    finally:
        st.close()
    arms = [(k,) + _exp(res[k], 403, "capability_denied") for k in ("o", "h", "nl", "c", "c2", "a", "rn")]
    ok = all(st.probe_ok(v) for v in ctrl.values())
    return arms_result(arms, ctl(True, ok, dict({k: _s(v) for k, v in ctrl.items()}, rn_prime=_s(ante))),
                       "an unreadable grant satisfies nothing")


@item("CORE-EXCLUDE-UNMATCHABLE-1", SEC, "")
def exclude_unmatchable(ctx):
    st = Seat(ctx, need=[NEED_PROBE, ("system/tree", "put", "cnf/secret")])
    try:
        st.antecedent()
        p = st.p
        secret = "/%s/cnf/secret" % p
        Es = test_entity("secret")
        rp = st.tree_put(secret, Es)
        rg = st.tree_get(secret)
        if not (S.answered_ok(rp) and S.answered_ok(rg) and rg.result.get("content_hash") == Es["content_hash"]):
            raise Skip("setup: Es could not be bound at %s and read back under G: %r" % (secret, [_s(rp), _s(rg)]))
        base = {"handlers": {"include": ["system/tree"]}, "operations": {"include": ["get"]}}

        def ch(exclude):
            res_ = {"include": ["/*/*"]}
            if exclude is not None:
                res_["exclude"] = exclude
            return st.child(st.G, [dict(base, resources=res_)], check=False)
        Cu, iu = ch(["*/cnf/secret"])
        Cw, iw = ch(["/*/cnf/secret"])
        Cn, in_ = ch(None)
        u1 = st.call(st.authored(Cu, st.G_inc + iu, targets=[secret]))
        u2 = st.call(st.probe_env(Cu, st.G_inc + iu))
        w1 = st.call(st.authored(Cw, st.G_inc + iw, targets=[secret]))
        w2 = st.call(st.probe_env(Cw, st.G_inc + iw))
        n1 = st.call(st.authored(Cn, st.G_inc + in_, targets=[secret]))
    finally:
        st.close()
    arms = [("u1",) + _exp(u1, 403, "capability_denied"), ("u2",) + _exp(u2, 403, "capability_denied")]
    ok = S.refused_as(w1, 403, "capability_denied") and st.probe_ok(w2) and S.answered_ok(n1) and \
        n1.result.get("content_hash") == Es["content_hash"]
    return arms_result(arms, ctl(True, ok, {"w1": _s(w1), "w2": _s(w2), "n1": _s(n1)}),
                       "an unmatchable exclude invalidates the link")


@item("CORE-CHAIN-NEVER-MATCH-1", SEC, "")
def chain_never_match(ctx):
    st = Seat(ctx, need=[NEED_PROBE])
    try:
        st.antecedent()
        p = st.p
        e0 = st.C0()
        ri_g = dict(e0, resources={"include": ["/%s/system/type/*" % p, "*/cnf/x"]})
        variants = {"ri": ri_g,
                    "rd": dict(e0, resources={"include": ["/%s/system/type/*" % p, "../cnf"]}),
                    "hi": dict(e0, handlers={"include": ["system/tree", "./cnf"]}),
                    "he": dict(e0, handlers={"include": ["system/tree"], "exclude": ["../cnf"]}),
                    "re": dict(e0, resources={"include": ["/%s/system/type/*" % p], "exclude": ["*/cnf/x"]})}
        res = {}
        for k, g in variants.items():
            C, ic = st.child(st.G, [g], check=False)
            res[k] = st.call(st.probe_env(C, st.G_inc + ic))
        C1, i1 = st.child(st.G, [ri_g], check=False)
        C2, i2 = st.child(C1, [e0], check=False)
        res["i"] = st.call(st.probe_env(C2, st.G_inc + i1 + i2))
        rn_g = dict(e0, resources={"include": ["/*/*"]})
        Crn, irn = st.child(st.G, [dict(rn_g, resources={"include": ["/*/*"], "exclude": ["*/cnf/x"]})], check=False)
        res["rn"] = st.call(st.authored(Crn, st.G_inc + irn))          # PROBE with no `resource` member
        # (rn0): capability:request with no `resource`, the sentinel in the exclude of the entry that admits the
        # dispatch. No matcher reads it (resource unchecked at dispatch, request touches no path): only §5.5's loop.
        E1 = {"handlers": {"include": ["system/capability"]}, "resources": {"include": []},
              "operations": {"include": ["request"]}}
        rn0_ok = covers(st.G["data"], p, p, "system/capability", "request")
        if rn0_ok:
            E1x = dict(E1, resources={"include": [], "exclude": ["*/cnf/x"]})
            Crn0, irn0 = st.child(st.G, [E1x, e0], check=False)
            res["rn0"] = st.request_mint([e0], cap=Crn0, inc=st.G_inc + irn0)
            Cq0, iq0 = st.child(st.G, [E1, e0], check=False)
            rn0c = st.request_mint([e0], cap=Cq0, inc=st.G_inc + iq0)
        # controls: the sentinel removed
        ctrl = {}
        C, ic = st.child(st.G, [dict(e0, resources={"include": ["/%s/system/type/*" % p]})])
        ctrl["ri_rd_hi_he_re_removed"] = st.call(st.probe_env(C, st.G_inc + ic))
        C1c, i1c = st.child(st.G, [e0])
        C2c, i2c = st.child(C1c, [e0])
        ctrl["i_prime"] = st.call(st.probe_env(C2c, st.G_inc + i1c + i2c))
        Cq, iq = st.child(st.G, [rn_g])
        rnc = st.call(st.authored(Cq, st.G_inc + iq))
        Cop, iop = st.child(st.G, [dict(e0, operations={"include": ["get"], "exclude": ["*/apply"]})], check=False)
        ctrl["op"] = st.call(st.probe_env(Cop, st.G_inc + iop))
    finally:
        st.close()
    arms = [(k,) + _exp(res[k], 403, "capability_denied") for k in ("ri", "rd", "hi", "he", "re", "i", "rn")]
    cobs = dict({k: _s(v) for k, v in ctrl.items()}, rn_prime=_s(rnc))
    ok = all(st.probe_ok(v) for v in ctrl.values()) and S.answered_ok(rnc)
    if not rn0_ok:
        arms.append(("rn0", "SKIP", {"precondition": "G does not cover system/capability:request"}))
    else:
        tok = issued_token(rn0c)
        cobs["rn0_prime"] = _s(rn0c)
        if tok is not None and tok["data"].get("grants") == [e0]:
            arms.append(("rn0",) + _exp(res["rn0"], 403, "capability_denied"))
        else:
            arms.append(("rn0", "SKIP", {"precondition": "(rn0') request [E0] under [E1, E0] did not answer 200 "
                                                         "with grants [E0]", "rn0": _s(res["rn0"])}))
    return arms_result(arms, ctl(True, ok, cobs), "a NEVER_MATCH handlers or resources pattern invalidates the link")


# ================================================================ delegation caveats

@item("CORE-CHAIN-NO-DELEGATION-1", SEC, "")
def chain_no_delegation(ctx):
    st = Seat(ctx, need=[NEED_PROBE])
    try:
        st.antecedent()
        e0 = [st.C0()]
        C1, i1 = st.child(st.G, e0, delegation_caveats={"no_delegation": True})
        C2, i2 = st.child(C1, e0, check=False)
        C3, i3 = st.child(C2, e0, check=False)
        rd = st.call(st.probe_env(C2, st.G_inc + i1 + i2))
        rdd = st.call(st.probe_env(C3, st.G_inc + i1 + i2 + i3))
        cu = st.call(st.probe_env(C1, st.G_inc + i1))
        C1f, i1f = st.child(st.G, e0, delegation_caveats={"no_delegation": False})
        C2f, i2f = st.child(C1f, e0, check=False)
        cf = st.call(st.probe_env(C2f, st.G_inc + i1f + i2f))
    finally:
        st.close()
    arms = [("d",) + _exp(rd, 403, "capability_denied"), ("dd",) + _exp(rdd, 403, "capability_denied")]
    return arms_result(arms, ctl(True, st.probe_ok(cu) and st.probe_ok(cf), {"u_leaf": _s(cu), "f_false": _s(cf)}),
                       "no_delegation: the link is usable, nothing below it is admitted")


@item("CORE-CHAIN-MAX-DEPTH-1", SEC, "")
def chain_max_depth(ctx):
    st = Seat(ctx, need=[NEED_PROBE])
    try:
        st.antecedent()
        e0 = [st.C0()]

        def under(depth, n):
            C1, i1 = st.child(st.G, e0, delegation_caveats={"max_delegation_depth": depth})
            out, inc, parent = [C1], st.G_inc + i1, C1
            for _ in range(n):
                c, ic = st.child(parent, e0, check=False)
                out.append(c)
                inc = inc + ic
                parent = c
            return out, inc
        (w, iw) = under(1, 1)
        rw = st.call(st.probe_env(w[-1], iw))
        (x, ix) = under(1, 2)
        rx = st.call(st.probe_env(x[-1], ix))
        (z, iz) = under(0, 1)
        rz = st.call(st.probe_env(z[-1], iz))
        (xw, ixw) = under(2, 2)
        cx = st.call(st.probe_env(xw[-1], ixw))
        (zz, izz) = under(0, 0)
        cz = st.call(st.probe_env(zz[-1], izz))
    finally:
        st.close()
    arms = [("w", "PASS" if st.probe_ok(rw) else "FAIL", _s(rw)), ("x",) + _exp(rx, 403, "capability_denied"),
            ("z",) + _exp(rz, 403, "capability_denied")]
    ok = st.probe_ok(cx) and st.probe_ok(cz) and code(rw) != code(rx)
    return arms_result(arms, ctl(True, ok, {"x_prime_depth_2": _s(cx), "z_prime_leaf": _s(cz),
                                            "w_vs_x": [code(rw), code(rx)]}),
                       "max_delegation_depth counted from the leaf")


@item("CORE-CHAIN-MAX-TTL-1", SEC, "")
def chain_max_ttl(ctx):
    st = Seat(ctx, need=[NEED_PROBE])
    try:
        st.antecedent()
        e0 = [st.C0()]
        t0 = st.t0()
        C1, i1 = st.child(st.G, e0, delegation_caveats={"max_delegation_ttl": 1800000}, expires_at=st.LIVE_L)

        def c2(**kw):
            C2, i2 = st.child(C1, e0, check=False, **kw)
            return st.call(st.probe_env(C2, st.G_inc + i1 + i2))
        c = t0 - 10 * MIN
        rx = c2(created_at=c, expires_at=c + 1800001)
        rb = c2(created_at=t0 - 60 * MIN, expires_at=t0 + 5 * MIN)
        rn = c2(created_at=c, omit=("expires_at",))
        ceq = c2(created_at=c, expires_at=c + 1800000)
        cb = c2(created_at=c, expires_at=t0 + 5 * MIN)
    finally:
        st.close()
    arms = [("x",) + _exp(rx, 403, "capability_denied"), ("b",) + _exp(rb, 403, "capability_denied"),
            ("n",) + _exp(rn, 403, "capability_denied"),
            ("eq", "PASS" if st.probe_ok(ceq) else "FAIL", {"eq": _s(ceq)})]
    if S.answered_ok(rb):
        arms[1][2]["note"] = "200 on (b) is FAIL: the lifetime was measured from now"
    if "expires_at" in st.G["data"]:
        arms[2][2]["note"] = "scored, but does not discriminate here: C1 expires, so (n) also fails §5.6's nil-vs-finite rule"
    return arms_result(arms, ctl(True, st.probe_ok(cb), {"b_prime": _s(cb)}),
                       "max_delegation_ttl measured from created_at")


# ================================================================ validity

@item("CORE-CHAIN-ORDER-VALIDITY-1", SEC, "")
def chain_order_validity(ctx):
    st = Seat(ctx, need=[NEED_PROBE])
    try:
        st.antecedent()
        e0 = [st.C0()]
        t0 = st.t0()
        ge = st.G["data"].get("expires_at")
        arms, ctrl = [], {}
        if isinstance(ge, int) and ge < t0 + HOUR:
            arms.append(("f", "SKIP", {"precondition": "G expires before t0 + 1 h, so C1 with expires_at = t0 + 1 h "
                                                       "is not constructible"}))
        else:
            C1, i1 = st.child(st.G, e0, expires_at=t0 + HOUR)
            C2f, i2f = st.child(C1, e0, created_at=t0 + 30 * MIN, expires_at=t0 + 2 * 24 * HOUR, check=False)
            rf = st.call(st.probe_env(C2f, st.G_inc + i1 + i2f))
            out, o = _exp(rf, 403, "capability_denied")
            if S.refused_as(rf, 403, "capability_not_yet_valid"):
                o["note"] = "capability_not_yet_valid on (f) is FAIL"
            arms.append(("f", out, o))
            C2c, i2c = st.child(C1, e0, created_at=t0 + 30 * MIN, expires_at=t0 + 50 * MIN, check=False)
            ctrl["f_prime"] = st.call(st.probe_env(C2c, st.G_inc + i1 + i2c))
        C1e, i1e = st.child(st.G, e0, created_at=t0 - 3 * HOUR, expires_at=t0 - 2 * HOUR)
        C2e, i2e = st.child(C1e, e0, created_at=t0 - 3 * HOUR, expires_at=t0 - HOUR, check=False)
        re_ = st.call(st.probe_env(C2e, st.G_inc + i1e + i2e))
        C2m, i2m = st.child(C1e, e0, created_at=t0 - 3 * HOUR, expires_at=t0 + HOUR, check=False)
        rm = st.call(st.probe_env(C2m, st.G_inc + i1e + i2m))
        C2ec, i2ec = st.child(C1e, e0, created_at=t0 - 3 * HOUR, expires_at=t0 - 2 * HOUR, check=False)
        ctrl["e_prime"] = st.call(st.probe_env(C2ec, st.G_inc + i1e + i2ec))
    finally:
        st.close()
    for name, r in (("e", re_), ("m", rm)):
        out, o = _exp(r, 403, "capability_denied")
        if S.refused_as(r, 403, "capability_expired"):
            o["note"] = "capability_expired on (%s) is FAIL" % name
        arms.append((name, out, o))
    live = {"e_prime": S.refused_as(ctrl["e_prime"], 403, "capability_expired")}
    if "f_prime" in ctrl:
        live["f_prime"] = S.refused_as(ctrl["f_prime"], 403, "capability_not_yet_valid")
    return arms_result(arms, ctl(True, all(live.values()), {"validity_live": live,
                                                            "controls": {k: _s(v) for k, v in ctrl.items()}}),
                       "outliving the parent is refused at the chain step, ahead of validity")


@item("CORE-AUTHZ-EXPIRED-WRITE-1", SEC, "")
def authz_expired_write(ctx):
    st = Seat(ctx, need=[("system/tree", "put", "cnf/x"), ("system/tree", "get", "cnf/x")])
    try:
        t0 = st.t0()
        P = "/%s/cnf/w/%s" % (st.p, secrets.token_hex(6))
        before, _ = get_hash(st, P)
        if before[0] != "none":
            raise Skip("setup: the fresh path P is not unbound under G: %r" % (before,))
        g = {"handlers": {"include": ["system/tree"]}, "resources": {"include": ["/%s/cnf/*" % st.p]},
             "operations": {"include": ["put", "get"]}}
        Ce, ie = st.child(st.G, [g], created_at=t0 - 2 * HOUR, expires_at=st.PAST_L)
        E = test_entity("expired-write")
        put = model.entity("system/tree/put-request", {"entity": E})
        rw = st.call(st.authored(Ce, st.G_inc + ie, operation="put", targets=[P], params=put))
        after, _ = get_hash(st, P)
        Cl, il = st.child(st.G, [g], created_at=t0 - 2 * HOUR, expires_at=st.LIVE_L)
        rc = st.call(st.authored(Cl, st.G_inc + il, operation="put", targets=[P], params=put))
        after_c, _ = get_hash(st, P)
    finally:
        st.close()
    out, o = _exp(rw, 403, "capability_expired")
    o["read_back"] = after[0]
    if after[0] != "none":
        out = "FAIL"
    ok = S.answered_ok(rc) and after_c == ("hash", E["content_hash"])
    return arms_result([("put", out, o)], ctl(True, ok, {"put_under_Cl": _s(rc), "read_back": after_c[0]}),
                       "a write under an expired capability: 403 capability_expired, nothing written")


# ================================================================ a hash put cannot decode

@item("CORE-TREE-PUT-HASH-MALFORMED-1", SEC, "")
def tree_put_hash_malformed(ctx):
    st = Seat(ctx, need=[("system/tree", "put", "cnf/x"), ("system/tree", "get", "cnf/x")])
    try:
        P = "/%s/cnf/h/%s" % (st.p, secrets.token_hex(6))

        def put(X):
            ent = {"type": "primitive/any", "data": {}, "content_hash": X}
            r = st.call(st.authored(st.G, st.G_inc, operation="put", targets=[P],
                                    params=model.entity("system/tree/put-request", {"entity": ent})))
            rb, _ = get_hash(st, P)
            return r, rb
        res = {k: put(X) for k, X in (("b0", H00), ("b2", H02), ("w", b"\x00" + secrets.token_bytes(31)))}
        cf = put(F2())
        true = model.content_hash("primitive/any", {})
        cok = put(true)
    finally:
        st.close()

    def coded(r, status, c):
        """Signed, coded, and naming the put's envelope: §5.2 judges a hash inside `params.data` at its operation, so
        the refusal is put admission's and names its request (CSF-97, decided by 0.8.4.14)."""
        return S.refused_as(r, status, c)
    arms = []
    for k in ("b0", "b2", "w"):
        r, rb = res[k]
        o = dict(_s(r), read_back=rb[0])
        out = "PASS" if coded(r, 400, "invalid_request") and rb[0] == "none" else "FAIL"
        if isinstance(r, S.Response) and r.status == 400 and r.code == "invalid_request" and not r.names_sent:
            o["note"] = "a refusal that does not name the put's envelope by `request` is FAIL (CSF-97, decided)"
        if k == "b2" and isinstance(r, S.Response) and r.code == "unsupported_content_hash_format":
            o["note"] = "400 unsupported_content_hash_format on (b2) is FAIL"
        arms.append((k, out, o))
    ok = coded(cf[0], 400, "unsupported_content_hash_format") and cf[1][0] == "none" and \
        S.answered_ok(cok[0]) and cok[1] == ("hash", true)
    return arms_result(arms, ctl(True, ok, {"f_F2": dict(_s(cf[0]), read_back=cf[1][0]),
                                            "ok_true_hash": dict(_s(cok[0]), read_back=cok[1][0])}),
                       "a put entity whose content_hash does not decode: 400 invalid_request, nothing written")
