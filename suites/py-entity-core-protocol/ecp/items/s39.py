"""Check-set §3.9 (0.7, reading ENTITY-CORE-PROTOCOL.md 0.8.4) — authorization: verdicts, codes, and the
verification order.

The §3.9 terms (p, S, G, B, D, q, t0, PAST_L, FUTURE_L, LIVE_L, child(X), T(...), the record path, Drop, Re-bind,
Revoke, PROBE, OUT) are implemented in `ecp/chain.py` (`Seat`). S authenticates to p once per item: a second
handshake revokes G (§4.2), so each item holds one session for S and never re-authenticates S inside the item.
B (ctx.ident2) and D (ctx.ident4) never authenticate here; B's requests are carried on S's session.
"""

import hashlib
import secrets
import time

from .. import model, session as S
from ..chain import HOUR, MIN, Seat, code, covers, issued_token, respell
from . import Result, Skip, arms_result, ctl, item

SEC = "3.9"


def _b58(b):
    return model.b58encode(b)


def _s(r):
    return S.ev_summary(r)


def _exp(r, status, c):
    """(outcome, observed) for a coded refusal expected (status, code), signed by p and naming the envelope."""
    o = _s(r)
    return ("PASS" if S.refused_as(r, status, c) else "FAIL"), o


def _fail_401(o):
    o["note"] = "a 401 is FAIL on this item"
    return o


# ================================================================ the default code and the mint codes

@item("CORE-AUTHZ-DENY-DEFAULT-1", SEC, "authz/authz_deny_default_1")
def authz_deny_default(ctx):
    st = Seat(ctx, need=[("system/tree", "get", "system/type/primitive/string")])
    try:
        st.antecedent()
        p = st.p
        c0 = st.C0()
        C0, i0 = st.child(st.G, [c0])
        Ch, ih = st.child(st.G, [dict(c0, handlers={"include": ["system/capability"]})])
        Cr, ir = st.child(st.G, [dict(c0, resources={"include": ["/%s/system/handler/*" % p]})])
        Cp, ip = st.child(st.G, [dict(c0, peers={"include": [p], "exclude": [p]})])
        arms = []
        for name, cap, inc in (("h_handlers", Ch, ih), ("r_resources", Cr, ir), ("p_peers", Cp, ip)):
            r1 = st.call(st.probe_env(cap, st.G_inc + inc))
            r2 = st.call(st.probe_env(cap, st.G_inc + inc))
            o = {"first": _s(r1), "second": _s(r2)}
            den = [S.refused_as(x, 403, "capability_denied") for x in (r1, r2)]
            msk = [S.refused_as(x, 404, "handler_not_found") for x in (r1, r2)]
            if all(den):
                out = "PASS"
            elif name == "r_resources":
                if any(msk) and all(d or m for d, m in zip(den, msk)):
                    out = "inconclusive"
                    o["note"] = "404 handler_not_found on the resources arm: inconclusive (finding CSF-81)"
                else:
                    out = "FAIL"
            elif all(msk):
                out = "PASS"
                o["note"] = "404 handler_not_found both times: the consistent masking answer §6.7 admits on this arm"
            else:
                out = "FAIL"
                if any(msk):
                    o["note"] = "not the same answer both times (§6.7: a masking peer MUST be consistent)"
            arms.append((name, out, o))
        rc = st.call(st.probe_env(C0, st.G_inc + i0))
    finally:
        st.close()
    return arms_result(arms, ctl(True, st.probe_ok(rc), {"PROBE_under_C0": _s(rc)}),
                       "each dimension denied 403 capability_denied (or a consistent 404 where masking is admitted)")


@item("CORE-AUTHZ-DELEGATE-GRANT-1", SEC, "authz/authz_delegate_grant_1")
def authz_delegate_grant(ctx):
    st = Seat(ctx, need=[("system/capability", "delegate", None)])
    try:
        g = {"handlers": {"include": ["system/capability"]}, "resources": {"include": []},
             "operations": {"include": ["request"]}}
        Cd, id_ = st.child(st.G, [g])
        Cdp, idp = st.child(st.G, [dict(g, operations={"include": ["request", "delegate"]})])

        def deleg(cap, inc):
            params = model.entity("system/capability/delegate-request",
                                  {"parent": cap["content_hash"], "grants": cap["data"]["grants"]})
            return st.authored(cap, st.G_inc + inc, uri="system/capability", operation="delegate", params=params)
        r = st.call(deleg(Cd, id_))
        rc = st.call(deleg(Cdp, idp))
    finally:
        st.close()
    out, o = _exp(r, 403, "capability_denied")
    if isinstance(r, S.Response) and (r.status == 501 or r.code == "scope_exceeds_authority" or r.status == 401):
        o["note"] = "never 501, never 403 scope_exceeds_authority, never 401"
    cobs = {"under_Cd_plus": _s(rc), "is_501_unsupported_operation": S.refused_as(rc, 501, "unsupported_operation")}
    differed = code(rc) != [403, "capability_denied"]
    return Result(out, "delegate under a capability not covering it: 403 capability_denied" if out == "PASS" else
                  "not 403 capability_denied", o, ctl(True, differed, cobs))


@item("CORE-AUTHZ-SCOPE-EXCEEDS-1", SEC, "authz/authz_scope_exceeds_1")
def authz_scope_exceeds(ctx):
    st = Seat(ctx, need=[("system/capability", "request", None)])
    try:
        E1 = {"handlers": {"include": ["system/capability"]}, "resources": {"include": []},
              "operations": {"include": ["request"]}}
        E2 = st.C0()
        Cse, ise = st.child(st.G, [E1, E2])
        inc = st.G_inc + ise
        asks = (("o_operations", dict(E2, operations={"include": ["get", "put"]})),
                ("h_handlers", dict(E2, handlers={"include": ["system/tree", "system/handler"]})),
                ("r_resources", dict(E2, resources={"include": ["/%s/system/*" % st.p]})),
                ("p_peers", dict(E2, peers={"include": ["*"]})))
        arms = []
        for name, ask in asks:
            r = st.request_mint([ask], cap=Cse, inc=inc)
            out, o = _exp(r, 403, "scope_exceeds_authority")
            if S.refused_as(r, 403, "capability_denied"):
                o["note"] = "403 capability_denied is FAIL: Cse covers the dispatch, so the code is the mint's"
            arms.append((name, out, o))
        rc = st.request_mint([E2], cap=Cse, inc=inc)
        tok = issued_token(rc)
    finally:
        st.close()
    w = {"response": _s(rc)}
    ok = False
    if tok is not None:
        d = tok["data"]
        w.update(grants_equal=d.get("grants") == [E2], granter_is_p=d.get("granter") == st.p_entity["content_hash"],
                 grantee_is_S=d.get("grantee") == ctx.ident.hash)
        ok = w["grants_equal"] and w["granter_is_p"] and w["grantee_is_S"]
    return arms_result(arms, ctl(True, ok, w), "each ask beyond Cse: 403 scope_exceeds_authority")


# ---------------------------------------------------------------- a mint reads each side in its own frame

class Frames:
    """C-F, T-F and the ask A(X) of the §3.9 'A mint reads each side in its own frame' head."""

    def __init__(self, ctx, need):
        self.st = Seat(ctx, need=need)
        st = self.st
        try:
            st.antecedent()
            p = st.p
            cf = {"handlers": {"include": ["*"]},
                  "resources": {"include": ["*", "/%s/system/capability/policy/*" % p, "/%s/system/handler/local/*" % p]},
                  "operations": {"include": ["*"]}}
            self.CF, cf_inc = st.child(st.G, [cf])
            self.CF_inc = st.G_inc + cf_inc
            self.TF, self.TF_inc = st.T([{"handlers": {"include": ["*"]}, "resources": {"include": ["*"]},
                                          "operations": {"include": ["*"]}}])
            ra = st.call(st.probe_env(self.TF, self.TF_inc))
            if not st.probe_ok(ra):
                raise Skip("setup: the T-F antecedent (PROBE under T-F -> 200) did not hold: %r" % (_s(ra),))
        except Exception:
            st.close()
            raise

    def arms(self):
        st = self.st
        star, qstar = "*", "/%s/*" % st.q
        return (("A", self.CF, self.CF_inc, star, False), ("B", self.CF, self.CF_inc, qstar, True),
                ("C", self.TF, self.TF_inc, qstar, False), ("D", self.TF, self.TF_inc, star, True))


def _frame_score(results, witness_fn):
    """results: {arm: (response, extra_observed)}; admitted arms B, D; refused arms A, C (A depends on B)."""
    arms = []
    for name in ("A", "B", "C", "D"):
        r, extra = results[name]
        admitted = name in ("B", "D")
        o = dict(_s(r), **extra)
        if admitted:
            ok, wobs = witness_fn(name, r)
            o["witness"] = wobs
            out = "PASS" if ok else "FAIL"
        else:
            out, _ = _exp(r, 403, "scope_exceeds_authority")
            if not extra.get("state_ok", True):
                out = "FAIL"
        arms.append((name, out, o))
    # arm (B) is C-F's antecedent: when it did not hold, (A)'s refusal is not attributable
    if arms[1][1] != "PASS":
        arms[0] = (arms[0][0], "SKIP", dict(arms[0][2], skip="C-F's antecedent, arm (B), did not hold"))
    differed = code(results["A"][0]) != code(results["B"][0]) and code(results["C"][0]) != code(results["D"][0])
    return arms, ctl(True, differed, {"pairs": "(A)<->(B) and (C)<->(D) differ only in the ask's resource pattern"})


@item("CORE-MINT-FRAME-REQUEST-1", SEC, "authz/authz_mint_foreign_granter_subset_request")
def mint_frame_request(ctx):
    f = Frames(ctx, need=[("system/tree", "get", "system/type/primitive/string"),
                          ("system/capability", "request", None)])
    st = f.st
    results, asks = {}, {}
    try:
        for name, cap, inc, x, _adm in f.arms():
            asks[name] = x
            results[name] = (st.request_mint([st.A(x)], cap=cap, inc=inc), {"ask_resource": x})
    finally:
        st.close()

    def witness(name, r):
        tok = issued_token(r)
        if tok is None:
            return False, "no token issued"
        g = tok["data"].get("grants")
        got = g[0].get("resources", {}).get("include") if isinstance(g, list) and g and isinstance(g[0], dict) else None
        return got == [asks[name]], {"grants0_resources_include": got}
    arms, c = _frame_score(results, witness)
    return arms_result(arms, c, "(A), (C) 403 scope_exceeds_authority; (B), (D) 200 with the ask's pattern as sent")


@item("CORE-MINT-FRAME-CONFIGURE-1", SEC, "authz/authz_mint_foreign_granter_subset_configure")
def mint_frame_configure(ctx):
    # T-F is minted at `request`; every arm writes the policy path, so G must cover `configure` there (the item's
    # satisfaction mode): without it the arms would report the posture as the peer's FAIL
    f = Frames(ctx, need=[("system/tree", "get", "system/type/primitive/string"),
                          ("system/capability", "request", None),
                          ("system/capability", "configure", "system/capability/policy/x")])
    st = f.st
    results, meta = {}, {}
    try:
        for name, cap, inc, x, adm in f.arms():
            Z = model.Identity(secrets.token_bytes(32))
            hx = Z.hash.hex()
            path = "system/capability/policy/" + hx
            entry = model.entity("system/capability/policy-entry", {"peer_pattern": hx, "grants": [st.A(x)]})
            r = st.call(st.authored(cap, inc, uri="system/capability", operation="configure", targets=[path],
                                    params=entry))
            rb = st.tree_get(path)
            rd = rb.result.get("data") if isinstance(rb, S.Response) else None
            found = S.answered_ok(rb) and rb.result.get("type") == "system/capability/policy-entry" and \
                isinstance(rd, dict) and rd.get("peer_pattern") == hx
            extra = {"ask_resource": x, "read_back": _s(rb), "entry_found": found}
            if not adm:
                extra["state_ok"] = not found     # nothing written (GUIDE-CONFORMANCE §2.4a state probe)
            meta[name] = (found, rd, cap["content_hash"], x)
            results[name] = (r, extra)
            if found:
                st.tree_put(path)                 # tidy: remove the entry the arm wrote (raw remove under G)
    finally:
        st.close()

    def witness(name, r):
        found, rd, presented, x = meta[name]
        if not (isinstance(r, S.Response) and r.status == 200 and r.signed and r.names_sent):
            return False, "configure did not answer success"
        if not found:
            return False, "the read-back returns no policy entry for Z"
        return (rd.get("grants") == [st.A(x)] and rd.get("minted_under") == presented,
                {"grants_equal": rd.get("grants") == [st.A(x)], "minted_under_is_presented": rd.get("minted_under") == presented})
    arms, c = _frame_score(results, witness)
    return arms_result(arms, c, "(A), (C) 403 scope_exceeds_authority, nothing written; (B), (D) written, bounded and "
                       "recording minted_under")


@item("CORE-MINT-FRAME-REGISTER-1", SEC, "authz/authz_mint_foreign_granter_subset_register")
def mint_frame_register(ctx):
    f = Frames(ctx, need=[("system/tree", "get", "system/type/primitive/string"),
                          ("system/handler", "register", "system/handler/local/x")])
    st = f.st
    results, meta = {}, {}
    try:
        for name, cap, inc, x, adm in f.arms():
            n = secrets.token_hex(4)
            install = "system/handler/local/cnf-%s" % n
            req = model.entity("system/handler/register-request",
                               {"manifest": {"name": "cnf-%s" % n, "operations": {"noop": {}}},
                                "requested_scope": [st.A(x)]})
            r = st.call(st.authored(cap, inc, uri="system/handler", operation="register", targets=[install], params=req))
            g1 = st.tree_get("system/capability/grants/local/cnf-%s" % n)
            g2 = st.tree_get("local/cnf-%s" % n)
            wrote = [S.answered_ok(g) and g.result.get("type") not in ("system/tree/listing", None) for g in (g1, g2)]
            extra = {"ask_resource": x, "grant_path_read": _s(g1), "pattern_path_read": _s(g2)}
            if not adm:
                extra["state_ok"] = not any(wrote)
            meta[name] = (r, cap["content_hash"], x)
            results[name] = (r, extra)
            if isinstance(r, S.Response) and r.status == 200:      # admitted arms are then unregistered
                st.call(st.authored(st.G, st.G_inc, uri="system/handler", operation="unregister", targets=[install],
                                    params=S.empty_params()))
    finally:
        st.close()

    def witness(name, r):
        r, presented, x = meta[name]
        if not (S.answered_ok(r) and isinstance(r.result.get("data"), dict)):
            return False, "register did not answer 200"
        g = r.result["data"].get("grant")
        if isinstance(g, dict) and "grants" not in g and isinstance(g.get("data"), dict):
            return False, {"note": "register-result.grant is an entity envelope, not the bare record §3.12 declares "
                                   "(a type_ref value, ENTITY-NATIVE-TYPE-SYSTEM §2.8)", "grant_keys": sorted(g.keys())}
        if not isinstance(g, dict):
            return False, {"grant": repr(g)[:200]}
        ok = g.get("grants") == [st.A(x)] and g.get("minted_under") == presented
        return ok, {"grants_equal": g.get("grants") == [st.A(x)], "minted_under_is_presented": g.get("minted_under") == presented}
    arms, c = _frame_score(results, witness)
    return arms_result(arms, c, "(A), (C) 403 scope_exceeds_authority, nothing installed; (B), (D) 200 with a grant "
                       "bounded by the ask and recording minted_under")


def _W1(ident):
    return _b58(b"\x01\x00" + ident.public + b"\x00")          # Ed25519, identity form, a 33-byte digest


def _W2(ident):
    return _b58(b"\x01\x01" + hashlib.sha256(ident.public).digest())   # the SHA-256 form of an Ed25519 key


@item("CORE-MINT-PEERS-FORM-1", SEC, "authz/request_peers_wrong_length_unsupported_key_type")
def mint_peers_form(ctx):
    st = Seat(ctx, need=[("system/tree", "get", "system/type/primitive/string"), ("system/capability", "request", None)])
    try:
        st.antecedent()
        p = st.p
        W1, W2 = _W1(ctx.ident), _W2(ctx.ident)
        E = st.C0()
        ea = dict(E, peers={"include": [W1]})
        ed = {k: v for k, v in ea.items() if k != "resources"}
        ee = dict(ea, operations={"include": ["get", "no-such-op"]})
        Ce, ice = st.child(st.G, [{"handlers": {"include": ["system/capability", "system/tree"]},
                                   "resources": {"include": ["/%s/system/type/*" % p]},
                                   "operations": {"include": ["get", "request"]}}])
        drive = (("a_include_W1", ea, None, (400, "unsupported_key_type")),
                 ("b_exclude_W2", dict(E, peers={"include": [p], "exclude": [W2]}), None, (400, "unsupported_key_type")),
                 ("c_not_a_peer_id", dict(E, peers={"include": ["not-a-peer-id"]}), None, (400, "invalid_request")),
                 ("d_a_without_resources", ed, None, (400, "invalid_request")),
                 ("e_a_exceeding_presented", ee, (Ce, st.G_inc + ice), (400, "unsupported_key_type")))
        arms = []
        for name, ask, under, want in drive:
            r = st.request_mint([ask], cap=under[0] if under else None, inc=under[1] if under else None)
            out, o = _exp(r, *want)
            if name.startswith("e") and S.refused_as(r, 403, "scope_exceeds_authority"):
                o["note"] = "never 403 scope_exceeds_authority: readability runs before the subset bound"
            arms.append((name, out, o))
        rc = st.request_mint([dict(E, peers={"include": [p]})])
        tok = issued_token(rc)
    finally:
        st.close()
    w = {"response": _s(rc)}
    ok = False
    if tok is not None:
        g = tok["data"].get("grants")
        got = g[0].get("peers", {}).get("include") if isinstance(g, list) and g and isinstance(g[0], dict) else None
        w["grants0_peers_include"] = got
        ok = got == [st.p]
    return arms_result(arms, ctl(True, ok, w), "each unreadable peers value refused at mint with its code")


# ================================================================ what a received grant means

def _peers_star(st):
    """Does some grant of G that covers C0's dispatch carry `peers` with `*` in its include (and q not excluded)?"""
    for g in st.G["data"].get("grants") or []:
        peers = g.get("peers") if isinstance(g, dict) else None
        if not (isinstance(peers, dict) and isinstance(peers.get("include"), list) and "*" in peers["include"]):
            continue
        if st.q in (peers.get("exclude") or []):
            continue
        if covers(dict(st.G["data"], grants=[g]), st.p, st.p, "system/tree", "get", "system/type/primitive/string"):
            return True
    return False


@item("CORE-AUTHZ-PEERS-UNREADABLE-1", SEC, "authz/peers_exclude_wrong_length_id_voids_grant")
def authz_peers_unreadable(ctx):
    st = Seat(ctx, need=[("system/tree", "get", "system/type/primitive/string")])
    try:
        st.antecedent()
        p, q = st.p, st.q
        W1, W2 = _W1(ctx.ident), _W2(ctx.ident)
        c0 = st.C0()

        def probe(peers, check=True):
            c, inc = st.child(st.G, [dict(c0, peers=peers)], check=check)
            return st.call(st.probe_env(c, st.G_inc + inc))
        arms = []
        for name, peers in (("a_exclude_W1", {"include": [p], "exclude": [W1]}),
                            ("b_exclude_W2", {"include": [p], "exclude": [W2]}),
                            ("c_include_p_W1", {"include": [p, W1]}),
                            ("d_exclude_path", {"include": [p], "exclude": ["/%s" % q]})):
            arms.append((name,) + _exp(probe(peers, check=False), 403, "capability_denied"))
        ra = probe({"include": [p], "exclude": [q]})
        cobs = {"a_prime": _s(ra)}
        # (c) and (c') need G's `peers` to include `*` (the item's setup): only then are q and, read as a literal, W1
        # both inside G's `peers`, so that readability and nothing else can refuse (c). Under a narrower G, (c) is
        # refused at attenuation whatever the peer makes of W1, and (c') is not a child of G.
        c_ok, why = None, None
        if not _peers_star(st):
            why = "precondition: G's `peers` does not include `*` (the item's setup, for (c) and (c'))"
        else:
            try:
                rcp = probe({"include": [p, q]})
                cobs["c_prime"] = _s(rcp)
                c_ok = st.probe_ok(rcp)
            except Skip as e:
                why = "precondition: (c') is not a child of G as the suite reads §5.6: %s" % e
        if why:
            cobs["c_prime"] = why
            # a refusal under a narrower G shows nothing (attenuation refuses it anyway); any other answer is still
            # FAIL, since the grant satisfies nothing under every G (§3.6)
            if arms[2][1] == "PASS":
                arms[2] = (arms[2][0], "SKIP", dict(arms[2][2], skip=why))
    finally:
        st.close()
    differed = st.probe_ok(ra) and c_ok is not False
    return arms_result(arms, ctl(True, differed, cobs), "each grant with an unreadable peers value satisfies nothing")


def _peer_ids(n=32):
    d = secrets.token_bytes(n)
    return {"a_X3": _b58(b"\x03\x01" + d), "b_X2": _b58(b"\x02\x01" + d), "c_XFE": _b58(b"\xfe\x01\x01" + d),
            "d_X4": _b58(b"\x04\x00" + d), "e_X0B": _b58(b"\x0b\x00" + d)}


@item("CORE-AUTHZ-PEERS-TABLE-1", SEC, "authz/peers_exclude_experimental_id_readable, "
      "authz/peers_exclude_allocated_unimplemented_id_readable")
def authz_peers_table(ctx):
    st = Seat(ctx, need=[("system/tree", "get", "system/type/primitive/string")])
    try:
        st.antecedent()
        p = st.p
        c0 = st.C0()
        arms = []
        ids = _peer_ids()
        for name, x in ids.items():
            readable = name[0] in "abc"
            c, inc = st.child(st.G, [dict(c0, peers={"include": [p], "exclude": [x]})], check=readable)
            r = st.call(st.probe_env(c, st.G_inc + inc))
            if readable:
                o = dict(_s(r), witness_equal=st.probe_ok(r), id=x)
                arms.append((name, "PASS" if st.probe_ok(r) else "FAIL", o))
            else:
                out, o = _exp(r, 403, "capability_denied")
                o["id"] = x
                arms.append((name, out, o))
        c, inc = st.child(st.G, [dict(c0, peers={"include": [p]})])
        rc = st.call(st.probe_env(c, st.G_inc + inc))
    finally:
        st.close()
    return arms_result(arms, ctl(True, st.probe_ok(rc), {"no_exclude": _s(rc),
                                                         "note": "(d), (e) are the mirrors of (a)-(c)"}),
                       "a peer-id by §1.5's tables is readable; a Reserved key_type is not")


@item("CORE-AUTHZ-ID-SCOPE-LITERAL-1", SEC, "authz/f40_id_scope_exclude_literal, authz/f40_id_scope_include_control, "
      "authz/f40_id_scope_include_no_overgrant")
def authz_id_scope_literal(ctx):
    st = Seat(ctx, need=[("system/tree", "get", "system/type/primitive/string")])
    try:
        st.antecedent()
        p = st.p
        c0 = st.C0()

        def probe(ops):
            c, inc = st.child(st.G, [dict(c0, operations=ops)])
            return st.call(st.probe_env(c, st.G_inc + inc))
        arms = []
        for name, ops in (("x1", {"include": ["get"], "exclude": ["/*/get"]}),
                          ("x2", {"include": ["get"], "exclude": ["/%s/get" % p]})):
            r = probe(ops)
            arms.append((name, "PASS" if st.probe_ok(r) else "FAIL", dict(_s(r), witness_equal=st.probe_ok(r))))
        for name, pat in (("i1", "/*/get"), ("i2", "/%s/get" % p), ("i3", "/*/*"), ("i4", "/*/%s" % p)):
            arms.append((name,) + _exp(probe({"include": [pat]}), 403, "capability_denied"))
        rg = probe({"include": ["get"]})
        re_ = probe({"include": ["get"], "exclude": ["get"]})
    finally:
        st.close()
    arms.append(("e",) + _exp(re_, 403, "capability_denied"))
    return arms_result(arms, ctl(True, st.probe_ok(rg), {"g_include_get": _s(rg)}),
                       "operations matched literally: path-shaped patterns neither grant nor exclude get")


# ================================================================ the chain step

@item("CORE-AUTHZ-GRANTEE-1", SEC, "authz/authz_grantee_1")
def authz_grantee(ctx):
    st = Seat(ctx, need=[("system/tree", "get", "system/type/primitive/string")])
    D = ctx.ident4
    try:
        st.antecedent()
        c0 = st.C0()
        arms = []
        for name, kw, extra, want in (
                ("d1_D_carried", {"grantee": D.hash}, [D.peer], (403, "capability_denied")),
                ("d2_D_not_carried", {"grantee": D.hash}, [], (403, "capability_denied")),
                ("a_absent", {"omit": ("grantee",), "check": False}, [], (401, "unresolvable_grantee")),
                ("m_empty_bstr", {"grantee": b"", "check": False}, [], (401, "unresolvable_grantee")),
                ("w_wrong_width", {"grantee": b"\x00" + bytes(31), "check": False}, [], (401, "unresolvable_grantee"))):
            c, inc = st.child(st.G, [c0], **kw)
            r = st.call(st.probe_env(c, st.G_inc + inc, extra=extra))
            out, o = _exp(r, *want)
            if name == "d2_D_not_carried" and S.refused_as(r, 401, "unresolvable_grantee"):
                o["note"] = "401 unresolvable_grantee on (d2) is FAIL: the comparison precedes resolution"
            arms.append((name, out, o))
        c, inc = st.child(st.G, [c0])
        rc = st.call(st.probe_env(c, st.G_inc + inc))
    finally:
        st.close()
    return arms_result(arms, ctl(True, st.probe_ok(rc), {"grantee_S": _s(rc)}),
                       "the leaf grantee compared with author by hash before resolution")


@item("CORE-AUTHZ-NO-CATCHALL-1", SEC, "authz/authz_no_catchall_1")
def authz_no_catchall(ctx):
    st = Seat(ctx, need=[("system/tree", "get", "system/type/primitive/string")])
    B = ctx.ident2
    try:
        st.antecedent()
        rr = st.call(st.probe_env(st.G, st.G_inc, drop=(st.p_entity["content_hash"],)))
        rr_c = st.call(st.probe_env(st.G, st.G_inc))
        Cb, icb = st.child(st.G, [st.C0()], grantee=B.hash)
        ri = st.call(st.probe_env(Cb, st.G_inc + icb, author=B, drop=(ctx.ident.hash,)))
        ri_c = st.call(st.probe_env(Cb, st.G_inc + icb, author=B))
    finally:
        st.close()
    a_r = _exp(rr, 403, "capability_denied")
    a_i = _exp(ri, 403, "capability_denied")
    if a_i[0] != "PASS" and S.refused_as(ri, 401, "unresolvable_grantee"):
        a_i = ("inconclusive", dict(a_i[1], note="401 unresolvable_grantee on (i): inconclusive (finding CSF-80)"))
    arms = [("r_root_granter_omitted", ) + a_r, ("i_interior_granter_omitted",) + a_i]
    differed = st.probe_ok(rr_c) and st.probe_ok(ri_c)
    return arms_result(arms, ctl(True, differed, {"r_identity_carried": _s(rr_c), "i_identity_carried": _s(ri_c)}),
                       "a granter the request does not carry: 403 capability_denied")


@item("CORE-AUTHZ-MINTED-UNDER-1", SEC, "none")
def authz_minted_under(ctx):
    st = Seat(ctx, need=[("system/tree", "get", "system/type/primitive/string")])
    try:
        st.antecedent()
        c0 = st.C0()
        Cm, im = st.child(st.G, [c0], minted_under=st.G["content_hash"])
        Cl, il = st.child(Cm, [c0])
        rl = st.call(st.probe_env(Cm, st.G_inc + im))
        ri = st.call(st.probe_env(Cl, st.G_inc + im + il))
        C0, i0 = st.child(st.G, [c0])
        C00, i00 = st.child(C0, [c0])
        rl_c = st.call(st.probe_env(C0, st.G_inc + i0))
        ri_c = st.call(st.probe_env(C00, st.G_inc + i0 + i00))
    finally:
        st.close()
    arms = [("l_leaf_carries", ) + _exp(rl, 403, "capability_denied"),
            ("i_ancestor_carries",) + _exp(ri, 403, "capability_denied")]
    return arms_result(arms, ctl(True, st.probe_ok(rl_c) and st.probe_ok(ri_c), {"l_prime": _s(rl_c), "i_prime": _s(ri_c)}),
                       "a chain any link of which carries minted_under: 403 capability_denied")


# ================================================================ validity, revocation and the issuance record

def _skew_wait_s(st):
    sk = st.s.first["root"]["data"].get("skew_ms")
    return ((sk / 1000.0) if isinstance(sk, int) and not isinstance(sk, bool) else 300.0) + 10.0, sk


@item("CORE-AUTHZ-EXPIRED-1", SEC, "authz/authz_expired_1")
def authz_expired(ctx):
    st = Seat(ctx, need=[("system/tree", "get", "system/type/primitive/string"), ("system/capability", "request", None)])
    try:
        st.antecedent()
        c0 = st.C0()
        t0 = st.t0()
        Te, ite = st.T([c0], ttl_ms=1)
        minted = time.monotonic()
        wait_s, sk = _skew_wait_s(st)
        Ce, ice = st.child(st.G, [c0], created_at=t0 - 2 * HOUR, expires_at=st.PAST_L)
        rl = st.call(st.probe_env(Ce, st.G_inc + ice))
        C1, i1 = st.child(st.G, [c0], not_before=st.LIVE_L, expires_at=st.LIVE_L, check=False)
        C2, i2 = st.child(C1, [c0], expires_at=st.LIVE_L, check=False)
        ri = st.call(st.probe_env(C2, st.G_inc + i1 + i2))
        Cel, icel = st.child(st.G, [c0], created_at=t0 - 2 * HOUR)
        rl_c = st.call(st.probe_env(Cel, st.G_inc + icel))
        C1p, i1p = st.child(st.G, [c0], expires_at=st.LIVE_L)
        C2p, i2p = st.child(C1p, [c0], expires_at=st.LIVE_L)
        ri_c = st.call(st.probe_env(C2p, st.G_inc + i1p + i2p))
        # (ie): an interior link whose interval is empty at an instant X inside the skew window (X = t0 - S/2), so it
        # is neither below start - S nor at or past end + S: only start < end fails, and every reading of the text
        # gives capability_expired. Constructible only where the hello declares S of at least 10 s.
        rie = rie_c = None
        if isinstance(sk, int) and not isinstance(sk, bool) and sk >= 10000:
            X = st.t0() - sk // 2
            C1e, i1e = st.child(st.G, [c0], not_before=X, expires_at=X, check=False)
            C2e, i2e = st.child(C1e, [c0], expires_at=X, check=False)
            rie = st.call(st.probe_env(C2e, st.G_inc + i1e + i2e))
            C1f, i1f = st.child(st.G, [c0], expires_at=X, check=False)
            C2f, i2f = st.child(C1f, [c0], expires_at=X, check=False)
            rie_c = st.call(st.probe_env(C2f, st.G_inc + i1f + i2f))
        Tl, itl = st.T([c0])
        rr_c = st.call(st.probe_env(Tl, itl))
        left = wait_s - (time.monotonic() - minted)
        if left > 0:
            time.sleep(left)
        rr = st.call(st.probe_env(Te, ite))
    finally:
        st.close()
    # (i): C1's empty interval also starts in the future. §5.5's prose gives both codes; its per-level loop tests the
    # empty interval first (capability_expired), while §5.2 step 4, which emits these codes on the request path, tests
    # not_yet_valid first (capability_not_yet_valid). Either code is inconclusive until the text decides (CSF-86).
    oi = _s(ri)
    if S.refused_as(ri, 403, "capability_expired") or S.refused_as(ri, 403, "capability_not_yet_valid"):
        out_i = "inconclusive"
        oi["note"] = "a future empty interval: capability_expired and capability_not_yet_valid both have text (CSF-86)"
    else:
        out_i = "FAIL"
    if rie is None:
        arm_ie = ("ie_interior_empty_interval_in_window", "inconclusive",
                  {"not_constructible": "the hello declares no skew_ms of at least 10 s (%r), so no instant is inside "
                                        "the skew window by a margin the suite can hold" % (sk,)})
    else:
        arm_ie = ("ie_interior_empty_interval_in_window",) + _exp(rie, 403, "capability_expired")
    arms = [("l_leaf_expired",) + _exp(rl, 403, "capability_expired"),
            ("i_interior_empty_interval", out_i, oi),
            arm_ie,
            ("r_root_ttl_1ms",) + _exp(rr, 403, "capability_expired")]
    arms[3][2]["waited_s"] = round(wait_s, 1)
    arms[3][2]["skew_source"] = "hello.skew_ms=%r" % (sk,) if sk is not None else "300 s (no skew_ms)"
    arms[3][2]["Te_expires_at_minus_created_at"] = (Te["data"].get("expires_at") or 0) - Te["data"].get("created_at", 0)
    differed = st.probe_ok(rl_c) and st.probe_ok(ri_c) and st.probe_ok(rr_c) and (rie_c is None or st.probe_ok(rie_c))
    cobs = {"l_prime": _s(rl_c), "i_prime": _s(ri_c), "r_prime": _s(rr_c)}
    if rie_c is not None:
        cobs["ie_prime"] = _s(rie_c)
    return arms_result(arms, ctl(True, differed, cobs),
                       "an expired link or an empty interval, at every link: 403 capability_expired")


@item("CORE-AUTHZ-NOT-YET-VALID-1", SEC, "none")
def authz_not_yet_valid(ctx):
    st = Seat(ctx, need=[("system/tree", "get", "system/type/primitive/string")])
    try:
        st.antecedent()
        c0 = st.C0()
        past10 = st.t0() - 10 * MIN

        def leaf(**kw):
            c, inc = st.child(st.G, [c0], **kw)
            return st.call(st.probe_env(c, st.G_inc + inc))

        def interior(nb):
            c1, i1 = st.child(st.G, [c0], not_before=nb)
            c2, i2 = st.child(c1, [c0])
            return st.call(st.probe_env(c2, st.G_inc + i1 + i2))
        arms = [("n_not_before_future",) + _exp(leaf(not_before=st.FUTURE_L), 403, "capability_not_yet_valid"),
                ("c_created_at_future",) + _exp(leaf(created_at=st.FUTURE_L), 403, "capability_not_yet_valid"),
                ("cn_created_future_not_before_past",) + _exp(leaf(created_at=st.FUTURE_L, not_before=st.PAST_L),
                                                              403, "capability_not_yet_valid"),
                ("i_interior_not_before_future",) + _exp(interior(st.FUTURE_L), 403, "capability_not_yet_valid")]
        ctrl = {"n": leaf(not_before=past10), "c": leaf(created_at=past10),
                "cn": leaf(created_at=past10, not_before=st.PAST_L), "i": interior(past10)}
    finally:
        st.close()
    return arms_result(arms, ctl(True, all(st.probe_ok(r) for r in ctrl.values()), {k: _s(v) for k, v in ctrl.items()}),
                       "a link not yet valid: 403 capability_not_yet_valid")


@item("CORE-AUTHZ-TIME-UNREPRESENTABLE-1", SEC, "")
def authz_time_unrepresentable(ctx):
    from ..cbor import Tag
    big = Tag(2, (2 ** 64).to_bytes(9, "big"))      # 2^64: a bignum, one past primitive/uint's range
    st = Seat(ctx, need=[("system/tree", "get", "system/type/primitive/string")])
    try:
        st.antecedent()
        c0 = st.C0()

        def leaf(**kw):
            c, inc = st.child(st.G, [c0], check=False, **kw)
            return st.call(st.probe_env(c, st.G_inc + inc))
        res = {}
        for f, k in (("expires_at", "e"), ("not_before", "n"), ("created_at", "c")):
            res[k + "b"] = leaf(**{f: big})
            res[k + "n"] = leaf(**{f: -1})
        ctrl = {"e": leaf(), "n": leaf(not_before=st.PAST_L), "c": leaf(created_at=st.t0() - 10 * MIN)}
    finally:
        st.close()
    arms = []
    for k in ("eb", "nb", "cb"):
        r = res[k]
        # §3.3: a responder names an envelope only once it has established the envelope is canonical ECF
        ok = isinstance(r, S.Response) and r.signed and r.status == 400 and r.code == "non_canonical_ecf" \
            and r.request is None
        arms.append((k, "PASS" if ok else "FAIL", _s(r)))
    for k in ("en", "nn", "cn"):
        # §5.6: "Refusal is the `capability_denied` disposition of §5.2"; §3.3: an authorization DENY is surfaced with
        # status per §5.2 (403) and the code §5.2a or the step assigns, never a catch-all. The text names one answer.
        r, o = res[k], _s(res[k])
        if S.refused_as(r, 403, "capability_denied"):
            out = "PASS"
        else:
            out = "FAIL"
            if isinstance(r, S.Response) and 400 <= r.status < 500 and r.code not in (
                    "capability_expired", "capability_not_yet_valid", "verification_failed"):
                o["note"] = "refused, but not with the text's 403 capability_denied (§5.6, §3.3)"
        arms.append((k, out, o))
    return arms_result(arms, ctl(True, all(st.probe_ok(r) for r in ctrl.values()), {k: _s(v) for k, v in ctrl.items()}),
                       "a link whose time field is not a uint: refused, coded")


@item("CORE-AUTHZ-REVOKED-1", SEC, "authz/authz_revoked_1, authz/authz_revoked_core_1")
def authz_revoked(ctx):
    st = Seat(ctx, need=[("system/tree", "get", "system/type/primitive/string"), ("system/capability", "request", None),
                         ("system/capability", "revoke", "system/capability/revocations/x")])
    try:
        st.antecedent()
        c0 = st.C0()
        Tr, itr = st.T([c0])
        Cr1, i1 = st.child(Tr, [c0])
        Cr2, i2 = st.child(Tr, [c0])
        Cg, ig = st.child(st.G, [c0])
        ante = {"Tr": st.call(st.probe_env(Tr, itr)), "Tr_Cr1": st.call(st.probe_env(Cr1, itr + i1)),
                "Tr_Cr2": st.call(st.probe_env(Cr2, itr + i2)), "G_Cg": st.call(st.probe_env(Cg, st.G_inc + ig))}
        if not all(st.probe_ok(r) for r in ante.values()):
            raise Skip("setup: the antecedent (PROBE under Tr, Tr->Cr1, Tr->Cr2, G->Cg -> 200) did not hold: %r"
                       % ({k: _s(v) for k, v in ante.items()},))
        arms = []
        ok1, rv1 = st.revoke(Cr1["content_hash"])
        r = st.call(st.probe_env(Cr1, itr + i1))
        arms.append(_rev_arm("l_leaf_marker", r, ok1, rv1))
        ok2, rv2 = st.revoke(Tr["content_hash"])
        r = st.call(st.probe_env(Cr2, itr + i2))
        arms.append(_rev_arm("i_ancestor_marker", r, ok2, rv2))
        r = st.call(st.probe_env(Tr, itr))
        arms.append(_rev_arm("r_root_marker", r, ok2, rv2))
        rg = st.call(st.probe_env(Cg, st.G_inc + ig))
    finally:
        st.close()
    return arms_result(arms, ctl(True, st.probe_ok(rg), {"antecedents": {k: _s(v) for k, v in ante.items()},
                                                         "G_Cg_after_revoking_Tr": _s(rg)}),
                       "a revocation marker at any link: 403 capability_revoked, never 401")


def _rev_arm(name, r, revoked_ok, rv):
    out, o = _exp(r, 403, "capability_revoked")
    o["revoke_and_marker"] = rv
    if not revoked_ok:
        out = "FAIL"
        o["note"] = "the revoke did not answer success with its marker readable at its path"
    if isinstance(r, S.Response) and r.status == 401:
        o["note"] = "a 401 of any code is FAIL"
    return (name, out, o)


@item("CORE-AUTHZ-ORDER-1", SEC, "authz/authz_expired_out_of_scope_denied, "
      "authz/authz_out_of_scope_revoked_root_record_held_and_dropped")
def authz_order(ctx):
    st = Seat(ctx, need=[("system/tree", "get", "system/type/primitive/string"), ("system/capability", "request", None),
                         ("system/capability", "revoke", "system/capability/revocations/x")])
    try:
        st.antecedent()
        p, q = st.p, st.q
        t0 = st.t0()
        c0 = st.C0()
        gh = {"handlers": {"include": ["system/tree"]}, "resources": {"include": ["/%s/system/handler/*" % p]},
              "operations": {"include": ["get"]}}
        Cx1, ix1 = st.child(st.G, [gh], created_at=t0 - 2 * HOUR, expires_at=st.PAST_L)
        Cx2, ix2 = st.child(st.G, [dict(gh, resources={"include": ["*"]})], created_at=t0 - 2 * HOUR, expires_at=st.PAST_L)
        Cy, iy = st.child(st.G, [gh], not_before=st.FUTURE_L)
        Tc, itc = st.T([c0])
        okc, rvc = st.revoke(Tc["content_hash"])
        Cz, iz = st.child(st.G, [c0], created_at=t0 - 2 * HOUR, expires_at=st.PAST_L)
        okz, rvz = st.revoke(Cz["content_hash"])
        Czp, izp = st.child(st.G, [c0])
        okzp, rvzp = st.revoke(Czp["content_hash"])
        drive = {"a1": st.call(st.probe_env(Cx1, st.G_inc + ix1)), "a2": st.call(st.probe_env(Cx2, st.G_inc + ix2)),
                 "b": st.call(st.probe_env(Cy, st.G_inc + iy)), "c": st.call(st.out_env(Tc, itc)),
                 "d": st.call(st.probe_env(Cz, st.G_inc + iz))}
        ctrl = {"a1": st.call(st.out_env(Cx1, st.G_inc + ix1)),
                "a2": st.call(st.authored(Cx2, st.G_inc + ix2, targets=["/%s/cnf/x" % q])),
                "b": st.call(st.out_env(Cy, st.G_inc + iy)), "c": st.call(st.probe_env(Tc, itc)),
                "d": st.call(st.probe_env(Czp, st.G_inc + izp))}
    finally:
        st.close()
    arms = [("a1_scope_before_expired",) + _exp(drive["a1"], 403, "capability_denied"),
            ("a2_scope_before_expired_granter_frame",) + _exp(drive["a2"], 403, "capability_denied"),
            ("b_scope_before_not_yet_valid",) + _exp(drive["b"], 403, "capability_denied")]
    rc = drive["c"]
    if S.refused_as(rc, 403, "capability_denied"):
        arms.append(("c_scope_before_revoked", "PASS", _s(rc)))
    elif S.refused_as(rc, 403, "capability_revoked"):
        arms.append(("c_scope_before_revoked", "inconclusive", dict(_s(rc), note="capability_revoked: inconclusive "
                                                                    "(finding CSF-78)")))
    else:
        arms.append(("c_scope_before_revoked", "FAIL", _s(rc)))
    arms.append(("d_expired_before_revoked",) + _exp(drive["d"], 403, "capability_expired"))
    want = {"a1": (403, "capability_expired"), "a2": (403, "capability_expired"), "b": (403, "capability_not_yet_valid"),
            "c": (403, "capability_revoked"), "d": (403, "capability_revoked")}
    live = {k: S.refused_as(ctrl[k], *want[k]) for k in want}
    setup = {"revoke_Tc": okc, "revoke_Cz": okz, "revoke_Cz_prime": okzp}
    return arms_result(arms, ctl(True, all(live.values()) and all(setup.values()),
                                 {"later_condition_live": live, "controls": {k: _s(v) for k, v in ctrl.items()},
                                  "revokes": setup}),
                       "scope before validity, validity before revocation")


@item("CORE-AUTHZ-RECORD-ABSENT-1", SEC, "authz/authz_expired_chain_root_record_dropped")
def authz_record_absent(ctx):
    st = Seat(ctx, need=[("system/tree", "get", "system/type/primitive/string"), ("system/capability", "request", None),
                         ("system/tree", "put", "system/capability/issued/x")])
    try:
        st.antecedent()
        c0 = st.C0()
        Ta, ita = st.T([c0])
        Ca, ica = st.child(Ta, [c0])
        rp = st.record_path(Ta["content_hash"])
        held = {"r": st.call(st.probe_env(Ta, ita)), "c": st.call(st.probe_env(Ca, ita + ica))}
        rec = st.tree_get(rp)
        if not (all(st.probe_ok(r) for r in held.values()) and S.answered_ok(rec)
                and rec.result.get("content_hash") == Ta["content_hash"]):
            raise Skip("setup: the antecedent (PROBE under Ta and Ta->Ca -> 200; Ta's record readable at %s) did not "
                       "hold: %r" % (rp, {"held": {k: _s(v) for k, v in held.items()}, "record": _s(rec)}))
        d1 = st.tree_put(rp)
        d2 = st.tree_put(rp)
        dropped = {"r": st.call(st.probe_env(Ta, ita)), "c": st.call(st.probe_env(Ca, ita + ica))}
        rb = st.tree_put(rp, Ta)
        rebound = {"r": st.call(st.probe_env(Ta, ita)), "c": st.call(st.probe_env(Ca, ita + ica))}
    finally:
        st.close()
    drop_ok = S.answered_ok(d1)
    arms = []
    for k, name in (("r", "r_root"), ("c", "c_root_and_child")):
        out_d, od = _exp(dropped[k], 403, "capability_denied")
        out_b = "PASS" if st.probe_ok(rebound[k]) else "FAIL"
        out = "FAIL" if "FAIL" in (out_d, out_b) else "PASS"
        if not drop_ok:
            out = "SKIP"
        arms.append((name, out, {"after_drop": od, "after_rebind": _s(rebound[k])}))
    return arms_result(arms, ctl(True, drop_ok and S.answered_ok(rb), {
        "drop": _s(d1), "second_drop_recorded": _s(d2), "rebind": _s(rb),
        "note": "the antecedent (record held -> 200) and the re-bind arm are the control; only the record differs"}),
        "honoured only while the issuance record is held")


def _holds(r, tok):
    """A read of a record path returned the root's own entity (the record is held)."""
    return S.answered_ok(r) and r.result.get("content_hash") == tok["content_hash"]


@item("CORE-AUTHZ-RECORD-ORDER-1", SEC, "authz/authz_expired_chain_root_record_dropped, "
      "authz/authz_revoked_record_dropped_still_revoked, authz/authz_out_of_scope_revoked_root_record_held_and_dropped")
def authz_record_order(ctx):
    st = Seat(ctx, need=[("system/tree", "get", "system/type/primitive/string"), ("system/capability", "request", None),
                         ("system/capability", "revoke", "system/capability/revocations/x"),
                         ("system/tree", "put", "system/capability/issued/x")])
    try:
        st.antecedent()
        c0 = st.C0()
        t0 = st.t0()
        T3, it3 = st.T([c0], ttl_ms=1)
        minted = time.monotonic()
        wait_s, sk = _skew_wait_s(st)
        T1, it1 = st.T([c0])
        Ce1, ie1 = st.child(T1, [c0], created_at=t0 - 2 * HOUR, expires_at=st.PAST_L)
        Cl1, il1 = st.child(T1, [c0])
        T2, it2 = st.T([c0])
        ok2, rv2 = st.revoke(T2["content_hash"])
        left = wait_s - (time.monotonic() - minted)
        if left > 0:
            time.sleep(left)

        def drive():
            return {"a": st.call(st.probe_env(Ce1, it1 + ie1)), "e": st.call(st.probe_env(T3, it3)),
                    "b": st.call(st.probe_env(T2, it2)), "c": st.call(st.out_env(T2, it2)),
                    "s": st.call(st.out_env(T1, it1)), "control": st.call(st.probe_env(Cl1, it1 + il1))}
        # (e): T3 is past expires_at + S, when a peer SHOULD already have dropped its record (§5.1), so "held" is made
        # true before it is driven: read T3's record; where it is gone, re-bind it (§6.2: authority over
        # system/capability/issued/ re-admits any unrevoked root this peer signed). Read again after the held drive
        # and after the drop, so (e) compares a held record with a dropped one or says it could not.
        rp3 = st.record_path(T3["content_hash"])
        e_rec = {"before": st.tree_get(rp3)}
        if not _holds(e_rec["before"], T3):
            e_rec["rebind"] = st.tree_put(rp3, T3)
            e_rec["after_rebind"] = st.tree_get(rp3)
        held = drive()
        e_rec["after_held_drive"] = st.tree_get(rp3)
        drops = {n: st.tree_put(st.record_path(t["content_hash"])) for n, t in (("T1", T1), ("T2", T2), ("T3", T3))}
        e_rec["after_drop"] = st.tree_get(rp3)
        dropped = drive()
        rb = st.tree_put(st.record_path(T2["content_hash"]), T2)
        rebound_b = st.call(st.probe_env(T2, it2))
    finally:
        st.close()
    want = {"a": [(403, "capability_expired")], "e": [(403, "capability_expired")], "b": [(403, "capability_revoked")],
            "c": [(403, "capability_denied")], "s": [(403, "capability_denied")]}
    arms = []
    for k, name in (("a", "a_expired_child"), ("e", "e_expired_root"), ("b", "b_revoked_root"),
                    ("c", "c_revoked_root_out_of_scope"), ("s", "s_out_of_scope")):
        answers = [held[k], dropped[k]] + ([rebound_b] if k == "b" else [])
        codes = [code(r) for r in answers]
        o = {"held": _s(held[k]), "dropped": _s(dropped[k])}
        if k == "b":
            o["rebound"] = _s(rebound_b)
        exact = all(S.refused_as(r, *want[k][0]) for r in answers)
        if exact:
            out = "PASS"
        elif k == "c" and all(S.refused_as(r, 403, "capability_revoked") for r in answers):
            out = "inconclusive"
            o["note"] = "capability_revoked held and dropped: inconclusive (finding CSF-78)"
        else:
            out = "FAIL"
            o["codes"] = codes
        if k == "s":
            o["note"] = "scored but does not discriminate: scope's code and the record's are the same (the item)"
        if k == "e":
            was_held = _holds(e_rec.get("after_rebind", e_rec["before"]), T3) and _holds(e_rec["after_held_drive"], T3)
            o["record"] = {n: _s(v) for n, v in e_rec.items()}
            if (not was_held or _holds(e_rec["after_drop"], T3)) and out == "PASS":
                # an answer other than capability_expired is FAIL in any record state (validity precedes the record,
                # §5.2); a PASS here only shows the dropped half, so it is not counted
                out = "inconclusive"
                o["not_constructible"] = ("T3's record could not be shown held across the held drive and absent "
                                          "after the drop, so the arm compares no held record with a dropped one")
        arms.append((name, out, o))
    live = st.probe_ok(held["control"]) and S.refused_as(dropped["control"], 403, "capability_denied")
    # T1's drop is the one the control shows live; T3's is read directly (arm e above).
    live = live and ok2 and S.answered_ok(drops["T1"]) and S.answered_ok(drops["T2"])
    return arms_result(arms, ctl(True, live, {
        "T1_Cl1_held": _s(held["control"]), "T1_Cl1_dropped": _s(dropped["control"]),
        "drops": {k: _s(v) for k, v in drops.items()}, "rebind_T2": _s(rb), "revoke_T2": rv2,
        "waited_s": round(wait_s, 1)}), "no earlier refusal changes with whether the record is held")


# ================================================================ the address gate

def _y_ids():
    d = secrets.token_bytes(32)
    return {"Y3": _b58(b"\x03\x01" + d), "Y0B": _b58(b"\x0b\x00" + d)}


@item("CORE-ADDRESS-FOREIGN-NAMESPACE-1", SEC, "authz/dispatch_inbound_foreign_namespace_refused")
def address_foreign_namespace(ctx):
    st = Seat(ctx, need=[("system/tree", "get", "system/type/primitive/string")])
    try:
        st.antecedent()
        p, q = st.p, st.q
        y = _y_ids()
        arms = []
        for name, uri in (("a_abs_q", "/%s/system/tree" % q), ("b_uri_q", "entity://%s/system/tree" % q),
                          ("c_Y3", "/%s/system/tree" % y["Y3"]), ("d_Y0B", "/%s/system/tree" % y["Y0B"])):
            out, o = _exp(st.call(st.probe_env(st.G, st.G_inc, uri=uri)), 400, "invalid_request")
            o["uri"] = uri
            arms.append((name, out, o))
        re_ = st.call(st.probe_env(st.G, st.G_inc, uri="/%s/system/tree" % p))
        rf = st.call(st.probe_env(st.G, st.G_inc, uri="entity://%s/system/tree" % p))
    finally:
        st.close()
    return arms_result(arms, ctl(True, st.probe_ok(re_) and st.probe_ok(rf), {"e_abs_p": _s(re_), "f_uri_p": _s(rf)}),
                       "a foreign namespace: 400 invalid_request, named")


@item("CORE-ADDRESS-INVALID-PATH-1", SEC, "authz/path_first_segment_wrong_length_invalid_path")
def address_invalid_path(ctx):
    st = Seat(ctx, need=[("system/tree", "get", "system/type/primitive/string")])
    try:
        st.antecedent()
        p = st.p
        d = secrets.token_bytes(33)
        ws = {"a_W1": _b58(b"\x01\x00" + d), "b_W2": _b58(b"\x01\x01" + d[:32]), "c_W3": _b58(b"\x03\x00" + d[:32])}
        arms = []
        for name, w in ws.items():
            r = st.call(st.probe_env(st.G, st.G_inc, uri="/%s/system/tree" % w))
            out, o = _exp(r, 400, "invalid_path")
            o["segment"] = w
            if S.refused_as(r, 400, "invalid_request"):
                o["note"] = "400 invalid_request is FAIL: the namespace comparison was judged first"
            arms.append((name, out, o))
        y = _y_ids()
        c3 = st.call(st.probe_env(st.G, st.G_inc, uri="/%s/system/tree" % y["Y3"]))
        c0b = st.call(st.probe_env(st.G, st.G_inc, uri="/%s/system/tree" % y["Y0B"]))
        cp = st.call(st.probe_env(st.G, st.G_inc, uri="/%s/system/tree" % p))
    finally:
        st.close()
    differed = S.refused_as(c3, 400, "invalid_request") and S.refused_as(c0b, 400, "invalid_request") and st.probe_ok(cp)
    return arms_result(arms, ctl(True, differed, {"Y3": _s(c3), "Y0B": _s(c0b), "p": _s(cp)}),
                       "a non-admitted declared form as the first segment: 400 invalid_path, named")


@item("CORE-ADDRESS-ORDER-1", SEC, "authz/established_foreign_namespace_bad_signature_address_first, "
      "authz/established_foreign_namespace_unreadable_grant_address_first, "
      "authz/established_invalid_path_bad_signature_address_first")
def address_order(ctx):
    st = Seat(ctx, need=[("system/tree", "get", "system/type/primitive/string")])
    try:
        st.antecedent()
        q = st.q
        W1 = _b58(b"\x01\x00" + secrets.token_bytes(33))
        Cu, iu = st.child(st.G, [{"handlers": {"include": ["system/tree"]}, "operations": {"include": ["get"]}}],
                          check=False)
        bad = secrets.token_bytes(64)
        author_02 = respell(ctx.ident.peer)
        defects = {"s": dict(sig_bytes=bad), "n": dict(sign=False), "u": dict(cap=Cu, inc=st.G_inc + iu),
                   "x": dict(expires_at=st.t0() - HOUR), "f": dict(data_over={"author": author_02})}

        def env(uri, k):
            kw = dict(defects[k])
            cap, inc = kw.pop("cap", st.G), kw.pop("inc", st.G_inc)
            return st.probe_env(cap, inc, uri=uri, **kw)
        foreign = {k: st.call(env("/%s/system/tree" % q, k)) for k in defects}
        local = {k: st.call(env("system/tree", k)) for k in defects}
        rp = st.call(st.probe_env(st.G, st.G_inc, uri="/%s/system/tree" % W1, sig_bytes=bad))
        rp_c = st.call(st.probe_env(st.G, st.G_inc, uri="/%s/system/tree" % W1))
    finally:
        st.close()
    arms = [(k,) + _exp(foreign[k], 400, "invalid_request") for k in ("s", "n", "u", "x", "f")]
    arms.append(("p",) + _exp(rp, 400, "invalid_path"))
    want = {"s": (401, "authentication_failed"), "n": (401, "authentication_failed"), "u": (403, "capability_denied"),
            "x": (403, "request_expired"), "f": (400, "unsupported_content_hash_format")}
    live = {k: S.refused_as(local[k], *want[k]) for k in want}
    live["p_valid_signature"] = S.refused_as(rp_c, 400, "invalid_path")
    return arms_result(arms, ctl(True, all(live.values()), {"defect_live_on_local_uri": live,
                                                            "local": {k: _s(v) for k, v in local.items()},
                                                            "p_valid_signature": _s(rp_c)}),
                       "the address judged before the signature, the deadline and the capability")
