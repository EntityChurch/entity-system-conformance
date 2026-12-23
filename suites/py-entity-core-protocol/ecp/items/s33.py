"""Check-set §3.3 (reading 0.8.4) — what authenticate returns, negotiation, and the connect operations."""

import hashlib
import secrets
import time

from .. import chain, ed25519, ed448, model, plain, session as S
from . import Result, Skip, arms_result, ctl, established, item, read_all, describe
from .s32 import first_frame, run_arm, score_refusal

SEC = "3.3"
GRANT = "system/capability/grant"
TOKEN = "system/capability/token"
FLOOR = [{"handlers": {"include": ["system/tree"]}, "resources": {"include": ["system/type/*", "system/handler/*"]},
          "operations": {"include": ["get"]}},
         {"handlers": {"include": ["system/capability"]}, "resources": {"include": []},
          "operations": {"include": ["request"]}}]


def _auth(ctx, **kw):
    return lambda s: s.build_auth(ctx.ident, **kw)[0]


def establish_pair(ctx, ident=None):
    """An established session and its authenticate response, plus a bare renew response on it."""
    s = S.Session(ctx)
    why = s.establish(ident or ctx.ident)
    if why:
        s.close()
        raise Skip("setup: " + why)
    a = s.auth_resp
    rn = s.call(s.renew())
    return s, a, rn


def _grant_arms(ctx, judge):
    s, a, rn = establish_pair(ctx)
    try:
        arms = []
        for name, r in (("a_authenticate", a), ("b_renew", rn)):
            # check-set §2: every response is signed by the peer asked and names the request it answers
            if not S.answered_ok(r):
                arms.append((name, "FAIL", dict(S.ev_summary(r), note="not a 200, signed and naming the request")))
                continue
            ok, why = judge(r, s)
            arms.append((name, "PASS" if ok else "FAIL", {"judgement": why, "response": r.summary()}))
        return arms, s
    finally:
        s.close()


NO_CTL = ctl(False, None, None, "none constructible: an authoring invariant of the responder (GUIDE-CONFORMANCE §2.4a scope)")


def _token(r):
    th = r.result.get("data", {}).get("token") if isinstance(r.result.get("data"), dict) else None
    return th, r.included.get(th) if isinstance(th, bytes) else None


@item("CORE-GRANT-STATUS-1", SEC, "connectivity/authenticate_response_status")
def grant_status(ctx):
    r, _ = run_arm(ctx, _auth(ctx))
    rc, _ = run_arm(ctx, _auth(ctx, params_del=("protocols",)))
    ok = S.answered_ok(r)
    return Result("PASS" if ok else "FAIL", "status 200" if ok else "not a 200, signed and naming the authenticate",
                  S.ev_summary(r),
                  ctl(True, isinstance(rc, S.Response) and rc.status == 400, S.ev_summary(rc)))


@item("CORE-GRANT-RESULT-TYPE-1", SEC, "connectivity/authenticate_result_type")
def grant_result_type(ctx):
    def j(r, s):
        res = r.result
        ok = set(res.keys()) == {"type", "data", "content_hash"} and res.get("type") == GRANT
        return ok, "result keys %s, type %r" % (sorted(res.keys()), res.get("type"))
    arms, _ = _grant_arms(ctx, j)
    return arms_result(arms, NO_CTL, "result is a system/capability/grant entity")


@item("CORE-GRANT-TOKEN-1", SEC, "connectivity/authenticate_token_in_result")
def grant_token(ctx):
    def j(r, s):
        th, _ = _token(r)
        ok = isinstance(th, bytes) and len(th) == 33 and th[0] == 0
        return ok, "token %s" % (th.hex() if isinstance(th, bytes) else repr(th))
    arms, _ = _grant_arms(ctx, j)
    return arms_result(arms, NO_CTL, "result.data.token is a 33-byte system/hash under 0x00")


@item("CORE-GRANT-TOKEN-INCLUDED-1", SEC, "connectivity/authenticate_capability_in_included")
def grant_token_included(ctx):
    def j(r, s):
        th, tok = _token(r)
        ok = isinstance(tok, dict) and tok.get("type") == TOKEN and tok.get("content_hash") == th
        return ok, "included[token] type %r" % (tok.get("type") if isinstance(tok, dict) else None)
    arms, _ = _grant_arms(ctx, j)
    return arms_result(arms, NO_CTL, "the token entity is in included under its hash")


@item("CORE-GRANT-GRANTER-1", SEC, "connectivity/authenticate_granter_identity")
def grant_granter(ctx):
    def j(r, s):
        th, tok = _token(r)
        g = tok.get("data", {}).get("granter") if isinstance(tok, dict) else None
        e = r.included.get(g) if isinstance(g, bytes) else None
        ok = (isinstance(e, dict) and e.get("type") == "system/peer" and isinstance(e.get("data"), dict)
              and set(e["data"].keys()) == {"public_key", "key_type"} and e.get("content_hash") == g
              and g == model.content_hash("system/peer", e["data"]))
        return ok, "granter entity %r" % ({k: (v if not isinstance(v, bytes) else v.hex()) for k, v in e.items()
                                           if k != "data"} if isinstance(e, dict) else None)
    arms, _ = _grant_arms(ctx, j)
    return arms_result(arms, NO_CTL, "the granter's two-field identity entity is in included under its floor hash")


@item("CORE-GRANT-GRANTER-2", SEC, "connectivity/authenticate_granter_identity")
def grant_granter_2(ctx):
    def j(r, s):
        th, tok = _token(r)
        g = tok.get("data", {}).get("granter") if isinstance(tok, dict) else None
        return g == s.responder["content_hash"], "granter %s, responder %s" % (
            g.hex() if isinstance(g, bytes) else g, s.responder["content_hash"].hex())
    arms, _ = _grant_arms(ctx, j)
    return arms_result(arms, NO_CTL, "the granter is the responder authenticated from its first frame")


@item("CORE-GRANT-GRANTEE-1", SEC, "none")
def grant_grantee(ctx):
    def j(r, s):
        th, tok = _token(r)
        g = tok.get("data", {}).get("grantee") if isinstance(tok, dict) else None
        return g == ctx.ident.hash, "grantee %s" % (g.hex() if isinstance(g, bytes) else g)
    arms, _ = _grant_arms(ctx, j)
    s2, a2, _ = establish_pair(ctx, ctx.ident2)
    s2.close()
    g2 = _token(a2)[1]["data"].get("grantee") if _token(a2)[1] else None
    return arms_result(arms, ctl(True, g2 == ctx.ident2.hash and g2 != ctx.ident.hash,
                                 {"second_identity_grantee": g2.hex() if isinstance(g2, bytes) else g2}),
                       "the grantee is the suite's own identity hash")


@item("CORE-GRANT-SIGNATURE-1", SEC, "connectivity/authenticate_capability_signature")
def grant_signature(ctx):
    flips = []

    def j(r, s):
        th, tok = _token(r)
        if not isinstance(tok, dict):
            return False, "no token"
        g = tok["data"].get("granter")
        ge = r.included.get(g)
        if not isinstance(ge, dict):
            return False, "no granter entity"
        cands = [e for e in r.included.values() if e.get("type") == "system/signature"
                 and e["data"].get("target") == th and e["data"].get("signer") == g]
        ok = model.signature_verifies(th, g, ge, r.included)
        resp_sig = [e for e in cands if e["data"].get("target") == r.env["root"]["content_hash"]]
        bad = bytearray(th)
        bad[-1] ^= 1
        flips.append(all(not ed25519.verify(ge["data"]["public_key"], bytes(bad), e["data"]["signature"])
                         for e in cands if isinstance(e["data"].get("signature"), bytes)))
        return ok and not resp_sig, "%d candidate(s); verifies %s" % (len(cands), ok)
    arms, _ = _grant_arms(ctx, j)
    return arms_result(arms, ctl(True, all(flips), {"one_byte_of_token_hash_flipped_fails": flips}),
                       "the token's signature is in included and verifies under the granter")


@item("CORE-GRANT-HASHES-1", SEC, "connectivity/authenticate_entity_hashes")
def grant_hashes(ctx):
    alt = []

    def j(r, s):
        bad = [("root", model.hash_binds(r.env["root"])), ("result", model.hash_binds(r.result))]
        for k, e in r.included.items():
            bad.append((k.hex()[:12], model.hash_binds(e) and k == e.get("content_hash")))
        m = S.deep(r.result)
        if isinstance(m.get("data"), dict):
            m["data"]["x-altered"] = 1
        alt.append(not model.hash_binds(m))
        fails = [n for n, ok in bad if not ok]
        return not fails, "non-binding: %s" % fails if fails else "all %d bind" % len(bad)
    arms, _ = _grant_arms(ctx, j)
    return arms_result(arms, ctl(True, all(alt), {"altered_copy_disagrees": alt}),
                       "every entity hashes to its key under ECFv1-SHA-256")


@item("CORE-GRANT-RESPONSE-SIGNED-1", SEC, "session_layer/session_authenticate_response_signed_names_its_request")
def grant_response_signed(ctx):
    r1, _ = run_arm(ctx, _auth(ctx, request_id="py-ecp-grant-signed-1"))
    r2, _ = run_arm(ctx, _auth(ctx, request_id="py-ecp-grant-signed-2"))
    ok = isinstance(r1, S.Response) and r1.signed and r1.names_sent
    c = isinstance(r2, S.Response) and r2.names_sent and r1.request != r2.request if ok else False
    return Result("PASS" if ok else "FAIL", "signed by the responder over the root, naming the authenticate" if ok
                  else "not signed, or not naming the authenticate", S.ev_summary(r1),
                  ctl(True, c, {"second": S.ev_summary(r2)}))


def self_minted(ctx, grants, grantee=None, ident=None):
    ident = ident or ctx.ident
    tok = model.entity(TOKEN, {"grants": grants, "granter": ident.hash, "grantee": grantee or ident.hash,
                               "created_at": S.now_ms(), "nonce": secrets.token_bytes(16)})
    return tok, ident.signature_entity(tok["content_hash"])


def not_refused_auth(r):
    return isinstance(r, S.Response) and r.signed and r.names_sent and r.status not in (401, 403)


# system/tree:get targets the suite can drive, in preference order; the item uses the first one T's grants cover
OPERABLE_TARGETS = ("system/type/", "system/handler/", "system/type/primitive/string")


@item("CORE-GRANT-OPERABLE-1", SEC, "none")
def grant_operable(ctx):
    s = established(ctx, probe=False)
    try:
        pid = s.responder_peer_id
        target = next((t for t in OPERABLE_TARGETS
                       if chain.covers(s.token["data"], pid, pid, "system/tree", "get", t)), None)
        if target is None:
            raise Skip("setup: T's grants cover no system/tree:get target the suite drives (%s)"
                       % ", ".join(OPERABLE_TARGETS))
        r = s.call(s.authored("system/tree", "get", {"targets": [target]}))
        tok, sig = self_minted(ctx, s.token["data"]["grants"])
        rc = s.call(s.authored("system/tree", "get", {"targets": [target]}, capability=tok["content_hash"],
                               extra_included=[tok, sig]))
    finally:
        s.close()
    ok = S.answered_ok(r)
    obs = dict(S.ev_summary(r), target=target)
    return Result("PASS" if ok else "FAIL", "a request within T's scope was accepted: 200" if ok
                  else "a request within T's scope was not answered 200", obs,
                  ctl(True, S.refused_as(rc, 403, "capability_denied"), S.ev_summary(rc)))


@item("CORE-GRANT-FLOOR-1", SEC, "connectivity/connection_grants_tree_handler, connectivity/connection_grants_types, "
      "connectivity/connection_grants_handlers")
def grant_floor(ctx):
    s = established(ctx, probe=False)
    arms = []
    cobs = {}
    differed = True
    try:
        tok, sig = self_minted(ctx, s.token["data"]["grants"])
        req = model.entity("system/capability/request", {"grants": [FLOOR[0]]})
        rows = [("1_tree_get_system_type", lambda **k: s.authored("system/tree", "get", {"targets": ["system/type/"]}, **k),
                 S.answered_ok),
                ("2_tree_get_system_handler", lambda **k: s.authored("system/tree", "get", {"targets": ["system/handler/"]}, **k),
                 S.answered_ok),
                # §3.6: request returns "a system/capability/grant containing the issued token"
                ("3_capability_request", lambda **k: s.authored("system/capability", "request", None, req, **k),
                 lambda r: chain.issued_token(r) is not None)]
        for name, mk, accepted in rows:
            r = s.call(mk())
            arms.append((name, "PASS" if accepted(r) else "FAIL", S.ev_summary(r)))
            rc = s.call(mk(capability=tok["content_hash"], extra_included=[tok, sig]))
            cobs[name] = S.ev_summary(rc)
            differed = differed and S.refused_as(rc, 403, "capability_denied")
    finally:
        s.close()
    res = arms_result(arms, ctl(True, differed, cobs), "each floor probe accepted (SHOULD level)")
    res.observed["level"] = "SHOULD"
    return res


@item("CORE-GRANT-RECORD-1", SEC, "session_layer/session_fold_authenticate_grant_is_a_record")
def grant_record(ctx):
    def mk(as_entity):
        def b(s):
            tok, sig = self_minted(ctx, FLOOR, grantee=s.responder["content_hash"])
            g = {"token": tok["content_hash"]}
            if as_entity:
                g = model.entity(GRANT, g)
            return s.build_auth(ctx.ident, params={"grant": g}, extra_included=[tok, sig])[0]
        return b
    ra, _ = run_arm(ctx, mk(False))
    rb, _ = run_arm(ctx, mk(True))
    arms = [("a_bare_record", "PASS" if S.established(ra) else "FAIL", S.ev_summary(ra)),
            ("b_entity_envelope",) + score_refusal(rb, 400, "invalid_request")]
    return arms_result(arms, ctl(True, S.established(ra) and not S.established(rb), {"a_vs_b": "the shape of grant"}),
                       "a bare record establishes; an entity envelope is 400 invalid_request")


def _replaced(ctx, via_renew):
    s = established(ctx, probe=False)
    s2 = None
    try:
        t1, g1 = s.token, s.grant
        p = s.call(s.probe())
        if not not_refused_auth(p):
            raise Skip("setup: the probe under T1 was refused: %r" % (S.ev_summary(p),))
        if via_renew:
            rn = s.call(s.renew())
            if not S.answered_ok(rn):
                raise Skip("setup: renew not answered 200: %r" % (S.ev_summary(rn),))
            th = rn.result.get("data", {}).get("token")
            s.take_grant(rn)
        else:
            s2 = S.Session(ctx)
            why = s2.establish(ctx.ident)
            if why:
                raise Skip("setup: session B: " + why)
            th = s2.token["content_hash"]
            s.token, s.grant = s2.token, s2.grant
        t2, g2 = s.token, s.grant
        obs = {"T1": t1["content_hash"].hex(), "T2": th.hex() if isinstance(th, bytes) else th}
        if th == t1["content_hash"]:
            if via_renew:
                return Result("not-applicable", "T2 = T1: the granter returned the previously minted token (§4.2 MAY)",
                              obs, ctl(False, None, None, "no fresh mint, nothing to revoke"))
            # §4.2's MAY: no fresh mint, so the one way to break "at most one live token" is to leave none — to have
            # revoked the very token it delivers again. P under it, on the first session, is not refused 401/403.
            r = s.call(s.probe())
            obs["P_under_the_one_token"] = S.ev_summary(r)
            ok = not_refused_auth(r)
            return Result("PASS" if ok else "FAIL", "T2 = T1 (§4.2 MAY): the one token, delivered twice, is honored"
                          if ok else "T2 = T1, and the token delivered twice is refused: no live token is left", obs,
                          ctl(False, None, None, "no fresh mint: nothing was revoked to compare with"))
        s.token, s.grant = t1, g1
        r = s.call(s.probe())
        s.token, s.grant = t2, g2
        rc = s.call(s.probe())
        ok = S.refused_as(r, 403, "capability_revoked")
        obs["P_under_T1"] = S.ev_summary(r)
        return Result("PASS" if ok else "FAIL", "P under T1 refused 403 capability_revoked" if ok else
                      "P under the replaced token T1 was not refused 403 capability_revoked", obs,
                      ctl(True, not_refused_auth(rc), {"P_under_T2": S.ev_summary(rc)}))
    finally:
        s.close()
        if s2:
            s2.close()


@item("CORE-GRANT-REPLACED-1", SEC, "security/handshake_tokens_from_sequential_authenticates_leave_one_live, "
      "security/handshake_token_replaced_at_half_life_is_revoked")
def grant_replaced_1(ctx):
    return _replaced(ctx, False)


@item("CORE-GRANT-REPLACED-2", SEC, "security/handshake_token_replaced_at_half_life_is_revoked")
def grant_replaced_2(ctx):
    return _replaced(ctx, True)


@item("CORE-GRANT-REPLACED-3", SEC, "security/handshake_tokens_from_concurrent_authenticates_leave_one_live")
def grant_replaced_3(ctx):
    a, b = S.Session(ctx), S.Session(ctx)
    try:
        for s in (a, b):
            why = s.ready()
            if why:
                raise Skip("setup: " + why)
        ea, _ = a.build_auth(ctx.ident)
        eb, _ = b.build_auth(ctx.ident)
        a.ident = b.ident = ctx.ident
        na, nb = a.send(ea), b.send(eb)          # both sent before either response is read
        ra, rb = a.next(S.T_RESPONSE, na), b.next(S.T_RESPONSE, nb)
        obs = {"both_sent_before_either_read": True,
               "authenticate_A": S.ev_summary(ra[1]) if ra[0] == "response" else ra[0],
               "authenticate_B": S.ev_summary(rb[1]) if rb[0] == "response" else rb[0]}
        for s, r in ((a, ra), (b, rb)):
            if r[0] != "response" or not S.established(r[1]):
                raise Skip("setup: both handshakes must establish: %r" % (obs,))
            s.auth_resp = r[1]
            s.take_grant(r[1])
        ta, tb = a.token["content_hash"], b.token["content_hash"]
        obs.update(Ta=ta.hex(), Tb=tb.hex())
        pa, pb = a.call(a.probe()), b.call(b.probe())
        if ta == tb:
            # §4.2's MAY: one token for both. "At most one live" can then break only by leaving none live
            obs.update(P_on_A=S.ev_summary(pa), P_on_B=S.ev_summary(pb))
            ok = not_refused_auth(pa) and not_refused_auth(pb)
            return Result("PASS" if ok else "FAIL", "Ta = Tb (§4.2 MAY): the one token is honored on both sessions"
                          if ok else "Ta = Tb, and the one token is refused: no live token is left", obs,
                          ctl(False, None, None, "no fresh mint: nothing was revoked to compare with"))
    finally:
        a.close()
        b.close()
    obs.update(P_on_A_under_Ta=S.ev_summary(pa), P_on_B_under_Tb=S.ev_summary(pb))
    rev = [S.refused_as(pa, 403, "capability_revoked"), S.refused_as(pb, 403, "capability_revoked")]
    live = [not_refused_auth(pa), not_refused_auth(pb)]
    ok = (rev[0] and live[1]) or (rev[1] and live[0])
    # the control is the probe under the token that was not revoked: admissible, so the other's refusal is its token's
    differed = ok
    if not ok and live[0] and live[1]:
        msg = "both tokens live: the granter holds two live handshake tokens for one identity"
    elif not ok:
        msg = "not exactly one probe 403 capability_revoked with the other admitted"
    else:
        msg = "exactly one of the two tokens revoked (403 capability_revoked), the other admitted"
    return Result("PASS" if ok else "FAIL", msg, obs,
                  ctl(True, differed, {"the_unrevoked_token_admitted": any(live), "note": "the probe under the token "
                      "that was not revoked is the control (0.7); a pass does not show the 0.8.3.41 interleaving was "
                      "exercised (the item's caveat)"}))


@item("CORE-RENEW-GRANT-1", SEC, "session_layer/session_renew_returns_current_grant")
def renew_grant(ctx):
    s = established(ctx, probe=False)
    try:
        t = s.token
        rn = s.call(s.renew())
        obs = S.ev_summary(rn)
        ok = False
        if S.answered_ok(rn) and rn.result.get("type") == GRANT:
            th, tok = _token(rn)
            if isinstance(tok, dict):
                same = {k: tok["data"].get(k) == t["data"].get(k) for k in ("grants", "grantee", "granter")}
                obs["field_equal"] = same
                obs["same_token"] = th == t["content_hash"]
                ok = all(same.values())
    finally:
        s.close()
    s, ev = first_frame(ctx)
    try:
        s.judge_first()
        s.send(s.renew())
        evs = read_all(s, S.W_CLOSE)
        c = not any(e[0] in ("response", "undecodable") for e in evs) and evs[-1][0] == "eof"
        cobs = describe(evs)
    finally:
        s.close()
    return Result("PASS" if ok else "FAIL", "renew returned the current grant" if ok else
                  "renew did not return a grant field-equal to T", obs, ctl(True, c, cobs))


@item("CORE-NEGOTIATE-PROTOCOLS-ABSENT-1", SEC, "session_layer/session_authenticate_absent_protocols_400")
def negotiate_protocols_absent(ctx):
    arms = []
    for name, b in (("1_absent", _auth(ctx, params_del=("protocols",))), ("2_empty", _auth(ctx, params={"protocols": []}))):
        r, _ = run_arm(ctx, b)
        arms.append((name,) + score_refusal(r, 400, "invalid_request"))
    rc, _ = run_arm(ctx, _auth(ctx))
    return arms_result(arms, ctl(True, S.established(rc), S.ev_summary(rc)), "each 400 invalid_request")


@item("CORE-NEGOTIATE-PROTOCOLS-DISJOINT-1", SEC, "session_layer/session_authenticate_incompatible_protocol_400")
def negotiate_protocols_disjoint(ctx):
    seen = {}

    def b(s):
        hp = s.first["root"]["data"].get("protocols", [])
        v = "entity-core/0.0"
        while v in hp:
            v += "0"
        seen["value"] = v
        seen["hello_protocols"] = hp
        return s.build_auth(ctx.ident, params={"protocols": [v]})[0]
    r, _ = run_arm(ctx, b)
    out, obs = score_refusal(r, 400, "incompatible_protocol")
    obs.update(seen)
    rc, _ = run_arm(ctx, _auth(ctx))
    return Result(out, "400 incompatible_protocol" if out == "PASS" else "not 400 incompatible_protocol", obs,
                  ctl(True, S.established(rc), S.ev_summary(rc)))


@item("CORE-NEGOTIATE-HASH-FORMATS-1", SEC, "negotiation/format_disjoint_reject")
def negotiate_hash_formats(ctx):
    seen = {}

    def b(s):
        offered = s.first["root"]["data"].get("hash_formats", ["ecfv1-sha256"])
        v = "ecfv1-blake3" if "ecfv1-blake3" not in offered else "ecfv1-unallocated"
        seen.update(value=v, offered=offered)
        return s.build_auth(ctx.ident, params={"hash_formats": [v]})[0]
    r, _ = run_arm(ctx, b)
    out, obs = score_refusal(r, 400, "incompatible_hash_format")
    obs.update(seen)
    rc, _ = run_arm(ctx, _auth(ctx, params={"hash_formats": ["ecfv1-sha256"]}))
    return Result(out, "400 incompatible_hash_format" if out == "PASS" else "not 400 incompatible_hash_format", obs,
                  ctl(True, S.established(rc), S.ev_summary(rc)))


@item("CORE-NEGOTIATE-KEY-TYPES-1", SEC, "negotiation/keytype_disjoint_reject")
def negotiate_key_types_1(ctx):
    # §4.5 compares each peer's own key_type with the OTHER's set: key_types = ["ed448"] at an Ed25519 responder fails
    # only the half "the responder's own key_type is in the initiator's set"; the suite's Ed25519 key_type is in the
    # responder's set, so the other half holds. Whether the list names the suite's own key_type enters neither half.
    seen = {}

    def b(s):
        kt = s.responder["data"]["key_type"]
        seen["responder_key_type"] = kt
        v = "ed448" if kt != "ed448" else "ml-dsa-65"
        seen["key_types"] = [v]
        return s.build_auth(ctx.ident, params={"key_types": [v]})[0]

    def control(s):
        kt = s.responder["data"]["key_type"]
        return s.build_auth(ctx.ident, params={"key_types": [kt] + (["ed25519"] if kt != "ed25519" else [])})[0]
    r, _ = run_arm(ctx, b)
    out, obs = score_refusal(r, 400, "unsupported_key_type")
    obs.update(seen, note="the responder's key_type is absent from key_types; the suite's own key_type is one the "
                          "responder offers, so only that half of mutual verifiability fails (§4.5)")
    rc, _ = run_arm(ctx, control)
    return Result(out, "400 unsupported_key_type" if out == "PASS" else "not 400 unsupported_key_type", obs,
                  ctl(True, S.established(rc), S.ev_summary(rc)))


class Ed448Identity:
    """An Ed448 identity the suite holds (RFC 8032 §5.2, `ecp/ed448.py`): its system/peer entity under the floor
    hash (§4.5a item 1a) and its canonical peer-id (§1.5: key_type 0x02, hash_type 0x01, §7.4). Duck-typed to the
    Ed25519 Identity, so the authenticate is built by the same code with `key_type` set to "ed448"."""

    def __init__(self, seed):
        self.seed = seed
        self.public = ed448.public_key(seed)
        self.peer = model.entity("system/peer", {"public_key": self.public, "key_type": "ed448"})
        self.hash = self.peer["content_hash"]
        self.peer_id = model.derive_peer_id(self.public, model.KEY_TYPE_CODES["ed448"])

    def sign_hash(self, h):
        return ed448.sign(self.seed, h)

    def signature_entity(self, target, signer=None, sig=None):
        if sig is None:
            sig = self.sign_hash(target)
        return model.entity("system/signature", {"target": target, "signer": signer or self.hash, "signature": sig})


@item("CORE-NEGOTIATE-KEY-TYPES-2", SEC, "none")
def negotiate_key_types_2(ctx):
    s, ev = first_frame(ctx)
    try:
        offered = s.first["root"]["data"].get("key_types", ["ed25519"]) if ev[0] == "frame" else None
    finally:
        s.close()
    if offered is None:
        raise Skip("setup: no first frame to read the responder's offered key types from")
    if "ed448" in offered:
        return Result("SKIP", "precondition: the responder offers every key type the suite can hold (ed25519, ed448; "
                      "key_types %r)" % (offered,), {"responder_key_types": offered},
                      ctl(False, None, None, "not run: the precondition did not hold"))
    k448 = Ed448Identity(hashlib.shake_256(b"py-entity-core-protocol/identity/ed448").digest(ed448.N))

    def arm(s):
        kt = s.responder["data"]["key_type"]
        return s.build_auth(k448, params={"key_type": "ed448", "key_types": [kt]})[0]

    def control(s):
        kt = s.responder["data"]["key_type"]
        return s.build_auth(ctx.ident, params={"key_types": [kt]})[0]
    r, _ = run_arm(ctx, arm)
    out, obs = score_refusal(r, 400, "unsupported_key_type")
    obs.update(responder_key_types=offered, suite_key_type="ed448", suite_peer_id=k448.peer_id)
    rc, _ = run_arm(ctx, control)
    return Result(out, "400 unsupported_key_type" if out == "PASS" else "not 400 unsupported_key_type", obs,
                  ctl(True, S.established(rc), {"ed25519_identity": S.ev_summary(rc)}))


UNDEFINED_OP = "conformance-unimplemented"    # an operation name no specification defines (as CORE-CONNECT-ORDER-1)


@item("CORE-CONNECT-UNIMPLEMENTED-1", SEC, "none")
def connect_unimplemented(ctx):
    s = established(ctx, probe=False)
    try:
        ru = s.call(s.renew(data_over={"operation": UNDEFINED_OP}))
        rp = s.call(s.renew(data_over={"operation": "ping"}))
        rc = s.call(s.renew())
    finally:
        s.close()
    arms = [("u_undefined_operation", "PASS" if S.refused_as(ru, 501, "unsupported_operation") else "FAIL",
             S.ev_summary(ru))]
    # (p) `ping`: §4.2's own example. 501 is the core's answer and 400 invalid_request is named non-conformant; any
    # other answer may be a peer that implements EXTENSION-NETWORK's ping, which this check set does not read, so it
    # is not-applicable where the posture declares that extension and inconclusive otherwise (the item says so)
    ext = (ctx.posture or {}).get("extensions")
    declares = isinstance(ext, list) and "EXTENSION-NETWORK" in ext
    if S.refused_as(rp, 501, "unsupported_operation"):
        p = "PASS"
    elif not isinstance(rp, S.Response) or not (rp.signed and rp.names_sent) or \
            (rp.status == 400 and rp.code == "invalid_request"):
        p = "FAIL"
    else:
        p = "not-applicable" if declares else "inconclusive"
    arms.append(("p_ping", p, dict(S.ev_summary(rp), posture_declares_extension_network=declares)))
    return arms_result(arms, ctl(True, S.answered_ok(rc) and rc.result.get("type") == GRANT, S.ev_summary(rc)),
                       "501 unsupported_operation for an operation the peer does not implement")


@item("CORE-CONNECT-SECOND-AUTH-1", SEC, "session_layer/session_second_authenticate_409")
def connect_second_auth(ctx):
    s = established(ctx, probe=False)
    try:
        r = s.call(s.build_auth(ctx.ident)[0])
    finally:
        s.close()
    rc, _ = run_arm(ctx, _auth(ctx))
    ok = S.refused_as(r, 409, "connection_already_established")
    return Result("PASS" if ok else "FAIL", "409 connection_already_established" if ok else "not 409", S.ev_summary(r),
                  ctl(True, S.established(rc), S.ev_summary(rc)))


def _two_frames_one_write(ch, a, b):
    """Two frames in one write, each in the binding's own transport messages: sealed over ecs (ECS §3), plain's
    DATA messages over plain."""
    if hasattr(ch, "seal_frame"):
        return ch.conn.send(b"".join(ch.seal_frame(a) + ch.seal_frame(b)))
    return ch.send_raw(plain.data_messages(plain.frame(a) + plain.frame(b)))


def _send_close(ch):
    """The core's CLOSE transport message, in the binding's own form (§4.0)."""
    if hasattr(ch, "send_close"):
        return ch.send_close()
    return ch.send_raw(plain.message(plain.CLOSE))


@item("CORE-CONNECT-REFUSED-AUTH-1", SEC, "session_layer/session_refused_authenticate_ends_session")
def connect_refused_auth(ctx):
    k2 = ctx.ident2
    arms = []
    for name, kw, st, code in (("1_protocols_absent", {"params_del": ("protocols",)}, 400, "invalid_request"),
                               ("2_signature_by_other_key", {"proof_signer": k2}, 401, "authentication_failed")):
        s, ev = first_frame(ctx)
        try:
            s.judge_first()
            env, _ = s.build_auth(ctx.ident, **kw)
            if name.startswith("2"):
                # signer field stays the suite's identity; the bytes are k2's
                env, parts = s.build_auth(ctx.ident, sign_proof=False)
                ph = parts["proof"]["content_hash"]
                bad = ctx.ident.signature_entity(ph, sig=k2.sign_hash(ph))
                env["included"][bad["content_hash"]] = bad
            na = model.name_of(env)
            rn = s.renew()
            nr = model.name_of(rn)
            s.sent["a"], s.sent["r"] = na, nr
            _two_frames_one_write(s.ch, S.encode_env(env), S.encode_env(rn))
            evs = read_all(s, S.W_CLOSE)
            resps = [e[1] for e in evs if e[0] == "response"]
            to_auth = [x for x in resps if x.request == na]
            to_renew = [x for x in resps if x.request == nr]
            ci = next((i for i, e in enumerate(evs) if e[0] == "close"), None)
            after_close = ci is not None and any(e[0] in ("response", "undecodable") for e in evs[ci + 1:])
            ok = (len(resps) == 1 and len(to_auth) == 1 and to_auth[0].status == st and to_auth[0].code == code
                  and to_auth[0].signed and not to_renew and ci is not None and not after_close)
            arms.append((name, "PASS" if ok else "FAIL", {"events": describe(evs)}))
        finally:
            s.close()
    s, ev = first_frame(ctx)
    try:
        s.judge_first()
        env, _ = s.build_auth(ctx.ident)
        rn = s.renew()
        na, nr = model.name_of(env), model.name_of(rn)
        _two_frames_one_write(s.ch, S.encode_env(env), S.encode_env(rn))
        got = {}
        for _ in range(2):
            e = s.next(S.T_RESPONSE)
            if e[0] == "response":
                got[e[1].request] = e[1].status
        c = got.get(na) == 200 and got.get(nr) == 200
    finally:
        s.close()
    return arms_result(arms, ctl(True, c, {"statuses": [got.get(na), got.get(nr)]}),
                       "the refusal answered, the pipelined renew not, then the responder's CLOSE")


def _members(ctx, s):
    return {"author": ctx.ident.hash, "capability": s.token["content_hash"] if s.token else bytes(33),
            "audience": s.responder_peer_id, "expires_at": S.now_ms() + 120000}


@item("CORE-CONNECT-REFUSED-DEADLINE-1", SEC, "none")
def connect_refused_deadline(ctx):
    post = ctx.posture or {}
    d = None
    for k in ("refused_session_deadline_ms", "drain_deadline_ms"):
        if isinstance(post.get(k), int):
            d = post[k]
    why = ("precondition: the peer's declared deadline D for ending a refused session is posture data (the item), and "
           "the posture %r declares none; a declaration is not wire-observable, so the item does not run (SKIP, "
           "GUIDE-CONFORMANCE §3.6a rule 3). The suite's own allowance A would be 5000 ms." % (post.get("name"),))
    if d is None:
        return Result("SKIP", why, {"posture": post.get("name"), "D": None, "A_ms": 5000},
                      ctl(False, None, None, "not run: precondition"))
    k2 = ctx.ident2
    allowance = 5.0

    def refused(s):
        env, parts = s.build_auth(ctx.ident, sign_proof=False)
        ph = parts["proof"]["content_hash"]
        bad = ctx.ident.signature_entity(ph, sig=k2.sign_hash(ph))
        env["included"][bad["content_hash"]] = bad
        return env
    # the arm: the suite sends nothing more, does not end the transport, and acts on nothing it receives (the bytes
    # are left to the kernel/the channel buffer, which the peer cannot observe)
    s, ev = first_frame(ctx)
    try:
        s.judge_first()
        s.ch.send_frame(S.encode_env(refused(s)))
        t0 = time.monotonic()
        state, _extra = s.ch.conn.wait_eof(t0 + d / 1000.0 + allowance)
        ended = round(time.monotonic() - t0, 3) if state == "eof" else None
    finally:
        s.close()
    # the control: the same refused authenticate, then the suite reads the refusal and the CLOSE and sends its own
    s, ev = first_frame(ctx)
    try:
        s.judge_first()
        s.ch.send_frame(S.encode_env(refused(s)))
        evs = read_all(s, S.W_CLOSE)
        t1 = time.monotonic()
        _send_close(s.ch)
        cstate, _ = s.ch.conn.wait_eof(t1 + S.W_CLOSE)
        cended = round(time.monotonic() - t1, 3) if cstate == "eof" else None
    finally:
        s.close()
    obs = {"D_ms": d, "A_ms": int(allowance * 1000), "ended_after_s": ended}
    differed = cended is not None and cended < d / 1000.0
    out = "PASS" if ended is not None else "FAIL"
    return Result(out, "the refused session ended within D + A" if ended is not None else
                  "the transport was still open at D + A", obs,
                  ctl(True, differed, {"suite_closes_at_once": describe(evs), "ended_after_suite_close_s": cended}))


@item("CORE-CONNECT-BARE-1", SEC, "session_layer/session_amend_d6_connect_operation_is_bare, "
      "session_layer/session_amend_d13_connect_carries_no_authoring_member")
def connect_bare_1(ctx):
    s = established(ctx, probe=False)
    arms = []
    try:
        m = _members(ctx, s)
        rows = [("1_author", {"author": m["author"]}, False), ("2_author_signed", {"author": m["author"]}, True),
                ("3_capability", {"capability": m["capability"]}, False), ("4_audience", {"audience": m["audience"]}, False),
                ("5_expires_at", {"expires_at": m["expires_at"]}, False)]
        for name, over, signed in rows:
            env = s.renew(data_over=over)
            if signed:
                env = model.make_envelope(env["root"], [ctx.ident.peer, ctx.ident.signature_entity(env["root"]["content_hash"])])
            r = s.call(env)
            arms.append((name, "PASS" if S.refused_as(r, 400, "invalid_request") else "FAIL", S.ev_summary(r)))
        rc = s.call(s.renew())
    finally:
        s.close()
    return arms_result(arms, ctl(True, S.answered_ok(rc) and rc.result.get("type") == GRANT, S.ev_summary(rc)),
                       "each 400 invalid_request, named")


@item("CORE-CONNECT-BARE-2", SEC, "none")
def connect_bare_2(ctx):
    k = ctx.ident
    rows = [("1_author", {"author": k.hash}, False), ("2_author_signed", {"author": k.hash}, True),
            # "any well-formed hash": a content hash of an entity, not ZERO_HASH (which §1.2 sets apart by value)
            ("3_capability", {"capability": model.content_hash("primitive/any", {"py-ecp": "capability"})}, False),
            ("4_audience", None, False),
            ("5_expires_at", {"expires_at": S.now_ms() + 120000}, False)]
    arms = []
    for name, over, signed in rows:
        def b(s, over=over, signed=signed, name=name):
            o = over if over is not None else {"audience": s.responder_peer_id}
            env, _ = s.build_auth(k, execute=o)
            if signed:
                env["included"][k.signature_entity(env["root"]["content_hash"])["content_hash"]] = \
                    k.signature_entity(env["root"]["content_hash"])
            return env
        r, _ = run_arm(ctx, b)
        arms.append((name,) + score_refusal(r, 400, "invalid_request"))
    rc, _ = run_arm(ctx, _auth(ctx))
    return arms_result(arms, ctl(True, S.established(rc), S.ev_summary(rc)), "each 400 invalid_request")


@item("CORE-CONNECT-ORDER-1", SEC, "session_layer/session_amend_d13_connect_carries_no_authoring_member, "
      "session_layer/session_amend_d7_once_on_connect")
def connect_order_1(ctx):
    s = established(ctx, probe=False)
    arms = []
    cobs = {}
    differed = True
    try:
        m = _members(ctx, s)
        rows = [("1_audience", {"audience": m["audience"]}), ("2_author", {"author": m["author"]}),
                ("3_capability", {"capability": m["capability"]}), ("4_expires_at", {"expires_at": m["expires_at"]}),
                ("5_author_expires_at", {"author": m["author"], "expires_at": m["expires_at"]})]
        for name, over in rows:
            r = s.call(s.renew(data_over=dict(over, operation="conformance-unimplemented")))
            arms.append((name, "PASS" if S.refused_as(r, 501, "unsupported_operation") else "FAIL", S.ev_summary(r)))
            rc = s.call(s.renew(data_over=over))
            cobs[name] = S.ev_summary(rc)
            differed = differed and S.refused_as(rc, 400, "invalid_request")
    finally:
        s.close()
    return arms_result(arms, ctl(True, differed, cobs), "each 501 unsupported_operation")


def _second_auth_rows(ctx, s):
    m = _members(ctx, s)
    return [("1_author", {"author": m["author"]}), ("2_capability", {"capability": m["capability"]}),
            ("3_audience", {"audience": m["audience"]}), ("4_expires_at", {"expires_at": m["expires_at"]}),
            ("5_author_expires_at", {"author": m["author"], "expires_at": m["expires_at"]})]


@item("CORE-CONNECT-ORDER-2", SEC, "session_layer/session_amend_d7_once_on_connect")
def connect_order_2(ctx):
    s = established(ctx, probe=False)
    arms = []
    try:
        rows = _second_auth_rows(ctx, s)
        for name, over in rows:
            r = s.call(s.build_auth(ctx.ident, execute=over)[0])
            arms.append((name, "PASS" if S.refused_as(r, 409, "connection_already_established") else "FAIL",
                         S.ev_summary(r)))
    finally:
        s.close()
    cobs = {}
    differed = True
    for name, over in rows:
        r, _ = run_arm(ctx, _auth(ctx, execute=over))
        out, o = score_refusal(r, 400, "invalid_request")
        cobs[name] = o
        differed = differed and out == "PASS"
    return arms_result(arms, ctl(True, differed, cobs), "each 409 connection_already_established")


@item("CORE-CONNECT-ORDER-3", SEC, "none")
def connect_order_3(ctx):
    s = established(ctx, probe=False)
    try:
        r = s.call(s.build_auth(ctx.ident, params_del=("protocols",))[0])
    finally:
        s.close()
    rc, _ = run_arm(ctx, _auth(ctx, params_del=("protocols",)))
    ok = S.refused_as(r, 409, "connection_already_established")
    out, cobs = score_refusal(rc, 400, "invalid_request")
    return Result("PASS" if ok else "FAIL", "409, params not evaluated" if ok else "not 409", S.ev_summary(r),
                  ctl(True, out == "PASS", cobs))


@item("CORE-CONNECT-MEMBER-TYPES-1", SEC, "session_layer/session_amend_d1_authenticate_member_types")
def connect_member_types_1(ctx):
    s = established(ctx, probe=False)
    try:
        r = s.call(s.build_auth(ctx.ident, execute={"audience": 7})[0])
        rc = s.call(s.build_auth(ctx.ident)[0])
    finally:
        s.close()
    ok = S.refused_as(r, 400, "invalid_request")
    return Result("PASS" if ok else "FAIL", "400 invalid_request at member types" if ok else "not 400 invalid_request",
                  S.ev_summary(r), ctl(True, S.refused_as(rc, 409, "connection_already_established"), S.ev_summary(rc)))


@item("CORE-CONNECT-MEMBER-TYPES-2", SEC, "session_layer/session_amend_d1_authenticate_member_types")
def connect_member_types_2(ctx):
    r, _ = run_arm(ctx, _auth(ctx, execute={"audience": 7}))
    out, obs = score_refusal(r, 400, "invalid_request")
    rc, _ = run_arm(ctx, _auth(ctx))
    return Result(out, "400 invalid_request, refused as an authenticate" if out == "PASS" else
                  "not refused 400 invalid_request as an authenticate", obs, ctl(True, S.established(rc), S.ev_summary(rc)))


@item("CORE-CONNECT-UNKNOWN-MEMBER-1", SEC, "session_layer/session_amend_d7_once_on_connect")
def connect_unknown_member(ctx):
    arms = []
    ra, _ = run_arm(ctx, _auth(ctx, execute={"once": True}))
    arms.append(("a_authenticate", "PASS" if S.established(ra) else "FAIL", S.ev_summary(ra)))
    s = established(ctx, probe=False)
    try:
        rb = s.call(s.renew(data_over={"once": True}))
        arms.append(("b_renew", "PASS" if S.answered_ok(rb) and rb.result.get("type") == GRANT else "FAIL",
                     S.ev_summary(rb)))
        rcu = s.call(s.renew(data_over={"once": True, "operation": "conformance-unimplemented"}))
        arms.append(("c_unimplemented", "PASS" if S.refused_as(rcu, 501, "unsupported_operation") else "FAIL",
                     S.ev_summary(rcu)))
        rd = s.call(s.build_auth(ctx.ident, execute={"once": True})[0])
        arms.append(("d_second_authenticate", "PASS" if S.refused_as(rd, 409, "connection_already_established")
                     else "FAIL", S.ev_summary(rd)))
        rc = s.call(s.renew(data_over={"capability": s.token["content_hash"]}))
    finally:
        s.close()
    return arms_result(arms, ctl(True, S.refused_as(rc, 400, "invalid_request"), S.ev_summary(rc)),
                       "once ignored on every connect EXECUTE")


# ================================================================ a token nothing revoked

class Sentinel:
    """CORE-GRANT-UNTOUCHED-1's identity Q: one session established before the run's first item, and Q's token T
    presented after each item while T is unexpired. Where Q's session has ended, the probe is carried, authored by Q
    under T, on a fresh session (§4.2a), so T is presented without a handshake that would replace it.

    §4.4: a handshake mint carries its policy entry's `ttl_ms`, so a conformant peer may give T any finite life. T's
    `expires_at` is read when T is delivered, and from the first item after which the responder's clock (estimated
    from the hello's timestamp plus the time elapsed since, less MARGIN_MS) reaches it, no probe is sent: an expiry is
    not a revocation, and a shorter observation is never a FAIL."""

    MARGIN_MS = 5000

    def __init__(self, ctx):
        from ..chain import fresh
        self.ctx = ctx
        self.Q = fresh()
        self.s = established(ctx, ident=self.Q, probe=True)
        self.token, self.chain = self.s.token, list(self.s.grant)
        exp = self.token.get("data", {}).get("expires_at")
        self.expires_at = exp if isinstance(exp, int) and not isinstance(exp, bool) else None
        ts = self.s.t0()
        self._clock = (ts if ts is not None else S.now_ms(), time.monotonic(),
                       "the hello's timestamp" if ts is not None else "the suite's own clock (the hello has no usable "
                       "timestamp)")
        self.ended = None
        self.log = []

    def peer_now(self):
        ms, mono, _ = self._clock
        return ms + int((time.monotonic() - mono) * 1000)

    def unexpired(self):
        return self.expires_at is None or self.peer_now() < self.expires_at - self.MARGIN_MS

    def _carried(self, carrier=None):
        from ..chain import fresh
        c = carrier or S.Session(self.ctx)
        try:
            if carrier is None and c.establish(fresh()):
                return ("no-carrier",)
            env = c.authored("system/tree", "get", {"targets": ["system/type/"]}, ident=self.Q,
                             capability=self.token["content_hash"], extra_included=self.chain)
            return c.call(env)
        finally:
            if carrier is None:
                c.close()

    def probe(self):
        r = self.s.call(self.s.probe()) if self.s is not None else None
        how = "own session"
        if not isinstance(r, S.Response):
            if self.s is not None:
                self.s.close()
                self.s = None
            r, how = self._carried(), "carried"
        return r, how

    def check(self, after):
        if self.ended is not None:
            return
        if not self.unexpired():
            self.ended = {"after": after, "why": "T's expires_at reached by the responder's clock (estimated from %s); "
                                                 "no probe sent from here" % self._clock[2]}
            return
        r, how = self.probe()
        self.log.append({"after": after, "live": S.answered_ok(r), "how": how,
                         "answer": S.ev_summary(r) if not S.answered_ok(r) else None})

    def control(self):
        """Q authenticates again, on a new session. A fresh mint revokes T (§4.2); the probe under T must then be
        403 capability_revoked. Returns (differed or None when not constructible, observed)."""
        if not self.unexpired():
            return None, {"reason": "T is expired, so a fresh mint revokes nothing (§4.2: every handshake token "
                                    "that is unexpired and unrevoked)"}
        s2 = S.Session(self.ctx)
        try:
            why = s2.establish(self.Q)
            if why:
                return None, {"reason": "Q's second handshake did not establish: %s" % why}
            t2 = s2.token["content_hash"]
            if t2 == self.token["content_hash"]:
                return None, {"reason": "the second handshake returned T itself (§4.2 MAY return a previously minted "
                                        "token): no fresh mint, nothing to revoke"}
            if self.s is not None:
                r, how = self.s.call(self.s.probe()), "Q's first session"
            else:
                r, how = self._carried(carrier=s2), "carried on Q's second session"
            return S.refused_as(r, 403, "capability_revoked"), {"T2": t2.hex(), "probe_under_T": S.ev_summary(r),
                                                                 "how": how}
        finally:
            s2.close()

    def close(self):
        if self.s is not None:
            self.s.close()


@item("CORE-GRANT-UNTOUCHED-1", SEC, "connectivity/shared_credential_live_after_every_category")
def grant_untouched(ctx):
    sen = getattr(ctx, "sentinel", None)
    if sen is None:
        why = getattr(ctx, "sentinel_why", "the run did not open the sentinel session")
        raise Skip("setup: %s" % why)
    try:
        log = list(sen.log)
        dead = [x for x in log if not x["live"]]
        differed, cobs = sen.control()
    finally:
        sen.close()
    obs = {"items_checked": len(log), "first_not_live_after": dead[0] if dead else None,
           "carried_checks": sum(1 for x in log if x["how"] == "carried"),
           "T_expires_at": sen.expires_at, "observation_ended": sen.ended}
    c = ctl(True, differed, cobs) if differed is not None else ctl(False, None, None, why=cobs["reason"])
    if dead:
        out = "FAIL"
    elif not log:
        out = "inconclusive"     # nothing was observed: T expired before the first item ended, or no item ran
    else:
        out = "PASS"
    return arms_result([("l", out, obs)], c, "Q's token, which nothing revoked, answered after every item while "
                                              "it was unexpired")
