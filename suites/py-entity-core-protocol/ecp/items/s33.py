"""Check-set §3.3 (0.7, reading 0.8.4) — what authenticate returns, negotiation, and the connect operations."""

import secrets
import time

from .. import ed25519, model, session as S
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
            if not isinstance(r, S.Response) or r.status != 200:
                arms.append((name, "FAIL", dict(S.ev_summary(r), note="not a 200")))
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
    ok = isinstance(r, S.Response) and r.status == 200
    return Result("PASS" if ok else "FAIL", "status 200" if ok else "not 200", S.ev_summary(r),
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


@item("CORE-GRANT-OPERABLE-1", SEC, "none")
def grant_operable(ctx):
    s = established(ctx, probe=False)
    try:
        r = s.call(s.probe())
        tok, sig = self_minted(ctx, s.token["data"]["grants"])
        rc = s.call(s.authored("system/tree", "get", {"targets": ["system/type/"]}, capability=tok["content_hash"],
                               extra_included=[tok, sig]))
    finally:
        s.close()
    ok = not_refused_auth(r)
    return Result("PASS" if ok else "FAIL", "a request under the delivered token was not refused 401/403" if ok
                  else "refused by authentication or authorization", S.ev_summary(r),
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
        rows = [("1_tree_get_system_type", lambda **k: s.authored("system/tree", "get", {"targets": ["system/type/"]}, **k)),
                ("2_tree_get_system_handler", lambda **k: s.authored("system/tree", "get", {"targets": ["system/handler/"]}, **k)),
                ("3_capability_request", lambda **k: s.authored("system/capability", "request", None, req, **k))]
        for name, mk in rows:
            r = s.call(mk())
            arms.append((name, "PASS" if not_refused_auth(r) else "FAIL", S.ev_summary(r)))
            rc = s.call(mk(capability=tok["content_hash"], extra_included=[tok, sig]))
            cobs[name] = S.ev_summary(rc)
            differed = differed and S.refused_as(rc, 403, "capability_denied")
    finally:
        s.close()
    res = arms_result(arms, ctl(True, differed, cobs), "each floor probe not refused 401/403 (SHOULD level)")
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
            return Result("not-applicable", "T2 = T1: the granter returned the previously minted token (§4.2 MAY)",
                          obs, ctl(False, None, None, "no fresh mint, nothing to revoke"))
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


@item("CORE-GRANT-REPLACED-1", SEC, "none")
def grant_replaced_1(ctx):
    return _replaced(ctx, False)


@item("CORE-GRANT-REPLACED-2", SEC, "none")
def grant_replaced_2(ctx):
    return _replaced(ctx, True)


@item("CORE-GRANT-REPLACED-3", SEC, "none")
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
        if ta == tb:
            return Result("not-applicable", "Ta = Tb: the granter returned a previously minted token (§4.2 MAY)", obs,
                          ctl(False, None, None, "no fresh mint, nothing to revoke"))
        pa, pb = a.call(a.probe()), b.call(b.probe())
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
    # The suite's identity is Ed25519, as is the responder's, so "omits the responder's key_type and contains
    # the suite's own" cannot both hold. key_types = ["ed448"] fails only §4.5's half (i) (the responder's own
    # key type absent from the initiator's set); half (ii) is unaffected. FINDINGS.diag F-33-1.
    seen = {}

    def b(s):
        kt = s.responder["data"]["key_type"]
        seen["responder_key_type"] = kt
        v = "ed448" if kt != "ed448" else "ml-dsa-65"
        seen["key_types"] = [v]
        return s.build_auth(ctx.ident, params={"key_types": [v]})[0]
    r, _ = run_arm(ctx, b)
    out, obs = score_refusal(r, 400, "unsupported_key_type")
    obs.update(seen, note="key_types does not contain the suite's own (Ed25519 = the responder's); F-33-1")
    rc, _ = run_arm(ctx, _auth(ctx, params={"key_types": ["ed25519"]}))
    return Result(out, "400 unsupported_key_type" if out == "PASS" else "not 400 unsupported_key_type", obs,
                  ctl(True, S.established(rc), S.ev_summary(rc)))


@item("CORE-NEGOTIATE-KEY-TYPES-2", SEC, "none")
def negotiate_key_types_2(ctx):
    s, ev = first_frame(ctx)
    try:
        offered = s.first["root"]["data"].get("key_types", ["ed25519"]) if ev[0] == "frame" else None
    finally:
        s.close()
    return Result("SKIP", "precondition: the suite can hold only an Ed25519 identity, and the responder offers "
                  "ed25519 (key_types %r)" % (offered,), {"responder_key_types": offered},
                  ctl(False, None, None, "not run: the precondition did not hold"))


@item("CORE-CONNECT-UNIMPLEMENTED-1", SEC, "none")
def connect_unimplemented(ctx):
    s = established(ctx, probe=False)
    try:
        r = s.call(s.renew(data_over={"operation": "ping"}))
        rc = s.call(s.renew())
    finally:
        s.close()
    obs = S.ev_summary(r)
    if S.refused_as(r, 501, "unsupported_operation"):
        out, msg = "PASS", "501 unsupported_operation"
    elif isinstance(r, S.Response) and r.signed and r.names_sent and not (r.status == 400 and r.code == "invalid_request") \
            and (r.status == 200 or (r.status == 400 and r.code == "invalid_params")):
        # the peer runs ping (it served it, or its handler judged ping's params): the item's not-applicable
        # condition, which the posture does not declare (FINDINGS F-33-2)
        out, msg = "inconclusive", ("ping was handled (served, or its params judged by a ping handler); the posture "
                                    "names no extension, so not-applicable is not declared (F-33-2)")
    else:
        out, msg = "FAIL", "not 501 unsupported_operation (400 invalid_request is FAIL)"
    return Result(out, msg, obs, ctl(True, S.answered_ok(rc) and rc.result.get("type") == GRANT, S.ev_summary(rc)))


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
            from .. import plain
            s.ch.send_raw(plain.data_messages(plain.frame(S.encode_env(env)) + plain.frame(S.encode_env(rn))))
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
        from .. import plain
        s.ch.send_raw(plain.data_messages(plain.frame(S.encode_env(env)) + plain.frame(S.encode_env(rn))))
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
        from .. import plain as _plain
        s.ch.send_raw(_plain.message(_plain.CLOSE))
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
    """CORE-GRANT-UNTOUCHED-1's identity Q: one session established before the run's first item, and Q's token
    presented after each item. Where Q's session has ended, the probe is carried, authored by Q under Q's token, on a
    fresh session (§4.2a), so the token is presented without a handshake that would replace it."""

    def __init__(self, ctx):
        from ..chain import fresh
        self.ctx = ctx
        self.Q = fresh()
        self.s = established(ctx, ident=self.Q, probe=True)
        self.token, self.chain = self.s.token, list(self.s.grant)
        self.log = []

    def _carried(self):
        from ..chain import fresh
        c = S.Session(self.ctx)
        try:
            if c.establish(fresh()):
                return ("no-carrier",)
            env = c.authored("system/tree", "get", {"targets": ["system/type/"]}, ident=self.Q,
                             capability=self.token["content_hash"], extra_included=self.chain)
            return c.call(env)
        finally:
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
        r, how = self.probe()
        self.log.append({"after": after, "live": S.answered_ok(r), "how": how,
                         "answer": S.ev_summary(r) if not S.answered_ok(r) else None})

    def close(self):
        if self.s is not None:
            self.s.close()


@item("CORE-GRANT-UNTOUCHED-1", SEC, "")
def grant_untouched(ctx):
    sen = getattr(ctx, "sentinel", None)
    if sen is None:
        why = getattr(ctx, "sentinel_why", "the run did not open the sentinel session")
        raise Skip("setup: %s" % why)
    try:
        log = list(sen.log)
        dead = [x for x in log if not x["live"]]
        ok_end = None
        if sen.s is not None:
            rv = sen.s.call(sen.s.authored("system/capability", "revoke", None,
                                           params=model.entity("system/capability/revoke-request",
                                                               {"token": sen.token["content_hash"]})))
            after, how = sen.probe()
            ok_end = S.refused_as(after, 403, "capability_revoked")
            ctrl = {"revoke": S.ev_summary(rv), "probe_after_revoke": S.ev_summary(after), "how": how}
        else:
            ctrl = {"note": "Q's own session had ended, so Q could not revoke its token on it"}
    finally:
        sen.close()
    obs = {"items_checked": len(log), "first_not_live_after": dead[0] if dead else None,
           "carried_checks": sum(1 for x in log if x["how"] == "carried")}
    c = ctl(True, bool(ok_end), ctrl) if ok_end is not None else ctl(False, False, {}, why=ctrl["note"])
    return arms_result([("l", "PASS" if log and not dead else "FAIL", obs)], c,
                       "Q's token, which nothing revoked, answered after every item")
