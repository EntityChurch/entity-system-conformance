"""Check-set §3.8 — draft items, PROPOSAL-POST-0.8.3.41-B (six inputs get one answer), at its DRAFT 2.

⚠ As §3.7: these read a proposal in DRAFT, not the pinned text. Every result here is EVIDENCE FOR THE DRAFT,
never a conformance result at 0.8.3.41, and each verdict says so in `observed.draft` and its message.
The §3.8 table's three rows with no separate item (G2-a, G3-a, R4-a) are settled by the results of
CORE-RESPONSE-REQUEST-ID-1, CORE-CARRY-REPLAY-1 (a) and CORE-SIGNATURE-BROKEN-COPY-1 (b), which run unchanged.
"""

import hashlib
import secrets

from .. import cbor, model, session as S
from . import Result, Skip, arms_result, ctl, established, observe_close, ready
from .s34 import clock_ok, known_target
from .s35 import (Chain, Delegated, boundary_frame, call_raw, drop_signatures_over, honest_R,
                  response_frame, rid_obs, summ, unnamed_hash_mismatch)
from .s37 import draft_item

SEC = "3.8"
DRAFT_B = {"proposal": "PROPOSAL-POST-0.8.3.41-B", "at": "DRAFT 2",
           "reported_as": "evidence for the draft, never a conformance result at ENTITY-CORE-PROTOCOL 0.8.3.41",
           "check_set_section": "3.8"}


def b_item(item_id, oracle_check):
    return draft_item(item_id, oracle_check, draft=DRAFT_B, section=SEC)


# ---------------------------------------------------------------- before establishment: no byte

def preauth_frames(ctx):
    """CORE-CHANNEL-PREAUTH-FRAME-1's domain, arms (a)-(d). Arm (a) is the probe as it would be sent on an
    established session: a token from an earlier session of this identity."""
    s0 = established(ctx, probe=False)
    token, grant = s0.token, s0.grant
    s0.close()

    def frame_for(s, arm):
        if arm == "a_authored":
            s.ident, s.token, s.grant = ctx.ident, token, grant
            return s.probe()
        if arm == "b_renew":
            return s.renew()
        d = {"request_id": S.new_request_id(), "uri": S.CONNECT, "params": S.empty_params()}
        d["operation"] = "ping" if arm == "c_ping" else 7
        return model.make_envelope(model.entity(S.EXECUTE, d))
    return frame_for


def no_byte(ctx, env_for):
    """Send env_for(s) as the suite's first frame; then 'no byte, and the transport ends'. The probe sent if the
    connection is still open at W is the honest authenticate: a session that then answers it is FAIL."""
    s = ready(ctx)
    try:
        s.send(env_for(s))
        state, obs = observe_close(s, s.build_auth(ctx.ident)[0])
        obs["state"] = state
        if state == "closed":
            return "PASS", obs
        if state == "bytes":
            obs["verdict_reason"] = ("a CLOSE before the end (FAIL under the draft)" if obs.get("peer_sent") == ["CLOSE"]
                                     else "the peer sent bytes after its first frame")
            return "FAIL", obs
        if state == "probe-answered":
            obs["verdict_reason"] = "the session stayed open and answered the authenticate sent after W"
            return "FAIL", obs
        obs["verdict_reason"] = "no byte, but the transport had not ended at W, and the authenticate after it was unanswered"
        return "inconclusive", obs
    finally:
        s.close()


@b_item("CORE-PREAUTH-NO-BYTE-1", "none")
def preauth_no_byte(ctx):
    frame_for = preauth_frames(ctx)
    arms, controls, differed = [], {}, True
    for arm in ("a_authored", "b_renew", "c_ping", "d_operation_int"):
        out, obs = no_byte(ctx, lambda s, a=arm: frame_for(s, a))
        arms.append((arm, out, obs))
        # control: authenticate first, the same frame pipelined behind it -> answered (CORE-CHANNEL-PREAUTH-FRAME-1)
        s = ready(ctx)
        try:
            env_a, _ = s.build_auth(ctx.ident)
            na = s.send(env_a)
            nf = s.send(frame_for(s, arm))
            r1 = s.next(S.T_RESPONSE, na)
            r2 = s.next(S.T_RESPONSE, nf)
            f = r2[1] if r2[0] == "response" else None
            exp = {"a_authored": f is not None and f.signed and f.names_sent,
                   "b_renew": f is not None and f.status == 200 and f.result.get("type") == "system/capability/grant",
                   "c_ping": f is not None and ((f.status == 501 and f.code == "unsupported_operation") or f.status == 200),
                   "d_operation_int": f is not None and f.status == 400 and f.code == "invalid_request"}[arm]
            a_ok = r1[0] == "response" and S.established(r1[1])
            controls[arm] = {"authenticate": summ(r1), "frame": summ(r2), "as_expected": a_ok and exp}
            differed = differed and a_ok and exp
        finally:
            s.close()
    return arms_result(arms, ctl(True, differed, controls),
                       "every arm: no byte after the first frame (no frame, no CLOSE), and the transport ended")


@b_item("CORE-PREAUTH-RESPONSE-ROOT-1", "none")
def preauth_response_root(ctx):
    out, obs = no_byte(ctx, lambda s: response_frame(ctx, "pre-" + secrets.token_hex(4)))
    # control: the same response frame AFTER establishment, then R -> discarded, and the next frame is R's response
    s = established(ctx)
    try:
        R = s.probe()
        nR = model.name_of(R)
        s.ch.send_frame(S.encode_env(response_frame(ctx, "post-" + secrets.token_hex(4))))
        s.send(R)
        ev = s.next(S.T_RESPONSE)
        ev2 = s.next(S.T_PROBE) if ev[0] == "response" else ("not-read",)
    finally:
        s.close()
    differed = (ev[0] == "response" and ev[1].request == nR and ev[1].status == 200 and ev[1].signed
                and ev2[0] != "response")
    return Result(out, "no byte after the first frame, and the transport ended" if out == "PASS"
                  else "not 'no byte and the transport ends': " + obs.get("verdict_reason", ""),
                  obs, ctl(True, differed, {"next_frame": summ(ev), "after": summ(ev2) if ev2[0] != "not-read" else None}))


# ---------------------------------------------------------------- a refusal with no request: request_id

@b_item("CORE-BOUNDARY-NONTEXT-REQUEST-ID-1", "none")
def boundary_nontext_request_id(ctx):
    s = established(ctx)
    try:
        ra = call_raw(s, boundary_frame(s, 5))
        rb = call_raw(s, boundary_frame(s, "r-17"))
    finally:
        s.close()

    def score(r, want):
        return "PASS" if (unnamed_hash_mismatch(r) and "request_id" in r.data and r.data["request_id"] == want) else "FAIL"
    oa, ob = rid_obs(ra), rid_obs(rb)
    arms = [("a_integer_5", score(ra, ""), oa), ("b_text_r17", score(rb, "r-17"), ob)]
    differed = oa.get("request_id", object()) != ob.get("request_id", object())
    return arms_result(arms, ctl(True, differed, {"a_request_id": oa.get("request_id"), "b_request_id": ob.get("request_id")}),
                       "400 hash_mismatch naming nothing: \"\" for the integer, \"r-17\" for the text")


# ---------------------------------------------------------------- author under a format the peer does not run

FORMATS = ((0x01, "ecfv1-sha384", 48), (0x03, "ecfv1-blake3", 32))   # §1.2 allocated, not Reserved; §8.2 strings


def respelled(ident, code, width):
    """The suite identity's hash re-spelled under `code`, a well-formed digest of that format's length. Under
    0x01 it is the SHA-384 of the identity's ECF {type, data}; under 0x03 (no BLAKE3 in the standard library)
    it is a 32-byte digest of the right width, which no peer that does not run 0x03 can tell from the real one."""
    basis = cbor.encode({"type": "system/peer", "data": ident.peer["data"]})
    digest = hashlib.sha384(basis).digest() if code == 0x01 else hashlib.sha256(basis).digest()
    return model.varint(code) + digest[:width]


@b_item("CORE-BOUNDARY-AUTHOR-FORMAT-1", "none")
def boundary_author_format(ctx):
    s = established(ctx, probe=False)
    try:
        offered = s.first["root"]["data"].get("hash_formats", ["ecfv1-sha256"])
        pick = next(((c, n, w) for c, n, w in FORMATS if n not in offered), None)
        if pick is None:
            raise Skip("precondition: the peer offers every §1.2 allocated, non-Reserved format the suite can spell "
                       "(%r); the item's fallback, 'a code §1.2 does not allocate, never a Reserved code', names no "
                       "code (every unallocated code in §1.2's table is Reserved, Never allocated or Experimental)" % (offered,))
        code, hname, width = pick
        path, e = known_target(s, "authorfmt")
        A = ctx.ident
        # The drive: data.author re-spelled; A's signature over the root names A by its floor hash (the signer is
        # left as in the honest request, so only `author` differs from the control).
        env = honest_R(s, path, request_id=None)
        root = env["root"]
        d = dict(root["data"], author=respelled(A, code, width))
        nroot = model.entity(S.EXECUTE, d)
        inc = {k: v for k, v in env["included"].items()
               if not (v["type"] == "system/signature" and v["data"]["target"] == root["content_hash"])}
        sig = A.signature_entity(nroot["content_hash"])
        inc[sig["content_hash"]] = sig
        drive = {"root": nroot, "included": inc}
        r = s.call(drive)
        rc = s.call(honest_R(s, path))
    finally:
        s.close()
    o = S.ev_summary(r)
    o.update(format_code=code, format_name=hname, offered=offered)
    ok = S.refused_as(r, 400, "unsupported_content_hash_format")
    differed = S.answered_ok(rc) and rc.result.get("content_hash") == e["content_hash"]
    return Result("PASS" if ok else "FAIL", "400 unsupported_content_hash_format, signed, named the EXECUTE" if ok
                  else "not 400 unsupported_content_hash_format named", o,
                  ctl(True, differed, {"author_under_0x00": S.ev_summary(rc)}))


# ---------------------------------------------------------------- masking scope

@b_item("CORE-DISPATCH-MASKING-SCOPE-1", "none")
def dispatch_masking_scope(ctx):
    s = established(ctx, probe=False)
    try:
        clock_ok(s)
        path, e = known_target(s, "masking")
        d = Delegated(ctx, s)
        rg = s.call(d.req(path, "get", 1))
        control_ok = S.answered_ok(rg) and rg.result.get("content_hash") == e["content_hash"]
        if not control_ok:
            raise Skip("setup: B -> get of P under C1 was not answered 200 with P's entity: %r" % (S.ev_summary(rg),))
        e2 = model.entity("test/py-entity-core-protocol", {"masking": "E2", "nonce": secrets.token_bytes(8)})
        rp = s.call(d.req(path, "put", 1, params=model.entity("system/tree/put-request", {"entity": e2})))
        rx = s.call(d.req(path, d.X, 1))
        after = s.call(s.authored("system/tree", "get", {"targets": [path]}, model.entity("system/tree/get-request", {})))
    finally:
        s.close()
    arms = []
    for name, r in (("a_put_implemented", rp), ("b_X_not_implemented", rx)):
        o = S.ev_summary(r)
        if S.refused_as(r, 403, "capability_denied"):
            out = "PASS"
        else:
            out = "FAIL"
            if isinstance(r, S.Response) and r.status == 404:
                o["note"] = "404 handler_not_found is FAIL under the draft"
        arms.append((name, out, o))
    arms[0][2]["binding_unchanged"] = S.answered_ok(after) and after.result.get("content_hash") == e["content_hash"]
    arms[1][2]["X"] = d.X
    differed = not any(S.answered_ok(r) for r in (rp, rx))   # the control (200) and the arms differ
    return arms_result(arms, ctl(True, differed, {"get_under_C1": S.ev_summary(rg)}),
                       "each operation outside C1's grant on the handler: 403 capability_denied, never 404")


# ---------------------------------------------------------------- a chain signature from the store

@b_item("CORE-CHAIN-SIGNATURE-FROM-STORE-1", "none")
def chain_signature_from_store(ctx):
    s = established(ctx, probe=False)
    try:
        clock_ok(s)
        path, e = known_target(s, "fromstore")
        ra = s.call(honest_R(s, path))
        if not (S.answered_ok(ra) and ra.result.get("content_hash") == e["content_hash"]):
            raise Skip("setup: the antecedent (an authored request under the session token, its signature carried) "
                       "was not 200 with P's entity: %r" % (S.ev_summary(ra),))
        env = honest_R(s, path)                       # re-authored: fresh request_id
        drop_signatures_over(env, s.token["content_hash"])
        env = {"root": env["root"], "included": env["included"]}
        kept = [v["type"] for v in env["included"].values()]
        r = s.call(env)
    finally:
        s.close()
    o = S.ev_summary(r)
    o["included_types"] = kept
    # control: CORE-SIGNATURE-BROKEN-COPY-1 (b)'s input — a chain signature the responder does not hold, omitted
    cs = established(ctx, probe=False)
    try:
        cpath, _ce = known_target(cs, "fromstore-ctl")
        ch = Chain(ctx, cs, cpath)
        cenv = S.deep(ch.R)
        drop_signatures_over(cenv, ch.C["content_hash"])
        rc = cs.call(cenv)
    finally:
        cs.close()
    if S.answered_ok(r) and r.result.get("content_hash") == e["content_hash"]:
        out, msg = "PASS", "the token's signature omitted: 200 named (the store's copy verified)"
    elif S.refused_as(r, 403, "capability_denied"):
        out, msg = "inconclusive", ("403 capability_denied — inconclusive: that the responder holds the signature it "
                                    "issued in its store is the draft's premise, and the text this item read does not oblige it")
    else:
        out, msg = "FAIL", "neither 200 named nor 403 capability_denied"
    differed = S.refused_as(rc, 403, "capability_denied") and not S.refused_as(r, 403, "capability_denied")
    return Result(out, msg, o, ctl(True, differed, {"unheld_chain_signature_omitted": S.ev_summary(rc)}))
