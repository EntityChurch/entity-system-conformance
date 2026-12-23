"""Check-set §3.8 (0.10, reading ENTITY-CORE-PROTOCOL.md 0.8.4.14) — before establishment, `request_id`, address
formats, masking, and the carried chain.

At check set 0.4 these items read a proposal in draft; at 0.7 they read rules that entered the pinned text at
0.8.3.42, so they are conformance items and carry no draft marking. The §3.8 table's three rows with no item of
their own are scored by CORE-RESPONSE-REQUEST-ID-1, CORE-CARRY-REPLAY-1 (a) and CORE-SIGNATURE-BROKEN-COPY-1 (b).
"""

import secrets

from .. import model, session as S
from ..chain import Seat, covers, respell
from . import Result, Skip, arms_result, ctl, established, item, observe_close, ready
from .s34 import clock_ok, known_target
from .s35 import Delegated, boundary_frame, call_raw, response_frame, rid_obs, summ, unnamed_hash_mismatch

SEC = "3.8"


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
            obs["verdict_reason"] = ("a CLOSE before the end (a CLOSE is FAIL)" if obs.get("peer_sent") == ["CLOSE"]
                                     else "the peer sent bytes after its first frame")
            return "FAIL", obs
        if state == "probe-answered":
            obs["verdict_reason"] = "the session stayed open and answered the authenticate sent after W"
            return "FAIL", obs
        obs["verdict_reason"] = "no byte, but the transport had not ended at W, and the authenticate after it was unanswered"
        return "inconclusive", obs
    finally:
        s.close()


@item("CORE-PREAUTH-NO-BYTE-1", SEC, "session_layer/session_preauth_non_authenticate_no_byte")
def preauth_no_byte(ctx):
    frame_for = preauth_frames(ctx)
    arms, controls, differed = [], {}, True
    for arm in ("a_authored", "b_renew"):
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
                   "b_renew": f is not None and f.status == 200 and f.result.get("type") == "system/capability/grant"}[arm]
            a_ok = r1[0] == "response" and S.established(r1[1])
            controls[arm] = {"authenticate": summ(r1), "frame": summ(r2), "as_expected": a_ok and exp}
            differed = differed and a_ok and exp
        finally:
            s.close()
    # (e) an EXECUTE_RESPONSE root; its control is CORE-PREAUTH-RESPONSE-ROOT-1's: after establishment it is discarded
    out, obs = no_byte(ctx, lambda s: response_frame(ctx, "pre-" + secrets.token_hex(4)))
    arms.append(("e_response_root", out, obs))
    s = established(ctx)
    try:
        R = s.probe()
        nR = model.name_of(R)
        s.ch.send_frame(S.encode_env(response_frame(ctx, "post-" + secrets.token_hex(4))))
        s.send(R)
        ev = s.next(S.T_RESPONSE)
    finally:
        s.close()
    e_ok = ev[0] == "response" and ev[1].request == nR and ev[1].status == 200 and ev[1].signed
    controls["e_response_root"] = {"next_frame": summ(ev), "as_expected": e_ok}
    differed = differed and e_ok
    return arms_result(arms, ctl(True, differed, controls),
                       "an authored tree:get, a renew and an EXECUTE_RESPONSE root before establishment: no byte, "
                       "and the transport ended")


@item("CORE-PREAUTH-RESPONSE-ROOT-1", SEC, "none")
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

@item("CORE-BOUNDARY-NONTEXT-REQUEST-ID-1", SEC, "none")
def boundary_nontext_request_id(ctx):
    s = established(ctx)
    try:
        ra = call_raw(s, boundary_frame(s, 5))
        rb = call_raw(s, boundary_frame(s, "r-17"))
    finally:
        s.close()

    def score(r, allowed):
        return "PASS" if (unnamed_hash_mismatch(r) and "request_id" in r.data and r.data["request_id"] in allowed) \
            else "FAIL"
    oa, ob = rid_obs(ra), rid_obs(rb)
    # 0.7: (b) carries "r-17" or "" (the boundary may read none), and nothing else
    arms = [("a_integer_5", score(ra, ("",)), oa), ("b_text_r17", score(rb, ("r-17", "")), ob)]
    # The control is the pair itself: (a) and (b) differ only in the request_id's type. At a peer that reads none,
    # both carry "", which is conformant, so the pair is a baseline that holds rather than an arm that must differ.
    differed = oa.get("request_id", object()) != ob.get("request_id", object())
    c = {"ran": True, "outcome": "differed" if differed else ("baseline-held" if arms[1][1] == "PASS" else "same"),
         "observed": {"a_request_id": oa.get("request_id"), "b_request_id": ob.get("request_id")}}
    return arms_result(arms, c, "400 hash_mismatch naming nothing: \"\" for the integer, \"r-17\" or \"\" for the text")


# ---------------------------------------------------------------- an address under a format the peer does not run

_MULTI = ("setup not constructible over the wire: a multi-granter root (§3.6) the responder co-signed and recorded. "
          "No operation a client can reach makes the responder co-sign a root (§5.1: a co-signature is recorded 'by "
          "the act that signs it'); FINDINGS F-38-3")


@item("CORE-BOUNDARY-AUTHOR-FORMAT-1", SEC, "none")
def boundary_author_format(ctx):
    st = Seat(ctx, need=[("system/tree", "get", "system/type/primitive/string")])
    try:
        st.antecedent()
        Sid = ctx.ident
        c0 = st.C0()
        C1, i1 = st.child(st.G, [c0])
        C2, i2 = st.child(C1, [c0])
        base = st.G_inc + i1 + i2
        ra = st.call(st.probe_env(C2, base))
        if not st.probe_ok(ra):
            raise Skip("setup: the antecedent (PROBE under the chain G -> C1 -> C2, every address under 0x00) was not "
                       "200: %r" % (S.ev_summary(ra),))
        x = respell(Sid.peer)                               # S's identity hash under 0x02 (Reserved), 65 bytes
        envs = {}
        envs["a_author"] = st.probe_env(C2, base, data_over={"author": x})
        envs["b_capability"] = st.probe_env(C2, base, data_over={"capability": respell(C2)})
        L, il = st.child(C1, [c0], grantee=x, check=False)
        envs["c_leaf_grantee"] = st.probe_env(L, st.G_inc + i1 + il)
        L, il = st.child(C1, [c0], parent_field=respell(C1), check=False)
        envs["d_link_parent"] = st.probe_env(L, st.G_inc + i1 + il)
        L, il = _with(st, C1, c0, granter=x)
        envs["e_leaf_granter"] = st.probe_env(L, st.G_inc + i1 + il)
        I1, ii1 = _with(st, st.G, c0, granter=x)
        L, il = st.child(I1, [c0], check=False)
        envs["f_interior_granter"] = st.probe_env(L, st.G_inc + ii1 + il)
        I1, ii1 = st.child(st.G, [c0], grantee=x, check=False)
        L, il = st.child(I1, [c0], check=False)
        envs["g_interior_grantee"] = st.probe_env(L, st.G_inc + ii1 + il)
        res = {k: st.call(e) for k, e in envs.items()}
        # control (1): the antecedent plus one candidate signature over its root whose signer is under 0x02
        e1 = st.probe_env(C2, base)
        cand = model.entity("system/signature", {"target": e1["root"]["content_hash"], "signer": x,
                                                 "signature": Sid.sign_hash(e1["root"]["content_hash"])})
        e1["included"][cand["content_hash"]] = cand
        r1 = st.call(e1)
        # control (2): a link's parent h'02' alone (an empty digest: does not decode) -> 403 capability_denied
        L, il = st.child(C1, [c0], parent_field=b"\x02", check=False)
        r2 = st.call(st.probe_env(L, st.G_inc + i1 + il))
    finally:
        st.close()
    arms = []
    for k, r in res.items():
        o = S.ev_summary(r)
        arms.append((k, "PASS" if S.refused_as(r, 400, "unsupported_content_hash_format") else "FAIL", o))
    arms += _multi_unrun(ctx, x)
    arms.append(("1", "PASS" if st.probe_ok(r1) else "FAIL", {"candidate_signer_0x02_ignored": S.ev_summary(r1)}))
    arms.append(("2", "PASS" if S.refused_as(r2, 403, "capability_denied") else "FAIL",
                 {"parent_h02_malformed_wins": S.ev_summary(r2)}))
    return arms_result(arms, ctl(True, st.probe_ok(ra), {"antecedent": S.ev_summary(ra)}),
                       "each address under 0x02: 400 unsupported_content_hash_format, named")


def _multi_from_store(ctx):
    """(b): a 2-of-3 root R = MR(p, B, D; 2; signed by p, B), recorded; R bound at a path P2 and B's co-signature kept
    there (§6.2); R presented with B's co-signature omitted, so what is carried does not meet the threshold.
    Control: the same request with it carried -> 200."""
    from .s314 import MS, NO_SEAM
    name = "b_multi_signature_kept_cosignature_omitted"
    try:
        ms = MS(ctx, need=[("system/tree", "put", "local/py-entity-core-protocol/x")])
    except Skip as e:
        return (name, "SKIP", {"skip": str(e)})
    if ms.seam is None:
        ms.close()
        return (name, "SKIP", {"precondition": NO_SEAM + ": arm (b) needs a multi-granter root the responder has signed "
                                               "and recorded (§3.14 terms, CSF-109)"})
    st, p, B, D = ms.st, ms.p, ms.B, ms.D
    try:
        st.antecedent()
        R, inc = ms.MR([p, B, D], 2, [p, B])
        rec = ms.record(R)
        sB = next(e for e in inc if e.get("type") == "system/signature" and e["data"].get("signer") == B.hash)
        P2 = "local/py-entity-core-protocol/fromstore-ms-%s" % secrets.token_hex(6)
        rput = st.tree_put(P2, R)
        keep = model.entity("system/signature/keep-request", {"signature": sB["data"], "identity": B.peer["data"]})
        sb = established(ctx, ident=B, probe=False)        # a keep at a caller's request is the signer's own (§6.2)
        try:
            rkeep = sb.call(sb.authored("system/signature", "keep", {"targets": [P2]}, keep))
        finally:
            sb.close()
        setup = {"record": S.ev_summary(rec), "bind_R_at_P2": S.ev_summary(rput), "keep_B_cosignature": S.ev_summary(rkeep)}
        if not (S.answered_ok(rput) and S.answered_ok(rkeep)):
            return (name, "SKIP", dict(setup, skip="setup: binding R and keeping B's co-signature did not both answer success"))
        rb = ms.probe(R, [e for e in inc if e["content_hash"] != sB["content_hash"]])
        rbc = ms.probe(R, inc)
    finally:
        ms.close()
    o = dict(S.ev_summary(rb), setup=setup, control_cosignature_carried=S.ev_summary(rbc))
    if not st.probe_ok(rbc):
        return (name, "SKIP", dict(o, skip="the control (B's co-signature carried) was not 200"))
    return (name, "PASS" if S.refused_as(rb, 403, "capability_denied") else "FAIL", o)


def _multi_unrun(ctx, x):
    """(h), (i): a K-of-N root p and B co-sign at threshold 2, with the address x under 0x02 listed first, then last.
    Control (h'): the same with a third real signer, D, that signed nothing in x's place -> 200."""
    from .s314 import MS, NO_SEAM
    names = ("h_multi_granter_signer_first", "i_multi_granter_signer_last")
    try:
        ms = MS(ctx)
    except Skip as e:
        return [(k, "SKIP", {"skip": str(e)}) for k in names]
    if ms.seam is None:
        ms.close()
        return [(k, "SKIP", {"skip": NO_SEAM + ": " + _MULTI}) for k in names]
    try:
        ms.st.antecedent()
        p, B, D = ms.p, ms.B, ms.D
        res = {}
        for k, signers in zip(names, ([x, p, B], [p, B, x])):
            R, inc = ms.MR(signers, 2, [p, B])
            rec = ms.record(R)
            res[k] = (ms.probe(R, inc), rec)
        Rc, ic = ms.MR([p, B, D], 2, [p, B])
        ms.record(Rc)
        rc = ms.probe(Rc, ic)
    finally:
        ms.close()
    out = []
    for k in names:
        r, rec = res[k]
        o = {"answer": S.ev_summary(r), "record": S.ev_summary(rec), "control_third_signer_signed_nothing": S.ev_summary(rc)}
        if not ms.st.probe_ok(rc):
            out.append((k, "SKIP", dict(o, skip="the control root (a third real signer that signed nothing) was not admitted")))
        else:
            out.append((k, "PASS" if S.refused_as(r, 400, "unsupported_content_hash_format") else "FAIL", o))
    return out


def _with(st, parent, c0, granter):
    """A child whose `granter` field is re-spelled, signed by S under its floor identity hash (only the address
    under test differs)."""
    c, inc = st.child(parent, [c0], check=False, granter_field=granter)
    return c, inc


# ---------------------------------------------------------------- masking scope

@item("CORE-DISPATCH-MASKING-SCOPE-1", SEC, "none")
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
                o["note"] = "404 handler_not_found is FAIL (§6.7 masking option, normative)"
        arms.append((name, out, o))
    arms[0][2]["binding_unchanged"] = S.answered_ok(after) and after.result.get("content_hash") == e["content_hash"]
    arms[1][2]["X"] = d.X
    differed = not any(S.answered_ok(r) for r in (rp, rx))   # the control (200) and the arms differ
    return arms_result(arms, ctl(True, differed, {"get_under_C1": S.ev_summary(rg)}),
                       "each operation outside C1's grant on the handler: 403 capability_denied, never 404")


# ---------------------------------------------------------------- a chain signature from the store

@item("CORE-CHAIN-SIGNATURE-FROM-STORE-1", SEC, "none")
def chain_signature_from_store(ctx):
    B = ctx.ident2
    st = Seat(ctx, need=[("system/tree", "get", "system/type/primitive/string"),
                         ("system/tree", "put", "local/py-entity-core-protocol/x")])
    sb = None
    try:
        if not covers(st.G["data"], st.p, st.p, "system/signature", "keep", "local/py-entity-core-protocol/x"):
            return Result("not-applicable", "the posture does not grant system/signature:keep (G does not cover it); "
                          "the item: not applicable where the posture does not grant keep",
                          {"G_grants": st.G["data"].get("grants")})
        st.antecedent()
        # A (= S here) delegates C to B under its session capability, binds C at P and keeps its signature over C
        C, ic = st.child(st.G, [st.C0()], grantee=B.hash)
        sig = ic[1]
        P = "local/py-entity-core-protocol/fromstore-%s" % secrets.token_hex(6)
        rput = st.tree_put(P, C)
        keep = model.entity("system/signature/keep-request", {"signature": sig["data"], "identity": ctx.ident.peer["data"]})
        rkeep = st.call(st.authored(st.G, st.G_inc, uri="system/signature", operation="keep", targets=[P], params=keep))
        setup = {"bind_C_at_P": S.ev_summary(rput), "keep": S.ev_summary(rkeep)}
        if isinstance(rkeep, S.Response) and rkeep.status == 404 and rkeep.code == "handler_not_found":
            # check set 0.10: §9.5 makes system/signature a conditional handler, and suite §5 makes a row that drives
            # a conditional handler's operation at a peer that does not register it not-applicable, the handler named
            return Result("not-applicable", "keep answered 404 handler_not_found: the peer does not register "
                          "system/signature, a conditional handler (§9.5; ENTITY-CORE-CONFORMANCE-SUITE.md §5)",
                          setup, {"ran": False, "outcome": "not-run", "observed": {}})
        if not (S.answered_ok(rput) and S.answered_ok(rkeep)):
            raise Skip("setup: binding C at P and keeping A's signature over C did not both answer success (the item's "
                       "setup needs the posture to grant system/signature:keep): %r" % (setup,))
        # B, on its own session, presents the chain with C, A's identity and A's signature over C carried
        sb = established(ctx, ident=B, probe=False)
        ante = sb.call(st.probe_env(C, st.G_inc + ic, author=B))
        if not st.probe_ok(ante):
            raise Skip("setup: the antecedent (B presents G -> C with A's signature carried -> 200) did not hold: %r"
                       % (S.ev_summary(ante),))
        ra = sb.call(st.probe_env(C, st.G_inc + ic, author=B, drop=(sig["content_hash"],)))
        rc = sb.call(st.probe_env(C, st.G_inc + ic, author=B))
    finally:
        st.close()
        if sb:
            sb.close()
    o = S.ev_summary(ra)
    if S.refused_as(ra, 403, "capability_denied"):
        out = "PASS"
    else:
        out = "FAIL"
        if S.answered_ok(ra):
            o["note"] = "200 is FAIL: the store read in place of the request (§5.1, §5.8)"
    arms = [("a_chain_signature_omitted", out, o),
            _multi_from_store(ctx)]
    return arms_result(arms, ctl(True, st.probe_ok(rc), {"signature_carried": S.ev_summary(rc), "setup": setup}),
                       "a chain signature the request does not carry is not presented, whatever the store holds")
