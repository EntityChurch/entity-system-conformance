"""Check-set §3.2 (0.7, reading 0.8.4) — the responder's first frame, session proofs, and authenticate's identity checks.
(CORE-FIRSTFRAME-ECS-SEALED-1 is ecs-only: out of scope this round.)"""

import hashlib

from .. import ed25519, model, plain, session as S
from . import Result, Skip, arms_result, ctl, item

SEC = "3.2"


def first_frame(ctx, r_i=None):
    """The binding's exchange and the first frame, NOT judged (the items judge it)."""
    s = S.Session(ctx, r_i=r_i)
    try:
        ok = s.open()
    except OSError as e:
        raise Skip("setup: connect failed: %s" % e)
    if not ok:
        s.close()
        raise Skip("setup: the plain opening was not answered")
    ev = s.read_first()
    return s, ev


def _ff(ctx, judge, mutations, pass_msg, r_i=None):
    """A first-frame item: judge the frame; each mutation of a copy MUST be judged failing."""
    s, ev = first_frame(ctx, r_i)
    try:
        if ev[0] != "frame":
            return Result("FAIL", "no first frame within %.1fs: %r" % (S.T_FIRST, ev[0]), {"event": ev[0]},
                          ctl(False, None, None, "no frame to mutate"))
        ok, why = judge(s.first, s)
        cobs = {}
        differed = True
        for name, mut in mutations:
            m = S.deep(s.first)
            try:
                mut(m, s)
                mok, mwhy = judge(m, s)
            except Exception as e:  # a mutation that cannot be applied judges nothing
                mok, mwhy = True, "mutation could not be applied: %s" % e
            cobs[name] = {"judged_failing": not mok, "why": mwhy}
            differed = differed and not mok
        return Result("PASS" if ok else "FAIL", pass_msg if ok else why, {"judgement": why},
                      ctl(True, differed, dict(cobs, kind="mutation of the suite's own judgement, executed this run")))
    finally:
        s.close()


def _proof(m):
    return S.the_proof(m)


def _resign_like_peer(m):
    """Re-derive the hello's hash and the proof's declarations after a hello mutation (the peer's signature
    cannot be re-made, so the identity clause is not what these judges look at)."""
    S.rehash(m["root"])
    pr = _proof(m)
    if pr is not None:
        pr["data"]["declarations"] = m["root"]["content_hash"]
        S.rehash(pr)
    S.rekey(m)


@item("CORE-FIRSTFRAME-ROOT-1", SEC, "session_layer/session_hello_is_first_frame_and_encrypted")
def firstframe_root(ctx):
    def mut(m, s):
        m["root"]["type"] = S.EXECUTE
        S.rehash(m["root"])
    return _ff(ctx, lambda e, s: S.j_root(e), [("root_type_execute", mut)],
               "an unprompted first frame whose root is the hello")


@item("CORE-FIRSTFRAME-HELLO-MEMBERS-1", SEC, "none")
def firstframe_hello_members(ctx):
    muts = []
    for k in ("peer_id", "protocols", "timestamp"):
        def mut(m, s, k=k):
            del m["root"]["data"][k]
            _resign_like_peer(m)
        muts.append(("remove_" + k, mut))
    return _ff(ctx, lambda e, s: S.j_hello_members(e), muts, "required members present, each of its type")


@item("CORE-FIRSTFRAME-HELLO-PEERID-1", SEC, "connectivity/session_hello_verified")
def firstframe_hello_peer_id(ctx):
    def other(m, s):
        m["root"]["data"]["peer_id"] = ctx.ident2.peer_id
        _resign_like_peer(m)

    def sha_form(m, s):
        pk = s.responder_pk
        m["root"]["data"]["peer_id"] = model.peer_id_from_parts(1, 1, hashlib.sha256(pk).digest())
        _resign_like_peer(m)

    def judge(e, s):
        # hold the responder key for the SHA-256-form mutation
        cand = S.find_identity(e, _proof(e)["data"].get("peer_id")) if _proof(e) else None
        if cand is not None:
            s.responder_pk = cand["data"]["public_key"]
        return S.j_hello_peer_id(e, ctx.peer_id)
    return _ff(ctx, judge, [("a_other_canonical_id", other), ("b_sha256_form_same_key", sha_form)],
               "equal to the proof's and to the dialed peer_id (learnt on the discovery dial), and canonical")


@item("CORE-FIRSTFRAME-FLOOR-1", SEC, "none")
def firstframe_floor(ctx):
    def mut(m, s):
        pr = _proof(m)
        old = pr["content_hash"]
        pr["content_hash"] = model.content_hash(pr["type"], pr["data"], fmt=0x01)
        for e in m["included"].values():
            if e.get("type") == "system/signature" and e["data"].get("target") == old:
                e["data"]["target"] = pr["content_hash"]
                S.rehash(e)
        m["included"] = {(e["content_hash"]): e for e in m["included"].values()}
    return _ff(ctx, lambda e, s: S.j_floor(e), [("proof_under_format_0x01", mut)],
               "every hash under 0x00, each SHA-256 over the ECF of its {type, data}")


@item("CORE-PROOF-UNIQUE-1", SEC, "none")
def proof_unique(ctx):
    def add(m, s):
        pr = S.deep(_proof(m))
        pr["data"]["binding"] = bytes(32)
        S.rehash(pr)
        m["included"][pr["content_hash"]] = pr

    def remove(m, s):
        pr = _proof(m)
        del m["included"][pr["content_hash"]]
    return _ff(ctx, lambda e, s: S.j_proof_unique(e), [("a_second_proof", add), ("b_no_proof", remove)],
               "exactly one session-proof")


@item("CORE-PROOF-RESPONDER-IDENTITY-1", SEC, "connectivity/session_hello_verified")
def proof_responder_identity(ctx):
    def alter(m, s):
        pr = _proof(m)
        for e in m["included"].values():
            if e.get("type") == "system/signature" and e["data"].get("target") == pr["content_hash"]:
                sig = bytearray(e["data"]["signature"])
                sig[0] ^= 1
                e["data"]["signature"] = bytes(sig)
                S.rehash(e)
        S.rekey(m)

    def other_key(m, s):
        pr = _proof(m)
        for k in [k for k, e in m["included"].items() if e.get("type") == "system/signature"
                  and e["data"].get("target") == pr["content_hash"]]:
            del m["included"][k]
        k2 = ctx.ident2
        sig = k2.signature_entity(pr["content_hash"])
        m["included"][k2.hash] = k2.peer
        m["included"][sig["content_hash"]] = sig

    def other_id(m, s):
        _proof(m)["data"]["peer_id"] = ctx.ident2.peer_id
        S.rehash(_proof(m))
        S.rekey(m)
    return _ff(ctx, lambda e, s: S.j_identity(e, ctx.peer_id),
               [("a_signature_bytes_altered", alter), ("b_signature_by_another_candidate", other_key),
                ("c_proof_peer_id_replaced", other_id)],
               "one system/peer candidate derives the dialed peer_id and verifies the proof's signature")


@item("CORE-PROOF-RESPONDER-ROLE-1", SEC, "none")
def proof_responder_role(ctx):
    def mut(m, s):
        _proof(m)["data"]["role"] = "initiator"
    return _ff(ctx, lambda e, s: S.j_role(e), [("role_initiator", mut)], "role \"responder\"")


@item("CORE-PROOF-RESPONDER-BINDING-1", SEC, "session_layer/session_hello_is_first_frame_and_encrypted")
def proof_responder_binding(ctx):
    got = []
    for _ in range(2):
        s, ev = first_frame(ctx)
        try:
            if ev[0] != "frame":
                return Result("FAIL", "no first frame", {"event": ev[0]}, ctl(False, None, None, "no frame"))
            got.append((S.deep(s.first), s.ch.binding))
        finally:
            s.close()
    arms = []
    for i, (env, b) in enumerate(got):
        ok, why = S.j_binding(env, b)
        arms.append(("connection_%d" % (i + 1), "PASS" if ok else "FAIL", why))
    distinct = got[0][1] != got[1][1]
    arms.append(("values_differ", "PASS" if distinct else "FAIL", {"distinct": distinct}))
    mok, mwhy = S.j_binding(got[1][0], got[0][1])
    return arms_result(arms, ctl(True, not mok, {"conn2_judged_against_conn1": not mok, "why": mwhy}),
                       "each connection's proof signs its own binding value, and the two differ")


@item("CORE-PROOF-RESPONDER-CHANNEL-1", SEC, "session_layer/session_hello_proof_names_its_channel")
def proof_responder_channel(ctx):
    def other(m, s):
        _proof(m)["data"]["channel"] = "ecs"

    def gone(m, s):
        del _proof(m)["data"]["channel"]
    return _ff(ctx, lambda e, s: S.j_channel(e, "plain"), [("a_other_registered_name", other), ("b_removed", gone)],
               "the proof names \"plain\", the binding dialed")


@item("CORE-PROOF-RESPONDER-DECLARATIONS-1", SEC, "session_layer/session_hello_proof_covers_its_declarations")
def proof_responder_declarations(ctx):
    def ts(m, s):
        m["root"]["data"]["timestamp"] = m["root"]["data"]["timestamp"] + 1
        S.rehash(m["root"])

    def gone(m, s):
        del _proof(m)["data"]["declarations"]
    return _ff(ctx, lambda e, s: S.j_declarations(e), [("a_hello_changed", ts), ("b_removed", gone)],
               "declarations is the floor hash of the hello")


# ---------------------------------------------------------------- authenticate refusals

def other_binding(ctx):
    """A binding value from an earlier connection to the same peer."""
    s, ev = first_frame(ctx)
    b = s.ch.binding
    s.close()
    return b


def run_arm(ctx, build):
    """One arm on its own fresh connection: build(session) -> envelope; returns the Response or event."""
    s, ev = first_frame(ctx)
    try:
        if ev[0] != "frame" or not s.judge_first():
            raise Skip("setup: the peer's first frame did not pass §4.7's checks")
        env = build(s)
        r = s.call(env)
        return r, s
    finally:
        s.close()


def a0_control(ctx, times=1):
    obs = []
    ok = True
    for _ in range(times):
        r, _ = run_arm(ctx, lambda s: s.build_auth(ctx.ident)[0])
        obs.append(S.ev_summary(r))
        ok = ok and S.established(r)
    return ok, obs


def score_refusal(r, status, code, named=True):
    """check-set §3.2 head: a coded EXECUTE_RESPONSE, signed, naming the authenticate (or naming nothing,
    for a receive-boundary refusal), received before the session ends; and not established."""
    obs = S.ev_summary(r)
    if not isinstance(r, S.Response):
        return "FAIL", dict(obs, note="no response before the session ended (a bare close is a FAIL)")
    if S.established(r):
        return "FAIL", dict(obs, note="established")
    if not r.signed:
        return "FAIL", dict(obs, note="not signed by the responder")
    if named and not r.names_sent:
        return "FAIL", dict(obs, note="does not name the authenticate")
    if not named and r.request is not None:
        return "FAIL", dict(obs, note="carries request; a receive-boundary refusal names nothing")
    if r.status != status or r.code != code:
        return "FAIL", obs
    return "PASS", obs


def refusal_item(ctx, arms_spec, status, code, msg, named=True):
    arms = []
    for name, build in arms_spec:
        r, _ = run_arm(ctx, build)
        out, obs = score_refusal(r, status, code, named)
        arms.append((name, out, obs))
    ok, cobs = a0_control(ctx, len(arms_spec))
    return arms_result(arms, ctl(True, ok, {"A0_beside_each_arm": cobs}), msg)


def _auth(ctx, **kw):
    return lambda s: s.build_auth(ctx.ident, **kw)[0]


@item("CORE-AUTHN-PROOF-COUNT-1", SEC, "session_layer/session_authenticate_two_proofs_401")
def authn_proof_count(ctx):
    k2 = ctx.ident2
    earlier = other_binding(ctx)

    def a(s):
        env, parts = s.build_auth(ctx.ident)
        p2 = model.entity(S.PROOF, {"role": "initiator", "peer_id": k2.peer_id, "binding": s.ch.binding,
                                    "channel": "plain", "declarations": parts["params"]["content_hash"]})
        for e in (p2, k2.peer, k2.signature_entity(p2["content_hash"])):
            env["included"][e["content_hash"]] = e
        return env

    def b(s):
        env, parts = s.build_auth(ctx.ident)
        p2 = model.entity(S.PROOF, dict(parts["proof"]["data"], binding=earlier))
        for e in (p2, ctx.ident.signature_entity(p2["content_hash"])):
            env["included"][e["content_hash"]] = e
        return env

    def c(s):
        env, parts = s.build_auth(ctx.ident, sign_proof=False)
        del env["included"][parts["proof"]["content_hash"]]
        return env
    return refusal_item(ctx, [("a_second_proof_other_key", a), ("b_second_proof_other_binding", b),
                              ("c_no_proof", c)], 401, "authentication_failed", "each arm 401 authentication_failed")


@item("CORE-AUTHN-PROOF-ROLE-1", SEC, "session_layer/session_authenticate_reflected_role_401")
def authn_proof_role(ctx):
    return refusal_item(ctx, [("a_responder", _auth(ctx, proof={"role": "responder"})),
                              ("b_Initiator", _auth(ctx, proof={"role": "Initiator"}))],
                        401, "authentication_failed", "each arm 401 authentication_failed")


@item("CORE-AUTHN-PROOF-PEERID-1", SEC, "none")
def authn_proof_peer_id(ctx):
    return refusal_item(ctx, [("proof_peer_id_other", _auth(ctx, proof={"peer_id": ctx.ident2.peer_id}))],
                        401, "authentication_failed", "401 authentication_failed (step 1)")


@item("CORE-AUTHN-PROOF-BINDING-1", SEC, "session_layer/session_authenticate_foreign_binding_401")
def authn_proof_binding(ctx):
    earlier = other_binding(ctx)
    arms = []
    for name, build in (("a_earlier_binding", _auth(ctx, binding=earlier)),
                        ("b_random_binding", _auth(ctx, binding=S.random_bytes(32)))):
        r, _ = run_arm(ctx, build)
        arms.append((name, ) + score_refusal(r, 401, "authentication_failed"))
    # (c) the literal replay: a proof recorded on an earlier plain connection, sent unchanged beside the same params
    s1, ev = first_frame(ctx)
    try:
        if ev[0] != "frame" or not s1.judge_first():
            raise Skip("setup: first frame")
        env1, parts1 = s1.build_auth(ctx.ident)
        r1 = s1.call(env1)
        recorded_ok = S.established(r1)
    finally:
        s1.close()
    sig1 = [e for e in env1["included"].values() if e["type"] == "system/signature"][0]

    def replay(s):
        root = model.entity(S.EXECUTE, {"request_id": S.new_request_id(), "uri": S.CONNECT,
                                        "operation": "authenticate", "params": parts1["params"]})
        return model.make_envelope(root, [ctx.ident.peer, parts1["proof"], sig1])
    r, _ = run_arm(ctx, replay)
    out, obs = score_refusal(r, 401, "authentication_failed")
    obs["recorded_on_an_earlier_connection_that_established"] = recorded_ok
    arms.append(("c_literal_replay", out, obs))

    def fresh_same_params(s):
        prdata = dict(parts1["proof"]["data"], binding=s.ch.binding)
        pr = model.entity(S.PROOF, prdata)
        root = model.entity(S.EXECUTE, {"request_id": S.new_request_id(), "uri": S.CONNECT,
                                        "operation": "authenticate", "params": parts1["params"]})
        return model.make_envelope(root, [ctx.ident.peer, pr, ctx.ident.signature_entity(pr["content_hash"])])
    rc, _ = run_arm(ctx, fresh_same_params)
    ok, cobs = a0_control(ctx, 2)
    return arms_result(arms, ctl(True, ok and S.established(rc),
                                 {"A0": cobs, "c_same_params_fresh_proof": S.ev_summary(rc)}),
                       "each arm 401 authentication_failed")


@item("CORE-AUTHN-PROOF-CHANNEL-1", SEC, "session_layer/session_authenticate_other_channel_401")
def authn_proof_channel(ctx):
    return refusal_item(ctx, [("a_ecs", _auth(ctx, proof={"channel": "ecs"})),
                              ("a_tls13", _auth(ctx, proof={"channel": "tls13"})),
                              ("b_ecs2", _auth(ctx, proof={"channel": "ecs2"})),
                              ("c_PLAIN", _auth(ctx, proof={"channel": "PLAIN"}))],
                        401, "authentication_failed", "each arm 401 authentication_failed")


@item("CORE-AUTHN-PROOF-DECLARATIONS-1", SEC, "session_layer/session_authenticate_other_declarations_401")
def authn_proof_declarations(ctx):
    def a(s):
        env0, parts = s.build_auth(ctx.ident)
        ts = parts["params"]["data"]["timestamp"]
        return s.build_auth(ctx.ident, params={"timestamp": ts + 1}, declarations=parts["params"]["content_hash"])[0]

    def b(s):
        return s.build_auth(ctx.ident, declarations=s.first["root"]["content_hash"])[0]
    res = refusal_item(ctx, [("a_params_altered_after_signing", a), ("b_declarations_hello", b)],
                       401, "authentication_failed", "each arm 401 authentication_failed")
    # arm (a)'s own control: the altered timestamp with declarations re-derived establishes
    r, _ = run_arm(ctx, lambda s: s.build_auth(ctx.ident, params={"timestamp": S.now_ms() + 1})[0])
    res.control["observed"]["a_rederived"] = S.ev_summary(r)
    if not S.established(r):
        res.control["outcome"] = "same"
    return res


@item("CORE-AUTHN-PROOF-MEMBER-ABSENT-1", SEC, "none")
def authn_proof_member_absent(ctx):
    arms = []
    for m in ("channel", "declarations", "binding", "role"):
        r, _ = run_arm(ctx, _auth(ctx, proof_del=(m,)))
        # 0.7 (CSF-10 decided): every arm 401 authentication_failed; 400 → FAIL
        out, obs = score_refusal(r, 401, "authentication_failed")
        arms.append(("no_" + m, out, obs))
    ok, cobs = a0_control(ctx, 2)
    return arms_result(arms, ctl(True, ok, {"A0": cobs}), "every arm 401 authentication_failed, not established")


@item("CORE-AUTHN-POSSESSION-1", SEC, "session_layer/session_authenticate_bad_signature_401")
def authn_possession(ctx):
    k2 = ctx.ident2

    def with_sig(fn):
        def build(s):
            env, parts = s.build_auth(ctx.ident, sign_proof=False)
            for e in fn(parts):
                env["included"][e["content_hash"]] = e
            return env
        return build

    def b(parts):
        ph = parts["proof"]["content_hash"]
        return [ctx.ident.signature_entity(ph, signer=ctx.ident.hash, sig=k2.sign_hash(ph))]

    def c(parts):
        return [k2.peer, k2.signature_entity(parts["proof"]["content_hash"])]

    def d(parts):
        fat = model.entity("system/peer", {"public_key": ctx.ident.public, "key_type": "ed25519", "label": "x"})
        return [fat, ctx.ident.signature_entity(parts["proof"]["content_hash"], signer=fat["content_hash"])]

    def e(parts):
        return [ctx.ident.signature_entity(parts["params"]["content_hash"])]
    return refusal_item(ctx, [("a_absent", with_sig(lambda p: [])), ("b_bytes_by_second_key", with_sig(b)),
                              ("c_valid_by_second_key", with_sig(c)), ("d_signer_not_identity_entity", with_sig(d)),
                              ("e_over_params", with_sig(e))],
                        401, "authentication_failed", "each arm 401 authentication_failed")


def _forged(ctx, proof_hash, honest_key, before):
    """A non-verifying signature entity by the suite's signer whose included key sorts before/after honest_key."""
    while True:
        f = ctx.ident.signature_entity(proof_hash, sig=S.random_bytes(64))
        if (f["content_hash"] < honest_key) == before and not ed25519.verify(ctx.ident.public, proof_hash, f["data"]["signature"]):
            return f


@item("CORE-AUTHN-POSSESSION-ANY-1", SEC, "session_layer/session_post29_f160_session_proof_any_candidate")
def authn_possession_any(ctx):
    def build(which, honest=True):
        def b(s):
            env, parts = s.build_auth(ctx.ident)
            ph = parts["proof"]["content_hash"]
            hk = [k for k, e in env["included"].items() if e["type"] == "system/signature"][0]
            extra = []
            if which in ("a", "c"):
                extra.append(_forged(ctx, ph, hk, True))
            if which in ("b", "c"):
                extra.append(_forged(ctx, ph, hk, False))
            for e in extra:
                env["included"][e["content_hash"]] = e
            if not honest:
                del env["included"][hk]
            return env
        return b
    arms = []
    for w in ("a", "b", "c"):
        r, _ = run_arm(ctx, build(w))
        ok = S.established(r)
        arms.append(({"a": "a_forged_sorts_before", "b": "b_forged_sorts_after", "c": "c_both"}[w],
                     "PASS" if ok else "FAIL", S.ev_summary(r)))
    rc, _ = run_arm(ctx, build("c", honest=False))
    out, cobs = score_refusal(rc, 401, "authentication_failed")
    return arms_result(arms, ctl(True, out == "PASS", cobs), "each arm established")


@item("CORE-AUTHN-NO-PEER-ENTITY-1", SEC, "none")
def authn_no_peer_entity(ctx):
    k2 = ctx.ident2

    def a(s):
        env, _ = s.build_auth(ctx.ident)
        del env["included"][ctx.ident.hash]
        return env

    def b(s):
        env, parts = s.build_auth(ctx.ident, sign_proof=False)
        ph = parts["proof"]["content_hash"]
        bad = ctx.ident.signature_entity(ph, signer=ctx.ident.hash, sig=k2.sign_hash(ph))
        env["included"][bad["content_hash"]] = bad
        del env["included"][ctx.ident.hash]
        return env
    ra, _ = run_arm(ctx, a)
    rb, _ = run_arm(ctx, b)
    a_out = "PASS" if S.established(ra) else "FAIL"
    b_out, b_obs = score_refusal(rb, 401, "authentication_failed")
    arms = [("a_no_system_peer", a_out, S.ev_summary(ra)), ("b_no_system_peer_signature_by_K2", b_out, b_obs)]
    # (b) is (a)'s control: it differs only in the signature, so (a)'s 200 is attributable to possession verified
    # against the identity derived from {public_key, key_type}, not to step 2 skipped
    differed = S.established(ra) and isinstance(rb, S.Response) and not S.established(rb)
    return arms_result(arms, ctl(True, differed, {"b": S.ev_summary(rb)}),
                       "(a) established without the system/peer; (b) 401 authentication_failed")


@item("CORE-AUTHN-IDENTITY-BINDING-1", SEC, "session_layer/session_authenticate_identity_mismatch_401")
def authn_identity_binding(ctx):
    return refusal_item(ctx, [("peer_id_of_K2_public_key_K1", _auth(ctx, peer_id=ctx.ident2.peer_id))],
                        401, "identity_mismatch", "401 identity_mismatch")


def _b58(b):
    return model.b58encode(b)


@item("CORE-AUTHN-PEERID-UNDECODABLE-1", SEC, "session_layer/session_authenticate_undecodable_peer_id_400")
def authn_peer_id_undecodable(ctx):
    pid = ctx.ident.peer_id
    bad_char = "0" + pid[1:]
    return refusal_item(ctx, [("a_outside_alphabet", _auth(ctx, peer_id=bad_char)),
                              ("b_empty_digest", _auth(ctx, peer_id=_b58(b"\x01\x00"))),
                              ("c_malformed_varint", _auth(ctx, peer_id=_b58(b"\x80"))),
                              ("d_absent", _auth(ctx, params_del=("peer_id",), proof={"peer_id": pid}))],
                        400, "invalid_request", "each arm 400 invalid_request")


def _forms(ctx):
    pk = ctx.ident.public
    return {"a_sha256_form": _b58(b"\x01\x01" + hashlib.sha256(pk).digest()),
            "b_digest_31": _b58(b"\x01\x00" + pk[:31]),
            "c_digest_33": _b58(b"\x01\x00" + pk + b"\x00"),
            "d_hash_type_02": _b58(b"\x01\x02" + pk)}


@item("CORE-AUTHN-PEERID-FORM-1", SEC, "none")
def authn_peer_id_form(ctx):
    return refusal_item(ctx, [(k, _auth(ctx, peer_id=v)) for k, v in _forms(ctx).items()],
                        400, "unsupported_key_type", "each arm 400 unsupported_key_type")


@item("CORE-AUTHN-STEP-ORDER-1", SEC, "none")
def authn_step_order_1(ctx):
    k2 = ctx.ident2.peer_id
    earlier = other_binding(ctx)

    def c(s):
        env, parts = s.build_auth(ctx.ident, peer_id=k2, sign_proof=False)
        return env
    arms = []
    for name, build in (("a_role_responder", _auth(ctx, peer_id=k2, proof={"role": "responder"})),
                        ("b_other_binding", _auth(ctx, peer_id=k2, binding=earlier)),
                        ("c_signature_removed", c)):
        r, _ = run_arm(ctx, build)
        arms.append((name,) + score_refusal(r, 401, "authentication_failed"))
    r, _ = run_arm(ctx, _auth(ctx, peer_id=k2))
    out, cobs = score_refusal(r, 401, "identity_mismatch")
    return arms_result(arms, ctl(True, out == "PASS", {"step3_only": cobs}),
                       "the lower step's 401 authentication_failed, never identity_mismatch")


@item("CORE-AUTHN-STEP-ORDER-2", SEC, "none")
def authn_step_order_2(ctx):
    earlier = other_binding(ctx)
    pid = ctx.ident.peer_id
    arms_spec = [
        ("a_undecodable_and_no_signature", _auth(ctx, peer_id="0" + pid[1:], sign_proof=False), 400, "invalid_request"),
        ("b_sha256_form_and_other_binding", _auth(ctx, peer_id=_forms(ctx)["a_sha256_form"], binding=earlier),
         400, "unsupported_key_type"),
        ("c_protocols_0_0_and_role_responder", _auth(ctx, params={"protocols": ["entity-core/0.0"]},
                                                     proof={"role": "responder"}), 400, "incompatible_protocol"),
    ]
    arms = []
    for name, build, st, code in arms_spec:
        r, _ = run_arm(ctx, build)
        arms.append((name,) + score_refusal(r, st, code))
    ctrl = {}
    ok = True
    for name, build in (("a_no_signature", _auth(ctx, sign_proof=False)), ("b_other_binding", _auth(ctx, binding=earlier)),
                        ("c_role_responder", _auth(ctx, proof={"role": "responder"}))):
        r, _ = run_arm(ctx, build)
        out, o = score_refusal(r, 401, "authentication_failed")
        ctrl[name] = o
        ok = ok and out == "PASS"
    return arms_result(arms, ctl(True, ok, ctrl), "step 0's 400 reported ahead of the 401")


@item("CORE-AUTHN-STEP-ORDER-3", SEC, "none")
def authn_step_order_3(ctx):
    def build(s):
        env, _ = s.build_auth(ctx.ident, proof={"role": "responder"})
        junk = model.entity("test/unreferenced", {"n": 1})
        env["included"][bytes(33)[:1] + hashlib.sha256(b"not this entity").digest()] = junk
        return env
    r, _ = run_arm(ctx, build)
    out, obs = score_refusal(r, 400, "hash_mismatch", named=False)
    rc, _ = run_arm(ctx, _auth(ctx, proof={"role": "responder"}))
    cout, cobs = score_refusal(rc, 401, "authentication_failed")
    return Result(out, "400 hash_mismatch, signed, naming nothing" if out == "PASS" else
                  "not the receive-boundary refusal ahead of the 401", obs, ctl(True, cout == "PASS", cobs))
