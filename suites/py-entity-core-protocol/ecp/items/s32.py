"""Check-set §3.2 (0.10, reading 0.8.4.14) — the responder's first frame, session proofs, and authenticate's identity checks.
(CORE-FIRSTFRAME-ECS-SEALED-1 is in s31e.py, with the ecs exchange.)

**The peer dialed** (§4.7 *"A dial names a peer"*). The run's own first connection is a discovery dial: it learns the
peer_id it then dials by from what the peer says (trust on first use), so comparing a later frame with it shows only
that the peer says the same thing twice. The items that judge *"the peer it dialed"* compare instead with the peer_id
the run declares for the peer: this suite derives it (§7.4) from the identity key the posture record declares the peer
was launched with (`co_signing_seam`, kind `k`, as §3.14 reads it). Where the run declares none, that clause is SKIP
with the precondition named, and the item's other clauses are still judged."""

import hashlib

from .. import ed25519, model, plain, session as S
from . import Result, Skip, arms_result, ctl, item

REGISTERED = ("plain", "ecs", "tls13")   # §4.0a's registered binding names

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


def declared_peer_id(ctx):
    """(peer_id, source) of the peer the run declares it dials, or (None, reason) (module docstring)."""
    seam = (ctx.posture or {}).get("co_signing_seam")
    if isinstance(seam, dict) and seam.get("kind") == "k" and isinstance(seam.get("seed"), bytes) \
            and len(seam["seed"]) == 32:
        return (model.derive_peer_id(ed25519.public_key(seam["seed"]), 1),
                "derived (§7.4) from the identity key the posture record declares the peer was launched with")
    return None, ("precondition: the run declares no identity for the peer (a dial by a known peer_id, §4.7); the "
                  "discovery dial's peer_id is what the peer itself said, so it is not compared as 'the peer dialed'")


def _clauses(ctx, s, arms_of, mutations, pass_msg):
    """A first-frame item judged clause by clause. arms_of(env, dialed) -> [(arm, ok|None, why)] where None means the
    clause is not judged (SKIP, its reason in why). Each mutation is (name, mutate(m, s), clause judge(m, dialed)),
    and MUST be judged failing by the clause it targets; mutations are judged against the declared peer_id, or the
    discovery dial's where none is declared (they test the suite's judgement, not the peer)."""
    declared, src = declared_peer_id(ctx)
    try:
        ev = s[1]
        s = s[0]
        if ev[0] != "frame":
            return Result("FAIL", "no first frame within %.1fs: %r" % (S.T_FIRST, ev[0]), {"event": ev[0]},
                          ctl(False, None, None, "no frame to mutate"))
        arms = []
        for name, ok, why in arms_of(s.first, declared):
            if ok is None:
                arms.append((name, "SKIP", {"why": src}))
            else:
                arms.append((name, "PASS" if ok else "FAIL", {"judgement": why}))
        dialed_ctl = declared or ctx.peer_id
        cobs, differed = {}, True
        for name, mut, judge in mutations:
            m = S.deep(s.first)
            try:
                mut(m, s)
                mok, mwhy = judge(m, dialed_ctl)
            except Exception as e:  # a mutation that cannot be applied judges nothing
                mok, mwhy = True, "mutation could not be applied: %s" % e
            cobs[name] = {"judged_failing": not mok, "why": mwhy}
            differed = differed and not mok
        res = arms_result(arms, ctl(True, differed, dict(cobs, kind="mutation of the suite's own judgement, executed "
                                                                      "this run")), pass_msg)
        res.observed["dialed"] = {"declared_peer_id": declared, "source": src,
                                  "discovery_dial_peer_id": ctx.peer_id,
                                  "hello_equals_discovery_dial": isinstance(s.first, dict) and
                                  s.first.get("root", {}).get("data", {}).get("peer_id") == ctx.peer_id}
        return res
    finally:
        s.close()


def _set_peer_id(m, pid, hello=True, proof=True):
    """The hello's and/or the proof's peer_id replaced, every hash re-derived (the proof's declarations included)."""
    if hello:
        m["root"]["data"]["peer_id"] = pid
        S.rehash(m["root"])
    pr = _proof(m)
    if proof:
        pr["data"]["peer_id"] = pid
    pr["data"]["declarations"] = m["root"]["content_hash"]
    S.rehash(pr)
    S.rekey(m)


def _j_hello_proof_canonical(e, dialed=None):
    return S.j_hello_peer_id(e, None)


def _j_hello_dialed(e, dialed):
    hp = e.get("root", {}).get("data", {}).get("peer_id")
    return hp == dialed, "hello peer_id %r; dialed %r" % (hp, dialed)


@item("CORE-FIRSTFRAME-HELLO-PEERID-1", SEC, "connectivity/session_hello_verified")
def firstframe_hello_peer_id(ctx):
    s = first_frame(ctx)
    pk = {}
    if s[1][0] == "frame" and _proof(s[0].first):
        cand = S.find_identity(s[0].first, _proof(s[0].first)["data"].get("peer_id"))
        if cand is not None:
            pk["k"] = cand["data"]["public_key"]

    def arms_of(e, dialed):
        ok, why = _j_hello_proof_canonical(e)
        out = [("p_equals_proof_and_canonical", ok, why)]
        out.append(("d_dialed",) + (_j_hello_dialed(e, dialed) if dialed is not None else (None, None)))
        return out

    def sha_form(m, s):
        _set_peer_id(m, model.peer_id_from_parts(1, 1, hashlib.sha256(pk["k"]).digest()))
    return _clauses(ctx, s, arms_of, [
        ("a_hello_other_canonical_id", lambda m, s: _set_peer_id(m, ctx.ident2.peer_id, proof=False),
         _j_hello_proof_canonical),
        ("b_both_sha256_form_same_key", sha_form, _j_hello_proof_canonical),
        ("c_both_other_canonical_id", lambda m, s: _set_peer_id(m, ctx.ident2.peer_id), _j_hello_dialed)],
        "equal to the proof's, canonical, and the peer_id the run declares it dialed")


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


def _j_candidate(e, dialed=None):
    """CORE-PROOF-RESPONDER-IDENTITY-1's candidate clauses: one system/peer derives the proof's peer_id and its
    signature over the proof verifies (§4.7), the dialed clause apart."""
    return S.j_identity(e, None)


def _j_proof_dialed(e, dialed):
    pr = _proof(e)
    pp = pr.get("data", {}).get("peer_id") if pr else None
    return pp == dialed, "proof peer_id %r; dialed %r" % (pp, dialed)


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

    def whole_proof_by_k2(m, s):
        """A complete proof by a second key: its system/peer, the proof naming its peer_id, its signature. Every
        candidate clause holds of it, so only 'the peer dialed' can fail."""
        pr = _proof(m)
        for k in [k for k, e in m["included"].items() if e.get("type") == "system/signature"
                  and e["data"].get("target") == pr["content_hash"]] + [pr["content_hash"]]:
            del m["included"][k]
        k2 = ctx.ident2
        p2 = model.entity(S.PROOF, dict(pr["data"], peer_id=k2.peer_id))
        for e in (k2.peer, p2, k2.signature_entity(p2["content_hash"])):
            m["included"][e["content_hash"]] = e

    def arms_of(e, dialed):
        ok, why = _j_candidate(e)
        return [("k_one_candidate", ok, why),
                ("d_dialed",) + (_j_proof_dialed(e, dialed) if dialed is not None else (None, None))]
    return _clauses(ctx, first_frame(ctx), arms_of, [
        ("a_signature_bytes_altered", alter, _j_candidate),
        ("b_signature_by_another_candidate", other_key, _j_candidate),
        ("c_whole_proof_by_another_key", whole_proof_by_k2, _j_proof_dialed)],
        "one system/peer candidate derives the proof's peer_id and verifies its signature, and it is the peer "
        "the run declares it dialed")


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
    mok, mwhy = S.j_binding(got[1][0], got[0][1])
    res = arms_result(arms, ctl(True, not mok, {"conn2_judged_against_conn1": not mok, "why": mwhy}),
                      "each connection's proof signs its own binding value")
    # the two values differ by the suite's own fresh contribution to each exchange (r_i, or its ephemerals): a check
    # on the suite, recorded, never judged of the peer
    res.observed["suite_self_check_values_differ"] = got[0][1] != got[1][1]
    return res


@item("CORE-PROOF-RESPONDER-CHANNEL-1", SEC, "session_layer/session_hello_proof_names_its_channel")
def proof_responder_channel(ctx):
    other_name = next(n for n in REGISTERED if n != ctx.channel)

    def other(m, s):
        _proof(m)["data"]["channel"] = other_name

    def gone(m, s):
        del _proof(m)["data"]["channel"]
    return _ff(ctx, lambda e, s: S.j_channel(e, ctx.channel), [("a_other_registered_name", other), ("b_removed", gone)],
               "the proof names %r, the binding dialed" % (ctx.channel,))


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


def _with_extra_proof(ctx, extra, before):
    """A0 plus a second proof built by extra(s, parts) -> (proof, [entities]), its included key sorting before (or
    after) the honest proof's in canonical key order (§1.3). The order is chosen by varying the params' timestamp,
    which is informational (§4.6), so that a verifier judging only one of several proofs is caught either way."""
    def build(s):
        base = S.now_ms()
        for off in range(256):
            env, parts = s.build_auth(ctx.ident, params={"timestamp": base + off})
            p2, ents = extra(s, parts)
            if (p2["content_hash"] < parts["proof"]["content_hash"]) == before:
                for e in [p2] + ents:
                    env["included"][e["content_hash"]] = e
                return env
        raise Skip("setup: no timestamp in 256 put the extra proof on the required side")
    return build


@item("CORE-AUTHN-PROOF-COUNT-1", SEC, "session_layer/session_authenticate_two_proofs_401")
def authn_proof_count(ctx):
    k2 = ctx.ident2
    earlier = other_binding(ctx)

    def a(s, parts):
        p2 = model.entity(S.PROOF, {"role": "initiator", "peer_id": k2.peer_id, "binding": s.ch.binding,
                                    "channel": s.channel, "declarations": parts["params"]["content_hash"]})
        return p2, [k2.peer, k2.signature_entity(p2["content_hash"])]

    def b(s, parts):
        p2 = model.entity(S.PROOF, dict(parts["proof"]["data"], binding=earlier))
        return p2, [ctx.ident.signature_entity(p2["content_hash"])]

    def c(s):
        env, parts = s.build_auth(ctx.ident, sign_proof=False)
        del env["included"][parts["proof"]["content_hash"]]
        return env
    return refusal_item(ctx, [("a1_second_proof_other_key_sorts_before", _with_extra_proof(ctx, a, True)),
                              ("a2_second_proof_other_key_sorts_after", _with_extra_proof(ctx, a, False)),
                              ("b1_second_proof_other_binding_sorts_before", _with_extra_proof(ctx, b, True)),
                              ("b2_second_proof_other_binding_sorts_after", _with_extra_proof(ctx, b, False)),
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
    arms = [("a_" + n, _auth(ctx, proof={"channel": n})) for n in REGISTERED if n != ctx.channel]
    arms += [("b_ecs2", _auth(ctx, proof={"channel": "ecs2"})),
             ("c_" + ctx.channel.upper(), _auth(ctx, proof={"channel": ctx.channel.upper()}))]
    return refusal_item(ctx, arms, 401, "authentication_failed", "each arm 401 authentication_failed")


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
