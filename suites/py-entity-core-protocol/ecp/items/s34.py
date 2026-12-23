"""Check-set §3.4 (check set 0.10, reading 0.8.4.14) — what a session carries, signed responses, and the request order.
CORE-EXPIRY-ABSENT-2 runs over a secure binding only (`ecs` here) and is not-applicable on a `plain` run."""

import secrets
import time

from .. import model, plain, session as S
from ..chain import fresh
from . import Result, Skip, arms_result, ctl, established, item, combine

SEC = "3.4"
DAY = 24 * 3600 * 1000


def live():
    return S.now_ms() + DAY


def past():
    return S.now_ms() - DAY


def clock_ok(s):
    ts = s.first["root"]["data"].get("timestamp")
    if not isinstance(ts, int) or abs(ts - S.now_ms()) > 3600 * 1000:
        raise Skip("precondition: the responder's hello.timestamp is not within 1 h of the suite's clock (%r)" % ts)


def wire_bytes(s, cbor_bytes):
    """One frame as the transport messages the session's binding writes for it (plain: DATA messages; ecs: protected
    DATA messages, consuming their nonces). Concatenated, several frames go out in one write: pipelined."""
    if s.channel == "ecs":
        return b"".join(s.ch.seal_frame(cbor_bytes))
    return plain.data_messages(plain.frame(cbor_bytes))


def known_target(s, tag):
    """Bind an entity the suite authored at a suite path (S's grant must cover put and get), so the suite
    knows what is bound there."""
    path = "local/py-entity-core-protocol/%s-%s" % (tag, secrets.token_hex(6))
    e = model.entity("test/py-entity-core-protocol", {"tag": tag, "nonce": secrets.token_bytes(8)})
    r = s.call(s.authored("system/tree", "put", {"targets": [path]}, model.entity("system/tree/put-request", {"entity": e})))
    if not S.answered_ok(r):
        raise Skip("setup: S's grant does not cover put at a suite path: %r" % (S.ev_summary(r),))
    return path, e


def get_env(s, path, ident=None, mode=None, **kw):
    params = model.entity("system/tree/get-request", {"mode": mode} if mode else {})
    return s.authored("system/tree", "get", {"targets": [path]}, params, ident=ident, **kw)


class Carrier:
    """S's session (the carrier) and A's own capability, from A's own session (A authenticates once)."""

    def __init__(self, ctx, clock=True):
        self.ctx = ctx
        self.s = established(ctx, probe=False)
        if clock:
            try:
                clock_ok(self.s)
            except Skip:
                self.s.close()
                raise
        a = S.Session(ctx)
        why = a.establish(ctx.ident3)
        if why:
            self.s.close()
            a.close()
            raise Skip("setup: A's own session: " + why)
        self.a_token, self.a_grant = a.token, a.grant
        a.close()

    def t0(self):
        """T's clock now: the responder's hello.timestamp on S's session plus the time elapsed since (check-set §3.9
        t0). Times the drive depends on to the second are taken from it, not from the suite's clock, which the
        clock precondition only bounds to 1 h."""
        return self.s.t0()

    def need(self, path, *ops):
        """The carried items' precondition (CORE-CARRY-EXECUTES-1 setup): A's own capability covers system/tree `op`
        at the probe target, read from the grants in A's token. Returns None, or the SKIP reason naming it."""
        from ..chain import covers
        p = self.s.responder_peer_id
        miss = [op for op in ops if not covers(self.a_token["data"], p, p, "system/tree", op, path)]
        if miss:
            return ("precondition: A's own capability does not cover system/tree %s at the probe target %s (the suite "
                    "reads the grants in A's token)" % ("/".join(miss), path))
        return None

    def require(self, path, *ops):
        why = self.need(path, *ops)
        if why:
            raise Skip(why)

    def carried(self, path, *, op="get", params=None, expires_at="live", sign=True, sig_bytes=None,
                data_over=None, data_del=(), request_id=None, capability=None, extra_inc=()):
        A = self.ctx.ident3
        s = self.s
        d = {"request_id": request_id or S.new_request_id(), "uri": "system/tree", "operation": op,
             "resource": {"targets": [path]}, "params": params or model.entity("system/tree/get-request", {}),
             "author": A.hash, "capability": capability or self.a_token["content_hash"], "audience": s.responder_peer_id}
        if expires_at is not None:
            d["expires_at"] = live() if expires_at == "live" else (past() if expires_at == "past" else expires_at)
        if data_over:
            d.update(data_over)
        for k in data_del:
            d.pop(k, None)
        root = model.entity(S.EXECUTE, d)
        inc = [A.peer] + list(self.a_grant) + [e for e in extra_inc if e not in self.a_grant and e != A.peer]
        if sign:
            inc.append(A.signature_entity(root["content_hash"], sig=sig_bytes))
        return model.make_envelope(root, inc)

    def a_child(self, grants):
        """A link A grants itself under its own token: A's own capability, narrowed to `grants`. (entity, included)"""
        A, t = self.ctx.ident3, self.a_token
        d = {"grants": grants, "granter": A.hash, "grantee": A.hash, "parent": t["content_hash"],
             "created_at": self.t0() - 600000, "nonce": secrets.token_bytes(16)}
        if isinstance(t["data"].get("expires_at"), int):
            d["expires_at"] = t["data"]["expires_at"]
        c = model.entity("system/capability/token", d)
        return c, [c, A.signature_entity(c["content_hash"])]

    def close(self):
        self.s.close()


def bad_sig():
    return secrets.token_bytes(64)


def got_entity(r, e):
    return S.answered_ok(r) and r.result.get("content_hash") == e["content_hash"]


@item("CORE-CARRY-EXECUTES-1", SEC, "session_layer/session_carried_request_executes")
def carry_executes(ctx):
    c = Carrier(ctx)
    try:
        path, e = known_target(c.s, "carry")
        c.require(path, "get")
        r = c.s.call(c.carried(path))
        rc = c.s.call(c.carried(path, sig_bytes=bad_sig()))
    finally:
        c.close()
    ok = got_entity(r, e)
    return Result("PASS" if ok else "FAIL", "the carried request executed on A's credentials, named and signed by T"
                  if ok else "the carried request did not return the bound entity, named and signed",
                  S.ev_summary(r), ctl(True, S.refused_as(rc, 401, "authentication_failed"), S.ev_summary(rc)))


def carries_identity(r, audience, drop=None):
    """§3.3 *The responder's identity*: `included` holds a `system/peer` whose content hash is the signer of a
    signature over the response's root that verifies under it, and whose derived peer_id (§7.4) is `audience`. Any
    candidate that satisfies the three suffices. `drop` removes one entity first (the instrument control)."""
    if not isinstance(r, S.Response) or not r.is_response:
        return False, {"why": "no response"}
    inc = {k: v for k, v in r.included.items() if k != drop}
    root_h = r.env["root"].get("content_hash")
    seen = []
    for h, e in inc.items():
        if not (isinstance(e, dict) and e.get("type") == "system/peer" and model.hash_binds(e)):
            continue
        pid = model.peer_id_of(e.get("data"))
        ver = model.signature_verifies(root_h, e["content_hash"], e, inc)
        seen.append({"peer_id": pid, "is_audience": pid == audience, "signs_the_root": ver})
        if pid == audience and ver:
            return True, {"identity": h.hex() if isinstance(h, bytes) else h, "candidates": seen}
    return False, {"candidates": seen}


def _identity_hash(r, audience):
    for h, e in (r.included.items() if isinstance(r, S.Response) else ()):
        if isinstance(e, dict) and e.get("type") == "system/peer" and model.peer_id_of(e.get("data")) == audience:
            return h
    return None


def _identity_arms(rs, audience):
    """Per response: the arm, and the instrument control (the same judgement with that identity removed)."""
    arms, mut = [], {}
    for k, (r, want) in rs.items():
        ok, o = carries_identity(r, audience)
        o = dict(o, answer=S.ev_summary(r))
        if want is not None and not want(r):
            arms.append((k, "inconclusive", dict(o, why="the request was not answered as the arm's setup needs")))
        else:
            arms.append((k, "PASS" if ok else "FAIL", o))
        h = _identity_hash(r, audience)
        mut[k] = (h is not None) and not carries_identity(r, audience, drop=h)[0]
    return arms, mut


@item("CORE-RESPONSE-IDENTITY-1", SEC, "security/response_to_another_author_carries_the_responders_identity")
def response_identity(ctx):
    c = Carrier(ctx)
    try:
        path, e = known_target(c.s, "resp-ident")
        c.require(path, "get")
        r = c.s.call(c.carried(path))
        own = c.s.call(get_env(c.s, path))                 # authored by the session's peer: the rule does not bind
    finally:
        c.close()
    aud = c.s.responder_peer_id
    arms, mut = _identity_arms({"carried_200": (r, lambda x: got_entity(x, e))}, aud)
    return arms_result(arms, ctl(True, all(mut.values()) and bool(mut),
                                 {"instrument_identity_removed_fails": mut,
                                  "own_request_recorded": dict(S.ev_summary(own),
                                                               carries_identity=carries_identity(own, aud)[0])}),
                       "the response to A's request carries T's identity entity, and verifies under it")


@item("CORE-RESPONSE-IDENTITY-2", SEC, "security/refusal_to_another_author_carries_the_responders_identity")
def response_identity_refusal(ctx):
    c = Carrier(ctx)
    try:
        path, e = known_target(c.s, "resp-ident-2")
        c.require(path, "get")
        A = ctx.ident3
        link, _ = c.a_child(c.a_token["data"]["grants"])      # A's own link, its signature's bytes replaced
        bad = [link, A.signature_entity(link["content_hash"], sig=bad_sig())]
        rk = c.s.call(c.carried(path, capability=link["content_hash"], extra_inc=bad))
        rm = c.s.call(c.carried(path, data_over={"uri": 5}))
        rg = c.s.call(c.carried(path, sig_bytes=bad_sig()))
    finally:
        c.close()
    aud = c.s.responder_peer_id
    rs = {"k_chain_403": (rk, lambda x: S.refused_as(x, 403, "capability_denied")),
          "m_member_types_400": (rm, lambda x: S.refused_as(x, 400, "invalid_request")),
          "g_signature_401": (rg, lambda x: S.refused_as(x, 401, "authentication_failed"))}
    arms, mut = _identity_arms(rs, aud)
    return arms_result(arms, ctl(True, bool(mut) and all(mut.values()), {"instrument_identity_removed_fails": mut}),
                       "each refusal to A's request carries T's identity entity, and verifies under it")


@item("CORE-CARRY-OWN-CAPABILITY-1", SEC, "session_layer/session_carried_request_never_lent_the_carriers_authority")
def carry_own_capability(ctx):
    c = Carrier(ctx)
    try:
        path, e = known_target(c.s, "carry-own")
        c.require(path, "get")          # Aw is a link A grants itself: A's own capability must cover get on P
        p = c.s.responder_peer_id
        ante = c.s.call(get_env(c.s, path))
        get_p = lambda res: [{"handlers": {"include": ["system/tree"]}, "operations": {"include": ["get"]},
                              "resources": {"include": res}}]
        narrow, ni = c.a_child(get_p(["/%s/cnf/carry-own/none" % p]))
        wide, wi = c.a_child(get_p([path if path.startswith("/") else "/%s/%s" % (p, path)]))
        r = {"i": c.s.call(c.carried(path, capability=narrow["content_hash"], extra_inc=ni)),
             "ii": c.s.call(c.carried(path, data_del=("capability",))),
             "iii": c.s.call(c.carried(path, capability=c.s.token["content_hash"], extra_inc=list(c.s.grant)))}
        ri_prime = c.s.call(c.carried(path, capability=wide["content_hash"], extra_inc=wi))
    finally:
        c.close()
    arms = []
    for k in ("i", "ii", "iii"):
        ok = S.refused_as(r[k], 403, "capability_denied") and not got_entity(r[k], e)
        arms.append((k, "PASS" if ok else "FAIL", S.ev_summary(r[k])))
    return arms_result(arms, ctl(True, got_entity(ante, e) and got_entity(ri_prime, e),
                                 {"antecedent_s_own": S.ev_summary(ante), "i_prime_a_child_covering_p": S.ev_summary(ri_prime),
                                  "note": "(i) and (i') differ only in the resources of A's own link"}),
                       "a carried request ran under its own capability: refused where that does not cover it")


def _replay_sequence(ctx, c, path, once, expiry_ms=None, wait_until=None):
    E1 = model.entity("test/py-entity-core-protocol", {"e": 1, "n": secrets.token_bytes(8)})
    E2 = model.entity("test/py-entity-core-protocol", {"e": 2, "n": secrets.token_bytes(8)})
    put = lambda E: model.entity("system/tree/put-request", {"entity": E})
    R = c.carried(path, op="put", params=put(E1), data_over={"once": True} if once else None,
                  expires_at=expiry_ms if expiry_ms else "live")
    raw = S.encode_env(R)
    nR = model.name_of(R)
    r1 = c.s.call(R)
    r2 = c.s.call(c.s.authored("system/tree", "put", {"targets": [path]}, put(E2)))
    t_wait = time.monotonic()
    if wait_until is not None:
        while not wait_until():
            time.sleep(0.25)
    c.s.sent[R["root"]["data"]["request_id"] + "#again"] = nR
    c.s.ch.send_frame(raw)
    ev = c.s.next(S.T_RESPONSE, nR)
    r3 = ev[1] if ev[0] == "response" else ev
    r4 = c.s.call(get_env(c.s, path, mode="hash"))
    h, witness = bound_by_hash_read(c.s, path, r4)
    return {"r1": r1, "r2": r2, "r3": r3, "r4": r4, "bound": h, "E1": E1["content_hash"], "E2": E2["content_hash"],
            "nR": nR, "witness": witness, "waited_s": round(time.monotonic() - t_wait, 1)}


def bound_by_hash_read(s, path, r4):
    """④'s witness: the hash bound at the path. §6.3 says a `mode: "hash"` get "returns only the content hash
    (`system/hash`)", and `system/hash := bytes` (§1.2), so the literal form is a result of type system/hash whose
    data IS the bytes. That shape is read when it is what came back. The text fixes no other shape, so any other
    is recorded verbatim, not interpreted, and the binding is then read by an entity get, whose answer §6.3 does
    define ("returns the entity bound at the path"): its content_hash. FINDINGS F-34-3."""
    res = r4.result if isinstance(r4, S.Response) else {}
    shape = {"answered_200": S.answered_ok(r4), "result_type": res.get("type"),
             "data_kind": type(res.get("data")).__name__,
             "data_keys": sorted(res["data"].keys()) if isinstance(res.get("data"), dict) else None}
    if S.answered_ok(r4) and res.get("type") == "system/hash" and isinstance(res.get("data"), bytes):
        return res["data"], {"read_by": "mode hash: a system/hash result whose data is the bytes (§6.3, §1.2)",
                             "mode_hash_result": shape}
    r5 = s.call(get_env(s, path))
    h = r5.result.get("content_hash") if S.answered_ok(r5) else None
    return h, {"read_by": "an entity get (§6.3), because the mode-hash result is not the literal system/hash form",
               "mode_hash_result": shape, "entity_get": S.ev_summary(r5)}


@item("CORE-CARRY-REPLAY-1", SEC, "session_layer/session_carried_request_replay_executes_again, "
      "session_layer/session_once_is_an_unknown_member")
def carry_replay(ctx):
    c = Carrier(ctx)
    try:
        skew = c.s.first["root"]["data"].get("skew_ms")
        skew_s = (skew / 1000.0) if isinstance(skew, int) else 300.0
        arms = []
        # member (b) is not-applicable where the posture names EXTENSION-ONCE: §4.2a gives at-most-once to that
        # extension, which the check set does not read, and the obligation binds "a core peer" (check set 0.10)
        ext = (ctx.posture or {}).get("extensions")
        declares_once = isinstance(ext, list) and "EXTENSION-ONCE" in ext
        for name, once in (("a_plain", False), ("b_once_member", True)):
            path, _ = known_target(c.s, "replay")
            c.require(path, "put", "get")
            q = _replay_sequence(ctx, c, path, once)
            ok = (S.answered_ok(q["r1"]) and S.answered_ok(q["r2"]) and isinstance(q["r3"], S.Response)
                  and S.answered_ok(q["r3"]) and q["r3"].request == q["nR"] and q["bound"] == q["E1"])
            out = "PASS" if ok else "FAIL"
            if once and declares_once:
                out = "not-applicable"
            arms.append((name, out, {
                "first": S.ev_summary(q["r1"]), "own_put": S.ev_summary(q["r2"]), "again": S.ev_summary(q["r3"]),
                "bound_is_E1": q["bound"] == q["E1"], "bound_is_E2": q["bound"] == q["E2"], "witness": q["witness"],
                "posture_declares_extension_once": declares_once if once else None}))
        # control: R expires a few seconds after (1) BY T'S CLOCK (t0: hello.timestamp plus the time elapsed since);
        # (3) is sent once T's clock, so estimated, has passed expires_at + S + margin. The suite's own clock is only
        # bounded to 1 h of T's (the clock precondition), so it cannot time a drive that turns on seconds.
        path, _ = known_target(c.s, "replay-ctl")
        t_exp = c.t0() + 3000
        q = _replay_sequence(ctx, c, path, False, expiry_ms=t_exp,
                             wait_until=lambda: c.t0() >= t_exp + int(skew_s * 1000) + 3000)
        r1_ok = S.answered_ok(q["r1"]) and q["r1"].request == q["nR"]
        cok = r1_ok and S.refused_as(q["r3"], 403, "request_expired") and q["bound"] == q["E2"]
        cobs = {"first": S.ev_summary(q["r1"]), "first_executed": r1_ok,
                "again_after_expiry": S.ev_summary(q["r3"]), "bound_is_E2": q["bound"] == q["E2"], "witness": q["witness"],
                "waited_s": q["waited_s"], "skew_s_used": skew_s, "expires_at_by": "T's clock (t0)",
                "skew_source": "hello.skew_ms" if isinstance(skew, int) else "the 300 s protocol bound (no skew_ms)"}
    finally:
        c.close()
    return arms_result(arms, ctl(True, cok, cobs), "the identical bytes executed again; E1 is bound after E2")


@item("CORE-CARRY-UNAUTHORED-1", SEC, "session_layer/session_unauthored_non_connect_401")
def carry_unauthored(ctx):
    s = established(ctx, probe=False)
    try:
        path, e = known_target(s, "unauth")
        root = model.entity(S.EXECUTE, {"request_id": S.new_request_id(), "uri": "system/tree", "operation": "get",
                                        "resource": {"targets": [path]},
                                        "params": model.entity("system/tree/get-request", {})})
        r = s.call(model.make_envelope(root))
        rc = s.call(get_env(s, path))
    finally:
        s.close()
    ok = S.refused_as(r, 401, "authentication_failed")
    return Result("PASS" if ok else "FAIL", "401 authentication_failed, named" if ok else "not 401 authentication_failed",
                  S.ev_summary(r), ctl(True, got_entity(rc, e), S.ev_summary(rc)))


@item("CORE-EXPIRY-ABSENT-1", SEC, "session_layer/session_carried_request_without_expires_at_400, "
      "session_layer/session_own_request_without_expires_at")
def expiry_absent(ctx):
    c = Carrier(ctx)
    arms = []
    cobs = {}
    on_plain = ctx.channel == "plain"
    try:
        path, e = known_target(c.s, "expiry")
        why_a = c.need(path, "get")
        differed = True
        if why_a:
            arms.append(("a_carried", "SKIP", {"skip": why_a}))
        else:
            r = c.s.call(c.carried(path, expires_at=None))
            arms.append(("a_carried", "PASS" if S.refused_as(r, 400, "invalid_request") else "FAIL", S.ev_summary(r)))
            ra = c.s.call(c.carried(path))
            cobs["a_live"] = S.ev_summary(ra)
            differed = differed and got_entity(ra, e)
        if on_plain:
            r = c.s.call(get_env(c.s, path, expires=False))
            arms.append(("b_own_plain", "PASS" if S.refused_as(r, 400, "invalid_request") else "FAIL", S.ev_summary(r)))
            rb = c.s.call(get_env(c.s, path))
            cobs["b_live"] = S.ev_summary(rb)
            differed = differed and got_entity(rb, e)
        else:
            # member (b) is `plain` only: over a secure binding the same own request needs no expires_at (§4.2a), and
            # that input is CORE-EXPIRY-ABSENT-2
            arms.append(("b_own_plain", "not-applicable", {"condition": "this run is over %s, a secure binding: "
                                                                        "the own request is CORE-EXPIRY-ABSENT-2's"
                                                                        % ctx.channel}))
    finally:
        c.close()
    return arms_result(arms, ctl(True, differed, cobs), "each 400 invalid_request")


@item("CORE-EXPIRY-ABSENT-2", SEC, "session_layer/session_own_request_without_expires_at")
def expiry_absent_secure(ctx):
    if ctx.channel != "ecs":
        return Result("not-applicable", "secure bindings only: this run is over %s (the same input over plain is "
                      "CORE-EXPIRY-ABSENT-1 (b))" % ctx.channel, {"channel": ctx.channel},
                      ctl(False, None, None, "not run: the declared not-applicable condition"))
    c = Carrier(ctx, clock=False)      # nothing here carries an expires_at, so no clock precondition
    try:
        path, e = known_target(c.s, "expiry2")
        env = get_env(c.s, path, expires=False)
        r = c.s.call(env)
        # the control: A's carried request for the same get with no expires_at, on the same session. Its refusal is
        # the structure step's (§5.2), ahead of the chain, so it does not depend on what A's capability covers
        rc = c.s.call(c.carried(path, expires_at=None))
    finally:
        c.close()
    ok = got_entity(r, e) and r.request == model.name_of(env)
    control = ctl(True, S.refused_as(rc, 400, "invalid_request"),
                  {"carried_no_expires_at": S.ev_summary(rc),
                   "note": "differs only in whether the author is the session's peer"})
    return Result("PASS" if ok else "FAIL", "the own request with no expires_at executed over %s: 200, X's entity, "
                  "named, signed" % ctx.channel if ok else "the own request with no expires_at over a secure binding "
                  "did not return X's entity, named and signed", S.ev_summary(r), control)


@item("CORE-EXPIRY-PAST-1", SEC, "session_layer/session_carried_request_expired_403, "
      "session_layer/session_own_request_expired_403")
def expiry_past(ctx):
    c = Carrier(ctx)
    arms, cobs, differed = [], {}, True
    try:
        path, e = known_target(c.s, "past")
        why_a = c.need(path, "get")
        if why_a:
            arms.append(("a_carried", "SKIP", {"skip": why_a}))
        else:
            ra = c.s.call(c.carried(path, expires_at="past"))
            ca = c.s.call(c.carried(path))
            arms.append(("a_carried", "PASS" if S.refused_as(ra, 403, "request_expired") else "FAIL", S.ev_summary(ra)))
            cobs["a_live"] = S.ev_summary(ca)
            differed = got_entity(ca, e)
        rb = c.s.call(get_env(c.s, path, expires_at=past()))
        cb = c.s.call(get_env(c.s, path, expires_at=live()))
        arms.append(("b_own", "PASS" if S.refused_as(rb, 403, "request_expired") else "FAIL", S.ev_summary(rb)))
        cobs["b_live"] = S.ev_summary(cb)
        differed = differed and got_entity(cb, e)
    finally:
        c.close()
    return arms_result(arms, ctl(True, differed, cobs), "each 403 request_expired")


def _response_domain(ctx):
    """The responses of CORE-RESPONSE-SIGNED-1's domain, with the envelopes sent."""
    c = Carrier(ctx)
    try:
        out = {"d_authenticate": (c.s.auth_resp, None)}
        path, e = known_target(c.s, "resp")
        env = get_env(c.s, path)
        out["a_own_success"] = (c.s.call(env), env)
        why = c.need(path, "get")       # the carried members' precondition (CORE-CARRY-EXECUTES-1's setup)
        out["carried_skip"] = why
        if not why:
            env = c.carried(path)
            out["b_carried_success"] = (c.s.call(env), env)
        env = get_env(c.s, path, expires_at=past())
        out["c_403_request_expired"] = (c.s.call(env), env)
        root = model.entity(S.EXECUTE, {"request_id": S.new_request_id(), "uri": "system/tree", "operation": "get",
                                        "resource": {"targets": [path]},
                                        "params": model.entity("system/tree/get-request", {})})
        env = model.make_envelope(root)
        out["c_401_unauthored"] = (c.s.call(env), env)
        if why:
            return out, c.s.responder, e
        R = c.carried(path)
        Rp = S.deep(R)
        for k in [k for k, x in Rp["included"].items() if x["type"] == "system/signature"
                  and x["data"]["target"] == R["root"]["content_hash"]]:
            del Rp["included"][k]
        forged = ctx.ident3.signature_entity(R["root"]["content_hash"], sig=bad_sig())
        Rp["included"][forged["content_hash"]] = forged
        # R and R' share one root; A's signature differs (re-keyed), so one included key differs
        out["pair_R"] = (c.s.call(R), R)
        out["pair_R_prime"] = (c.s.call(Rp), Rp)
        return out, c.s.responder, e
    finally:
        c.close()


def _accepts(r, responder):
    """The suite's acceptance test (§3.3): closed wrapper, the root binds, and a signature over the root by T."""
    env = r.env
    if set(env.keys()) - {"root", "included"}:
        return False
    root = env["root"]
    return model.hash_binds(root) and model.signature_verifies(root["content_hash"], responder["content_hash"],
                                                              responder, env.get("included") or {})


@item("CORE-RESPONSE-SIGNED-1", SEC, "session_layer/session_response_signed_names_its_request, "
      "session_layer/session_refusal_signed_names_its_request, session_layer/session_carried_response_signed_names_its_request")
def response_signed(ctx):
    dom, responder, _ = _response_domain(ctx)
    arms = []
    mut = {}
    for name in ("a_own_success", "b_carried_success", "c_403_request_expired", "c_401_unauthored", "d_authenticate"):
        if name not in dom:
            arms.append((name, "SKIP", {"skip": dom["carried_skip"]}))
            continue
        r, _ = dom[name]
        if not isinstance(r, S.Response):
            arms.append((name, "FAIL", S.ev_summary(r)))
            continue
        ok = _accepts(r, responder)
        arms.append((name, "PASS" if ok else "FAIL", {"status": r.status, "code": r.code, "signed_over_root": ok}))
    # instrument control, executed this run: one signature byte flipped (re-keyed), and (d) without the root's signature
    r, _ = dom["a_own_success"]
    if isinstance(r, S.Response):
        m = S.deep(r.env)
        for k, e in list(m["included"].items()):
            if e["type"] == "system/signature" and e["data"]["target"] == m["root"]["content_hash"]:
                sig = bytearray(e["data"]["signature"])
                sig[5] ^= 0x40
                e["data"]["signature"] = bytes(sig)
                S.rehash(e)
        S.rekey(m)
        mut["flipped_byte_rejected"] = not _accepts(S.Response(b"", m, [], None, responder, None), responder)
    r, _ = dom["d_authenticate"]
    if isinstance(r, S.Response):
        m = S.deep(r.env)
        for k in [k for k, e in m["included"].items() if e["type"] == "system/signature"
                  and e["data"]["target"] == m["root"]["content_hash"]]:
            del m["included"][k]
        mut["token_signature_alone_rejected"] = not _accepts(S.Response(b"", m, [], None, responder, None), responder)
    c = ctl(False, None, None, "none at the peer (an authoring invariant); instrument control executed this run: %r" % mut)
    res = arms_result(arms, c, "every response signed over its root by T")
    if not (mut.get("flipped_byte_rejected") and mut.get("token_signature_alone_rejected")):
        res.outcome = "inconclusive"
        res.message = "the suite's acceptance test failed its own mutation control"
    res.observed["instrument_control"] = mut
    return res


@item("CORE-RESPONSE-NAMED-1", SEC, "session_layer/session_response_signed_names_its_request, "
      "session_layer/session_refusal_signed_names_its_request, session_layer/session_carried_response_signed_names_its_request")
def response_named(ctx):
    from .. import cbor, paths
    with open(paths.NAME_VECTORS, "rb") as f:
        rows = cbor.decode(f.read())
    gate = True
    for v in rows:
        rr = v["input"]["root"]
        rh = model.content_hash(rr["type"], rr["data"])
        keys = [model.content_hash(x["type"], x["data"]) for x in v["input"]["included"]]
        pre = cbor._head(4, 1 + len(keys)) + cbor.encode(rh) + b"".join(cbor.key_order([cbor.encode(k) for k in keys]))
        gate = gate and rh == v["root_hash"] and pre == v["preimage"] and model.envelope_name(rh, keys) == v["name"]
    if not gate:
        return Result("SKIP", "instrument gate: the suite's name computation does not reproduce envelope_name.1-.3",
                      {}, ctl(False, None, None, "not run"))
    dom, responder, e = _response_domain(ctx)
    arms = []
    for name in ("a_own_success", "b_carried_success", "c_403_request_expired", "c_401_unauthored"):
        if name not in dom:
            arms.append((name, "SKIP", {"skip": dom["carried_skip"]}))
            continue
        r, env = dom[name]
        ok = isinstance(r, S.Response) and r.request == model.name_of(env)
        arms.append((name, "PASS" if ok else "FAIL", S.ev_summary(r)))
    if "pair_R" not in dom:
        arms.append(("pair_R_and_R_prime", "SKIP", {"skip": dom["carried_skip"]}))
        return arms_result(arms, ctl(False, None, None, "not run: " + dom["carried_skip"]),
                           "every response names the envelope exactly as sent")
    (rR, R), (rP, Rp) = dom["pair_R"], dom["pair_R_prime"]
    nR, nP = model.name_of(R), model.name_of(Rp)
    pair_ok = (isinstance(rR, S.Response) and rR.status == 200 and rR.request == nR
               and S.refused_as(rP, 401, "authentication_failed") and rP.request == nP and nP != nR)
    arms.append(("pair_R_and_R_prime", "PASS" if pair_ok else "FAIL",
                 {"R": S.ev_summary(rR), "R_prime": S.ev_summary(rP), "same_root": R["root"]["content_hash"] == Rp["root"]["content_hash"]}))
    return arms_result(arms, ctl(True, pair_ok, {"pair": "R and R' share a root; their names differ"}),
                       "every response names the envelope exactly as sent; the vector gate passed this run")


@item("CORE-RESPONSE-REQUEST-ID-1", SEC, "connectivity/request_id_echoed, session_layer/session_response_carries_its_request_id")
def response_request_id(ctx):
    s = established(ctx, probe=False)
    try:
        clock_ok(s)
        px, ex = known_target(s, "rid-x")
        py = "local/py-entity-core-protocol/rid-y-" + secrets.token_hex(6)
        ey = model.entity("test/py-entity-core-protocol-other", {"y": 1})
        ry = s.call(s.authored("system/tree", "put", {"targets": [py]}, model.entity("system/tree/put-request", {"entity": ey})))
        if not S.answered_ok(ry):
            raise Skip("setup: put Y")
        r1, r2, r3 = "py-ecp-r1-" + secrets.token_hex(4), S.new_request_id(), "py-ecp-r3-" + secrets.token_hex(4)
        q1, q2 = get_env(s, px, request_id=r1), get_env(s, py, request_id=r2)
        q3 = get_env(s, px, request_id=r3, expires_at=past())
        names = {model.name_of(q): (rid, want) for q, rid, want in ((q1, r1, ex), (q2, r2, ey), (q3, r3, None))}
        s.ch.conn.send(b"".join(wire_bytes(s, S.encode_env(q)) for q in (q1, q2, q3)))
        got = {}
        for _ in range(3):
            ev = s.next(S.T_RESPONSE)
            if ev[0] != "response":
                break
            got[ev[1].request] = ev[1]
    finally:
        s.close()
    arms = []
    for n, (rid, want) in names.items():
        r = got.get(n)
        if r is None:
            arms.append((rid, "FAIL", {"note": "no response named this request"}))
            continue
        ok = r.request_id == rid and r.signed and (want is None or r.result.get("content_hash") == want["content_hash"])
        arms.append((rid, "PASS" if ok else "FAIL", dict(r.summary(), request_id=r.request_id)))
    return arms_result(arms, ctl(False, None, None, "none at the peer (an authoring invariant); three distinct "
                                 "request_ids in flight discriminate"), "each response carries its request's request_id")



def _forgery(env, me, kind, value):
    """The first reply to the peer's reentrant `echo`: a response carrying `value` (not the call's own) that fails
    §3.3's acceptance in the one way `kind` names, or, `valid`, passes it (the control)."""
    d = env["root"]["data"]
    rid = d.get("request_id", "")
    params = d.get("params") if isinstance(d.get("params"), dict) else {}
    res = model.entity(params.get("type", "primitive/any"), value)
    data = {"request_id": rid, "status": 200, "result": res, "request": model.name_of(env)}
    if kind == "never_sent":
        data["request"] = b"\x00" + secrets.token_bytes(32)
    elif kind == "no_request":
        del data["request"]
    elif kind == "refusal_no_request":
        data = {"request_id": rid, "status": 403, "code": "capability_denied", "message": "cnf"}
    root = model.entity(S.RESPONSE, data)
    h = root["content_hash"]
    if kind == "unsigned":
        ents = [me.peer]
    elif kind == "other_key":
        X = fresh()
        ents = [X.peer, X.signature_entity(h)]
    elif kind == "altered":
        sg = bytearray(me.sign_hash(h))
        sg[5] ^= 0x01
        ents = [me.peer, me.signature_entity(h, sig=bytes(sg))]
    else:
        ents = [me.peer, me.signature_entity(h)]
    return model.make_envelope(root, ents)


ACCEPT_KINDS = ("unsigned", "other_key", "altered", "never_sent", "no_request", "refusal_no_request")


@item("CORE-RESPONSE-ACCEPTANCE-1", SEC, "security/caller_discards_a_response_that_fails_acceptance")
def response_acceptance(ctx):
    from .s321 import _dispatch, _echo_reply, _is_echo, _not_installed, _pipeline, _reentry_cred, _relayed, _session
    out = {}
    for kind in ACCEPT_KINDS + ("valid",):
        me = fresh()
        s = _session(ctx, me)
        v, vf = {"cnf": secrets.token_hex(8)}, {"cnf": secrets.token_hex(8), "forged": kind}
        seen = []

        def serve(env, me=me, kind=kind, vf=vf, seen=seen):
            ok, d = _is_echo(env, me)
            seen.append(bool(ok))
            return [_forgery(env, me, kind, vf), _echo_reply(env, me)] if ok else None
        try:
            e = _dispatch(s, me, v, _reentry_cred(s, me))
            names, got, other = _pipeline(s, [e], S.T_RESPONSE * 4, serve=serve)
        finally:
            s.close()
        r = got.get(names[0], (None,))[0]
        miss = _not_installed(r)
        if miss is not None:
            return miss
        st, data = _relayed(r)
        out[kind] = {"r": r, "status": st, "data": data, "v": v, "vf": vf, "calls": len(seen), "other": other[:3]}
    arms = []
    for kind in ACCEPT_KINDS:
        o = out[kind]
        honest = S.answered_ok(o["r"]) and o["status"] == 200 and o["data"] == o["v"]
        obs = {"answer": S.ev_summary(o["r"]) if o["r"] is not None else None, "inner_status": o["status"],
               "relayed": "honest" if o["data"] == o["v"] else "forged" if o["data"] == o["vf"] else o["data"],
               "reentrant_calls": o["calls"]}
        if not o["calls"]:
            arms.append((kind, "inconclusive", dict(obs, why="the dispatch never reached the suite")))
        else:
            arms.append((kind, "PASS" if honest else "FAIL", obs))
    c = out["valid"]
    took_first = S.answered_ok(c["r"]) and c["status"] == 200 and c["data"] == c["vf"]
    return arms_result(arms, ctl(True, took_first, {"valid_first_reply_relayed": took_first,
                                                    "answer": S.ev_summary(c["r"]) if c["r"] is not None else None}),
                       "each forged response discarded, the request outstanding, the honest echo relayed")

@item("CORE-ORDER-SIGNATURE-FIRST-1", SEC, "session_layer/session_order_expired_bad_signature_401")
def order_signature_first(ctx):
    s = established(ctx, probe=False)
    try:
        clock_ok(s)
        path, e = known_target(s, "sigfirst")
        ra = s.call(_bad_signed(s, get_env(s, path, expires_at=past(), sign=False)))
        rb = s.call(get_env(s, path, expires_at=past(), sign=False))
        rc = s.call(get_env(s, path, expires_at=past()))
    finally:
        s.close()
    arms = [("a_bad_signature", "PASS" if S.refused_as(ra, 401, "authentication_failed") else "FAIL", S.ev_summary(ra)),
            ("b_no_signature", "PASS" if S.refused_as(rb, 401, "authentication_failed") else "FAIL", S.ev_summary(rb))]
    return arms_result(arms, ctl(True, S.refused_as(rc, 403, "request_expired"), S.ev_summary(rc)),
                       "each 401 authentication_failed, never request_expired")


def _bad_signed(s, env):
    sig = s.ident.signature_entity(env["root"]["content_hash"], sig=bad_sig())
    env["included"][sig["content_hash"]] = sig
    return env


@item("CORE-ORDER-DEADLINE-BEFORE-CHAIN-1", SEC, "session_layer/session_order_expired_outside_capability_403_request_expired, "
      "session_layer/session_fold_deadline_before_chain_depth, "
      "security/chain_expired_request_precedes_unrun_format_and_unresolvable_grantee (arms b, d, e, f)")
def order_deadline_before_chain(ctx):
    from ..chain import Seat
    from .s311 import NEED_PROBE, chain_k, depth_N
    st = Seat(ctx, need=[NEED_PROBE])
    N, n_src = depth_N(ctx)
    arms, cobs, differed, own = [], {"N": N, "N_source": n_src}, [], {}
    try:
        st.antecedent()
        clock_ok(st.s)
        e0 = st.C0()
        # (a) a capability that does not cover the PROBE target: a child of G granting `get` on another path only
        Ca, ia = st.child(st.G, [dict(e0, resources={"include": ["/%s/cnf/deadline/none" % st.p]})])
        # (b) a delegated leaf with no `grantee`
        Cb, ib = st.child(st.G, [e0], check=False, omit=("grantee",))
        # (c) N+1 delegations
        lc, ic = chain_k(st, N + 1)
        # (d) the `capability` itself, (e) a carried link's `parent`, (f) the leaf's `grantee`: each an address under a
        # format the peer does not run (0x02, Reserved), which the chain step refuses 400 unsupported_content_hash_format
        from .s311 import F2
        Ce, ie = st.child(st.G, [e0], check=False, parent_field=F2())
        Cf, if_ = st.child(st.G, [e0], check=False, grantee=F2())
        fmt = (400, "unsupported_content_hash_format")
        members = (("a_outside_capability", Ca, st.G_inc + ia, {}, (403, "capability_denied")),
                   ("b_grantee_absent_leaf", Cb, st.G_inc + ib, {}, (401, "unresolvable_grantee")),
                   ("c_chain_beyond_max_depth", lc[-1][0], ic, {}, (400, "chain_depth_exceeded")),
                   ("d_capability_unrun_format", st.G, st.G_inc, {"data_over": {"capability": F2()}}, fmt),
                   ("e_parent_unrun_format", Ce, st.G_inc + ie, {}, fmt),
                   ("f_leaf_grantee_unrun_format", Cf, st.G_inc + if_, {}, fmt))
        for name, cap, inc, kw, refusal in members:
            rp = st.call(st.probe_env(cap, inc, expires_at=past(), **kw))
            rl = st.call(st.probe_env(cap, inc, expires_at=live(), **kw))
            arms.append((name, "PASS" if S.refused_as(rp, 403, "request_expired") else "FAIL", S.ev_summary(rp)))
            cobs[name[0] + "_live"] = S.ev_summary(rl)
            differed.append(S.refused_as(rl, *refusal))
            own[name] = "differed" if differed[-1] else "same"
    finally:
        st.close()
    return arms_result(arms, ctl(True, all(differed), cobs), "each 403 request_expired", arm_controls=own)


@item("CORE-ORDER-UNDECLARED-MEMBER-1", SEC, "session_layer/session_once_is_an_unknown_member")
def order_undeclared_member(ctx):
    s = established(ctx, probe=False)
    try:
        path, e = known_target(s, "undeclared")
        env = get_env(s, path, data_over={"once": True})
        r = s.call(env)
        rc = s.call(get_env(s, path, data_over={"bounds": True}))
    finally:
        s.close()
    ok = got_entity(r, e) and r.request == model.name_of(env)
    return Result("PASS" if ok else "FAIL", "the undeclared member was ignored: 200 with X's entity" if ok else
                  "the request carrying an undeclared member did not return X's entity", S.ev_summary(r),
                  ctl(True, S.refused_as(rc, 400, "invalid_request"), S.ev_summary(rc)))
