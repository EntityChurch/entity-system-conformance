"""Check-set §3.19 (0.10, reading ENTITY-CORE-PROTOCOL.md 0.8.4.14) — before establishment: one frame answered, and what
is pipelined behind it.

Terms, as the section head names them: A (the honest establishing authenticate), A✗ (its proof signed by another
key), NC (a frame that decodes and is not canonical ECF), DEEP (66 array heads), OVER (one past the frame-size bound
B), G (the bytes-before-establishment bound), PIPE / SEP (two packagings), no byte.
"""

import secrets
import time

from .. import cbor, model, plain, session as S
from ..context import Ctx  # noqa: F401  (type reference only)
from . import Result, Skip, arms_result, ctl, established, item, observe_close, ready

SEC = "3.19"
NONMIN = cbor.RawCBOR(b"\x18\x05")            # the integer 5, not in its shortest form
DEFAULT_B = 16 * 1024 * 1024                    # §4.10(a)'s recommended default (CSF-117)
DEFAULT_G = 64 * 1024                           # §4.10(g)'s recommended default (CSF-117)
WINDOW = 6.0


def _bound(ctx, keys, default):
    pos = ctx.posture or {}
    for k in keys:
        v = pos.get(k)
        if isinstance(v, int) and not isinstance(v, bool):
            return v
    return default


def B_of(ctx):
    return _bound(ctx, ("max_payload", "max_envelope_size", "max_payload_bytes"), DEFAULT_B)


def G_of(ctx):
    return _bound(ctx, ("max_preauth_bytes", "bytes_before_establishment"), DEFAULT_G)


def other_ident():
    return model.Identity(secrets.token_bytes(32))


def A(s, ctx, **kw):
    return s.build_auth(ctx.ident, **kw)[0]


def A_bad(s, ctx):
    return s.build_auth(ctx.ident, proof_signer=other_ident())[0]


def nc_frame(pad=0):
    d = {"request_id": S.new_request_id(), "uri": "system/tree", "operation": "get",
         "params": S.empty_params(), "x": NONMIN}
    if pad:
        d["pad"] = b"\x00" * pad
    return cbor.encode(model.make_envelope(model.entity(S.EXECUTE, d)))


def deep_frame(heads=66):
    return b"\x81" * heads + b"\x00"


def over_frame(B):
    """OVER: the length prefix one past B, and none of the body (check set, §3.19's definitions)."""
    return (B + 1).to_bytes(4, "big"), b""


def over_whole(B):
    """OVER-WHOLE: the length prefix one past B, followed by that many bytes (check set, §3.19's definitions)."""
    return (B + 1).to_bytes(4, "big"), b"\x00" * (B + 1)


def data_msgs(s, stream):
    """The run's binding's DATA transport messages carrying `stream`: plain's as they are, ecs's protected, each
    consuming its nonce in order. A §3.19 drive is written below the frame layer, so it is built per binding."""
    if getattr(s, "channel", "plain") == "ecs":
        from .. import ecs
        return b"".join(s.ch.protect(ecs.DATA, stream[i:i + ecs.MAX_DATA])
                        for i in range(0, max(len(stream), 1), ecs.MAX_DATA))
    return plain.data_messages(stream)


def close_msg(s):
    if getattr(s, "channel", "plain") == "ecs":
        from .. import ecs
        return s.ch.protect(ecs.CLOSE)
    return plain.message(plain.CLOSE)


def send_pipe(s, frames, sep=False):
    """frames: list of CBOR byte strings (or (prefix, body) pairs for a raw frame). PIPE packs the stream into DATA
    messages back to back; SEP starts each frame in a new DATA message."""
    parts = [f[0] + f[1] if isinstance(f, tuple) else plain.frame(f) for f in frames]
    if sep:
        out = b"".join(data_msgs(s, p) for p in parts)
    else:
        out = data_msgs(s, b"".join(parts))
    s.ch.send_raw(out)


NO_BYTE_WAIT = 12.0      # past §4.10(f)'s recommended 10 s: how long a close with no byte is waited for in all


def no_byte(s, probe_env=None):
    """'Closed with no byte' (check-set §3.19 terms), read with the shared observation and then given time: a
    transport the peer ends with no byte later than the shared window, its probe unanswered, has still ended with
    no byte. Returns (state, observed): closed | bytes | probe-answered | open-unanswered (still open at the end)."""
    t0 = time.monotonic()
    state, o = observe_close(s, probe_env)
    if state == "open-unanswered":
        if o.get("closed_after_probe"):
            return "closed", dict(o, closed_late=True)
        st, extra = s.ch.conn.wait_eof(t0 + NO_BYTE_WAIT)
        o["waited_s"] = round(time.monotonic() - t0, 3)
        if extra:
            o["late_bytes"] = len(extra)
            return "bytes", o
        if st == "eof":
            return "closed", dict(o, closed_late=True)
    return state, o


def collect(s, window=WINDOW):
    """Every event until the transport ends or `window` passes: ('resp', summary, Response) | ('close',) | ('eof',)
    | ('timeout',)."""
    out = []
    deadline = time.monotonic() + window
    while True:
        rem = deadline - time.monotonic()
        if rem <= 0:
            out.append(("timeout",))
            return out
        ev = s.ch.next_event(time.monotonic() + rem)
        if ev[0] == "frame":
            env, viol, err = S.decode_frame(ev[1])
            r = S.Response(ev[1], env, viol, err, s.responder, None)
            out.append(("resp", r.summary(), r))
            continue
        if ev[0] == "close":
            out.append(("close",))
            continue
        out.append((ev[0],))
        if ev[0] in ("eof", "malformed"):
            return out


def resps(evs):
    return [e[2] for e in evs if e[0] == "resp"]


def shape(evs):
    return [e[1] if e[0] == "resp" else e[0] for e in evs]


def refused_then_close(evs, status, code):
    """Exactly one frame, the coded refusal, then the responder's CLOSE, and no frame after."""
    rs = resps(evs)
    kinds = [e[0] for e in evs]
    return (len(rs) == 1 and rs[0].signed and rs[0].status == status and rs[0].code == code and "close" in kinds
            and kinds.index("close") > kinds.index("resp"))


def accepted_then(evs, a_env, status, code):
    rs = resps(evs)
    return (len(rs) >= 2 and rs[0].status == 200 and rs[0].request == model.name_of(a_env)
            and rs[1].signed and rs[1].status == status and rs[1].code == code)


def fresh(ctx):
    return ready(ctx)


def run_arm(ctx, build, sep=False, window=WINDOW):
    s = fresh(ctx)
    try:
        a_env, frames = build(s)
        send_pipe(s, frames, sep=sep)
        evs = collect(s, window)
        return a_env, evs, s.ch.conn.reset
    finally:
        s.close()


@item("CORE-PREAUTH-PIPELINE-1", SEC, "session_layer/session_42a_p1a…p1e, session_42a_refused_authenticate_second_"
      "authenticate_unanswered (each by arm)")
def preauth_pipeline(ctx):
    B = B_of(ctx)
    arms = {}

    def mk(first, second):
        def build(s):
            a = first(s)
            return a, [cbor.encode(a), second]
        return build

    a, ev, _ = run_arm(ctx, mk(lambda s: A_bad(s, ctx), nc_frame()))
    arms["p1a"] = (refused_then_close(ev, 401, "authentication_failed"), shape(ev))
    a, ev, _ = run_arm(ctx, mk(lambda s: A(s, ctx), nc_frame()))
    arms["p1b"] = (accepted_then(ev, a, 400, "non_canonical_ecf"), shape(ev))
    p1b_ev = ev
    a, ev, _ = run_arm(ctx, mk(lambda s: A(s, ctx), over_frame(B)))
    arms["p1c"] = (accepted_then(ev, a, 413, "payload_too_large"), shape(ev))
    a, ev, _ = run_arm(ctx, mk(lambda s: A(s, ctx), deep_frame()))
    arms["p1d"] = (accepted_then(ev, a, 400, "invalid_request"), shape(ev))
    a, ev, _ = run_arm(ctx, mk(lambda s: A_bad(s, ctx), over_frame(B)))
    arms["p1e"] = (refused_then_close(ev, 401, "authentication_failed"), shape(ev))

    def second(s):
        bad = A(s, ctx, execute={"x": NONMIN})
        good = A(s, ctx)
        return bad, [cbor.encode(bad), cbor.encode(good)]
    a, ev, _ = run_arm(ctx, second)
    arms["second"] = (refused_then_close(ev, 400, "non_canonical_ecf"), shape(ev))
    out = [(k, "PASS" if ok else "FAIL", {"events": sh}) for k, (ok, sh) in arms.items()]
    # the whole-frame arms (OVER-WHOLE): joined to no check. The refusal is a best-effort coded frame (§4.10(a)), so
    # where the transport was reset while the suite still wrote the body, a frame the reset discarded cannot be told
    # from none: that case alone is inconclusive; a bare close or silence is FAIL (§4.11)
    for k, first, judge in (("p1c_whole", lambda s: A(s, ctx), lambda ev, a: accepted_then(ev, a, 413, "payload_too_large")),
                            ("p1e_whole", lambda s: A_bad(s, ctx),
                             lambda ev, a: refused_then_close(ev, 401, "authentication_failed"))):
        a, ev, reset = run_arm(ctx, mk(first, over_whole(B)))
        ok = judge(ev, a)
        out.append((k, "PASS" if ok else ("inconclusive" if reset else "FAIL"),
                    {"events": shape(ev), "reset": reset, "B": B}))
    return arms_result(out, ctl(True, len(resps(p1b_ev)) >= 2 and arms["p1a"][0],
                                {"p1b": shape(p1b_ev), "p1a": arms["p1a"][1]}),
                       "what is pipelined behind the authenticate is judged after it")


@item("CORE-PREAUTH-BOUND-G-1", SEC, "session_layer/session_42a_g…, session_42a_p4a…, session_42a_p4b… (each by arm)")
def preauth_bound_g(ctx):
    G = G_of(ctx)
    if getattr(ctx, "channel", "plain") == "ecs":
        return _bound_g_ecs(ctx, G)
    pad = G + 32 * 1024                          # the authenticate's own last byte past G
    big = 3 * G                                  # the frame behind it
    arms = []
    # g: the authenticate itself past G
    s = fresh(ctx)
    try:
        a = A(s, ctx, params={"pad": b"\x00" * pad})
        s.ch.send_raw(data_msgs(s, plain.frame(cbor.encode(a))))
        g_state, o = no_byte(s, None)
    finally:
        s.close()
    arms.append(("g", "PASS" if g_state == "closed" else "FAIL", dict(o, state=g_state, G=G)))
    p4a, p4b = [], []
    for sep in (False, True):
        def build(s):
            a_ = A(s, ctx)
            return a_, [cbor.encode(a_), nc_frame(big)]
        a, ev, _ = run_arm(ctx, build, sep=sep)
        p4a.append((accepted_then(ev, a, 400, "non_canonical_ecf"), shape(ev)))
        s = fresh(ctx)
        try:
            ab = A_bad(s, ctx)
            send_pipe(s, [cbor.encode(ab), nc_frame(big)], sep=sep)
            ev = collect(s, WINDOW)
            ok = refused_then_close(ev, 401, "authentication_failed")
            s.ch.send_raw(data_msgs(s, b"\x00" * (2 * G)) + close_msg(s))
            state, extra = s.ch.conn.wait_eof(time.monotonic() + WINDOW)
            ended = state == "eof" and not s.ch.conn.reset
            p4b.append((ok and ended, shape(ev) + [{"after_initiator_close": state, "reset": s.ch.conn.reset}]))
        finally:
            s.close()
    arms.append(("p4a", "PASS" if all(x[0] for x in p4a) else "FAIL", {"pipe": p4a[0][1], "sep": p4a[1][1]}))
    arms.append(("p4b", "PASS" if all(x[0] for x in p4b) else "FAIL", {"pipe": p4b[0][1], "sep": p4b[1][1]}))
    arms.append(("p4c", "SKIP", {"skip": "an ecs arm: over plain a transport message carries nothing after its body "
                                         "(the item's note); run under -channel ecs"}))
    return arms_result(arms, ctl(True, g_state == "closed" and any(x[0] for x in p4a),
                                 {"g": arms[0][2].get("state"), "p4a": [x[0] for x in p4a]}),
                       "the bytes-before-establishment bound counts through the authenticate and no further")


def _auth_stream(s, ctx, size):
    """The frame stream (4-byte length ‖ CBOR) of A, padded in its params to exactly `size` bytes. A's name is recorded
    as sent, as Session.send does, so that its answer is read as naming it: the stream goes out as raw bytes."""
    pad = 0
    for _ in range(8):
        a = A(s, ctx, params={"pad": b"\x00" * pad})
        n = 4 + len(cbor.encode(a))
        if n == size:
            s.sent[a["root"]["data"].get("request_id")] = model.name_of(a)
            return plain.frame(cbor.encode(a))
        pad += size - n
    raise Skip("setup: could not size the authenticate's frame to %d bytes" % size)


def _bound_g_ecs(ctx, G):
    """p4c over ecs: the session's input is flight 1 (the floor offer and M1), then the authenticate's frame in ONE
    protected DATA message. Its last byte sits within G and the tag that protects it past G, so the count that runs
    "through ... the protection that follows it in the unit its binding reads whole" is past G -> no byte. Control:
    the same with the message's end within G -> 200. Arms g, p4a, p4b are driven over plain."""
    from .. import ecs
    flight1 = len(ecs.offer_bytes([ecs.SUITE])) + 2 + ecs.M1_LEN
    over = 1 + 16                                   # the type byte before the body, the tag after it
    arms = [(x, "SKIP", {"skip": "driven over plain (this suite builds its transport messages for that binding)"})
            for x in ("g", "p4a", "p4b")]

    def drive(body_end):
        s = fresh(ctx)
        try:
            stream = _auth_stream(s, ctx, body_end - flight1 - 2 - 1)
            s.ch.conn.send(s.ch.protect(ecs.DATA, stream))
            return no_byte(s, None) if body_end + 16 > G else (s.next(S.T_RESPONSE), None)
        finally:
            s.close()
    last = G - 2                                   # the authenticate's last byte at G - 2 (65,534 at the default)
    state, o = drive(last)
    arms.append(("p4c", "PASS" if state == "closed" else "FAIL",
                 dict(o, last_byte_at=last, message_end_at=last + 16, G=G, flight1=flight1)))
    ok_end = G - 64                                # the message's end within G (65,472 at the default)
    r, _ = drive(ok_end - 16)
    ok = r[0] == "response" and S.established(r[1])
    return arms_result(arms, ctl(True, ok, {"message_end_at": ok_end, "answer": S.ev_summary(r[1]) if r[0] == "response"
                                            else r[0]}),
                       "the bytes-before-establishment bound counts through the protection that follows the authenticate")


def _no_byte(ctx, frame_bytes):
    s = fresh(ctx)
    try:
        s.ch.send_raw(data_msgs(s, plain.frame(frame_bytes)))
        state, o = no_byte(s, s.build_auth(ctx.ident)[0])
    finally:
        s.close()
    return state, o


def _on_session(ctx, frame_bytes):
    s = established(ctx, probe=False)
    try:
        s.ch.send_frame(frame_bytes)
        ev = s.next(S.T_RESPONSE)
        return ev[1].summary() if ev[0] == "response" else ev
    finally:
        s.close()


def renew_bytes(s, **over):
    env = s.renew(data_over=over)
    return cbor.encode(env)


@item("CORE-PREAUTH-RENEW-1", SEC, "session_layer/session_42a_p3a…, session_42a_p3b… (each by arm)")
def preauth_renew(ctx):
    s0 = S.Session(ctx)
    try:
        p3a = renew_bytes(s0, expires_at="soon")
        p3b = renew_bytes(s0, x=NONMIN)
    finally:
        s0.close()
    arms, ctrl = [], {}
    for k, fb, want in (("p3a", p3a, (400, "invalid_request")), ("p3b", p3b, (400, "non_canonical_ecf"))):
        state, o = _no_byte(ctx, fb)
        arms.append((k, "PASS" if state == "closed" else "FAIL", dict(o, state=state)))
        c = _on_session(ctx, fb)
        ctrl[k + "_on_session"] = c
        ctrl[k + "_ok"] = isinstance(c, dict) and [c.get("status"), c.get("code")] == list(want)
    return arms_result(arms, ctl(True, ctrl["p3a_ok"] and ctrl["p3b_ok"], ctrl),
                       "before establishment a renew ends the session with no byte, whatever else is wrong with it")


@item("CORE-PREAUTH-CLOSE-1", SEC, "session_layer/session_42a_p7a_preauth_close_no_byte")
def preauth_close(ctx):
    s = fresh(ctx)
    try:
        s.ch.send_raw(close_msg(s))
        state, extra = s.ch.conn.wait_eof(time.monotonic() + NO_BYTE_WAIT)
        o = {"state": state, "bytes": len(extra), "peer_sent": [m for m in (extra[2:3].hex(),) if extra]}
    finally:
        s.close()
    ok = state == "eof" and not extra
    return Result("PASS" if ok else "FAIL", "a CLOSE before the authenticate: the transport ended with no byte" if ok
                  else "a CLOSE before the authenticate was answered, or the transport did not end", o,
                  ctl(False, None, None, why="the established-session counterpart is CORE-CLOSE-DRAIN-1"))


def wrapped(env):
    raw = cbor.encode(env)
    # the envelope is {"root": …, "included": …}; append one member, "x": 1, keeping canonical key order (x > root …)
    m = cbor.decode(raw)
    return cbor.encode(dict(m, x=1))


@item("CORE-PREAUTH-WRAPPER-1", SEC, "session_layer/session_preauth_wrapper_defect_authenticate_400_other_no_byte "
      "(arms authenticate, renew)")
def preauth_wrapper(ctx):
    s = fresh(ctx)
    try:
        s.ch.send_raw(data_msgs(s, plain.frame(wrapped(A(s, ctx)))))
        ev = collect(s, WINDOW)
    finally:
        s.close()
    rs = resps(ev)
    a_ok = len(rs) >= 1 and rs[0].signed and rs[0].status == 400 and rs[0].code == "invalid_request" and rs[0].request is None
    s0 = S.Session(ctx)
    try:
        rb = wrapped(s0.renew())
    finally:
        s0.close()
    state, o = _no_byte(ctx, rb)
    arms = [("authenticate", "PASS" if a_ok else "FAIL", {"events": shape(ev)}),
            ("renew", "PASS" if state == "closed" else "FAIL", dict(o, state=state))]
    return arms_result(arms, ctl(True, len(rs) >= 1 and state == "closed",
                                 {"authenticate": shape(ev)[:2], "renew": state}),
                       "a wrapper defect: the authenticate refused 400 invalid_request, any other frame no byte")


def nested(depth):
    v = 0
    for _ in range(depth):
        v = [v]
    return v


def D_of(ctx):
    """(D, source): the peer's declared nesting-depth bound from the posture, or (None, …) where it declares none:
    §4.10(d)'s 64 is a recommended default, not a bound a peer must have."""
    pos = ctx.posture or {}
    for k in ("max_nesting_depth", "max_depth", "nesting_depth"):
        v = pos.get(k)
        if isinstance(v, int) and not isinstance(v, bool) and v > 6:
            return v, "posture"
    return None, "the posture declares none"


# The frame's own heads above the member: the envelope's map (depth 1), the root entity, its data, params, params'
# data; the member's first array is at depth 6. nested(k) puts its innermost array head at depth 5 + k.
ABOVE = 5


def _at_depth(s, ctx, depth):
    """A whose params carry a member of nested arrays whose innermost head is at `depth` of the frame."""
    return A(s, ctx, params={"deep": nested(depth - ABOVE)})


@item("CORE-PREAUTH-DEPTH-1", SEC, "session_layer/session_preauth_size_or_depth_no_byte (arm depth)")
def preauth_depth(ctx):
    D, src = D_of(ctx)
    search = None
    if D is None:
        # no declared bound (CSF-117): find the peer's own edge. §4.10(d) asks a finite bound and no value for it
        D, src, search = _depth_edge(ctx)
        if D is None:
            return Result("inconclusive", "no nesting-depth bound found: " + src, {"search": search},
                          ctl(False, False, {}, "the edge was not found"))
    s = fresh(ctx)
    try:
        fb = cbor.encode(_at_depth(s, ctx, D + 1))
        s.ch.send_raw(data_msgs(s, plain.frame(fb)))
        state, o = no_byte(s, None)
    finally:
        s.close()
    # the control: the same member with its innermost head AT the bound, which the bound admits (§4.10(d): "A frame
    # exceeding the bound is refused")
    c = _depth_probe(ctx, D)
    arms = [("depth", "PASS" if state == "closed" else "FAIL", dict(o, state=state, D=D, D_source=src,
                                                                       innermost_head_at=D + 1))]
    return arms_result(arms, ctl(True, c[0] == "admitted", {"at_D": c[1], "D": D, "D_source": src, "search": search}),
                       "before establishment a frame past the depth bound ends the session with no byte")


DEPTH_CAP = 512                                  # the deepest frame the search sends (the encoder recurses per level)


def _depth_probe(ctx, depth):
    """('admitted' | 'refused' | 'answered', summary): A at `depth` on a fresh connection. `refused` is no frame back
    (the transport ended or nothing came); `answered` is a frame that is not an established session."""
    s = fresh(ctx)
    try:
        r = s.authenticate(ctx.ident, _at_depth(s, ctx, depth))
        if isinstance(r, S.Response):
            return ("admitted" if S.established(r) else "answered"), r.summary()
        return "refused", r
    finally:
        s.close()


def _depth_edge(ctx):
    """(D, source, search): the deepest depth the peer admits, found by doubling to the first it does not admit and
    then bisecting, each probe on a fresh connection. D None where the search found no edge."""
    lo = ABOVE + 1
    search = {lo: _depth_probe(ctx, lo)}
    if search[lo][0] != "admitted":
        return None, "the shallowest member (depth %d) was not admitted" % lo, search
    hi = 2 * lo
    while True:
        search[hi] = _depth_probe(ctx, hi)
        if search[hi][0] != "admitted":
            break
        lo = hi
        if hi >= DEPTH_CAP:
            return None, "every depth up to %d was admitted" % DEPTH_CAP, {str(d): v[0] for d, v in search.items()}
        hi = min(2 * hi, DEPTH_CAP)
    while hi - lo > 1:
        mid = (lo + hi) // 2
        search[mid] = _depth_probe(ctx, mid)
        lo, hi = (mid, hi) if search[mid][0] == "admitted" else (lo, mid)
    return lo, "the peer's own edge: %d admitted, %d not (the posture declares none; CSF-117)" % (lo, hi), \
        {str(d): v[0] for d, v in sorted(search.items())}
