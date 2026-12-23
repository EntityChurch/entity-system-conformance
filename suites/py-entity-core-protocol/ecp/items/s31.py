"""Check-set §3.1 (0.10, reading ENTITY-CORE-PROTOCOL.md 0.8.4.14, ENTITY-CHANNEL-PLAIN.md 1.7, ENTITY-CHANNEL-ECS.md 1.3)
— the channel, transport messages, and the `plain` binding. The `ecs`-only items are in s31e.py.

An item whose binding is `any` builds its transport messages over the binding the run dials: over `plain`,
`len16 ‖ type ‖ body`; over `ecs`, the same message sealed under the channel's next nonce (`_M`, `_D`), so only the
message's content is what the item varies. An item whose binding is `plain` is `not-applicable` in a run that dials
another binding (§4.0a: `plain` is optional), except the offline CORE-PLAIN-KAT-1."""

import copy
import time

from .. import cbor, ecs, model, plain, session as S
from . import (Result, Skip, arms_result, ctl, established, item, observe_close, read_all, ready, score_close,
               describe)

SEC = "3.1"
NOT_SENT_FORM = []  # filled by the transport-form observation


def _is_ecs(ch):
    return isinstance(ch, ecs.Channel)


def _M(ch, t, body=b""):
    """One transport message of type t over the channel's binding. Over ecs it is sealed now, consuming the next
    send nonce, so messages are built in the order they are written."""
    return ch.protect(t, body) if _is_ecs(ch) else plain.message(t, body)


def _D(ch, stream):
    """The DATA messages carrying a frame stream, each body at most the binding's largest DATA body."""
    if not _is_ecs(ch):
        return plain.data_messages(stream)
    return b"".join(ch.protect(plain.DATA, stream[i:i + ecs.MAX_DATA])
                    for i in range(0, max(len(stream), 1), ecs.MAX_DATA))


def _FD(s, env):
    """The DATA messages carrying one envelope's frame."""
    return _D(s.ch, plain.frame(S.encode_env(env)))


def _off_plain(ctx):
    """CORE-PLAIN-* (binding `plain`): `not-applicable` when the run dials another binding (check-set §3.1, the
    `plain` items' head: §4.0a, *"Optional, and never chosen except by name"*)."""
    ch = getattr(ctx, "channel", "plain")
    if ch == "plain":
        return None
    why = ("the run dials %r: this item's binding is plain, which the peer is not run offering here "
           "(§4.0a: optional, never chosen except by name)" % ch)
    return Result("not-applicable", why, {"channel": ch}, ctl(False, None, None, why))


def _ecs_ctx(ctx):
    """The run context, dialing `ecs` at the run's address: the control of an item whose arm runs over `plain`."""
    c = copy.copy(ctx)
    c.channel = "ecs"
    return c


def _unjudged(ctx, r_i=None):
    """A channel and the responder's first frame, read and NOT judged: the item judges the property it is about
    (a setup that judged it would turn a peer that breaks it into a SKIP)."""
    s = S.Session(ctx, r_i=r_i)
    try:
        if not s.open():
            raise Skip("setup: the opening was not answered: %r" % (getattr(s.ch, "flight2", None)
                                                                    or getattr(s.ch, "opening_reply", None),))
    except OSError as e:
        s.close()
        raise Skip("setup: connect failed: %s" % e)
    except Skip:
        s.close()
        raise
    ev = s.read_first()
    if ev[0] != "frame" or not isinstance(s.first, dict):
        s.close()
        raise Skip("setup: no decodable first frame: %r" % (ev[0],))
    return s


# ---------------------------------------------------------------- the channel

@item("CORE-CHANNEL-ECS-PUBLISHED-1", SEC, "none")
def channel_ecs_published(ctx):
    s = established(ctx)
    try:
        r = s.call(s.authored("system/tree", "get", {"targets": ["system/transport/"]}))
        if not S.answered_ok(r):
            raise Skip("setup: the read of system/transport/ was not answered 200: %r" % (S.ev_summary(r),))
        entries = r.result.get("data", {}).get("entries", {})
        obs = {"listing": sorted(entries.keys()) if isinstance(entries, dict) else repr(entries)}
        transports = {}
        for name in (entries or {}):
            rr = s.call(s.authored("system/tree", "get", {"targets": ["system/transport/" + name]}))
            transports[name] = rr.result.get("data") if S.answered_ok(rr) else S.ev_summary(rr)
        addressed = {k: v for k, v in transports.items() if isinstance(v, dict) and v.get("addresses")}
        obs["addressed"] = {k: v.get("channel", "<absent>") for k, v in addressed.items()}
        c = ctl(False, None, None, "none constructible: an authoring invariant (GUIDE-CONFORMANCE §2.4a, 2026-09-03)")
        if not addressed:
            return Result("inconclusive", "the peer publishes no system/transport/* entity with an address; "
                          "populating it is SHOULD (CSF-8)", obs, c)
        if any(v.get("channel", "ecs") == "ecs" for v in addressed.values()):
            return Result("PASS", "an addressed transport names ecs (or omits channel)", obs, c)
        return Result("FAIL", "every addressed transport names a channel other than ecs", obs, c)
    finally:
        s.close()


@item("CORE-CHANNEL-FOREIGN-OPENING-1", SEC, "session_layer/session_malformed_flight_closed_no_byte, "
      "session_layer/plain_http_request_line_closed_no_byte (arm b), session_layer/plain_open_unknown_version_closed_no_byte (arm e)")
def channel_foreign_opening(ctx):
    arms = []
    probe_line = b"GET / HTTP/1.1\r\nHost: peer\r\n\r\n"
    bare = cbor.encode({"root": model.entity(S.EXECUTE, {"request_id": "x", "uri": "system/tree",
                                                          "operation": "get", "params": S.empty_params()})})
    bare_frame = plain.frame(bare)
    for name, payload in (("a", b"G"), ("b", probe_line), ("c", bare_frame[:1]), ("d", bare_frame),
                          ("e", b"ECP\x02" + S.random_bytes(32))):
        conn = plain.Conn(ctx.addr)
        try:
            conn.send(payload)
            state, extra = conn.wait_eof(time.monotonic() + S.W_CLOSE)
            obs = {"state": state, "bytes": len(extra), "reset": conn.reset}
            if extra:
                out = "FAIL"
            elif state == "eof":
                out = "PASS"
            else:
                # the head's rule: still open at W and nothing received is `inconclusive`. The text pins no deadline
                # for "without waiting for a whole opening", so W cannot turn an open transport into a FAIL
                out = "inconclusive"
                obs["note"] = ("still open at W with no second byte sent; the text pins no deadline, so whether the "
                               "peer is waiting for a whole opening is not observable at W" if name in ("a", "c")
                               else "still open at W, nothing received")
            arms.append((name, out, obs))
        finally:
            conn.close()
    # control: "E" alone is not closed within the same window; then a valid opening of the binding the run dials
    # (the listener serves it) is answered
    if getattr(ctx, "channel", "plain") == "ecs":
        from .. import ecs
        f1 = ecs.offer_bytes([ecs.SUITE]) + ecs.M1_LEN.to_bytes(2, "big") + ecs.Initiator(b"").m1()
        rest, want = f1[1:], 1
    else:
        rest, want = b"CP\x01" + S.random_bytes(32), 33
    conn = plain.Conn(ctx.addr)
    try:
        conn.send(b"E")
        state, extra = conn.wait_eof(time.monotonic() + S.W_CLOSE)
        cobs = {"after_E": state, "bytes": len(extra), "binding": getattr(ctx, "channel", "plain")}
        answered = False
        if state == "timeout" and not extra:
            conn.send(rest)
            b = conn.read_exact(want, time.monotonic() + S.T_FIRST)
            answered = b is not None and b[0] == 0
            cobs["opening_answered"] = b[:1].hex() if b else None
        c = ctl(True, state == "timeout" and answered, cobs)
    finally:
        conn.close()
    return arms_result(arms, c, "every foreign opening closed with no byte")


@item("CORE-CHANNEL-PREAUTH-FRAME-1", SEC, "session_layer/session_frame_before_authenticate_ends_session")
def channel_preauth_frame(ctx):
    # a token from an earlier session of this identity, so arm (a) is the probe "as it would be sent". Under 0.8.4.14
    # §4.2 ("A mint revokes nothing") the control's authenticate leaves that token as it was; the control still scores
    # only that (a) is answered (signed, naming it), whatever its status, which is what differs from the arm.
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

    arms = []
    controls = {}
    all_differed = True
    for arm in ("a_authored", "b_renew", "c_ping", "d_operation_int"):
        s = ready(ctx)
        try:
            s.send(frame_for(s, arm))
            evs = read_all(s, S.W_CLOSE)
            frames = [e for e in evs if e[0] in ("response", "undecodable")]
            closes = [e for e in evs if e[0] == "close"]
            ended = evs[-1][0] == "eof"
            obs = {"events": describe(evs), "close_message_seen": bool(closes)}
            if frames:
                out = "FAIL"
            elif closes:
                out = "FAIL"   # 0.7: "a CLOSE → FAIL" (no byte means neither a frame nor a CLOSE, §4.0)
                obs["note"] = "the peer sent a CLOSE transport message: not 'no byte'"
            elif ended:
                out = "PASS"
            else:
                out = "inconclusive"
                obs["note"] = "no frame, and the session had not ended at W"
            arms.append((arm, out, obs))
        finally:
            s.close()
        # control: authenticate first, the same frame pipelined behind it
        s = ready(ctx)
        try:
            env_a, _ = s.build_auth(ctx.ident)
            na = s.send(env_a)
            nf = s.send(frame_for(s, arm))
            r1 = s.next(S.T_RESPONSE, na)
            r2 = s.next(S.T_RESPONSE, nf)
            a_ok = r1[0] == "response" and S.established(r1[1])
            f = r2[1] if r2[0] == "response" else None
            exp = {"a_authored": f is not None and f.signed and f.names_sent,
                   "b_renew": f is not None and f.status == 200 and f.result.get("type") == "system/capability/grant",
                   # 0.7: "501 unsupported_operation, or any response from a peer that implements ping (the core
                   # gives ping no params type, so a refusal of its params is still an answer)"
                   "c_ping": f is not None and f.signed and f.names_sent,
                   "d_operation_int": f is not None and f.status == 400 and f.code == "invalid_request"}[arm]
            controls[arm] = {"authenticate": S.ev_summary(r1[1]) if r1[0] == "response" else r1[0],
                             "frame": f.summary() if f else S.ev_summary(r2), "as_expected": a_ok and exp}
            all_differed = all_differed and a_ok and exp
        finally:
            s.close()
    return arms_result(arms, ctl(True, all_differed, controls),
                       "no frame before establishment; each arm ended the session")


# ---------------------------------------------------------------- transport messages

def _drive_after(ctx, build):
    """An established session; the transport messages build(ch) returns, then the probe; observe 'closed with no
    byte'. build runs on the session's own channel, so over ecs its messages are sealed under the next nonces."""
    s = established(ctx)
    try:
        raw = build(s.ch)
        p = s.probe()
        s.ch.send_raw(raw + _FD(s, p))
        state, obs = observe_close(s, s.probe())
        obs["state"] = state
        return score_close(state), obs
    finally:
        s.close()


def _continued(ctx, build):
    """The control's side of _drive_after: the same position, build(ch), then the probe; whether the probe was
    answered (the session continued). Read through the channel, so over ecs the answer is opened, not guessed."""
    s = established(ctx)
    try:
        raw = build(s.ch)
        p = s.probe()
        n = model.name_of(p)
        s.ch.send_raw(raw + _FD(s, p))
        evs = read_all(s, S.W_CLOSE)
        answered = any(e[0] == "response" and e[1].request == n for e in evs)
        return answered, {"events": describe(evs)}
    finally:
        s.close()


@item("CORE-TRANSPORT-MALFORMED-1", SEC, "session_layer/session_unknown_transport_type_ends_session, "
      "session_layer/session_former_rekey_type_ends_session, session_layer/session_close_with_body_ends_session")
def transport_malformed(ctx):
    arms = []
    for t in (0x00, 0x03, 0x04, 0x7F, 0xFF):
        for body in (b"", b"\x00"):
            name = "type_%02x_body_%d" % (t, len(body))
            out, obs = _drive_after(ctx, lambda ch, t=t, body=body: _M(ch, t, body))
            arms.append((name, out, obs))
    for body in (b"\x00", bytes(16)):
        name = "close_body_%d" % len(body)
        out, obs = _drive_after(ctx, lambda ch, body=body: _M(ch, plain.CLOSE, body))
        arms.append((name, out, obs))
    # controls: an empty DATA, then the probe -> answered; an empty CLOSE -> the peer's own CLOSE
    s = established(ctx)
    try:
        p = s.probe()
        name = model.name_of(p)
        s.ch.send_raw(_M(s.ch, plain.DATA) + _FD(s, p))
        r = s.next(S.T_RESPONSE, name)
        c1 = r[0] == "response" and S.answered_ok(r[1])
        c1o = S.ev_summary(r[1]) if r[0] == "response" else r[0]
    finally:
        s.close()
    s = established(ctx)
    try:
        s.ch.send_raw(_M(s.ch, plain.CLOSE))
        evs = read_all(s, S.W_CLOSE)
        c2 = any(e[0] == "close" for e in evs)
        c2o = describe(evs)
    finally:
        s.close()
    return arms_result(arms, ctl(True, c1 and c2, {"empty_data_then_probe": c1o, "empty_close": c2o}),
                       "every malformed message closed the session with no byte")


@item("CORE-TRANSPORT-EMPTY-DATA-1", SEC, "none")
def transport_empty_data(ctx):
    arms = []
    s = established(ctx)
    try:
        p = s.probe()
        n = model.name_of(p)
        s.ch.send_raw(_M(s.ch, plain.DATA) + _FD(s, p))
        r = s.next(S.T_RESPONSE, n)
        ok = r[0] == "response" and S.answered_ok(r[1])
        arms.append(("a_empty_then_probe", "PASS" if ok else "FAIL", S.ev_summary(r[1]) if r[0] == "response" else r[0]))
        p = s.probe()
        n = model.name_of(p)
        fb = plain.frame(S.encode_env(p))
        h = len(fb) // 2
        m1 = _M(s.ch, plain.DATA, fb[:h])
        m2 = _M(s.ch, plain.DATA)
        m3 = _M(s.ch, plain.DATA, fb[h:])
        s.ch.send_raw(m1 + m2 + m3)
        r = s.next(S.T_RESPONSE, n)
        ok = r[0] == "response" and S.answered_ok(r[1])
        arms.append(("b_empty_mid_frame", "PASS" if ok else "FAIL", S.ev_summary(r[1]) if r[0] == "response" else r[0]))
    finally:
        s.close()
    # the control differs from the arms when the session did not continue (the probe after a type-0x00 message is
    # not answered); whether it ended with no byte is CORE-TRANSPORT-MALFORMED-1's to score
    answered, obs = _continued(ctx, lambda ch: _M(ch, 0x00))
    return arms_result(arms, ctl(True, not answered, dict(obs, probe_answered=answered)),
                       "an empty DATA is well-formed")


@item("CORE-TRANSPORT-FRAME-SPLIT-1", SEC, "none")
def transport_frame_split(ctx):
    def run(splitter):
        s = established(ctx)
        try:
            p1, p2 = s.probe(), s.probe()
            n1, n2 = model.name_of(p1), model.name_of(p2)
            f1, f2 = plain.frame(S.encode_env(p1)), plain.frame(S.encode_env(p2))
            s.ch.send_raw(splitter(s.ch, f1, f2))   # built left to right: over ecs, sealed in write order
            got = {}
            for _ in range(2):
                ev = s.next(S.T_RESPONSE)
                if ev[0] != "response":
                    break
                got[ev[1].request] = ev[1]
            ok = all(n in got and got[n].signed and got[n].status == 200 for n in (n1, n2))
            return ok, {"answered_by_name": [n.hex() in [k.hex() for k in got if isinstance(k, bytes)] for n in (n1, n2)],
                        "statuses": [got[n].status if n in got else None for n in (n1, n2)]}
        finally:
            s.close()

    M = _M
    D = plain.DATA
    splitters = {
        "a_inside_length_prefix": lambda ch, f1, f2: M(ch, D, f1[:2]) + M(ch, D, f1[2:]) + M(ch, D, f2),
        "b_mid_cbor": lambda ch, f1, f2: (M(ch, D, f1[:4 + (len(f1) - 4) // 2]) + M(ch, D, f1[4 + (len(f1) - 4) // 2:])
                                          + M(ch, D, f2)),
        "c_bytewise_first_8": lambda ch, f1, f2: (b"".join(M(ch, D, f1[i:i + 1]) for i in range(8)) + M(ch, D, f1[8:])
                                                  + M(ch, D, f2)),
        "d_two_frames_one_message": lambda ch, f1, f2: M(ch, D, f1 + f2),
        "e_tail_and_head": lambda ch, f1, f2: (M(ch, D, f1[:len(f1) // 2]) + M(ch, D, f1[len(f1) // 2:] + f2[:len(f2) // 2])
                                               + M(ch, D, f2[len(f2) // 2:])),
    }
    arms = []
    for name, fn in splitters.items():
        ok, obs = run(fn)
        arms.append((name, "PASS" if ok else "FAIL", obs))
    okb, obsb = run(lambda ch, f1, f2: M(ch, D, f1) + M(ch, D, f2))
    if not okb:
        return Result("SKIP", "setup: the baseline (each frame in one DATA) was not answered", {"baseline": obsb})
    # the control is the baseline; it "differs" from a one-frame-per-message reader only where an arm would
    c = ctl(True, True, {"baseline": obsb, "note": "the item's control is a baseline that MUST come out the same "
                         "(FINDINGS F-31-2); an arm failing alone is attributable to the split"})
    c["outcome"] = "baseline-held"
    return arms_result(arms, c,
                       "every split answered, each response naming its own envelope")


@item("CORE-TRANSPORT-SENT-FORM-1", SEC, "none")
def transport_sent_form(ctx):
    # offline gate on the suite's own parser: CORE-TRANSPORT-MALFORMED-1's inputs MUST each be flagged
    flagged = []
    for t in (0x00, 0x03, 0x04, 0x7F, 0xFF):
        flagged.append(_parser_flags(plain.message(t)))
    flagged.append(_parser_flags(plain.message(plain.CLOSE, b"\x00")))
    flagged.append(_parser_flags(b"\x00\x00"))
    flagged.append(_parser_flags(plain.message(plain.CLOSE) + plain.message(plain.DATA)))
    if any(_is_ecs(ch) for ch in ctx.channels):
        # the ecs parser, fed the same inputs sealed, plus a T below 17 bytes and one that fails its tag
        E = lambda *m: _parser_flags(_ecs_sealed(*m), "ecs")
        for t in (0x00, 0x03, 0x04, 0x7F, 0xFF):
            flagged.append(E((t, b"")))
        flagged.append(E((plain.CLOSE, b"\x00")))
        flagged.append(E((16).to_bytes(2, "big") + bytes(16)))
        flagged.append(E((plain.CLOSE, b""), (plain.DATA, b"")))
        bad = bytearray(_ecs_sealed((plain.DATA, b"x")))
        bad[-1] ^= 1
        flagged.append(_parser_flags(bytes(bad), "ecs"))
    c = ctl(False, None, None, "none constructible: an authoring invariant; the suite's parser was fed "
            "CORE-TRANSPORT-MALFORMED-1's inputs offline and flagged %d of %d" % (sum(flagged), len(flagged)))
    if not all(flagged):
        return Result("inconclusive", "the suite's own transport parser failed its offline gate", {}, c)
    viol = []
    msgs = 0
    for ch in ctx.channels:
        msgs += ch.messages_seen
        viol += ch.malformed
    obs = {"channels_observed": len(ctx.channels), "messages_observed": msgs, "violations": viol[:20]}
    if viol:
        return Result("FAIL", "the peer sent a malformed transport message", obs, c)
    return Result("PASS", "every transport message the peer sent was well-formed", obs, c)


class _FakeConn:
    def __init__(self, data):
        self.buf = bytearray(data)
        self.eof = False
        self.reset = False

    def read_exact(self, n, deadline):
        if len(self.buf) < n:
            self.eof = True
            return None
        out = bytes(self.buf[:n])
        del self.buf[:n]
        return out

    def peek(self, n, deadline):
        if len(self.buf) < n:
            self.eof = True
            return None
        return bytes(self.buf[:n])


_GATE_KEY = bytes(range(32))


def _ecs_sealed(*msgs):
    """CORE-TRANSPORT-MALFORMED-1's inputs as an ecs sender would write them: each (type, body) sealed under a fixed
    test key at nonces 0, 1, …; a raw bytes item is written as it is (a T the suite builds wrong on purpose)."""
    c = ecs.Cipher(_GATE_KEY)
    out = b""
    for m in msgs:
        if isinstance(m, bytes):
            out += m
        else:
            ct = c.seal(bytes([m[0]]) + m[1])
            out += len(ct).to_bytes(2, "big") + ct
    return out


def _parser_flags(raw, binding="plain"):
    if binding == "ecs":
        ch = ecs.Channel.__new__(ecs.Channel)
        ch.recv_c = ecs.Cipher(_GATE_KEY)
        ch.protection_failed = False
    else:
        ch = plain.Channel.__new__(plain.Channel)
    ch.conn = _FakeConn(raw)
    ch.fstream = bytearray()
    ch.peer_closed = False
    ch.malformed = []
    ch.messages_seen = 0
    ch.after_close_bytes = 0
    for _ in range(4):
        ev = ch._pump(time.monotonic() + 0.1)
        if ev in ("eof", "timeout", "malformed"):
            break
    return bool(ch.malformed)


# ---------------------------------------------------------------- close

@item("CORE-CLOSE-DRAIN-1", SEC, "session_layer/session_close_answers_admitted_then_closes")
def close_drain(ctx):
    arms = []
    for n in (1, 3):
        s = established(ctx)
        try:
            ps = [s.probe() for _ in range(n)]
            names = [model.name_of(p) for p in ps]
            raw = b"".join(_FD(s, p) for p in ps)
            raw += _M(s.ch, plain.CLOSE)
            s.ch.send_raw(raw)
            evs = read_all(s, S.W_CLOSE + 2)
            resp = [e[1] for e in evs if e[0] == "response"]
            answered = [any(r.request == nm and r.signed for r in resp) for nm in names]
            idx_close = next((i for i, e in enumerate(evs) if e[0] == "close"), None)
            after = [e for e in evs[idx_close + 1:] if e[0] in ("response", "undecodable")] if idx_close is not None else []
            close_after_answers = idx_close is not None and all(
                i < idx_close for i, e in enumerate(evs) if e[0] == "response")
            ok = all(answered) and idx_close is not None and close_after_answers and not after \
                and not s.ch.malformed
            arms.append(("n_%d" % n, "PASS" if ok else "FAIL",
                         {"answered": answered, "peer_close": idx_close is not None, "events": describe(evs)}))
        finally:
            s.close()
    # control 1: no trailing CLOSE -> answered, no CLOSE, a further probe answered
    s = established(ctx)
    try:
        ps = [s.probe() for _ in range(3)]
        s.ch.send_raw(b"".join(_FD(s, p) for p in ps))
        evs = read_all(s, 2.0)
        r = s.call(s.probe())
        c1 = (sum(1 for e in evs if e[0] == "response") == 3 and not any(e[0] == "close" for e in evs)
              and S.answered_ok(r))
        c1o = {"events": describe(evs), "further_probe": S.ev_summary(r)}
    finally:
        s.close()
    # control 2: CLOSE alone -> the peer's CLOSE with no response before it
    s = established(ctx)
    try:
        s.ch.send_raw(_M(s.ch, plain.CLOSE))
        evs = read_all(s, S.W_CLOSE)
        c2 = any(e[0] == "close" for e in evs) and not any(e[0] == "response" for e in evs)
        c2o = describe(evs)
    finally:
        s.close()
    return arms_result(arms, ctl(True, c1 and c2, {"no_close": c1o, "close_alone": c2o}),
                       "the admitted probes answered, then the peer's own CLOSE")


@item("CORE-CLOSE-AFTER-CLOSE-1", SEC, "none")
def close_after_close(ctx):
    arms = []
    for name in ("close_then_probe", "close_then_close"):
        s = established(ctx)
        try:
            first = _M(s.ch, plain.CLOSE)
            tail = _FD(s, s.probe()) if name == "close_then_probe" else _M(s.ch, plain.CLOSE)
            s.ch.send_raw(first + tail)
            evs = read_all(s, S.W_CLOSE)
            frames = [e for e in evs if e[0] in ("response", "undecodable")]
            closes = [e for e in evs if e[0] == "close"]
            extra = len(s.ch.malformed)
            ended = evs[-1][0] == "eof"
            obs = {"events": describe(evs)}
            if frames or len(closes) > 1 or extra:
                out = "FAIL"
            elif ended:
                out = "PASS"
            else:
                out = "inconclusive"
                obs["note"] = "nothing answered; the session had not ended at W"
            arms.append((name, out, obs))
        finally:
            s.close()
    s = established(ctx)
    try:
        p = s.probe()
        n = model.name_of(p)
        raw = _FD(s, p)
        s.ch.send_raw(raw + _M(s.ch, plain.CLOSE))
        evs = read_all(s, S.W_CLOSE)
        c = any(e[0] == "response" and e[1].request == n for e in evs) and any(e[0] == "close" for e in evs)
        co = describe(evs)
    finally:
        s.close()
    return arms_result(arms, ctl(True, c, co), "nothing after CLOSE was acted on")


@item("CORE-CLOSE-FRAME-BOUNDARY-1", SEC, "none")
def close_frame_boundary(ctx):
    arms = []
    for name in ("a_inside_length_prefix", "b_half_cbor"):
        s = established(ctx)
        try:
            fb = plain.frame(S.encode_env(s.probe()))
            part = fb[:2] if name.startswith("a") else fb[:4 + (len(fb) - 4) // 2]
            m = _M(s.ch, plain.DATA, part)
            s.ch.send_raw(m + _M(s.ch, plain.CLOSE))
            evs = read_all(s, S.W_CLOSE)
            frames = [e for e in evs if e[0] in ("response", "undecodable")]
            closes = [e for e in evs if e[0] == "close"]
            ended = evs[-1][0] == "eof"
            obs = {"events": describe(evs)}
            if not frames and not closes and not s.ch.malformed and ended:
                out = "PASS"
            elif not frames and not closes and not ended:
                out = "inconclusive"
                obs["note"] = "nothing received; the session had not ended at W"
            else:
                out = "FAIL"   # 0.7 (CSF-1 decided): a coded 400 is FAIL, as is any other observable
                if frames and frames[0][0] == "response" and frames[0][1].status == 400:
                    obs["note"] = "a coded 400: §4.11 sends a frame cut by a CLOSE to §4.0 (no byte)"
            arms.append((name, out, obs))
        finally:
            s.close()
    s = established(ctx)
    try:
        p = s.probe()
        n = model.name_of(p)
        fb = plain.frame(S.encode_env(p))
        m1 = _M(s.ch, plain.DATA, fb[:2])
        m2 = _M(s.ch, plain.DATA, fb[2:])
        s.ch.send_raw(m1 + m2 + _M(s.ch, plain.CLOSE))
        evs = read_all(s, S.W_CLOSE)
        c = any(e[0] == "response" and e[1].request == n for e in evs) and any(e[0] == "close" for e in evs)
        co = describe(evs)
    finally:
        s.close()
    return arms_result(arms, ctl(True, c, co), "a CLOSE off a frame boundary closed the session with no byte")


_CLOSING_WHY = ("declared exclusion: the posture declares neither a close trigger nor a holding request, and no "
                "client operation makes a peer intend to close (GUIDE-CONFORMANCE §5.2b.1; CSF-6)")


@item("CORE-CLOSE-SESSION-CLOSING-1", SEC, "none")
def close_session_closing(ctx):
    return Result("SKIP", _CLOSING_WHY, {"posture": ctx.posture.get("name") if ctx.posture else None},
                  ctl(False, None, None, _CLOSING_WHY))


@item("CORE-CLOSE-DISCARD-AFTER-OWN-1", SEC, "none")
def close_discard_after_own(ctx):
    return Result("SKIP", _CLOSING_WHY, {"posture": ctx.posture.get("name") if ctx.posture else None},
                  ctl(False, None, None, _CLOSING_WHY))


@item("CORE-CLOSE-PROVES-1", SEC, "none")
def close_proves(ctx):
    why = ("not constructible as specified: the outbound seam reaches origination (GUIDE-CONFORMANCE §7a.1, §7a.2a: "
           "dispatch-outbound originates back to the caller on the caller's own connection, so no listener is needed, "
           "over plain or ecs), but the item scores the outcome the peer's caller records for the request a CLOSE "
           "cut off — outcome unknown (plain) or not admitted (ecs) — and neither the core text nor §7a defines how "
           "the seam reports either: its result is {status, result} of a downstream response, and here there is "
           "none. The wire-observable tail (answers what it admitted, then its own CLOSE) is CORE-CLOSE-DRAIN-1")
    return Result("SKIP", why, {}, ctl(False, None, None, why))


# ---------------------------------------------------------------- plain

@item("CORE-PLAIN-KAT-1", SEC, "none", peer_attributable=False)
def plain_kat(ctx):
    k = plain.kat()
    return Result("PASS" if k["pass"] else "FAIL", "the binding value's known answers, computed by the suite",
                  {"rows": k["rows"]}, ctl(True, k["control_differed"], {"swapped_and_flipped_reproduce": not k["control_differed"],
                                                                        "ran_at": k["control_ran_at"]}))


@item("CORE-PLAIN-OPENING-1", SEC, "session_layer/plain_hello_is_first_frame_in_the_clear")
def plain_opening(ctx):
    na = _off_plain(ctx)
    if na:
        return na
    ch = plain.Channel(ctx.addr)
    ctx.channels.append(ch)
    try:
        ch.conn.send(plain.OPENING + ch.r_i)
        b = ch.conn.read_exact(33, time.monotonic() + S.T_FIRST)
        obs = {"opening_reply": b.hex() if b else None}
        if b is None or b[0] != 0:
            out = "FAIL"
        else:
            ch.r_r = b[1:]
            ev = ch.next_event(time.monotonic() + S.T_FIRST)
            obs["first_message"] = ev[0]
            if ev[0] == "frame":
                env, viol, err = S.decode_frame(ev[1])
                rt = env.get("root", {}).get("type") if isinstance(env, dict) else None
                obs["root_type"] = rt
                out = "PASS" if rt == S.HELLO and ch.messages_seen >= 1 else "FAIL"
            else:
                out = "FAIL"
    finally:
        ch.close()
    conn = plain.Conn(ctx.addr)
    try:
        conn.send(b"ECP\x02")
        state, extra = conn.wait_eof(time.monotonic() + S.W_CLOSE)
        cobs = {"ECP_02": state, "bytes": len(extra)}
    finally:
        conn.close()
    return Result(out, "0x00 ‖ r_r, then a DATA message carrying the hello frame" if out == "PASS"
                  else "the opening or the first frame was not as PLAIN §2 states", obs,
                  ctl(True, state == "eof" and not extra, cobs))


@item("CORE-PLAIN-FRESH-1", SEC, "none")
def plain_fresh(ctx):
    na = _off_plain(ctx)
    if na:
        return na
    r_i = bytes(32)
    seen = []
    for _ in range(8):
        ch = plain.Channel(ctx.addr, r_i=r_i)
        try:
            ok = ch.open(time.monotonic() + S.T_FIRST)
            seen.append(ch.r_r if ok else None)
        finally:
            ch.close()
    obs = {"r_r": [x.hex() if x else None for x in seen]}
    c = ctl(False, None, None, "none constructible as a peer arm (an authoring invariant); the item can fail "
            "with the fixed r_i")
    if None in seen:
        return Result("SKIP", "setup: an opening was not answered", obs, c)
    ok = len(set(seen)) == 8 and all(x != bytes(32) and x != r_i for x in seen)
    return Result("PASS" if ok else "FAIL", "8 distinct r_r for one fixed r_i" if ok else "r_r repeated or degenerate",
                  obs, c)


@item("CORE-PLAIN-BINDING-1", SEC, "session_layer/plain_hello_is_first_frame_in_the_clear")
def plain_binding(ctx):
    na = _off_plain(ctx)
    if na:
        return na
    arms = []
    differed = True
    prev_r_r = None
    cobs = {}
    for name, r_i in (("a_zero_r_i", bytes(32)), ("b_random_r_i", S.random_bytes(32))):
        # the first frame is read and NOT judged by the setup: the binding and the signature are this item's
        s = _unjudged(ctx, r_i=r_i)
        try:
            pr = S.the_proof(s.first)
            d = pr.get("data") if isinstance(pr, dict) and isinstance(pr.get("data"), dict) else {}
            b = d.get("binding")
            want = plain.binding_value(r_i, s.ch.r_r)
            pid = d.get("peer_id")
            sig = isinstance(pid, str) and S.find_identity(s.first, pid) is not None
            ok = pr is not None and b == want and sig
            arms.append((name, "PASS" if ok else "FAIL",
                         {"proof_present": pr is not None,
                          "proof_binding": b.hex() if isinstance(b, bytes) else repr(b), "computed": want.hex(),
                          "signature_verifies": sig}))
            swapped = plain.binding_value(s.ch.r_r, r_i)
            alts = [swapped] + ([plain.binding_value(r_i, prev_r_r)] if prev_r_r else [])
            dd = all(x != b for x in alts)
            cobs[name] = {"swapped_or_previous_equals_proof": not dd}
            differed = differed and dd
            prev_r_r = s.ch.r_r
        finally:
            s.close()
    return arms_result(arms, ctl(True, differed, cobs), "the proof signs SHA-256(prefix ‖ r_i ‖ r_r)")


@item("CORE-PLAIN-CHANNEL-1", SEC, "none")
def plain_channel(ctx):
    na = _off_plain(ctx)
    if na:
        return na
    s = _unjudged(ctx)          # not judged by the setup: the proof's channel is this item's
    try:
        ok, why = S.j_channel(s.first, "plain")
    finally:
        s.close()
    obs = {"judgement": why}
    # control: the same peer over ecs, at the run's address (every peer implements ecs, §4.0a)
    try:
        se = _unjudged(_ecs_ctx(ctx))
    except Skip as e:
        c = {"ran": False, "outcome": "not-run",
             "observed": {"reason": "the control's ecs exchange at the run's address did not complete: %s" % e}}
    else:
        try:
            cok, cwhy = S.j_channel(se.first, "ecs")
        finally:
            se.close()
        c = ctl(True, cok, {"ecs_proof_channel": cwhy})
    if not ok:
        return Result("FAIL", "the proof does not name \"plain\"", obs, c)
    return Result("PASS", "the proof names \"plain\"; over ecs the same peer's proof names \"ecs\"", obs, c)


@item("CORE-PLAIN-PROOF-FIELDS-1", SEC, "none")
def plain_proof_fields(ctx):
    na = _off_plain(ctx)
    if na:
        return na
    arms = []
    for name, field in (("a_no_channel", "channel"), ("b_no_declarations", "declarations")):
        s = ready(ctx)
        try:
            env, _ = s.build_auth(ctx.ident, proof_del=(field,))
            r = s.call(env)
            obs = S.ev_summary(r)
            if not isinstance(r, S.Response):
                out = "FAIL"
            elif S.established(r):
                out = "FAIL"
            elif S.refused_as(r, 401, "authentication_failed"):
                out = "PASS"   # 0.7 (CSF-3 resolved): 401 authentication_failed; 400 is FAIL
            else:
                out = "FAIL"
            arms.append((name, out, obs))
        finally:
            s.close()
    s = ready(ctx)
    try:
        r = s.authenticate(ctx.ident)
        c = ctl(True, S.established(r), S.ev_summary(r))
    finally:
        s.close()
    return arms_result(arms, c, "each refused 401 authentication_failed, signed, naming the authenticate")


@item("CORE-PLAIN-DELIMIT-1", SEC, "none")
def plain_delimit(ctx):
    na = _off_plain(ctx)
    if na:
        return na
    out, obs = _drive_after(ctx, b"\x00\x00", "len0")
    s = established(ctx)
    try:
        p = s.probe()
        n = model.name_of(p)
        s.ch.send_raw(b"\x00\x01\x01" + plain.data_messages(plain.frame(S.encode_env(p))))
        r = s.next(S.T_RESPONSE, n)
        c = ctl(True, r[0] == "response" and S.answered_ok(r[1]), S.ev_summary(r[1]) if r[0] == "response" else r[0])
    finally:
        s.close()
    return Result(out, "len16 = 0 closed the session with no byte" if out == "PASS" else
                  "len16 = 0 was not closed with no byte", obs, c)


@item("CORE-PLAIN-MAX-DATA-1", SEC, "none")
def plain_max_data(ctx):
    na = _off_plain(ctx)
    if na:
        return na
    def run(size):
        s = established(ctx)
        try:
            stream = bytearray()
            names = []
            while len(stream) < plain.MAX_DATA + 4096:
                p = s.probe()
                names.append(model.name_of(p))
                stream += plain.frame(S.encode_env(p))
            raw = bytearray()
            for i in range(0, len(stream), size):
                raw += plain.message(plain.DATA, bytes(stream[i:i + size]))
            s.ch.send_raw(bytes(raw))
            got = set()
            deadline = time.monotonic() + 30
            while len(got) < len(names) and time.monotonic() < deadline:
                ev = s.next(max(0.1, deadline - time.monotonic()))
                if ev[0] != "response":
                    break
                if ev[1].signed and ev[1].status == 200:
                    got.add(ev[1].request)
            r = s.call(s.probe())
            return (all(n in got for n in names) and S.answered_ok(r),
                    {"probes": len(names), "answered": sum(1 for n in names if n in got), "stream_bytes": len(stream),
                     "messages": (len(stream) + size - 1) // size, "session_continues": S.answered_ok(r)})
        finally:
            s.close()

    ok, obs = run(plain.MAX_DATA)
    okc, obsc = run(1024)
    if not okc:
        return Result("SKIP", "setup: the same stream in 1,024-byte bodies was not answered", obs,
                      ctl(True, False, obsc))
    c = ctl(True, True, dict(obsc, note="the item's control is a baseline that MUST come out the same (FINDINGS "
                             "F-31-2); a failure only in the drive is attributable to the message size"))
    c["outcome"] = "baseline-held"
    return Result("PASS" if ok else "FAIL", "every probe answered from 65,534-byte DATA bodies" if ok else
                  "probes in 65,534-byte DATA bodies were not all answered", obs, c)


def _this_sessions_record(s, ident):
    """Read system/connection/{suite peer_id}/ and pick THIS session's record: the one whose `address` names the
    suite's local port for this connection, else the one whose `established_at` falls between the responder's
    hello and now (the peer's clock, read from its hello, §3.8). Returns (state, record data or None, observed):
    state 'none' (no record under the prefix), 'found', or 'unidentified'."""
    base = "system/connection/%s/" % ident.peer_id
    r = s.call(s.authored("system/tree", "get", {"targets": [base]}))
    obs = {"listing": S.ev_summary(r)}
    if isinstance(r, S.Response) and r.status in (401, 403):
        raise Skip("setup: the grant does not cover a read of %s (posture): %r" % (base, S.ev_summary(r)))
    entries = r.result.get("data", {}).get("entries") if S.answered_ok(r) else None
    if not entries:
        return "none", None, obs
    port = s.ch.conn.sock.getsockname()[1]
    hello_ts = s.first.get("root", {}).get("data", {}).get("timestamp") if isinstance(s.first, dict) else None
    now_peer = s.t0()
    recs = {}
    for k in entries:
        rr = s.call(s.authored("system/tree", "get", {"targets": [base + k]}))
        recs[k] = rr.result.get("data") if S.answered_ok(rr) and isinstance(rr.result.get("data"), dict) else None
    by_addr = [k for k, d in recs.items() if d and isinstance(d.get("address"), str)
               and d["address"].rsplit(":", 1)[-1] == str(port)]
    by_time = [k for k, d in recs.items() if d and isinstance(hello_ts, int) and isinstance(now_peer, int)
               and isinstance(d.get("established_at"), int)
               and hello_ts - 2000 <= d["established_at"] <= now_peer + 2000]
    obs.update({"records": {k: ({"address": d.get("address"), "established_at": d.get("established_at"),
                                 "parameters": d.get("parameters")} if d else None) for k, d in recs.items()},
                "suite_local_port": port, "matched_by_address": by_addr, "matched_by_time": by_time})
    for pick in (by_addr, by_time, [k for k in by_addr if k in by_time]):
        if len(pick) == 1:
            obs["this_session"] = pick[0]
            return "found", recs[pick[0]], obs
    return "unidentified", None, obs


def _recorded_channel(d):
    p = d.get("parameters") if isinstance(d, dict) else None
    return p.get("channel", "<absent>") if isinstance(p, dict) else "<no parameters>"


@item("CORE-PLAIN-RECORDED-1", SEC, "none")
def plain_recorded(ctx):
    na = _off_plain(ctx)
    if na:
        return na
    s = established(ctx)
    try:
        state, rec, obs = _this_sessions_record(s, ctx.ident)
    finally:
        s.close()
    if state == "none":
        why = ("the peer keeps no system/connection record of this live session: PLAIN §4 rule 4 binds a peer that "
               "keeps them (§3.13, a SHOULD)")
        return Result("not-applicable", why, obs, ctl(False, None, None, why))
    if state == "unidentified":
        return Result("inconclusive", "records exist under system/connection/{suite peer_id}/, and none is "
                      "identifiable as this session's (by its address or its established_at)", obs,
                      {"ran": False, "outcome": "not-run", "observed": {}})
    got = _recorded_channel(rec)
    obs["channel"] = got
    # control: an ecs session at the run's address, and that session's record
    try:
        se = established(_ecs_ctx(ctx), probe=False)
    except Skip as e:
        c = {"ran": False, "outcome": "not-run",
             "observed": {"reason": "the control's ecs session at the run's address was not established: %s" % e}}
    else:
        try:
            cstate, crec, cobs = _this_sessions_record(se, ctx.ident)
        except Skip as e:
            cstate, crec, cobs = "skip", None, {"reason": str(e)}
        finally:
            se.close()
        if cstate == "found":
            cg = _recorded_channel(crec)
            c = ctl(True, cg == "ecs", dict(cobs, channel=cg))
        else:
            c = {"ran": False, "outcome": "not-run",
                 "observed": dict(cobs, reason="the ecs session's record was not found (%s)" % cstate)}
    if got != "plain":
        return Result("FAIL", "this plain session's record does not record channel \"plain\"", obs, c)
    return Result("PASS", "this plain session's record has parameters.channel \"plain\"", obs, c)
