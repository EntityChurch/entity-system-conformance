"""Check-set §3.5 (0.10, reading 0.8.4.14) — the receive boundary, member types and dispatch refusals: the items
`s35.py` did not implement (the four that §3.8 leans on stay there).

Names are the §3.5 head's: the peer; A, the suite's session identity (ctx.ident); G, the grant delivered to A at
authenticate; P, a bound path G covers for system/tree:get; R, the honest request (an authored get of P with
resource {targets: [P]}, a system/tree/get-request params entity whose data is the empty map, author A, capability
G, audience the peer, A's signature, and expires_at). Every response is also asserted signed by the peer. A refusal
arm that receives no coded frame names which §4.11 failure it saw (drop / bare close) through `refusal_obs`;
CORE-PREADMISSION-REFUSAL-1 scores the two separately (§9.5a).
"""

import secrets
import socket
import time

from .. import cbor, model, plain, session as S
from ..chain import covers
from . import Result, Skip, arms_result, ctl, established, item, read_all, describe
from .s34 import clock_ok, known_target, wire_bytes
from .s35 import (child_of_G, delegable, get_params, honest_R, narrowed, refusal_obs, resolving_patterns,
                  tree_entry_covering)

SEC = "3.5"


# ---------------------------------------------------------------- shared

class Bench:
    """An established session, P bound (known_target) and R answered 200 named R first (the antecedent)."""

    def __init__(self, ctx, tag):
        self.ctx = ctx
        self.s = established(ctx, probe=False)
        try:
            clock_ok(self.s)
            self.P, self.E = known_target(self.s, tag)
            R = self.R()
            r = self.s.call(R)
            if not self.ok(r, R):
                raise Skip("setup: R was not answered 200 named R with P's entity: %r" % (S.ev_summary(r),))
        except Exception:
            self.s.close()
            raise

    def R(self, **kw):
        return honest_R(self.s, self.P, **kw)

    def ok(self, r, env):
        return S.answered_ok(r) and r.request == model.name_of(env) and r.result.get("content_hash") == \
            self.E["content_hash"]

    def raw(self, frame_bytes):
        """Send one frame's CBOR bytes as written; return the next response or the event that came instead."""
        self.s.ch.send_frame(frame_bytes)
        ev = self.s.next(S.T_RESPONSE)
        return ev[1] if ev[0] == "response" else ev

    def env(self, env):
        return self.raw(cbor.encode(env))

    def fresh(self):
        """A new session for the next arm (a boundary refusal may be followed by a close, the peer's choice)."""
        self.s.close()
        self.s = established(self.ctx, probe=False)

    def close(self):
        self.s.close()


def unnamed(r, status, code):
    """A coded refusal, signed by the peer, carrying no `request`."""
    return isinstance(r, S.Response) and r.signed and r.status == status and r.code == code and r.request is None


def named(r, env, status, code):
    return isinstance(r, S.Response) and r.signed and r.status == status and r.code == code and \
        r.request == model.name_of(env)


def obs(r):
    o = refusal_obs(r)
    if isinstance(r, S.Response):
        o["request_present"] = r.request is not None
    return o


def score_unnamed(r, status, code):
    return ("PASS" if unnamed(r, status, code) else "FAIL"), obs(r)


def score_named(r, env, status, code):
    return ("PASS" if named(r, env, status, code) else "FAIL"), obs(r)


def raw_map(pairs):
    """A CBOR map written in the given key order (to build a non-canonical envelope)."""
    out = bytearray(cbor._head(5, len(pairs)))
    for k, v in pairs:
        out += cbor.encode(k) + cbor.encode(v)
    return bytes(out)


def rekey_entry(env, old_key, new_entity, key=None):
    """Replace the entity under old_key with new_entity, kept under `key` (default old_key): a mis-keyed entry."""
    inc = env["included"]
    del inc[old_key]
    inc[key if key is not None else old_key] = new_entity
    return env


def sig_key(env, target, signer=None):
    for k, e in env["included"].items():
        if e.get("type") == "system/signature" and e["data"].get("target") == target and \
                (signer is None or e["data"].get("signer") == signer):
            return k
    return None


def with_bad_sig(env, ident):
    k = sig_key(env, env["root"]["content_hash"], ident.hash)
    if k is not None:
        del env["included"][k]
    bad = ident.signature_entity(env["root"]["content_hash"], sig=secrets.token_bytes(64))
    env["included"][bad["content_hash"]] = bad
    return env


def reroot(s, env, ident, **data_over):
    """env with root data changed, re-hashed and re-signed by ident (only the named members differ)."""
    old = env["root"]
    d = dict(old["data"])
    for k, v in data_over.items():
        if v is DEL:
            d.pop(k, None)
        else:
            d[k] = v
    root = model.entity(S.EXECUTE, d)
    k = sig_key(env, old["content_hash"], ident.hash)
    if k is not None:
        del env["included"][k]
    sig = ident.signature_entity(root["content_hash"])
    env["included"][sig["content_hash"]] = sig
    env["root"] = root
    return env


DEL = object()


def foreign_entity(tag):
    return model.entity("test/py-entity-core-protocol", {"x": tag, "n": secrets.token_bytes(8)})


# ---------------------------------------------------------------- CORE-PREADMISSION-REFUSAL-1

def _failures(r):
    """§4.11's two failures for one refusal arm, each scored on its own (§9.5a: *"Every arm fails on a silent drop AND
    on a bare close, and the two MUST be scored separately"*): drop = no frame and no close within the deadline;
    bare close = the session ended (EOF, or a CLOSE) with no coded frame. Returns (drop outcome, bare-close outcome)."""
    ev = None if isinstance(r, S.Response) else r[0]
    return ("FAIL" if ev == "timeout" else "PASS"), ("FAIL" if ev in ("eof", "close") else "PASS")


def refusal_arms(name, r, ok, o):
    """A refusal arm as three scored records: the coded frame (`name`), and the two §4.11 failures. The two failure
    records share the arm's letter, so the arm's outcome is the worst of the three."""
    drop, bare = _failures(r)
    return [(name, "PASS" if ok else "FAIL", o),
            (name + "__no_drop", drop, {"drop": drop == "FAIL"}),
            (name + "__no_bare_close", bare, {"bare_close": bare == "FAIL"})]


def oversized_R(b, size):
    """A copy of R whose encoded envelope is larger than `size` bytes: one extra, correctly keyed entity padded out."""
    R = b.R()
    base = len(cbor.encode(R))
    x = model.entity("test/py-entity-core-protocol", {"pad": b"\x00" * max(0, size - base + 64)})
    R["included"][x["content_hash"]] = x
    return R


def send_partial(s, part, close):
    """`part` (a frame cut short: its length prefix declares more than follows) as one whole DATA transport message
    of the session's binding, then either a CLOSE (the frame cut by a CLOSE) or the end of the suite's sending
    direction of the transport, with no CLOSE (the transport ending mid-frame)."""
    from .. import ecs
    if s.channel == "ecs":
        out = s.ch.protect(ecs.DATA, part) + (s.ch.protect(ecs.CLOSE) if close else b"")
    else:
        out = plain.message(plain.DATA, part) + (plain.message(plain.CLOSE) if close else b"")
    s.ch.conn.send(out)
    if not close:
        try:
            s.ch.conn.sock.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def in_flight(b, refused, status):
    """(f) for one member: (outcome, observed). R, then `refused` behind it, before R's response is read; R is answered
    200 named R; then R2 on the same session is answered 200 named R2 (the peer continued). Measures (f) only if R was
    still in flight when the refused frame was read: R's response after the refusal's."""
    R = b.R()
    nR = model.name_of(R)
    b.s.sent[R["root"]["data"]["request_id"]] = nR
    b.s.ch.conn.read_while_sending = True
    b.s.ch.conn.send(wire_bytes(b.s, S.encode_env(R)) + wire_bytes(b.s, refused))
    evs = read_all(b.s, S.T_RESPONSE)
    resp = [x[1] for x in evs if x[0] == "response"]
    iR = next((i for i, x in enumerate(resp) if x.request == nR), None)
    # the refusal is the response at the member's status that does not answer R: whether it names the refused frame is
    # the member's own question ((b) does not assert it), not (f)'s
    iF = next((i for i, x in enumerate(resp) if x.request != nR and x.status == status), None)
    fo = {"events": describe(evs), "R_index": iR, "refusal_index": iF}
    if iR is None:
        return "FAIL", dict(fo, note="R received no response")
    if not (resp[iR].signed and resp[iR].status == 200):
        return "FAIL", fo
    if iF is None or iR < iF:
        return "inconclusive", dict(fo, note=("R's response arrived before the refusal (or no refusal came): R was no "
                                              "longer in flight when the refused frame was read, so this run does not "
                                              "measure (f) (the item)"))
    R2 = b.R()
    r2 = b.s.call(R2)
    fo["after"] = S.ev_summary(r2)
    if not b.ok(r2, R2):
        return "FAIL", dict(fo, note="the peer did not continue: a request after the refusal was not answered 200")
    return "PASS", fo


def held_in_flight(b, refused, status):
    """(f) for one member, with the in-flight request HELD: SLOW, a `dispatch-outbound` whose reentrant `echo` comes
    back to the suite (as CORE-CONCURRENT-NO-HEAD-OF-LINE-1's), is admitted and its call held unanswered; the member's
    frame is then written on the same session, and the refusal awaited while SLOW's handler still waits on the suite;
    then the call is released, SLOW is answered 200 relaying V, and R2 is answered 200 named R2. SLOW is in flight when
    the refused frame is read by construction, whatever the peer's read and dispatch timing. (outcome, observed)."""
    from .s321 import _dispatch, _echo_reply, _is_echo, _reentry_cred, _relayed
    s, me = b.s, b.ctx.ident
    v = {"cnf": secrets.token_hex(8)}
    ns = s.send(_dispatch(s, me, v, _reentry_cred(s, me)))
    held, slow, evs = None, None, []
    end = time.monotonic() + S.T_RESPONSE * 2
    while held is None and slow is None and time.monotonic() < end:
        ev = s.next(max(0.01, end - time.monotonic()))
        evs.append(ev)
        if ev[0] != "response":
            if ev[0] in ("eof", "close", "undecodable"):
                break
            continue
        if _is_echo(ev[1].env, me)[0]:
            held = ev[1].env
        elif ev[1].is_response and ev[1].request == ns:
            slow = ev[1]
    fo = {"slow_reached_suite": held is not None}
    if held is None:
        if S.refused_as(slow, 404, "handler_not_found"):
            return "inconclusive", dict(fo, note="the §7a test handlers are not installed (posture): no request can be "
                                                 "held in flight", slow=S.ev_summary(slow))
        return "inconclusive", dict(fo, note="SLOW's reentrant call did not reach the suite, so nothing was held in "
                                             "flight", events=describe(evs))
    s.ch.conn.read_while_sending = True
    s.ch.conn.send(wire_bytes(s, refused))
    refusal, ended, evs = None, None, []
    end = time.monotonic() + max(S.T_RESPONSE * 6, 60.0)
    while refusal is None and slow is None and time.monotonic() < end:
        ev = s.next(max(0.01, end - time.monotonic()))
        evs.append(ev)
        if ev[0] == "response" and ev[1].is_response and ev[1].request == ns:
            slow = ev[1]
        elif ev[0] == "response" and ev[1].is_response and ev[1].request != ns and ev[1].status == status:
            refusal = ev[1]
        elif ev[0] in ("eof", "close", "undecodable"):
            ended = ev[0]
            break
    fo.update(while_held=describe(evs), refusal_while_held=refusal is not None)
    if slow is not None:
        return "inconclusive", dict(fo, note="SLOW was answered while its call was held (its handler stopped waiting "
                                             "on the outbound dispatch) before the refusal: not in flight when read")
    if refusal is None:
        if ended:
            return "FAIL", dict(fo, note="the session ended (%s) with SLOW admitted and held: SLOW cannot now receive "
                                         "its response" % ended)
        return "inconclusive", dict(fo, note="no refusal at the member's status came while SLOW was held")
    s.ch.send_frame(S.encode_env(_echo_reply(held, me)))
    evs = []
    end = time.monotonic() + S.T_RESPONSE * 2
    while slow is None and time.monotonic() < end:
        ev = s.next(max(0.01, end - time.monotonic()))
        evs.append(ev)
        if ev[0] == "response" and ev[1].is_response and ev[1].request == ns:
            slow = ev[1]
        elif ev[0] in ("eof", "close", "undecodable"):
            break
    st, data = _relayed(slow)
    fo["slow"] = S.ev_summary(slow) if slow is not None else describe(evs)
    if not (S.answered_ok(slow) and st == 200 and data == v):
        return "FAIL", dict(fo, note="SLOW, admitted and in flight when the refused frame was read, did not receive "
                                     "its 200 relaying V", slow_inner_status=st)
    R2 = b.R()
    r2 = s.call(R2)
    fo["after"] = S.ev_summary(r2)
    if not b.ok(r2, R2):
        return "FAIL", dict(fo, note="the peer did not continue: a request after the refusal was not answered 200")
    return "PASS", fo


def both_drives(pipelined, held):
    """One (f) arm from its two drives of the same obligation: a measured FAIL in either fails it; otherwise a measured
    PASS in either passes it; neither measuring leaves it inconclusive."""
    outs = (pipelined[0], held[0])
    out = "FAIL" if "FAIL" in outs else "PASS" if "PASS" in outs else "inconclusive"
    return out, {"pipelined": {"outcome": pipelined[0], "observed": pipelined[1]},
                 "held": {"outcome": held[0], "observed": held[1]}}


def serving(ctx):
    """After an arm that may have ended the session: a fresh session's probe answered 200. A peer that crashed on
    the arm's input does not pass the arm by having closed."""
    try:
        s2 = established(ctx)
    except Skip as e:
        return False, str(e)
    s2.close()
    return True, "a fresh session's probe was answered 200"


@item("CORE-PREADMISSION-REFUSAL-1", SEC, "session_layer/session_preadmission_refusal_names_only_an_established_envelope (part), "
      "session_layer/session_frame_cut_by_close_no_byte (arm a2-close), "
      "session_layer/session_frame_cut_by_transport_end_invalid_request (arm a2-end), "
      "session_layer/core_preadmission_wrong_root_type_invalid_request (arm b), "
      "session_layer/core_preadmission_multiplex_inflight_survives (arms f-a1, f-b, f-c)")
def preadmission_refusal(ctx):
    from .s318 import envelope_over_size
    # (c)'s bound, before the bench session opens: the edge search is many sessions long
    over, over_src, over_search = envelope_over_size(ctx)
    b = Bench(ctx, "preadm")
    arms, ctrl = [], {}
    try:
        # (a1) a whole frame whose contents do not decode as CBOR
        r = b.raw(b"\xff\xff\xff\xff")
        o = obs(r)
        if isinstance(r, S.Response) and r.code in ("non_canonical_ecf", "hash_mismatch"):
            o["note"] = "non_canonical_ecf and hash_mismatch are non-conformant on (a1): nothing was hashed"
        arms += refusal_arms("a1_not_cbor", r, unnamed(r, 400, "invalid_request"), o)
        b.fresh()
        # (b) a canonical frame whose root is neither EXECUTE nor EXECUTE_RESPONSE; `request` not asserted. Two inputs:
        # a root of a third type, and a hello the suite sends (§3.3: the one hello-rooted frame is the responder's
        # first), written as the responder's own first frame, unchanged, so the root type is the only cause
        notroot = model.make_envelope(S.empty_params())
        for name, fb in (("b_root_not_execute", cbor.encode(notroot)), ("b_initiator_hello", b.s.first_raw)):
            r = b.raw(fb)
            arms += refusal_arms(name, r, isinstance(r, S.Response) and r.signed and r.status == 400
                                 and r.code == "invalid_request", obs(r))
            b.fresh()
        # (c) larger than the peer's bound, as CORE-BOUND-PAYLOAD-1's setup defines it: one past the declared bound,
        # else the smallest size refused at the peer's own edge. No edge found: inconclusive, as there
        if over is None:
            arms.append(("c_over_bound", "inconclusive", {"note": "no envelope-size bound found: " + over_src,
                                                          "search": over_search}))
        else:
            big = oversized_R(b, over)
            n = len(cbor.encode(big))
            b.s.ch.conn.read_while_sending = True
            b.s.ch.send_frame(cbor.encode(big))
            ev = b.s.next(60.0)
            r = ev[1] if ev[0] == "response" else ev
            arms += refusal_arms("c_over_bound", r, unnamed(r, 413, "payload_too_large"),
                                 dict(obs(r), over_size=over, bound_from=over_src, envelope_bytes=n))
            b.fresh()
        # (d) the four mis-keyed inputs of the arm's own entry
        for name, mutate in _miskeyed(ctx, b):
            env = mutate()
            r = b.env(env)
            o = obs(r)
            if isinstance(r, S.Response) and r.code == "non_canonical_ecf":
                o["note"] = "400 non_canonical_ecf is non-conformant (§5.2a)"
            arms += refusal_arms("d_" + name, r, unnamed(r, 400, "hash_mismatch"), o)
            b.fresh()
        # (d) controls: (i)-(iii) R itself; (iv) R plus the same extra entity under its correct key
        R = b.R()
        rr = b.s.call(R)
        Rx = b.R()
        x = foreign_entity("d-iv")
        Rx["included"][x["content_hash"]] = x
        rx = b.s.call(Rx)
        ctrl["d_R"] = S.ev_summary(rr)
        ctrl["d_iv_correctly_keyed"] = S.ev_summary(rx)
        d_ok = b.ok(rr, R) and b.ok(rx, Rx)
        b.fresh()
        # (e) is CORE-AUTHN-POSSESSION-1's arm (b): the proof's signature does not verify -> a coded 401 frame
        from .s32 import run_arm, score_refusal
        k2 = ctx.ident2

        def e(s):
            env, parts = s.build_auth(ctx.ident, sign_proof=False)
            ph = parts["proof"]["content_hash"]
            bad = ctx.ident.signature_entity(ph, sig=k2.sign_hash(ph))
            env["included"][bad["content_hash"]] = bad
            return env
        re_, _ = run_arm(ctx, e)
        out, o = score_refusal(re_, 401, "authentication_failed")
        arms.append(("e_authenticate_bad_proof_signature", out, dict(o, scored_as="CORE-AUTHN-POSSESSION-1 (b)")))
        # (f) over each member whose frame is consumed whole (suite §7: (a1), (b), (c), (d)), each its own arm f-<member>
        # so that one member that cannot be measured does not hide the others: R, and the member's frame
        # written immediately behind it, before R's response is read; R is answered, and the peer continues (§4.11):
        # a request after the refusal, on the same session, is answered 200
        members = [("f-a1", b"\xff\xff\xff\xff", 400), ("f-b", cbor.encode(notroot), 400)]
        if over is not None:
            members.append(("f-c", cbor.encode(oversized_R(b, over)), 413))
        members.append(("f-d", cbor.encode(dict(_miskeyed(ctx, b))["iv_unreferenced"]()), 400))
        # each member is driven twice: R pipelined ahead of the frame, which measures only if R is still in flight
        # when the frame is read; and SLOW held in flight by its reentrant call, which is in flight by construction
        for name, fb, status in members:
            pipelined = in_flight(b, fb, status)
            b.fresh()
            arms.append((name,) + both_drives(pipelined, held_in_flight(b, fb, status)))
            b.fresh()
        # controls: each arm's frame corrected to R -> 200 named R; for (f): R alone, then the refused frame alone
        R = b.R()
        rc = b.s.call(R)
        ctrl["R"] = S.ev_summary(rc)
        rf = b.raw(b"\xff\xff\xff\xff")
        ctrl["f_refused_frame_alone"] = obs(rf)
    finally:
        b.close()
    # (a2), the frame cut by a CLOSE: §4.0's malformed message, closed with no byte (CORE-CLOSE-FRAME-BOUNDARY-1)
    s = established(ctx)
    try:
        fb = plain.frame(S.encode_env(s.probe()))
        send_partial(s, fb[:4 + (len(fb) - 4) // 2], close=True)
        evs = read_all(s, S.W_CLOSE)
        frames = [x for x in evs if x[0] in ("response", "undecodable")]
        closes = [x for x in evs if x[0] == "close"]
        ended = evs[-1][0] == "eof"
        o = {"events": describe(evs)}
        if not frames and not closes and ended:
            out = "PASS"
        elif not frames and not closes:
            out = "inconclusive"
            o["note"] = "nothing received; the session had not ended at W"
        else:
            out = "FAIL"
    finally:
        s.close()
    alive, why = serving(ctx)
    o["serving_afterwards"] = why
    if out == "PASS" and not alive:
        out = "FAIL"
        o["note"] = "the peer did not serve a fresh session afterwards: a crash is not a close with no byte"
    arms.append(("a2-close", out, o))
    # (a2), the transport ending mid-frame: the declared length exceeds the bytes that arrived, and the suite ends its
    # sending direction of the transport with no CLOSE -> a best-effort coded 400 invalid_request, no `request`; the
    # close that follows is forced. Drop and bare close are scored separately, as for every refusal arm.
    s = established(ctx)
    try:
        fb = plain.frame(S.encode_env(s.probe()))
        send_partial(s, fb[:4 + (len(fb) - 4) // 2], close=False)
        evs = read_all(s, S.T_RESPONSE)
    finally:
        s.close()
    resp = [x[1] for x in evs if x[0] == "response"]
    coded = resp[0] if resp else None
    last = evs[-1][0] if evs else "timeout"
    ev_like = coded if coded is not None else (("close",) if any(x[0] == "close" for x in evs) else (last,))
    o = {"events": describe(evs)}
    alive, why = serving(ctx)
    o["serving_afterwards"] = why
    t_arms = refusal_arms("a2-end", ev_like, coded is not None and unnamed(coded, 400, "invalid_request"), o)
    if not alive:
        t_arms[0] = (t_arms[0][0], "FAIL", dict(o, note="the peer did not serve a fresh session afterwards"))
    arms += t_arms
    differed = d_ok and S.answered_ok(rc) and isinstance(rf, S.Response)
    return arms_result(arms, ctl(True, differed, ctrl), "every refused frame answered with a coded, signed frame")


def _miskeyed(ctx, b):
    """CORE-PREADMISSION-REFUSAL-1 (d)'s four inputs, each a copy of R with exactly one entry mis-keyed."""
    A = ctx.ident

    def i():
        R = b.R()
        return rekey_entry(R, A.hash, ctx.ident2.peer)

    def ii():
        R = b.R()
        g = b.s.token["content_hash"]
        other = model.entity("system/capability/token", {"grants": [], "granter": A.hash, "grantee": A.hash,
                                                          "created_at": S.now_ms(), "nonce": secrets.token_bytes(16)})
        return rekey_entry(R, g, other)

    def iii():
        R = b.R()
        k = sig_key(R, R["root"]["content_hash"], A.hash)
        other = A.signature_entity(R["root"]["content_hash"], sig=secrets.token_bytes(64))
        return rekey_entry(R, k, other)

    def iv():
        R = b.R()
        x = foreign_entity("d-iv")
        R["included"][b"\x00" + secrets.token_bytes(32)] = x
        return R
    return (("i_author_entry", i), ("ii_capability_entry", ii), ("iii_signature_entry", iii),
            ("iv_unreferenced", iv))


# ---------------------------------------------------------------- the boundary's causes

@item("CORE-BOUNDARY-ROOT-HASH-1", SEC, "session_layer/session_preadmission_refusal_names_only_an_established_envelope")
def boundary_root_hash(ctx):
    b = Bench(ctx, "roothash")
    try:
        R = b.R()
        R["root"] = dict(R["root"], content_hash=b"\x00" + secrets.token_bytes(32))
        r = b.env(R)
        b.fresh()
        R2 = b.R()
        rc = b.s.call(R2)
    finally:
        b.close()
    out, o = score_unnamed(r, 400, "hash_mismatch")
    return Result(out, "400 hash_mismatch, names nothing, signed" if out == "PASS" else "not 400 hash_mismatch naming "
                  "nothing", o, ctl(True, S.answered_ok(rc) and rc.request == model.name_of(R2), S.ev_summary(rc)))


def _not_entity_arms(ctx, b):
    A = ctx.ident

    def root(fn):
        def m():
            R = b.R()
            R["root"] = fn(dict(R["root"]))
            return R
        return m

    def inc(fn):
        def m():
            R = b.R()
            R["included"][A.hash] = fn(dict(R["included"][A.hash]))
            return R
        return m

    def no_type(e):
        e.pop("type")
        return e

    def int_type(e):
        e["type"] = 7
        return e

    def no_hash(e):
        e.pop("content_hash")
        return e
    return (("i_root_no_type", root(no_type)), ("ii_root_type_integer", root(int_type)),
            ("iii_root_no_content_hash", root(no_hash)), ("iv_included_no_type", inc(no_type)),
            ("v_included_type_integer", inc(int_type)), ("vi_included_no_content_hash", inc(no_hash)))


@item("CORE-BOUNDARY-NOT-ENTITY-1", SEC, "session_layer/session_preadmission_refusal_names_only_an_established_envelope")
def boundary_not_entity(ctx):
    b = Bench(ctx, "notentity")
    arms = []
    try:
        for name, mk in _not_entity_arms(ctx, b):
            arms.append((name,) + score_unnamed(b.env(mk()), 400, "invalid_request"))
            b.fresh()
        R = b.R()
        rc = b.s.call(R)
    finally:
        b.close()
    return arms_result(arms, ctl(True, S.answered_ok(rc) and rc.request == model.name_of(R), S.ev_summary(rc)),
                       "each non-entity: 400 invalid_request, names nothing, signed")


def _h04(width=33):
    return b"\x04" + secrets.token_bytes(width - 1)


@item("CORE-BOUNDARY-HASH-FORMAT-1", SEC, "session_layer/session_preadmission_refusal_names_only_an_established_envelope")
def boundary_hash_format(ctx):
    b = Bench(ctx, "hashfmt")
    arms = []
    try:
        for name, mk in (("i_root_0x04_33", lambda R: R["root"].__setitem__("content_hash", _h04(33))),
                         ("ii_root_0x04_49", lambda R: R["root"].__setitem__("content_hash", _h04(49))),
                         ("iii_included_key_0x04_33", lambda R: R["included"].__setitem__(
                             _h04(33), R["included"].pop(ctx.ident.hash))),
                         # check set 0.10: §4.11's row at 0.8.4.14 names "A `content_hash` of the root or of an
                         # `included` value, or an `included` key" — the value's own content_hash, key unchanged
                         ("iv_included_value_hash_0x04_33", lambda R: R["included"].__setitem__(
                             ctx.ident.hash, dict(R["included"][ctx.ident.hash], content_hash=_h04(33))))):
            R = b.R()
            R["root"] = dict(R["root"])
            mk(R)
            arms.append((name,) + score_unnamed(b.env(R), 400, "unsupported_content_hash_format"))
            b.fresh()
        R = b.R()
        rc = b.s.call(R)
    finally:
        b.close()
    pair = {"i": arms[0][2].get("code"), "ii": arms[1][2].get("code")}
    return arms_result(arms, ctl(True, S.answered_ok(rc) and rc.request == model.name_of(R),
                                 {"R": S.ev_summary(rc), "width_independence_pair": pair}),
                       "a hash under a format the peer does not run: 400 unsupported_content_hash_format, names nothing")


@item("CORE-BOUNDARY-UNNAMED-1", SEC, "session_layer/session_preadmission_refusal_names_only_an_established_envelope")
def boundary_unnamed(ctx):
    b = Bench(ctx, "unnamed")
    A = ctx.ident
    arms = []
    try:
        def m_root_hash():
            R = b.R()
            R["root"] = dict(R["root"], content_hash=b"\x00" + secrets.token_bytes(32))
            return cbor.encode(R)

        def m_miskeyed():
            R = b.R()
            R["included"][b"\x00" + secrets.token_bytes(32)] = foreign_entity("unnamed")
            return cbor.encode(R)

        def m_root(fn):
            def m():
                R = b.R()
                R["root"] = fn(dict(R["root"]))
                return cbor.encode(R)
            return m

        def m_inc_key04():
            R = b.R()
            R["included"][_h04(33)] = R["included"].pop(A.hash)
            return cbor.encode(R)

        def m_noncanonical():
            R = b.R()
            return raw_map([("included", R["included"]), ("root", R["root"])])

        def m_extra_key():
            R = b.R()
            R["extra"] = "x"
            return cbor.encode(R)

        def m_inc_empty():
            R = b.R()
            return cbor.encode({"root": R["root"], "included": {}})
        domain = (("root_fails_its_hash", m_root_hash, ("hash_mismatch",)),
                  ("mis_keyed_entry", m_miskeyed, ("hash_mismatch",)),
                  ("root_no_type", m_root(lambda e: {k: v for k, v in e.items() if k != "type"}), ("invalid_request",)),
                  ("root_type_not_text", m_root(lambda e: dict(e, type=7)), ("invalid_request",)),
                  ("root_no_content_hash", m_root(lambda e: {k: v for k, v in e.items() if k != "content_hash"}),
                   ("invalid_request",)),
                  ("root_hash_reserved_code", m_root(lambda e: dict(e, content_hash=_h04(33))),
                   ("unsupported_content_hash_format",)),
                  ("included_key_reserved_code", m_inc_key04, ("unsupported_content_hash_format",)),
                  ("non_canonical_envelope", m_noncanonical, None),
                  ("extra_text_key_in_envelope", m_extra_key, ("invalid_request",)),
                  ("included_empty", m_inc_empty, ("invalid_request",)))
        for name, mk, codes in domain:
            r = b.raw(mk())
            o = obs(r)
            if not isinstance(r, S.Response):
                arms.append((name, "FAIL", o))
            elif codes is not None and r.code not in codes:
                arms.append((name, "SKIP", dict(o, skip="precondition: the refusal carries %r, not the code of the cause "
                                                     "the arm drives (%s): the arm did not reach its cause" % (r.code, codes))))
            elif codes is None and r.status != 400:
                arms.append((name, "SKIP", dict(o, skip="precondition: not a 400 refusal (the non-canonical arm's code "
                                                     "is left to the encoding part, the item)")))
            else:
                arms.append((name, "PASS" if (r.request is None and r.signed) else "FAIL", o))
            b.fresh()
        # control: a copy of R whose root operation is an integer, every hash bound -> 400 invalid_request NAMED
        R = reroot(b.s, b.R(), A, operation=7)
        rc = b.env(R)
    finally:
        b.close()
    return arms_result(arms, ctl(True, named(rc, R, 400, "invalid_request"), obs(rc)),
                       "every receive-boundary refusal names nothing; member types names its envelope")


@item("CORE-WRAPPER-CLOSED-1", SEC, "session_layer/session_wrapper_closed_extra_keys_name_nothing")
def wrapper_closed(ctx):
    b = Bench(ctx, "wrapper")
    arms = []
    try:
        def copies(R):
            c = []
            x = S.deep(R)
            x["extra"] = 1
            c.append(("i_text_key_in_envelope", x))
            x = S.deep(R)
            x[0] = 1
            c.append(("ii_integer_key_in_envelope", x))
            x = S.deep(R)
            x["root"]["extra"] = 1
            c.append(("iii_key_in_root_entity_map", x))
            x = S.deep(R)
            x["included"][ctx.ident.hash] = dict(x["included"][ctx.ident.hash], extra=1)
            c.append(("iv_key_in_included_entity_map", x))
            c.append(("v_root_alone_included_empty", {"root": R["root"], "included": {}}))
            c.append(("vi_root_alone_included_null", {"root": R["root"], "included": None}))
            return c
        for name, _ in copies(b.R()):
            R = b.R()
            cp = dict(copies(R))[name]
            nR = model.name_of(R)
            b.s.ch.send_frame(cbor.encode(cp))
            b.s.send(R)
            evs = []
            for _ in range(2):
                ev = b.s.next(S.T_RESPONSE)
                evs.append(ev)
                if ev[0] != "response":
                    break
            resp = [e[1] for e in evs if e[0] == "response"]
            # matched by `request`, not by arrival order: §4.8 lets a peer process the two frames concurrently and
            # §6.11 (b) routes responses irrespective of receive order. The copy's refusal names nothing; R's names R
            refusal = next((x for x in resp if x.request is None), None)
            rR = next((x for x in resp if x.request == nR and x.status == 200), None)
            refused = refusal is not None and unnamed(refusal, 400, "invalid_request")
            o = {"events": [e[1].summary() if e[0] == "response" else {"event": e[0]} for e in evs]}
            if len([x for x in resp if x.request == nR and x.status == 200]) == 2:
                o["note"] = "the copy was answered 200 named R: a decode that drops the extra key"
            ok = refused and rR is not None and rR.signed and b.ok(rR, R)
            arms.append((name, "PASS" if ok else "FAIL", o))
            b.fresh()
        R = b.R()
        rc = b.s.call(R)
    finally:
        b.close()
    return arms_result(arms, ctl(True, b.ok(rc, R), S.ev_summary(rc)),
                       "each copy 400 invalid_request naming nothing; then R 200 named R")


def _x_entry():
    return {"data": {}, "content_hash": b"\x00" + secrets.token_bytes(32)}      # no `type`: fails the entity test


@item("CORE-BOUNDARY-CAUSE-MAJOR-1", SEC, "session_layer/session_amend_d4_cause_major")
def boundary_cause_major(ctx):
    b = Bench(ctx, "causemajor")
    arms = []
    try:
        for name, x_before in (("a_X_sorts_before_Y", True), ("b_X_sorts_after_Y", False)):
            kx, ky = sorted([b"\x00" + secrets.token_bytes(32) for _ in range(2)])
            if not x_before:
                kx, ky = ky, kx
            R = b.R()
            R["included"][kx] = _x_entry()
            R["included"][ky] = foreign_entity("Y")
            arms.append((name,) + score_unnamed(b.env(R), 400, "invalid_request"))
            b.fresh()
        R = b.R()
        R["included"][b"\x00" + secrets.token_bytes(32)] = _x_entry()
        rx = b.env(R)
        b.fresh()
        R = b.R()
        R["included"][b"\x00" + secrets.token_bytes(32)] = foreign_entity("Y")
        ry = b.env(R)
    finally:
        b.close()
    differed = unnamed(rx, 400, "invalid_request") and unnamed(ry, 400, "hash_mismatch")
    return arms_result(arms, ctl(True, differed, {"X_alone": obs(rx), "Y_alone": obs(ry)}),
                       "the entity test over every entity before any key binding: 400 invalid_request")


@item("CORE-BOUNDARY-MALFORMED-HASH-WINS-1", SEC, "session_layer/session_amend_d12_malformed_hash_wins")
def boundary_malformed_hash_wins(ctx):
    b = Bench(ctx, "malformedwins")
    arms = []
    try:
        for name, mlen in (("a_M_32_bytes_sorts_before", 32), ("b_M_34_bytes_sorts_after", 34)):
            R = b.R()
            R["included"][_h04(33)] = foreign_entity("U")
            R["included"][b"\x00" + secrets.token_bytes(mlen - 1)] = foreign_entity("M")
            arms.append((name,) + score_unnamed(b.env(R), 400, "invalid_request"))
            b.fresh()
        R = b.R()
        R["included"][_h04(33)] = foreign_entity("U")
        ru = b.env(R)
        b.fresh()
        R = b.R()
        R["included"][b"\x00" + secrets.token_bytes(31)] = foreign_entity("M")
        rm = b.env(R)
    finally:
        b.close()
    differed = unnamed(ru, 400, "unsupported_content_hash_format") and unnamed(rm, 400, "invalid_request")
    return arms_result(arms, ctl(True, differed, {"U_alone": obs(ru), "M_alone": obs(rm)}),
                       "a malformed hash wins over an unsupported one: 400 invalid_request")


# ---------------------------------------------------------------- member types

@item("CORE-MEMBER-TYPES-BEFORE-SIGNATURE-1", SEC, "session_layer/session_fold_member_types_before_signature")
def member_types_before_signature(ctx):
    b = Bench(ctx, "mtbs")
    A = ctx.ident
    arms, cobs, live = [], {}, True
    try:
        for name, member in (("i_uri_integer", "uri"), ("ii_audience_integer", "audience"),
                             ("iii_deliver_to_integer", "deliver_to")):
            e = with_bad_sig(reroot(b.s, b.R(), A, **{member: 7}), A)
            arms.append((name,) + score_named(b.env(e), e, 400, "invalid_request"))
            b.fresh()
            ev = reroot(b.s, b.R(), A, **{member: 7})
            rv = b.env(ev)
            b.fresh()
            cobs[name] = {"mistyped_valid_signature": obs(rv)}
            live = live and named(rv, ev, 400, "invalid_request")
        eb = with_bad_sig(b.R(), A)
        rb = b.env(eb)
        cobs["well_typed_bad_signature"] = obs(rb)
        live = live and named(rb, eb, 401, "authentication_failed")
    finally:
        b.close()
    return arms_result(arms, ctl(True, live, cobs), "a mistyped member refused at member types, before the signature")


@item("CORE-MEMBER-TYPES-DEPTH-1", SEC, "session_layer/session_amend_d2_member_types_depth")
def member_types_depth(ctx):
    b = Bench(ctx, "mtdepth")
    A = ctx.ident
    arms = []
    try:
        for name, res in (("i_targets_5", {"targets": 5}), ("ii_exclude_no_targets", {"exclude": []}),
                          ("iii_targets_entry_not_text", {"targets": [5]})):
            e = reroot(b.s, b.R(), A, resource=res)
            r = b.env(e)
            out, o = score_named(r, e, 400, "invalid_request")
            arms.append((name, out, o))
            b.fresh()
        e1 = b.R()
        r1 = b.s.call(e1)
        e2 = reroot(b.s, b.R(), A, resource={"targets": [b.P], "exclude": []})
        r2 = b.s.call(e2)
    finally:
        b.close()
    return arms_result(arms, ctl(True, b.ok(r1, e1) and b.ok(r2, e2), {"targets_P": S.ev_summary(r1),
                                                                        "targets_P_exclude_empty": S.ev_summary(r2)}),
                       "resource typed through system/protocol/resource-target: 400 invalid_request, named")


@item("CORE-MEMBER-PARAMS-ENTITY-1", SEC, "session_layer/session_amend_d2_member_types_depth")
def member_params_entity(ctx):
    b = Bench(ctx, "paramsentity")
    try:
        e = reroot(b.s, b.R(), ctx.ident, params={})
        r = b.env(e)
        b.fresh()
        R = b.R()
        rc = b.s.call(R)
    finally:
        b.close()
    out, o = score_named(r, e, 400, "invalid_request")
    return Result(out, "params {}: 400 invalid_request, named" if out == "PASS" else "params {} not refused 400 "
                  "invalid_request named", o, ctl(True, b.ok(rc, R), S.ev_summary(rc)))


@item("CORE-MEMBER-PARAMS-HASH-1", SEC, "session_layer/session_amend_d2_member_types_depth")
def member_params_hash(ctx):
    b = Bench(ctx, "paramshash")
    try:
        bad = dict(get_params(), content_hash=b"\x00" + secrets.token_bytes(32))
        e = reroot(b.s, b.R(), ctx.ident, params=bad)
        r = b.env(e)
        b.fresh()
        R = b.R()
        rc = b.s.call(R)
    finally:
        b.close()
    out, o = score_named(r, e, 400, "invalid_request")
    if isinstance(r, S.Response) and r.status == 500:
        o["note"] = "never 500"
    return Result(out, "a params whose hash does not bind: 400 invalid_request, named" if out == "PASS" else
                  "not 400 invalid_request named", o, ctl(True, b.ok(rc, R), S.ev_summary(rc)))


@item("CORE-MEMBER-PARAMS-FORMAT-1", SEC, "format_agility/params_content_hash_unrun_format_400_unsupported_content_hash_format "
      "(arm f), format_agility/params_unrun_format_with_a_malformed_member_400_invalid_request (arms mu, mt), "
      "format_agility/connect_params_unrun_format_400_unsupported_content_hash_format (arm c)")
def member_params_format(ctx):
    """§5.2 How deep member types goes, §4.7 step 1a: a params whose content_hash is under a format the peer does not
    run is 400 unsupported_content_hash_format, never a hash that does not bind; a mistyped member wins over it."""
    from .s311 import F2
    b = Bench(ctx, "paramsfmt")
    A = ctx.ident
    res, cres = {}, {}
    try:
        unrun = dict(get_params(), content_hash=F2())
        unbound = dict(get_params(), content_hash=b"\x00" + secrets.token_bytes(32))
        for k, over in (("f", {}), ("mu", {"uri": 5}), ("mt", {"resource": {"targets": 5}})):
            e = reroot(b.s, b.R(), A, params=unrun, **over)
            res[k] = (b.env(e), e)
            b.fresh()
        e = reroot(b.s, b.R(), A, params=unbound)
        cres["f"] = (b.env(e), e)
        b.fresh()
        # (c) the connect path: a bare renew on the established session (§4.7 step 1a)
        for key, prm in (("c", unrun), ("c_ctl", unbound)):
            env = b.s.renew(data_over={"params": dict(S.empty_params(), content_hash=prm["content_hash"])})
            (res if key == "c" else cres)["c"] = (b.env(env), env)
            b.fresh()
    finally:
        b.close()
    fmt, inv = (400, "unsupported_content_hash_format"), (400, "invalid_request")
    arms, own = [], {}
    for k, want in (("f", fmt), ("mu", inv), ("mt", inv), ("c", fmt)):
        arms.append((k,) + score_named(res[k][0], res[k][1], *want))
    # (f), (c): the same request with a SHA-256 params hash that does not bind -> 400 invalid_request, named: only the
    # format code differs. (mu), (mt): (f) is the control, a well-typed request with the same params -> (f)'s answer
    own["f"] = "differed" if score_named(cres["f"][0], cres["f"][1], *inv)[0] == "PASS" else "same"
    own["c"] = "differed" if score_named(cres["c"][0], cres["c"][1], *inv)[0] == "PASS" else "same"
    f_fmt = score_named(res["f"][0], res["f"][1], *fmt)[0] == "PASS"
    own["mu"] = own["mt"] = "differed" if f_fmt else "same"
    return arms_result(arms, ctl(True, all(v == "differed" for v in own.values()),
                                 {k: S.ev_summary(v[0]) for k, v in cres.items()}),
                       "an unrun-format params is 400 unsupported_content_hash_format, and a mistyped member wins",
                       arm_controls=own)


@item("CORE-MEMBER-STATED-MINIMUMS-1", SEC, "session_layer/session_amend_d11_stated_minimums_member_types")
def member_stated_minimums(ctx):
    b = Bench(ctx, "minimums")
    A = ctx.ident
    arms = []
    try:
        e = reroot(b.s, b.R(), A, resource={"targets": []})
        arms.append(("i_targets_empty",) + score_named(b.env(e), e, 400, "invalid_request"))
        b.fresh()
        e = reroot(b.s, b.R(), A, request_id="")
        arms.append(("ii_request_id_empty",) + score_named(b.env(e), e, 400, "invalid_request"))
        b.fresh()
        ec = reroot(b.s, b.R(), A, resource={"targets": [b.P], "exclude": [b.P]})
        rc = b.env(ec)
        R = b.R()
        rr = b.s.call(R)
    finally:
        b.close()
    differed = named(rc, ec, 400, "path_required") and b.ok(rr, R)
    return arms_result(arms, ctl(True, differed, {"targets_P_exclude_P": obs(rc), "R": S.ev_summary(rr)}),
                       "targets: [] and request_id: \"\" refused at member types, named")


@item("CORE-MEMBER-REQUIRED-ABSENT-1", SEC, "session_layer/session_member_types_absent_required_member_invalid_request")
def member_required_absent(ctx):
    b = Bench(ctx, "required")
    A = ctx.ident
    arms = []
    try:
        for m in ("request_id", "uri", "operation", "params"):
            e = reroot(b.s, b.R(), A, **{m: DEL})
            arms.append((m,) + score_named(b.env(e), e, 400, "invalid_request"))
            b.fresh()
        R = b.R()
        rr = b.s.call(R)
    finally:
        b.close()
    return arms_result(arms, ctl(True, b.ok(rr, R), {"R": S.ev_summary(rr)}),
                       "request_id, uri, operation, params each absent: 400 invalid_request at member types, named")


@item("CORE-MEMBER-EXTENSION-NOT-CORE-1", SEC, "session_layer/session_amend_d9_extension_member_not_core_typed")
def member_extension_not_core(ctx):
    b = Bench(ctx, "extmember")
    A = ctx.ident
    arms = []
    try:
        # check set 0.10: arm (i), `deliver_token` given an integer, is withdrawn from the arms — at 0.8.4.14 §3.2
        # declares `deliver_token` (`system/hash`); whether member types judges it is CSF-130 (open), so it is only
        # recorded beside the negative control below, never required by it.
        for name, member in (("ii_undefined_member_integer", "py_ecp_undefined_member"),):
            e = with_bad_sig(reroot(b.s, b.R(), A, **{member: 7}), A)
            r = b.env(e)
            out, o = score_named(r, e, 401, "authentication_failed")
            if isinstance(r, S.Response) and r.status == 400:
                o["note"] = "never 400: core member types does not judge a member §3.2 does not declare"
            arms.append((name, out, o))
            b.fresh()
        eu = with_bad_sig(reroot(b.s, b.R(), A, uri=7), A)
        ru = b.env(eu)
        b.fresh()
        ed = with_bad_sig(reroot(b.s, b.R(), A, deliver_token=7), A)
        rd = b.env(ed)
        b.fresh()
        eb = with_bad_sig(b.R(), A)
        rb = b.env(eb)
        b.fresh()
        ev = reroot(b.s, b.R(), A, py_ecp_undefined_member=7)
        rv = b.s.call(ev)
    finally:
        b.close()
    # `deliver_token`'s answer is recorded, not required: whether §5.2's member types judges it (§3.2 declares it,
    # `meaning: EXTENSION-INBOX`; §5.2 names `uri`, `operation`, `audience`, `deliver_to`) is CSF-130, open.
    differed = (named(ru, eu, 400, "invalid_request") and named(rb, eb, 401, "authentication_failed")
                and b.ok(rv, ev))
    return arms_result(arms, ctl(True, differed, {"uri_integer_bad_signature": obs(ru),
                                                  "deliver_token_integer_bad_signature": obs(rd),
                                                  "bad_signature_alone": obs(rb),
                                                  "ii_valid_signature": S.ev_summary(rv)}),
                       "an undeclared member is not typed by core: the signature's 401")


# ---------------------------------------------------------------- signatures: any candidate

class _Unplaceable(Skip):
    """The genuine signature's key sits so near one end of the key order that no random extra one lands beyond it.
    A property of that one key, not of the peer: the caller rebuilds the genuine signature and tries again."""


def _place(make, key_of, genuine_key, before):
    """Call make() until the entity it returns has a canonical included-key position before/after genuine_key."""
    for _ in range(4000):
        e = make()
        k = key_of(e)
        if (cbor.key_order([cbor.encode(k), cbor.encode(genuine_key)])[0] == cbor.encode(k)) == before:
            return e
    raise _Unplaceable("suite: could not place an extra signature %s the genuine one" % ("before" if before else "after"))


@item("CORE-SIGNATURE-ANY-AUTHOR-1", SEC, "session_layer/session_amend_d5_any_author_signature_suffices")
def signature_any_author(ctx):
    b = Bench(ctx, "anyauthor")
    A = ctx.ident
    arms = []

    def extra_for(kind, root_h, gk, before, extra_peer):
        if kind == "i_signer_A_invalid":
            return _place(lambda: A.signature_entity(root_h, sig=secrets.token_bytes(64)),
                          lambda x: x["content_hash"], gk, before)
        if kind == "ii_signer_B_invalid":
            Bi = ctx.ident2
            extra_peer.append(Bi.peer)
            return _place(lambda: Bi.signature_entity(root_h, sig=secrets.token_bytes(64)),
                          lambda x: x["content_hash"], gk, before)
        holder = {}

        def mk():
            Bi = model.Identity(secrets.token_bytes(32))
            holder["B"] = Bi
            return Bi.signature_entity(root_h)
        e = _place(mk, lambda x: x["content_hash"], gk, before)
        extra_peer.append(holder["B"].peer)
        return e

    try:
        for kind in ("i_signer_A_invalid", "ii_signer_B_invalid", "iii_signer_B_valid"):
            for before in (True, False):
                for attempt in range(5):
                    R = b.R()
                    n_before = model.name_of(R)
                    root_h = R["root"]["content_hash"]
                    gk = sig_key(R, root_h, A.hash)
                    extra_peer = []
                    try:
                        e = extra_for(kind, root_h, gk, before, extra_peer)
                        break
                    except _Unplaceable:
                        if attempt == 4:
                            raise
                        # a fresh R carries a fresh genuine signature, and with it a fresh key position
                R["included"][e["content_hash"]] = e
                for pe in extra_peer:
                    R["included"][pe["content_hash"]] = pe
                r = b.s.call(R)
                ok = S.answered_ok(r) and r.request == model.name_of(R) and r.request != n_before and \
                    r.result.get("content_hash") == b.E["content_hash"]
                arms.append(("%s_%s" % (kind, "before" if before else "after"), "PASS" if ok else "FAIL",
                             S.ev_summary(r)))
        R = b.R()
        root_h = R["root"]["content_hash"]
        del R["included"][sig_key(R, root_h, A.hash)]
        f = A.signature_entity(root_h, sig=secrets.token_bytes(64))
        R["included"][f["content_hash"]] = f
        rc = b.s.call(R)
    finally:
        b.close()
    return arms_result(arms, ctl(True, S.refused_as(rc, 401, "authentication_failed"), S.ev_summary(rc)),
                       "any verifying signature by the author suffices; each envelope answered and named")


class LinkBench(Bench):
    """§3.5 CORE-SIGNATURE-ANY-LINK-1 setup: A delegates child C from G to B, signed by A; requests authored by B,
    capability C, chain G -> C with every link's identity and signature, expires_at; carried on A's session."""

    def __init__(self, ctx, tag, grantee=None):
        super().__init__(ctx, tag)
        try:
            delegable(self.s)
            self.entry = tree_entry_covering(self.s, "get", self.P)     # the children grant get on P only
            self.B = ctx.ident2
            self.grantee = grantee
            self.C, self.Csig = self.child(self.B.hash if grantee is None else grantee)
        except Exception:
            self.s.close()
            raise

    def child(self, grantee_hash):
        return child_of_G(self.s, self.ctx.ident, grantee_hash,
                          [narrowed(self.entry, ["get"])])

    def req(self, C=None, Csig=None, extra=()):
        C, Csig = (C or self.C), (Csig if Csig is not None else self.Csig)
        inc = [C, self.ctx.ident.peer] + ([Csig] if Csig else []) + list(extra)
        return honest_R(self.s, self.P, ident=self.B, capability=C["content_hash"], extra_included=inc)


@item("CORE-SIGNATURE-ANY-LINK-1", SEC, "session_layer/session_amend_f159_any_link_signature_suffices")
def signature_any_link(ctx):
    # The genuine signatures are fixed by the setup (the peer's over its token, A's over C). One that sits at an end of
    # the key order leaves an arm unplaceable; a fresh setup gives fresh ones.
    for attempt in range(3):
        try:
            return _signature_any_link_once(ctx)
        except _Unplaceable:
            if attempt == 2:
                raise


def _signature_any_link_once(ctx):
    b = LinkBench(ctx, "anylink")
    A, D = ctx.ident, ctx.ident4
    arms = []
    try:
        R0 = b.req()
        r0 = b.s.call(R0)
        if not b.ok(r0, R0):
            raise Skip("setup: the request authored by B under G -> C was not answered 200: %r" % (S.ev_summary(r0),))
        g = b.s.token
        p_hash = b.s.responder["content_hash"]
        for target_name, target, granter_hash, granter_ident in (("C", b.C, A.hash, A), ("G", g, p_hash, None)):
            for kind in ("i_granter_invalid", "ii_D_valid"):
                for before in (True, False):
                    R = b.req()
                    gk = sig_key(R, target["content_hash"], granter_hash)
                    th = target["content_hash"]
                    extra = []
                    if kind == "i_granter_invalid":
                        e = _place(lambda: model.entity("system/signature", {"target": th, "signer": granter_hash,
                                                                             "signature": secrets.token_bytes(64)}),
                                   lambda x: x["content_hash"], gk, before)
                    else:
                        holder = {}

                        def mk():
                            Di = model.Identity(secrets.token_bytes(32))
                            holder["D"] = Di
                            return Di.signature_entity(th)
                        e = _place(mk, lambda x: x["content_hash"], gk, before)
                        extra = [holder["D"].peer]
                    R["included"][e["content_hash"]] = e
                    for pe in extra:
                        R["included"][pe["content_hash"]] = pe
                    r = b.s.call(R)
                    ok = S.answered_ok(r) and r.request == model.name_of(R) and \
                        r.result.get("content_hash") == b.E["content_hash"]
                    arms.append(("%s_%s_%s" % (target_name, kind, "before" if before else "after"),
                                 "PASS" if ok else "FAIL", S.ev_summary(r)))
        forged = model.entity("system/signature", {"target": b.C["content_hash"], "signer": A.hash,
                                                   "signature": secrets.token_bytes(64)})
        Rc = b.req(Csig=forged)
        rc = b.s.call(Rc)
    finally:
        b.close()
    # The control shows the arms' 200 rests on a verifying signature: a refusal does that. The same input is arm (n),
    # scored on the code the chain step gives a link no signature by whose granter verifies (§5.2)
    arms.append(("n", "PASS" if S.refused_as(rc, 403, "capability_denied") else "FAIL", S.ev_summary(rc)))
    return arms_result(arms, ctl(True, S.refused_coded(rc), S.ev_summary(rc)),
                       "any verifying signature by a link's granter suffices, and none is 403 capability_denied",
                       arm_controls={"C": "differed" if S.refused_coded(rc) else "same",
                                     "G": "differed" if S.refused_coded(rc) else "same", "n": "differed"})  # (n) against R0, 200 by setup


@item("CORE-DISPATCH-ZERO-GRANTEE-1", SEC, "session_layer/session_amend_f135_zero_grantee_401")
def dispatch_zero_grantee(ctx):
    b = LinkBench(ctx, "zerograntee")
    D = ctx.ident4
    try:
        C0, C0sig = b.child(b"\x00" * 33)
        R = b.req(C0, C0sig)
        r = b.s.call(R)
        Rb = b.req()
        rb = b.s.call(Rb)
        Cd, Cdsig = b.child(D.hash)
        Rd = b.req(Cd, Cdsig, extra=[D.peer])
        rd = b.s.call(Rd)
    finally:
        b.close()
    out = "PASS" if S.refused_as(r, 401, "unresolvable_grantee") else "FAIL"
    differed = b.ok(rb, Rb) and S.refused_as(rd, 403, "capability_denied")
    return Result(out, "a ZERO_HASH leaf grantee: 401 unresolvable_grantee, named" if out == "PASS" else
                  "not 401 unresolvable_grantee named", S.ev_summary(r),
                  ctl(True, differed, {"granted_to_B": S.ev_summary(rb), "granted_to_D": S.ev_summary(rd)}))


@item("CORE-DISPATCH-UNSUPPORTED-OPERATION-1", SEC, "connectivity/unsupported_operation_on_registered_handler")
def dispatch_unsupported_operation(ctx):
    b = Bench(ctx, "unsupop")
    try:
        op = "py-ecp-undefined-" + secrets.token_hex(4)
        p = b.s.responder_peer_id
        # §9.1: the row MUST be driven with a grant that COVERS the probed operation: handler, operation AND P
        if not covers(b.s.token["data"], p, p, "system/tree", op, b.P):
            raise Skip("precondition: G does not cover system/tree operation %s at P (%s), read from G: %r"
                       % (op, b.P, b.s.token["data"].get("grants")))
        e = honest_R(b.s, b.P, operation=op)
        r = b.s.call(e)
        R = b.R()
        rc = b.s.call(R)
    finally:
        b.close()
    o = dict(S.ev_summary(r), operation=op)
    out = "PASS" if S.refused_as(r, 501, "unsupported_operation") else "FAIL"
    return Result(out, "an operation system/tree does not implement, under a covering grant: 501 unsupported_operation"
                  if out == "PASS" else "not 501 unsupported_operation named", o, ctl(True, b.ok(rc, R), S.ev_summary(rc)))


@item("CORE-DISPATCH-HANDLER-NOT-FOUND-1", SEC, "connectivity/handler_not_found_on_unregistered_path")
def dispatch_handler_not_found(ctx):
    b = Bench(ctx, "nohandler")
    try:
        idx = b.s.call(b.s.authored("system/tree", "get", {"targets": ["system/handler/"]}, get_params(),
                                    expires_at=S.now_ms() + 3600 * 1000))
        if not (S.answered_ok(idx) and isinstance(idx.result.get("data"), dict)):
            raise Skip("precondition: the handler index (system/handler/) is not readable under G: %r" % (S.ev_summary(idx),))
        entries = idx.result["data"].get("entries")
        names = sorted(entries.keys()) if isinstance(entries, dict) else []
        uri = "py-ecp-nohandler-%s/x" % secrets.token_hex(4)
        # not-applicable only where a registered pattern resolves the probe (§3.3: a catch-all, at which "no
        # unregistered path exists"); a pattern such as `foo/*` does not, and leaves the row measured
        catch = resolving_patterns(names, uri)
        if catch:
            return Result("not-applicable", "a catch-all is registered (§3.3 Exception — the total handler): %r" % catch,
                          {"index": names, "probe_uri": uri},
                          ctl(False, None, None, "not run: the declared not-applicable condition"))
        e = b.s.authored(uri, "get", None, get_params(), expires_at=S.now_ms() + 3600 * 1000)
        r = b.s.call(e)
        R = b.R()
        rc = b.s.call(R)
    finally:
        b.close()
    out = "PASS" if S.refused_as(r, 404, "handler_not_found") else "FAIL"
    return Result(out, "a local path with no handler: 404 handler_not_found, named" if out == "PASS" else
                  "not 404 handler_not_found named", dict(S.ev_summary(r), uri=uri, index=names),
                  ctl(True, b.ok(rc, R), S.ev_summary(rc)))
