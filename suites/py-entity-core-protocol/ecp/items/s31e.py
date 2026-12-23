"""Check-set §3.1 and §3.2 (0.10, reading ENTITY-CORE-PROTOCOL.md 0.8.4.14 and ENTITY-CHANNEL-ECS.md 1.3) — the `ecs`
exchange and its transport messages, over ecp/ecs.py. The §3.1 items whose binding is `any` (transport messages,
close) are in s31.py and run over `ecs` too, sealing what they send.

Every item here dials the peer's `ecs` address, so it runs only under `-channel ecs`; under another channel it is
SKIP, naming that precondition. "Closed with no byte" is the §3.1 head's: EOF with zero bytes within the window
(S.W_CLOSE); a byte is FAIL; a connection still open and silent at the window is `inconclusive`.
"""

import secrets
import socket
import time

from .. import cbor, chachapoly, ecs, mlkem, model, plain, session as S, x25519
from . import Result, Skip, arms_result, ctl, item

U = [b"Noise_cnf_unknown_%d" % i for i in range(16)]       # well-formed suite names no peer runs


def _need_ecs(ctx):
    if getattr(ctx, "channel", "plain") != "ecs":
        raise Skip("precondition: the run's channel is %r; this item dials the peer's ecs address (-channel ecs)"
                   % getattr(ctx, "channel", "plain"))


def _conn(ctx):
    return plain.Conn(ctx.addr, S.T_CONNECT)


def _m1():
    hs = ecs.Initiator(b"")
    return hs.m1()


def _flight(names, m1=None, prefix=None):
    off = ecs.offer_bytes(names)
    if prefix is not None:
        off = prefix + off[len(ecs.MAGIC):]
    m1 = _m1() if m1 is None else m1
    return off + len(m1).to_bytes(2, "big") + m1


def _answer(conn, n=1, window=None):
    """Up to n bytes, then whether the transport ended: ('closed', b'') | ('bytes', got, ended) | ('open', b'')."""
    w = window if window is not None else S.W_CLOSE
    got = conn.read_exact(n, time.monotonic() + w)
    if got is None:
        rest = bytes(conn.buf)
        if rest:
            return "bytes", rest
        return ("closed", b"") if conn.eof else ("open", b"")
    return "bytes", got


def _closed_no_byte(ctx, data, half_close=False):
    c = _conn(ctx)
    try:
        c.send(data)
        if half_close:
            try:
                c.sock.shutdown(socket.SHUT_WR)
            except OSError:
                pass
        st, got = _answer(c, 1)
    finally:
        c.close()
    obs = {"answer": st, "first_bytes": got[:8].hex()}
    return {"closed": "PASS", "bytes": "FAIL", "open": "inconclusive"}[st], obs


def _first_byte(ctx, data):
    c = _conn(ctx)
    try:
        c.send(data)
        st, got = _answer(c, 1)
        return got[0] if st == "bytes" else st
    finally:
        c.close()


def _then_eof(conn):
    st, extra = conn.wait_eof(time.monotonic() + S.W_CLOSE)
    return st == "eof" and not extra, {"after": st, "extra_bytes": len(extra)}


# ================================================================ the listener and the exchange

@item("CORE-CHANNEL-TCP-ECS-1", "3.1", "connectivity/tcp_connect")
def channel_tcp_ecs(ctx):
    _need_ecs(ctx)
    c = _conn(ctx)
    try:
        c.send(_flight([ecs.SUITE]))
        b = c.read_exact(3, time.monotonic() + S.T_FIRST)
    finally:
        c.close()
    ok = b is not None and b[0] == 0x00 and int.from_bytes(b[1:3], "big") == ecs.M2_LEN
    out, cobs = _closed_no_byte(ctx, _flight([ecs.SUITE], prefix=b"ECS\x02"))
    return Result("PASS" if ok else "FAIL",
                  "the TCP connection was accepted and answered 0x00 ‖ len16(M2)" if ok else
                  "the ecs flight 1 was not answered 0x00 ‖ len16 = 1,152",
                  {"first_bytes": b.hex() if b else None}, ctl(True, out == "PASS", dict(cobs, drive="version 0x02")))


@item("CORE-ECS-EK-CHECK-1", "3.1", "session_layer/session_ek_modulus_check_closed_no_byte")
def ecs_ek_check(ctx):
    _need_ecs(ctx)
    hs = ecs.Initiator(b"")
    m1 = hs.m1()
    e, ek = m1[:32], bytearray(m1[32:])
    first, last = bytearray(ek), bytearray(ek)
    first[0] = 0xFF                                   # coefficient 0 = bits 0..11 -> 0xFFF
    first[1] |= 0x0F
    last[1150] |= 0xF0                                # coefficient 767 = bits 9204..9215 -> 0xFFF
    last[1151] = 0xFF
    assert not mlkem.ek_check(bytes(first)) and not mlkem.ek_check(bytes(last)) and mlkem.ek_check(bytes(ek))
    arms = []
    for name, bad in (("first", first), ("last", last)):
        out, o = _closed_no_byte(ctx, _flight([ecs.SUITE], m1=e + bytes(bad)))
        arms.append((name, out, o))
    ctrl = _first_byte(ctx, _flight([ecs.SUITE], m1=e + bytes(ek)))
    return arms_result(arms, ctl(True, ctrl == 0x00, {"valid_ek_first_byte": ctrl}),
                       "an ek failing FIPS 203 §7.2's check was closed with no byte")


@item("CORE-ECS-NO-SUITE-1", "3.1", "session_layer/session_no_common_suite_ff")
def ecs_no_suite(ctx):
    _need_ecs(ctx)
    arms = []
    for name, names in (("a", [U[0]]), ("b", [U[1], U[2]])):
        c = _conn(ctx)
        try:
            c.send(_flight(names, m1=secrets.token_bytes(16)))
            st, got = _answer(c, 1)
            ended, o = _then_eof(c) if st == "bytes" else (False, {})
        finally:
            c.close()
        ok = st == "bytes" and got == b"\xff" and ended
        arms.append((name, "PASS" if ok else ("inconclusive" if st == "open" else "FAIL"),
                     dict(o, answer=st, first_bytes=got.hex())))
    ctrl = _first_byte(ctx, _flight([U[0], ecs.SUITE], m1=secrets.token_bytes(16)))
    return arms_result(arms, ctl(True, ctrl == 0x01, {"offer_U_floor_first_byte": ctrl}),
                       "offered only suites it does not run: 0xFF, then the transport ended")


def _hello_ok(ch):
    ev = ch.next_event(time.monotonic() + S.T_FIRST)
    if ev[0] != "frame":
        return False, {"first_frame": ev[0]}
    env, viol, err = S.decode_frame(ev[1])
    if env is None:
        return False, {"first_frame": "undecodable: %s" % err}
    j = S.judge_first_frame(env, ch.binding, "ecs", None)
    return all(v[0] for v in j.values()), {k: v[1] for k, v in j.items() if not v[0]}


@item("CORE-ECS-RETRY-1", "3.1", "session_layer/session_retry_under_first_supported_suite")
def ecs_retry(ctx):
    _need_ecs(ctx)
    arms, selfcheck = [], []
    for name, names, m1, k in (("a", [U[0], ecs.SUITE], secrets.token_bytes(16), 1),
                               ("b", [U[1], U[2], ecs.SUITE], _m1(), 2)):
        ch = ecs.Channel(ctx.addr, offer=names, timeout=S.T_CONNECT, first_m1=m1)
        try:
            opened = ch.open(time.monotonic() + S.T_FIRST)
            o = {"flight2": ch.flight2}
            ok = opened and ch.flight2 == ("retry", k)
            if opened:
                h_ok, why = _hello_ok(ch)
                o["first_frame_judged"] = why or "ok"
                ok = ok and h_ok
                # self-check: the same M2' under P without k fails a tag
                alt = ecs.Initiator(ch.prologue[:-1], keys=ch.hs.keys())
                alt.m1()
                try:
                    alt.read_m2(ch.m2)
                    selfcheck.append(False)
                except ecs.HandshakeFailed:
                    selfcheck.append(True)
        finally:
            ch.close()
        arms.append((name, "PASS" if ok else "FAIL", o))
    ctrl = _first_byte(ctx, _flight([ecs.SUITE, U[0]]))
    return arms_result(arms, ctl(True, ctrl == 0x00 and bool(selfcheck) and all(selfcheck),
                                 {"offer_floor_U_first_byte": ctrl, "m2_under_P_without_k_fails": selfcheck}),
                       "retry k for the first supported suite, and the handshake completed under P ‖ k")


@item("CORE-ECS-MALFORMED-FLIGHT-1", "3.1", "session_layer/session_wrong_length_m1_closed_no_byte, session_layer/session_suite_name_space_closed_no_byte")
def ecs_malformed_flight(ctx):
    _need_ecs(ctx)
    F = ecs.SUITE
    m1 = _m1()
    good = _flight([F], m1=m1)
    arms_in = [
        ("1_version", _flight([F], prefix=b"ECS\x02")),
        ("2_n0", ecs.MAGIC + b"\x00" + len(m1).to_bytes(2, "big") + m1),
        ("3_n17", _flight(U + [F])),
        ("4_empty_name", _flight([b"", F])),
        ("5_name_65", _flight([b"N" * 65, F])),
        ("6_space", _flight([b"Noise cnf", F])),
        ("7_del", _flight([b"Noise\x7fcnf", F])),
        ("8_duplicate", _flight([F, F])),
        ("10_m1_1215", ecs.offer_bytes([F]) + (1215).to_bytes(2, "big") + m1[:1215]),
        ("11_m1_1217", ecs.offer_bytes([F]) + (1217).to_bytes(2, "big") + m1 + b"\x00"),
    ]
    arms = []
    for name, data in arms_in:
        out, o = _closed_no_byte(ctx, data)
        arms.append((name, out, o))
    cut = ecs.MAGIC + b"\x01" + bytes([len(F)]) + F[:20]
    out, o = _closed_no_byte(ctx, cut, half_close=True)
    # the item's stated limit: a truncated offer is knowable only when the stream ends, so a peer that ignores the
    # truncation and closes at the transport's end passes alike; the arm fails a peer that answers it with any byte
    o["limit"] = ("discriminates only a peer that sends a byte to a truncated offer; a peer that closes at the "
                  "stream's end passes whether or not it judged the truncation")
    arms.insert(8, ("9_truncated", out, o))
    ctrl = {"n16": _first_byte(ctx, _flight(U[:15] + [F])),
            "name_64": _first_byte(ctx, _flight([b"N" * 64, F])),
            "name_bounds": _first_byte(ctx, _flight([b"!cnf~", F])),
            "unmodified": _first_byte(ctx, good)}
    ok = ctrl == {"n16": 0x0F, "name_64": 0x01, "name_bounds": 0x01, "unmodified": 0x00}
    return arms_result(arms, ctl(True, ok, ctrl), "every malformed flight 1 was closed with no byte")


# ================================================================ transport messages

def _established(ctx):
    s = S.Session(ctx)
    why = s.establish(ctx.ident)
    if why:
        s.close()
        raise Skip("setup: an established ecs session: " + why)
    return s


@item("CORE-ECS-PROTECTION-1", "3.1", "session_layer/session_tampered_transport_ends_session")
def ecs_protection(ctx):
    _need_ecs(ctx)
    arms = []

    def ends(s, pre=b""):
        st, extra = s.ch.conn.wait_eof(time.monotonic() + S.W_CLOSE)
        o = {"after": st, "bytes": len(extra) + len(pre)}
        if extra:
            return "FAIL", o
        return ("PASS", o) if st == "eof" else ("inconclusive", o)

    def flip(t, at):
        b = bytearray(t)
        b[at] ^= 0x01
        return bytes(b)

    # (a) before authenticate: the authenticate's T with one ciphertext bit flipped, then it correctly sealed
    s = S.Session(ctx)
    try:
        why = s.ready()
        if why:
            raise Skip("setup: " + why)
        env, _ = s.build_auth(ctx.ident)
        ts = s.ch.seal_frame(S.encode_env(env))
        s.ch.conn.send(flip(ts[0], 2) + b"".join(ts[1:]))
        s.ch.conn.send(b"".join(s.ch.seal_frame(S.encode_env(env))))
        arms.append(("a",) + ends(s))
    finally:
        s.close()
    # (b)-(e) on an established session with nothing outstanding
    for name in ("b", "c", "d", "e"):
        s = _established(ctx)
        try:
            if name == "b":
                t = s.ch.seal_frame(S.encode_env(s.probe()))
                s.ch.conn.send(flip(t[-1], len(t[-1]) - 1))
            elif name == "c":
                t = s.ch.seal_frame(S.encode_env(s.probe()))
                s.ch.conn.send(b"".join(t))
                r = s.next(S.T_RESPONSE)
                if r[0] != "response":
                    raise Skip("setup: the first probe was not answered: %r" % (r,))
                s.ch.conn.send(b"".join(t))                     # the same T again: the wrong nonce
            elif name == "d":
                t1 = s.ch.seal_frame(S.encode_env(s.probe()))
                t2 = s.ch.seal_frame(S.encode_env(s.probe()))
                s.ch.conn.send(b"".join(t2) + b"".join(t1))
            else:
                s.ch.conn.send((16).to_bytes(2, "big") + secrets.token_bytes(16))
            s.ch.conn.send(b"".join(s.ch.seal_frame(S.encode_env(s.probe()))))
            arms.append((name,) + ends(s))
        finally:
            s.close()
    s = _established(ctx)
    try:
        rc = s.call(s.probe())
    finally:
        s.close()
    return arms_result(arms, ctl(True, S.answered_ok(rc), {"unaltered_probe": S.ev_summary(rc)}),
                       "every transport message that failed to decrypt ended the session with no byte")


@item("CORE-FIRSTFRAME-ECS-SEALED-1", "3.2", "session_layer/session_hello_is_first_frame_and_encrypted")
def firstframe_ecs_sealed(ctx):
    _need_ecs(ctx)
    ch = ecs.Channel(ctx.addr, timeout=S.T_CONNECT)
    try:
        if not ch.open(time.monotonic() + S.T_FIRST):
            raise Skip("setup: the ecs exchange did not complete: %r" % (ch.flight2,))
        key = ch.recv_c.k
        hdr = ch.conn.read_exact(2, time.monotonic() + S.T_FIRST)
        body = ch.conn.read_exact(int.from_bytes(hdr, "big"), time.monotonic() + S.T_FIRST) if hdr else None
        if body is None:
            return Result("FAIL", "no transport message followed M2", {}, ctl(False, None, None, "nothing to mutate"))
        raw = hdr + body
        try:
            pt = ch.recv_c.open(body)
        except chachapoly.TagError:
            pt = None
        o = {"len16": len(body), "opened_at_nonce_0": pt is not None}
        ok = pt is not None and pt[0] == ecs.DATA
        if ok:
            ch.fstream += pt[1:]
            h_ok, why = _hello_ok(ch)
            o["first_frame_judged"] = why or "ok"
            ok = h_ok
    finally:
        ch.close()
    flipped = bytearray(body)
    flipped[0] ^= 0x01
    try:
        ecs.Cipher(key).open(bytes(flipped))
        mutation_refused = False
    except chachapoly.TagError:
        mutation_refused = True
    clear = None
    try:
        n = int.from_bytes(raw[:4], "big")
        clear = cbor.decode(raw[4:4 + n]) if 4 + n <= len(raw) else None
    except Exception:
        clear = None
    not_clear = clear is None
    return Result("PASS" if ok else "FAIL",
                  "the first transport message opened at nonce 0 to DATA carrying the hello" if ok else
                  "the first transport message after M2 was not the hello sealed at nonce 0", o,
                  ctl(True, mutation_refused and not_clear,
                      {"one_bit_flipped_refused": mutation_refused, "not_a_frame_in_the_clear": not_clear}))
