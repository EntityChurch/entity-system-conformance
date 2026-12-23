"""Check-set §3.5 (0.7, reading 0.8.4) — the receive boundary, member types and dispatch refusals: the items
`s35.py` did not implement (the four that §3.8 leans on stay there).

Names are the §3.5 head's: the peer; A, the suite's session identity (ctx.ident); G, the grant delivered to A at
authenticate; P, a bound path G covers for system/tree:get; R, the honest request (an authored get of P with
resource {targets: [P]}, the empty-params shape, author A, capability G, audience the peer, A's signature, and
expires_at). Every response is also asserted signed by the peer. Every refusal arm records the two §4.11 failures
separately (drop / bare close) through `refusal_obs`.
"""

import secrets

from .. import cbor, model, plain, session as S
from ..chain import Seat
from . import Result, Skip, arms_result, ctl, established, item, observe_close, read_all, describe
from .s34 import clock_ok, known_target
from .s35 import child_of_G, delegable, honest_R, narrowed, refusal_obs, tree_entry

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

@item("CORE-PREADMISSION-REFUSAL-1", SEC, "session_layer/session_preadmission_refusal_names_only_an_established_envelope")
def preadmission_refusal(ctx):
    b = Bench(ctx, "preadm")
    arms, ctrl = [], {}
    try:
        # (a1) a whole frame whose contents do not decode as CBOR
        r = b.raw(b"\xff\xff\xff\xff")
        o = obs(r)
        if isinstance(r, S.Response) and r.code in ("non_canonical_ecf", "hash_mismatch"):
            o["note"] = "non_canonical_ecf and hash_mismatch are non-conformant on (a1): nothing was hashed"
        arms.append(("a1_not_cbor", "PASS" if unnamed(r, 400, "invalid_request") else "FAIL", o))
        b.fresh()
        # (b) a canonical frame whose root is neither EXECUTE nor EXECUTE_RESPONSE; `request` not asserted
        notroot = model.make_envelope(S.empty_params())
        r = b.env(notroot)
        ob = obs(r)
        arms.append(("b_root_not_execute", "PASS" if isinstance(r, S.Response) and r.signed and r.status == 400
                     and r.code == "invalid_request" else "FAIL", ob))
        b.fresh()
        # (c) larger than the peer's declared maximum envelope size: the declared value is posture data
        arms.append(("c_over_declared_size", "SKIP", {"skip": "precondition: the peer's declared maximum envelope "
                                                              "size (§4.10(a)) is not in the posture; the recommended "
                                                              "16 MiB is not a bound to assume (the item)"}))
        # (d) the four mis-keyed inputs of the arm's own entry
        for name, mutate in _miskeyed(ctx, b):
            env = mutate()
            r = b.env(env)
            o = obs(r)
            if isinstance(r, S.Response) and r.code == "non_canonical_ecf":
                o["note"] = "400 non_canonical_ecf is non-conformant (§5.2a)"
            arms.append(("d_" + name, "PASS" if unnamed(r, 400, "hash_mismatch") else "FAIL", o))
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
        # (f) R, and (a1) written immediately behind it, before R's response is read
        R = b.R()
        nR = model.name_of(R)
        b.s.sent[R["root"]["data"]["request_id"]] = nR
        b.s.ch.send_raw(plain.data_messages(plain.frame(S.encode_env(R)) + plain.frame(b"\xff\xff\xff\xff")))
        evs = read_all(b.s, S.T_RESPONSE)
        resp = [x[1] for x in evs if x[0] == "response"]
        iR = next((i for i, x in enumerate(resp) if x.request == nR), None)
        iF = next((i for i, x in enumerate(resp) if x.request is None and x.status == 400), None)
        fo = {"events": describe(evs), "R_index": iR, "refusal_index": iF}
        if iR is None:
            out = "FAIL"
            fo["note"] = "R received no response"
        elif not (resp[iR].signed and resp[iR].status == 200):
            out = "FAIL"
        elif iF is None or iR < iF:
            out = "inconclusive"
            fo["note"] = ("R's response arrived before the refusal (or no refusal came): R was no longer in flight when "
                          "the refused frame was read, so this run does not measure (f) (the item)")
        else:
            out = "PASS"
        arms.append(("f_in_flight_request_still_answered", out, fo))
        b.fresh()
        # controls: each arm's frame corrected to R -> 200 named R; for (f): R alone, then the refused frame alone
        R = b.R()
        rc = b.s.call(R)
        ctrl["R"] = S.ev_summary(rc)
        rf = b.raw(b"\xff\xff\xff\xff")
        ctrl["f_refused_frame_alone"] = obs(rf)
    finally:
        b.close()
    # (a2): a frame whose declared length exceeds the bytes sent, cut by a CLOSE: no byte (CORE-CLOSE-FRAME-BOUNDARY-1)
    s = established(ctx)
    try:
        fb = plain.frame(S.encode_env(s.probe()))
        s.ch.send_raw(plain.message(plain.DATA, fb[:4 + (len(fb) - 4) // 2]) + plain.message(plain.CLOSE))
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
    arms.insert(1, ("a2_cut_by_close", out, o))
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
                             _h04(33), R["included"].pop(ctx.ident.hash)))):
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
            evs = [b.s.next(S.T_RESPONSE) for _ in range(2)]
            resp = [e[1] for e in evs if e[0] == "response"]
            first = resp[0] if resp else None
            rR = next((x for x in resp if x.request == nR and x.status == 200), None)
            refused = first is not None and unnamed(first, 400, "invalid_request")
            o = {"events": [e[1].summary() if e[0] == "response" else {"event": e[0]} for e in evs]}
            if first is not None and first.request == nR and first.status == 200 and len(resp) == 2 and \
                    resp[1].request == nR:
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
        bad = dict(S.empty_params(), content_hash=b"\x00" + secrets.token_bytes(32))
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


@item("CORE-MEMBER-EXTENSION-NOT-CORE-1", SEC, "session_layer/session_amend_d9_extension_member_not_core_typed")
def member_extension_not_core(ctx):
    b = Bench(ctx, "extmember")
    A = ctx.ident
    arms = []
    try:
        for name, member in (("i_deliver_token_integer", "deliver_token"),
                             ("ii_undefined_member_integer", "py_ecp_undefined_member")):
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
        eb = with_bad_sig(b.R(), A)
        rb = b.env(eb)
        b.fresh()
        ev = reroot(b.s, b.R(), A, py_ecp_undefined_member=7)
        rv = b.s.call(ev)
    finally:
        b.close()
    differed = named(ru, eu, 400, "invalid_request") and named(rb, eb, 401, "authentication_failed") and b.ok(rv, ev)
    return arms_result(arms, ctl(True, differed, {"uri_integer_bad_signature": obs(ru), "bad_signature_alone": obs(rb),
                                                  "ii_valid_signature": S.ev_summary(rv)}),
                       "an undeclared member is not typed by core: the signature's 401")


# ---------------------------------------------------------------- signatures: any candidate

def _place(make, key_of, genuine_key, before):
    """Call make() until the entity it returns has a canonical included-key position before/after genuine_key."""
    for _ in range(4000):
        e = make()
        k = key_of(e)
        if (cbor.key_order([cbor.encode(k), cbor.encode(genuine_key)])[0] == cbor.encode(k)) == before:
            return e
    raise Skip("suite: could not place an extra signature %s the genuine one" % ("before" if before else "after"))


@item("CORE-SIGNATURE-ANY-AUTHOR-1", SEC, "session_layer/session_amend_d5_any_author_signature_suffices")
def signature_any_author(ctx):
    b = Bench(ctx, "anyauthor")
    A = ctx.ident
    arms = []
    try:
        for kind in ("i_signer_A_invalid", "ii_signer_B_invalid", "iii_signer_B_valid"):
            for before in (True, False):
                R = b.R()
                n_before = model.name_of(R)
                root_h = R["root"]["content_hash"]
                gk = sig_key(R, root_h, A.hash)
                extra_peer = []
                if kind == "i_signer_A_invalid":
                    e = _place(lambda: A.signature_entity(root_h, sig=secrets.token_bytes(64)),
                               lambda x: x["content_hash"], gk, before)
                elif kind == "ii_signer_B_invalid":
                    Bi = ctx.ident2
                    e = _place(lambda: Bi.signature_entity(root_h, sig=secrets.token_bytes(64)),
                               lambda x: x["content_hash"], gk, before)
                    extra_peer = [Bi.peer]
                else:
                    holder = {}

                    def mk():
                        Bi = model.Identity(secrets.token_bytes(32))
                        holder["B"] = Bi
                        return Bi.signature_entity(root_h)
                    e = _place(mk, lambda x: x["content_hash"], gk, before)
                    extra_peer = [holder["B"].peer]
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
            self.entry = tree_entry(self.s, need_ops_wildcard=True)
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
    return arms_result(arms, ctl(True, S.refused_as(rc, 403, "capability_denied"), S.ev_summary(rc)),
                       "any verifying signature by a link's granter suffices")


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
        entry = tree_entry(b.s, need_ops_wildcard=True)
        op = "py-ecp-undefined-" + secrets.token_hex(4)
        e = honest_R(b.s, b.P, operation=op)
        r = b.s.call(e)
        R = b.R()
        rc = b.s.call(R)
    finally:
        b.close()
    o = dict(S.ev_summary(r), operation=op, grant_entry_operations=entry.get("operations"))
    out = "PASS" if S.refused_as(r, 501, "unsupported_operation") else "FAIL"
    return Result(out, "an operation system/tree does not implement, under a covering grant: 501 unsupported_operation"
                  if out == "PASS" else "not 501 unsupported_operation named", o, ctl(True, b.ok(rc, R), S.ev_summary(rc)))


@item("CORE-DISPATCH-HANDLER-NOT-FOUND-1", SEC, "connectivity/handler_not_found_on_unregistered_path")
def dispatch_handler_not_found(ctx):
    b = Bench(ctx, "nohandler")
    try:
        idx = b.s.call(b.s.authored("system/tree", "get", {"targets": ["system/handler/"]}, S.empty_params(),
                                    expires_at=S.now_ms() + 3600 * 1000))
        if not (S.answered_ok(idx) and isinstance(idx.result.get("data"), dict)):
            raise Skip("precondition: the handler index (system/handler/) is not readable under G: %r" % (S.ev_summary(idx),))
        entries = idx.result["data"].get("entries")
        names = sorted(entries.keys()) if isinstance(entries, dict) else []
        catch = [n for n in names if "*" in n]
        if catch:
            return Result("not-applicable", "a catch-all is registered (§3.3 Exception — the total handler): %r" % catch,
                          {"index": names}, ctl(False, None, None, "not run: the declared not-applicable condition"))
        uri = "py-ecp-nohandler-%s/x" % secrets.token_hex(4)
        e = b.s.authored(uri, "get", None, S.empty_params(), expires_at=S.now_ms() + 3600 * 1000)
        r = b.s.call(e)
        R = b.R()
        rc = b.s.call(R)
    finally:
        b.close()
    out = "PASS" if S.refused_as(r, 404, "handler_not_found") else "FAIL"
    return Result(out, "a local path with no handler: 404 handler_not_found, named" if out == "PASS" else
                  "not 404 handler_not_found named", dict(S.ev_summary(r), uri=uri, index=names),
                  ctl(True, b.ok(rc, R), S.ev_summary(rc)))
