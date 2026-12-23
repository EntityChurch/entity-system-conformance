"""Check-set §3.7 (0.10, reading ENTITY-CORE-PROTOCOL.md 0.8.4.14) — the zero hash and `expected_hash`.

At check set 0.4 these items read a proposal in draft and their results were marked as draft evidence. At 0.7
they read rules that entered the pinned text at 0.8.3.42 (folded into 0.8.4), so they are conformance items and
carry no draft marking.
"""

import secrets

from .. import model, session as S
from . import Result, Skip, arms_result, ctl, established, item
from .s32 import run_arm, score_refusal

SEC = "3.7"
ZERO_HASH = b"\x00" * 33          # §3.7: 0x00 followed by 32 bytes of 0x00
ABSENT = object()


# ---------------------------------------------------------------- S-WRITE

class Write:
    """S-WRITE: an established session whose grant authorizes system/tree:put under a prefix W the suite owns
    for this run; two distinct entities E1, E2. Antecedent: an unconditional put of E1 at W/antecedent answers
    200 and a get there returns E1's content hash — else SKIP "S-WRITE not established"."""

    def __init__(self, ctx):
        self.s = established(ctx, probe=False)
        self.W = "local/py-entity-core-protocol/cas-%s" % secrets.token_hex(6)
        self.E1 = model.entity("test/py-entity-core-protocol", {"cas": "E1", "nonce": secrets.token_bytes(8)})
        self.E2 = model.entity("test/py-entity-core-protocol", {"cas": "E2", "nonce": secrets.token_bytes(8)})
        p = self.W + "/antecedent"
        r = self.put(p, self.E1)
        g = self.bound(p)
        self.antecedent = {"put": S.ev_summary(r), "get_hash": g.hex() if isinstance(g, bytes) else g}
        if not (S.answered_ok(r) and g == self.E1["content_hash"]):
            self.s.close()
            raise Skip("S-WRITE not established: %r (posture %r)"
                       % (self.antecedent, ctx.posture.get("name") if ctx.posture else None))
        self.n = 0

    def fresh(self):
        self.n += 1
        return "%s/p%d-%s" % (self.W, self.n, secrets.token_hex(3))

    def put(self, path, ent, expected=ABSENT):
        d = {"entity": ent}
        if expected is not ABSENT:
            d["expected_hash"] = expected
        env = self.s.authored("system/tree", "put", {"targets": [path]}, model.entity("system/tree/put-request", d))
        return self.s.call(env)

    def bound(self, path):
        """The content hash bound at path (from a get), or the get's summary when there is none."""
        r = self.s.call(self.s.authored("system/tree", "get", {"targets": [path]},
                                        model.entity("system/tree/get-request", {})))
        if S.answered_ok(r) and isinstance(r.result.get("content_hash"), bytes):
            return r.result["content_hash"]
        return {"unbound_or_refused": S.ev_summary(r)}

    def BOUND(self):
        p = self.fresh()
        r = self.put(p, self.E1)
        if not S.answered_ok(r):
            raise Skip("setup: BOUND(P): the unconditional put of E1 was not 200: %r" % (S.ev_summary(r),))
        return p

    def which(self, h):
        if h == self.E1["content_hash"]:
            return "E1"
        if h == self.E2["content_hash"]:
            return "E2"
        return h if isinstance(h, dict) else (h.hex() if isinstance(h, bytes) else repr(h))

    def close(self):
        self.s.close()


def code_of(r):
    if isinstance(r, S.Response):
        return [r.status, r.code]
    return [r[0], None]


def arm_obs(w, r, path):
    o = S.ev_summary(r)
    o["bound_after"] = w.which(w.bound(path))
    return o


# ---------------------------------------------------------------- items

@item("CORE-TREE-PUT-CAS-1", SEC, "tree_operations/put_zero_hash_creates_at_an_unbound_path, "
            "tree_operations/put_zero_hash_at_a_bound_path_409_binding_unchanged")
def tree_put_cas(ctx):
    w = Write(ctx)
    try:
        pa = w.fresh()
        pb = w.BOUND()
        ra = w.put(pa, w.E2, ZERO_HASH)
        oa = arm_obs(w, ra, pa)
        rb = w.put(pb, w.E2, ZERO_HASH)
        ob = arm_obs(w, rb, pb)
    finally:
        w.close()
    a_ok = S.answered_ok(ra) and oa["bound_after"] == "E2"
    b_ok = S.refused_as(rb, 409, "hash_mismatch") and ob["bound_after"] == "E1"
    arms = [("a", "PASS" if a_ok else "FAIL", oa), ("b", "PASS" if b_ok else "FAIL", ob)]
    differed = code_of(ra) != code_of(rb)
    return arms_result(arms, ctl(True, differed, {"a": code_of(ra), "b": code_of(rb), "antecedent": w.antecedent}),
                       "ZERO_HASH: 200 and E2 bound at the unbound path; 409 hash_mismatch, E1 kept, at the bound one")


@item("CORE-TREE-PUT-CAS-NULL-1", SEC, "tree_operations/put_null_expected_hash_at_a_bound_path_409_binding_unchanged")
def tree_put_cas_null(ctx):
    w = Write(ctx)
    try:
        pc = w.BOUND()
        r = w.put(pc, w.E2, None)
        o = arm_obs(w, r, pc)
        rc = w.put(pc, w.E2)                       # the control: expected_hash absent
        oc = arm_obs(w, rc, pc)
    finally:
        w.close()
    if S.refused_as(r, 409, "hash_mismatch") and o["bound_after"] == "E1":
        out, msg = "PASS", "a present null expected_hash: 409 hash_mismatch, binding unchanged"
    elif (isinstance(r, S.Response) and r.status == 200) or o["bound_after"] == "E2":
        out, msg = "FAIL", "a present null expected_hash WROTE over a bound path (the null read as absent: the lost update)"
        o["classification"] = "write: null read as absent"
    elif isinstance(r, S.Response) and r.status == 400 and o["bound_after"] == "E1":
        out, msg = "FAIL", ("400 %s, binding unchanged: fails closed — a refusal the text does not give, " % (r.code,) +
                            "reported apart from a write (not the lost update)")
        o["classification"] = "refusal: fails closed (not a write)"
    else:
        out, msg = "FAIL", "neither 409 hash_mismatch with the binding unchanged, nor a write"
        o["classification"] = "other"
    differed = S.answered_ok(rc) and oc["bound_after"] == "E2"
    return Result(out, msg, {"null_expected_hash": o}, ctl(True, differed, {"expected_hash_absent": oc}))


@item("CORE-TREE-PUT-CAS-SPELLING-1", SEC, "tree_operations/put_other_zero_spellings_400_invalid_params_binding_unchanged (arms a, b, c), "
      "tree_operations/put_expected_hash_unrun_format_400_unsupported_binding_unchanged (arm d)")
def tree_put_cas_spelling(ctx):
    # 0.7: (a), (b), (c), (e) are 400 invalid_params (§3.9 put-request.expected_hash: a hash that does not decode,
    # or whose length does not match a format the peer runs, is params.data's, the handler's to judge); (d), a
    # Reserved code at its table width, is 400 unsupported_content_hash_format. 200, or E2 bound, is FAIL on every arm.
    w = Write(ctx)
    arms = []
    try:
        for name, spelling, want in (("a", b"", (400, "invalid_params")),
                                     ("b", b"\x00", (400, "invalid_params")),
                                     ("c", b"\x00" * 32, (400, "invalid_params")),
                                     ("d", b"\x02" + b"\x00" * 64,
                                      (400, "unsupported_content_hash_format")),
                                     ("e", b"\x02", (400, "invalid_params"))):
            p = w.BOUND()
            r = w.put(p, w.E2, spelling)
            o = arm_obs(w, r, p)
            o["expected_hash"] = spelling.hex()
            o["expected"] = list(want)
            ok = S.refused_as(r, *want) and o["bound_after"] == "E1"
            if o["bound_after"] == "E2" or (isinstance(r, S.Response) and r.status == 200):
                o["classification"] = "write"
            arms.append((name, "PASS" if ok else "FAIL", o))
        pc = w.BOUND()
        rc = w.put(pc, w.E2, ZERO_HASH)            # the control: CORE-TREE-PUT-CAS-1 (b)
        oc = arm_obs(w, rc, pc)
    finally:
        w.close()
    differed = S.refused_as(rc, 409, "hash_mismatch") and all(
        [a[2].get("status"), a[2].get("code")] != code_of(rc) for a in arms[:3])
    d_e = [arms[3][2].get("status"), arms[3][2].get("code")] != [arms[4][2].get("status"), arms[4][2].get("code")]
    return arms_result(arms, ctl(True, differed, {"zero_hash_33_bytes_at_bound_path": oc,
                                                  "d_against_e_differ": d_e}),
                       "(a)-(c), (e): 400 invalid_params; (d): 400 unsupported_content_hash_format; binding unchanged")


def _grant_scope(r):
    """The delivered token's grants (scope), from an authenticate response."""
    if not isinstance(r, S.Response):
        return None
    th = r.result.get("data", {}).get("token") if isinstance(r.result.get("data"), dict) else None
    tok = r.included.get(th) if isinstance(th, bytes) else None
    return tok["data"].get("grants") if isinstance(tok, dict) and isinstance(tok.get("data"), dict) else None


def _auth_with_grant(ctx, token):
    def b(s):
        params = {} if token is ABSENT else {"grant": {"token": token}}
        return s.build_auth(ctx.ident, params=params)[0]
    r, _ = run_arm(ctx, b)
    return r


@item("CORE-AUTHN-ZERO-GRANT-TOKEN-1", SEC, "session_layer/session_zero_authenticate_grant_token_establishes")
def authn_zero_grant_token(ctx):
    rz = _auth_with_grant(ctx, ZERO_HASH)
    rn = _auth_with_grant(ctx, ABSENT)
    rm = _auth_with_grant(ctx, b"")
    o = S.ev_summary(rz)
    same_grant = _grant_scope(rz) is not None and _grant_scope(rz) == _grant_scope(rn)
    o["grant_scope_equals_no_grant_authenticate"] = same_grant
    if S.established(rz) and same_grant:
        out, msg = "PASS", "grant.token = ZERO_HASH: 200, established, the same grant as with no grant member"
    elif S.established(rz):
        out, msg = "FAIL", "established, but the grant delivered differs from the no-grant authenticate's"
    else:
        out, msg = "FAIL", "grant.token = ZERO_HASH was not established (a 400 of any code is FAIL)"
    # the control is CORE-AUTHN-MALFORMED-GRANT-TOKEN-1's drive: a token that does not decode -> 400
    differed = isinstance(rm, S.Response) and rm.status == 400 and not S.established(rm)
    return Result(out, msg, o, ctl(True, differed, {"grant_token_empty_bstr": S.ev_summary(rm),
                                                     "no_grant": S.ev_summary(rn)}))


@item("CORE-AUTHN-MALFORMED-GRANT-TOKEN-1", SEC, "session_layer/session_malformed_authenticate_grant_token_400")
def authn_malformed_grant_token(ctx):
    rm = _auth_with_grant(ctx, b"")
    rz = _auth_with_grant(ctx, ZERO_HASH)
    rn = _auth_with_grant(ctx, ABSENT)
    o = S.ev_summary(rm)
    # 0.7: named (request = the authenticate's name); a refusal with no request is FAIL
    ok = S.refused_as(rm, 400, "invalid_request") and not S.established(rm)
    if isinstance(rm, S.Response) and rm.request is None:
        o["note"] = "a refusal with no request (FAIL: the item requires it named)"
    # 0.7 (F-37-2 resolved): the control is the same drive with no grant -> 200, established; the ZERO_HASH arm is
    # a separate obligation (CORE-AUTHN-ZERO-GRANT-TOKEN-1) and is only recorded here
    differed = S.established(rn) and not S.established(rm)
    return Result("PASS" if ok else "FAIL", "grant.token = h'': 400 invalid_request, signed, named the authenticate, "
                  "not established" if ok else "grant.token = h'' was not refused 400 invalid_request, signed and named", o,
                  ctl(True, differed, {"no_grant": S.ev_summary(rn), "zero_hash_recorded_not_control": S.ev_summary(rz)}))


def _negotiate_empty(ctx, name, member, code):
    r, _ = run_arm(ctx, lambda s: s.build_auth(ctx.ident, params={member: []})[0])
    rc, _ = run_arm(ctx, lambda s: s.build_auth(ctx.ident, params_del=(member,))[0])
    return arms_result([(name,) + score_refusal(r, 400, code)],
                       ctl(True, S.established(rc), {"member_absent": S.ev_summary(rc)}),
                       "an empty %s is a present, empty offer: 400 %s" % (member, code))


@item("CORE-NEGOTIATE-EMPTY-LIST-1", SEC, "session_layer/session_authenticate_empty_hash_formats_400_incompatible")
def negotiate_empty_list(ctx):
    return _negotiate_empty(ctx, "a_hash_formats_empty", "hash_formats", "incompatible_hash_format")


@item("CORE-NEGOTIATE-EMPTY-LIST-2", SEC, "session_layer/session_authenticate_empty_key_types_400_unsupported")
def negotiate_empty_list_2(ctx):
    return _negotiate_empty(ctx, "b_key_types_empty", "key_types", "unsupported_key_type")
