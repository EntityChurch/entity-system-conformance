"""Check-set §3.7 — draft items, PROPOSAL-POST-0.8.3.41-A (the zero hash has one spelling), at its DRAFT 2.

⚠ These read a proposal in DRAFT, not the pinned text. Every result here is EVIDENCE FOR THE DRAFT, never a
conformance result at 0.8.3.41 (§3.7 preamble), and each verdict says so in `observed.draft` and its message.
"""

import secrets

from .. import model, session as S
from . import Result, Skip, arms_result, ctl, established, item
from .s32 import run_arm, score_refusal

SEC = "3.7"
ZERO_HASH = b"\x00" * 33          # §3.7: 0x00 followed by 32 bytes of 0x00
ABSENT = object()
DRAFT_A = {"proposal": "PROPOSAL-POST-0.8.3.41-A", "at": "DRAFT 2",
           "reported_as": "evidence for the draft, never a conformance result at ENTITY-CORE-PROTOCOL 0.8.3.41",
           "check_set_section": "3.7"}


def as_draft(res, draft=DRAFT_A):
    res.observed = dict(res.observed)
    res.observed["draft"] = draft
    res.message = "[evidence for draft %s %s, not conformance at 0.8.3.41] %s" % (draft["proposal"], draft["at"], res.message)
    return res


def draft_item(item_id, oracle_check, draft=DRAFT_A, section=SEC):
    """@item, with every outcome (SKIP and suite errors included) marked as draft evidence."""
    def deco(fn):
        def wrapped(ctx):
            try:
                return as_draft(fn(ctx), draft)
            except Skip as e:
                return as_draft(Result("SKIP", str(e), {}, {"ran": False, "outcome": "not-run", "observed": {}}), draft)
        wrapped.__name__ = fn.__name__
        return item(item_id, section, oracle_check)(wrapped)
    return deco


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

@draft_item("CORE-TREE-PUT-CAS-1", "tree_operations/put_zero_hash_creates_at_an_unbound_path, "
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
    arms = [("a_unbound_path", "PASS" if a_ok else "FAIL", oa), ("b_bound_path", "PASS" if b_ok else "FAIL", ob)]
    differed = code_of(ra) != code_of(rb)
    return arms_result(arms, ctl(True, differed, {"a": code_of(ra), "b": code_of(rb), "antecedent": w.antecedent}),
                       "ZERO_HASH: 200 and E2 bound at the unbound path; 409 hash_mismatch, E1 kept, at the bound one")


@draft_item("CORE-TREE-PUT-CAS-NULL-1", "tree_operations/put_null_expected_hash_at_a_bound_path_409_binding_unchanged")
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
        out, msg = "FAIL", "a present null expected_hash WROTE over a bound path (the lost update the draft prevents)"
        o["classification"] = "write: null read as absent"
    elif isinstance(r, S.Response) and r.status == 400 and r.code == "invalid_request" and o["bound_after"] == "E1":
        out, msg = "FAIL", ("400 invalid_request, binding unchanged: fails closed — the refusal reading DRAFT 2's "
                            "Q1 ruled out, not the security defect")
        o["classification"] = "refusal: fails closed (not a write)"
    else:
        out, msg = "FAIL", "neither 409 hash_mismatch with the binding unchanged, nor a write"
        o["classification"] = "other"
    differed = S.answered_ok(rc) and oc["bound_after"] == "E2"
    return Result(out, msg, {"null_expected_hash": o}, ctl(True, differed, {"expected_hash_absent": oc}))


@draft_item("CORE-TREE-PUT-CAS-SPELLING-1", "tree_operations/put_other_zero_spellings_400_invalid_request_binding_unchanged")
def tree_put_cas_spelling(ctx):
    w = Write(ctx)
    arms = []
    try:
        for name, spelling in (("a_empty_bstr", b""), ("b_h00", b"\x00"), ("c_00_and_31_zero_bytes", b"\x00" * 32)):
            p = w.BOUND()
            r = w.put(p, w.E2, spelling)
            o = arm_obs(w, r, p)
            o["expected_hash"] = spelling.hex()
            ok = S.refused_as(r, 400, "invalid_request") and o["bound_after"] == "E1"
            if o["bound_after"] == "E2" or (isinstance(r, S.Response) and r.status == 200):
                o["classification"] = "write"
            arms.append((name, "PASS" if ok else "FAIL", o))
        pc = w.BOUND()
        rc = w.put(pc, w.E2, ZERO_HASH)            # the control: CORE-TREE-PUT-CAS-1 (b)
        oc = arm_obs(w, rc, pc)
    finally:
        w.close()
    differed = S.refused_as(rc, 409, "hash_mismatch") and all(
        [a[2].get("status"), a[2].get("code")] != code_of(rc) for a in arms)
    return arms_result(arms, ctl(True, differed, {"zero_hash_33_bytes_at_bound_path": oc}),
                       "each other spelling: 400 invalid_request, binding unchanged")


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


@draft_item("CORE-AUTHN-ZERO-GRANT-TOKEN-1", "session_layer/session_zero_authenticate_grant_token_establishes")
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
        out, msg = "FAIL", "grant.token = ZERO_HASH was not established (a 400 of any code is FAIL under the draft)"
    differed = S.established(rz) != S.established(rm) and not S.established(rm)
    return Result(out, msg, o, ctl(True, differed, {"grant_token_empty_bstr": S.ev_summary(rm),
                                                     "no_grant": S.ev_summary(rn)}))


@draft_item("CORE-AUTHN-MALFORMED-GRANT-TOKEN-1", "session_layer/session_malformed_authenticate_grant_token_400")
def authn_malformed_grant_token(ctx):
    rm = _auth_with_grant(ctx, b"")
    rz = _auth_with_grant(ctx, ZERO_HASH)
    rn = _auth_with_grant(ctx, ABSENT)
    o = S.ev_summary(rm)
    if isinstance(rm, S.Response):
        o["recorded_not_scored"] = {"names_the_authenticate": rm.names_sent, "request_present": rm.request is not None}
    ok = (isinstance(rm, S.Response) and not S.established(rm) and rm.signed and rm.status == 400
          and rm.code == "invalid_request")
    differed = S.established(rz) and S.established(rn) and not S.established(rm)
    return Result("PASS" if ok else "FAIL", "grant.token = h'': 400 invalid_request, not established (naming recorded, "
                  "not scored)" if ok else "grant.token = h'' was not refused 400 invalid_request", o,
                  ctl(True, differed, {"zero_hash": S.ev_summary(rz), "no_grant": S.ev_summary(rn)}))


@draft_item("CORE-NEGOTIATE-EMPTY-LIST-1", "none")
def negotiate_empty_list(ctx):
    arms = []
    for name, member, code in (("a_hash_formats_empty", "hash_formats", "incompatible_hash_format"),
                               ("b_key_types_empty", "key_types", "unsupported_key_type")):
        r, _ = run_arm(ctx, lambda s, m=member: s.build_auth(ctx.ident, params={m: []})[0])
        arms.append((name,) + score_refusal(r, 400, code))
    rc, _ = run_arm(ctx, lambda s: s.build_auth(ctx.ident, params_del=("hash_formats", "key_types"))[0])
    return arms_result(arms, ctl(True, S.established(rc), {"members_absent": S.ev_summary(rc)}),
                       "an empty list is a present, empty offer: 400 incompatible_hash_format / unsupported_key_type")
