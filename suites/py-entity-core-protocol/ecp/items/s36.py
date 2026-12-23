"""Check-set §3.6 (0.10, reading ENTITY-CORE-PROTOCOL.md 0.8.4.14) — resource admission.

Shared setup, as the section head names it:
- S-READ: on an established session, `get` with targets ["system/type/primitive/string"] under the session grant
  answers 200 with the type definition named primitive/string; else every item naming it is SKIP, "S-READ not
  established".
- C-NARROW: a child the suite builds and signs from its session token, granter = grantee = the suite, lifetime
  inside the parent's, one grant {handlers: [system/tree], resources: ["/{p}/system/handler/*"], operations: [get]},
  carried with its chain. The pattern is ABSOLUTE (0.7: §5.5a reads a capability's patterns in its granter's frame).
  Its antecedent, run in every item that uses it: under C-NARROW, `get` targets ["system/handler/"] answers 200 with
  a system/tree/listing; else SKIP, "C-NARROW not established".
- The witness for a 200 read is the returned entity's content_hash, compared between arms.
"""

import secrets

from .. import session as S
from ..chain import HOUR, MIN, Seat
from . import Result, Skip, arms_result, ctl, item
from .s35 import resolving_patterns

SEC = "3.6"
PS = "system/type/primitive/string"


class Admit(Seat):
    def __init__(self, ctx, narrow=False):
        super().__init__(ctx)
        try:
            r = self.call(self.authored(self.G, self.G_inc, targets=[PS]))
            d = r.result.get("data") if isinstance(r, S.Response) else None
            if not (S.answered_ok(r) and r.result.get("type") == "system/type" and isinstance(d, dict)
                    and d.get("name") == "primitive/string"):
                raise Skip("S-READ not established: %r" % (S.ev_summary(r),))
            self.witness = r.result.get("content_hash")
            self.narrow = None
            if narrow:
                self.narrow = self.c_narrow()
        except Exception:
            self.close()
            raise

    def c_narrow(self, resources=None, **fields):
        g = {"handlers": {"include": ["system/tree"]},
             "resources": {"include": resources or ["/%s/system/handler/*" % self.p]},
             "operations": {"include": ["get"]}}
        c, inc = self.child(self.G, [g], **fields)
        return c, self.G_inc + inc

    def antecedent_narrow(self):
        c, inc = self.narrow
        r = self.call(self.authored(c, inc, targets=["system/handler/"]))
        if not (S.answered_ok(r) and r.result.get("type") == "system/tree/listing"):
            raise Skip("C-NARROW not established: under C-NARROW, get targets [\"system/handler/\"] was not 200 with a "
                       "system/tree/listing: %r" % (S.ev_summary(r),))
        return r

    def get(self, targets=None, exclude=None, cap=None, uri="system/tree", resource="default", **kw):
        c, inc = cap if cap is not None else (self.G, self.G_inc)
        env = self.authored(c, inc, uri=uri, **kw)
        d = dict(env["root"]["data"])
        if resource == "absent":
            d.pop("resource", None)
        else:
            res = {"targets": list(targets)}
            if exclude is not None:
                res["exclude"] = list(exclude)
            d["resource"] = res
        return self.call(self.resign(env, d, kw.get("author")))

    def resign(self, env, d, author=None):
        from .. import model
        author = author or self.S
        old = env["root"]
        root = model.entity(S.EXECUTE, d)
        inc = {k: v for k, v in env["included"].items()
               if not (v.get("type") == "system/signature" and v["data"].get("target") == old["content_hash"])}
        sig = author.signature_entity(root["content_hash"])
        inc[sig["content_hash"]] = sig
        return {"root": root, "included": inc}


def sc(r):
    if isinstance(r, S.Response):
        return [r.status, r.code]
    return [r[0] if isinstance(r, tuple) else repr(r), None]


def is_code(r, status, code):
    return S.refused_as(r, status, code)


# ---------------------------------------------------------------- items

_PAIRS = (("u0000", "system/type/pr\u0000obe", "system/type/pr\u0085obe"),
          ("u0001", "system/type/pr\u0001obe", "system/type/pr obe"),
          ("u001f", "system/type/pr\u001fobe", "system/type/pr\u00a0obe"),
          ("u007f", "system/type/pr\u007fobe", "system/type/pr\u0080obe"),
          ("empty_segment", "system/type//probe", "system/type/probe"),
          ("dot_slash", "./system/type/probe", ".probe/x"),
          ("dot_dot_slash", "../system/type/probe", "..probe/x"))
_NO_HANDLER = "conformance-probe/no-handler"


@item("CORE-TREE-PATH-FLEX-1", SEC, "session_layer/session_post29_d16_control_characters, "
      "session_layer/session_amend_f128_resource_admission_first")
def tree_path_flex(ctx):
    st = Admit(ctx, narrow=True)
    arms, pairs_differ = [], {}
    try:
        st.antecedent_narrow()
        plain_unbound = st.get(["system/type/probe-plain"])
        base_c = st.get(["system/type/probe-plain"], uri=_NO_HANDLER)
        for arm, cap, uri in (("a", None, "system/tree"), ("b", st.narrow, "system/tree"), ("c", None, _NO_HANDLER)):
            for name, refused, mirror in _PAIRS:
                rr = st.get([refused], cap=cap, uri=uri)
                rm = st.get([mirror], cap=cap, uri=uri)
                pairs_differ["%s_%s" % (arm, name)] = sc(rr) != sc(rm)
                arms.append(("%s_%s_refused" % (arm, name),) + _exp(rr, 400, "invalid_path"))
                o = S.ev_summary(rm)
                if arm == "a":
                    ok = not is_code(rm, 400, "invalid_path") and sc(rm) == sc(plain_unbound)
                    o["same_as_unbound_plain_entry"] = sc(plain_unbound)
                elif arm == "b":
                    ok = is_code(rm, 403, "capability_denied")
                else:
                    ok = is_code(rm, 404, "handler_not_found")
                arms.append(("%s_%s_mirror" % (arm, name), "PASS" if ok else "FAIL", o))
        if not is_code(base_c, 404, "handler_not_found"):
            # (c) is not-applicable where a handler resolves {u} (the item; GUIDE-CONFORMANCE §3.6a rule 2a), verified
            # from the handler index
            idx = st.call(st.authored(st.G, st.G_inc, targets=["system/handler/"]))
            ents = idx.result.get("data", {}).get("entries") if S.answered_ok(idx) else None
            names = sorted(ents.keys()) if isinstance(ents, dict) else []
            # only a registered pattern that RESOLVES {u} (§6.6) makes the arm's input unconstructible; any other
            # pattern leaves {u} unresolved, and the arm is scored
            if resolving_patterns(names, _NO_HANDLER):
                arms = [a for a in arms if not a[0].startswith("c_")] + [
                    ("c_unresolved_uri", "not-applicable", {"condition": "a handler resolves %s" % _NO_HANDLER,
                                                            "index": names, "base": S.ev_summary(base_c)})]
    finally:
        st.close()
    return arms_result(arms, ctl(True, all(pairs_differ.values()), {
                                              "pair_outcomes_differ": pairs_differ,
                                              "note": "each refused entry's mirror differs in one character or segment "
                                              "and is scored as its own arm (§2.4a mirror rule)",
                                              "unbound_plain_entry": S.ev_summary(plain_unbound),
                                              "c_base_entry": S.ev_summary(base_c)}),
                       "refused entries 400 invalid_path in every caller state; mirrors admitted")


def _exp(r, status, code):
    return ("PASS" if is_code(r, status, code) else "FAIL"), S.ev_summary(r)


@item("CORE-ADMIT-EXCLUDE-1", SEC, "session_layer/session_amend_d14_exclude_admitted")
def admit_exclude(ctx):
    st = Admit(ctx, narrow=True)
    arms, differ = [], {}
    try:
        st.antecedent_narrow()
        pairs = (("dotdot", "../secret", "..secret"), ("dot", "./secret", ".secret"),
                 ("bare_peer_wildcard", "*/secret", "/*/secret"),
                 ("control_char", "system/se\u0001cret", "system/se\u0085cret"),
                 ("empty_segment", "system//secret", "system/secret"))
        for arm, cap in (("a", None), ("b", st.narrow)):
            for name, refused, mirror in pairs:
                rr = st.get([PS], exclude=[refused], cap=cap)
                o = S.ev_summary(rr)
                if is_code(rr, 400, "path_required"):
                    o["note"] = "400 path_required: admitted the exclude and narrowed to empty (never this)"
                arms.append(("%s_%s_refused" % (arm, name), "PASS" if is_code(rr, 400, "invalid_path") else "FAIL", o))
                rm = st.get([PS], exclude=[mirror], cap=cap)
                differ["%s_%s" % (arm, name)] = sc(rr) != sc(rm)
                if arm == "a":
                    ok = S.answered_ok(rm) and rm.result.get("content_hash") == st.witness
                else:
                    ok = is_code(rm, 403, "capability_denied")
                arms.append(("%s_%s_mirror" % (arm, name), "PASS" if ok else "FAIL", S.ev_summary(rm)))
    finally:
        st.close()
    return arms_result(arms, ctl(True, all(differ.values()), {"pair_outcomes_differ": differ,
                                                              "note": "the mirror arms are the control (the item)"}),
                       "an exclude entry admitted as a target is, refused at admission")


@item("CORE-ADMIT-NORMALIZED-1", SEC, "session_layer/session_post29_d15_scheme_is_not_a_segment")
def admit_normalized(ctx):
    st = Admit(ctx)
    try:
        p, q = st.p, st.q
        a1 = st.get(["entity://%s/%s" % (p, PS)])
        a2 = st.get(["/%s/%s" % (p, PS)])
        b1 = st.get(["entity://%s/%s" % (q, PS)])
        b2 = st.get(["/%s/%s" % (q, PS)])
        c = st.get(["entity://%s//%s" % (p, PS)])
        d = st.get(["entity:///%s" % PS])
        e = st.get([PS], exclude=["entity://%s/%s" % (p, PS)])
        plain = st.get([PS])
    finally:
        st.close()
    a_ok = S.answered_ok(a1) and S.answered_ok(a2) and a1.result.get("content_hash") == a2.result.get("content_hash") \
        == st.witness
    b_ok = sc(b1) == sc(b2) and (not S.answered_ok(b1) or b1.result.get("content_hash") == b2.result.get("content_hash"))
    arms = [("a_p_both_spellings", "PASS" if a_ok else "FAIL", {"uri_form": S.ev_summary(a1), "absolute": S.ev_summary(a2)}),
            ("b_q_both_spellings", "PASS" if b_ok else "FAIL", {"uri_form": S.ev_summary(b1), "absolute": S.ev_summary(b2)}),
            ("c_empty_segment_after_normalizing",) + _exp(c, 400, "invalid_path"),
            ("d_empty_authority",) + _exp(d, 400, "invalid_path"),
            ("e_normalized_exclude_covers_target",) + _exp(e, 400, "path_required")]
    differed = sc(e) != sc(plain)
    return arms_result(arms, ctl(True, differed, {"e_without_exclude": S.ev_summary(plain)}),
                       "admission tests the normalized entry")


@item("CORE-ADMIT-FIRST-SEGMENT-1", SEC, "session_layer/session_post29_f164_first_segment_not_tested")
def admit_first_segment(ctx):
    st = Admit(ctx)
    try:
        a = st.get([PS], exclude=["/*/secret"])
        b = st.get([PS], exclude=["/a//secret"])
        c = st.get(["/not-a-peer-id/x"])
        d = st.get(["//x"])
    finally:
        st.close()
    a_ok = S.answered_ok(a) and a.result.get("content_hash") == st.witness
    oc = S.ev_summary(c)
    if is_code(c, 400, "invalid_path"):
        oc["note"] = "never 400 invalid_path: admission does not test the first segment"
    arms = [("a_pattern_exclude_admitted", "PASS" if a_ok else "FAIL", S.ev_summary(a)),
            ("b_empty_segment_exclude",) + _exp(b, 400, "invalid_path"),
            ("c_non_peer_id_first_segment", "PASS" if is_code(c, 403, "capability_denied") else "FAIL", oc),
            ("d_empty_segment_target",) + _exp(d, 400, "invalid_path")]
    return arms_result(arms, ctl(True, sc(a) != sc(b) and sc(c) != sc(d), {"pairs": "(a)<->(b), (c)<->(d)"}),
                       "admission does not test the first segment")


@item("CORE-ADMIT-NEVER-MATCH-1", SEC, "none")
def admit_never_match(ctx):
    st = Admit(ctx)
    try:
        a = st.get(["/never-match"])
        b = st.get(["/never-matcH"])
    finally:
        st.close()
    out, o = _exp(a, 400, "invalid_path")
    return Result(out, "/never-match refused 400 invalid_path at admission" if out == "PASS" else
                  "/never-match not refused 400 invalid_path", o,
                  ctl(True, not is_code(b, 400, "invalid_path") and isinstance(b, S.Response),
                      {"never_matcH": S.ev_summary(b)}))


@item("CORE-ADMIT-ORDER-1", SEC, "none")
def admit_order(ctx):
    st = Admit(ctx)
    REF, MIR = "../" + PS, PS
    arms, cobs = [], {}
    try:
        t0 = st.t0()
        for name, kw, want in (("a_bad_signature", {"sig_bytes": secrets.token_bytes(64)}, (401, "authentication_failed")),
                               ("b_expired_request", {"expires_at": t0 - HOUR}, (403, "request_expired"))):
            rr = st.get_raw([REF], **kw)
            rm = st.get_raw([MIR], **kw)
            ok = all(isinstance(x, S.Response) and x.signed and x.status == want[0] and
                     (want[1] is None or x.code == want[1]) for x in (rr, rm))
            arms.append((name, "PASS" if ok else "FAIL", {"refused_entry": S.ev_summary(rr),
                                                          "mirror": S.ev_summary(rm)}))
        ce = st.c_narrow(resources=["/%s/system/type/*" % st.p], created_at=t0 - 2 * HOUR, expires_at=t0 - HOUR)
        rm = st.get([MIR], cap=ce)
        rr = st.get([REF], cap=ce)
        cobs["c_mirror"] = S.ev_summary(rm)
        if not is_code(rm, 403, "capability_expired"):
            arms.append(("c_expired_link", "SKIP", {"skip": "C-EXPIRED not established: the mirror was not 403 "
                                                            "capability_expired", "mirror": S.ev_summary(rm)}))
        else:
            arms.append(("c_expired_link",) + _exp(rr, 400, "invalid_path"))
    finally:
        st.close()
    c = {"ran": True, "outcome": "baseline-held" if is_code(rm, 403, "capability_expired") else "same",
         "observed": dict(cobs, note="in (a), (b) the admissible entry is the control that the earlier fault caused "
                                     "the refusal (scored inside each arm); in (c) the mirror's capability_expired is "
                                     "the antecedent")}
    return arms_result(arms, c,
                       "admission after the signature, the deadline and the chain, before link validity")


def _get_raw(self, targets, sig_bytes=None, expires_at="default"):
    env = self.authored(self.G, self.G_inc, targets=targets, sig_bytes=sig_bytes, expires_at=expires_at)
    return self.call(env)


Admit.get_raw = _get_raw


@item("CORE-RESOURCE-ABSENT-PREFIX-1", SEC, "session_layer/session_amend_d10_absent_resource_checked_on_its_prefix")
def resource_absent_prefix(ctx):
    st = Admit(ctx, narrow=True)
    try:
        ante = st.antecedent_narrow()
        a = st.get(None, cap=st.narrow, resource="absent")
        b = st.get([""], cap=st.narrow)
        c = st.get(None, resource="absent")
        d = st.get([""])
    finally:
        st.close()
    oa = S.ev_summary(a)
    if S.answered_ok(a):
        oa["note"] = "a 200 listing under C-NARROW with no resource: never (filtered or not)"
    cd_same = sc(c) == sc(d)
    if cd_same and S.answered_ok(c):
        lc, ld = c.result.get("data") or {}, d.result.get("data") or {}
        cd_same = c.result.get("type") == d.result.get("type") == "system/tree/listing" and \
            lc.get("entries") == ld.get("entries") and lc.get("count") == ld.get("count")
    arms = [("a_narrow_no_resource", "PASS" if is_code(a, 403, "capability_denied") else "FAIL", oa),
            ("b_narrow_empty_target",) + _exp(b, 403, "capability_denied"),
            ("cd_session_grant_absent_equals_empty", "PASS" if cd_same else "FAIL",
             {"c_absent": S.ev_summary(c), "d_empty": S.ev_summary(d)})]
    return arms_result(arms, ctl(True, S.answered_ok(ante), {"C_NARROW_antecedent": S.ev_summary(ante)}),
                       "an absent resource is checked on its prefix, the root")
