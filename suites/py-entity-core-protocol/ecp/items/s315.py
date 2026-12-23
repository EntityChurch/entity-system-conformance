"""Check-set §3.15 (0.10, reading ENTITY-CORE-PROTOCOL.md 0.8.4.14) — type publication: the §9.5 floor.

Terms, as the section head names them: FLOOR (§9.5's 54 unconditional names; one arm per name, named by it), G (the
session's capability), GET(t) (system/tree:get, resource {targets: [t]}, params system/tree/get-request with empty
data), HOME(N) and REF(N) (ecp/typedefs.py, which reads them from the pinned text: N's one definition, in the
document §9.5's class line cites for it).
"""

import secrets

from .. import model, session as S, typedefs
from ..chain import Seat
from . import Result, Skip, arms_result, ctl, item

SEC = "3.15"


class Types(Seat):
    def __init__(self, ctx):
        super().__init__(ctx, need=(("system/tree", "get", "system/type/primitive/string"),), need_live=False)

    def get(self, target):
        return self.call(self.authored(self.G, self.G_inc, targets=[target]))


def _result(r):
    return r.result if isinstance(r, S.Response) and isinstance(r.result, dict) else {}


def _published(r, name):
    """(ok, observed): 200, a system/type named `name`, whose content_hash is its own."""
    res = _result(r)
    d = res.get("data")
    obs = {"answer": S.ev_summary(r)}
    if not S.answered_ok(r):
        return False, obs
    if res.get("type") != "system/type" or not isinstance(d, dict) or d.get("name") != name:
        obs["type"], obs["name"] = res.get("type"), d.get("name") if isinstance(d, dict) else None
        return False, obs
    own = model.content_hash("system/type", d)
    obs["content_hash"] = res.get("content_hash")
    return res.get("content_hash") == own, obs


def _against(res, ref, peer_lookup=None, ref_lookup=None):
    """CORE-TYPE-FLOOR-DEFINITION-1 expect, for one answer against REF(N) = (home, D, hash): PASS exactly when the
    answer's content_hash is REF(N)'s (§9.5: "A core block determines its published entity"; the type system's
    Appendix A: "MUST produce matching content hashes"). Otherwise FAIL, with the differing members recorded and,
    as an observation only, whether the two are structurally compatible (§12.2), which never passes the arm.
    Returns (outcome, observed)."""
    home, d_ref, rh = ref
    h, d = res.get("content_hash"), res.get("data")
    if h == rh:
        return "PASS", {"home": home, "content_hash": h}
    kind, what = typedefs.compare(d, d_ref)
    obs = {"home": home, "content_hash": h, "reference_hash": rh, "data": d,
           "differences": what if kind == "differs" else
           (["only top-level members added: %s" % ", ".join(what)] if kind == "tolerated" else what)}
    name = d.get("name") if isinstance(d, dict) else None
    if peer_lookup and ref_lookup and isinstance(name, str):
        try:
            mine = typedefs.structural(typedefs.resolve(name, lambda n: d if n == name else peer_lookup(n)))
            theirs = typedefs.structural(typedefs.resolve(name, lambda n: d_ref if n == name else ref_lookup(n)))
            obs["structurally_compatible"] = mine == theirs
        except ValueError as e:
            obs["structurally_compatible"] = None
            obs["resolution"] = str(e)
    return "FAIL", obs


PROBE_TYPE = "cnf-probe/undefined"


def _mutations(data, ref):
    """CORE-TYPE-FLOOR-DEFINITION-1 negative control: the answer for N, changed in the ways a permissive comparison
    would let through, each re-hashed so a stale hash cannot match. Every one MUST come out FAIL."""
    out = []
    fields = data.get("fields") if isinstance(data.get("fields"), dict) else {}
    req = [k for k, v in sorted((ref.get("fields") or {}).items())
           if isinstance(v, dict) and "type_ref" in v and v.get("optional") is not True and k in fields]
    if req:
        f = dict(fields)
        f[req[0]] = dict(f[req[0]], type_ref=PROBE_TYPE) if isinstance(f[req[0]], dict) else {"type_ref": PROBE_TYPE}
        out.append(("type_ref_changed:" + req[0], dict(data, fields=f)))
    out.append(("required_field_added", dict(data, fields=dict(fields, cnf_probe={"type_ref": "primitive/string"}))))
    out.append(("extends_added", dict(data, extends=PROBE_TYPE)))
    return [(k, {"type": "system/type", "data": m, "content_hash": model.content_hash("system/type", m)})
            for k, m in out]


def _floor():
    names, refs = typedefs.load()
    if len(names) != 54:
        raise Skip("setup: read %d names from §9.5, the text says 54 (a suite defect)" % len(names))
    return names, refs


@item("CORE-TYPE-LISTING-1", SEC, "type_system/types_listing_available")
def type_listing(ctx):
    t = Types(ctx)
    try:
        r = t.get("system/type/")
        res = _result(r)
        ent = res.get("data", {}).get("entries") if isinstance(res.get("data"), dict) else None
        ok = S.answered_ok(r) and res.get("type") == "system/tree/listing" and isinstance(ent, dict) and len(ent) > 0
        obs = {"answer": S.ev_summary(r), "type": res.get("type"), "entries": len(ent) if isinstance(ent, dict) else None}
        rc = t.get("system/type/primitive/string")
        cres = _result(rc)
        control = ctl(True, cres.get("type") != "system/tree/listing",
                      {"answer": S.ev_summary(rc), "type": cres.get("type")})
        return Result("PASS" if ok else "FAIL",
                      "system/type/ answers a system/tree/listing with %s entries" % obs["entries"] if ok
                      else "system/type/ did not answer a non-empty system/tree/listing", obs, control)
    finally:
        t.close()


def _control_unbound(t):
    x = "cnf-probe/" + secrets.token_hex(16)
    r = t.get("system/type/" + x)
    res = _result(r)
    d = res.get("data") if isinstance(res.get("data"), dict) else {}
    same = S.answered_ok(r) and res.get("type") == "system/type" and d.get("name") == x
    return ctl(True, not same, {"target": "system/type/" + x, "answer": S.ev_summary(r)})


@item("CORE-TYPE-FLOOR-PUBLISHED-1", SEC, "type_system/type_{floor}_fetch, type_system/types_all_present")
def type_floor_published(ctx):
    names, _ = _floor()
    t = Types(ctx)
    try:
        arms = []
        for n in names:
            ok, obs = _published(t.get("system/type/" + n), n)
            arms.append((n, "PASS" if ok else "FAIL", obs))
        control = _control_unbound(t)
        return arms_result(arms, control, "all %d floor types are published at system/type/{name}" % len(names),
                           "floor types not published as a system/type at their path: ")
    finally:
        t.close()


@item("CORE-TYPE-FLOOR-DEFINITION-1", SEC, "type_system/type_{floor}_match")
def type_floor_definition(ctx):
    names, refs = _floor()
    t = Types(ctx)
    try:
        arms, answers = [], {}
        for n in names:
            if not refs[n]:
                arms.append((n, "inconclusive", {"reason": "no REF(%s) read from its home in the pinned text "
                                                           "(a suite defect)" % n}))
                continue
            if len(refs[n]) > 1:
                arms.append((n, "inconclusive", {"reason": "the home gives %s more than once, differently: the text "
                                                           "has not given one definition" % n,
                                                 "definitions": [d for _, d, _ in refs[n]]}))
                continue
            r = t.get("system/type/" + n)
            ok, obs = _published(r, n)
            if not ok:
                arms.append((n, "inconclusive", dict(obs, reason="not a system/type named %s: "
                                                     "CORE-TYPE-FLOOR-PUBLISHED-1 scores it" % n)))
                continue
            answers[n] = _result(r)
        fetched = {}

        def peer_lookup(x):
            if x in answers:
                return answers[x].get("data")
            if x not in fetched:
                fetched[x] = _result(t.get("system/type/" + x)).get("data")
            return fetched[x]

        def ref_lookup(x):
            return refs[x][0][1] if refs.get(x) else None

        for n in names:
            if n not in answers:
                continue
            out, o = _against(answers[n], refs[n][0], peer_lookup, ref_lookup)
            arms.append((n, out, o))

        # the control, both ways: REF(N) itself, as an answer, comes out PASS (the arm can pass); each answer changed
        # the ways a permissive comparison would let through comes out FAIL (the arm can fail)
        def control_lookup(x):
            return None if x.startswith("cnf-probe/") else peer_lookup(x)
        same, ref_not_pass, tried = [], [], 0
        for n in names:
            if len(refs.get(n) or ()) != 1:
                continue
            home, d_ref, rh = refs[n][0]
            if _against({"type": "system/type", "data": d_ref, "content_hash": rh}, refs[n][0])[0] != "PASS":
                ref_not_pass.append(n)
            if n not in answers:
                continue
            for what, mutated in _mutations(answers[n].get("data") or {}, d_ref):
                tried += 1
                if _against(mutated, refs[n][0], control_lookup, ref_lookup)[0] != "FAIL":
                    same.append("%s: %s" % (n, what))
        control = (ctl(True, not same and not ref_not_pass, {"mutations_compared": tried, "not_failing": same,
                                                             "reference_not_passing": ref_not_pass}) if answers
                   else ctl(False, None, None, why="no floor type was published as a system/type to compare"))
        return arms_result(arms, control, "every floor type is the definition its home gives",
                           "floor types not the definition their home gives: ")
    finally:
        t.close()
