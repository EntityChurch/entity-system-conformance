"""Check-set §3.15 (0.9, reading ENTITY-CORE-PROTOCOL.md 0.8.4) — type publication: the §9.5 floor.

Terms, as the section head names them: FLOOR (§9.5's 54 names; one arm per name, named by it), G (the session's
capability), GET(t) (system/tree:get, resource {targets: [t]}, params system/tree/get-request with empty data),
REF(N) (ecp/typedefs.py, which reads them from the pinned text).
"""

import secrets

from .. import model, session as S, typedefs
from ..chain import Seat
from . import Result, Skip, arms_result, ctl, item

SEC = "3.15"
# Arms an open reading widens (check-set CSF-115): the arm is also scored against REF', the REF with the values of
# `root` and `included` typed `core/entity` as the core's §3.1 types them, and a match is recorded as that reading
HELD = {"core/envelope": "CSF-115"}
CORE_ENTITY_FIELDS = ("root", "included")


def _as_core_entity(ref):
    """REF' for CSF-115: REF with every `primitive/any` type reference under `root` and `included` as `core/entity`."""
    def swap(x):
        if isinstance(x, dict):
            return {k: ("core/entity" if k == "type_ref" and v == "primitive/any" else swap(v)) for k, v in x.items()}
        return x
    d = dict(ref, fields={k: (swap(v) if k in CORE_ENTITY_FIELDS else v) for k, v in ref.get("fields", {}).items()})
    return d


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


def _against(res, refs, peer_lookup=None, ref_lookup=None):
    """CORE-TYPE-FLOOR-DEFINITION-1 expect (i)-(iv) for one answer against a list of REFs: (outcome, observed)."""
    h, d = res.get("content_hash"), res.get("data")
    for src, ref, rh in refs:
        if h == rh:
            return "PASS", {"matched": src, "content_hash": h}
    best = None
    for src, ref, rh in refs:
        kind, what = typedefs.compare(d, ref)
        if kind == "tolerated":
            return "PASS", {"matched": src, "tolerated": what, "content_hash": h, "reference_hash": rh}
        best = best or (src, what, rh)
    if peer_lookup and ref_lookup:
        name = d.get("name") if isinstance(d, dict) else None
        try:
            mine = typedefs.structural(typedefs.resolve(name, peer_lookup))
            for src, ref, rh in refs:
                if ref.get("name") != name:
                    continue
                theirs = typedefs.structural(typedefs.resolve(name, lambda n: ref if n == name else ref_lookup(n)))
                if mine == theirs:
                    return "PASS", {"matched": src, "structurally_compatible": True, "differences": best[1],
                                    "content_hash": h, "reference_hash": rh}
        except ValueError as e:
            best = (best[0], best[1] + ["resolution: %s" % e], best[2])
    return "FAIL", {"against": best[0], "differences": best[1], "content_hash": h, "reference_hash": best[2],
                    "data": d}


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
                arms.append((n, "inconclusive", {"reason": "no REF(%s) read from the pinned text (a suite defect)" % n}))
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
            rs = refs[n]
            if n in HELD:
                rs = rs + [("%s, the core's §3.1 field types (%s)" % (src, HELD[n]), d2, model.content_hash("system/type", d2))
                           for src, ref, _ in refs[n] for d2 in [_as_core_entity(ref)]]
            out, o = _against(answers[n], rs, peer_lookup, ref_lookup)
            arms.append((n, out, o))
        # the control: each answer against the next floor name's REF comes out FAIL
        same = []
        for i, n in enumerate(names):
            m = names[(i + 1) % len(names)]
            if n in answers and refs[m] and _against(answers[n], refs[m], peer_lookup, ref_lookup)[0] != "FAIL":
                same.append("%s against REF(%s)" % (n, m))
        control = (ctl(True, not same, {"compared": len(answers), "not_failing": same}) if answers
                   else ctl(False, None, None, why="no floor type was published as a system/type to compare"))
        return arms_result(arms, control, "every floor type is the definition the text gives",
                           "floor types not the text's definition: ")
    finally:
        t.close()
