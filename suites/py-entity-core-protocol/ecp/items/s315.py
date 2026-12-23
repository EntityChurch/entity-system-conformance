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
# Arms an open finding holds (check-set CSF-115): the arm is also compared with REF′, the REF with the values of
# `root` and `included` typed `core/entity` as the core's §3.1 types them. REF′ is no document's definition, so a
# match to it alone is `inconclusive`, recorded as that reading, never PASS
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
    """CORE-TYPE-FLOOR-DEFINITION-1 expect (i)-(iv) for one answer against a list of REFs, each (source, D, hash,
    held): `held` names the open finding under which that REF is a reading and not the text's definition (REF′,
    CSF-115). A match to a held REF alone, or an answer (ii) leaves open, is `inconclusive`, never PASS.
    Returns (outcome, observed)."""
    h, d = res.get("content_hash"), res.get("data")
    name = d.get("name") if isinstance(d, dict) else None
    held_hit, open_hit, best = None, None, None
    # (i) the content hash
    for src, ref, rh, held in refs:
        if h == rh:
            if not held:
                return "PASS", {"matched": src, "rule": "i", "content_hash": h}
            held_hit = held_hit or {"matched": src, "rule": "i", "held_by": held}
    # (ii) only top-level members added that are not type-defining (§2.10)
    for src, ref, rh, held in refs:
        kind, what = typedefs.compare(d, ref)
        if kind == "tolerated":
            if not held:
                return "PASS", {"matched": src, "rule": "ii", "tolerated": what, "content_hash": h,
                                "reference_hash": rh}
            held_hit = held_hit or {"matched": src, "rule": "ii", "held_by": held, "tolerated": what}
        elif kind == "open" and not held:
            open_hit = open_hit or {"against": src, "open": what, "reference_hash": rh}
        if not held and best is None:
            best = (src, what, rh)
    best = best or (refs[0][0], ["no REF read"], refs[0][2])
    # (iii) structural compatibility (§12.2): the answer's OWN definition, its parents read from the peer
    if peer_lookup and ref_lookup and isinstance(name, str):
        try:
            mine = typedefs.structural(typedefs.resolve(name, lambda n: d if n == name else peer_lookup(n)))
        except ValueError as e:
            mine = None
            best = (best[0], list(best[1]) + ["resolution: %s" % e], best[2])
        for src, ref, rh, held in (refs if mine is not None else ()):
            if ref.get("name") != name:
                continue
            try:
                theirs = typedefs.structural(typedefs.resolve(name, lambda n: ref if n == name else ref_lookup(n)))
            except ValueError:
                continue
            if mine == theirs:
                if not held:
                    return "PASS", {"matched": src, "rule": "iii", "structurally_compatible": True,
                                    "differences": best[1], "content_hash": h, "reference_hash": rh}
                held_hit = held_hit or {"matched": src, "rule": "iii", "held_by": held}
    if held_hit is not None:
        return "inconclusive", dict(held_hit, content_hash=h, reason="matches only a reading an open finding holds "
                                    "(%s), never the text's definition" % held_hit["held_by"])
    if open_hit is not None:
        return "inconclusive", dict(open_hit, content_hash=h, reason="differs only in optional fields, or in a "
                                    "field's optional or default, which (iii) does not reconcile: no passage admits "
                                    "it as the type's definition, and §2.10 leaves the entities it admits undecided")
    return "FAIL", {"against": best[0], "differences": best[1], "content_hash": h, "reference_hash": best[2],
                    "data": d}


PROBE_TYPE = "cnf-probe/undefined"


def _mutations(data, ref):
    """CORE-TYPE-FLOOR-DEFINITION-1 negative control: the answer for N, changed in the ways a permissive comparison
    would let through, each re-hashed so (i) cannot match a stale hash. Every one MUST come out FAIL."""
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

        def refs_of(n):
            rs = [(src, ref, rh, None) for src, ref, rh in refs[n]]
            if n in HELD:
                rs += [("%s, the core's §3.1 field types (REF′)" % src, d2, model.content_hash("system/type", d2),
                        HELD[n]) for src, ref, _ in refs[n] for d2 in [_as_core_entity(ref)]]
            return rs

        for n in names:
            if n not in answers:
                continue
            out, o = _against(answers[n], refs_of(n), peer_lookup, ref_lookup)
            arms.append((n, out, o))

        # the control: each answer, changed the ways a permissive comparison would let through, comes out FAIL
        def control_lookup(x):
            return None if x.startswith("cnf-probe/") else peer_lookup(x)
        same, tried = [], 0
        for n in names:
            if n not in answers:
                continue
            for what, mutated in _mutations(answers[n].get("data") or {}, refs[n][0][1]):
                tried += 1
                if _against(mutated, refs_of(n), control_lookup, ref_lookup)[0] != "FAIL":
                    same.append("%s: %s" % (n, what))
        control = (ctl(True, not same, {"mutations_compared": tried, "not_failing": same}) if answers
                   else ctl(False, None, None, why="no floor type was published as a system/type to compare"))
        return arms_result(arms, control, "every floor type is the definition the text gives",
                           "floor types not the text's definition: ")
    finally:
        t.close()
