"""Check-set §3.17 (0.10, reading ENTITY-CORE-PROTOCOL.md 0.8.4.14) — the tree handler: `get`, `put`, listings, removal,
and the paths they take.

Terms, as the section head names them: S-WRITE, W, E1, E2, BOUND, UNBOUND (§3.7); G; PUT(P, X, h), REMOVE(P, h),
GET(P, d); C-READ (child(G): tree get under W only); L (a fresh prefix with E1 at L/a and E2 at L/b).
"""

import hashlib
import secrets

from .. import cbor, model, session as S
from ..chain import Seat
from . import Result, Skip, arms_result, ctl, item

SEC = "3.17"
ZERO_HASH = b"\x00" * 33
ABSENT = object()


class Tree(Seat):
    """S-WRITE on a Seat: G authorizes system/tree:put under W; antecedent PUT(W/antecedent, E1) then GET returns E1."""

    def __init__(self, ctx):
        super().__init__(ctx, need_live=False)
        try:
            self.W = "local/py-entity-core-protocol/tree-%s" % secrets.token_hex(6)
            self.E1 = self.entity("E1")
            self.E2 = self.entity("E2")
            a = self.W + "/antecedent"
            r = self.put(a, self.E1)
            if not (S.answered_ok(r) and self.bound(a) == self.E1["content_hash"]):
                raise Skip("S-WRITE not established: %r" % (S.ev_summary(r),))
            self.n = 0
        except Exception:
            self.close()
            raise

    @staticmethod
    def entity(tag):
        return model.entity("test/py-entity-core-protocol", {"tree": tag, "nonce": secrets.token_bytes(8)})

    def fresh(self):
        self.n += 1
        return "%s/p%d-%s" % (self.W, self.n, secrets.token_hex(3))

    def put(self, path, ent=ABSENT, expected=ABSENT, cap=None, resource=None):
        d = {}
        if ent is not ABSENT:
            d["entity"] = ent
        if expected is not ABSENT:
            d["expected_hash"] = expected
        c, inc = cap if cap is not None else (self.G, self.G_inc)
        kw = {"resource": resource} if resource is not None else {"targets": [path]}
        return self.call(self.authored(c, inc, operation="put", params=model.entity("system/tree/put-request", d),
                                       **kw))

    def get(self, path, d=None, cap=None, resource=None):
        c, inc = cap if cap is not None else (self.G, self.G_inc)
        kw = {"resource": resource} if resource is not None else {"targets": [path]}
        return self.call(self.authored(c, inc, params=model.entity("system/tree/get-request", d or {}), **kw))

    def bound(self, path):
        r = self.get(path)
        if S.answered_ok(r) and isinstance(r.result.get("content_hash"), bytes):
            return r.result["content_hash"]
        return None

    def BOUND(self, ent=None):
        p = self.fresh()
        r = self.put(p, ent or self.E1)
        if not S.answered_ok(r):
            raise Skip("setup: BOUND(P): the unconditional put was not 200: %r" % (S.ev_summary(r),))
        return p

    def L(self):
        prefix = self.fresh()
        for n, e in (("a", self.E1), ("b", self.E2)):
            r = self.put("%s/%s" % (prefix, n), e)
            if not S.answered_ok(r):
                raise Skip("setup: L: the put at %s/%s was not 200: %r" % (prefix, n, S.ev_summary(r)))
        return prefix

    def c_read(self):
        c, inc = self.child(self.G, [{"handlers": {"include": ["system/tree"]},
                                      "resources": {"include": ["/%s/%s/*" % (self.p, self.W)]},
                                      "operations": {"include": ["get"]}}])
        return c, self.G_inc + inc

    def which(self, h):
        return {self.E1["content_hash"]: "E1", self.E2["content_hash"]: "E2"}.get(h, None if h is None else h.hex())


def _res(r):
    return r.result if isinstance(r, S.Response) and isinstance(r.result, dict) else {}


def _data(r):
    d = _res(r).get("data")
    return d if isinstance(d, dict) else {}


def _s(r):
    return S.ev_summary(r)


def _arm(name, ok, **obs):
    return (name, "PASS" if ok else "FAIL", obs)


def _code(r, status, code=None):
    if code is None:
        return isinstance(r, S.Response) and r.status == status
    return S.refused_as(r, status, code)


def _answer(summary):
    """What a control compares: the answer's status and code, never its request name (which always differs)."""
    return (summary.get("status"), summary.get("code")) if isinstance(summary, dict) and "status" in summary \
        else ("event", summary.get("event") if isinstance(summary, dict) else summary)


def _is_entity(r, ent):
    res = _res(r)
    return S.answered_ok(r) and res.get("type") == ent["type"] and res.get("data") == ent["data"] and \
        res.get("content_hash") == ent["content_hash"]


@item("CORE-TREE-PUT-1", SEC, "tree_operations/put_entity, path_put_relative, get_entity, core_tree_put_1, cleanup")
def tree_put(ctx):
    t = Tree(ctx)
    try:
        p = t.fresh()
        rp = t.put(p, t.E1)
        rg = t.get(p)
        rr = t.put(p)
        rc = t.get(p)
        arms = [_arm("put", S.answered_ok(rp), answer=_s(rp)), _arm("get", _is_entity(rg, t.E1), answer=_s(rg)),
                _arm("remove", S.answered_ok(rr), answer=_s(rr))]
        return arms_result(arms, ctl(True, not _is_entity(rc, t.E1), {"get_after_remove": _s(rc)}),
                           "put binds, get returns the entity put, a removal unbinds")
    finally:
        t.close()


@item("CORE-TREE-LISTING-1", SEC, "tree_operations/listing_get_roundtrip_list, core_tree_listing_1, "
      "listing_get_roundtrip_fetch, path_listing_keys_relative, path_listing_no_leak, path_root_listing")
def tree_listing(ctx):
    t = Tree(ctx)
    try:
        L = t.L()
        r = t.get(L + "/")
        ent = _data(r).get("entries")
        keys = sorted(ent) if isinstance(ent, dict) else None
        listing = S.answered_ok(r) and _res(r).get("type") == "system/tree/listing" and isinstance(ent, dict)
        fetched = {}
        for k in (keys or []):
            rf = t.get("%s/%s" % (L, k))
            e = ent[k] if isinstance(ent[k], dict) else {}
            if "hash" not in e and isinstance(e.get("data"), dict):     # the entry as an entity: read through it
                e = e["data"]
            fetched[k] = S.answered_ok(rf) and _res(rf).get("content_hash") == e.get("hash")
        rroot = t.get("")
        re_ = _data(rroot).get("entries")
        # joined to no check: `entries` is a map_of `system/tree/listing-entry`, a value field, sent as the bare
        # record; ENTITY-NATIVE-TYPE-SYSTEM.md §2.8: "Implementations MUST NOT wrap primitive or named-type values as
        # entity envelopes"
        wrapped = [k for k in (keys or []) if not isinstance(ent[k], dict) or "type" in ent[k]]
        arms = [_arm("list", listing and keys == ["a", "b"], keys=keys, answer=_s(r)),
                _arm("entry_shape", listing and bool(keys) and not wrapped, wrapped_or_not_a_map=wrapped),
                _arm("keys_relative", listing and all(not str(k).startswith("/") for k in keys), keys=keys),
                _arm("no_leak", listing and all(isinstance(k, str) and "/" not in k and k != t.p for k in keys),
                     keys=keys),
                _arm("fetch", listing and bool(fetched) and all(fetched.values()), fetched=fetched),
                _arm("root", S.answered_ok(rroot) and _res(rroot).get("type") == "system/tree/listing"
                     and isinstance(re_, dict) and len(re_) > 0, answer=_s(rroot))]
        rc = t.get(L + "/a")
        return arms_result(arms, ctl(True, _is_entity(rc, t.E1), {"without_slash": _s(rc)}),
                           "a prefix lists exactly what is bound under it, by bare name")
    finally:
        t.close()


@item("CORE-TREE-PATH-WRITE-1", SEC, "tree_operations/core_tree_path_flex_1, path_reject_dot_relative, "
      "path_reject_dotdot_relative, path_reject_empty_segment, core_put_malformed_path_total, "
      "core_get_malformed_path_total")
def tree_path_write(ctx):
    t = Tree(ctx)
    try:
        W = t.W
        refused = {"nul": W + "/a\u0000b", "c01": W + "/a\u0001b", "c7f": W + "/a\u007fb",
                   "dot": "./" + W + "/x", "dotdot": "../" + W + "/x", "empty": W + "//x"}
        admitted = {"u85": W + "/a\u0085b", "space": W + "/a b", "unicode": W + "/é/日本",
                    "multi": W + "/x/y/z"}
        arms, obs = [], {}
        for k, path in refused.items():
            r = t.put(path, t.E1)
            obs[k] = _s(r)
            arms.append(_arm(k, _code(r, 400, "invalid_path"), answer=obs[k]))
        for k, path in admitted.items():
            r = t.put(path, t.E1)
            obs[k] = _s(r)
            arms.append(_arm(k, S.answered_ok(r), answer=obs[k]))
        r1 = t.put(W + "/a\u0001b", t.E1)
        r2 = t.get("system/type/primitive/string")
        arms.append(_arm("put_total", _code(r1, 400, "invalid_path") and S.answered_ok(r2), put=_s(r1), after=_s(r2)))
        g1 = t.get(W + "/a\u0001b")
        g2 = t.get("system/type/primitive/string")
        arms.append(_arm("get_total", _code(g1, 400, "invalid_path") and S.answered_ok(g2), get=_s(g1), after=_s(g2)))
        return arms_result(arms, ctl(True, _answer(obs["u85"]) != _answer(obs["c01"]),
                                     {"u85": obs["u85"], "c01": obs["c01"]}),
                           "a tree write refuses an invalid path 400 invalid_path and admits every other")
    finally:
        t.close()


@item("CORE-TREE-PATH-CLASSIFY-1", SEC, "tree_operations/path_classify_by_leading_slash, "
      "path_classify_by_leading_slash_denied, path_peer_id_valid")
def tree_path_classify(ctx):
    t = Tree(ctx)
    try:
        X = model.Identity(hashlib.sha256(b"cnf-classify/" + secrets.token_bytes(8)).digest()).peer_id
        rel = "%s/data/v-%s" % (X, secrets.token_hex(3))
        rp = t.put(rel, t.E1)
        g_local = t.get("/%s/%s" % (t.p, rel))
        g_x = t.get("/" + rel)
        relative_ok = S.answered_ok(rp) and _is_entity(g_local, t.E1) and not _is_entity(g_x, t.E1)
        # C-X MUST attenuate G (§5.6), or a 403 would be the chain's attenuation step and not the path's
        # classification (§4.7's order): where it does not, the denied arm is SKIP, named
        try:
            cx, cinc = t.child(t.G, [{"handlers": {"include": ["system/tree"]},
                                      "resources": {"include": ["/%s/data/*" % X]},
                                      "operations": {"include": ["put"]}}], check=True)
        except Skip as e:
            cx, cinc, why = None, None, str(e)
        relw = "%s/data/w-%s" % (X, secrets.token_hex(3))
        if cx is not None:
            rd = t.put(relw, t.E2, cap=(cx, t.G_inc + cinc))
            d_local, d_x = t.get("/%s/%s" % (t.p, relw)), t.get("/" + relw)
            denied_ok = _code(rd, 403, "capability_denied") and not _is_entity(d_local, t.E2) and \
                not _is_entity(d_x, t.E2)
            denied = _arm("denied", denied_ok, put=_s(rd), get_local=_s(d_local), get_absolute_x=_s(d_x))
        else:
            rd = None
            denied = ("denied", "SKIP", {"skip": "C-X is not a subset of G: " + why})
        dec = model.decode_peer_id(t.p)
        arms = [_arm("relative", relative_ok, put=_s(rp), get_local=_s(g_local), get_absolute_x=_s(g_x)),
                denied,
                _arm("peer_id", dec is not None, peer_id=t.p,
                     decoded=None if dec is None else [dec[0], dec[1], len(dec[2])])]
        control = (ctl(True, _s(rp).get("status") != _s(rd).get("status"), {"relative": _s(rp), "denied": _s(rd)})
                   if rd is not None else ctl(False, None, None, why="the denied arm did not run: " + why))
        return arms_result(arms, control,
                           "a path with no leading / is the local peer's, whatever its first segment")
    finally:
        t.close()


@item("CORE-TREE-PUT-CAS-2", SEC, "tree_operations/cas_match, cas_mismatch, cas_preserves_binding, "
      "put_cas_race_409_hash_mismatch, cas_absent_binding, core_tree_put_cas_2")
def tree_put_cas2(ctx):
    t = Tree(ctx)
    try:
        p1, p2, p3 = t.BOUND(), t.BOUND(), t.fresh()
        h1, h2 = t.E1["content_hash"], t.E2["content_hash"]
        rm = t.put(p1, t.E2, h1)
        rx = t.put(p2, t.E2, h2)
        ra = t.put(p3, t.E2, h1)
        b1, b2, b3 = t.bound(p1), t.bound(p2), t.bound(p3)
        arms = [_arm("match", S.answered_ok(rm) and b1 == h2, answer=_s(rm), bound_after=t.which(b1)),
                _arm("mismatch", _code(rx, 409, "hash_mismatch") and b2 == h1, answer=_s(rx), bound_after=t.which(b2)),
                _arm("absent", _code(ra, 409, "hash_mismatch") and b3 is None, answer=_s(ra), bound_after=t.which(b3))]
        return arms_result(arms, ctl(True, _s(rm).get("status") != _s(rx).get("status"),
                                     {"match": _s(rm), "mismatch": _s(rx)}),
                           "a non-zero expected_hash writes only over the binding it names")
    finally:
        t.close()


@item("CORE-TREE-DELETE-1", SEC, "tree_operations/core_tree_delete_1")
def tree_delete(ctx):
    """Check set 0.10, the suite §7 vector at 0.8.4.14: `put` with `entity` absent or null at a bound path → 200; a
    subsequent `get` → 404; a listing omits the path; the same `put` at an unbound path, absent or null, → 404 not_found. The
    vector's "emit fires `deleted`" has no wire arm (host-seam; §4.17)."""
    t = Tree(ctx)
    try:
        L = t.L()
        rc0 = t.put(L + "/c", t.E1)
        if not S.answered_ok(rc0):
            raise Skip("setup: the put of E1 at L/c was not 200: %r" % (_s(rc0),))
        before = _data(t.get(L + "/")).get("entries")
        ga0 = t.get(L + "/a")
        U = t.fresh()
        ra = t.put(L + "/a")                # entity absent
        rb = t.put(L + "/b", None)          # entity present and null
        rga, rgb = t.get(L + "/a"), t.get(L + "/b")
        rl = t.get(L + "/")
        ru = t.put(U)
        ru2 = t.put(t.fresh(), None)      # entity present and null, at a second unbound path
        ent = _data(rl).get("entries")
        keys = sorted(ent) if isinstance(ent, dict) else None

        def gone(r, e):
            return isinstance(r, S.Response) and r.status == 404 and not _is_entity(r, e)
        # `entity` absent (put/get/listing, joined) and `entity: null` (the _null arms, the text's "absent or null",
        # §3.9 and §6.3) are separate inputs, scored apart, each joined to the check that drives it.
        arms = [_arm("put", S.answered_ok(ra), absent=_s(ra)),
                _arm("get", gone(rga, t.E1), a=_s(rga)),
                _arm("listing", _is_listing(rl) and isinstance(ent, dict) and "c" in ent and "a" not in ent,
                     keys=keys, answer=_s(rl)),
                _arm("put_null", S.answered_ok(rb), null=_s(rb)),
                _arm("get_null", gone(rgb, t.E2), b=_s(rgb)),
                _arm("listing_null", _is_listing(rl) and isinstance(ent, dict) and "c" in ent and "b" not in ent,
                     keys=keys),
                _arm("unbound", _code(ru, 404, "not_found"), answer=_s(ru)),
                _arm("unbound_null", _code(ru2, 404, "not_found"), answer=_s(ru2))]
        control = ctl(True, isinstance(before, dict) and {"a", "b", "c"} <= set(before) and _is_entity(ga0, t.E1),
                      {"listing_before": sorted(before) if isinstance(before, dict) else None, "get_before": _s(ga0)})
        return arms_result(arms, control, "a put with no entity removed the binding: get 404, the listing omits it")
    finally:
        t.close()


@item("CORE-TREE-PUT-TRAILING-SLASH-1", SEC, "tree_operations/core_effective_put_trailing_slash_malformed")
def tree_put_trailing_slash(ctx):
    """§3.3, the 400 row: "an operation that targets a binding answers the same where that entry ends in `/`, which
    names a listing and never a binding (§1.4)" — `400 malformed_resource`."""
    t = Tree(ctx)
    try:
        L = t.L()
        r = t.put(L + "/x/", t.E1)
        rc = t.put(L + "/x", t.E1)
    finally:
        t.close()
    ok = _code(r, 400, "malformed_resource")
    return Result("PASS" if ok else "FAIL", "a put whose single target ends in / is 400 malformed_resource" if ok else
                  "not 400 malformed_resource", _s(r), ctl(True, S.answered_ok(rc), {"put_without_slash": _s(rc)}))


@item("CORE-TREE-DELETION-MARKER-1", SEC, "tree_operations/core_tree_deletion_marker_is_ordinary_binding")
def tree_deletion_marker(ctx):
    """§9.5: "The tree layer interprets no entity type: a marker put at a path is an ordinary binding." A
    system/deletion-marker put at a path is bound like any entity (CSF-131 records the type system's live-tree line)."""
    DM = model.entity("system/deletion-marker", {})
    t = Tree(ctx)
    try:
        L = t.L()
        rp = t.put(L + "/m", DM)
        rg = t.get(L + "/m")
        rl = t.get(L + "/")
        # the control: a real deletion at L/n, which the marker's binding MUST NOT look like
        t.put(L + "/n", t.E1)
        rd = t.put(L + "/n")              # entity absent (§6.3 "absent or null"): the null form is go's open defect
        rdg = t.get(L + "/n")
    finally:
        t.close()
    ent = _data(rl).get("entries")
    arms = [_arm("put", S.answered_ok(rp), answer=_s(rp)),
            _arm("get", _is_entity(rg, DM), answer=_s(rg)),
            _arm("listing", _is_listing(rl) and isinstance(ent, dict) and "m" in ent,
                 keys=sorted(ent) if isinstance(ent, dict) else None)]
    return arms_result(arms, ctl(True, S.answered_ok(rd) and isinstance(rdg, S.Response) and rdg.status == 404,
                                 {"deleted_get": _s(rdg)}),
                       "a deletion marker put at a path is an ordinary binding")


def _is_listing(r):
    return S.answered_ok(r) and _res(r).get("type") == "system/tree/listing"


@item("CORE-TREE-PUT-ADMISSION-1", SEC, "tree_operations/put_error_control_valid_200, put_undecodable_400_invalid_request, "
      "put_absent_content_hash_400_invalid_request, put_unsupported_content_hash_format_400, "
      "put_hash_mismatch_400_hash_mismatch, put_admission_before_the_precondition")
def tree_put_admission(ctx):
    t = Tree(ctx)
    try:
        E1, E2 = t.E1, t.E2
        cases = {"control": (E1, 200, None), "not_entity": ("cnf", 400, "invalid_request"),
                 "absent_hash": ({"type": E1["type"], "data": E1["data"]}, 400, "invalid_request"),
                 "unsupported_format": (dict(E1, content_hash=b"\x02" + b"\x00" * 64), 400,
                                        "unsupported_content_hash_format"),
                 "mismatch": (dict(E1, content_hash=E2["content_hash"]), 400, "hash_mismatch")}
        arms = []
        for k, (x, st, code) in cases.items():
            r = t.put(t.fresh(), x)
            ok = S.answered_ok(r) if st == 200 else _code(r, st, code)
            arms.append(_arm(k, ok, answer=_s(r)))
        p = t.BOUND()
        tampered = dict(E2, content_hash=E1["content_hash"])
        rb = t.put(p, tampered, E2["content_hash"])
        bb = t.bound(p)
        arms.append(_arm("before_precondition", _code(rb, 400, "hash_mismatch") and bb == E1["content_hash"],
                         answer=_s(rb), bound_after=t.which(bb)))
        rc = t.put(p, E2, E2["content_hash"])
        return arms_result(arms, ctl(True, _code(rc, 409, "hash_mismatch"), {"precondition_alone": _s(rc)}),
                           "put admission: structure, then hash, before the precondition")
    finally:
        t.close()


@item("CORE-TREE-REMOVE-1", SEC, "tree_operations/put_remove_unbound_404_not_found, put_remove_bound_200, "
      "put_remove_cas_unbound_409, put_remove_unwritable_403, put_unwritable_zero_hash_403, "
      "put_unwritable_guessed_hash_403")
def tree_remove(ctx):
    t = Tree(ctx)
    try:
        h1, h2 = t.E1["content_hash"], t.E2["content_hash"]
        P, Pb, U, U2 = t.BOUND(), t.BOUND(), t.fresh(), t.fresh()
        cr = t.c_read()
        ru = t.put(U)
        rb = t.put(P)
        gb = t.get(P)
        rcu = t.put(U2, ABSENT, h1)
        uw = [t.put(Pb, cap=cr), t.put(U, cap=cr)]
        zw = [t.put(Pb, t.E2, ZERO_HASH, cap=cr), t.put(U, t.E2, ZERO_HASH, cap=cr),
              t.put(Pb, ABSENT, ZERO_HASH, cap=cr), t.put(U, ABSENT, ZERO_HASH, cap=cr)]
        gw = [t.put(Pb, t.E2, h1, cap=cr), t.put(Pb, t.E2, h2, cap=cr),
              t.put(Pb, ABSENT, h1, cap=cr), t.put(Pb, ABSENT, h2, cap=cr)]
        kept = t.bound(Pb) == h1
        arms = [_arm("unbound", _code(ru, 404, "not_found"), answer=_s(ru)),
                _arm("bound", S.answered_ok(rb) and not _is_entity(gb, t.E1), answer=_s(rb), get_after=_s(gb)),
                _arm("cas_unbound", _code(rcu, 409, "hash_mismatch"), answer=_s(rcu)),
                _arm("unwritable", all(_code(r, 403) for r in uw) and kept, answers=[_s(r) for r in uw]),
                _arm("zero_unwritable", all(_code(r, 403) for r in zw) and kept, answers=[_s(r) for r in zw]),
                _arm("guessed_unwritable", all(_code(r, 403) for r in gw) and kept, answers=[_s(r) for r in gw])]
        return arms_result(arms, ctl(True, _code(ru, 404) and _code(uw[1], 403),
                                     {"under_G": _s(ru), "under_C_READ": _s(uw[1])}),
                           "a removal answers for the binding it names, and the path check comes first")
    finally:
        t.close()


def _hash_result(r):
    """§6.3 `put`'s result: the `data` of a `system/hash` entity, a byte string; else None, with what was there."""
    res = _res(r)
    if S.answered_ok(r) and res.get("type") == "system/hash" and isinstance(res.get("data"), bytes):
        return res["data"]
    return None


@item("CORE-TREE-PUT-RESULT-1", SEC, "tree_operations/put_answers_the_bound_hash_as_a_system_hash")
def tree_put_result(ctx):
    t = Tree(ctx)
    try:
        p = t.fresh()
        rw = t.put(p, t.E1)
        h = _hash_result(rw)
        rn = t.put(p, t.E2, h) if h is not None else None      # the value names the binding, as expected_hash
        h2 = _hash_result(rn) if rn is not None else None
        E3 = t.entity("E3")
        rs = t.put(p, E3, h) if h is not None else None        # the control: that value, now stale
        kept = t.bound(p)
    finally:
        t.close()
    arms = [_arm("write", h == t.E1["content_hash"], answer=_s(rw), result=_res(rw)),
            _arm("conditional", rn is not None and h2 == t.E2["content_hash"],
                 answer=_s(rn) if rn is not None else None, result=_res(rn) if rn is not None else None)]
    return arms_result(arms, ctl(rs is not None, rs is not None and _code(rs, 409, "hash_mismatch")
                                 and kept == t.E2["content_hash"],
                                 {"stale_expected_hash": _s(rs) if rs is not None else None,
                                  "bound_after": kept.hex() if isinstance(kept, bytes) else kept}),
                       "a put answers a system/hash whose data is the hash bound after it")


@item("CORE-TREE-PUT-RESULT-2", SEC, "tree_operations/put_removal_answers_zero_hash")
def tree_put_result_removal(ctx):
    t = Tree(ctx)
    try:
        P = t.BOUND()
        rr = t.put(P)
        rc = t.put(P, t.E2, ZERO_HASH)                         # CAS-create with the answer: the path is unbound
        U = t.fresh()
        ru = t.put(U)                                          # the control: no binding to remove
    finally:
        t.close()
    arms = [_arm("removal", _hash_result(rr) == ZERO_HASH, answer=_s(rr), result=_res(rr)),
            _arm("cas_create_after", S.answered_ok(rc), answer=_s(rc))]
    return arms_result(arms, ctl(True, _code(ru, 404, "not_found"), {"unbound_removal": _s(ru)}),
                       "a removal answers a system/hash whose data is ZERO_HASH")


@item("CORE-TREE-GET-REQUEST-1", SEC, "tree_operations/get_empty_mode_400_invalid_params, "
      "get_listing_limit_zero_returns_no_entries, get_hash_mode_result_is_system_hash_byte_string")
def tree_get_request(ctx):
    t = Tree(ctx)
    try:
        L = t.L()
        re_ = t.get(L + "/a", {"mode": ""})
        rl = t.get(L + "/", {"limit": 0})
        rh = t.get(L + "/a", {"mode": "hash"})
        ent = _data(rl).get("entries")
        hres = _res(rh)
        arms = [_arm("empty_mode", _code(re_, 400, "invalid_params"), answer=_s(re_)),
                _arm("limit_zero", S.answered_ok(rl) and _res(rl).get("type") == "system/tree/listing"
                     and isinstance(ent, dict) and len(ent) == 0, answer=_s(rl)),
                _arm("hash_mode", S.answered_ok(rh) and hres.get("type") == "system/hash"
                     and hres.get("data") == t.E1["content_hash"], answer=_s(rh), result_type=hres.get("type"))]
        c1 = t.get(L + "/a", {"mode": "entity"})
        c2 = t.get(L + "/")
        e2 = _data(c2).get("entries")
        return arms_result(arms, ctl(True, _is_entity(c1, t.E1) and isinstance(e2, dict) and len(e2) == 2,
                                     {"mode_entity": _s(c1), "no_limit": sorted(e2) if isinstance(e2, dict) else None}),
                           "get-request: an empty mode is refused, limit 0 lists nothing, mode hash is a system/hash")
    finally:
        t.close()


@item("CORE-TREE-PUT-CANONICAL-1", SEC, "tree_operations/core_put_control_valid_200, core_put_noncanonical_ecf_refused, "
      "core_put_p6_undefined_refused, core_put_p6_invalid_utf8_refused, core_put_p6_unassigned_simple_refused")
def tree_put_canonical(ctx):
    t = Tree(ctx)
    try:
        values = {"control": b"\x05", "nonminimal": b"\x18\x05", "undefined": b"\xf7", "invalid_utf8": b"\x61\xff",
                  "unassigned_simple": b"\xe0"}
        arms, obs = [], {}
        for k, raw in values.items():
            x = model.entity("test/py-entity-core-protocol", {"v": cbor.RawCBOR(raw), "nonce": secrets.token_bytes(8)})
            r = t.put(t.fresh(), x)
            obs[k] = _s(r)
            # a pre-admission refusal names nothing (§4.11; check-set §2): status and code, signed
            ok = S.answered_ok(r) if k == "control" else (isinstance(r, S.Response) and r.signed and r.status == 400
                                                          and r.code == "non_canonical_ecf")
            arms.append(_arm(k, ok, answer=obs[k]))
        return arms_result(arms, ctl(True, _answer(obs["control"]) != _answer(obs["nonminimal"]),
                                     {"control": obs["control"], "nonminimal": obs["nonminimal"]}),
                           "a put whose entity is CBOR that is not canonical ECF is 400 non_canonical_ecf")
    finally:
        t.close()


@item("CORE-RESOURCE-EFFECTIVE-1", SEC, "tree_operations/core_effective_self_excluded_path_required, "
      "core_effective_witness_reads_q, core_effective_antecedent_denied, core_effective_put_two_targets_ambiguous, "
      "core_effective_put_pattern_malformed")
def resource_effective(ctx):
    t = Tree(ctx)
    try:
        L = t.L()
        P, Q = L + "/a", L + "/b"
        cq, cinc = t.child(t.G, [{"handlers": {"include": ["system/tree"]}, "resources": {"include": ["/%s/%s" % (t.p, Q)]},
                                  "operations": {"include": ["get", "put"]}}])
        cap = (cq, t.G_inc + cinc)
        ra = t.get(None, cap=cap, resource={"targets": [P], "exclude": [P]})
        rb = t.get(None, cap=cap, resource={"targets": [P, Q], "exclude": [P]})
        rc = t.get(P, cap=cap)
        rd = t.put(None, t.E1, resource={"targets": [L + "/c", L + "/d"]})
        re_ = t.put(None, t.E1, resource={"targets": [L + "/*"]})
        # (f), new in the vector at 0.8.4.14 and in §3.3: a single target ending in `/` on an operation that targets
        # a binding names a listing, never a binding. Its own control (f′): the same put without the trailing `/`
        rf = t.put(None, t.E1, resource={"targets": [L + "/f/"]})
        rf2 = t.put(None, t.E1, resource={"targets": [L + "/f"]})
        arms = [_arm("a", _code(ra, 400, "path_required"), answer=_s(ra)),
                _arm("b", _is_entity(rb, t.E2), answer=_s(rb)),
                _arm("c", _code(rc, 403, "capability_denied"), answer=_s(rc)),
                _arm("d", _code(rd, 400, "ambiguous_resource"), answer=_s(rd)),
                _arm("e", _code(re_, 400, "malformed_resource"), answer=_s(re_)),
                _arm("f", _code(rf, 400, "malformed_resource"), answer=_s(rf), f_prime=_s(rf2))]
        arm_controls = {"f": "differed" if S.answered_ok(rf2) and _answer(_s(rf2)) != _answer(_s(rf)) else "same"}
        return arms_result(arms, ctl(True, _s(rc).get("status") != _s(rb).get("status"), {"c": _s(rc), "b": _s(rb)}),
                           "the tree handler acts on the effective set", arm_controls=arm_controls)
    finally:
        t.close()
