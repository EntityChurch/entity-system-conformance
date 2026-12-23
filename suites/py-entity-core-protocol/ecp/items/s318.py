"""Check-set §3.18 (0.10, reading ENTITY-CORE-PROTOCOL.md 0.8.4.14) — what a peer declares and sends, its resource bounds,
and other peers' namespaces in its tree.

Terms, as the section head names them: G, S-WRITE, W, E1, E2 (§3.7, §3.17).
"""

import hashlib
import secrets
import time

from .. import cbor, model, session as S
from ..chain import Seat, covers
from . import Result, Skip, arms_result, ctl, established, item
from .s317 import Tree

SEC = "3.18"


def _arm(name, ok, **obs):
    return (name, "PASS" if ok else "FAIL", obs)


def _res(r):
    return r.result if isinstance(r, S.Response) and isinstance(r.result, dict) else {}


def _is_entity(r, ent):
    res = _res(r)
    return S.answered_ok(r) and res.get("content_hash") == ent["content_hash"]


@item("CORE-NEGOTIATE-FLOOR-1", SEC, "negotiation/format_advertised, negotiation/keytype_advertised, "
      "negotiation/floor_identity")
def negotiate_floor(ctx):
    s = established(ctx, probe=False)
    try:
        root = s.first.get("root") if isinstance(s.first, dict) else None
        hello = root.get("data") if isinstance(root, dict) and isinstance(root.get("data"), dict) else {}
        # §4.5 Hello Defaults: an absent member is its default, which names the floor value
        hf = hello.get("hash_formats", ["ecfv1-sha256"])
        kt = hello.get("key_types", ["ed25519"])
        ident = s.responder.get("data") if isinstance(s.responder, dict) else {}
        arms = [_arm("format_advertised", isinstance(hf, list) and "ecfv1-sha256" in hf, hash_formats=hf,
                     absent_read_as_default="hash_formats" not in hello),
                _arm("keytype_advertised", isinstance(kt, list) and "ed25519" in kt, key_types=kt,
                     absent_read_as_default="key_types" not in hello),
                _arm("floor_identity", isinstance(ident, dict) and ident.get("key_type") == "ed25519",
                     key_type=ident.get("key_type") if isinstance(ident, dict) else None)]
        return arms_result(arms, ctl(False, None, None, why="the item reads what the peer declares (check-set §3.18)"),
                           "the floor's hash format and key type are offered, and the identity key is Ed25519")
    finally:
        s.close()


def _entities(env):
    """Every entity an envelope carries at its top: the root, each included value, and the response's result."""
    out = []
    if not isinstance(env, dict):
        return out
    root = env.get("root")
    if isinstance(root, dict):
        out.append(root)
        d = root.get("data")
        if isinstance(d, dict) and isinstance(d.get("result"), dict) and "content_hash" in d["result"]:
            out.append(d["result"])
    inc = env.get("included")
    if isinstance(inc, dict):
        out += [v for v in inc.values() if isinstance(v, dict)]
    return out


def _hashes(x, acc):
    """Every content_hash in x, recursively (entities nested in results and listings included)."""
    if isinstance(x, dict):
        for k, v in x.items():
            if k == "content_hash":
                acc.append(v)
            else:
                _hashes(v, acc)
    elif isinstance(x, list):
        for v in x:
            _hashes(v, acc)
    return acc


@item("CORE-ENCODING-RECEIVED-1", SEC, "encoding/ecf_key_ordering, hash_wire_format, hash_algorithm_byte, "
      "entity_hash_valid, signature_signer_is_hash, caveats_flat_struct")
def encoding_received(ctx):
    st = Seat(ctx, need_live=False)
    try:
        frames = [(st.s.first_raw, st.s.first)]
        rs = [st.tree_get("system/type/primitive/string"), st.tree_get("system/type/"),
              st.request_mint([st.C0()])]
        frames += [(r.raw, r.env) for r in rs if isinstance(r, S.Response)]
    finally:
        st.close()
    viol = []
    for raw, _ in frames:
        _, v = cbor.decode_report(raw)
        viol += v[:2]
    ents = [e for _, env in frames for e in _entities(env)]
    hashes = [h for _, env in frames for h in _hashes(env, [])]
    bad_form = [h.hex() if isinstance(h, bytes) else repr(h) for h in hashes
                if not (isinstance(h, bytes) and len(h) >= 1 and h[0] in model.FORMAT_DIGEST
                        and len(h) == 1 + model.FORMAT_DIGEST[h[0]])]
    bad_code = [h[:1].hex() for h in hashes if isinstance(h, bytes) and h and h[0] not in model.FORMAT_DIGEST]
    bad_hash = [e.get("type") for e in ents if not model.hash_binds(e)]
    sigs = [e for e in ents if e.get("type") == "system/signature"]
    def _is_hash(x):
        return isinstance(x, bytes) and len(x) >= 1 and x[0] in model.FORMAT_DIGEST and \
            len(x) == 1 + model.FORMAT_DIGEST[x[0]]
    bad_signer = [repr(e["data"].get("signer"))[:40] for e in sigs
                  if not (isinstance(e.get("data"), dict) and _is_hash(e["data"].get("signer")))]
    toks = [e for e in ents if e.get("type") == "system/capability/token" and isinstance(e.get("data"), dict)]
    bad_cav = [repr(e["data"].get("delegation_caveats"))[:40] for e in toks
               if "delegation_caveats" in e["data"] and not isinstance(e["data"]["delegation_caveats"], dict)]
    arms = [_arm("ecf_key_ordering", len(frames) == 4 and not viol, frames=len(frames), violations=viol),
            _arm("hash_wire_format", bool(hashes) and not bad_form, hashes=len(hashes), bad=bad_form[:5]),
            _arm("hash_algorithm_byte", bool(hashes) and not bad_code, bad=bad_code[:5]),
            _arm("entity_hash_valid", bool(ents) and not bad_hash, entities=len(ents), bad=bad_hash[:5]),
            _arm("signature_signer_is_hash", not bad_signer, signatures=len(sigs), bad=bad_signer[:5]),
            _arm("caveats_flat_struct", not bad_cav, tokens=len(toks), bad=bad_cav)]
    return arms_result(arms, ctl(False, None, None, why="no input makes a peer send a wrong form (check-set §3.18)"),
                       "every frame and entity received is canonical, with hashes and signatures in their wire form")


def _max_payload(ctx):
    """(B, source) from the posture, or (None, …) where it declares none: §4.10's 16 MiB is a recommended default,
    not a bound a peer must have (CSF-117)."""
    pos = ctx.posture or {}
    for k in ("max_payload", "max_envelope_size", "max_payload_bytes"):
        v = pos.get(k)
        if isinstance(v, int) and not isinstance(v, bool):
            return v, "posture"
    return None, "the posture declares none"


EDGE_FLOOR = 64 * 1024                           # the search's first size
EDGE_CAP = 64 * 1024 * 1024                      # the largest size it sends
EDGE_STEP = 1024                                 # the bisection's resolution


def _payload_probe(ctx, size, W):
    """('admitted' | 'refused', answer, reset): PUT(size) on a fresh session. `refused` is a 413 or a transport that
    ended with no answer; any other answer is `admitted` (the bound let the frame through)."""
    st = Seat(ctx, need_live=False)
    try:
        env = _sized_put(st, "%s/s%d" % (W, size), size)
        st.s.ch.conn.read_while_sending = True
        r = st.s.call(env, timeout=120)
        reset = st.s.ch.conn.reset
    finally:
        st.close()
    if isinstance(r, S.Response):
        return ("refused" if r.status == 413 else "admitted"), r, reset
    return "refused", r, reset


def _payload_edge(ctx, W):
    """(B, R, source, search): the largest size admitted and the smallest refused, found by doubling from EDGE_FLOOR
    and bisecting to EDGE_STEP, each probe on a fresh session. B None where no edge was found."""
    search = {}
    lo = EDGE_FLOOR
    search[lo] = _payload_probe(ctx, lo, W)
    if search[lo][0] != "admitted":
        return None, None, "the smallest probe (%d bytes) was not admitted" % lo, {lo: search[lo][0]}
    hi = 2 * lo
    while True:
        search[hi] = _payload_probe(ctx, hi, W)
        if search[hi][0] != "admitted":
            break
        lo = hi
        if hi >= EDGE_CAP:
            return None, None, "every size up to %d bytes was admitted" % EDGE_CAP, {d: v[0] for d, v in search.items()}
        hi = min(2 * hi, EDGE_CAP)
    while hi - lo > EDGE_STEP:
        mid = (lo + hi) // 2
        search[mid] = _payload_probe(ctx, mid, W)
        lo, hi = (mid, hi) if search[mid][0] == "admitted" else (lo, mid)
    return lo, hi, "the peer's own edge: %d admitted, %d not (the posture declares none; CSF-117)" % (lo, hi), \
        {d: v[0] for d, v in sorted(search.items())}


def envelope_over_size(ctx):
    """(size, source, search): an envelope size the peer must refuse, by `CORE-BOUND-PAYLOAD-1`'s setup — one past
    the declared bound, else R, the smallest size not admitted at the peer's own edge. size None where no edge was
    found. Searched once per run and peer; the items that send an over-sized frame share it."""
    if getattr(ctx, "_envelope_over_size", None) is None:
        B, src = _max_payload(ctx)
        if B is not None:
            ctx._envelope_over_size = (B + 1, "declared by the posture", None)
        else:
            B, R, src, search = _payload_edge(ctx, "local/py-entity-core-protocol/bound-%s" % secrets.token_hex(4))
            ctx._envelope_over_size = (R if B is not None else None, src, search)
    return ctx._envelope_over_size


def _sized_put(st, path, size):
    """An authored put whose encoded envelope is exactly `size` bytes (padding in the entity's data)."""
    pad = max(0, size - 2048)
    for _ in range(8):
        ent = model.entity("test/py-entity-core-protocol", {"pad": b"\x00" * pad})
        env = st.authored(st.G, st.G_inc, operation="put", targets=[path],
                          params=model.entity("system/tree/put-request", {"entity": ent}))
        n = len(S.encode_env(env))
        if n == size:
            return env
        pad += size - n
    raise Skip("setup: could not size the envelope to %d bytes" % size)


@item("CORE-BOUND-PAYLOAD-1", SEC, "resource_bounds/r1_payload_over_limit")
def bound_payload(ctx):
    B, src = _max_payload(ctx)
    W = "local/py-entity-core-protocol/bound-%s" % secrets.token_hex(4)
    search = None
    if B is None:
        # no declared bound (CSF-117): find the peer's own edge and drive past it. A peer with no edge inside the
        # search is not shown wrong by it: inconclusive, never PASS
        B, R, src, search = _payload_edge(ctx, W)
        if B is None:
            return Result("inconclusive", "no envelope-size bound found: " + src, {"search": search},
                          ctl(False, False, {}, "the edge was not found"))
        over_size, under_size = R, B
    else:
        over_size, under_size = B + 1, B - 1024
    st = Seat(ctx, need_live=False)
    try:
        rc = st.s.call(_sized_put(st, W + "/under", under_size), timeout=120)
    finally:
        st.close()
    st = Seat(ctx, need_live=False)
    try:
        over = _sized_put(st, W + "/over", over_size)
        # read while writing: a 413 sent before the frame is all in is read before a reset can discard it
        st.s.ch.conn.read_while_sending = True
        ro = st.s.call(over, timeout=120)
        reset = st.s.ch.conn.reset
    finally:
        st.close()
    # §4.10(a) and §4.11: a signed 413 payload_too_large with no `request` is the only conformant answer. A bare
    # close and a silent drop are each non-conformant, and different failures (§4.11), recorded apart. The suite
    # reads while it writes, so a frame the peer sent before resetting is read: a reset with no frame read is a close
    # with no coded frame, and FAILs. A reset after a frame was read cannot hide it
    if isinstance(ro, S.Response):
        over_out = "PASS" if (ro.signed and ro.status == 413 and ro.code == "payload_too_large"
                              and ro.request is None) else "FAIL"
        over_obs = {"answer": S.ev_summary(ro)}
    else:
        kind = ro[0] if isinstance(ro, tuple) and ro else ro
        failure = "no answer and no close (a silent drop)" if kind == "timeout" and not reset \
            else "a close with no coded frame (%s)" % (kind,)
        over_obs = {"answer": ro, "reset": reset, "failure": failure,
                    "reason": "§4.11 requires a coded, signed frame"}
        over_out = "FAIL"
    s2 = established(ctx, probe=False)
    try:
        r2 = s2.call(s2.probe())
    finally:
        s2.close()
    arms = [("over", over_out, dict(over_obs, B=B, B_source=src)),
            _arm("serving", S.answered_ok(r2), answer=S.ev_summary(r2))]
    under_413 = isinstance(rc, S.Response) and rc.status == 413
    return arms_result(arms, ctl(True, not under_413, {"under": S.ev_summary(rc) if isinstance(rc, S.Response) else rc}),
                       "an EXECUTE over the declared maximum is 413 payload_too_large, and the peer keeps serving")


FLOOD = 256
FLOOD_WINDOW = 30.0


def _flood_one(ctx, deadline, held, lock):
    """One flood connection over the run's binding: its exchange, then its first frame. Returns its outcome:
    session (the first frame arrived) | refused (the transport ended) | refused_503 (a frame answering 503
    too_many_connections) | connect_failed | other (neither, within the window)."""
    try:
        s = S.Session(ctx)
    except OSError:
        return "connect_failed"
    with lock:
        held.append(s)
    try:
        opened = s.ch.open(deadline)
    except OSError:
        return "refused"
    if not opened:
        return "refused" if s.ch.conn.eof else "other"
    ev = s.ch.next_event(deadline)
    if ev[0] == "frame":
        env, _, _ = S.decode_frame(ev[1])
        root = env.get("root") if isinstance(env, dict) else None
        d = root.get("data") if isinstance(root, dict) and isinstance(root.get("data"), dict) else {}
        res = d.get("result") if isinstance(d.get("result"), dict) else {}
        rd = res.get("data") if isinstance(res.get("data"), dict) else {}
        if isinstance(root, dict) and root.get("type") == S.RESPONSE and d.get("status") == 503 \
                and rd.get("code") == "too_many_connections":
            return "refused_503"
        return "session"
    if ev[0] in ("eof", "close"):
        return "refused"
    return "other"


@item("CORE-BOUND-CONNECTIONS-1", SEC, "resource_bounds/r3_connection_flood")
def bound_connections(ctx):
    import threading
    outcome = {"session": 0, "refused": 0, "refused_503": 0, "connect_failed": 0, "other": 0}
    held, lock, results = [], threading.Lock(), []
    deadline = time.monotonic() + FLOOD_WINDOW

    def run():
        o = _flood_one(ctx, deadline, held, lock)
        with lock:
            results.append(o)
    ths = [threading.Thread(target=run, daemon=True) for _ in range(FLOOD)]
    try:
        for t in ths:                       # every connection opened at once, and each held until all are judged
            t.start()
        for t in ths:
            t.join(FLOOD_WINDOW + 10)
    finally:
        with lock:
            for s in held:
                s.close()
    for o in results:
        outcome[o] += 1
    outcome["unjudged"] = FLOOD - len(results)
    outcome["binding"] = getattr(ctx, "channel", "plain")
    time.sleep(1.0)
    s2 = established(ctx, probe=False)
    try:
        r2 = s2.call(s2.probe())
    finally:
        s2.close()
    # 'other' is a connection that neither opened a session nor closed within the window: not a clean refusal
    arms = [_arm("flood", outcome["other"] == 0 and outcome["unjudged"] == 0, **outcome),
            _arm("serving", S.answered_ok(r2), answer=S.ev_summary(r2))]
    return arms_result(arms, ctl(False, None, None, why="the item scores survival (check-set §3.18)"),
                       "under a flood each connection was admitted or refused cleanly, and the peer kept serving")


@item("CORE-TREE-NAMESPACE-1", SEC, "universal_address_space/grants_sufficient, local_peer_relative_equals_absolute, "
      "local_absolute_equals_peer_relative, foreign_namespace_publish_lands_at_absolute_path, "
      "foreign_namespace_invisible_under_local, peer_relative_never_resolves_to_foreign, "
      "foreign_namespace_listing_at_peer_root, foreign_namespace_listing_at_subpath")
def tree_namespace(ctx):
    t = Tree(ctx)
    try:
        O = model.Identity(hashlib.sha256(b"cnf-uas/" + secrets.token_bytes(8)).digest()).peer_id
        V = t.W + "/uas"
        p = t.p
        g = t.G["data"]
        grants = all(covers(g, p, p, "system/tree", op, path) for op in ("put", "get")
                     for path in ("/%s/%s/x" % (p, V), "/%s/%s/x" % (O, V)))
        arms = [_arm("grants", grants)]
        if not grants:
            names = ("relative_equals_absolute", "absolute_equals_relative", "foreign_publish", "foreign_invisible",
                     "relative_never_foreign", "foreign_listing_root", "foreign_listing_subpath")
            arms += [(n, "SKIP", {"skip": "precondition: G does not cover tree put/get at both namespaces"})
                     for n in names]
            return arms_result(arms, ctl(False, None, None, why="setup not met"), "")
        r1 = t.put(V + "/r1", t.E1)
        g1 = t.get("/%s/%s/r1" % (p, V))
        r2 = t.put("/%s/%s/a1" % (p, V), t.E1)
        g2 = t.get(V + "/a1")
        r3 = t.put("/%s/%s/probe" % (O, V), t.E2)
        g3 = t.get("/%s/%s/probe" % (O, V))
        g4 = t.get("/%s/%s/probe" % (p, V))
        r5 = t.put(V + "/iso", t.E1)
        g5 = t.get("/%s/%s/iso" % (O, V))
        l6 = t.get("/%s/" % O)
        l7 = t.get("/%s/%s/" % (O, V))
        e6 = _res(l6).get("data", {}).get("entries") if isinstance(_res(l6).get("data"), dict) else None
        e7 = _res(l7).get("data", {}).get("entries") if isinstance(_res(l7).get("data"), dict) else None
        first = V.split("/")[0]
        s_ = S.ev_summary
        arms += [_arm("relative_equals_absolute", S.answered_ok(r1) and _is_entity(g1, t.E1), put=s_(r1), get=s_(g1)),
                 _arm("absolute_equals_relative", S.answered_ok(r2) and _is_entity(g2, t.E1), put=s_(r2), get=s_(g2)),
                 _arm("foreign_publish", S.answered_ok(r3) and _is_entity(g3, t.E2), put=s_(r3), get=s_(g3)),
                 _arm("foreign_invisible", not _is_entity(g4, t.E2), get=s_(g4)),
                 _arm("relative_never_foreign", S.answered_ok(r5) and not _is_entity(g5, t.E1), put=s_(r5), get=s_(g5)),
                 _arm("foreign_listing_root", S.answered_ok(l6) and isinstance(e6, dict) and first in e6,
                      keys=sorted(e6)[:10] if isinstance(e6, dict) else None),
                 _arm("foreign_listing_subpath", S.answered_ok(l7) and isinstance(e7, dict) and "probe" in e7,
                      keys=sorted(e7)[:10] if isinstance(e7, dict) else None)]
        return arms_result(arms, ctl(True, _is_entity(g3, t.E2) and not _is_entity(g4, t.E2),
                                     {"foreign": s_(g3), "local": s_(g4)}),
                           "another peer's paths are a namespace of their own, reached only absolutely")
    finally:
        t.close()
