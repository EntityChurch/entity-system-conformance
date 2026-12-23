"""Check-set §3.18 (0.9, reading ENTITY-CORE-PROTOCOL.md 0.8.4) — what a peer declares and sends, its resource bounds,
and other peers' namespaces in its tree.

Terms, as the section head names them: G, S-WRITE, W, E1, E2 (§3.7, §3.17).
"""

import hashlib
import secrets
import time

from .. import cbor, model, plain, session as S
from ..chain import Seat, covers
from . import Result, Skip, arms_result, ctl, established, item
from .s317 import Tree

SEC = "3.18"
DEFAULT_MAX_PAYLOAD = 16 * 1024 * 1024        # §4.10's recommended default (non-normative; CSF-117)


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
        hf, kt = hello.get("hash_formats"), hello.get("key_types")
        ident = s.responder.get("data") if isinstance(s.responder, dict) else {}
        arms = [_arm("format_advertised", isinstance(hf, list) and len(hf) > 0 and "ecfv1-sha256" in hf, hash_formats=hf),
                _arm("keytype_advertised", isinstance(kt, list) and len(kt) > 0 and "ed25519" in kt, key_types=kt),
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
    bad_signer = [repr(e["data"].get("signer"))[:40] for e in sigs
                  if not (isinstance(e.get("data"), dict) and isinstance(e["data"].get("signer"), bytes))]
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
    pos = ctx.posture or {}
    for k in ("max_payload", "max_envelope_size", "max_payload_bytes"):
        v = pos.get(k)
        if isinstance(v, int) and not isinstance(v, bool):
            return v, "posture"
    return DEFAULT_MAX_PAYLOAD, "§4.10's recommended default, 16 MiB (the posture declares none; CSF-117)"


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
    st = Seat(ctx, need_live=False)
    W = "local/py-entity-core-protocol/bound-%s" % secrets.token_hex(4)
    try:
        rc = st.s.call(_sized_put(st, W + "/under", B - 1024), timeout=120)
        over = _sized_put(st, W + "/over", B + 1)
        ro = st.s.call(over, timeout=120)
    finally:
        st.close()
    closed = not isinstance(ro, S.Response)
    over_ok = (isinstance(ro, S.Response) and ro.signed and ro.status == 413 and ro.code == "payload_too_large"
               and ro.request is None) or closed
    s2 = established(ctx, probe=False)
    try:
        r2 = s2.call(s2.probe())
    finally:
        s2.close()
    arms = [_arm("over", over_ok, B=B, B_source=src, answer=S.ev_summary(ro) if not closed else ro),
            _arm("serving", S.answered_ok(r2), answer=S.ev_summary(r2))]
    under_413 = isinstance(rc, S.Response) and rc.status == 413
    return arms_result(arms, ctl(True, not under_413, {"under": S.ev_summary(rc) if isinstance(rc, S.Response) else rc}),
                       "an EXECUTE over the declared maximum is 413 payload_too_large, and the peer keeps serving")


@item("CORE-BOUND-CONNECTIONS-1", SEC, "resource_bounds/r3_connection_flood")
def bound_connections(ctx):
    conns, outcome = [], {"session": 0, "refused": 0, "refused_503": 0, "connect_failed": 0, "other": 0}
    try:
        for _ in range(256):
            try:
                c = plain.Conn(ctx.addr, 5.0)
            except OSError:
                outcome["connect_failed"] += 1
                continue
            c.send(plain.OPENING + secrets.token_bytes(32))
            conns.append(c)
        deadline = time.monotonic() + 10.0
        for c in conns:
            b = c.read_exact(33, deadline)
            if b is not None and b[0] == 0:
                outcome["session"] += 1
            elif c.eof:
                outcome["refused"] += 1
            else:
                outcome["other"] += 1
    finally:
        for c in conns:
            c.close()
    time.sleep(1.0)
    s2 = established(ctx, probe=False)
    try:
        r2 = s2.call(s2.probe())
    finally:
        s2.close()
    # 'other' is a connection that neither opened a session nor closed within the window: not a clean refusal
    arms = [_arm("flood", outcome["other"] == 0, **outcome),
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
