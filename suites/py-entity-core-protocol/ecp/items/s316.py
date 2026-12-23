"""Check-set §3.16 (0.10, reading ENTITY-CORE-PROTOCOL.md 0.8.4.14) — handlers: the bootstrap handlers as published,
and `register`.

Terms, as the section head names them: G and GET(t) (§3.15); BOOT (connect, tree, capability, handler, with the operations
the text gives each); MANIFEST(H) (the operation specs §6.2's code block writes for H, read from the pinned text);
AREA (local/cnf-{r}); BODY (a compute/literal bound at {AREA}/body); REG (register under G at system/handler/{P} with
manifest {name: "cnf-h", operations: {noop: {}}, expression_path: "{AREA}/body"}).
"""

import re
import secrets

from .. import ed25519, model, paths, session as S
from ..chain import Seat
from . import Result, Skip, arms_result, ctl, item

SEC = "3.16"
BOOT = (("connect", "system/protocol/connect", ("authenticate", "renew")),
        ("tree", "system/tree", ("get", "put")),
        ("capability", "system/capability", ("request", "revoke", "configure", "delegate")),
        ("handler", "system/handler", ("register", "unregister")))


def _res(r):
    return r.result if isinstance(r, S.Response) and isinstance(r.result, dict) else {}


def _data(r):
    d = _res(r).get("data")
    return d if isinstance(d, dict) else {}


def _is(r, etype):
    return S.answered_ok(r) and _res(r).get("type") == etype


def _arm(name, ok, r=None, **obs):
    if r is not None:
        obs["answer"] = S.ev_summary(r)
    return (name, "PASS" if ok else "FAIL", obs)


@item("CORE-HANDLER-LISTING-1", SEC, "handlers/handlers_listing_available")
def handler_listing(ctx):
    t = Seat(ctx, need=(("system/tree", "get", "system/handler/system/tree"),), need_live=False)
    try:
        r = t.tree_get("system/handler/")
        ent = _data(r).get("entries")
        ok = _is(r, "system/tree/listing") and isinstance(ent, dict) and len(ent) > 0
        rc = t.tree_get("system/handler/system/tree")
        control = ctl(True, _res(rc).get("type") != "system/tree/listing",
                      {"answer": S.ev_summary(rc), "type": _res(rc).get("type")})
        return Result("PASS" if ok else "FAIL",
                      "system/handler/ answers a system/tree/listing" if ok
                      else "system/handler/ did not answer a non-empty system/tree/listing",
                      {"answer": S.ev_summary(r), "entries": len(ent) if isinstance(ent, dict) else None}, control)
    finally:
        t.close()


def _type_published(t, name, cache):
    if name not in cache:
        r = t.tree_get("system/type/" + name)
        cache[name] = _is(r, "system/type") and _data(r).get("name") == name
    return cache[name]


def manifests():
    """MANIFEST: {pattern: {operation: {"input_type": t?, "output_type": t?} or None}}, read from §6.2's code block.
    None is an operation whose spec §6.2 writes `{...}`: it names no type, and there is nothing to match."""
    with open(paths.CORE_SPEC, encoding="utf-8") as f:
        text = f.read()
    a = text.index("\n### 6.2 System Handlers")
    s = text.index("```\n", a) + 4
    blk = text[s:text.index("```", s)]
    out = {}
    for sec in re.split(r"\n(?=\S[^\n]*Handler:)", blk):
        m = re.search(r'pattern:\s+"([^"]+)"', sec)
        if not m or "operations:" not in sec:
            continue
        ops = re.sub(r";[^\n]*", "", sec[sec.index("operations:"):])
        out[m.group(1)] = {op: (None if body.strip() == "..." else
                                dict(re.findall(r'(input_type|output_type):\s*"([^"]+)"', body)))
                           for op, body in re.findall(r"(\w+):\s*\{([^{}]*)\}", ops)}
    return out


def _io_arm(name, member, opm, manifest, ops, published):
    """io_types_valid (member input_type) / output_types (member output_type): for each operation of BOOT(H), the
    interface's `member` is MANIFEST(H)'s, absent where MANIFEST(H) gives none, and each type MANIFEST(H) names is
    published. not-applicable where §6.2 writes every operation's spec `{...}` (§4.16)."""
    if not isinstance(opm, dict):
        return (name, "FAIL", {"reason": "no operations map on the interface", "operations": opm})
    specs = {o: manifest.get(o) for o in ops}
    if all(v is None for v in specs.values()):
        return (name, "not-applicable", {"condition": "§6.2 writes these operations' specs {...}: no type to match",
                                         "interface": {o: (opm.get(o) or {}).get(member) if isinstance(opm.get(o), dict)
                                                       else opm.get(o) for o in ops}})
    wrong, missing = {}, []
    for o, spec in specs.items():
        if spec is None:
            continue
        want = spec.get(member)
        got = opm.get(o).get(member) if isinstance(opm.get(o), dict) else None
        if got != want:
            wrong[o] = {"interface": got, "manifest": want}
        if want is not None and not published(want):
            missing.append(want)
    return (name, "PASS" if not wrong and not missing else "FAIL",
            {"differs_from_manifest": wrong, "not_published": sorted(set(missing))})


@item("CORE-HANDLER-BOOTSTRAP-1", SEC, "handlers/handler_{connect,tree,capability}_{present,interface_type,"
      "pattern_match,operations_match,io_types_valid,dispatch_entity,dispatch_type,interface_ref}")
def handler_bootstrap(ctx):
    need = tuple(("system/tree", "get", p) for _, x, _ in BOOT for p in ("system/handler/" + x, x))
    t = Seat(ctx, need=need, need_live=False)
    MANIFEST = manifests()
    try:
        arms, types, interfaces = [], {}, {}
        for h, x, ops in BOOT:
            ri = t.tree_get("system/handler/" + x)
            di = _data(ri)
            arms.append(_arm(h + "_present", S.answered_ok(ri) and bool(_res(ri)), ri))
            arms.append(_arm(h + "_interface_type", _is(ri, "system/handler/interface"), None,
                             type=_res(ri).get("type")))
            arms.append(_arm(h + "_pattern_match", di.get("pattern") == x, None, pattern=di.get("pattern")))
            opm = di.get("operations")
            interfaces[x] = opm
            arms.append(_arm(h + "_operations_match", isinstance(opm, dict) and all(o in opm for o in ops), None,
                             required=list(ops), operations=sorted(opm) if isinstance(opm, dict) else opm))

            def published(n):
                return _type_published(t, n, types)
            arms.append(_io_arm(h + "_io_types_valid", "input_type", opm, MANIFEST.get(x, {}), ops, published))
            # Every type the interface itself names (input or output) is published: needs no manifest, so it is
            # measurable where §6.2 writes the specs {...}. A separate obligation from matching the manifest.
            named = sorted({v for o in (opm.values() if isinstance(opm, dict) else []) if isinstance(o, dict)
                            for v in (o.get("input_type"), o.get("output_type")) if isinstance(v, str)})
            unpub = [n for n in named if not published(n)]
            arms.append(_arm(h + "_io_types_published", isinstance(opm, dict) and not unpub, None,
                             named=named, not_published=unpub))
            # joined to no check: the same comparison for the output types
            arms.append(_io_arm(h + "_output_types", "output_type", opm, MANIFEST.get(x, {}), ops, published))
            rd = t.tree_get(x)
            dd = _data(rd)
            arms.append(_arm(h + "_dispatch_entity", S.answered_ok(rd) and bool(_res(rd)), rd))
            arms.append(_arm(h + "_dispatch_type", _is(rd, "system/handler"), None, type=_res(rd).get("type")))
            arms.append(_arm(h + "_interface_ref", dd.get("interface") == "system/handler/" + x, None,
                             interface=dd.get("interface")))
        y = "system/handler/system/tree/cnf-" + secrets.token_hex(4)
        rc = t.tree_get(y)
        unbound_ok = not (_is(rc, "system/handler/interface") and _data(rc).get("pattern") == y[15:])
        # io_types_valid / output_types: the interfaces read, changed so they name a type §6.2 does not, each
        # compared by the same rule, come out FAIL (publication taken as given, so only the interface decides)
        mut = {}
        for x, op, member, value in (("system/handler", "unregister", "input_type", "system/handler/unregister-request"),
                                     ("system/capability", "revoke", "output_type", "system/capability/grant")):
            opm = dict(interfaces.get(x) or {}) if isinstance(interfaces.get(x), dict) else {}
            opm[op] = dict(opm.get(op) or {}) if isinstance(opm.get(op), dict) else {}
            opm[op][member] = value
            ops = next(o for _, p, o in BOOT if p == x)
            mut["%s.%s.%s" % (x, op, member)] = _io_arm("mutated", member, opm, MANIFEST.get(x, {}), ops,
                                                        lambda n: True)[1]
        control = ctl(True, unbound_ok and all(v == "FAIL" for v in mut.values()),
                      {"target": y, "answer": S.ev_summary(rc), "mutated_interfaces": mut})
        return arms_result(arms, control, "the bootstrap handlers are published as the text describes",
                           "bootstrap handler arms not passing: ")
    finally:
        t.close()


# ---------------------------------------------------------------- register

def _area():
    return "local/cnf-" + secrets.token_hex(4)


MANIFEST_NAME, MANIFEST_OPS = "cnf-h", {"noop": {}}


def _reg(t, p, body, cap=None, inc=None, resource=None):
    m = {"name": MANIFEST_NAME, "operations": MANIFEST_OPS, "expression_path": body}
    kw = {"resource": resource} if resource is not None else {"targets": ["system/handler/" + p]}
    return t.call(t.authored(cap or t.G, inc if inc is not None else t.G_inc, uri="system/handler",
                             operation="register", params=model.entity("system/handler/register-request",
                                                                       {"manifest": m}), **kw))


def _unreg(t, p):
    return t.call(t.authored(t.G, t.G_inc, uri="system/handler", operation="unregister",
                             targets=["system/handler/" + p], params=S.empty_params()))


def _noop(t, p):
    return t.call(t.authored(t.G, t.G_inc, uri=p, operation="noop", params=S.empty_params()))


def _need(area):
    return (("system/tree", "put", area + "/body"), ("system/tree", "get", "system/handler/" + area + "/h"),
            ("system/handler", "register", "system/handler/" + area + "/h"),
            ("system/handler", "unregister", "system/handler/" + area + "/h"))


def _signed_at_pointer(r, g, p_entity):
    """§3.5, a signature found at a pointer: "At a pointer no field of the entity is compared, its `type` included
    … the bytes verify over H under B's key or they do not." The entity read at system/signature/{hex(g)} carries
    `signature` bytes that verify over g under p's key (§6.2: the grant "MUST be signed by the local peer's keypair")."""
    if not S.answered_ok(r):
        return False
    sig = _data(r).get("signature")
    pd = p_entity.get("data") if isinstance(p_entity, dict) else None
    if not isinstance(sig, bytes) or not isinstance(pd, dict) or pd.get("key_type") != "ed25519" \
            or not isinstance(pd.get("public_key"), bytes):
        return False
    return ed25519.verify(pd["public_key"], g, sig)


def _body(t, area):
    body = area + "/body"
    rb = t.tree_put(body, model.entity("compute/literal", {"value": "cnf"}))
    return body, rb


@item("CORE-REGISTER-WRITES-1", SEC, "handlers/core_register_{body_binding,op_status,op_result,manifest_at_path,"
      "handler_at_path,grant_at_path,grant_signature_at_invariant_path,dispatch_reached,unregister_status,"
      "unregister_signature_kept}")
def register_writes(ctx):
    area = _area()
    t = Seat(ctx, need=_need(area), need_live=False)
    p = area + "/h"
    registered = False
    try:
        body, rb = _body(t, area)
        arms = [_arm("body_binding", S.answered_ok(rb), rb)]
        r = _reg(t, p, body)
        registered = isinstance(r, S.Response) and r.status == 200
        arms.append(_arm("op_status", registered, r))
        arms.append(_arm("op_result", _is(r, "system/handler/register-result") and _data(r).get("pattern") == p,
                         None, type=_res(r).get("type"), pattern=_data(r).get("pattern")))
        ri = t.tree_get("system/handler/" + p)
        di = _data(ri)
        arms.append(_arm("manifest_at_path", _is(ri, "system/handler/interface") and di.get("pattern") == p, ri,
                         data=di))
        # process_registration step 1: the interface carries the manifest's name and operations. Its own obligation,
        # scored apart from the interface being at its path
        arms.append(_arm("interface_content", _is(ri, "system/handler/interface") and di.get("name") == MANIFEST_NAME
                         and di.get("operations") == MANIFEST_OPS, None, interface_name=di.get("name"),
                         operations=di.get("operations")) if _is(ri, "system/handler/interface") else
                    ("interface_content", "inconclusive", {"reason": "no interface read at its path"}))
        rh = t.tree_get(p)
        dh = _data(rh)
        arms.append(_arm("handler_at_path", _is(rh, "system/handler") and dh.get("interface") == "system/handler/" + p
                         and dh.get("expression_path") == body, rh))
        rg = t.tree_get("system/capability/grants/" + p)
        g = _res(rg).get("content_hash") if _is(rg, "system/capability/token") else None
        arms.append(_arm("grant_at_path", g is not None and _data(rg).get("granter") == t.p_entity["content_hash"],
                         rg, granter=_data(rg).get("granter")))
        sig_ok = False
        if isinstance(g, bytes):
            rs = t.tree_get("system/signature/" + g.hex())
            sig_ok = _signed_at_pointer(rs, g, t.p_entity)
            arms.append(_arm("grant_signature_at_invariant_path", sig_ok, rs, type=_res(rs).get("type"),
                             target_is_g=_data(rs).get("target") == g))
        else:
            arms.append(("grant_signature_at_invariant_path", "inconclusive", {"reason": "no grant read at its path"}))
        rx = _noop(t, p)
        # §6.6 found the handler: a signed answer naming the request, whatever the body's evaluation gives, and
        # not 404 handler_not_found. A timeout, a close or an unsigned answer shows nothing about resolution
        arms.append(_arm("dispatch_reached", registered and isinstance(rx, S.Response) and rx.signed and rx.names_sent
                         and not S.refused_as(rx, 404, "handler_not_found"), rx))
        ru = _unreg(t, p) if registered else None
        registered = registered and not (isinstance(ru, S.Response) and ru.status == 200)
        arms.append(_arm("unregister_status", isinstance(ru, S.Response) and ru.status == 200, ru) if ru is not None
                    else ("unregister_status", "inconclusive", {"reason": "register was not 200"}))
        if isinstance(ru, S.Response) and ru.status == 200:
            # §6.2: `unregister` unbinds the manifest, the interface and the grant. What a `get` of an unbound path
            # answers is not this item's; that it no longer returns the entity bound there before is
            still = {}
            for path, before in (("system/handler/" + p, ri), (p, rh), ("system/capability/grants/" + p, rg)):
                h0 = _res(before).get("content_hash") if isinstance(before, S.Response) and before.status == 200 else None
                if h0 is None:
                    continue
                ra = t.tree_get(path)
                if isinstance(ra, S.Response) and ra.status == 200 and _res(ra).get("content_hash") == h0:
                    still[path] = h0
            read = [x for x in (ri, rh, rg) if isinstance(x, S.Response) and x.status == 200]
            arms.append(_arm("unregister_unbinds", not still, None, still_bound=sorted(still)) if read else
                        ("unregister_unbinds", "inconclusive", {"reason": "nothing was read bound before unregister"}))
        else:
            arms.append(("unregister_unbinds", "inconclusive", {"reason": "unregister was not 200"}))
        if isinstance(g, bytes) and sig_ok:
            rs2 = t.tree_get("system/signature/" + g.hex())
            arms.append(_arm("unregister_signature_kept", _signed_at_pointer(rs2, g, t.p_entity), rs2))
        else:
            arms.append(("unregister_signature_kept", "inconclusive",
                         {"reason": "the grant's signature was not read before unregister"}))
        rc = _noop(t, p)
        # After unregister the EXECUTE no longer reaches the handler: 404 handler_not_found where nothing is registered
        # above P, or, where §6.6's walk finds a handler above P, that handler's own signed answer — anything but the
        # answer the registered handler gave. A peer that answers every URI the same cannot pass both.
        gone = S.refused_as(rc, 404, "handler_not_found") or (
            isinstance(rc, S.Response) and isinstance(rx, S.Response) and rc.signed and rc.names_sent
            and (rc.status, rc.code) != (rx.status, rx.code))
        control = ctl(True, gone, {"after_unregister": S.ev_summary(rc), "before": S.ev_summary(rx)})
        return arms_result(arms, control, "register made the five writes and was dispatched to; unregister kept "
                           "the grant's signature", "register arms not passing: ")
    finally:
        if registered:
            _unreg(t, p)
        t.close()


@item("CORE-REGISTER-REFUSED-1", SEC, "handlers/core_register_{capability_positive_control,capability_refused,"
      "refused_publishes_nothing}")
def register_refused(ctx):
    area = _area()
    t = Seat(ctx, need=_need(area), need_live=False)
    done = []
    try:
        body, rb = _body(t, area)
        if not S.answered_ok(rb):
            raise Skip("setup: binding BODY at %s under G was not answered 200: %r" % (body, S.ev_summary(rb)))
        p1, p2 = area + "/h1", area + "/h2"
        r1 = _reg(t, p1, body)
        if isinstance(r1, S.Response) and r1.status == 200:
            done.append(p1)
        ct, cinc = t.child(t.G, [{"handlers": {"include": ["system/tree"]}, "resources": {"include": ["/*/*"]},
                                  "operations": {"include": ["register"]}}])
        r2 = _reg(t, p2, body, cap=ct, inc=t.G_inc + cinc)
        if isinstance(r2, S.Response) and r2.status == 200:
            done.append(p2)
        reads = {"interface": t.tree_get("system/handler/" + p2), "handler": t.tree_get(p2),
                 "grant": t.tree_get("system/capability/grants/" + p2)}
        bound = [k for k, (rr, ty) in {"interface": (reads["interface"], "system/handler/interface"),
                                       "handler": (reads["handler"], "system/handler"),
                                       "grant": (reads["grant"], "system/capability/token")}.items() if _is(rr, ty)]
        arms = [_arm("capability_positive_control", p1 in done, r1),
                _arm("capability_refused", S.refused_as(r2, 403, "capability_denied"), r2),
                _arm("refused_publishes_nothing", not bound, None, bound=bound,
                     reads={k: S.ev_summary(v) for k, v in reads.items()})]
        control = ctl(True, p1 in done and p2 not in done, {"under_G": S.ev_summary(r1), "under_C_TREE": S.ev_summary(r2)})
        return arms_result(arms, control, "a register whose capability does not cover the handlers handler is 403 "
                           "capability_denied and installs nothing", "register refusal arms not passing: ")
    finally:
        for p in done:
            _unreg(t, p)
        t.close()


@item("CORE-REGISTER-TARGET-COUNT-1", SEC, "handlers/register_zero_effective_targets_path_required, "
      "handlers/register_pattern_target_malformed_resource")
def register_target_count(ctx):
    area = _area()
    t = Seat(ctx, need=_need(area), need_live=False)
    done = []
    try:
        body, rb = _body(t, area)
        if not S.answered_ok(rb):
            raise Skip("setup: binding BODY at %s under G was not answered 200: %r" % (body, S.ev_summary(rb)))
        z = "system/handler/" + area + "/z"
        r0 = _reg(t, None, body, resource={"targets": [z], "exclude": [z]})
        rp = _reg(t, None, body, resource={"targets": ["system/handler/" + area + "/*"]})
        rc = _reg(t, area + "/z", body)
        if isinstance(rc, S.Response) and rc.status == 200:
            done.append(area + "/z")
        arms = [_arm("zero", S.refused_as(r0, 400, "path_required"), r0),
                _arm("pattern", S.refused_as(rp, 400, "malformed_resource"), rp)]
        control = ctl(True, bool(done), {"one_target": S.ev_summary(rc)})
        return arms_result(arms, control, "zero effective targets: 400 path_required; a pattern target: 400 "
                           "malformed_resource", "target-count arms not passing: ")
    finally:
        for p in done:
            _unreg(t, p)
        t.close()


@item("CORE-DISPATCH-ECHO-1", SEC, "handlers/validate_echo_dispatch (arm echo)")
def dispatch_echo(ctx):
    t = Seat(ctx, need=(("system/validate/echo", "echo", None),), need_live=False)
    v1 = {"cnf": secrets.token_hex(8), "n": [1, -2, b"\x00\xff"]}
    v2 = {"cnf": secrets.token_hex(8), "n": [3]}
    p1 = model.entity("primitive/any", {"value": v1})
    try:
        def echo(params):
            return t.call(t.authored(t.G, t.G_inc, uri="system/validate/echo", operation="echo", params=params))
        r1, r2 = echo(p1), echo(model.entity("primitive/any", {"value": v2}))
    finally:
        t.close()
    if S.refused_as(r1, 404, "handler_not_found"):
        return Result("SKIP", "the §7a test handlers are not installed (posture: --validate): "
                      "system/validate/echo is 404 handler_not_found", {"echo": S.ev_summary(r1)},
                      {"ran": False, "outcome": "not-run", "observed": {}})
    got1, got2 = _data(r1).get("value"), _data(r2).get("value")
    res1 = _res(r1)
    verbatim = S.answered_ok(r1) and res1.get("type") == p1["type"] and res1.get("data") == p1["data"] and \
        res1.get("content_hash") == p1["content_hash"]
    arms = [_arm("echo", S.answered_ok(r1) and got1 == v1, r1, value_equal=got1 == v1),
            # joined to no check: §7a.1's result is "the params entity verbatim", its type and hash included
            _arm("verbatim", verbatim, None, result_type=res1.get("type"),
                 hash_is_params=res1.get("content_hash") == p1["content_hash"])]
    return arms_result(arms, ctl(True, S.answered_ok(r2) and got2 == v2 and got2 != got1,
                                 {"second_value": S.ev_summary(r2), "value_equal": got2 == v2}),
                       "system/validate/echo returned its params' value verbatim")
