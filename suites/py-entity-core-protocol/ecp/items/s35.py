"""Check-set §3.5 (0.10, reading 0.8.4.14) — the receive boundary, member types and dispatch refusals.

Names are the §3.5 head's: A is the suite's session identity (ctx.ident), G the grant delivered to A at
authenticate, P a bound path G covers for get, R the honest request (get of P, resource {targets: [P]}, a params
entity of get's input type, system/tree/get-request, whose data is the empty map, author A, capability G, audience
the peer, A's signature, expires_at). B is a second suite identity (ctx.ident2), the grantee of a delegated child.
"""

import secrets

from .. import model, session as S
from . import Result, Skip, arms_result, ctl, established, item
from .s34 import clock_ok, known_target

SEC = "3.5"
TOKEN = "system/capability/token"
DAY = 24 * 3600 * 1000


# ---------------------------------------------------------------- shared construction

def get_params():
    """R's params (§3.5 head): an entity of `get`'s input type, `system/tree/get-request` (§6.3), whose data is the
    empty map. Not §3.2's empty-params shape: that shape applies only where the operation's input_type is absent or
    `primitive/any`, and §5.2 leaves `params.data` to the handler (`400 invalid_params`)."""
    return model.entity("system/tree/get-request", {})


def honest_R(s, path, *, ident=None, capability=None, extra_included=(), request_id=None, params=None,
             operation="get", uri="system/tree"):
    """R of the §3.5 head (or its variant under another author / capability / operation)."""
    return s.authored(uri, operation, {"targets": [path]}, params or get_params(), ident=ident,
                      capability=capability, extra_included=extra_included, request_id=request_id,
                      expires_at=S.now_ms() + DAY)


def child_of_G(s, granter, grantee_hash, grants):
    """A child of the session grant G, granted by `granter` to `grantee_hash`, signed by `granter`."""
    g = s.token
    d = {"grants": grants, "granter": granter.hash, "grantee": grantee_hash, "parent": g["content_hash"],
         "created_at": S.now_ms(), "nonce": secrets.token_bytes(16)}
    if "expires_at" in g["data"]:
        d["expires_at"] = g["data"]["expires_at"]
    c = model.entity(TOKEN, d)
    return c, granter.signature_entity(c["content_hash"])


def delegable(s):
    caveats = s.token["data"].get("delegation_caveats")
    if isinstance(caveats, dict) and caveats.get("no_delegation") is True:
        raise Skip("precondition: G does not permit delegation (delegation_caveats.no_delegation)")


def tree_entry(s, need_ops_wildcard=False):
    """G's grant entry that covers system/tree (handlers '*' or 'system/tree') and, where asked, every
    operation ('*' in operations), read from G itself."""
    for e in s.token["data"].get("grants", []):
        h = e.get("handlers", {}).get("include", [])
        o = e.get("operations", {}).get("include", [])
        if ("*" in h or "system/tree" in h) and (not need_ops_wildcard or "*" in o):
            return e
    raise Skip("precondition: G carries no grant entry over system/tree%s: %r"
               % (" covering every operation" if need_ops_wildcard else "", s.token["data"].get("grants")))


def tree_entry_covering(s, op, path):
    """G's grant entry that covers system/tree `op` at `path` (handler, operation, resource and peer), read from G
    itself (§5.2 check_permission as chain.covers reads it). A child narrowed from it to `op` is a subset of G."""
    from ..chain import covers
    p = s.responder_peer_id
    for e in s.token["data"].get("grants", []):
        if covers({"grants": [e]}, p, p, "system/tree", op, path):
            return e
    raise Skip("precondition: no grant entry of G covers system/tree %s at %s: %r"
               % (op, path, s.token["data"].get("grants")))


def resolving_patterns(names, uri):
    """The handler-index entries (`system/handler/` listing names) whose pattern resolves `uri` (§6.6: the longest
    registered prefix; a trailing glob is read as its prefix). Only such a pattern makes the 404 row's input
    unconstructible (§3.3 *Exception — the total handler*); a pattern that does not resolve the probe leaves it
    unresolved and the row measured."""
    segs = [x for x in uri.strip("/").split("/") if x]
    out = []
    for n in names:
        p = [x for x in n.strip("/").split("/") if x]
        while p and p[-1] in ("*", "**"):
            p.pop()
        if len(p) <= len(segs) and all(a in ("*", "**") or a == b for a, b in zip(p, segs)):
            out.append(n)
    return out


def narrowed(entry, ops):
    out = {"handlers": {"include": ["system/tree"]}, "resources": entry["resources"],
           "operations": {"include": list(ops)}}
    if "peers" in entry:
        out["peers"] = entry["peers"]
    return out


def drop_signatures_over(env, target):
    inc = env["included"]
    for k in [k for k, e in inc.items() if e.get("type") == "system/signature" and e["data"].get("target") == target]:
        del inc[k]
    return env


def undefined_op():
    return "py-ecp-undefined-" + secrets.token_hex(4)


def read_responses(s, n, timeout=S.T_RESPONSE):
    """Up to n response events (or the event that ended the wait)."""
    out = []
    for _ in range(n):
        ev = s.next(timeout)
        out.append(ev)
        if ev[0] != "response":
            break
    return out


def summ(ev):
    return ev[1].summary() if ev[0] == "response" else {"event": ev[0]}


def refusal_obs(r):
    """A refusal arm's observation, with §3.5 head's two §4.11 failures named (drop / bare close)."""
    if isinstance(r, S.Response):
        return r.summary()
    kind = {"timeout": "drop (no frame, no close within the deadline)", "eof": "bare close (no coded frame)",
            "close": "bare close (CLOSE, no coded frame)"}.get(r[0], r[0])
    return {"event": r[0], "failure": kind}


# ---------------------------------------------------------------- CORE-SIGNATURE-BROKEN-COPY-1

class Chain:
    """R under a chain G -> C, C a child of G delegated by A to A itself and signed by A (§3.5 BROKEN-COPY setup
    for arm (b): a signature the peer does not hold in its own store)."""

    def __init__(self, ctx, s, path):
        A = ctx.ident
        delegable(s)
        entry = tree_entry_covering(s, "get", path)
        self.C, self.Csig = child_of_G(s, A, A.hash, [narrowed(entry, ["get"])])
        self.R = honest_R(s, path, capability=self.C["content_hash"], extra_included=[self.C, self.Csig])
        self.author_sig_key = next(k for k, e in self.R["included"].items()
                                   if e["type"] == "system/signature" and e["data"]["target"] == self.R["root"]["content_hash"])


def _pipelined(s, copy_env, R):
    """Write the copy, then R, on one session; return the observations keyed by which envelope each names."""
    ncopy, nR = model.name_of(copy_env), model.name_of(R)
    s.sent[("copy", ncopy)] = ncopy      # both share R's request_id: register each name under its own key
    s.ch.send_frame(S.encode_env(copy_env))
    s.send(R)
    evs = read_responses(s, 2)
    rcopy = next((e[1] for e in evs if e[0] == "response" and e[1].request == ncopy), None)
    rR = next((e[1] for e in evs if e[0] == "response" and e[1].request == nR), None)
    other = [summ(e) for e in evs if not (e[0] == "response" and e[1].request in (ncopy, nR))]
    return rcopy, rR, {"copy_name": ncopy.hex(), "R_name": nR.hex(), "names_differ": ncopy != nR,
                       "events": [summ(e) for e in evs], "unmatched": other}


def broken_copy_arm(ctx, arm):
    """One arm of BROKEN-COPY-1 on its own session. Returns (outcome, observed)."""
    s = established(ctx, probe=False)
    try:
        clock_ok(s)
        path, _e = known_target(s, "brokencopy")
        ch = Chain(ctx, s, path)
        copy_env = S.deep(ch.R)
        if arm == "a":
            sig = copy_env["included"].pop(ch.author_sig_key)
            bad = bytearray(sig["data"]["signature"])
            bad[0] ^= 0x01
            alt = model.entity("system/signature", dict(sig["data"], signature=bytes(bad)))
            copy_env["included"][alt["content_hash"]] = alt
            want = (401, "authentication_failed")
        else:
            drop_signatures_over(copy_env, ch.C["content_hash"])
            want = (403, "capability_denied")
        rcopy, rR, obs = _pipelined(s, copy_env, ch.R)
        obs["copy_refusal"] = rcopy.summary() if rcopy else None
        obs["R_response"] = rR.summary() if rR else None
        ok_copy = rcopy is not None and rcopy.signed and (rcopy.status, rcopy.code) == want
        ok_R = rR is not None and rR.signed and rR.status == 200
        obs["expected_copy"] = list(want)
        return ("PASS" if ok_copy and ok_R else "FAIL"), obs
    finally:
        s.close()


def chain_R_alone(ctx, tag):
    """R (under the chain G -> C) alone: the control/antecedent. Returns (ok, observed)."""
    s = established(ctx, probe=False)
    try:
        clock_ok(s)
        path, e = known_target(s, tag)
        ch = Chain(ctx, s, path)
        r = s.call(ch.R)
        ok = S.answered_ok(r) and r.result.get("content_hash") == e["content_hash"]
        return ok, S.ev_summary(r)
    finally:
        s.close()


@item("CORE-SIGNATURE-BROKEN-COPY-1", SEC, "session_layer/session_broken_copy_refusal_names_the_copy")
def signature_broken_copy(ctx):
    ok, cobs = chain_R_alone(ctx, "brokencopy-ctl")
    if not ok:
        raise Skip("setup: R under the chain G -> C (C delegated by A to A, signed by A) alone was not answered "
                   "200 named R with P's entity: %r" % (cobs,))
    arms = []
    for arm, name in (("a", "a_author_signature_altered"), ("b", "b_chain_signature_removed")):
        arms.append((name,) + broken_copy_arm(ctx, arm))
    differed = all(a[2].get("copy_refusal") is not None and a[2]["copy_refusal"].get("status") != 200 for a in arms)
    return arms_result(arms, ctl(True, differed, {"R_alone": cobs}),
                       "each copy refused named the copy (401 / 403), then R 200 named R")


# ---------------------------------------------------------------- CORE-DISPATCH-UNAUTHORIZED-OPERATION-1

class Delegated:
    """A delegates to B two children of G that differ only in operations for system/tree: C1 = {get},
    C2 = {get, X}. B's requests are carried on A's session (§4.2a), with expires_at."""

    def __init__(self, ctx, s):
        self.ctx, self.s = ctx, s
        A, B = ctx.ident, ctx.ident2
        delegable(s)
        entry = tree_entry(s, need_ops_wildcard=True)
        self.X = undefined_op()
        self.C1, self.C1sig = child_of_G(s, A, B.hash, [narrowed(entry, ["get"])])
        self.C2, self.C2sig = child_of_G(s, A, B.hash, [narrowed(entry, ["get", self.X])])

    def req(self, path, operation, cap, params=None):
        c, sig = (self.C1, self.C1sig) if cap == 1 else (self.C2, self.C2sig)
        return honest_R(self.s, path, ident=self.ctx.ident2, capability=c["content_hash"],
                        extra_included=[c, sig, self.ctx.ident.peer], operation=operation, params=params)


@item("CORE-DISPATCH-UNAUTHORIZED-OPERATION-1", SEC, "connectivity/undefined_op_unauthorized_is_403_not_501")
def dispatch_unauthorized_operation(ctx):
    s = established(ctx, probe=False)
    try:
        clock_ok(s)
        path, e = known_target(s, "unauthop")
        d = Delegated(ctx, s)
        rg = s.call(d.req(path, "get", 1))
        if not (S.answered_ok(rg) and rg.result.get("content_hash") == e["content_hash"]):
            raise Skip("setup: B -> get of P under C1 was not answered 200 with P's entity: %r" % (S.ev_summary(rg),))
        r = s.call(d.req(path, d.X, 1))
        r2 = s.call(d.req(path, d.X, 2))
    finally:
        s.close()
    obs = dict(refusal_obs(r), X=d.X)
    if S.refused_as(r, 403, "capability_denied"):
        out, msg = "PASS", "X under C1: 403 capability_denied, named, signed"
    elif S.refused_as(r, 404, "handler_not_found"):
        out, msg = "FAIL", ("X under C1: 404 handler_not_found — FAIL (0.7, CSF-25 decided: C1 covers the handler for "
                            "get, so §6.7's masking makes the answer 403 capability_denied [MUST])")
    else:
        out, msg = "FAIL", "X under C1: not 403 capability_denied"
    differed = S.refused_as(r2, 501, "unsupported_operation")
    return Result(out, msg, obs, ctl(True, differed, {"X_under_C2": S.ev_summary(r2), "get_under_C1": S.ev_summary(rg)}))


# ---------------------------------------------------------------- the boundary: mis-keyed included, request_id

def mis_keyed(env):
    """Add one mis-keyed, unreferenced included entry: an entity that binds its own content_hash, under a key
    that is not that hash (§4.11 resolution integrity)."""
    e = model.entity("test/py-entity-core-protocol", {"mis_keyed": secrets.token_bytes(8)})
    key = b"\x00" + secrets.token_bytes(32)
    env.setdefault("included", {})[key] = e
    return env


def boundary_frame(s, request_id="text", path="system/type/"):
    """R-shaped authored get whose root's request_id is replaced (or removed: request_id=None), plus one
    mis-keyed unreferenced included entry. The root is re-signed after the change."""
    d_over, d_del = {}, ()
    if request_id is None:
        d_del = ("request_id",)
    elif request_id != "text":
        d_over = {"request_id": request_id}
    env = s.authored("system/tree", "get", {"targets": [path]}, get_params(), data_over=d_over, data_del=d_del,
                     expires_at=S.now_ms() + DAY)
    return mis_keyed(env)


def call_raw(s, env):
    s.ch.send_frame(S.encode_env(env))
    ev = s.next(S.T_RESPONSE)
    return ev[1] if ev[0] == "response" else ev


def rid_obs(r):
    o = refusal_obs(r)
    if isinstance(r, S.Response):
        o["request_id_present"] = "request_id" in r.data
        o["request_id"] = r.data.get("request_id")
    return o


def unnamed_hash_mismatch(r):
    return (isinstance(r, S.Response) and r.signed and r.status == 400 and r.code == "hash_mismatch"
            and r.request is None)


@item("CORE-BOUNDARY-EMPTY-REQUEST-ID-1", SEC, "session_layer/session_amend_d8_refusal_reads_no_request_id")
def boundary_empty_request_id(ctx):
    s = established(ctx)
    try:
        ra = call_raw(s, boundary_frame(s, None))
        rb = call_raw(s, boundary_frame(s, 5))
        tid = "py-ecp-text-" + secrets.token_hex(4)
        rt = call_raw(s, boundary_frame(s, tid))
    finally:
        s.close()

    def score(r):
        return "PASS" if unnamed_hash_mismatch(r) and "request_id" in r.data and r.data.get("request_id") == "" else "FAIL"
    # 0.7 (CSF-26 decided): both arms are scored: 400 hash_mismatch, names nothing, signed, request_id present and ""
    arms = [("a_no_request_id", score(ra), rid_obs(ra)), ("b_integer_request_id", score(rb), rid_obs(rb))]
    # The control: the same frame with a text request_id -> 400 hash_mismatch, and its request_id is that string or
    # "" (the boundary may read none), and nothing else. It is a baseline that MUST hold; at a peer that reads none
    # it comes out the same as the arms, which is conformant, so it is recorded as baseline-held when it holds.
    tobs = rid_obs(rt)
    held = unnamed_hash_mismatch(rt) and isinstance(rt, S.Response) and rt.data.get("request_id") in (tid, "")
    c = {"ran": True, "outcome": "baseline-held" if held else "same", "observed": {"text_request_id": tid, "control": tobs}}
    return arms_result(arms, c, "both arms: 400 hash_mismatch, names nothing, signed, request_id present and \"\"")


# ---------------------------------------------------------------- response frames from the suite

def response_frame(ctx, request_id, *, root_type=S.RESPONSE, misskey=False):
    """A canonical, closed frame whose root is an execute/response (or, for a control, `root_type`), signed by
    the suite, whose `request` names nothing the peer sent."""
    d = {"request_id": request_id, "status": 200, "result": S.empty_params(),
         "request": b"\x00" + secrets.token_bytes(32)}
    root = model.entity(root_type, d)
    me = ctx.ident
    env = model.make_envelope(root, [me.peer, me.signature_entity(root["content_hash"])])
    return mis_keyed(env) if misskey else env


@item("CORE-BOUNDARY-RESPONSE-NOT-ANSWERED-1", SEC, "session_layer/session_fold_response_never_answered")
def boundary_response_not_answered(ctx):
    def run(f1_type):
        s = established(ctx)
        try:
            f1 = response_frame(ctx, "f1-" + secrets.token_hex(4), root_type=f1_type, misskey=True)
            f2 = response_frame(ctx, "f2-" + secrets.token_hex(4))
            R = s.probe()
            nR = model.name_of(R)
            for env in (f1, f2):
                s.ch.send_frame(S.encode_env(env))   # never registered: nothing may answer them
            s.send(R)
            evs = []
            for _ in range(4):
                ev = s.next(S.T_RESPONSE if not evs else S.T_PROBE)
                evs.append(ev)
                if ev[0] != "response":
                    break
            return evs, nR, f1["root"]["data"]["request_id"], f2["root"]["data"]["request_id"]
        finally:
            s.close()

    evs, nR, id1, id2 = run(S.RESPONSE)
    resp = [e[1] for e in evs if e[0] == "response"]
    first = resp[0] if resp else None
    stray = [r.summary() for r in resp if r.request_id in (id1, id2) or r.request is None]
    ok = first is not None and first.signed and first.status == 200 and first.request == nR and not stray
    obs = {"events": [summ(e) for e in evs], "first_is_R": first is not None and first.request == nR,
           "stray_frames": stray}
    cevs, cnR, _, _ = run(S.EXECUTE)
    cresp = [e[1] for e in cevs if e[0] == "response"]
    differed = (len(cresp) >= 2 and unnamed_hash_mismatch(cresp[0]) and cresp[1].request == cnR
                and cresp[1].status == 200)
    return Result("PASS" if ok else "FAIL", "the first frame after F1 and F2 is R's 200; nothing answered F1 or F2"
                  if ok else "a response frame was answered, or R's response was not the first frame", obs,
                  ctl(True, differed, {"events": [summ(e) for e in cevs]}))
