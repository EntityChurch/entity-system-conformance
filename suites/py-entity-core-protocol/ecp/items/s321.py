"""Check-set §3.21 (0.9, reading ENTITY-CORE-PROTOCOL.md 0.8.4) — many requests on one session, and load: §4.8, §4.9,
§6.11 (a), (a′), (b).

The text pins no count, rate, size or latency here, so every such number below is the suite's, declared in its item
and recorded with the verdict: N, M, the payload sizes, C × K, the churn cycles, and R, the factor within which latency
after load counts as "normal" (§4.9 (e)). An item's outcome rests on what the text makes observable — each response
named by `request` and carrying its own request's witness, no admitted request left unanswered, the peer answering
after load as it did before — and never on how fast the suite's own client is.

The suite answers one kind of request the peer sends it: the reentrant `system/validate/echo` call that
`system/validate/dispatch-outbound` originates (`GUIDE-CONFORMANCE` §7a.1, §7a.2a), with that handler's contract (the
params entity, verbatim), signed by the suite's identity on that session. That is test substrate for one item, as the
guide's validator plays it; it serves nothing else and judges nothing.
"""

import secrets
import statistics
import threading
import time

from .. import model, session as S
from ..chain import TOKEN, fresh, read_state
from . import Result, Skip, arms_result, ctl, established, item

SEC = "3.21"


def _s(r):
    return S.ev_summary(r)


def _session(ctx, ident=None):
    return established(ctx, ident=ident or fresh(), probe=False)


def _get(s, path, expires_at=None):
    return s.authored("system/tree", "get", {"targets": [path]}, expires_at=expires_at)


def _put(s, path, entity):
    return s.authored("system/tree", "put", {"targets": [path]},
                      params=model.entity("system/tree/put-request", {"entity": entity}))


def _area():
    return "cnf/%s" % secrets.token_hex(6)


def _bind(s, n, size, tag):
    """n fresh entities of about `size` random bytes each, bound at fresh paths under one area. [(path, entity)]."""
    a = _area()
    out = []
    for i in range(n):
        e = model.entity("test/py-entity-core-protocol", {"tag": "%s-%d" % (tag, i), "nonce": secrets.token_bytes(16),
                                                          "body": secrets.token_bytes(size)})
        p = "/%s/%s/%d" % (_peer(s), a, i)
        r = s.call(_put(s, p, e))
        if not S.answered_ok(r):
            raise Skip("setup: binding %s was not answered 200: %r" % (p, _s(r)))
        out.append((p, e))
    return out


def _peer(s):
    return s.responder_peer_id


def _pipeline(s, envs, timeout, serve=None):
    """Send every envelope from a sender thread while this one reads, until each has a response or `timeout` passes.
    `serve(env)` is called for each EXECUTE the peer sends and returns the envelope to answer it with, or None.
    Returns (names in send order, {name: (Response, arrival index, seconds from its send)}, other events)."""
    names = [model.name_of(e) for e in envs]
    sent_at = {}
    err = []

    def sender():
        try:
            for n, e in zip(names, envs):
                rid = e["root"]["data"].get("request_id")
                s.sent[rid] = n
                sent_at[n] = time.monotonic()
                s.ch.send_frame(S.encode_env(e))
        except Exception as ex:   # the peer closed while we were still sending
            err.append(repr(ex))
    th = threading.Thread(target=sender, daemon=True)
    th.start()
    want = set(names)
    got, other = {}, []
    deadline = time.monotonic() + timeout
    while want - set(got) and time.monotonic() < deadline:
        ev = s.next(max(0.01, deadline - time.monotonic()))
        if ev[0] != "response":
            other.append(ev[0] if len(ev) < 2 else "%s: %s" % (ev[0], ev[1]))
            if ev[0] in ("eof", "close", "undecodable"):
                break
            continue
        r = ev[1]
        if r.is_response and r.request in want and r.request not in got:
            r.names_sent = True
            got[r.request] = (r, len(got), time.monotonic() - sent_at.get(r.request, time.monotonic()))
            continue
        root = r.env.get("root") if isinstance(r.env, dict) else None
        if serve is not None and isinstance(root, dict) and root.get("type") == S.EXECUTE:
            reply = serve(r.env)
            if reply is not None:
                s.ch.send_frame(S.encode_env(reply))
            continue
        other.append(r.summary())
    th.join(timeout=5)
    if err:
        other.append("send: " + err[0])
    return names, got, other


def _p50(xs):
    return statistics.median(xs) if xs else None


def _ms(x):
    return None if x is None else round(x * 1000, 3)


# ================================================================ one session, many requests

@item("CORE-CONCURRENT-DEMUX-1", SEC, "")
def concurrent_demux(ctx):
    N = 16
    s = _session(ctx)
    try:
        bound = _bind(s, N, 64, "demux")
        envs = [_get(s, p) for p, _ in bound]
        names, got, other = _pipeline(s, envs, S.T_RESPONSE * 4)
    finally:
        s.close()
    arms = []
    order = []
    for i, ((p, e), n) in enumerate(zip(bound, names)):
        if n not in got:
            arms.append(("r_%d" % i, "FAIL", {"path": p, "answered": False}))
            continue
        r, k, _ = got[n]
        order.append(k)
        ok = S.answered_ok(r) and read_state(r) == ("entity", e["content_hash"])
        arms.append(("r_%d" % i, "PASS" if ok else "FAIL", {"answer": _s(r), "witness_is_its_own": ok}))
    distinct = len({e["content_hash"] for _, e in bound}) == N
    return arms_result(arms, ctl(True, distinct, {"distinct_witnesses": distinct, "arrival_order": order,
                                                  "other": other[:5],
                                                  "note": "the N witnesses differ, so a response routed to the "
                                                          "wrong request cannot carry its request's witness"}),
                       "N pipelined requests on one session: each answered, named, with its own witness")


@item("CORE-CONCURRENT-FRAME-ATOMIC-1", SEC, "")
def concurrent_frame_atomic(ctx):
    N, SIZE, ROUNDS = 64, 16384, 3
    s = _session(ctx)
    try:
        bound = _bind(s, N, SIZE, "atomic")
        rounds = []
        for _ in range(ROUNDS):
            envs = [_get(s, p) for p, _ in bound]
            rounds.append(_pipeline(s, envs, S.T_RESPONSE * 6))
    finally:
        s.close()
    arms = []
    for j, (names, got, other) in enumerate(rounds):
        bad = []
        for i, ((p, e), n) in enumerate(zip(bound, names)):
            r = got.get(n, (None,))[0]
            if r is None or r.err or r.violations:
                bad.append({"i": i, "answered": r is not None, "decode": None if r is None else (r.err or r.violations[:1])})
                continue
            body = r.result.get("data", {}).get("body") if isinstance(r.result.get("data"), dict) else None
            if not (S.answered_ok(r) and read_state(r) == ("entity", e["content_hash"]) and body == e["data"]["body"]):
                bad.append({"i": i, "answer": _s(r)})
        undecodable = [o for o in other if isinstance(o, str) and o.startswith("undecodable")]
        out = "PASS" if not bad and not undecodable else "FAIL"
        arms.append(("w_%d" % j, out, {"responses": len(got), "bad": bad[:5], "undecodable": undecodable[:3]}))
    return arms_result(arms, ctl(True, len({e["content_hash"] for _, e in bound}) == N,
                                 {"note": "the N bodies differ, so bytes of one response spliced into another fail "
                                          "its own witness or its decode"}),
                       "N concurrent 16 KiB responses: every frame whole, each byte-identical to its own entity")


ECHO = "system/validate/echo"


def _reentry_cred(s, me):
    """The presented arm's credential (§7a.1): a root Q grants the peer, covering `echo` on the echo handler at Q."""
    now = S.now_ms()
    tok = model.entity(TOKEN, {"grants": [{"handlers": {"include": [ECHO]}, "operations": {"include": ["echo"]},
                                           "resources": {"include": ["*"]}}],
                               "granter": me.hash, "grantee": s.responder["content_hash"], "created_at": now - 600000,
                               "expires_at": now + 3600000, "nonce": secrets.token_bytes(16)})
    return {"reentry_capability": tok, "reentry_granters": [me.peer],
            "reentry_cap_signatures": [me.signature_entity(tok["content_hash"])]}


def _dispatch(s, me, value, cred):
    """A `dispatch-outbound` whose target is the echo handler AT THE CALLER, named as §1.4 names another peer's."""
    return s.authored("system/validate/dispatch-outbound", "dispatch",
                      params=model.entity("primitive/any", dict({"target": "entity://%s/%s" % (me.peer_id, ECHO),
                                                                 "operation": "echo", "value": value}, **cred)))


def _is_echo(env, me):
    d = env["root"].get("data") if isinstance(env.get("root"), dict) else None
    return isinstance(d, dict) and d.get("uri") in (ECHO, "entity://%s/%s" % (me.peer_id, ECHO)) and \
        d.get("operation") == "echo", d


def _echo_reply(env, me):
    """The echo contract (§7a.1): the params entity, verbatim, signed by Q, naming the request."""
    d = env["root"]["data"]
    root = model.entity(S.RESPONSE, {"request_id": d.get("request_id", ""), "status": 200, "result": d.get("params"),
                                     "request": model.name_of(env)})
    return model.make_envelope(root, [me.peer, me.signature_entity(root["content_hash"])])


def _relayed(r):
    """(inner status, the downstream result's data) of a dispatch-outbound answer."""
    d = r.result.get("data") if isinstance(r, S.Response) and isinstance(r.result.get("data"), dict) else {}
    inner = d.get("result") if isinstance(d.get("result"), dict) else {}
    return d.get("status"), inner.get("data")


def _not_installed(r):
    if S.refused_as(r, 404, "handler_not_found"):
        return Result("SKIP", "the §7a test handlers are not installed (posture: --validate): dispatch-outbound is "
                      "404 handler_not_found", {"dispatch": _s(r)}, {"ran": False, "outcome": "not-run", "observed": {}})
    return None


@item("CORE-CONCURRENT-NO-HEAD-OF-LINE-1", SEC, "")
def concurrent_no_head_of_line(ctx):
    TRIALS, HOLD = 3, 5.0
    me = fresh()
    s = _session(ctx, me)
    trials = []
    try:
        fast_path = "/%s/%s/fast" % (_peer(s), _area())
        fast = model.entity("test/py-entity-core-protocol", {"tag": "fast", "nonce": secrets.token_bytes(16)})
        if not S.answered_ok(s.call(_put(s, fast_path, fast))):
            raise Skip("setup: binding the fast target was not answered 200")
        cred = _reentry_cred(s, me)
        for t in range(TRIALS):
            v = {"cnf": secrets.token_hex(8), "t": t}
            ns = s.send(_dispatch(s, me, v, cred))
            rec, held, slow_r, fast_r = {}, None, None, None
            end = time.monotonic() + S.T_RESPONSE * 2
            while held is None and slow_r is None and time.monotonic() < end:
                ev = s.next(max(0.01, end - time.monotonic()))
                if ev[0] != "response":
                    rec.setdefault("other", []).append(ev[0])
                    if ev[0] in ("eof", "close", "undecodable"):
                        break
                    continue
                r = ev[1]
                ok, d = _is_echo(r.env, me)
                if ok:
                    held = r.env
                elif r.is_response and r.request == ns:
                    slow_r = r
            if held is None:
                miss = _not_installed(slow_r)
                if miss is not None:
                    return miss
                raise Skip("setup: the slow dispatch did not reach the suite (%r), so no handler was waiting on an "
                           "outbound dispatch" % (_s(slow_r) if slow_r is not None else rec.get("other", "no answer"),))
            # SLOW's handler is now awaiting the suite's answer; FAST goes behind it on the same session
            nf = s.send(_get(s, fast_path))
            t0 = time.monotonic()
            end = t0 + HOLD
            while fast_r is None and time.monotonic() < end:
                ev = s.next(max(0.01, end - time.monotonic()))
                if ev[0] == "response" and ev[1].is_response and ev[1].request == nf:
                    fast_r = ev[1]
                elif ev[0] == "response" and ev[1].is_response and ev[1].request == ns:
                    slow_r = ev[1]
                elif ev[0] in ("eof", "close", "undecodable"):
                    break
            rec["fast_while_held"] = fast_r is not None and S.answered_ok(fast_r) and \
                read_state(fast_r) == ("entity", fast["content_hash"])
            rec["fast_ms"] = _ms(time.monotonic() - t0) if fast_r is not None else None
            rec["slow_before_release"] = slow_r is not None
            s.ch.send_frame(S.encode_env(_echo_reply(held, me)))
            end = time.monotonic() + S.T_RESPONSE * 2
            while (slow_r is None or fast_r is None) and time.monotonic() < end:
                ev = s.next(max(0.01, end - time.monotonic()))
                if ev[0] == "response" and ev[1].is_response and ev[1].request == nf:
                    fast_r = ev[1]
                elif ev[0] == "response" and ev[1].is_response and ev[1].request == ns:
                    slow_r = ev[1]
                elif ev[0] in ("eof", "close", "undecodable"):
                    break
            st, data = _relayed(slow_r)
            rec["slow_ok"] = S.answered_ok(slow_r) and st == 200 and data == v
            rec["fast_answered"] = fast_r is not None
            trials.append(rec)
    finally:
        s.close()
    blocked = [i for i, t in enumerate(trials) if not t["fast_while_held"]]
    unanswered = [i for i, t in enumerate(trials) if not (t["slow_ok"] and t["fast_answered"])]
    obs = {"trials": trials, "hold_s": HOLD, "fast_held_behind_slow": blocked, "unanswered": unanswered}
    return arms_result([("h", "PASS" if not blocked and not unanswered else "FAIL", obs)],
                       ctl(True, not any(t["slow_before_release"] for t in trials),
                           {"note": "the slow request was answered only after the suite released its reentrant call, "
                                    "so its handler was waiting on an outbound dispatch while the fast one was read, "
                                    "dispatched and answered"}),
                       "a request behind a handler awaiting an outbound dispatch was answered while it waited")


@item("CORE-CONCURRENT-REENTRY-1", SEC, "")
def concurrent_reentry(ctx):
    M = 8
    me = fresh()
    s = _session(ctx, me)
    served = []

    def serve(env):
        ok, d = _is_echo(env, me)
        if not ok:
            served.append({"unexpected": {"uri": (d or {}).get("uri"), "operation": (d or {}).get("operation")}})
            return None
        params = d.get("params")
        served.append({"value": params.get("data") if isinstance(params, dict) else None})
        return _echo_reply(env, me)
    try:
        cred = _reentry_cred(s, me)
        values = [{"cnf": secrets.token_hex(8), "i": i} for i in range(M)]
        envs = [_dispatch(s, me, v, cred) for v in values]
        names, got, other = _pipeline(s, envs, S.T_RESPONSE * 6, serve=serve)
    finally:
        s.close()
    miss = _not_installed(got.get(names[0], (None,))[0])
    if miss is not None:
        return miss
    arms = []
    for i, (v, n) in enumerate(zip(values, names)):
        r = got.get(n, (None,))[0]
        st, data = _relayed(r)
        ok = r is not None and S.answered_ok(r) and st == 200 and data == v
        arms.append(("d_%d" % i, "PASS" if ok else "FAIL", {"answer": _s(r) if r is not None else None,
                                                            "inner_status": st, "echoed": data == v}))
    seen = [x.get("value") for x in served if "value" in x]
    once = len(served) == M and all(seen.count(v) == 1 for v in values)
    arms.append(("e", "PASS" if once else "FAIL", {"served": len(served), "exactly_one_per_dispatch": once,
                                                   "unexpected": [x for x in served if "unexpected" in x][:3]}))
    return arms_result(arms, ctl(True, len({str(v) for v in values}) == M,
                                 {"note": "the M values differ, so each dispatch's answer and each reentrant call is "
                                          "attributable to one dispatch", "other": other[:5]}),
                       "M concurrent dispatch-outbound calls: each reentered the suite once and returned its echo")


# ================================================================ load

@item("CORE-LOAD-SUSTAINED-1", SEC, "")
def load_sustained(ctx):
    C, K, BASE, R = 16, 400, 20, 4.0

    def solo():
        s = _session(ctx)
        try:
            lat = []
            for _ in range(BASE):
                t = time.monotonic()
                r = s.call(s.probe())
                if S.answered_ok(r):
                    lat.append(time.monotonic() - t)
            return lat
        finally:
            s.close()
    before = solo()
    sessions = [_session(ctx) for _ in range(C)]
    exp = S.now_ms() + 900000
    plans = [[s.probe(expires_at=exp) for _ in range(K)] for s in sessions]
    results = [None] * C

    def worker(i):
        s, lat, unanswered, refused = sessions[i], [], 0, 0
        for e in plans[i]:
            t = time.monotonic()
            r = s.call(e, timeout=S.T_RESPONSE * 2)
            if not (isinstance(r, S.Response) and r.is_response and r.signed and r.names_sent):
                unanswered += 1
                if isinstance(r, tuple) and r and r[0] in ("eof", "close"):
                    unanswered += len(plans[i]) - len(lat) - refused - unanswered
                    break
                continue
            if r.status != 200:
                refused += 1
            lat.append(time.monotonic() - t)
        results[i] = {"lat": lat, "unanswered": unanswered, "refused": refused}
    t0 = time.monotonic()
    ths = [threading.Thread(target=worker, args=(i,), daemon=True) for i in range(C)]
    for t in ths:
        t.start()
    for t in ths:
        t.join()
    took = time.monotonic() - t0
    for s in sessions:
        s.close()
    after = solo()
    lat = [x for r in results for x in r["lat"]]
    unanswered = sum(r["unanswered"] for r in results)
    refused = sum(r["refused"] for r in results)
    w = max(1, len(lat) // 10)
    obs = {"C": C, "K": K, "requests": C * K, "seconds": round(took, 1), "offered_per_s": round(C * K / took, 1),
           "unanswered": unanswered, "coded_refusals": refused, "load_first_window_p50_ms": _ms(_p50(lat[:w])),
           "load_last_window_p50_ms": _ms(_p50(lat[-w:])), "before_p50_ms": _ms(_p50(before)),
           "after_p50_ms": _ms(_p50(after)), "after_answered": len(after), "R": R}
    arms = [("c", "PASS" if unanswered == 0 else "FAIL", {"unanswered": unanswered, "coded_refusals": refused}),
            ("e", "PASS" if len(after) == BASE and _p50(before) and _p50(after) <= R * _p50(before) else "FAIL",
             {k: obs[k] for k in ("before_p50_ms", "after_p50_ms", "after_answered", "R")})]
    return arms_result(arms, ctl(True, len(before) == BASE, dict(obs, note="the baseline before the load answered every "
                                                                          "probe: the after arm compares like with like")),
                       "C × K requests under load: none dropped, and latency after the load is back within R of before")


@item("CORE-LOAD-CHURN-1", SEC, "")
def load_churn(ctx):
    CYCLES = 100
    F = fresh()
    cycles = []
    for i in range(CYCLES):
        t = time.monotonic()
        s = S.Session(ctx)
        try:
            why = s.establish(F)
            r = s.call(s.probe()) if why is None else None
            rec = {"ok": why is None and S.answered_ok(r), "ms": _ms(time.monotonic() - t)}
            if why is not None or not S.answered_ok(r):
                rec["why"] = why or _s(r)
        finally:
            s.close()
        cycles.append(rec)
    s = S.Session(ctx)
    try:
        why = s.ready()
        forged = None
        if why is None:
            env, _ = s.build_auth(F, proof_signer=fresh())
            forged = s.authenticate(F, env)
    finally:
        s.close()
    forged_refused = why is None and not (isinstance(forged, S.Response) and S.established(forged))
    failed = [i for i, c in enumerate(cycles) if not c["ok"]]
    obs = {"cycles": CYCLES, "failed": failed[:10], "first_ms": cycles[0]["ms"], "last_ms": cycles[-1]["ms"],
           "first_10_p50_ms": _p50([c["ms"] for c in cycles[:10]]), "last_10_p50_ms": _p50([c["ms"] for c in cycles[-10:]])}
    if failed:
        obs["first_failure"] = cycles[failed[0]]
    return arms_result([("n", "PASS" if not failed else "FAIL", obs)],
                       ctl(True, forged_refused,
                           {"forged_cycle": _s(forged) if forged is not None else why,
                            "note": "one more cycle whose proof is signed by another key is not established, so each "
                                    "cycle's success was its own handshake's"}),
                       "N connect, authenticate, request, close cycles: the last worked as the first did")
