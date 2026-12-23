"""Check-set §3.21 (0.10, reading ENTITY-CORE-PROTOCOL.md 0.8.4.14) — many requests on one session, and load: §4.8, §4.9,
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
    `serve(env)` is called for each EXECUTE the peer sends and returns the envelope to answer it with, a list of
    envelopes sent in order, or None.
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
            for e in (reply if isinstance(reply, list) else [reply] if reply is not None else []):
                s.ch.send_frame(S.encode_env(e))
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

@item("CORE-CONCURRENT-DEMUX-1", SEC, "concurrency/t1_1_concurrent_demux")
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
    return arms_result(arms, _rotated_control(bound, names, got, {"arrival_order": order, "other": other[:5]}),
                       "N pipelined requests on one session: each answered, named, with its own witness")


def _witness_ok(r, e):
    return r is not None and S.answered_ok(r) and read_state(r) == ("entity", e["content_hash"])


def _rotated_control(bound, names, got, extra):
    """The negative control the §3.21 witness items share: the responses received, each judged against the NEXT
    request's witness (as a peer that routed by position, or under another request's name, would have them) — the
    judgement MUST fail every one. It shows the arms' judgement separates a response from its neighbour's."""
    answered = [i for i, n in enumerate(names) if n in got]
    if len(answered) < 2:
        return ctl(False, None, None, why="fewer than two responses arrived to rotate")
    passed = [i for i in answered if _witness_ok(got[names[i]][0], bound[(i + 1) % len(bound)][1])]
    return ctl(True, not passed, dict(extra, rotated=len(answered), rotated_judged_passing=passed[:5]))


@item("CORE-CONCURRENT-FRAME-ATOMIC-1", SEC, "concurrency/t1_4_frame_write_atomicity")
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
    # the control: the first round's responses rotated onto their neighbours' witnesses, and one response with 1 KiB
    # of its neighbour's frame spliced into its middle; the judgement MUST fail both
    names0, got0, _ = rounds[0]
    c = _rotated_control(bound, names0, got0, {})
    pair = [n for n in names0 if n in got0][:2]
    if c["ran"] and len(pair) == 2:
        ra, rb = got0[pair[0]][0], got0[pair[1]][0]
        ia = names0.index(pair[0])
        mid = len(ra.raw) // 2
        spliced = ra.raw[:mid] + rb.raw[mid:mid + 1024] + ra.raw[mid + 1024:]
        env, viol, err = S.decode_frame(spliced)
        rs = None if env is None else S.Response(spliced, env, viol, err, None, None)
        body = rs.result.get("data", {}).get("body") if rs is not None and isinstance(rs.result.get("data"), dict) \
            else None
        splice_judged_whole = rs is not None and not viol and body == bound[ia][1]["data"]["body"]
        c = ctl(True, c["outcome"] == "differed" and not splice_judged_whole,
                dict(c["observed"], splice_judged_whole=splice_judged_whole))
    return arms_result(arms, c,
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


def _dispatch(s, me, value, cred, bare=False):
    """A `dispatch-outbound` whose target is the echo handler AT THE CALLER: named as §1.4 names another peer's
    (`entity://{Q}/…`), or, `bare`, as `GUIDE-CONFORMANCE` §7a.1's own example writes it (`system/validate/echo`,
    the §7a.1-literal arm; check-set CSF-119)."""
    target = ECHO if bare else "entity://%s/%s" % (me.peer_id, ECHO)
    return s.authored("system/validate/dispatch-outbound", "dispatch",
                      params=model.entity("primitive/any", dict({"target": target,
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


HOL_CEILING = 60.0      # how long FAST is waited for while the reentrant call is held (the text pins no latency)


def _hol_trial(s, me, cred, fast_path, fast, t, bare=False):
    """One CORE-CONCURRENT-NO-HEAD-OF-LINE-1 trial. Returns the record, whose `outcome` is PASS | FAIL |
    inconclusive, or whose `reached` is False when SLOW's reentrant call never reached the suite."""
    v = {"cnf": secrets.token_hex(8), "t": t}
    ns = s.send(_dispatch(s, me, v, cred, bare))
    rec, held, slow_r, fast_r = {"target": ECHO if bare else "entity://{Q}/" + ECHO}, None, None, None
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
        rec["reached"] = False
        rec["slow"] = _s(slow_r) if slow_r is not None else None
        rec["slow_response"] = slow_r
        return rec
    rec["reached"] = True
    # SLOW's handler now awaits the suite's answer; FAST goes behind it on the same session, and is waited for until
    # it arrives, SLOW arrives (its handler stopped waiting), or the ceiling passes
    nf = s.send(_get(s, fast_path))
    t0 = time.monotonic()
    end = t0 + HOL_CEILING
    while fast_r is None and slow_r is None and time.monotonic() < end:
        ev = s.next(max(0.01, end - time.monotonic()))
        if ev[0] == "response" and ev[1].is_response and ev[1].request == nf:
            fast_r = ev[1]
        elif ev[0] == "response" and ev[1].is_response and ev[1].request == ns:
            slow_r = ev[1]
        elif ev[0] in ("eof", "close", "undecodable"):
            rec["ended"] = ev[0]
            break
    fast_while_held = fast_r is not None
    slow_before_release = slow_r is not None
    rec["fast_ms"] = _ms(time.monotonic() - t0) if fast_r is not None else None
    rec["fast_while_held"] = fast_while_held
    rec["slow_before_release"] = slow_before_release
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
    fast_ok = _witness_ok(fast_r, fast)
    slow_ok = S.answered_ok(slow_r) and st == 200 and data == v
    rec.update(fast_ok=fast_ok, slow_ok=slow_ok, slow_inner_status=st)
    if fast_while_held:
        rec["outcome"] = "PASS" if fast_ok and slow_ok else "FAIL"
    elif slow_before_release:
        rec["outcome"] = "inconclusive"
        rec["why"] = ("SLOW was answered while its call was held: its handler stopped waiting on the outbound "
                      "dispatch before FAST was answered, so whether FAST was held behind it is not shown")
    else:
        rec["outcome"] = "FAIL"
        rec["why"] = ("FAST was not answered within %d s while the handler waited%s" %
                      (HOL_CEILING, ", and arrived only after the release" if fast_r is not None else ", nor after"))
    return rec


def _worst(outs):
    return max(outs, key=lambda o: {"FAIL": 4, "inconclusive": 3, "SKIP": 2, "PASS": 1}.get(o, 0)) if outs else "inconclusive"


@item("CORE-CONCURRENT-NO-HEAD-OF-LINE-1", SEC, "concurrency/t1_3_no_head_of_line (arm h)")
def concurrent_no_head_of_line(ctx):
    TRIALS = 3
    runs = {}
    for arm, bare in (("h", False), ("bare", True)):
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
                rec = _hol_trial(s, me, cred, fast_path, fast, t, bare)
                trials.append(rec)
                if not rec["reached"] or rec.get("outcome") == "FAIL":
                    break       # one trial is the whole answer: the dispatch does not reach the suite, or FAST waited
        finally:
            s.close()
        runs[arm] = trials
    # the arm joined to the check: the target named as §1.4 names another peer's
    h = runs["h"]
    if not h[0]["reached"]:
        miss = _not_installed(h[0].get("slow_response"))
        if miss is not None:
            return miss
        raise Skip("setup: the slow dispatch did not reach the suite (%r), so no handler was waiting on an outbound "
                   "dispatch" % (h[0].get("slow") or h[0].get("other", "no answer"),))
    arms = [("h", _worst([x.get("outcome", "inconclusive") for x in h]), {"trials": _strip(h), "ceiling_s": HOL_CEILING})]
    # the §7a.1-literal arm, joined to no check: the bare target `system/validate/echo` (CSF-119)
    b = runs["bare"]
    if b and not b[0]["reached"]:
        r = b[0].get("slow_response")
        if r is not None:
            arms.append(("bare", "inconclusive", {"trials": _strip(b), "reason": "CSF-119: the bare target was "
                         "served without reaching the suite (§1.4's peer-relative reading); §7a.1 sends it back to the "
                         "caller, and no handler then waited on an outbound dispatch"}))
        else:
            arms.append(("bare", "FAIL", {"trials": _strip(b), "reason": "the dispatch neither reached the suite "
                                                                         "nor was answered"}))
    else:
        arms.append(("bare", _worst([x.get("outcome", "inconclusive") for x in b]), {"trials": _strip(b), "ceiling_s": HOL_CEILING}))
    reached = [x for arm in runs.values() for x in arm if x["reached"]]
    return arms_result(arms, ctl(True, not any(x["slow_before_release"] for x in reached),
                                 {"note": "the slow request was answered only after the suite released its reentrant "
                                          "call, so its handler was waiting on an outbound dispatch while the fast "
                                          "one was read, dispatched and answered"}),
                       "a request behind a handler awaiting an outbound dispatch was answered while it waited")


def _strip(trials):
    return [{k: v for k, v in x.items() if k != "slow_response"} for x in trials]


def _reentry_run(ctx, M, bare):
    """M `dispatch-outbound` calls pipelined on a fresh session; the suite answers each reentrant `echo` it
    receives. Returns (values, names, got, served, other)."""
    me = fresh()
    s = _session(ctx, me)
    served = []

    def serve(env):
        ok, d = _is_echo(env, me)
        if not ok:
            served.append({"unexpected": {"uri": (d or {}).get("uri"), "operation": (d or {}).get("operation")}})
            return None
        params = d.get("params")
        served.append({"value": params.get("data") if isinstance(params, dict) else None, "uri": d.get("uri")})
        return _echo_reply(env, me)
    try:
        cred = _reentry_cred(s, me)
        values = [{"cnf": secrets.token_hex(8), "i": i} for i in range(M)]
        envs = [_dispatch(s, me, v, cred, bare) for v in values]
        names, got, other = _pipeline(s, envs, S.T_RESPONSE * 6, serve=serve)
    finally:
        s.close()
    return values, names, got, served, other


def _echoed(r, v):
    st, data = _relayed(r)
    return r is not None and S.answered_ok(r) and st == 200 and data == v


@item("CORE-CONCURRENT-REENTRY-1", SEC, "concurrency/t1_2_concurrent_reentry (arms d, e)")
def concurrent_reentry(ctx):
    M = 8
    values, names, got, served, other = _reentry_run(ctx, M, bare=False)
    miss = _not_installed(got.get(names[0], (None,))[0])
    if miss is not None:
        return miss
    arms = []
    for i, (v, n) in enumerate(zip(values, names)):
        r = got.get(n, (None,))[0]
        st, data = _relayed(r)
        ok = _echoed(r, v)
        arms.append(("d_%d" % i, "PASS" if ok else "FAIL", {"answer": _s(r) if r is not None else None,
                                                            "inner_status": st, "echoed": data == v}))
    seen = [x.get("value") for x in served if "value" in x]
    once = len(served) == M and all(seen.count(v) == 1 for v in values)
    arms.append(("e", "PASS" if once else "FAIL", {"served": len(served), "exactly_one_per_dispatch": once,
                                                   "unexpected": [x for x in served if "unexpected" in x][:3]}))
    # the §7a.1-literal arm, joined to no check: the same M calls with the bare target (CSF-119)
    bvalues, bnames, bgot, bserved, bother = _reentry_run(ctx, M, bare=True)
    bseen = [x.get("value") for x in bserved if "value" in x]
    banswers = [bgot.get(n, (None,))[0] for n in bnames]
    bobs = {"served": len(bserved), "inner_status": [_relayed(r)[0] for r in banswers],
            "answered": sum(1 for r in banswers if isinstance(r, S.Response)), "other": bother[:5]}
    if len(bserved) == M and all(bseen.count(v) == 1 for v in bvalues) and \
            all(_echoed(r, v) for r, v in zip(banswers, bvalues)):
        arms.append(("bare", "PASS", bobs))
    elif not bserved and all(isinstance(r, S.Response) and r.signed for r in banswers):
        arms.append(("bare", "inconclusive", dict(bobs, reason="CSF-119: every dispatch was answered and none reached "
                                                  "the suite — served at the peer, §1.4's peer-relative reading; §7a.1 "
                                                  "sends the call back to the caller")))
    else:
        arms.append(("bare", "FAIL", bobs))
    # the control: each dispatch's answer judged against the NEXT dispatch's value MUST fail
    answered = [i for i, n in enumerate(names) if n in got]
    if len(answered) >= 2:
        passed = [i for i in answered if _echoed(got[names[i]][0], values[(i + 1) % M])]
        control = ctl(True, not passed, {"rotated": len(answered), "rotated_judged_passing": passed[:5],
                                         "other": other[:5]})
    else:
        control = ctl(False, None, None, why="fewer than two dispatches were answered to rotate")
    return arms_result(arms, control,
                       "M concurrent dispatch-outbound calls: each reentered the suite once and returned its echo")


# ================================================================ load

PROBE_WAIT = 30.0       # how long one probe's answer is waited for (§4.9 permits back-pressure: slowing the producer)
SETTLE = 2.0            # "when offered load subsides": the pause between the load and the after-probes
FLOOR_S = 0.020         # (e)'s absolute allowance: a sub-millisecond median is not compared by its ratio alone


def _load_worker(s, plan):
    """One load session: its probes one at a time. Every probe SENT is accounted for (an unsent one was never
    admitted, §4.9(c)): answered (200), signalled (a coded refusal naming it, or a coded frame before the session
    ended), late (answered after the suite's wait, found among the session's late answers), waiting (unanswered,
    the session still open past the suite's patience), unknown (outstanding at the peer's CLOSE: §4.0 leaves its
    outcome unknown over a binding that is not secure), or dropped (outstanding when the transport ended with no
    coded frame). An answer that is not signed or does not name its request is `bad`."""
    out = {"lat": [], "answered": 0, "signalled": 0, "late": 0, "waiting": 0, "unknown": 0, "dropped": 0, "bad": 0,
           "sent": 0, "ended": None}
    waiting = []
    for e in plan:
        if s.ch.peer_closed or s.ch.conn.eof:
            out["ended"] = out["ended"] or "before the next probe"
            break
        t = time.monotonic()
        name = model.name_of(e)
        out["sent"] += 1
        r = s.call(e, timeout=PROBE_WAIT)
        if isinstance(r, S.Response) and r.is_response and r.request == name:
            if not r.signed:
                out["bad"] += 1
            elif r.status == 200:
                out["answered"] += 1
                out["lat"].append(time.monotonic() - t)
            else:
                out["signalled"] += 1
            continue
        if isinstance(r, S.Response) and r.is_response and r.signed and r.status != 200 and r.code is not None:
            out["signalled"] += 1               # a coded frame naming no request: the signal §4.9(c) names
            out["ended"] = "a coded frame naming no request (%s %s)" % (r.status, r.code)
            break
        if isinstance(r, S.Response):
            out["bad"] += 1
            continue
        kind = r[0] if isinstance(r, tuple) and r else "?"
        if kind == "timeout":
            waiting.append(name)
            continue
        out["ended"] = kind
        out["unknown" if kind == "close" else "dropped"] += 1
        break
    if waiting and not (s.ch.peer_closed or s.ch.conn.eof):
        end = time.monotonic() + PROBE_WAIT
        pending = set(waiting)
        while pending and time.monotonic() < end:
            ev = s.next(max(0.01, end - time.monotonic()))
            if ev[0] == "response" and ev[1].is_response and ev[1].request in pending:
                pending.discard(ev[1].request)
                s.late.append(ev[1].summary())
            elif ev[0] in ("eof", "close", "malformed", "undecodable"):
                break
    late = {x.get("request") for x in s.late if isinstance(x, dict)}
    for n in waiting:
        if n.hex() in late:
            out["late"] += 1
        elif s.ch.conn.eof and not s.ch.peer_closed:
            out["dropped"] += 1
        elif s.ch.peer_closed:
            out["unknown"] += 1
        else:
            out["waiting"] += 1
    return out


@item("CORE-LOAD-SUSTAINED-1", SEC, "concurrency/t2_1_sustained_load")
def load_sustained(ctx):
    C, K, BASE, R = 16, 400, 50, 4.0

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
        try:
            results[i] = _load_worker(sessions[i], plans[i])
        except Exception as ex:                 # a suite defect in one worker: recorded, never a PASS
            results[i] = {"error": repr(ex)}
    t0 = time.monotonic()
    ths = [threading.Thread(target=worker, args=(i,), daemon=True) for i in range(C)]
    for t in ths:
        t.start()
    for t in ths:
        t.join()
    took = time.monotonic() - t0
    for s in sessions:
        s.close()
    time.sleep(SETTLE)
    after = solo()
    errors = [("worker did not finish" if r is None else r["error"]) for r in results if r is None or "error" in r]
    ok_results = [r for r in results if r is not None and "error" not in r]
    tot = {k: sum(r[k] for r in ok_results) for k in ("sent", "answered", "signalled", "late", "waiting", "unknown",
                                                       "dropped", "bad")}
    lat = [x for r in ok_results for x in r["lat"]]
    w = max(1, len(lat) // 10)
    obs = dict(tot, C=C, K=K, seconds=round(took, 1), offered_per_s=round(tot["sent"] / took, 1) if took else None,
               ended=[r["ended"] for r in ok_results if r["ended"]][:5], suite_errors=errors[:3],
               load_first_window_p50_ms=_ms(_p50(lat[:w])), load_last_window_p50_ms=_ms(_p50(lat[-w:])),
               before_p50_ms=_ms(_p50(before)), after_p50_ms=_ms(_p50(after)), after_answered=len(after), R=R,
               floor_ms=_ms(FLOOR_S))
    # (c): deliver or signal. A probe dropped, or answered unsigned or unnamed, is FAIL; one the suite stopped
    # waiting for with the session still open, or outstanding at a CLOSE that proves nothing more, is inconclusive
    if tot["dropped"] or tot["bad"]:
        c_out = "FAIL"
    elif tot["waiting"] or tot["unknown"] or errors:
        c_out = "inconclusive"
    else:
        c_out = "PASS"
    # (e): recover. Every after-probe answered, and their median within R times the median before, or within the
    # absolute allowance above it
    b50, a50 = _p50(before), _p50(after)
    e_ok = len(after) == BASE and b50 is not None and a50 is not None and a50 <= max(R * b50, b50 + FLOOR_S)
    arms = [("c", c_out, {k: obs[k] for k in ("sent", "answered", "signalled", "late", "waiting", "unknown",
                                               "dropped", "bad", "ended")}),
            ("e", "PASS" if e_ok else "FAIL",
             {k: obs[k] for k in ("before_p50_ms", "after_p50_ms", "after_answered", "R", "floor_ms")})]
    return arms_result(arms, ctl(True, len(before) == BASE, dict(obs, note="the baseline before the load answered every "
                                                                          "probe: the after arm compares like with like")),
                       "C × K requests under load: none dropped, and latency after the load is back within R of before")


@item("CORE-LOAD-CHURN-1", SEC, "concurrency/t2_2_connection_churn")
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
