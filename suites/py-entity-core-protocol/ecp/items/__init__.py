"""Item registry, the result shape (docs/DESIGN-THE-SUITE-CONTRACT.md §2) and the helpers items share.

An item function receives the run context and returns a Result. It never raises for a peer's behaviour;
an exception inside an item is a suite defect and is reported `inconclusive`, never PASS.
"""

import re
import time

from .. import plain, session as S

REGISTRY = []
ORDER = {"FAIL": 4, "inconclusive": 3, "SKIP": 2, "PASS": 1, "not-applicable": 0}


def item(item_id, section, oracle_check, peer_attributable=True):
    def deco(fn):
        REGISTRY.append({"id": item_id, "section": section, "oracle_check": oracle_check, "fn": fn,
                         "peer_attributable": peer_attributable})
        return fn
    return deco


class Skip(Exception):
    """A declared precondition did not hold (§3.6a rule 3)."""


class Inconclusive(Exception):
    """The item says its outcome is `inconclusive` here (a finding it names holds the arm), before any arm ran."""


# An arm reported as `<letter>_<what>` is reported under the item's letter (suite contract §2, rule 5: "an arm name
# as the item writes it"); sub-cases sharing a letter take the worst outcome. The full name stays in `observed`.
_ARM_LETTER = re.compile(r"^([a-z]{1,2}\d?(?:-[a-z]+)?|[ivx]{1,4}|[A-Z]|\d+)_")   # `a2-end__no_drop` -> `a2-end`
_ARM_WORDS = {"no", "op"}            # `no_leak`, `op_result`: item-written names, not a letter and a description


def item_arms(arms):
    out = {}
    for k, v in arms.items():
        m = _ARM_LETTER.match(k)
        if m and m.group(1) not in _ARM_WORDS:
            k = m.group(1)
        out[k] = v if k not in out else max(out[k], v, key=lambda o: ORDER.get(o, 0))
    return out


class Result:
    def __init__(self, outcome, message, observed=None, control=None, arms=None, arm_controls=None):
        self.outcome = outcome
        self.message = message
        self.observed = observed or {}
        self.control = control or {"ran": False, "outcome": "not-constructible", "observed": {}}
        self.arms = item_arms(arms or {})
        # contract rule 7: an arm's own control outcome, where the item gives its arms different controls
        self.arm_controls = {}
        for k, v in (arm_controls or {}).items():
            m = _ARM_LETTER.match(k)
            k = m.group(1) if m and m.group(1) not in _ARM_WORDS else k
            # two sub-arms under one letter: the letter's control discriminated only if both did
            self.arm_controls[k] = v if self.arm_controls.get(k, "differed") in ("differed", "baseline-held",
                                                                                  "not-constructible") else self.arm_controls[k]


def ctl(ran, differed, observed, why=None):
    """A control record. `differed` True/False; or ran False with why = the item's stated reason."""
    if not ran:
        return {"ran": False, "outcome": "not-constructible", "observed": {"reason": why}}
    return {"ran": True, "outcome": "differed" if differed else "same", "observed": observed}


def combine(arms):
    """arms: list of (name, outcome, observed). The run's outcome is the worst arm's."""
    if not arms:
        return "inconclusive"
    outs = [a[1] for a in arms]
    if all(o == "not-applicable" for o in outs):
        return "not-applicable"
    return max((o for o in outs if o != "not-applicable"), key=lambda o: ORDER[o])


def arms_result(arms, control, pass_msg, fail_msg=None, arm_controls=None):
    """`arm_controls`: an arm's own control outcome where the item gives its arms different controls (contract rule 7)."""
    oc = combine(arms)
    obs = {a[0]: {"outcome": a[1], "observed": a[2]} for a in arms}
    bad = [a[0] for a in arms if a[1] != "PASS"]
    msg = pass_msg if oc == "PASS" else (fail_msg or "arms not passing: ") + ", ".join(bad)
    return Result(oc, msg, obs, control, {a[0]: a[1] for a in arms}, arm_controls=arm_controls)


# ---------------------------------------------------------------- shared steps

def ready(ctx, r_i=None):
    s = S.Session(ctx, r_i=r_i)
    why = s.ready()
    if why:
        s.close()
        raise Skip("setup: " + why)
    return s


def established(ctx, ident=None, probe=True):
    """An established session whose probe the grant answers 200 (check-set §3.1 head, §2.4b)."""
    s = S.Session(ctx)
    why = s.establish(ident or ctx.ident)
    if why:
        s.close()
        raise Skip("setup: " + why)
    if probe:
        r = s.call(s.probe())
        if not S.answered_ok(r):
            s.close()
            raise Skip("setup: the probe was not answered 200 on this session: %r" % (S.ev_summary(r),))
    return s


def observe_close(s, probe_env=None, window=None):
    """'Closed with no byte' (check-set §3.1 head). Returns (state, observed):
    closed (EOF, zero bytes) | bytes (any byte received) | probe-answered | open-unanswered."""
    w = window if window is not None else S.W_CLOSE
    t0 = time.monotonic()
    state, extra = s.ch.conn.wait_eof(t0 + w)
    pending = bytes(s.ch.fstream)
    obs = {"after_drive_bytes": len(extra) + len(pending), "elapsed_s": round(time.monotonic() - t0, 3),
           "reset": s.ch.conn.reset}
    if extra or pending:
        obs["first_bytes"] = (pending + extra)[:48].hex()
        obs["peer_sent"] = transport_types(extra)
        return "bytes", obs
    if state == "eof":
        return "closed", obs
    # still open at W: send the probe (or the next drive step) and see whether it is answered
    if probe_env is not None:
        s.ch.send_frame(S.encode_env(probe_env))
    st2, extra2 = s.ch.conn.wait_eof(time.monotonic() + S.T_PROBE)
    obs["after_probe_bytes"] = len(extra2)
    if extra2:
        obs["first_bytes"] = extra2[:48].hex()
        return "probe-answered", obs
    obs["closed_after_probe"] = st2 == "eof"
    return "open-unanswered", obs


def transport_types(raw):
    """The transport messages in raw bytes, by type: e.g. ['CLOSE'] or ['DATA', 'CLOSE']."""
    out = []
    i = 0
    while i + 2 <= len(raw):
        n = int.from_bytes(raw[i:i + 2], "big")
        if n == 0 or i + 2 + n > len(raw):
            out.append("partial-or-malformed")
            break
        t = raw[i + 2]
        out.append({1: "DATA", 2: "CLOSE"}.get(t, "0x%02x" % t))
        i += 2 + n
    return out


def no_answer(state, obs):
    """The session did not answer (closed, open and silent, or sent only a CLOSE): used by controls whose
    point is that the session did not continue."""
    return state in ("closed", "open-unanswered") or (state == "bytes" and "DATA" not in obs.get("peer_sent", ["DATA"]))


def score_close(state):
    return {"closed": "PASS", "bytes": "FAIL", "probe-answered": "FAIL", "open-unanswered": "inconclusive"}[state]


def read_all(s, window):
    """Every event until EOF or the window ends: list of summaries, plus whether the peer CLOSEd."""
    evs = []
    deadline = time.monotonic() + window
    while True:
        ev = s.next(max(0.01, deadline - time.monotonic()))
        if ev[0] == "response":
            evs.append(("response", ev[1]))
            continue
        evs.append(ev)
        if ev[0] in ("eof", "timeout", "malformed", "undecodable"):
            break
        if ev[0] == "close":
            continue
    return evs


def describe(evs):
    out = []
    for e in evs:
        if e[0] == "response":
            out.append({"response": e[1].summary()})
        else:
            out.append({"event": e[0]})
    return out
