"""Invocation, the run, and the verdict document (docs/DESIGN-THE-SUITE-CONTRACT.md §1-§2)."""

import os
import sys
import time
import traceback

from . import cbor, diag, paths
from .context import Ctx
from . import items as I
from .items import s31, s32, s33, s34, s35, s35b, s36, s37, s38, s39  # noqa: F401  (registration)


def _document_order():
    """Run and list items in the check-set document's order (its `#### `CORE-…`` headings)."""
    import re
    with open(paths.CHECK_SET, encoding="utf-8") as f:
        order = []
        for m in re.finditer(r"^#### `(CORE-[A-Z0-9-]+)`", f.read(), re.M):
            if m.group(1) not in order:
                order.append(m.group(1))
    pos = {k: i for i, k in enumerate(order)}
    I.REGISTRY.sort(key=lambda r: pos.get(r["id"], len(pos)))


_document_order()

SUITE_NAME = "py-entity-core-protocol"
SUITE_VERSION = "0.3.0"
FLAGS_WITH_VALUE = {"addr", "channel", "profile", "posture", "out", "items", "section", "peer"}
FLAGS_BOOL = {"list-items", "h", "help"}


def parse_args(argv):
    opts = {"peer": []}
    i = 0
    while i < len(argv):
        a = argv[i]
        if not a.startswith("-"):
            raise ValueError("unexpected argument %r" % a)
        name = a.lstrip("-")
        val = None
        if "=" in name:
            name, val = name.split("=", 1)
        if name in FLAGS_BOOL:
            opts[name] = True
            i += 1
            continue
        if name not in FLAGS_WITH_VALUE:
            raise ValueError("unknown flag %r" % a)
        if val is None:
            if i + 1 >= len(argv):
                raise ValueError("flag %r needs a value" % a)
            val = argv[i + 1]
            i += 1
        if name == "peer":
            opts["peer"].append(val)
        else:
            opts[name] = val
        i += 1
    return opts


def implemented():
    return [r["id"] for r in I.REGISTRY]


def select(opts):
    regs = I.REGISTRY
    if opts.get("items"):
        want = [x.strip() for x in opts["items"].split(",") if x.strip()]
        unknown = [w for w in want if w not in implemented()]
        if unknown:
            raise ValueError("items not implemented by this suite: %s" % ", ".join(unknown))
        regs = [r for r in regs if r["id"] in want]
    if opts.get("section"):
        regs = [r for r in regs if r["section"] == opts["section"]]
    return regs


def run_item(ctx, reg):
    t0 = time.monotonic()
    try:
        res = reg["fn"](ctx)
    except I.Skip as e:
        res = I.Result("SKIP", str(e), {}, {"ran": False, "outcome": "not-run", "observed": {}})
    except Exception as e:  # a suite defect: never a PASS
        res = I.Result("inconclusive", "suite error: %s: %s" % (type(e).__name__, e),
                       {"traceback": traceback.format_exc()[-1500:]},
                       {"ran": False, "outcome": "not-run", "observed": {}})
    c = res.control
    outcome = res.outcome
    msg = res.message
    # contract rule 4: a PASS whose control did not come out differently is inconclusive
    if outcome == "PASS" and c.get("ran") and c.get("outcome") not in ("differed", "baseline-held"):
        outcome = "inconclusive"
        msg = "the negative control did not come out differently: " + msg
    if outcome == "PASS" and not c.get("ran") and c.get("outcome") != "not-constructible":
        outcome = "inconclusive"
        msg = "the negative control did not run: " + msg
    return {
        "item_id": reg["id"],
        "oracle_check": reg["oracle_check"],
        "outcome": outcome,
        "observed": _clean(res.observed),
        "control": _clean(c),
        "peer_attributable": reg["peer_attributable"],
        "message": msg,
        "elapsed_ms": int((time.monotonic() - t0) * 1000),
    }


def _ms(v):
    """The contract's duration rule (DESIGN-THE-SUITE-CONTRACT §2): a verdict carries no float. Every
    duration is an integer count of milliseconds in a member named `*_ms`, as the protocol's own members
    are (`skew_ms`, `ttl_ms`). Seconds held internally are converted here, once, at emission."""
    if isinstance(v, dict):
        out = {}
        for k, x in v.items():
            if isinstance(k, str) and k.endswith("_s") and isinstance(x, (int, float, dict)) and not isinstance(x, bool):
                out[k[:-2] + "_ms"] = _ms_value(x)
            else:
                out[k] = _ms(x)
        return out
    if isinstance(v, list):
        return [_ms(x) for x in v]
    if isinstance(v, float):
        return int(round(v * 1000))   # an unnamed float is a duration in seconds in this suite; there is no other kind
    return v


def _ms_value(x):
    if isinstance(x, dict):
        return {k: _ms_value(y) for k, y in x.items()}
    return int(round(x * 1000))


def _clean(v):
    """Make a value diag/ECF-representable (tuples, sets, None keys)."""
    if isinstance(v, dict):
        return {(k if isinstance(k, (str, bytes, int)) else str(k)): _clean(x) for k, x in v.items()}
    if isinstance(v, (list, tuple, set)):
        return [_clean(x) for x in v]
    if isinstance(v, (str, bytes, int, float, bool)) or v is None:
        return v
    return repr(v)


def main(argv):
    try:
        opts = parse_args(argv)
    except ValueError as e:
        print("error: %s" % e, file=sys.stderr)
        return 2
    if opts.get("h") or opts.get("help"):
        print(__doc__ or "", end="")
        print(open(os.path.join(paths.SUITE, "run.py")).read().split('"""')[1])
        return 0
    if opts.get("list-items"):
        for i in implemented():
            print(i)
        return 0
    for need in ("addr", "channel", "profile", "posture", "out"):
        if need not in opts:
            print("error: -%s is required" % need, file=sys.stderr)
            return 2
    if opts["channel"] != "plain":
        print("error: this suite implements the plain binding only (got %r)" % opts["channel"], file=sys.stderr)
        return 2
    if opts["profile"] != "core":
        print("error: only -profile core", file=sys.stderr)
        return 2
    try:
        with open(opts["posture"], encoding="utf-8") as f:
            up = diag.parse(f.read())
    except (OSError, ValueError) as e:
        print("error: cannot read the posture %r: %s" % (opts["posture"], e), file=sys.stderr)
        return 2
    if not isinstance(up, dict) or not isinstance(up.get("posture"), dict):
        print("error: the posture file carries no posture record", file=sys.stderr)
        return 2
    try:
        regs = select(opts)
    except ValueError as e:
        print("error: %s" % e, file=sys.stderr)
        return 2
    if paths.sha256_file(paths.CORE_SPEC).hex() != paths.CORE_SPEC_SHA256:
        print("error: the pinned specification text does not match the check set's digest", file=sys.stderr)
        return 2
    hv, hd = paths.check_set_header()
    if hv != paths.CHECK_SET_VERSION or hd != paths.CORE_SPEC_SHA256:
        print("error: the check-set document's header (version %r, reads sha256 %r) is not the definition this "
              "suite implements (%s, %s)" % (hv, hd, paths.CHECK_SET_VERSION, paths.CORE_SPEC_SHA256), file=sys.stderr)
        return 2

    # the substrate is proven against its vectors on every run, before it touches a peer (recipe §3)
    import io
    import unittest
    sys.path.insert(0, os.path.join(paths.SUITE, "tests"))
    import test_substrate
    buf = io.StringIO()
    tr = unittest.TextTestRunner(stream=buf, verbosity=0).run(
        unittest.defaultTestLoader.loadTestsFromModule(test_substrate))
    if not tr.wasSuccessful():
        print("error: the substrate vector tests fail; not touching a peer\n" + buf.getvalue(), file=sys.stderr)
        return 2
    substrate = {"tests_run": tr.testsRun, "result": "pass",
                 "ecf_corpus_sha256": paths.sha256_file(paths.ECF_VECTORS),
                 "envelope_name_rows_sha256": paths.sha256_file(paths.NAME_VECTORS),
                 "plain_vectors_sha256": paths.sha256_file(paths.PLAIN_VECTORS),
                 "rfc8032_fixture_sha256": paths.sha256_file(paths.RFC8032_CBOR)}

    ctx = Ctx(opts["addr"], up.get("posture"))
    # The discovery dial (§4.7 trust on first use): the run learns the peer_id it then dials by. It exits 2
    # only when no first frame can be read at all; a first frame that fails §4.7's checks, or an authenticate
    # that does not establish, is measured by the items, which SKIP their setups or FAIL.
    from . import session as S
    s = S.Session(ctx)
    try:
        opened = s.open()
    except OSError as e:
        print("error: could not connect to %s: %s" % (opts["addr"], e), file=sys.stderr)
        return 2
    ev = s.read_first() if opened else ("no-opening",)
    if ev[0] != "frame":
        s.close()
        print("error: could not open a channel and read a first frame at %s: %r" % (opts["addr"], ev[0]),
              file=sys.stderr)
        return 2
    if not s.judge_first():
        pid = s.first.get("root", {}).get("data", {}).get("peer_id") if isinstance(s.first, dict) else None
        ctx.peer_id = pid if isinstance(pid, str) else None
        ctx.notes.append("the discovery dial's first frame failed §4.7's checks: %r"
                         % {k: v[1] for k, v in s.judgement.items() if not v[0]})
    s.close()

    started = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    results = []
    sent_form = None
    for reg in regs:
        if reg["id"] == "CORE-TRANSPORT-SENT-FORM-1":
            sent_form = reg  # an observation across every session: run last
            continue
        r = run_item(ctx, reg)
        results.append(r)
        print("%-40s %-14s %s" % (r["item_id"], r["outcome"], r["message"][:110]), file=sys.stderr)
    if sent_form:
        r = run_item(ctx, sent_form)
        results.append(r)
        print("%-40s %-14s %s" % (r["item_id"], r["outcome"], r["message"][:110]), file=sys.stderr)

    summary = {"total": len(results)}
    for o in ("PASS", "FAIL", "SKIP", "inconclusive", "not-applicable"):
        summary[o] = sum(1 for r in results if r["outcome"] == o)
    verdict = {
        "suite": {"name": SUITE_NAME, "version": SUITE_VERSION, "source_digest": paths.source_digest(),
                  "substrate": "from scratch (no borrowed surfaces)"},
        "check_set": {"document": os.path.basename(paths.CHECK_SET), "version": paths.CHECK_SET_VERSION,
                      "sha256": paths.sha256_file(paths.CHECK_SET)},
        "spec": {"version": paths.SPEC_VERSION, "sha256": bytes.fromhex(paths.CORE_SPEC_SHA256)},
        "profile": "core",
        "channel": "plain",
        "posture": _clean(up),
        "peers": [{"label": "subject", "addr": opts["addr"], "peer_id": ctx.peer_id,
                   "peer_id_source": "trust on first use: the run's discovery dial (ENTITY-CORE-PROTOCOL §4.7)"}],
        "started_at": started,
        "finished_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "timeouts_s": {"connect": S.T_CONNECT, "first_frame": S.T_FIRST, "response": S.T_RESPONSE,
                       "W_closed_with_no_byte": S.W_CLOSE, "probe_after_W": S.T_PROBE},
        "substrate_vectors": substrate,
        "notes": ctx.notes,
        "summary": summary,
        "results": results,
    }
    verdict = _ms(verdict)
    stem = opts["out"]
    d = os.path.dirname(stem)
    if d:
        os.makedirs(d, exist_ok=True)
    with open(stem + ".diag", "w", encoding="utf-8") as f:
        f.write(diag.emit(verdict) + "\n")
    with open(stem + ".cbor", "wb") as f:
        f.write(cbor.encode(verdict))
    # the two files are one value: re-read the .diag and compare
    with open(stem + ".diag", encoding="utf-8") as f:
        if cbor.encode(diag.parse(f.read())) != cbor.encode(verdict):
            print("error: the verdict .diag does not round-trip to the .cbor", file=sys.stderr)
            return 2
    print("summary: %r" % summary, file=sys.stderr)
    bad = [r for r in results if r["outcome"] not in ("PASS", "not-applicable")]
    return 1 if bad else 0
