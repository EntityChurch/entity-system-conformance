#!/usr/bin/env python3
"""item-differential — every instrument that ran on a peer, joined by CHECK-SET ITEM ID.

    tools/item-differential.py [--checkset checkset/entity-core-protocol/CHECK-SET-ENTITY-CORE-PROTOCOL.md]
                               [--suites output/suite-runs] [--oracle output/runs/pods/validate-peer]
                               [--out output/ITEM-DIFFERENTIAL.md]
    tools/item-differential.py --self-test

The check-set document is the only source of the join: each item's `oracle_check` cell names the `validate-peer`
checks it corresponds to (provenance, never authority). Suite verdicts are read as `.diag` (the suite contract);
the oracle's report is read as the JSON it emits, the one format here that is not ours (plan Q9).

  output/suite-runs/<suite>/<peer>.diag              a suite's verdict
  output/runs/pods/validate-peer/<peer>.json         the oracle's report  (+ <peer>.provenance.diag, from peer-run.py)

Classes, per (item, peer, pair of instruments) — none of them is resolved by re-running:
  AGREE           both accept the peer, or both refuse it
  DISAGREE        one accepts and the other refuses. The product: spec gap | peer bug | check bug. Untriaged until read
  NOT COMPARABLE  either side SKIP / inconclusive / not-applicable, the named check did not execute, or the two runs
                  were not of the same peer build under the same posture
  ORACLE BLIND    the item names no oracle check. A FAIL here is a behaviour nothing else scores

Also written: the per-section and per-category coverage tables (items written / run / agreeing — counts, never a
percentage), and every executed oracle check in a joined category that no item names: the next worklist.

This is an internal status artifact. Every DISAGREE is `untriaged` until someone reads both instruments' messages
against the item and the specification. Host python3, stdlib only. Exit: 0 written · 2 could not look.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import cbordiag  # noqa: E402  — tools' own codec, never a suite's

ROOT = Path(__file__).resolve().parent.parent
ORACLE = "validate-peer"
ITEM_HEAD = re.compile(r"^#### `(CORE-[A-Z0-9-]+)`")
SECTION_HEAD = re.compile(r"^### (3\.\d+) ")
CHECK = re.compile(r"`([a-z][a-z0-9_]*/[a-z0-9_.]+)`")


def strip_parens(s: str) -> str:
    """Drop every parenthesised annotation, nested or not: a check named inside one is commentary, not a join."""
    out, depth = [], 0
    for ch in s:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(0, depth - 1)
        elif depth == 0:
            out.append(ch)
    return "".join(out)


# `(arm l)`, `(arms a1, a2)`, `(the controls a, x)` say the same as `(part: …)`: the check drives some arms of a
# multi-arm item. Before 2026-12-06 they were read as full joins, so a FAIL on an arm the check never drives showed as
# DISAGREE (RUN-2026-12-06-a).
PARTIAL = re.compile(r"\s*\([^)]*\b(part|half|arms?|controls?)\b", re.IGNORECASE)


def parse_oracle_cell(cell: str) -> list[str]:
    return CHECK.findall(strip_parens(cell))


# An arm join: `` `x/y` (arm l) `` or `` `x/y` (arms a1, a2) ``. The check is compared with the outcome of the named
# arms, read from the result's `arms` member (DESIGN-THE-SUITE-CONTRACT §2). A result that carries no such arm leaves
# the row PARTIAL, as before.
ARM_NOTE = re.compile(r"`([a-z][a-z0-9_]*/[a-z0-9_.]+)`\s*\(arms?\s+([A-Za-z0-9_-]+(?:\s*,\s*[A-Za-z0-9_-]+)*)\)")
# A parametric join over the §9.5 floor: `` `type_system/type_{floor}_fetch` ``. One check per floor type, the type's
# name with `/` and `-` written `_`; each joins the item's arm named by the type.
FLOOR_TEMPLATE = re.compile(r"`([a-z][a-z0-9_]*/[a-z0-9_]*)\{floor\}([a-z0-9_]*)`")
SPEC_DIR = re.compile(r"`(spec-data/[^`]+/)`")


def floor_types(spec_md: Path) -> list[str]:
    """The §9.5 Core Type Floor Manifest's names, from the pinned core text: the names in the code blocks between
    `### 9.5 ` and `### 9.5a`."""
    txt = spec_md.read_text()
    a = txt.index("\n### 9.5 ")
    b = txt.index("\n### 9.5a", a)
    # A block under a conditional heading (`**Type handler (3), when `system/type` is registered**`, since 0.8.4.14) is
    # the conditional class, not the floor: it is skipped, and the count is still checked by the caller.
    names, inblock, heading = [], False, ""
    for line in txt[a:b].splitlines():
        if line.startswith("**"):
            heading = line
        if line.startswith("```"):
            inblock = not inblock
            continue
        if inblock and ", when " not in heading:
            names += line.split()
    return names


def floor_check(prefix: str, name: str, suffix: str) -> str:
    return prefix + name.replace("/", "_").replace("-", "_") + suffix


# Every parenthesis that follows a check name in an `oracle_check` cell is one of these, or the cell is refused: an
# annotation the parser does not read used to be dropped, which turned `` `x/y` (ms) `` — meant as an arm join — into a
# join of the WHOLE item (2026-12-07 audit, X4.1). Closed vocabulary:
#   arm      `(arm l)` / `(arms a1, a2)`                       the check is compared with those arms
#   partial  `(part…)`, `(… half)`, `(… arm …)`, `(… control …)`  the check covers part of the item: read by hand
#   conjunct `(… conjunct …)`                                    the item drives one conjunct of a wider check: whole join
ANNOTATION_KINDS = ("arm", "partial", "conjunct")


def annotations(cell: str) -> list[tuple[str, str, str]]:
    """(check, kind, text) for every parenthesised annotation directly after a check name. Raises on one it cannot read."""
    out = []
    for m in re.finditer(r"`([a-z][a-z0-9_]*/[a-z0-9_.{}]+)`\s*(?=\()", cell):
        i, depth = m.end(), 0
        for j in range(i, len(cell)):
            depth += {"(": 1, ")": -1}.get(cell[j], 0)
            if depth == 0:
                break
        ann = cell[i:j + 1]
        if re.fullmatch(r"\(arms?\s+[A-Za-z0-9_-]+(?:\s*,\s*[A-Za-z0-9_-]+)*\)", ann):
            kind = "arm"
        elif PARTIAL.match(ann):
            kind = "partial"
        elif re.search(r"\bconjunct\b", ann):
            kind = "conjunct"
        else:
            raise ValueError(f"`{m.group(1)}` {ann}: an annotation the join cannot read — write it as one of "
                             "(arm x) · (arms x, y) · (part: …) · (… conjunct …), or move it out of the cell")
        out.append((m.group(1), kind, ann))
    return out


def arm_joins(cell: str, floor: list[str]) -> dict[str, list[str]]:
    out = {m.group(1): [x.strip() for x in m.group(2).split(",")] for m in ARM_NOTE.finditer(cell)}
    for m in FLOOR_TEMPLATE.finditer(cell):
        for n in floor:
            out[floor_check(m.group(1), n, m.group(2))] = [n]
    return out


def _control_ok(c) -> bool:
    if isinstance(c, str):              # an `arm_controls` value: the outcome alone
        return c in ("differed", "baseline-held", "not-constructible")
    c = c if isinstance(c, dict) else {}
    if c.get("ran"):
        return c.get("outcome") in ("differed", "baseline-held")
    return c.get("outcome") == "not-constructible"


def discriminates(result: dict, arms: list[str] | None = None) -> bool:
    """Suite contract rule 4, applied at the join so that no suite can slip past it: a PASS stands only if the negative
    control came out differently (`differed`, or `baseline-held`), or the item declares none (`not-constructible`).
    The suite applies it to the item's outcome; an arm's PASS needs it just as much (2026-12-07 audit, X4.2). For an
    arm join, the arm's own control (`arm_controls`, contract rule 7) is read where the result reports one, so arms
    with different controls are judged each by its own (X4.3); otherwise the item's."""
    per = result.get("arm_controls") if isinstance(result.get("arm_controls"), dict) else {}
    if arms and all(a in per for a in arms):
        return all(_control_ok(per[a]) for a in arms)
    return _control_ok(result.get("control"))


def joined_outcome(it: dict, oc: str, result: dict | None) -> str | None:
    """The outcome a check is compared with: the item's, or, for an arm join, the worst of the named arms'. None
    when the check is joined only partially (or by arm, and the result carries no such arm). A PASS whose control did
    not discriminate is `inconclusive` (rule 4)."""
    out = _joined(it, oc, result)
    return "inconclusive" if out == "PASS" and not discriminates(result, it.get("arms", {}).get(oc)) else out


def _joined(it: dict, oc: str, result: dict | None) -> str | None:
    if result is None:
        return None
    arms = it.get("arms", {}).get(oc)
    if arms:
        got = dict(result.get("arms") or {})
        # a sub-arm is reported under its letter (suite contract §2, rule 5); its full name and outcome stay in
        # `observed`, so an arm join may name it by the item's labels joined with `_`: `` `x/y` (arm d_ii) `` reads
        # the observed arm `d_ii` or `d_ii_<what>`, the worst of them where a suite reports more than one
        obs = result.get("observed") if isinstance(result.get("observed"), dict) else {}
        rank = {"FAIL": 4, "inconclusive": 3, "SKIP": 2, "PASS": 1}
        for a in arms:
            hits = [v["outcome"] for k, v in obs.items() if (k == a or k.startswith(a + "_")) and isinstance(v, dict)
                    and isinstance(v.get("outcome"), str)]
            if a not in got and hits:
                got[a] = max(hits, key=lambda o: rank.get(o, 0))
        if all(a in got for a in arms):
            outs = [got[a] for a in arms]
            return max(outs, key=lambda o: {"FAIL": 4, "inconclusive": 3, "SKIP": 2, "PASS": 1}.get(o, 0))
        return None
    if oc in it["partial"]:
        return None
    return result.get("outcome")


def partial_joins(cell: str) -> set[str]:
    """Checks the cell marks as covering only PART of the item — `` `x/y` (part) ``, `` `x/y` (its repetition half) ``.
    An item's outcome compared with a check that covers one of its arms is not a comparison: the item can FAIL on an
    arm the check never drives. Those rows are PARTIAL, read by hand, never AGREE or DISAGREE."""
    out = set()
    for m in CHECK.finditer(cell):
        if PARTIAL.match(cell, m.end()):
            out.add(m.group(1))
    return out


def read_items(doc: Path) -> dict[str, dict]:
    items, cur, sec = {}, None, None
    text = doc.read_text()
    m = SPEC_DIR.search(text)
    spec = (ROOT / m.group(1) / "ENTITY-CORE-PROTOCOL.md") if m else None
    floor = floor_types(spec) if spec and spec.is_file() else []
    for line in text.splitlines():
        if line.startswith("## 4."):            # findings and coverage follow the items
            break
        m = SECTION_HEAD.match(line)
        if m:
            sec = m.group(1)
        m = ITEM_HEAD.match(line)
        if m:
            cur = m.group(1)
            # a continuation block (`CORE-X-1` (d)) adds to its item's joins; it never replaces the first block's
            items.setdefault(cur, {"section": sec, "oracle": [], "partial": set(), "arms": {}})
            continue
        if cur and line.startswith("| oracle_check |"):
            cell = line.split("|", 2)[2]
            try:
                annotations(cell)
            except ValueError as e:
                raise ValueError(f"{cur}: {e}") from None
            arms = arm_joins(cell, floor)
            it = items[cur]
            new = parse_oracle_cell(cell) + [oc for oc in arms if oc not in parse_oracle_cell(cell)]
            it["oracle"] += [oc for oc in new if oc not in it["oracle"]]
            it["partial"] |= partial_joins(cell) & set(new)
            it["arms"].update(arms)
    return items


def oracle_outcome(c: dict | None) -> str | None:
    """The oracle's outcome for one check. A WARN whose message says INCONCLUSIVE is the oracle reporting that it could
    not drive the check, not a pass with a warning: it is `WARN-INCONCLUSIVE`, which accepts nothing and is compared
    with nothing (counting it as an accept made "our PASS, its inconclusive" an agreement)."""
    if not c:
        return None
    sev = c.get("severity")
    if sev == "WARN" and str(c.get("message", "")).lstrip().upper().startswith("INCONCLUSIVE"):
        return "WARN-INCONCLUSIVE"
    return sev


def suite_outcome(result: dict | None, joined: str | None) -> str | None:
    """Our outcome for a join. A result the suite computed without contacting the peer (`peer_attributable` false) is
    no statement about the peer: `SUITE-COMPUTED`, compared with nothing."""
    if joined is not None and isinstance(result, dict) and result.get("peer_attributable") is False:
        return "SUITE-COMPUTED"
    return joined


def accepts(outcome: str | None) -> bool | None:
    if outcome in ("PASS", "WARN"):
        return True
    if outcome == "FAIL":
        return False
    return None


def classify(a: str | None, b: str | None, comparable: bool) -> str:
    if a is None or b is None:
        return "NOT COMPARABLE (absent)"
    if not comparable:
        return "NOT COMPARABLE (peer build or posture)"
    x, y = accepts(a), accepts(b)
    if x is None or y is None:
        return f"NOT COMPARABLE ({a}/{b})"
    return "AGREE" if x == y else "DISAGREE"


def find_key(obj, key):
    """First value of `key` anywhere in a nested record: verdict headers are the suite's own shape."""
    if isinstance(obj, dict):
        if key in obj:
            return obj[key]
        for v in obj.values():
            r = find_key(v, key)
            if r is not None:
                return r
    elif isinstance(obj, list):
        for v in obj:
            r = find_key(v, key)
            if r is not None:
                return r
    return None


def build_key(up) -> tuple:
    """Same peer build under the same posture, read from the peer's start record (`UP.diag`): image id, commit, and
    the posture file's digest. A suite's verdict carries that record as `posture`; peer-run's oracle provenance carries
    it as `peer`. Read at that exact place, never searched for: the oracle's provenance ALSO carries the oracle's own
    image id, and a search finds that first (it did, and every row read NOT COMPARABLE)."""
    if not isinstance(up, dict):
        return (None, None, None)
    post = up.get("posture")
    return (up.get("image_id"), up.get("commit"), post.get("sha256") if isinstance(post, dict) else None)


def self_test() -> int:
    ok = True
    cases = {
        "| `connectivity/a_b` |": ["connectivity/a_b"],
        " `none` (`connectivity/keepalive_ping_pong` exercises the extension operation) |": [],
        " `connectivity/x`, `session_layer/y_z` |": ["connectivity/x", "session_layer/y_z"],
        " `connectivity/h` (part) |": ["connectivity/h"],
        " none (searched (nested `a/b`) and more) |": [],
    }
    for cell, want in {" `a/b`, `c/d` (its repetition half) |": {"c/d"}, " `a/b` (part) |": {"a/b"},
                       " `a/b` (the row's name covers presence) |": set(), " `a/b`, `c/d` |": set(),
                       " `a/b` (arm l) |": {"a/b"}, " `a/b` (arms a1, a2), `c/d` |": {"a/b"},
                       " `a/b` (the controls a, x) |": {"a/b"}}.items():
        if partial_joins(cell) != want:
            print(f"  FAIL partial {cell!r}: {partial_joins(cell)} != {want}")
            ok = False
    for cell, want in cases.items():
        got = parse_oracle_cell(cell)
        if got != want:
            print(f"  FAIL parse {cell!r}: {got} != {want}")
            ok = False
    for args, want in [(("PASS", "PASS", True), "AGREE"), (("FAIL", "FAIL", True), "AGREE"),
                       (("PASS", "FAIL", True), "DISAGREE"), (("PASS", "FAIL", False), "NOT COMPARABLE (peer build or posture)"),
                       (("SKIP", "PASS", True), "NOT COMPARABLE (SKIP/PASS)"), (("inconclusive", "FAIL", True), "NOT COMPARABLE (inconclusive/FAIL)"),
                       ((None, "PASS", True), "NOT COMPARABLE (absent)"), (("WARN", "PASS", True), "AGREE")]:
        if classify(*args) != want:
            print(f"  FAIL classify {args}: {classify(*args)} != {want}")
            ok = False
    for c, res, want in [({"severity": "WARN", "message": "INCONCLUSIVE: the target never dialed"}, ("PASS",),
                          "NOT COMPARABLE (PASS/WARN-INCONCLUSIVE)"),
                         ({"severity": "WARN", "message": "accepts with a warning"}, ("PASS",), "AGREE"),
                         ({"severity": "PASS"}, ("SKC",), "NOT COMPARABLE (SUITE-COMPUTED/PASS)")]:
        mine = suite_outcome({"peer_attributable": False}, "PASS") if res == ("SKC",) else res[0]
        if classify(mine, oracle_outcome(c), True) != want:
            print(f"  FAIL oracle/suite outcome {c} {res}: {classify(mine, oracle_outcome(c), True)} != {want}")
            ok = False
    aj = arm_joins(" `a/b` (arm l), `c/d` (arms x, y), `t/type_{floor}_fetch` |", ["system/peer-id", "entity"])
    if aj != {"a/b": ["l"], "c/d": ["x", "y"], "t/type_system_peer_id_fetch": ["system/peer-id"], "t/type_entity_fetch": ["entity"]}:
        print(f"  FAIL arm_joins {aj}")
        ok = False
    it = {"partial": {"a/b"}, "arms": {"a/b": ["l"]}}
    d = {"ran": True, "outcome": "differed"}
    for res, want in [({"outcome": "FAIL", "arms": {"l": "PASS", "m": "FAIL"}, "control": d}, "PASS"),
                      ({"outcome": "FAIL", "control": d}, None), ({"outcome": "PASS", "arms": {"l": "SKIP"}, "control": d}, "SKIP")]:
        if joined_outcome(it, "a/b", res) != want:
            print(f"  FAIL joined_outcome {res}: {joined_outcome(it, 'a/b', res)} != {want}")
            ok = False
    for cell, want in [(" `a/b` (arm l), `c/d` (part: x) |", [("a/b", "arm"), ("c/d", "partial")]),
                       (" `a/b` (its *\"x\"* conjunct only) |", [("a/b", "conjunct")]), (" `a/b`, `c/d` |", [])]:
        if [(c, k) for c, k, _ in annotations(cell)] != want:
            print(f"  FAIL annotations {cell!r}: {annotations(cell)}")
            ok = False
    for cell in (" `a/b` (ms) |", " `a/b` (p1, k3) |", " `a/b` (its description says more; see CSF-1) |"):
        try:
            annotations(cell)
            print(f"  FAIL annotations {cell!r}: an unreadable annotation was accepted (it would join the whole item)")
            ok = False
        except ValueError:
            pass
    diff, same, nc = ({"ran": True, "outcome": "differed"}, {"ran": True, "outcome": "same"},
                      {"ran": False, "outcome": "not-constructible"})
    for res, want in [({"outcome": "FAIL", "arms": {"l": "PASS"}, "control": same}, "inconclusive"),
                      ({"outcome": "FAIL", "arms": {"l": "PASS"}, "control": diff}, "PASS"),
                      ({"outcome": "FAIL", "arms": {"l": "FAIL"}, "control": same}, "FAIL"),
                      ({"outcome": "PASS", "arms": {"l": "PASS"}, "control": nc}, "PASS"),
                      ({"outcome": "PASS", "arms": {"l": "PASS"}, "control": {"ran": False, "outcome": "not-run"}}, "inconclusive"),
                      ({"outcome": "FAIL", "arms": {"l": "PASS"}, "control": same, "arm_controls": {"l": "differed"}}, "PASS"),
                      ({"outcome": "PASS", "arms": {"l": "PASS"}, "control": diff, "arm_controls": {"l": "same"}}, "inconclusive")]:
        if joined_outcome(it, "a/b", res) != want:
            print(f"  FAIL rule 4 at the join {res}: {joined_outcome(it, 'a/b', res)} != {want}")
            ok = False
    up = {"image_id": "i1", "commit": "c1", "posture": {"sha256": "p1"}}
    prov = {"instrument_identity": {"image_id": "ORACLE"}, "peer": up}   # the shape that fooled a search
    if build_key(prov.get("peer")) != ("i1", "c1", "p1") or build_key({**up, "posture": {"sha256": "p2"}}) == build_key(up):
        print("  FAIL build_key")
        ok = False
    print(f"item-differential self-test: {'OK' if ok else 'FAILED'} — cell parse (annotations are never joins), "
          f"annotations (a closed vocabulary; an unreadable one refuses), rule 4 at the join (an arm's PASS needs a "
          f"discriminating control), classify (incl. a disagreement across builds held NOT COMPARABLE; an oracle INCONCLUSIVE WARN and a "
          f"suite-computed result compared with nothing), build identity")
    return 0 if ok else 1


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--checkset", type=Path, default=ROOT / "checkset/entity-core-protocol/CHECK-SET-ENTITY-CORE-PROTOCOL.md")
    ap.add_argument("--suites", type=Path, default=ROOT / "output/suite-runs")
    ap.add_argument("--oracle", type=Path, default=ROOT / "output/runs/pods" / ORACLE)
    ap.add_argument("--out", type=Path, default=ROOT / "output/ITEM-DIFFERENTIAL.md")
    ap.add_argument("--self-test", action="store_true")
    a = ap.parse_args()
    if a.self_test:
        return self_test()
    if not a.checkset.is_file():
        print(f"item-differential: could not look — no check-set document at {a.checkset}", file=sys.stderr)
        return 2
    try:
        items = read_items(a.checkset)
    except ValueError as e:
        print(f"item-differential: could not look — {e}", file=sys.stderr)
        return 2
    if not items:
        print("item-differential: could not look — the check-set document parsed to ZERO items", file=sys.stderr)
        return 2

    suites = {}
    for sd in sorted(p for p in a.suites.iterdir() if p.is_dir()) if a.suites.is_dir() else []:
        for f in sorted(sd.glob("*.diag")):
            suites.setdefault(sd.name, {})[f.stem] = cbordiag.parse(f.read_text())
    oracle = {}
    for f in sorted(a.oracle.glob("*.json")) if a.oracle.is_dir() else []:
        prov = f.with_name(f.stem + ".provenance.diag")
        oracle[f.stem] = (json.loads(f.read_text()), cbordiag.parse(prov.read_text()) if prov.is_file() else {})

    peers = sorted({p for s in suites.values() for p in s} | set(oracle))
    lines = ["# ITEM DIFFERENTIAL — every instrument, by check-set item id", "",
             f"Generated by `tools/item-differential.py` from `{a.checkset.relative_to(ROOT)}` "
             f"({len(items)} items). Internal run artifact; every DISAGREE is untriaged until read.", ""]
    body = []
    tot: dict[str, dict[str, int]] = {}
    per_section: dict[str, dict[str, set]] = {}
    per_cat: dict[str, dict[str, set]] = {}

    def bump(pair, cls):
        k = cls.split(" (")[0]
        tot.setdefault(pair, {}).setdefault(k, 0)
        tot[pair][k] += 1

    for peer in peers:
        rep, prov = oracle.get(peer, (None, {}))
        checks = {f"{c['category']}/{c['name']}": c for c in (rep or {}).get("checks", [])}
        okey = build_key(prov.get("peer")) if prov else None
        here = {s: v[peer] for s, v in suites.items() if peer in v}
        body += [f"## {peer}", ""]
        for s, v in here.items():
            body.append(f"- `{s}`: summary `{v.get('summary')}` · build `{build_key(v.get('posture'))}`")
        body.append(f"- `{ORACLE}`: " + (f"summary `{rep.get('summary')}` · build `{okey}`" if rep else "**no report**"))
        names = list(here)
        head = "| item | " + " | ".join(names) + " | oracle check | oracle | " + " | ".join(f"{s} vs oracle" for s in names) + \
               "".join(f" | {x} vs {y}" for i, x in enumerate(names) for y in names[i + 1:]) + " |"
        body += ["", head, "|" + "---|" * (head.count("|") - 1)]
        results = {s: {r["item_id"]: r for r in v.get("results", [])} for s, v in here.items()}
        for iid, it in items.items():
            outs = {s: results[s].get(iid, {}).get("outcome") for s in names}
            if not any(outs.values()):
                continue
            sec = per_section.setdefault(it["section"], {"run": set(), "agree": set(), "disagree": set()})
            sec["run"].add(iid)
            for oc in it["oracle"] or ["—"]:
                c = checks.get(oc)
                theirs = oracle_outcome(c)
                row = [f"`{iid}`"] + [outs[s] or "—" for s in names] + [f"`{oc}`", theirs or ("—" if oc == "—" else "absent")]
                for s in names:
                    if not outs[s]:
                        cls = "—"
                    elif oc == "—":
                        cls = "ORACLE BLIND" + (" (FAIL)" if outs[s] == "FAIL" else "")
                    elif joined_outcome(it, oc, results[s].get(iid)) is None:
                        cls = f"PARTIAL ({outs[s]}/{theirs or 'absent'}) — the check covers one arm; read both"
                    else:
                        cls = classify(suite_outcome(results[s].get(iid), joined_outcome(it, oc, results[s].get(iid))), theirs, okey is not None and None not in okey and build_key(here[s].get("posture")) == okey)
                        cat = per_cat.setdefault(oc.split("/")[0], {"joined": set(), "agree": set(), "disagree": set()})
                        cat["joined"].add(oc)
                        if cls == "AGREE":
                            cat["agree"].add(oc); sec["agree"].add(iid)
                        elif cls == "DISAGREE":
                            cat["disagree"].add(oc); sec["disagree"].add(iid)
                    if outs[s]:
                        bump(f"{s} vs {ORACLE}", cls)
                    row.append(f"**{cls}** — untriaged" if cls == "DISAGREE" else cls)
                for i, x in enumerate(names):
                    for y in names[i + 1:]:
                        cls = classify(outs[x], outs[y], build_key(here[x].get("posture")) == build_key(here[y].get("posture")))
                        if oc == (it["oracle"] or ["—"])[0] and outs[x] and outs[y]:
                            bump(f"{x} vs {y}", cls)
                        row.append(cls)
                body.append("| " + " | ".join(row) + " |")
        joined = {oc for it in items.values() for oc in it["oracle"]}
        cats = {oc.split("/")[0] for oc in joined}
        unjoined = sorted(k for k in checks if k.split("/")[0] in cats and k not in joined)
        if rep:
            body += ["", f"**Executed oracle checks in {', '.join(sorted(cats))} that no item names ({len(unjoined)})** — the next worklist: "
                     + (", ".join(f"`{k}` {checks[k]['severity']}" for k in unjoined) or "none")]
        for s in names:
            for iid, r in results[s].items():
                if r.get("outcome") == "PASS":
                    continue
                body += ["", f"<details><summary><code>{s}</code> <code>{iid}</code> {r.get('outcome')}: "
                         f"{str(r.get('message', ''))[:160]}</summary>", "",
                         f"- observed: `{str(r.get('observed'))[:400]}`", f"- control: `{str(r.get('control'))[:300]}`"]
                for oc in items.get(iid, {}).get("oracle", []):
                    if oc in checks:
                        body.append(f"- oracle `{oc}` {checks[oc]['severity']}: {checks[oc].get('message', '')[:300]}")
                body += ["", "</details>"]
        body.append("")

    lines += ["## Totals, by instrument pair", ""]
    for pair, t in sorted(tot.items()):
        lines.append(f"- **{pair}:** " + " · ".join(f"{k} {v}" for k, v in sorted(t.items())))
    written = {}
    for it in items.values():
        written[it["section"]] = written.get(it["section"], 0) + 1
    impl = {s: set().union(*({r["item_id"] for r in v.get("results", [])} for v in runs.values())) for s, runs in suites.items()}
    lines += ["", "## Coverage by check-set section — counts, never a percentage", "",
              "| section | items written | " + " | ".join(f"{s}: items run" for s in impl) + " | items with an AGREE | items with a DISAGREE |",
              "|---|---|" + "---|" * (len(impl) + 2)]
    for sec in sorted(written):
        ps = per_section.get(sec, {"agree": set(), "disagree": set()})
        lines.append(f"| §{sec} | {written[sec]} | " + " | ".join(str(sum(1 for i in impl[s] if items.get(i, {}).get('section') == sec)) for s in impl)
                     + f" | {len(ps['agree'])} | {len(ps['disagree'])} |")
    lines += ["", "## Coverage by oracle category", "", "| category | oracle checks joined to a run item | agreeing | disagreeing |", "|---|---|---|---|"]
    for cat in sorted(per_cat):
        c = per_cat[cat]
        lines.append(f"| `{cat}` | {len(c['joined'])} | {len(c['agree'])} | {len(c['disagree'])} |")
    lines.append("")
    a.out.write_text("\n".join(lines + body) + "\n")
    print(f"item-differential: {len(items)} items, {len(suites)} suite(s), {len(oracle)} oracle report(s), {len(peers)} peer(s) -> {a.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
