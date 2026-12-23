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
    for line in doc.read_text().splitlines():
        if line.startswith("## 4."):            # findings and coverage follow the items
            break
        m = SECTION_HEAD.match(line)
        if m:
            sec = m.group(1)
        m = ITEM_HEAD.match(line)
        if m:
            cur = m.group(1)
            items[cur] = {"section": sec, "oracle": [], "partial": set()}
            continue
        if cur and line.startswith("| oracle_check |"):
            cell = line.split("|", 2)[2]
            items[cur]["oracle"] = parse_oracle_cell(cell)
            items[cur]["partial"] = partial_joins(cell) & set(items[cur]["oracle"])
    return items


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
    up = {"image_id": "i1", "commit": "c1", "posture": {"sha256": "p1"}}
    prov = {"instrument_identity": {"image_id": "ORACLE"}, "peer": up}   # the shape that fooled a search
    if build_key(prov.get("peer")) != ("i1", "c1", "p1") or build_key({**up, "posture": {"sha256": "p2"}}) == build_key(up):
        print("  FAIL build_key")
        ok = False
    print(f"item-differential self-test: {'OK' if ok else 'FAILED'} — cell parse (annotations are never joins), "
          f"classify (incl. a disagreement across builds held NOT COMPARABLE), build identity")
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
    items = read_items(a.checkset)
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
                theirs = c["severity"] if c else None
                row = [f"`{iid}`"] + [outs[s] or "—" for s in names] + [f"`{oc}`", theirs or ("—" if oc == "—" else "absent")]
                for s in names:
                    if not outs[s]:
                        cls = "—"
                    elif oc == "—":
                        cls = "ORACLE BLIND" + (" (FAIL)" if outs[s] == "FAIL" else "")
                    elif oc in it["partial"]:
                        cls = f"PARTIAL ({outs[s]}/{theirs or 'absent'}) — the check covers one arm; read both"
                    else:
                        cls = classify(outs[s], theirs, okey is not None and None not in okey and build_key(here[s].get("posture")) == okey)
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
