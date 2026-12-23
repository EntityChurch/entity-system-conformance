#!/usr/bin/env python3
"""parity — how far the check set is from parity with validate-peer, per category, from one run's outputs.

    tools/parity.py --suites output/<run>/suites --oracle output/<run>/oracle [--out docs/status/PARITY.md]
    tools/parity.py --list-items      the parity items, for a parity run's `-items` (set-aside items are not run)

The baseline is validate-peer (operator, 2026-12-06): one item for each core check it runs, agreeing with it on the
peers that pass it. Per oracle category:

  executed    distinct checks validate-peer ran at any peer in this run
  named       checks a check-set item names as a full join (a partial join does not count toward parity)
  partial     checks named only as a partial join
  agree       named checks where every comparable (item, peer) pair agrees, and at least one was compared
  disagree    named checks with a disagreement at one or more peers
  not compared named checks with no comparable pair (the oracle skipped, the suite skipped, or the builds differ)
  unnamed     executed - named - partial: the parity worklist, listed below the table

Items with `oracle_check: none` are counted separately: set aside until parity, never part of these figures.

SCOPE IS THE CORE PROTOCOL (operator, 2026-12-06, second ruling): a check counts if its subject is the core
specification. Out of scope, and reported as a count beside the table, never silently: a `type_system` check for a
type outside ENTITY-CORE-PROTOCOL §9.5's floor (§9.5: *"any type outside the floor is matched-if-present"*), and the
checks in EXTENSION_SUBJECT, whose subject is an extension's operation or surface.
Reuses item-differential's parser and join so the two cannot read the check set differently. Host python3, stdlib.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("itemdiff", ROOT / "tools/item-differential.py")
idf = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(idf)


EXTENSION_SUBJECT = {
    "connectivity/keepalive_ping_pong": "EXTENSION-NETWORK §5.1, §12.1",
    "security/marker_path_injection_contained": "EXTENSION-CONTINUATION §3.10.3",
    "negotiation/floor_websocket_listener": "EXTENSION-NETWORK §6.5.2b (a profile row, not a floor row)",
}
TYPE_CHECK_SUFFIXES = ("_fetch", "_match")


def out_of_core(oc: str, floor_checks: set) -> bool:
    cat, name = oc.split("/", 1)
    if oc in EXTENSION_SUBJECT:
        return True
    return cat == "type_system" and name.endswith(TYPE_CHECK_SUFFIXES) and name not in floor_checks


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--checkset", type=Path, default=ROOT / "checkset/entity-core-protocol/CHECK-SET-ENTITY-CORE-PROTOCOL.md")
    ap.add_argument("--suites", type=Path)
    ap.add_argument("--oracle", type=Path)
    ap.add_argument("--list-items", action="store_true",
                    help="print the parity items (those naming a validate-peer check), comma-separated, for a suite's -items")
    ap.add_argument("--suite", help="with --list-items: only the items suites/<SUITE>/IMPLEMENTS lists")
    ap.add_argument("--out", type=Path, default=ROOT / "docs/status/PARITY.md")
    ap.add_argument("--also-oracle", type=Path, action="append", default=[],
                    help="validate-peer reports from another run mode (e.g. -channel ecs): their checks join the "
                         "count of what validate-peer runs, so a check only that mode runs is on the to-do list")
    ap.add_argument("--mode", nargs=2, action="append", default=[], metavar=("SUITES", "ORACLE"),
                    help="a further run mode's suite verdicts and validate-peer reports (e.g. a -channel ecs run): "
                         "its checks are counted AND compared, peer by peer, as the main run's are")
    a = ap.parse_args()

    items = idf.read_items(a.checkset)
    if not items:
        print("parity: could not look — the check set parsed to zero items", file=sys.stderr)
        return 2
    if a.list_items:
        impl = None
        if a.suite:
            impl = set((ROOT / "suites" / a.suite / "IMPLEMENTS").read_text().split())
        print(",".join(i for i, it in items.items() if it["oracle"] and (impl is None or i in impl)))
        return 0
    if not a.suites or not a.oracle:
        ap.error("--suites and --oracle are required unless --list-items")
    def load(suites_dir, oracle_dir):
        o = {}
        for f in sorted(Path(oracle_dir).glob("*.json")):
            prov = f.with_name(f.stem + ".provenance.diag")
            o[f.stem] = (json.loads(f.read_text()), idf.cbordiag.parse(prov.read_text()) if prov.is_file() else {})
        su = {}
        for sd in sorted(p for p in Path(suites_dir).iterdir() if p.is_dir()):
            for f in sorted(sd.glob("*.diag")):
                su.setdefault(sd.name, {})[f.stem] = idf.cbordiag.parse(f.read_text())
        return o, su

    oracle, suites = load(a.suites, a.oracle)
    modes = []
    for sdir, odir in a.mode:
        mo, ms = load(sdir, odir)
        if not mo or len(ms) != 1:
            print(f"parity: could not look — mode {sdir}: {len(mo)} oracle report(s), {len(ms)} suite(s)", file=sys.stderr)
            return 2
        modes.append((mo, next(iter(ms.values()))))
    if not oracle or not suites:
        print(f"parity: could not look — {len(oracle)} oracle report(s), {len(suites)} suite(s)", file=sys.stderr)
        return 2
    if len(suites) != 1:
        print("parity: exactly one suite expected (the lockstep suite)", file=sys.stderr)
        return 2
    sname, runs = next(iter(suites.items()))

    spec = idf.SPEC_DIR.search(a.checkset.read_text())
    floor = idf.floor_types(ROOT / spec.group(1) / "ENTITY-CORE-PROTOCOL.md") if spec else []
    if len(floor) != 54:
        print(f"parity: could not look — read {len(floor)} §9.5 floor types, the text says 54", file=sys.stderr)
        return 2
    floor_checks = {idf.floor_check("type_", n, x) for n in floor for x in TYPE_CHECK_SUFFIXES}
    beyond_core: set = set()
    executed: dict[str, set] = {}
    out_of_profile: set = set()
    carved: set = set()
    also = [json.loads(f.read_text()) for d in a.also_oracle for f in sorted(d.glob("*.json"))]
    also += [r for mo, _ in modes for r, _ in mo.values()]
    for rep in [r for r, _ in oracle.values()] + also:
        for c in rep.get("checks", []):
            msg = str(c.get("message", ""))
            if "outside --profile core" in msg:    # a category marker, not a check
                out_of_profile.add(c["category"])
                continue
            if c.get("severity") == "SKIP" and "carve-out" in msg:    # an extension path the core profile skips
                carved.add(f"{c['category']}/{c['name']}")
                continue
            if out_of_core(f"{c['category']}/{c['name']}", floor_checks):
                beyond_core.add(f"{c['category']}/{c['name']}")
                continue
            executed.setdefault(c["category"], set()).add(f"{c['category']}/{c['name']}")
    sev_at: dict[str, set] = {}
    for rep in [r for r, _ in oracle.values()] + also:
        for c in rep.get("checks", []):
            sev_at.setdefault(f"{c['category']}/{c['name']}", set()).add(c.get("severity"))
    harness_gap = {k for k, v in sev_at.items() if v == {"SKIP"}}
    full, part = {}, {}
    for iid, it in items.items():
        for oc in it["oracle"]:
            (part if oc in it["partial"] and oc not in it["arms"] else full).setdefault(oc, set()).add(iid)
    aside = sorted(i for i, it in items.items() if not it["oracle"])

    # per named check: comparable outcomes across peers
    verdict: dict[str, dict[str, int]] = {}
    unresolved: dict[str, set] = {}    # arm joins the result could not resolve: partial, as before
    for peer, (rep, prov), v in [(pp, x, rn.get(pp)) for o_, rn in [(oracle, runs)] + modes for pp, x in o_.items()]:
        if v is None:
            continue
        checks = {f"{c['category']}/{c['name']}": idf.oracle_outcome(c) for c in rep.get("checks", [])}
        okey = idf.build_key(prov.get("peer")) if prov else None
        same = okey is not None and None not in okey and idf.build_key(v.get("posture")) == okey
        res = {r["item_id"]: r for r in v.get("results", [])}
        for oc, iids in full.items():
            for iid in iids:
                if iid in res and idf.joined_outcome(items[iid], oc, res[iid]) is None:
                    unresolved.setdefault(oc, set()).add(peer)
                    continue
                cls = idf.classify(idf.suite_outcome(res.get(iid), idf.joined_outcome(items[iid], oc, res.get(iid))),
                                   checks.get(oc), same).split(" (")[0]
                verdict.setdefault(oc, {}).setdefault(cls, 0)
                verdict[oc][cls] += 1

    for oc in unresolved:
        if oc not in verdict:          # no peer resolved the arm: the row is partial
            part.setdefault(oc, set()).update(full.pop(oc, set()))
    peers = sorted(set(oracle) & set(runs))
    rows, worklist = [], []
    tot = dict.fromkeys(["executed", "named", "partial", "agree", "disagree", "nc", "unnamed"], 0)
    for cat in sorted(executed, key=lambda c: (-len(executed[c]), c)):
        ex = executed[cat]
        named = {oc for oc in ex if oc in full}
        partial = {oc for oc in ex if oc in part and oc not in full}
        agree = {oc for oc in named if verdict.get(oc, {}).get("AGREE") and not verdict[oc].get("DISAGREE")}
        dis = {oc for oc in named if verdict.get(oc, {}).get("DISAGREE")}
        nc = named - agree - dis
        un = sorted(ex - named - partial)
        r = dict(executed=len(ex), named=len(named), partial=len(partial), agree=len(agree), disagree=len(dis), nc=len(nc), unnamed=len(un))
        for k in tot:
            tot[k] += r[k]
        rows.append(f"| `{cat}` | " + " | ".join(str(r[k]) for k in tot) + " |")
        if un:
            worklist.append(f"- **`{cat}`** ({len(un)}): " + ", ".join(f"`{x.split('/', 1)[1]}`" for x in un))

    v0 = next(iter(runs.values()))
    hdr = [
        "# PARITY — the check set against validate-peer, per category",
        "",
        "**Generated by `tools/parity.py`. Do not edit by hand; re-run it after each run.** Internal: carries results, so it is",
        "never handed to a suite author. The baseline is `validate-peer` (operator, 2026-12-06): see `AGENTS.md`, top of *The job*.",
        "",
        f"- run inputs: `{a.suites.relative_to(ROOT) if a.suites.is_absolute() else a.suites}`, `{a.oracle.relative_to(ROOT) if a.oracle.is_absolute() else a.oracle}`",
        f"- suite: `{sname}` {idf.find_key(v0, 'version')} · check set {idf.find_key(v0.get('check_set', {}), 'version')} · "
        f"spec {idf.find_key(v0.get('spec', {}), 'version')}",
        f"- peers compared ({len(peers)}): " + ", ".join(f"`{p}`" for p in peers),
        "- **reconciled with validate-peer's own summary** (per peer: its reported `total`; minus the one-SKIP markers for "
        "categories outside `--profile core`; minus the extension carve-out SKIPs; = the checks that ran a test): "
        + "; ".join(f"`{pp}` {rep['summary'].get('total')} − {sum(1 for c in rep['checks'] if 'outside --profile core' in str(c.get('message','')))}"
                    f" − {sum(1 for c in rep['checks'] if c.get('severity') == 'SKIP' and 'carve-out' in str(c.get('message','')) and 'outside --profile core' not in str(c.get('message','')))}"
                    f" = {sum(1 for c in rep['checks'] if 'outside --profile core' not in str(c.get('message','')) and not (c.get('severity') == 'SKIP' and 'carve-out' in str(c.get('message',''))))}"
                    for pp, (rep, _) in sorted(oracle.items())),
        "- also counted and compared, further run modes: " + (", ".join(f"`{x}` + `{y}`" for x, y in a.mode) or "none") + "\n"
        "- also counted, from other run modes: " + (", ".join(f"`{d}`" for d in a.also_oracle) or "none")
        + " — a check only such a mode runs is on the to-do list, never left out",
        "- of those, `type_system` is two checks per §9.5 floor type (`…_fetch`, `…_match`), 54 × 2, plus the listing checks; "
        "the rest of validate-peer's `type_system` is beyond the core protocol and counted below the table",
        "- validate-peer check set digest(s): " + ", ".join(sorted({"`" + str(r.get("check_set_digest"))[:16] + "…`" for r, _ in oracle.values()})),
        "",
        "Columns: **executed** distinct checks validate-peer ran · **named** checks an item names as a full join · **partial** named",
        "only as a partial join (not parity) · **agree** every comparable item×peer pair agrees · **disagree** a disagreement at",
        "one or more peers (our item is presumed wrong until shown otherwise) · **not compared** no comparable pair ·",
        "**unnamed** no item yet. Counts, never a percentage.",
        "",
        "| category | executed | named | partial | agree | disagree | not compared | unnamed |",
        "|---|---|---|---|---|---|---|---|",
    ]
    allx = set().union(*executed.values())
    done = set()
    for cat in executed:
        done |= {oc for oc in executed[cat] if oc in full and verdict.get(oc, {}).get("AGREE") and not verdict[oc].get("DISAGREE")}
    todo = allx - done
    hg = todo & harness_gap
    dis_ = {oc for oc in todo - hg if verdict.get(oc, {}).get("DISAGREE")}
    nameless = {oc for oc in todo - hg - dis_ if oc not in full and oc not in part}
    wide = {oc for oc in todo - hg - dis_ if oc in part and oc not in full}
    other = todo - hg - dis_ - nameless - wide
    head = [f"## Parity: **{len(done)} done of {len(allx)}** · **{len(todo)} to do**", "",
            "Done = an item that does what the check does, run on every peer, agreeing with it everywhere it was compared. "
            "Everything else is OURS to do. There is no excused bucket:", "",
            f"- **{len(nameless)}** no item yet — write it",
            f"- **{len(wide)}** an item exists but tests more or other than the check — cut it to the check",
            f"- **{len(hg)}** validate-peer cannot run it in our harness yet (it does in the owners') — build the harness: "
            + ", ".join(f"`{x}`" for x in sorted(hg)),
            f"- **{len(dis_)}** our item disagrees — our item is presumed wrong: " + ", ".join(f"`{x}`" for x in sorted(dis_)),
            f"- **{len(other)}** an item names it but no comparable result yet (not implemented, or not run) — implement and run",
            ""]
    out = hdr[:hdr.index("Columns: **executed** distinct checks validate-peer ran · **named** checks an item names as a full join · **partial** named")] + head + hdr[hdr.index("Columns: **executed** distinct checks validate-peer ran · **named** checks an item names as a full join · **partial** named"):] + rows + ["| **total** | " + " | ".join(f"**{tot[k]}**" for k in tot) + " |", "",
                        f"**Not counted:** {len(out_of_profile)} categories validate-peer reports only as *outside --profile core* (one SKIP marker each, no check).", "",
                        f"**Not counted:** {len(carved)} checks validate-peer skips as a §9.0 extension carve-out under the core profile.", "",
                        f"**Not counted — beyond the core protocol (operator, 2026-12-06):** {len(beyond_core)} checks: "
                        f"{sum(1 for x in beyond_core if x.startswith('type_system/'))} `type_system` checks for types outside §9.5's 54, and "
                        + ", ".join(f"`{x}` ({EXTENSION_SUBJECT[x]})" for x in sorted(beyond_core) if x in EXTENSION_SUBJECT) + ".", "",
                        f"**Set aside until parity:** {len(aside)} items with `oracle_check: none` — not counted above, not run as peer results.",
                        "", "## The parity worklist — executed checks no item names", ""] + worklist + [""]
    def _with_items(oc, src):
        return f"- `{oc}` ← " + ", ".join(f"`{i}`" for i in sorted(src.get(oc, ())))
    out += ["## Named, no comparable result — implement and run", ""] + [_with_items(x, full) for x in sorted(other)] + [""]
    out += ["## Partial only — an item covers part of the check", ""] + [_with_items(x, part) for x in sorted(wide)] + [""]
    a.out.write_text("\n".join(out) + "\n")
    print(f"parity: {len(items)} items, {len(peers)} peers, {tot['executed']} executed checks, {tot['named']} named, "
          f"{tot['agree']} agree, {tot['disagree']} disagree, {tot['unnamed']} unnamed; DONE {len(done)} of {len(allx)} -> {a.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
