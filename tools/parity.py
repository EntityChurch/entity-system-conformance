#!/usr/bin/env python3
"""parity — how far the check set is from parity with validate-peer, per category, from one run's outputs.

    tools/parity.py --run output/parity/<name> [--out docs/status/PARITY.md]     a run made by tools/parity-run.py
    tools/parity.py --suites <dir> --oracle <dir> [--mode <suites> <oracle>]...  any other run's outputs
    tools/parity.py --list-items [--suite <name>]     the parity items, for a parity run's `-items`
    tools/parity.py --self-test

REFUSED (exit 2), so a number is never made from a run that cannot stand behind it (2026-12-07 audit, X1 and §5):
  - validate-peer reported a FAIL at any peer in any mode: the harness differs from the owners' sign-off;
  - a verdict read a check set other than the one scored here (its `check_set.sha256`), or two verdicts read two;
  - a peer with an oracle report and no suite verdict, or the reverse;
  - without --run: a check-set document that is not committed as it stands (the verdict digest must be recoverable).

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

NOT A PEER TEST (operator, 2026-12-07): the checks in SELF_TEST, where validate-peer exercises its own code and the peer's
answer plays no part. Reported as a count beside the table. Guarded: if one ever reports differently at two peers, it
is printed as a warning, because then it is not a self-test.

HELD FOR A RULING: the checks in HELD, each with why only a ruling can move it — our item cannot score the peer until
the text decides, or (kind `draft`) because validate-peer measures a proposal the pinned text has not folded, or (kind
`oracle-inconclusive`) because validate-peer itself scores it at no peer, the text defining no surface to measure through. FOR ADJUDICATION: the checks in ADJUDICATE, where our item and validate-peer disagree on a peer and the
text decides between them, so the disagreement goes to the architecture seat as one between two instruments. Both stay in
the count. Each entry is CHECKED against the run: a held check must be one we could not score at a peer validate-peer
measured, and an adjudicated one must disagree. An entry the run does not bear out is to do, listed with its reason, and
one that agrees is done whatever the lists say (2026-12-07 audit, X4.5: a list that absorbs anything hides our work).
Reuses item-differential's parser and join so the two cannot read the check set differently. Host python3, stdlib.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("itemdiff", ROOT / "tools/item-differential.py")
idf = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(idf)
CHECKSET = ROOT / "checkset/entity-core-protocol/CHECK-SET-ENTITY-CORE-PROTOCOL.md"


EXTENSION_SUBJECT = {
    "connectivity/keepalive_ping_pong": "EXTENSION-NETWORK §5.1, §12.1",
    "security/marker_path_injection_contained": "EXTENSION-CONTINUATION §3.10.3",
    "negotiation/floor_websocket_listener": "EXTENSION-NETWORK §6.5.2b (a profile row, not a floor row)",
    "capability/caveat_mint_role_define_under_a_denying_chain_refuses_before_its_first_write":
        "EXTENSION-ROLE §8.2 (`system/role:define`; core `-N` Am. 2 row CAVEAT-MINT-9)",
    "capability/role_chain_deny_1_re_derive_under_a_denying_chain_is_refused_whole":
        "EXTENSION-ROLE §3 R3 (`system/role:re-derive`), row ROLE-CHAIN-DENY-1",
}
TYPE_CHECK_SUFFIXES = ("_fetch", "_match")

# validate-peer's own code, not the peer: the same verdict at every peer in every run of 2026-12-07 (a … j), eleven with a
# byte-identical message at every peer, two whose values change between runs at the SAME peer and never equal the peer's.
SELF_TEST = {f"{c}/{n}" for c, ns in {
    "crypto_agility": ("key_type_ed448_1", "hash_format_sha_384_1", "varint_multibyte_1", "varint_reserved_ff_1"),
    "format_agility": ("agility_canonical_1", "agility_decode_1", "agility_entity_1", "agility_pattern_1", "cap_freeze_1",
                       "format_code_interpretation_1", "legacy_mint_1"),
    "peer_canonicalization": ("composition_1_interleaved_chain", "peer_canon_2_sha256_form_is_not_a_peer_id"),
}.items() for n in ns}


HELD = {
    # (kind, reason). kind `unmeasurable`: the item cannot score the peer until the text decides. kind `cannot-fail`:
    # the item scores the peer, but the text gives it nothing to FAIL a peer that breaks what the check asserts, so an
    # agreement measures nothing and is never done. kind `disagree`: the item scores the core text and validate-peer
    # reads it otherwise, on a question only a ruling answers (not one the text decides: that is ADJUDICATE). kind
    # `draft`: validate-peer measures an unfolded proposal, which is no obligation of the pinned text; held while no item
    # names it (an item joined to a draft would score a rule the text does not make), and cleared when the draft folds.
    # kind `oracle-inconclusive`: validate-peer gives no PASS/WARN/FAIL at any peer in the run, because the text defines
    # no surface through which the obligation can be observed; held while that stays so and no item names it. A run in
    # which validate-peer scores it at any peer makes it ours. kind `not-constructible`: the obligation's state cannot be
    # built at any peer of the run under its declared posture, by either instrument: validate-peer gives no PASS/WARN/
    # FAIL anywhere and our item, which names it, gives neither PASS nor FAIL anywhere. A run in which either scores it
    # at any peer makes it ours.
    # Every 12-07 entry was ruled by arch `-08-q` and the checks rewritten to the rulings (go e34e032c); run n
    # (0.8.4.14) bears out none of them, so they are gone. History: this file at 06a75ed.
    # Cleared at the 0.8.5 re-pin (check set 0.12): core `-M` folded at 0.8.4.19 and `-C` rows 57-70 at 0.8.4.20, so
    # the seven `-M` draft holds, `-C` row 60, row 69 (x2) and CSF-100's two (row 59) are items now. History: this
    # file at 1ec0519.
    "security/renew_of_an_empty_assembly_is_an_empty_grant": ("not-constructible",
        "core §4.4 (0.8.4.19, `-M` RENEW-EMPTY-1): a peer whose floor and policy give the other end nothing. Under the "
        "sign-off posture every peer serves, and a serving peer's floor is not empty, so neither instrument reaches the "
        "state (validate-peer SKIP not-applicable, CORE-RENEW-EMPTY-1 not-applicable at both ends, run z). For arch: "
        "name a posture a core peer runs that serves nothing, or rule the row not wire-testable at a serving peer"),
    # core -F (folded): validate-peer INCONCLUSIVE at every peer, "the target exposes no naming of an identity's roots
    # that this harness can call" (run u). For arch: define a naming surface, or rule the obligation not wire-testable.
    "security/withdrawal_naming_counts_an_entry_its_readers_refuse": ("oracle-inconclusive",
        "core `-F` Am. 2 §11.4 F-10: validate-peer INCONCLUSIVE at every peer — the core defines no surface that names an "
        "identity's roots. Needs a naming surface, or a ruling that the obligation is not wire-testable"),
    "security/withdrawal_reaches_what_a_dropped_record_leaves": ("oracle-inconclusive",
        "core `-F` Am. 1 §10.3 F-8: as F-10, and a listing of `system/capability/issued/` cannot name a root whose "
        "record is gone"),
}

ADJUDICATE = {
    # the text decides, and validate-peer and our item read it differently at a peer. None at run n.
}


def out_of_core(oc: str, floor_checks: set) -> bool:
    cat, name = oc.split("/", 1)
    if oc in EXTENSION_SUBJECT:
        return True
    return cat == "type_system" and name.endswith(TYPE_CHECK_SUFFIXES) and name not in floor_checks


def hexd(v) -> str | None:
    return v.hex() if isinstance(v, (bytes, bytearray)) else (str(v) if v is not None else None)


def preflight(checkset_sha: str, modes: list[tuple[str, dict, dict]]) -> list[str]:
    """Every reason the run cannot be scored. `modes`: (label, oracle {peer: (report, provenance)}, verdicts {peer: v})."""
    why = []
    for label, oracle, runs in modes:
        for peer, (rep, _) in sorted(oracle.items()):
            failed = (rep.get("summary") or {}).get("failed")
            if failed:
                why.append(f"{label}: validate-peer reports {failed} FAIL at {peer} — the harness is not the owners' "
                           "sign-off; fix the harness before comparing anything")
        for peer in sorted(set(oracle) ^ set(runs)):
            why.append(f"{label}: {peer} has " + ("an oracle report and no suite verdict" if peer in oracle
                                                  else "a suite verdict and no oracle report"))
        for peer, v in sorted(runs.items()):
            got = hexd((v.get("check_set") or {}).get("sha256"))
            if got != checkset_sha:
                why.append(f"{label}: {peer}'s verdict read check set {str(got)[:16]}…, not the one scored "
                           f"({checkset_sha[:16]}…) — its joins cannot be recovered")
    return why


def score(items: dict, floor_checks: set, modes: list[tuple[dict, dict]]) -> dict:
    """Score the run. `modes`: (oracle {peer: (report, provenance)}, verdicts {peer: verdict}), the main mode first.
    Returns every set the report renders."""
    beyond_core: set = set()
    executed: dict[str, set] = {}
    out_of_profile: set = set()
    carved: set = set()
    self_test: set = set()
    reports = [r for o, _ in modes for r, _ in o.values()]
    sev_at: dict[str, set] = {}
    for rep in reports:
        for c in rep.get("checks", []):
            oc, msg = f"{c['category']}/{c['name']}", str(c.get("message", ""))
            sev_at.setdefault(oc, set()).add(c.get("severity"))
            if "outside --profile core" in msg:    # a category marker, not a check
                out_of_profile.add(c["category"])
            elif c.get("severity") == "SKIP" and "carve-out" in msg:    # an extension path the core profile skips
                carved.add(oc)
            elif oc in SELF_TEST:
                self_test.add(oc)
            elif out_of_core(oc, floor_checks):
                beyond_core.add(oc)
            else:
                executed.setdefault(c["category"], set()).add(oc)
    harness_gap = {k for k, v in sev_at.items() if v == {"SKIP"}}
    st_warn = sorted(k for k in self_test if len(sev_at.get(k, set())) > 1)
    full, part = {}, {}
    for iid, it in items.items():
        for oc in it["oracle"]:
            (part if oc in it["partial"] and oc not in it["arms"] else full).setdefault(oc, set()).add(iid)
    aside = sorted(i for i, it in items.items() if not it["oracle"])

    verdict: dict[str, dict[str, int]] = {}
    unresolved: dict[str, set] = {}
    uncompared: dict[str, dict] = {}
    compared_at: dict[str, set] = {}
    measured_at: dict[str, set] = {}
    disagree_at: dict[str, set] = {}
    oracle_scored: set = set()     # checks validate-peer gave a PASS/WARN/FAIL at some peer, item or none
    our_scored: dict[str, set] = {}  # per check, the outcomes our joined items gave, at every peer
    for oracle, runs in modes:
        for peer, (rep, prov) in oracle.items():
            v = runs.get(peer)
            if v is None:
                continue
            checks = {f"{c['category']}/{c['name']}": idf.oracle_outcome(c) for c in rep.get("checks", [])}
            oracle_scored |= {oc for oc, o in checks.items() if o in ("PASS", "WARN", "FAIL")}
            okey = idf.build_key(prov.get("peer")) if prov else None
            same = okey is not None and None not in okey and idf.build_key(v.get("posture")) == okey
            res = {r["item_id"]: r for r in v.get("results", [])}
            for oc, iids in full.items():
                for iid in iids:
                    if iid in res and idf.joined_outcome(items[iid], oc, res[iid]) is None:
                        unresolved.setdefault(oc, set()).add(peer)
                        continue
                    ours = idf.suite_outcome(res.get(iid), idf.joined_outcome(items[iid], oc, res.get(iid)))
                    our_scored.setdefault(oc, set()).add(ours)
                    full_cls = idf.classify(ours, checks.get(oc), same)
                    cls = full_cls.split(" (")[0]
                    verdict.setdefault(oc, {}).setdefault(cls, 0)
                    verdict[oc][cls] += 1
                    if checks.get(oc) in ("PASS", "WARN", "FAIL"):
                        measured_at.setdefault(oc, set()).add(peer)
                    if cls in ("AGREE", "DISAGREE"):
                        compared_at.setdefault(oc, set()).add(peer)
                        if cls == "DISAGREE":
                            disagree_at.setdefault(oc, set()).add(peer)
                    else:
                        uncompared.setdefault(oc, {}).setdefault(peer, set()).add(full_cls)
    for oc in unresolved:
        if oc not in verdict:          # no peer resolved the arm: the row is partial
            part.setdefault(oc, set()).update(full.pop(oc, set()))

    allx = set().union(*executed.values()) if executed else set()
    done = {oc for oc in allx if oc in full and verdict.get(oc, {}).get("AGREE") and not verdict[oc].get("DISAGREE")}
    # validate-peer gave a verdict at a peer where we compared nothing: we did not measure what it measured. Not done.
    short = {oc: sorted(measured_at.get(oc, set()) - compared_at.get(oc, set())) for oc in done}
    short = {oc: v for oc, v in short.items() if v}
    done -= set(short)
    cannot = {oc for oc in done if HELD.get(oc, ("",))[0] == "cannot-fail"}
    done -= cannot
    done -= {oc for oc in done if HELD.get(oc, ("",))[0] == "draft"}   # an item joined to a draft: ours, below
    todo = allx - done
    held, adjud, misheld = set(cannot), set(), {}
    for oc in sorted(todo):
        if oc in held:
            continue
        if oc in HELD:
            unscored = measured_at.get(oc, set()) - compared_at.get(oc, set())
            if HELD[oc][0] == "cannot-fail" and not disagree_at.get(oc):
                held.add(oc)
            elif HELD[oc][0] == "unmeasurable" and unscored and not disagree_at.get(oc):
                held.add(oc)
            elif HELD[oc][0] == "disagree" and disagree_at.get(oc):
                held.add(oc)
            elif HELD[oc][0] == "draft" and oc not in full and oc not in part:
                held.add(oc)
            elif HELD[oc][0] == "oracle-inconclusive" and oc not in oracle_scored and oc not in full and oc not in part:
                held.add(oc)
            elif HELD[oc][0] == "not-constructible" and oc not in oracle_scored and not compared_at.get(oc) \
                    and not any(o in ("PASS", "FAIL") for o in our_scored.get(oc, set())):
                held.add(oc)
            else:
                misheld[oc] = (f"held as {HELD[oc][0]}, but " + (
                    "nothing disagrees in this run" if HELD[oc][0] == "disagree" else
                    "an item names it, and a draft is no obligation of the pinned text" if HELD[oc][0] == "draft" else
                    ("validate-peer scored it at a peer in this run" if oc in oracle_scored else "an item names it")
                    if HELD[oc][0] == "oracle-inconclusive" else
                    ("validate-peer scored it at a peer in this run" if oc in oracle_scored else
                     "our item scored it at a peer in this run")
                    if HELD[oc][0] == "not-constructible" else
                    "our item disagrees at " + ", ".join(sorted(disagree_at[oc])) if disagree_at.get(oc) else
                    "the run shows no peer validate-peer measured and we did not"))
        elif oc in ADJUDICATE:
            if disagree_at.get(oc):
                adjud.add(oc)
            else:
                misheld[oc] = "listed for adjudication, but nothing disagrees in this run"
    todo -= held | adjud
    hg = todo & harness_gap
    dis_ = {oc for oc in todo - hg if verdict.get(oc, {}).get("DISAGREE")}
    shortfall = {oc for oc in todo - hg - dis_ if oc in short}
    nameless = {oc for oc in todo - hg - dis_ - shortfall if oc not in full and oc not in part}
    wide = {oc for oc in todo - hg - dis_ - shortfall if oc in part and oc not in full}
    other = todo - hg - dis_ - nameless - wide - shortfall
    gap = {oc: sorted({p for o, r in modes for p in set(o) & set(r)} - compared_at.get(oc, set())) for oc in done}
    return dict(executed=executed, allx=allx, done=done, held=held, adjud=adjud, misheld=misheld, todo=todo, hg=hg,
                dis=dis_, shortfall=shortfall, short=short, nameless=nameless, wide=wide, other=other, full=full,
                part=part, verdict=verdict, uncompared=uncompared, gap=gap, aside=aside, out_of_profile=out_of_profile,
                carved=carved, self_test=self_test, st_warn=st_warn, beyond_core=beyond_core, disagree_at=disagree_at)


def load(suites_dir: Path, oracle_dir: Path) -> tuple[dict, dict]:
    o = {}
    for f in sorted(Path(oracle_dir).glob("*.json")):
        prov = f.with_name(f.stem + ".provenance.diag")
        o[f.stem] = (json.loads(f.read_text()), idf.cbordiag.parse(prov.read_text()) if prov.is_file() else {})
    su = {}
    for sd in sorted(p for p in Path(suites_dir).iterdir() if p.is_dir()) if Path(suites_dir).is_dir() else []:
        for f in sorted(sd.glob("*.diag")):
            su.setdefault(sd.name, {})[f.stem] = idf.cbordiag.parse(f.read_text())
    return o, su


def committed(path: Path) -> bool | None:
    """True if `path` is committed exactly as it stands; None if git cannot say (no git, no repository)."""
    try:
        r = subprocess.run(["git", "-C", str(ROOT), "status", "--porcelain", "--", str(path)], text=True,
                           capture_output=True)
    except OSError:
        return None
    return None if r.returncode != 0 else not r.stdout.strip()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--checkset", type=Path, default=CHECKSET)
    ap.add_argument("--run", type=Path, help="a run directory made by tools/parity-run.py")
    ap.add_argument("--suites", type=Path)
    ap.add_argument("--oracle", type=Path)
    ap.add_argument("--list-items", action="store_true",
                    help="print the parity items (those naming a validate-peer check), comma-separated, for a suite's -items")
    ap.add_argument("--suite", help="with --list-items: only the items suites/<SUITE>/IMPLEMENTS lists")
    ap.add_argument("--out", type=Path, default=ROOT / "docs/status/PARITY.md")
    ap.add_argument("--mode", nargs=2, action="append", default=[], metavar=("SUITES", "ORACLE"),
                    help="a further run mode's suite verdicts and validate-peer reports (e.g. a -channel ecs run): "
                         "its checks are counted AND compared, peer by peer, as the main run's are")
    ap.add_argument("--self-test", action="store_true")
    a = ap.parse_args()
    if a.self_test:
        return self_test_()

    run_head = None
    if a.run:
        run_head = idf.cbordiag.parse((a.run / "RUN.diag").read_text())
        a.checkset = a.run / "CHECK-SET.md"
        chans = [m for m in ("plain", "ecs") if (a.run / m).is_dir()]
        if not chans:
            print(f"parity: could not look — {a.run} holds no mode directory", file=sys.stderr)
            return 2
        a.suites, a.oracle = a.run / chans[0] / "suites", a.run / chans[0] / "oracle"
        a.mode = [(a.run / m / "suites", a.run / m / "oracle") for m in chans[1:]]
    try:
        items = idf.read_items(a.checkset)
    except ValueError as e:
        print(f"parity: could not look — {e}", file=sys.stderr)
        return 2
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
        ap.error("--run, or --suites and --oracle, unless --list-items")
    cs_sha = hashlib.sha256(a.checkset.read_bytes()).hexdigest()
    if run_head and run_head.get("check_set_sha256") != cs_sha:
        print(f"parity: could not look — {a.checkset} is not the check set RUN.diag recorded", file=sys.stderr)
        return 2
    if not run_head and committed(a.checkset) is False:
        print(f"parity: could not look — {a.checkset} has uncommitted changes; a verdict digest scored against it "
              "could not be recovered", file=sys.stderr)
        return 2

    loaded = []
    for label, sdir, odir in [("main", a.suites, a.oracle)] + [(f"mode {x}", Path(x), Path(y)) for x, y in a.mode]:
        o, su = load(sdir, odir)
        if not o or len(su) != 1:
            print(f"parity: could not look — {label}: {len(o)} oracle report(s), {len(su)} suite(s) (exactly one)",
                  file=sys.stderr)
            return 2
        loaded.append((label, o, su))
    snames = {next(iter(su)) for _, _, su in loaded}
    if len(snames) != 1:
        print(f"parity: could not look — the modes ran different suites: {sorted(snames)}", file=sys.stderr)
        return 2
    sname = snames.pop()
    why = preflight(cs_sha, [(label, o, su[sname]) for label, o, su in loaded])
    if why:
        print("parity: REFUSED — this run cannot be scored:\n  " + "\n  ".join(why), file=sys.stderr)
        return 2

    spec = idf.SPEC_DIR.search(a.checkset.read_text())
    floor = idf.floor_types(ROOT / spec.group(1) / "ENTITY-CORE-PROTOCOL.md") if spec else []
    if len(floor) != 54:
        print(f"parity: could not look — read {len(floor)} §9.5 floor types, the text says 54", file=sys.stderr)
        return 2
    floor_checks = {idf.floor_check("type_", n, x) for n in floor for x in TYPE_CHECK_SUFFIXES}
    S = score(items, floor_checks, [(o, su[sname]) for _, o, su in loaded])
    out = render(S, a, loaded, sname, cs_sha, run_head)
    a.out.write_text("\n".join(out) + "\n")
    print(f"parity: {len(items)} items; DONE {len(S['done'])} of {len(S['allx'])}, HELD {len(S['held'])}, "
          f"ADJUDICATE {len(S['adjud'])}, TO DO {len(S['todo'])}; {len(S['self_test'])} self-tests not counted -> {a.out}")
    for x in S["st_warn"]:
        print(f"parity: ⚠ {x} is in SELF_TEST but its verdict differs between peers", file=sys.stderr)
    return 0


def render(S: dict, a, loaded, sname: str, cs_sha: str, run_head) -> list[str]:
    main_o, main_su = loaded[0][1], loaded[0][2][sname]
    peers = sorted(set(main_o) & set(main_su))
    v0 = next(iter(main_su.values()))
    rel = lambda p: p.relative_to(ROOT) if p.is_absolute() and p.is_relative_to(ROOT) else p
    digests = "; ".join(f"{label}: " + ", ".join(sorted({"`" + str(r.get("check_set_digest")) + "`" for r, _ in o.values()}))
                        for label, o, _ in loaded)
    hdr = [
        "# PARITY — the check set against validate-peer, per category",
        "",
        "**Generated by `tools/parity.py`. Do not edit by hand; re-run it after each run.** Internal: carries results, so it is",
        "never handed to a suite author.",
        "",
        (f"- run: `{rel(a.run)}` at repo commit `{run_head.get('repo_commit')}` (`RUN.diag`)" if run_head else
         f"- run inputs: `{rel(a.suites)}`, `{rel(a.oracle)}`" + "".join(f", `{x}` + `{y}`" for x, y in a.mode)),
        f"- check set sha256 `{cs_sha}` — every verdict read this document",
        f"- suite: `{sname}` {idf.find_key(v0, 'version')} · check set {idf.find_key(v0.get('check_set', {}), 'version')} · "
        f"spec {idf.find_key(v0.get('spec', {}), 'version')}",
        f"- validate-peer check-set digest, per mode: {digests} · 0 FAIL at every peer in every mode (refused otherwise)",
        f"- peers compared ({len(peers)}): " + ", ".join(f"`{p}`" for p in peers),
        "- of those, `type_system` is two checks per §9.5 floor type (`…_fetch`, `…_match`), 54 × 2, plus the listing checks; "
        "the rest of validate-peer's `type_system` is beyond the core protocol and counted below the table",
        "",
    ]
    T = S
    head = [f"## Parity: **{len(T['done'])} done of {len(T['allx'])}** · **{len(T['held'])} held for a ruling** · "
            f"**{len(T['adjud'])} for adjudication** · **{len(T['todo'])} to do**", "",
            "Done = an item that does what the check does, its joined arms able to fail (rule 4 at the join), run on every "
            "peer, agreeing with it everywhere it was compared. Held = our item cannot score the peer until the text "
            "decides. For adjudication = the text decides, and the two instruments read it differently. Both are checked "
            "against the run. Everything else is OURS to do:", "",
            f"- **{len(T['nameless'])}** no item yet — write it",
            f"- **{len(T['wide'])}** an item exists but tests more or other than the check — cut it to the check",
            f"- **{len(T['hg'])}** validate-peer cannot run it in our harness yet — build the harness: "
            + ", ".join(f"`{x}`" for x in sorted(T['hg'])),
            f"- **{len(T['dis'])}** our item disagrees — our item is presumed wrong: " + ", ".join(f"`{x}`" for x in sorted(T['dis'])),
            f"- **{len(T['other'])}** an item names it but no comparable result yet — implement, make its control "
            "discriminate, and run",
            f"- **{len(T['shortfall'])}** agrees where compared, but validate-peer gave a verdict at a peer where we compared "
            "nothing — measure it there: listed below",
            f"- of all these, **{len(T['misheld'])}** are on a held or adjudication list the run does not bear out: listed below",
            ""]
    cols = ["executed", "named", "partial", "agree", "disagree", "nc", "unnamed"]
    tot = dict.fromkeys(cols, 0)
    rows, worklist = [], []
    for cat in sorted(T["executed"], key=lambda c: (-len(T["executed"][c]), c)):
        ex = T["executed"][cat]
        named = {oc for oc in ex if oc in T["full"]}
        partial = {oc for oc in ex if oc in T["part"] and oc not in T["full"]}
        agree = {oc for oc in named if T["verdict"].get(oc, {}).get("AGREE") and not T["verdict"][oc].get("DISAGREE")}
        dis = {oc for oc in named if T["verdict"].get(oc, {}).get("DISAGREE")}
        un = sorted(ex - named - partial)
        r = dict(executed=len(ex), named=len(named), partial=len(partial), agree=len(agree), disagree=len(dis),
                 nc=len(named - agree - dis), unnamed=len(un))
        for k in tot:
            tot[k] += r[k]
        rows.append(f"| `{cat}` | " + " | ".join(str(r[k]) for k in cols) + " |")
        if un:
            worklist.append(f"- **`{cat}`** ({len(un)}): " + ", ".join(f"`{x.split('/', 1)[1]}`" for x in un))
    table = ["Columns: **executed** distinct checks validate-peer ran · **named** checks an item names as a full join · "
             "**partial** named only as a partial join (not parity) · **agree** every comparable item×peer pair agrees · "
             "**disagree** a disagreement at one or more peers · **not compared** no comparable pair · **unnamed** no item "
             "yet. Counts, never a percentage.", "",
             "| category | executed | named | partial | agree | disagree | not compared | unnamed |",
             "|---|---|---|---|---|---|---|---|"] + rows + [
             "| **total** | " + " | ".join(f"**{tot[k]}**" for k in cols) + " |", ""]
    ids = lambda oc: ", ".join(f"`{i}`" for i in sorted(set(T["full"].get(oc, ())) | set(T["part"].get(oc, ()))))
    out = hdr + head + table + [
        f"**Not counted:** {len(T['out_of_profile'])} categories validate-peer reports only as *outside --profile core*.", "",
        f"**Not counted:** {len(T['carved'])} checks validate-peer skips as a §9.0 extension carve-out under the core profile.", "",
        f"**Not counted — not a peer test:** {len(T['self_test'])} checks where validate-peer exercises its own code: "
        + ", ".join(f"`{x}`" for x in sorted(T['self_test'])) + "."
        + (" ⚠ **Not the same verdict at every peer, so not a self-test:** " + ", ".join(f"`{x}`" for x in T['st_warn'])
           if T['st_warn'] else ""), "",
        f"**Not counted — beyond the core protocol:** {len(T['beyond_core'])} checks: "
        f"{sum(1 for x in T['beyond_core'] if x.startswith('type_system/'))} `type_system` checks for types outside §9.5's 54, and "
        + ", ".join(f"`{x}` ({EXTENSION_SUBJECT[x]})" for x in sorted(T['beyond_core']) if x in EXTENSION_SUBJECT) + ".", "",
        f"**Set aside:** {len(T['aside'])} items with `oracle_check: none` — not counted above, not run as peer results.",
        "", "## The parity worklist — executed checks no item names", ""] + worklist + [""]
    out += ["## Held for a ruling", ""] + [f"- `{x}` ← {ids(x)}: {HELD[x][1]}" for x in sorted(T["held"])] + [""]
    out += ["## For adjudication — the two instruments disagree and the text decides", ""] + [
        f"- `{x}` ← {ids(x)} (disagree at " + ", ".join(sorted(T["disagree_at"][x])) + f"): {ADJUDICATE[x]}"
        for x in sorted(T["adjud"])] + [""]
    out += ["## On a list the run does not bear out — ours to do", ""] + [
        f"- `{x}` ← {ids(x)}: {why}" for x, why in sorted(T["misheld"].items())] + [""]
    out += ["## Validate-peer measured a peer we did not — ours to do", ""] + [
        f"- `{oc}` ← " + ", ".join(f"`{i}`" for i in sorted(T["full"].get(oc, ()))) + ": " + "; ".join(
            f"{pp} — " + " / ".join(sorted(T["uncompared"].get(oc, {}).get(pp, {"no result"}))) for pp in T["short"][oc])
        for oc in sorted(T["shortfall"])] + [""]
    gaps = sorted(oc for oc in T["done"] if T["gap"][oc])
    out += ["## Done, where neither instrument measured some peer", "",
            f"{len(gaps)} of the done checks: at the peers named, validate-peer gave no verdict either, and we compared "
            "nothing.", ""] + [
        f"- `{oc}`: " + "; ".join(f"{pp} — " + " / ".join(sorted(T["uncompared"].get(oc, {}).get(pp, {"no result"})))
                                  for pp in T["gap"][oc]) for oc in gaps] + [""]
    out += ["## Our item disagrees — ours to do", ""] + [
        f"- `{x}` ← {ids(x)} (at " + ", ".join(sorted(T["disagree_at"].get(x, ()))) + ")" for x in sorted(T["dis"])] + [""]
    out += ["## Named, no comparable result — implement and run", ""] + [f"- `{x}` ← {ids(x)}" for x in sorted(T["other"])] + [""]
    out += ["## Partial only — an item covers part of the check", ""] + [f"- `{x}` ← {ids(x)}" for x in sorted(T["wide"])] + [""]
    return out


def self_test_() -> int:
    """Planted rows, each a hole the 2026-12-07 audit found (AP-21): every one must change the count the way it should."""
    ok = True
    D = {"ran": True, "outcome": "differed"}
    SAME = {"ran": True, "outcome": "same"}
    up = {"image_id": "i", "commit": "c", "posture": {"sha256": "p"}}

    def rep(*rows, failed=0):
        return ({"summary": {"failed": failed}, "check_set_digest": "sha256:x",
                 "checks": [{"category": c.split("/")[0], "name": c.split("/")[1], "severity": s} for c, s in rows]},
                {"peer": up})

    def ver(*results, sha="aa"):
        return {"check_set": {"sha256": bytes.fromhex(sha)}, "posture": up, "results": list(results)}

    def item(oc, arms=None, partial=False):
        return {"section": "3.1", "oracle": [oc], "partial": {oc} if partial else set(), "arms": {oc: arms} if arms else {}}

    def expect(name, cond):
        nonlocal ok
        if not cond:
            print(f"  FAIL {name}")
            ok = False

    items = {"CORE-A-1": item("x/a"), "CORE-B-1": item("x/b", ["m"]), "CORE-C-1": item("x/c"), "CORE-D-1": item("x/d")}
    o = {"p1": rep(("x/a", "PASS"), ("x/b", "PASS"), ("x/c", "PASS"), ("x/d", "PASS")),
         "p2": rep(("x/a", "PASS"), ("x/b", "PASS"), ("x/c", "PASS"), ("x/d", "PASS"))}
    good = [{"item_id": "CORE-A-1", "outcome": "PASS", "control": D},
            {"item_id": "CORE-B-1", "outcome": "FAIL", "arms": {"m": "PASS", "f": "FAIL"}, "control": SAME},
            {"item_id": "CORE-C-1", "outcome": "PASS", "control": D},
            {"item_id": "CORE-D-1", "outcome": "inconclusive", "control": D}]
    su = {"p1": ver(*good), "p2": ver(*[r if r["item_id"] != "CORE-C-1" else {**r, "outcome": "SKIP"} for r in good])}
    S = score(items, set(), [(o, su)])
    expect("a joined, discriminating PASS everywhere is done", "x/a" in S["done"])
    expect("an arm PASS under a control that came out `same` is not done (X2's p4c)", "x/b" not in S["done"])
    expect("agreeing at one peer while validate-peer measured another we did not is not done", "x/c" in S["shortfall"])
    HELD["x/d"] = ("unmeasurable", "planted")
    ADJUDICATE["x/a"] = "planted"
    S = score(items, set(), [(o, su)])
    expect("a held check our item cannot score is held", "x/d" in S["held"])
    expect("a check on the adjudication list that agrees is done, not adjudicated", "x/a" in S["done"] and "x/a" not in S["adjud"])
    su2 = {p: ver(*[r if r["item_id"] != "CORE-D-1" else {**r, "outcome": "FAIL"} for r in good]) for p in ("p1", "p2")}
    S = score(items, set(), [(o, su2)])
    expect("a check held as unmeasurable that our item DISAGREES on is ours, not held", "x/d" in S["misheld"] and "x/d" not in S["held"])
    ADJUDICATE["x/d"] = "planted"
    del HELD["x/d"]
    S = score(items, set(), [(o, su2)])
    expect("a listed disagreement is for adjudication", "x/d" in S["adjud"])
    HELD["x/d"] = ("disagree", "planted")
    del ADJUDICATE["x/d"]
    S = score(items, set(), [(o, su2)])
    expect("a disagreement held for a ruling is held", "x/d" in S["held"])
    S = score(items, set(), [(o, su)])
    expect("a check held for a ruling on a disagreement that does not disagree is ours", "x/d" in S["misheld"])
    del HELD["x/d"]
    ADJUDICATE["x/d"] = "planted"
    del ADJUDICATE["x/d"], ADJUDICATE["x/a"]
    HELD["x/a"] = ("cannot-fail", "planted")
    S = score(items, set(), [(o, su)])
    expect("an agreeing check whose item cannot fail a breaking peer is held, never done", "x/a" in S["held"] and "x/a" not in S["done"])
    del HELD["x/a"]
    o_dr = {p: rep(*[(c, "PASS") for c in ("x/a", "x/b", "x/c", "x/d", "x/e")]) for p in ("p1", "p2")}
    HELD["x/e"] = ("draft", "planted")
    S = score(items, set(), [(o_dr, su)])
    expect("a check measuring a draft that no item names is held", "x/e" in S["held"])
    HELD["x/a"] = ("draft", "planted")
    S = score(items, set(), [(o_dr, su)])
    expect("a check held as a draft that an item names is ours, not held, even agreeing",
           "x/a" in S["misheld"] and "x/a" not in S["held"])
    del HELD["x/e"], HELD["x/a"]
    o_in = {p: rep(*[(c, "PASS") for c in ("x/a", "x/b", "x/c", "x/d")], ("x/f", "INCONCLUSIVE")) for p in ("p1", "p2")}
    HELD["x/f"] = ("oracle-inconclusive", "planted")
    S = score(items, set(), [(o_in, su)])
    expect("a check validate-peer scores at no peer, no item naming it, held as oracle-inconclusive is held", "x/f" in S["held"])
    o_in["p2"] = rep(*[(c, "PASS") for c in ("x/a", "x/b", "x/c", "x/d", "x/f")])
    S = score(items, set(), [(o_in, su)])
    expect("an oracle-inconclusive hold validate-peer scored at one peer is ours, not held",
           "x/f" in S["misheld"] and "x/f" not in S["held"])
    del HELD["x/f"]
    items_nc = dict(items, **{"CORE-F-1": item("x/f")})
    o_nc = {p: rep(*[(c, "PASS") for c in ("x/a", "x/b", "x/c", "x/d")], ("x/f", "SKIP")) for p in ("p1", "p2")}
    su_nc = {p: ver(*(good + [{"item_id": "CORE-F-1", "outcome": "not-applicable", "control": D}])) for p in ("p1", "p2")}
    HELD["x/f"] = ("not-constructible", "planted")
    S = score(items_nc, set(), [(o_nc, su_nc)])
    expect("a check neither instrument scores at any peer, an item naming it, held as not-constructible is held",
           "x/f" in S["held"])
    su_nc["p2"] = ver(*(good + [{"item_id": "CORE-F-1", "outcome": "PASS", "control": D}]))
    S = score(items_nc, set(), [(o_nc, su_nc)])
    expect("a not-constructible hold our item scored at one peer is ours, not held",
           "x/f" in S["misheld"] and "x/f" not in S["held"])
    del HELD["x/f"]
    expect("validate-peer FAIL at a peer refuses the run",
           preflight("aa", [("m", {"p1": rep(("x/a", "FAIL"), failed=1)}, {"p1": ver()})]))
    expect("a verdict that read another check set refuses the run", preflight("bb", [("m", {"p1": rep()}, {"p1": ver()})]))
    expect("a peer with an oracle report and no verdict refuses the run", preflight("aa", [("m", {"p1": rep(), "p2": rep()}, {"p1": ver()})]))
    expect("a clean run is not refused", not preflight("aa", [("m", {"p1": rep()}, {"p1": ver()})]))
    print(f"parity self-test: {'OK' if ok else 'FAILED'} — planted: an arm PASS under a `same` control, a shortfall peer, "
          "a held check the run does not bear out, an adjudication that agrees, an agreement that cannot fail, a draft held and a draft an item names, an oracle-inconclusive hold either way, a not-constructible hold either way, an oracle FAIL, a foreign check-set "
          "digest, a missing verdict")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
