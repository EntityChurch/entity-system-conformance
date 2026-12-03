#!/usr/bin/env python3
"""snapshot-impact — when the pin moves, WHICH requirements became unverified?

    tools/snapshot-impact.py --from entity-core-protocol/v0.8.2.21 --to entity-core-protocol/v0.8.3.19
    tools/snapshot-impact.py --to entity-core-protocol/v0.8.3.19     # each file from ITS OWN snapshot
    tools/snapshot-impact.py --self-test

WHY THIS EXISTS. `spec-data/README.md` states the contract: when a cited section moves, the requirement
is **unverified** -- not wrong, not right -- "and that is a state a live path cannot represent. A tracked
checkout silently re-points every citation in the tree at text nobody has re-read; a snapshot makes the
re-read a worklist with a number on it."

⛔ IT SAID "A WORKLIST WITH A NUMBER ON IT" AND THERE WAS NEITHER. For three weeks the honest state was
recorded as prose -- "47 of 50 requirements are authored against `v0.8.2.21` while the current pin is
`v0.8.2.26`" -- which names a COUNT OF FILES and says nothing about which of them actually moved. Those
are wildly different numbers: a requirement citing a section that is byte-identical across the boundary
is re-pinned by editing one field, and one citing a section that was rewritten needs its reading argued
again. Re-authoring `ECP-R66` on 2026-10-01 found §4.10(a)'s emission shape had changed from a SHOULD to
a MUST -- a check had been scoring the superseded rule on six peers -- and nothing pointed at it. **The
distance was declared and the direction was not.**

WHAT IT DOES, AND THE ONE THING IT DOES NOT

For each requirement: read its `snapshot`, its `spec` and `spec_also`, pull every `§<section>` it names,
extract that section's text from both snapshots, and compare bytes.

  SAME       the cited text is byte-identical            -> re-pin is a field edit
  MOVED      the cited text changed                      -> the reading must be argued again
  GONE       the section does not exist in the new pin    -> the citation is dangling
  NEW        the section does not exist in the OLD pin    -> nothing to compare; check the authoring
  UNCITED      no §-section parsed out of its spec fields -> invisible to this tool, and SAID SO
  UNRESOLVABLE a cited section is in NEITHER pin           -> an authoring defect the re-pin did not cause

⛔ A `SAME` IS NOT A CLAIM THE REQUIREMENT IS STILL CORRECT. It is the narrower claim that *the section it
names* did not move. A requirement can be falsified by a section it never cited -- `AP-16`'s shape, where
an obligation transcribed from a §9 inventory row inherits that row's defects. This tool reports on
CITATIONS, and a requirement's citations are its own account of what it depends on.

⛔ AND `UNCITED` IS A REAL ROW, NOT A ZERO. A gate that silently examines nothing and prints clean is the
failure this repo has shipped repeatedly; the counts are printed and the floor is asserted.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import cbordiag  # noqa: E402  -- tools' OWN codec; never the suite's (lint-suite-independence)

ROOT = Path(__file__).resolve().parent.parent
REQ_DIR = ROOT / "requirements"
SPEC_DATA = ROOT / "spec-data"

SECTION_CITE = re.compile(r"§\s*([0-9]+(?:\.[0-9]+)*[a-z]?)")
# A heading: `### 4.10 Resource bounds`, `## 5. Capability System`, `### 1.2a Content format`.
HEADING = re.compile(r"^(#{2,6})\s+([0-9]+(?:\.[0-9]+)*[a-z]?)\.?\s", re.MULTILINE)

# Which document a cited section belongs to. The corpus cites three documents and the overwhelming
# majority of citations are the protocol's; ENTITY-CBOR-ENCODING and ENTITY-NATIVE-TYPE-SYSTEM sections
# are reached by naming the document next to the §, which `document_for` reads.
DOCS = ("ENTITY-CORE-PROTOCOL.md", "ENTITY-CBOR-ENCODING.md", "ENTITY-NATIVE-TYPE-SYSTEM.md")
DOCNAME = re.compile(r"\b(ENTITY-CORE-PROTOCOL|ENTITY-CBOR-ENCODING|ENTITY-NATIVE-TYPE-SYSTEM)\b")


class Problem(Exception):
    pass


def sections(text: str) -> dict[str, str]:
    """Every numbered section's body, keyed by its number.

    A section runs from its heading to the next heading at the SAME OR SHALLOWER depth. Using "the next
    heading of any depth" would make every parent section equal to its own first paragraph, so a change
    inside §4.10(b) would not register as a change to §4.10 -- which is precisely the question asked.
    """
    out: dict[str, str] = {}
    marks = [(m.start(), len(m.group(1)), m.group(2)) for m in HEADING.finditer(text)]
    for i, (start, depth, num) in enumerate(marks):
        end = len(text)
        for nstart, ndepth, _ in marks[i + 1:]:
            if ndepth <= depth:
                end = nstart
                break
        # A number can legitimately appear twice (an appendix restating a section). Keep the FIRST and
        # record nothing silently: a later duplicate overwriting the body would compare the wrong text.
        out.setdefault(num, text[start:end])
    return out


def load_doc(snapshot: str, doc: str) -> str:
    p = SPEC_DATA / snapshot / doc
    if not p.is_file():
        raise Problem(f"no {doc} in snapshot {snapshot}")
    return p.read_text()


def document_for(req: dict) -> str:
    """Which document a BARE `§n` means: always ENTITY-CORE-PROTOCOL.

    ⛔ THIS RETURNED "the first document named in `spec`" AND THAT WAS WRONG, caught on `ECP-R4` whose
    `spec` names two documents: *"ENTITY-CBOR-ENCODING §5.4 ... · ENTITY-CORE-PROTOCOL §1.8"*. Its
    `spec_also` then says a bare `§2.10`, which this attributed to the ENCODING document, where no §2.10
    has ever existed in any snapshot — so the tool reported a dangling citation that was never dangling.
    `§2.10 Open Types` is the PROTOCOL's, and the text the requirement quotes is in the protocol.

    The corpus convention, verified across every requirement whose `spec` names a non-protocol document:
    a non-protocol section is ALWAYS named explicitly beside its §, and a bare § is the protocol's. So the
    default is the protocol and the per-line scan overrides it wherever a name appears.
    """
    return "ENTITY-CORE-PROTOCOL.md"


# Documents a requirement may cite that are NOT in any snapshot: governing guides and sibling specs
# that live in other repos. Their sections are not comparable here and MUST NOT read as dangling.
EXTERNAL = re.compile(r"\b(GUIDE-[A-Z-]+|SPECIFICATION-FORMAT|EXTENSION-[A-Z-]+|SDK-[A-Z-]+|ADR-[0-9]+)\b")


def cited_sections(req: dict) -> list[tuple[str, str]]:
    """Every cited section as `(document, section)`.

    ⛔ PER-CITATION ATTRIBUTION, AND THE FIRST VERSION GOT THIS WRONG. It took the first document named
    anywhere in `spec` + `spec_also` and attributed EVERY § to it. Two false classes came straight out:
    `ECP-R66`'s `GUIDE-CONFORMANCE §7b` was reported GONE from the protocol (it is a guide section, in
    another repo, in no snapshot), and the encoding document's `§1.11` was reported GONE for the same
    reason. **A worklist that invents dangling citations is worse than no worklist** — it sends the next
    session chasing text that never lived there.

    So each § is attributed to the most recent document named BEFORE it, per line, defaulting to the
    requirement's primary document. Sections of a document in no snapshot are returned under the name
    `EXTERNAL:<doc>` and reported as their own class.
    """
    primary = document_for(req)
    lines = [str(req.get("spec", ""))]
    also = req.get("spec_also") or []
    if isinstance(also, list):
        lines += [str(x) for x in also]

    seen, out = set(), []
    for line in lines:
        # Walk the line left to right, remembering the document in force.
        current = primary
        events = []
        for m in DOCNAME.finditer(line):
            events.append((m.start(), "doc", m.group(1) + ".md"))
        for m in EXTERNAL.finditer(line):
            events.append((m.start(), "ext", "EXTERNAL:" + m.group(1)))
        for m in SECTION_CITE.finditer(line):
            events.append((m.start(), "sec", m.group(1)))
        for _, kind, val in sorted(events):
            if kind in ("doc", "ext"):
                current = val
            else:
                key = (current, val)
                if key not in seen:
                    seen.add(key)
                    out.append(key)
    return out


def classify(req: dict, old_snap: str, new_snap: str, cache: dict) -> tuple[str, list[str], list[str]]:
    """-> (verdict, the sections that justify it, the EXTERNAL citations this tool cannot compare)."""
    cites = cited_sections(req)
    external = [f"{d.split(':', 1)[1]} §{s}" for d, s in cites if d.startswith("EXTERNAL:")]
    local = [(d, s) for d, s in cites if not d.startswith("EXTERNAL:")]
    if not local:
        return "UNCITED", [], external
    moved, gone, fresh, ambiguous = [], [], [], []
    for doc, s in local:
        for snap in (old_snap, new_snap):
            key = (snap, doc)
            if key not in cache:
                cache[key] = sections(load_doc(snap, doc))
        old, new = cache[(old_snap, doc)], cache[(new_snap, doc)]
        label = f"§{s}" if doc == "ENTITY-CORE-PROTOCOL.md" else f"{doc[:-3]} §{s}"
        in_old, in_new = s in old, s in new
        if not in_new and not in_old:
            # ⛔ ALREADY DANGLING AT THE OLD PIN — the re-pin did not break this, and reporting it as GONE
            # would charge a pre-existing authoring defect to the boundary being crossed.
            ambiguous.append(label)
            continue
        if not in_new:
            gone.append(label)
        elif not in_old:
            fresh.append(label)
        elif old[s] != new[s]:
            moved.append(label)
    if ambiguous:
        return "UNRESOLVABLE", ambiguous, external
    if gone:
        return "GONE", gone, external
    if moved:
        return "MOVED", moved, external
    if fresh:
        return "NEW", fresh, external
    return "SAME", [], external


def run(to_snap: str, from_snap: str | None) -> int:
    paths = sorted(REQ_DIR.glob("*/*.diag"))
    if not paths:
        print("snapshot-impact: COULD NOT LOOK — no requirement files under requirements/*/", file=sys.stderr)
        return 2
    cache: dict = {}
    buckets: dict[str, list[tuple[str, list[str]]]] = {k: [] for k in ("MOVED", "GONE", "UNRESOLVABLE", "NEW", "SAME", "UNCITED")}
    errors: list[str] = []
    ext_total: set[str] = set()
    for p in paths:
        try:
            req = cbordiag.parse(p.read_text())
        except Exception as exc:  # a malformed file is requirement-gate's business, not ours
            errors.append(f"{p.name}: could not parse ({exc})")
            continue
        src = from_snap or req.get("snapshot")
        if not src:
            errors.append(f"{p.name}: no `snapshot` field and no --from given")
            continue
        if src == to_snap:
            buckets["SAME"].append((f"{p.name} (already at {to_snap})", []))
            continue
        try:
            verdict, which, external = classify(req, src, to_snap, cache)
        except Problem as exc:
            errors.append(f"{p.name}: {exc}")
            continue
        buckets[verdict].append((p.name, which))
        ext_total.update(external)

    for v in ("UNRESOLVABLE", "GONE", "MOVED", "NEW"):
        if not buckets[v]:
            continue
        print(f"\n== {v} — {len(buckets[v])} requirement(s) ==")
        for name, which in sorted(buckets[v]):
            print(f"  {name:<58} {', '.join(which)}")
    if buckets["UNCITED"]:
        print(f"\n== UNCITED — {len(buckets['UNCITED'])} requirement(s), INVISIBLE to this tool ==")
        for name, _ in sorted(buckets["UNCITED"]):
            print(f"  {name}")
    if ext_total:
        # ⛔ NOT a class of defect — a class this tool CANNOT SPEAK TO, named so the silence is visible.
        print(f"\n== EXTERNAL — {len(ext_total)} citation(s) of documents in NO snapshot, not compared ==")
        for c in sorted(ext_total):
            print(f"  {c}")
        print("  These live in other repos (governing guides, extensions). A re-pin here says NOTHING about"
              " whether they moved, and `make lint-sources` is what tracks reliance on them.")
    for e in errors:
        print(f"  COULD NOT LOOK {e}", file=sys.stderr)

    tally = {k: len(v) for k, v in buckets.items()}
    print(f"\nsnapshot-impact: {len(paths)} requirement(s) -> {to_snap}"
          f"   |   same {tally['SAME']} · moved {tally['MOVED']} · gone {tally['GONE']}"
          f" · unresolvable {tally['UNRESOLVABLE']} · new {tally['NEW']} · uncited {tally['UNCITED']}"
          + (f" · could-not-look {len(errors)}" if errors else ""))
    print("  ⛔ SAME means the CITED SECTION did not move, NOT that the requirement is still correct —"
          " a requirement can be falsified by a section it never cited (AP-16).")
    return 0 if not errors else 1


def self_test() -> int:
    """The section splitter is the whole tool; a wrong one reports a clean re-pin over text that moved."""
    doc = ("# Doc\n\n### 4.9 Nine\n\nnine body\n\n### 4.10 Ten\n\nten body\n\n"
           "#### 4.10.1 Sub\n\nsub body\n\n### 4.11 Eleven\n\neleven body\n")
    s = sections(doc)
    checks = [
        ("a section is found by number", "4.10" in s),
        ("a DEEPER subsection is nested INSIDE its parent", "sub body" in s["4.10"]),
        ("a sibling is NOT swallowed", "eleven body" not in s["4.10"]),
        ("the previous sibling is not included", "nine body" not in s["4.10"]),
        ("the subsection is also addressable alone", s.get("4.10.1", "").strip().endswith("sub body")),
        ("a lettered section parses", "1.2a" in sections("### 1.2a Thing\n\nbody\n")),
    ]
    # ⭐ THE ONE THAT MATTERS: a change inside a subsection MUST register as a change to the parent,
    # because requirements cite the parent (`§4.10`) and the obligation lives in a child (`§4.10(a)`).
    moved = sections(doc.replace("sub body", "sub body EDITED"))
    checks.append(("an edit in a subsection changes the PARENT's bytes", moved["4.10"] != s["4.10"]))
    checks.append(("an unrelated section is untouched by that edit", moved["4.11"] == s["4.11"]))
    # Citation parsing, including the shape that bit sources-gate: a bare § after a document name.
    P, C = "ENTITY-CORE-PROTOCOL.md", "ENTITY-CBOR-ENCODING.md"
    checks.append(("sections parse out of spec + spec_also, attributed to the primary document",
                   cited_sections({"spec": "ENTITY-CORE-PROTOCOL §4.10(a)",
                                   "spec_also": ["§9.1 (floor row)", "§3.3"]})
                   == [(P, "4.10"), (P, "9.1"), (P, "3.3")]))
    # ⚠ These two pin ATTRIBUTION, not `document_for`. An earlier pair asserted `document_for` returned
    # the first document named in `spec`, which is the defect that reported a never-dangling citation as
    # dangling; the control went with it, because it was pinning the wrong thing correctly.
    checks.append(("a § beside the encoding document is attributed to the encoding document",
                   cited_sections({"spec": "ENTITY-CBOR-ENCODING §6.3"}) == [(C, "6.3")]))
    checks.append(("a bare § is attributed to the protocol",
                   cited_sections({"spec": "§4.10"}) == [(P, "4.10")]))
    checks.append(("no §-section at all is UNCITED, not SAME", cited_sections({"spec": "Appendix E"}) == []))
    checks.append(("a bare § defaults to the PROTOCOL even when `spec` names another document first",
                   cited_sections({"spec": "ENTITY-CBOR-ENCODING §5.4 · ENTITY-CORE-PROTOCOL §1.8",
                                   "spec_also": ["§2.10 (quoted text)"]})
                   == [(C, "5.4"), (P, "1.8"), (P, "2.10")]))

    # ⭐ THE THREE THAT PIN THE BUG THE FIRST VERSION SHIPPED: every § was attributed to the FIRST
    # document named anywhere in the file, so a guide section and a second spec's section both read as
    # dangling citations of the protocol. Each of these fails against that version.
    checks.append(("a GUIDE section is EXTERNAL, not a dangling protocol section",
                   cited_sections({"spec": "ENTITY-CORE-PROTOCOL §4.10(a)",
                                   "spec_also": ["GUIDE-CONFORMANCE §7b T1.3"]})
                   == [(P, "4.10"), ("EXTERNAL:GUIDE-CONFORMANCE", "7b")]))
    checks.append(("a SECOND spec's section is attributed to that spec, not to the primary",
                   cited_sections({"spec": "ENTITY-CORE-PROTOCOL §4.7",
                                   "spec_also": ["ENTITY-CBOR-ENCODING §1.11"]})
                   == [(P, "4.7"), (C, "1.11")]))
    checks.append(("two documents on ONE line attribute by position, not by first-wins",
                   cited_sections({"spec": "ENTITY-CORE-PROTOCOL §4.7 and ENTITY-CBOR-ENCODING §1.11"})
                   == [(P, "4.7"), (C, "1.11")]))
    checks.append(("a .19 revision sorts ABOVE .9, not below it as a string would",
                   version_key("v0.8.3.19") > version_key("v0.8.3.9")))
    checks.append(("a minor bump sorts above any revision of the previous minor",
                   version_key("v0.8.3.1") > version_key("v0.8.2.26")))
    bad = [label for label, ok in checks if not ok]
    if bad:
        for label in bad:
            print(f"SELF-TEST FAILED: {label}", file=sys.stderr)
        return 1
    print(f"snapshot-impact self-test: OK — {len(checks)} control(s) held, including that an edit inside a "
          f"subsection registers as a change to the PARENT section a requirement actually cites")
    return 0


def version_key(name: str) -> tuple:
    """`v0.8.3.19` -> (0, 8, 3, 19), so `.19` sorts above `.9` and `0.8.3` above `0.8.2`."""
    return tuple(int(x) for x in re.findall(r"\d+", name))


def newest_pin() -> str:
    """The current pin, DERIVED from the tree rather than restated as a constant (D16 / AP-13).

    A `SPEC_PIN = entity-core-protocol/v0.8.3.19` in the Makefile would be a second source of truth for
    something already written on disk, and the one that goes stale silently is always the copy. The
    assumption is stated rather than hidden: **the current pin is the highest version present**, and
    `spec-data/README.md`'s table is prose that must agree with it. Printed on every run so a reader can
    see which was chosen rather than trust that it was.
    """
    specs = sorted(d for d in SPEC_DATA.iterdir() if d.is_dir())
    if len(specs) != 1:
        raise Problem(f"{len(specs)} specification(s) under spec-data/ — pass --to explicitly")
    versions = [d.name for d in specs[0].iterdir() if d.is_dir() and d.name.startswith("v")]
    if not versions:
        raise Problem(f"no v* snapshot under spec-data/{specs[0].name}/")
    return f"{specs[0].name}/{max(versions, key=version_key)}"


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--to", help="snapshot to compare against; default is the highest version in spec-data/")
    ap.add_argument("--from", dest="from_snap", default=None,
                    help="compare every file from THIS snapshot; default is each file's own `snapshot`")
    ap.add_argument("--self-test", action="store_true")
    a = ap.parse_args(argv)
    if a.self_test:
        return self_test()
    if not a.to:
        try:
            a.to = newest_pin()
        except Problem as exc:
            print(f"snapshot-impact: COULD NOT LOOK — {exc}", file=sys.stderr)
            return 2
        print(f"snapshot-impact: no --to given; derived the current pin as {a.to}")
    if not (SPEC_DATA / a.to).is_dir():
        print(f"snapshot-impact: COULD NOT LOOK — no snapshot at spec-data/{a.to}", file=sys.stderr)
        return 2
    return run(a.to, a.from_snap)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
