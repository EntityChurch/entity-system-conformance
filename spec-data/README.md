# `spec-data/` — the pinned snapshots every requirement is authored against

**The spec is pinned, not tracked.** `spec-data/<spec>/v<version>/`, each version directory with a
`MANIFEST.md` naming the source version and a **sha256 per file**. Documents are copied in and never
edited.

⛔ **Everything under `spec-data/<spec>/` is VENDORED — another project's work, copied unchanged, and
not claimed by this repository.** Each specification directory carries the upstream licence files and
a `PROVENANCE.md` saying where the text comes from, under what terms, and how to verify the copy is
byte-for-byte. **We are a consumer of the specification like anyone else**; the authoritative version
is upstream, these copies are deliberately behind it, and for anything but reproducing one of our
measurements you should read upstream instead. This repository's own `LICENSE` covers the requirement
corpus, the suites and the tooling — not this directory.

| Snapshot | Covers | State |
|---|---|---|
| `entity-core-protocol/v0.8.4` | the whole `specs/` tree, as for `v0.8.3.41` | **current** — the released core number: `0.8.3.42`'s text plus one amendment folded under the same number (§4.2, before establishment). Four files moved from the pre-fold take, no vector file. Taken 2026-12-03 |
| `entity-core-protocol/v0.8.4-pre-fold` | as `v0.8.4` | **retained, not the released text** — taken 2026-12-02 under the `0.8.4` header before the amendment was folded; the check set read it at 0.5. Kept so its digests resolve |
| `entity-core-protocol/v0.8.3.41` | the whole `specs/` tree: the three core documents, the three channel-binding documents the core makes normative, and three vector corpora | retained; the check set read it through 0.4.1. Three documents moved from `v0.8.3.40`, no wire form. Taken 2026-11-29 |
| `entity-core-protocol/v0.8.3.40` | the whole `specs/` tree: the three core documents, the three channel-binding documents the core makes normative, and three vector corpora | retained; the core check set's first pin, superseded one minor revision later. Taken 2026-11-28 |
| `entity-core-protocol/v0.8.3.19` | the three core normative documents + the encoding-vector corpus | retained; the superseded requirement corpus was last re-pinned to it. Taken 2026-10-01, at the MINOR boundary: the `0.8.3` line re-specifies row-1 authority, makes the connect refusal order total, and is the surface the next authoring batch targets |
| `entity-core-protocol/v0.8.2.26` | the same documents, previous pin | retained; **the three §4.10(a) requirements were re-authored against it on 2026-10-01** and §4.10 is byte-identical at `.19`, so their reading survives the boundary |
| `entity-core-protocol/v0.8.2.25` | the same documents one revision earlier | retained; superseded within a day of being taken, and that is the normal case rather than an incident |
| `entity-core-protocol/v0.8.2.24` | the same documents | retained |
| `entity-core-protocol/v0.8.2.21` | the same six files at `0.8.2.21` / `1.6` / `4.2.1` | **retained, and still cited by 47 of the 50 requirement files.** Never deleted while a requirement names it (rule 2) |
| *(extension corpus)* | the 26 extension specifications | **not taken.** The sweep that would allocate their requirement ids (2 of 26 declare a prefix) gates **id allocation**, not authoring: an extension obligation with no id is exactly the `unallocated` shape, which is ruled shippable. The extension half is **startable**; it is unstarted because the core floor sits at 15 of 98, which is a sequencing choice rather than a block |

⚠ **The distance is the honest state rather than a backlog nobody noticed.** A requirement whose section
has moved is **unverified** — not wrong, not right — and re-reading it is tracked work. The upstream
specification moves several revisions a week; a hand-authored corpus cannot chase that, so the rule is
**pin, declare the distance, build against the pin.**

⛔ **AND FOR THREE WEEKS THE DISTANCE WAS DECLARED AND THE DIRECTION WAS NOT.** This paragraph used to
read *"47 of 50 requirements are authored against `v0.8.2.21` while the current pin is `v0.8.2.26`"* —
a count of FILES, which says nothing about which of them actually depends on text that moved. Those are
different questions by an order of magnitude: a requirement citing a byte-identical section is re-pinned
by editing one field, and one citing a rewritten section needs its reading argued from scratch. Nothing
pointed at the second kind, and on 2026-10-01 re-authoring `ECP-R66` found §4.10(a)'s emission shape had
changed from a SHOULD to a MUST — a check had been scoring the superseded rule on six peers.

⇒ **`make lint-snapshot-impact` is now the worklist**, and it answers per requirement: cited text
unchanged · MOVED · dangling · resolving in neither pin · no parseable citation at all. At the
`0.8.2.26`→`0.8.3.19` boundary: **6 of 50 unchanged, 44 MOVED, and 26 of the 29 a suite EXECUTES cite
text that moved.** The executed ones are the hazard — a stale file is inert, a stale *check* returns a
verdict indistinguishable from a good one (`AP-18`).

⚠ **`unchanged` is not `still correct`.** The tool compares the sections a requirement NAMES, and a
requirement can be falsified by a section it never cited (`AP-16`).

## Naming, and what a snapshot directory is a snapshot OF

⭐ **`spec-data/<spec>/v<version>/` — the directory is named after the SPEC REPOSITORY OR DOCUMENT it
holds, lowercased, never an abbreviation** (`ADR-0001`). The top level is the specification that
declares the obligations — not the repo that consumes it, not the run. Version directories sit
inside it, which is `entity-core-keystone`'s convention (`protocol-generator/shared/spec-data/v…/`),
and it means a 27th extension adds one directory rather than one per version.

> ⛔ **This replaced `core-<version>` on 2026-09-15, and the old name is worth remembering because
> nothing could see what was wrong with it.** `core` was an abbreviation **this seat invented**, and
> it collided head-on with **core profile** — a real and different thing used constantly
> (`--profile core`, 16 core-profile categories, 201 core-profile declarations). So
> `requirements/core/` read as *core-profile requirements* and meant *core-protocol requirements*.
> It survived four working sessions and a green `make check` every time. **A gate cannot see a
> name.** The mirror between `requirements/<spec>/` and `spec-data/<spec>/` is now enforced by
> `tools/requirement-gate.py`, which is the only part of this a reader does not have to remember.

`entity-core-protocol/v0.8.2.24` pins the three core normative documents in one directory because
they version together and a core requirement cites across all three; `MANIFEST.md` stays
authoritative for the per-document versions, which the directory name deliberately does not carry.
An extension pins separately (`extension-content/v3.7/`, `extension-tree/v4.11/`) because it versions
on its own cadence and a peer implements an arbitrary subset.

> ⛔ **A run therefore has a snapshot SET, never a snapshot.** A peer under test implements core at one
> version plus N extensions at N versions, and the requirements selected for a run may legitimately
> cite more than one snapshot — including two versions of the same area, mid-re-base. **A verdict
> document that reports a single scalar `spec.snapshot` is misreporting what it measured** (`F65`,
> `AP-13`). The set is **derived from the requirement files actually selected**, never asserted by
> the runner.

## Why a snapshot rather than a submodule or a path

**A check is a claim about what a spec section requires.** When the section moves, the check is
**unverified** — not wrong, not right, *unverified* — and that is a state a live path cannot
represent. A tracked checkout silently re-points every citation in the tree at text nobody has
re-read; a snapshot makes the re-read a worklist with a number on it.

This is the same contract `entity-core-keystone` runs
(`protocol-generator/shared/spec-data/` + `tools/keystone-spec-pin.env`) and the same one the
generation seat runs (`snapshot = "content-v3.7"` in every check). We are not inventing it, and the
field name is theirs on purpose.

## Rules

1. **Never edit a document inside a snapshot.** If upstream moved, take a new directory.
2. **Never delete a snapshot** while any requirement cites it. A retired snapshot is how a
   superseded requirement stays readable.
3. **Every requirement carries `snapshot = "<spec>/v<version>"`.** A requirement without one cannot
   be re-verified, because nobody can tell which text it was read from. **And it must live in
   `requirements/<spec>/`, matching the first component** — the two trees mirror name-for-name, and
   `tools/requirement-gate.py` fails the build if a file's path and its `snapshot` disagree about
   which spec it states.
4. **The digest is the citation**, not the commit — `[ADR-0012]` Am. 1.

⚠ **Each `MANIFEST.md` also names the upstream commit its documents were copied from. That is a
convenience and never the citation.** A reader outside this ecosystem cannot resolve it — published
history is authored fresh at the release boundary, so an internal SHA points at nothing for them.
**The per-document sha256 in the same manifest is the anchor**, it is reproducible with `sha256sum`,
and a snapshot whose commit line rots is still fully verifiable through it.
