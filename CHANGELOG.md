# Changelog

All notable changes to this project are documented here.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

**A cut from here must choose a new number.** `0.8.3` is already published, and the published surface
below has moved since it. The number is not chosen here — it follows from the breaking verdict when a
release is actually cut.

**Breaking:** **yes — the suite contract.** The verdict document a suite built under the contract writes
is now keyed by **check-set item id** (`item_id`) rather than requirement id, and is written as CBOR
diagnostic notation plus its canonical CBOR (`-out <stem>` → `<stem>.diag`, `<stem>.cbor`) rather than
JSON (`--json-out`). The contract was declared and not ratified, and its field names were kept still
where they could be; these two could not, because the thing they named was replaced. **The two existing
suites are unchanged** and still accept their old flags and write their old document. They retire with
the requirement corpus.

**And the next removal will be breaking too.** The requirement corpus under `requirements/` is
**deprecated**: it is superseded by a check-set document per specification, written in the specification
corpus's own conformance-item format, and it will be removed from the tree after one final re-read. The
release carrying that removal will say so. Its requirement ids are retired, never reissued; no
requirement id changed meaning in this cycle.

### Added

- **The core check set** — `checkset/entity-core-protocol/CHECK-SET-ENTITY-CORE-PROTOCOL.md`, version 0.6
  DRAFT: 152 conformance items over the core profile's first group (the channel, the bindings and the
  session), each with its expected outcome, a negative control, and the section of the specification it
  is read from. It is the definition a suite implements and the authority over every suite built from it.
  Item ids take the specification's `CORE-*` form. It reads `ENTITY-CORE-PROTOCOL` 0.8.4, pinned by
  digest; a findings section lists where the specification does not decide an item. Moving from 0.8.3.41 to
  0.8.4 changed the expected outcome of thirteen items, widened or narrowed nine, and re-quoted seventeen; one
  item, `CORE-CHAIN-SIGNATURE-FROM-STORE-1`, now expects the opposite outcome, because 0.8.4 verifies a
  request's chain from what the request carries. The pinned 0.8.4 is the released text, which folded one
  amendment under the same number (before establishment, only the session's first `authenticate` is
  answered, and a refused session must end within a declared deadline): eleven items re-quoted with no
  outcome changed, and one item added, `CORE-CONNECT-REFUSED-DEADLINE-1`.
- **The suite recipe** — `docs/RECIPE-SUITE.md`: how to build an independent suite in any language from
  the check set and the pinned specification alone, and what it must emit.
- **`suites/py-entity-core-protocol`** — the first suite built from the check set (Python standard
  library only, written from scratch by an author given only the recipe). It drives a peer as a client
  over the `plain` binding.
- **A peer harness and an item-keyed comparison**: `tools/peer-run.py` builds and runs each peer under
  test in an isolated container with no network, under a declared posture, recording the peer's
  identity; `tools/item-differential.py` joins a suite's results to a second instrument's, row by row on
  *(item, check)*.
- **Specification snapshots `entity-core-protocol` 0.8.3.40, 0.8.3.41 and 0.8.4**, each the whole normative
  `specs/` tree with a sha256 per file.

- **A check that compares this repository's version against the version already published**, and
  refuses when published files have changed while nothing records it. Everything that existed before
  compared this tree's version numbers only to each other, which cannot answer *"is this number
  already on the shelf?"* — that fact is not in the working tree. It never chooses the next number.
- **A discipline clause for enumerators, and the reasoning for it**, in the published discipline
  charter: a negative result is claimed only over a region that could have contained the positive,
  and **the region a scanner covers is itself a claim** — so the bound it searched is stated in its
  output when it is written, not after that bound has failed.
- **The host contract is stated** in the contributor guide rather than referred to: `make`, `podman`
  and `python3`, plus the two things it previously did not say and a reader discovered by failing —
  the first build needs network access, and the bundled interpreter is pinned to one architecture.

### Changed

- **The suite contract** (`docs/DESIGN-THE-SUITE-CONTRACT.md`): keyed to item ids, verdicts in `.diag` and
  canonical `.cbor`, durations as integer milliseconds — see *Breaking* above.

### Deprecated

- **The requirement corpus and its file format.** The format was this project's own, where the
  specification corpus already defines a conformance-item form. And the files were written against a
  protocol revision whose session handshake has since been retired, so neither existing suite can open a
  session with a current peer. The replacement is one check-set document per specification, starting with
  the core protocol, and suites built from that document alone. The contributor guide and the status
  page describe the reset.

### Fixed

- **The check that compares this repository's version with the published one could fail without saying
  why.** When the last file to have changed since the published release was a new file, a loop's exit
  status ended the check before it printed anything, so it refused with no reason given — a refusal that
  cannot be read is not distinguishable from a crash. It now reports its result in that case too.
- **The Rust suite could not be built inside a container, which is the only place the host contract
  allows it to be built at all.** Its build refused the binary on a static-linkage check that tested
  for two spellings of *health* instead of for the defect — so it passed on a host with a system Rust
  toolchain and rejected a correct static binary in the musl image that is the only kind able to
  produce one. The check now refuses on an actual shared-object dependency, which is
  spelling-independent. A second check in the same script, written to catch a missing build target,
  **had an empty body and could not fail**; it now tests whether that target's standard library is
  actually installed and says what it found. Neither was reachable by reading: the first reports
  success on the wrong machine and the second reports nothing anywhere.
- **The Rust suite rejected a flag the standard launcher always passes**, so it exited without
  scoring on every peer — and because the launcher ignores the exit code, that refusal was recorded
  as a clean run that produced no results. The flag is now accepted for launcher compatibility and
  **its irrelevance is stated on stderr** rather than passed over, because a surface that was never
  measured must not be readable as a surface that passed.

- **The inbox scanner dropped recipients from an addressee field that wrapped onto a second line.**
  A `To:` field is prose written by many hands, and one long enough to need two lines had every name
  on the continuation silently discarded — so a document addressed to this repository could be
  reported as addressed to somebody else. The parse now reads a field with its continuation lines.
  **The direction of that error is the whole problem:** over-listing a document costs a reader a
  minute, while under-listing one loses the request inside it and prints exactly like a clean result.
- **The same scanner enumerated only the directories immediately below each search root**, so a
  repository nested one level further down could never be found however it was addressed. The search
  depth is now explicit, recursed, and **printed on every run** — a bound nobody can see is a bound
  nobody can check.

## [0.8.3] — 2026-09-22

**The first public release of this repository.** Nothing below has been published before, so all
of it is new to anyone outside it.

**Breaking:** no — this is the first public release. There is no earlier version of this repository
for anything to have been built against, and nothing that was public has been withdrawn. The answer
is written down rather than left to be inferred, because *"nothing can break when nothing exists
yet"* is the one release where the question never gets asked, and it is only worth anything if the
surface it is about has been named. It has: see **The public surface** in `AGENTS.md`. The short
form is that **a requirement id is the commitment** — allocated once, never renumbered, never
reused — and that the suite invocation contract is **declared and not yet ratified**, which is
stated as a limitation and not as a promise.

**What a version number here does not mean.** It does not track the specification's version, and
it is not a claim about how much of the protocol is covered. The coverage figures and the four
ratchets are printed on every run and move independently of it; a release that lowers one of them
has not broken anything. Each suite carries its own package version for its own lifecycle, declared
at the repository root so the difference is a statement rather than a discrepancy.

### Added

- **`requirements/` — the deliverable.** 50 requirement files over `entity-core-protocol`, each one
  independently failable, authored from the pinned specification text and stating both arms: what a
  conformant peer does and what a non-conformant one does. Every file carries a negative control,
  because a check that cannot be made to fail has not been shown to measure anything.
- **`spec-data/` — pinned specification snapshots**, sha256 per document, copied in and never
  edited. A requirement names the snapshot it was authored against, so a moving upstream makes
  re-reading a worklist with a number on it instead of a silent re-pointing.
- **Two independent suites.** `suites/py-prototype` (Python, standard library only) and
  `suites/rs-conformance` (Rust, `std` only, zero dependencies, static binary). They share no code,
  no codec, no cryptography and no language; the second was built by an author who had not read the
  first. Cryptography and canonical encoding are written from the RFCs rather than taken from a
  library the cohort already shares.
- **The requirement/item split.** A requirement is the obligation; an item is one suite's probe of
  it. Two suites join on requirement ids and share no assertions — shared assertions are shared
  bugs, which is the one thing two instruments exist not to have.
- **`make differential`** — joins runs from any two instruments by requirement id, and lists every
  check the reference oracle ran for which this repo has no requirement at all.
- **A declared peer set.** Membership is a rule, not a hand-typed list; a verdict records a peer's
  identity and whether it is certified by a run contract or merely pinned.
- **Declared posture.** Every verdict records the preconditions the run assumed, as data. Two runs
  under different postures are not a better and a worse number — they are not comparable
  measurements.
- **Four down-only ratchets**, printed every run: requirements no suite has executed · requirements
  whose obligation and probe are still fused · material relied on but unread · checks never re-read
  against the obligation they measure. They are lowered by doing the work, never by editing the
  number.
- **`docs/CLI.md`** — the build, run and comparison interface.
- **`make fmt`** — a Tier-1 verb that reformats nothing and prints the complete list of why. It
  says so out loud rather than exiting quietly, because a verb that prints nothing and succeeds
  cannot be told apart from one that ran and found no work.
- **`CONTRIBUTING.md`, `CODE_OF_CONDUCT.md` and `SECURITY.md`** — how to propose a change and the
  sign-off it needs, what is expected of people here, and how to report a security problem
  privately instead of in a public issue. They had never been written in this repository, which
  nothing noticed until the first release was prepared.
- **The repository states its own public surface** — what a version number here is a promise about
  and what it is not, in `AGENTS.md`. Without it, "breaking" has no referent.

### Changed

- **`AGENTS.md` is now orientation, and what this project has learned moved to `docs/agents/memory/`**
  behind an index, read on demand rather than in full. The file had grown past the point where
  every session pays to load it; the content was moved rather than cut.
- **Routing documents sent to another repository now live in `docs/outbox/`.** Discovery used to
  mean grepping filenames for your own name, which silently misses a document that named you
  differently and never finds one where you are only copied in.

- `requirements/<spec>/` and `spec-data/<spec>/` now mirror each other name-for-name, keyed to the
  specification's own name. The previous abbreviation collided with an unrelated term of art in the
  protocol and survived four working sessions because no gate can see a name; the mirror is now
  enforced by a gate.

### Fixed

- **The instrument that enumerates inbound documents was scanning one directory and reporting a
  clean result over the other.** When a counterpart moved their sent documents to a new location,
  the scan returned "none addressed to us" — which is byte-identical to a genuine clean scan — while
  that counterpart held 130. It now reads both locations, names any counterpart it could not scan
  rather than counting them as zero, and takes a list of search roots instead of one. Its self-test
  now plants a document in each location; every existing control had held, because the addressee
  parser was never the broken half.
- The canonical-CBOR map-key ordering rule in one of the two encoders (length-first, RFC 8949
  §4.2.3, not bytewise §4.2.1). Latent — every key in the corpus is text, where the two orderings
  provably coincide — and found by comparing the two implementations rather than by either one's
  own tests.
- An encoding vector in the specification's normative corpus that had been built over the wrong
  message since it was written, found by executing the corpus rather than reading it, and routed
  upstream.
