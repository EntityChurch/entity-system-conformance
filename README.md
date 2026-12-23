# entity-system-conformance

**The independent conformance instrument for the Entity Core Protocol** — a neutral,
language-agnostic statement of what the protocol requires, and **as many independently built test
suites over it as we care to build.**

This repo exists to answer one question that nothing else in the ecosystem can:

> **When a test says a peer is wrong — is the specification wrong, is the implementation wrong, or
> is the test wrong?**

Exactly one of the three is true every time, which is what makes the question decidable. But a
single oracle cannot tell you which, because every check it runs is scored by the same judgement
that wrote the check — **its own errors are invisible by construction.** And an oracle's bug does
not stay in the oracle: every implementation is fixed until it passes, so the bug becomes the
observed behaviour of the whole cohort, and then it is indistinguishable from the protocol.

**The thing this exists to prevent is one implementation's mistakes being canonicalized as the
standard.**

---

## The shape

```
checkset/<spec>/   ← THE DEFINITION. One check-set document per specification: conformance
                     items in prose, each a single independently failable obligation with
                     its setup, drive, expected outcome and negative control. No code.
suites/<name>/     ← independent implementations of that document. Different languages,
                     different authors, built without reading each other.
spec-data/<spec>/  ← the released specification text the check set reads, pinned by
                     sha256 per document. Copied in, never edited.
postures/          ← the grants a peer under test runs with, declared as data.
```

**The check-set document and the suites are separate objects on purpose.** One neutral statement
of each obligation, many independent probes of it: two suites that shared a probe would share its
bugs, and not sharing bugs is the entire reason there is more than one.

Each item carries the id the specification uses for it and, where one exists, the name of the
existing reference oracle's check that measures the same thing. Every result a suite emits is keyed
to an item id, so two instruments can be joined item by item. *"Instrument A passes and instrument
B fails"* is unanswerable. *"We disagree about `CORE-AUTHN-PROOF-ROLE-1`"* has an owner.

## How a disagreement is used

**A disagreement between two instruments is the product, not a defect.** When two suites differ on
one peer, exactly one of three things is true, and finding out which is the work:

| | Outcome |
|---|---|
| **Specification gap** | the specification was ambiguous — it goes upstream, and the spec gets refined |
| **Implementation bug** | the peer is wrong — it goes to the peer's owner |
| **Check bug** | one of the two suites is wrong — fix it, in both if the gap is shared |

**A disagreement is never resolved by re-running it.** A rerun is what you do to a flaky
measurement. This is not a flaky measurement; it is two judgements differing, and the difference is
the information.

## Where it stands

| | |
|---|---|
| Specification read | Entity Core Protocol **0.8.4.18**, a revision of the text after its 0.8.4 release, core profile. The check set names the version and sha256 of every document it reads |
| Check set | `CHECK-SET-ENTITY-CORE-PROTOCOL.md`, version 0.11, DRAFT. Items in 21 sections cover the core profile: the channel and the session, authorization and capabilities, the tree and handlers, type publication, encoding, resource bounds and the rest |
| Suites | `py-entity-core-protocol` (Python 3.12, standard library only, written from scratch), built by an author given only the check set and `docs/RECIPE-SUITE.md` |
| Run against | the three ground-up implementations, three lineages, each in an isolated pod under a declared posture, beside the existing reference oracle on the same builds. The generated peers are measured once their build for this text is published |

Coverage is reported per section and per category, as a table of items written, run and agreeing,
never as a percentage. The current table is in `docs/STATUS.md`.

The earlier requirement format under `requirements/` is superseded and retired in place: its ids
are never reissued, and it leaves the tree in a release whose changelog says so.

## The method is most of the deliverable

**A test suite is easy to write and hard to believe.** A check that has never been made to fail, a
number produced under preconditions nobody wrote down, a second opinion that read the first one's
answers — each of those produces output indistinguishable from a measurement. So the process here is
not overhead around the work, and it publishes for the same reason the check set does: **so you can
check it instead of taking our word for it.**

- **Every item carries a negative control**, and every gate ships a self-test that plants a
  defect and asserts the gate refuses it. *A check that cannot be made to fail has not been shown to
  measure anything.*
- **The inputs that decide an outcome are declared as data** — the posture a run assumed, the peer
  set it ran against, and the sha256 of the obligation text each verdict scored. Every one of those
  was, somewhere in this ecosystem, an input chosen once by one party and never written down.
- **A rule gets to exist here only after it has bitten twice, and only with an enforcement point.**
  Speculative rules are removed if they have not earned themselves.
- **Coverage is a table, never a percentage** — items written, items run against real peers, items
  on which two instruments agree. The gap between those columns is the honest half of every number
  here.

`docs/PROCESS.md` is the whole of it; `docs/DISCIPLINE-CHARTER.md` is the rules themselves.

## Published early, on purpose

**This is not a finished instrument and nothing here pretends otherwise.** It is published now
because it is the piece the rest of the architecture leans on, and being examined is worth more than
being finished quietly. One suite lineage is not independent confirmation of anything, and
`docs/STATUS.md` says, beside every number, what that number does not claim. **Where a claim here is unverified, it says so.**

## What this repo never does

- **It never ships a peer.** The moment it does, it is writing its own exam. A behaviour no
  available peer provides is a **finding routed to that peer's owner**, not a build task here.
- **It never authors the specification.** It states what the spec requires; it does not decide it.
  An ambiguity is routed upstream. An item invented here is a requirement nobody agreed to,
  and a suite that passes it proves nothing.
- **It never transcribes another instrument.** Requirements come from the specification text. A
  reference oracle is a source of *coverage questions* — *"it tests this; is there an item for
  it?"* — and never a source of expected values.
- **It is not the only scorer.** The existing reference oracle stays, permanently. Two instruments
  are worth their cost only if both run and disagreements are adjudicated by a third party.

## Reading order

| | |
|---|---|
| `checkset/entity-core-protocol/CHECK-SET-ENTITY-CORE-PROTOCOL.md` | the definition — what a conformant peer must do, item by item |
| `docs/RECIPE-SUITE.md` | how a new, independent suite is stood up from that document alone |
| `docs/DESIGN-THE-SUITE-CONTRACT.md` | how a suite is invoked and what it emits |
| `docs/MODEL-THE-MEASUREMENT-STACK.md` | who measures whom, and where the regress actually stops |
| `docs/PROCESS.md` | how this repository works |
| `docs/CLI.md` | the `make` targets — build, test, run, compare |
| `docs/STATUS.md` | where the work is now |

## Build

The host needs **`make`, `podman` and `python3`** — nothing else, and nothing is installed on it.

```
make help       # every target, printed from the Makefile itself
make check      # build + test + lint — the single verb to run before believing anything
make build      # the prototype suite -> output/bin/py-prototype (pinned interpreter, bundled)
make test       # the codec against the specification's own vector corpus; Ed25519 against RFC 8032
```

`make check` on a fresh clone takes about fifteen seconds once the first build has cached its downloads, and
needs no other repository present.

⚠ **The first `make build` reaches the network once** — it fetches a pinned standalone CPython and
a pinned base image, and caches both under `output/cache/`; every later build is offline. The
interpreter is pinned to `x86_64-unknown-linux-musl`, so on another architecture override
`PYRT_URL`.

⚠ **`make help` opens with a `COULD NOT LOOK` line about a peer roster.** That is correct and
deliberate: the peer set is expanded against a live roster in a neighbouring repository, and an
absent roster has to say *could not look* rather than quietly resolve to an empty set that reads
like a real answer. Nothing is wrong, and `build`, `test`, `lint` and `check` all run without it.
Only the targets that drive real peers need those repositories.

`docs/CLI.md` has the run path: pointing a suite at peers, and joining two instruments' results by
item id.

**Licence:** Apache-2.0 (`LICENSE`) for this repository's own work — the check set, the suites and
the tooling. Contributions carry a DCO sign-off.

⚠ **`spec-data/` is vendored, not ours.** It holds unmodified copies of the protocol specification,
pinned so that every item can name the exact text it was read from. That text is another
project's work under its own terms — the upstream licence files and a `PROVENANCE.md` sit beside it,
and the authoritative version is upstream, not here.
