# STATUS — entity-system-conformance

**The rolling status of the instrument.** One file, kept current, written for someone deciding
whether to rely on it. **Every number here is measured, and the ones that flatter us are marked.**

*Current as of 2026-09-27. First public release: `0.8.3`, cut 2026-09-22 — everything in this
repository became public at that release and none of it had been published before.*

⚠ **A version number here is not a coverage claim.** It tracks the surface named under *the public
surface* in the contributor guide — requirement ids above all — and the figures below move
independently of it. **A release that lowers one of the ratchets has not broken anything.**

---

## The one-paragraph state

The requirement corpus exists and is real: **50 obligations authored from pinned specification
text**, each independently failable, each with a negative control. **Two independent suites** run
against real peers — one Python, one Rust, sharing no code, no codec, no cryptography and no
language — and the second was built by an author who had not read the first. **28 of the 50
requirements have been executed against real peers; 22 have not.** Against the protocol's core
floor of 98 obligations, **15 are covered.** This is an early instrument that is honest about its
own coverage, not a finished one.

## The numbers

| | | |
|---|---|---|
| Requirements authored | **50** | 15 bind a floor row · 8 await a floor-row split upstream · 27 bind a body obligation the floor does not list |
| Core floor covered | **15 of 98** | the rest is authoring not yet done |
| Executed against real peers | **28 of 50** | ratcheted down-only. A requirement nobody has run has not been shown to measure anything |
| Obligation separated from probe | **3 of 50** | the rest still fuse the two in one file; converting is per-file because a conversion that surfaces a second obligation is a finding, and a bulk pass cannot file one |
| Suites | **2** | `py-prototype` reaches 28 requirements, `rs-conformance` reaches 3 |
| Measured by **both** suites | **3** | where the joint coverage is genuinely two instruments deep |
| Checks re-read against the obligation they measure | **6 of 31** | the other 25 are not claimed wrong — nothing has established which version of the rule they implement |
| Spec snapshot pinned | `v0.8.2.26` | upstream is ahead; 47 of 50 requirements are authored against the older `v0.8.2.21` |
| Peers driven | **40 declared** | ⚠ **three lineages, not forty** — see below |

**Four down-only ratchets are printed on every run** and each names something *not* established:
requirements no suite has executed · requirements whose obligation and probe are still fused ·
material relied on but unread · checks never re-read against their obligation. **They are lowered
by doing the work, never by editing the number.**

## What is deliberately not claimed

- ⚠ **A peer count is not an independence count.** The 40 declared peers are 36 from one generated
  cohort, 3 composed by one tool, and 1 reference implementation — **three lineages.** A defect in
  a generator is dozens of correlated failures that read as dozens of confirmations. *Running more
  peers is more evidence at the layer where evidence is already cheap.*
- ⚠ **Agreement between two suites is the weakest signal here, not the strongest.** It is what
  shared lineage gives you for free. The disagreements are the product.
- ⛔ **Author independence between suites is not enforced by anything.** Language, dependency and
  codec independence are gated and have fired. Context independence is not, and is currently
  breached by the agent harness that injects this repo's operating guide before an author's first
  instruction. Measured exposure for suite 2 was small and is written up; the boundary was still
  breached. **The remedy — an injected guide carrying no recorded results — has now landed**, and
  it is a constraint on a file rather than a check: nothing enforces it, so it holds only as long
  as each session honours it.
- ⛔ **A verdict is only evidence with the digest of the obligation it scored.** One requirement's
  text moved twice in a single day, and three peers' recorded passes were against text that no
  longer existed. Every verdict now pins that digest.
- **Coverage of the extension corpus: none.** 26 extension specifications, no snapshot taken. Not
  blocked — sequenced behind the core floor.

## Recent movement

**A second suite exists, and the agreement was the least interesting thing it produced.**
`rs-conformance` — Rust, `std` only, zero dependencies, with SHA-256 and canonical CBOR written
from the published standards rather than taken from a library — was built from the brief, the
pinned spec text and three obligation files, by an author who read neither the first suite's source
nor its recorded results. On its first comparison the two suites agreed on both comparable rows
**and agreed on the outcome class, not merely the verdict** — two failures that the specification
requires to be scored separately because their remedies are opposite. A suite that collapsed them
would score every top-line verdict correctly and still be wrong.

**And it immediately found a defect in the requirement it was handed.** Its author opened the
snapshot that requirement itself declares, in a section that requirement itself cites, and found
the response code the requirement said was unassigned. Three review passes and a green gate suite
had missed it. The suite did not quietly re-score: it scored the shared obligation and emitted the
disputed part as a contested block keyed to the requirement id — which is the intended behaviour,
arriving from the direction that tests it.

**Seven gate defects surfaced in the same pass**, four reported by an author who edited no gate.
Gates written against one hand-written Python suite mis-fired the moment a compiled suite appeared:
one refused the author's declaration of what they had *not* read, one flagged a compiler's
generated output, and one applied a per-suite row floor that let a deliberately small second suite
drag the first below it. **No amount of reasoning about one suite would have found any of them.**

**The operating guide no longer carries recorded results, and the instrument that finds inbound
work was lying.** The guide that an agent harness injects before an author's first instruction was
also, historically, this repository's findings log — so a suite author was handed measured outcomes
before their first line of code. The measurements moved out to a companion set read on demand, and
the guide now carries rules and pointers: no requirement id, no verdict, no expected value, no
obligation digest. Separately, the tool that enumerates documents other seats have addressed to us
was scanning one directory and reporting a clean result over another that held 130 of them —
**"none addressed to us" and "I could not see where they write" printed the same sentence.** Both
were found by adopting a project-wide documentation standard and actually running its steps rather
than reading them.

**The first release went out, and then an audit found two holes that had been reporting clean.** The
tool that enumerates documents other projects have addressed to this one was reading a recipient list
**one line at a time**, so a list long enough to wrap dropped every name after the first line — and
this repository was one of the names dropped. It was found by a person reading the document, eight
days late, not by the tool. Separately the same tool searched **only the directories immediately
below each search root**, so a repository nested one level further down could not be found however it
was addressed; one active project sits exactly there. **Neither failure cost anything, and that is
the uncomfortable part** — the requests in the document that went missing had already been satisfied
here independently. *The outcome was luck; the blind spot was structural.*

Both are now the same rule, and it is the one this project keeps relearning: **the region a search
covers is itself a claim, so the bound it searched — path, root, depth, or how much of a field it
read — is printed in its output, written down when the search is written, not after that bound has
failed.** A search keyed to a path goes blind when something moves; one keyed to a line goes blind
when a field needs two. **Every one of them prints the same sentence as a genuine clean result**, and
no amount of correctness in the part that classifies what it found will detect it.

**And a third gap, at the release boundary itself:** every version check here compared this
repository's version numbers *to each other*, which cannot answer *"is this number already
published?"* — that fact is not in the working tree. A check that reads the published version now
exists, and it refuses when published files have moved while nothing records the change. It never
chooses the next number.

## Open, in priority order

⭐ **The next concrete batch is item 7**, and it is the one that moves the headline figure: twelve
requirements are authored, unblocked and never run. *"Twelve"* is measured rather than asserted — of
the twenty-two no suite has executed, four await a split that is upstream's to make, four are blocked
on a question parked with another project, and two are recorded as disputed. **The remaining twelve
have nothing in front of them.**

1. **Rewrite the moved-out guidance for an outside reader.** It is a straight move today, so it
   still speaks in this project's internal shorthand and is deliberately not published; a file that
   becomes a clean read for a stranger gets published as it is rewritten.
2. **Re-author the contested requirement against the current snapshot and re-measure it** on the
   peers that scored it.
3. **One requirement was measured before the handshake** rather than on an established connection
   as its own text states — re-run in the stated position.
4. **No verdict exists for *observed but not scoreable*.** One requirement emits a skip instead,
   and a skip counts as a failure — so the instrument currently misreports a case the
   specification explicitly says must not be asserted on.
5. **The generated peer cohort is mostly unrun** by the second suite.
6. **Nothing triggers a re-pin when the specification moves.** Every artifact here is pinned to the
   one above it and none is pinned to the top.
7. **Twelve requirements unblocked by a recent ruling** are authored but not yet executed —
   **the figure re-measured 2026-09-27 and it holds.** This is the next batch.
8. **Nothing refuses a fall in the number of projects this repository looks at for inbound
   documents.** A seven-project drop went unnoticed for five days because the only record of the
   earlier figure was a sentence in a working note. The search bound is now stated in the output on
   every run, which makes the drop *visible*; **it does not make it refusable**, and a floor that
   does is the open piece.

## How to check any of this

`make check` runs the gates and prints every ratchet. `make differential` joins the instruments by
requirement id and lists every check the reference oracle ran for which this repo has no
requirement at all — that list, not the agreement, is the next batch's worklist. `docs/CLI.md` has
the rest.
