# STATUS — entity-system-conformance

**The rolling status of the instrument.** One file, kept current, written for someone deciding
whether to rely on it. **Every number here is measured, and the ones that flatter us are marked.**

*Current as of 2026-10-01. First public release: `0.8.3`, cut 2026-09-22 — everything in this
repository became public at that release and none of it had been published before.*

⚠ **A version number here is not a coverage claim.** It tracks the surface named under *the public
surface* in the contributor guide — requirement ids above all — and the figures below move
independently of it. **A release that lowers one of the ratchets has not broken anything.**

---

## The one-paragraph state

The requirement corpus exists and is real: **50 obligations authored from pinned specification
text**, each independently failable, each with a negative control. **Two independent suites** run
against real peers — one Python, one Rust, sharing no code, no codec, no cryptography and no
language — and the second was built by an author who had not read the first. **29 of the 50
requirements have been executed against real peers; 21 have not.** Against the protocol's core
floor of 98 obligations, **15 are covered.** This is an early instrument that is honest about its
own coverage, not a finished one.

## The numbers

| | | |
|---|---|---|
| Requirements authored | **50** | 15 bind a floor row · 8 await a floor-row split upstream · 27 bind a body obligation the floor does not list |
| Core floor covered | **15 of 98** | the rest is authoring not yet done |
| Executed against real peers | **29 of 50** | ratcheted down-only. A requirement nobody has run has not been shown to measure anything |
| Obligation separated from probe | **5 of 50** | the rest still fuse the two in one file; converting is per-file because a conversion that surfaces a second obligation is a finding, and a bulk pass cannot file one. ⛔ **At least one of the remaining 45 is blocked on an unresolved format question, not on effort** — see below |
| Suites | **2** | `py-prototype` reaches 29 requirements, `rs-conformance` reaches 3. ⭐ **The gap is not a property of the second suite:** it reaches **3 of the 3** obligations that were separated from a probe when it was written, which is all of them. A suite may only implement a separated obligation — otherwise it would either copy the first suite's assertions or fork the obligation into two homes, and both defeat the reason for having two. **The binding constraint is the row above, in the corpus, not in either suite** |
| Measured by **both** suites | **3** | where the joint coverage is genuinely two instruments deep |
| Checks re-read against the obligation they measure | **9 of 32** | the other 23 are not claimed wrong — nothing has established which version of the rule they implement |
| Spec snapshot pinned | `v0.8.3.19` | taken at the minor boundary, matching upstream at the time of writing. **43 of 50 requirements cite text that moved** under it and are *unverified* — not wrong, not right — and **26 of the 29 a suite executes** are among them. That is measured per requirement, not estimated from a count of files |
| Peers driven | **42 declared · 8 citable** | ⚠ **two lineages, not forty-two** — see below. The eight are seven peers of one generated cohort plus one independent implementation. **The hand-exclusion is gone:** the two peers whose source was uncommitted when they ran were re-measured against committed bytes, and two peers excluded for a year-old build failure were re-attempted and now build. ⛔ **And all of them returned the same result** — which is what one generated cohort is expected to do, and is the reason the next row is the one that matters |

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

**The pinned specification moved up a minor version, and for the first time we can say which
requirements that invalidates rather than how many files are old.** The snapshot contract always
promised that a moved section leaves a requirement *unverified* — not wrong, not right — and that this
makes the re-read "a worklist with a number on it". There was no worklist: the honest state was recorded
as a count of files sitting at an older pin, which says nothing about which of them depends on text that
actually changed. Those differ by an order of magnitude — a requirement citing a byte-identical section
is re-pinned by editing one field.

So the comparison is now a tool and runs in the standard lint: for every requirement it extracts the
sections that requirement itself names, pulls each from both snapshots, and compares bytes. At this
boundary **7 of 50 are unchanged and 43 cite text that moved** — and the number that matters is that
**26 of the 29 requirements a suite actually executes** are in the second group, because a stale
requirement file is inert while a stale *check* returns a verdict indistinguishable from a good one.
⚠ **Unchanged is not still-correct:** the tool compares the sections a requirement cites, and a
requirement can be falsified by a section it never cited.

⛔ **Building the tool found two defects in the tool.** Its first version attributed every section to one
document per requirement, so a governing guide's section and a second specification's section were both
reported as dangling citations of the main document — citations that had never lived there. Then a
section that no snapshot has ever contained was reported as newly broken by the boundary, charging a
pre-existing authoring slip to the re-pin. Both are now distinct reported states, and the second is a
real finding about the corpus rather than about the move. **A worklist that invents work is worse than
no worklist.**

**Three obligations about a peer's maximum inbound message size now produce verdicts instead of
reporting "did not run", and none of them needs the operator to tell us the limit.** The
specification is deliberate that the value is a deployment's choice and not a constant, so a
requirement demanding it as an input was asking the run to supply something the specification
declines to pin — and the one value on offer was the reference cohort's. The governing conformance
guide says the probe should *discover* it, and the mechanism is in the requirement itself: the refusal
is owed before the message is buffered, so a probe can **state** a size in the framing header and send
no body. Four bytes per attempt, a few attempts, and the limit is recovered and confirmed from both
sides. ⚠ **The signal had been in our own output, unscored, for three weeks** — the instrument printed
the refusal next to the verdict that said the measurement was impossible. **An unscored witness is
what a check prints when it half-knows the answer**, and a requirement that declares something
unmeasurable stops anyone looking at it.

**Re-reading those requirements against the current snapshot also found a change in the specification
that nobody was looking for:** the shape the refusal must take moved from a recommendation with a
permitted alternative to a requirement with a discretionary ending, so a message is now owed in every
case and only the disconnect afterwards is the peer's choice. The verdict did not change; the
authority for it did, and the authority is the half that moved. **47 of 50 requirements are still
read against the older snapshot**, and this is the rate to expect from the rest.

**The validator gained a third state for obligations that can be confirmed but not refuted** — see
item 11. It is enforced more strictly than the existing "no observable surface" state rather than
beside it: such a requirement still owes a positive witness and a control that can fail.

**Both suites now run against real peers through the same launcher, and the second one had never
done so.** It reaches three obligations and was measured on five peers of a generated cohort plus one
independent implementation. The reason it had not run was three defects in how it is built and
invoked, none of which was visible from reading it: a build guard that refused the only environment
capable of producing the binary, because it tested for two spellings of *health* rather than for the
defect — four lines below a comment correctly forbidding exactly that; a preflight check whose body
was empty, so the condition it existed to catch could never fail it; and an unrecognised flag that
the standard launcher always passes, which made the suite exit without scoring anything on every peer
while the launcher recorded a clean exit code. **A rule stated correctly beside code that violates it
reads as compliance**, and an instrument that refuses to start is indistinguishable from one that ran
and found nothing unless something insists on the difference.

**The first measurement produced by all this is a disagreement, which is the product.** Two
obligations fail one implementation — duplicate map keys accepted where the encoding rules make them
an error that must be rejected, and the self-describing CBOR tag accepted wrapping a frame payload
where the same document says that tag must not appear in wire messages at all. Both held their
negative controls. **The reference instrument has no check for either**, searched over its whole
executed set and stated as a bounded negative: its encoding category is six checks and none of them
concerns tags or duplicate keys. The five cohort peers pass both. One of the two is a clean
implementation defect; the other turns on which error code the specification pins at the envelope
level rather than inside a data field, and that is a question to ask rather than a verdict to record —
resolving it by re-scoring our own check is the failure mode the three-way triage exists to prevent.

**And the next batch is now measured instead of estimated.** Joining the two instruments by
requirement id across the four categories where they overlap: the reference instrument executed 51
checks, 16 join to an obligation one of our suites ran, and **35 have no obligation here at all.**
Seventeen of those 35 are one surface — the handshake and authenticate exchange — which is both the
largest gap and the cheapest to close, because it is coherent rather than scattered. Separately, more
than half of a core-profile run is a single table-driven type floor against which we hold nothing, so
the genuinely interpretive surface is far smaller than a raw check count suggests.

⚠ **Two of the six peer measurements are not citable and are excluded from every number above.**
Their source trees held uncommitted changes at the time they were measured, so the verdicts are
against work in progress rather than against committed bytes. **Nothing in the tooling could say
so** — it reports that peer's identity as unknown, which is honest, while the question is answerable
directly from the peer's own tree in one call that nothing makes. A verdict whose subject cannot be
named is not evidence, and recording it beside verdicts that can is how a cohort number becomes
wrong. Closing that is the open piece.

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

⭐ **The next concrete batch is item 9, and it displaced the one that stood here before.** The gap
between the two instruments is now joined by requirement id and counted rather than guessed, and it
names one coherent surface — the handshake and authenticate exchange — as the largest and cheapest
thing missing. **Item 7's twelve authored-but-never-run obligations remain real and are now second**,
because authoring against a measured gap list costs less per obligation than authoring from a blank
page, and because two of the twelve turned out to be blocked on the harness rather than on the
specification (item 10).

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
9. ⭐ **Thirty-five checks the reference instrument executes have no obligation here**, across the
   four categories where the two overlap — and seventeen of them are the single handshake and
   authenticate surface. **This is the next authoring batch**, it is measured rather than estimated,
   and it is re-derivable on demand rather than being a list that goes stale. Separately and larger:
   the type floor is more than half of a core-profile run, is table-driven, and has nothing against
   it — one obligation plus one data table.
10. **A verdict can be recorded against a peer whose source was uncommitted at the time**, and
   nothing refuses it or marks it. The peer's identity is reported as unknown for most of the cohort,
   which is honest, while the question is directly answerable from that peer's own tree. Two of this
   cycle's six measurements are void for exactly this reason and were excluded by hand. **Excluded by
   hand is not a control.**
11. ⭐ **A binding requirement has a direction that cannot be failed, and nothing above it says so.**
   The specification requires a peer's maximum inbound message size to be *finite*. A peer that
   enforces one can now be **shown** to — the probe states a size, is refused, states one byte less
   and is not, and the pair exhibits the bound. The opposite is not observable: the framing states a
   size in four bytes, so a peer whose bound sits at or above that ceiling accepts exactly what a peer
   bounded exactly at the ceiling accepts, allocates the same maximum, and is conformant by the
   clause's own words. **So the requirement can pass and can be inconclusive, and can never fail.**
   That is now declared in the requirement itself rather than left for a reader to infer, and the
   validator refuses a requirement in this state that does not name which direction is observable and
   what bounds the other. ⛔ **Whether the clause has any failing case at all on this transport is a
   question routed upstream, not one we may answer** — if it has none, the inconclusive verdicts it
   produces are charged against peers for something no peer can get wrong.

12. **A probe can measure the wrong bound and not say so.** Discovering the size limit costs a few
   connections; a peer that limits concurrent connections more tightly than message size will be
   measured by the first and reported as the second. One peer was taken down by an earlier, more
   expensive version of this probe. The cost is now small enough that it has not recurred, which is
   not the same as a guard against it, and no check warns when the two budgets are confused.

13. ⭐ **A peer that stops answering mid-run was being reported as "we could not look".** The
   instrument deliberately withholds a verdict when a connection cannot be opened, because an
   unreachable address is not an observation of any peer — and that guard is correct. But a peer that
   answered a minute earlier and refuses now **was serving and has stopped**, which is precisely what
   the specification forbids, and for three runs that scored as an absent measurement instead of a
   failure. Fixed. **The general shape is the one worth carrying: a guard that protects against
   blaming a peer for the network will, unmodified, also hide a peer that died.**

## How to check any of this

`make check` runs the gates and prints every ratchet. `make differential` joins the instruments by
requirement id and lists every check the reference oracle ran for which this repo has no
requirement at all — that list, not the agreement, is the next batch's worklist. `docs/CLI.md` has
the rest.
