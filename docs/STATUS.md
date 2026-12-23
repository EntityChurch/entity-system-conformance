# STATUS — entity-system-conformance

**The rolling status of the instrument.** One file, kept current, written for someone deciding
whether to rely on it. **Every number here is measured, and the ones that flatter us are marked.**

*Current as of 2026-12-22, for release `0.8.5`. First public release: `0.8.3`, cut 2026-09-22; `0.8.4` was cut
2026-12-03.*

⚠ **A version number here is not a coverage claim.** It names the Entity Core Protocol release the check set reads,
and coverage figures move independently of it.

---

## The one-paragraph state

**Two deliverables exist, and the first has been measured item by item against the reference oracle at the current
core text.** The first is **a check-set document for the core protocol**
(`checkset/entity-core-protocol/CHECK-SET-ENTITY-CORE-PROTOCOL.md`, 0.12, draft): an implementation-agnostic statement,
item by item, of what a core peer must answer, read from `ENTITY-CORE-PROTOCOL.md` **0.8.5**, the protocol's release text, and the specification's
own conformance-suite document (1.4), each item citing the section that states its rule, its expected outcome and its
negative control. It states what the text requires and nothing about any other instrument. The second is **a
repeatable way to build an independent suite from that document alone**, in any language (`docs/RECIPE-SUITE.md`).
One suite has been built from it. Run beside the reference oracle on the three ground-up implementations at their
current builds, **the suite has an item for every core check the oracle runs that the pinned text can decide: 593 of
596, agreeing at every peer, with no disagreement**. Agreement counts only an item that does what the check does and is
shown able to fail a peer that breaks the rule. The other 3 wait on the specification. **That is one suite lineage**,
so the agreement is not independent confirmation of anything (see *What is deliberately not claimed*).

## The numbers

| | | |
|---|---|---|
| Check-set items | **376** | in 21 sections: the channel, the bindings and the session; authorization, signatures, chains, revocation, the capability handler and multi-granter roots; type publication, handlers, the tree handler, declarations, bounds and namespaces, the frames' algorithm agility, and many requests on one session. Eight more ids are retired in place, never reissued |
| Open questions where the specification does not decide an item | **18** | each in the document's §4 with the quotes and the readings; an item it blocks is scored `inconclusive` on that arm until the text decides |
| Items implemented by the one suite built from the document | **366** | Two independent suites per item is the bar, and no item has met it yet |
| Peers that suite has run against at this text | **3** | the three ground-up implementations, three lineages. The generated peers are measured when their build for this text is published |
| Reference-oracle checks in the core profile | **596** | what the oracle runs under `--profile core` that tests the peer and the core protocol: its self-tests, its checks of types outside the core's 54-type floor, and its checks whose subject is an extension are not counted |
| — agreeing with an item, at every peer | **593** | ⚠ one suite lineage against one oracle |
| — the two instruments disagree | **0** | |
| — waiting for the specification | **3** | 2 test an obligation the text defines no way to observe, and the oracle reports them inconclusive at every peer too; 1 tests a state, a peer whose floor and policy give the other end nothing, that neither instrument can build at a peer that serves |
| — no item yet | **0** | |
| Items with no counterpart in the oracle | **59** | in the document, not yet run as peer results |
| Spec snapshot pinned | `v0.8.5` | the core's release text |

**How a number here is made.** One declared run, `tools/parity-run.py` over the peer set in `tools/parity-run.diag`,
from committed inputs: each peer is started fresh under its owner's sign-off posture for each instrument, the oracle
must report no failure at any peer, and every verdict must have read the same committed check set. A run that fails
any of these is refused, not scored.

## What is deliberately not claimed

- ⚠ **Agreement with the reference oracle is not correctness.** The suite was compared with the oracle while it was
  being repaired, so where they agree it may be for a shared reason. The comparison is useful for where they
  **disagree**. Where an item reads the text differently from the oracle's check, the item keeps its own reading as a
  separate arm, so the difference shows rather than being absorbed.
- ⚠ **A peer count is not an independence count.** What a configuration of suites and peers can
  prove depends on how many independent **lineages** it spans, not on how many members. A generated
  cohort is one lineage however many languages it covers.
- ⛔ **Author independence between suites is not enforced by anything.** It holds by constraint on
  what an author is handed, not by a check.
- **The generated peers are not in these figures.** Until their build for this text is published, the figures cover
  three peers.
- **Coverage of the extension specifications: none.**

## Next, in order

1. **A second suite, in another language, from the recipe alone**, by an author who has read nothing else. The recipe
   is finished when doing this is routine.
2. **The 3 checks waiting on the specification**, as the text decides them, and the 59 items with no counterpart in
   the oracle, run as peer results.
3. **The generated peers**, at their published build for this text.
4. **Archive the superseded requirement corpus** and the two suites written for it.

## How to check any of this

`make check` runs the build, the unit tests (the codec against the specification's encoding vectors,
Ed25519 against RFC 8032) and the gates, including the comparison tool's own planted-row self-test.
`docs/CLI.md` has the rest.
