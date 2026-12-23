# STATUS — entity-system-conformance

**The rolling status of the instrument.** One file, kept current, written for someone deciding
whether to rely on it. **Every number here is measured, and the ones that flatter us are marked.**

*Current as of 2026-12-09. First public release: `0.8.3`, cut 2026-09-22; `0.8.4` was cut 2026-12-03.*

⚠ **A version number here is not a coverage claim.** It tracks the public surface named in the
contributor guide, and coverage figures move independently of it.

---

## The one-paragraph state

**Two deliverables exist, and the first has been measured item by item against the reference oracle at the current
core text.** The first is **a check-set document for the core protocol**
(`checkset/entity-core-protocol/CHECK-SET-ENTITY-CORE-PROTOCOL.md`, 0.10, draft): an implementation-agnostic statement,
item by item, of what a core peer must answer, read from `ENTITY-CORE-PROTOCOL.md` **0.8.4.14** and the specification's
own conformance-suite document (1.4), each item citing the section that states its rule, its expected outcome and its
negative control. It states what the text requires and nothing about any other instrument. The second is **a
repeatable way to build an independent suite from that document alone**, in any language (`docs/RECIPE-SUITE.md`, 0.2).
One suite has been built from it. Run beside the reference oracle on the three ground-up implementations at their
current builds, **the two instruments agree on 531 of the 576 core checks the oracle runs and disagree on none**, where
agreement counts only an item that does what the check does and is shown able to fail a peer that breaks the rule.
**That is one suite lineage**, so the agreement is not independent confirmation of anything (see *What is deliberately
not claimed*).

## The numbers

| | | |
|---|---|---|
| Check-set items | **335** | in 21 sections: the channel, the bindings and the session; authorization, signatures, chains, revocation, the capability handler and multi-granter roots; type publication, handlers, the tree handler, declarations, bounds and namespaces, the frames' algorithm agility, and many requests on one session. Eight more ids are retired in place, never reissued |
| Open questions where the specification does not decide an item | **20** | each in the document's §4 with the quotes and the readings; an item it blocks is scored `inconclusive` on that arm until the text decides. 37 earlier ones are now decided by the text |
| Items implemented by the one suite built from the document | **324** | Two independent suites per item is the bar, and no item has met it yet |
| Peers that suite has run against at this text | **3** | the three ground-up implementations, three lineages. The five generated peers are measured when their build for this text is published |
| Reference-oracle checks in the core profile | **576** | what the oracle runs under `--profile core` that tests the peer and the core protocol: its self-tests, its checks of types outside the core's 54-type floor, and its extension checks are not counted |
| — agreeing with an item, at every peer | **531** | ⚠ one suite lineage against one oracle |
| — the two instruments disagree | **0** | |
| — waiting for the specification to decide | **2** | one refusal code on which the text and a pending amendment differ |
| — no item yet | **43** | checks the oracle added recently; some test amendments the text has not folded yet, and those wait for the fold |
| Items with no counterpart in the oracle | **64** | run by the suite; nothing else scores them |
| Spec snapshot pinned | `v0.8.4.14` | the current core revision |

**How a number here is made.** One declared run, `tools/parity-run.py` over the peer set in `tools/parity-run.diag`,
from committed inputs: each peer is started fresh under its owner's sign-off posture for each instrument, the oracle
must report no failure at any peer, and every verdict must have read the same committed check set. A run that fails
any of these is refused, not scored.

## What is deliberately not claimed

- ⚠ **Agreement with the reference oracle is not correctness.** The suite was compared with the oracle while it was
  being repaired, so where they agree it may be for a shared reason. The comparison is useful for where they
  **disagree**, and for the checks the oracle runs that no item matched (43 today, listed above).
- ⚠ **A peer count is not an independence count.** What a configuration of suites and peers can
  prove depends on how many independent **lineages** it spans, not on how many members. A generated
  cohort is one lineage however many languages it covers.
- ⛔ **Author independence between suites is not enforced by anything.** It holds by constraint on
  what an author is handed, not by a check.
- **The generated peers are not in these figures.** Their build for this text is not yet published; until it is,
  the figures cover three peers, not eight.
- **Coverage of the extension specifications: none.**

## Next, in order

1. **Items for the 43 oracle checks with none**, where they test the folded text, and for the two conformance-suite
   vectors the check set does not yet carry; then the generated peers at their published build.
2. **A second suite, in another language, from the recipe alone**, by an author who has read nothing else. The recipe
   is finished when doing this is routine.
3. **Archive the superseded requirement corpus** and the two suites written for it.

## How to check any of this

`make check` runs the build, the unit tests (the codec against the specification's encoding vectors,
Ed25519 against RFC 8032) and the gates, including the comparison tool's own planted-row self-test.
`docs/CLI.md` has the rest.
