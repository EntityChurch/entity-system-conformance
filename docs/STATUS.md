# STATUS — entity-system-conformance

**The rolling status of the instrument.** One file, kept current, written for someone deciding
whether to rely on it. **Every number here is measured, and the ones that flatter us are marked.**

*Current as of 2026-11-28. First public release: `0.8.3`, cut 2026-09-22.*

⚠ **A version number here is not a coverage claim.** It tracks the public surface named in the
contributor guide, and coverage figures move independently of it.

---

## The one-paragraph state

**The project has been reset to two deliverables. The first now exists in part; the second does not yet.**
`checkset/entity-core-protocol/CHECK-SET-ENTITY-CORE-PROTOCOL.md` (version 0.1, draft) holds **136 items for the
channel and the session**, written against `ENTITY-CORE-PROTOCOL.md` 0.8.3.40, and **37 places where the
specification does not decide an item**, each sent to its authors. **No item has run yet**, so none of them is
evidence about any peer. The first
is **a check-set document for the core protocol**: an implementation-agnostic statement of every check a
core peer must pass, written in the specification corpus's own conformance-item format, with each item
naming the rule it drives, its expected outcome and its negative control. The second is **a repeatable
way to build an independent test suite from that document alone**, in any language, whose results can
be compared check by check with the reference oracle's. Until now this repository expressed
requirements in a format of its own design. That format is **superseded**: it duplicated what the
specification corpus already defines, and it was written against a protocol revision that has since
been rewritten. **Today no suite here can open a session with a current peer**, because both drive the
session handshake the protocol retired. So nothing above the session layer is currently measured here.

## Why the reset, stated plainly

- **The requirement format was ours, not the specification's.** A neutral instrument that invents its
  own way of stating requirements is one step from inventing requirements. The corpus has a
  conformance-item form, and it now applies to the core specification too.
- **The pin fell behind, and the protocol moved under it.** Most requirement files cite text three
  releases old, and the session handshake their probes use no longer exists.
- **Effort went into the apparatus rather than the measurement.** The repository accumulated far more
  gating and process than checks that run against a current peer. The round is now measured by items
  that run, and the gate set is frozen until they do.

## What carries forward

- **The suite contract's verdict document**, one result per item, keyed for comparison with the
  reference oracle.
- **The comparison tool** that joins two instruments' results and lists every oracle check with no
  counterpart here.
- **The principle that a suite is built from the definition alone**, by an author who has read nothing
  else. One such suite was built, and it stands as the pattern.
- **Every finding already made.** Among them: a reference peer accepting two wire inputs the encoding
  rules require it to refuse, which the reference oracle does not check; a generated peer whose whole
  process exited when a client disconnected, now fixed by its owner; and a defect in the
  specification's own vector inventory, now confirmed and filed upstream.

## The numbers

| | | |
|---|---|---|
| Check-set items written | **0** | the document does not exist yet |
| Core-profile categories to cover | **17** | as the architecture seat counts them. ⚠ The oracle's register flags **15**, and two of the 17 declare their checks only at run time. The discrepancy is raised upstream, not resolved here |
| Oracle checks declared in core-profile categories | **289** | declared, not executed. Parametric checks expand when run, so the executed set is several times larger. **Always say which count** |
| Suites that can open a session with a current peer | **0** | both existing suites drive the retired handshake |
| Superseded requirement files | **50** | to be re-read once against the current specification, then archived. Their ids are retired, never reissued |
| Spec snapshot pinned | `v0.8.3.19` | ⚠ **behind**: the specification is at `0.8.3.40`. Re-pinning to the live revision is the next step |

## What is deliberately not claimed

- ⚠ **A peer count is not an independence count.** What a configuration of suites and peers can
  prove depends on how many independent **lineages** it spans, not on how many members. A generated
  cohort is one lineage however many languages it covers.
- ⚠ **Agreement between two suites is the weakest signal here, not the strongest.** The
  disagreements are the product.
- ⛔ **Author independence between suites is not enforced by anything.** It holds by constraint on
  what an author is handed, not by a check.
- **Coverage of the extension specifications: none**, and none is planned until the core document has
  run once.

## Next, in order

1. **Pin the current specification**, and take the inventory of core-profile checks from the reference
   oracle's generated register, plus one executed run for the categories that only exist at run time.
2. **Write the check-set document's first group**: connectivity and the session layer. Nothing else
   runs without a session.
3. **Write the suite recipe, and build a suite from it** that opens a session at the current revision
   and runs that group against at least two peers of different languages, beside the reference oracle,
   with every divergence triaged.
4. **The remaining category groups**, each run before the next is written.
5. **A second suite in another language from the recipe alone.** The recipe is finished when doing
   this is routine.

**Done for this round:** all core categories covered by the document, one suite running it against
real peers, a triaged comparison with the reference oracle, and **a per-category table of items written,
run and agreeing — published as a table, never as a percentage.**

## How to check any of this

`make check` runs the build, the unit tests (the codec against the specification's encoding vectors,
Ed25519 against RFC 8032) and the gates. `make differential` joins two instruments' results and lists
every oracle check with no counterpart here. `docs/CLI.md` has the rest.
