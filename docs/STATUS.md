# STATUS — entity-system-conformance

**The rolling status of the instrument.** One file, kept current, written for someone deciding
whether to rely on it. **Every number here is measured, and the ones that flatter us are marked.**

*Current as of 2026-12-06. First public release: `0.8.3`, cut 2026-09-22; the next is prepared as `0.8.4`.*

⚠ **A version number here is not a coverage claim.** It tracks the public surface named in the
contributor guide, and coverage figures move independently of it.

---

## The one-paragraph state

**The project has been reset to two deliverables, and both now exist in a first form.**
The first is **a check-set document for the core protocol**: an implementation-agnostic statement of every
check a core peer must pass, written in the specification corpus's own conformance-item format, with each
item naming the rule it drives, its expected outcome and its negative control.
`checkset/entity-core-protocol/CHECK-SET-ENTITY-CORE-PROTOCOL.md` (version 0.8, draft) holds **275 items**,
read from `ENTITY-CORE-PROTOCOL.md` 0.8.4: the channel and the session, and the whole of authorization — signatures,
capability chains, revocation, the capability handler and multi-granter roots.
It lists **73 places where the specification did not decide an item**: the first 37 were answered by the
specification's authors and 0.8.4 decides all but seven of them; 36 are new and open. The second is **a repeatable
way to build an independent test suite from that document alone**, in any language (`docs/RECIPE-SUITE.md`). **One
suite has been built that way** and extended three times, each time by an author given only the recipe. It implements 259
of the 275 items and has run beside the reference oracle on eight peers spanning four implementation lineages. Every
disagreement between the two instruments was triaged and sent to the owner of whichever side was wrong.
**That is one suite lineage**, so its agreement with the oracle is not yet independent confirmation of
anything (see *What is deliberately not claimed*). The requirement format this repository used before is
**superseded**, and the two suites written for it drive a session handshake the protocol has retired.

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
| Check-set items written | **275** | the channel, the bindings and the session (152); authorization, signatures, chains, revocation, the capability handler and multi-granter roots (123) |
| Items implemented by a suite built from the check set | **259** | one suite. Two independent suites per item is the bar, and no item has met it yet |
| Peers that suite has run against | **8** | three ground-up implementations and five generated peers (one lineage between them), at the 0.8.4 tips |
| Reference-oracle checks in the core profile, executed | **965** in 17 categories | the target. Parametric checks are counted as executed; one item may cover a whole parametric family |
| Of those, in categories the check set covers | **294** | `connectivity` 18, `session_layer` 87, `authz` 31, `security` 122, `capability` 20, `multisig` 16 |
| Superseded requirement files | **50** | re-read once against the current specification; to be archived. Their ids are retired, never reissued |
| Spec snapshot pinned | `v0.8.4` | the released core revision, and the one released text vendored as current. The superseded requirement files cite three older texts until they are archived; `spec-data/README.md` lists each and why |

**Coverage by check-set section** — items written, run against real peers by the suite, and agreeing with the
reference oracle on at least one peer, where the oracle has a corresponding check:

| section | written | run | agreeing |
|---|---|---|---|
| 3.1 The channel and the bindings | 36 | 22 | 3 |
| 3.2 First frame, proofs, identity checks | 27 | 26 | 11 |
| 3.3 The grant, negotiation, connect operations | 34 | 34 | 20 |
| 3.4 What a session carries, responses, order | 13 | 12 | 8 |
| 3.5 The receive boundary and dispatch | 23 | 23 | 22 |
| 3.6 Resource admission | 7 | 7 | 5 |
| 3.7 The zero hash and `expected_hash` | 6 | 6 | 4 |
| 3.8 Before establishment, `request_id`, addresses, masking | 6 | 6 | 0 |
| 3.9 Authorization | 22 | 22 | 17 |

An item with no agreeing row has either no counterpart in the oracle or did not agree; the per-row comparison is an
internal run artifact.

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

Done: the current specification is pinned, the first two groups are written, and the recipe exists with one
suite built from it, run beside the oracle on eight peers with every divergence triaged.

1. **A co-signing seam for multi-granter roots.** No core operation makes a peer sign a root a client built, so
   neither this suite nor the reference oracle can reach that path over the wire today. A declared operator key
   would; whether a result through it counts as conformance is a question for the specification's authors.
2. **Close the first group at 0.8.4**: items for the rules 0.8.4 added before establishment.
3. **Archive the superseded requirement corpus** and the two suites written for it.
4. **The remaining category groups** (tree operations, handlers and the type system next), each run before the next is written.
5. **A second suite in another language from the recipe alone.** The recipe is finished when doing
   this is routine.

**Done for this round:** all core categories covered by the document, one suite running it against
real peers, a triaged comparison with the reference oracle, and **a per-category table of items written,
run and agreeing — published as a table, never as a percentage.**

## How to check any of this

`make check` runs the build, the unit tests (the codec against the specification's encoding vectors,
Ed25519 against RFC 8032) and the gates. `make differential` joins two instruments' results and lists
every oracle check with no counterpart here. `docs/CLI.md` has the rest.
