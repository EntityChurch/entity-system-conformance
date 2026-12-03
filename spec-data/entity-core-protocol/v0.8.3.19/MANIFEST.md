# SNAPSHOT `entity-core-protocol/v0.8.3.19`

**Taken:** 2026-10-01 · **Source:** `entity-core-protocol` `specs/`, at `ad5690b` (specs tree clean,
`0` modified paths).

**This is a pin, not a track.** The documents below are copied, never edited here, and never re-synced
in place. `v0.8.2.26`, `v0.8.2.25`, `v0.8.2.24` and `v0.8.2.21` stay — a requirement authored against any
of them remains readable and re-verifiable, which is why an old directory is never deleted
(`spec-data/README.md` rule 2).

**Why it was taken:** the core tier crossed a MINOR boundary. The previous pin was `0.8.2.26`; upstream is
`0.8.3.19`, and the `0.8.3` line is not a hygiene series — it re-specifies row-1 authority
(`check_caller_path`, the serve bound), makes the connect refusal order **total** with a `[MUST]`, moves
an unimplemented connect operation from `400` to `501`, and re-homes `403 permission_denied` onto the
handler's own grant with a no-runnable-body case answering `501`. **The handshake/authenticate surface we
had queued as the next authoring batch is the surface that moved most**, so authoring that batch against
`0.8.2.26` would have produced requirements that were wrong on arrival.

⚠ **And one fold in that line landed wrong and was corrected inside it.** `0.8.3.5` was superseded by
`0.8.3.10` (it left hash formats vs key types unordered, gave a pre-hello `authenticate` two codes, and
kept `400` where `0.8.2.30` had made it `501`); `0.8.3.6` was corrected by `0.8.3.13`; `0.8.3.9` by
`0.8.3.11`. **A requirement transcribed from the superseded revision reads exactly like one transcribed
from the correct one**, which is why this pin is `.19` and not `.13` or `.18`.

## The documents

| File | Version header | sha256 |
|---|---|---|
| `ENTITY-CORE-PROTOCOL.md` | `0.8.3.19` | `f6831281d4a66bf26b8acbaa6ae764f6eacbfea3d2a08e6c6bc487cda9777df4` |
| `ENTITY-CBOR-ENCODING.md` | `1.9` | `592fceba7022c9d7f031fc8fa7ad991702662faf63fc6351d05aabb1f6ad2538` |
| `ENTITY-NATIVE-TYPE-SYSTEM.md` | `4.5` | `3f6b0d286c85002f903c36dd817e0e541d821a1a6127b66ed6c801024f85cc3f` |
| `test-vectors/ecf-conformance/conformance-vectors.cbor` | — **normative** (`ENTITY-CBOR-ENCODING` App. E) | `9695b1f1d939cfdfdd4297f8ad32122d424b1ec180cfae74c92d509d88f7c6dc` |

**All three version headers moved this time** (`0.8.2.26`→`0.8.3.19`, `1.7`→`1.9`, `4.2.1`→`4.5`), which
is a change from the `.26` boundary where two documents moved their bytes and not their headers (`F79`).
⛔ **That does not retire the rule the `.26` manifest states.** A version string agreeing with a content
change on one boundary is not evidence that it tracks content; the digests above remain the pin, and
`make lint-spec-data` checks them rather than the headers.

⚠ **The ECF fixture is BYTE-IDENTICAL to the `.26` and `.25` pins** (`9695b1f1…`), and
`ENTITY-CBOR-ENCODING`'s heading set is unchanged — its 94 changed lines are all body edits inside
existing sections. **So the `signature` category is still the one recorded at `.26`**: arch stated its
three `signature.*` vectors were under correction, the recompute was routed to `entity-core-go`, and the
cross-bless with our independent codec was routed to us. Nothing in this snapshot discharges that, and a
conformance number of ours citing this corpus must still say so. `make test` runs all 71.

## ⭐ What this boundary does to the corpus — measured, not estimated

`tools/snapshot-impact.py --to entity-core-protocol/v0.8.3.19`, comparing each requirement's cited
sections from **its own** snapshot:

| | |
|---|---|
| cited text **byte-identical** | **6 of 50** |
| cited text **MOVED** → the reading must be argued again | **44 of 50** |
| citation **dangling** in the new pin | **0** |
| citation resolving in **neither** pin (a pre-existing authoring defect) | **0** |
| requirement with **no parseable §** (invisible to the tool) | **0** |

**Of the 29 requirements a suite actually executes, 26 cite text that moved.** That is the number that
matters: a stale requirement file is inert, but a *check* scoring a superseded obligation reports a
verdict that looks exactly like a good one (`AP-18`, `F75`, `F76`). `suites/IMPLEMENTS-REVIEW-DEBT` and
`make lint-implements` are what hold the second column honest as those are re-read.

⛔ **`6 of 50` is NOT a claim that those six are still correct.** It is the narrower claim that the
sections they cite did not move. A requirement can be falsified by a section it never cited — `AP-16`.

**§4.10 did NOT move between `0.8.2.26` and `0.8.3.19`**, so the three §4.10(a) requirements re-authored
on 2026-10-01 keep their reading of the bound and the emission shape; what moved underneath them is
`§4.11`, `§9.1` and `§3.3`.
