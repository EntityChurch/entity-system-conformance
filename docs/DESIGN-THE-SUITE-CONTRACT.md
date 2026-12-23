# DESIGN — the suite contract: how a suite is invoked, and what it emits

**Status:** declared, **not ratified**. It needs agreement from the seats that consume a suite's output
before it is worth much, and at `0.x` its field names are kept still where they can be.
**Why it matters:** **this is the interface a consumer swaps across**, so if it is wrong, "pluggable"
is a word rather than a fact. The items themselves are defined by the check-set document
(`checkset/<spec>/CHECK-SET-<SPEC>.md`); this document defines how a suite built from it is invoked and
what it emits.

---

## 0. The test this contract has to pass

> **A consumer can run suite A or suite B, compare the results, and localize a disagreement — without
> either suite's internals appearing anywhere in the consumer's tree.**

Today that fails on all three counts, measured: consumers pin **431 oracle check names** (344 gate
baselines + 87 coverage rows in the most coupled tree), they call a specific CLI, and they parse a
report whose shape is specified nowhere. Any of those alone makes a swap a rewrite.

---

## 1. Invocation — the minimum any suite accepts

The flag names follow the reference oracle's where one exists, so that a consumer switching between
instruments changes a binary path and not a command line. A suite accepts both the single-dash and the
double-dash spelling of each flag.

| Flag | Meaning |
|---|---|
| `-addr <host:port>` | the peer under test |
| `-channel <binding>` | the channel binding to open the session over (`plain`, `ecs`, `tls13`) |
| `-profile core` | which check set's scope |
| `-items <id,…>` / `-section <n>` | scope the run to some items, or to one section of the check-set document |
| `-peer <label>=<addr>` *(repeatable)* | ⭐ **counterparties for cross-peer items — see §3** |
| `-out <stem>` | the verdict document (§2), written as `<stem>.diag` and `<stem>.cbor` |
| `-posture <file>` | ⭐ **the declared posture the peer was started under — see §4** |
| `-list-items` | the item ids this suite implements, one per line, without running anything |

**`-list-items` is what makes joint coverage computable:** *"suite A implements 80 of the 136 items in
§3, suite B implements 61, together 104"* is a question no single instrument's report can answer.

**Exit codes:** `0` the run completed and every result is `PASS` or `not-applicable` · `1` the run
completed and at least one result is anything else · `2` the run could not be made (no session, bad
arguments, no posture). **A run that could not look exits 2 and does not write a verdict that reads as
a run.**

---

## 2. The verdict document

One document per run, in the specification corpus's own format: **CBOR diagnostic notation**
(RFC 8949 §8) as `<stem>.diag`, and the canonical CBOR built from it as `<stem>.cbor`, encoded by the
protocol's canonical rules. **The `.cbor`'s sha256 is the run's identity**, so two consumers holding the
same verdict can say so with one value. **Every result is keyed to a check-set item id**, which is the
only thing two instruments share and so the only thing a comparison can join on.

```
{
  "suite":     { "name": "...", "version": "...", "source_digest": h'...' },
  "check_set": { "document": "CHECK-SET-ENTITY-CORE-PROTOCOL.md", "version": "0.1",
                 "sha256": h'...' },          / the document the items were read from /
  "spec":      { "version": "0.8.3.40", "sha256": h'...' },   / the core text that document reads /
  "profile":   "core",
  "channel":   "plain",
  "posture":   { },                           / §4, verbatim, as data /
  "peers":     [ { "label": "subject", "addr": "...", "peer_id": "..." } ],
  "started_at": "2026-11-28T12:00:00Z",
  "summary":   { "total": 0, "PASS": 0, "FAIL": 0, "SKIP": 0, "inconclusive": 0, "not-applicable": 0 },
  "results":   [ {
      "item_id":      "CORE-PLAIN-OPENING-1",     / THE JOIN KEY /
      "oracle_check": "none",                     / copied from the item, provenance only /
      "outcome":      "PASS",                     / PASS | FAIL | SKIP | inconclusive | not-applicable /
      "observed":     { },                        / what was seen: status, code, the deciding field /
      "control":      { "ran": true, "outcome": "differed", "observed": { } },
      "arms":         { "a": "PASS", "b": "FAIL" },   / optional: each named arm's outcome /
      "arm_controls": { "a": "differed" },        / optional: an arm's own control, rule 7 /
      "peer_attributable": true,
      "message":      "..."
  } ]
}
```

**A verdict carries no float.** Every duration is an integer count of milliseconds in a member named
`*_ms`, as the protocol's own members are (`skew_ms`, `ttl_ms`), so every reader agrees on its bytes.

**A consumer that reads only JSON** gets a JSON rendering derived from the `.diag` by a converter
outside the suite. The rendering is never the verdict: the `.diag` and `.cbor` are.

**Seven rules on it:**

1. **`item_id` is the join key.** A result without one cannot be compared with another instrument's.
   `oracle_check` is copied from the item, never computed by the suite, and it is never authority.
2. **The outcome vocabulary is the check set's** (`GUIDE-CONFORMANCE` §3.6a). `SKIP` and
   `inconclusive` count as not passing, and each names the reason and the surface not reached.
3. **Fail closed on could-not-look.** A suite that could not reach a surface **MUST NOT** report a pass
   for it. *"Could not look"* and *"looked and found nothing"* are different results.
4. **Every result carries its negative control.** `control.outcome` is `differed`, `same`,
   `baseline-held` (a positive baseline that must come out the same, and did) or `not-constructible`
   (the item says no control exists, and then `control.ran` is false). A `PASS` whose control came out
   `same` is not a `PASS`; it is `inconclusive`.
5. **`arms` is optional, and present when the item names its arms.** Each key is an arm name as the item writes it,
   each value that arm's outcome in the same vocabulary; `outcome` is still the worst of them. It lets a comparison
   join an instrument whose check drives one arm to that arm, rather than to the whole item.
6. **`peer_attributable` is per result.** An item run against the suite's own computation (a
   known-answer vector) does not score the peer.
7. **`arm_controls` is optional: each arm's own negative control**, where the item gives its arms different
   controls. Each key is an arm name, each value a `control.outcome` from rule 4. Rule 4 then applies arm by arm: an
   arm's `PASS` stands only if its own control discriminated. Where it is absent, every arm is judged by `control`,
   so an arm `PASS` under a control that came out `same` is `inconclusive`, whatever the item's outcome.

---

## 3. Cross-peer items — the pair is a parameter

`-peer <label>=<addr>` is repeatable, and a cross-peer item names the **roles** it needs, not
the implementations. **Any peer clearing the floor is a candidate for either end.**

- The verdict records **which two peers** produced each cross-peer result.
- Where the full matrix is not run — and it will not be, it is N² — **the pairs that WERE run are
  declared.** *An undeclared sample of a matrix is the same defect as an undeclared posture: an
  input that decides the outcome, chosen once, by one party, never written down.*

⛔ **The open design question this leaves, and it is the first hard one this repo owns:** which
pairs, chosen how, re-chosen how often. A rotating subset, a fixed diverse set, and full-matrix-on-
release are all defensible; none has been argued yet.

---

## 4. The posture document

A posture is a `.diag` file (`postures/<name>.diag`): the grants every authenticating identity receives,
and how each kind of peer is given them. The harness that starts a peer records which posture it used,
and the file's digest, in the peer's start record (`UP.diag`); a suite is handed that record as
`-posture` and copies it into the verdict verbatim.

```
{
  "name": "open",
  "seed_policy": { "version": 1, "entries": [ { "grantee": "default", "grants": [ ] } ] },
  "keystone": "--debug-open-grants"
}
```

**Why this is a first-class input rather than launcher trivia.** The grants a peer was started under
decide which checks can run at all and how many of them pass. The same peer run under two postures
produces two different check sets.

> **Two runs under different postures are not a better and a worse number. They are not comparable
> measurements**, and a figure whose posture is not written down cannot be compared with anything.

**A suite refuses to emit a verdict without a posture.** That is cheap now and impossible to
retrofit once numbers are circulating.

---

## 5. What we need from other seats

**None of this is ours to impose, and three of the four are somebody else's tree.**

| # | Seat | Ask |
|---|---|---|
| 1 | `entity-core-go` | **§2's identity fields** in the report (instrument identity, check-set digest, profile, spec version, posture). *Everything else here degrades gracefully; without this, a differential is impossible.* |
| 2 | `entity-core-go` | **§3** — `origination`'s counterparty becomes a parameter |
| 3 | `entity-core-keystone` · `entity-system-generator` | **key gates and baselines to the item id.** 431 pinned check names today; a swap reds all of them at once, and *the reasonable response to a false red across a whole tree is to delete the baselines* |
| 4 | `entity-system-architecture` | ratify the contract; sweep `spec inventory` (**1 of 26**) so extension items are addressable |

**Ask 3 pays for itself before any second suite exists** — today a re-pin that renames a check
silently invalidates a baseline. It is the one to lead with.

---

## 6. What this contract deliberately does not specify

- **A suite's internals.** Language, runner, concurrency, how it talks to a peer. *The whole point
  is that two suites share nothing but the check-set document and this contract.*
- **How a suite is built or tested.** Its own concern.
- **Who is right when two suites disagree.** That is the architecture seat's, by ruling. **This
  contract's only job is to make the disagreement legible enough to adjudicate** — and that is why
  `item_id` and `posture` are mandatory and everything else is negotiable.
