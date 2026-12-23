# RECIPE — standing up an independent conformance suite from a check-set document

**Status:** 0.2. Every kink a suite author hits is written back into this document, as an
instruction or as a named pitfall (§9), so that the next author does not hit it.

**What this is for.** A check-set document (`checkset/<spec>/CHECK-SET-<SPEC>.md`) states, item by
item, what a conformant peer must do. A **suite** is a program that drives a running peer and scores
each item. This recipe is everything an author needs to build one, in any language, **from the
check-set document and the specification alone**, with nobody to ask. Its bar: an author given only
this recipe stands up a suite that runs unattended.

**Why independence is the whole point.** One instrument cannot tell *"the peer is wrong"* from *"the
instrument is wrong"*: every check it runs is scored by the judgement that wrote it. Two instruments
built independently from one definition can, because where they disagree, one of three things is
true and each has an owner: the specification is ambiguous, the peer is wrong, or one of the two
suites is wrong. **A suite that agrees with another because it copied it is worth nothing**, and reads
as confirmation. Every rule below protects that.

---

## 1. What you read — the whole list

Read these, and only these. Anything not listed is off-limits (§2).

| read | why |
|---|---|
| **this recipe** | the process, the contract, the pitfalls |
| **the check-set document** you were assigned: its header, §1 (what an item is) and §2 (conventions every item assumes) in full before any item; then **each section you implement, in full, with its head** (a section's head defines terms its items use) and the §4 findings its items cite. The document is too long to hold at once; read it a section at a time, never from a summary of it | **the authority.** Where your suite and the document disagree, the suite is wrong. Where the document and the specification disagree, the document is wrong and that is a finding (§7) |
| **the pinned specification** the check-set header names, under `spec-data/<spec>/v<version>/` (its `MANIFEST.md` lists every file and digest) | the items quote it, and the expected values come from it. Read the sections an item cites, in the pinned text, not from the item's quotation alone |
| `GUIDE-CONFORMANCE` §2.4a, §2.4b, §2.4c, §3.6a, §5.2b.1, §5.2d, §7.0, §7a and `SPECIFICATION-FORMAT` §7, §8.5, §8.5a — the specification corpus's authoring documents, in the `entity-system-architecture` repository (`guides/GUIDE-CONFORMANCE.md`, `specs/SPECIFICATION-FORMAT.md`) | the item rules: negative halves, antecedents, discriminating fields, the five outcomes, borrowing, the data format. **Read them in full before the first item** |
| `docs/DESIGN-THE-SUITE-CONTRACT.md` | how your suite is invoked and what it emits (§5 below summarizes it) |
| `fixtures/` | external vectors for your substrate (RFC 8032's Ed25519 vectors) |
| each pinned vector corpus's own `README.md` and `CHANGELOG.md`, under `spec-data/<spec>/v<version>/test-vectors/` | what each row asserts, and which rows the corpus itself records as known-divergent |
| `postures/` | the posture files a peer is started under |
| `tools/peer-run.py --help` and its module docstring | **how to start a peer and run your suite against it.** Use it; do not read the code it imports |

## 2. ⛔ What you do not read

**If you have read any of these, say so before writing a line of code.** You then stop being the
author and become a reviewer, and somebody else builds the suite. Discovering it afterwards is what
costs.

| do not open | why |
|---|---|
| **any other suite's source** (`suites/*` other than your own) | you become a second copy of it, and the two agree for reasons that are not the protocol |
| **any peer's source**, and the reference oracle's (`validate-peer`, in `entity-core-go`) | an expected value read from an implementation is that implementation's opinion. The item and the specification are the only sources |
| **any recorded result**: run outputs under `output/` (other than your own suite's and `output/peers/*/UP.diag`), differentials, status logs, routing documents, handoffs, the changelog, and this project's internal directories if your checkout has them (`docs/status/`, `docs/outbox/`, `docs/agents/memory/`) | a recorded result is an answer key. A suite that agrees for that reason is worse than no suite |
| **the specification's proposals**, and its other repositories' documents, unless an item names a proposal section as its source | proposals often record how particular implementations behave today. An item that reads a draft quotes what it needs; the rest of the proposal is an answer key |
| `requirements/` and the documents about it | a superseded format whose files carry an earlier suite's probe designs |
| the rest of `tools/` | it holds this project's own codec, which your suite must not share |
| **this repository's history**: `git log`, commit messages, diffs | commit messages record results. Work from a checkout with no history (`git archive` of the tree you were given), and if your tooling shows you recent commits anyway, say so in your first report |

⚠ **One exposure you cannot decline.** If your tooling injects this repository's agent guide
(`AGENTS.md`) before your first instruction, that is outside your control. Say so in your first report.
That file is kept free of recorded results for exactly this reason; **if you find one in it, report
it** — that is a finding about us, and it is worth more than the suite.

## 3. Substrate — what your suite needs underneath the items

A suite is a **client**: it opens a session to the peer under test and judges the answers. Underneath
the items it needs canonical CBOR (the protocol's ECF encoding), SHA-256, Ed25519, the channel
binding, framing, the session, and signed requests.

**Two ways to get it, and you declare which** (`GUIDE-CONFORMANCE` §5.2d):

- **From scratch.** Strongest, most expensive. Nothing is borrowed, so nothing stops being measured.
- **Borrowed from an implementation in your language, declared.** Name the lender and the surfaces.
  Any item whose subject is a borrowed surface is then reported `[self]` against the lender, never as a
  peer result.

**Rules either way:**

- ⛔ **Not Go** (the reference oracle's language), and no library the oracle or the reference peers
  share, unless declared as a borrow.
- **Your substrate is proven against vectors before it touches a peer.** Your codec against the ECF
  corpus (`spec-data/<spec>/v<version>/test-vectors/ecf-conformance/`), Ed25519 against
  `fixtures/rfc8032-7.1.diag`, the channel binding against its known answers
  (`test-vectors/channel-bindings/`). These are your unit tests and they run on every build.
  **Load each corpus from its `.cbor`**, not its `.diag`: some corpus `.diag` sources put `/` inside a
  comment, which strict RFC 8949 notation cannot parse. **A row the corpus's own `CHANGELOG.md` records
  as known-divergent is special-cased in your tests, by id, with the reason**, never silently skipped and
  never "fixed" by changing your substrate to match it. Run the unit tests without a peer:
  `tools/peer-run.py local --cwd suites/<name> -- -m unittest discover -s tests`.
- **Your suite reads and writes CBOR diagnostic notation** (RFC 8949 §8) for its data: the posture it
  is given, the verdict it emits. That is the specification corpus's format (`SPECIFICATION-FORMAT`
  §7.1, §8.5). You need a diag parser and emitter of your own.
- **Do not share code with any other suite, or import from `tools/`.** Shared code is shared bugs.

## 4. The order of work

**The session comes first, because no item above it can run until a session opens.**

1. **Substrate and its vectors** (§3). All vector tests green.
2. **The channel and the session.** Open the binding you were assigned, read the responder's first
   frame, verify its `hello` and session proof, send `authenticate`, read the grant. The check-set
   document's §2 says what *"a session"* and *"an authored request"* mean; its first sections' items
   are the session's own obligations. **Get one session open against one peer before writing any
   item**, then confirm it opens against a second peer of a different lineage.
3. **The items, in document order, one section at a time.** After each section, run the suite against
   at least two peers and look at every non-PASS result **against the item text** (§6) before moving on.
4. **The verdict** (§5) is emitted from the first run, not bolted on at the end.

## 5. The contract — how you are invoked and what you emit

`docs/DESIGN-THE-SUITE-CONTRACT.md` is authoritative; this is the summary you build to.

```
<suite> -addr HOST:PORT -channel plain -profile core -posture <file.diag> -out <stem>
        [-items ID,ID,…] [-section 3.2] [-list-items]
```

- **`-posture`** is the peer's start record, `UP.diag`, which names the posture and the peer's identity.
  **Refuse to run without one** (exit 2): a verdict with no posture is not comparable to any other.
- **`-out <stem>`** writes `<stem>.diag` and `<stem>.cbor` (the canonical encoding of the same value).
- **`-list-items`** prints the item ids you implement, one per line, and runs nothing.
- **Exit:** `0` every result is `PASS` or `not-applicable` · `1` any other result · `2` could not run.

**Every result** carries `item_id`, `oracle_check` (the item's cell, copied as written — a `{floor}` template
included — never computed), `outcome`, `observed` (status, code, the deciding field, verbatim), `control` (whether
the negative control ran, and what it observed), `peer_attributable` (`false` for an item your suite computes without
the peer), and a `message`. **Where the item names arms**, `arms` carries each arm's outcome under the name the item
writes; a sub-case is reported under its arm's name, with its own name and outcome in `observed`. **Where the item
gives its arms different controls**, `arm_controls` carries each arm's own control outcome, and an arm's `PASS`
stands only if its own control discriminated (contract rules 4, 5, 7). The verdict's header carries the suite's
name, version and source digest, the check-set document's version and sha256, the specification
version and sha256 it reads, the channel, the posture, and the peer's identity.

**Declare your implemented items in `suites/<name>/IMPLEMENTS`**: one item id per line, nothing else
on the line; lines starting `#` are comments. Partial is normal. **The peer set a run covers is declared
by whoever runs the suite, not by you**; you do not write a `PEERS.diag`.

**The posture record (`UP.diag`) names the posture's name, file and digest, and the peer's build
identity.** Under a posture with a `conformance` start (`signoff`), it also carries the identity key the peer was
started with, as `posture.co_signing_seam` (`{kind: "k", seed: h'…'}`, an Ed25519 seed): derive the peer's `peer_id`
from it (the core text, §7.4) and judge *"the peer dialed"* against that. **Never learn it from the peer's first
frame** — a peer running under an identity other than the one it was started with then passes (check-set §3.2, head).
Where the record carries no key, the clauses that judge the peer dialed are `SKIP`, naming the precondition. The
verdict says which, in a `peer_id_source` member. The same key is the **co-signing seam**: the items that need a
signature by the peer (multi-granter roots) use it, and are `SKIP` without it.

**A second party.** Where an item's subject is the peer as the one that dials, `UP.diag` carries `partner`: an
existing peer started beside it, with its identity and the address it listens on. Without one, those items are
`SKIP`.

## 6. Writing an item — the rules that make a result mean something

**The item is the authority, and the specification section it quotes is the source of every expected
value.** Never a peer's answer.

1. **Implement the item as written**: its setup, its drive, its expectation, its negative control.
   Where an item lists arms, each arm is scored.
2. **The negative control runs in the same run, every run**, and `control.outcome` is one of five words:
   `differed` (the control came out differently, as required), `same` (it did not: the result is
   `inconclusive`), `baseline-held` (the item's control is a positive baseline that must come out the
   same, and did), `not-constructible` (the item says no control exists), `not-run` (the item stopped
   before its control — it is `SKIP` or `inconclusive`). It runs on the same setup with only the
   property under test changed (`GUIDE-CONFORMANCE` §2.4a, §2.4b). **A PASS whose control did not come
   out differently is `inconclusive`, not PASS.** Where the item says no control is constructible,
   record that.
3. **Where both arms succeed, assert the field the item names**, the one only the right input could
   have produced (§2.4c). Never the status alone.
4. **A code is `(status, result.data.code, spelling)`, read from the decoded field**, never as a
   substring of the response.
5. **Outcomes are the five of `GUIDE-CONFORMANCE` §3.6a:**
   - `PASS`, `FAIL` — the item ran and the peer did, or did not, do what it requires;
   - `SKIP` — a declared precondition did not hold (name it). **An assertion that held under the wrong
     setup is not a PASS**;
   - `inconclusive` — the peer answered something the item does not range over. Record it verbatim;
     it is usually a defect in the item;
   - `not-applicable` — only where the item declares the condition and the specification permits the
     absence. Never inferred.
6. **One connection per item** unless the item says otherwise. An item that ends a session must not
   take the next item down with it.
7. **"Closed with no byte"** is an observation with a deadline. Declare your suite's timeouts in its
   README, and distinguish *the peer closed* (end of stream, zero bytes) from *the peer said nothing*
   (the deadline passed with the connection open). They are different outcomes.
8. **A peer FAIL is a legitimate result.** Never make an expectation more lenient because a peer does
   not meet it. If you think the item is wrong, that is §7, not an edit to your suite.
9. **Before you call an arm done, ask: could it FAIL a peer that breaks the rule?** Build the breaking
   peer in your head — one that skips the test, answers every input alike, or answers with another code —
   and check that your arm scores it FAIL. An arm that cannot fail measures nothing, however green.
10. **Where the item says an arm is `inconclusive` until a finding is ruled** (its expect names a §4
    finding), score that arm `inconclusive`, naming the finding, whatever the peer answers inside the
    range the item gives.

### 6a. Non-PASS results that are expected by construction — score them honestly, do not chase them

- **A setup the posture cannot express** (an extension the peer must run, a per-identity policy entry, a
  bound on chain depth, a way to make the peer close): the item is `SKIP`, naming the setup. Postures grow
  by adding a member to `postures/<name>.diag`; that is the runner's change to make, not the suite's.
- **An item whose control runs on a binding your round does not implement** is `inconclusive`, naming
  the binding.
- **An item satisfied by a declared exclusion** (its satisfaction mode is not `wire`) is `SKIP`, naming the
  mode.

## 7. When the item is unclear, or you think it is wrong

**This is the most valuable thing a suite author produces.** Never resolve it silently in code.

Write it in `suites/<name>/FINDINGS.diag`, one entry per finding: the item id, the text that is
unclear (quoted from the check-set document and from the specification), the readings you see, and
what your suite does meanwhile. Then:

- if one reading is plainly the specification's, implement that one and say so in the entry;
- if not, the item's outcome is `inconclusive` with a message naming the finding.

Do not split an item that is really two, and do not drop one you cannot construct. Report it.

**A finding states readings, never what a peer answered.** `FINDINGS.diag` ships with the suite and is
read by every later author of it; *"observed on one peer: 403, on another: 200"* is an answer key handed
to the next one, however anonymous. What peers answered belongs in the run's report, beside the run. If
an observation is what made you see the second reading, state the reading, not the observation.

## 8. Running against peers

Peers are started by `tools/peer-run.py`, each in its own pod with no network. Inside the pod the peer
is at `127.0.0.1:9000`, and your suite runs beside it in a container that has the repository mounted
read-only at `/repo` and `output/` writable at `/out`.

```sh
tools/peer-run.py list                                  # the declared peers, and which are built
tools/peer-run.py up go --channel plain --posture signoff   # start one, under the posture comparisons use
tools/peer-run.py partner go core-rust                  # a second party, for the items where the peer dials
tools/peer-run.py py --cwd suites/<name> go -- run.py -addr 127.0.0.1:9000 -channel plain \
    -profile core -posture /out/peers/go/UP.diag -out /out/suite-runs/<name>/go
tools/peer-run.py down go                               # every pod you start, you stop
```

⚠ **`--cwd` goes before the peer name.** `py` runs the repository's pinned Python 3.12 (standalone, stdlib only).
**A suite in another language** runs through `exec`, in an image you name: `tools/peer-run.py exec --image <image>
--cwd suites/<name> <peer> -- <argv>`. The image is yours (your toolchain or runtime, no network at run time); without
`--image`, `exec` runs a static x86_64 binary in a minimal image. Your unit tests run the same way with `local`.
**Postures:** `signoff` starts each peer under its own open-grants flag, as its owner's sign-off run does, with its
identity key provisioned (`postures/README.md` lists every member a posture record can carry). **Develop against at
least two peers of different lineages** (a keystone peer and a ground-up one), so that nothing you build fits one
implementation's habits.

⚠ **Do not run the reference oracle.** Its results are what your suite is compared with afterwards.

## 9. Pitfalls — every one of these has happened

- **A session that will not open is a substrate bug until proven otherwise.** Check the vectors first.
  If every vector passes and every peer refuses, re-read the specification section. **Never copy a
  peer's bytes** to get past it.
- **The specification moves.** Build against the pinned version the check-set header names, and record
  it in every verdict. *"The pinned text and the item disagree"* is an expected output, not a surprise.
- **A peer can change between two runs.** Every run records the peer's identity (`UP.diag`). If a result
  moves, say which peer and when, before assuming it is your bug.
- **Over a binding that is not secure, every authored request carries `expires_at`** (check-set §2).
  Forgetting it turns every item into the same refusal, which looks like a cohort-wide finding.
- **A refusal is the cheapest observable a peer produces.** A malformed request of yours is refused
  exactly like the input under test. That is why the negative control exists (§6.2), and why it must
  be on the same probe.
- **Shell heredocs run backticks.** When your tooling writes prose or diag through a shell, quote the
  heredoc delimiter (`<<'EOF'`).

## 10. Done, and what to report

**A section is done** when every item in it is implemented with its control, the suite has run it
against at least two peers of different lineages, and every non-PASS result has been read against the
item text.

**The suite is done for a round** when: its substrate vectors pass; it opens a session over its
binding; it implements the items it declares in `IMPLEMENTS`; it emits the verdict (§5) from a single
command, unattended; and its `README.md` declares its substrate (from scratch, or what it borrowed from
whom), its timeouts, what it read, and what it did not.

**Report, in this order of value:**

1. ⭐⭐ items you could not tell the meaning of (§7);
2. ⭐ places where the check-set document and the specification disagree;
3. results you believe are peer defects, keyed to item id, with the observation;
4. what you built.
