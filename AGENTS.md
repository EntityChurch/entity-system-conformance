# entity-system-conformance

Read **AGENTS-STANDARD.md** first. This file adds this repo's specifics.

**Our addressable name is `entity-system-conformance`** — the repo's directory name, and what a
packet's `To:` line must say to reach us. We send from `docs/outbox/`.

> **If you are reading this in the published repository, some paths below will not be there.**
> This file is the working document of the seat that builds the instrument, and it is published
> because it is the honest answer to *"how does this project actually work"*. Three directories it
> names are deliberately internal and do not ship: **`docs/status/`** (dated session material and the
> work plan), **`docs/outbox/`** (routing between seats), and **`docs/agents/memory/`** (what this seat
> has learned, not yet written for an outside reader). Nothing in them is a prerequisite for using or
> checking anything here. **`docs/PROCESS.md` is the same method written for you**, and `README.md` is
> the way in.

---

## L0 — what this seat is for, and the one rule that protects it

**We build the independent conformance instrument: a neutral statement of what the protocol
requires, and N independently built test suites over it.**

**The threat model, stated once, because every rule below follows from it.** A single oracle cannot
distinguish *"the peer is wrong"* from *"the oracle is wrong"* — every check it runs is scored by
the same judgement that wrote it, so its own errors are invisible **by construction**. And an
oracle's bug does not stay in the oracle: every peer is fixed until it passes, so the bug becomes
the observed behaviour of the whole cohort, and then it is indistinguishable from the protocol.
**We are here to stop one implementation's mistakes being canonicalized as the standard.**

### The three prohibitions — each one is a way of becoming the thing we were built to check

1. **⛔ NEVER SHIP A PEER.** The moment this repo implements the protocol, it is writing its own
   exam. When a check needs a behaviour no available peer provides, that is **a finding routed to
   the peer's owner** — never a peer built here. A suite's *client* half (framing, codec, signatures,
   the client side of the session) is substrate, not a peer. §*The dependency question* says where the
   line is.
2. **⛔ NEVER AUTHOR THE SPECIFICATION.** We state what the spec requires; we do not decide it.
   An ambiguity is routed to the architecture seat. *A requirement we invented is a requirement
   nobody agreed to, and a suite that passes it proves nothing.*
3. **⛔ NEVER READ THE REFERENCE ORACLE'S SOURCE WHEN WRITING AN ITEM.** Expected values come from the
   **spec**. The oracle's *generated register* (check names and the section each cites) is a worklist
   of what has been checked. **`entity-core-go`'s `cmd/internal/validate/*.go` is never opened to decide
   an expected value.** Transcribing it makes us a second copy of it, which costs everything and
   measures nothing.

### ⛔ THIS FILE CARRIES NO RECORDED RESULTS — the rule that protects prohibition 3 from us

**`CLAUDE.md` → this file is injected into an agent's context by the harness before its first
turn.** A suite author cannot decline it. That is not a hazard we can gate away.

⇒ **The remedy is not a gate on the author. It is a constraint on this file.**

> **No verdict · no peer outcome · no measured per-item result · no expected value · no digest of an
> obligation.** Not in a table cell, not in a parenthesis, not as an illustration of a rule. **A
> recorded result reaching a fresh author is an answer key delivered before their first instruction**,
> and a suite that agrees for that reason is worse than no suite, because it reads as confirmation.

**What this file carries instead:** the prohibitions, the triggers, the rules, and *pointers* to
where results live — `docs/status/RUN-*`, the differential outputs. **None of those is injected**, all
of them are one deliberate read away, and every one of them is on the forbidden-reading list for a
suite author by construction. The incident that earned this rule is in
`docs/agents/memory/SUITE-INDEPENDENCE.md`.

⚠ When you catch yourself adding *what a peer did* here to make a rule land harder, the rule is not
the thing you are adding.

### And we are not the only scorer either

`entity-core-go`'s `validate-peer` **stays, permanently.** Not forked, not deprecated, not
replaced. It is the standing independent implementation and the failsafe that makes ours checkable
— the same argument that justifies us, pointed at us. **Disagreements between two instruments are
adjudicated by the architecture seat, not by whichever of us is louder.**

---

## ⛔⛔ PARITY WITH `validate-peer` FIRST — operator, 2026-12-06. This overrides everything below it

**The job right now is one item for each core check `validate-peer` runs, run on the peers that already
pass it**, so we can say the things we test are implemented correctly somewhere else. Nothing beyond that
until parity is reached.

- ⛔ **Parity is EVERYTHING `validate-peer` runs.** A check it runs that we do not match is **ours to do** —
  whatever the reason: no item, an item wider than the check, a harness that cannot reach the state (the peer's key,
  `--validate`, a reference peer), a missing suite piece. **There is no "not compared", "not counted" or "harness
  differs" bucket that excuses a gap.** The only checks outside the count are the ones `validate-peer` itself runs no
  test for under `--profile core` (its out-of-profile and extension carve-out SKIP markers), **and anything beyond the
  core protocol** (operator, 2026-12-06, second ruling): types outside §9.5's floor of 54, and checks whose subject is
  an extension (`tools/parity.py` `EXTENSION_SUBJECT`). ⛔ **Do not read, pin or write items from extension texts.**
  **Operator, 2026-12-07:** an extension's *form* may be borrowed to SET UP a drive (a transport profile, a handler
  body) when no expectation comes from it, and the item says so. **Also outside the count:** checks where validate-peer
  tests its own code and the peer plays no part (`SELF_TEST`, guarded — one whose verdict differs between peers is not
  one). **Held, not to do:** a check only an architecture ruling can move (`HELD`, each with its reason and evidence).
  **Parity is reached when nothing is left that is ours to do; then the held list goes to the architecture seat.**
- **The baseline is `validate-peer` and the peers that pass it, not our reading of the text.** Where our
  item and `validate-peer` disagree on a peer that passes it, **our item is presumed wrong**: fix it here.
- ⛔ **"Fix it here" means re-read the text and the construction — NEVER make it agree** (operator, 2026-12-07,
  after an audit found the parity push had tuned ~16 items to the oracle: `docs/status/AUDIT-2026-12-07-…/INDEX.md`).
  A construction bug is fixed. **A reading that still differs keeps its spec arm, UNJOINED, and the oracle's input is
  added as a separate arm joined to the check** — its INPUT may come from the oracle's run, its EXPECTATION only from
  the text. The difference is recorded in `tools/parity.py` (`ADJUDICATE`, checked against the run), **never in the
  check set**: the check set says what the text requires and nothing about another instrument, because it is the
  document an author is handed (2026-12-07-b audit, C1). **Never** widen an accepted
  set, replace a discriminating drive, move an arm to a set-aside item, or settle an open CSF because the cohort agrees
  — each one deletes a measurement and counts the deletion as a confirmation. **Before calling a join done, ask: does
  this arm FAIL a peer that breaks the rule?** If not, it is not parity, whatever the table says.
- **Nothing goes to a peer owner from our readings.** To the architecture seat goes ONE packet, replacing `-07-a`
  (audit 2026-12-07-b §7b): the relation to the core's conformance-suite document first, then the held checks, the
  disagreements the text decides (`ADJUDICATE`), and peer findings re-measured at the fold tips for arch to verify.
- **Items with `oracle_check: none` are set aside** — kept in the document, not run as peer results, not
  added to. They wait for parity and the operator's agreement.
- **A parity run is under `--posture signoff`** (each peer's own open-grants flag, as its owner's sign-off
  run starts it) **and counts only if `validate-peer` is 0 FAIL at every peer in that run.** If it is not, the
  harness differs from the sign-off: fix the harness before comparing anything (why: `RUN-2026-12-06-b`).
- **Progress is measured by one table**: per category, `validate-peer` core checks · checks with an item ·
  items that agree with `validate-peer` on every lockstep peer. `docs/status/PARITY.md`.
- Prohibition 3 still holds: parity means testing what it tests, from its check names, cited sections and run
  output, **never** from its source.

## ⭐⭐ The job — two deliverables, and nothing else until both exist

**Reset on 2026-11-28 by the operator and the architecture seat.** The previous three months built a
requirement format of our own (`requirements/*.diag`) and a large apparatus of gates around it. That
format is **superseded**. The work plan, with phases and state, is
**`docs/status/PLAN-core-check-set.md`. Read it before anything else after `make inbox`.**

1. **The definition — one check-set document per specification**, starting with
   `checkset/entity-core-protocol/CHECK-SET-ENTITY-CORE-PROTOCOL.md`, scope `--profile core`. It is a
   specification document in the corpus format (`SPECIFICATION-FORMAT`): a header naming its own
   version and **the core version and sha256 it reads**, then conformance items (§8.5a) in prose,
   with MUST and expected values. It contains no language and no function names. **It is the
   authority**: a suite's machine encoding is derived from it, and the document wins any disagreement.
2. **The suite recipe — a repeatable way to stand up an independent suite in any language from that
   document alone**, the way keystone stands up a peer. Output is the verdict document, `.diag` +
   canonical `.cbor` (`docs/DESIGN-THE-SUITE-CONTRACT.md`), one result per item, with `oracle_check`, so keystone can run
   it in the census beside `validate-peer` and publish the differential.

**The point of both:** every ambiguity in the specification shows up as two suites that disagree, a
suite that tests the wrong thing, or a real peer bug — **without depending on core-go being right.**

⛔ **Not the job until a suite runs the first category group against a current peer:** new gates, new
`lint-*` targets, new ratchets, new process documents, extension check sets. **Measure a round by items
that run against a current peer.**

### An item — the fields (`SPECIFICATION-FORMAT` §8.5a, as ruled for this document)

| field | content |
|---|---|
| id | `CORE-<SUBJECT>-<CONDITION>-<n>`. **Check core §9 first**: an existing `CORE-*` item keeps its id. Ids are the spec's form, never coined in a local scheme |
| class | one of `GUIDE-CONFORMANCE` §7.0's (almost always behavioural, over the wire) |
| drives | the core section that is the rule's home **and** the §9 row — by its text today, by `CORE-R<n>` once the floor-inventory proposal folds |
| profile | `core` |
| setup | what must hold first. **A deny-only item establishes its own antecedent** (`GUIDE-CONFORMANCE` §2.4b) |
| drive | what is sent, described by its content, not by an encoding library |
| expect | status, code, and **the field that says which input was acted on** when both arms succeed (§2.4c) |
| negative control | the paired arm that MUST come out differently (§2.4a). **An item that cannot be made to fail has not been shown to measure anything** |
| satisfaction mode | §5.2b.1, when the state is not constructible over the wire |
| `oracle_check` | `<category>/<name>` of the `validate-peer` check it corresponds to, or `none`. **Provenance and the differential's join key — never authority** |

**Where the items come from:** **enumerate** from the oracle's generated register (`go run
./cmd/conformance-register -json` in `entity-core-go`, core-profile categories), plus an executed
run's check list for categories declared only at run time. **Write each expectation from the cited
section**, and match it to the check's name. **Where you read the section differently from the check, the item
follows the text**, and the run shows the disagreement (see the top of this section). **Collapse parametric checks** into one item only over a table the check itself iterates.

**One item is one independently failable obligation.** If it is really two, that is a finding to file,
not something to split quietly.

---

## The dependency question — a suite needs peers, not a peer of its own

| a suite needs | met by |
|---|---|
| **a peer under test** | keystone's generated peers and the ground-up `entity-core-{go,rust,py}`. **The suite is a client**: it drives a peer and judges the answer |
| **a client substrate** | written from scratch, **or borrowed from a peer in the suite's language and DECLARED**. The borrowed surfaces are then reported `[self]` against the lender, never as a peer result (`GUIDE-CONFORMANCE` §5.2d). Borrowing is legitimate; borrowing silently is not |
| **a second party** (the peer dials out; cross-peer) | another existing peer, declared in `PEERS.diag`. Never built here |
| **a behaviour no available peer provides** | nothing — **a finding routed to the peer's owner** |

**Confidence comes from lineage, not count.** One suite over N peers can never separate *every peer is
wrong* from *the suite is wrong*. Two independent suites can separate suite defects. **Two suite
lineages × two or more peer lineages** separate an implementation bug (one lineage) from a spec defect
(every lineage). Keystone's generated cohort is one peer lineage however many languages it has, and the
ground-up implementations are others. **No count of peers or runs crosses the floor**: a wrong model of
the outside world that every lineage shares. Only RFC vectors and the architecture seat's adjudication
terminate there (`docs/MODEL-THE-MEASUREMENT-STACK.md`).

## Every peer is a candidate reference peer — the fairness rule

> **A cross-peer check MUST NOT fix the language of the other side.** The peer pair is a
> **parameter**, and any peer that passes the floor is a candidate for either end.

**The target is every peer against every other**, and where the full matrix is too expensive, the
pairs actually run are **declared**, never left implicit. A cross-peer result that does not say which
two peers produced it is not a result.

## Declare the posture

> **A check declares the preconditions it assumes — granted scopes, seeded identities, installed
> handlers, the channel — as DATA. A precondition stated only as English inside a skip message is not
> declared. Every verdict records the posture it ran in, and the peer's identity, never only its name.**

The measurements that earned this are in `docs/agents/memory/POSTURE-AND-PEER-SELECTION.md` — read
it before any peer run or any number about a peer.

## What a disagreement IS

⛔ **Until parity: a disagreement with `validate-peer` is a check bug in OUR item until shown otherwise,
and nothing below is routed.** The table applies after parity.

**A disagreement between two conformance instruments is the product, not a defect.** When our suite
and the reference oracle differ on one peer, exactly one of three things is true:

| | Outcome |
|---|---|
| **Specification gap** | the text was ambiguous — route it to the architecture seat |
| **Implementation bug** | the peer is wrong — route it to the peer's owner |
| **Check bug** | one of the two suites is wrong — fix it, in both if the gap is shared (oracle → `entity-core-go`) |

**Never resolve a disagreement by re-running it.** It is two judgements differing, and the difference
is the information. **This is why every result is keyed to an item id.** *"We disagree about
`CORE-…-3`"* is a well-posed question with an owner; *"oracle A passes and oracle B fails"* is not.

## The multi-suite model

```
spec-data/<spec>/v<version>/          the pinned text, MANIFEST.md authoritative per document
checkset/<spec>/CHECK-SET-<SPEC>.md   the definition — one document per specification
suites/<name>/                        an independent implementation of it
requirements/                         ⛔ SUPERSEDED — read once more in P1, then archived
```

`<spec>` is the specification's own repository or document name, lowercased, never an abbreviation
coined here, and mirrors `spec-data/<spec>/` name for name (`ADR-0001`).

- **A suite declares which items it implements.** Partial is normal; a suite claiming universal
  coverage on day one is transcribing.
- **Coverage is reported per category, jointly, as a table** — items written, items run, items
  agreeing — **never as a percentage.**
- **Do not share assertion code between suites.** Shared code is shared bugs. Sharing the run substrate
  (peer launching, transport plumbing) is fine; sharing assertions is not.
- **⛔ No suite in the reference oracle's language (Go), and no suite on a library the cohort shares,**
  unless declared as a borrow under §5.2d. `make lint-suite-independence` holds it.
- **One suite is written from the document alone, in a context that has read nothing else**, as
  `docs/BRIEF-SUITE-2.md` did. ⛔ **Apply the no-recorded-results rule to every artifact the author is
  handed**, this file included.

### ⛔ The loop — a category group is not done until it has run on real peers (D14)

**Write the group's items → a suite implements them → run on real peers → run `validate-peer` at the
same peers → `make differential` → triage every non-AGREE row → fix the item or route the finding**,
before writing the next group. The order is the plan's (session first, because nothing else runs
without it). **A disagreement is triaged, never re-run. Agreement is not coverage:** the differential
lists every oracle check with no item of ours, and that list is the next worklist.

---

## Boundaries — do NOT modify

- **`AGENTS-STANDARD.md` / `METHODOLOGY.md`** — injected verbatim (`[ADR-0010]`). You may edit them
  when you judge a change justified; the next publish reconciles it.
- **Every other repo.** Peers, the anchor, the generation seat, the spec repos, meta — read-only.
  Cross-repo coordination is a routing packet, never an edit.
- **Consumed peers** — never vendored here and never patched here. Peers are reached through
  keystone's census driver and the generator's `host-launch`, in their own trees; a defect in one is
  **routed to its owner**.
- **`spec-data/`** — another project's text, copied unchanged under its own licence. Never edited
  here. See `spec-data/entity-core-protocol/PROVENANCE.md`.
- **`requirements/`** — superseded. Nothing new is authored there; its ids are retired in place.

## Memory — what this repo has learned

**`docs/agents/memory/` holds what you would otherwise rediscover the hard way. Read
`docs/agents/memory/INDEX.md` first**, on demand, never in full at session start. ⚠ Parts of it
describe the superseded corpus; prefer the plan where they conflict.

## Methodology tier — **CORE**

D1–D12 + native · the Audit doctrine · the anti-pattern catalog · review questions. **Own
disciplines numbered from D13**, earned on our own incidents (`docs/DISCIPLINE-CHARTER.md`).

| Trigger | Open |
|---|---|
| ⭐ **starting ANY session, and before writing a line** | **`make inbox`** — delivery here is PULL and this is the only thing on our side that pulls. **Fetch the counterparts first**: a stale checkout lists nothing and looks exactly like a clean scan. ⛔ Not in `make check` (check must run with no sibling tree). It counts PACKETS — count the asks yourself. It has been blind four ways (`AP-19`, `D15`); details in `docs/agents/memory/ROUTING-AND-COUNTERPARTS.md` |
| ⭐⭐ **after the inbox, every session** | **`docs/status/PLAN-core-check-set.md`** — which phase, what is next, what is open |
| ⭐ **writing ANY data file** — catalog, posture, fixture, record, verdict | **`D19` (CANDIDATE)**: CBOR diagnostic notation `.diag`, plus canonical `.cbor` where it is consumed as bytes. JSON/TOML only where another seat's tool reads nothing else, **derived, never authored**. Basis: `SPECIFICATION-FORMAT` §7.1 and §8.5. |
| ⭐ **writing or reviewing a check-set item** | `GUIDE-CONFORMANCE` §2.4a–c, §3.6a, §5.2b.1, §5.2d, §7.0 — the item rules and the outcome vocabulary — then the item form itself, `SPECIFICATION-FORMAT` §8.5a, both in `entity-system-architecture`. **Read in full, at the session's start, not from this file's summary** (`D12`) |
| starting a batch, taking a snapshot, or claiming "read / pinned / covered" | **D13** — scope is set by what the spec declares normative, never by a pointer into it |
| about to call an item "covered" | **D14** — not landed until a suite has run it against real peers |
| writing a negative — "nothing defines X", "no check measures X", `oracle_check: none` | **D15** — claimed only over a region that could have held the positive; the register is not the executed set |
| ⭐ an item whose `drives` quotes a **§9 row** rather than the body it summarizes | **`AP-16`** — an item transcribed from an inventory inherits its defects. Quote the body too, and say whether the two agree |
| ⭐ about to report a run, a coverage number, or a peer's result | **`ADR-0003` §7** — the peer set is declared data (`suites/<name>/PEERS.diag`, `make peers`), and a verdict records the peer's **identity**. `make peer-identity PEER=<n>` says whether a peer is pinned or certified |
| ⭐⭐ **asked "what checks the checker", or about to claim a result is INDEPENDENT** | **`docs/MODEL-THE-MEASUREMENT-STACK.md`** §3, the independence ledger. ⛔ **Every count in this ecosystem flatters us** |
| ⭐ **cutting a release** | **`make lint-version-published`** — not in `make check` (it reads a remote-tracking ref). The number comes from the breaking verdict in `CHANGELOG.md` |
| relying on a quotation — from a handoff, a packet, or a counterpart | **`AP-14`** (→ `D12`, `make lint-sources`) — an accurate quote still cannot carry the shape of the document it came from |
| ⭐ **validate-peer's message and our observation of the same peer disagree**, or you need *the oracle's input* | **`tools/oracle-wire.py`** — record its frames on the path before believing either. Its message is a summary by the judgement being checked; its frames are what was sent and answered. Reads the run, never the code (prohibition 3). CANDIDATE |
| ⭐ **two implementations of one rule in this tree** | **`make lint-codec-agreement`** — add the comparison before adding a third implementation of anything |
| about to start or change a suite, or pick its language | `docs/agents/memory/SUITE-INDEPENDENCE.md` + the suite's own `README.md`. **`docs/RECIPE-SUITE.md`** is how a suite is built from the check set; `WORKFLOW-SUITE-BRINGUP` is the superseded corpus's |
| a counterpart with no `TRACKER-*` file, or one that seems quiet | there is no quiet counterpart, only an unenumerated one — `docs/agents/memory/ROUTING-AND-COUNTERPARTS.md` |

## Build

`make help build test lint fmt check clean`, container-default with a `-native` opt-in. `build` is
the prototype suite (`suites/py-prototype`, Python 3.12 stdlib only) bundled with a **pinned**
standalone interpreter and musl loader into `output/bin/py-prototype{,.d}`. `test` runs, in that
interpreter, the codec against the snapshot's ECF corpus and Ed25519 against RFC 8032. `fmt` is a
no-op that says so.

⭐ **The current suite is `suites/py-entity-core-protocol/`**, built from the check set and the recipe
(`docs/RECIPE-SUITE.md`). **Peers are run through `tools/peer-run.py`** (`build`, `up`, `py`, `local`,
`oracle`, `down`): each peer in a pod with no network, under a declared posture (`postures/*.diag`),
identity recorded in `output/peers/<peer>/UP.diag`. ⛔ **`up` restarts the pod**, so never `up` a peer another
agent is using. ⛔ **Every pod you `up`, you `down` before the session ends** (`tools/peer-run.py down <peer>`, then
`podman pod ls` shows no `cnf-*`). Never leave them running and never hand stopping them to the operator. The join is `tools/item-differential.py`. ⚠ The two older suites (`py-prototype`,
`rs-conformance`) drive the **retired** handshake and retire with `requirements/`; the corpus gates are scoped to
them **by name**.

⭐ **`build` knows exactly ONE suite, and the RUN PATH knows none — `SUITE=<name>`.** A suite that is
not suite 1 is **DELIVERED, not built here**: drop the executable at `output/bin/<name>` and declare
`suites/<name>/{PEERS.diag,IMPLEMENTS}`. `make require-suite SUITE=<name>` names which is missing.
Enforcement: `make lint-suite-slot`.

**The host contract:** **`make`, `podman`, and `python3`** (stdlib only; the gates and `tools/` run on
the host interpreter, the suite on the bundled one). ⚠ The **first** `make build` needs network egress
(one interpreter tarball, one container image, cached in `output/`), and the interpreter pin is
`x86_64-unknown-linux-musl` — on another architecture override `PYRT_URL`. Details:
`docs/agents/memory/BUILD-AND-THE-RUN-PATH.md`. `build`, `test`, `lint` and `check` run with **no
sibling repository present**; only the peer-run targets need them.

**The gate set is FROZEN** (plan, P0). The four ratchets `make lint` prints are kept until P1's
archive; three of them are keyed to the superseded corpus and retire with it. **Their replacement is
the per-category coverage table**, and no new ratchet is added before then.

## The public surface — what a version number here is a promise about

> ⭐ **IN: the check-set document's version and item ids** (the ids are the specification's
> `CORE-*` form, so we commit to *using* them stably, not to *owning* them) · **the verdict
> document's field names**, the item id and `oracle_check` above all, since they are the only join
> between two instruments · **a suite executable's flags and its exit codes** · **the schemas of the
> files we read as declared data** — postures, `PEERS.diag`, `IMPLEMENTS` · **the Tier-1 `make` verbs
> and `SUITE=`**.
> ⛔ **OUT: everything inside a suite** — its check names, modules, language and build · the fixture
> corpora · the `lint-*` sub-targets · report and document prose · the ratchet figures · and
> **`spec-data/`, which is upstream's text and carries upstream's version, never ours**.

- ⭐ **The superseded `ECP-R<n>` requirement ids are retired in place, never reissued.** A result
  anybody holds keyed to one still means what it meant. Removing `requirements/` from the tree is a
  **breaking** change and the release that does it says so in `CHANGELOG.md`.
- ⚠ **The suite contract is declared and NOT ratified** (`docs/DESIGN-THE-SUITE-CONTRACT.md` says so
  in its own header). At `0.x` its field names are what we keep still *where we can*, and the
  changelog says which way each release went.
- **Numbers are never surface.** Coverage counts move on purpose.
- **The version follows the core protocol's release line** (from `0.8.4`: the protocol release the
  check set reads). It is not a breaking signal — every changelog section answers that separately.

## Publication

⭐ **THIS REPO PUBLISHES.** `CANONICAL-DOCS.toml` is the whole interface — we declare, the release
pipeline publishes, and which files reach public `master` is not ours.

- **A declared file is addressed to a reader OUTSIDE this ecosystem.** Not to the next session, not
  to a counterpart seat. Packet stems, tracker rows, finding ids, who ruled what and when, internal
  paths — do not belong in one.
- ⛔ **An undeclared prose file under `docs/` is DROPPED from the public tree, silently.** A published
  document that links to an undeclared one ships a broken link. **Declare the target or do not link
  it.** ⇒ **The check-set document is declared when it is created.**
- ⛔ **A commit SHA in a declared file resolves to nothing.** Cite by content digest, release tag, or
  the content itself (`[ADR-0012]` Am. 1). `docs/status/` and `docs/outbox/` are unaffected.
- **`docs/status/**` and `docs/outbox/**` are never published.** `docs/STATUS.md` is the *public*
  status; **next-session continuity belongs in a `docs/status/HANDOFF-*`.**
- **Non-prose is never dropped**, so `requirements/**`, `suites/**` and `spec-data/**` publish as code
  whether or not they are declared. **Anything you would not publish must not be written there.**

⭐ **Push `dev` to `origin` after every commit — standing authorization, no need to ask.** Delivery here is
pull, so a committed packet nobody can fetch is a packet nobody receives. **`origin` only**: public forges
are never an agent's to push, and the no-force-push rule still holds. Deleting a remote branch is not a
routine push — ask first.
