# py-entity-core-protocol

An independent conformance suite for `checkset/entity-core-protocol/CHECK-SET-ENTITY-CORE-PROTOCOL.md`
(version 0.4, the core profile), which reads `ENTITY-CORE-PROTOCOL.md` 0.8.3.41 pinned under
`spec-data/entity-core-protocol/v0.8.3.41/`. (Round 1 read check set 0.1 at 0.8.3.40; round 2 re-pinned and
added the items below.) **The check set has since moved to 0.5, reading 0.8.4**, and this suite has not
yet been re-scored against it: until it is, its results are against 0.4.1 at 0.8.3.41 and say so. Built from the check-set document, the pinned specification
and the documents `docs/RECIPE-SUITE.md` §1 lists, and nothing else. Python 3.12, standard library only.

The suite is a client: it dials a peer over the `plain` binding, judges the responder's first frame, opens
sessions as the initiator and scores each check-set item, with its negative control, in the same run.

## Run it

```sh
tools/peer-run.py up go                         # and/or: tools/peer-run.py up core-py
tools/peer-run.py py --cwd suites/py-entity-core-protocol go -- run.py \
    -addr 127.0.0.1:9000 -channel plain -profile core \
    -posture /out/peers/go/UP.diag -out /out/suite-runs/py-entity-core-protocol/go
tools/peer-run.py down go
```

`--cwd` goes before the peer name (`tools/peer-run.py py [--cwd CWD] peer -- …`). Flags follow
`docs/DESIGN-THE-SUITE-CONTRACT.md` §1, single or double dash: `-items ID,ID`, `-section 3.2`, `-list-items`.
Exit `0` every result PASS or not-applicable · `1` any other result · `2` could not run (bad arguments, no
posture, the substrate vectors failing, or no first frame from the peer). The verdict is written as
`<stem>.diag` and `<stem>.cbor`, one value; the runner re-parses the `.diag` and refuses (exit 2) unless it
encodes to the `.cbor`.

Unit tests (substrate vectors and instrument checks), on the pinned interpreter:

```sh
tools/peer-run.py py --cwd suites/py-entity-core-protocol go -- -m unittest discover -s tests
```

The substrate tests also run at the start of every suite run, before any byte goes to a peer.

## Substrate — written from scratch, nothing borrowed

No peer's code and no other suite's code is used, and nothing is imported from `tools/`
(`GUIDE-CONFORMANCE` §5.2d: no borrowed surfaces, so no item is reported `[self]`).

| surface | where | source it was written from | proven against |
|---|---|---|---|
| canonical CBOR encoder, strict decoder (well-formed vs not canonical) | `ecp/cbor.py` | `ENTITY-CBOR-ENCODING.md` §3, §4.1, §6.3; core §1.3 | the ECF corpus `.cbor` (sha256 `9695b1f1…f7c6dc`), every `encode_equal` and `decode_reject` row |
| CBOR diagnostic notation parser and emitter | `ecp/diag.py` | RFC 8949 §8 | the RFC 8032 fixture `.diag` → `.cbor`, the envelope-name `.diag` → `.cbor`, the verdict round trip |
| Ed25519 sign / strict verify | `ecp/ed25519.py` | RFC 8032 §5.1; core §7.3's exact refusal set | `fixtures/rfc8032-7.1`, plus S ≥ L, small-order and non-canonical-encoding refusals |
| SHA-256, SHA-512 | `hashlib` (standard library) | — | the vectors above |
| varints, Base58, peer-ids, content hashes, envelope names, signature_verifies | `ecp/model.py` | core §1.2, §1.5, §3.5, §5.2, §7.1–§7.4, §8.5; ECF §5.3 | the corpus `content_hash`, `peer_id` rows; `envelope-name-vectors.cbor` (sha256 `346f3352…3ea90`) |
| the `plain` binding, transport messages, framing | `ecp/plain.py` | `ENTITY-CHANNEL-PLAIN.md` 1.2 §1–§4; core §1.6, §4.0 | `plain-binding-vectors.json` (sha256 `7dc8943c…dea1e`) — also CORE-PLAIN-KAT-1 |
| the session as initiator, A0, authored requests, response acceptance | `ecp/session.py` | core §3.1–§3.3, §3.8, §4.1–§4.7; check-set §2, §3.2 head | the live sessions (both development peers) |

Known corpus defect the tests special-case: `signature.1`–`.3` of the ECF corpus sign `ECF({type, data})`
rather than the content hash (its CHANGELOG, 2026-09-16, records them as known-divergent). The tests show the
suite's Ed25519 reproduces those bytes under that construction and that §7.3's construction differs; on the
wire the suite signs per §7.3. See `FINDINGS.diag` F-SUB-1 and F-SUB-2.

## Timeouts (declared; recorded in every verdict)

| wait | seconds |
|---|---|
| TCP connect | 5.0 |
| the responder's opening and first frame | 5.0 |
| a response to a request | 5.0 |
| **W**, "closed with no byte": after the drive, the suite waits up to W for the transport to end | 3.0 |
| the probe sent after W, waiting for an answer | 2.0 |
| CORE-CARRY-REPLAY-1's control | `expires_at` + S + 3 s, S = `hello.skew_ms` if declared, else 300 s |

"Closed with no byte" is scored as the check-set §3.1 head says: end of stream with zero bytes received →
the peer closed (PASS); any byte → FAIL; still open at W → the probe is sent, and if it is unanswered the
result is `inconclusive` (the peer said nothing), if answered FAIL. A connection reset counts as an end and is
recorded (`reset`). The suite distinguishes *the peer closed* (EOF, zero bytes) from *the peer said nothing*
(deadline passed, connection open).

## Identities and the dialed peer-id

The suite holds three Ed25519 identities from fixed seeds (`sha256("py-entity-core-protocol/identity/<n>")`):
S (the session's identity), a second key (K2, used for "another key" arms and as the second identity of
CORE-GRANT-GRANTEE-1), and A (the third-party author of carried requests, §3.4). `UP.diag` carries no
peer-id, so each run's first connection is a discovery dial (§4.7, trust on first use) and every later
connection is judged against the peer-id learnt there; the verdict says so (`peer_id_source`). FINDINGS F-32-1.

## Scope this round, and what is deliberately not implemented

`IMPLEMENTS` lists the 107 items run: check-set §3.1 (the `plain` and binding-independent items), §3.2, §3.3
and §3.4 (round 1); from §3.5, the four items the §3.8 drafts lean on — `CORE-SIGNATURE-BROKEN-COPY-1`,
`CORE-DISPATCH-UNAUTHORIZED-OPERATION-1`, `CORE-BOUNDARY-EMPTY-REQUEST-ID-1`, `CORE-BOUNDARY-RESPONSE-NOT-ANSWERED-1`;
and every draft item of §3.7 (`PROPOSAL-POST-0.8.3.41-A`) and §3.8 (`PROPOSAL-POST-0.8.3.41-B`). The rest of §3.5
and §3.6 is not implemented this round. Not implemented, with the reason:

| items | reason |
|---|---|
| `CORE-CHANNEL-TCP-ECS-1`, `CORE-ECS-HANDSHAKE-1`, `CORE-ECS-MALFORMED-FLIGHT-1`, `CORE-ECS-RETRY-1`, `CORE-ECS-NO-SUITE-1`, `CORE-ECS-EK-CHECK-1`, `CORE-ECS-ZERO-DH-1`, `CORE-ECS-FRESH-1`, `CORE-ECS-PROTECTION-1`, `CORE-ECS-MAX-DATA-1`, `CORE-FIRSTFRAME-ECS-SEALED-1`, `CORE-EXPIRY-ABSENT-2`, `CORE-PLAIN-NOT-SERVED-1` | their binding is `ecs` only (or a secure binding only, or an `ecs` listener of a peer without `plain`); this round is `plain` only |
| `CORE-PLAIN-NO-FALLBACK-1`, `CORE-PLAIN-NAMED-1`, `CORE-PLAIN-INITIATOR-REPLAY-1` | their drive needs the peer under test to dial out to the suite; an open question about such items is with the specification's owners, and they are out of scope this round |

Items implemented as a **declared exclusion** (reported `SKIP` with the reason, never dropped):
`CORE-CLOSE-SESSION-CLOSING-1`, `CORE-CLOSE-DISCARD-AFTER-OWN-1` (no client-reachable closing state, CSF-6) and
`CORE-CLOSE-PROVES-1` (the peer must originate a request; its `ecs` arm is out of scope). Items whose
precondition the `open` posture cannot meet are `SKIP` with it named: `CORE-CARRY-OWN-CAPABILITY-1`,
`CORE-ORDER-DEADLINE-BEFORE-CHAIN-1` arms (a) and (c), `CORE-NEGOTIATE-KEY-TYPES-2` (the suite holds only Ed25519).

## Draft items (§3.7, §3.8) — evidence for a draft, never conformance at the pin

The §3.7 and §3.8 items read a proposal at DRAFT 2, not the pinned text, and the check set says their results
are evidence for the draft, never a conformance result at 0.8.3.41. Every such result says so twice, without
changing the contract's field names: its `message` opens `[evidence for draft PROPOSAL-POST-0.8.3.41-A DRAFT 2,
not conformance at 0.8.3.41]` (or `-B`), and its `observed.draft` names the proposal, its draft, and how the
result is to be reported. A SKIP of a draft item is marked the same way. The §3.8 table's three rows with no
item of their own (G2-a, G3-a, R4-a) are read from `CORE-RESPONSE-REQUEST-ID-1`, `CORE-CARRY-REPLAY-1` (a) and
`CORE-SIGNATURE-BROKEN-COPY-1` (b), whose results are conformance results at the pin and are not marked.

The §3.7 items write: they need a posture that grants `system/tree:put` (S-WRITE), and SKIP with
"S-WRITE not established" otherwise. They write only under a fresh `local/py-entity-core-protocol/cas-<random>`.

## How results are scored

- Outcomes are `GUIDE-CONFORMANCE` §3.6a's five. An arm list scores the worst arm (FAIL > inconclusive > SKIP > PASS).
- Every result carries its control. A PASS whose control ran and did not differ, or did not run where the item
  names one, is rewritten `inconclusive` by the runner. Two items' controls are baselines that must hold
  (`baseline-held`, FINDINGS F-31-2). First-frame items use the item's mutation of the suite's own judgement,
  executed every run.
- A code is read from the decoded `result.data.code` of a `system/protocol/error` result, never as a substring.
- Every response is accepted only if its root binds, a signature over the root by the responder's identity
  entity (the candidate that passed §4.7) verifies, and its `request` equals the envelope name the suite
  computed over what it sent.
- An exception inside an item is a suite defect and scores `inconclusive`, never PASS.

## What was read

`docs/RECIPE-SUITE.md`; the check-set document in full through §3.4 and its §4 findings and §5; the pinned
specification sections the items cite (`ENTITY-CORE-PROTOCOL.md` §1.1–§1.6, §3.1–§3.6, §3.8, §3.13 in part,
§4.0–§4.7, §4.10–§4.11, §5.2 opening, §6.3 opening, §7, §8; `ENTITY-CHANNEL-PLAIN.md` whole;
`ENTITY-CBOR-ENCODING.md` §4.1, §5, §6, Appendix E; the `ecf-conformance` and `channel-bindings` corpora and
the ECF corpus `CHANGELOG.md`); `GUIDE-CONFORMANCE` §2.4a–c, §3.6a, §5.2b.1, §5.2d, §7.0 and
`SPECIFICATION-FORMAT` §7, §8.5, §8.5a (in `entity-system-architecture`); `docs/DESIGN-THE-SUITE-CONTRACT.md`;
`fixtures/`; `postures/`; `tools/peer-run.py --help` and its docstring; `output/peers/*/UP.diag`.
Round 2 added: the check-set document 0.4's §1, §2, §3.7, §3.8 and the §3.1/§3.3/§3.5 items they name; the
0.8.3.41 text's §1.2, §1.3, §3.3, §3.6 (opening), §3.8, §3.9, §4.2, §4.5, §4.6, §4.7, §4.11, §5.2 (opening and
`verify_request`), §6.3 (`get`, `put`), §6.7, §8.2; `GUIDE-CONFORMANCE` §2.4a–c and §3.6a again. No proposal was
opened: the draft items quote what they need.

## What was not read

No peer's source, no reference-oracle source, no recorded result (other than this suite's own runs and
`UP.diag`), nothing under `requirements/`, `docs/status/`, `docs/outbox/` or `docs/agents/memory/`, and nothing
else in `tools/`. Two exposures are declared: the harness injected this repository's `AGENTS.md`,
`AGENTS-STANDARD.md` and `CLAUDE.md` before the first instruction; and while checking the expected shape of an
`IMPLEMENTS` file the author listed `suites/py-prototype/` and saw the first five comment lines of its
`IMPLEMENTS` (a format note; no item, probe or expected value). Nothing from either was used in an expectation. Round 2 declares one more: printing each peer repository's
last commit (`git log --oneline -1`, to see its tip) showed core-go's commit subject, which names a routing packet
and says -41-A was "built and measured at three seats"; it carries no per-item result, and nothing in it was used.
