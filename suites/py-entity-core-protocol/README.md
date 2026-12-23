# py-entity-core-protocol

**Suite version 0.3.0.** An independent conformance suite for
`checkset/entity-core-protocol/CHECK-SET-ENTITY-CORE-PROTOCOL.md` **version 0.7** (the core profile), which reads
`ENTITY-CORE-PROTOCOL.md` **0.8.4** (sha256 `79f84bb1b76d3e05dfbba9690b745bda845f9965eab1fa6cb2d9e35157548668`) pinned
under `spec-data/entity-core-protocol/v0.8.4/`. The runner refuses to run (exit 2) unless the pinned text has that
digest and the check-set document's own header names version 0.7 and that digest; every verdict names both.
(Round 1 read check set 0.1 at 0.8.3.40; round 2, 0.4 at 0.8.3.41; round 3, this one, re-pinned to 0.7 at 0.8.4,
re-read every implemented item against its 0.7 text, and added §3.9 and the rest of §3.5 and §3.6.) Built from the
check-set document, the pinned specification and the documents `docs/RECIPE-SUITE.md` §1 lists, and nothing else.
Python 3.12, standard library only.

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
tools/peer-run.py local --cwd suites/py-entity-core-protocol -- -m unittest discover -s tests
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
| capability links, roots, the §3.9 terms; the suite's reading of coverage and attenuation (setup checks only) | `ecp/chain.py` | core §3.6, §5.1, §5.2, §5.4, §5.5, §5.5a, §5.6, §6.2; check-set §3.9 head | unit tests `ChainReading` (a wider child, a foreign-frame child, a peers-widening child and an infinite child under a finite parent are each refused; a Reserved key_type is not a peer-id) |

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
| CORE-AUTHZ-EXPIRED-1 (r), CORE-AUTHZ-RECORD-ORDER-1 (e): a `ttl_ms: 1` root presented after | S + 10 s from its mint, S as above (the item) |
| CORE-CONNECT-REFUSED-DEADLINE-1's allowance A (only when the posture declares D) | 5.0 |

"Closed with no byte" is scored as the check-set §3.1 head says: end of stream with zero bytes received →
the peer closed (PASS); any byte → FAIL; still open at W → the probe is sent, and if it is unanswered the
result is `inconclusive` (the peer said nothing), if answered FAIL. A connection reset counts as an end and is
recorded (`reset`). The suite distinguishes *the peer closed* (EOF, zero bytes) from *the peer said nothing*
(deadline passed, connection open).

## Identities and the dialed peer-id

The suite holds four Ed25519 identities from fixed seeds (`sha256("py-entity-core-protocol/identity/<n>")`):
S (the session's identity), a second key (K2, used for "another key" arms, as the second identity of
CORE-GRANT-GRANTEE-1, and as B of §3.5 and §3.9), A (the third-party author of carried requests, §3.4), and D
(§3.9's identity that never authors). Some §3.5 arms generate a fresh identity per run where the item asks the
suite to vary a key until a signature's key sorts before or after another. `UP.diag` carries no
peer-id, so each run's first connection is a discovery dial (§4.7, trust on first use) and every later
connection is judged against the peer-id learnt there; the verdict says so (`peer_id_source`). FINDINGS F-32-1.

## Scope this round, and what is deliberately not implemented

`IMPLEMENTS` lists the 158 items run, in the document's order: every `plain` and binding-independent item of
§3.1–§3.9 except those below. Not implemented, with the reason:

| items | reason |
|---|---|
| `CORE-CHANNEL-TCP-ECS-1`, `CORE-ECS-HANDSHAKE-1`, `CORE-ECS-MALFORMED-FLIGHT-1`, `CORE-ECS-RETRY-1`, `CORE-ECS-NO-SUITE-1`, `CORE-ECS-EK-CHECK-1`, `CORE-ECS-ZERO-DH-1`, `CORE-ECS-FRESH-1`, `CORE-ECS-PROTECTION-1`, `CORE-ECS-MAX-DATA-1`, `CORE-FIRSTFRAME-ECS-SEALED-1`, `CORE-EXPIRY-ABSENT-2`, `CORE-PLAIN-NOT-SERVED-1` | their binding is `ecs` only (or a secure binding only, or an `ecs` listener of a peer without `plain`); this suite runs `plain` only |
| `CORE-PLAIN-NO-FALLBACK-1`, `CORE-PLAIN-NAMED-1`, `CORE-PLAIN-INITIATOR-REPLAY-1` | the peer under test must dial out to a listener; the items' satisfaction mode is host-seam, and this suite has no listener |

Items implemented as a **declared exclusion or unmet precondition** (reported `SKIP` with the reason, never
dropped): `CORE-CLOSE-SESSION-CLOSING-1`, `CORE-CLOSE-DISCARD-AFTER-OWN-1` (host-seam; the posture declares no close
trigger), `CORE-CLOSE-PROVES-1` (wire through the outbound seam; the posture declares no `dispatch-outbound` handler
and the suite has no listener), `CORE-CONNECT-REFUSED-DEADLINE-1` (the posture declares no deadline D, FINDINGS
F-33-4), `CORE-CARRY-OWN-CAPABILITY-1` and `CORE-ORDER-DEADLINE-BEFORE-CHAIN-1` (a) and (c) (FINDINGS F-34-1),
`CORE-NEGOTIATE-KEY-TYPES-2` (the suite holds only Ed25519), `CORE-PREADMISSION-REFUSAL-1` (c) (no declared maximum
envelope size), `CORE-BOUNDARY-AUTHOR-FORMAT-1` (h), (i) (FINDINGS F-38-3). `CORE-CHAIN-SIGNATURE-FROM-STORE-1` (b)
is `inconclusive`, as the item says.

## What changed at check set 0.7 (round 3)

The suite's version moved from 0.2.0 to 0.3.0 because it now implements a different definition. Implementations
changed to follow the 0.7 text of items whose ids did not change: `CORE-CHANNEL-PREAUTH-FRAME-1` (a `CLOSE` is FAIL;
control (c) admits any answer), `CORE-CLOSE-FRAME-BOUNDARY-1` (a coded 400 is FAIL), `CORE-CLOSE-PROVES-1` (new
satisfaction mode, still SKIP), `CORE-PLAIN-PROOF-FIELDS-1` and `CORE-AUTHN-PROOF-MEMBER-ABSENT-1` (every arm
`401 authentication_failed`), `CORE-CONNECT-UNIMPLEMENTED-1` (a ping handler's params refusal is the undeclared
not-applicable condition), `CORE-DISPATCH-UNAUTHORIZED-OPERATION-1` (404 is FAIL), `CORE-BOUNDARY-EMPTY-REQUEST-ID-1`
(arm (b) scored), every §3.7 and §3.8 item (no longer draft evidence: conformance items at 0.8.4),
`CORE-TREE-PUT-CAS-SPELLING-1` (400 `invalid_params` / `unsupported_content_hash_format`, new arm (e)),
`CORE-TREE-PUT-CAS-NULL-1` (any 400 FAIL), `CORE-AUTHN-ZERO-GRANT-TOKEN-1` and `CORE-AUTHN-MALFORMED-GRANT-TOKEN-1`
(controls; MALFORMED now asserts the refusal is named), `CORE-PREAUTH-NO-BYTE-1` (control (c)),
`CORE-BOUNDARY-NONTEXT-REQUEST-ID-1` ((b) admits `""`), `CORE-BOUNDARY-AUTHOR-FORMAT-1` (format `0x02`, arms
(a)–(i)) and `CORE-CHAIN-SIGNATURE-FROM-STORE-1` (now expects `403`: the store is never read). The suite's
`is_canonical_peer_id` follows 0.8.4's "allocated means not Reserved" (§5.2, §1.5). A response that names an earlier
request on the session is set aside rather than taken as the answer to a later one (§3.3: a caller accepts by
`request`).

Added: `CORE-AUTHN-NO-PEER-ENTITY-1`, `CORE-GRANT-REPLACED-3`, `CORE-CONNECT-REFUSED-DEADLINE-1`, the 19 §3.5 items
round 2 did not implement, the seven §3.6 items (with C-NARROW's absolute pattern), and the 22 §3.9 items.
`ecp/chain.py` holds the §3.9 terms (t0, LIVE_L, PAST_L, FUTURE_L, child(X), T(...), PROBE, OUT, the record and marker
paths) and the suite's own reading of §5.2/§5.4/§5.6 coverage, used only to decide whether an item's declared setup
holds (a SKIP), never an expected value. B is `identity/2`, D is `identity/4` (both fixed seeds).

## How results are scored

- Outcomes are `GUIDE-CONFORMANCE` §3.6a's five. An arm list scores the worst arm (FAIL > inconclusive > SKIP > PASS).
- Every result carries its control. A PASS whose control ran and did not differ, or did not run where the item
  names one, is rewritten `inconclusive` by the runner. Some items' controls are baselines that must hold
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
Round 3 (check set 0.7): the recipe again; the check-set document 0.7 in full (§1, §2, §3.1–§3.9, §4 and §5); the
0.8.4 text's §1.2, §1.4 (normalize, dispatch_path, inbound dispatch), §1.5, §2.1, §3.6, §3.7, §3.9 (tree types), §3.12,
§5.1, §5.2 (the order, `verify_request`, `matches_scope`, `check_permission`, `is_canonical_peer_id`,
`grant_readable`), §5.2a, §5.4 (canonicalize, matches_pattern, validate_absolute_path), §5.5, §5.5a, §5.6, §5.7, §5.8,
§6.2 (capability handler, signature `keep`, handlers handler, mints at a caller's request, `revoke`), §9.5 (opening);
the 0.8.4 `MANIFEST.md` and the diff of the corpus `CHANGELOG.md`/`README.md` against 0.8.3.41 (no `.cbor` moved);
`GUIDE-CONFORMANCE` §2.4a–c, §3.6a, §5.2b, §5.2b.1, §5.2d, §7.0 and `SPECIFICATION-FORMAT` §7, §8.5, §8.5a;
`docs/DESIGN-THE-SUITE-CONTRACT.md`; `postures/open.diag`; `output/peers/{core-go,go,core-rust,ocaml}/UP.diag`.

## What was not read

No peer's source, no reference-oracle source, no recorded result (other than this suite's own runs and
`UP.diag`), nothing under `requirements/`, `docs/status/`, `docs/outbox/` or `docs/agents/memory/`, and nothing
else in `tools/`. Two exposures are declared: the harness injected this repository's `AGENTS.md`,
`AGENTS-STANDARD.md` and `CLAUDE.md` before the first instruction; and while checking the expected shape of an
`IMPLEMENTS` file the author listed `suites/py-prototype/` and saw the first five comment lines of its
`IMPLEMENTS` (a format note; no item, probe or expected value). Nothing from either was used in an expectation. Round 2 declares one more: printing each peer repository's
last commit (`git log --oneline -1`, to see its tip) showed core-go's commit subject, which names a routing packet
and says -41-A was "built and measured at three seats"; it carries no per-item result, and nothing in it was used.
Round 3 declares: the harness again injected `AGENTS.md`, `AGENTS-STANDARD.md` and `CLAUDE.md` (and the parent
directories' `CLAUDE.md` shims) before the first instruction, and its context carried this repository's five most
recent commit subjects (one reads "check set 0.7: authz (§3.9), 22 items from the 0.8.4 text, and C-NARROW made
absolute"; none names a per-item result). Listing the parent directory showed sibling repository names only.
`output/peers/go/UP.diag` names a dirty path in the keystone tree (a file name, no content). No other suite's
source, peer source, oracle source, recorded result, `docs/status/`, `docs/outbox/`, `docs/agents/`, or git log
body or diff was opened.
