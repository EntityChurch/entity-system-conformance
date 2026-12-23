# py-entity-core-protocol

**Suite version 0.8.0.** An independent conformance suite for
`checkset/entity-core-protocol/CHECK-SET-ENTITY-CORE-PROTOCOL.md` **version 0.12** (the core profile), which reads
`ENTITY-CORE-PROTOCOL.md` **0.8.5** (sha256 `f911496a78353d2ee9efa97b37ddbf361c045704706eedafbdb6181a73cf0cfc`) pinned
under `spec-data/entity-core-protocol/v0.8.5/`. The runner refuses to run (exit 2) unless the pinned text has that
digest and the check-set document's own header names version 0.12 and that digest; every verdict names both.
(Round 1 read check set 0.1 at 0.8.3.40; round 2, 0.4 at 0.8.3.41; round 3, 0.7 at 0.8.4, added §3.9 and the rest of
§3.5 and §3.6; round 4 re-pinned to 0.8, brought every implemented item to its 0.8 text, and added §3.10–§3.14;
0.4.1 followed check set 0.8.1, which split two items so each asserts what its `validate-peer` check asserts; 0.5.0
follows check set 0.10, at 0.8.4.14 and then 0.8.4.15; 0.6.0 follows check set 0.11, at 0.8.4.18, with the eleven
`CORE-MINT-CAVEAT-*` items; 0.7.0 adds the held drive to `CORE-PREADMISSION-REFUSAL-1` (f); 0.8.0 follows check set 0.12, at 0.8.5.) Built from the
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
| the §3.10–§3.14 terms: σ(X, Y), ptr(Y, X), s + L, E(H; g; ttl), keep-request records, fresh identities, a seat opened as another identity | `ecp/chain.py`, `ecp/items/s310.py`–`s314.py` | core §3.5, §3.6, §6.2, §7.3; check-set §3.10–§3.14 heads | the live sessions |
| deliberate Ed25519 edge signatures (CORE-SIGNATURE-STRICT-1): the neutral point, its non-canonical encoding (y = p + 1), an encoding that decodes to no point, a point of order 8, a mixed-order key and nonce point, k as RFC 8032 §5.1.7 states it, a second valid signature with another nonce point; a lenient equation check | `ecp/ed25519.py` (constructions section) | RFC 8032 §5.1; core §7.3 | unit test `StrictConstructions`: the suite's own §7.3 verifier refuses the eleven refused cases and accepts (mo); the cofactorless equation holds (s reduced mod L) for each refused case but the two no-point ones and the two mixed-order ones, and those two satisfy the cofactored equation, so each case is refused for the rule it names |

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
| the window W of §3.13 (CORE-CAP-HANDLER-TIMESTAMPS-1): the suite's allowance either side of its estimate t0 of p's clock | 60.0 |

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
suite to vary a key until a signature's key sorts before or after another. Items of §3.10–§3.14 generate
further identities per item and per arm (`chain.fresh`, random seeds, never reused), each with a session of its own
where the item says so; E of §3.14 is `identity/3`; B0, Bm (CORE-SIGNATURE-STRICT-1) and D3 (`ml-dsa-65`, the keep
items) are identities whose public key the suite chose as a point or as random bytes. `UP.diag` carries no
peer-id, so each run's first connection is a discovery dial (§4.7, trust on first use) and every later
connection is judged against the peer-id learnt there; the verdict says so (`peer_id_source`). FINDINGS F-32-1.

## Scope this round, and what is deliberately not implemented

`IMPLEMENTS` lists the 365 items run, of the 376 item ids check set 0.12 defines (eight more are retired and never
reissued), in the document's order. Not implemented, with the reason:

| items | reason |
|---|---|
| `CORE-ECS-HANDSHAKE-1`, `CORE-ECS-FRESH-1`, `CORE-ECS-ZERO-DH-1`, `CORE-ECS-MAX-DATA-1`, `CORE-PLAIN-NOT-SERVED-1` | `ecs`-only items, or an `ecs` listener of a peer without `plain`, that no reference-oracle check runs; set aside until the items that have one are all run |
| `CORE-PLAIN-NO-FALLBACK-1`, `CORE-PLAIN-NAMED-1`, `CORE-PLAIN-INITIATOR-REPLAY-1` | the peer under test must dial out to a listener; the items' satisfaction mode is host-seam, and this suite has no listener |
| `CORE-HANDSHAKE-POLICY-NARROWED-1`, `CORE-MEMBER-TYPES-DELIVER-TOKEN-1` | no reference-oracle check runs them; set aside, as above |

Items implemented as a **declared exclusion or unmet precondition** (reported `SKIP` with the reason, never
dropped): `CORE-CLOSE-SESSION-CLOSING-1`, `CORE-CLOSE-DISCARD-AFTER-OWN-1` (host-seam; the posture declares no close
trigger), `CORE-CLOSE-PROVES-1` (wire through the outbound seam; the posture declares no `dispatch-outbound` handler
and the suite has no listener), `CORE-CONNECT-REFUSED-DEADLINE-1` (the posture declares no deadline D, FINDINGS
F-33-4), `CORE-CARRY-OWN-CAPABILITY-1` and `CORE-ORDER-DEADLINE-BEFORE-CHAIN-1` (a) and (c) (FINDINGS F-34-1),
`CORE-NEGOTIATE-KEY-TYPES-2` (the suite holds only Ed25519), `CORE-PREADMISSION-REFUSAL-1` (c) (no declared maximum
envelope size), `CORE-BOUNDARY-AUTHOR-FORMAT-1` (h), (i) (FINDINGS F-38-3). `CORE-CHAIN-SIGNATURE-FROM-STORE-1` (b)
was `inconclusive` at 0.7; at 0.8 it is SKIP naming the co-signing seam, and the item is `not-applicable` where G does
not cover `keep` and `inconclusive` (CSF-87) where `keep` answers `404 handler_not_found`, as its 0.8 text says.

`CORE-HANDSHAKE-DIALER-GRANT-1` and `CORE-HANDSHAKE-DIALER-REPLACED-1` need a second, existing peer R that p dials:
the run declares it (`partner` in the posture record), p is made to dial it through its outbound seam, and `ecp/tap.py`
relays the connection unchanged and reads p's half (`plain` only). With no partner declared they are `SKIP`; where p
does not dial, `inconclusive`. Added at 0.8, reported `SKIP` or `inconclusive` by construction:
`CORE-CAVEAT-UNKNOWN-1` (l) (`inconclusive` on `200` or `403 capability_denied` until CSF-99 is ruled, as the item
says). **Every §3.14 arm that needs p's co-signature is SKIP, "co-signing seam not declared"** (CSF-109, FINDINGS
F-314-1): no posture declares one. The suite reads `co_signing_seam` from the peer's posture record (`{kind: "k",
seed: <p's 32-byte identity seed>}`, seam (k)); seam (o) is not implemented. The deny arms that need no co-signature
(CORE-MULTISIG-FORM-ORDER-1 (f) with its control (f′), CORE-MULTISIG-LOCAL-LISTED-1 (nl), CORE-MULTISIG-LOCAL-SIGNED-1
(ls), (fg)) run every time; an item whose control needs the co-signature is SKIP unless one of its deny arms fails.
§3.11's N is the posture's `max_chain_depth` (or `capability_chain_depth`, `chain_depth`) where its posture record
carries one, else 64 (FINDINGS F-311-1); the result names its source.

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

## What changed at check set 0.8 (round 4)

The suite's version moved from 0.3.0 to 0.4.0: it implements a different definition (0.8) and 101 more items. The
item tables of 0.7 and 0.8 were diffed by item id: 24 items changed text, none was removed. Of the 24, 22 changed only
their `oracle_check` field. The two whose obligations changed: `CORE-ORDER-DEADLINE-BEFORE-CHAIN-1` (c) now builds N+1
delegations, N+2 links (still SKIP: no posture declares N for it) and `CORE-CHAIN-SIGNATURE-FROM-STORE-1` (see the
section above). **`oracle_check` is now copied from the document at load** (`ecp/runner.py`): every `<category>/<name>`
the item's `oracle_check` field lists, in its order, comma-joined, or `none` when the field begins with `none`; an id
written as two entries (CORE-PREADMISSION-REFUSAL-1 and its arm (d)) carries the union. The strings in the item modules
are no longer the source, so the field cannot drift from the document; a unit test asserts the registry equals it.

Added: §3.10 (`ecp/items/s310.py`, 23 items), §3.11 (`s311.py`, 21), §3.12 (`s312.py`, 22), §3.13 (`s313.py`, 26),
§3.14 (`s314.py`, 9). `Seat` (`ecp/chain.py`) can now be opened as another identity, with or without LIVE_L (a fresh
identity's token may expire before t0 + 30 min), and carries a request with signatures the item builds in place of
the author's (`sig_fn`). The runner's conversion of `*_s` members to milliseconds now converts only numbers (a member
whose name ends `_s` and holds anything else is left as it is). Readings this round chose are in FINDINGS F-310-1 to
F-314-1.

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
- "Stored nothing" (§3.10 terms) compares the pointer read just before the keep with the same read after it (FINDINGS
  F-310-2). "Returns no X" (a read of an unbound path) is any signed, named answer that carries no entity: a `404`,
  or a `200` with no entity. A refusal of the read is neither, and is recorded.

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

Round 4 (check set 0.8): the recipe again and this round's brief; the check-set document 0.8's §1, §2, the §3.9 terms,
§3.10–§3.14 in full, the head of §4 and §4.10–§4.14 in full, and `CORE-GRANT-RECORD-1`; the 0.7 text through `git show`
only, to diff the item tables by id (the diff was read for every changed item); the 0.8.4 text's §3.5 (whole), §7.3
(whole), §6.2 (the signature handler, `keep-request`, `keep-result`, the handler list), §3.6 (`policy-entry`,
`token`, `multi-granter`, `revoke-request`), §3.9 (`listing`), §3.12 (`register-request`, `register-result`), §4.2
(whole), §6.3 (`get`, `put`, removal, the path check, `put` admission, the capability model), §6.5 (the dispatch chain's
address gate), and the lines a search for `audience`, `unexpected_params` and `policy-entry` returned (§3.2, §3.3's
400 row, §4.7's table, §5.2a, §9.1); `docs/DESIGN-THE-SUITE-CONTRACT.md` (its `oracle_check` rule);
`tools/peer-run.py --help` and its docstring; `postures/open.diag`; `output/peers/{go,core-rust}/UP.diag`. No proposal
was opened.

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
Round 4 declares: the harness again injected `AGENTS.md`, `AGENTS-STANDARD.md` and `CLAUDE.md` (and the parent
directories' `CLAUDE.md` shims) before the first instruction, and its context carried this repository's five most
recent commit subjects; one reads "check set 0.8: group 2 complete, 101 items from the 0.8.4 text, findings CSF-87..112",
one "authz through the whole loop: suite 0.3.0 on five peers, the open posture states peers, four packets". None names
a per-item result, and `AGENTS.md` was found to carry none. Git was used only for `git show` of the 0.7 check-set text,
as the brief directs; no `git log` was read. Listing `output/peers/` showed peer directory names. No other suite's
source, peer source, oracle source, recorded result, `docs/status/`, `docs/outbox/`, `docs/agents/`, or proposal was
opened. Running `make lint` (to check the
tree's gates, which pass) printed the gates' summaries over the superseded `requirements/` corpus (counts, and one
requirement id named "fit for bring-up"); it names no check-set item and no peer answer, and nothing in it was used.
