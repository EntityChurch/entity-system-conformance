# Changelog

All notable changes to this project are documented here.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [0.8.5] — 2026-12-23

**The number.** `0.8.5`. This repository's version follows the Entity Core Protocol's release line, as `0.8.4` set
out: the number is the protocol release the check set reads. The check set reads `ENTITY-CORE-PROTOCOL.md` 0.8.5, the
protocol's release text, so this release takes its number. It is not a coverage claim, and it is not a statement about
whether this release breaks anything, which the next paragraph answers on its own.

**Is it breaking?** Asked as three questions against the public surface stated in `AGENTS.md`. Part of that surface
was removed: yes, eight check-set item ids are retired. A behaviour an existing caller can notice: yes, some items
now expect a different outcome, and some arms that passed now report `inconclusive`. A format something else pins: no,
since the verdict document only gained optional fields. The specification snapshot the check set reads moved, and two
superseded snapshots are no longer carried.

### Changed in ways that can break an existing caller

- **Eight check-set item ids are retired**, never reissued: `CORE-GRANT-REPLACED-1` to `-5` and
  `CORE-HANDSHAKE-DIALER-REPLACED-1` (the text no longer has a fresh mint revoke the token it replaces), plus
  `CORE-CHAIN-ROOT-SIGNATURE-1` and `CORE-CAP-REVOKE-REASON-1` (each folded into the arms of another item). *A result
  keyed to one of them is not produced again. It still means what it meant against the text it read. A consumer that
  joins on item id must stop expecting these.*
- **Some items expect a different outcome**, because the text they read moved, or because an item had been narrowed and
  its reading was restored. The largest change is that a mint revokes nothing: `CORE-GRANT-EARLIER-LIVE-1` to `-3`
  expect the earlier token to stay live. The rest are listed per check-set version under *Check set* below. *A consumer
  that compared a peer's outcome on an item across releases must compare within one check-set version.*
- **Rule 4 applies to every arm.** An arm whose negative control came out `same` reports `inconclusive`, not `PASS`.
  *A consumer that counted arm passes will count fewer of them.*
- **The check set reads `ENTITY-CORE-PROTOCOL.md` 0.8.5** (pinned under `spec-data/entity-core-protocol/v0.8.5/`).
  The `v0.8.4` and `v0.8.3.41` snapshots are no longer carried; `.release-removals` says where to find them.

### Check set

- **0.12**: the document reads `ENTITY-CORE-PROTOCOL.md` 0.8.5, the protocol's release text, named by version and
  sha256; the conformance-suite document is still 1.4. Two of the pinned documents moved since 0.8.4.18: the core, and
  `ENTITY-NATIVE-TYPE-SYSTEM.md` (4.15 to 4.17). The core folds what a reader verifies with travels to it (an
  `authenticate`'s `grant` carries its token and signature, either end serves `renew`, a response to a request another
  peer authored carries the responder's identity, `validate` descends into named types, a `put` answers a
  `system/hash`), and fourteen places where a copy disagreed with its home now follow the home.
  - `CORE-CAP-REVOKE-ZERO-TOKEN-1` **expects a different outcome**: a `revoke` whose `token` is `ZERO_HASH` is
    `400 invalid_params` and writes no marker (§3.6 now names the case). It expected `200` and the marker, which
    finding CSF-100 had decided from the earlier text. Its control is a hash one byte from `ZERO_HASH`, answered `200`.
  - Fifteen quotations in fourteen items no longer matched the text, and each is restated. No other expectation moves.
  - New, ten items: an `authenticate` that carries `grant` carries the token, the signature over it and the
    initiator's identity (`CORE-HANDSHAKE-DIALER-GRANT-CARRIED-1`); the dialing end serves `renew`
    (`CORE-RENEW-DIALER-1`), and a `renew` where floor and policy give nothing is `200` with a grant covering nothing
    (`CORE-RENEW-EMPTY-1`); a response, and a refusal from member types on, to a request whose `author` is not the
    session's peer carries the responder's identity entity (`CORE-RESPONSE-IDENTITY-1`, `-2`); a `put` answers a
    `system/hash` of what it bound, and `ZERO_HASH` after a removal (`CORE-TREE-PUT-RESULT-1`, `-2`); an unrepresentable
    temporal field is refused in the chain step's first pass, after collection and never as validity
    (`CORE-CHAIN-TIME-PASS-1`); an identity entity that names no `key_type` string is `401` as an author and
    `403 capability_denied` as a granter, never `400 unsupported_key_type` (`CORE-KEYTYPE-ABSENT-AUTHOR-1`,
    `-GRANTER-1`).
  - The items whose subject is the peer as the one that dials can send it a `connect:renew` on the connection it
    opened, by the seat a party on a `plain` path has (`ENTITY-CHANNEL-PLAIN` §3). That party still holds no key and
    signs nothing.
- **Breaking?** Yes for 0.12 on its own: one item's expectation moves (`CORE-CAP-REVOKE-ZERO-TOKEN-1`). No item id is
  retired.
- **0.11**: the document reads `ENTITY-CORE-PROTOCOL.md` 0.8.4.18, named by version and sha256; the conformance-suite
  document is still 1.4. Of everything the check set pins, only the core moved. It folds three changes: a grant grants
  what each of its entries grants, and a handler reads an entry's terms so that delegation cannot widen them (§3.6,
  §5.2); a key pair's form is its key type's, in wording only (§1.2a, §1.4, §1.5, §8.1); and a mint at a caller's
  request is judged as a delegation from the presented capability (§4.4, §5.7, §6.2 rule 4).
  - Eight items quote a passage the core reworded, and each is restated: `CORE-MINT-FRAME-CONFIGURE-1`,
    `CORE-MINT-FRAME-REGISTER-1`, `CORE-MINT-EXCEEDS-REGISTER-1`, `CORE-CONFIGURE-AUTHZ-POLICY-PATH-1`,
    `CORE-CAP-CONFIGURE-PATTERN-INVALID-1`, `CORE-CAP-CONFIGURE-PEER-SET-1`, `CORE-CAP-REQUEST-CLAMP-1` and
    `CORE-NEGOTIATE-FLOOR-1`. No expectation moves: no chain those items present carries `delegation_caveats`, so the
    new rule imposes nothing on them, and the floor item drives the offered sets, which did not change.
  - New, eleven items from §6.2 rule 4 (*Mints at a caller's request*), each paired with the same drive under a chain
    that differs only in the caveat: a `request`, a `configure` and a `register` under a leaf carrying
    `no_delegation: true` are `403 capability_denied` and write nothing, and a `register` whose grant scope is empty is
    not refused (`CORE-MINT-CAVEAT-REQUEST-REFUSED-1`, `-CONFIGURE-REFUSED-1`, `-REGISTER-REFUSED-1`); a minted token
    carries the `max_delegation_depth` that remains, counted from the leaf or from an ancestor
    (`CORE-MINT-CAVEAT-DEPTH-CARRIED-1`, `-DEPTH-ANCESTOR-1`, `-DEPTH-ANCESTOR-2`); a `max_delegation_ttl` clamps the
    mint, and a clamp that leaves no lifetime is `403 capability_expired` (`CORE-MINT-CAVEAT-TTL-CLAMP-1`,
    `-TTL-EXPIRED-1`); a handshake under an entry a caller configured carries the depth that chain leaves, and
    `max_delegation_depth: 0` where it denies (`CORE-MINT-CAVEAT-HANDSHAKE-DEPTH-1`, `-HANDSHAKE-DENIED-1`); and the
    ttl clamp binds a handler's grant and a handshake token but not the policy entry (`CORE-MINT-CAVEAT-HELD-ONLY-1`).
  - `CORE-TREE-DELETE-1` gains (unbound_null): a `put` with `entity` present and null at an unbound path is
    `404 not_found`, as the absent form is (§6.3: *"When `entity` is absent or null"*). Its two `entity: null` arms at a
    bound path, already scored, now say which reference-oracle check each corresponds to.
  - `CORE-PREADMISSION-REFUSAL-1` (f) drives each member a second time with the in-flight request held: a request whose
    handler awaits the suite's answer to an outbound call is admitted first, so it is in flight when the refused frame
    is read, whatever the peer's read timing. Each (f) arm combines its two drives: a failure in either fails it, and a
    pass in either passes it. No expectation moves; a peer that reads an over-bound frame whole before refusing it can now
    be measured.
- **Breaking?** No for 0.11 on its own: every change is additive, no item id is retired, and no existing item's
  expectation moves. The release as a whole is breaking, because 0.10 below retires six ids.
- **0.10**: the document reads `ENTITY-CORE-PROTOCOL.md` 0.8.4.15 and `ENTITY-CORE-CONFORMANCE-SUITE.md` 1.4, and
  takes its item rules from `GUIDE-CONFORMANCE` 1.0, named by version and sha256. Every item was restated against
  that text; 0.8.4.15 differs from 0.8.4.14 only by withdrawing `open_connection_only`, which no item cites.
  - An item's `drives` cites the section that is the rule's home, and the conformance-suite document's §8 entry
    where one states the drive; it no longer quotes the core's §9.1 inventory, which at this text lists no rows.
  - **A mint revokes nothing** (core §4.2). Six items asserted the rule this text withdraws, that a fresh handshake
    mint revokes the token it replaces: `CORE-GRANT-REPLACED-1` to `-5` and `CORE-HANDSHAKE-DIALER-REPLACED-1`. They
    are retired, each with a note saying why, and their ids are not reissued. Two new items test what the text says
    instead: `CORE-GRANT-EARLIER-LIVE-1` (a fresh `authenticate`) and `CORE-GRANT-EARLIER-LIVE-2` (a `renew`) leave
    the earlier token live.
  - A peer may drop an issuance record at any time (§5.1). Items that failed a peer for refusing a token whose
    record it had dropped now score that answer `inconclusive`.
  - `CORE-TREE-DELETE-1` scores an absent `entity` and `entity: null` as separate arms, since §3.9 and §6.3 name
    both. `CORE-HANDLER-BOOTSTRAP-1` scores two obligations as separate arms: the interface matches §6.2's manifest,
    and every type it names is published. `CORE-MEMBER-EXTENSION-NOT-CORE-1`'s negative control no longer depends on
    whether member types judges `deliver_token`, which the text leaves open (CSF-130).
  - §4's findings are restated at this text, with CSF-120 to CSF-130 new.
  - `CORE-PREADMISSION-REFUSAL-1`: the frame cut by a `CLOSE` and the transport ending mid-frame are reported as the
    arms the item names them, (a2-close) and (a2-end). Arm (b) adds a second input, a hello the caller sends (§3.3:
    the one hello-rooted frame is the responder's first). Arm (c) finds the peer's bound as `CORE-BOUND-PAYLOAD-1`
    does, the declared maximum or else the peer's own edge, where before it was SKIP without a declared value. Arm (f)
    is one arm per member whose frame is consumed whole, (f-a1), (f-b), (f-c) and (f-d), and asserts that the peer
    continues: a request after the refusal, on the same session, is answered.
  - An arm name in a join cell may contain a hyphen, as the items write some of them.
  - `CORE-GRANT-EARLIER-LIVE-1` and `-2` measured nothing at a peer that returns the token it had already minted, which
    §4.2 permits for the same scope. Each now narrows the identity's own policy entry before the second mint, so the
    granter must mint afresh (§4.2: *"grants the same scope"*), and the earlier token is unaltered by the write
    (§6.2). A second mint that still returns the earlier token is `inconclusive`, no longer not-applicable.
  - `CORE-ORDER-DEADLINE-BEFORE-CHAIN-1` gains three arms the text makes drivable: an expired request whose
    `capability`, a carried link's `parent`, or the leaf's `grantee` is under a format the peer does not run is
    `403 request_expired`, each with its live control `400 unsupported_content_hash_format`. Each arm is judged by its
    own control.
  - New, `CORE-CHAIN-PASS-ORDER-1`: after `minted_under`, the link tests run in §5.5's four passes and the earlier
    pass decides — structure before address format (s), format before the root's trust (f), format before the lookup
    of a granter that does not decode (m), and the root's trust before pass 4's lookups (t), each with its own control.
  - `CORE-CAVEAT-FORM-1` gains (ln) and (lb): a carrier whose `delegation_caveats` is not a map, or carries
    `no_delegation: 1`, is admitted presented alone, as a carrier with an unknown key is (§5.7).
  - New, from §1.5's *Where this binds*: `CORE-KEYTYPE-AUTHOR-1` (an `author` whose `key_type` the peer does not verify,
    allocated or unlisted, is `400 unsupported_key_type`), `CORE-KEYTYPE-GRANTER-1` (the same for a delegating link's
    single-sig `granter`) and `CORE-KEYTYPE-MULTI-1` (a multi-granter signer of such a key type is not counted, and
    nothing is refused for it).
  - New, `CORE-MEMBER-PARAMS-FORMAT-1`: a `params` whose `content_hash` is under a format the peer does not run is
    `400 unsupported_content_hash_format`, on an authored request and on `connect:renew` alike (§4.7 step 1a), and a
    mistyped member is refused first, `400 invalid_request` (§5.2: malformed wins).
  - `CORE-AUTHN-PEERID-KEYTYPE-1` gains four arms: a `peer_id` whose key-type varint is two, three or nine bytes and
    names no allocated key type is `400 unsupported_key_type` (no experimental-range exception), and one of ten bytes,
    which does not decode, is `400 invalid_request`.
  - New, `CORE-VARINT-ONE-ENCODING-1`: a format-code varint has one encoding (§7.3). A minimal nine-byte code names a
    format the peer does not run; a ten-byte or non-minimal one is malformed. Scored as an `included` key, as the
    `capability`, and as a link's `parent`, each at the code that site's rule gives.
  - New: `CORE-TREE-PUT-TRAILING-SLASH-1` (a `put` whose single target ends in `/` is `400 malformed_resource`, §3.3)
    and `CORE-TREE-DELETION-MARKER-1` (a `system/deletion-marker` put at a path is an ordinary binding, §9.5). The
    type system's §4.9 says the live tree MUST NOT hold a marker; the item follows the core, and finding CSF-131 asks
    which governs a caller's `put`.
  - New, `CORE-CHAIN-LINK-TYPE-1`: a token's fields under another type are refused `403 capability_denied`, whether
    presented or as a middle link (§5.5: every entity a chain collects is a `system/capability/token`).
  - New, `CORE-PATH-PEERS-LISTING-1`: a listing omits, and does not count, an entry that only a grant scoped by `peers`
    to another peer covers (§6.3 `check_path_permission`).
- **Breaking?** Yes. Six item ids are retired, so a result keyed to one of them is not produced again; it still
  means what it meant at the text it read.
- **0.9**: four sections of group 3.
  - §3.15, type publication — three items over the 54 types of the core's type floor (§9.5): the `system/type/`
    listing, each floor type published at its path, and each the definition the text gives. One arm per type.
  - §3.16, handlers — the bootstrap handlers as published (an interface for discovery, a handler for dispatch), and
    `register`'s five writes, its refusal, and its target count.
  - §3.17, the tree handler — `get`, `put`, listings, removal, conditional writes, `put` admission, non-canonical
    entities, paths, and the effective set; the items that drive one of §9.5a's vectors carry its id.
  - §3.18, declarations, encoding, resource bounds and namespaces — the crypto floor as offered, the form of
    everything a peer sends, the payload bound, a connection flood, and other peers' namespaces in the local tree.
  - Findings CSF-113 to CSF-117. Where an item reads its section more strictly than the reference oracle does, the
    item says so.
  - `oracle_check` join keys added to seven existing items, and corrected on one that named a renamed check.
  - §3.19, the frames before establishment — what is answered before a session exists, the bound on bytes before
    it, the nesting-depth bound, and what is pipelined behind the `authenticate`.
  - `CORE-PREAUTH-DEPTH-1`'s control nests its member one level, since the depth bound is the peer's to declare.
    `OVER` (§3.19's definitions) is a frame's length prefix past the bound, with none of its body.
  - Positive cases that four items held as negative controls are now arms, each with its own expectation:
    `CORE-CHAIN-MAX-TTL-1` (eq), `CORE-CAPTOK-FORM-DISPATCH-1` (a, x), `CORE-BOUNDARY-AUTHOR-FORMAT-1` (1, 2),
    `CORE-AUTHZ-ID-SCOPE-LITERAL-1` (e).
  - About fifty `oracle_check` cells that named one arm of an item in prose now name it as an arm join.
  - §3.20, format codes and key types — fourteen items over §1.2's and §1.5's registries: three over the wire (the
    responder's identity entity and `peer_id` as presented, and an `authenticate` naming a key type the responder does
    not verify), and eleven computed by a suite against its own codec, from the `crypto-agility` corpus (Ed448,
    SHA-384, the varint vectors) and from the tables.
  - `CORE-PEER-HASH-BASIS-1`: an identity entity's content hash is a function of `{public_key, key_type}` alone.
    `oracle_check` joins for `peer_canonicalization` on four existing items, and
    `CORE-CAP-CONFIGURE-PATTERN-INVALID-1`'s two accepted forms (y1, y2) are arms.
  - §3.21, many requests on one session, and load (§4.8, §4.9, §6.11): demultiplexing, frame-write atomicity, a
    request behind a handler that awaits an outbound dispatch, concurrent reentrant calls back to the caller,
    sustained load, and connection churn. The text pins no count, rate or latency, so each item states its own.
  - The `ecs` binding: the listener over TCP, the encapsulation-key check, an offer with no supported suite, a retry,
    eleven malformed first flights, five transport messages that fail to decrypt, and the first frame sealed at
    nonce 0. `CORE-PREAUTH-BOUND-G-1` gains arm p4c, the bytes-before-establishment bound counted through the tag
    that protects the `authenticate`.
  - New items: `CORE-GRANT-UNTOUCHED-1` (a token nothing revoked keeps answering after every other item),
    `CORE-GRANT-REPLACED-5` (past half a token's life, the token a renewal or a fresh handshake replaces is revoked),
    `CORE-HANDSHAKE-DEAD-ENTRY-1`, `CORE-AUTHZ-TIME-UNREPRESENTABLE-1`, `CORE-DISPATCH-ECHO-1`.
  - Existing items whose drive changed: `CORE-CONCURRENT-REENTRY-1` names its target as §1.4 names another peer
    (`entity://{peer}/…`) and presents the reentry credential; `CORE-CONCURRENT-NO-HEAD-OF-LINE-1`'s slow request is a
    dispatch whose reentrant call the suite holds; `CORE-CHAIN-NEVER-MATCH-1` (rn: one grant, no resource; rd: a
    `../` resources pattern); `CORE-ORDER-DEADLINE-BEFORE-CHAIN-1` (a), (c) and `CORE-CARRY-OWN-CAPABILITY-1` built
    without a posture precondition; `CORE-BOUNDARY-AUTHOR-FORMAT-1` (h, i) and `CORE-CHAIN-SIGNATURE-FROM-STORE-1` (b)
    through the co-signing seam; `CORE-CAVEAT-UNKNOWN-1` (l) scored as the deny §5.7's sentence gives;
    `CORE-TYPE-FLOOR-DEFINITION-1` compares `core/envelope` with both readings of its field types.
  - `CORE-HANDSHAKE-DIALER-GRANT-1` and `CORE-HANDSHAKE-DIALER-REPLACED-1` are driven, no longer declared exclusions. The
    peer under test dials a second, existing peer through its outbound seam, under a credential that peer minted (§1.4),
    and a relay on the path reads its `authenticate` (`plain`). REPLACED reads the revocation marker (§5.1) where it used
    to present the replaced token on a fresh session, whose own handshake would have revoked it regardless (§4.2).
- **Items that measured nothing at some peers now measure there.** Where an item skipped, or came back
  `inconclusive` or `not-applicable`, at a peer the reference checker gave a verdict for, the cause was in the item:
  - `CORE-SIGNATURE-ALGORITHM-IGNORED-1` and `CORE-SIGNATURE-ANY-LINK-1`: the negative control requires a signed, coded
    refusal (`GUIDE-CONFORMANCE` §2.4a asks the negative half to be refused). The code the text gives is recorded, and
    scored by the signature and chain items.
  - `CORE-SIGNATURE-ANY-AUTHOR-1` and `CORE-SIGNATURE-ANY-LINK-1` rebuild the genuine signature when its key sits so
    near one end of the canonical key order that no extra signature can be placed beyond it.
  - `CORE-REGISTER-WRITES-1`: after `unregister`, the control accepts the signed answer of a handler registered above
    the path (§6.6's longest-prefix walk), as well as `404 handler_not_found`; either shows the handler is gone.
  - `CORE-MINTED-UNDER-REVOKED-CONFIGURE-1` and `CORE-HANDSHAKE-DEAD-ENTRY-1` no longer skip where the peer's floor grant
    already covers the area: they read the delivered token's `grants` (§4.4), and are `inconclusive` only where that
    shows nothing either.
  - `CORE-GRANT-REPLACED-1` and `CORE-GRANT-REPLACED-3`: where the granter returns the token it minted before (§4.2's
    MAY), the one token must be honored, which is the only way the rule can break there.
  - `CORE-AUTHZ-NO-CATCHALL-1` joins the reference check by arm (r), the root case that check drives.
- **Read back against the text.** Every item was re-read against the 0.8.4 text. Where an item had been narrowed or
  widened to agree with the reference checker or with the peers, its reading of the text is restored as its own arm, with
  no join, beside the checker's input, so that a difference shows instead of being absorbed. Arms that could not fail
  were made to discriminate, or now report `inconclusive`. In detail:
  - §3.1: items that run over any binding build their transport messages in the dialed binding's form, and `plain` items
    are `not-applicable` off `plain`. `CORE-PLAIN-BINDING-1` and `CORE-PLAIN-CHANNEL-1` score the first frame
    themselves, so a wrong binding, signature or channel is a FAIL rather than a SKIP. `CORE-CHANNEL-FOREIGN-OPENING-1`
    (a), (c) are `inconclusive` when the connection is still open at the window, since the text pins no deadline.
  - §3.2–§3.3: *the peer dialed* is the identity the run declares for the peer, not what the peer said on the run's first
    connection. `CORE-CONNECT-UNIMPLEMENTED-1` requires exactly `501 unsupported_operation`. `CORE-GRANT-OPERABLE-1` and
    `CORE-GRANT-FLOOR-1` require `200`. `CORE-GRANT-UNTOUCHED-1` no longer fails a token that expires during the run.
    `CORE-NEGOTIATE-KEY-TYPES-2` runs with an Ed448 identity.
  - §3.4–§3.8: §3.5's honest request carries `get`'s own params type. `CORE-EXPIRY-ABSENT-2` is implemented over `ecs`.
    `CORE-PREADMISSION-REFUSAL-1` drives the transport ending mid-frame, reads the declared payload bound, scores drop
    and bare close separately, and requires the peer to keep serving.
  - §3.9–§3.10: `CORE-AUTHZ-TIME-UNREPRESENTABLE-1` accepts only `403 capability_denied`. `CORE-GRANT-REPLACED-5`
    presents the token a `renew` replaced before any other mint, and no longer states a half-life rule the text does
    not have. `CORE-AUTHZ-EXPIRED-1` (i), an empty interval that starts in the future, requires `403 capability_expired` now that finding CSF-86 is ruled (an empty interval is valid at no instant), and a new arm (ie) drives an empty interval inside the skew window. Findings CSF-78 and CSF-80 are ruled too: `CORE-AUTHZ-ORDER-1` (c) and `CORE-AUTHZ-RECORD-ORDER-1` (c) require `403 capability_denied` (scope precedes revocation), and `CORE-AUTHZ-NO-CATCHALL-1` (i) and `CORE-CHAIN-ADDRESS-MALFORMED-1` (i) require `403 capability_denied` where `401 unresolvable_grantee` was held `inconclusive`.
  - §3.11–§3.12: restored as unjoined arms beside the checker's input: a request with no resource that only the chain
    step's `NEVER_MATCH` loop can refuse (`CORE-CHAIN-NEVER-MATCH-1` (rn0)), a handler with no body revoked under its
    registering token (`403 permission_denied`, never `501`), and the forged-root-signature arms of
    `CORE-CHAIN-ROOT-FORGED-1`. `CORE-CHAIN-ROOT-SIGNATURE-1` is retired into them. `CORE-CAVEAT-UNKNOWN-1` (l) is
    `inconclusive` again while CSF-99 is open. Revocation and constraint refusals present a capability covering the
    handler for another operation, so `403` is required rather than maskable as `404`.
  - §3.13–§3.14: a zero-hash `revoke` and a zero-`parent` `delegate` are `inconclusive` where the text is silent. New
    items `CORE-CAP-PEERS-MINT-1` and `CORE-CAP-PEERS-MATCH-1` drive §3.6's cap-pattern peer references, and the joins
    two `configure` arms carried for them are removed. `CORE-CAP-CONFIGURE-WRITES-1` drives the literal `default`.
    `CORE-CAP-REVOKE-REASON-1` is retired into `CORE-CAP-REVOKE-MARKER-1`'s arms. Finding CSF-118.
  - §3.15–§3.21: a bare close on an oversized EXECUTE fails (`CORE-BOUND-PAYLOAD-1`); a type definition that matches
    neither document's shape is `inconclusive`, and an added required field or type-defining member fails
    (`CORE-TYPE-FLOOR-DEFINITION-1`); pre-authentication depth is measured at the peer's declared bound. New unjoined
    arms keep the text's own drives beside the joined ones: a whole oversized frame behind `authenticate`, the §7a.1
    bare `dispatch-outbound` target, the bare listing-entry shape, handler output types, and the verbatim echo. The
    §3.20 items computed by a suite say so in their join cells. §3.19's drives are sent in the dialed binding's form.
    Finding CSF-119.
- **0.8**: group 2 completed. Five new sections, 101 items written from the 0.8.4 text: §3.10 signatures, handshake
  tokens, token form and `audience`; §3.11 chains; §3.12 revocation, restrictions, mint authority and the granter's
  frame; §3.13 the capability handler; §3.14 multi-granter roots. 275 items in all. Findings CSF-87 to CSF-112.
- An existing item, `CORE-ORDER-DEADLINE-BEFORE-CHAIN-1` (c), built a chain one delegation short of the depth bound it
  meant to exceed; corrected.
- `oracle_check` join keys added to 23 existing items, for checks in `security` and `capability` that score them.
- The document states what the text requires and nothing about another instrument: passages describing what the
  reference oracle accepts, which input it sends, or why an arm is or is not joined to it are removed from the items
  and the findings, and **§5 (coverage against the oracle's check list) is removed**. An item's `oracle_check` cell
  remains the join. Where an item reads the text differently from that check, the item follows the text.
- `CORE-HANDLER-BOOTSTRAP-1`: BOOT names the four handlers a core peer ships, `system/handler` added.
  `CORE-REGISTER-WRITES-1`: two new arms, `interface_content` (the interface carries the manifest's `name` and
  `operations`, `process_registration` step 1) and `unregister_unbinds` (`unregister` unbinds what `register` bound).
- The header names the sections the document holds (§3.1–§3.21).
- Items that could not fail, or failed to measure, where the text decides:
  - `CORE-TYPE-FLOOR-DEFINITION-1`: a floor definition with a field added or absent, optional or not, FAILs
    (`ENTITY-NATIVE-TYPE-SYSTEM.md` §12.2, §12.3); it was `inconclusive`.
  - `CORE-MULTISIG-ROOT-ONLY-1`: `403 capability_denied` PASSes. The text constrains the emitted code, not which test
    produced it (§5.2); it was `inconclusive`.
  - `CORE-SIGNATURE-ANY-LINK-1`: a new arm (n) scores the control's input, a link no signature by whose granter
    verifies, at `403 capability_denied`. The check it joins is joined to the arms it drives.
  - `CORE-MULTISIG-FORM-ORDER-1`: each arm is judged by its own control.
  - `CORE-BOUND-PAYLOAD-1`: a reset with no coded frame read FAILs; the suite reads while it writes.
  - `CORE-PREAUTH-DEPTH-1`: where no bound is declared, the item finds the peer's own edge rather than assuming
    §4.10(d)'s recommended 64, which no peer is required to have.
- The `oracle_check` cell has a closed grammar: a check name, optionally followed by `(arm x)`, `(arms x, y)`, a
  `(part: …)` note, or a `(… conjunct …)` note. Arm joins in §3.14 written as bare labels (`(n1)`, `(ms)`) are now
  written as arm joins, and commentary on another instrument's checks is removed from the cell.
- **Breaking?** No. No item id was removed or renamed. Two arms of one existing item now score an unmet precondition the way the
  new sections do (`CORE-CHAIN-SIGNATURE-FROM-STORE-1`).

### Suite contract

- A result may carry `arms`, each named arm's outcome, so that a comparison can join a check that drives one arm to
  that arm. Optional and additive: a verdict without it reads as before.
- `py-entity-core-protocol` accepts `-channel ecs` (an `ecs` client: X25519, ML-KEM-768 and ChaCha20-Poly1305, each
  tested against its published vectors), and records the channel in its verdict. Additive.
- The posture record may also carry `extensions`, the extension texts the peer declares; an item whose outcome depends
  on one reads it. Optional and additive.
- The posture record a suite reads may carry `partner`: a second, existing peer in the run, with its identity and the
  address it listens on, for the items whose subject is the peer under test as the one that dials. Optional and
  additive; a record without it reads as before, and those items are then `SKIP`.
- The prototype suite now reports each arm under the name its item writes (`a1`, not `a1_scope_before_expired`), as the
  contract requires; sub-cases that share a name report the worst of their outcomes.
- **Rule 4 applies to every arm.** An arm's `PASS` under a negative control that came out `same` is `inconclusive`,
  whatever the item's outcome; before, it was demoted only when the whole item passed. A result may carry
  `arm_controls` (rule 7), each arm's own control outcome, where an item gives its arms different controls; an arm is
  then judged by its own. Optional and additive.
- `py-entity-core-protocol` copies a parametric `oracle_check` (`type_system/type_{floor}_match`) into its verdict as
  the item writes it; it recorded `none` for one item and dropped the template from another.
- **Breaking?** No for the verdict's shape. Yes for some outcomes: an arm that passed under a non-discriminating control
  now reads `inconclusive`.

## [0.8.4] — 2026-12-03

**The number.** From this release, this repository's version follows the Entity Core Protocol's release
line: `0.8.4` is the protocol release the check set reads. That replaces what `0.8.3` said — that a version
here does not track the specification's — and it is stated here because a reader holding `0.8.3` was told
the opposite. The number names which protocol release the instrument measures against; **it is not a
coverage claim**, and whether a release breaks anything is answered separately, below, rather than read off
the size of the bump.

**Is it breaking?** Asked as three questions against the public surface stated in `AGENTS.md`:
a part of that surface changed shape (yes — the suite contract); a behaviour an existing caller can notice
(no — the two existing suites keep their flags and their output); a format something else pins (yes — the
suite contract's verdict document).

### Changed in ways that can break an existing caller

- **The suite contract's verdict document is keyed by check-set item id, not requirement id.** A suite built
  under the contract (`docs/DESIGN-THE-SUITE-CONTRACT.md`) writes one result per **item**, under `item_id`.
  *A consumer that joined results on requirement id must join on `item_id`*; the item ids are the
  specification's own `CORE-*` form.
- **The verdict document is CBOR diagnostic notation plus its canonical CBOR, not JSON.** The flag is
  `-out <stem>`, which writes `<stem>.diag` and `<stem>.cbor`, where it was `--json-out <file>`. Durations
  are integer milliseconds. *A consumer that parsed the JSON document must read the `.cbor` (or the
  `.diag`), and a launcher that passed `--json-out` must pass `-out`.*
- **Neither change reaches the two existing suites** (`suites/py-prototype`, `suites/rs-conformance`). They
  keep their old flags and write their old document, and they retire with the requirement corpus. The
  contract was declared and not ratified; its field names were kept still where they could be, and these two
  could not, because the thing they named was replaced.

**And the next removal will be breaking too.** The requirement corpus under `requirements/` is
**deprecated**: it is superseded by a check-set document per specification, written in the specification
corpus's own conformance-item format, and it will be removed from the tree in a later release, which will
say so. Its requirement ids are retired, never reissued; no requirement id changed meaning in this release.

### Added

- **The core check set** — `checkset/entity-core-protocol/CHECK-SET-ENTITY-CORE-PROTOCOL.md`, version 0.6
  DRAFT: 152 conformance items over the core profile's first group (the channel, the bindings and the
  session), each with its expected outcome, a negative control, and the section of the specification it
  is read from. It is the definition a suite implements and the authority over every suite built from it.
  Item ids take the specification's `CORE-*` form. It reads `ENTITY-CORE-PROTOCOL` 0.8.4, pinned by
  digest; a findings section lists where the specification does not decide an item. Moving from 0.8.3.41 to
  0.8.4 changed the expected outcome of thirteen items, widened or narrowed nine, and re-quoted seventeen; one
  item, `CORE-CHAIN-SIGNATURE-FROM-STORE-1`, now expects the opposite outcome, because 0.8.4 verifies a
  request's chain from what the request carries. The pinned 0.8.4 is the released text, which folded one
  amendment under the same number (before establishment, only the session's first `authenticate` is
  answered, and a refused session must end within a declared deadline): eleven items re-quoted with no
  outcome changed, and one item added, `CORE-CONNECT-REFUSED-DEADLINE-1`.
- **The suite recipe** — `docs/RECIPE-SUITE.md`: how to build an independent suite in any language from
  the check set and the pinned specification alone, and what it must emit.
- **`suites/py-entity-core-protocol`** — the first suite built from the check set (Python standard
  library only, written from scratch by an author given only the recipe). It drives a peer as a client
  over the `plain` binding.
- **A peer harness and an item-keyed comparison**: `tools/peer-run.py` builds and runs each peer under
  test in an isolated container with no network, under a declared posture, recording the peer's
  identity; `tools/item-differential.py` joins a suite's results to a second instrument's, row by row on
  *(item, check)*.
- **Specification snapshots `entity-core-protocol` 0.8.3.41 and 0.8.4**, each the whole normative `specs/`
  tree with a sha256 per file. `0.8.4` is the text the check set reads; `0.8.3.41` is the one the current
  suite was built against, and goes when that suite moves to `0.8.4`.

- **A check that compares this repository's version against the version already published**, and
  refuses when published files have changed while nothing records it. Everything that existed before
  compared this tree's version numbers only to each other, which cannot answer *"is this number
  already on the shelf?"* — that fact is not in the working tree. It never chooses the next number.
- **A discipline clause for enumerators, and the reasoning for it**, in the published discipline
  charter: a negative result is claimed only over a region that could have contained the positive,
  and **the region a scanner covers is itself a claim** — so the bound it searched is stated in its
  output when it is written, not after that bound has failed.
- **The host contract is stated** in the contributor guide rather than referred to: `make`, `podman`
  and `python3`, plus the two things it previously did not say and a reader discovered by failing —
  the first build needs network access, and the bundled interpreter is pinned to one architecture.

### Changed

- **The suite contract** (`docs/DESIGN-THE-SUITE-CONTRACT.md`): keyed to item ids, verdicts in `.diag` and
  canonical `.cbor`, durations as integer milliseconds — see *Changed in ways that can break an existing caller*, above.

### Deprecated

- **The requirement corpus and its file format.** The format was this project's own, where the
  specification corpus already defines a conformance-item form. And the files were written against a
  protocol revision whose session handshake has since been retired, so neither existing suite can open a
  session with a current peer. The replacement is one check-set document per specification, starting with
  the core protocol, and suites built from that document alone. The contributor guide and the status
  page describe the reset.

### Removed

- **Two superseded copies of the protocol specification**, `spec-data/entity-core-protocol/v0.8.2.24/` and
  `v0.8.2.25/`. Nothing in the repository read either one. `spec-data/` now vendors one released text as
  current, and keeps an older copy only while something here still reads it; `spec-data/README.md` lists
  each copy and its reader. Every revision remains available from the upstream `entity-core-protocol`
  project, and each removed copy's digests are in the `MANIFEST.md` this repository published at `0.8.3`.
  `spec-data/` is upstream's text and outside this repository's versioned surface, so this is recorded
  rather than counted as breaking.

### Fixed

- **The check that compares this repository's version with the published one could fail without saying
  why.** When the last file to have changed since the published release was a new file, a loop's exit
  status ended the check before it printed anything, so it refused with no reason given — a refusal that
  cannot be read is not distinguishable from a crash. It now reports its result in that case too.
- **The Rust suite could not be built inside a container, which is the only place the host contract
  allows it to be built at all.** Its build refused the binary on a static-linkage check that tested
  for two spellings of *health* instead of for the defect — so it passed on a host with a system Rust
  toolchain and rejected a correct static binary in the musl image that is the only kind able to
  produce one. The check now refuses on an actual shared-object dependency, which is
  spelling-independent. A second check in the same script, written to catch a missing build target,
  **had an empty body and could not fail**; it now tests whether that target's standard library is
  actually installed and says what it found. Neither was reachable by reading: the first reports
  success on the wrong machine and the second reports nothing anywhere.
- **The Rust suite rejected a flag the standard launcher always passes**, so it exited without
  scoring on every peer — and because the launcher ignores the exit code, that refusal was recorded
  as a clean run that produced no results. The flag is now accepted for launcher compatibility and
  **its irrelevance is stated on stderr** rather than passed over, because a surface that was never
  measured must not be readable as a surface that passed.

- **The inbox scanner dropped recipients from an addressee field that wrapped onto a second line.**
  A `To:` field is prose written by many hands, and one long enough to need two lines had every name
  on the continuation silently discarded — so a document addressed to this repository could be
  reported as addressed to somebody else. The parse now reads a field with its continuation lines.
  **The direction of that error is the whole problem:** over-listing a document costs a reader a
  minute, while under-listing one loses the request inside it and prints exactly like a clean result.
- **The same scanner enumerated only the directories immediately below each search root**, so a
  repository nested one level further down could never be found however it was addressed. The search
  depth is now explicit, recursed, and **printed on every run** — a bound nobody can see is a bound
  nobody can check.

## [0.8.3] — 2026-09-22

**The first public release of this repository.** Nothing below has been published before, so all
of it is new to anyone outside it.

**Breaking:** no — this is the first public release. There is no earlier version of this repository
for anything to have been built against, and nothing that was public has been withdrawn. The answer
is written down rather than left to be inferred, because *"nothing can break when nothing exists
yet"* is the one release where the question never gets asked, and it is only worth anything if the
surface it is about has been named. It has: see **The public surface** in `AGENTS.md`. The short
form is that **a requirement id is the commitment** — allocated once, never renumbered, never
reused — and that the suite invocation contract is **declared and not yet ratified**, which is
stated as a limitation and not as a promise.

**What a version number here does not mean.** It does not track the specification's version, and
it is not a claim about how much of the protocol is covered. The coverage figures and the four
ratchets are printed on every run and move independently of it; a release that lowers one of them
has not broken anything. Each suite carries its own package version for its own lifecycle, declared
at the repository root so the difference is a statement rather than a discrepancy.

### Added

- **`requirements/` — the deliverable.** 50 requirement files over `entity-core-protocol`, each one
  independently failable, authored from the pinned specification text and stating both arms: what a
  conformant peer does and what a non-conformant one does. Every file carries a negative control,
  because a check that cannot be made to fail has not been shown to measure anything.
- **`spec-data/` — pinned specification snapshots**, sha256 per document, copied in and never
  edited. A requirement names the snapshot it was authored against, so a moving upstream makes
  re-reading a worklist with a number on it instead of a silent re-pointing.
- **Two independent suites.** `suites/py-prototype` (Python, standard library only) and
  `suites/rs-conformance` (Rust, `std` only, zero dependencies, static binary). They share no code,
  no codec, no cryptography and no language; the second was built by an author who had not read the
  first. Cryptography and canonical encoding are written from the RFCs rather than taken from a
  library the cohort already shares.
- **The requirement/item split.** A requirement is the obligation; an item is one suite's probe of
  it. Two suites join on requirement ids and share no assertions — shared assertions are shared
  bugs, which is the one thing two instruments exist not to have.
- **`make differential`** — joins runs from any two instruments by requirement id, and lists every
  check the reference oracle ran for which this repo has no requirement at all.
- **A declared peer set.** Membership is a rule, not a hand-typed list; a verdict records a peer's
  identity and whether it is certified by a run contract or merely pinned.
- **Declared posture.** Every verdict records the preconditions the run assumed, as data. Two runs
  under different postures are not a better and a worse number — they are not comparable
  measurements.
- **Four down-only ratchets**, printed every run: requirements no suite has executed · requirements
  whose obligation and probe are still fused · material relied on but unread · checks never re-read
  against the obligation they measure. They are lowered by doing the work, never by editing the
  number.
- **`docs/CLI.md`** — the build, run and comparison interface.
- **`make fmt`** — a Tier-1 verb that reformats nothing and prints the complete list of why. It
  says so out loud rather than exiting quietly, because a verb that prints nothing and succeeds
  cannot be told apart from one that ran and found no work.
- **`CONTRIBUTING.md`, `CODE_OF_CONDUCT.md` and `SECURITY.md`** — how to propose a change and the
  sign-off it needs, what is expected of people here, and how to report a security problem
  privately instead of in a public issue. They had never been written in this repository, which
  nothing noticed until the first release was prepared.
- **The repository states its own public surface** — what a version number here is a promise about
  and what it is not, in `AGENTS.md`. Without it, "breaking" has no referent.

### Changed

- **`AGENTS.md` is now orientation, and what this project has learned moved to `docs/agents/memory/`**
  behind an index, read on demand rather than in full. The file had grown past the point where
  every session pays to load it; the content was moved rather than cut.
- **Routing documents sent to another repository now live in `docs/outbox/`.** Discovery used to
  mean grepping filenames for your own name, which silently misses a document that named you
  differently and never finds one where you are only copied in.

- `requirements/<spec>/` and `spec-data/<spec>/` now mirror each other name-for-name, keyed to the
  specification's own name. The previous abbreviation collided with an unrelated term of art in the
  protocol and survived four working sessions because no gate can see a name; the mirror is now
  enforced by a gate.

### Fixed

- **The instrument that enumerates inbound documents was scanning one directory and reporting a
  clean result over the other.** When a counterpart moved their sent documents to a new location,
  the scan returned "none addressed to us" — which is byte-identical to a genuine clean scan — while
  that counterpart held 130. It now reads both locations, names any counterpart it could not scan
  rather than counting them as zero, and takes a list of search roots instead of one. Its self-test
  now plants a document in each location; every existing control had held, because the addressee
  parser was never the broken half.
- The canonical-CBOR map-key ordering rule in one of the two encoders (length-first, RFC 8949
  §4.2.3, not bytewise §4.2.1). Latent — every key in the corpus is text, where the two orderings
  provably coincide — and found by comparing the two implementations rather than by either one's
  own tests.
- An encoding vector in the specification's normative corpus that had been built over the wrong
  message since it was written, found by executing the corpus rather than reading it, and routed
  upstream.
