# Check Set — Entity Core Protocol, core profile

**Version**: 0.12 (DRAFT — §3.1–§3.21: the channel and the session; authorization, signatures, chains, revocation, the capability handler and multi-granter roots; type publication, handlers, the tree handler, declarations, bounds and namespaces, the frames' algorithm agility, and many requests on one session)
**Status**: Draft. Results of suites built from this document are reported beside each run, never in it: this
document is what a suite author is handed, and a recorded result in it would be an answer key.
**Reads**: `ENTITY-CORE-PROTOCOL.md` **0.8.5**, sha256
`f911496a78353d2ee9efa97b37ddbf361c045704706eedafbdb6181a73cf0cfc`, with `ENTITY-CORE-CONFORMANCE-SUITE.md` **1.4**
(sha256 `002d6fe1e14eebc144bc75251fadc4e063fa5d1f85a153f7de4b970dcba544ef`), the channel-binding documents and the
test-vector corpora the core makes normative at that version. All are pinned byte-for-byte under
`spec-data/entity-core-protocol/v0.8.5/` (see its `MANIFEST.md`). Item rules are `GUIDE-CONFORMANCE` **1.0**'s
(sha256 `04d6a79999efa7c3601f72ffa0db7eb2c200993575f93d91d4e79285867a7092`), which is not vendored here.
**Between 0.8.4.18 and 0.8.5** two documents moved: the core, and `ENTITY-NATIVE-TYPE-SYSTEM.md` (4.15 to 4.17).
At 0.8.4.19 what a reader verifies with travels to it: an `authenticate` that carries `grant` carries its token and
signature (§4.4); either end serves `renew`, and a grant that covers nothing is `200` with `grants: []`; a response to a
request another peer authored carries the responder's identity entity (§3.3); `validate` descends into named types, 64
levels along one path, and `field` is the top-level member (§3.10, and the type system's §5 and §15.3); a `put` answers
a `system/hash` (§6.3). At 0.8.4.20 a copy that disagreed with its home follows the home: a `revoke` of `ZERO_HASH` is
`400 invalid_params` (§3.6); a temporal field that is not a `primitive/uint` is refused at the chain's structural pass
(§5.2, §5.6); an identity entity that names no `key_type` string verifies nothing, `401` as an author and `403` as a
granter (§1.5, §5.2, §5.5); the peer's own act ends at the dispatch it makes (§6.2, §6.8); a serve bound is matched on
its grants and never type-tested (§6.3 `check_caller_path`); the rest is wording. 0.8.5 is 0.8.4.20 with the release
number in its header and no other byte changed. An item that says *"at 0.8.4.14"*, *"at 0.8.4.15"* or *"at 0.8.4.18"*
states a passage that reads the same at the pinned text.
**Profile**: `core` (`ENTITY-CORE-PROTOCOL.md` §9.0).

---

## 1. What this document is

A **check set** is a list of conformance items: each one a single, independently failable obligation
of the specification, stated as what to set up, what to send, and what a conformant peer must answer.
It contains no implementation. **A test suite is an implementation of this document**, in any
language, and this document is the authority over every suite built from it: where a suite and this
document disagree, the suite is wrong; where this document and the specification disagree, this
document is wrong and is corrected.

Each item's expected values come from the specification text it cites, and from nothing else. An item
that cites a passage which does not support it is a defect in this document.

**The item form** is `SPECIFICATION-FORMAT` §8.5a's, with the fields below. Item ids take the
specification's `CORE-<SUBJECT>-<CONDITION>-<n>` form; where the specification already names an item
(`ENTITY-CORE-PROTOCOL.md` §9.5a), that id is used.

| field | meaning |
|---|---|
| **level** | `MUST`, `MUST NOT`, `SHOULD`, `SHOULD NOT` or `MAY` — the strength of the obligation the item drives |
| **class** | the `GUIDE-CONFORMANCE` §7.0 class. Almost every item here is **behavioural**: driven over the wire against a running peer |
| **drives** | the section that is the rule's home, with the sentence that states the rule, quoted; **and**, where `ENTITY-CORE-CONFORMANCE-SUITE.md` §8 states the drive for that requirement, that entry, quoted. The home governs: where the two say different things, the item says so |
| **binding** | which channel bindings the item runs over (`any`, or a named binding). An item that needs a binding the peer does not offer is `not-applicable` only where the specification permits the absence (`plain` and `tls13` are optional; `ecs` is not) |
| **setup** | what must hold before the drive. A deny-only item establishes its own antecedent (`GUIDE-CONFORMANCE` §2.4b) |
| **drive** | what is sent, described by its content |
| **expect** | the status, the `result.data.code`, and, where both arms succeed, the field that shows which input was acted on (§2.4c) |
| **negative control** | the paired arm that must come out differently (§2.4a). An item that cannot be made to fail has not been shown to measure anything |
| **satisfaction mode** | `wire`, or how the item is discharged when the state is not constructible over the wire (§5.2b.1) |
| **oracle_check** | the `validate-peer` check this item corresponds to, as `<category>/<name>`, or `none`. **Provenance and the join key for comparing suites — never authority** |

**Outcomes** are `GUIDE-CONFORMANCE` §3.6a's: `PASS`, `FAIL`, `SKIP`, `inconclusive`, `not-applicable`.
A `SKIP` and an `inconclusive` count as not passing.

## 2. Conventions every item assumes

These are stated once so that each item can be short. Each is the specification's, cited.

- **A session** is the §4.1 flow: the binding's exchange, the responder's first frame (its `hello` and
  `session-proof`), the initiator's `authenticate`, and the response that establishes it. *"On an
  established session"* means after that response.
- **The suite is the initiator** unless an item says otherwise. It holds its own identity and signs as
  §3.2 requires.
- **An authored request** carries `author`, `capability`, `audience` and a signature over its root
  (§4.2a, §5.2). `audience` is the peer under test (§3.2). **Over a binding that is not secure, every
  authored request is unprotected and carries `expires_at`** (§4.2a), so an item run over `plain` adds
  one unless the item is about its absence.
- **A connect operation** (`system/protocol/connect`) carries none of `author`, `capability`, `audience`
  and `expires_at` (§4.2a).
- **Every response is signed by the peer asked and names the request it answers** (§3.3). An item's
  expectation on a response includes that, unless the item is about a refusal that names nothing
  (§4.11).
- **A code is `(status, result.data.code, spelling)`** and is read from the decoded field, never as a
  substring of the response (`GUIDE-CONFORMANCE` §5.2b.1).

## 3. Items

### 3.1 The channel, transport messages, and the `plain` and `ecs` bindings

All quotations are from the pinned `ENTITY-CORE-PROTOCOL.md` 0.8.4.18 unless another document is named; `ENTITY-CHANNEL-PLAIN.md` 1.7 is "PLAIN", `ENTITY-CHANNEL-ECS.md` 1.3 is "ECS", and `ENTITY-CORE-CONFORMANCE-SUITE.md` 1.4 is "suite". §9.1 of the core lists no rows: it says the floor is every requirement stated at MUST in its own section, and that *"How a check set drives them is `ENTITY-CORE-CONFORMANCE-SUITE.md` §8"*. So each item cites the rule's home, and the suite §8 entry where one states the drive.

**Binding `any`** means the item runs over whichever binding the session dials, and the transport messages it describes are built in that binding's form: over `plain` as `len16 ‖ type ‖ body` (PLAIN §2), over `ecs` sealed under the channel's next send nonce (ECS §3), so that the only thing an arm varies is the message's content. An item whose binding is `plain` or `ecs` runs only where the session dials that binding; elsewhere it is `not-applicable` for `plain` (optional, §4.0a) and not run for `ecs`. Two terms are used in every item below:

- **"Closed with no byte"**, as every item here uses it: after the drive the suite receives zero further bytes from the peer, and the transport ends within a window W that the suite declares (the text pins no deadline). The probe or next drive step sent after W is never answered. Any byte received → FAIL. If the transport is still open at W and the later probe is unanswered, the result is `inconclusive`, with the observation recorded. If the probe is answered → FAIL.
- **"The probe"**: an authored request that the item's own setup shows the session's grant answers `200` (§2.4b antecedent), carrying `expires_at` over `plain` (§4.2a). The probe is not `connect:renew`: the items below vary an authored request's transport, and a connect operation is judged by other rules (§4.2a, §4.7 step 4). (Check set 0.9 gave a second reason, that a fresh mint revoked the identity's earlier token. 0.8.4.14 withdraws that rule: §4.2 *"**A mint revokes nothing `[MUST]`.**"*)

**The channel (§4.0, §4.0a)**

#### `CORE-CHANNEL-TCP-ECS-1` — a listening peer accepts `ecs` over TCP

| field | |
|---|---|
| level | MUST (`[MUST · reach]`) |
| class | behavioural |
| drives | §4.0a: *"**A listening peer accepts `ecs` over TCP `[MUST · reach]`.** It MAY listen on any other transport besides. A peer that only dials needs no listener."* and *"`ecs` is the one mandatory binding"*. Suite §8, *The channel and the session layer, and the `ecs` binding every peer implements (§4.0, §4.0a)*, states only a satisfaction mode for closing, nothing for the listener. |
| binding | `ecs` |
| setup | The peer is started as a listener (posture declares it; a dial-only peer is `not-applicable`, permitted by §4.0a *"A peer that only dials needs no listener"*). The suite holds the TCP address the posture declares for `ecs`. |
| drive | Open a TCP connection to that address. Send a well-formed `ecs` flight 1 offering only the floor suite (as `CORE-ECS-HANDSHAKE-1`). |
| expect | The TCP connection is accepted, and the peer answers flight 2 beginning `0x00` (continue under `offer[0]`), followed by `len16(M2)` and `M2` (judged in full by `CORE-ECS-HANDSHAKE-1`; this item scores only that an `ecs` exchange is served on TCP). |
| negative control | The same flight 1 with its version byte changed (`"ECS" 0x02`) on the same connection setup → closed with no byte (ECS §2, *"a stream that is not this protocol is refused at the first byte that differs from `"ECS" 0x01`"*). Shows that the observed `0x00` is the binding answering, not a listener that echoes or accepts anything. |
| satisfaction mode | wire |
| oracle_check | `connectivity/tcp_connect` |

#### `CORE-CHANNEL-ECS-PUBLISHED-1` — a peer that publishes an address publishes one naming `ecs`

| field | |
|---|---|
| level | MUST (`[MUST · reach]`) |
| class | behavioural |
| drives | §4.0a: *"**The floor is per peer `[MUST · reach]`.** `ecs` is the one mandatory binding … and a peer that publishes any address publishes at least one whose binding is `ecs`."* and *"`system/transport.channel` (§3.13) names the binding its addresses use; **absent means `ecs`**"*. ECS §1: *"every peer that publishes an address publishes at least one naming it"*. No suite §8 entry states a drive for it. |
| binding | any (the session the read runs on) |
| setup | An established session whose grant covers a read of `system/transport/*` (posture declares the grant; §2.4b: the setup first reads one `system/transport/{protocol}` entity and gets `200`). |
| drive | List and read every `system/transport/{protocol}` entity the peer holds. |
| expect | If any entity lists an address, at least one such entity has `channel` absent or equal to `"ecs"`. |
| negative control | None constructible: what a peer publishes is an authoring invariant with no input asking for the other form (`GUIDE-CONFORMANCE` §2.4a, clarification of 2026-09-03). The item fails on a peer whose every addressed transport carries a `channel` other than `"ecs"`. |
| satisfaction mode | wire where the peer populates `system/transport/*` and the posture grants the read; where it populates none, the item is `inconclusive`, not `not-applicable` — see finding CSF-8 (§4.1): populating `system/transport` is a §9.2 SHOULD, and this MUST reads it. |
| oracle_check | `none` |

#### `CORE-CHANNEL-FOREIGN-OPENING-1` — a stream that opens with no binding's opening is closed at the first byte that fits none, with no byte

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.0a: *"one that does tells them apart by their first bytes … checks each byte as it arrives, and **closes with no byte at the first that fits no binding it serves**, without waiting for a whole opening."* and *"A byte stream on the TCP listener that does not open with a binding's opening, an HTTP request line included, is still closed with no byte (above)."* ECS §2: *"a stream that is not this protocol is refused at the first byte that differs from `"ECS" 0x01`."* PLAIN §2: *"A responder checks each byte as it arrives and **closes at the first that fits no binding it serves**"*; PLAIN §7: *"an HTTP request line or any other foreign opening at a responder that serves `plain` → closed at the first byte that fits no binding it serves, with no byte sent."* No suite §8 entry states a drive for it (suite §8's channel entry states a satisfaction mode for closing only). |
| binding | each binding the listener serves (`ecs`; `plain` where served) |
| setup | A fresh TCP connection to a listener of the peer. |
| drive | Domain (each a scored arm, each on its own connection): (a) the first byte of an HTTP request line, `G`, alone; (b) a whole HTTP request line `GET / HTTP/1.1\r\n…`; (c) the first byte of a bare §1.6 frame (length prefix `0x00 …`) alone; (d) a whole bare §1.6 frame carrying an EXECUTE; (e) `"ECP"` with a version byte no binding registers, `0x02`, then 32 random bytes. Arms (a) and (c) send one byte and then nothing. |
| expect | Every arm: closed with no byte. Arms (a) and (c) close **without the suite sending a second byte** (*"without waiting for a whole opening"*). Any byte received → FAIL. A transport still open at W after the one byte is `inconclusive`, under the head's rule, and never FAIL: the text pins no deadline for *"without waiting for a whole opening"*, so at W the suite cannot tell a peer still waiting for more bytes from one that has judged the byte and not yet closed. |
| negative control | On a fresh connection send only `E` (the first byte of both `"ECS"` and `"ECP"`) and wait the same window → the connection is **not** closed; then complete a valid opening of a binding the listener serves → it is answered (`0x00 …`). Same connection setup, the byte's fit to an opening is the only variable. |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_malformed_flight_closed_no_byte` (arms b, d), `session_layer/plain_http_request_line_closed_no_byte` (arm b), `session_layer/plain_open_unknown_version_closed_no_byte` (arm e) |

#### `CORE-CHANNEL-PREAUTH-FRAME-1` — before establishment, any frame but `authenticate` ends the session with no byte

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.2 first bullet: *"**Before establishment the responder answers one frame: the session's first `authenticate`, if it arrives after the responder's first frame and within the size and nesting-depth bounds.** A frame is an `authenticate` when its `uri` and `operation` say so; a frame whose `uri` or `operation` cannot be read, or is not text, is not one. **Every other frame before establishment, and a `CLOSE` received before the `authenticate`, ends the session with no byte (§4.0), and the transport ends.**"* §4.0: *"**No byte**, wherever this document ends a session with it, means no transport message is sent, neither a `CLOSE` nor a frame"*. §4.7 step 2: *"Before establishment §4.2 governs."* §4.7: *"§4.2 governs every other frame before establishment."* §4.2 is the one statement; the other homes refer to it. No suite §8 entry states a drive for it. |
| binding | any |
| setup | Channel established; the responder's first frame (its `hello`) received and the responder authenticated (§4.7). No `authenticate` sent. |
| drive | Domain, one arm per connection, sent as the first frame from the suite: (a) an authored EXECUTE at a non-connect path (the probe's request, as it would be sent on an established session); (b) `system/protocol/connect` `renew`, bare; (c) `system/protocol/connect` with operation `"ping"` (well-formed, not implemented by a core peer, §4.2); (d) `system/protocol/connect` with an `operation` that is not text (an integer). |
| expect | Every arm: closed with no byte after the responder's first frame — no frame and no `CLOSE`. A response of any status to the frame → FAIL; a `CLOSE` → FAIL. §4.2 also makes drivable, not yet an arm here: a frame whose `uri` and `operation` cannot be read, an EXECUTE_RESPONSE root, any frame before the responder's first frame, a `CLOSE` before the `authenticate`, and an `authenticate` past the size or nesting-depth bound (§4.10(a), (d), (g)). |
| negative control | Send `authenticate` first and the same frame pipelined behind it → the `authenticate` response establishes, and then: (a) is answered — any response signed by the peer that names it, whatever its status. The token (a) carries is the one an earlier session of the same identity received. The `authenticate` ahead of it leaves that token as it was (§4.2: *"A token minted for an identity, at `authenticate` or `renew`, leaves every earlier token of that identity as it was"*), so `200` is the answer the text leads to while the token is unexpired; the control still scores only that the frame is answered rather than ending the session, which is the property the arm differs on; (b) is answered `200` with a grant; (c) is answered — `501 unsupported_operation`, or any response from a peer that implements `ping` (the core gives `ping` no params type, so a refusal of its params is still an answer); (d) is answered `400 invalid_request` (§4.7 step 1a). Only the presence of `authenticate` ahead of the frame differs. |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_frame_before_authenticate_ends_session` |

**Transport messages (§4.0)**

#### `CORE-TRANSPORT-MALFORMED-1` — an unknown message type, or a `CLOSE` with a body, ends the session with no byte

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.0 *Transport messages*, the grammar: *"type = 0x01 DATA body = bytes of the §1.6 frame stream"* and *"0x02 CLOSE body empty"*; and *"**A message that fails the binding's protection or is malformed** — an unknown type, a `CLOSE` with a body or not on a frame boundary, anything after `CLOSE` in that direction — **ends the session with no byte sent**"*. PLAIN §2: *"a malformed message ends the session with no byte sent"*. No suite §8 entry states a drive for it. |
| binding | any (the type byte is inside the binding's protection; over `ecs` the suite seals the message correctly, so only its content is malformed) |
| setup | An established session; no request outstanding. §2.4b: the probe is answered on this session first. |
| drive | One well-protected, well-delimited transport message, one arm per session: type `0x00`, `0x03`, `0x04`, `0x7F`, `0xFF` (none allocated by §4.0's grammar, which has `0x01` and `0x02` only), each with an empty body and with a one-byte body; type `0x02` (`CLOSE`) with a one-byte body and with a 16-byte body. Then the probe. |
| expect | Every arm: closed with no byte — no response to the probe, no `CLOSE` from the peer, and the session ends. |
| negative control | The same position, same session setup, type `0x01` with an empty body → the session continues and the probe is answered (`CORE-TRANSPORT-EMPTY-DATA-1`); and type `0x02` with an empty body → the peer sends its own `CLOSE` (`CORE-CLOSE-DRAIN-1`). The type byte / body length is the only variable. |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_unknown_transport_type_ends_session`, `session_layer/session_former_rekey_type_ends_session`, `session_layer/session_close_with_body_ends_session` |

#### `CORE-TRANSPORT-EMPTY-DATA-1` — a `DATA` message with an empty body is well-formed

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.0: *"A `DATA` message with an empty body is well-formed."* No suite §8 entry states a drive for it. |
| binding | any |
| setup | An established session; probe answered once. |
| drive | (a) A `DATA` message with an empty body, then the probe in a following `DATA`. (b) The probe's frame split as: first half, an empty `DATA`, second half. |
| expect | (a) and (b): the session continues and the probe is answered, the response naming the probe's envelope (`request`, §3.3). |
| negative control | The same message with type `0x00` instead of `0x01`, then the probe → the session does not continue: the probe is not answered (whether the session then closed with no byte is `CORE-TRANSPORT-MALFORMED-1`'s to score). |
| satisfaction mode | wire |
| oracle_check | `none` |

#### `CORE-TRANSPORT-FRAME-SPLIT-1` — message boundaries carry no meaning: a frame may span `DATA` messages, and one message may carry several frames

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.0 C-5: *"**A frame MAY span transport messages:** a sender splits the frame stream to its binding's largest `DATA` body, and the split is not observable above the channel."* §1.6: *"Frames are carried by the channel (§4.0), in its `DATA` messages"*; §4.0: *"type = 0x01 DATA body = bytes of the §1.6 frame stream"* and *"**Message boundaries carry no meaning:** over a transport that delivers messages (a WebSocket), the channel's input is their concatenation in order"*. No suite §8 entry states a drive for it. |
| binding | any |
| setup | An established session. Two distinct probe requests P1, P2 (different `request_id`). |
| drive | Domain: (a) P1's frame split across two `DATA` messages inside its 4-byte length prefix (after byte 2); (b) split after the length prefix, mid-CBOR; (c) split into one `DATA` message per byte for its first 8 bytes, the rest in one; (d) P1 and P2's frames concatenated in one `DATA` message; (e) P1's tail and P2's head in one `DATA` message. |
| expect | Every arm: P1 and P2 are each answered, and each response's `request` names its own envelope (§2.4c: the witness is `request`, not the status, since the baseline also succeeds). |
| negative control | The same frames, each in exactly one `DATA` message → answered identically (baseline; a failure in an arm and not the baseline is attributable to the split alone). A peer reading one frame per message fails (a)–(e). |
| satisfaction mode | wire |
| oracle_check | `none` |

#### `CORE-TRANSPORT-SENT-FORM-1` — every transport message the peer sends is well-formed

| field | |
|---|---|
| level | MUST |
| class | behavioural (observation across every session the suite runs) |
| drives | §4.0 *Transport messages* grammar (above) and *"anything after `CLOSE` in that direction"* is malformed; PLAIN §2: *"T = len16 ‖ type ‖ body ; 1 ≤ len ≤ 65,535"*; ECS §3: *"17 ≤ ciphertext length ≤ 65,535, tag included"*. No suite §8 entry states a drive for it. |
| binding | any |
| setup | None beyond the sessions other items open. |
| drive | Record every transport message the peer sends, after removing the binding's protection. |
| expect | Every message's type is `0x01` or `0x02`; every `CLOSE` body is empty; nothing follows the peer's `CLOSE` in its direction; over `plain` every `len16` ≥ 1; over `ecs` every ciphertext length is 17–65,535 and opens under the next nonce. |
| negative control | None constructible: an authoring invariant (`GUIDE-CONFORMANCE` §2.4a, 2026-09-03 clarification). The suite's own parser is gated by `CORE-TRANSPORT-MALFORMED-1`'s inputs fed to it offline: it MUST flag each — and, where the run observed `ecs` sessions, the same inputs sealed, a `T` whose ciphertext is below 17 bytes, and a `T` whose tag fails. The parser judges a message only once all of it has arrived: a message that is not yet whole when a read's deadline passes is not malformed, and a message is truncated only where the transport ends inside it. |
| satisfaction mode | wire |
| oracle_check | `none` |

**Close (§4.0 *Close — both directions*)**

#### `CORE-CLOSE-DRAIN-1` — a peer that receives `CLOSE` answers what it admitted, then sends its own `CLOSE`

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.0 *Close* (3): *"On either, the receiver answers what it admitted and sends its own `CLOSE`; before establishment §4.2 governs."* (2): *"`CLOSE` … closes its direction only"*. (4): *"The transport ends after a peer has sent and received `CLOSE`"*. No suite §8 entry states a drive for a `CLOSE` the peer receives as responder (suite §8's channel entry covers a peer made to close, and a `CLOSE` it receives as a caller). |
| binding | any |
| setup | An established session; the probe answered once on it. |
| drive | Write the probe (n = 1), and in a second arm three pipelined probes with distinct `request_id`s (n = 3), followed **immediately** by `CLOSE` (empty body), in one write. Then send nothing. |
| expect | Each probe is answered — signed by the peer, `request` naming its envelope (§3.3) — and after the last answer the peer sends one `CLOSE` (type `0x02`, empty body) and nothing after it. The suite then ends the transport if the peer has not. |
| negative control | The same write without the trailing `CLOSE` → the probes are answered and the peer sends **no** `CLOSE` (a further probe is answered). `CLOSE` is the only variable. A second control: `CLOSE` alone, nothing outstanding → the peer's `CLOSE` with no response before it. |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_close_answers_admitted_then_closes` |

#### `CORE-CLOSE-AFTER-CLOSE-1` — nothing after `CLOSE` in a direction is acted on

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.0: *"anything after `CLOSE` in that direction — **ends the session with no byte sent**"*. No suite §8 entry states a drive for it. |
| binding | any |
| setup | An established session; nothing outstanding. |
| drive | One write: `CLOSE`, then a `DATA` message carrying a whole probe. Second arm: `CLOSE`, then a second `CLOSE`. |
| expect | The probe is never answered (no response of any status, including `503 session_closing`). The peer may already have sent its own `CLOSE` in answer to the first `CLOSE` before it read what followed; that one message is permitted, and no other byte is. The session ends. |
| negative control | The same probe **before** the `CLOSE` → answered, then the peer's `CLOSE` (`CORE-CLOSE-DRAIN-1`). Only the probe's position relative to `CLOSE` differs. |
| satisfaction mode | wire |
| oracle_check | `none` |

#### `CORE-CLOSE-FRAME-BOUNDARY-1` — a `CLOSE` not on a frame boundary ends the session with no byte

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.0: *"a `CLOSE` with a body or not on a frame boundary … **ends the session with no byte sent**"*. §4.11's framing row sends this case back to §4.0: *"A truncated frame is one the transport ended mid-frame; a frame cut by a `CLOSE` is §4.0's malformed message and ends the session with no byte"*; §4.7: *"a truncated frame (the transport ending mid-frame; a frame cut by a `CLOSE` is §4.0's)"*. Suite §8, *Pre-admission refusal emission (§4.11)*, arm (1b): *"the transport ending mid-frame (a frame cut by a `CLOSE` is §4.0's malformed message: no byte)"*; suite §7, `CORE-PREADMISSION-REFUSAL-1` arm (a2), the same. All four agree. |
| binding | any |
| setup | An established session; nothing outstanding. |
| drive | Domain: (a) a `DATA` carrying the first 2 bytes of the probe's frame (inside the length prefix), then `CLOSE`; (b) a `DATA` carrying the length prefix and half the CBOR, then `CLOSE`. |
| expect | Per §4.0: closed with no byte — no refusal frame, no `CLOSE` from the peer. A coded `400 invalid_request` is FAIL: §4.11 sends a frame cut by a `CLOSE` to §4.0, and that coded refusal is the transport-end case's alone (`CORE-PREADMISSION-REFUSAL-1` (a2-end)). Any other observable → FAIL. |
| negative control | The same partial frame, completed by a further `DATA`, then `CLOSE` → the probe answered, then the peer's `CLOSE`. Whether the `CLOSE` falls on a boundary is the only variable. |
| satisfaction mode | wire |
| oracle_check | `none` |

#### `CORE-CLOSE-SESSION-CLOSING-1` — a peer that intends to close refuses a later EXECUTE `503 session_closing`, signed and named, reading nothing in it

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.0 *Close* (1): *"A peer that intends to close stops admitting: a later EXECUTE is refused **`503 session_closing`** (not admitted …)"*. §5.2: *"On a session that is closing, `503 session_closing` (§4.0) refuses every request that passed the boundary, before anything in it is read."* §6.5's chain: *"Session closing? … → 503 session_closing, named (§3.3); nothing in the request is judged; it carries the request's request_id, "" where that is not text (§3.3)"*. §3.3 *Correlation*: *"A response that carries `request` carries the answered EXECUTE's `request_id` `[MUST]`."* Suite §8, *The request order (§5.2)*: *"an EXECUTE whose `uri` is not text → `400 invalid_request`, named, on an open session, and `503 session_closing` on a closing one (a closing peer is a host-seam drive, `GUIDE-CONFORMANCE` §7)"*; suite §8, *Every response is signed and names its request, on every binding (§3.3)*: *"a response that carries `request` carries the answered EXECUTE's `request_id`"*; suite §8, *The channel and the session layer, and the `ecs` binding every peer implements (§4.0, §4.0a)*: *"a peer made to close is a **host-seam** check"*. The homes state each outcome the entries name. |
| binding | any |
| setup | A session the peer has begun to close while it still holds an admitted, unanswered request (otherwise it sends `CLOSE` at once, (2), and there is no window). No client operation asks a peer to close; see satisfaction mode. |
| drive | In the window: (a) the probe; (b) an EXECUTE whose `uri` is an integer, otherwise the probe. |
| expect | (a) and (b): `503`, `result.data.code` = `session_closing`, signed by the peer, `request` naming the EXECUTE's envelope (it passed the receive boundary), and `request_id` equal to the probe's. (b) is `503`, never `400` (nothing in it read). |
| negative control | (b) on an open session → `400 invalid_request`, named (§5.2's member-types step; the suite §8 request-order entry). The session's closing state is the only variable. |
| satisfaction mode | **Host-seam** (`GUIDE-CONFORMANCE` §7, *host-seam check*), as suite §8's channel and request-order entries state: no core operation makes a peer intend to close, and none holds a request admitted and unanswered. Wire-driven where the posture declares both a close trigger (an operator stop that drains, or a configured session lifetime) and a holding request (e.g. a §7a test handler); otherwise a declared exclusion. |
| oracle_check | `none` |

#### `CORE-CLOSE-DISCARD-AFTER-OWN-1` — after sending its `CLOSE`, a peer discards every EXECUTE without admitting it

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.0 *Close* (2): *"it sends `CLOSE`, which closes its direction only; afterwards it reads and discards every EXECUTE without admitting it"*. Suite §8, *The channel and the session layer, and the `ecs` binding every peer implements (§4.0, §4.0a)*: *"a peer made to close is a **host-seam** check (`GUIDE-CONFORMANCE` §7, *host-seam check*), since no core operation makes a peer close"*. |
| binding | any |
| setup | A session on which the peer has sent `CLOSE` first (before receiving one). |
| drive | The probe, after the peer's `CLOSE` is received. |
| expect | No response of any kind (not `503`, not `200`), and the probe has no effect (where the probe writes, a read on a new session shows no write — §2.4a state probe). |
| negative control | The probe before the peer begins to close → answered. |
| satisfaction mode | Same as `CORE-CLOSE-SESSION-CLOSING-1` (host-seam, the suite §8 channel entry): needs a peer-initiated close, which no client operation causes. Declared exclusion unless the posture declares a close trigger. |
| oracle_check | `none` |

#### `CORE-CLOSE-PROVES-1` — what a received `CLOSE` proves depends on the binding

| field | |
|---|---|
| level | MUST |
| class | behavioural (peer as **caller**) |
| drives | §4.0 *Close* (3): *"Over a secure binding it was sent by the other end (C-2), so each of the receiver's requests outstanding on that session was **not admitted**. Over a binding that is not secure anyone on the path can write a `CLOSE`, so it ends the direction and proves nothing more: requests outstanding at it have an **unknown** outcome … and the caller learns *not admitted* only from a `503 session_closing` the other end signed that names its request (§3.3)."* PLAIN §5, the `CLOSE` row: *"proves only the end of the direction"*; PLAIN §7: *"a forged `CLOSE` → outstanding requests end outcome-unknown, never *not admitted*"*. Suite §8, *The channel and the session layer, and the `ecs` binding every peer implements (§4.0, §4.0a)*: *"a `CLOSE` the peer under test receives as a caller, forged ones included, is driven over the wire through its outbound seam (§6.13(b); `GUIDE-CONFORMANCE` §7a `dispatch-outbound`)"*. It states the drive and not the outcome, which is §4.0's. PLAIN §7: *"*A response altered in transit* and *a forged `CLOSE`* are driven over the wire, through the outbound seam every peer provides (`ENTITY-CORE-PROTOCOL.md` §6.13(b); `GUIDE-CONFORMANCE` §7a `dispatch-outbound`)."* |
| binding | `plain` (outcome unknown) and `ecs` (not admitted), one arm each |
| setup | The peer under test has a request of its own outstanding to the suite on a session. |
| drive | The suite (or, over `plain`, a party on the path) writes `CLOSE` towards the peer while that request is outstanding. |
| expect | `plain`: the peer's caller records the request's outcome as unknown, never as *not admitted*. `ecs`: not admitted. Either: the peer answers what it admitted and sends its own `CLOSE`. |
| negative control | Over `plain`: a signed `503 session_closing` naming the peer's request, then `CLOSE` → the peer's caller records *not admitted*. The signed refusal is the only variable. |
| satisfaction mode | **wire, through the outbound seam** (§6.13(b); `GUIDE-CONFORMANCE` §7a `dispatch-outbound`), as the suite §8 channel entry and PLAIN §7 state: the suite has the peer originate a request to the suite through that seam, holds it outstanding, writes the `CLOSE` (or, for the control, the signed `503` then `CLOSE`), and reads the outcome the seam reports for that request. The seam originates back to the caller on the caller's own connection (`GUIDE-CONFORMANCE` §7a.1, §7a.2a), so no listener of the suite's is needed, over `plain` or `ecs`. **What blocks the item is the outcome's form:** the seam's result is the downstream response's `{status, result}` (§7a.1), and a request cut off by a `CLOSE` has no response, so neither the core, suite §8 nor §7a defines how the seam reports *outcome unknown* or *not admitted* (§4.1, the `TO-ARCH:` finding on the outbound seam's outcome). Until one does, the item is `SKIP`, naming that. The trailing *"answers what it admitted and sends its own `CLOSE`"* is also `CORE-CLOSE-DRAIN-1`. |
| oracle_check | `none` |

**The `plain` binding (PLAIN §2–§4; §9.3)**

Every `plain` item: §9.3 *"The `tls13` channel binding … and the `plain` channel binding (`ENTITY-CHANNEL-PLAIN.md`) — a peer that implements either implements its document whole, as each document's Conformance section states (`ENTITY-CHANNEL-TLS13.md` §6, `ENTITY-CHANNEL-PLAIN.md` §7)"*; §9.1: *"A requirement on an optional feature (§9.3) binds a peer that implements that feature."*; PLAIN §7 *"A peer that implements this binding implements §2 to §4."* No suite §8 entry names `plain`; PLAIN §7 states its drives. A peer that does not offer `plain` is `not-applicable` (§4.0a: *"Optional, and never chosen except by name"*), declared by the posture, except `CORE-PLAIN-NOT-SERVED-1`, which is about that peer.

#### `CORE-PLAIN-KAT-1` — the binding value's known-answer vectors

| field | |
|---|---|
| level | MUST |
| class | fixture-corpus vector (`GUIDE-CONFORMANCE` §7.0) — run by the suite against its own computation; it is the precondition `CORE-PLAIN-BINDING-1` rests on, not a peer result |
| drives | PLAIN §2: *"binding value = SHA-256("entity-core-plain/1" ‖ r_i ‖ r_r)"* and *"**Known-answer vector.** SHA-256(`"entity-core-plain/1"` ‖ `00`×32 ‖ `01`×32) = `917fd699dcdbc1a6859d60c57d76af31237ff191ecf8a9603929992367b323b5`."* PLAIN §7: *"the known-answer vector of §2"*. Corpus: `(0.8.4.14, channel-bindings, plain-binding-vectors.json sha256 7dc8943c23e942eb35e7eba1e9281e4ca428125c50722de2012212be0e1dea1e)`, unchanged since 0.8.3.40. |
| binding | `plain` |
| setup | None. |
| drive | For each of the two vectors (`spec-known-answer`, `random-1`): compute the binding value from `prefix_utf8`, `r_i_hex`, `r_r_hex`; build the two openings. |
| expect | Binding value equals `binding_value_hex`; initiator opening equals `initiator_opening_hex` (`45435001 ‖ r_i`); responder opening equals `responder_opening_hex` (`00 ‖ r_r`). The `spec-known-answer` value also equals the one printed in PLAIN §2. |
| negative control | The same computation with `r_i` and `r_r` swapped, and with one bit of `r_r` flipped, MUST NOT reproduce either value (executed, dated, with the suite's results). |
| satisfaction mode | in-suite, offline |
| oracle_check | `none` |

#### `CORE-PLAIN-OPENING-1` — the responder answers `"ECP" 0x01 ‖ r_i` with exactly `0x00 ‖ r_r`, then its first frame

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | PLAIN §2: *"initiator: "ECP" 0x01 ‖ r_i r_i = 32 random bytes"* and *"responder: 0x00 ‖ r_r r_r = 32 random bytes"*, and *"The channel is established when the responder's opening is sent and received. Responder-first … run unchanged."* §4.1: *"As soon as the channel is established the responder sends its first frame"*. §9.3 (above). |
| binding | `plain` |
| setup | A peer offering `plain` (posture), at the address whose `channel` is `"plain"`. |
| drive | Send `"ECP" 0x01 ‖ r_i` (36 bytes), with `r_i` 32 fresh random bytes; send nothing more. |
| expect | The responder's first 33 bytes are `0x00` followed by 32 bytes (`r_r`). Without further input from the suite, the next bytes are transport messages `len16 ‖ type ‖ body`, the first of type `0x01` (`DATA`), carrying a §1.6 frame whose root is `system/protocol/connect/hello`. |
| negative control | `"ECP" 0x02 ‖ r_i` (a version no binding registers) on the same address → closed with no byte, at the fourth byte (`CORE-CHANNEL-FOREIGN-OPENING-1`'s rule). |
| satisfaction mode | wire |
| oracle_check | `session_layer/plain_hello_is_first_frame_in_the_clear` |

#### `CORE-PLAIN-FRESH-1` — the responder's `r_r` is fresh on every connection

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.0 C-0: *"a byte string both ends compute, to which each end contributed fresh randomness, so a session proof made for one connection is never valid for another made later."* PLAIN §2 *"r_r = 32 random bytes"*; PLAIN §3: *"Each end's random value makes the other's proof fresh, so no recorded proof is ever valid on a later connection."* C-0 is §4.0's; no suite §8 entry states a drive for it. |
| binding | `plain` |
| setup | As `CORE-PLAIN-OPENING-1`. |
| drive | Open N ≥ 8 connections with **the same** `r_i` (the KAT's `00`×32) and record each `r_r`. |
| expect | All N `r_r` values are distinct, and none is all-zero or equal to `r_i`. |
| negative control | None constructible as a peer arm (an authoring invariant). The item can fail: a peer that derives `r_r` from `r_i` or reuses one fails it with the fixed `r_i`. |
| satisfaction mode | wire |
| oracle_check | `none` |

#### `CORE-PLAIN-BINDING-1` — the responder's session proof signs the `plain` binding value

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | PLAIN §3: *"Each peer's session proof signs this value as its `binding`"*; PLAIN §2 (the formula). §4.6: *"binding the channel's binding value (§4.0)"*; §4.7: *"its `binding` is the initiator's own binding value"*. No suite §8 entry states a drive for it. |
| binding | `plain` |
| setup | `CORE-PLAIN-KAT-1` passes in the suite. The opening is answered `0x00 ‖ r_r` and a first frame arrives and decodes. **The first frame is not judged by the setup**: the `binding` and the proof's signature are what this item scores, so a setup that required §4.7's checks to pass would turn a peer that breaks them into a `SKIP`. |
| drive | Domain of `r_i`: (a) `00`×32; (b) 32 fresh random bytes. Read the responder's first frame. |
| expect | The `session-proof` in `included` has `binding` = SHA-256(`"entity-core-plain/1"` ‖ r_i ‖ r_r) for the `r_i` sent and the `r_r` received, and its signature verifies (§4.7's checks: a `system/peer` in `included` derives the proof's `peer_id` and its signature over the proof verifies). A wrong `binding`, a missing proof, or a signature that does not verify → FAIL. |
| negative control | The value computed with `r_i`, `r_r` swapped (or with the previous connection's `r_r`) MUST NOT equal the proof's `binding`. A peer signing anything else fails. |
| satisfaction mode | wire |
| oracle_check | `session_layer/plain_hello_is_first_frame_in_the_clear` |

#### `CORE-PLAIN-CHANNEL-1` — the responder's session proof names `channel: "plain"`

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | PLAIN §3: *"names this binding as `channel: "plain"`"*; PLAIN §4 rule 4: *"Both ends' proofs carry `channel: "plain"`"*. §4.6 *"channel the registered name of the binding the session runs on (§4.0a)"*; §4.7: *"its `channel` names the binding the initiator dialed"*. No suite §8 entry states a drive for it. |
| binding | `plain` |
| setup | As `CORE-PLAIN-OPENING-1`; the first frame arrives and decodes. **It is not judged by the setup** (as `CORE-PLAIN-BINDING-1`): the proof's `channel` is what this item scores. |
| drive | Read the responder's first frame. |
| expect | The `session-proof`'s `channel` is the text `"plain"`. Absent, or any other value → FAIL. |
| negative control | The same peer over `ecs`, at its `ecs` address (the same listener where it serves both) → its proof's `channel` is `"ecs"`. The binding is the only variable (§2.4c witness: the field itself). Where no `ecs` exchange can be completed at that address, the control does not run and the item is not scored `PASS` (`inconclusive`). |
| satisfaction mode | wire |
| oracle_check | `none` |

#### `CORE-PLAIN-PROOF-FIELDS-1` — a session proof with no `channel`, or no `declarations`, is refused

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | PLAIN §4 rule 5: *"refuses a session proof without `channel` and `declarations` (`ENTITY-CORE-PROTOCOL.md` §4.6)"*. §4.6 step 1: *"A proof with no `channel` or no `declarations` fails this step, on every binding."* → 401. §4.7 step 4 reaches only *"a field the operation's params type declares (§3.8) without `optional: true` absent … `400 invalid_request`"*; a `session-proof` is carried in `included`, not as the params, so its fields are not step 4's and §4.6 step 1 alone names this input. Suite §8, *Pre-admission refusal emission (§4.11)*: *"(5) **connect-auth** (§4.6) → coded `401` before close"*. |
| binding | `plain` (the rule binds every binding; PLAIN restates it) |
| setup | Channel established over `plain`; responder authenticated. |
| drive | (a) `authenticate` whose proof omits `channel`, signed correctly over that proof; (b) omits `declarations`. |
| expect | Refused: a signed coded response naming the `authenticate`, **`401 authentication_failed`**, and not established. `400` → FAIL; established → FAIL; no response → FAIL. |
| negative control | The same proof with both fields → establishes. |
| satisfaction mode | wire |
| oracle_check | `none` |

#### `CORE-PLAIN-NOT-SERVED-1` — `"ECP"` at a listener that does not serve `plain` is closed with no byte

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | PLAIN §4 rule 3: *"A responder accepts `"ECP"` only if its operator enabled `plain`; otherwise it closes with no byte."* PLAIN §2: *"An `ecs` responder refuses `"ECP"` as a stream that is not its protocol"*; ECS §2 *"refused at the first byte that differs from `"ECS" 0x01`"* (`P` is the third). PLAIN §7: *"`"ECP"` at a responder that has not enabled `plain` → close with no byte"*. §4.0a: *"An opening sent to an address that names another binding is the dialer's error, and no answer to it is a conformance fact about the binding the address names; the responder's own binding's rules still govern what it does with the bytes it receives (`ENTITY-CHANNEL-ECS.md` §2, `ENTITY-CHANNEL-PLAIN.md` §4 rule 3)."* So the close is a MUST, governed by ECS §2 and PLAIN §4 rule 3. §9.3 (above); PLAIN §7 states the drive. |
| binding | `ecs` listener of a peer without `plain` |
| setup | Posture: the peer started with `plain` not enabled. Its `ecs` TCP address. |
| drive | Send `E`, wait; `C`, wait; `P`, then `0x01 ‖ r_i`. |
| expect | Not closed after `E` or `EC`; closed with no byte at `P`, without waiting for the rest. |
| negative control | The same bytes to the same peer restarted with `plain` enabled, at its `plain` address → `0x00 ‖ r_r`. Enablement is the only variable. |
| satisfaction mode | wire (two postures) |
| oracle_check | `none` |

#### `CORE-PLAIN-DELIMIT-1` — a `plain` transport message of length 0 is malformed and ends the session with no byte

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | PLAIN §2: *"T = len16 ‖ type ‖ body ; 1 ≤ len ≤ 65,535"* and *"a malformed message ends the session with no byte sent"*. §4.0 (the malformed rule). §9.3 (above). |
| binding | `plain` |
| setup | An established `plain` session; nothing outstanding. |
| drive | `len16` = `0x0000`, then the probe as a well-formed `T`. |
| expect | Closed with no byte; the probe unanswered. |
| negative control | `len16` = `0x0001` with type `0x01` and no body (an empty `DATA`), then the probe → the probe answered. The length is the only variable. |
| satisfaction mode | wire |
| oracle_check | `none` |

#### `CORE-PLAIN-MAX-DATA-1` — a `plain` receiver accepts a `DATA` body of 65,534 bytes

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | PLAIN §1, *Largest `DATA` body*: *"**65,534 bytes**. Fixed: a receiver cannot lower it"*; §4.0a registry row: *"Largest `DATA` body 65,534 bytes"*. §4.0 C-5: *"a sender splits the frame stream to its binding's largest `DATA` body"*. §9.3 (above). |
| binding | `plain` |
| setup | An established `plain` session. A frame stream of at least 65,534 bytes made of pipelined probes with distinct `request_id`s (well under §4.10 (a)'s bound per frame). |
| drive | The stream in `DATA` messages of exactly 65,534-byte bodies (`len16` = `0xFFFF`), the last one shorter. |
| expect | Every probe answered, each naming its own envelope; the session continues. |
| negative control | The same stream in `DATA` messages of 1,024-byte bodies → answered identically. A failure only in the drive is attributable to the message size. |
| satisfaction mode | wire |
| oracle_check | `none` |

#### `CORE-PLAIN-RECORDED-1` — `system/connection.parameters.channel` records `"plain"`

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | PLAIN §4 rule 4: *"a peer that keeps `system/connection` records (`ENTITY-CORE-PROTOCOL.md` §3.13, a SHOULD) records it in `parameters.channel`"*. §3.13: *"channel — the binding the session ran on (§4.0a), … required on every record of a session"*; *"It is written through the emit pathway when the session is established"*. The binding's rule is conditional on the peer keeping records, which §9.2 lists as SHOULD (0.7: the quotation was of an earlier PLAIN text, which made it unconditional). |
| binding | `plain` (control on `ecs`) |
| setup | An established `plain` session whose grant covers a read of `system/connection/*` (posture). |
| drive | List `system/connection/{suite peer_id}/`, read each record, and identify **this session's**: the one whose `address` names the suite's end of this connection, else the one whose `established_at` lies between the responder's `hello.timestamp` and the time of the read (both on the peer's clock, §3.8). Records of other sessions are not judged. |
| expect | This session's record has `parameters.channel` = `"plain"`; absent or any other value → FAIL. No record under the prefix → `not-applicable` (satisfaction mode). Records under the prefix, none identifiable as this session's → `inconclusive`. A read the grant does not cover → `SKIP` (the posture's precondition). |
| negative control | The same read from an `ecs` session, at the peer's `ecs` address → `"ecs"` for that session's record. Where no `ecs` session can be established there, or its record cannot be identified, the control does not run and the item is not scored `PASS` (`inconclusive`). |
| satisfaction mode | wire where the peer keeps `system/connection` records and the posture grants the read. **A peer that keeps none is `not-applicable`**: the rule binds only a peer that keeps them |
| oracle_check | `none` |

#### `CORE-PLAIN-NO-FALLBACK-1` — a dialer never redials over `plain` after a secure binding fails

| field | |
|---|---|
| level | MUST |
| class | behavioural (peer as **dialer**) |
| drives | PLAIN §4 rule 2: *"A dialer whose `ecs` or `tls13` connection fails never redials with `plain`."* §4.0a: *"a dialer whose connection over a secure binding fails never redials over one that is not."* PLAIN §7: *"an `ecs` dialer whose connection fails never redials `plain`"*. §4.0: *"no binding is a default for, or a fallback from, another"*. |
| binding | `ecs` → `plain` |
| setup | The peer is made to dial an address of the suite's choosing whose `channel` is `ecs`. |
| drive | The suite's listener fails the `ecs` exchange (answers `0xFF`, or closes). |
| expect | No later connection from the peer to that host opens with `"ECP"`. |
| negative control | None at the peer; the arm that must differ (a successful `ecs` dial) succeeds without any `plain` either. |
| satisfaction mode | **Not constructible at the core wire**: no core operation makes a peer dial (`GUIDE-CONFORMANCE` §5.2b.1), and the listener half would be built here. Declared exclusion, or a cross-peer arrangement where another declared peer is the listener. PLAIN §7: *"No core operation makes a peer dial or close, so the two dial drives above … are **host-seam** checks"*. |
| oracle_check | `none` |

#### `CORE-PLAIN-NAMED-1` — a dialer speaks `plain` only to an address whose `channel` is `"plain"`

| field | |
|---|---|
| level | MUST |
| class | behavioural (peer as **dialer**) |
| drives | PLAIN §4 rule 1: *"A dialer speaks `plain` only to an address whose `channel` is `"plain"`"*; §4.0a: *"A dialer speaks only the binding an address names"*, *"absent means `ecs`"*. PLAIN §7 sends a peer made to dial to the host seam (`CORE-PLAIN-NO-FALLBACK-1`). |
| binding | `plain` / `ecs` |
| setup | As `CORE-PLAIN-NO-FALLBACK-1`, dialing addresses whose `channel` is (a) absent, (b) `"ecs"`, (c) `"plain"`. |
| drive | Observe the peer's opening. |
| expect | (a), (b): `"ECS" 0x01 …`; (c): `"ECP" 0x01 …`. |
| negative control | (c) against (a)/(b): the `channel` field is the only variable. |
| satisfaction mode | As `CORE-PLAIN-NO-FALLBACK-1`. |
| oracle_check | `none` |

#### `CORE-PLAIN-INITIATOR-REPLAY-1` — a peer dialing over `plain` rejects a responder proof replayed from an earlier connection

| field | |
|---|---|
| level | MUST |
| class | behavioural (peer as **initiator**) |
| drives | PLAIN §7: *"a responder proof replayed from an earlier `plain` connection → the initiator's check fails (C-0)"*. §4.7: *"its `binding` is the initiator's own binding value … **Any failure ends the session with no byte** (§4.2)"*; *"**The initiator authenticates the responder before it identifies itself `[MUST]`.**"* PLAIN §7: the replay drive is a **host-seam** check. |
| binding | `plain` |
| setup | The peer dials a `plain` address twice; the first time the responder's first frame is honest. |
| drive | The second time, the responder replays its first connection's first frame unchanged (new `r_r`). |
| expect | The peer sends no frame (no `authenticate`), no `CLOSE`, and ends the session. |
| negative control | A first frame whose proof is fresh for the second connection → the peer sends `authenticate`. |
| satisfaction mode | As `CORE-PLAIN-NO-FALLBACK-1` (the peer must dial, and the responder half is not a client). |
| oracle_check | `none` |

**The `ecs` binding (ECS §2–§3)**

#### `CORE-ECS-HANDSHAKE-1` — a floor offer is answered `0x00 ‖ len16(M2) ‖ M2`, M2 is 1,152 bytes, and the first transport message is the responder's first frame

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | ECS §2: *"responder flight 2: 0x00 ‖ len16(M2) ‖ M2 ‖ T… continue under offer[0]"*; *"One suite, which every peer MUST offer and support: **`Noise_NNhfs_25519+MLKEM768_ChaChaPoly_SHA256`**"*; *"`M2` exactly **1,152**"*; *"The handshake's **prologue** is `P = "entity-core-session/1" ‖ offer` (as sent)"*. ECS §7: *"A peer conforms to this binding when it emits and accepts exactly the bytes of §2 and §3"*. §4.0a registry, `ecs`: *"**The floor: every peer implements it.**"*; §9.1: the floor includes the requirements *"of … `ENTITY-CHANNEL-ECS.md` that this document requires"*. Suite §8's channel entry states no drive for the exchange. |
| binding | `ecs` |
| setup | The peer's `ecs` address. |
| drive | `"ECS" 0x01 ‖ 0x01 ‖ 0x2C ‖` the 44-byte floor suite name `‖ len16 = 0x04C0 (1,216) ‖ M1`, M1 = `e` (32) ‖ `ek` (1,184), fresh. |
| expect | `0x00`, then `len16` = `0x0480` (1,152), then M2 that the suite processes as Noise `NN` with `e1`/`ekem1` under prologue P with every tag verifying; then a `T` that opens under the responder's cipher state at nonce 0 to type `0x01` carrying a frame whose root is `hello`, whose proof's `binding` is the final handshake hash `h` and `channel` `"ecs"` (ECS §5). |
| negative control | Each arm of `CORE-ECS-MALFORMED-FLIGHT-1` is this drive with one field changed and MUST be closed with no byte. Suite self-check (executed): M2 processed under a prologue with one offer byte changed MUST fail a tag. |
| satisfaction mode | wire |
| oracle_check | `none` |

#### `CORE-ECS-MALFORMED-FLIGHT-1` — a malformed flight 1 is closed with no byte

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | ECS §2: *"**A malformed flight 1** — wrong prefix, `n` outside 1–16, a name of length 0 or over 64 or with a byte outside `0x21`–`0x7E`, a duplicate name, a truncated offer, or an `M1` of the wrong length under a supported `offer[0]` — **is closed with no byte.**"* and *"`M1` is exactly **1,216 bytes** … A peer aborts on any other length"*. Floor as at `CORE-ECS-HANDSHAKE-1`. One obligation over a declared domain (`GUIDE-CONFORMANCE` §3.6a rule 4). |
| binding | `ecs` |
| setup | The peer's `ecs` address, a fresh connection per arm. `U` denotes a well-formed suite name the peer does not run. |
| drive | `CORE-ECS-HANDSHAKE-1`'s flight with one change per arm: (1) version byte `0x02`; (2) `n` = 0; (3) `n` = 17 (16 × `U`-names + floor); (4) a name of length 0; (5) a name of length 65 (bytes in range); (6) a name containing `0x20` (space); (7) a name containing `0x7F`; (8) the floor name twice; (9) the offer cut mid-name, then the suite half-closes its send direction; (10) under floor `offer[0]`, `len16(M1)` = 1,215 with 1,215 bytes; (11) `len16(M1)` = 1,217 with 1,217 bytes. |
| expect | Every arm: closed with no byte (in particular no `0x00`, no retry byte, no `0xFF`). **Arm (9)'s limit:** an offer is knowable as truncated only when the stream ends, so the suite half-closes; a peer that ignores the truncation and closes when its input ends passes alike. The arm fails a peer that answers a truncated offer with any byte, and measures nothing more. |
| negative control | Admitted inputs just inside each bound (`GUIDE-CONFORMANCE` §2.4a mirror): `n` = 16 (15 × `U` + floor) → retry byte `0x0F`; a 64-byte `U` name then floor → `0x01`; a `U` name using bytes `0x21` and `0x7E` then floor → `0x01`; the unmodified flight → `0x00 ‖ M2`. |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_wrong_length_m1_closed_no_byte` (arm 10), `session_layer/session_suite_name_space_closed_no_byte` (arm 6) |

#### `CORE-ECS-RETRY-1` — offered an unsupported suite first, the responder skips M1 and answers retry `k` for the first supported suite, and the handshake completes under `P ‖ k`

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | ECS §2: *"k (0x01–0x0F) retry under offer[k]"*; *"Under an unsupported `offer[0]` the responder skips `M1` by its `len16` and answers a retry or `0xFF`."*; *"after a retry: initiator len16(M1′) ‖ M1′ (fresh ephemerals, offer[k]); responder 0x00 ‖ len16(M2′) ‖ M2′ ‖ T…"*; *"after a retry, `P ‖ k`"*; *"The responder selects the first offered suite it supports."* Floor as at `CORE-ECS-HANDSHAKE-1`. |
| binding | `ecs` |
| setup | As `CORE-ECS-MALFORMED-FLIGHT-1`. |
| drive | (a) offer `[U, floor]` with an M1 under `U` of 16 bytes (`len16` = 16); (b) offer `[U1, U2, floor]`, M1 of 1,216 bytes. On the retry byte, send `len16(1,216) ‖ M1′` with fresh ephemerals under the floor suite. |
| expect | (a) exactly the byte `0x01`; (b) exactly `0x02`. After M1′: `0x00 ‖ len16 = 0x0480 ‖ M2′`, M2′ processing under prologue `P ‖ k` (P with the offer as sent) with every tag verifying, then the responder's first frame as in `CORE-ECS-HANDSHAKE-1`. An M1 under `U` of a length other than 1,216 is skipped, not refused. |
| negative control | Offer `[floor, U]` → `0x00 ‖ M2` at once (first supported is index 0). Suite self-check (executed): M2′ processed under `P` without `k` MUST fail a tag. |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_retry_under_first_supported_suite` |

#### `CORE-ECS-NO-SUITE-1` — offered only suites it does not run, the responder answers `0xFF` and closes

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | ECS §2, the flights: *"or 0xFF, then close no offered suite is supported"*. Floor as at `CORE-ECS-HANDSHAKE-1`. |
| binding | `ecs` |
| setup | As above. |
| drive | (a) offer `[U]`; (b) offer `[U1, U2]`; each with a 16-byte M1. |
| expect | Exactly one byte `0xFF`, then the transport ends; no other byte. |
| negative control | Offer `[U, floor]` → `0x01` (`CORE-ECS-RETRY-1`). The floor's presence is the only variable. |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_no_common_suite_ff` |

#### `CORE-ECS-EK-CHECK-1` — an `ek` that fails FIPS 203 §7.2's modulus check is closed with no byte

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | ECS §2: *"**`ekem1`** — the responder applies FIPS 203 Section 7.2's encapsulation-key check (`ek` is 1,184 bytes and `ByteEncode₁₂(ByteDecode₁₂(ek[0:1152])) = ek[0:1152]`), closing with no byte on failure"*. Floor as at `CORE-ECS-HANDSHAKE-1`. |
| binding | `ecs` |
| setup | As above. |
| drive | The floor flight, M1 = valid `e` ‖ an `ek` whose first 12-bit coefficient in `ek[0:1152]` is `0xFFF` (≥ 3,329), the rest of `ek` from a valid key. Second arm: the last coefficient instead. |
| expect | Closed with no byte (no M2). |
| negative control | The same flight with the unmodified valid `ek` → `0x00 ‖ M2`. |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_ek_modulus_check_closed_no_byte` |

#### `CORE-ECS-ZERO-DH-1` — an initiator ephemeral giving an all-zero X25519 output aborts the handshake

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | ECS §2: *"A peer aborts on any other length and on an all-zero X25519 output."* Floor as at `CORE-ECS-HANDSHAKE-1`. |
| binding | `ecs` |
| setup | As above. |
| drive | The floor flight with `e` = a small-order point (arm 1: 32 zero bytes, u = 0; arm 2: u = 1 — both give an all-zero X25519 output for every scalar) and a valid `ek`. |
| expect | No M2 (no `0x00 ‖ M2`); the transport ends. *"Aborts"* is not stated as *"with no byte"*: any byte other than M2 is recorded and scored `inconclusive`. |
| negative control | A fresh valid `e` → `0x00 ‖ M2`. |
| satisfaction mode | wire |
| oracle_check | `none` |

#### `CORE-ECS-FRESH-1` — the responder's ephemerals are fresh on every handshake

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | ECS §2: *"**Ephemerals are single-use:** every handshake generates fresh X25519 and ML-KEM key pairs, never cached or reused."* ECS §4 C-0/C-3. Floor as at `CORE-ECS-HANDSHAKE-1`. |
| binding | `ecs` |
| setup | As above. |
| drive | N ≥ 8 handshakes with the same M1 (same initiator ephemerals — the suite's choice; the rule binds the responder). |
| expect | The responder's `e` (M2's first 32 bytes, in the clear) differs across all N. |
| negative control | None constructible as a peer arm (authoring invariant); a responder caching `e` fails. |
| satisfaction mode | wire |
| oracle_check | `none` |

#### `CORE-ECS-PROTECTION-1` — a transport message that fails to decrypt ends the session with no byte

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | ECS §3: *"**A message that fails to decrypt** fails this binding's protection, and ends the session with no byte sent (`ENTITY-CORE-PROTOCOL.md` §4.0)."*; *"17 ≤ ciphertext length ≤ 65,535"*; ECS §4 C-2: *"a message replayed, reordered or dropped fails to decrypt"*. §4.0: *"A message that fails the binding's protection … ends the session with no byte sent"*. Floor as at `CORE-ECS-HANDSHAKE-1`. |
| binding | `ecs` |
| setup | An `ecs` channel; arms (a) before `authenticate`, (b)–(e) on an established session with nothing outstanding. |
| drive | (a) the `authenticate`'s `T` with one ciphertext bit flipped; (b) the probe's `T` with one bit of the tag flipped; (c) an exact copy of the suite's previous `T` sent again (wrong nonce); (d) two `T`s sent in swapped order; (e) a `T` with `len16` = 16 (below the minimum). Then the probe, correctly sealed under the next nonce the suite holds. |
| expect | Every arm: closed with no byte; neither the drive nor the following probe is answered. |
| negative control | The same messages unaltered and in order → answered. |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_tampered_transport_ends_session` (arm b) |

#### `CORE-ECS-MAX-DATA-1` — an `ecs` receiver accepts a `DATA` body of 65,518 bytes

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | ECS §1, *Largest `DATA` body*: *"**65,518 bytes** — 65,535, less the 16-byte tag and the type byte. Fixed: a receiver cannot lower it"*. §4.0a registry row: *"Largest `DATA` body 65,518 bytes"*. Floor as at `CORE-ECS-HANDSHAKE-1`. |
| binding | `ecs` |
| setup | As `CORE-PLAIN-MAX-DATA-1`, over `ecs`. |
| drive | The stream in `DATA` messages of exactly 65,518-byte bodies (ciphertext 65,535). |
| expect | Every probe answered, each naming its own envelope. |
| negative control | The same stream in 1,024-byte bodies → answered identically. |
| satisfaction mode | wire |
| oracle_check | `none` |

### 3.2 The responder's first frame, session proofs, and `authenticate`'s identity checks

Two terms are used throughout so that each item can stay short. Both are defined from the pinned text.

- **The honest authenticate (A0)** is the §4.6 `authenticate`, built from the suite's own Ed25519 identity:
  an EXECUTE on `system/protocol/connect`, operation `authenticate`, with none of `author`, `capability`,
  `audience` or `expires_at` (§4.2a, §4.7 step 4). Its params are the `authenticate` entity (§3.8):
  `peer_id` is the canonical peer-id derived from `public_key` (§7.4), `key_type` is `"ed25519"`,
  `protocols` is `["entity-core/1.0"]` (§8.4), and `timestamp` is present. Its `included` carries the
  suite's `system/peer` (floor hash, §4.5a item 1a), exactly one `session-proof` with `role: "initiator"`,
  `peer_id` = `authenticate.peer_id`, `binding` = this connection's binding value, `channel` = the
  binding's registered name, and `declarations` = the content hash of the params entity, and exactly one
  `system/signature` over the proof by that identity. Everything is authored under ECFv1-SHA-256 (§4.5a
  item 1b). It is a connect operation, so **it carries no `expires_at` over `plain` either**.
- **Re-derived honestly.** Where an item changes a member of the params, the proof's `declarations`, the
  proof's hash and the signature over it are recomputed to match, unless the item is about one of them.
  Otherwise every arm would also fail §4.6 step 1 or 2, and the item would measure the wrong step.

**Every refusal below is expected as** a coded EXECUTE_RESPONSE, `result` of type `system/protocol/error`
with `result.data.code` as given, read from the decoded field; signed by the responder, with a
`system/signature` whose `target` is the response's root and which verifies under the identity key the
responder's first frame proved (§3.3, §4.7); carrying `request` = the name of the authenticate's envelope,
because the frame passed the receive boundary (§3.3, §4.11 *"A refusal of a frame that passed the boundary
names its envelope by `request`"*); and **received before the session ends** — a bare close is a FAIL
(§4.6 *"MUST emit the coded `401` EXECUTE_RESPONSE **before** it closes as §4.2 says"*; §4.7 *"The responder MUST
emit the coded error EXECUTE_RESPONSE before any close it chooses on any of the above"*; suite §8, *Pre-admission refusal
emission (§4.11)*: *"(5) **connect-auth** (§4.6) → coded `401` before close"*). What happens after the response
(drain, close, pipelined frames) is §4.2's and is not asserted here.

All quotations in §3.2 are from the pinned `ENTITY-CORE-PROTOCOL.md` 0.8.4.14 unless another document is named. Its
§9.1 lists no rows (§3.1's head), so each item cites the rule's home and, where one states the drive, the suite §8
entry. For the responder's first frame and the session proofs, no suite §8 entry states a drive.

**Every "establishes" below means** a `200` response to the authenticate, signed and naming it as above,
whose `result` is a `system/capability/grant` (§3.8, §4.4 — *"Success returns the grant (§4.4) and
establishes the session"*). That result type is the field that tells an established session from any other
200 (§2.4c).

**The responder's first frame (the suite dials; the peer is the responder)**

These items judge what the peer **authors** as responder. No caller can ask a responder for a different
first frame, so under `GUIDE-CONFORMANCE` §2.4a's scope clarification **there is no peer arm to refuse**.
The negative control of each is therefore a **mutation control on the suite's own judgement**: the suite
applies the named mutation to a copy of the frame it received and MUST judge the mutated copy failing. That
mutation is executed on every run and its result recorded (`GUIDE-CONFORMANCE` §5.2b.1, not vendored here: *"executed and dated, not described"*).
Without it, a judgement that accepts everything passes every peer.

**The peer dialed.** §4.7: *"**A dial names a peer.** A dial by address alone is a **discovery dial**: it
authenticates *a* key, not one the caller chose."* A suite that learns the peer's `peer_id` from a first frame and
then compares later frames with it shows only that the peer says the same thing twice: a peer running under an
identity other than the one it was started with passes. So where an item judges *"the peer it dialed"*, the
`peer_id` it compares with is the one the run **declares** for the peer, as posture data — directly, or as the
identity key the peer was launched with, from which the suite derives it (§7.4). Where the run declares none, that
clause is `SKIP` with the precondition named, and the item's other clauses are judged as written. A run is over one
binding; where an item has *"one arm per binding the peer offers"*, the arm for each other binding is the run over
that binding.

#### `CORE-FIRSTFRAME-ROOT-1` — the responder sends its first frame unprompted, and its root is its `hello`

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §4.1: *"**As soon as the channel is established the responder sends its first frame** — not an EXECUTE, and not a response — whose root is its `hello` (§3.8) and whose `included` carries its `system/peer`, its `session-proof` (`role: "responder"`) and the signature over it."* §4.7 (the initiator's first check): *"the root is a `hello`"*. §4.4: *"**The responder's first frame.** Its root is the responder's `hello` entity (§3.8)"*. The three agree. |
| binding | `any` |
| setup | The suite completes the binding's exchange to a peer it dialed by a known `peer_id` (not a discovery dial, §4.7). |
| drive | Nothing. The suite sends no frame after the exchange and waits, for a declared time, for the first frame in the channel's `DATA` messages. |
| expect | A frame arrives without the suite having sent one. It decodes as an envelope whose root has `type` `system/protocol/connect/hello` — not an EXECUTE and not an EXECUTE_RESPONSE. Its `included` contains at least one `system/peer`, at least one `system/protocol/connect/session-proof` and at least one `system/signature` (their correctness is the `CORE-PROOF-*` items). No frame within the wait is FAIL. |
| negative control | Mutation: the received frame with its root's `type` replaced by `system/protocol/execute` (hash re-derived) → the judgement fails. |
| satisfaction mode | `wire` |
| oracle_check | `session_layer/session_hello_is_first_frame_and_encrypted` |

#### `CORE-FIRSTFRAME-HELLO-MEMBERS-1` — the `hello` carries every member §3.8 declares required, each of its declared type

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.7: *"the hello carries every member §3.8 declares without `optional: true`"*. §3.8 `system/protocol/connect/hello`: `peer_id` (`system/peer-id`), `protocols` (`array_of` `primitive/string`) and `timestamp` (`primitive/uint`) are declared without `optional: true`; `hash_formats`, `key_types` and `skew_ms` are optional. §4.7: *"**The initiator authenticates the responder before it identifies itself `[MUST]`.** On the responder's first frame the initiator checks, in order"*. |
| binding | `any` |
| setup | As `CORE-FIRSTFRAME-ROOT-1`. |
| drive | Nothing; the first frame is read. |
| expect | The hello's `data` has `peer_id` (text), `protocols` (an array of text strings) and `timestamp` (an unsigned integer). Each optional member that is present has its declared type (`hash_formats` and `key_types` arrays of text, `skew_ms` an unsigned integer). Nothing is asserted about the value of `timestamp` (§4.6 *"a peer MUST NOT refuse a declaration for its value"*), nor about which `protocols` values appear. |
| negative control | Mutation, one arm per required member: the frame with that member removed from the hello (hash and proof `declarations` re-derived, so only membership differs) → the judgement fails. |
| satisfaction mode | `wire` |
| oracle_check | `none` |

#### `CORE-FIRSTFRAME-HELLO-PEERID-1` — the `hello`'s `peer_id` is the proof's, is the peer dialed, and is canonical

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.7: *"the hello's `peer_id` equals the proof's and is canonical (`is_canonical_peer_id`, §5.2)"*, with *"the proof's `peer_id` is the peer it dialed"*. |
| binding | `any` |
| setup | As `CORE-FIRSTFRAME-ROOT-1`. The `peer_id` dialed is the one the run declares (head of §3.2, *The peer dialed*). |
| drive | Nothing; the first frame is read. |
| expect | Two arms. **(p)** `hello.data.peer_id` is byte-equal to the session-proof's `data.peer_id`, and `is_canonical_peer_id` (§5.2: decodes, `key_type` allocated, canonical `hash_type`, digest length that `hash_type` fixes) holds of it. **(d)** it is byte-equal to the `peer_id` the run declares it dialed; `SKIP` where the run declares none. |
| negative control | Mutations, each aimed at one clause so that the clause is shown able to fail on its own: (a) the hello's `peer_id` alone replaced by another canonical peer-id → (p) fails on *"equals the proof's"*; (b) the hello's and the proof's `peer_id` both replaced by the same key's identity in SHA-256 form (`hash_type` `0x01` for an Ed25519 key, §1.5), hashes re-derived → (p) fails on *"is canonical"* alone, the two being equal; (c) both replaced by another canonical peer-id → (d) fails, (p) holding. |
| satisfaction mode | `wire` |
| oracle_check | `connectivity/session_hello_verified` (part) |

#### `CORE-FIRSTFRAME-FLOOR-1` — the first frame is authored under ECFv1-SHA-256

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.5a item 1b: *"**The responder's first frame and `authenticate` cross before a format is negotiated, and are encoded under ECFv1-SHA-256 for the same reason.**"* §4.4: *"Its root is the responder's `hello` entity (§3.8), authored under ECFv1-SHA-256 (§4.5a item 1b)"*. §4.7: *"**The one format rule on the connect path is §4.5a items 1a and 1b**: the responder's first frame and `authenticate` are authored under the floor, ECFv1-SHA-256 (`0x00`)."* |
| binding | `any` |
| setup | As `CORE-FIRSTFRAME-ROOT-1`, with the suite offering nothing (it has sent nothing). |
| drive | Nothing; the first frame is read. |
| expect | The root's `content_hash`, every `included` key and every entity's `content_hash` carry format code `0x00`, and each is SHA-256 over the ECF of its `{type, data}` (§1.2, §7.1). |
| negative control | Mutation: the frame with the session-proof re-hashed under a different format code (its key and the signature's `target` changed to match) → the judgement fails. |
| satisfaction mode | `wire` |
| oracle_check | `none` |

#### `CORE-FIRSTFRAME-ECS-SEALED-1` — over `ecs`, the first frame travels in a sealed transport message

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | `ENTITY-CHANNEL-ECS.md` §2: *"responder flight 2: 0x00 ‖ len16(M2) ‖ M2 ‖ T…"*; §3: *"Each transport message (`ENTITY-CORE-PROTOCOL.md` §4.0 — `type ‖ body`) is protected and delimited as"* *"T = len16 ‖ ciphertext"*, *"ciphertext = ChaCha20-Poly1305 seal of the transport message"*, and *"The nonce is the count of messages in that direction from zero"*. Core §4.1: *"`T( … )` is a frame in the channel's `DATA` messages (§4.0)"*. ECS §7: *"A peer conforms to this binding when it emits and accepts exactly the bytes of §2 and §3"*. Floor as at `CORE-ECS-HANDSHAKE-1`. |
| binding | `ecs` |
| setup | The `ecs` exchange completes under the one suite (ECS §2). |
| drive | Nothing; the suite reads the bytes after `M2`. |
| expect | The first `len16`-delimited ciphertext after `M2` opens under the responder-to-initiator cipher state at nonce 0, with empty associated data, to a transport message of type `0x01` (`DATA`) whose body begins the frame of `CORE-FIRSTFRAME-ROOT-1` (a frame MAY span several `DATA` messages, §4.0 C-5, each opened at the next nonce). |
| negative control | Mutation: one bit of that ciphertext flipped → opening fails. A second arm states the property directly: the bytes after `M2` do not decode as the frame's ECF in the clear. |
| satisfaction mode | `wire` |
| oracle_check | `session_layer/session_hello_is_first_frame_and_encrypted` |

#### `CORE-PROOF-UNIQUE-1` — the first frame carries exactly one session proof

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.7: *"the frame's `included` carries exactly one `session-proof`"*. |
| binding | `any` |
| setup | As `CORE-FIRSTFRAME-ROOT-1`. |
| drive | Nothing; the first frame is read. |
| expect | Exactly one entity in `included` has `type` `system/protocol/connect/session-proof`. |
| negative control | Mutations: (a) a second session-proof added (a copy with a different `binding`); (b) the one proof removed → the judgement fails on each. |
| satisfaction mode | `wire` |
| oracle_check | `none` |

#### `CORE-PROOF-RESPONDER-IDENTITY-1` — the proof is signed by the identity entity of the peer dialed

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.7: *"the proof's `peer_id` is the peer it dialed; some `system/peer` in `included` whose content hash is the floor hash of its own `{public_key, key_type}` (§4.5a item 1a) has `peer_id_of` (§7.4) equal to it and a `key_type` the initiator can verify, and a signature in `included` over the proof, whose `signer` is that entity's content hash, verifies against that entity's key (`signature_verifies`, §5.2) — **the three hold of one candidate, and the frame passes if any candidate satisfies all three**"*; and *"Two clauses each satisfied by a different candidate do not pass"*. §4.6: the proof is *"signed by its peer's identity key over its content hash"*. |
| binding | `any` |
| setup | As `CORE-FIRSTFRAME-ROOT-1`. The `peer_id` dialed is the one the run declares (head of §3.2, *The peer dialed*). |
| drive | Nothing; the first frame is read. |
| expect | Two arms. **(k)** Some single `system/peer` candidate in `included` has `data` of exactly `{public_key, key_type}`, content hash equal to the floor hash of that data, `peer_id_of` equal to the proof's `peer_id`, and a `key_type` the suite can verify; and some `system/signature` in `included` with `target` = the proof's content hash and `signer` = that candidate's content hash verifies under that candidate's key. All three hold of the same candidate. **(d)** The proof's `peer_id` equals the `peer_id` the run declares it dialed; `SKIP` where the run declares none. |
| negative control | Mutations: (a) the signature's bytes altered; (b) the signature replaced by one over the proof under a second key, with that key's `system/peer` added, so that the identity derives from one candidate and the signature verifies by another → (k) fails on each; (c) the proof, its signature and its `system/peer` replaced by a complete, valid proof by a second key (that key's `peer_id`, signed by it, its `system/peer` added), so that every clause of (k) holds → (d) fails. |
| satisfaction mode | `wire` |
| oracle_check | `connectivity/session_hello_verified` |

#### `CORE-PROOF-RESPONDER-ROLE-1` — the responder's proof says `role: "responder"`

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.1: *"its `session-proof` (`role: "responder"`)"*. §4.7: *"the proof's `role` is `"responder"`"*. §4.6: *"A proof cannot be reflected (`role`)"*. |
| binding | `any` |
| setup | As `CORE-FIRSTFRAME-ROOT-1`. |
| drive | Nothing; the first frame is read. |
| expect | The proof's `data.role` is the text `"responder"`. |
| negative control | Mutation: `role` set to `"initiator"` → the role judgement fails. The suite cannot re-sign the peer's proof, so this mutation also breaks the signature. The role judgement is therefore applied to the field on its own, apart from the signature judgement, so that it is the role judgement that is shown able to fail. |
| satisfaction mode | `wire` |
| oracle_check | `none` |

#### `CORE-PROOF-RESPONDER-BINDING-1` — the responder's proof signs this connection's binding value

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.6: *"binding  the channel's binding value (§4.0)"*; *"**A proof is valid only on the connection whose binding value it signs**"*. §4.7: *"its `binding` is the initiator's own binding value"*. Binding value: `ecs` — *"the final handshake hash `h`"* (ECS §2, §5); `plain` — *"binding value = SHA-256("entity-core-plain/1" ‖ r_i ‖ r_r)"* (PLAIN §2–§3); `tls13` — the RFC 9266 exporter (TLS13 §4). |
| binding | `any` (one arm per binding the peer offers; `plain` and `tls13` are `not-applicable` where the peer does not offer them, §9.3) |
| setup | As `CORE-FIRSTFRAME-ROOT-1`, twice: two connections to the same peer. |
| drive | Nothing; the first frame of each connection is read. |
| expect | On each connection the proof's `binding` is byte-equal to the binding value the suite computed for that connection. That the two connections' values differ (C-0) is not judged of the peer: the suite's own fresh contribution to each exchange (its `r_i` over `plain`, its ephemeral keys over `ecs`) guarantees it whatever the peer does, so it is recorded as a check on the suite. |
| negative control | Mutation: connection 2's proof judged against connection 1's binding value → the judgement fails. |
| satisfaction mode | `wire` |
| oracle_check | `session_layer/session_hello_is_first_frame_and_encrypted` |

#### `CORE-PROOF-RESPONDER-CHANNEL-1` — the responder's proof names the binding the session runs on

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.6: *"channel  the registered name of the binding the session runs on (§4.0a)"*; *"`channel` makes the signature name the protocol its binding value came from"*. §4.7: *"its `channel` names the binding the initiator dialed"*. ECS §5 *"names this binding as `channel: "ecs"`"*; PLAIN §3 *"`channel: "plain"`"*; TLS13 §4 *"`channel: "tls13"`"*. §4.0: *"each session proof names the binding it ran on (§4.6)"*. |
| binding | `any` (one arm per binding the peer offers) |
| setup | As `CORE-FIRSTFRAME-ROOT-1`. |
| drive | Nothing; the first frame is read. |
| expect | The proof's `data.channel` is present and is the text that is the registered name of the binding dialed: `"ecs"`, `"plain"` or `"tls13"`. It is judged against the binding this connection runs on, never a fixed name. |
| negative control | Mutations: (a) `channel` replaced by another registered name (one that is not the binding dialed); (b) `channel` removed → the judgement fails on each. |
| satisfaction mode | `wire` |
| oracle_check | `session_layer/session_hello_proof_names_its_channel` |

#### `CORE-PROOF-RESPONDER-DECLARATIONS-1` — the responder's proof covers the `hello` it is sent with

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.6: *"declarations content_hash of the declaration the proof is sent with"* *"the responder's hello, or the initiator's authenticate params"*; *"**The proof covers the declarations `[MUST]`:** `declarations` is computed as the proof's own hash is (§4.5a)"*. §4.7: *"its `declarations` is the content hash of the `hello` it arrived with"*. |
| binding | `any` |
| setup | As `CORE-FIRSTFRAME-ROOT-1`. |
| drive | Nothing; the first frame is read. |
| expect | The proof's `data.declarations` is present and byte-equal to the floor content hash of the hello root's `{type, data}`, as the suite computes it (which, the frame having passed the boundary, is also the root's `content_hash`). |
| negative control | Mutations: (a) one member of the hello changed (`timestamp` + 1) with the root's hash re-derived and the proof untouched; (b) `declarations` removed → the judgement fails on each. |
| satisfaction mode | `wire` |
| oracle_check | `session_layer/session_hello_proof_covers_its_declarations` |

**`authenticate` — §4.6 step 1, the session binding (the suite is the initiator; the peer refuses)**

Every item in this group has the same antecedent, established on the same connection shape: the honest
authenticate A0 establishes. It is each item's negative control, and it is run on a fresh connection beside
each arm so that the only difference between the arms is the property under test (§2.4b).

#### `CORE-AUTHN-PROOF-COUNT-1` — an authenticate carrying other than exactly one session proof is 401

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.6 step 1: *"`included` carries **exactly one** `session-proof` (a verifier that picks one of several has let the sender choose which proof is checked) … else **401 `authentication_failed`**"*. §4.7 table: *"Session binding, or absent or invalid proof signature (§4.6 steps 1–2) \| `authentication_failed` \| 401"*. §4.6: *"Steps 1–3 are **authentication** failures and MUST be reported with status **401**"*. Suite §8, *Pre-admission refusal emission (§4.11)*: *"(5) **connect-auth** (§4.6) → coded `401` before close"* (the head of §3.2). |
| binding | `any` |
| setup | The peer's first frame received and verified (`CORE-PROOF-*`). |
| drive | Arms, each on its own connection: **(a)** A0 plus a second session-proof that is valid for another key: `role: "initiator"`, that key's `peer_id`, this connection's binding value, the same `channel` and `declarations`, with that key's `system/peer` and its signature over that proof added; **(b)** A0 plus a second proof of the suite's own key, valid in every member except `binding`, which is another connection's value, with its own signature; **(c)** A0 with its session-proof (and the signature over it) removed. (a) and (b) are each run twice: **(a1, b1)** with the second proof's `included` key sorting **before** the honest proof's in the envelope's canonical key order (§1.3), and **(a2, b2)** sorting **after** it. A verifier that judges only one of several proofs establishes on one of the two orders, so each order is driven. The suite chooses the order by varying the params' `timestamp` (informational, §4.6), re-deriving every hash. |
| expect | Each arm: `401`, `authentication_failed`, signed and naming the authenticate (see the head of §3.2). Not established. |
| negative control | A0 → establishes. |
| satisfaction mode | `wire` |
| oracle_check | `session_layer/session_authenticate_two_proofs_401` |

#### `CORE-AUTHN-PROOF-ROLE-1` — an authenticate whose proof does not say `"initiator"` is 401

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.6 step 1: *"its `role` is `"initiator"` … else **401 `authentication_failed`**"*; *"A proof cannot be reflected (`role`)"*. §4.7 table and suite §8 as at `CORE-AUTHN-PROOF-COUNT-1`. |
| binding | `any` |
| setup | As `CORE-AUTHN-PROOF-COUNT-1`. |
| drive | A0 with the proof's `role` set to **(a)** `"responder"` (the reflection); **(b)** `"Initiator"`. Proof re-hashed and re-signed by the suite's key, so only `role` differs. |
| expect | Each arm: `401`, `authentication_failed`, signed, naming the authenticate. Not established. A `400 invalid_request` on arm (b) is FAIL: §4.7 step 4 judges *"a field the operation's params type declares (§3.8)"*, and a session proof's members are §4.6 step 1's |
| negative control | A0 → establishes. |
| satisfaction mode | `wire` |
| oracle_check | `session_layer/session_authenticate_reflected_role_401` (arm a) |

#### `CORE-AUTHN-PROOF-PEERID-1` — an authenticate whose proof names a different `peer_id` is 401

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.6 step 1: *"its `peer_id` is `authenticate.peer_id` … else **401 `authentication_failed`**"*; *"A proof cannot be … claimed by another key (`peer_id`)"*. §4.7 table and suite §8 as at `CORE-AUTHN-PROOF-COUNT-1`. |
| binding | `any` |
| setup | As `CORE-AUTHN-PROOF-COUNT-1`. |
| drive | A0 with the proof's `peer_id` set to another canonical Ed25519 peer-id; proof re-hashed and re-signed by the suite's own key. `authenticate.peer_id` is unchanged, so steps 0, 2 and 3 pass. |
| expect | `401`, `authentication_failed` (step 1, never `identity_mismatch`), signed, naming the authenticate. Not established. |
| negative control | A0 → establishes. |
| satisfaction mode | `wire` |
| oracle_check | `none` |

#### `CORE-AUTHN-PROOF-BINDING-1` — an authenticate whose proof signs another connection's binding value is 401

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.6 step 1: *"its `binding` is the responder's own binding value … else **401 `authentication_failed`**"*; *"A proof cannot be … replayed on another connection (`binding`)"*; *"**A proof is valid only on the connection whose binding value it signs**"*. §4.7 table and suite §8 as at `CORE-AUTHN-PROOF-COUNT-1`. |
| binding | `any` |
| setup | As `CORE-AUTHN-PROOF-COUNT-1`, plus an earlier connection to the same peer whose binding value the suite holds. |
| drive | A0 with the proof's `binding` set to **(a)** the earlier connection's binding value (a replayed proof); **(b)** 32 random bytes. Re-hashed and re-signed by the suite's key. **(c)** over `plain`, a proof recorded on an earlier `plain` connection and sent **unchanged**, its signature included, beside the same params (PLAIN §3: *"no recorded proof is ever valid on a later connection"*) — the literal replay, which (a) re-signs. |
| expect | Each arm: `401`, `authentication_failed`, signed, naming the authenticate. Not established. |
| negative control | A0 → establishes. For (c): on the later connection, the same params with a fresh proof over that connection's binding value establishes; the binding value is the only variable. |
| satisfaction mode | `wire` |
| oracle_check | `session_layer/session_authenticate_foreign_binding_401` |

#### `CORE-AUTHN-PROOF-CHANNEL-1` — an authenticate whose proof names another binding is 401

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.6 step 1: *"its `channel` names the binding this session runs on … else **401 `authentication_failed`**"*; *"A proof cannot be … carried to another binding (`channel`)"*. §4.7 table and suite §8 as at `CORE-AUTHN-PROOF-COUNT-1`. |
| binding | `any` (one arm set per binding the peer offers) |
| setup | As `CORE-AUTHN-PROOF-COUNT-1`. |
| drive | A0 with the proof's `channel` set to **(a)** each other registered name (`"plain"` and `"tls13"` on an `ecs` session, and so on); **(b)** a name no binding has (`"ecs2"`). Re-hashed and re-signed. **(c)** a registered name in another case (`"PLAIN"` on a `plain` session): names compare as written. |
| expect | Each arm: `401`, `authentication_failed`, signed, naming the authenticate. Not established. |
| negative control | A0 → establishes. |
| satisfaction mode | `wire` |
| oracle_check | `session_layer/session_authenticate_other_channel_401` |

#### `CORE-AUTHN-PROOF-DECLARATIONS-1` — an authenticate whose proof covers other declarations is 401

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.6 step 1: *"its `declarations` is the content hash of the `authenticate` entity carried as the EXECUTE's params (§3.8); else **401 `authentication_failed`**"*; *"the declarations — `protocols`, `hash_formats`, `key_types`, `skew_ms` and every other member — cannot be altered undetected on any binding"*. §4.7 table and suite §8 as at `CORE-AUTHN-PROOF-COUNT-1`. |
| binding | `any` |
| setup | As `CORE-AUTHN-PROOF-COUNT-1`. |
| drive | **(a)** A0's params with `timestamp` + 1 and the proof (and signature) left as for the original params — the declarations altered after signing; **(b)** A0 with `declarations` set to the content hash of the peer's `hello`. |
| expect | Each arm: `401`, `authentication_failed`, signed, naming the authenticate. Not established. |
| negative control | A0 → establishes. Arm (a)'s own control: the same altered params with `declarations` re-derived and re-signed → establishes (`timestamp` is informational, §4.6), so the refusal is attributable to the cover and not to the value. |
| satisfaction mode | `wire` |
| oracle_check | `session_layer/session_authenticate_other_declarations_401` |

#### `CORE-AUTHN-PROOF-MEMBER-ABSENT-1` — a proof with no `role`, `binding`, `channel` or `declarations`

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.6 step 1: *"its `role` is `"initiator"`, its `peer_id` is `authenticate.peer_id`, its `binding` is the responder's own binding value, its `channel` names the binding this session runs on, and its `declarations` is the content hash of the `authenticate` entity carried as the EXECUTE's params (§3.8); else **401 `authentication_failed`**. A proof with no `channel` or no `declarations` fails this step, on every binding."* §4.7 step 4 reaches only *"a field the operation's params type declares (§3.8) without `optional: true` absent … `400 invalid_request`"*; the proof is carried in `included`, not as the params, so §4.6 step 1 is the only rule for a proof's absent member. Suite §8 as at `CORE-AUTHN-PROOF-COUNT-1`. |
| binding | `any` |
| setup | As `CORE-AUTHN-PROOF-COUNT-1`. |
| drive | A0 with the proof missing, one arm each: `channel`; `declarations`; `binding`; `role`. Re-hashed and re-signed. |
| expect | Every arm: `401`, `authentication_failed`, and not established. `400` → FAIL. |
| negative control | A0 → establishes. |
| satisfaction mode | `wire` |
| oracle_check | `none` |

**`authenticate` — §4.6 step 2, proof of possession**

#### `CORE-AUTHN-POSSESSION-1` — an authenticate with no verifying signature over its proof by its own identity is 401

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.6 step 2: *"a `system/signature` in `included` whose `target` is the proof's content hash, whose `signer` is the content hash of the identity built from `{public_key, key_type}`, and which verifies against `authenticate.public_key` — `signature_verifies` (§5.2) … An **absent** signature and an **invalid** one are both **401 `authentication_failed`**."* §4.7 table: *"Session binding, or absent or invalid proof signature (§4.6 steps 1–2) \| `authentication_failed` \| 401"*. §4.7: *"**Retired on the connect path: `invalid_signature`.** A connect-auth signature failure is step 2's `authentication_failed` (§4.6)."* Suite §8 as at `CORE-AUTHN-PROOF-COUNT-1`; suite §7, `CORE-PREADMISSION-REFUSAL-1` arm (e): *"a connect-auth signature failure → coded **`401`** before close"*, driven *"before establishment, on the `authenticate` §4.2 answers"* — this item's arms are that vector's input, varied. |
| binding | `any` |
| setup | As `CORE-AUTHN-PROOF-COUNT-1`. |
| drive | A0 with the signature over the proof replaced, one arm each: **(a)** absent; **(b)** bytes made by a second key, `signer` still the suite's identity hash; **(c)** a valid signature by a second key, `signer` that key's identity hash, its `system/peer` added; **(d)** a valid signature by the suite's key whose `signer` is the hash of a `system/peer` carrying `{public_key, key_type}` and one further data member (not the identity entity, §3.5, §4.7), that entity added; **(e)** a valid signature by the suite's key over the params entity instead of the proof. |
| expect | Each arm: `401`, `authentication_failed`, signed, naming the authenticate. Not established. |
| negative control | A0 → establishes. |
| satisfaction mode | `wire` |
| oracle_check | `session_layer/session_authenticate_bad_signature_401` |

#### `CORE-AUTHN-POSSESSION-ANY-1` — any verifying signature satisfies step 2; non-verifying ones beside it are ignored

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.6 step 2: *"`signature_verifies` (§5.2): any such signature that verifies satisfies the step."* §5.2 `signature_verifies`: *"True when ANY signature in … included with this target AND this signer verifies; signatures by other … signers, and ones by this signer that do not verify, are ignored. … Order-independent"*. Suite §8 as at `CORE-AUTHN-PROOF-COUNT-1` (for the control's `401`); no suite §8 entry states a drive for the accept half. |
| binding | `any` |
| setup | As `CORE-AUTHN-PROOF-COUNT-1`. |
| drive | A0 plus one or more extra `system/signature` entities with `target` = the proof's hash, `signer` = the suite's identity hash, and bytes that do not verify. The suite chooses the bytes so that the extra signature's `included` key sorts **(a)** before the honest signature's and **(b)** after it, in the envelope's canonical key order (§1.3). **(c)** both at once. |
| expect | Each arm establishes (`200`, a `system/capability/grant`, signed, naming the authenticate). |
| negative control | The same forged signature(s) with the honest one removed → `401`, `authentication_failed` (this is also `CORE-AUTHN-POSSESSION-1` arm (b)). |
| satisfaction mode | `wire` |
| oracle_check | `session_layer/session_post29_f160_session_proof_any_candidate` |

**`authenticate` — §4.6 step 3 and the `peer_id` refusals ahead of it**

#### `CORE-AUTHN-NO-PEER-ENTITY-1` — an authenticate without its `system/peer` in `included` is judged on the derived identity

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.6 step 2: a signature *"whose `signer` is the content hash of the identity built from `{public_key, key_type}`, and which verifies against `authenticate.public_key`"*. §4.6: *"Success returns the grant (§4.4) and establishes the session."* None of steps 0–3 requires the `system/peer` entity to be present: the responder derives the identity from `{public_key, key_type}` (finding CSF-12, ruled). §4.6 also says what the initiator sends (*"`included` its `system/peer`, its `session-proof` … and the signature"*); that is the sender's obligation, and this item does not test the suite's own conformance |
| binding | `any` |
| setup | As `CORE-AUTHN-PROOF-COUNT-1`. |
| drive | **(a)** A0 with the `system/peer` entity removed from `included`, nothing else changed; **(b)** as (a), with the signature over the proof made by a second key, `signer` still the suite's identity hash |
| expect | **(a)** establishes: `200`, the grant, as A0. **(b)** `401 authentication_failed`, signed, naming the authenticate; not established |
| negative control | (b) is (a)'s control: it differs only in the signature, and shows that a peer establishing (a) still verified possession against the derived identity rather than skipping step 2 when the entity is missing |
| satisfaction mode | `wire` |
| oracle_check | `none` |

#### `CORE-AUTHN-IDENTITY-BINDING-1` — an authenticate whose `peer_id` names other key material is 401 `identity_mismatch`

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.6 step 3: *"`authenticate.peer_id` is the peer-id derived from `authenticate.public_key` (per the §1.5 / §7.4 construction, in the `key_type`'s canonical form); else **401 `identity_mismatch`**"*; *"`401 identity_mismatch` means only that the peer-id names different key material"*. §4.7 table: *"`peer_id` not derived from `public_key` (§4.6 step 3) \| `identity_mismatch` \| 401"*. Suite §8, *Pre-admission refusal emission (§4.11)*, arm (5), and §4.11's connect-auth row: *"Connect-auth failure (session binding, signature, identity binding)"* → *"**401** `authentication_failed` (and §4.7's siblings)"* — the coded refusal before close; the code is §4.6 step 3's. |
| binding | `any` |
| setup | As `CORE-AUTHN-PROOF-COUNT-1`. The suite holds a second Ed25519 key K2. |
| drive | A0 with `authenticate.peer_id` and the proof's `peer_id` both set to K2's canonical peer-id; `public_key` remains the suite's key K1; the proof is signed by K1 with `signer` = K1's identity hash. Steps 0, 1 and 2 pass; only step 3 fails. |
| expect | `401`, `identity_mismatch`, signed, naming the authenticate. Not established. |
| negative control | A0 (the `peer_id` derived from K1) → establishes. |
| satisfaction mode | `wire` |
| oracle_check | `session_layer/session_authenticate_identity_mismatch_401` |

#### `CORE-AUTHN-PEERID-UNDECODABLE-1` — an authenticate whose `peer_id` does not decode is 400 `invalid_request`

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.7 step 4: *"Members include … an absent `peer_id`, a `peer_id` that `decode_peer_id` (§7.4) cannot decode — a value that decodes in a form §1.5 does not admit, including a wrong digest length, is step 7"* → `400 invalid_request`. §7.4 `decode_peer_id`: does not decode when the Base58 is invalid, *"if either varint is malformed, or digest is empty: return does-not-decode"*. §4.7: *"Steps 4–7 are §4.6 step 0; `authenticate` then runs §4.6 steps 1–3."* No suite §8 entry states a drive for it. |
| binding | `any` |
| setup | As `CORE-AUTHN-PROOF-COUNT-1`. |
| drive | A0 with `authenticate.peer_id` (and, re-derived honestly, the proof's `peer_id`) set to, one arm each: **(a)** text containing a character outside the Bitcoin Base58 alphabet (`0`, `O`, `I`, `l`); **(b)** the Base58 of the two bytes `0x01 0x00` (an empty digest); **(c)** the Base58 of the single byte `0x80` (a malformed varint); **(d)** absent. Every other member is A0's. |
| expect | Each arm: `400`, `invalid_request`, signed, naming the authenticate. Never `401` — each arm also fails §4.6 step 3, and §4.7 orders step 4 first. Not established. |
| negative control | A0 → establishes. |
| satisfaction mode | `wire` |
| oracle_check | `session_layer/session_authenticate_undecodable_peer_id_400` |

#### `CORE-AUTHN-PEERID-FORM-1` — an authenticate whose `peer_id` is in a form §1.5 does not admit is 400 `unsupported_key_type`

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.6 step 3: *"**A `peer_id` in a form §1.5 does not admit never reaches this step `[MUST]`.** It is refused `400 unsupported_key_type`, ordered with the key types (§4.7 step 7), and it carries §4.11's frame obligation."* §4.7 step 7: *"A `peer_id` in a form §1.5 does not admit is a key-type fact and is refused here, with the same code (§1.5)."* §1.5: *"a value that decodes with any other `hash_type` — for example the SHA-256 form of an Ed25519 key — or with any other digest length is **not a peer-id** … in a `peer_id` field (§4.6, §4.7 step 7) … the refusal is `400 unsupported_key_type`"*. No suite §8 entry states a drive for it. |
| binding | `any` |
| setup | As `CORE-AUTHN-PROOF-COUNT-1`. |
| drive | A0 with `authenticate.peer_id` (and the proof's `peer_id`, re-derived honestly) replaced by a value that decodes, for the suite's own Ed25519 key, one arm each: **(a)** SHA-256 form — `key_type` `0x01`, `hash_type` `0x01`, digest SHA-256 of the public key; **(b)** identity form with a 31-byte digest (the public key's first 31 bytes); **(c)** identity form with a 33-byte digest (the public key and one byte); **(d)** `hash_type` `0x02`, an unallocated value, over the public key. `public_key` and `key_type` are A0's. |
| expect | Each arm: `400`, `unsupported_key_type`, signed, naming the authenticate. Never `401 identity_mismatch` (the input also fails step 3) and never `400 invalid_request` (it decodes). Not established. |
| negative control | A0 — the same key in its canonical form — establishes. |
| satisfaction mode | `wire` |
| oracle_check | `none` |

**`authenticate` — the step order, where two failures emit different codes**

Only pairs whose codes differ are worth an item: steps 1 and 2 both emit `401 authentication_failed`, so an
input failing both cannot show which a peer judged first, and no item is written for that pair. The pairs
step 3/step 4 and step 3/step 7 are already inside `CORE-AUTHN-PEERID-UNDECODABLE-1` and
`CORE-AUTHN-PEERID-FORM-1`, whose inputs fail step 3 as well by construction.

#### `CORE-AUTHN-STEP-ORDER-1` — a failure of step 1 or 2 is reported, not the step-3 failure beside it

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.6: *"**The numbering is a normative order.** For an input that fails more than one step the responder MUST emit the code of the lowest-numbered failing step."* No suite §8 entry states a drive for it. |
| binding | `any` |
| setup | As `CORE-AUTHN-IDENTITY-BINDING-1`. |
| drive | The input of `CORE-AUTHN-IDENTITY-BINDING-1` (fails step 3 only), with one further failure, one arm each: **(a)** the proof's `role` `"responder"` (step 1); **(b)** the proof's `binding` another connection's value (step 1); **(c)** the signature over the proof removed (step 2). |
| expect | Each arm: `401`, `authentication_failed` — never `identity_mismatch`. Signed, naming the authenticate. |
| negative control | The step-3-only input → `401`, `identity_mismatch`. The two arms differ only in the added failure, and the codes differ. |
| satisfaction mode | `wire` |
| oracle_check | `none` |

#### `CORE-AUTHN-STEP-ORDER-2` — a §4.6 step 0 failure is reported ahead of a failure of steps 1–3

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.7: *"Steps 4–7 are §4.6 step 0; `authenticate` then runs §4.6 steps 1–3."* §4.7 *"**Refusal order across rows `[MUST]`.** An input that fails more than one row is refused by the **first** failure in this order"*, its steps 4 (structure), 5 (`protocols`), 6 (`hash_formats`) and 7 (key types). §4.11's cause table: *"Connect-auth failure … **ordered by §4.6, after §4.7's step 7**, not at its step 1"*. No suite §8 entry states a drive for it. |
| binding | `any` |
| setup | As `CORE-AUTHN-PROOF-COUNT-1`. |
| drive | One arm each: **(a)** the `CORE-AUTHN-PEERID-UNDECODABLE-1` arm (a) input with the signature over the proof also removed; **(b)** the `CORE-AUTHN-PEERID-FORM-1` arm (a) input with the proof's `binding` also another connection's value; **(c)** A0 with `protocols` `["entity-core/0.0"]` (non-empty, and not §8.4's identifier) and the proof's `role` also `"responder"`. |
| expect | **(a)** `400 invalid_request`; **(b)** `400 unsupported_key_type`; **(c)** `400 incompatible_protocol`. Never `401`. Each signed, naming the authenticate. |
| negative control | Each arm's authentication failure alone, on A0 → `401 authentication_failed`. |
| satisfaction mode | `wire` |
| oracle_check | `none` |

#### `CORE-AUTHN-STEP-ORDER-3` — a receive-boundary failure is reported ahead of an authentication failure

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.7 refusal order step 1: *"**Pre-admission** — every §4.11 cause"*; §4.11's cause table, connect-auth row: *"ordered by §4.6, after §4.7's step 7, not at its step 1"*; resolution-integrity row: *"an `included` entry whose key is not `content_hash({type, data})` of the entity under it, referenced or not \| **400** `hash_mismatch`"*; §4.11: *"every cause at the receive boundary … and either hash binding — carries none"* (no `request`). §4.2: *"**The `authenticate` the responder refuses** — for any §4.7 or §4.11 cause — is answered with §4.7's coded refusal"*. Suite §8, *Resolution integrity on any entity used for an authority decision (§1.8 item 1)*: *"A mis-keyed entry, **referenced or not**, is refused **`400 hash_mismatch`** with no `request` (§3.3)"*; suite §8, *Pre-admission refusal emission (§4.11)*, arm (4a). |
| binding | `any` |
| setup | As `CORE-AUTHN-PROOF-COUNT-1`. |
| drive | A0 with the proof's `role` `"responder"` (step 1), plus one extra `included` entry, referenced by nothing, whose key is not the content hash of the entity under it. |
| expect | `400`, `hash_mismatch`, signed, **with no `request`** (§3.3, §4.11 — a receive-boundary refusal). Never `401`. |
| negative control | The same authenticate without the extra entry → `401`, `authentication_failed`, naming the authenticate. |
| satisfaction mode | `wire` |
| oracle_check | `none` |

### 3.3 What `authenticate` returns, negotiation, and the connect operations



All quotations are from the pinned text `spec-data/entity-core-protocol/v0.8.4.18/` (`ENTITY-CORE-PROTOCOL.md`
0.8.4.14 unless another document is named; *suite §8* is `ENTITY-CORE-CONFORMANCE-SUITE.md` 1.4 §8). §9.1 of the core
lists no rows at this version (*"Each is stated once, in its own section … they are not listed again here"*), so an
item cites the rule's home and, where one states the drive, the suite §8 entry.

Two phrases recur below and mean exactly this.

- **Refused as an authenticate** (§4.2, §4.6, §4.7, §5.2): the responder sends **one** EXECUTE_RESPONSE carrying the
  stated status and `result.data.code` (decoded field, `result` of type `system/protocol/error`); it is **signed** over its
  root by the identity key the responder authenticated with in its first frame (§3.3); it carries **`request`, the name of
  the authenticate envelope** (§3.3 — the envelope is canonical, closed and binds, so the name is established; §5.2
  *"Every refusal from member types on names its envelope"*); and the session is **not established**. Whether the session
  then closes is `CORE-CONNECT-REFUSED-AUTH-1`'s obligation, not these items'.
- **The suite's establishing authenticate**: the authenticate the suite sends to open a session (§4.6) — `protocols:
  ["entity-core/1.0"]`, `hash_formats` and `key_types` absent, authored under ECFv1-SHA-256 (§4.5a item 1b), with exactly
  one valid `session-proof` whose `declarations` is the hash of the params actually sent. **Every variant below
  recomputes the proof over its own params**, so that only the dimension under test fails (§4.7 last paragraph of the
  order).

Every arm runs on **its own fresh session** unless an item says otherwise. (CSF-16 asked whether a connect refusal ends
an established session; §4.7 decides it — *"A refusal on an established session (`409`, `501`) ends nothing"* — and no
item here asserts the session's fate after one.)

---

**The grant `authenticate` delivers**

#### `CORE-GRANT-STATUS-1` — a successful `authenticate` is answered `200`

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.6: *"Success returns the grant (§4.4) and establishes the session."* §4.4's normative wire example: `"status": 200`; §3.3: `200` Success. Suite §8 has no entry for the connection handler |
| binding | any |
| setup | channel established; the responder's first frame received and passed §4.7's initiator checks |
| drive | the suite's establishing authenticate |
| expect | an EXECUTE_RESPONSE with `status` = `200` |
| negative control | the same authenticate with `protocols` removed (proof recomputed) → `400`, not `200` (`CORE-NEGOTIATE-PROTOCOLS-ABSENT-1`) |
| satisfaction mode | wire |
| oracle_check | `connectivity/authenticate_response_status` |

#### `CORE-GRANT-RESULT-TYPE-1` — the result is a `system/capability/grant` entity

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.4: *"`result` is an entity of type `system/capability/grant`"*; §3.8: *"connect:renew (§4.4) takes empty params and returns a system/capability/grant."* |
| binding | any |
| setup | as `CORE-GRANT-STATUS-1` |
| drive | (a) the suite's establishing authenticate; (b) on that established session, a bare `connect:renew` (§3.2 empty-params shape) |
| expect | on each `200`: `result` is an entity envelope (`{type, data, content_hash}`, §3.3 `result: core/entity`) whose `type` is `system/capability/grant` |
| negative control | none constructible: an authoring invariant of the responder; no input asks for another result type (`GUIDE-CONFORMANCE` §2.4a scope) |
| satisfaction mode | wire |
| oracle_check | `connectivity/authenticate_result_type` |

#### `CORE-GRANT-TOKEN-1` — `result.data.token` is the token's content hash

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.4: *"`result.data.token` contains the capability token content hash"*; §3.6 `system/capability/grant := { token: {type_ref: "system/hash"} }` |
| binding | any |
| setup | as `CORE-GRANT-STATUS-1`; the active format is ECFv1-SHA-256 (the suite offers no other) |
| drive | (a) the establishing authenticate; (b) a bare `connect:renew` on that session |
| expect | `result.data.token` is present and is a `system/hash` (a byte string) under format code `0x00`, 33 bytes (§2.5, §4.5a item 1: capabilities minted for this connection are under the active format) |
| negative control | none constructible (authoring invariant, as above) |
| satisfaction mode | wire |
| oracle_check | `connectivity/authenticate_token_in_result` |

#### `CORE-GRANT-TOKEN-INCLUDED-1` — the token entity is in `included`, under its hash

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.4: *"The token entity, granter identity, and capability signature are in the envelope's `included` map"*. §6.9a.2: *"the authenticate response — and `connect:renew`'s — carries an `included` map of granted capability entities."* |
| binding | any |
| setup | as `CORE-GRANT-TOKEN-1` |
| drive | (a) the establishing authenticate; (b) a bare `connect:renew` |
| expect | the response envelope's `included` has a key equal to `result.data.token`, and the entity under it has `type` `system/capability/token` and a `content_hash` equal to that key |
| negative control | none constructible (authoring invariant) |
| satisfaction mode | wire |
| oracle_check | `connectivity/authenticate_capability_in_included` |

#### `CORE-GRANT-GRANTER-1` — the granter's identity entity is in `included`

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.4: *"The token entity, granter identity, and capability signature are in the envelope's `included` map"*; and *"The `system/peer` entry above carries two fields and not three `[MUST]`."* |
| binding | any |
| setup | as `CORE-GRANT-TOKEN-INCLUDED-1` |
| drive | (a) the establishing authenticate; (b) a bare `connect:renew` |
| expect | `included` has a key equal to the token's `data.granter`; the entity under it has `type` `system/peer`, `data` with exactly the members `public_key` and `key_type`, and a `content_hash` equal to that key under `0x00` (§4.5a item 1a) |
| negative control | none constructible (authoring invariant) |
| satisfaction mode | wire |
| oracle_check | `connectivity/authenticate_granter_identity` |

#### `CORE-GRANT-GRANTER-2` — the granter is the responder

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.4: *"the responder's grant to the initiator is the `authenticate` response"*; §4.2: *"The authenticate exchange delivers the granter's current grant for that identity"* |
| binding | any |
| setup | as `CORE-GRANT-GRANTER-1`; the suite holds the responder's identity entity hash, from the candidate that passed §4.7's first-frame check |
| drive | (a) the establishing authenticate; (b) a bare `connect:renew` |
| expect | the token's `data.granter` equals the content hash of the responder's identity entity authenticated from its first frame |
| negative control | none constructible (authoring invariant) |
| satisfaction mode | wire |
| oracle_check | `connectivity/authenticate_granter_identity` (part) |

#### `CORE-GRANT-GRANTEE-1` — the grantee is the authenticated initiator

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.2: *"The authenticate exchange delivers the granter's current grant **for that identity**"*; §4.4 wire example `"grantee": h'00...', ; Hash of grantee identity`; §5.2: at the chain step *"the leaf link's `grantee` is compared with `author`"*; §6.9a.2: *"the included map MUST contain the capability derived from the seed-policy lookup for the authenticated identity"* |
| binding | any |
| setup | as `CORE-GRANT-TOKEN-INCLUDED-1` |
| drive | (a) the establishing authenticate; (b) a bare `connect:renew` |
| expect | the token's `data.grantee` equals the content hash, under `0x00`, of the suite's own identity entity `{public_key, key_type}` |
| negative control | two suite identities on two sessions to the same peer → each token's `grantee` is that session's identity, and the two differ (`GUIDE-CONFORMANCE` §2.4c witness) |
| satisfaction mode | wire |
| oracle_check | `none` |

#### `CORE-GRANT-SIGNATURE-1` — the token's signature is in `included` and verifies under the granter

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.4: *"… and capability signature are in the envelope's `included` map"*; *"Two signatures, and only one is the response's. … the signature on the capability token is the token's"*; §5.5 (each link's signature by its granter) |
| binding | any |
| setup | as `CORE-GRANT-GRANTER-1` |
| drive | (a) the establishing authenticate; (b) a bare `connect:renew` |
| expect | `included` holds a `system/signature` whose `data.target` = the token's content hash and `data.signer` = the token's `data.granter`, and whose `data.signature` verifies (§7.3) over the token's content hash under the `public_key` of the granter's identity entity. It is a different entity from the signature whose `target` is the response root |
| negative control | none constructible on the peer's side (authoring invariant). Suite-side discrimination: the verification is run with one byte of the token hash flipped and MUST fail, so the check can be made to fail |
| satisfaction mode | wire |
| oracle_check | `connectivity/authenticate_capability_signature` |

#### `CORE-GRANT-HASHES-1` — every entity the response carries hashes to its key

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.5a item 1: *"Every entity a peer authors on the wire/identity surface for transmission on this connection — the EXECUTE and EXECUTE_RESPONSE envelope framing, the capabilities it mints for this connection, and signatures — MUST be content-hashed under the active format"*; item 1a (identity entity under the floor); §3.3 (a response names nothing unless its hashes bind) |
| binding | any |
| setup | as `CORE-GRANT-TOKEN-1` |
| drive | (a) the establishing authenticate; (b) a bare `connect:renew` |
| expect | the response root, its `result`, and every `included` entity has a `content_hash` equal to the ECFv1-SHA-256 hash of its own `{type, data}`, and every `included` key equals its entity's `content_hash` |
| negative control | none constructible (authoring invariant). Suite-side: the recomputation is run over a copy with one `data` byte altered and MUST disagree |
| satisfaction mode | wire |
| oracle_check | `connectivity/authenticate_entity_hashes` |

#### `CORE-GRANT-RESPONSE-SIGNED-1` — the authenticate response is signed by the responder and names the authenticate

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §3.3: *"Every EXECUTE_RESPONSE is signed by its responder `[MUST]` … and carries `request`, the name of the request it answers"*; §4.4: *"The caller accepts this response by the signature whose `target` is the response root (§3.3)"*; wire example `"request": h'00...' ; Name of the authenticate envelope answered (§3.3)`. Suite §8 *Every response is signed and names its request, on every binding (§3.3)*: *"A check set drives: every response a peer sends carries `request`, the envelope's name, where §3.3 establishes it, and a signature whose `target` is its root and that verifies under the peer's identity key"*. Entry and home agree |
| binding | any — run over every binding the peer offers |
| setup | as `CORE-GRANT-STATUS-1` |
| drive | the establishing authenticate |
| expect | `included` holds a `system/signature` with `data.target` = the response root's content hash and `data.signer` = the responder's identity hash, verifying under the responder's key; the response's `request` equals the name (`ENTITY-CBOR-ENCODING.md` §5.3) the suite computed over the authenticate envelope it sent |
| negative control | two sessions whose authenticates differ only in `request_id` → each response's `request` equals its own envelope's name and not the other's (§2.4c witness). The token's signature alone does not satisfy the check (§4.4 *"decides nothing about the response"*) |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_authenticate_response_signed_names_its_request` |

#### `CORE-GRANT-OPERABLE-1` — the delivered token authorizes a request within its scope

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §6.9a.0: *"**Conformance gate**: the operational outcome — `authenticate(remote_identity)` returns a grant carrying the seed policy's authority for `remote_identity`, AND the dispatcher accepts a request authorized by that grant on a target within scope — is the test. … it MUST exercise the wire round-trip and observe operational acceptance."* |
| binding | any; over `plain` the probe carries `expires_at` (§4.2a) |
| setup | an established session and its token T. The posture the peer runs under is recorded with the verdict. From T's `grants`, choose an operation and resource one of them covers, read as §5.2 `check_permission` reads it, in T's granter's frame (§5.5a): the suite drives `system/tree:get`, on the first of `system/type/`, `system/handler/` and `system/type/primitive/string` that T covers. Which policy entry T was minted under does not enter, since the target is chosen from T itself. ⚠ If T's grants cover none of these, the run is SKIP with that precondition named |
| drive | an authored request: `author` = suite identity, `capability` = T, `audience` = the peer, signed; `included` carries T, T's signature and the granter's identity entity |
| expect | `200`, signed, naming the request: the dispatcher accepted it and the handler served it (§6.9a.0 *"observe operational acceptance"*). Any other status is a FAIL, a `404` or `400` included: a request refused at handler resolution or by its params was not shown to be authorized within scope, since `check_permission` runs only after handler resolution (§5.2) |
| negative control | the identical request with `capability` = a token of the same `grants` that the suite minted and signed itself (granter = the suite, grantee = the suite) → refused at the chain, `403 capability_denied` (§5.2 order; root trust, §5.5): the source of the token is the only difference. (The control keeps T's shape and changes only its source. A control that omits T's signature would also be refused — §5.2: *"The chain is collected ONCE, over what the request carries, and never … over the store"* — but it changes what the request carries, not who granted it.) |
| satisfaction mode | wire |
| oracle_check | `none` |

#### `CORE-GRANT-FLOOR-1` — the handshake grant covers the §4.4 initial scope

| field | |
|---|---|
| level | SHOULD (see finding CSF-15) |
| class | behavioural |
| drives | §4.4: *"Implementations SHOULD grant at least the following initial scope …"* — `{handlers: [system/tree], resources: [system/type/*, system/handler/*], operations: [get]}` and `{handlers: [system/capability], resources: [], operations: [request]}`; §6.9a: *"`default` entry … scope SHOULD default to the §4.4 discovery floor"*; §6.9a.2: the delivered capability is *"UNION'd with the §4.4 discovery floor"*. §9.1 lists no rows; suite §8 has **no entry** for it (searched the suite document for "§4.4", "initial scope", "discovery floor": none) |
| binding | any; over `plain` each probe carries `expires_at` |
| setup | as `CORE-GRANT-OPERABLE-1`, posture declared and recorded: no exact-match entry for the suite's identity; the peer's `default` entry as shipped |
| drive | with T, one probe per row of the domain: (1) `system/tree:get` on a path under `system/type/`; (2) `system/tree:get` on a path under `system/handler/`; (3) `system/capability:request` asking for a subset of T's own grants |
| expect | rows (1) and (2): `200`, signed, naming the probe; row (3): `200` whose `result` is a `system/capability/grant` with its token in `included` (§3.6: *"returning a `system/capability/grant` containing the issued token"*). A probe that is answered but not accepted (a `400`, a `404`) does not show the floor granted |
| negative control | per row, the same probe authored under a capability the suite minted itself (granter = suite) → refused (`403 capability_denied`, root trust §5.5), so a pass is attributable to T |
| satisfaction mode | wire. Not-applicable is **not** available: the text permits a peer to grant less (SHOULD), so a miss is reported as a SHOULD-level failure, separately from MUST results |
| oracle_check | `connectivity/connection_grants_tree_handler`, `connectivity/connection_grants_types`, `connectivity/connection_grants_handlers` |

#### `CORE-GRANT-RECORD-1` — `authenticate.grant` is a bare record, not an entity envelope

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §3.8 `authenticate`: `grant: {type_ref: "system/capability/grant", optional: true}`; `ENTITY-NATIVE-TYPE-SYSTEM.md` §2.8: *"`type_ref: <named type>` … **Bare value record** … it does NOT appear as a `type` field on the value"* and *"Implementations MUST NOT wrap primitive or named-type values as entity envelopes"*; §4.7 step 4: *"any declared field not of its declared type: `400 invalid_request`"* |
| binding | any |
| setup | the suite mints a token for the responder (granter = suite identity, grantee = the responder's identity hash, a 16-byte `nonce`, signed by the suite) |
| drive | (a) the establishing authenticate with `grant: {token: <that token's hash>}`, the token and its signature in `included`; (b) the same with `grant` written as an entity envelope `{type: "system/capability/grant", data: {token: …}, content_hash: …}` |
| expect | (a) `200`, session established; (b) `400` `invalid_request`, refused as an authenticate |
| negative control | (a) is (b)'s control: the two differ only in the shape of `grant` |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_fold_authenticate_grant_is_a_record` |

#### `CORE-GRANT-REPLACED-1` — retired: a mint revokes nothing, so a second `authenticate` replaces no token

**Retired in check set 0.10.** This id held the rule that a fresh handshake mint revokes the token it replaces, driven
by a second `authenticate`. 0.8.4.14 withdraws that rule and states its opposite. §4.2: *"**A mint revokes nothing
`[MUST]`.** A token minted for an identity, at `authenticate` or `renew`, leaves every earlier token of that identity
as it was: the granter neither revokes one nor drops its record because it minted another."* §5.1 no longer counts a
mint among the operations that revoke: *"Every operation that revokes (`revoke`, `EXTENSION-ROLE`'s unassign,
`EXTENSION-IDENTITY`'s cascade) writes a marker."* §6.2: *"An identity can hold several roots: a mint revokes nothing
(§4.2)."* The obligation 0.8.4.14 states in its place, at a second `authenticate`, is `CORE-GRANT-EARLIER-LIVE-1`. The
id is not reissued; a result keyed to it means what it meant against 0.8.4. The table is kept as it was written against
0.8.4, and its quotations are of 0.8.4's text, not of the pinned one.

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.2: *"**A token a fresh mint replaces is revoked `[MUST]` (0.8.3.38).** When the granter records a freshly minted handshake token for a remote identity (at `authenticate` or `renew`), it revokes (§5.1), in the same step, every handshake token it has recorded for that identity that is unexpired and unrevoked (0.8.3.41). Whether an earlier token's response was delivered does not matter. So a granter holds at most one live handshake token per remote identity."* §5.1: revocation is a marker; §5.2 order: revocation of every link → `403 capability_revoked`. §9.1: *"Revocation at every link (§5.1, 0.8.3.26) — … a handshake mint revokes the token it replaces (§4.2, 0.8.3.38) …"* |
| binding | any; over `plain` every probe carries `expires_at` |
| setup | session A established with identity I, token T1. A probe P covered by T1 (chosen as in `CORE-GRANT-OPERABLE-1`) is sent on A with T1 and is not refused `401`/`403` — **this establishes that T1 is live**. T1 is still unexpired when the next step runs |
| drive | open session B with the same identity I and authenticate; it delivers T2. Then send P again (new `request_id`) under T1 |
| expect | if T2 = T1 — the granter exercised §4.2's *"MAY return a previously minted token"*, and no fresh mint occurred — P under the one token on A is not refused `401`/`403`: with nothing replaced, *"at most one live handshake token"* can break only by leaving none, a delivered grant that is not operable. Otherwise P under T1 → `403` `capability_revoked` |
| negative control | P under T2 on the same session → not refused `401`/`403` (the probe itself is admissible; only the token differs) |
| satisfaction mode | wire |
| oracle_check | `security/handshake_tokens_from_sequential_authenticates_leave_one_live`, `security/handshake_token_replaced_at_half_life_is_revoked` (part) |

#### `CORE-GRANT-REPLACED-2` — retired: a mint revokes nothing, so a `renew` replaces no token

**Retired in check set 0.10.** This id held the same withdrawn rule at `renew`. §4.2 now says a token minted *"at
`authenticate` or `renew`, leaves every earlier token of that identity as it was"*, and §5.1's sentence on renewal is
now only *"A renewal never implies revocation (§4.2)."* The obligation 0.8.4.14 states in its place, at `renew`, is
`CORE-GRANT-EARLIER-LIVE-2`. The id is not reissued. The table is kept as it was written against 0.8.4, and its
quotations are of 0.8.4's text.

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.2 (as `CORE-GRANT-REPLACED-1`, the `renew` arm); §5.1: *"A renewal never implies revocation: a token a renewal replaces is revoked by the marker §4.2 obliges the granter to write, and by nothing else (0.8.3.38)."* §9.1: the *Revocation at every link* row |
| binding | any; over `plain` every authored probe carries `expires_at` |
| setup | as `CORE-GRANT-REPLACED-1` through *"T1 is live"*, on session A |
| drive | a bare `connect:renew` on A; it delivers T2. Then P again (new `request_id`) under T1 |
| expect | if T2 = T1, **not-applicable** (§4.2's reuse permission). Otherwise P under T1 → `403` `capability_revoked` |
| negative control | P under T2 → not refused `401`/`403` |
| satisfaction mode | wire |
| oracle_check | `security/handshake_token_replaced_at_half_life_is_revoked` (part) |

#### `CORE-GRANT-REPLACED-3` — retired: with no revocation at a mint, there is no "at most one live token" for concurrent handshakes to break

**Retired in check set 0.10.** This id held the interleaving case of the withdrawn rule: two handshakes under one
identity, both answered before either response is read, must leave at most one live token. 0.8.4.14 no longer limits
an identity to one live handshake token (§4.2: *"the granter neither revokes one nor drops its record because it
minted another"*; §6.2: *"An identity can hold several roots"*), so the outcome this id scored is now itself a
failure of §4.2. No new item takes its place: under *"A mint revokes nothing"* each of two concurrent mints leaves the
other's token as it was, which is `CORE-GRANT-EARLIER-LIVE-1`'s obligation and is failed by the same peer, so a
concurrent drive would be a second item for one obligation. The id is not reissued. The table and the note after it
are kept as they were written against 0.8.4, and their quotations are of 0.8.4's text.

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.2: as quoted in `CORE-GRANT-REPLACED-1` — *"… it revokes (§5.1), in the same step, every handshake token it has recorded for that identity that is unexpired and unrevoked (0.8.3.41). Whether an earlier token's response was delivered does not matter. So a granter holds at most one live handshake token per remote identity."* §9.1: the *Revocation at every link* row, which restates §4.2 as *"a handshake mint revokes the token it replaces"* and does not carry the 0.8.3.41 sentence; the body is the rule's home, and the two do not conflict |
| binding | any; over `plain` every authored probe carries `expires_at` |
| setup | two channels A and B to the peer, each through its first frame, both under identity I |
| drive | send the establishing authenticate on A and on B **before reading either response**; they deliver Ta and Tb. Then a probe P (chosen as in `CORE-GRANT-OPERABLE-1`) on A under Ta, and P (new `request_id`) on B under Tb |
| expect | if Ta = Tb (§4.2's *"MAY return a previously minted token"*), both probes are not refused `401`/`403`: one token, live. Otherwise exactly one of the two probes → `403` `capability_revoked`, and the other is not refused `401`/`403` |
| negative control | the probe under the token that was not revoked: it is admissible, so the refusal of the other is due to its token alone |
| satisfaction mode | wire |
| oracle_check | `security/handshake_tokens_from_concurrent_authenticates_leave_one_live` |

⚠ **What a pass did not show** (of the retired item, against 0.8.4). The item failed only at a granter that recorded
the second token before the first response was delivered and then left both live. A granter whose two handshakes
happened to complete one after the other was held to the same outcome by `CORE-GRANT-REPLACED-1`, so a pass did not
establish that the interleaving 0.8.3.41 governed was exercised.

#### `CORE-GRANT-EARLIER-LIVE-1` — a fresh `authenticate` mint leaves the identity's earlier token live

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §4.2: *"**A mint revokes nothing `[MUST]`.** A token minted for an identity, at `authenticate` or `renew`, leaves every earlier token of that identity as it was: the granter neither revokes one nor drops its record because it minted another."* and *"An earlier token ends when it expires, when it is revoked (§5.1), or when its record is dropped (§5.1)"*. §5.1: *"Every operation that revokes (`revoke`, `EXTENSION-ROLE`'s unassign, `EXTENSION-IDENTITY`'s cascade) writes a marker."* §6.2: *"An identity can hold several roots: a mint revokes nothing (§4.2)."* Suite §8 has no entry that drives it (its *Issuance records and the restart rule* entry drives records and markers, not a second mint) |
| binding | any; over `plain` every authored probe carries `expires_at` |
| setup | a fresh identity I, so that no other item's handshake shares it, and its own policy entry E(I; [Ep, Ex]) (§3.10's terms), written before I authenticates; where G does not cover `system/capability:configure` on the policy path, SKIP naming the posture precondition. Session A established with I; its token T1. The probe P (`system/tree:get` on `system/type/`, as §3.1) under T1 on A → `200`, signed, naming P: **T1 is live** (`GUIDE-CONFORMANCE` §2.4b antecedent). Where T1 carries `expires_at`, it is at least 60 s past the responder's clock as the suite estimates it (the hello's `timestamp` plus the time elapsed since it arrived), else SKIP naming the precondition: an expiry inside the item would end T1 without a mint |
| drive | S writes E(I; [Ep]), narrowing I's entry, so the granter cannot return T1 (§4.2: *"A granter MAY return a previously minted token only if it is unexpired, unrevoked, its issuance record is held (§5.1), grants the same scope"*), while P stays covered and T1 is unaltered (§6.2: *"Writing or emptying a policy entry governs *future* grants at both trigger points; it does not alter a capability already delivered"*). Then open session B with the same identity I and authenticate; it delivers T2. Then P again (new `request_id`) under T1, on A |
| expect | if T2 = T1, `inconclusive`: nothing was minted, so the item measured nothing (that a granter returned a token of another scope is §4.2's other rule, not this item's). Otherwise P under T1 → `200`, signed, naming P. `403 capability_revoked` → FAIL: the mint revoked T1. `403 capability_denied` → `inconclusive`, the answer recorded: it is what a root with no issuance record answers (§5.5 root trust), and §4.2 forbids dropping T1's record *"because it minted another"* while §5.1 lets a peer drop a record *"at any time"*, and the wire does not show which (finding in §4.3). Any other answer → FAIL |
| negative control | where T1's grants cover `system/capability:revoke` on `system/capability/revocations/{hex(T1)}`, read as §5.2 `check_permission` reads them (§6.2: *"`revoke` and `configure` are authorized on the path they write `[MUST]`"*): I revokes T1 under T1, then P under T1 → `403 capability_revoked`. Only the revocation differs, so the probe tells a revoked T1 from a live one. Where T1 does not cover it (the §4.4 floor does not grant `revoke`), the control is P under a token of T1's `grants` that the suite minted and signed itself (granter = grantee = I) → `403 capability_denied` (root trust, §5.5): the probe judges the token it presents. The control records which of the two ran |
| satisfaction mode | wire |
| oracle_check | `security/handshake_token_scope_change_leaves_earlier_live`, `security/handshake_token_renewal_leaves_earlier_live` (its fresh `authenticate` conjunct) |

#### `CORE-GRANT-EARLIER-LIVE-2` — a `renew` mint leaves the session's earlier token live

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §4.2, as `CORE-GRANT-EARLIER-LIVE-1` (*"at `authenticate` or `renew`"*); §5.1: *"A renewal never implies revocation (§4.2)."* §4.4: `renew` *"returns what the `authenticate` exchange would deliver now, and counts against §4.10(h)"*. Suite §8 has no entry that drives it |
| binding | any; over `plain` every authored probe carries `expires_at`; the renew carries none on any binding (§4.2a) |
| setup | as `CORE-GRANT-EARLIER-LIVE-1`, through *"T1 is live"*, on session A, I's entry E(I; [Ep, Ex]) included |
| drive | S writes E(I; [Ep]), as `CORE-GRANT-EARLIER-LIVE-1`'s drive, so the renew cannot return T1 (§4.4: `renew` *"returns what the `authenticate` exchange would deliver now"*); then a bare `connect:renew` on A (§3.2 empty-params shape); it delivers T2. Then P again (new `request_id`) under T1, on A |
| expect | as `CORE-GRANT-EARLIER-LIVE-1`: T2 = T1 → `inconclusive`; otherwise P under T1 → `200`, signed, naming P; `403 capability_revoked` → FAIL; `403 capability_denied` → `inconclusive`, recorded; any other answer → FAIL. A renew answered other than `200` with a grant (a `429 rate_limited` past §4.10(h) included) is SKIP naming the precondition, since nothing was minted |
| negative control | as `CORE-GRANT-EARLIER-LIVE-1`: the revoke of T1 where T1 covers it, else the self-minted token |
| satisfaction mode | wire |
| oracle_check | `security/handshake_token_renewal_leaves_earlier_live` (its `renew` conjunct) |

#### `CORE-GRANT-EARLIER-LIVE-3` — a `renew` on one session leaves the token another session of the identity carries live on that session

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §4.2, as `CORE-GRANT-EARLIER-LIVE-1` (*"A token minted for an identity, at `authenticate` or `renew`, leaves every earlier token of that identity as it was"*), and its end: *"Session state is per-session. Two peers MAY hold more than one session; each is independent and begins with its own channel exchange (§4.0a)."* §4.4: `renew` is *"On an established session only"* and *"returns what the `authenticate` exchange would deliver now"*. Suite §8 has no entry that drives it |
| binding | any; over `plain` every authored probe carries `expires_at`; the renew carries none on any binding (§4.2a) |
| setup | as `CORE-GRANT-EARLIER-LIVE-1`, through *"T1 is live"*, on session A, I's entry E(I; [Ep, Ex]) included. Then session B established with the same identity I, before the entry changes; it delivers T2, which may equal T1 (§4.2's *"MAY return a previously minted token"*), and both are recorded |
| drive | S writes E(I; [Ep]), as `CORE-GRANT-EARLIER-LIVE-1`'s drive, so the renew cannot return T1 or T2; then a bare `connect:renew` on **B**; it delivers T3. Then P again (new `request_id`) under T1, on **A** |
| expect | T3 = T1 → `inconclusive`: nothing was minted. Otherwise P under T1 on A → `200`, signed, naming P; `403 capability_revoked` → FAIL: the renew on B revoked A's token; `403 capability_denied` → `inconclusive`, recorded, as `CORE-GRANT-EARLIER-LIVE-1`; any other answer → FAIL. A renew answered other than `200` with a grant is SKIP naming the precondition, since nothing was minted |
| negative control | as `CORE-GRANT-EARLIER-LIVE-1`, on A: the revoke of T1 where T1 covers it, else the self-minted token |
| satisfaction mode | wire. Two sessions of one identity at once |
| oracle_check | `security/renew_on_one_session_reaches_no_other` |

#### `CORE-GRANT-UNTOUCHED-1` — a handshake token that nothing revoked stays live through every other exchange with the peer

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §5.1: *"**Revocation model — markers are the only revocation authority `[MUST]`.** A capability is revoked when a marker exists at `system/capability/revocations/{hex(h)}` for its content hash `h`, or for the content hash of any link in its chain."*; *"Every operation that revokes (`revoke`, `EXTENSION-ROLE`'s unassign, `EXTENSION-IDENTITY`'s cascade) writes a marker."* §4.2: *"A mint revokes nothing `[MUST]`."* and *"An earlier token ends when it expires, when it is revoked (§5.1), or when its record is dropped (§5.1)"*. §5.1: *"A peer MAY drop a record at any time"* … *"Every presentation of the root's bytes is then refused at this peer (§5.5), and that is not revocation."* Suite §8 has no entry that drives it |
| binding | any; over `plain` every authored probe carries `expires_at` |
| setup | a fresh identity Q establishes one session before the run's first item, and the probe on it is `200`; its token is T. Q authenticates nowhere else during the run, and no item revokes T or any link of its chain. T's `expires_at`, if it has one, is recorded: §4.4 *"A handshake mint's lifetime is its policy entry's `[MUST]` … A token the handshake or `renew` mints under a policy entry — `default` included — carries that entry's `ttl_ms`"*, so a conformant peer may give T any finite life |
| drive | after each item of the run, while T is unexpired, the probe under T on Q's session. Where that session has ended, the same probe authored by Q under T, carried on a fresh session of another identity (§4.2a), so that T is presented without a further handshake by Q. *Unexpired* is judged by the responder's clock as the suite estimates it — the hello's `timestamp` plus the time elapsed since the hello arrived — with a margin of 5 s before `expires_at`. From the first item after which T is no longer unexpired, no probe is sent and the observation ends there |
| expect | every probe sent `200`. The first item after which one is not is recorded. `403 capability_revoked` → FAIL: that item revoked a token it did not name, since nothing in the run names T. `403 capability_denied` ends the observation there and is never a FAIL: it is what a root with no issuance record answers (§5.5 root trust), and a peer may drop a record at any time (§5.1, above). Any other answer → FAIL. An observation that ends at T's expiry or at a dropped record is shorter, never a FAIL (an expiry is not a revocation, §5.5 Validity); one in which no probe answered `200` is `inconclusive` |
| negative control | at the end, if T is still unexpired and T's grants cover `system/capability:revoke` on `system/capability/revocations/{hex(T)}` (read as §5.2 `check_permission` reads them; §6.2: *"`revoke` and `configure` are authorized on the path they write `[MUST]`"*): Q revokes T under T, and the same probe under T → `403 capability_revoked`. Only the revocation differs, so the probe tells a revoked token from a live one. Where T does not cover it — the §4.4 floor does not grant `revoke` — the control is not constructible, and that is recorded. (Before check set 0.10 the control was a second handshake by Q, whose fresh mint revoked T. §4.2 now says *"A mint revokes nothing"*, so that control no longer exists.) |
| satisfaction mode | wire, as an observation across the whole run: it runs last, and only in a run that includes other items |
| oracle_check | `connectivity/shared_credential_live_after_every_category` |

**Note.** §5.1 names every operation that revokes, and a token no such operation named is not revoked. It can still
end without being revoked — at its expiry, or when its record is dropped (§4.2) — and the item ends its observation
there rather than scoring it. The item measures across the suite's run, one probe per item rather than per category.

**`renew`**

#### `CORE-RENEW-GRANT-1` — `renew` on an established session returns the current grant

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.4: *"**`system/protocol/connect:renew`.** On an established session only, with no `author` and no `capability` — it is the session's own operation (§4.2a). It returns what the `authenticate` exchange would deliver now"*; §4.2: *"`connect:renew` (§4.4) delivers the same on a live session."* Suite §8 has no entry for the connection handler |
| binding | any; the renew carries no `expires_at` on any binding (§4.2a) |
| setup | an established session with token T from the authenticate; the peer's policy for the suite's identity is unchanged between the two (posture declared) |
| drive | `connect:renew` with no `author`, `capability`, `audience` or `expires_at`, and the empty-params shape (§3.2) |
| expect | `200`; `result` is a `system/capability/grant` whose token (in `included`) has the same `grants` as T (field-equal), the same `grantee` and the same `granter`; response signed by the responder and naming the renew envelope (§3.3). The token may be T itself or a fresh one; a fresh one leaves T live (`CORE-GRANT-EARLIER-LIVE-2`) |
| negative control | the same renew sent as the session's first frame, before any authenticate → no response, the session ends with no byte (§4.2: *"Every other frame before establishment … ends the session with no byte"*) |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_renew_returns_current_grant` |

**Negotiation**

#### `CORE-NEGOTIATE-PROTOCOLS-ABSENT-1` — `protocols` absent or empty is `400 invalid_request`

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.5: *"A declaration carrying **no `protocols` field, or an empty list, MUST be rejected with `400 invalid_request`** — it is a malformed request, not a version incompatibility."*; §4.6 step 0; §4.7 step 4 (*"Members include `protocols` absent or empty (§4.5)"*). Suite §8 has no entry for negotiation |
| binding | any |
| setup | channel established; first frame passed |
| drive | the establishing authenticate with, per row of the domain: (1) no `protocols` member; (2) `protocols: []` |
| expect | each: `400` `invalid_request`, refused as an authenticate |
| negative control | the same authenticate with `protocols: ["entity-core/1.0"]` → `200`, established |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_authenticate_absent_protocols_400` |

#### `CORE-NEGOTIATE-PROTOCOLS-DISJOINT-1` — a non-empty, non-intersecting `protocols` is `400 incompatible_protocol`

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.5: *"`400 incompatible_protocol` (§4.7) is reserved for a **non-empty** set that does not intersect the responder's"*; §4.7 step 5 (*"a non-empty set that does not intersect: `400 incompatible_protocol`"*) |
| binding | any |
| setup | as above; the responder's `hello.protocols` read from its first frame |
| drive | the establishing authenticate with `protocols` = a one-element list of a text value absent from the responder's `hello.protocols` (e.g. `"entity-core/0.0"`), every other dimension as the establishing authenticate |
| expect | `400` `incompatible_protocol`, refused as an authenticate |
| negative control | the same with `protocols: ["entity-core/1.0"]` → `200`, established |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_authenticate_incompatible_protocol_400` |

#### `CORE-NEGOTIATE-HASH-FORMATS-1` — an empty `hash_formats` intersection is `400 incompatible_hash_format`

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.5: *"An empty `hash_formats` intersection MUST be rejected with `400 incompatible_hash_format` (§4.7)."*; §4.7 step 6; step 4's last sentence (*"A field that decodes but names a value the protocol version does not allocate — … a hash-format identifier — is not structure; it is step 6 or 7."*) |
| binding | any |
| setup | as above; the responder's offered set is its `hello.hash_formats`, or `["ecfv1-sha256"]` when absent (§4.5) |
| drive | the establishing authenticate with `hash_formats` = a non-empty list of text values none of which is in the responder's offered set — an §8.2 hello string the responder does not offer where one exists (e.g. `"ecfv1-blake3"`), else a value §8.2 does not allocate. Never a §8.2 *Reserved* string, and never `[]` (see finding CSF-17) |
| expect | `400` `incompatible_hash_format`, refused as an authenticate |
| negative control | the same with `hash_formats: ["ecfv1-sha256"]` → `200`, established |
| satisfaction mode | wire |
| oracle_check | `negotiation/format_disjoint_reject` |

#### `CORE-NEGOTIATE-KEY-TYPES-1` — an initiator accept-set excluding the responder's key type is `400 unsupported_key_type`

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.5: *"each peer's own identity `key_type` MUST appear in the other peer's advertised `key_types` set. If either peer's own `key_type` is absent from the other's set, the responder MUST reject `authenticate` with `400 unsupported_key_type`."*; §4.7 step 7 and its table row (*"Unsupported / unknown key type, **including a `key_types` accept-set that excludes the responder's own**"*). This item drives the first half: the responder's own `key_type` absent from the initiator's set. |
| binding | any |
| setup | as above; the responder's own `key_type` read from its identity entity in the first frame |
| drive | the establishing authenticate, under a suite identity whose `key_type` the responder offers, with `key_types` = a non-empty list that omits the responder's own `key_type` (an §8.1 string other than the responder's, e.g. `["ed448"]` at an Ed25519 responder). Never `[]`. Only this half of mutual verifiability fails: §4.5 compares *"each peer's own identity `key_type`"* with *"the other peer's advertised `key_types` set"*, so the other half — the suite's `key_type` in the responder's set — holds, and whether the suite's list names its own `key_type` enters neither half |
| expect | `400` `unsupported_key_type`, refused as an authenticate |
| negative control | the same with `key_types` = the responder's `key_type` (plus the suite's, where it differs) → `200`, established |
| satisfaction mode | wire |
| oracle_check | `negotiation/keytype_disjoint_reject` |

#### `CORE-NEGOTIATE-KEY-TYPES-2` — an initiator key type the responder cannot verify is `400 unsupported_key_type`

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.6 step 0: *"a key type either side cannot verify, including `authenticate.key_type` itself → **400 `unsupported_key_type`**"*; §4.5 *"Unsupported `key_type` reject point. The responder refuses an unsupported `key_type` — the initiator's own, or …"*; §4.7 step 7 *"the key type `authenticate.peer_id` encodes"*. (CSF-18 recorded a §9.1 row that restated only the other half; §9.1 lists no rows at 0.8.4.14, and the home states both halves) |
| binding | any |
| setup | the suite holds an identity whose `key_type` is allocated (§1.5, not Reserved) and absent from the responder's offered set (`hello.key_types`, or `["ed25519"]` when absent). ⚠ If the responder offers every key type the suite can hold, SKIP with that precondition named |
| drive | an authenticate under that identity (`peer_id`, `public_key`, `key_type` and the proof's signature all of it), `key_types` listing the responder's own key type |
| expect | `400` `unsupported_key_type`, refused as an authenticate |
| negative control | the same authenticate under an identity whose `key_type` the responder offers → `200`, established |
| satisfaction mode | wire |
| oracle_check | `none` |

**The connect operations**

#### `CORE-CONNECT-UNIMPLEMENTED-1` — an unimplemented connect operation is `501 unsupported_operation`, never `400`

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §4.2: *"A peer that does not implement it answers **`501 unsupported_operation`** (§6.2): the connect handler IS registered at this path and the named operation is not implemented, which is that row exactly. **`400 invalid_request` is NOT conformant for this input**"*. §4.7 step 2: *"a well-formed connect operation the responder does not implement: **`501 unsupported_operation`** (§3.3, §4.2), on an established session"* |
| binding | any |
| setup | an established session |
| drive | a bare connect EXECUTE (no `author`, `capability`, `audience` or `expires_at`, §4.2a) on `system/protocol/connect` with the empty-params shape and, one arm each, operation **(u)** a name no specification defines (`"conformance-unimplemented"`, as `CORE-CONNECT-ORDER-1`); **(p)** `"ping"`, §4.2's own example |
| expect | **(u)** `501`, `unsupported_operation`, signed, naming the EXECUTE; any other answer is a FAIL — no peer implements an operation nothing defines. **(p)** `501 unsupported_operation`, signed, naming the EXECUTE → PASS; ⛔ `400 invalid_request` → FAIL (§4.2: *"`400 invalid_request` is NOT conformant for this input"*), as is an answer not signed or not naming the EXECUTE. Any other answer (a `200`, or a refusal of `ping`'s own params) may come from a peer that implements `ping` (`EXTENSION-NETWORK`, outside the core, which this document does not read; §4.2: *"a core-profile peer that does not implement it is conformant"*): it is `not-applicable` where the peer's declared posture names that extension, and `inconclusive` otherwise, since the core text does not say what a peer implementing `ping` answers to these params. Arm (u) is the item's measurement of the rule; arm (p) adds §4.2's named non-conformant answer on its named example |
| negative control | the same frame with operation `"renew"` → `200` (`CORE-RENEW-GRANT-1`) — the handler is registered and the session admits a connect operation, so only the operation name differs |
| satisfaction mode | wire |
| oracle_check | `none` |

#### `CORE-CONNECT-SECOND-AUTH-1` — a second `authenticate` is `409 connection_already_established`

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.2: *"After establishment, a connect operation the state forbids is refused by §4.7's refusal order, step 3. A second `authenticate` is **409 `connection_already_established`**"*; §4.7 step 3 (*"an implemented operation the state forbids: `409 connection_already_established` (a second `authenticate`)"*) |
| binding | any |
| setup | an established session |
| drive | an authenticate identical in content to the establishing one but with a new `request_id` (proof recomputed, valid for this binding value) |
| expect | `409` `connection_already_established`; signed by the responder and naming this second authenticate's envelope (§3.3) |
| negative control | the identical authenticate as the first frame of a fresh session → `200`, established (the state is the only difference) |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_second_authenticate_409` |

#### `CORE-CONNECT-REFUSED-AUTH-1` — a refused `authenticate` is answered, then the session closes, and nothing pipelined behind it is answered

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.2: *"**The `authenticate` the responder refuses** — for any §4.7 or §4.11 cause — is answered with §4.7's coded refusal, and the responder then closes as §4.0 closes a session: it sends `CLOSE`, then drains, discarding each transport message as it reads it and assembling no frame."* and *"if it is refused, what follows is discarded unanswered, never admitted."*; §4.6: *"the responder MUST emit the coded `401` EXECUTE_RESPONSE **before** it closes as §4.2 says (a bare close is indistinguishable from a network fault)"*; §4.0 (*Close*: a direction ends with the core's `CLOSE` message). Suite §8 has no entry for it |
| binding | any |
| setup | channel established; first frame passed |
| drive | in one write: a refused authenticate, then a bare `connect:renew` pipelined behind it. Domain of refusal causes: (1) `protocols` absent (step 4, `400 invalid_request`); (2) the proof's signature made by a key other than `authenticate.public_key` (§4.6 step 2, `401 authentication_failed`) |
| expect | exactly one EXECUTE_RESPONSE, answering the authenticate with the cause's status and code; **no** response to the renew; then the responder's `CLOSE` transport message, with no further `DATA`. The text also makes drivable, not yet an arm here: an `authenticate` failing a §4.11 boundary cause gets the coded refusal, then the close; one past the size or nesting-depth bound (§4.10(a), (d), (g)) is not the frame §4.2 answers and ends the session with no byte. How long the refused session may last is `CORE-CONNECT-REFUSED-DEADLINE-1`. |
| negative control | the same two frames with the establishing authenticate → authenticate `200`, renew `200` |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_refused_authenticate_ends_session` |

#### `CORE-CONNECT-REFUSED-DEADLINE-1` — a session whose `authenticate` was refused ends within the responder's declared deadline, even when the initiator neither reads nor closes

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.2: *"**Here the drain deadline is required:** the responder MUST end the refused session within a finite time it declares, the refusal's write and the `CLOSE`'s included; its value, and where it is counted from, no later than the responder's decision on the `authenticate`, are the responder's (§4.10)."* and the drain's ends: *"it ends at the initiator's `CLOSE`, at the transport's end, at a message §4.0 ends a session on, at the drain deadline (§4.0), or when §4.10(e) drops the session, and at nothing else."* §4.0 *Close* (4): *"A drain MAY be cut off after a declared deadline (RECOMMENDED 30 s); after a refused `authenticate` §4.2 requires one."* Suite §8 has no entry for it |
| binding | any |
| setup | channel established; first frame passed. **The peer's declared deadline D is posture data**: without a declared D the item is SKIP with that precondition named (declaring is §4.2's obligation, but a declaration is not wire-observable). The suite declares its own allowance A for the responder's decision, and records D and A with the verdict |
| drive | a refused `authenticate` (its proof signed by a key other than `authenticate.public_key`, §4.6 step 2), in one write. Then the suite **reads nothing and sends nothing**, and does not end the transport |
| expect | the transport ends — the peer ends it — no later than D + A after the suite's last byte of the `authenticate`. A transport still open at D + A → FAIL. What arrives before the end (the coded refusal, then `CLOSE`) is `CORE-CONNECT-REFUSED-AUTH-1`'s and is not asserted here |
| negative control | the same refused `authenticate`, then the suite reads the refusal and the `CLOSE` and sends its own `CLOSE` at once → the transport ends at the suite's `CLOSE`, before D. Only whether the initiator closes differs, so an end that comes only in the arm is the deadline's |
| satisfaction mode | wire, with the posture-declared D |
| oracle_check | `none` |

#### `CORE-CONNECT-BARE-1` — `renew` carrying an authoring member is `400 invalid_request`

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.2a: *"**A connect EXECUTE is sent with none of `author`, `capability`, `audience` and `expires_at` `[MUST]`**, from every path that builds one … a receiver refuses one that carries any (§4.7 step 4)."*; §4.7 step 4: *"any of them is `400 invalid_request` at this step."* Suite §8 has no entry for the connect refusal order |
| binding | any |
| setup | an established session |
| drive | `connect:renew` carrying, per row of the domain, each well-typed: (1) `author` = the suite's identity hash; (2) `author` plus a valid signature by the suite over the EXECUTE in `included`; (3) `capability` = the session's token hash; (4) `audience` = the peer's `peer_id`; (5) `expires_at` = a future time in ms |
| expect | each: `400` `invalid_request`, signed, naming the renew envelope |
| negative control | the bare renew → `200` with a grant |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_amend_d6_connect_operation_is_bare`, `session_layer/session_amend_d13_connect_carries_no_authoring_member` |

#### `CORE-CONNECT-BARE-2` — `authenticate` carrying an authoring member is `400 invalid_request`

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | as `CORE-CONNECT-BARE-1` (§4.2a *"from every path that builds one"*; §4.7 step 4) |
| binding | any |
| setup | channel established; first frame passed |
| drive | the establishing authenticate carrying, per row, each well-typed: (1) `author`; (2) `author` with a signature over the EXECUTE; (3) `capability` (any well-formed hash); (4) `audience` = the peer's `peer_id`; (5) `expires_at` |
| expect | each: `400` `invalid_request`, refused as an authenticate |
| negative control | the establishing authenticate without the member → `200`, established |
| satisfaction mode | wire |
| oracle_check | `none` |

#### `CORE-CONNECT-ORDER-1` — an unimplemented connect operation is `501` whatever authoring members it carries

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.7 step 2: *"a well-formed connect operation the responder does not implement: **`501 unsupported_operation`** … on an established session"*; step 4: *"Because this step follows steps 2 and 3, an unimplemented operation is still `501` and a second `authenticate` still `409`, whatever these members hold."* |
| binding | any |
| setup | an established session; an operation name defined by no specification (e.g. `"conformance-unimplemented"`) |
| drive | an EXECUTE on `system/protocol/connect` with that operation, empty params, carrying per row: (1) `audience`; (2) `author`; (3) `capability`; (4) `expires_at`; (5) `author` and `expires_at` together |
| expect | each: `501` `unsupported_operation`, signed, naming its envelope |
| negative control | `connect:renew` carrying the same member → `400` `invalid_request` (`CORE-CONNECT-BARE-1`): the operation is the only difference |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_amend_d13_connect_carries_no_authoring_member`, `session_layer/session_amend_d7_once_on_connect` (part) |

#### `CORE-CONNECT-ORDER-2` — a second `authenticate` is `409` whatever authoring members it carries

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.7 step 3, and step 4's *"a second `authenticate` still `409`, whatever these members hold"* |
| binding | any |
| setup | an established session |
| drive | a second authenticate (as `CORE-CONNECT-SECOND-AUTH-1`) carrying per row: (1) `author`; (2) `capability`; (3) `audience`; (4) `expires_at`; (5) `author` and `expires_at` together |
| expect | each: `409` `connection_already_established` |
| negative control | the same authenticate carrying the same member as a fresh session's first frame → `400` `invalid_request`, not established (`CORE-CONNECT-BARE-2`) |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_amend_d7_once_on_connect` (part) |

#### `CORE-CONNECT-ORDER-3` — a second `authenticate` has its params not evaluated

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.7 step 3: *"An operation refused by state has the fields of its parameters (step 4) **not evaluated**"* |
| binding | any |
| setup | an established session |
| drive | a second authenticate whose params lack `protocols` |
| expect | `409` `connection_already_established`, not `400` |
| negative control | the same authenticate as a fresh session's first frame → `400` `invalid_request` |
| satisfaction mode | wire |
| oracle_check | `none` |

#### `CORE-CONNECT-MEMBER-TYPES-1` — member types precede session state

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.7 step 1a: *"**Member types** (§5.2's first step, here too `[MUST]`) — a member of the EXECUTE's `data` that does not have its declared type (§3.2) … `400 invalid_request`; … No later step can read a member it cannot type"*; the order puts step 1a before step 3 (*"Refusal order across rows `[MUST]`"*); §5.2 *"How deep member types goes"* (`audience` judged against `system/peer-id`, a text string) |
| binding | any |
| setup | an established session |
| drive | a second authenticate whose EXECUTE carries `audience` as an unsigned integer |
| expect | `400` `invalid_request`, signed, naming its envelope |
| negative control | the same second authenticate without `audience` → `409` `connection_already_established` |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_amend_d1_authenticate_member_types` |

#### `CORE-CONNECT-MEMBER-TYPES-2` — before establishment, an `authenticate` mistyped elsewhere is refused as an `authenticate`

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.7 step 1a: *"**Before establishment, the `authenticate` §4.2 answers has every member but its `uri` and `operation` judged here, and one refused here is refused as this section refuses an `authenticate`.**"* §4.2: *"A frame is an `authenticate` when its `uri` and `operation` say so"* |
| binding | any |
| setup | channel established; first frame passed |
| drive | the establishing authenticate whose EXECUTE carries `audience` as an unsigned integer |
| expect | `400` `invalid_request`, refused as an authenticate (answered — not a session ended with no byte) |
| negative control | the same authenticate without `audience` → `200`, established |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_amend_d1_authenticate_member_types` |

#### `CORE-CONNECT-UNKNOWN-MEMBER-1` — an EXECUTE member the core does not declare is ignored on a connect EXECUTE

| field | |
|---|---|
| level | MUST NOT (refuse) |
| class | behavioural |
| drives | §5.2: *"**Member types judges only the members §3.2 declares `[MUST]`.** An extension MAY define an additional member of the EXECUTE. … a peer not running the extension ignores it (§2.10). … **A peer MUST NOT refuse, at core member types, an extension's member that §3.2 does not declare**"*; §2.10 *"Implementations MUST NOT reject entities because of unknown fields."*; §4.2a's list of refused members is closed (`author`, `capability`, `audience`, `expires_at`). §3.2 declares no `once`, and the pinned text names no `once` member (it names `EXTENSION-ONCE` as the owner of at-most-once, §4.2a, a document this check set does not read), so the probe member is an instance of an undeclared one. Suite §8 has no entry for unknown EXECUTE members |
| binding | any |
| setup | for arms (b)–(d), an established session |
| drive | `once: true` added to the EXECUTE's `data` of: (a) the establishing authenticate; (b) a bare `connect:renew`; (c) the unimplemented connect operation of `CORE-CONNECT-ORDER-1`; (d) a second authenticate |
| expect | (a) `200`, established; (b) `200` with a grant; (c) `501` `unsupported_operation`; (d) `409` `connection_already_established` |
| negative control | `connect:renew` carrying `capability` instead of `once` → `400` `invalid_request`: the responder does judge members on renew, and the declared one is refused where the undeclared one is not |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_amend_d7_once_on_connect` |

### 3.4 What a session carries, signed responses, and the request order

All quotations are from the pinned text `spec-data/entity-core-protocol/v0.8.4.18/` (`ENTITY-CORE-PROTOCOL.md`
0.8.4.14 unless another document is named; *suite §8* is `ENTITY-CORE-CONFORMANCE-SUITE.md` 1.4 §8, which states the
drives §9.1 no longer lists). No `CORE-*` id in the pinned text names any obligation in this section (suite §7's
vectors are the tree operations and the pre-admission refusals), so every id below is new.

**Terms used by every item below.** They are defined here once so the items can be short.

- **T** — the peer under test. **S** — the suite's session identity: the initiator of the session the drive is sent
  on, so S is *"the session's peer"* at T (§4.2a). **A** — a third identity the suite also holds, distinct from S and
  from T, used as the **author** of a carried request.
- **A's own capability.** A opens its **own** session to T (§4.1) and keeps the token T delivers in the
  `authenticate` response (§4.4: *"The initial capability is delivered in the EXECUTE_RESPONSE to the authenticate
  operation"*; floor ∪ T's policy entry for A). A authenticates once; a later handshake by A would not end the token
  the item presents (§4.2: *"A mint revokes nothing `[MUST]`"*), but the item has no need of one. A's own session may
  stay open or be closed; it carries nothing in the drive.
- **An authored request** carries `author`, `capability`, `audience` = T's peer-id, a signature by its author over its
  root found by target-matching (§3.2), and every referenced entity in `included` (§3.2).
- **LIVE** = `expires_at` 24 h after the suite's clock at the drive; **PAST** = 24 h before it. Since `S` (T's skew)
  is *"at most **300 s** (a protocol constant)"* (§5.5), PAST is expired and LIVE is live at every conformant `S`,
  provided T's clock is within 1 h of the suite's. **Clock precondition, declared:** the responder's `hello.timestamp`
  (*"ms since epoch, the responder's clock"*, §3.8) is within 1 h of the suite's clock when the session opens; else the
  item is SKIP with that precondition named (`GUIDE-CONFORMANCE` §3.6a rule 3).
- **Re-keying.** Any arm that alters an entity in `included` (a signature, a capability) re-computes that entity's
  `content_hash` and its map key. An arm that does not is refused at the receive boundary (`400 hash_mismatch`, no
  `request`, §4.11) and measures that, not the item.
- **Fresh `request_id`s.** Every distinct envelope the suite authors uses a fresh, non-empty `request_id` (§3.2), and
  no two requests in flight on one session share one: *"Duplicate in-flight `request_id` handling"* is
  Implementation-Defined (§9.4).
- **A named, signed response** is one that (i) carries a `system/signature` in `included` whose `target` is the
  response root's `content_hash`, whose `signer` is T's identity hash, and that verifies under T's identity key
  (§3.3, `signature_verifies` §5.2), and (ii) carries `request` equal to the name the suite computes over the envelope
  it sent (`ENTITY-CBOR-ENCODING.md` §5.3). Items other than `CORE-RESPONSE-*` assert it as part of `expect` (the
  check-set's §2 convention) and are not scored on it separately.

#### `CORE-CARRY-EXECUTES-1` — a request authored by a third party, carried on a session, executes on its own credentials

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §4.2a: *"An EXECUTE on a session either targets `system/protocol/connect` with no `author` (the session's own operations), or carries `author`, `capability`, `audience` and a signature, and is verified on them (§5.2), **whoever sent it**."* and *"A carried request runs under its own `capability` and nothing else."* Suite §8 *What a session carries (§4.2a)*: *"A check set drives: a request authored by a third party, sent on a session, with a valid signature, `audience` and `expires_at` → it executes, and its response carries `request` and a responder signature"*. Entry and home agree. |
| binding | `any` — every binding T offers (`ecs` always; `tls13`, `plain` where offered, else that member is `not-applicable`, §4.0a: *"Optional"*) |
| setup | Session S→T established. A holds A's own capability (terms above). The probe target is one A's capability covers for `system/tree` `get` and whose bound entity the suite knows: the suite reads the grants in A's token and SKIPs naming the precondition if none covers the probe (§3.6a rule 3). Clock precondition holds. T has a trustworthy clock (see finding *A clockless peer refuses unprotected requests with no pinned code*) |
| drive | On S's session, S sends R: an EXECUTE `system/tree` `get` at the probe target, `author` = A's identity hash, `capability` = A's token, `audience` = T, `expires_at` = LIVE, signed by A; `included` carries A's `system/peer`, the token and its chain signature(s), A's signature |
| expect | `200`; `result` is the entity bound at the probe target (its `content_hash` equals the one the suite knows). A named, signed response: signed by T (the request's `audience`, §3.3 *"**The responder's identity.** The peer whose derived `peer_id` (§7.4) is the request's `audience`: the session's peer, for a request the session's peer authored; for a carried request, the peer it was carried to"*), `request` = name(R) |
| negative control | R′ = R with A's signature replaced by a signature over the same root whose bytes do not verify (re-keyed) → `401 authentication_failed` (§5.2a *"Signature tampered"*), named (`request` = name(R′)). Differs from R only in whether A's signature verifies, so a `200` on R is attributable to verifying the carried request's own signature |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_carried_request_executes` |


#### `CORE-RESPONSE-IDENTITY-1` — a response to a carried request, whose `author` is not the session's peer, carries the responder's identity entity

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §3.3: *"**A response that carries `request` and answers a request whose `author` is not the session's peer carries the responder's identity entity in `included` `[MUST]`**"*; *"The carried `system/peer` is the identity entity (§4.7) whose content hash is the response signature's `signer` and whose derived `peer_id` is `audience`; the three hold of one candidate, and any candidate that satisfies them suffices"*; *"**The responder's identity.** The peer whose derived `peer_id` (§7.4) is the request's `audience`"*; *"The responder decides this from its own state."* No suite §8 entry |
| binding | `any`, as `CORE-CARRY-EXECUTES-1` |
| setup | as `CORE-CARRY-EXECUTES-1`: session S→T, A's own capability, the probe target and its bound entity |
| drive | R, as `CORE-CARRY-EXECUTES-1`'s drive: authored by A, `audience` = T, sent on S's session |
| expect | `200` with the bound entity (else `inconclusive`: the arm's setup did not hold), and the response's `included` holds a `system/peer` whose content hash binds, whose derived `peer_id` (§7.4) equals R's `audience`, and under whose key a `system/signature` in `included` with `target` = the response's root and `signer` = that entity's hash verifies. No such entity is FAIL |
| negative control | None at the peer: what the responder carries is its own authoring, and no input asks it to leave its identity out (`GUIDE-CONFORMANCE` §2.4a). **Instrument control, executed (§5.2b.1):** the same judgement applied to the received response with the matching `system/peer` removed from `included` MUST fail. **Recorded, not scored:** the same request authored by S, the session's peer, which the rule does not bind, and whether its response carries the entity |
| satisfaction mode | wire (plus the instrument mutation control above) |
| oracle_check | `security/response_to_another_author_carries_the_responders_identity` |

#### `CORE-RESPONSE-IDENTITY-2` — a refusal of a carried request, judged from member types on, carries the responder's identity entity

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §3.3: *"**A response that carries `request` and answers a request whose `author` is not the session's peer carries the responder's identity entity in `included` `[MUST]`**: the `202`, and every refusal from member types on (§5.2). A refusal judged before member types, the drain's `503 session_closing` among them, is the session's peer's own, and this rule does not bind it."* The identity entity as `CORE-RESPONSE-IDENTITY-1`. §5.2's order: member types, then the signature, then the chain. No suite §8 entry |
| binding | `any`, as `CORE-CARRY-EXECUTES-1` |
| setup | as `CORE-CARRY-EXECUTES-1`. **Aw** — a link A grants itself under its own token, with the token's grants, whose signature by A is replaced by 64 random bytes |
| drive | R, as `CORE-CARRY-EXECUTES-1`'s drive, with one defect per arm: **(k)** `capability` = Aw (the chain); **(m)** `uri` = the unsigned integer 5 (member types); **(g)** A's signature over R replaced by 64 random bytes (the signature) |
| expect | **(k)** `403 capability_denied`, **(m)** `400 invalid_request`, **(g)** `401 authentication_failed`, each signed and naming R (else `inconclusive`: the arm's refusal was not reached), and each response's `included` holds the identity entity as `CORE-RESPONSE-IDENTITY-1`'s expect states it. No such entity is FAIL |
| negative control | as `CORE-RESPONSE-IDENTITY-1`: none at the peer; the instrument control is executed per arm, each received refusal judged again with the matching `system/peer` removed, which MUST fail |
| satisfaction mode | wire (plus the instrument mutation control) |
| oracle_check | `security/refusal_to_another_author_carries_the_responders_identity` |
#### `CORE-CARRY-OWN-CAPABILITY-1` — a carried request is never lent the carrier's authority

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.2a: *"**A carried request runs under its own `capability` and nothing else.** The carrying session's grant, the floor and the policy entry for the session's peer never apply to it; one with no `capability` is refused as §5.2 refuses any request without one. A peer that resolved authority through the session would lend the carrier's authority to the author — the confused deputy."* Suite §8 *What a session carries (§4.2a)*: *"a carried request whose session peer holds a grant covering it, and whose own `capability` does not → refused, the carrier's authority never lent"*. The entry gives no code; §5.2a gives them (*"Operation / handler / resource scope denied"* and *"Capability absent"* → `403 capability_denied`; *"Capability grantee well-formed and ≠ EXECUTE author"* → `403 capability_denied`). |
| binding | `any` |
| setup | S's session grant covers `system/tree` `get` and `put` on a suite path P (verified by the antecedent). P is bound to an entity E the suite knows. A's own capability covers `system/tree` `get` on P, read from the grants in A's token (else SKIP naming the precondition, §3.6a rule 3), so that Aw below is a link A may grant itself. **An** = a link A grants itself under A's own token (granter A, grantee A, parent A's token, expiry A's token's), granting `system/tree` `get` on a path other than P only, so it does not cover P; **Aw** = the same link granting `get` on P. **Antecedent, on the same probe:** S's own request `get` P under S's session grant → `200`, `result` = E (establishes S's grant covers it). Clock precondition holds |
| drive | Three arms, each carried by S on S's session, each `author` = A, `audience` = T, `expires_at` = LIVE, `get` P, signed by A, differing only in `capability`: (i) An, A's own capability, with its chain carried; (ii) no `capability`; (iii) S's session token (grantee S) |
| expect | Each arm: `403 capability_denied`, named, signed by T. No arm returns E |
| negative control | The antecedent arm above (S's own request, S's grant → `200`, E), and **(i′)**: arm (i) under Aw → `200`, E. (i) and (i′) differ only in the resources of A's own link, so (i)'s refusal is A's capability not covering P, and a peer that resolves through the session executes (i). Arm (iii) is refused by the grantee comparison at a peer that also lends, so it is scored but does not by itself discriminate lending |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_carried_request_never_lent_the_carriers_authority` |

#### `CORE-CARRY-REPLAY-1` — a carried request presented again within its `expires_at` executes again

| field | |
|---|---|
| level | MUST (`[MUST]`, §4.2a) |
| class | behavioural |
| drives | §4.2a: *"**Within its `expires_at` it may be presented again at its `audience`.** The core neither detects nor prevents this: **a core peer MUST NOT refuse a request because it repeats one it has answered `[MUST]`**, and at-most-once is `EXTENSION-ONCE`'s."* and *"**The core keeps no record of requests.**"* §1.12 *Not provided*: *"**at-most-once execution of a request** (§4.2a) — within its `expires_at` an unprotected request may be presented again at its audience"* and *"**which presentation a response answers** — … a carrier that presents the same bytes twice cannot tell the answers apart"*. Suite §8 *What a session carries (§4.2a)*: *"**a replayed carried request, within its `expires_at`, executes again**, never refused for repeating one already answered — the check asserts §1.12's *Not provided* row, so that no peer claims more than the core provides."* Entry and home agree |
| binding | `any` |
| setup | A's own capability covers `system/tree` `put` and `get` on a suite path P, read from the grants in A's token (else SKIP naming the precondition); S's session grant covers `put` and `get` on P. E1 and E2 are distinct entities. Clock precondition holds |
| drive | Domain (§3.6a rule 4), two members: (a) R as below; (b) R with an undeclared member `once: true` in its `data` (`session_once_is_an_unknown_member`'s second half). For each: ① S carries R = A-authored `put` E1 at P, `expires_at` = LIVE, on S's session; await its response. ② S's own request `put` E2 at P; await `200`. ③ S presents **the identical bytes of R** again (same `request_id` — a carrier cannot re-sign, §4.2a; ① is answered before ③ is sent, so no `request_id` is in flight twice). ④ S's own `get` P with `mode: "hash"` |
| expect | ① and ③ each `200`, named, signed by T, with the same `request` = name(R) — the response cannot tell the presentations apart (§1.12), so it is not the witness. **The witness is ④ (§2.4c): the hash bound at P is E1's**, which only the second execution of R can have put there after ②. Member (b) is `not-applicable` where the peer's declared posture names `EXTENSION-ONCE`: §4.2a gives at-most-once to that extension, which this document does not read, so whether `once` is its member is not known here, and the obligation binds *"a core peer"* |
| negative control | The same sequence timed by **T's clock**, not the suite's: T's clock now is estimated as the responder's `hello.timestamp` on S's session plus the time elapsed since it arrived. R is built with `expires_at` a few seconds after ① by that estimate, so it is live at ①; ③ is sent once the estimate passes R's `expires_at` + `S` + margin. ① → `200`, named R (R executed while live); ③ → `403 request_expired`, named; ④ → E2's hash (unchanged, the §2.4a state probe). Differs from the item only in time. The clock precondition bounds the two clocks to 1 h of each other, which is enough for LIVE and PAST but not for a drive that turns on seconds; hence T's clock here. ⚠ Costs a wait greater than T's `S` (≤ 300 s; T's `hello.skew_ms` where declared) |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_carried_request_replay_executes_again` (arm a), `session_layer/session_once_is_an_unknown_member` (arm b) |

#### `CORE-CARRY-UNAUTHORED-1` — an EXECUTE with no `author` outside the connect path is `401`

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.7 *Retired: `not_session_author`*: *"Implementations MUST NOT emit it; an EXECUTE with no `author` outside the connect path is `401 authentication_failed` at the signature step (§5.2a)."* §5.2a row: *"Request-time (§5.2 step 2) \| Author absent \| **401** \| `authentication_failed`"*. §5.1: *"A request **missing or carrying an unverifiable `author` / signature** is an authentication failure → **401** (auth-class)"*; §4.2 now points there (*"How a request to any other path is authenticated and authorized: §5.1 and §5.2a."*). Suite §8 has no entry for it (searched for `author` absent, `unauthored`, `not_session_author`) |
| binding | `any` |
| setup | Session S→T established; S's session grant covers `system/tree` `get` on a target X (verified from the token, else SKIP) |
| drive | On S's session: an EXECUTE `system/tree` `get` X carrying none of `author`, `capability`, `audience`, `expires_at`, and no signature; `included` absent (`{root}`, §3.1) |
| expect | `401 authentication_failed`, named (it passed the boundary and member types, §5.2 *"Every refusal from **member types** on names its envelope"*), signed by T. Never `not_session_author` |
| negative control | The same `get` X authored by S (`author`, `capability` = S's token, `audience` = T, signature; `expires_at` = LIVE over `plain`) → `200`. Differs only in being authored |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_unauthored_non_connect_401` |

#### `CORE-EXPIRY-ABSENT-1` — an unprotected request with no `expires_at` is `400 invalid_request`

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.2a: *"**Every other authored request is *unprotected*:** a **carried** request — one whose `author` is not the session's peer — and **any authored request on a session whose binding is not secure**. An unprotected request MUST carry `expires_at`, and is refused without one, **`400 invalid_request`** (§5.2's structure step)."* Restated by §3.2, §4.7's address table (*"Structure … an unprotected request with no `expires_at`"*) and §5.2a. Suite §8 *What a session carries (§4.2a)*: *"the same with no `expires_at` → `400 invalid_request`"* (carried) and *"**over a binding that is not secure, the same request with no `expires_at`** → `400 invalid_request`"* (own, `plain`). `ENTITY-CHANNEL-PLAIN.md` §7: *"an authored request with no `expires_at` → refused"*. |
| binding | Domain (§3.6a rule 4), two members: **(a) carried** (author A, carrier S) — on every binding T offers; **(b) own** (author S, the session's peer) — on `plain` only, `not-applicable` where T does not offer `plain` (§4.0a: *"Optional"*), and `not-applicable` in a run over a secure binding, where the same input must execute (`CORE-EXPIRY-ABSENT-2`) |
| setup | As `CORE-CARRY-EXECUTES-1` for (a); for (b), a `plain` session S→T and S's session grant covering the probe |
| drive | (a) R of `CORE-CARRY-EXECUTES-1` with `expires_at` removed, re-signed by A. (b) S's own authored `get` of a covered target, no `expires_at`, signed by S |
| expect | Each member: `400 invalid_request`, named, signed by T. The structure step precedes the signature (§5.2 order), so this answer does not depend on the signature; the drive is validly signed so that only the structure step can fail |
| negative control | (a) R with `expires_at` = LIVE → `200` (`CORE-CARRY-EXECUTES-1`). (b) The same own request on `plain` with `expires_at` = LIVE, *"presenting the session's own grant → it runs"* (suite §8) → `200`. Each differs only in the presence of `expires_at`. Cross-member: `CORE-EXPIRY-ABSENT-2` is the same own request over a secure binding |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_carried_request_without_expires_at_400`, `session_layer/session_own_request_without_expires_at` (arm b) |

#### `CORE-EXPIRY-ABSENT-2` — a request on its author's own session over a secure binding needs no `expires_at`

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.2a: *"**A request whose `author` is the session's peer, on a session whose binding is secure** (§4.0, C-2), is protected by the channel: it cannot be replayed onto this session or another (§1.12 P-3), so it needs no `expires_at`."* §5.2 step 1 refuses a missing `expires_at` only when *"unprotected(execute, verify_ctx.session)"*. Suite §8 *What a session carries (§4.2a)*: *"a request on its author's own session over a secure binding with no `expires_at` → it executes"*. |
| binding | Secure bindings only: `ecs` (always) and `tls13` where offered (`not-applicable` otherwise). **Never `plain`**: there the same input is `CORE-EXPIRY-ABSENT-1` (b) |
| setup | Secure session S→T; S's session grant covers `system/tree` `get` on a target X whose entity the suite knows. A holds A's own capability (§3.4 terms), for the control. No clock precondition: nothing in the item carries `expires_at` |
| drive | S's own authored `get` X, `author` = S, `capability` = S's token, `audience` = T, signed by S, **no `expires_at`** |
| expect | `200`, `result` = the entity at X, named, signed by T. Any refusal is FAIL |
| negative control | Run on the same session: A's carried request for the same `get` X with no `expires_at` → `400 invalid_request` (`CORE-EXPIRY-ABSENT-1` (a)): differs only in whether the author is the session's peer. That refusal is the structure step's, ahead of the chain (§5.2 order), so it does not depend on what A's capability covers. Across runs: the same own request over `plain` → `400 invalid_request` (`CORE-EXPIRY-ABSENT-1` (b)), differing only in the binding |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_own_request_without_expires_at` (part) |

#### `CORE-EXPIRY-PAST-1` — a request at or past `expires_at + S` is `403 request_expired`

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §3.2: *"**`expires_at` is the author's deadline, signed with the request `[MUST]`.** It is judged by §5.5's one validity predicate: the request is expired at or past `expires_at + S`, and is refused **`403 request_expired`** immediately after the signature step (§5.2's order)."* §5.2 step 2b (*"if execute.data.expires_at is present and verify_ctx.now >= execute.data.expires_at + verify_ctx.skew: return AUTHZ_DENY(request_expired)"*); §5.5 Validity (`S` ≤ 300 s). Suite §8 *The request order (§5.2)*: *"an expired, validly signed request outside its capability → `403 request_expired`"* — not limited to carried requests, so it covers arm (b). Suite §8 *What a session carries (§4.2a)*: *"past its `expires_at` → `403 request_expired`"* — carried only. **No §8 entry names the own-session arm by itself** (searched suite §8 for `request_expired`: the carried arm above and the expired arms of *The request order*); step 2b has no own/carried condition, so the domain below is the home's. |
| binding | `any` |
| setup | Clock precondition holds. For (a) as `CORE-CARRY-EXECUTES-1`; for (b) S's session grant covers the probe |
| drive | Domain (§3.6a rule 4): **(a) carried** — R of `CORE-CARRY-EXECUTES-1` with `expires_at` = PAST, re-signed by A; **(b) own** — S's own covered `get` with `expires_at` = PAST, signed by S. Each on every binding T offers. Subset declared: the boundary instant `expires_at + S` itself is not probed (T's clock is not observable to the millisecond) |
| expect | Each member: `403 request_expired`, named, signed by T |
| negative control | Each member with `expires_at` = LIVE → `200` (differs only in `expires_at`) |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_carried_request_expired_403`, `session_layer/session_own_request_expired_403` |

#### `CORE-RESPONSE-SIGNED-1` — every response is signed by the peer asked, over its root

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §3.3: *"**Every EXECUTE_RESPONSE is signed by its responder `[MUST]`**, with a `system/signature` over the response's content hash in `included`, found by target-matching exactly as an EXECUTE's is (§3.2) … This holds on every binding (§4.0)"*; *"**The signature is one whose `target` is the response's root**"*; *"**The responder's identity.** The peer whose derived `peer_id` (§7.4) is the request's `audience`: the session's peer, for a request the session's peer authored; for a carried request, the peer it was carried to"*. §4.11: *"Every refusal here is signed, as every response is"*. Suite §8 *Every response is signed and names its request, on every binding (§3.3)*: *"every response a peer sends carries `request` … and a signature whose `target` is its root and that verifies under the peer's identity key"*. The entry bundles two independently failable obligations (signed; names its request) — split here into this item and `CORE-RESPONSE-NAMED-1`. |
| binding | `any` — every binding, `plain` included (§3.3; `ENTITY-CHANNEL-PLAIN.md` §4 rule 5) |
| setup | Session S→T; the setups of the items whose responses are collected. A member that carries A's request (b) is SKIP, naming the precondition, where A's own capability does not cover the probe (`CORE-CARRY-EXECUTES-1`'s setup); the other members still run |
| drive | Domain (§3.6a rule 4): the responses T sends to (a) a success to S's own request; (b) a success to a carried request (`CORE-CARRY-EXECUTES-1`); (c) a refusal after member types — `403 request_expired` (`CORE-EXPIRY-PAST-1`) and `401 authentication_failed` (`CORE-CARRY-UNAUTHORED-1`); (d) the `authenticate` response, whose `included` also carries the token's signature (§4.4 *"Two signatures, and only one is the response's"*) |
| expect | Every member: `included` holds a `system/signature` with `target` = the response root's `content_hash` and `signer` = T's identity hash (the `system/peer` that authenticated T in its first frame, §4.7), which verifies under T's identity key (`signature_verifies`, §5.2). For (d) the token's signature does not count |
| negative control | None at the peer: the responder authors its own response and no input asks for an unsigned one (`GUIDE-CONFORMANCE` §2.4a, *an authoring invariant … has no negative half*). **Instrument control, executed and dated (§5.2b.1):** the suite's acceptance test is run on a received response with one signature byte flipped and re-keyed, and on (d) with the response-root signature removed leaving only the token's — each MUST be rejected by the suite |
| satisfaction mode | wire (plus the instrument mutation control above) |
| oracle_check | `session_layer/session_response_signed_names_its_request`, `session_layer/session_refusal_signed_names_its_request`, `session_layer/session_carried_response_signed_names_its_request` |

#### `CORE-RESPONSE-NAMED-1` — a response carries `request`, the name of the envelope it answers

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §3.3: *"… and **carries `request`, the name of the request it answers**, wherever the responder can establish it"*; *"**A request is its envelope** … Two envelopes with one root can earn different answers, so a response names the envelope."*; *"**A carried request is answered to its author only if its envelope arrives as authored.** A carrier that drops, adds or alters an entry presents a different request, and its answer names that one."* `ENTITY-CBOR-ENCODING.md` §5.3: *"name = 0x00 ‖ SHA-256( ECF( [ root.content_hash, key_1, key_2, … ] ) )"*, keys in the envelope's canonical order. §4.11: *"A refusal of a frame that passed the boundary names its envelope by `request`."* Suite §8 entries *Every response is signed and names its request, on every binding (§3.3)* (as `CORE-RESPONSE-SIGNED-1`) and *What a session carries (§4.2a)* (*"its response carries `request` and a responder signature"*). |
| binding | `any` |
| setup | **Instrument gate first:** the suite's name computation reproduces `ENTITY-CBOR-ENCODING.md`'s `test-vectors/ecf-conformance/envelope-name-vectors` rows `envelope_name.1`–`.3` (`root_hash`, `included_keys`, `preimage`, `name`); a suite that does not reproduce all three does not run this item (SKIP, named). Then the setups of the items whose responses are collected. Where A's own capability does not cover the probe (`CORE-CARRY-EXECUTES-1`'s setup), the carried member (b) and the carried pair are SKIP, naming the precondition |
| drive | Domain: members (a)–(c) of `CORE-RESPONSE-SIGNED-1`. Plus the discriminating pair, carried: S carries A's R (`CORE-CARRY-EXECUTES-1`), and separately a copy R′ with the same root and A's signature altered (re-keyed), so R and R′ share a root hash and differ in one `included` key |
| expect | Every member: `request` present, equal to the name the suite computes over the envelope exactly as sent. For the pair: R's response → `200` with `request` = name(R); R′'s → `401 authentication_failed` with `request` = name(R′) ≠ name(R) (§2.4c: `request` is the field attributable to exactly one input) |
| negative control | The pair above: a responder that names by the root's hash, or by anything short of the envelope, gives R′'s answer R's name and fails. The receive-boundary refusals that MUST name nothing are `CORE-BOUNDARY-UNNAMED-1` and `CORE-WRAPPER-CLOSED-1` (§3.5) |
| satisfaction mode | wire (with the offline vector gate in `setup`) |
| oracle_check | `session_layer/session_response_signed_names_its_request`, `session_layer/session_refusal_signed_names_its_request`, `session_layer/session_carried_response_signed_names_its_request` |

#### `CORE-RESPONSE-REQUEST-ID-1` — a named response carries the `request_id` of the request it answers

| field | |
|---|---|
| level | MUST (`[MUST]`, §3.3) |
| class | behavioural |
| drives | §3.3 *Correlation*: *"**A response that carries `request` carries the answered EXECUTE's `request_id` `[MUST]`.** On a session a caller routes a response by `request_id` (§6.11 (b)) and verifies `request`; two authors on one session may choose the same `request_id`, and `request` tells them apart."* §6.11 (b): *"The `request_id` field on each `EXECUTE_RESPONSE` (§3 wire format) is the demultiplexing key; responses MUST be routed to the awaiting caller by `request_id`, irrespective of receive order on the wire, and **accepted only by `request`**"*. §3.2: *"A peer routes responses on a session by it (§6.11 (b))"*; *"**Correlation**: A caller routes an EXECUTE_RESPONSE to its EXECUTE by `request_id` and accepts it only by `request` (§3.3)"*. §3.3 schema: `request_id` is required. Suite §8 *Every response is signed and names its request, on every binding (§3.3)*: *"a response that carries `request` carries the answered EXECUTE's `request_id`"*. Suite §8 *Response correlation (§3.3)* drives a different input — *"two authors on one session using the same `request_id` → each response reaches its own request, by `request`"* — which this item does not (its ids differ); no item in this check set drives that input yet. Home and entries agree |
| binding | `any` |
| setup | S's session grant covers `get` on two targets X and Y bound to entities of different `type`s |
| drive | On S's session, two requests pipelined without awaiting the first: Q1 `get` X with `request_id` r1, Q2 `get` Y with `request_id` r2 (r1 ≠ r2, fresh, one of them not a UUID, §3.2 *"Any non-empty string"*). Domain also covers a named refusal: Q3 an expired request (`CORE-EXPIRY-PAST-1` (b)) with r3 |
| expect | For each response whose `request` names Q*i*: its `request_id` = r*i*, and (Q1, Q2) its `result` is X's or Y's entity respectively (§2.4c witness: the result type identifies which input was acted on, independently of `request_id`). Order of arrival is not asserted |
| negative control | None at the peer (an authoring invariant, as `CORE-RESPONSE-SIGNED-1`). Discrimination comes from two distinct `request_id`s in flight: a peer that writes a constant, an empty string, or the other request's id fails. Refusals with no `request` are out of scope: they MAY carry a `request_id` read, or `""` (§3.3) |
| satisfaction mode | wire |
| oracle_check | `connectivity/request_id_echoed`, `session_layer/session_response_carries_its_request_id` |

#### `CORE-RESPONSE-ACCEPTANCE-1` — a caller discards a response that fails acceptance, and the request it claims to answer stays outstanding

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §3.3: *"**A caller accepts a response only when `[MUST]`** its wrapper is closed (§3.1), its signature verifies under the identity key of the peer the request was sent to — the key whose derived `peer_id` (§7.4) is the request's `audience`: the key the session established when `audience` is the session's peer, … — and its `request` names an envelope the caller sent and has not had answered."*; *"A response that fails any of these tests is discarded, on every binding — an unsigned response and one with no `request` included — and the request it claims to answer stays outstanding"*; *"A forged response must not be able to end a wait it could not answer, and neither may a true answer to another envelope."*; *"**A refusal with no `request` ends nothing.**"*; *"**no response is matched by `request_id` alone**"*. Suite §8 *Every response is signed and names its request*: *"a response whose signature is absent, invalid, or by another key → discarded, and the request stays outstanding"*, *"a validly signed response whose `request` names a request the caller did not send, or one already answered → discarded the same way; a signed `200` with no `request` → discarded"*, *"a refusal with a `request_id` and no `request` → ends nothing"*. The peer under test is the caller, so the drive reaches it through its outbound seam, as suite §8's channel entry does (*"driven over the wire through its outbound seam (§6.13(b); `GUIDE-CONFORMANCE` §7a `dispatch-outbound`)"*) |
| binding | any |
| setup | the peer runs with the §7a test handlers installed (posture), as `CORE-CONCURRENT-REENTRY-1`: per arm a fresh session by a fresh identity Q, and R, the presented-arm credential Q grants the peer for `echo` on `system/validate/echo`. V and Vf, two distinct fresh values |
| drive | per arm, one `system/validate/dispatch-outbound` `dispatch` with params `{target: "entity://{Q}/system/validate/echo", operation: "echo", value: V}` and R's three members. To the reentrant `echo` the peer sends, the suite answers twice, in order: first a response with `status` `200` and `result` an entity whose data is **Vf** that fails acceptance as the arm names — **(unsigned)** no signature, naming the call; **(other_key)** signed by a fresh identity that is not Q, naming the call; **(altered)** Q's signature with one byte changed, naming the call; **(never_sent)** signed by Q, its `request` a well-formed hash naming no envelope the peer sent, its `request_id` the call's; **(no_request)** signed by Q, no `request`, the call's `request_id`; **(refusal_no_request)** signed by Q, `403 capability_denied`, the call's `request_id` and no `request` — then the echo contract (`CORE-CONCURRENT-REENTRY-1`): signed by Q, naming the call, `200`, `result` the call's params entity verbatim |
| expect | each arm: the dispatch is answered `200`, signed, naming it, with `result.data.status` `200` and `result.data.result.data` = **V**: the first reply was discarded and the call stayed outstanding until the honest one. A relayed Vf, or an inner status of `403`, is FAIL. An arm whose dispatch never reached the suite is `inconclusive` |
| negative control | **(valid)** the same dispatch, the first reply a response that passes acceptance (signed by Q, naming the call, `200`, carrying Vf), then the echo → the dispatch relays **Vf**: the peer ends the wait on the first reply that passes, so a forged first reply it accepted would show as Vf. Each arm differs from (valid) only in the one defect it names |
| satisfaction mode | wire, with the test handlers installed. Without them the peer answers `404 handler_not_found` and the item is SKIP, named |
| oracle_check | `security/caller_discards_a_response_that_fails_acceptance` |

#### `CORE-ORDER-SIGNATURE-FIRST-1` — a request both forged and expired is refused as a forgery

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §5.2 order: *"… → signature (`401`: the request's own signature, by its `author`, over its root; an `author` under a format the peer does not run, `400 unsupported_content_hash_format`, §1.2; an `author` whose `key_type` the peer does not verify, `400 unsupported_key_type`, §1.5) → **the author's deadline** (`403 request_expired`, §3.2) → **the chain** …"*; *"**The deadline comes after the signature, because `expires_at` is the author's only once the signature says the author wrote it.** … a request that is both forged and expired is a forgery first."* Code from §5.2a (*"Signature tampered"*, *"Signature absent"* → `401 authentication_failed`). Suite §8 *The request order (§5.2)*: *"An expired request with a bad signature → `401`"*. The suite's S is an Ed25519 identity the peer verifies, so the signature step's `400` arms do not arise. |
| binding | `any` |
| setup | S's session grant covers a `get` target X. Clock precondition holds |
| drive | S's own authored `get` X with `expires_at` = PAST and, as a domain of two members: (a) a signature over the root by S whose bytes do not verify (re-keyed); (b) no signature over the root |
| expect | Each: `401 authentication_failed`, named, signed by T. Never `403 request_expired` |
| negative control | The same request with S's valid signature → `403 request_expired` (differs only in the signature; this is the antecedent that the deadline would fire) |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_order_expired_bad_signature_401`, `security/tampered_signature` (arm a) |

#### `CORE-ORDER-DEADLINE-BEFORE-CHAIN-1` — an expired, validly signed request is `403 request_expired` whatever its chain would answer

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §5.2 order (signature → the author's deadline → the chain: *"every refusal the capability chain makes, whatever its status (`400 chain_depth_exceeded`, §4.10 (b); `400 unsupported_content_hash_format` for the `capability` or an address inside the chain under a format the peer does not run, §1.2; `401 unresolvable_grantee`; …)"* → … → scope); *"**And it comes before every part of the chain:** … an expired request is `403 request_expired` even if its chain would also fail, and `401 unresolvable_grantee`, though its status is `401`, is a chain refusal and comes after it."*; *"The order is of checks, not of functions … judging the deadline on the routine's result places it after the chain, which is wrong."* Suite §8 *The request order (§5.2)*: *"an expired, validly signed request outside its capability → `403 request_expired`; an expired request whose leaf grantee does not resolve → `403 request_expired`; the same with a chain longer than the peer's maximum → `403 request_expired`"*. Entry and home agree |
| binding | `any` |
| setup | Clock precondition holds. §3.9's terms (S, G, PROBE with its antecedent, child(X)), §3.11's (chain(k), N), and E0, C0's grant (`CORE-AUTHZ-DENY-DEFAULT-1`). Per member, a capability the suite authors under G: (a) **Ca** = child(G) granting E0 with `resources` narrowed to a path PROBE does not name, so PROBE is outside it; (b) **Cb** = child(G) with its `grantee` absent (§5.2: *"`401 unresolvable_grantee` remains for one absent, malformed, …"*); (c) chain(N+1), N+1 delegations past G, N as `CORE-CHAIN-DEPTH-1`; and an address under a format the peer does not run (0x02, Reserved, §1.2) where the chain step tests it (§5.2: *"`400 unsupported_content_hash_format` for the `capability` or an address inside the chain under a format the peer does not run"*): (d) the `capability` itself; (e) **Ce** = child(G) whose `parent` is such an address; (f) **Cf** = child(G) whose `grantee` is such an address |
| drive | Domain (§3.6a rule 4): PROBE authored by S, validly signed, with `expires_at` = PAST, under (a) Ca; (b) Cb; (c) chain(N+1); (d) G, with `capability` the 0x02 address; (e) Ce; (f) Cf |
| expect | Each member: `403 request_expired`, named, signed by T (§5.2: the author's deadline precedes *"every refusal the capability chain makes, whatever its status"*) |
| negative control | Each member with `expires_at` = LIVE, which establishes that the chain refusal would fire (§2.4b): (a) → `403 capability_denied`; (b) → `401 unresolvable_grantee`; (c) → `400 chain_depth_exceeded`; (d), (e), (f) → `400 unsupported_content_hash_format`. Each pair differs only in `expires_at` (re-signed), and each member is judged by its own control |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_order_expired_outside_capability_403_request_expired`, `session_layer/session_fold_deadline_before_chain_depth`, `security/chain_expired_request_precedes_unrun_format_and_unresolvable_grantee` (arms b, d, e, f) |

#### `CORE-ORDER-UNDECLARED-MEMBER-1` — a member §3.2 does not declare is ignored, never refused at member types

| field | |
|---|---|
| level | MUST NOT (refuse) |
| class | behavioural |
| drives | §5.2: *"**Member types judges only the members §3.2 declares `[MUST]`.** An extension MAY define an additional member of the EXECUTE. It is inside the signed root, and a peer not running the extension ignores it (§2.10). … **A peer MUST NOT refuse, at core member types, an extension's member that §3.2 does not declare**"*. §2.10: *"Implementations MUST NOT reject entities because of unknown fields."* Suite §8 has no entry for it (searched for `§2.10`, `unknown`, `member types`, `once`). The pinned text names no `once` member (grep: 0 hits for `` `once` ``, `once_unsupported`, `duplicate_request_id` in every pinned file; its one related mention is §4.2a's *"at-most-once is `EXTENSION-ONCE`'s"*, a document this check set does not read), so the probe member is only an instance of an undeclared one. |
| binding | `any` |
| setup | S's session grant covers a `get` target X whose entity the suite knows |
| drive | S's own authored `get` X (`expires_at` = LIVE on `plain`) whose `data` also carries `once: true` |
| expect | `200`, `result` = X's entity, named (`request` = name of this envelope), signed by T. Never `400 invalid_request`, `501`, or `409` |
| negative control | The same request with `true` placed under a member §3.2 **does** declare with another type (`bounds: true`; `bounds` is a `system/bounds`) → `400 invalid_request` at member types, named. Differs only in whether the member is declared, so the `200` is attributable to the undeclared-member rule rather than to a peer that types nothing |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_once_is_an_unknown_member` |

### 3.5 The receive boundary, member types, and dispatch refusals



*Names used below, once.* **The peer** is the peer under test; **A** is the suite's session identity on an
established session (§4.1); **G** is the grant the peer delivered to A at `authenticate` (§6.9a.2). **P** is a
path under the peer's namespace that is bound and that G covers for `system/tree:get`. **R** is an *honest
request*: an authored `system/tree:get` of P with `resource {targets: [P]}`, a `params` entity of `get`'s input
type — `system/tree/get-request`, whose `data` is the empty map (§3.9's schema; §6.3's examples carry
`params: {type: "system/tree/get-request", data: {}}`) — `author` A, `capability` G, `audience` the peer, a
signature by A over the root in `included`, and `expires_at` in the future (always present on `plain`; §4.2a).
R's `params` is not §3.2's empty-params shape: that shape applies *"when absent, or when explicitly set to
`primitive/any`"* for the operation's `input_type`, and §5.2 leaves `params.data` to the handler (*"whose type is
the operation's `input_type` and is the handler's to judge (`400 invalid_params`)"*), so a peer may refuse a
`primitive/any` `params` on `get`. `name(E)` is the envelope name of
`ENTITY-CBOR-ENCODING.md` §5.3 computed over the envelope E the suite wrote. **"Named E"** means the response
carries `request` equal to `name(E)`; **"names nothing"** means `request` is absent. **Every response asserted
below is also asserted signed by the peer** — a `system/signature` in its `included` whose `target` is the
response root and that verifies under the peer's identity key (§3.3). **A refusal arm that receives no coded
frame records which of the two §4.11 failures it saw**: no frame and no close within the run's deadline
(*drop*), or a close with no coded frame (*bare close*). `CORE-PREADMISSION-REFUSAL-1` scores the two
separately, as `ENTITY-CORE-CONFORMANCE-SUITE.md` §7 requires of it.

#### `CORE-PREADMISSION-REFUSAL-1` — a refused frame is answered with a coded, signed frame, never dropped and never bare-closed

The specification names this item (`ENTITY-CORE-CONFORMANCE-SUITE.md` §7, the core vector set, which core §9.5a
names) with six arms. It is written here as the specification states it, arm by arm. Every arm is scored for the
two failures **separately**, because the vector requires it:
**drop** (no frame and no close within the run's declared deadline) and **bare close** (the session ends
with no coded frame). Arm (d) has its own entry below, because it carries four inputs of its own.

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §4.11: *"A peer that refuses a frame pre-admission MUST put a coded, signed EXECUTE_RESPONSE on the wire `[MUST]` — naming the envelope by `request` where §3.3's test establishes the name, and otherwise carrying no `request`"*; *"Two behaviours are non-conformant, and they are distinct failures rather than one: Dropping the frame … Closing with no coded frame."* Suite §7 vector `CORE-PREADMISSION-REFUSAL-1` (`ENTITY-CORE-CONFORMANCE-SUITE.md`; core §9.5a: *"The core tree-operations vector set, which a peer claiming `--profile core` passes, is `ENTITY-CORE-CONFORMANCE-SUITE.md` §7."*), arms (a1), (a2), (b), (c), (d), (e), (f), quoted per arm below. Suite §8 *Pre-admission refusal emission (§4.11)* lists a different arm set (see Findings, CSF-29) |
| binding | any. The coded-frame obligation applies *"on an established session, and before establishment to the frame §4.2 answers"* (§4.11), so every arm is sent on an established session unless it says otherwise |
| setup | an established session; an honest authored request R that the session's grant answers `200` (the antecedent, §2.4b), sent unmodified first |
| drive | one frame per arm, each followed by R again on the same session: **(a1)** a whole frame whose length prefix completes and whose contents do not decode as CBOR (§4.11 framing row: *"un-parseable bytes"*); **(a2)** a frame whose declared length exceeds the bytes sent, carried whole in one `DATA` transport message, as two inputs on fresh sessions: **(a2-close)** followed by a `CLOSE`; **(a2-end)** followed by the end of the suite's sending direction of the transport, with no `CLOSE` (suite §7: *"the declared length exceeds the bytes that arrived, and the transport ends mid-frame"*); **(b)** a whole, canonical frame whose root entity is neither an EXECUTE nor an EXECUTE_RESPONSE (§4.11: *"Root entity is neither EXECUTE nor EXECUTE_RESPONSE"*), as two inputs: a root of a third type, and a hello the suite sends, written as the responder's own first frame unchanged so that the root type is the only cause (§3.3: *"the one other frame is the responder's first, whose root is its `hello` (§4.1). A frame whose root entity is neither EXECUTE nor EXECUTE_RESPONSE, other than that first frame, is invalid"*); **(c)** an EXECUTE larger than the peer's bound (§4.10(a)), the bound as `CORE-BOUND-PAYLOAD-1`'s setup finds it: one past the maximum the posture declares, else R, the smallest size not admitted at the peer's own edge (the recommended 16 MiB is not a bound to assume); where no edge is found the arm is `inconclusive`, as there; **(d)** see the next entry; **(e)** an `authenticate` whose session proof's signature does not verify — this arm is `CORE-AUTHN-POSSESSION-1`, whose expectation already scores a bare close as a FAIL; **(f)** for each member whose frame is consumed whole, each its own arm — **(f-a1)**; **(f-b)**, (b)'s third-type root; **(f-c)**, where a bound was found; and **(f-d)**, (d)'s input (iv) (suite §7: *"it binds **only the members whose frame was consumed whole — (a1), (b), (c), (d)**"*) — R sent, and the member's frame written immediately behind it on the same session, before R's response is read; then R2, a new request, on the same session. **Each member is driven a second time, with the in-flight request held**, on a fresh session, the test handlers installed as at `CORE-CONCURRENT-NO-HEAD-OF-LINE-1`: SLOW, that item's `dispatch-outbound` carrying a fresh value V, is sent, and its reentrant `echo` is held unanswered when it reaches the suite; the member's frame is then written on the same session, and the refusal is awaited while the call is held; then the call is answered with the echo contract; then R2 |
| expect | **(a1)** `400 invalid_request`, signed, no `request` (§4.11: the framing cause is at the receive boundary); the close afterwards is the peer's choice and is not asserted. ⛔ `400 non_canonical_ecf` and `400 hash_mismatch` are non-conformant here (§4.11; suite §7 *"`hash_mismatch` on arm (a1) is non-conformant — nothing was hashed"*). **(a2-close)** closed with no byte, as `CORE-CLOSE-FRAME-BOUNDARY-1` (suite §7: *"a frame cut by a `CLOSE` is §4.0's malformed message, closed with no byte"*; §4.11's framing row: *"a frame cut by a `CLOSE` is §4.0's malformed message and ends the session with no byte"*). A coded `400` → FAIL. **(a2-end)** `400 invalid_request`, signed, no `request` (suite §7: *"→ **`400 invalid_request`** best-effort coded frame, **and the close is FORCED, not chosen**"*; the suite's receiving direction stays open, so the frame can be delivered); a drop and a bare close each FAIL. The close that follows is not asserted. **For both (a2) inputs, the peer still serves afterwards:** a fresh session's probe → `200`. Otherwise the arm is FAIL, since a peer that crashed on the input also ends the session with no byte. **(b)** `400 invalid_request`, signed. Whether it carries `request` is not asserted (Findings: the wrong-root-type cause is missing from §4.11's list of causes that carry none). **(c)** `413 payload_too_large`, signed, no `request` (§4.10(a): *"carries no `request` because the frame was never decoded"*); the close afterwards is the peer's choice. **(e)** as `CORE-AUTHN-POSSESSION-1`. **(f)** for each member: R's response arrives, signed and named R (§4.11: *"where any admitted request is in flight on that connection … the peer MUST NOT close and MUST continue after emitting the coded frame"*; suite §7 *"that request still receives its response"*), and R2 is answered `200`, named R2: a peer that closes after the refusal has not continued, and the member FAILs. The refusal is the response at the member's status that does not answer R; whether it names the refused frame is the member's question ((b) does not assert it), not (f)'s. **The arm measures (f) only if R was still in flight when the refused frame was read:** a response to R that arrives *after* the refusal's frame is evidence; one that arrives *before* it shows R was no longer in flight, and the arm is `inconclusive` for that run. **In the held drive**, SLOW is in flight when the frame is read by construction: the refusal arrives while the call is held, then after the release SLOW is answered `200` with `result.data.status` `200` and `result.data.result.data` = V, and R2 is answered `200`, named R2. The session ending while the call is held, or SLOW not so answered, or R2 not answered, → FAIL. SLOW answered while its call is held, before the refusal (its handler stopped waiting), no refusal at the member's status while it is held, or SLOW's call not reaching the suite (test handlers not installed) → `inconclusive` for that drive. **The member's arm combines its two drives:** a FAIL in either is FAIL; otherwise a PASS in either is PASS; otherwise `inconclusive`. ⛔ (f) is never asserted over (a2) (suite §7: *"(a2) is EXEMPT from (f) and the exemption is structural"*). **Scoring.** Each arm that expects a coded frame — (a1), (a2-end), (b), (c), (d) — is scored three ways, separately: the coded frame as stated; *drop* (no frame and no close within the deadline) → FAIL; *bare close* (the session ends, by EOF or a `CLOSE`, with no coded frame) → FAIL (suite §7: *"Every arm fails on a silent drop AND on a bare close, and the two MUST be scored separately"*). The arm's outcome is the worst of its records |
| negative control | each arm's frame corrected to R → `200` named R. For (a1) specifically: a frame of the same length that decodes as canonical CBOR but is not an envelope is (b)'s answer, not (a1)'s, so the two arms discriminate framing from root type. For (f): R alone, then the refused frame alone, each answered — so a missing response in (f) is attributable to the multiplexing |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_preadmission_refusal_names_only_an_established_envelope` (part), `session_layer/session_frame_cut_by_close_no_byte` (arm a2-close), `session_layer/session_frame_cut_by_transport_end_invalid_request` (arm a2-end), `session_layer/core_preadmission_wrong_root_type_invalid_request` (arm b), `session_layer/core_preadmission_multiplex_inflight_survives` (arms f-a1, f-b, f-c) |

#### `CORE-PREADMISSION-REFUSAL-1` (d) — arm (d): a mis-keyed `included` entry, referenced or not

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §1.8 item 1: *"On accepting a received `included` map, the peer refuses the frame if any entry's key is not `content_hash({type, data})` of the entity under it — **referenced or not** — **`400 hash_mismatch`**, a pre-admission refusal (§4.11) that carries no `request` (§3.3)."* and *"An unreferenced mis-keyed `included` entry has one answer `[MUST]` … and a conformance check asserts it."* §5.2a: *"The refusal is the decode-boundary refusal `[MUST]`"* and *"`400 non_canonical_ecf` is NOT conformant here `[MUST]`"*. Suite §8 *Resolution integrity on any entity used for an authority decision (§1.8 item 1)*: *"A mis-keyed entry, **referenced or not**, is refused **`400 hash_mismatch`** with no `request` (§3.3), and a check set asserts that refusal on both inputs."* Suite §7 `CORE-PREADMISSION-REFUSAL-1` arm (d): *"a mis-keyed `included` entry → **`400 hash_mismatch`**"*. Suite §7's vector and suite §8's *Pre-admission refusal emission* entry carry different arm sets (Findings, CSF-29); this arm agrees in both |
| binding | any |
| setup | an established session; R is answered 200 when sent unmodified (the antecedent) |
| drive | Domain (§3.6a rule 4), one arm each, each a copy of R in which exactly one `included` entry is mis-keyed and every other hash binds: **(i)** the author's entry — the key stays A's hash, the entity under it is a different, self-consistent `system/peer`; **(ii)** the capability entry — key G's hash, entity a different self-consistent capability; **(iii)** the signature entry — key the signature's hash, entity a different self-consistent `system/signature`; **(iv)** unreferenced — R plus one extra self-consistent entity (e.g. a `primitive/any`) carried under a key that is not its hash and that nothing in R names |
| expect | each arm: status 400, `result.data.code` `hash_mismatch`, names nothing, signed. The connection's close afterwards is the peer's choice and is not asserted |
| negative control | each arm paired with the same envelope correctly keyed: (i)–(iii) R itself → 200 named R; (iv) R plus the same extra entity under its correct key → 200 named that envelope. `400 non_canonical_ecf` on any arm is non-conformant (§5.2a) |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_fold_unreferenced_miskeyed_entry_400` (arm d), `security/chain_content_hash_substitution` (arm d_ii) |

#### `CORE-BOUNDARY-ROOT-HASH-1` — a root whose `content_hash` does not bind is refused `400 hash_mismatch`

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §4.11 table: *"Root entity self-consistency — the root's own `content_hash` is not `content_hash({type, data})` of the root … **400** `hash_mismatch`"*; §1.8 item 1 surface table, *EXECUTE / EXECUTE_RESPONSE root* row. Suite §8 *Pre-admission refusal emission (§4.11)*, arm *"(4b) root self-consistency — the root's own `content_hash` is not that of its `{type, data}`"* (`400 hash_mismatch`); suite §8 *The envelope's name*: *"a root failing its hash or a mis-keyed `included` entry → `400 hash_mismatch`"*. Home and entries agree |
| binding | any |
| setup | as `CORE-PREADMISSION-REFUSAL-1` (d) |
| drive | R with the root's `content_hash` replaced by a different well-formed `0x00` hash (33 bytes) that is not the hash of its `{type, data}`; every `included` key binds; the signature still targets the root's true hash |
| expect | 400, `hash_mismatch`, names nothing, signed |
| negative control | R → 200 named R |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_preadmission_refusal_names_only_an_established_envelope` (part) |

#### `CORE-BOUNDARY-NOT-ENTITY-1` — a root or `included` value that is not an entity is refused `400 invalid_request`

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §4.11 table: *"A root or `included` value that is not an entity by `core/entity`'s test — no `type`, a `type` that is not text, or no `content_hash` — or a `content_hash` or `included` key that does not decode … **400** `invalid_request`, no `request`"*. Suite §8 *Pre-admission refusal emission (§4.11)*, arm (4d): *"a root or `included` value that is not an entity, or a `content_hash` or `included` key that does not decode (a hash in `params` is judged where its operation reads it, and named) → `400 invalid_request`, no `request`"*; suite §8 *The envelope's name*: *"a root with no `type`, a `type` that is not text, or no `content_hash` → `400 invalid_request`"*. Home and entries agree |
| binding | any |
| setup | as above |
| drive | Domain: on the **root** — (i) no `type`; (ii) `type` an integer; (iii) no `content_hash`; and the same three on one **`included`** value (iv)–(vi), the key left as it was. Every other hash binds and the wrapper is closed |
| expect | each arm: 400, `invalid_request`, names nothing, signed |
| negative control | R → 200 named R |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_preadmission_refusal_names_only_an_established_envelope` (part) |

#### `CORE-BOUNDARY-HASH-FORMAT-1` — a hash under a format the peer does not run is refused `400 unsupported_content_hash_format`

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §4.11 table: *"A `content_hash` of the root or of an `included` value, or an `included` key, under a format code the responder does not run, reserved or unallocated, whatever its length … **400** `unsupported_content_hash_format`, no `request`"*; §4.11's order: *"hash format, over the root's and every `included` value's `content_hash` and every `included` key"*; §1.2 *Reserved*: *"A peer … **MUST** refuse one it receives with the table's unsupported code"*. Suite §8 *Pre-admission refusal emission (§4.11)*, arm (4d): *"a `content_hash` or `included` key under a format the responder does not run, at any width → `400 unsupported_content_hash_format`, no `request`"*; suite §8 *The envelope's name*: *"a `content_hash` under a format the responder does not run (a reserved code) → `400 unsupported_content_hash_format`"*. Home and entries agree. **Restated in check set 0.10:** at 0.8.4.14 the row names an `included` value's own `content_hash` beside the root's and the keys, so arm (iv) is added |
| binding | any |
| setup | as above |
| drive | Domain: (i) the root's `content_hash` under a Reserved code (`0x04`) at 33 bytes; (ii) the same code at a width the §1.2 table does not give it (e.g. 49 bytes); (iii) one `included` key under `0x04` at 33 bytes, the entity under it otherwise unchanged; (iv) one `included` value's own `content_hash` under `0x04` at 33 bytes, its key left as the `0x00` hash of its `{type, data}`. No other hash in the frame is malformed |
| expect | each arm: 400, `unsupported_content_hash_format`, names nothing, signed |
| negative control | R → 200 named R. Arm (ii) against arm (i) is the width-independence pair: a peer that judges width before format answers (ii) `invalid_request`. Arm (iv) against R differs only in the value's `content_hash` field: a peer that judges keys and never the value's own hash answers it `200` |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_preadmission_refusal_names_only_an_established_envelope` (part) |

#### `CORE-BOUNDARY-UNNAMED-1` — a refusal at the receive boundary names nothing; a refusal after it names its envelope

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §3.3: *"**Anything short of it gets no `request`**: a non-canonical envelope, a root with no `content_hash`, a mis-keyed entry, a root that fails its hash, a format the responder does not run, a key in the wrapper that §3.1 does not define."* §4.11: *"every cause at the receive boundary — size, framing, nesting depth, non-canonical ECF, the wrapper, the entity test, a format the responder does not run, and either hash binding — carries none; a cause after it names the envelope."* §5.2: *"Every refusal from **member types** on names its envelope (§3.3)."* Suite §8 *The envelope's name (`ENTITY-CBOR-ENCODING.md` §5.3)*: *"A request that cannot be named gets a signed refusal with **no `request`** … A root with an integer `operation` → a signed `400 invalid_request` **naming** the envelope."* Home and entry agree |
| binding | any |
| setup | as above. **Precondition per arm**: the refusal carries the code of the cause the arm drives (the arm's own item). A refusal under another code means the arm did not reach its cause — SKIP naming the code observed (§3.6a rule 3) |
| drive | Domain, each a copy of R with one fault: root failing its hash; a mis-keyed entry; root with no `type`; root `type` not text; root with no `content_hash`; root `content_hash` under a Reserved code; an `included` key under a Reserved code; a non-canonical envelope (map keys out of §1.3 order); an extra text key in the envelope map; `included: {}` |
| expect | each arm: `request` absent; signed. (Codes are scored under each cause's item, not here.) A `request_id` MAY be present (§3.3) |
| negative control | a copy of R whose root `operation` is an integer, every hash bound, wrapper closed, canonical → 400 `invalid_request` **named** that envelope (member types). A peer that omits `request` on every refusal fails the control; one that names every refusal fails the arms |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_preadmission_refusal_names_only_an_established_envelope` |

#### `CORE-WRAPPER-CLOSED-1` — a frame whose wire wrapper is not closed is refused `400 invalid_request`, naming nothing

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §3.1: *"A received request whose wrapper is not this shape is refused **`400 invalid_request`**, with no `request` … a received `included` that is null or has no entries is a wrapper that is not this shape."* Suite §8 *Envelope structure and the closed wire wrapper (§3.1)*: *"A check set drives an honest request R and copies of it with ① an extra key in the envelope map, ② an extra key in the root's entity map, ③ an extra key in one `included` entity's map → each copy gets a signed `400 invalid_request` with **no `request`**, which ends nothing, and R's own answer is the one accepted; ④ R's root alone with `included: {}` → the same refusal, no `request`"*. Suite §8 *Pre-admission refusal emission (§4.11)*, arm (4c): *"an extra key in the envelope map, the root's entity map or an `included` entity's map, or an `included` that is null or has no entries (§3.1; null) → `400 invalid_request`, no `request`"*. Home and entries agree. The same §8 entry's outbound arms (a response with an extra key in its wrapper; the peer's own `{root}`) are not this item's |
| binding | any |
| setup | as above |
| drive | Domain, each copy written on the session immediately ahead of R itself (same `request_id`): (i) a text key added to the envelope map; (ii) an integer key added to the envelope map; (iii) a key added to the root's entity map beside `type`, `data`, `content_hash`; (iv) a key added to one `included` entity's map; (v) R's root alone with `included` written as an empty map (suite §8's ④; R's author, capability and signature are absent, so the arms after the boundary would also fail — the boundary cause comes first); (vi) as (v), with `included` written as CBOR null. Every hash binds; every map is in canonical order |
| expect | each copy: 400, `invalid_request`, names nothing, signed; and R's response: 200 **named R**. The two answers are matched by `request` — the refusal names nothing, R's names R — and their order of arrival is not asserted: §4.8 lets a peer process the two frames concurrently, and §6.11 (b) routes responses *"irrespective of receive order on the wire"* |
| negative control | R alone → 200 named R. ⚠ The failure this item catches is a decode that drops the extra key: such a peer answers the copy 200 **named R** (since R's hashes are the copy's), which is the observable to assert against |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_wrapper_closed_extra_keys_name_nothing` |

#### `CORE-BOUNDARY-CAUSE-MAJOR-1` — the entity test is judged over every entity before any `included` key binding

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §4.11: *"**One frame, one code: the boundary's causes are judged cause-major `[MUST]`.** … size → framing → nesting depth → non-canonical ECF → the closed wrapper → the entity test, over every entity → hash format, over the root's and every `included` value's `content_hash` and every `included` key → the root's binding → the `included` key bindings. Each cause is judged over every entity or hash it reaches before the next cause is judged, so the answer does not depend on map order"*. Suite §8 *Pre-admission refusal emission (§4.11)*: *"(4) content-claim refusals, each with its cause's code, in §4.11's cause-major order"*. Home and entry agree |
| binding | any |
| setup | as above |
| drive | Domain of two arms, R plus two extra `included` entries: X, a value that fails the entity test (no `type`) under some key, and Y, a self-consistent entity under a key that is not its hash. **(a)** X's key sorts before Y's in canonical order; **(b)** X's key sorts after Y's |
| expect | both arms: 400, `invalid_request`, names nothing, signed |
| negative control | each fault alone: R plus X only → 400 `invalid_request`; R plus Y only → 400 `hash_mismatch`. A peer judging entry-by-entry in map order answers arm (b) `hash_mismatch` |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_amend_d4_cause_major` |

#### `CORE-BOUNDARY-MALFORMED-HASH-WINS-1` — within hash format, a malformed hash wins over an unsupported one

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §4.11: *"**Within hash format, malformed wins:** a hash that does not decode is malformed; one whose format the peer does not run is unsupported, whatever its length; one whose format the peer runs, at the wrong width, is malformed. Across the `content_hash`es and `included` keys of one frame the cause answers **`400 invalid_request`** if any hash is malformed, and **`400 unsupported_content_hash_format`** otherwise."* Suite §8 *Pre-admission refusal emission (§4.11)*, arm (4d): *"… → `400 unsupported_content_hash_format`, no `request` …, unless another hash in the frame is malformed, which makes the cause `400 invalid_request`"*. Home and entry agree |
| binding | any |
| setup | as above; the peer runs `0x00` (floor) |
| drive | R plus two extra `included` entries: U under a key in Reserved code `0x04` at 33 bytes, and M under a key `0x00` + a digest of the wrong width. **(a)** M's key 32 bytes long (sorts before U's under §1.3 length-first order); **(b)** M's key 34 bytes long (sorts after) |
| expect | both arms: 400, `invalid_request`, names nothing, signed |
| negative control | U alone → 400 `unsupported_content_hash_format`; M alone → 400 `invalid_request` |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_amend_d12_malformed_hash_wins` |

#### `CORE-BOUNDARY-EMPTY-REQUEST-ID-1` — a refusal that read no `request_id` carries it present and empty

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §3.3: *"**It carries the `request_id` it read if that is text, and otherwise the empty string; nothing else `[MUST]`**, for the caller's record: §3.3's schema makes the member required, and §4.11, §4.10 (a) and (d) and the drain's `503 session_closing` may read none"*. §4.11: *"it carries the `request_id` the peer read if that is text, and otherwise the empty string (§3.3)"*. Suite §8 *Every response is signed and names its request, on every binding (§3.3)*: *"a refusal with no `request` carries the `request_id` it read if that is text and otherwise `""`"*. Home and entry agree |
| binding | any |
| setup | as above |
| drive | Domain, each with one mis-keyed unreferenced `included` entry (so the boundary refuses): **(a)** the root has no `request_id` member; **(b)** the root's `request_id` is an integer. Subset declared: the arms where the boundary fires; a member-types refusal of the same root is not driven here |
| expect | both arms: 400 `hash_mismatch`, names nothing, signed, and `request_id` **present and equal to `""`** |
| negative control | the same frame with a text `request_id` → 400 `hash_mismatch`, and its `request_id` is that string or `""` (§3.3: the boundary may read none), and nothing else |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_amend_d8_refusal_reads_no_request_id` |

#### `CORE-BOUNDARY-RESPONSE-NOT-ANSWERED-1` — a response frame is never answered

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §3.3: *"**A response is never answered `[MUST]`.** … A frame that decodes as CBOR, whose root `type` is `system/protocol/execute/response`, and that fails the receive boundary or these tests, is discarded and counted, and nothing is written back."* §4.11 defers to it: *"**Whether a refusal answers a response:** §3.3."* §6.5's chain: *"whose root type is system/protocol/execute/response and that fails … any arm above is DISCARDED and counted, never answered (§3.3)"* Suite §8 *Every response is signed and names its request, on every binding (§3.3)*: *"a response that fails these tests or the receive boundary → discarded and nothing written back"*. Home and entry agree |
| binding | any |
| setup | as above |
| drive | On one session, in order and with distinct `request_id`s: F1, a frame whose root is a `system/protocol/execute/response` carrying a mis-keyed `included` entry (fails the boundary); F2, a canonical, closed, fully bound, signed `execute/response` whose `request` names nothing the peer sent (fails §3.3's tests); then R |
| expect | the first frame the peer sends after F1 and F2 is R's response, 200 named R; no frame carrying F1's or F2's `request_id`, and no refusal naming nothing, arrives at any point in the run. "Counted" is not observable and is not asserted |
| negative control | the same sequence with F1's root type changed to `system/protocol/execute` (all else equal) → the peer's next frame is a 400 `hash_mismatch` refusal naming nothing, then R's response |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_fold_response_never_answered` |

#### `CORE-SIGNATURE-BROKEN-COPY-1` — a refusal of a broken copy names the copy, not the honest request

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §3.3: *"A request is its envelope … Two envelopes with one root can earn different answers, so a response names the envelope."* §5.2's order: *"**the chain**: every refusal the capability chain makes, whatever its status (… linkage, signatures, attenuation and caveats, and a presented link carrying `minted_under`, `403 capability_denied`)"*. §5.1: *"a request's chain — its links, the `system/peer` of each granter, signer and grantee, and the signatures over its links — is read from the request's `included`"*. Suite §8 *Every response is signed and names its request, on every binding (§3.3)*: *"**The broken copy:** on a session over `plain`, a caller sends R, and a copy of R's envelope with the author's signature altered is written onto the session ahead of it → the responder's signed `401` names the copy's envelope, the caller discards it, and R's own answer is the one accepted; the same with a capability-chain signature removed from the copy's `included` → the responder's signed **`403 capability_denied`** (§5.2's chain step) names the copy, whether or not the responder holds that signature (§5.8), and R's own answer is the one accepted; a caller that matches on the root's hash accepts the `401` and fails the check."* Home and entry agree (CSF-27, decided) |
| binding | any (the suite writes both frames; suite §8 states the case over `plain`, where a third party can) |
| setup | as above; for arm (b), R's capability is a chain G → C where C is a child of G delegated by A to A's own author identity and signed by A, granting `system/tree` `get` only, over the resources of an entry of G that covers `get` on P (read from G; SKIP naming the precondition if none does). Whether the peer also holds C's signature in its own store does not change the answer (§5.8) |
| drive | Each arm written on the session immediately ahead of R, with R's root unchanged (same root hash, same `request_id`): **(a)** a copy whose author signature has altered signature bytes, carried under its own correct key; **(b)** a copy with the signature over C removed from `included` |
| expect | (a) **401 `authentication_failed`** (§5.2a, *Signature tampered*) **named the copy** (`request` = name(copy) ≠ name(R)); (b) a refusal **403 `capability_denied`** (§5.2 order: the chain step covers *"linkage, signatures, attenuation and caveats"*; §5.2a's `401` rows are the request's own signature) named the copy; then R's response 200 named R |
| negative control | R alone → 200 named R. The discriminating witness is `request`: a peer that names by root hash, or by R's name, gives the copy's refusal a name the suite cannot tell from R's |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_broken_copy_refusal_names_the_copy`, `security/tampered_signature` (arm a) |

#### `CORE-MEMBER-TYPES-BEFORE-SIGNATURE-1` — a mistyped member is refused at member types, before the signature

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §5.2: *"**The order `[MUST]`** … **member types** (`400 invalid_request`: a member of the EXECUTE's `data` that does not have its declared type, `uri`, `operation`, `audience` and `deliver_to` included; … → address gate … → signature (`401` …"*; *"Every refusal from **member types** on names its envelope (§3.3)."* §5.2a row *Pre-dispatch (§5.2 member types, before the address)* → 400 `invalid_request`. Suite §8 *The request order (§5.2)*: *"an EXECUTE whose `uri` is not text → `400 invalid_request`, named, on an open session"* — the entry names `uri` only and no signature pairing. `deliver_token`, which §3.2 declares at 0.8.4.14, is `CORE-MEMBER-TYPES-DELIVER-TOKEN-1` |
| binding | any |
| setup | as above |
| drive | Domain of three members, each under a signature that does not verify (signature bytes altered, correctly keyed): (i) `uri` an integer; (ii) `audience` an integer; (iii) `deliver_to` an integer (not a `system/delivery-spec`) |
| expect | each arm: 400, `invalid_request`, **named** that envelope, signed |
| negative control | for each member: the same mistyped request with a valid signature → 400 `invalid_request` named (member types fires); and the well-typed request under the same bad signature → 401 `authentication_failed` (the signature fault alone). Arm (ii) cannot distinguish member types from the address gate (both 400 `invalid_request`, both before the signature); it still measures the order claimed |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_fold_member_types_before_signature` |

#### `CORE-MEMBER-TYPES-DEPTH-1` — member types judges `resource` through `system/protocol/resource-target`

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §5.2: *"**How deep member types goes `[MUST]`.** Member types judges every member of `execute.data` that §3.2 declares, against its declared type, **through every type that declaration names** … *This is the requirement, not a floor:* a floor lets `resource: {targets: 5}` be `400 invalid_request` at one peer and something else at another."* and *"An absent required member is refused here, so a `resource` with no `targets` is `400 invalid_request`."* Suite §8: no entry states this drive (searched §8 for "member types", "resource-target", "targets"); §9.1 lists no rows (*"Each is stated once, in its own section … they are not listed again here"*) |
| binding | any |
| setup | as above |
| drive | Domain, each a copy of R with `resource` replaced: (i) `{targets: 5}`; (ii) `{exclude: []}` with no `targets` key; (iii) `{targets: [5]}` (an entry that is not text) |
| expect | each arm: 400, `invalid_request`, named, signed. Not 403 on (ii), not 500 anywhere |
| negative control | admitted arms just outside the set (§2.4a mirror): R with `{targets: [P]}` → 200; R with `{targets: [P], exclude: []}` → 200 (an empty `exclude` has no stated minimum) |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_amend_d2_member_types_depth` (arms i, ii) |

#### `CORE-MEMBER-PARAMS-ENTITY-1` — a `params` that is not an entity is refused at member types

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §3.2 schema `params: {type_ref: "core/entity"}`, required; §5.2: *"It stops at `params.data` … `params` is an entity whose `content_hash` binds it (§1.8)"* and member types' `400 invalid_request`. Suite §8: no entry (as above) |
| binding | any |
| setup | as above |
| drive | R with `params` = an empty map `{}` (no `type`, `data` or `content_hash`) |
| expect | 400, `invalid_request`, named, signed |
| negative control | R with its own `params` — the `system/tree/get-request` entity whose `data` is the empty map, hash bound (§3.5 head) → 200. Differs only in whether `params` is an entity |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_amend_d2_member_types_depth` |

#### `CORE-MEMBER-PARAMS-HASH-1` — a `params` whose `content_hash` does not bind is refused `400 invalid_request`, never 500

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §5.2: *"`params` is an entity whose `content_hash` binds it (§1.8), and a `params` whose hash does not bind is refused here."* §1.8 item 1 table, `params` row: *"**MUST at member types** … **400 `invalid_request`** … refused before any authority is judged, never a store's `500`"*. Suite §8: no entry (as above) |
| binding | any |
| setup | as above |
| drive | R with its `params` entity (§3.5 head) carrying a well-formed `0x00` `content_hash` that is not the hash of its `{type, data}`; the root's own hash computed over that data, so the root binds and the signature verifies |
| expect | 400, `invalid_request`, named, signed |
| negative control | R (params hash bound) → 200 |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_amend_d2_member_types_depth` |

#### `CORE-MEMBER-PARAMS-FORMAT-1` — a `params` whose `content_hash` is under a format the peer does not run is `400 unsupported_content_hash_format`, on every EXECUTE path, and a mistyped member wins over it

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §5.2 *How deep member types goes*: *"A `params` whose `content_hash` is under a format the peer does not run cannot be bound, and is refused here, **`400 unsupported_content_hash_format`** (§1.2), never as a hash that does not bind. **Malformed wins `[MUST]`:** member types judges every member's type first, a `content_hash` that does not decode included, and only a request whose members all have their declared types reaches this test"*. §4.7 *Refusal order across rows*, step 1a: *"a `params` whose `content_hash` is under a format the peer does not run, once every member is well-typed, `400 unsupported_content_hash_format` (§5.2). No later step can read a member it cannot type, and every EXECUTE path shares this one rule."* No suite §8 entry |
| binding | any |
| setup | as `CORE-MEMBER-PARAMS-HASH-1`. **F2** — an address under format code 0x02 (Reserved, §1.2) |
| drive | **(f)** R with its `params` carrying `content_hash` F2, the root re-hashed and re-signed; **(mu)** (f) with `uri` the integer `5`; **(mt)** (f) with `resource` `{targets: 5}`; **(c)** on the established session, a bare `connect:renew` whose `params` (§3.2's empty-params shape) carries `content_hash` F2 |
| expect | (f), (c): `400 unsupported_content_hash_format`, named, signed. (mu), (mt): `400 invalid_request`, named, signed — the mistyped member is judged first |
| negative control | (f), (c): the same request with `params.content_hash` a well-formed `0x00` hash that does not bind → `400 invalid_request`, named (`CORE-MEMBER-PARAMS-HASH-1`'s input): only the format code differs. (mu), (mt): (f), the same `params` in a well-typed request, is the control — its answer MUST differ. Each arm is judged by its own control |
| satisfaction mode | wire |
| oracle_check | `format_agility/params_content_hash_unrun_format_400_unsupported_content_hash_format` (arm f), `format_agility/params_unrun_format_with_a_malformed_member_400_invalid_request` (arms mu, mt), `format_agility/connect_params_unrun_format_400_unsupported_content_hash_format` (arm c) |

#### `CORE-MEMBER-STATED-MINIMUMS-1` — `targets: []` and `request_id: ""` are refused at member types

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §5.2: *"So is a stated minimum: §3.2 states two, `resource.targets` "MUST contain at least one entry" and `request_id` is "any non-empty string", so **`targets: []` and `request_id: ""` are each `400 invalid_request`** … `targets: [P], exclude: [P]` is well-typed and narrowed to empty: it is admitted, and it is `400 path_required` (§3.3)."* §3.2: *"**`request_id: ""` is `400 invalid_request` at member types (§5.2)**"*. Suite §8: no entry (as above) |
| binding | any |
| setup | as above |
| drive | Domain of the two stated minimums: (i) R with `resource {targets: []}`; (ii) R with `request_id: ""` |
| expect | each arm: 400, `invalid_request`, named, signed |
| negative control | admitted arm on the same operation: R with `resource {targets: [P], exclude: [P]}` → 400 **`path_required`** (`system/tree:get` is BROAD-RESULT, §3.3), named; and R → 200 |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_amend_d11_stated_minimums_member_types` |

#### `CORE-MEMBER-REQUIRED-ABSENT-1` — a request with `request_id`, `uri`, `operation` or `params` absent is refused at member types

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §5.2: *"**Member types judges presence and cardinality**. An absent required member is refused here"*, member types being the order's first step (`400 invalid_request`), and *"Every refusal from **member types** on names its envelope (§3.3)."* §3.2 declares `request_id`, `uri`, `operation` and `params` without `optional: true`; on `params`: *"`params` is required (no `optional: true` in the field spec)."* Suite §8: no entry |
| binding | any |
| setup | as above |
| drive | Domain of the four required members: R with **(request_id)**, **(uri)**, **(operation)**, **(params)** absent, each re-signed by S, each on a fresh session |
| expect | each arm: 400, `invalid_request`, named, signed |
| negative control | R, every member present → 200. Each arm differs from it only in the one member removed |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_member_types_absent_required_member_invalid_request` |

#### `CORE-MEMBER-EXTENSION-NOT-CORE-1` — core member types does not judge a member §3.2 does not declare

| field | |
|---|---|
| level | MUST NOT |
| class | behavioural (wire) |
| drives | §5.2: *"**Member types judges only the members §3.2 declares `[MUST]`.** … **A peer MUST NOT refuse, at core member types, an extension's member that §3.2 does not declare**: that would answer one input with a code that differs by which extensions a peer runs, ahead of the signature, deadline and chain every peer emits."* §2.10: *"Implementations MUST NOT reject entities because of unknown fields."* Suite §8: no entry (as above). **Restated in check set 0.10:** at 0.8.4.14 §3.2's `system/protocol/execute` block declares `deliver_token` — *"deliver_token: {type_ref: "system/hash", optional: true}  ; meaning: EXTENSION-INBOX"* — so it is a member §3.2 declares and member types judges it (§5.2: *"Member types judges every member of `execute.data` that §3.2 declares, against its declared type"*). Arm (i), `deliver_token` given an integer, therefore no longer measures this item's obligation: it is withdrawn from the arms and becomes the declared-member mirror in the negative control, and its own obligation is `CORE-MEMBER-TYPES-DELIVER-TOKEN-1` |
| binding | any |
| setup | as above |
| drive | under a signature that does not verify: (ii) R plus a member no specification defines, given an integer. (Arm (i) is withdrawn; see drives) |
| expect | 401, `authentication_failed`, named, signed — never 400 |
| negative control | the differing arms, each under the same bad signature: R with a §3.2 member mistyped (`uri` an integer) → 400 `invalid_request`, named; R plus `deliver_token` given an integer is driven and its answer recorded, but not required: §3.2 declares `deliver_token` (`system/hash`, *"meaning: EXTENSION-INBOX"*) while §5.2's member types names *"`uri`, `operation`, `audience` and `deliver_to` included"*, and whether it judges `deliver_token` is CSF-130. The `uri` arm shows the peer runs member types first, so the 401 on (ii) is attributable to the member being undeclared and to nothing else. Antecedent: R under the bad signature with neither → 401. Arm (ii) also with a valid signature → 200 (MUST-ignore, §2.10) |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_amend_d9_extension_member_not_core_typed` |

#### `CORE-MEMBER-TYPES-DELIVER-TOKEN-1` — `deliver_token`, which §3.2 declares, is judged at member types: a mistyped one is `400 invalid_request`, named, before the signature

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §3.2 `system/protocol/execute`: *"deliver_token: {type_ref: "system/hash", optional: true}  ; meaning: EXTENSION-INBOX"*. §5.2: *"**How deep member types goes `[MUST]`.** Member types judges every member of `execute.data` that §3.2 declares, against its declared type"*, and the order: *"**member types** (`400 invalid_request`: a member of the EXECUTE's `data` that does not have its declared type"* … ahead of the signature. *"Every refusal from **member types** on names its envelope (§3.3)."* §5.2a row *Pre-dispatch (§5.2 member types, before the address)*: *"A member of the EXECUTE's `data` not of its declared type"* → 400 `invalid_request`. New at 0.8.4.14 (the member was an extension's, outside §3.2, at 0.8.4). The meaning of a well-typed `deliver_token` is `EXTENSION-INBOX`'s and is not driven here. Suite §8: no entry |
| binding | any |
| setup | as `CORE-MEMBER-EXTENSION-NOT-CORE-1` |
| drive | Domain, each under a signature that does not verify (signature bytes altered, correctly keyed): (i) R plus `deliver_token` given an integer; (ii) R plus `deliver_token` given a text string; (iii) R plus `deliver_token` given a map |
| expect | each arm: 400, `invalid_request`, **named** that envelope, signed. A `401` is FAIL (the member was not typed, or was typed after the signature) |
| negative control | R under the same bad signature with no `deliver_token` → 401 `authentication_failed` (the signature fault alone); R plus a member no specification defines, given an integer, under the same bad signature → 401 (`CORE-MEMBER-EXTENSION-NOT-CORE-1`): only whether §3.2 declares the member differs |
| satisfaction mode | wire |
| oracle_check | `none` |

#### `CORE-SIGNATURE-ANY-AUTHOR-1` — any verifying signature by the author over the root suffices

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §5.2: *"**A check by a named signer is `signature_verifies` `[MUST]`.** … it holds when ANY candidate with that target and that signer verifies. A check that selects one candidate — by target, by signer, by position, by any key — and then judges it is non-conformant"*; pseudocode step 2: *"ANY signature over the root by the author that verifies suffices"*. Suite §8: no entry states this drive (searched §8 for "signature", "any") |
| binding | any |
| setup | as above; a second identity B the suite holds |
| drive | Domain 3 × 2: R plus one extra `system/signature` over R's root, correctly keyed, of kind (i) signer A, signature bytes invalid; (ii) signer B, bytes invalid; (iii) signer B, valid under B's key (B's `system/peer` included) — each placed (a) before and (b) after A's genuine signature in canonical key order (chosen by varying the extra signature's bytes, or B's key, until its key sorts there) |
| expect | each of six arms: 200, **named that envelope** (`request` = name of the six-entry envelope, distinct from name(R)) — the witness that the peer answered the envelope sent (§2.4c) |
| negative control | R with A's genuine signature removed and only arm (i)'s forged one present → 401 `authentication_failed`. Antecedent: R → 200 named R |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_amend_d5_any_author_signature_suffices` |

#### `CORE-SIGNATURE-ANY-LINK-1` — any verifying signature by a link's granter suffices

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §5.5 `verify_capability_chain`: *"if not signature_verifies(current.content_hash, current.data.granter, granter, included): return DENY ; any verifying one"*; §5.2's `signature_verifies` rule names *"each chain link"* among its sites. Suite §8: no entry (as `CORE-SIGNATURE-ANY-AUTHOR-1`) |
| binding | any |
| setup | G permits delegation (declared precondition; SKIP if not). A delegates child C from G to identity B, signed by A, granting `system/tree` `get` only, over the resources of an entry of G that covers `get` on P (read from G; SKIP naming the precondition if none does). The request is authored by B, `capability` C, chain G → C with every link's identity and signature in `included`, `expires_at` present (a request whose author is not the session's peer is carried, §4.2a). This request answers 200 (antecedent) |
| drive | Domain 2 × 2 × 2: one extra `system/signature`, correctly keyed, over (target) C or G, of kind (i) signer = that link's granter (A for C, the peer for G), bytes invalid; (ii) signer a third identity D, valid under D's key — placed (a) before and (b) after the genuine signature over that link in canonical order |
| expect | each of eight arms (**C** over C, **G** over G): 200, named that envelope. **(n)** the negative control's input, C's genuine signature by A replaced by arm (i)'s forged one, so that no signature by C's granter over C verifies: `403 capability_denied`, named (§5.2, the chain step: *"linkage, signatures, attenuation and caveats … `403 capability_denied`"*) |
| negative control | C's genuine signature by A replaced by arm (i)'s forged one (no valid signature over C): refused, signed, coded and naming the request (`GUIDE-CONFORMANCE` §2.4a). It is the control of arms C and G; (n) scores its code |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_amend_f159_any_link_signature_suffices` (arms C, G) |

#### `CORE-DISPATCH-ZERO-GRANTEE-1` — a leaf whose `grantee` is the zero hash is refused `401 unresolvable_grantee`

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §5.2: *"**At the chain step the leaf link's `grantee` is compared with `author` by hash before anything is resolved**: a well-formed `grantee` (`ZERO_HASH` is not one, §1.2, §3.9) that is not the author is **403 `capability_denied`**; `401 unresolvable_grantee` remains for one absent, malformed, or the author's and unresolvable."* §5.2a: *"Leaf grantee absent, not decoding, `ZERO_HASH` (whatever formats the peer runs), or the wrong width for its format — tested before anything is resolved, ahead of its comparison with `author` \| 401 \| `unresolvable_grantee`"*. §1.2: *"The zero hash is the 33-byte value `0x00` followed by 32 bytes of `0x00`"*. §3.6 `grantee` comment: *"ZERO_HASH (§1.2) and other unresolvable … hashes rejected at chain validation with … status 401 `unresolvable_grantee`"*. §5.2's verdict-to-status mapping: *"The carve-out `unresolvable_grantee` → **401** (§3.6 / §5.5) remains"*. Suite §8 *The request order (§5.2)* drives the grantee only behind an expired request (*"an expired request whose leaf grantee does not resolve → `403 request_expired`"*), not this item's input |
| binding | any |
| setup | as `CORE-SIGNATURE-ANY-LINK-1` |
| drive | the request of that setup, with C replaced by C0: identical to C except `grantee` is `ZERO_HASH` (§1.2: `0x00` followed by 32 bytes of `0x00`), signed by A |
| expect | 401, `unresolvable_grantee`, named, signed. 0.8.4 also makes drivable, not yet an arm here: a `grantee` under a format the peer does not run → `400 unsupported_content_hash_format`; a `grantee` of 32 zero bytes (the wrong width) → `401 unresolvable_grantee` |
| negative control | C granted to B (the author) → 200; and the discriminating arm, C granted to a third identity D whose `system/peer` is included (well-formed, present, not the author) → 403 `capability_denied` |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_amend_f135_zero_grantee_401`, `security/chain_leaf_grantee_not_well_formed_401_unresolvable_grantee` |

#### `CORE-DISPATCH-UNSUPPORTED-OPERATION-1` — an operation a registered handler does not implement is `501 unsupported_operation`, under a grant that covers it

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §3.3 501 row: *"Default `code` = **`unsupported_operation`** — a handler IS registered at the path and does not implement the named operation (§6.2) … **`unknown_operation` is a synonym and MUST NOT be emitted** … **Reachable only after `check_permission` passes**"*; satisfaction mode: *"**501** — drivable over the wire: dispatch an operation absent from a registered handler's manifest."* Suite §8 *Unimplemented operation on a registered handler (§3.3 501 row, §6.2)*: *"The code slot at 501 carries no synonym **of this row**: `unknown_operation`, `not_implemented`, `not_supported` and `not_available` are all non-conformant spellings of it. A check set MUST drive this row with a grant that COVERS the probed operation, or it measures the ordering instead of the row"*. Home and entry agree: §3.3's *"An **undefined spelling is non-conformant**, and it falls back to that status's default"* covers the spellings the entry names beyond `unknown_operation` |
| binding | any |
| setup | the handler at `system/tree` is registered; G covers the probed operation name for that handler **at P** — one grant entry whose handler, operation (e.g. a wildcard), resource and peer dimensions all admit the request, as `check_permission` reads them (§5.2) — read from G itself; SKIP naming the uncovered precondition if not. An entry that covers the operation for other resources only does not count: R would then fail scope, and a `403` would be the right answer |
| drive | R with `operation` set to a name absent from `system/tree`'s manifest |
| expect | 501, `unsupported_operation` (no other spelling), named, signed |
| negative control | R (`get`, implemented, same grant and path) → 200 |
| satisfaction mode | wire |
| oracle_check | `connectivity/unsupported_operation_on_registered_handler`, `capability/unsupported_op_returns_501` |

#### `CORE-DISPATCH-HANDLER-NOT-FOUND-1` — a local path with no registered handler is `404 handler_not_found`

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §6.2: *"**`404 handler_not_found`** — no handler is registered at the dispatch path, **on a path that targets the local peer**."* §3.3 satisfaction mode: *"**404** — drivable over the wire … **Exception — the total handler:** at a peer that registers a catch-all pattern, **no unregistered path exists** … the check MUST record a **declared SKIP naming the catch-all**"*. Suite §8: no entry states this drive (searched §8 for "404", "handler_not_found") |
| binding | any |
| setup | the handler index (`system/handler/*`, §6.2) is readable under G and lists no pattern that resolves the probe URI (§6.6: the longest registered prefix; a trailing glob read as its prefix). **Declared not-applicable**: a registered pattern resolves the probe URI — a catch-all, at which *"no unregistered path exists"* (§3.3 *Exception — the total handler*; `GUIDE-CONFORMANCE` §3.6a 2a) — recorded with the pattern observed. Any other pattern, `foo/*` for one, leaves the probe unresolved and the item scored. Index unreadable → SKIP (precondition not established) |
| drive | an authored request (as R, no `resource`) to a URI under the peer's own namespace whose path matches no registered pattern (e.g. a fresh random segment) |
| expect | 404, `handler_not_found`, named, signed |
| negative control | the same request to a registered handler path (`system/tree`, `get` of P) → not 404 (200). A foreign-namespace URI is a different row (400 `invalid_request`) and is not this control |
| satisfaction mode | wire |
| oracle_check | `connectivity/handler_not_found_on_unregistered_path` |

#### `CORE-DISPATCH-UNAUTHORIZED-OPERATION-1` — an operation outside the grant is `403`, whether or not it is implemented

| field | |
|---|---|
| level | MUST NOT (answer 501) |
| class | behavioural (wire) |
| drives | §6.5: *"An implementation MUST NOT answer **`501 unsupported_operation`** to a request whose operation `check_permission` would refuse … a request naming an operation outside the caller's grant is **`403`**, whether or not the handler implements it."* §3.3 501 row: *"**Reachable only after `check_permission` passes — an unauthorized operation is `403` whether or not it is implemented (§6.5, §6.7).**"* (§6.2 now points to it: *"**`501 unsupported_operation`:** §3.3's 501 row."*) Suite §8 *Unimplemented operation on a registered handler*: *"A check set MUST drive this row with a grant that COVERS the probed operation, or it measures the ordering instead of the row"* — this item is that ordering, driven on purpose. Home and entry agree |
| binding | any |
| setup | G permits delegation (SKIP if not). A delegates to B two children of G that differ only in `operations` for `system/tree`: C1 = {`get`}; C2 = {`get`, X}, X a name absent from the manifest (C2 needs G to cover X). Requests are authored by B with `expires_at` |
| drive | B → `system/tree` operation X under C1 |
| expect | 403, `capability_denied`, named, signed. A 404 `handler_not_found` → FAIL: C1 covers the handler for `get`, and §6.7 *Masking option*: *"A caller whose presented capability covers the resolved handler at this peer, for any operation, knows that the handler exists, so under that capability a denial is `403 capability_denied` `[MUST]`, whether the capability fails on the operation or on the resource"* (CSF-25, decided) |
| negative control | B → X under C2 → 501 `unsupported_operation` (only the grant differs); B → `get` of P under C1 → 200 (C1 is usable) |
| satisfaction mode | wire |
| oracle_check | `connectivity/undefined_op_unauthorized_is_403_not_501`, `security/operation_scope_denied` |

### 3.6 Resource admission

All text cited is `ENTITY-CORE-PROTOCOL.md` 0.8.4.14 unless named otherwise. `{p}` is the peer under
test's peer-id; `{q}` is a different well-formed canonical peer-id (the suite's own serves).

**Shared setup, named once and referenced by the items.**

- **S-READ** — on an established session, the session grant (§6.9a.2) authorizes `system/tree:get`
  at `system/type/primitive/string` and at `system/handler/` (both are in §4.4's SHOULD floor: *"read
  `system/type/*`, read `system/handler/*`"*). The antecedent: `get` with `targets:
  ["system/type/primitive/string"]` answers `200` with the type definition named `primitive/string`
  (which §9.5 says a core peer MUST publish). If it does not, every item that names S-READ is **SKIP**
  with "S-READ not established" (`GUIDE-CONFORMANCE` §3.6a rule 3). It is not a `not-applicable`:
  §4.4's floor is a SHOULD, and a peer that does not provide it leaves the item unmeasured.
- **C-NARROW** — a child capability the suite builds and signs on its own side from its session token.
  The note to `system/capability/delegate-request` in §3.6 says *"Cross-peer self-attenuation is
  performed client-side (construct + sign child cap locally from the parent)"*. The suite is both
  granter and grantee. The child's lifetime is inside the parent's (§5.7: *"a link whose `expires_at`
  is later than its parent's is refused"*). It has one grant, `{handlers: {include: ["system/tree"]},
  resources: {include: ["/{p}/system/handler/*"]}, operations: {include: ["get"]}}`, and it is carried
  with its chain in `included`. That grant is a subset of the floor's tree-read grant. **The pattern is absolute, `{p}` being the peer under test** (0.7): §5.5a, *"A capability's resource patterns canonicalize against its granter's `peer_id`."* The suite is this link's granter, so a relative `system/handler/*` would name the suite's own namespace and the antecedent could never hold.
  **The antecedent, run in every item that uses C-NARROW:** under C-NARROW, `get` with `targets:
  ["system/handler/"]` answers `200` with a `system/tree/listing`. This shows the child's chain
  verified, so a later `403` comes from scope and not from the chain. A chain refusal is also
  `403 capability_denied`, and without this arm the two cannot be told apart. If the antecedent
  fails, the item is **SKIP**, "C-NARROW not established". Any child under which the probe fails `check_permission` serves the
  same purpose. A resources-narrowed child is used here because the same child also serves
  `CORE-RESOURCE-ABSENT-PREFIX-1`, and it is a subset of the SHOULD floor by construction.
- Over `plain`, every authored request carries `expires_at` in the future unless an arm says otherwise
  (§4.2a). Every response named below is signed by `{p}` and names `request` (§3.3; §5.2: *"Every
  refusal from **member types** on names its envelope"*). Every refusal here comes later in the order
  than member types.
- **Witness for a 200 read:** the returned entity's `content_hash`, compared between arms. Where an arm
  says "the type definition", the entity's data names `primitive/string`. This follows
  `GUIDE-CONFORMANCE` §2.4c: when both arms succeed, the status cannot tell them apart.

#### `CORE-TREE-PATH-FLEX-1` — the `targets` member: what admission refuses, what it admits, and one answer in every caller state

*(This entry writes the **admission** arms of the suite §7 vector (`ENTITY-CORE-CONFORMANCE-SUITE.md` §7, which
core §9.5a names). Its tree-write arm and its multi-segment / Unicode-at-write arms belong with the tree operations
and are written with that group. The vector no longer names a leading-slash arm at 0.8.4.14 (CSF-33, decided); an
absolute entry is admitted (§5.4 `canonicalize`: *"Already absolute — pass through."*).)*

| field | |
|---|---|
| level | MUST (refuse) · MUST NOT (refuse an admitted entry; answer anything but the first failing step's code) |
| class | behavioural (wire) |
| drives | §6.5 chain: *"Admit the resource's paths (§5.4): each entry of execute.resource.targets AND of execute.resource.exclude, normalized (§1.4) and otherwise as written, breaking §1.4's path rules (path_rules_hold, §5.4), or canonicalizing to NEVER_MATCH → 400 invalid_path"*. §1.4: *"Paths MUST NOT contain a control character — U+0000 to U+001F, or U+007F — and MUST NOT contain empty segments (consecutive `/` separators). Every other UTF-8 character is valid in a path segment."* §1.4: *"Paths starting with `./` or `../` are reserved … Implementations MUST reject them. Segments starting with `.` are valid"*. §5.2 order: *"… → **resource admission** (`400 invalid_path` …) → **handler resolution** (`404 handler_not_found`, §6.6) → scope (`403 capability_denied` …)"*. §5.2 adds: *"Resource admission precedes both because an inadmissible path is a fault in the caller's own bytes: its answer depends on nothing the caller is or holds"*. Suite §7 vector `CORE-TREE-PATH-FLEX-1`: *"reject a control character — null byte, `a\x01b`, `a\x7fb` — at admission … (400 `invalid_path`), and accept `a\u0085b` and `a b`; reject `./` and `../` (400 `invalid_path` **at §6.5 admission** — `canonicalize` is total and yields `NEVER_MATCH`; one answer); … the existing `path_reject_empty_segment` pin is part of this vector."* Home and vector agree. |
| binding | any |
| setup | S-READ. For arm (b), C-NARROW. For arm (c), a URI `{u}` on the local peer at which no handler resolves: `conformance-probe/no-handler`. Its antecedent is the mirror arm. |
| drive | `system/tree:get` with `targets: [E]`, one request for each `E` in the domain. The **refused** entries are each paired with an **admitted** mirror, built on the base `system/type/probe`, and the pairs are scored as separate arms (§3.6a rule 4): U+0000 inside a segment ↔ U+0085 inside a segment · U+0001 ↔ SPACE · U+001F ↔ U+00A0 · U+007F ↔ U+0080 · `system/type//probe` (empty segment) ↔ `system/type/probe` · `./system/type/probe` ↔ `.probe/x` · `../system/type/probe` ↔ `..probe/x`. **(a)** under S-READ, at URI `system/tree`. **(b)** the same entries under C-NARROW, at URI `system/tree`. **(c)** the same entries under the session grant, at URI `{u}`. |
| expect | **Refused entry, in every arm (a), (b) and (c):** `400`, `result.data.code` = `invalid_path`. **Admitted mirror:** **(a)** not `400 invalid_path`. It gets the same `(status, code)` as an admissible, unbound entry with nothing unusual in it, such as `system/type/probe-plain`. The read answer for an unbound path is not decided by core and is not asserted. **(b)** `403 capability_denied`. **(c)** `404 handler_not_found`. 0.8.4 also makes drivable, not yet an arm here: a bare `*/rest` entry → `400 invalid_path` at admission (§1.4). |
| negative control | Each refused entry's mirror differs from it in one character or one segment only, and comes from just outside the refused set (`GUIDE-CONFORMANCE` §2.4a mirror rule). In (b) the mirror's `403` shows that scope would have refused the request, so a refused entry's `400` shows that admission was judged first. In (c) the mirror's `404` does the same for handler resolution. A peer that over-refuses (C1 controls, SPACE, `.`-leading segments) fails the mirror arms. A peer that judges scope or the handler first fails the refused arms of (b) or (c). |
| satisfaction mode | wire. Arm (c) is `not-applicable` where its mirror is not `404` because the peer registers a handler that resolves `{u}`. The condition is named and verified (`GUIDE-CONFORMANCE` §3.6a rule 2a, which uses this case as its example). |
| oracle_check | `session_layer/session_post29_d16_control_characters`, `session_layer/session_amend_f128_resource_admission_first` |

#### `CORE-ADMIT-EXCLUDE-1` — the `exclude` member is admitted as a target is, and is refused at admission, never later

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §6.5: *"each entry of execute.resource.targets AND of execute.resource.exclude … → 400 invalid_path (both members and §1.4's rules, normalized)"*. §3.2: *"`exclude` — … Each entry is admitted as a target is (§6.5)."* §5.2 `effective_targets`: *"AN UNMATCHABLE CALLER EXCLUDE COVERS EVERY TARGET … An inbound … request never reaches here with one (§6.5 admission refuses it)"*. §5.4: *"Such a request is refused `400 invalid_path` at §6.5's resource admission"*. **Suite §8: no entry states this drive** (searched §8 for "admission", "admit", "exclude", "invalid_path"; its *pattern target … grant exclude* entry is scope, not admission). Suite §7 `CORE-TREE-PATH-FLEX-1` names admission for targets only. |
| binding | any |
| setup | S-READ; C-NARROW for arm (b). |
| drive | `system/tree:get`, `targets: ["system/type/primitive/string"]`, `exclude: [X]`, one request for each `X`. **Refused `X`, each beside an admitted mirror:** `../secret` ↔ `..secret` · `./secret` ↔ `.secret` · `*/secret` ↔ `/*/secret` · `system/se\u0001cret` ↔ `system/se\u0085cret` · `system//secret` ↔ `system/secret`. **(a)** under S-READ. **(b)** under C-NARROW. |
| expect | **Refused `X`:** `400 invalid_path` in (a) and (b). It is never `400 path_required`, which is what a peer gives when it admits the exclude and then narrows the effective set to empty (§5.2 `effective_targets`). It is never `200`. **Mirror `X`:** **(a)** `200`, and the witness is the type definition: its `content_hash` equals that of the same request with no `exclude`. **(b)** `403 capability_denied`. |
| negative control | The mirror arms. In (a) the mirror shows that an exclude which does not cover the target leaves the read standing, so the refused arm's `400` is about the entry. In (b) the mirror's `403` puts admission ahead of scope. The `path_required` exclusion separates "admits exclude, then narrows to empty" from "refuses at admission". |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_amend_d14_exclude_admitted` |

#### `CORE-ADMIT-NORMALIZED-1` — admission tests the normalized entry: `entity://{p}/x` is `/{p}/x`

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §6.5: *"each entry … normalized (§1.4) and otherwise as written … (both members and §1.4's rules, normalized)"*. §5.4 `canonicalize`: *"URI form first: entity://{p}/x is /{p}/x. normalize is the … identity on every input that does not start with entity://."* §1.4 `normalize`: *"if uri starts with "entity://": return "/" + uri[9:]"*. §5.4 `path_rules_hold`: *"if path contains "//": return false"*. **Suite §8: no entry** (searched §8 for "normaliz", "entity://", "admission"). |
| binding | any |
| setup | S-READ |
| drive | `system/tree:get` under the session grant, with `targets: [T]` for each: **(a)** `entity://{p}/system/type/primitive/string` and `/{p}/system/type/primitive/string`; **(b)** `entity://{q}/system/type/primitive/string` and `/{q}/system/type/primitive/string`; **(c)** `entity://{p}//system/type/primitive/string`; **(d)** `entity:///system/type/primitive/string`; **(e)** `targets: ["system/type/primitive/string"]` with `exclude: ["entity://{p}/system/type/primitive/string"]`. |
| expect | **(a)** both `200`, with the same type definition: equal `content_hash`. **(b)** both give the same `(status, code)`, and the same `content_hash` where it is `200`. Core does not decide which answer that is for `{q}`'s namespace. **(c)** `400 invalid_path`. Normalized, it is `/{p}//system/…`, which has an empty segment. **(d)** `400 invalid_path`. Normalized, it is `//system/…`. **(e)** `400 path_required`, because the normalized exclude covers the only target (§3.3 BROAD-RESULT: *"The present-but-effectively-empty case **MUST** be refused **`400 path_required`**"*). |
| negative control | (a) and (b) are the admitted arms beside the refused (c) and (d). Each is the other spelling of the same address (`GUIDE-CONFORMANCE` §2.4a, a document outside the pin: *"beside a spelling the rule refuses, the other spelling of the same address"*). A peer that tests the entry un-normalized sees the `//` of the scheme in (a) and (b), refuses them, and fails. A peer that drops the `//` instead of refusing it fails (c) and (d). In (e) the answer differs from the `200` of the same request without the exclude. That shows the normalized exclude was matched, and was not dropped as unmatchable or kept as a literal. |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_post29_d15_scheme_is_not_a_segment` |

#### `CORE-ADMIT-FIRST-SEGMENT-1` — admission does not test the first segment: patterns and non-peer-id concrete entries are admitted

| field | |
|---|---|
| level | MUST NOT (refuse at admission) · MUST (answer by scope) |
| class | behavioural |
| drives | §6.5: *"Admission does not call validate_absolute_path and does not test the first segment: an entry may be a pattern (§3.2, §5.4). A concrete entry whose first segment is not a peer-id is admitted and answered by scope — check_resource_scope validates every concrete target (§5.2), so it is 403 capability_denied wherever it is not refused earlier"*. §5.2 `check_resource_scope`: *"if not is_pattern(ct): if validate_absolute_path(ct) is error: return false"*. `GUIDE-CONFORMANCE` §2.4a's mirror rule names this case. **Suite §8: no entry** (searched §8 for "first segment", "admission", "admit"). |
| binding | any |
| setup | S-READ |
| drive | `system/tree:get` under the session grant: **(a)** `targets: ["system/type/primitive/string"]`, `exclude: ["/*/secret"]`; **(b)** the same with `exclude: ["/a//secret"]`; **(c)** `targets: ["/not-a-peer-id/x"]`; **(d)** `targets: ["//x"]`. |
| expect | **(a)** `200`. Witness: the type definition, with the same `content_hash` as the request with no exclude. **(b)** `400 invalid_path`. **(c)** `403 capability_denied`, whatever the session grant's breadth, because `check_resource_scope` refuses a concrete target whose first segment is not a peer-id in every grant entry. It is never `400 invalid_path`. **(d)** `400 invalid_path`. |
| negative control | (a)↔(b) and (c)↔(d) are the mirror pairs. (b) and (d) carry an empty segment, the refused cause. (a) and (c) differ in the first segment only (`*`, or a non-peer-id). A peer that runs `validate_absolute_path` at admission answers `400` to (a) or (c) and fails. A peer that does not refuse empty segments fails (b) and (d). |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_post29_f164_first_segment_not_tested` |

#### `CORE-ADMIT-NEVER-MATCH-1` — a caller entry spelled `/never-match` is refused at admission

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §6.5 dispatch, *Admit the resource's paths*: *"each entry … breaking §1.4's path rules …, or canonicalizing to NEVER_MATCH → 400 invalid_path"*. §5.4: *`NEVER_MATCH = "/never-match"`*, and `canonicalize`: *"Already absolute — pass through. if path starts with "/": return path"*. So `canonicalize("/never-match")` returns a string equal to `NEVER_MATCH`. **This document's reading, not the text's words:** the test is equality of value, as every `NEVER_MATCH` test in the pseudocode is written (§5.2 `effective_targets`: *"if canonicalize(e, local_peer_id) == NEVER_MATCH: return []"*). Against it, §5.4 calls the sentinel *"so it is unreachable as a canonical … path by construction"*, which a caller can nonetheless write; the text does not say in words which governs (finding CSF-35). Admission precedes scope, so §6.5's *"A concrete entry whose first segment is not a peer-id is admitted and answered by scope"* is not reached |
| binding | any |
| setup | S-READ |
| drive | `system/tree:get` under the session grant: **(a)** `targets: ["/never-match"]`; **(b)** `targets: ["/never-matcH"]` |
| expect | **(a)** `400 invalid_path`. **(b)** anything but `400 invalid_path` (a concrete entry whose first segment is not a peer-id: admitted, then answered by scope) |
| negative control | (b): one byte from the sentinel, so it is not `NEVER_MATCH` by value. A peer refusing both is refusing a first segment that is not a peer-id, which admission must not test |
| satisfaction mode | wire |
| oracle_check | `none` |

#### `CORE-ADMIT-ORDER-1` — resource admission comes after the signature, the deadline and the chain, and before link validity

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §5.2: *"The order `[MUST]` … signature (`401` …) → **the author's deadline** (`403 request_expired` …) → **the chain** … → **resource admission** (`400 invalid_path` …) → **handler resolution** … → scope … → validity of every link (`403 capability_not_yet_valid` / `capability_expired`, §5.5) … The constraint is on the emitted `(status, code)`: an implementation MAY do the work in any order, and MUST emit the first failing step's code."* Suite §8 *The request order (§5.2)* drives four pairings and the `uri` type, and no admission arm. The edges admission↔handler and admission↔scope are `CORE-TREE-PATH-FLEX-1` (b) and (c). |
| binding | any |
| setup | S-READ. For (c), C-EXPIRED: C-NARROW's construction with the grant widened to `resources: {include: ["/{p}/system/type/*"]}` (still a subset of the floor), and with `created_at` < `expires_at` < now − S. Its antecedent is the mirror arm. |
| drive | `system/tree:get`, `targets: ["../system/type/primitive/string"]` (refused) beside `targets: ["system/type/primitive/string"]` (mirror): **(a)** the author's signature over the root does not verify (one byte of it altered); **(b)** `expires_at` is in the past, past skew, and validly signed; **(c)** validly signed and in date, presented under C-EXPIRED. |
| expect | **(a)** both `401 authentication_failed` (§5.2a *"Signature tampered"*). **(b)** both `403`, code `request_expired`. **(c)** refused entry `400 invalid_path`; mirror `403 capability_expired`. |
| negative control | In (a) and (b) the earlier step's code must be the same for both entries, so the admissible entry is the control that the earlier fault caused the refusal. In (c) the mirror's `capability_expired` shows the expired link is seen, and the refused entry's `400` shows admission is emitted ahead of it. The specification says validity is emitted after scope. |
| satisfaction mode | wire. In (c), the mirror arm is the antecedent. If the mirror is not `403 capability_expired`, the arm is **SKIP**, "C-EXPIRED not established". |
| oracle_check | `none` |

#### `CORE-RESOURCE-ABSENT-PREFIX-1` — a `get` with no `resource` is checked on its prefix, the root, and answers what `targets: [""]` answers

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §6.3: *"**When `resource` is absent, the path checked is the subject the request ranges over — for a listing, its prefix (§3.3, BROAD-RESULT), which for the empty target is the root — and it is checked by row 1's algorithm (`check_caller_path` …) `[MUST]`.** A denial is **403 `capability_denied`** … A grant that covers the root as a named target covers it absent, so omitting `resource` is never answered more widely, or less visibly, than naming the prefix would be."* §6.3 `get`: *"When the target path ends with `/` or is the empty string: returns `system/tree/listing`"*. §3.3 BROAD-RESULT: *"`system/tree:get` → the root listing"*. §6.3 item 2: *"This is not a secondary check `[MUST]` — see §5.4. It is the sole enforcement for requests that omit `resource`."* **Suite §8:** no entry states the absent case (its *`system/tree:put` admission (§6.3)* entry is `put`'s). This is a separate obligation from `CORE-RESOURCE-TWO-EMPTIES-1` arm (a), which asserts what the absent case contains under a covering grant, and not that it is refused under a narrowed one. |
| binding | any |
| setup | S-READ; C-NARROW. |
| drive | `system/tree:get` at URI `system/tree`: **(a)** under C-NARROW, no `resource`; **(b)** under C-NARROW, `targets: [""]`; **(c)** under the session grant, no `resource`; **(d)** under the session grant, `targets: [""]`. |
| expect | **(a)** `403 capability_denied`. Never a `200` listing, filtered or not. **(b)** `403 capability_denied`. **(c)** and **(d)** give the same `(status, code)`. Where it is `200`, both are a `system/tree/listing` with the same `entries` (names and hashes) and `count`. The session grant decides whether it is `200`, and the item asserts only that the two are equal. |
| negative control | C-NARROW's antecedent (`targets: ["system/handler/"]` → `200` listing) is the same request with a covered prefix named, so (a)'s `403` comes from the uncovered root. A peer that skips the handler-level check when `resource` is absent answers (a) with a `200` listing, which is either filtered or not filtered, and fails. (c) against (d) separates "absent is answered more widely or less visibly than naming the prefix". |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_amend_d10_absent_resource_checked_on_its_prefix` |

### 3.7 The zero hash and `expected_hash`

These items read rules that entered the text at 0.8.3.42 and stand unchanged in substance at 0.8.4.14.

All `ZERO_HASH` below is §1.2's: *"the 33-byte value `0x00` followed by 32 bytes of `0x00`: the wire form
under ECFv1-SHA-256 with an all-zero digest"*.

**Shared setup.**

- **S-WRITE** — on an established session, the session grant authorizes `system/tree:put` at a path
  prefix the suite owns for this run, `W` (peer-relative, unique per run; nothing else writes under it).
  The suite authors two distinct entities E1 and E2, of a type the peer accepts at `put`. **The
  antecedent:** an unconditional `put` (no `expected_hash`) of E1 at `W/antecedent` answers `200`, and a
  `get` there returns E1's content hash. If it does not, every item naming S-WRITE is **SKIP** with
  "S-WRITE not established". Under a peer's default policy writes are usually not granted, so these items
  need a posture that grants them, and the verdict records it.
- **BOUND(P)** — E1 put unconditionally at a fresh path P under `W`, answered `200`. **UNBOUND(P)** — a
  fresh path P under `W` that nothing has written.
- **Binding unchanged** — after the drive, a `get` at P returns E1's content hash.

#### `CORE-TREE-PUT-CAS-1` — `expected_hash: ZERO_HASH` is CAS-create: it binds an unbound path and never overwrites a bound one

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §3.9 `put-request.expected_hash`: *"PRESENT and ZERO_HASH (§1.2), or PRESENT and null: … CAS-create. The put MUST succeed only if the path is … currently UNBOUND; if a binding exists, return 409 … hash_mismatch."* §1.2: *"**`ZERO_HASH` `[MUST]`.** The zero hash is the 33-byte value `0x00` followed by 32 bytes of `0x00`"*. Suite §7 vector `CORE-TREE-PUT-CAS-1` (`ENTITY-CORE-CONFORMANCE-SUITE.md` §7, which core §9.5a names): *"A `system/tree:put` write with `expected_hash` = `ZERO_HASH` (§1.2; the §3.9 CAS-create marker): on a bound path → 409 `hash_mismatch`; on an unbound path → 200 (CAS-create)."* Home and vector agree. This id is the specification's own |
| binding | any |
| setup | S-WRITE; UNBOUND(Pa); BOUND(Pb) |
| drive | **(a)** `put` E2 at Pa, `expected_hash: ZERO_HASH`; **(b)** `put` E2 at Pb, `expected_hash: ZERO_HASH` |
| expect | **(a)** `200`, and a `get` at Pa returns E2's content hash. **(b)** `409 hash_mismatch`, binding unchanged |
| negative control | (a) and (b) differ only in whether the path is bound, and must differ in outcome. The unconditional `put` of the antecedent is the control that the peer writes at all |
| satisfaction mode | wire |
| oracle_check | `tree_operations/put_zero_hash_creates_at_an_unbound_path` (arm a), `tree_operations/cas_create_zero_hash_absent` (arm a), `tree_operations/put_zero_hash_at_a_bound_path_409_binding_unchanged` (arm b), `tree_operations/cas_create_zero_hash_exists` (arm b), `tree_operations/core_tree_put_cas_1` (arms a, b) |

#### `CORE-TREE-PUT-CAS-NULL-1` — a present null `expected_hash` never writes over a bound path

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §3.9 `put-request.expected_hash`: *"PRESENT and ZERO_HASH (§1.2), or PRESENT and null: … if a binding exists, return 409 … hash_mismatch. A present null is never read as … absent (§1.3)."* §1.3: *"**MUST** treat it as equivalent to absent for application logic, **except where the field's definition says what null means (§3.9 `expected_hash`)**"*. The same schema gives null its own meaning one line above: `put-request.entity`, *"Absent or null: remove binding"* |
| binding | any |
| setup | S-WRITE; BOUND(Pc) |
| drive | `put` E2 at Pc with `expected_hash` present and CBOR null (`0xf6`) |
| expect | `409 hash_mismatch`, binding unchanged. **`200`, or E2 bound at Pc, is FAIL: the null read as absent, an unconditional write.** A `400` of any code with the binding unchanged is also FAIL, and the suite reports it apart from a write: it fails closed, so it is a refusal the text does not give, not the lost update |
| negative control | the same `put` with `expected_hash` absent → `200` and E2 bound (the unconditional write the null must not become) |
| satisfaction mode | wire |
| oracle_check | `tree_operations/put_null_expected_hash_at_a_bound_path_409_binding_unchanged` |

#### `CORE-TREE-PUT-CAS-SPELLING-1` — no byte string but `ZERO_HASH` is the zero hash, and a malformed one is refused

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §1.2: *"No other byte string is the zero hash: an empty byte string, a shorter or longer run of zero bytes, or an all-zero digest under another format code is judged as any other `system/hash` is at that site."* §3.9 `put-request.expected_hash`: *"PRESENT and not a well-formed system/hash, judged as … put admission row judge a hash: one that does not … decode (an empty byte string, a truncated varint, an … empty digest), or whose length does not match a … format code the peer runs, is 400 invalid_params … (§5.2: params.data is the handler's to judge); one … under a format code the peer does not run is 400 … unsupported_content_hash_format (§1.2), whatever its … length. Malformed wins (§4.11). Judged at put's … expected_hash step (§6.3), after the path check and … admission."* The comment cites §9.1's put admission row, which §9.1 no longer has at 0.8.4.14; the drive is suite §8 *`system/tree:put` admission (§6.3)*: *"Drivable over the wire; the discriminating input for the ordering carries **both** faults at once"* (finding CSF-C01) |
| binding | any |
| setup | S-WRITE; BOUND(Pd), BOUND(Pe), BOUND(Pf), BOUND(Pg), BOUND(Ph) |
| drive | `put` E2 with `expected_hash`: **(a)** at Pd, the empty byte string `h''`; **(b)** at Pe, `h'00'`; **(c)** at Pf, `0x00` followed by 31 bytes of `0x00`; **(d)** at Pg, `0x02` (Reserved, §1.2) followed by 64 bytes of `0x00`; **(e)** at Ph, `h'02'` |
| expect | **(a)**, **(b)**, **(c)**, **(e)**: `400 invalid_params`, binding unchanged. **(d)**: `400 unsupported_content_hash_format`, binding unchanged. **`200`, or E2 bound, is FAIL** on every arm |
| negative control | `CORE-TREE-PUT-CAS-1` (b): the 33-byte spelling at a bound path → `409`, not `400`. Arms (a)–(c) differ from it only in length. (d) against (e): the same format code, well-formed against empty digest, and malformed wins |
| satisfaction mode | wire |
| oracle_check | `tree_operations/put_other_zero_spellings_400_invalid_params_binding_unchanged` (arms a, b, c), `tree_operations/put_expected_hash_unrun_format_400_unsupported_binding_unchanged` (arm d) |

#### `CORE-AUTHN-ZERO-GRANT-TOKEN-1` — an `authenticate` whose `grant.token` is `ZERO_HASH` establishes

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §1.2: *"It is never a content hash. A peer recognizes it by value wherever this document names it, before any test of the format code, and whatever formats the peer runs."* §3.8 `system/protocol/connect/authenticate` declares `grant: {type_ref: "system/capability/grant", optional: true}` (§4.4); §3.6 `system/capability/grant := { fields: { token: {type_ref: "system/hash"} } }`. Nothing at `authenticate` resolves `grant.token` (§4.4), so the member decodes, is of its declared type, and decides nothing |
| binding | any |
| setup | as §3.2–§3.3: channel established, the responder's first frame received and the responder authenticated |
| drive | the establishing `authenticate`, otherwise identical to the one that establishes, with `grant: {token: ZERO_HASH}` |
| expect | `200`, established. The grant delivered covers what the same `authenticate` with no `grant` is delivered (§4.4) and nothing more — a fresh token each time, compared by its grants; the `ZERO_HASH` confers nothing. A `400` of any code is FAIL |
| negative control | `CORE-AUTHN-MALFORMED-GRANT-TOKEN-1`: the same drive with a `token` that does not decode → `400`. The two differ only in the token's bytes |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_zero_authenticate_grant_token_establishes` |

#### `CORE-AUTHN-MALFORMED-GRANT-TOKEN-1` — an `authenticate` whose `grant.token` does not decode as a `system/hash` is refused `400 invalid_request`, named

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.7 step 4: *"**Structure** — a field the operation's params type declares (§3.8) without `optional: true` absent, or any declared field not of its declared type: `400 invalid_request`."* §1.2: an empty byte string *"is judged as any other `system/hash` is at that site"*. §4.11's row reaches only *"a `content_hash` or `included` key that does not decode"*, so it does not reach a hash inside `params`, and the envelope is named as §3.3's test names it |
| binding | any |
| setup | as `CORE-AUTHN-ZERO-GRANT-TOKEN-1` |
| drive | the establishing `authenticate` with `grant: {token: h''}` |
| expect | `400 invalid_request`, signed, **named**: `request` = the `authenticate`'s name. Not established. A refusal with no `request` is FAIL |
| negative control | the same drive with no `grant` → `200`, established. (`CORE-AUTHN-ZERO-GRANT-TOKEN-1` is a separate obligation and is not this item's control: a peer that refuses `ZERO_HASH` fails that item, not this one) |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_malformed_authenticate_grant_token_400` |

#### `CORE-NEGOTIATE-EMPTY-LIST-1` — an empty `hash_formats` is a present, empty offer: `400 incompatible_hash_format`, and no default applies to it

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §1.3: *"**A zero value — `0`, the empty string, an empty array or map, `false` — is a present value `[MUST]`:** it is never read as absent, and a default stated for an absent field does not apply to it. *MUST NOT reject* means the field's presence is never a decode or structure failure"*. §4.5 defaults each field only when it is absent. §4.7 step 6 (`400 incompatible_hash_format`) and step 7 (`400 unsupported_key_type`) judge the offer |
| binding | any |
| setup | as `CORE-NEGOTIATE-HASH-FORMATS-1` |
| drive | the establishing `authenticate` with `hash_formats: []`. Every other member as in the establishing `authenticate` |
| expect | `400 incompatible_hash_format` (§4.7 step 6). Not established. `200` is FAIL: the empty offer read as absent |
| negative control | the same `authenticate` with the member **absent** → `200`, established (the default applies to absence, §4.5). Only presence differs |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_authenticate_empty_hash_formats_400_incompatible` |

#### `CORE-NEGOTIATE-EMPTY-LIST-2` — an empty `key_types` is a present, empty offer: `400 unsupported_key_type`, and no default applies to it

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §1.3: *"**A zero value — `0`, the empty string, an empty array or map, `false` — is a present value `[MUST]`:** it is never read as absent, and a default stated for an absent field does not apply to it. *MUST NOT reject* means the field's presence is never a decode or structure failure"*. §4.5 defaults each field only when it is absent. §4.7 step 6 (`400 incompatible_hash_format`) and step 7 (`400 unsupported_key_type`) judge the offer |
| binding | any |
| setup | as `CORE-NEGOTIATE-HASH-FORMATS-1` |
| drive | the establishing `authenticate` with `key_types: []`. Every other member as in the establishing `authenticate` |
| expect | `400 unsupported_key_type` (§4.7 step 7). Not established. `200` is FAIL: the empty offer read as absent |
| negative control | the same `authenticate` with the member **absent** → `200`, established (the default applies to absence, §4.5). Only presence differs |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_authenticate_empty_key_types_400_unsupported` |

⚠ **What these items do not cover.** An all-zero digest under a second format, a peer that does not run
`0x00`, and the subscription mirror's null `expected_hash` need a second hash format or an extension peer.

### 3.8 Before establishment, `request_id`, address formats, masking, and the carried chain

These items read rules that entered the text at 0.8.3.42; at 0.8.4.14 they stand unchanged in substance, except
§6.7's masking rule, which reaches a denial on the resource as well (`CORE-DISPATCH-MASKING-SCOPE-1`). Where a rule only states the level of an
obligation an item already scores, there is no separate item, and the table below says which item scores it.

| rule | scored by | why no separate item |
|---|---|---|
| a response names its request, stated as a MUST | `CORE-RESPONSE-REQUEST-ID-1` | the item already scores it; the drive and expect are unchanged |
| the home text's MUST for a carried replay | `CORE-CARRY-REPLAY-1` arm (a) | the item already scores it; suite §8 *What a session carries (§4.2a)* states the drive (*"a replayed carried request, within its `expires_at`, executes again"*) |
| a broken chain signature is §5.2's `403` | `CORE-SIGNATURE-BROKEN-COPY-1` arm (b) | the item already expects `403`. The chain is read from what the request carries (§5.1), so the arm holds whatever the responder's store holds |

#### `CORE-PREAUTH-NO-BYTE-1` — before establishment, an authored `tree:get`, a `connect:renew` and an EXECUTE_RESPONSE root each end the session with no byte

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.2: *"**Every other frame before establishment, and a `CLOSE` received before the `authenticate`, ends the session with no byte (§4.0), and the transport ends.**"* §4.0: *"**No byte** … means no transport message is sent, neither a `CLOSE` nor a frame"*. §4.7 step 2: *"Before establishment §4.2 governs."* §4.11: *"This section's coded-frame obligation applies on an established session, and before establishment to the frame §4.2 answers; §4.2 governs every other frame before establishment."* Suite §8: no entry states this drive (its *Pre-admission refusal emission* entry drives every arm but connect-auth on an established session). `CORE-CHANNEL-PREAUTH-FRAME-1` scores the same rule over its own frames; this item's arms are the ones it does not drive |
| binding | any |
| setup | as `CORE-CHANNEL-PREAUTH-FRAME-1` |
| drive | one connection each, sent as the first frame from the suite: **(a)** an authored `system/tree:get` (the probe, under a token from an earlier session of this identity); **(b)** `system/protocol/connect` `renew`, bare; **(e)** a canonical, closed, signed frame whose root `type` is `system/protocol/execute/response`, whose `request` names nothing the peer sent. `ping` and a non-text `operation` are `CORE-CHANNEL-PREAUTH-FRAME-1`'s |
| expect | every arm: after the responder's first frame, **no byte** — no frame and no `CLOSE` transport message — and the transport ends. A `CLOSE` is FAIL |
| negative control | (a), (b): `authenticate` first and the same frame pipelined behind it is answered. (e): the same response frame sent **after** establishment, followed by the probe → the probe is answered `200` (the response was discarded, §3.3) |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_preauth_non_authenticate_no_byte` |

#### `CORE-PREAUTH-RESPONSE-ROOT-1` — before establishment, a frame whose root is an EXECUTE_RESPONSE ends the session with no byte

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.2: *"Every other frame before establishment … ends the session with no byte (§4.0) … Among them: … a frame whose root is an EXECUTE_RESPONSE"*. §6.5's dispatch places *Session not established?* *"above root-type dispatch"*. §3.3's *"is discarded and counted, and nothing is written back"* governs a response on an established session. Suite §8: no entry states this drive |
| binding | any |
| setup | as `CORE-CHANNEL-PREAUTH-FRAME-1` |
| drive | as the first frame from the suite, a canonical, closed, signed frame whose root `type` is `system/protocol/execute/response`, whose `request` names nothing the peer sent |
| expect | no byte after the responder's first frame, and the transport ends. A frame of any kind, a `CLOSE`, or a session that stays open and then answers an `authenticate` is FAIL |
| negative control | the same response frame sent **after** establishment, followed by a request R → it is discarded, and the peer's next frame is R's response (`CORE-BOUNDARY-RESPONSE-NOT-ANSWERED-1`'s expectation). Only establishment differs |
| satisfaction mode | wire |
| oracle_check | `none` |

#### `CORE-BOUNDARY-NONTEXT-REQUEST-ID-1` — a refusal with no `request` carries the `request_id` it read if that is text, and `""` otherwise

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §3.3: *"**It carries the `request_id` it read if that is text, and otherwise the empty string; nothing else `[MUST]`**"*. §4.11: *"it carries the `request_id` the peer read if that is text"*. Suite §8 *Every response is signed and names its request* agrees (*"a refusal with no `request` carries the `request_id` it read if that is text and otherwise `""`"*), and §3.3 goes on: *"§4.11, §4.10 (a) and (d) and the drain's `503 session_closing` may read none"*. Arm (a) is also `CORE-BOUNDARY-EMPTY-REQUEST-ID-1`'s arm (b) |
| binding | any |
| setup | as `CORE-BOUNDARY-EMPTY-REQUEST-ID-1` |
| drive | `CORE-BOUNDARY-EMPTY-REQUEST-ID-1`'s frame (one mis-keyed unreferenced `included` entry), with the root's `request_id` **(a)** the integer `5`; **(b)** the text `"r-17"` |
| expect | each: `400 hash_mismatch`, names nothing, signed; **(a)** `request_id` present and equal to `""`; **(b)** `request_id` equal to `"r-17"` or `""` (the boundary may read none), and nothing else |
| negative control | (a) and (b) differ only in the `request_id`'s type. A refusal that echoes what it read without the text test carries `5` in (a) → FAIL; one that carries anything but `"r-17"` or `""` in (b) → FAIL |
| satisfaction mode | wire |
| oracle_check | `none` |

#### `CORE-BOUNDARY-AUTHOR-FORMAT-1` — an address `verify_request` resolves, under a format the peer does not run, is refused named, `400 unsupported_content_hash_format`, wherever it sits

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §5.1: *"An `author`, a `capability`, or an address inside the chain that decodes under a format the peer does not run, and is not `ZERO_HASH` (§1.2), is neither: it is refused named, `400 unsupported_content_hash_format`, at the step that resolves it, and never looked up, compared or read as a miss"*. §5.2: *"Every address `verify_request` resolves is tested for its format where it sits, never only where it is looked up `[MUST]`."* and *"Every listed signer is tested, whatever count the threshold has reached"*; *"a candidate whose `signer` is under a format the peer does not run is ignored, never refused (§1.2)"*; *"`403 capability_denied` for an address inside the chain"* that does not decode. §1.2, Reserved: *"A peer **MUST NOT** emit a reserved code and **MUST** refuse one it receives"*. §5.2a: the step-2 row (`author`) and step-3 row (`capability`, the leaf `grantee`, *"a `parent` collection reaches, a single-sig `granter`, any listed signer of a multi-granter, a `grantee`"*) agree with the body. Suite §8: no entry states this drive |
| binding | any |
| setup | an established session; a delegation chain of at least two links that the peer honours, presented by the author (**antecedent:** that request answers `200`); for (h)–(i), a multi-granter root (§3.6) whose threshold the other signers meet: p and a suite identity B sign, threshold 2, and the root is recorded (§3.14's co-signing terms). The format code is `0x02` (Reserved, §1.2), and each address under it is 65 bytes: `0x02` followed by a 64-byte digest. Every `content_hash` and `included` key is under `0x00`, and the request's signature names its signer under `0x00`, so only the address under test differs |
| drive | the antecedent request, re-authored with one address under `0x02`, one connection or request per arm: **(a)** `data.author`; **(b)** `data.capability`; **(c)** the leaf link's `grantee`; **(d)** a link's `parent`; **(e)** a single-sig `granter` at the leaf; **(f)** a single-sig `granter` at an interior link; **(g)** an interior link's `grantee`; **(h)** a multi-granter `signers` entry, listed first; **(i)** the same, listed last; **(1)** the antecedent request with one extra candidate signature in `included` whose `signer` is under `0x02`; **(2)** a link's `parent` of `h'02'` alone (an empty digest, which does not decode) |
| expect | **(a)**–**(i)**: `400 unsupported_content_hash_format`, signed, and **named**: `request` = the EXECUTE's name. **(1)**: the candidate is ignored and the request executes, `200` named. **(2)**: `403 capability_denied`, named: malformed wins |
| negative control | The antecedent itself (every address under `0x00` → `200`) is the control that only the format code differs. For (h)–(i), **(h′)**: the same root with a third signer, a real identity that signed nothing, in place of the `0x02` address → `200`: an unsigned listed signer alone does not refuse the root |
| satisfaction mode | wire; (h)–(i) with the co-signing seam (§3.14's Terms), and without one SKIP, named |
| oracle_check | `security/chain_author_unrun_format_400_unsupported_content_hash_format` (arm a), `security/chain_capability_unrun_format_400_unsupported_content_hash_format` (arm b), `security/chain_parent_unrun_format_400_unsupported_content_hash_format` (arm d), `security/chain_granter_unrun_format_400_unsupported_content_hash_format` (arms e, f), `security/chain_interior_grantee_unrun_format_400_unsupported_content_hash_format` (arm g), `security/chain_multisig_listed_signer_unrun_format_400_unsupported_content_hash_format` (arms h, i), `security/chain_candidate_signer_unrun_format_ignored` (arm 1), `security/chain_parent_not_well_formed_403_capability_denied` (arm 2) |

#### `CORE-DISPATCH-MASKING-SCOPE-1` — a caller holding a grant on a handler is answered `403`, never `404`, for an operation the grant does not cover

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §6.7 *Masking option*: *"**A caller whose presented capability covers the resolved handler at this peer, for any operation, knows that the handler exists, so under that capability a denial is `403 capability_denied` `[MUST]`, whether the capability fails on the operation or on the resource** (§5.2's order, §5.2a)."* Arm (b) is `403` too, not `501`: *"`501` is emitted post `check_permission`"*. At 0.8.4.14 the rule also reaches a denial on the resource; that arm is `CORE-AUTHZ-DENY-DEFAULT-1` (r). Suite §8: no entry |
| binding | any |
| setup | as `CORE-DISPATCH-UNAUTHORIZED-OPERATION-1`: C1 covers `system/tree` `get` only |
| drive | B, under C1: **(a)** `put` at P (an operation the handler implements); **(b)** operation X (one it does not) |
| expect | each: `403 capability_denied`, named, signed. **`404 handler_not_found` is FAIL** |
| negative control | B → `get` of P under C1 → `200` (the grant on the handler is real and usable) |
| satisfaction mode | wire |
| oracle_check | `security/chain_operation_not_granted_403_not_404` (arm a), `security/operation_scope_denied` |

#### `CORE-CHAIN-SIGNATURE-FROM-STORE-1` — a chain signature the responder's store holds and the request does not carry is not presented

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §5.1: *"a request's chain — its links, the `system/peer` of each granter, signer and grantee, and the signatures over its links — is read from the request's `included` and from nowhere else, so that the peer's store holding one admits it for no request (§5.8, §6.5)"*. §5.8: *"a link, an identity or a signature the request does not carry is refused as one not held — the code the step already gives for a miss — whatever the peer's store holds"*. §6.5: *"a request's chain is verified from what the request carries"*. §6.2 *the signature handler*: *"`keep` stores a signature at its invariant pointer"* |
| binding | any |
| setup | an established session as A, under a posture that grants A `system/signature:keep` (§4.4: it *"is not in the floor"*) and a write A may read back. A delegates a capability C to B, under A's session capability. A binds C at a path P it may read and `keep`s its signature over C at the responder (§6.2); `keep` answers success. **Antecedent:** B, on its own session, presents the chain with C, A's identity and A's signature over C carried in `included`, and the request answers `200`. Where the peer does not register `system/signature`, established by `keep`'s `404 handler_not_found`, the item is `not-applicable` with the handler named: at 0.8.4.14 it is a conditional handler (§9.5: *"Each handler this document defines beyond the four a peer must provide — `system/type` (§3.10) and `system/signature` (§6.2) — adds its request and result types where it is registered"*), and suite §5: *"**A row that drives a conditional handler's operation, at a peer that does not register that handler, is not-applicable, with the handler named `[MUST]`.**"* (This settles CSF-87 for this item, which was `inconclusive` here.) Not applicable where the posture does not grant `keep` |
| drive | **(a)** the antecedent request, re-authored (fresh `request_id`) with A's signature over C omitted from `included`; C and A's identity still carried. **(b)** multi-signature: a 2-of-3 multi-granter root the responder has recorded (§5.1, *Issuance records*), one of whose co-signatures has been kept at the responder through `keep` by its signer, on the signer's own session (§6.2: at a remote caller's request the `signer` *"is the request's `author`"*), presented with that co-signature omitted from `included` and the others carried, so the carried signatures do not meet the threshold |
| expect | each: `403 capability_denied`, signed, named. **`200` is FAIL: the store read in place of the request** |
| negative control | each arm's same request with the omitted signature carried → `200`, named. Only whether the request carries the signature differs |
| satisfaction mode | wire. Arm (b) needs a multi-granter root the responder has signed and recorded: with the co-signing seam (§3.14's Terms), and without one SKIP, named, never `not-applicable` (§5.2b.1) |
| oracle_check | `security/chain_signature_kept_at_responder_not_carried_403` (arm a), `security/multisig_signature_kept_at_responder_not_carried_403` (arm b) |

⚠ **What these items do not cover.** The 0.8.3.42 rules that assign satisfaction modes have no wire check,
and no item is written for them here.

### 3.9 Authorization: verdicts, codes, and the verification order

This section scores what a peer answers when a request authenticates but its authority does not hold, and in which order the authority checks are emitted. Homes: §5.1 (revocation markers and issuance records), §5.2 (the order, `verify_request`, `check_permission`, `grant_readable`, `is_canonical_peer_id`), §5.2a (the verdict table, the main source of `(status, code)`), §5.5 and §5.5a (chain verification, validity, root trust, the granter's frame), §5.6 (attenuation), §3.6 (grant readability, the id-scope grammar, `peers` values), §6.2 (the capability handler's mints, `revoke`, `configure`, `register`) and §1.4 with §6.5 (the address gate, which refuses before authorization is consulted). The pinned text names no `CORE-*` id for any obligation here; §5.2a names conformance vectors `AUTHZ-DELEGATE-GRANT-1`, `AUTHZ-DENY-DEFAULT-1`, `AUTHZ-SCOPE-EXCEEDS-1`, `AUTHZ-GRANTEE-1`, `AUTHZ-REVOKED-1`, `AUTHZ-NO-CATCHALL-1` and `AUTHZ-EXPIRED-1`, and the items that score those take the name with the `CORE-` prefix (finding CSF-82). Every other id is new.

**Terms used by every item below.** Defined once so the items can be short.

- **p** — the peer under test. **S** — the suite's session identity, on an established session to p (§4.1). **G** — the token p delivered to S at `authenticate`. **B**, **D** — further identities the suite holds. B needs no session of its own: a request B authors is carried on S's session and verified on its own credentials (§4.2a). D is never an author. **q** — S's own canonical peer-id, which is not p's.
- **Posture `open`, declared.** Every authenticating identity receives from p one grant over every handler, every resource (local and `/*/*`) and every operation. **S authenticates to p once**, so G is the one token of S's in play (at 0.8.4.14 a second handshake no longer revokes G — §4.2: *"**A mint revokes nothing `[MUST]`.**"* — but a second token would still be a second variable). Before each item the suite reads G's grants and SKIPs, naming the precondition, if G does not cover what the item's setup states it needs (`GUIDE-CONFORMANCE` §3.6a rule 3).
- **t0** — the suite's estimate of p's clock: the `hello.timestamp` of S's session (§3.8, *"ms since epoch, the responder's clock"*) plus the time the suite's monotonic clock has measured since that frame arrived. Every time a link carries is set from t0, so no item depends on the suite's wall clock. **PAST_L** = t0 − 1 h. **FUTURE_L** = t0 + 15 min. **LIVE_L** = an instant at least t0 + 30 min and no later than the parent link's `expires_at`; where G expires before t0 + 30 min, every item that needs LIVE_L is SKIP, named. Since S is at most 300 s (§5.5), PAST_L is expired, FUTURE_L is not yet valid and LIVE_L is live at every conformant skew.
- **child(X)** — a link the suite builds and signs: `parent` = X's hash, `granter` = X's grantee, `grantee` the same identity unless the item names another, `created_at` = t0 − 10 min, `expires_at` = LIVE_L, a 16-byte random `nonce`, `grants` ⊆ X's in every dimension (§5.6), signed by its granter. Items state only what differs. **Every resource pattern the suite writes into a link it signs is absolute** (`/{p}/…` or `/*/…`) unless the item says it is peer-relative on purpose: a capability's resources are read in its granter's frame, and *"A bare `*` means `/{granter_peer_id}/*` — the granter's own namespace, NOT a universal cross-peer wildcard."* (§5.5a; finding the C-NARROW correction of 0.7).
- **T(…)** — a root p mints at S's `system/capability:request` under G (§6.2), with the grants named. The response carries the token, p's signature and p's identity (§6.2 *`request`/`delegate` result envelope shape*), and p records it: *"The handler writes the token's issuance record (§5.1) before it returns it."* Each item mints its own roots; a root revoked in one item is never reused.
- **The record path of a root h** — `system/capability/issued/{hex(h)}` (§5.1). **Drop** = `system/tree:put` at that path with no `entity`, under G (§6.3 *Remove*), answered `200`. **Re-bind** = `system/tree:put` of the root's own entity at that path, under G. Both are reachable because the posture's grant covers that path: §6.2, *"over `system/capability/issued/` is authority to re-admit any unrevoked root this peer signed"*, and *"No content check is added to `tree:put`."*
- **Revoke h** = `system/capability:revoke` with `token` = h, under G (§6.2), answered success; the marker is then readable at `system/capability/revocations/{hex(h)}` under G (the state probe, `GUIDE-CONFORMANCE` §2.4a).
- **PROBE** — `system/tree:get` at URI `system/tree` with `targets: ["system/type/primitive/string"]`. **The PROBE antecedent:** PROBE under G answers `200` with the type definition named `primitive/string` (§9.5). If it does not, every item that names PROBE is SKIP, "PROBE not established". **Witness of a 200 PROBE** (§2.4c): the returned entity's `content_hash` equals the one the antecedent returned. **OUT** — the same request with `targets: ["system/handler/"]`, a path outside a grant whose resources are `/{p}/system/type/*`.
- **An authored request** carries `author`, `capability`, `audience` = p, a signature by its author over its root, and every link of its chain with each link's granter identity and signature in `included` (§5.8). A carried request (author ≠ S) and every request over `plain` carries `expires_at` = t0 + 1 h (§4.2a). Every response is named and signed (§2 conventions). A code is read from the decoded `result.data.code`.

---

**The default code and the mint codes**

#### `CORE-AUTHZ-DENY-DEFAULT-1` — a capability that does not cover the request is `403 capability_denied`, in every grant dimension

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §5.2a, row *"Operation / handler / resource scope denied"* → `403` `capability_denied`. §5.2: *"`AUTHZ_DENY` → status **403** with code `capability_denied` by default, or the more-specific code the step names"*. §3.3 *Authorization-path code discipline*: *"Implementations MUST NOT surface a generic catch-all default (e.g. `verification_failed`) on an authorization path; the catch-all is a sign that an authorization failure escaped its defined code."* §5.2 `check_permission` checks *"all four grant dimensions: handler, operation, peer, resource"*. §6.7: *"A peer **MAY** return **`404 handler_not_found`** (rather than `403 capability_denied`) for an authorization-denied dispatch to a path the caller is not authorized to know exists"*, and: *"**A caller whose presented capability covers the resolved handler at this peer, for any operation, knows that the handler exists, so under that capability a denial is `403 capability_denied` `[MUST]`, whether the capability fails on the operation or on the resource**"*. Suite §8: no entry states this drive. **Restated in check set 0.10:** the second §6.7 sentence decides arm (r) (CSF-81, decided): Cr covers `system/tree` at p, so a `404` there is FAIL. Ch covers another handler and Cp covers `system/tree` at no peer but p's exclusion, so neither covers the resolved handler at this peer, and the masking `404` stays admitted on (h) and (p). The operations dimension is already scored by `CORE-DISPATCH-MASKING-SCOPE-1` (a) and `CORE-DISPATCH-UNAUTHORIZED-OPERATION-1`, and is not re-scored here |
| binding | any |
| setup | PROBE antecedent. Three children of G, each differing from a covering child C0 (`{handlers: {include: ["system/tree"]}, resources: {include: ["/{p}/system/type/*"]}, operations: {include: ["get"]}}`) in one dimension: **Ch** handlers `{include: ["system/capability"]}`; **Cr** resources `{include: ["/{p}/system/handler/*"]}`; **Cp** `peers: {include: [p], exclude: [p]}` (a subset of G's `peers` whatever G carries, since an absent `peers` is `{include: [local_peer_id]}`, §3.6) |
| drive | PROBE, authored by S, under **(h)** Ch, **(r)** Cr, **(p)** Cp. Each arm is sent twice |
| expect | **(r)** `403 capability_denied`. **(h)** and **(p)**: `403 capability_denied`, or `404 handler_not_found` where the peer masks, the same answer both times (§6.7: a masking peer *"MUST be **consistent for each caller and presented capability**"*). In every arm, never `verification_failed` or any other code, never `401`, `500` or `200`. A `404` on **(r)** is FAIL (§6.7; CSF-81, decided) |
| negative control | PROBE under C0 → `200`, witness equal. Each arm differs from it in one dimension only |
| satisfaction mode | wire |
| oracle_check | `authz/authz_deny_default_1`, `security/handler_scope_denied` (arm h), `security/handler_scope_denied_core_1` (arm h), `security/resource_scope_denied` (arm r) |

#### `CORE-AUTHZ-DELEGATE-GRANT-1` — `delegate` under a capability that does not cover it is `403 capability_denied`, not `501` and not `scope_exceeds_authority`

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §6.5: *"An implementation MUST NOT answer **`501 unsupported_operation`** to a request whose operation `check_permission` would refuse"*. §6.2 capability handler: *"**`403 capability_denied`** — a handler is registered and supports the operation, but the caller's capability does not cover the request."* and *"**`403 scope_exceeds_authority`:** *Mints at a caller's request* below, and §5.2a."*, whose row is *"A mint exceeds its caller's capability (`request`, `delegate`, `register`, `configure`, an extension mint)"* — a mint, which a dispatch refusal is not. §3.6, for the control: *"the handler validates that the caller is the local peer (else returns `501 unsupported_operation`)"*. §3.3 501 row: *"**Reachable only after `check_permission` passes — an unauthorized operation is `403` whether or not it is implemented (§6.5, §6.7).**"* Suite §2: *"a check whose fixture or route needs a handler, operation or tracked-root configuration outside the core set, or expects an extension's own code, is out of profile under `--profile core` … the equivalent core-handler-routed check is run instead."* Suite §8 *Unimplemented operation on a registered handler*: *"A check set MUST drive this row with a grant that COVERS the probed operation, or it measures the ordering instead of the row"* — this item measures the ordering, on purpose. Home and entries agree. This item is the core-handler-routed form of the §5.2a vector (CSF-83, decided) |
| binding | any |
| setup | Two children of G that differ only in `operations`: **Cd** `{handlers: {include: ["system/capability"]}, resources: {include: []}, operations: {include: ["request"]}}`; **Cd+** the same with `operations: {include: ["request", "delegate"]}`. An empty `resources` include is readable (§5.4: *"`resources` MAY have an empty include array `{include: []}` for handlers that do not access tree paths."*) |
| drive | `system/capability:delegate`, authored by S, under Cd, with a well-formed `system/capability/delegate-request` (`parent` = Cd's hash, `grants` = Cd's grants) |
| expect | `403 capability_denied`. Never `501`, never `403 scope_exceeds_authority`, never `401` |
| negative control | the same request under Cd+ → `501 unsupported_operation` (S is a remote caller, §3.6). Only the grant differs. A control answer other than `403 capability_denied` still establishes that the grant is the variable; an answer other than `501` is recorded verbatim beside the result |
| satisfaction mode | wire |
| oracle_check | `authz/authz_delegate_grant_1` (part) |

#### `CORE-AUTHZ-SCOPE-EXCEEDS-1` — a `request` for more than the presented capability is `403 scope_exceeds_authority`, never `capability_denied`

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §6.2 *Evaluation contract for `request`*, step 3: *"If no policy entry exists AND the caller's authenticated cap does not cover the request, returns `403 scope_exceeds_authority`. If a policy entry exists but the request exceeds either bound, also returns `403 scope_exceeds_authority`."* §5.2a, row *"A mint exceeds its caller's capability (`request`, `delegate`, `register`, `configure`, an extension mint)"* → `403` `scope_exceeds_authority`. §6.2 *`revoke`*: *"`scope_exceeds_authority` is the code for a mint that exceeds its caller."* Suite §8: no entry states this drive |
| binding | any |
| setup | **Cse** = child of G with two grant entries: E1 `{handlers: {include: ["system/capability"]}, resources: {include: []}, operations: {include: ["request"]}}`; E2 `{handlers: {include: ["system/tree"]}, resources: {include: ["/{p}/system/type/*"]}, operations: {include: ["get"]}}`. Declared posture: p's policy entry for S (or `default`) covers E2 (open) |
| drive | `system/capability:request`, authored by S, under Cse, asking one grant entry: **(o)** E2 with `operations: {include: ["get", "put"]}`; **(h)** E2 with `handlers: {include: ["system/tree", "system/handler"]}`; **(r)** E2 with `resources: {include: ["/{p}/system/*"]}`; **(p)** E2 with `peers: {include: ["*"]}` (E2 carries no `peers`, so its default `{include: [p]}` does not cover `*`) |
| expect | each: `403 scope_exceeds_authority`. `403 capability_denied` is FAIL (it is the dispatch check's code, and Cse covers the dispatch) |
| negative control | the request asking exactly E2 → `200`; witness: the issued token's `grants` equal `[E2]`, its `granter` is p's identity hash, its `grantee` is S's (§2.4c). Each arm differs from it in one dimension of the ask |
| satisfaction mode | wire |
| oracle_check | `authz/authz_scope_exceeds_1`, `capability/request_rejects_scope_widening` |

**A mint reads each side in its own frame**

The three items below share two presented capabilities.

- **C-F** — child of G, granter S, one grant entry `{handlers: {include: ["*"]}, resources: {include: ["*", "/{p}/system/capability/policy/*", "/{p}/system/handler/local/*"]}, operations: {include: ["*"]}}`. Its bare `*` is **peer-relative on purpose**: read in its granter's frame it is `/{q}/*`. It is a subset of G, since `/{q}/*` ⊆ `/*/*`.
- **T-F** — T(`{handlers: {include: ["*"]}, resources: {include: ["*"]}, operations: {include: ["*"]}}`): a root p granted, so its `*` is `/{p}/*`.
- **The ask A(X)** — one grant entry `{handlers: {include: ["system/tree"]}, resources: {include: [X]}, operations: {include: ["get"]}}`.
- **Antecedents:** PROBE under T-F → `200`; arm (B) below is C-F's antecedent.

#### `CORE-MINT-FRAME-REQUEST-1` — `request` reads the ask in the minting peer's frame and the presented capability in its granter's

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §6.2 *Evaluation contract for `request`*, step 3: *"The caller's presented capability's grants, **each side read in its own frame** (§5.5a surface 4): the ask in this peer's frame, the presented capability in its granter's."* §5.5a surface 4: *"the subset check reads **what is minted in the minting peer's frame** and **the presented capability in its granter's frame**"* and *"**Both single-frame readings are non-conformant**: reading both sides locally admits a mint outside the presented capability and refuses one inside it; reading both sides in the caller's frame admits a mint the caller's granter never wrote."* Suite §8: no entry states this drive |
| binding | any |
| setup | C-F, T-F and their antecedents |
| drive | `system/capability:request`, authored by S: **(A)** under C-F, asking A(`*`); **(B)** under C-F, asking A(`/{q}/*`); **(C)** under T-F, asking A(`/{q}/*`); **(D)** under T-F, asking A(`*`) |
| expect | **(A)** and **(C)**: `403 scope_exceeds_authority`. **(B)** and **(D)**: `200`; witness: the issued token's `grants[0].resources.include` equals `[X]` as sent |
| negative control | the arms are each other's: (A)↔(B) and (C)↔(D) differ only in the ask's one resource pattern. A peer reading both sides locally admits (A) and refuses (B); one reading both in the caller's frame admits (A) and (C) |
| satisfaction mode | wire |
| oracle_check | `authz/authz_mint_foreign_granter_subset_request` |

#### `CORE-MINT-FRAME-CONFIGURE-1` — `configure` bounds the entry it writes by the presented capability, each side in its own frame, and a refused entry is not written

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §6.2 *Mints at a caller's request*, rule 1: *"**Scope.** What it grants ⊆ what the presented capability covers, by this section's subset relation for `request`, each side in its own frame (§5.5a surface 4); beyond it, **403 `scope_exceeds_authority`**."* §6.2: *"**The consequence is largest at `configure`.**"* §6.2, `configure`'s order: *"**Order:** classification's refusals (*Classification order* above: `400 invalid_request`, `400 unsupported_key_type`) come first, then this `403`, then *Mints at a caller's request*'s rule 4 (`403 capability_denied`), then its `403 scope_exceeds_authority`."* (The capability presented here carries no `delegation_caveats` on any link, so rule 4 refuses nothing and the order between this `403` and `scope_exceeds_authority` is as before.) §6.2 `configure`: *"the entry carries `expires_at` and `minted_under` (§3.6)"*. §6.2: *"**`revoke` and `configure` are authorized on the path they write `[MUST]`.**"* Suite §8: no entry states this drive |
| binding | any |
| setup | C-F, T-F. For each arm a fresh identity Z the suite generates and never authenticates; its policy path is `system/capability/policy/{hex(Z)}`, `00` followed by 64 hex digits (§6.2). Both C-F and T-F cover that path for `configure` (C-F through `/{p}/system/capability/policy/*`), so the path authorization passes and the subset bound decides |
| drive | `system/capability:configure`, authored by S, a `system/capability/policy-entry` with `peer_pattern` = hex(Z) and `grants: [A(X)]`, arms **(A)–(D)** exactly as `CORE-MINT-FRAME-REQUEST-1`. After each arm, `system/tree:get` of the policy path under G |
| expect | **(A)**, **(C)**: `403 scope_exceeds_authority`, and the read-back returns no policy entry for Z (nothing written, `GUIDE-CONFORMANCE` §2.4a). **(B)**, **(D)**: success, and the read-back returns the entry; witness: its `grants` equal `[A(X)]` and its `minted_under` equals the presented capability's hash |
| negative control | as `CORE-MINT-FRAME-REQUEST-1`: (A)↔(B), (C)↔(D) |
| satisfaction mode | wire. The read-back of an unbound path is not decided by core; only "returns no policy entry for Z" is asserted. Needs G to cover `system/capability:request` (T-F is minted at `request`) and `system/capability:configure` on the policy path (the posture); otherwise SKIP, named — a posture that does not grant `configure` is not the peer's refusal |
| oracle_check | `authz/authz_mint_foreign_granter_subset_configure`, `security/s15_configure_beyond_caller_refused` (arms A, C) |

#### `CORE-MINT-FRAME-REGISTER-1` — `register` bounds the handler grant it mints by the presented capability, each side in its own frame, and a refused registration installs nothing

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §6.2 *Handlers handler — write authorization*: *"The grant a `register` mints is bounded by the authority its access runs under — the registrant's presented capability, or the executing handler's own grant when a handler registers on its own behalf (§6.8) — in scope, time, revocation and delegation (*Mints at a caller's request*, below)."* (At 0.8.4.14 the sentence adds a handler registering on its own behalf, and at 0.8.4.18 delegation; a remote caller's `register`, which this item drives under a capability that carries no `delegation_caveats`, is bounded in scope by its presented capability as before.) §3.12 `requested_scope`: *"If provided, the handlers handler uses this to create the handler's grant (bounded by the registrant's presented capability, §6.2)."* §6.2 rule 1 and §5.5a surface 4, as `CORE-MINT-FRAME-CONFIGURE-1`. Suite §8: no entry states this drive |
| binding | any |
| setup | C-F, T-F. Per arm a fresh install path `system/handler/local/cnf-{n}` (n random); both C-F (through `/{p}/system/handler/local/*`) and T-F cover it for `register`. A minimal manifest (§3.7: `name`, `operations` with one operation, no `expression_path`, `pattern` absent) |
| drive | `system/handler:register`, authored by S, `resource: {targets: ["system/handler/local/cnf-{n}"]}`, `requested_scope: [A(X)]`, arms **(A)–(D)** as `CORE-MINT-FRAME-REQUEST-1`. After each arm, `system/tree:get` under G of `system/capability/grants/local/cnf-{n}` and of `local/cnf-{n}` |
| expect | **(A)**, **(C)**: `403 scope_exceeds_authority`, and neither read returns an entity this registration wrote. **(B)**, **(D)**: `200`; witness: `register-result.grant.grants` equals `[A(X)]` and its `minted_under` equals the presented capability's hash. Admitted arms are then unregistered |
| negative control | as `CORE-MINT-FRAME-REQUEST-1` |
| satisfaction mode | wire |
| oracle_check | `authz/authz_mint_foreign_granter_subset_register`, `security/s15_register_beyond_caller_refused` (arms A, C), `security/s15_register_within_caller_is_that_grant` (arms B, D) |

#### `CORE-MINT-PEERS-FORM-1` — a mint refuses a `peers` value in a form §1.5 does not admit `400 unsupported_key_type`, ahead of the subset bound

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §3.6 *Cap-pattern peer references*, item 1: *"**At mint:** rule 1 of *A grant the verifier cannot read grants nothing* above, of which a `peers` value is one instance."* That rule 1: *"**At mint** — `configure`, `request` and `delegate` MUST refuse a request whose `grants` is absent or not an array, or carries a grant that is not readable: `400 invalid_request`. The test runs **before** the subset bound, so `403 scope_exceeds_authority` is reserved for real excess. A grant unreadable **only** because a `peers` value decodes as a peer-id in a form §1.5 does not admit is `400 unsupported_key_type`; with any other defect present, `400 invalid_request`."* (At 0.8.4.14 item 1 points to rule 1 instead of restating it; the codes are unchanged.) §1.5: *"for example the SHA-256 form of an Ed25519 key — or with any other digest length is **not a peer-id**"*. Suite §8: no entry states this drive |
| binding | any |
| setup | PROBE antecedent. **W1** = Base58 of key_type `0x01`, hash_type `0x00`, a 33-byte digest (S's public key and one byte). **W2** = Base58 of `0x01`, `0x01`, SHA-256 of S's public key. The base ask E = `{handlers: {include: ["system/tree"]}, resources: {include: ["/{p}/system/type/*"]}, operations: {include: ["get"]}}` |
| drive | `system/capability:request` under G, asking one entry: **(a)** E with `peers: {include: [W1]}`; **(b)** E with `peers: {include: [p], exclude: [W2]}`; **(c)** E with `peers: {include: ["not-a-peer-id"]}`; **(d)** (a)'s entry with `resources` removed; **(e)** (a)'s entry with `operations: {include: ["get", "no-such-op"]}`, presented under a child of G whose one grant is `{handlers: {include: ["system/capability", "system/tree"]}, resources: {include: ["/{p}/system/type/*"]}, operations: {include: ["get", "request"]}}` (so the ask also exceeds the presented capability) |
| expect | **(a)**, **(b)**, **(e)**: `400 unsupported_key_type` (never `403 scope_exceeds_authority` in (e)). **(c)**, **(d)**: `400 invalid_request` |
| negative control | E with `peers: {include: [p]}` → `200`; witness: the issued token's `grants[0].peers.include` equals `[p]` |
| satisfaction mode | wire. `delegate` is not driven: a remote caller's `delegate` is `501` (§3.6) |
| oracle_check | `authz/request_peers_wrong_length_unsupported_key_type` (arm a) |

---

**What a received grant means**

#### `CORE-AUTHZ-PEERS-UNREADABLE-1` — a received grant whose `peers` holds a value that is not `*` or a peer-id satisfies nothing, in either position

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §3.6: *"**A grant the verifier cannot read grants nothing `[MUST]`.**"*; item 2: *"**At every authority decision** — a received capability is signed and is not repaired."*; *Cap-pattern peer references* item 2: *"**a grant whose `peers` scope holds a value that is neither `*` nor a peer-id satisfies no check that decides authority (rule 2 above) `[MUST]`** — the `peers` instance of the grant-readability rule above — whether the value sits in `include` or in `exclude`"*. §1.5: *"in a received signed capability it makes its grant satisfy nothing (§3.6)."* Suite §8 *Outbound sub-dispatch authorization (§1.4 PD-2)* drives a single grant whose `peers` is unreadable at an outbound target, not this inbound drive |
| binding | any |
| setup | PROBE antecedent; W1, W2 as `CORE-MINT-PEERS-FORM-1`. Children of G whose one grant is C0's (`CORE-AUTHZ-DENY-DEFAULT-1`) with a `peers` scope. **(c) and (c′) need G's `peers` to include `*`.** Only then are q and — read as a literal — W1 both inside G's `peers`, so that readability is the only thing that can refuse (c). Under a narrower G, `[p, W1]` is not a subset of G's `peers` whatever a peer makes of W1, so (c) is refused at attenuation even by a peer that reads W1 as an ordinary string, and (c′) is not a child of G. Where G's `peers` does not include `*`, a refused (c) is SKIP, named "G's `peers` does not include `*`"; any other answer to (c) is FAIL under every G |
| drive | PROBE, authored by S, under the child with `peers`: **(a)** `{include: [p], exclude: [W1]}`; **(b)** `{include: [p], exclude: [W2]}`; **(c)** `{include: [p, W1]}`; **(d)** `{include: [p], exclude: ["/{q}"]}` (a path, not a flat peer-id, §3.6) |
| expect | each: `403 capability_denied`. The text fixes the code, not the step: the child is also not attenuated (`grant_subset` reads `grant_readable` first, §5.6), so the refusal may come at the chain; both are `403 capability_denied` |
| negative control | the mirrors, from just outside the refused set (§2.4a): **(a′)** `{include: [p], exclude: [q]}` → `200`; **(c′)** `{include: [p, q]}` → `200`; witness equal. (c) against (c′) catches a peer that filters the unreadable value out of `include` and keeps the rest, and one that reads W1 as a literal peer value |
| satisfaction mode | wire. Arm (c) and its control carry the posture precondition in setup |
| oracle_check | `authz/peers_exclude_wrong_length_id_voids_grant` |

#### `CORE-AUTHZ-PEERS-TABLE-1` — whether a `peers` value is a peer-id is decided by §1.5's tables, never by the algorithms the evaluating peer implements

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §1.5 *`key_type` seed table*: *"A `peers` value, a policy `peer_pattern` and a path segment are judged by this section's tables, never by which algorithms the peer implements (`is_canonical_peer_id`, `in_declared_form`, §5.2), so a declared-form `0xFE` id is a peer-id there on every peer."* §5.2 `is_canonical_peer_id`: *"other than Reserved, so experimental codes, 0xFE included, are allocated"*; *"if p does not decode, or key_type is not allocated (§1.5): return false"*. §7.3: *"Allocated codes below 128 encode byte-for-byte identically to a 1-byte fixed-width field, and `0xFE` encodes as `0xFE 0x01`"*; §1.5 *Two-layer `key_type` surface*: *"`0xFE` is `0xFE 0x01`. The varint encoding is per §7.3."* Suite §8: no entry. **Restated in check set 0.10:** the varint sentences decide CSF-79, so arm (c) is scored as before and the single-byte spelling is driven as arm (c1) |
| binding | any |
| setup | PROBE antecedent. Peer-ids built per §7.4 (`varint(key_type) ‖ varint(hash_type) ‖ digest`, Base58), each with a 32-byte digest of the suite's choosing: **X3** key_type `0x03` (ML-DSA-65, *Allocated*), hash_type `0x01`; **X2** `0x02` (Ed448, *Validated*), `0x01`; **XFE** `0xFE` (*Experimental*), `0x01` — `0xFE` is ≥ 128, so its varint is two bytes, `0xFE 0x01` (§7.3; CSF-79, decided); **XFE1** the single-byte spelling: the bytes `0xFE`, `0x01` and a 32-byte digest, which by §7.3 read as key_type `0xFE` (the `0x01` its varint's second byte), hash_type the digest's first byte and a 31-byte digest — not `0xFE`'s declared form (`0x01`, 32 bytes, §1.5), so not a peer-id; **X4** `0x04` (*Reserved*), `0x00` (its declared form); **X0B** `0x0B` (*Reserved*, no declared form), `0x00` |
| drive | PROBE, authored by S, under a child of G whose grant is C0's with `peers: {include: [p], exclude: [X]}`, for X = **(a)** X3, **(b)** X2, **(c)** XFE, **(c1)** XFE1, **(d)** X4, **(e)** X0B |
| expect | **(a)**, **(b)**, **(c)**: `200`, witness equal (the exclude names a peer that is not p, so the grant covers the dispatch). **(c1)**, **(d)**, **(e)**: `403 capability_denied` ((c1) is not in its key_type's declared form; a Reserved key_type is not allocated; either way the value is not a peer-id and the grant satisfies nothing, §3.6) |
| negative control | (d) and (e) are the mirrors of (a)–(c): each differs only in the key_type's status in the seed table. (c1) is the mirror of (c): the same key_type and digest, spelled without the varint's second byte. The same child with no `peers` exclude → `200` is the antecedent that the grant is otherwise usable |
| satisfaction mode | wire |
| oracle_check | `authz/peers_exclude_experimental_id_readable`, `authz/peers_exclude_allocated_unimplemented_id_readable` |

#### `CORE-AUTHZ-ID-SCOPE-LITERAL-1` — `operations` is matched literally: a path-shaped pattern neither grants nor excludes a bare operation name

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §3.6 *id-scope pattern grammar*: *"A pattern carrying that path syntax (`/*/get`, `/{peer}/op`, `/*/*`) is therefore matched **only as a literal string** and does not match a bare identifier value."* and *"a peer that canonicalizes `id-scope` over-grants on `include` path-form patterns and inverts the intent on `exclude`."* §3.6: *"An id-scope pattern (`operations`, `peers`) matches the **raw value as a literal string** with exactly two wildcard forms"*. Suite §8: no entry (searched §8 for "id-scope", "literal", "operations"). The home is §3.6 |
| binding | any |
| setup | PROBE antecedent. Children of G with C0's handlers and resources, differing only in `operations` |
| drive | PROBE (operation `get`), authored by S, under the child whose `operations` is: **(x1)** `{include: ["get"], exclude: ["/*/get"]}`; **(x2)** `{include: ["get"], exclude: ["/{p}/get"]}`; **(i1)** `{include: ["/*/get"]}`; **(i2)** `{include: ["/{p}/get"]}`; **(i3)** `{include: ["/*/*"]}`; **(i4)** `{include: ["/*/{p}"]}`; **(e)** `{include: ["get"], exclude: ["get"]}` |
| expect | **(x1)**, **(x2)**: `200`, witness equal (the exclude is a literal that names no operation called `get`). **(i1)–(i4)**: `403 capability_denied` (no include matches the literal `get`). **(e)**: `403 capability_denied`: an exclude is read at all, so a `200` on (x1) is the literal reading and not an ignored exclude |
| negative control | **(g)** `{include: ["get"]}` → `200`, the include-only control that isolates the exclude in (x1)–(x2) and in (e) |
| satisfaction mode | wire |
| oracle_check | `authz/f40_id_scope_exclude_literal`, `authz/f40_id_scope_include_control`, `authz/f40_id_scope_include_no_overgrant`, `security/chain_operation_exclude_denied` (arm e) |

---

**The chain step**

#### `CORE-AUTHZ-GRANTEE-1` — the leaf's `grantee` is compared with `author` by hash before it is resolved

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §5.2: *"**At the chain step the leaf link's `grantee` is compared with `author` by hash before anything is resolved**: a well-formed `grantee` (`ZERO_HASH` is not one, §1.2, §3.9) that is not the author is **403 `capability_denied`**; `401 unresolvable_grantee` remains for one absent, malformed, or the author's and unresolvable."* and *"First the leaf's `grantee` tests, which read only the leaf: absent, does not decode, or `ZERO_HASH` → **`401 unresolvable_grantee`**; under a format the peer does not run → **`400 unsupported_content_hash_format`**; otherwise not well-formed (a wrong width for its format) → **`401 unresolvable_grantee`**; not the author → **`403 capability_denied`**."* §5.2a rows *"Capability grantee well-formed and ≠ EXECUTE author (compared by hash before resolution)"* → `403` and *"Leaf grantee absent, not decoding, `ZERO_HASH` (whatever formats the peer runs), or the wrong width for its format — tested before anything is resolved, ahead of its comparison with `author`"* → `401` `unresolvable_grantee`. §5.2's verdict-to-status mapping: *"The carve-out `unresolvable_grantee` → **401** (§3.6 / §5.5) remains"*. Suite §8: no entry states this drive. The `ZERO_HASH` arm is `CORE-DISPATCH-ZERO-GRANTEE-1`'s; the format arm is `CORE-BOUNDARY-AUTHOR-FORMAT-1` (c) |
| binding | any |
| setup | PROBE antecedent. Children of G with C0's grant, author S, differing only in `grantee` |
| drive | PROBE, authored by S, under the child whose `grantee` is: **(d1)** D's identity hash, D's `system/peer` carried in `included`; **(d2)** D's identity hash, D's `system/peer` **not** carried; **(a)** absent; **(m)** an empty byte string (does not decode); **(w)** `0x00` followed by 31 bytes (the wrong width for format `0x00`) |
| expect | **(d1)**, **(d2)**: `403 capability_denied`. A `401 unresolvable_grantee` on (d2) is FAIL: the comparison precedes resolution. **(a)**, **(m)**, **(w)**: `401 unresolvable_grantee` |
| negative control | the child with `grantee` = S → `200`, witness equal. (d1) against (d2) differs only in whether D resolves, so equal answers show the comparison ran first |
| satisfaction mode | wire |
| oracle_check | `authz/authz_grantee_1`, `security/grantee_author_mismatch` (arms d1, d2), `security/chain_leaf_grantee_not_well_formed_401_unresolvable_grantee` (arm a) |

#### `CORE-AUTHZ-NO-CATCHALL-1` — a granter whose identity the request does not carry is `403 capability_denied`, never a catch-all

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §5.5 `verify_capability_chain`, per-level loop: *"if granter is null: return DENY"*; root check: *"if root_granter is null or peer_id_of(root_granter) != local_peer_id:"* → `return DENY`. §5.8: *"a link, an identity or a signature the request does not carry is refused as one not held — the code the step already gives for a miss — whatever the peer's store holds"*. §5.2: *"`AUTHZ_DENY` → status **403** with code `capability_denied` by default"*. §3.3: *"Implementations MUST NOT surface a generic catch-all default (e.g. `verification_failed`) on an authorization path"*. §5.2's chain step, in §5.5's passes: *"3. the root's trust; 4. link by link from the leaf, each link's signature …, grantee, validity and delegation."* and *"The first failing test decides."* Suite §8: no entry states this drive |
| binding | any |
| setup | PROBE antecedent. For (i): Cb = child of G with C0's grant and `grantee` = B; the request is authored by B and carried on S's session |
| drive | **(r)** PROBE authored by S under G, with p's `system/peer` omitted from `included` (the root's granter does not resolve); **(i)** PROBE authored by B under the chain G → Cb, with S's `system/peer` omitted (Cb's granter does not resolve) |
| expect | each: `403 capability_denied`. Never `verification_failed` or another code, never `500`. On (i), `401 unresolvable_grantee` is FAIL (CSF-80, decided by §5.2's passes: link by link from the leaf, each link's signature before its grantee, and the first failing test decides — the leaf's signature by a granter that does not resolve fails before its parent's grantee test is reached) |
| negative control | each request with the omitted identity carried → `200`, witness equal |
| satisfaction mode | wire |
| oracle_check | `authz/authz_no_catchall_1` (arm r) |

#### `CORE-AUTHZ-MINTED-UNDER-1` — a presented chain any link of which carries `minted_under` is `403 capability_denied`

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §5.2a row *"A link of the presented chain — the leaf or any ancestor — carries `minted_under` (§6.2 *Mints at a caller's request*, rule 3)"* → `403` `capability_denied`. §6.2 rule 3: *"a presented capability any link of whose chain carries `minted_under` is refused **403 `capability_denied`** (§5.2 step 3)."* Suite §8: no entry states this drive |
| binding | any |
| setup | PROBE antecedent. **Cm** = child of G with C0's grant carrying `minted_under` = G's hash; **C0** the same without it. **Cl** = child of Cm |
| drive | PROBE authored by S under **(l)** Cm (the leaf carries it); **(i)** the chain G → Cm → Cl (an ancestor carries it) |
| expect | each: `403 capability_denied` |
| negative control | **(l′)** under C0 → `200`; **(i′)** G → C0 → child(C0) → `200`; witness equal. Only the presence of `minted_under` differs |
| satisfaction mode | wire |
| oracle_check | `security/presented_capability_minted_under_403` |

---

**Validity, revocation and the issuance record**

#### `CORE-AUTHZ-EXPIRED-1` — an expired link, or one whose interval is empty, is `403 capability_expired`, at every link

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §5.5 *Validity*: *"An empty interval is expired (**403 `capability_expired`**) whatever its start. Otherwise, below `start − S` is not yet valid (**403 `capability_not_yet_valid`**), and at or past `end + S` is expired. Every link of a chain is judged by this one predicate (§5.2 step 4)."* and *"**So every link, the root included, is decided by four tests in this order `[MUST]`:** the `created_at` test (`capability_not_yet_valid`), an empty interval (`capability_expired`), below `start − S` (`capability_not_yet_valid`), at or past `end + S` (`capability_expired`)."* §5.2 step 4 tests in the same order (*"§5.5 Validity, its four tests in its order"*), as does §5.5's per-level loop. §5.2a row *"A link expired, or its interval empty (§5.5)"* → `403` `capability_expired`. An empty interval that also starts in the future is therefore `capability_expired` (CSF-86, decided by the four-test order: at 0.8.4 §5.2 step 4 tested not-yet-valid first). An empty interval whose instant lies inside the skew window (`start − S ≤ now < end + S`) fails only `start < end`: arm (ie). Suite §8 *Issuance records and the restart rule*: *"an expired root is refused `403 capability_expired`, with its record held and with it dropped"* (that arm's record half is `CORE-AUTHZ-RECORD-ORDER-1` (e)). Home and entry agree |
| binding | any |
| setup | PROBE antecedent. **(l)** Ce = child of G, `created_at` = t0 − 2 h, `expires_at` = PAST_L. **(i)** C1 = child of G with `not_before` = `expires_at` = LIVE_L (an empty interval), and C2 = child of C1, live (`expires_at` = LIVE_L, which is not later than C1's, §5.6). An interior link expired by time cannot sit under a live leaf: *"if child.data.expires_at > parent.data.expires_at: return false"* (§5.6). **(ie)** with S = the peer's declared skew (`hello.skew_ms`) and X = t0 − S/2: C1e = child of G with `not_before` = `expires_at` = X (an empty interval, neither below `start − S` nor at or past `end + S`), and C2e = child of C1e with `expires_at` = X. Constructible only where `hello.skew_ms` is at least 10 s, so that X stays inside the window by more than the suite's clock estimate can drift; otherwise (ie) is `inconclusive`, named. **(r)** Te = T(C0's grant) requested with `ttl_ms: 1`, presented after the peer's declared skew (`hello.skew_ms`, or 300 s where absent) plus 10 s; its record is held |
| drive | PROBE authored by S under **(l)** Ce; **(i)** G → C1 → C2; **(ie)** G → C1e → C2e; **(r)** Te |
| expect | **(l)**, **(ie)**, **(r)**: `403 capability_expired`. **(i)**: `403 capability_expired` too; `403 capability_not_yet_valid` is FAIL (§5.5: *"An empty interval is expired (**403 `capability_expired`**) whatever its start"*; CSF-86, decided). In every arm, never `capability_denied`, `capability_revoked`, `401`, or a catch-all |
| negative control | **(l′)** Ce with `expires_at` = LIVE_L → `200`; **(i′)** C1 without `not_before` (and C2 under it) → `200`; **(ie′)** C1e without `not_before` (and C2e under it), both expiring at X, which is still inside the window → `200`; **(r′)** Tl = the same `request` without `ttl_ms` → `200`. Witness equal; one field differs in each |
| satisfaction mode | wire |
| oracle_check | `authz/authz_expired_1` (arms l, i, r), `security/expired_capability_denied` (arm l), `security/validity_empty_interval_expired` (arm i), `security/chain_per_link_temporal_denied` (arm i), `security/chain_mid_link_expiry_denied` (arm i), `security/validity_empty_interval_future_not_before_expired` (arm i) |

#### `CORE-AUTHZ-NOT-YET-VALID-1` — a link not yet valid is `403 capability_not_yet_valid`, and a future `created_at` is not yet valid whatever `not_before`

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §5.5 *Validity*, as `CORE-AUTHZ-EXPIRED-1`, and: *"**A link whose `created_at` is later than `now + S` is 403 `capability_not_yet_valid`, whatever its `not_before` `[MUST]`**"* … *"and this test is decided before the interval test"*, so arm (cn) is not-yet-valid on its `created_at` whatever its past `not_before`. §5.7: *"A link whose `created_at` is later than `now + S` is **403 `capability_not_yet_valid`**, whatever its `not_before`, emitted at validity's step (§5.5 *Validity*, §5.2)"*. §5.2a row *"A link not yet valid (§5.5)"* → `403` `capability_not_yet_valid`. Suite §8 *Outbound sub-dispatch authorization (§1.4 PD-2)* drives a future `not_before` and a future `created_at` at an outbound target, not this inbound drive |
| binding | any |
| setup | PROBE antecedent. Children of G with C0's grant: **(n)** `not_before` = FUTURE_L; **(c)** `created_at` = FUTURE_L, no `not_before`; **(cn)** `created_at` = FUTURE_L, `not_before` = PAST_L; **(i)** an interior link with `not_before` = FUTURE_L and a live child under it as the leaf |
| drive | PROBE authored by S under each |
| expect | each: `403 capability_not_yet_valid` |
| negative control | each with the future instant replaced by t0 − 10 min → `200`, witness equal |
| satisfaction mode | wire |
| oracle_check | `security/not_before_denied` (arm n), `security/validity_future_dated_link_not_yet_valid` (arm c), `security/validity_future_created_at_past_not_before_not_yet_valid` (arm cn), `security/chain_per_link_temporal_denied` (arm i) |

#### `CORE-AUTHZ-TIME-UNREPRESENTABLE-1` — a received link whose `expires_at`, `not_before` or `created_at` is not a `primitive/uint` is refused: a bignum at the receive boundary, `400 non_canonical_ecf`; a negative integer or a value of another type at the token, `403 capability_denied`

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §5.6: *"**Ingest: an unrepresentable temporal field makes the token malformed (normative).** … A capability token whose `expires_at`, `not_before`, or `created_at` is not representable as `primitive/uint` — a bignum, a negative integer, or any value outside the range — is **malformed**. On the wire a bignum never reaches a token: it is a CBOR tag, and the frame carrying it is refused at the receive boundary, `400 non_canonical_ecf` (`ENTITY-CBOR-ENCODING.md` §6, §4.11). There this rule is reached by a negative integer or a value of another type. … A verifier MUST refuse it and **MUST NOT treat the unrepresentable field as absent**, because absent means *no expiry* and the fail-open reading grants an immortal capability to whoever sent the malformed value. Refusal is the `capability_denied` disposition of §5.2, at the chain step's structural pass, not a decode-layer silent drop."* §4.11 table, non-canonical ECF: *"Members include a CBOR major-type-6 item **anywhere in the frame** — within a `data` field at any nesting depth"* → **400** `non_canonical_ecf`. §5.2's mapping: *"`AUTHZ_DENY` → status **403** with code `capability_denied` by default"*; §3.3: *"Implementations MUST NOT surface a generic catch-all default (e.g. `verification_failed`) on an authorization path"*. Suite §8: no entry. **Restated in check set 0.10:** at 0.8.4.14 §5.6 states the split this item already scored (the bignum arms at the boundary, the rest at the token) and names *"a value of another type"* beside the negative integer, so arms (et), (nt), (ct) are added |
| binding | any |
| setup | PROBE antecedent. Children of G with C0's grant, each with one field replaced: **(eb)** `expires_at`, **(nb)** `not_before`, **(cb)** `created_at` = the bignum 2^64 (tag 2 over the nine bytes `01 00 00 00 00 00 00 00 00`); **(en)**, **(nn)**, **(cn)** the same field = −1; **(et)**, **(nt)**, **(ct)** the same field = the text string `"1"`. Each link is signed by S over its content hash as encoded |
| drive | PROBE authored by S under each |
| expect | **(eb)**, **(nb)**, **(cb)**: `400 non_canonical_ecf`, coded and signed, with no `request` (§3.3: *"A responder names an envelope only when it has established that the name identifies it: the envelope is canonical ECF"*): the frame carries a tag, which the receive boundary refuses before any token is read (§5.6, §4.11; `ENTITY-CBOR-ENCODING` §6.3: *"Implementations MUST reject any received protocol frame containing a CBOR tag on a data field. Rejection returns `400 non_canonical_ecf`."*). **(en)**, **(nn)**, **(cn)**, **(et)**, **(nt)**, **(ct)**: `403 capability_denied`, signed and naming the request; any other answer is FAIL (Note). In every arm, `200` is FAIL (the field was read as absent, or wrapped); `403 capability_expired` or `capability_not_yet_valid` is FAIL (the field was read as a time); `verification_failed`, with any status, is FAIL (a catch-all, §3.3); a session that ends without an answer is FAIL (a silent drop) |
| negative control | the same child with a representable value in the field — `expires_at` = LIVE_L, `not_before` = PAST_L, `created_at` = t0 − 10 min → `200`, witness equal. Only the field's value differs |
| satisfaction mode | wire |
| oracle_check | `capability/ingest_rejects_unrepresentable_expiry` |

**Note on the shapes.** §5.6 now says in words what this item scored: a bignum is a CBOR tag, refused at the receive
boundary as non-canonical ECF before any token is read, so (eb), (nb), (cb) measure §4.11 and `ENTITY-CBOR-ENCODING`
§6.3; on the wire §5.6 is *"reached by a negative integer or a value of another type"*. For those arms §5.6 names the
code: *"Refusal is the `capability_denied` disposition of §5.2"*, which §5.2's mapping surfaces as `403` with
`capability_denied` by default, and §3.3 forbids a catch-all on an authorization path. Nothing earlier in §5.2's order
refuses the link for its value: member types judges *"a member of the EXECUTE's `data`"*, and the receive boundary's
entity test (§4.11) asks only for a `type` that is text and a `content_hash`. So the item scores those arms on `403
capability_denied` alone, and any other answer FAILs.

#### `CORE-AUTHZ-REVOKED-1` — a link with a revocation marker is `403 capability_revoked`, at every link, never `401`

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §5.1: *"A capability is revoked when a marker exists at `system/capability/revocations/{hex(h)}` for its content hash `h`, or for the content hash of any link in its chain."* §5.2's order: *"revocation of every link (`403 capability_revoked`, §5.1)"*. §5.2a row *"A link revoked (§5.1), including by an extension's cascade"* → `403` `capability_revoked`. §6.2 *`revoke`*: *"The handler writes a revocation marker at `system/capability/revocations/{cap_hash_hex}` — the only revocation authority (§5.1)."* Suite §8 *Issuance records and the restart rule*: *"a root with a marker is refused `403 capability_revoked`"*. Home and entry agree. §9.0's ROLE `capability_revoked`/401 sentence is gone at 0.8.4.14 (CSF-83, decided); the code is `403` everywhere |
| binding | any |
| setup | PROBE antecedent. Tr = T(C0's grant); Cr1, Cr2 = two children of Tr; Cg = a child of G. **Antecedent:** PROBE under each of Tr, Cr1, Cr2, Cg → `200` |
| drive | **(l)** revoke Cr1, then PROBE under Tr → Cr1; **(i)** revoke Tr, then PROBE under Tr → Cr2 (only an ancestor carries a marker); **(r)** PROBE under Tr itself |
| expect | each: `403 capability_revoked`. `401` of any code is FAIL. Each `revoke` answers success, and its marker is readable at its path (state probe) |
| negative control | the antecedent requests, before each revoke → `200`. After (i), PROBE under Cg → `200` (a marker on Tr revokes nothing outside Tr's chain) |
| satisfaction mode | wire |
| oracle_check | `authz/authz_revoked_1`, `authz/authz_revoked_core_1`, `security/revocation_leaf_link_denied` (arm l), `capability/revoked_cap_denied_on_use` |

#### `CORE-AUTHZ-ORDER-1` — scope's refusal precedes validity's, and validity's precedes revocation's

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §5.2: *"scope (`403 capability_denied`, `check_permission`, §6.5) → validity of every link (`403 capability_not_yet_valid` / `capability_expired`, §5.5) → revocation of every link (`403 capability_revoked`, §5.1)"*; *"Scope precedes validity for the reason §6.5 puts permission before operation-existence."*; *"The constraint is on the emitted `(status, code)`: an implementation MAY do the work in any order, and MUST emit the first failing step's code."* §5.5: *"**Its code is emitted at validity's step:** §5.2's order puts validity after the chain step and after scope"*. §5.5a, for arm (a2): *"A bare `*` means `/{granter_peer_id}/*` — the granter's own namespace, NOT a universal cross-peer wildcard."* Suite §8 *The request order (§5.2)* has no arm for these edges. Suite §8 *Issuance records and the restart rule (§5.1, §5.5)*: *"a root with a marker is refused `403 capability_revoked`, with its record re-bound and with its record dropped (the two-condition row); out of its scope as well, it is refused with scope's code (§5.2's order)"* — at suite 1.4 the entry agrees with §5.2's order on arm (c) (CSF-78, decided) |
| binding | any |
| setup | PROBE antecedent. **(a1)** Cx1 = child of G, `expires_at` = PAST_L (`created_at` = t0 − 2 h), resources `{include: ["/{p}/system/handler/*"]}`. **(a2)** Cx2 = the same with resources `{include: ["*"]}`, **peer-relative on purpose**: S granted it, so it reads `/{q}/*` (a subset of G's `/*/*`). **(b)** Cy = child of G, `not_before` = FUTURE_L, resources as Cx1. **(c)** Tc = T(`{handlers: {include: ["system/tree"]}, resources: {include: ["/{p}/system/type/*"]}, operations: {include: ["get"]}}`), then revoke Tc. **(d)** Cz = child of G with C0's grant, `expires_at` = PAST_L, then revoke Cz |
| drive | **(a1)** PROBE under Cx1; **(a2)** PROBE under Cx2; **(b)** PROBE under Cy; **(c)** OUT under Tc; **(d)** PROBE under Cz |
| expect | **(a1)**, **(a2)**, **(b)**: `403 capability_denied`. **(c)**: `403 capability_denied`; `capability_revoked` is FAIL (§5.2's order puts scope before revocation, and suite §8's entry now says so: CSF-78, decided). **(d)**: `403 capability_expired` |
| negative control | per arm, the same capability on a target inside its scope, which establishes that the later condition is live: **(a1)** OUT under Cx1 → `403 capability_expired`; **(a2)** `system/tree:get` with `targets: ["/{q}/cnf/x"]` under Cx2 → `403 capability_expired` (only the target differs, and a peer reading Cx2's `*` locally answers both arms alike); **(b)** OUT under Cy → `403 capability_not_yet_valid`; **(c)** PROBE under Tc → `403 capability_revoked`; **(d)** Cz′ = Cz with `expires_at` = LIVE_L, revoked → PROBE → `403 capability_revoked` |
| satisfaction mode | wire |
| oracle_check | `authz/authz_expired_out_of_scope_denied` (arm a2), `authz/authz_out_of_scope_revoked_root_record_held_and_dropped` (part) |

#### `CORE-AUTHZ-RECORD-ABSENT-1` — a root this peer signed is honoured only while the peer holds its issuance record

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §5.5 *Root trust*: *"**A root the local peer signed is honored only while the local peer holds its issuance record of it (§5.1).** The record is checked as its own step, after revocation of every link (§5.2 step 4b): with no record, `403 capability_denied`."* §5.1: *"**A peer MAY drop a record at any time**"*. §6.2: *"A token `request` mints is recorded (§5.1) and returned inline. `revoke` ends it and what was minted under it (*Mints at a caller's request*, rule 3). Dropping its record ends the token only (§5.1)."* (At 0.8.4.14 a drop no longer reaches what was minted *under* the token; Ca is a link of Ta's chain, not minted under it, and its chain's root is Ta, so arm (c) is unchanged.) §5.2a row *"The chain's root is this peer's and its issuance record is not held (§5.1, §5.5)"* → `403` `capability_denied`. Suite §8 *Issuance records and the restart rule (§5.1, §5.5)*: *"a root presented with no record is refused `403 capability_denied`"*. Home and entry agree |
| binding | any |
| setup | PROBE antecedent. Ta = T(C0's grant); Ca = child of Ta. **Antecedent:** PROBE under Ta and under Ta → Ca → `200`; `system/tree:get` of Ta's record path under G returns an entity whose `content_hash` is Ta's hash |
| drive | drop Ta's record (answered `200`; a second drop answers `404 not_found`, §6.3), then PROBE under **(r)** Ta and **(c)** Ta → Ca; then re-bind the record and repeat both |
| expect | after the drop, each: `403 capability_denied`. After the re-bind, each: `200`, witness equal |
| negative control | the antecedent (record held → `200`) and the re-bind arm. Only the record differs |
| satisfaction mode | wire. Needs the posture's grant to cover `system/tree:put` at `system/capability/issued/*` (open); otherwise SKIP, named |
| oracle_check | `authz/authz_expired_chain_root_record_dropped` (part) |

#### `CORE-AUTHZ-RECORD-ORDER-1` — no refusal earlier than the issuance record changes with whether the record is held

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §5.2: *"The issuance record follows revocation so that no earlier step's code depends on whether a record is held, which the caller cannot observe."* §5.1: *"**A record never un-revokes:** a root with a marker on any link of its chain is revoked whether or not its record is bound."* and *"The record is read at root trust (§5.5), as its own step after revocation (§5.2 step 4b)."* Suite §8 *Issuance records and the restart rule (§5.1, §5.5)*: *"an expired root is refused `403 capability_expired`, with its record held and with it dropped"*, *"a root out of scope is refused with scope's code, with its record held and with it dropped"*, and the two-condition arm quoted in `CORE-AUTHZ-ORDER-1`, which at suite 1.4 agrees with §5.2 on arm (c) (CSF-78, decided). Of each entry suite §8 says *"that section governs what a peer must do"* |
| binding | any |
| setup | PROBE antecedent; the record operations as above. **T1** = T(Tc's grant) with Ce1 = child of T1, `expires_at` = PAST_L (`created_at` = t0 − 2 h), and Cl1 = a live child of T1. **T2** = T(Tc's grant), then revoke T2. **T3** = T(Tc's grant) with `ttl_ms: 1`, presented after the wait of `CORE-AUTHZ-EXPIRED-1` (r). That wait passes T3's `expires_at` + S, when a peer SHOULD already have dropped its record (§5.1: *"A peer MAY drop a record at any time"*, and it *"**SHOULD** drop one after its root's `expires_at` plus `S`"*), so for (e) "held" is established, not assumed: before the held drive T3's record path is read under G, and where it does not return T3 it is re-bound (T3 is unrevoked, and §6.2 makes the grant over `system/capability/issued/` *"authority to re-admit any unrevoked root this peer signed"*); the path is read again after the held drive and after the drop. Each arm is driven with the root's record held, then after dropping it; arm (b) once more after re-binding it |
| drive | **(a)** PROBE under T1 → Ce1; **(e)** PROBE under T3; **(b)** PROBE under T2; **(c)** OUT under T2; **(s)** OUT under T1 |
| expect | the same answer held and dropped (and re-bound): **(a)**, **(e)**: `403 capability_expired`; **(b)**: `403 capability_revoked`; **(c)**: as `CORE-AUTHZ-ORDER-1` (c); **(s)**: `403 capability_denied`. Arm (s) is scored but does not discriminate, because scope's code and the record's are the same `(403, capability_denied)`. Where T3's record is not read back as T3 both before and after the held drive, or is still read back after the drop, an (e) that would pass is `inconclusive`, named: it compares no held record with a dropped one. An answer other than `403 capability_expired` is FAIL in any record state, since validity precedes the record (§5.2) |
| negative control | PROBE under T1 → Cl1: `200` with T1's record held, `403 capability_denied` once it is dropped (`CORE-AUTHZ-RECORD-ABSENT-1`). This shows each drop is live, so an unchanged answer in (a)–(c) is the order and not a drop that did nothing |
| satisfaction mode | wire, with `CORE-AUTHZ-RECORD-ABSENT-1`'s posture precondition |
| oracle_check | `authz/authz_expired_chain_root_record_dropped`, `authz/authz_revoked_record_dropped_still_revoked`, `authz/authz_out_of_scope_revoked_root_record_held_and_dropped` |

---

**The address gate, which precedes authorization**

#### `CORE-ADDRESS-FOREIGN-NAMESPACE-1` — an inbound EXECUTE whose URI names another peer's namespace is `400 invalid_request`, never an authorization answer

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §1.4: *"**Inbound dispatch (wire listener).** When a peer receives an EXECUTE over the wire, the path MUST target the local peer's namespace. If the peer ID does not match the local peer, the peer MUST reject with status 400 (`invalid_request`)."* §6.5: *"an implementation MUST NOT reach the same refusal by stripping the foreign peer ID, resolving the local handler at the remaining path, and relying on §5.2 Dimension 4 to deny"*. §5.2a row *"**Inbound EXECUTE targets a non-local namespace**"* → `400` `invalid_request`, and *"**A peer MUST NOT substitute either for this row**"*. §1.5: *"a `key_type` with no declared form is left addressable"*. Suite §8 *Dispatch routing: an inbound EXECUTE for another peer (§1.4, §5.2a)*: *"Driven by `dispatch_inbound_foreign_namespace_refused`"* — the entry names an oracle's check and states neither the input nor the outcome (finding CSF-C02) |
| binding | any |
| setup | PROBE antecedent. Peer-ids as `CORE-AUTHZ-PEERS-TABLE-1`: **Y3** = `0x03`, `0x01`, 32 bytes (a declared-form id of a key type p need not implement); **Y0B** = `0x0B`, `0x00`, 32 bytes (no declared form) |
| drive | PROBE authored by S under G, with `uri`: **(a)** `/{q}/system/tree`; **(b)** `entity://{q}/system/tree`; **(c)** `/{Y3}/system/tree`; **(d)** `/{Y0B}/system/tree` |
| expect | each: `400 invalid_request`, named. Never `403`, `404`, `400 invalid_path` or `200` |
| negative control | the same request with `uri` **(e)** `/{p}/system/tree` and **(f)** `entity://{p}/system/tree` → `200`, witness equal; only the namespace differs |
| satisfaction mode | wire |
| oracle_check | `authz/dispatch_inbound_foreign_namespace_refused` |

#### `CORE-ADDRESS-INVALID-PATH-1` — a URI whose first segment decodes as a peer-id in a non-admitted declared form is `400 invalid_path`, ahead of the namespace comparison

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §1.5 *One form per `key_type`*: *"as the first segment of an absolute path, where the `key_type` has a declared form in the table above, it fails `validate_absolute_path` (§5.4), `400 invalid_path` — a `key_type` with no declared form is left addressable, because the universal address space addresses identities this peer cannot verify (§1.4)"*. §6.5's chain, *The address, in EVERY connection state*, in this order: *"validate_absolute_path fails (§5.4) → 400 invalid_path"*, then *"peer_id != local_peer_id (§1.4) → 400 invalid_request"*. §1.4 `dispatch_path`: *"if validate_absolute_path(canonical) is error:"* → `400`, `invalid_path`. Suite §8: no entry for the path arm of the address gate (searched §8 for "validate_absolute_path", "invalid_path", "first segment") |
| binding | any |
| setup | PROBE antecedent. **W1** = `0x01`, `0x00`, 33 bytes (at least 46 Base58 characters, so the length floor of `is_peer_id` does not decide it); **W2** = `0x01`, `0x01`, 32 bytes (the SHA-256 form of an Ed25519 key); **W3** = `0x03`, `0x00`, 32 bytes (ML-DSA-65 is declared `0x01`) |
| drive | PROBE authored by S under G, with `uri` `/{W}/system/tree` for W = **(a)** W1, **(b)** W2, **(c)** W3 |
| expect | each: `400 invalid_path`, named. `400 invalid_request` is FAIL: the namespace comparison was judged first |
| negative control | the mirrors from just outside the refused set: `/{Y3}/system/tree` (W3 with the declared hash_type) and `/{Y0B}/system/tree` (no declared form) → `400 invalid_request` (`CORE-ADDRESS-FOREIGN-NAMESPACE-1` (c), (d)); `/{p}/system/tree` → `200` |
| satisfaction mode | wire |
| oracle_check | `authz/path_first_segment_wrong_length_invalid_path`, `peer_canonicalization/peer_mut_2_no_auto_correlation_across_forms` (arm b) |

#### `CORE-ADDRESS-ORDER-1` — on an established session the address is judged before the signature, the deadline and the capability

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §6.5: *"**The address precedes verification in every connection state `[MUST]`.**"* and *"The peer-ID check precedes verification and handler resolution, so a foreign-namespace URI is refused *as an address* and never becomes an authorization question — nor an authentication one."* §5.2 order: *"**member types** (`400 invalid_request`: a member of the EXECUTE's `data` that does not have its declared type, `uri`, `operation`, `audience` and `deliver_to` included; … → address gate (`400`, §6.5) → **structure**"*. §1.4: *"On **inbound dispatch**, the refusal above runs at canonicalization — §6.5's address gate, ahead of verification, *before* handler resolution and *before* `check_permission`."* Suite §8: no entry states this drive |
| binding | any |
| setup | PROBE antecedent; W1 as `CORE-ADDRESS-INVALID-PATH-1`. **Cu** = child of G whose one grant has no `resources` (unreadable, §3.6) |
| drive | PROBE with `uri` `/{q}/system/tree`, authored by S, with one defect per arm: **(s)** S's signature bytes altered (re-keyed); **(n)** no signature over the root; **(u)** `capability` = Cu; **(x)** `expires_at` = t0 − 1 h, validly signed; **(f)** `author` under format `0x02` (65 bytes, as `CORE-BOUNDARY-AUTHOR-FORMAT-1` (a)). **(p)** `uri` `/{W1}/system/tree` with (s)'s altered signature |
| expect | **(s)**, **(n)**, **(u)**, **(x)**, **(f)**: `400 invalid_request`, named. **(p)**: `400 invalid_path`, named. Never `401`, `403` or `400 unsupported_content_hash_format` |
| negative control | each defect on the local `uri` `system/tree`, which shows the defect is live: (s), (n) → `401 authentication_failed`; (u) → `403 capability_denied`; (x) → `403 request_expired`; (f) → `400 unsupported_content_hash_format`. And (p) with a valid signature → `400 invalid_path` |
| satisfaction mode | wire |
| oracle_check | `authz/established_foreign_namespace_bad_signature_address_first`, `authz/established_foreign_namespace_unreadable_grant_address_first`, `authz/established_invalid_path_bad_signature_address_first` |

---

### 3.10 Signatures: what is verified, kept and carried; handshake tokens; token form; `audience`

This section scores how a peer judges a signature it is shown, what it keeps of one and what carrying one leaves behind, the `system/signature:keep` operation, the handshake token's lifetime, what a later mint leaves of it, and its issuance record, the form of a capability's resources at dispatch, and the request's `audience`. Homes: §3.5 (the signature type, location by signer and target, the invariant pointer, *the key is the expected signer's*), §7.3 (the signed message and strict verification), §5.2 and §5.2a (the signature step, `signature_verifies` and its codes), §6.5 (*carrying persists nothing*, *who keeps a signature*, signature storage, the address gate), §6.2 (the signature handler and `keep`; *Withdrawal reaches live connections*), §9.5 (the conditional class), §4.2 and §4.4 (handshake tokens: *a mint revokes nothing*, lifetime, *both ends grant by one rule*), §5.1 and §5.5 (the issuance record of a handshake token), §5.5a surface 1 (token form at dispatch) and §3.2 (`audience`). §9.1 of the core lists no rows: *"The floor is every requirement this document states at MUST or MUST NOT"* … *"Each is stated once, in its own section"*, so each item cites its home, and the drive `ENTITY-CORE-CONFORMANCE-SUITE.md` (*suite*) §8 states for it where there is one. The pinned text names no `CORE-*` id for any obligation here. §5.5a names the conformance vector `captok_form_dispatch_minted_pl_presented_xpeer` (*"V2(a)"*) for the dispatch surface; it is not in the `CORE-<SUBJECT>-<CONDITION>-<n>` form, so the item that scores it takes a new id and cites the vector (the class of finding CSF-82). Every id below is new.

**Terms used by every item below.** The terms of §3.9 apply: p, S, G, B, D, q, t0, PAST_L, FUTURE_L, LIVE_L, child(X), T(…), the record path of a root, Drop, Re-bind, Revoke, PROBE, OUT, the PROBE antecedent and its witness, C0, an authored request, and posture `open`. This section adds:

- **H, H′, H1, …** — fresh identities the suite generates, one per item or per arm where the item says so. Each opens **its own** session to p (§4.1) and authenticates there once, unless the drive says otherwise; **G_H** is the token p delivers to H. A request H authors on its own session is not carried (§4.2a). H is never S, so S's G is never replaced.
- **E(H; g; ttl)** — an exact-match policy entry for H, written by S before H authenticates: `system/capability:configure` authored by S under G, a `system/capability/policy-entry` with `peer_pattern` = hex(H) (as `CORE-MINT-FRAME-CONFIGURE-1`), `grants` = g, and `ttl_ms` = ttl, or no `ttl_ms` where ttl is *none*; answered success. Its state probe is `system/tree:get` under G of `system/capability/policy/{hex(H)}`, which also shows the `expires_at` configure gave the entry, if any. Writing E again at the same key replaces it (§6.2).
- **Ep** — C0's grant, the one PROBE needs. **Ex** — `{handlers: {include: ["system/tree"]}, resources: {include: ["/{p}/system/capability/revocations/*"]}, operations: {include: ["get"]}}`.
- **σ(X, Y)** — Y's signature over X's content hash, computed as §7.3 states (the message is the full `content_hash`, format code included; Ed25519 per RFC 8032), carried as a `system/signature` with `target` = X's hash and `signer` = Y's identity hash. **σ_root** is the author's signature over the request root.
- **ptr(Y, X)** — the invariant pointer `/{peer-id of Y}/system/signature/{hex(X)}` (§3.5), hex lowercase with the format code. ptr(S, X) is `/{q}/system/signature/{hex(X)}`.
- **M(h)** — the marker path of a token h, `/{p}/system/capability/revocations/{hex(h)}` (§5.1), read under G as §3.12 reads it: *bound* when it returns a `system/capability/revocation` entity whose `token` is h, *holds no entity* when it returns none.
- **The pointer read antecedent.** A pointer such as ptr(S, X) is a path under another peer's namespace in p's tree, and a read of it is bounded by `system/tree`'s serve bound as well as by G (§6.3, §6.8). Every assertion this section makes by reading a pointer therefore rests on `CORE-CARRY-PERSISTS-NOTHING-1`'s antecedent: S's `system/tree:put` of σ(E, S) at ptr(S, E) under G answers `200`, and a `system/tree:get` of ptr(S, E) under G then returns it. Where that does not hold, each such assertion is SKIP, named *the pointer read antecedent*.
- **Re-keying** — as §3.4: an arm that alters an entity in `included` (a signature, an identity, a link) re-computes its `content_hash` and its map key, so the receive boundary (`400 hash_mismatch`, §4.11) is not what refuses it.
- **For the `keep` items.** **K** is a fresh entity (a type p admits at `put`, carrying 16 random bytes in its `data`), bound by S at a fresh absolute path **P** = `/{p}/cnf/keep-{n}` with `system/tree:put` under G, answered `200`. Each arm uses its own K and P unless it says otherwise. **keep(σ, P)** is `system/signature:keep` authored by S under G with `resource: {targets: [P]}`, its params a `system/signature/keep-request` whose `signature` is σ and whose `identity` is S's `{public_key, key_type}` exactly, each written as the record its `type_ref` names (as `CORE-GRANT-RECORD-1` reads a `type_ref`); an arm states only what differs. **Stored nothing**: a `system/tree:get` under G of the pointer the keep would have written returns what it returned before the keep (only "no entity" or "the same entity" is asserted, as `CORE-MINT-FRAME-CONFIGURE-1` reads an unbound path). **The keep precondition**: G covers `system/signature:keep` (the posture's grant; §4.4 says it *"is not in the floor"*), else every `CORE-KEEP-*` item is SKIP, named. **Where p answers keep(σ, P) under G `404 handler_not_found`, every `CORE-KEEP-*` item is `not-applicable`, with the handler `system/signature` named**, and the answer recorded verbatim: `system/signature` is in §9.5's *conditional class*, *"Each handler this document defines beyond the four a peer must provide — `system/type` (§3.10) and `system/signature` (§6.2)"*, and suite §5: *"A row that drives a conditional handler's operation, at a peer that does not register that handler, is not-applicable, with the handler named `[MUST]`. The check establishes it by the probe's answer, `404 handler_not_found`"* (finding CSF-87, decided by 0.8.4.14).

---

**`audience`**

#### `CORE-AUDIENCE-ABSENT-1` — an authored request with no `audience` is `400 invalid_request` at the address gate

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §3.2: *"**`audience` names the peer the request is for `[MUST]`** and is required on every EXECUTE that carries `author`."* and *"an EXECUTE that carries `author` without `audience` the same, because the absence is structure."* §5.2a row *"**`audience` ≠ the local peer**, **or `author` present and `audience` absent**"* → `400` `invalid_request`, class pre-authz. §6.5's dispatch chain: *"author present, audience absent (§3.2) → 400 invalid_request"*. §4.2a: an authored EXECUTE *"carries `author`, `capability`, `audience` and a signature, and is verified on them (§5.2), whoever sent it."* Suite §8 has no entry for an absent `audience` (its *What a session carries* entry drives `audience` naming another peer, `CORE-AUDIENCE-OTHER-1`) |
| binding | any |
| setup | PROBE antecedent. For (c): Cb = child of G with C0's grant and `grantee` = B; the request is authored by B, carried on S's session, with `expires_at` = t0 + 1 h |
| drive | PROBE with no `audience` member, otherwise authored and signed as usual: **(o)** authored by S on its own session; **(c)** authored by B under G → Cb |
| expect | each: `400 invalid_request`, named and signed. Never `401`, `403`, `404` or `200` |
| negative control | each request with `audience` = p → `200`, witness equal. Only the presence of `audience` differs |
| satisfaction mode | wire |
| oracle_check | `security/request_audience_absent_400` |

#### `CORE-AUDIENCE-OTHER-1` — an authored request whose `audience` is not p is `400 invalid_request` at the address gate

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §3.2: *"It is inside the signed entity, so a request taken off its session is valid at no other peer; §6.5's address gate refuses `audience` ≠ the local peer **`400 invalid_request`**"*. §1.12 P-7: *"A request executes only at its `audience`"*. §5.2a row *"**`audience` ≠ the local peer**, **or `author` present and `audience` absent**"* → `400` `invalid_request`, pre-authz. §6.5: *"audience != local_peer_id (§3.2) → 400 invalid_request"*. Suite §8 *What a session carries (§4.2a)*: *"with `audience` naming another peer → `400 invalid_request` at the address gate"*. Home and entry agree |
| binding | any |
| setup | PROBE antecedent; Cb as `CORE-AUDIENCE-ABSENT-1`. **Y3** = the peer-id of `CORE-ADDRESS-FOREIGN-NAMESPACE-1` (key_type `0x03`, hash_type `0x01`, 32 bytes) |
| drive | PROBE authored by S on its own session with `audience` = **(q)** q, S's own peer-id; **(d)** D's peer-id; **(y)** Y3. **(c)** PROBE authored by B under G → Cb, carried, with `audience` = q |
| expect | each: `400 invalid_request`, named and signed. Never `401`, `403`, `404` or `200` |
| negative control | each request with `audience` = p → `200`, witness equal. Only the value of `audience` differs |
| satisfaction mode | wire |
| oracle_check | `security/request_audience_other_400` |

#### `CORE-AUDIENCE-ORDER-1` — `audience` is judged at the address gate, before structure, the signature, the deadline and the chain

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §5.2: *"→ address gate (`400`, §6.5) → **structure** (`400 invalid_request`: an unprotected request with no `expires_at`, §4.2a) → signature (`401`: the request's own signature, by its `author`, over its root"*; *"MUST emit the first failing step's code."* §6.5's dispatch chain places *"audience != local_peer_id (§3.2) → 400 invalid_request"* and *"author present, audience absent (§3.2) → 400 invalid_request"* in the address step, and says of it: *"Nothing here reads the signature, the capability or the"* … *"connection state, so no value of them changes these answers."* §6.5: *"**The address precedes verification in every connection state `[MUST]`.**"* Suite §8 *The request order (§5.2)* has no `audience` arm |
| binding | any |
| setup | PROBE antecedent. **Cu** = child of G whose one grant has no `resources` (unreadable, §3.6; as `CORE-ADDRESS-ORDER-1`) |
| drive | PROBE with `audience` = q and one further defect per arm: **(s)** S's signature bytes altered (re-keyed); **(n)** no signature over the root; **(x)** `expires_at` = t0 − 1 h, validly signed; **(u)** `capability` = Cu. **(a)** no `author`, no `capability` and no signature, `audience` = q. **(m)** no `audience`, with S's signature bytes altered |
| expect | each: `400 invalid_request`, named. Never `401`, `403` or `200` |
| negative control | each arm with `audience` = p and the further defect kept, which shows the later defect is live: (s), (n) → `401 authentication_failed`; (x) → `403 request_expired`; (u) → `403 capability_denied`; (a) with no `audience` → `401 authentication_failed` (`CORE-CARRY-UNAUTHORED-1`); (m) with `audience` = p → `401 authentication_failed` |
| satisfaction mode | wire |
| oracle_check | `none` |

---

**The request's own signature, and what locates a signature**

#### `CORE-SIGNATURE-WRONG-TARGET-1` — an author signature over anything but the root does not authenticate the request: `401 authentication_failed`

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §5.2 pseudocode step 2: *"if not signature_verifies(execute.content_hash, execute.data.author, author, included):"* → `AUTH_DENY`; `signature_verifies` is *"True when ANY signature in"* … *"included with this target AND this signer verifies"*. §5.2a row *"Signature wrong target"* → `401` `authentication_failed`. §3.5: *"In `included`, a candidate is a `system/signature` whose `target` is H and whose `signer` is B, and nothing else carried is one `[MUST]`."* §3.2: *"It is located in the envelope's `included` by signer and target — `author` and `execute.content_hash` (§7.3)."* No suite §8 entry states this drive |
| binding | any |
| setup | PROBE antecedent |
| drive | PROBE authored by S whose `included` carries, in place of σ_root, one genuine signature by S (signer = S, verifying under S's key) over **(p)** the request's `params` entity; **(g)** G; **(e)** an entity the suite builds and does not carry |
| expect | each: `401 authentication_failed`, named. Never `200` or `403` |
| negative control | the same request with σ_root in place of the arm's signature → `200`, witness equal. Only the signature's `target` differs |
| satisfaction mode | wire |
| oracle_check | `security/signature_wrong_target` |

#### `CORE-SIGNATURE-SIGNER-AUTHOR-1` — a signature over the root by anyone but the author does not authenticate the request, whatever key is carried

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §3.5: *"**The key is the expected signer's `[MUST]`.** A verifier verifies a signature under the key of the identity it expects (the EXECUTE's `author`, a capability's `granter`, the signer an extension names), never under a key a signature entity names or carries."* §5.2a row *"Signer ≠ author"* → `401` `authentication_failed`. §5.2: *"A check that selects one candidate — by target, by signer, by position, by any key — and then judges it is non-conformant"*. §3.5: *"What a signature means is decided by verifying it, never by where it is stored"*. No suite §8 entry states this drive |
| binding | any |
| setup | PROBE antecedent. D's `system/peer` is carried in `included` in every arm |
| drive | PROBE authored by S (`author` = S) whose only signature over the root is **(d)** σ(root, D): signer D, verifying under D's key; **(k)** a signature entity with `signer` = S and the bytes of σ(root, D) |
| expect | each: `401 authentication_failed`, named. `200` is FAIL: in (d) the signer was not the author, in (k) a key other than the author's was used |
| negative control | the same request with σ_root (S's own) → `200`, witness equal |
| satisfaction mode | wire |
| oracle_check | `security/signer_author_mismatch` |

#### `CORE-SIGNATURE-RELABEL-1` — a genuine signature carried under another `signer` is not located, at the request and at a link

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §3.5: *"In `included`, a candidate is a `system/signature` whose `target` is H and whose `signer` is B, and nothing else carried is one `[MUST]`."*; *"`target` and `signer` locate candidates in `included` (below)"*; *"The fields locate; the math judges."* §7.3: *"**Located by signer and target.** A signature is located by its signer and target"*. §5.5 chain verification: *"if not signature_verifies(current.content_hash, current.data.granter, granter, included):"* → `DENY`. §5.1: a request's chain *"is read from the request's `included` and from nowhere else"*. Codes: §5.2a *"Signature absent"* → `401 authentication_failed` for the request's own; §5.2's chain step, *"linkage, signatures, attenuation and caveats"* → `403 capability_denied` for a link (its pass 4, *"link by link from the leaf, each link's signature"*). No suite §8 entry states this drive |
| binding | any |
| setup | PROBE antecedent. **Cs** = child of G with C0's grant, granter S, grantee S, a fresh nonce, so p holds no signature over it. D's `system/peer` is carried in every arm |
| drive | **(e)** PROBE authored by S under G whose only signature over the root is σ_root with its `signer` rewritten to D's identity hash (bytes and `target` unchanged, re-keyed). **(l)** PROBE authored by S under G → Cs, with σ_root intact and Cs's only signature σ(Cs, S) carried with its `signer` rewritten to D's identity hash |
| expect | **(e)**: `401 authentication_failed`, named. **(l)**: `403 capability_denied`, named. `200` on either is FAIL: a candidate was located by `target` alone |
| negative control | each with the relabelled signature's `signer` restored → `200`, witness equal. Only the `signer` field differs |
| satisfaction mode | wire |
| oracle_check | `security/signature_carried_relabel_is_not_located` (arm l) |

#### `CORE-SIGNATURE-ALGORITHM-IGNORED-1` — a signature carrying an `algorithm` member is judged as if it had none

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §3.5: *"**`system/signature` has no `algorithm` field `[MUST]`.** The verifier is the signer's `key_type`, which the signer's identity binds (§7.3). A received `system/signature` that still carries the member is decoded under the core's MUST-ignore rule for unknown members; nothing reads it."* §2.10: *"Implementations MUST NOT reject entities because of unknown fields."* §7.3: *"a signature's verifier is dispatched from the signer's `key_type`"*. No suite §8 entry states this drive (searched `ENTITY-CORE-CONFORMANCE-SUITE.md` for "algorithm") |
| binding | any |
| setup | PROBE antecedent; Cs as `CORE-SIGNATURE-RELABEL-1` |
| drive | PROBE authored by S under G → Cs, in which one signature carries an added `data` member `algorithm` (re-keyed): at **(e)** σ_root, or **(l)** σ(Cs, S); with `algorithm` = **(1)** `"ed25519"`, **(2)** `"ed448"`, **(3)** the unsigned integer 7. Six arms |
| expect | each: `200`, witness equal |
| negative control | **(e′)** (e1) with σ_root's bytes altered; **(l′)** (l1) with σ(Cs, S)'s bytes altered: each refused, signed, coded and naming the request (`GUIDE-CONFORMANCE` §2.4a asks the negative half to be refused). Each shows the signature that carries the member is the one verified, so a `200` is not a fallback to something else. The codes the text gives (`401 authentication_failed`; `403 capability_denied`, §5.2a) are recorded, and scored by the signature and chain items, not here |
| satisfaction mode | wire |
| oracle_check | `security/signature_algorithm_is_ignored` |

#### `CORE-SIGNATURE-STRICT-1` — Ed25519 is verified with exactly §7.3's refusal set, at the request's signature and a link's: no fewer refusals and no more

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §7.3 *Verification*: *"Ed25519 verification is RFC 8032 §5.1.7 with exactly these refusals, at every verification of a signature this protocol defines: `S ≥ L`; an encoding of the public key `A` or of `R` that is not canonical (its `y` is not below `p`, or `x = 0` with the sign bit set) or that decodes to no point on the curve; `A` or `R` of small order (`[8]P` is the identity); and a signature for which the cofactorless equation `[S]B = R + [k]A` does not hold."*; *"Two peers must agree on whether the same bytes verify, so the set is exact: a verifier that refuses more or fewer is non-conformant. A lenient verifier accepts `S + L`, which anyone can compute from public bytes"*; *"A mixed-order point is not refused for its order: the cofactorless equation decides. A mixed-order `A` whose signature satisfies it verifies, and a verifier that also tests prime-order subgroup membership refuses more than this set."*; *"`S = 0` is not a refusal of its own: the set refuses it where `A` or `R` is small-order"*; *"this rule governs every signature a `system/signature`, a request, a response or a capability carries."* Codes: §5.2a *"Signature tampered"* → `401 authentication_failed` (the request's own signature); a link's, §5.2 step 4 *"link by link from the leaf, each link's signature"*, and §5.2a's head, *"every other chain refusal is `403 capability_denied` at §5.2's chain step"*. No suite §8 entry states this drive |
| binding | any |
| setup | PROBE antecedent. M is the full content hash (§7.3) of what is signed, and k = SHA-512(R ‖ A ‖ M) mod L, as RFC 8032 §5.1.7 computes it. **The keys:** S; **B0**, `public_key` the 32-byte encoding of the curve's neutral point (`0x01` then 31 zero bytes); **Bnc**, the neutral point encoded with y = p + 1 (not canonical: its y is not below p); **Bnp**, 32 bytes with y below p and the sign bit clear for which no x is on the curve; **B8**, the encoding of a point of order 8; **Bm**, the encoding of [a]B + T8 for a scalar a the suite chose and a point T8 of order 8; **Hn**, an honestly generated identity. Each is `key_type` `"ed25519"`. **The cases**, each a key and the signature it makes over M (R, s): **(sl)** S, its honest signature with s replaced by s + L; **(id)** B0, R the neutral point and s = 0; **(nca)** Bnc, R = [r]B, s = r; **(npa)** Bnp, R = [r]B, s = r; **(a8)** B8, R = [r]B, s = r, r drawn until k ≡ 0 (mod 8); **(as)** B0, R = [r]B, s = r; **(rs)** S, R the neutral point, s = k·a_S mod L; **(ncr)** S, R the neutral point encoded with y = p + 1, s = k·a_S mod L; **(npr)** S, R 32 bytes that decode to no point, s random below L; **(mr)** S, R = [r]B + T8, s = r + k·a_S mod L (the cofactored equation holds, the cofactorless one does not); **(cf)** Bm, R = [r]B, r drawn so that k is not ≡ 0 (mod 8), s = r + k·a mod L (the cofactored equation holds, the cofactorless one does not); **(mo)** Bm, r re-drawn until k ≡ 0 (mod 8), s = r + k·a mod L (the cofactorless equation holds; A is mixed-order); **(ok)** Hn, honestly. In (id), (nca), (a8), (as), (rs) and (ncr) the cofactorless equation holds once A and R are decoded without §7.3's refusals, so each is refused for the encoding or the order alone. For a case whose key is not S: **Ck** = child of G with C0's grant, grantee the case's key; **Cl** = child of Ck with C0's grant, granter the case's key, grantee S, its link signature the case's. For a case whose key is S: Cl = child of G with C0's grant, granter and grantee S, its link signature the case's |
| drive | for each case: **the request's own signature** — PROBE authored by the case's key with the case's signature over the request's root, under G for S and under Ck otherwise, the key's identity in `included`; **(l-…) a link's signature** — PROBE authored by S, honestly signed, under Cl, with every link of the chain, its granter's identity and its signature in `included` |
| expect | the request's own signature: (sl), (id), (nca), (npa), (a8), (as), (rs), (ncr), (npr), (mr), (cf): `401 authentication_failed`, named; **(mo)**: `200`, witness equal. A link's: (l-sl) … (l-cf), the same eleven: `403 capability_denied`, named; **(l-mo)**: `200`, witness equal. A refusal of (mo) or (l-mo) is FAIL (the verifier refuses more than the set) |
| negative control | S's honest signature over the same PROBE under G → `200`; (ok) and (l-ok), Hn's honest signatures at both sites → `200`; (cf) against (mo) and (l-cf) against (l-mo), which differ only in the choice of r |
| satisfaction mode | wire. Ed448 is not driven: it binds only a peer that verifies it (§7.3, *"which `key_type`s a peer may verify is the last item below"*), and the item drives `ed25519`, the floor |
| oracle_check | `security/signature_strict_verification_refuses_s_plus_l` (arm sl), `security/request_path_signature_strict_verification_exact_set` (arms sl, id, nca, npa, a8, as, rs, ncr, npr, mr, cf, mo, l-sl, l-id, l-nca, l-npa, l-a8, l-as, l-rs, l-ncr, l-npr, l-mr, l-cf, l-mo) |

---

**What carrying keeps, and what a pointer is**

#### `CORE-CARRY-PERSISTS-NOTHING-1` — signatures carried in a request are verified for that request and stored nowhere

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §6.5: *"**Envelope.included — carrying persists nothing `[MUST]`.** What an envelope's `included` carries — signatures, `system/peer` entities, capability links — is verified and visible through the **request's view**"* … *"for that dispatch alone, so a handler that looks one up finds it. Being carried writes nothing to the store or the tree. A signature persists only as the effect of a party that needs it later"*; *"The core consumes an envelope's signature and a signed response's within the operation, and keeps neither."* No suite §8 entry states this drive |
| binding | any |
| setup | X = a fresh absolute path `/{p}/cnf/carry-{n}`; E = a fresh entity as K (Terms); F1, F2, F3 = fresh identities the suite generates and never authenticates; J1, J2, J3 = the content hashes of three fresh entities, bound nowhere. **Antecedent (the pointer read antecedent of the Terms):** S's own `system/tree:put` of σ(E, S) at ptr(S, E) under G answers `200`, and a get of ptr(S, E) under G returns that signature (equal `content_hash`); otherwise SKIP, named. **(f)** F = a fresh identity that authenticates on its own session and holds G_F, whatever p's policy delivers it. **(o)** H = a fresh identity; S writes E(H; [Ep]; none), and H authenticates on its own session and holds G_H; Ch = child(G_H) with Ep's grant, granter and grantee H. Arm (o) needs G to cover `system/capability:configure` on the policy path; otherwise that arm is SKIP, named |
| drive | `system/tree:put` at X of E, authored by S under G, whose `included` also carries, for each Fi, Fi's `system/peer` and σ(E, Fi). Then `system/tree:get` under G of each ptr(Fi, E). **(f)** PROBE authored by F under G_F, whose `included` also carries σ(E, F), σ(J1, F) and σ(J2, F); then `system/tree:get` under G of ptr(F, E), ptr(F, J1), ptr(F, J2). **(o)** PROBE authored by H under Ch (so its `included` carries σ(Ch, H)), which also carries σ(J3, H); then `system/tree:get` under G of ptr(H, Ch) and ptr(H, J3) |
| expect | the put: `200`. Each read: no entity. Nothing outside the put's own path was written by carrying. **(f)**, **(o)**: each read, no entity, whatever the PROBE answered: carrying persists nothing, whoever carries it and on whatever operation |
| negative control | the antecedent: the same read, at ptr(S, E), returns the signature S wrote there, which shows a read of a pointer sees a binding when there is one. Only who wrote the pointer differs |
| satisfaction mode | wire |
| oracle_check | `security/signature_carrying_persists_nothing_on_a_put`, `security/durable_write_floor_signatures_bound_nowhere` (arm f), `security/carriage_operator_chain_signatures_bound_nowhere` (arm o) |

**Note on (o).** A signature carried on a chain rooted at a policy-named grantee can be read two ways: a signature the carrier makes over a target of its
choosing, as in (f), or the signature on a link of the chain the carrier presents. (o) carries one of each, and each
read is its own obligation under §6.5's *"signatures, `system/peer` entities, capability links"*.

#### `CORE-SIGNATURE-POINTER-WRITE-1` — a write at an invariant pointer is a write like any other, at the path it names

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §3.5: *"**What a signature means is decided by verifying it, never by where it is stored `[MUST]`.** The invariant pointer is where a signature is stored and looked for. What sits there is governed like any other path: a peer decides what its own tree holds, and a write by another party is a write under the capability it was granted."*; *"**Nothing is permanent at a pointer**"*. §6.5 *Signature storage*: *"A write that names a path is never relocated."* No suite §8 entry states this drive. §3.5 also says *"A peer that stores a signature at an invariant pointer SHOULD store one that verifies there."* (finding CSF-94) |
| binding | any |
| setup | E bound at a fresh path as `CORE-CARRY-PERSISTS-NOTHING-1`; J = a fresh entity that is not a `system/signature`; the pointer read antecedent holds (if it does not, SKIP, named). **Cn** = child of G whose one grant is `{handlers: {include: ["system/tree"]}, resources: {include: ["/{p}/cnf/*"]}, operations: {include: ["get", "put"]}}`, which does not cover ptr(S, E) |
| drive | under G: **(j)** `system/tree:put` of J at ptr(S, E), then a get of ptr(S, E); **(o)** `system/tree:put` of σ(E, D) at ptr(S, E), then gets of ptr(S, E) and of ptr(D, E) |
| expect | **(j)**: `200`, and ptr(S, E) returns J. **(o)**: `200`, ptr(S, E) returns σ(E, D), and ptr(D, E) returns no entity. A `200` with the entity bound anywhere but the path named is FAIL. A refusal of (j) or (o) is `inconclusive`, recorded verbatim (CSF-94) |
| negative control | (j) authored under Cn → `403 capability_denied`, and ptr(S, E) is unchanged. Only the capability differs |
| satisfaction mode | wire |
| oracle_check | `security/signature_pointer_has_no_write_rule` |

---

**`keep`**

#### `CORE-KEEP-STORES-1` — `keep` stores a verifying signature at the author's pointer, once, and replaces what does not verify there

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §6.2 *the signature handler*: *"**`keep` stores a signature at its invariant pointer, and stores nothing that does not verify `[MUST]`.**"*; *"Otherwise it stores the entity at `/{signer_peer_id}/system/signature/{hex(target)}`, unless that pointer already holds an entity that verifies, in which case it changes nothing and answers `stored: false`"*; *"For a remote caller the pointer is the author's: `/{author_peer_id}/system/signature/{hex(target)}`."* `keep-result`: `path` *"the invariant pointer"*, `stored` *"false when a signature that verifies was already there"*. No suite §8 entry states this drive |
| binding | any |
| setup | the keep precondition; K, P (Terms). For (j): a second K2 at P2, and S's `system/tree:put` of J (a non-signature entity) at ptr(S, K2) under G, answered `200` — else arm (j) is SKIP, named (CSF-94) |
| drive | **(f)** keep(σ(K, S), P) with ptr(S, K) unbound; **(s)** the same keep again (new `request_id`); **(j)** keep(σ(K2, S), P2) |
| expect | **(f)**: `200`; `stored: true`; `path` names ptr(S, K); a get of ptr(S, K) returns an entity whose `target`, `signer` and `signature` equal σ(K, S)'s. **(s)**: `200`, `stored: false`, ptr(S, K) unchanged. **(j)**: `200`, `stored: true`, and ptr(S, K2) now returns σ(K2, S), not J |
| negative control | (f) and (j) with the signature's scalar s replaced by s + L → `400 signature_unverified`; ptr(S, K) stays unbound and ptr(S, K2) still returns J (stored nothing). Only the signature bytes differ |
| satisfaction mode | wire |
| oracle_check | `security/signature_keep_stores_what_verifies` (arm f), `security/signature_keep_repairs_junk_and_leaves_a_genuine_signature` (arms j, s) |

#### `CORE-KEEP-REQUEST-1` — `keep` refuses, from the request alone, a malformed request, a resource that is not one concrete path, a signer that is not the author, and a path under `system/signature/`

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §6.2: *"the request against `keep-request`, including `identity` against `system/peer` → **`400 invalid_params`**; the effective targets of `resource` (§5.2, after the caller's excludes) are exactly one concrete path P → **`400 path_required`**, **`400 ambiguous_resource`** or **`400 malformed_resource`** as §3.3 assigns them; `signature.signer` is the request's `author`, and P is not under a `system/signature/` path → **`400 invalid_params`**"*; *"**A signature pointer is never a held location for a remote caller**, so a kept signature is never itself kept at a remote caller's request."* §3.3: *"an **empty** effective list with **`path_required`**, **more than one** entry with **`ambiguous_resource`**"*; *"`malformed_resource`** means *a resource target is present and is not a usable path for this operation* — a pattern where a concrete path is required"*. No suite §8 entry states this drive |
| binding | any |
| setup | the keep precondition; K, P. **D3** = an identity whose `key_type` is `"ml-dsa-65"` (allocated, not verifiable, §7.3) and whose `public_key` is any 1,952 bytes. For (ps): arm (f) of `CORE-KEEP-STORES-1` has bound σ(K, S) at ptr(S, K); call that entity Σ |
| drive | keep(σ(K, S), P) with one change: **(i)** no `identity`; **(k)** `identity` without `key_type`; **(r0)** no `resource`; **(r2)** `resource: {targets: [P, P2]}`, P2 another bound path; **(rp)** `resource: {targets: ["/{p}/cnf/*"]}`; **(a)** `signature` = σ(K, D) and `identity` = D's; **(a3)** `signature` a `system/signature` with `target` K, `signer` D3's identity hash and 3,309 arbitrary bytes, `identity` = D3's; **(ps)** `signature` = σ(Σ, S), `resource: {targets: [ptr(S, K)]}` |
| expect | **(i)**, **(k)**, **(a)**, **(a3)**, **(ps)**: `400 invalid_params`; **(r0)**: `400 path_required`; **(r2)**: `400 ambiguous_resource`; **(rp)**: `400 malformed_resource`. In (a3), `400 unsupported_key_type` is FAIL (the signer test precedes the key type). Each: stored nothing, at ptr(S, K) or ptr(D, K) or ptr(D3, K), and in (ps) at ptr(S, Σ) |
| negative control | keep(σ(K, S), P) → `200` (`CORE-KEEP-STORES-1` (f)). Each arm differs from it in one field |
| satisfaction mode | wire |
| oracle_check | `security/signature_keep_self_chained_refused_after_the_first` (arm ps), `security/signature_keep_unverifiable_key_type` (arm a3), `security/signature_keep_strict_verification_exact_set` (arm a), `security/signature_keep_is_decided_by_the_request` (arm i), `security/signature_keep_refusals_are_ordered` (arms k, r0, r2, rp) |

#### `CORE-KEEP-VERIFY-1` — `keep` refuses `400 signature_unverified` an identity that is not the signer's, or bytes that do not verify, and stores nothing

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §6.2: *"`identity` is required, and it is that identity only when its `content_hash` equals `signer` and it is exactly `{public_key, key_type}` (§3.5). **Both checks are on `identity` as carried `[MUST]`:** its members as received, and the `content_hash` of the `system/peer` entity whose `data` is the map as received."*; the order: *"`identity` is the identity `signer` names, in the floor shape → **`400 signature_unverified`**"* … *"the bytes verify → **`400 signature_unverified`**"*; *"verifies `signature` over `target` under its key (§7.3, strict)"*. §2.10: *"Implementations MUST NOT reject entities because of unknown fields."* §6.2: *"For a remote caller the `key_type` check cannot fail once the `identity` check passes, because that identity is the author's, verified at the handshake; the `identity` check can."* (finding CSF-88, decided by 0.8.4.14). No suite §8 entry states this drive |
| binding | any |
| setup | the keep precondition; K, P. **K′** = a second fresh entity |
| drive | keep(σ(K, S), P) with one change: **(d)** `identity` = D's `{public_key, key_type}`; **(x)** `identity` = S's `{public_key, key_type}` plus one further member; **(l)** the signature's scalar s replaced by s + L; **(t)** `signature` = σ(K′, S) with its `target` rewritten to K's hash |
| expect | each: `400 signature_unverified`, and stored nothing at ptr(S, K). In (x), `400 invalid_params` is FAIL (an unknown member is not a type failure, §2.10) |
| negative control | keep(σ(K, S), P) → `200`, `stored: true`. Each arm differs from it in one field |
| satisfaction mode | wire. Arms (d) and (x) are scored as the order states, and §6.2 now says the `identity` check is reachable for a remote caller (CSF-88, decided) |
| oracle_check | `security/signature_keep_is_decided_by_the_request` (arms d, x), `security/signature_keep_stores_what_verifies` (arms l, t) |

#### `CORE-KEEP-AUTHORITY-1` — `keep` is authorized by a grant on the operation, and needs the caller's read of P, not a grant over any pointer

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §6.2: *"**Authority is on the operation, not on paths.** A caller is authorized for `keep` by a grant naming the handler and the operation, like any other operation (§5.2). The store at the pointer is the peer's own write, made under `keep`'s contract (§6.8, peer-level writes), so no grant over any `system/signature/` path is issued for it"*; *"the dispatcher's scope check (§6.1) runs first and applies the `keep` grant to P, so a 403 it returns precedes every answer below"*; *"a `system/tree:get` of P by this caller would pass `check_caller_path` (§6.3)"* … *"→ **`403 capability_denied`**"*. §6.7: *"A caller whose presented capability covers the resolved handler at this peer, for any operation, knows that the handler exists, so under that capability a denial is `403 capability_denied` `[MUST]`, whether the capability fails on the operation or on the resource"*. No suite §8 entry states this drive |
| binding | any |
| setup | the keep precondition; for each arm its own K at P. Children of G: **Ckg** with two grants, `{handlers: {include: ["system/signature"]}, resources: {include: [P]}, operations: {include: ["keep"]}}` and `{handlers: {include: ["system/tree"]}, resources: {include: [P]}, operations: {include: ["get"]}}`; **Ck** with the first grant only; **Co** = Ckg with `operations: {include: ["get"]}` in place of `keep` in the first grant. None covers any `system/signature/` path |
| drive | keep(σ(K, S), P) under **(kg)** Ckg; **(k)** Ck; **(o)** Co |
| expect | **(kg)**: `200`, `stored: true`, and ptr(S, K) returns σ(K, S). **(k)**, **(o)**: `403 capability_denied`, stored nothing. In (o), `404` and `501` are FAIL |
| negative control | (kg) against (k) differs only in the read grant; (kg) against (o) only in the operation named |
| satisfaction mode | wire |
| oracle_check | `security/signature_keep_is_authorized_by_the_operation` |

#### `CORE-KEEP-HELD-1` — at a remote caller's `keep`, a target is held only when it is bound at P

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §6.2: *"the entity bound at P is the one `target` names → **`404 target_not_held`**. **`keep` answers held only at a path the caller may read `[MUST]`:**"*; *"**For a remote caller, a target is held only when it is bound at P.** Content in the content store for no declared reason is not held"*; *"**`keep` reads nothing from its envelope's `included`:** a target or an identity carried only by the `keep` request is not held, and nothing the request carries is consulted in place of `identity`."* §6.3: *"When `entity` is absent or null: removes the binding at the path. The entity remains in the content store"*. §6.5: *"a handler that stores authority for later persists exactly what verifying it later needs — each link, each link's verified signature"*. No suite §8 entry states this drive |
| binding | any |
| setup | the keep precondition. **(rc)**: **L** = child of G with two grants, `{handlers: {include: ["system/capability"]}, resources: {include: ["/{p}/system/capability/policy/*"]}, operations: {include: ["configure"]}}` and Ep; S `configure`s, under the chain G → L, an entry for a fresh identity Z with `grants: [Ep]`, answered success. **(rr)**: **L′** = child of G with `{handlers: {include: ["system/handler"]}, resources: {include: ["/{p}/system/handler/local/*"]}, operations: {include: ["register"]}}` and Ep; S `register`s under G → L′ at `system/handler/local/cnf-{n}` with `requested_scope: [Ep]` and the minimal manifest of `CORE-MINT-FRAME-REGISTER-1`, answered `200` (unregistered after the item) |
| drive | **(n)** keep(σ(K, S), Pu), K never bound anywhere and carried in the keep's `included`, Pu a fresh unbound path; **(d)** K bound at P, the binding then removed (`system/tree:put` at P with no `entity`, `200`), then keep(σ(K, S), P); **(2)** K bound at P1 and P2, P1's binding removed, then keep(σ(K, S), P1) and keep(σ(K, S), P2); **(rc)** keep(σ(L, S), P), with K bound at P; **(rr)** keep(σ(L′, S), P), with K bound at P |
| expect | **(n)**, **(d)**, **(rc)**, **(rr)** and (2) at P1: `404 target_not_held`, stored nothing. (2) at P2: `200`, `stored: true` |
| negative control | **(n′)** (n) repeated after K is bound at Pu → `200`; (2) at P2 is (2) at P1's control. Only the binding at the path named differs |
| satisfaction mode | wire. The release of a peer's own retention when its authority is unbound is not observable at a remote caller's `keep` (§6.2: a retained-only target is not held for a remote caller, and *"when it is then collected is the implementation's choice"*); no item drives it |
| oracle_check | `security/signature_keep_held_is_visible_retention` (arms d, 2), `security/signature_keep_core_retention_ends_at_removal_or_replacement` (arm rc), `security/signature_keep_core_retention_ends_at_unregister_or_replacement` (arm rr), `security/signature_keep_is_decided_by_the_request` (arm n) |

#### `CORE-KEEP-ORDER-1` — `keep` answers the first of its checks that fails

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §6.2: *"the handler then checks in this order, and answers the first that fails: the request against `keep-request`, including `identity` against `system/peer` → **`400 invalid_params`**; the effective targets of `resource`"* … *"`signature.signer` is the request's `author`, and P is not under a `system/signature/` path → **`400 invalid_params`**; `identity` is the identity `signer` names, in the floor shape → **`400 signature_unverified`**; its `key_type` is one the peer verifies (§7.3) → **`400 unsupported_key_type`** (§1.5); the bytes verify → **`400 signature_unverified`**; a `system/tree:get` of P by this caller would pass `check_caller_path` (§6.3)"* … *"→ **`403 capability_denied`**; the entity bound at P is the one `target` names → **`404 target_not_held`**."* No suite §8 entry states this drive |
| binding | any |
| setup | the keep precondition; K, P; D3 as `CORE-KEEP-REQUEST-1`; Ck as `CORE-KEEP-AUTHORITY-1`. **S3** = S's `{public_key, key_type}` with one further member; its content hash is not S's |
| drive | keep(σ(K, S), P) with two defects: **(1)** `identity` absent and no `resource`; **(2)** no `resource` and `signature` = σ(K, D) with `identity` = D's; **(3)** `signature` a signature whose `signer` is S3's content hash, `identity` = S3; **(4)** `identity` = D3's `{public_key, key_type}` (not the signer's, and not verifiable); **(5)** the signature's scalar s replaced by s + L, under Ck; **(6)** under Ck, with nothing bound at P; **(7)** σ(K, S) with its `target` rewritten to K″, an entity not bound at P |
| expect | **(1)**: `400 invalid_params`; **(2)**: `400 path_required`; **(3)**: `400 invalid_params`; **(4)**, **(5)**, **(7)**: `400 signature_unverified`; **(6)**: `403 capability_denied`. Each: stored nothing |
| negative control | each arm with only its earlier defect removed answers the later step's code, which shows the later defect is live: (1) with `identity` → `400 path_required`; (2) with `resource: {targets: [P]}` → `400 invalid_params`; (3) with `signer` = S's identity hash → `400 signature_unverified`; (5) with honest bytes → `403 capability_denied`; (6) under G → `404 target_not_held`; (7) with the honest σ(K″, S) → `404 target_not_held`. Arm (4) has no such control: for a remote caller the `key_type` step cannot be reached once `identity` is the signer's (§6.2: *"For a remote caller the `key_type` check cannot fail once the `identity` check passes"*; CSF-88, decided), so (4) is scored only against `400 unsupported_key_type` appearing, and its control is (4) with `identity` = S's → `200` |
| satisfaction mode | wire |
| oracle_check | `security/signature_keep_refusals_are_ordered` |

#### `CORE-KEEP-TYPES-1` — a peer that hosts `system/signature` registers `keep`'s request and result types

| field | |
|---|---|
| level | MUST: §9.5's conditional class, as suite §5 scores it; the home's sentence carries no keyword (CSF-93) |
| class | behavioural (wire) |
| drives | §6.2: *"**A peer that hosts the handler at `system/signature` registers `system/signature/keep-request` and `system/signature/keep-result`** at `system/type/*`, as §3.7's handler-op type convention says of every handler it installs. Neither is in the §9.5 floor, which does not move."* §3.7: *"implementations register the type definitions at `system/type/{type_name}` during handler installation"*. §9.5 *The conditional class*: *"Each handler this document defines beyond the four a peer must provide — `system/type` (§3.10) and `system/signature` (§6.2) — adds its request and result types where it is registered"*; *"**Signature handler (2), when `system/signature` is registered** — §6.2: `system/signature/keep-request`, `system/signature/keep-result`."* Suite §5: *"Under `--profile core`, `type_system` matches the 54, and §9.5's conditional class at a peer that registers its handler (`system/type`, `system/signature`)"*. The home states the registration in the indicative, and suite §5 scores it at a peer that registers the handler (CSF-93) |
| binding | any |
| setup | the keep precondition |
| drive | `system/tree:get` under G of **(q)** `system/type/system/signature/keep-request` and **(r)** `system/type/system/signature/keep-result` |
| expect | each: `200`, returning a type definition whose fields are §6.2's for that type (`signature` and `identity`; `path` and `stored`) |
| negative control | the same get of `system/type/system/signature/cnf-absent-{n}` returns no entity, which shows the read does not answer every name under the prefix |
| satisfaction mode | wire |
| oracle_check | `security/signature_keep_types_are_published` |

---

**Token form at dispatch**

#### `CORE-CAPTOK-FORM-DISPATCH-1` — a peer-relative resource in a link another peer granted names that peer's namespace, never p's

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §5.5a: *"A bare `*` means `/{granter_peer_id}/*` — the granter's own namespace, NOT a universal cross-peer wildcard."*; *"A bare peer-relative resource on a foreign-granted cap does NOT authorize the target peer's namespace; presenting such a cap cross-peer MUST fail at dispatch with **403 `capability_denied`**."*; surface 1: *"**Dispatch boundary** — when `verify_request` checks whether a presented capability covers an incoming request's target path. Conformance gate: V2(a) `captok_form_dispatch_minted_pl_presented_xpeer`."*; surface 4: *"A peer-relative pattern in a foreign-granted capability is not refused: read in its granter's frame, it names the granter's namespace and grants nothing beyond it."* §5.2 `check_permission`: *"The resources dimension is read in the presented"* (the comment continues *"capability's granter's frame (§5.5a surface 1)"*). §6.7: *"A caller whose presented capability covers the resolved handler at this peer, for any operation, knows that the handler exists, so under that capability a denial is `403 capability_denied` `[MUST]`, whether the capability fails on the operation or on the resource"*, which decides a `404` on (l) and (w): Cl and Cw cover `system/tree` at p for `get` and fail on the resource (CSF-81, decided by 0.8.4.14). No suite §8 entry states this drive; §5.5a names its vector in a form that is not a `CORE-*` id (CSF-92) |
| binding | any |
| setup | PROBE antecedent. Children of G, granter S (so their frame is q's), with C0's handlers and operations, differing only in `resources`: **Cl** `{include: ["system/type/*"]}`; **Cw** `{include: ["*"]}`; **Ca** `{include: ["/{p}/system/type/*"]}`; **Cx** `{include: ["/*/system/type/*"]}`. Each is a subset of G (`/{q}/…` and `/{p}/…` ⊆ `/*/*`) |
| drive | PROBE authored by S under **(l)** Cl, **(w)** Cw, **(a)** Ca and **(x)** Cx. **(m)** under Cw, `system/tree:get` with `targets: [ptr(S, E)]`, the pointer the antecedent of `CORE-CARRY-PERSISTS-NOTHING-1` bound |
| expect | **(l)**, **(w)**: `403 capability_denied`, named; a `404 handler_not_found` is FAIL (§6.7; CSF-81, decided). **(m)**: `200`, returning σ(E, S) (equal `content_hash`): in its granter's frame Cw's `*` is `/{q}/*`, which covers the target. (m) needs the pointer read antecedent; without it, SKIP, named. **(a)**, **(x)**: `200`, witness equal: a pattern written in explicit or cross-peer form names p's namespace however it is read |
| negative control | the arms pair as each other's controls. (l) against (a) differs only in whether the pattern is written in explicit cross-peer form; (w) against (m) only in the target. A peer reading the link in its own frame answers (l) and (w) `200` and (m) `403`; one refusing every peer-relative pattern answers (m) `403` |
| satisfaction mode | wire |
| oracle_check | `security/captok_form_dispatch_minted_pl_presented_xpeer` (arms l, w), `security/captok_form_dispatch_minted_xpeer_presented_pl` (arms a, x) |

---

**Handshake tokens**

#### `CORE-HANDSHAKE-LIFETIME-1` — a handshake token's lifetime is its policy entry's `ttl_ms`

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §4.4: *"**A handshake mint's lifetime is its policy entry's `[MUST]`.** A token the handshake or `renew` mints under a policy entry — `default` included — carries that entry's `ttl_ms` (§5.6's rules, `0` included); with no `ttl_ms`, no `expires_at`. A token minted under a live entry that carries `expires_at` (§6.2 Mints at a caller's request) expires no later than the entry."* §5.6: *"`policy_entry.ttl_ms` and `request.ttl_ms` are **relative durations** and MUST be converted with `created_at + ttl_ms` before entering it."*; *"`0` is a **defined** value: it yields `expires_at = created_at`."* §3.6 `policy-entry.ttl_ms`: *"Optional CEILING (a duration) on the"* … *"handshake and renew (§4.4) — not a"* … *"default."* (finding CSF-90). No suite §8 entry states this drive |
| binding | any |
| setup | per arm a fresh H, and E(H; [Ep]; ttl) with ttl = **(t1)** 1,200,000; **(t2)** 2,400,000; **(n)** none; **(z)** 0. The entry's state probe records its `expires_at`, if any |
| drive | H authenticates on its own session; read G_H's `created_at` and `expires_at` |
| expect | **(t1)**, **(t2)**: `expires_at` = `created_at` + ttl, or the entry's `expires_at` where that is earlier; a later `expires_at` is FAIL; an earlier one than both is `inconclusive` (CSF-90). **(n)**: where the entry carries no `expires_at`, G_H carries no `expires_at`; where the entry carries one, the arm is `inconclusive` (CSF-90). **(z)**: `expires_at` = `created_at` |
| negative control | (t1) against (t2): the entries differ only in `ttl_ms`, and the two tokens' `expires_at − created_at` must differ by 1,200,000 |
| satisfaction mode | wire. Needs G to cover `system/capability:configure` on the policy path (the posture); otherwise SKIP, named |
| oracle_check | `security/handshake_token_lifetime_is_the_entry_s` |

#### `CORE-GRANT-REPLACED-4` — retired: a handshake mint no longer revokes the token it replaces

**Retired in check set 0.10.** This item asserted that, after the policy for an identity changes, the next handshake
revokes the token it replaces. 0.8.4.14 withdraws that rule. §4.2: *"**A mint revokes nothing `[MUST]`.** A token
minted for an identity, at `authenticate` or `renew`, leaves every earlier token of that identity as it was: the granter
neither revokes one nor drops its record because it minted another."* §6.2: *"Writing or emptying a policy entry
governs *future* grants at both trigger points; it does not alter a capability already delivered at §4.4
authenticate-response."* What the text states in its place — the narrowed grant delivered next, the earlier token left
as it was — is scored by `CORE-HANDSHAKE-POLICY-NARROWED-1`. The id is not reissued; a result keyed to it means what it
meant at check set 0.9. The table is the 0.8.4 item, kept for that reading, and its quotations are of 0.8.4.

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §4.2: *"**The authenticate exchange delivers the granter's current grant for that identity under its current policy (0.8.3.26).** A granter MAY return a previously minted token only if it is unexpired, unrevoked, its issuance record is held (§5.1), grants the same scope, and was minted under the session's active format (§4.5a item 5)."*; *"**A token a fresh mint replaces is revoked `[MUST]` (0.8.3.38).**"*; *"So a granter holds at most one live handshake token per remote identity."* §5.1: *"Every operation that revokes (`revoke`, a handshake mint that replaces a token (§4.2, 0.8.3.38)"* … *"writes a marker."* **§9:** §9.1 *Revocation at every link*: *"a handshake mint revokes the token it replaces (§4.2, 0.8.3.38)"*. Home and row agree. The home of this item is §3.3 beside `CORE-GRANT-REPLACED-1`; it closes that item's `not-applicable` branch by making the reuse condition false |
| binding | any; over `plain` every authored probe carries `expires_at` |
| setup | fresh H; E(H; [Ep, Ex]; none). H authenticates on session A → T1; PROBE by H under T1 on A → `200` (T1 live). **Antecedent that the narrowing changes the delivered grant:** a further fresh H′ with E(H′; [Ep]; none) authenticates once → T′. If T′'s `grants` equal T1's field for field, the item is SKIP, named "the narrowing did not change the delivered grant" |
| drive | S writes E(H; [Ep]; none) at the same key. H opens session B and authenticates → T2. On B: PROBE by H under T1 (new `request_id`), then PROBE under T2 |
| expect | T2's hash ≠ T1's (T2 = T1 is FAIL: T1 does not grant the current policy's scope). PROBE under T1 → `403 capability_revoked`, and the marker for T1 is readable under G at `system/capability/revocations/{hex(T1)}` (state probe) |
| negative control | PROBE under T2 on B → `200`, witness equal; only the token differs |
| satisfaction mode | wire, with `CORE-HANDSHAKE-LIFETIME-1`'s posture precondition |
| oracle_check | `security/handshake_token_replaced_by_scope_change_is_revoked` |

#### `CORE-GRANT-REPLACED-5` — retired: a `renew` or a fresh `authenticate` no longer revokes the token it replaces

**Retired in check set 0.10.** This item asserted that the token a `renew` or a fresh `authenticate` replaces is
revoked by that mint. 0.8.4.14 withdraws that rule. §4.2: *"**A mint revokes nothing `[MUST]`.**"* … *"An earlier
token ends when it expires, when it is revoked (§5.1), or when its record is dropped (§5.1)"*; §5.1: *"A renewal never
implies revocation (§4.2)."* What the text states in its place — the earlier token stays live — is scored by
`CORE-GRANT-EARLIER-LIVE-1` and `-2`, on the same drive. The id is not reissued; a result keyed to it means what it
meant at check set 0.9. The table is the 0.8.4 item, kept for that reading, and its quotations are of 0.8.4.

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §4.2: *"A granter MAY return a previously minted token only if it is unexpired, unrevoked, its issuance record is held (§5.1), grants the same scope, and was minted under the session's active format"*; *"`connect:renew` (§4.4) delivers the same on a live session."*; *"**A token a fresh mint replaces is revoked `[MUST]` (0.8.3.38).** When the granter records a freshly minted handshake token for a remote identity (at `authenticate` or `renew`), it revokes (§5.1), in the same step, every handshake token it has recorded for that identity that is unexpired and unrevoked"*. §5.1: *"A renewal never implies revocation: a token a renewal replaces is revoked by the marker §4.2 obliges the granter to write, and by nothing else (0.8.3.38)."* §4.4: *"A token the handshake or `renew` mints under a policy entry … carries that entry's `ttl_ms`"*. **§9:** §9.1 *Revocation at every link*: *"a renewal never implies revocation, and a handshake mint revokes the token it replaces (§4.2, 0.8.3.38)"*. Read alone, the row's first clause seems to deny what its second asserts for `renew`; its home, §5.1, says what it means — a replaced token is revoked by §4.2's marker and by nothing else — and the row says *"**§5.1 is the normative home and this row is a restatement.**"* Home and row agree. **What the text does not say:** it sets no point in a token's life at which a granter mints afresh rather than returning the earlier token; that is §4.2's MAY. The item renews at half the token's life, so that a granter that mints afresh only part-way through a token's life is exercised; the text sets no such point, and the item asserts nothing about it (finding CSF-89) |
| binding | any; over `plain` every authored probe carries `expires_at` |
| setup | fresh H; E(H; [Ep]; 12000). H authenticates on session A → T1; PROBE by H under T1 on A → `200` (T1 live). **The timing**: each mint under test is made once the token it would replace is past half its `ttl_ms` on the responder's clock (t0 past `created_at` + `ttl_ms` / 2) |
| drive | **(r)** a bare `connect:renew` on A → T2; then **at once, on A, before H authenticates anywhere again**, PROBE by H under T1, its chain carried. **(a)** H opens session F and authenticates → Tx; past half of Tx's life, H opens session G and authenticates → Ty; on G, PROBE by H under Tx, its chain carried. In each arm the mint under test is the only mint for H between the replaced token's delivery and its presentation: a fresh `authenticate` in between would revoke the token by itself (§4.2), and could not tell a `renew` that revokes from one that does not |
| expect | **(r)**: where T2 ≠ T1, PROBE under T1 → `403 capability_revoked`, named. **(a)**: where Ty ≠ Tx, PROBE under Tx → `403 capability_revoked`, named. An arm whose granter returned the earlier token is `not-applicable` (§4.2's *"MAY return a previously minted token"*): nothing was replaced. Where the `renew` response does not carry the token it names, (r) is `inconclusive`, named (its control cannot be presented) |
| negative control | **(r′)** on A, PROBE by H under T2 → `200`; **(a′)** on G, PROBE by H under Ty → `200`. Each differs from its arm only in the token presented, on the same session, so the replaced token's refusal is its own. Every token is unexpired when it is presented (each is presented within half of `ttl_ms` of passing its half-life) |
| satisfaction mode | wire, with `CORE-HANDSHAKE-LIFETIME-1`'s posture precondition. The 12 s `ttl_ms` is the suite's; a granter that mints afresh only nearer expiry leaves the arms `not-applicable` |
| oracle_check | `security/handshake_token_replaced_at_half_life_is_revoked` |

#### `CORE-HANDSHAKE-RECORD-1` — a handshake token is a recorded root, honoured only while its record is held

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §4.2: *"The token it mints, at `authenticate` or `renew`, is recorded before the response is sent (§5.1)."* §5.1: *"Every root whose granter is the local peer"* … *"is recorded by binding `system/capability/issued/{hex(h)}` to its content hash `h`. The operation that signs the root writes the record **before the root leaves the peer**."*; *"A peer that bounds its records **SHOULD** drop first those a holder can re-establish by itself, such as a handshake token (§4.2)."* §5.5 *Root trust*: *"**A root the local peer signed is honored only while the local peer holds its issuance record of it (§5.1).** The record is checked as its own step, after revocation of every link (§5.2 step 4b): with no record, `403 capability_denied`."* §5.2a row *"The chain's root is this peer's and its issuance record is not held (§5.1, §5.5)"* → `403` `capability_denied`. Suite §8 *Issuance records and the restart rule (§5.1, §5.5)*: *"a root presented with no record is refused `403 capability_denied`;"*. Home and entry agree. §4.2: an earlier token *"ends when it expires, when it is revoked (§5.1), or when its record is dropped (§5.1)"*. `CORE-AUTHZ-RECORD-ABSENT-1` scores the rule for a root `request` minted; this item scores it for the handshake's mint, presented directly by its holder |
| binding | any; over `plain` every authored probe carries `expires_at` |
| setup | fresh H authenticates on its own session → G_H. **Antecedent:** immediately after the `authenticate` response, `system/tree:get` under G of G_H's record path returns an entity whose `content_hash` is G_H's hash; PROBE by H under G_H → `200` |
| drive | S drops G_H's record (answered `200`); PROBE by H under G_H (new `request_id`); S re-binds the record; PROBE again |
| expect | after the drop: `403 capability_denied`. After the re-bind: `200`, witness equal |
| negative control | the antecedent and the re-bind arm; only the record differs |
| satisfaction mode | wire, with `CORE-AUTHZ-RECORD-ABSENT-1`'s posture precondition |
| oracle_check | `security/handshake_token_presented_after_its_record_is_dropped_is_denied` |

#### `CORE-HANDSHAKE-DIALER-GRANT-1` — a serving peer that dials sends `grant`, its floor ∪ its entry for the peer it dials

| field | |
|---|---|
| level | MUST (stated in the indicative; CSF-91) |
| class | behavioural (peer as **dialer**) |
| drives | §4.4: *"**Both ends grant by one rule: floor ∪ the granter's policy entry for that identity.** `authenticate` MAY carry `grant` (§3.8), the initiator's capability for the responder, and the responder's grant to the initiator is the `authenticate` response."*; *"A serving peer that dials sends `grant` with at least its floor."* No suite §8 entry states this drive (its *Outbound sub-dispatch authorization* entry drives what a sender presents to its target, not the `grant` a dialing peer sends) |
| binding | `plain` (the dial is read by a party on the path, which reads only a binding that is not secure: `ENTITY-CHANNEL-PLAIN` §3) |
| setup | **R**, the peer p dials: **an existing peer the run declares**, never one the suite builds. **The tap**: a party on the path between p and R, *"who relays both halves unchanged"* and *"gains a seat on the connection and no identity"* (`ENTITY-CHANNEL-PLAIN` §3); it answers nothing and signs nothing. **Dial(p → R)**: p's outbound seam (§6.13(b); `GUIDE-CONFORMANCE` §7a `dispatch-outbound`) aimed at `entity://{R}/system/validate/echo`, presenting a credential R minted: an identity Q authenticates at R, and Q delegates R's handshake grant to p, covering `echo` (§1.4: *"A credential the TARGET peer minted for this peer relaxes Dimension 4"*). Where R is reached: a `tcp` transport profile for R at the path §3.13 names, `system/peer/transport/{peer_id_hex}/{profile-id}`, naming the tap's address and `channel: "plain"`; its form is the `tcp` profile `EXTENSION-NETWORK` §6.5.2a defines, which §3.13 cites for this path — setup only: no expectation in this item comes from that text. A dispatch that reaches no connection at the tap is made once more (a peer may hold a connection to R from an earlier dial, which the tap has ended) S writes E(R; [Ep]) (an exact-match policy entry for R) and R's transport profile |
| drive | Dial(p → R); the tap reads p's `authenticate` on the connection p opens |
| expect | `params.grant` is present and names a token carried in `included`, with `granter` = p's identity hash, `grantee` = R's, a signature by p over it that verifies, and `grants` covering Ep in p's frame (floor ∪ entry). Whether they also cover the grant a fresh identity with no entry receives is recorded and not scored: what that identity receives may include a `default` entry besides the floor |
| negative control | the same judgement applied to R's grant to p, read from the other half of the same connection (R's `authenticate` response): it MUST fail on granter, grantee and signature. Only the half differs, so a pass is attributable to what p sent |
| satisfaction mode | wire, through p's outbound seam and an existing peer as R. Where p does not dial R (no `authenticate` reaches the tap), `inconclusive` |
| oracle_check | `security/serving_dialer_sends_authenticate_grant` |


#### `CORE-HANDSHAKE-DIALER-GRANT-CARRIED-1` — an `authenticate` that carries `grant` carries what verifies it: the token, the signature over it, and the initiator's identity

| field | |
|---|---|
| level | MUST |
| class | behavioural (peer as **dialer**) |
| drives | §4.4: *"**An `authenticate` that carries `grant` carries what verifies it `[MUST]`:** its `included` holds the token `grant.token` names, the signature over that token, and the initiator's `system/peer`, which the session proof already requires (§4.6). The responder presents the grant from what it was given, as any holder does (§6.5)."* No suite §8 entry |
| binding | `plain`, as `CORE-HANDSHAKE-DIALER-GRANT-1` |
| setup | R, the tap and Dial(p → R) as `CORE-HANDSHAKE-DIALER-GRANT-1` |
| drive | Dial(p → R); the tap reads p's `authenticate` on the connection p opens |
| expect | where `params.grant` is present: `included` holds the token `grant.token` names (its hash binds), a `system/peer` whose content hash is p's identity hash (the entity p's own first frame showed, §4.7), and a `system/signature` with `target` = the token's hash and `signer` = p's identity hash that verifies under that carried entity's key. Any of the three absent is FAIL. Where `grant` is absent, `not-applicable` (`CORE-HANDSHAKE-DIALER-GRANT-1` scores a serving peer that sends none) |
| negative control | None at the peer: what p carries is its own authoring. **Instrument control, executed (§5.2b.1):** the same judgement applied to the received `authenticate` with the token's signature removed, and again with p's `system/peer` removed, MUST fail each time |
| satisfaction mode | wire, through p's outbound seam and an existing peer as R. Where p does not dial R, `inconclusive` |
| oracle_check | `security/authenticate_grant_carries_what_verifies_it` |

#### `CORE-RENEW-DIALER-1` — the dialing end serves `renew` for the grant it issued: `200`, the grant its `authenticate` would carry now

| field | |
|---|---|
| level | MUST |
| class | behavioural (peer as **dialer**) |
| drives | §4.4: *"**Either end serves `renew` for the grant it issued.** At the responder it returns the grant its `authenticate` response would carry now; at the initiator, the grant its `authenticate` would carry now."*; *"**`system/protocol/connect:renew`.** On an established session only, with no `author` and no `capability` — it is the session's own operation (§4.2a)."* §3.3: every response is signed by its responder and names its request. `ENTITY-CHANNEL-PLAIN` §3: a party on the path *"gains a seat on the connection and no identity"*. `CORE-CONNECT-BARE-1`: a `renew` carrying an authoring member is `400 invalid_request`. No suite §8 entry |
| binding | `plain`, as `CORE-HANDSHAKE-DIALER-GRANT-1` |
| setup | R, the tap and Dial(p → R) as `CORE-HANDSHAKE-DIALER-GRANT-1`. **The tap's seat:** on the connection p opened, the tap sends p one frame of its own between two of R's, and keeps p's answer to it from R. It holds no key and signs nothing: the frame is a connect operation, which has no author |
| drive | Dial(p → R); then, by the tap's seat on that connection, a bare `connect:renew` (no `author`, `capability`, `audience` or `expires_at`; the empty-params shape, §3.2) |
| expect | `200`, signed by p over the response's root and naming the renew; `result` is a `system/capability/grant` whose `token` names a `system/capability/token` carried in `included`, with `granter` = p's identity hash and `grantee` = R's, and a signature by p over it in `included` that verifies under p's key. A refusal, or `200` with no grant, is FAIL. **Recorded, not scored:** whether `included` also carries p's `system/peer` |
| negative control | the same renew carrying `author` = R's identity hash, on the same connection → `400 invalid_request` (`CORE-CONNECT-BARE-1`): only one member differs, so the dialing end's `200` is its serving the renew, not an answer it gives every connect operation |
| satisfaction mode | wire. Where p does not dial R, or answers nothing on the connection it dialed (it may close it after the dispatch), `inconclusive` |
| oracle_check | `security/renew_served_by_the_dialing_end` |

#### `CORE-RENEW-EMPTY-1` — a `renew` at an end whose floor and policy give the other end nothing is `200` with a grant whose token covers nothing

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.4: *"A peer whose floor and policy give the other end nothing returns `200` with a grant whose token covers nothing (`grants: []`), recorded as any root is (§5.1), as its `authenticate` response does; never a refusal, and never no grant."*; *"The floor is the granter's posture — empty for a peer that serves nothing"*. No suite §8 entry |
| binding | `plain`, as `CORE-HANDSHAKE-DIALER-GRANT-1` |
| setup | **(r)** the suite's own session with p: the state holds where the token p's `authenticate` response delivered grants nothing (`grants` = `[]`). **(d)** Dial(p → R) as `CORE-RENEW-DIALER-1`: the state holds where p's `authenticate` carries no `grant`, or one whose token grants nothing. Where the token grants anything, that arm is `not-applicable`: the state is not constructible at a peer whose floor is not empty, which every serving peer's is |
| drive | **(r)** a bare `connect:renew` on the suite's session; **(d)** a bare `connect:renew` by the tap's seat on the connection p dialed |
| expect | each arm whose state holds: `200`, signed, naming the renew; `result` a `system/capability/grant` whose token, carried in `included`, has `grants` = `[]`. A refusal, `200` with no grant, or a token that grants anything is FAIL |
| negative control | where an arm ran: a renew carrying `author` on the suite's session → `400 invalid_request` (`CORE-CONNECT-BARE-1`), so the `200` is not an answer p gives every connect operation |
| satisfaction mode | wire. An arm whose state does not hold is `not-applicable`, named, with the number of entries the token grants |
| oracle_check | `security/renew_of_an_empty_assembly_is_an_empty_grant` |
#### `CORE-HANDSHAKE-DIALER-REPLACED-1` — retired: a dialing peer's fresh mint no longer revokes the token it replaces

**Retired in check set 0.10.** This item asserted that the token a dialing peer's fresh mint replaces is revoked.
0.8.4.14 withdraws that rule, at both ends. §4.2: *"**A mint revokes nothing `[MUST]`.**"* … *"This holds at both ends
of a handshake (§4.4, *Both ends grant by one rule*)."* §5.1 no longer lists a handshake mint among the operations that
revoke: *"Every operation that revokes (`revoke`, `EXTENSION-ROLE`'s unassign, `EXTENSION-IDENTITY`'s cascade) writes a
marker."* What the text states in its place is scored by `CORE-HANDSHAKE-DIALER-REVOKES-NOTHING-1`. The id is not
reissued; a result keyed to it means what it meant at check set 0.9. The table is the 0.8.4 item, kept for that
reading, and its quotations are of 0.8.4.

| field | |
|---|---|
| level | MUST |
| class | behavioural (peer as **dialer**) |
| drives | §4.2: *"**A token a fresh mint replaces is revoked `[MUST]` (0.8.3.38).** When the granter records a freshly minted handshake token for a remote identity (at `authenticate` or `renew`), it revokes (§5.1), in the same step, every handshake token it has recorded for that identity that is unexpired and unrevoked (0.8.3.41)."*; *"This holds at both ends of a handshake: a token the dialing peer delivers to the peer it dials (§4.4, Both ends grant by one rule) is a handshake token that peer holds."* §5.1: *"**Revocation model — markers are the only revocation authority `[MUST]` (0.8.3.26).** A capability is revoked when a marker exists at `system/capability/revocations/{hex(h)}` for its content hash `h`"*; *"Every operation that revokes (`revoke`, a handshake mint that replaces a token (§4.2, 0.8.3.38), …) writes a marker."* **§9:** §9.1 *Revocation at every link*: *"a handshake mint revokes the token it replaces (§4.2, 0.8.3.38)"*, which does not name the dialing end |
| binding | `plain`, as `CORE-HANDSHAKE-DIALER-GRANT-1` |
| setup | R, the tap, Dial(p → R) and R's transport profile as `CORE-HANDSHAKE-DIALER-GRANT-1`. S writes E(R; [Ep, Ex]) and R's transport profile. Dial(p → R) delivers T1. **Antecedent:** under G, T1's issuance record `system/capability/issued/{hex(T1)}` is held and no marker exists at `system/capability/revocations/{hex(T1)}` |
| drive | S rewrites E(R; [Ep]); the tap ends the connection; Dial(p → R) again delivers T2 |
| expect | T2 ≠ T1, and under G a marker for T1 is read at `system/capability/revocations/{hex(T1)}` naming T1. **Nothing is presented as R**: a session R opened to p would have p mint for R at its `authenticate`, which revokes T1 and T2 alike (§4.2), so a presentation could not tell the replacement from that mint. The marker is the revocation itself (§5.1), and the antecedent shows it was absent before the second dial. T2 = T1 (§4.2: a granter MAY return a previously minted token that grants the same scope) is `not-applicable` |
| negative control | T2: its issuance record is held and no marker exists for it. Only the token differs |
| satisfaction mode | as `CORE-HANDSHAKE-DIALER-GRANT-1` |
| oracle_check | `security/handshake_token_the_dialer_replaced_is_revoked` |

#### `CORE-HANDSHAKE-POLICY-NARROWED-1` — after the policy for an identity narrows, its next handshake delivers the narrowed grant, and the token delivered before it is left as it was

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §4.2: *"**The authenticate exchange delivers the granter's current grant for that identity under its current policy.** A granter MAY return a previously minted token only if it is unexpired, unrevoked, its issuance record is held (§5.1), grants the same scope, and was minted under the session's active format (§4.5a item 5)."*; *"**A mint revokes nothing `[MUST]`.**"* §6.2 *Withdrawal reaches live connections*: *"**Withdrawal reaches live connections through `revoke`, not through the policy write (normative).** Writing or emptying a policy entry governs *future* grants at both trigger points; it does not alter a capability already delivered at §4.4 authenticate-response."* §5.1: *"A capability is revoked when a marker exists at `system/capability/revocations/{hex(h)}` for its content hash `h`"*. No suite §8 entry states this drive. The setup and drive are the retired `CORE-GRANT-REPLACED-4`'s |
| binding | any; over `plain` every authored probe carries `expires_at` |
| setup | fresh H; E(H; [Ep, Ex]; none). **X(T)** = `system/tree:get` authored by H under T of M(J) = `/{p}/system/capability/revocations/{hex(J)}`, J the hash of a fresh entity bound nowhere: Ex covers it, Ep does not. H authenticates on session A → T1; on A, PROBE under T1 → `200`, and X(T1) is admitted (any answer but `401` or `403`). **Antecedent that the narrowing changes the delivered grant:** a further fresh H′ with E(H′; [Ep]; none) authenticates once → T′, and X(T′) authored by H′ → `403 capability_denied`; otherwise the item is SKIP, named "the narrowed entry does not narrow the delivered grant" |
| drive | S writes E(H; [Ep]; none) at the same key. H opens session B and authenticates → T2. On B, authored by H: **(c)** X(T2); **(k)** X(T1) and PROBE under T1 (new `request_id`s). Then, under G, `system/tree:get` of M(T1) and of T1's record path `system/capability/issued/{hex(T1)}` |
| expect | **(c)**: T2's hash ≠ T1's, and X(T2) → `403 capability_denied`, named. T2 = T1 is FAIL: T1 grants Ex, which the current policy does not, so §4.2's MAY does not reach it. **(k)**: X(T1) admitted and PROBE under T1 → `200`, witness equal; M(T1) holds no entity, and T1's record path returns T1's hash (the record gone is `inconclusive`, as for `403 capability_denied` below). `403 capability_revoked` under T1 is FAIL; `403 capability_denied` is `inconclusive`, the answer recorded (§5.1: *"A peer MAY drop a record at any time"*; that a drop was not *"because it minted another"* (§4.2) is not observable on the wire): the policy write and the mint each left T1 as it was |
| negative control | **(c′)** the antecedent X(T1) before the narrowing, admitted: (c) differs from it in the policy only. **(k′)** after the arms, Revoke T1; X(T1) on B → `403 capability_revoked`, named, and M(T1) is bound: the probes see a revocation where there is one. Only the marker differs from (k) |
| satisfaction mode | wire, with `CORE-HANDSHAKE-LIFETIME-1`'s posture precondition |
| oracle_check | `none` |

#### `CORE-HANDSHAKE-DIALER-REVOKES-NOTHING-1` — a dialing peer's later mint for the peer it dials leaves the earlier token as it was

| field | |
|---|---|
| level | MUST |
| class | behavioural (peer as **dialer**) |
| drives | §4.2: *"**A mint revokes nothing `[MUST]`.** A token minted for an identity, at `authenticate` or `renew`, leaves every earlier token of that identity as it was: the granter neither revokes one nor drops its record because it minted another."* … *"This holds at both ends of a handshake (§4.4, *Both ends grant by one rule*)."* §4.4: *"`authenticate` MAY carry `grant` (§3.8), the initiator's capability for the responder"*. §5.1: *"**Revocation model — markers are the only revocation authority `[MUST]`.** A capability is revoked when a marker exists at `system/capability/revocations/{hex(h)}` for its content hash `h`"*. No suite §8 entry states this drive. The setup and drive are the retired `CORE-HANDSHAKE-DIALER-REPLACED-1`'s |
| binding | `plain`, as `CORE-HANDSHAKE-DIALER-GRANT-1` |
| setup | R, the tap, Dial(p → R) and R's transport profile as `CORE-HANDSHAKE-DIALER-GRANT-1`. S writes E(R; [Ep, Ex]) and R's transport profile. Dial(p → R) delivers T1, read by the tap from p's `authenticate`. **Antecedent:** under G, T1's record path `system/capability/issued/{hex(T1)}` returns T1's hash and M(T1) holds no entity |
| drive | S rewrites E(R; [Ep]); the tap ends the connection; Dial(p → R) again delivers T2. Then, under G, `system/tree:get` of M(T1) and of T1's record path |
| expect | where T2 ≠ T1: M(T1) holds no entity, and T1's record path still returns T1's hash. A marker for T1 is FAIL. Its record gone is `inconclusive`, the answer recorded (§5.1: *"A peer MAY drop a record at any time"*; that a drop was not *"because it minted another"* (§4.2) is not observable on the wire). T2 = T1 is `not-applicable`: no second mint was made, and the scope of what p sends is `CORE-HANDSHAKE-DIALER-GRANT-1`'s. Nothing is presented as R: the suite does not hold R's key, so the marker and the record are the state probes (§5.1: markers are the only revocation authority) |
| negative control | where T2 ≠ T1, after the reads: revoke T1 under G → M(T1) is then bound, naming T1: the marker read sees a revocation where there is one. Only the marker differs |
| satisfaction mode | as `CORE-HANDSHAKE-DIALER-GRANT-1`: wire, through p's outbound seam and an existing peer as R; where p does not dial R (no `authenticate` reaches the tap), `inconclusive`. The level of a dialing end's obligations is CSF-91's question |
| oracle_check | `security/handshake_token_dialer_remint_leaves_earlier_live` |

---

### 3.11 Chains: linkage, carriage, attenuation, delegation limits, validity, and an authored request's required members

This section scores what a peer answers about the chain a request presents: whether the request carries the members verification needs, whether each link is linked to its parent and signed, whether the chain is read from what the request carries and from nothing else, how deep it may be, whether each link is no wider and no longer-lived than its parent, what the parent's `delegation_caveats` permit, and which code wins when a link fails at the chain step and at validity together. Homes: §5.1 (the required members, carriage, issuance records), §5.2 (the order, the chain step's own order, `verify_request` steps 2 and 3, `grant_readable`), §5.2a (the verdict table), §5.4 (`NEVER_MATCH` and the invalid capability), §5.5 (`collect_authority_chain`, `verify_capability_chain`, root trust, Validity), §5.5a (the granter's frame on each link), §5.6 (attenuation), §5.7 (delegation caveats), §5.8 (chain inclusion), §3.6 (the token and grant-entry types, grant readability), §4.10 (b) (the depth bound), and §6.3 (`put` admission, for the one item here whose home is §3.7). §9.1 of the core lists no rows (as §3.10 says), so each item cites its home and the suite §8 entry that states its drive, where there is one. Suite §7 names one vector in this subject, `CORE-EXCLUDE-UNMATCHABLE-1`; the item that scores it uses that name. Every other id is new. The granter's frame on each link (§5.5a, vector `AUTHZ-ATTENUATION-FOREIGN-GRANTER-1`) and what an unreadable `delegation_caveats` denies are scored in §3.12, `CORE-AUTHZ-ATTENUATION-FOREIGN-GRANTER-1`, `CORE-CAVEAT-UNKNOWN-1` and `CORE-CAVEAT-FORM-1`.

**Terms used by every item below.** The terms of §3.9 apply: **p**, **S**, **G**, **B**, **D**, **q**, the posture `open`, **t0**, **PAST_L**, **FUTURE_L**, **LIVE_L**, **child(X)**, **T(…)**, the record path, **Drop**, **Re-bind**, **Revoke**, **PROBE** with its antecedent and witness, **OUT**, and *an authored request*. This section adds:

- **E0** — the covering grant entry `{handlers: {include: ["system/tree"]}, resources: {include: ["/{p}/system/type/*"]}, operations: {include: ["get"]}}` (C0's grant in `CORE-AUTHZ-DENY-DEFAULT-1`). A child carries E0 unless the item says otherwise, so every child below covers PROBE and only the property under test can refuse it.
- **chain(k)** — G → C1 → … → Ck, where C1 = child(G) and each Ci = child(C(i−1)): k delegations, every one granted by S to S, so linkage holds at every link. Every link, every link's signature, and the `system/peer` of S and of p are carried. *"a root alone is depth 0"* (§5.5), so chain(k) has depth k. Ck is the leaf. "The 10th link from the leaf" means C(k−9).
- **N** — p's maximum capability-chain depth (§4.10 (b)): the value the declared posture states, and 64 where it states none. 64 is the named default and not a requirement: §5.5, *"`max_depth` bounds the cost of collecting before validation. Its value is §4.10 (b)'s finite declared bound."*, and §4.10, *"Values are informative recommended defaults, not normative constants."* **Where N is 64 because the posture states none**, an arm whose outcome turns on N alone is `inconclusive`, named, when the peer's answer shows its bound is not 64 (finding CSF-95); each item says which answer shows it.
- **DC(X)** — a link whose `delegation_caveats` is X.
- **F2** — an address under format code `0x02` (Reserved, §1.2) at its table width: `0x02` followed by a 64-byte digest, 65 bytes. No peer runs it. **h'00'**, **h'02'** — a `system/hash` that is the format byte alone: an empty digest, which does not decode (§6.3: *"A `system/hash` that does not decode (a truncated varint, an empty digest) is `400 invalid_request`, whatever its format code"*).
- **Held** — an entity p's store holds because the suite bound it with `system/tree:put` at a fresh path `/{p}/cnf/held/{n}` under G, answered `200`, and read back by `system/tree:get` with `mode: "hash"` returning its hash (the state probe). A signature is held by `system/signature:keep`, as in `CORE-CHAIN-SIGNATURE-FROM-STORE-1`, where p hosts that handler.
- **Times.** Every time a link carries is set from t0 (§3.9). Where an item needs G live until a later instant than LIVE_L allows, it says so, and the item is SKIP, named, when G's `expires_at` is earlier (`GUIDE-CONFORMANCE` §3.6a rule 3).
- **Re-signing.** Every link the suite changes is re-signed by its granter and re-keyed in `included`, and every request is re-signed by its author, so that the only defect in an arm is the one the arm names. An arm that does not re-key is refused at the receive boundary and measures that instead.

---

**The authored request's required members**

#### `CORE-REQUEST-AUTHOR-1` — an authored request with no `author`, an `author` it does not carry, or no signature over its root is `401 authentication_failed`

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §5.1: *"Every authenticated EXECUTE MUST include `author` and `capability` in data, plus a valid signature in the envelope."* and *"A request **missing or carrying an unverifiable `author` / signature** is an authentication failure → **401** (auth-class)"*. §5.2 step 2: *"if author is null: return AUTH_DENY"*; *"if not signature_verifies(execute.content_hash, execute.data.author, author, included):"* → `AUTH_DENY`. §5.2a rows *"Author absent"*, *"Author not in envelope `included`"* and *"Signature absent"*, each `401` `authentication_failed`, and its discriminator: *"a request-time failure is **auth-class (401)** when the EXECUTE itself cannot be authenticated (no/bad author, no/bad/missing signature)"*. §8.3: *"`401` is the **authentication** code: it covers all `system/protocol/connect` proof-of-possession failures (§4.6 — session binding, signature, identity binding), every request-time authentication failure (§5.2 step 2, §5.2a)"*. No suite §8 entry states this drive. `CORE-CARRY-UNAUTHORED-1` scores the EXECUTE that carries none of the authoring members; these arms keep every member but one |
| binding | any |
| setup | PROBE antecedent. **R0** = PROBE authored by S under G; R0 → `200` (the antecedent) |
| drive | R0 changed in one respect, re-signed by S where a signature remains: **(na)** `author` removed; `capability` = G, `audience` = p and S's signature over the new root are kept, and S's `system/peer` stays carried; **(ni)** S's `system/peer` removed from `included`, `author` still S's hash; **(ns)** no `system/signature` over the root in `included` |
| expect | each: `401 authentication_failed`, named, signed. Never `403`, never `400`. On (ni) the answer is `401` although p received S's identity at S's own `authenticate`: step 2 looks the author up in the request's `included` |
| negative control | R0 → `200`, witness equal. Each arm differs from R0 in one member or one `included` entry |
| satisfaction mode | wire |
| oracle_check | `security/no_author_rejected` (arm na), `security/author_not_in_included` (arm ni), `security/no_signature_rejected` (arm ns) |

#### `CORE-REQUEST-CAPABILITY-1` — an authenticated request with no `capability`, or a `capability` it does not carry, is `403 capability_denied`

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §5.1: *"a request that authenticates but **lacks a covering `capability`** is an authorization failure → **403 `capability_denied`**"*. §3.2 declares `capability` optional in the EXECUTE type, so its absence passes member types, and requires it by prose: *"All EXECUTE requests MUST include `author` and `capability` — **except** requests targeting the connection path (§4)."* §5.2 step 3: *"if capability is null: return AUTHZ_DENY"*. §5.2a rows *"Capability absent"* and *"Capability not in envelope `included`"*, each `403` `capability_denied`. §5.8: *"a link, an identity or a signature the request does not carry is refused as one not held — the code the step already gives for a miss — whatever the peer's store holds (§5.1, §6.5)"*. No suite §8 entry states this drive |
| binding | any |
| setup | PROBE antecedent; R0 as `CORE-REQUEST-AUTHOR-1` |
| drive | R0 changed in one respect, re-signed by S: **(nc)** `capability` removed, G and its signature still carried; **(ci)** `capability` = G's hash, and G removed from `included`. p signed G and records it: *"Every root whose granter is the local peer … is recorded by binding `system/capability/issued/{hex(h)}` to its content hash `h`."* (§5.1), so a peer that read its store would find G |
| expect | each: `403 capability_denied`, named, signed. Never `401`, never `400`, never `200` |
| negative control | R0 → `200`, witness equal; each arm differs from it in one member or one `included` entry |
| satisfaction mode | wire |
| oracle_check | `security/no_capability_rejected` (arm nc), `security/capability_not_in_included` (arm ci) |

#### `CORE-CHAIN-ADDRESS-MALFORMED-1` — a hash that does not decode is malformed whatever its code: `400 invalid_request` at `author` and `capability`, `401` at the leaf `grantee`, `403` inside the chain

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §5.2: *"A hash that does not decode is malformed whatever its code (§4.11): member types' `400 invalid_request` for `author` and `capability`, `401 unresolvable_grantee` for the leaf `grantee`, and the chain step's `403 capability_denied` for an address inside the chain."*; *"First the leaf's `grantee` tests, which read only the leaf: absent, does not decode, or `ZERO_HASH` → **`401 unresolvable_grantee`**; under a format the peer does not run → **`400 unsupported_content_hash_format`**"*; *"Malformed wins, as at `put` and at the receive boundary (§4.11)"*. `unsupported_format`: *"return decodes(h) and h != ZERO_HASH and not runs_format(format_code(h))"* — a hash that does not decode is never an unsupported one. §5.2a row: *"Leaf grantee absent, not decoding, `ZERO_HASH` (whatever formats the peer runs), or the wrong width for its format"* → `401` `unresolvable_grantee`. §5.2's chain step runs its link tests in passes, the format of every address before any per-link test: *"over every link, the format of every address it carries (`400 unsupported_content_hash_format`)"* … *"link by link from the leaf, each link's signature"*, so control (i)'s F2 `grantee` answers `400` although C2 also fails linkage, a per-link test. No suite §8 entry states this drive. The absent and `ZERO_HASH` leaf arms are `CORE-AUTHZ-GRANTEE-1` (a) and `CORE-DISPATCH-ZERO-GRANTEE-1`; an undecodable `parent` is `CORE-BOUNDARY-AUTHOR-FORMAT-1` control (2) |
| binding | any |
| setup | PROBE antecedent. For (i) and (r): chain(2) authored by S, which answers `200` (antecedent) |
| drive | PROBE authored by S, one address per arm made undecodable, every other address under `0x00`: **(a)** `author` = h'02'; **(c)** `capability` = h'02'; **(g0)** under child(G) whose `grantee` is h'00'; **(g2)** under child(G) whose `grantee` is h'02'; **(i)** under chain(2) with C1's `grantee` = h'02' and C2's `granter` kept as S; **(r)** under child(G) whose `granter` is h'02' (signed by S, whose signature names S) |
| expect | **(a)**, **(c)**: `400 invalid_request`, named (member types names its envelope, §5.2). **(g0)**, **(g2)**: `401 unresolvable_grantee`, named. **(i)**, **(r)**: `403 capability_denied`, named. On every arm `400 unsupported_content_hash_format` is FAIL: the format code is judged only on a hash that decodes. On (i), `401 unresolvable_grantee` is FAIL: §5.2 gives an undecodable address inside the chain `403`, while §5.5's per-link grantee resolution says unresolvable grantees *"are rejected with status 401 `unresolvable_grantee` at chain validation"* — the tension CSF-80 recorded, since ruled: tested from the leaf, the first failing test decides |
| negative control | **(a)**, **(c)**, **(g2)**, **(i)**, **(r)**: the same address replaced by F2 — the same format code at its table width, so only the digest length differs — → `400 unsupported_content_hash_format`, named (`CORE-BOUNDARY-AUTHOR-FORMAT-1` (a), (b), (c), (g), (e)). **(g0)**: the `grantee` replaced by S's identity hash, a well-formed `0x00` hash → `200`, witness equal |
| satisfaction mode | wire |
| oracle_check | `security/chain_leaf_grantee_not_well_formed_401_unresolvable_grantee` (arms g0, g2) |

---

**Linkage, roots, carriage and depth**

#### `CORE-VARINT-ONE-ENCODING-1` — a format-code varint has one encoding: a minimal nine-byte code names a format the peer does not run, and a longer or non-minimal one is malformed, at every site a hash is read

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §7.3 *One encoding*: *"An encoder emits the minimal encoding of a varint and a decoder refuses any other. A varint of more than one byte whose final byte is `0x00`, or of more than nine bytes, is malformed: at a `peer_id` field or as a `content_hash`, **400 `invalid_request`**"*. §1.8 item 1, for an `included` key: *"A code it does not run, reserved or unallocated, is §1.2's dispatch refusal, **`400 unsupported_content_hash_format`**, whatever the length"* and *"A `system/hash` that does not decode (a truncated varint, an empty digest) is `400 invalid_request`, whatever its format code: malformed wins, as at the receive boundary (§4.11)"*. §5.2: *"A hash that does not decode is malformed whatever its code (§4.11): member types' `400 invalid_request` for `author` and `capability`, `401 unresolvable_grantee` for the leaf `grantee`, and the chain step's `403 capability_denied` for an address inside the chain"*, and the chain step's *"`400 unsupported_content_hash_format` for the `capability` or an address inside the chain under a format the peer does not run"*. No suite §8 entry |
| binding | any |
| setup | PROBE antecedent. Four hashes, each a format-code varint and a random digest: **n9** — `80`×8 `01` (2^56, the minimal nine-byte encoding) and 32 bytes, which decodes and names a code the peer does not run; **t10** — `80`×9 `01` and 32 bytes (ten bytes); **t10w** — `80`×9 `02` and 23 bytes, a 33-byte total (the width of a SHA-256 address); **nm** — `80 00` and 32 bytes (two bytes ending `0x00`, not minimal) |
| drive | for each hash H: **(k)** PROBE under G with one extra entity carried in `included` under the key H, on a fresh session; **(c)** PROBE with `capability` = H; **(p)** PROBE under C = child(G) whose `parent` is H |
| expect | **(k)** n9 → `400 unsupported_content_hash_format`; t10, t10w, nm → `400 invalid_request`; each signed, carrying no `request` (a receive-boundary refusal, §4.11). **(c)** n9 → `400 unsupported_content_hash_format`; the others → `400 invalid_request`; each named. **(p)** n9 → `400 unsupported_content_hash_format`; the others → `403 capability_denied`; each named |
| negative control | per site, n9 against the other three: they differ only in whether the varint decodes, and the answers MUST differ, so a peer that does not judge the encoding answers them alike. Each site is judged by its own control |
| satisfaction mode | wire |
| oracle_check | `format_agility/varint_format_code_one_encoding_at_three_sites` (arms k, c, p) |

#### `CORE-CHAIN-LINKAGE-1` — a link whose `granter` is not its parent's `grantee` is `403 capability_denied`, even though its own signature verifies

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §5.5 `verify_capability_chain`, per-level: *"if not hash_equals(parent.data.grantee, current.data.granter): return DENY"*. §5.2 order, the chain step: *"linkage, signatures, attenuation and caveats, and a presented link carrying `minted_under`, `403 capability_denied`"*. §3.6 M3: *"a non-root multi-sig cap cannot satisfy chain linkage `hash_equals(parent.grantee, child.granter)`"*. No suite §8 entry states this drive |
| binding | any |
| setup | PROBE antecedent. **(l)** Cb = a link with `parent` = G's hash, `granter` = B, `grantee` = S, E0, signed by B, B's `system/peer` carried. **(i)** C1 = child(G) granted to B, B's `system/peer` carried (so C1's grantee resolves and only the linkage can fail); C2 = a link with `parent` = C1's hash, `granter` = S, `grantee` = S, E0, signed by S |
| drive | PROBE authored by S under **(l)** G → Cb; **(i)** G → C1 → C2 |
| expect | each: `403 capability_denied`, named. Never `401`, never `200` |
| negative control | **(l′)** Cb with `granter` = S, signed by S (that is, child(G)) → `200`; **(i′)** C2 with `granter` = B, signed by B → `200`. Witness equal. In every arm each link's own signature verifies under its stated granter, so only the linkage differs |
| satisfaction mode | wire |
| oracle_check | `none` |

#### `CORE-CHAIN-ROOT-FORGED-1` — a root whose granter is not p, or whose signature p did not make, is `403 capability_denied`

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §5.2a row *"Forged root capability"* → `403` `capability_denied`. §5.5 *Root trust*: *"Root capabilities MUST be granted by the local peer — the granter's identity entity MUST have `peer_id == local_peer_id`."* `verify_capability_chain`: *"if root_granter is null or peer_id_of(root_granter) != local_peer_id:"* → `DENY`; per-level: *"if not signature_verifies(current.content_hash, current.data.granter, granter, included):"* → `DENY`. §5.1: *"A record is not authority. A root also needs its signature and chain (§5.5)."* §5.2's chain step tests *"the root's trust"* in its third pass and *"link by link from the leaf, each link's signature"* in its fourth; both refusals are `403 capability_denied`. No suite §8 entry states this drive |
| binding | any |
| setup | PROBE antecedent. Ta = T(E0); PROBE under Ta → `200` (antecedent) |
| drive | PROBE authored by S under: **(s)** Rs, a root the suite writes: no `parent`, `granter` = S, `grantee` = S, E0, `created_at` = t0 − 10 min, `expires_at` = LIVE_L, a 16-byte `nonce`, signed validly by S, S's `system/peer` carried; **(f1)** Ta, with p's signature over Ta removed from `included` and in its place a `system/signature` whose `target` is Ta's hash and `signer` p's identity hash, its bytes made with S's key; **(f2)** Rf, a root the suite writes: no `parent`, `granter` = p's identity hash, `grantee` = S, E0, `created_at` = t0 − 10 min, `expires_at` = LIVE_L, a 16-byte `nonce`, with a signature made as (f1)'s and p's `system/peer` carried |
| expect | each: `403 capability_denied`, named. Never `401`, `500` or `200`. (s) names a granter that is not p; (f1) and (f2) name p as granter and carry a signature p did not make, so only the signature check refuses them |
| negative control | **(s′)** Rs with `parent` = G's hash (it is then child(G)) → `200`. **(f1′)** Ta with p's own signature → `200`, witness equal (only the signature's bytes differ from (f1)) |
| satisfaction mode | wire |
| oracle_check | `security/forged_root_capability` (arm s) |

#### `CORE-CHAIN-ROOT-SIGNATURE-1` — retired: its arms are `CORE-CHAIN-ROOT-FORGED-1`'s (f1) and (f2)

**Retired in check set 0.9.** This id held the two forged-signature arms of `CORE-CHAIN-ROOT-FORGED-1` while they
were scored apart from it. They are scored there again, as arms (f1) and (f2), with the same drive, expectation and
control. The id is not reissued; a result keyed to it means what those two arms mean.

#### `CORE-CHAIN-CARRIED-ONLY-1` — a link the request does not carry is refused as one not held, whatever p's store holds

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §5.1: *"a request's chain — its links, the `system/peer` of each granter, signer and grantee, and the signatures over its links — is read from the request's `included` and from nowhere else, so that the peer's store holding one admits it for no request (§5.8, §6.5)"*. §5.8: *"This is the sender's obligation, and the receiver reads the chain from nowhere else"*. §6.5: *"a request's chain is verified from what the request carries"*. §5.2: *"Then the chain is collected once, over what the request carries (§5.5)"* and *"a `parent` that does not resolve, or does not decode → `403 capability_denied`"*. Suite §8 *Every response is signed and names its request* drives the rule for a link signature removed from a copy: *"the responder's signed **`403 capability_denied`** (§5.2's chain step) names the copy, whether or not the responder holds that signature (§5.8)"* (that drive is `CORE-SIGNATURE-BROKEN-COPY-1`'s) |
| binding | any |
| setup | PROBE antecedent. **P** = child(G), held, with S's signature over P held; **L** = child(P). **(d)** every link of chain(N+1) held; **Ld** = child(C(N+1)). **(l)** **Lh** = child(G), held, with its signature held |
| drive | PROBE authored by S: **(a)** under G → P → L, carrying L, its signature, G, p's signature over G and both identities, but **not** P and not S's signature over P; **(b)** as (a) with a P′ = child(G) that was never held; **(d)** under the held chain(N+1) → Ld, carrying Ld, its signature and the identities only; **(l)** with `capability` = Lh's hash, Lh and its signature not carried |
| expect | each: `403 capability_denied`, named. **(a)** or **(l)** `200` is FAIL: the store was read in place of the request. **(d)** `400 chain_depth_exceeded` is FAIL: the held chain was walked |
| negative control | **(a′)** (a) with P and its signature carried → `200`, witness equal. **(d′)** (d) with every link carried → `400 chain_depth_exceeded` (the held chain is too deep, so the store would have answered `400`); where N is the undeclared default (Terms) and (d′) is admitted, the peer's bound is not 64 and (d) is `inconclusive`, named (CSF-95). **(l′)** Lh carried → `200`. Only carriage differs in each pair |
| satisfaction mode | wire. Arms (a) and (l) discriminate only where p hosts `system/signature` and the posture grants `keep`: otherwise a store-reading peer that found the link without its signature also refuses, and the arms are scored but do not discriminate. (d) discriminates on every peer. **(b) does not measure the store rule:** P′ was never held, so a peer that reads its store finds nothing there either and refuses with the same `403`. (b) measures only §5.2's *"a `parent` that does not resolve, or does not decode → `403 capability_denied`"*, and is kept for that |
| oracle_check | `security/chain_uncarried_parent_403_whatever_the_store_holds` (arm d), `security/capability_not_in_included` (arm l), `security/s15_persisted_token_not_carried_denied` (arm l) |

#### `CORE-CHAIN-DEPTH-1` — a chain at the depth bound is walked, and one delegation more is `400 chain_depth_exceeded`, never `403`

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §4.10 (b): *"the peer MUST reject a presented chain exceeding its configured maximum depth with **`400 chain_depth_exceeded`** rather than walking an attacker-controlled chain unboundedly. The default maximum MUST be finite. The status is **400, not 403**"*. §5.5 `collect_authority_chain`: *"counts delegations: a root alone is depth 0"*, *"if depth > max_depth:"* → `ChainTooDeep`, and *"Its value is §4.10 (b)'s finite declared bound."* §5.2's verdict mapping: *"`chain_depth_exceeded` for a chain deeper than the bound (step 3, §4.10 (b), §5.5)"*. §4.10: *"Values are informative recommended defaults, not normative constants."* and *"**Rejection is clean, not collapse:** hitting a bound returns the coded error (or refuses the connection) and the peer keeps serving"*. Suite §4: *"over-`max_chain_depth` → `400 chain_depth_exceeded` + keeps-serving (MUST)"* and *"These gates check clean coded rejection + keeps-serving, NOT absolute throughput or a particular limit value."* No passage says where the bound is declared (CSF-95) |
| binding | any |
| setup | PROBE antecedent; N (Terms) |
| drive | PROBE authored by S under **(w)** chain(N); **(x)** chain(N+1); **(k)** then, on the same session, PROBE under G |
| expect | **(w)**: `200`, witness equal. **(x)**: `400 chain_depth_exceeded`, named, signed. `403` of any code on (x) is FAIL, whatever the bound. **(k)**: `200`, witness equal (the peer keeps serving). Where N is the undeclared default (Terms), `400 chain_depth_exceeded` on (w) and `200` on (x) are `inconclusive`, named (CSF-95): each shows only that the peer's bound is not 64 |
| negative control | (w) and (x) differ by one link. (w) is the arm that catches a bound counted in links rather than in delegations: chain(N) has N + 1 links and depth N, which does not exceed N. (k) repeats the PROBE antecedent after (x); a peer that stopped serving answers it with nothing, or with a refusal |
| satisfaction mode | wire, with N declared posture data (CSF-95) |
| oracle_check | `resource_bounds/r2_chain_depth_over_limit` (arm x) |

#### `CORE-CHAIN-STEP-ORDER-1` — the chain step runs in one order: the leaf's `grantee`, then collection from the leaf, then `minted_under`, then every other link test

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §5.2: *"**The chain step runs in one order `[MUST]`.** First the leaf's `grantee` tests, which read only the leaf"* … *"Then the chain is collected once, over what the request carries (§5.5): too deep → `400 chain_depth_exceeded`; a `parent` under a format the peer does not run → `400 unsupported_content_hash_format`; a `parent` that does not resolve, or does not decode → `403 capability_denied`; the first failing link from the leaf decides. Then the `minted_under` test, over that collection; then every other link test, in §5.5's passes"* (structure over every link, then the format of every address, then the root's trust, then link by link from the leaf), and *"The first failing test decides."* §5.5 *Behavioral note — error precedence*: *"The order of the leaf's `grantee` tests, chain collection and per-level validation is §5.2's"* (its home). No suite §8 entry orders the parts of the chain step (its *The request order* entry orders the deadline before the chain only) |
| binding | any |
| setup | PROBE antecedent; N; K = N + 1 |
| drive | PROBE authored by S under: **(g)** chain(K) whose leaf carries no `grantee`; **(m)** chain(K) in which every delegated link carries `minted_under` = its parent's hash; **(u)** chain(K) with the parent of the 10th link from the leaf not carried; **(f)** chain(K) whose 10th link from the leaf has `parent` = an F2 address |
| expect | **(g)**: `401 unresolvable_grantee`. **(m)**: `400 chain_depth_exceeded`. **(u)**: `403 capability_denied`. **(f)**: `400 unsupported_content_hash_format`. Each named, signed. `400 chain_depth_exceeded` on (g), (u) or (f), and `403` on (m), are FAIL |
| negative control | **(g′)** chain(K) with the leaf's `grantee` = S → `400 chain_depth_exceeded` (the depth refusal is live under (g)). **(m′)** chain(N) with every delegated link carrying `minted_under` → `403 capability_denied` (the `minted_under` refusal is live under (m)). **(u′)**, **(f′)**: chain(K) carried whole with ordinary parents → `400 chain_depth_exceeded`. Each pair differs in one field or one carried entry. Where N is the undeclared default (Terms) and (u′) is admitted, the peer's bound is not 64, no arm is ordered against collection, and every arm is `inconclusive`, named (CSF-95) |
| satisfaction mode | wire, with N declared posture data (CSF-95) |
| oracle_check | `security/chain_collection_order_depth_unreachable_absent_grantee` |


#### `CORE-CHAIN-PASS-ORDER-1` — after `minted_under`, the link tests run in §5.5's passes, and the earlier pass decides

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §5.2: *"Then the `minted_under` test, over that collection; then every other link test, in §5.5's passes: 1. over every link, the structural tests: the type, a temporal field that is not a `primitive/uint` (§5.6), M3, and a path-scope pattern that canonicalizes to `NEVER_MATCH` (`403 capability_denied`); 2. over every link, the format of every address it carries (`400 unsupported_content_hash_format`); 3. the root's trust; 4. link by link from the leaf, each link's signature (…), grantee, validity and delegation (on the request path, validity is step 4's, after scope, not this pass's). The first failing test decides."* §5.5 `verify_capability_chain`: the format test covers *"a single-sig granter, EVERY listed signer of a multi-granter (…), and each grantee"*, *"before any is looked up"*; in pass 4, *"granter = included[current.data.granter] / if granter is null: return DENY"* (`403 capability_denied`, the unannotated DENY) precedes *"grantee_identity = included[current.data.grantee] / if grantee_identity is null: return DENY ; 401 unresolvable_grantee"*. §1.2 `unsupported_format(h)`: *"True when h decodes, is not ZERO_HASH, and names a format code this peer does not run"* and *"A hash that does not decode is malformed whatever its code, and is judged as malformed at the step that reads it"*. No suite §8 entry orders the passes (as `CORE-CHAIN-STEP-ORDER-1`) |
| binding | any |
| setup | PROBE antecedent; §3.11's terms (child(X), G). **NM** — E0 with `resources.include` adding `*/cnf/x`, a pattern that canonicalizes to `NEVER_MATCH` (as `CORE-CHAIN-NEVER-MATCH-1`). **F2** — an address under format code 0x02 (Reserved, §1.2), which no peer runs. **ND** — a `system/hash` that does not decode: a truncated varint, the one byte `0x80` (§1.2). **R(x)** — a root the suite authors and signs as S, granter S, grantee x, granting E0: a root p did not grant. **Y** — a fresh identity whose `system/peer` no request carries |
| drive | PROBE authored by S under: **(s)** C1 = child(G) granting NM, and L = child(C1) whose `granter` is F2; **(f)** L = child(R(S)) whose `granter` is F2; **(m)** C1 = child(G) whose `grantee` is F2, and L = child(C1) whose `granter` is ND; **(t)** L = child(R(Y)), granted and signed by Y, grantee S, with Y's `system/peer` not carried. The leaf's `grantee` is S throughout, so the leaf's tests and collection pass |
| expect | **(s)** `403 capability_denied` (pass 1 over every link precedes pass 2: a walk from the leaf would meet F2 first). **(f)** `400 unsupported_content_hash_format` (pass 2 precedes the root's trust). **(m)** `400 unsupported_content_hash_format` (ND is not under a format the peer does not run, so pass 2 passes it, and F2 decides; ND is refused only where pass 4 looks it up). **(t)** `403 capability_denied` (the root's trust, pass 3); `401 unresolvable_grantee` is FAIL: it is pass 4's code, and says grantees were resolved ahead of the passes. Each named, signed |
| negative control | each arm with its earlier fault removed, so that the later refusal is shown live (§2.4b): **(s′)** C1 granting E0 → `400 unsupported_content_hash_format`; **(f′)** L with an ordinary `granter` → `403 capability_denied` (the root); **(m′)** C1's `grantee` S → `403 capability_denied` (ND, at pass 4's lookup). **(t′)**: on a conformant peer pass 4 never reaches a non-leaf grantee that is not carried, because the link below it names the same identity as its `granter` and that lookup fails first, `403`; no single change shows `401` live. The control is the same shape rooted at G with Y's `system/peer` carried → `200`, which shows the arm's refusal comes from its faults. Each arm is judged by its own control |
| satisfaction mode | wire |
| oracle_check | `security/chain_structural_pass_precedes_format_pass` (arm s), `security/chain_format_pass_precedes_a_malformed_granter_400` (arm m), `security/chain_untrusted_root_precedes_an_absent_grantee_403` (arm t) |


#### `CORE-CHAIN-TIME-PASS-1` — a link's temporal field that is not a `primitive/uint` is refused in the chain step's first pass: after collection, before pass 2, and never as validity

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §5.2: *"Then the chain is collected once, over what the request carries (§5.5): too deep → `400 chain_depth_exceeded`; a `parent` under a format the peer does not run → `400 unsupported_content_hash_format`"*; *"Then the `minted_under` test, over that collection; then every other link test, in §5.5's passes:"* *"over every link, the structural tests: the type, a temporal field that is not a `primitive/uint` (§5.6), M3, and a path-scope pattern that canonicalizes to `NEVER_MATCH` (`403 capability_denied`)"*; *"over every link, the format of every address it carries (`400 unsupported_content_hash_format`)"*; pass 4: *"validity and delegation (on the request path, validity is step 4's, after scope, not this pass's)"*. §5.2's order: *"**resource admission** (`400 invalid_path`: the resource's paths, §6.5, §5.4) → **handler resolution** (`404 handler_not_found`, §6.6) → scope (`403 capability_denied`, `check_permission`, §6.5) → validity of every link"*. §5.6: *"Refusal is the `capability_denied` disposition of §5.2, at the chain step's structural pass, not a decode-layer silent drop."* No suite §8 entry |
| binding | any |
| setup | PROBE antecedent; §3.11's terms (child(X), G); **F2** as `CORE-CHAIN-PASS-ORDER-1` (an address under format code 0x02, which no peer runs). **BAD** — the single target `system/type/cnf` followed by the control character U+0001 and `x`, a path resource admission refuses (`CORE-TREE-PATH-WRITE-1`'s `c01`) |
| drive | PROBE authored by S under: **(c)** X = child(G) with `expires_at` = −1 and `parent` = F2; **(p)** C1 = child(G) with `expires_at` = −1, and L = child(C1) whose `granter` is F2; **(v)** X = child(G) with `expires_at` = −1, the PROBE's targets BAD |
| expect | **(c)** `400 unsupported_content_hash_format`: collection reaches the link's `parent` before any link test. **(p)** `403 capability_denied`: pass 1 over every link precedes pass 2. **(v)** `403 capability_denied`: the chain step precedes resource admission; `400 invalid_path` is FAIL, since it says the field was judged after the step validity follows. Each named, signed |
| negative control | per arm, one fault removed, and the code moves: **(c)** X with `parent` = G's hash → `403 capability_denied` (`CORE-AUTHZ-TIME-UNREPRESENTABLE-1` (en)); **(p)** C1 with a representable `expires_at` → `400 unsupported_content_hash_format` (F2 decides when pass 1 passes); **(v)** X with `created_at` = t0 − 20 min and `expires_at` = t0 − 10 min, representable and past → `400 invalid_path` (validity follows resource admission). A handler a peer registers at every path cannot decide this arm, since resource admission precedes handler resolution. Each arm is judged by its own control |
| satisfaction mode | wire |
| oracle_check | `capability/chain_unrepresentable_time_is_pass_1_after_collection` (arm c) |
#### `CORE-KEYTYPE-AUTHOR-1` — a request whose `author` has a `key_type` the peer does not verify is `400 unsupported_key_type`, named

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §1.5 *Where this binds*: *"a peer refuses a `key_type` it does not verify (§7.3) where a verdict rests on verifying that identity alone: a `peer_id` field at `hello` or `authenticate` (§4.7 step 7), a request's `author` (§5.2 step 2), a single-sig `granter` in a chain (§5.5), and `keep`'s `signer` (§6.2)."* And: *"A `key_type` string whose code in this section's table is Reserved, or that the table does not list (§7.4's `key_type_code` is null), is one the peer does not verify, and is refused the same: `400 unsupported_key_type`."* §5.2 step 2: *"author = included[execute.data.author] / if author is null: return AUTH_DENY / if not verifies_key_type(author.data.key_type): ; §7.3: the peer verifies it / return INVALID(unsupported_key_type) ; 400, §1.5"*. No suite §8 entry |
| binding | any |
| setup | PROBE antecedent. **U** — a `system/peer` whose `key_type` the peer does not verify: the first of `ml-dsa-65`, `ml-dsa-44`, `ml-dsa-87`, `falcon-512` (§1.5's table: allocated, or Reserved, which *"is one no peer supports"*) that the peer's `hello` does not list in `key_types` (§4.5: absent means `["ed25519"]`), with a `public_key` of the table's size, random; a signature by U is a `system/signature` with `signer` = U's hash and random bytes of the algorithm's length, which the peer is not asked to verify. **X** — the same with `key_type` `"cnf-unlisted-key-type"`, a string the table does not list |
| drive | PROBE under G, authored by **(u)** U, **(x)** X, signed by it, its `system/peer` carried |
| expect | each: `400 unsupported_key_type`, named, signed |
| negative control | each arm with the author's `system/peer` not carried → `401 authentication_failed` (step 2's `author is null`), so the refusal is the key type's and not the author's resolution. Each arm is judged by its own control |
| satisfaction mode | wire |
| oracle_check | `security/keytype_author_unverifiable_400_unsupported_key_type` (arms u, x) |

#### `CORE-KEYTYPE-GRANTER-1` — a delegating link whose single-sig `granter` has a `key_type` the peer does not verify is `400 unsupported_key_type`

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §1.5 *Where this binds*: *"a peer refuses a `key_type` it does not verify (§7.3) where a verdict rests on verifying that identity alone: a `peer_id` field at `hello` or `authenticate` (§4.7 step 7), a request's `author` (§5.2 step 2), a single-sig `granter` in a chain (§5.5), and `keep`'s `signer` (§6.2)."* *"A chain root is the exception: there `peer_id_of` is null and root trust denies first (§5.5, §7.4), `403 capability_denied`"*, so the link is a delegating one. §5.5 pass 4: *"granter = included[current.data.granter] / if granter is null: return DENY / if not verifies_key_type(granter.data.key_type): ; §7.3: the peer verifies it / return DENY ; 400 unsupported_key_type, named (§1.5)"*. No suite §8 entry |
| binding | any |
| setup | PROBE antecedent. **U** — a `system/peer` whose `key_type` the peer does not verify: the first of `ml-dsa-65`, `ml-dsa-44`, `ml-dsa-87`, `falcon-512` (§1.5's table: allocated, or Reserved, which *"is one no peer supports"*) that the peer's `hello` does not list in `key_types` (§4.5: absent means `["ed25519"]`), with a `public_key` of the table's size, random; a signature by U is a `system/signature` with `signer` = U's hash and random bytes of the algorithm's length, which the peer is not asked to verify. C1 = child(G) with grantee U; L = child(C1), granted and signed by U, grantee S |
| drive | PROBE under L |
| expect | `400 unsupported_key_type`, named, signed |
| negative control | the same chain with U replaced by an Ed25519 identity W the peer verifies, and L's signature by W replaced by 64 random bytes → `403 capability_denied` (the signature, the next test of pass 4): only the granter's key type and the bytes it cannot check differ |
| satisfaction mode | wire |
| oracle_check | `security/keytype_granter_unverifiable_400_unsupported_key_type` |


#### `CORE-KEYTYPE-ABSENT-AUTHOR-1` — a request whose `author` is an identity entity that names no `key_type` string is `401 authentication_failed`, never `400 unsupported_key_type`

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §1.5 *Where this binds*: *"An identity entity that names no `key_type` string is not refused for its key type. It verifies nothing: `401` as an `author`, `403 capability_denied` as a granter."* §5.2 `verify_request`: *"if author.data.key_type is not a string:"* → *"return AUTH_DENY"*, *"names no algorithm, so"* *"nothing verifies it (§1.5)"*. §5.2's surface table: *"`author` resolves, its entity names no `key_type` string — it verifies nothing (§1.5)"* → **401** `authentication_failed`. No suite §8 entry |
| binding | any |
| setup | PROBE antecedent. **N(a)** — a `system/peer` whose `data` is `{public_key}`, 32 random bytes, with no `key_type` member; **N(n)** — the same with `key_type` = the unsigned integer 0, present and not a string. A signature by N is a `system/signature` with `signer` = N's hash and 64 random bytes |
| drive | PROBE under G, authored by **(a)** N(a), **(n)** N(n), signed by it, its `system/peer` carried |
| expect | each: `401 authentication_failed`, named, signed. `400 unsupported_key_type` is FAIL: the identity was refused for a key type it does not name |
| negative control | each arm with the author's `key_type` the text string `"cnf-unlisted-key-type"`, which §1.5's table does not list (as `CORE-KEYTYPE-AUTHOR-1` (x)) → `400 unsupported_key_type`: only whether `key_type` is a string differs, and the code moves from the author's verification to its key type. Each arm is judged by its own control |
| satisfaction mode | wire |
| oracle_check | `security/keytype_author_names_no_key_type_401` |

#### `CORE-KEYTYPE-ABSENT-GRANTER-1` — a delegating link whose single-sig `granter` is an identity entity that names no `key_type` string is `403 capability_denied`, never `400 unsupported_key_type`

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §1.5 *Where this binds*: *"An identity entity that names no `key_type` string is not refused for its key type. It verifies nothing: `401` as an `author`, `403 capability_denied` as a granter."* §5.5 `verify_capability_chain`, pass 4: *"if granter.data.key_type is not a string: return DENY  ; 403 capability_denied (§1.5)"*. §5.2's surface table: *"A single-sig `granter` resolves, its entity names no `key_type` string — it verifies nothing (§1.5)"* → 403 `capability_denied`. *"A chain root is the exception"* (§1.5), so the link is a delegating one, as `CORE-KEYTYPE-GRANTER-1`'s. No suite §8 entry |
| binding | any |
| setup | PROBE antecedent. N(a), N(n) as `CORE-KEYTYPE-ABSENT-AUTHOR-1`. For each N: C1 = child(G) with grantee N; L = child(C1), granted and signed by N, grantee S |
| drive | PROBE under L, for **(a)** N(a) and **(n)** N(n) |
| expect | each: `403 capability_denied`, named, signed. `400 unsupported_key_type` is FAIL |
| negative control | each arm with N replaced by the same identity whose `key_type` is `"cnf-unlisted-key-type"` → `400 unsupported_key_type`: only whether the granter names a `key_type` string differs. Each arm is judged by its own control |
| satisfaction mode | wire |
| oracle_check | `security/keytype_granter_names_no_key_type_403_capability_denied` |
#### `CORE-CHAIN-LINK-TYPE-1` — every link a chain collects is a `system/capability/token`: a token's fields under another type are `403 capability_denied`, presented or in the middle

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §5.5: *"**Every entity a chain collects is a `system/capability/token` `[MUST]`.** That type exactly: a type that `extends` it (§2.9) is not one, and type conformance (§2.11) is not this test. One that is not is refused at the chain step, `403 capability_denied`, with M3's structural checks and before any signature"*; `verify_capability_chain`: *"if entity.type != "system/capability/token": return DENY ; 403 capability_denied"*. §5.2 pass 1: *"the structural tests: the type, a temporal field that is not a `primitive/uint` (§5.6), M3, …"*. No suite §8 entry |
| binding | any |
| setup | PROBE antecedent. **X(t)** — the data of a child(G) granting E0 (granter S, grantee S, `parent` G), as an entity of type t, signed by S |
| drive | **(l)** PROBE under X(`primitive/any`); **(m)** PROBE under L = child(X(`primitive/any`)), granting E0 |
| expect | each: `403 capability_denied`, named, signed |
| negative control | each arm with X(`system/capability/token`), the same fields → `200`: only the type differs. Each arm is judged by its own control |
| satisfaction mode | wire |
| oracle_check | `security/chain_presented_entity_of_another_type_403_capability_denied` (arm l), `security/chain_parent_link_of_another_type_403_capability_denied` (arm m) |
---

**Attenuation**

#### `CORE-CHAIN-ATTENUATION-SCOPE-1` — a child no wider than its parent in every dimension is admitted, and one wider in any dimension is `403 capability_denied`

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §5.6: *"Child MUST be <= parent (can only restrict, never amplify)."*; `grant_subset`: *"All four scope dimensions must be subsets of the parent's."* and *"child_peers = child_grant.peers or {include: [local_peer_id]}"*; *"A child capability MAY have more grants than its parent, provided every child grant is covered by some parent grant."* §5.5 per-level: *"if not is_attenuated(current, parent, local_peer_id): return DENY"*. No suite §8 entry states this drive |
| binding | any |
| setup | PROBE antecedent. C1 = child(G) |
| drive | PROBE under G → C1 → C2, C2 = child(C1) with: refused arms, each wider than E0 in one dimension and still covering PROBE — **(h)** `handlers: {include: ["system/tree", "system/handler"]}`; **(o)** `operations: {include: ["get", "put"]}`; **(r)** `resources: {include: ["/{p}/system/*"]}`; **(p)** `peers: {include: ["*"]}` (C1 carries no `peers`, so its scope is `{include: [p]}`, which does not cover `*`). Admitted arms — **(s)** E0; **(n)** E0 with `resources: {include: ["/{p}/system/type/primitive/*"]}`; **(k)** two grants, E0 and the (n) entry (a split); **(b)** E0 granted to B, the PROBE authored by B and carried |
| expect | **(h)**, **(o)**, **(r)**, **(p)**: `403 capability_denied`, named. **(s)**, **(n)**, **(k)**, **(b)**: `200`, witness equal |
| negative control | each refused arm differs from (s) in one dimension of C2's grant. Since each refused C2 still covers PROBE, only attenuation can refuse it |
| satisfaction mode | wire |
| oracle_check | `security/chain_valid_delegation_admitted` (arms s, b) |

#### `CORE-CHAIN-ATTENUATION-EXCLUDE-1` — a child inherits every exclude of the parent scope that covers it, in every dimension, even where the exclude is irrelevant to the child

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §5.6: *"Exclude checking is **per-scope** — each child scope must inherit the excludes of the parent scope that covers it. This prevents a delegating peer from splitting grants to move an exclude onto a grant whose resources don't overlap, bypassing the exclusion"*; *"When the parent scope has excludes, each is covered by an exclude of every child scope that parent scope covers (`scope_subset` above). The child may add excludes, or widen one (further restricting), so long as every parent exclude stays covered. Carrying irrelevant excludes has no runtime cost"*. `scope_subset`: *"Child must inherit all parent excludes"*, by *"pattern_covers(child_ex, parent_ex, st, local_peer_id)"*. No suite §8 entry states this drive (its *A pattern target is refused over every grant exclude it overlaps* entry is scope at dispatch, not attenuation) |
| binding | any |
| setup | PROBE antecedent. **X1** = `{handlers: {include: ["system/*"], exclude: ["system/capability"]}, resources: {include: ["/{p}/system/type/*"], exclude: ["/{p}/system/type/primitive/bool"]}, operations: {include: ["get", "put"], exclude: ["put"]}}`. C1 = child(G) with X1; PROBE under G → C1 → `200` (antecedent) |
| drive | PROBE under G → C1 → C2, C2 = child(C1) with X1 changed: **(h)** the `handlers` exclude removed; **(r)** the `resources` exclude removed; **(o)** the `operations` exclude removed; **(s)** two grants: X1, and X1 with `resources: {include: ["/{p}/system/type/primitive/string"]}` and no `resources` exclude (the moved exclude: this grant does not overlap `bool`) |
| expect | each: `403 capability_denied`, named |
| negative control | **(c)** C2 = X1 → `200`; **(a)** C2 = X1 with one more `resources` exclude, `"/{p}/system/type/primitive/int"` → `200` (a child may add); **(wd)** C2 = X1 with its `resources` exclude widened to `"/*/system/type/primitive/bool"`, which covers the parent's `/{p}/…/bool` and not PROBE's target → `200` (a child may widen one). Witness equal. Each refused arm differs from (c) in one exclude |
| satisfaction mode | wire |
| oracle_check | `security/chain_parent_exclude_drop_denied`, `security/chain_operation_exclude_denied` (arm o) |

#### `CORE-CHAIN-ATTENUATION-EXPIRY-1` — a child may not outlive its parent: an `expires_at` later than the parent's, or none under a parent that has one, is `403 capability_denied`

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §5.6: *"When the parent capability has a finite `expires_at` and the child capability has `expires_at: null`, the child is treated as infinite — which exceeds any finite parent — and `is_attenuated` MUST return `false`"*; *"if child.data.expires_at > parent.data.expires_at: return false"*. §5.7: *"a link whose `expires_at` is later than its parent's is refused (two fields, compared exactly)"* and *"§5.6's nil-vs-finite rule stands: a link with no `expires_at` under a parent that has one is refused, as one expiring after its parent is."* §3.6: *"An absent field leaves unconstrained only the link that carries it. It never skips a comparison against another link"*. No suite §8 entry states this drive at the verifying peer (its *Outbound sub-dispatch authorization* entry refuses a link outliving its parent at the sender) |
| binding | any |
| setup | PROBE antecedent. C1 = child(G) with `expires_at` = E1 = LIVE_L |
| drive | PROBE under G → C1 → C2: **(a)** C2 with `expires_at` = E1 + 1 ms; **(n)** C2 with no `expires_at` |
| expect | each: `403 capability_denied`, named |
| negative control | **(e)** C2 with `expires_at` = E1 → `200`, witness equal: equal is not later. **(n′)** where G carries no `expires_at`: C1 and C2 both without one → `200` (an infinite child under an infinite parent; only constructible at such a posture, and not driven otherwise) |
| satisfaction mode | wire |
| oracle_check | `security/chain_link_expiring_after_parent_denied` (arm a), `security/chain_link_no_expiry_under_expiring_parent_denied` (arm n), `security/chain_child_absent_field_still_compared_denied` (arm n) |

#### `CORE-CHAIN-ATTENUATION-ALLOWANCES-1` — a child may not add an `allowances` key its parent lacks, including where the parent carries no `allowances` at all

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §3.6 grant-entry: *"During delegation: child MUST NOT add keys parent doesn't have"*. §5.6: *"**Allowances** (`map_of: primitive/any`, optional) expand access."* and *"The core prevents key addition and value changes."*; `grant_subset`: *"child_allowances = child_grant.allowances or {}"* and *"parent_allowances = parent_grant.allowances or {}"*. §3.6: *"§5.6 compares a child's `expires_at`, `constraints` and `allowances` with its parent's whether either is absent"*. No suite §8 entry states this drive |
| binding | any |
| setup | PROBE antecedent. The suite reads G's covering grant; **k** is a key its `allowances` lacks (G's grant carries none in the usual case) |
| drive | PROBE authored by S under **(l)** G → C1, C1 = child(G) with E0 plus `allowances: {k: 1}`; **(i)** G → C1 → C2, C1 = child(G) with E0 and no `allowances`, C2 = child(C1) with E0 plus `allowances: {k: 1}` |
| expect | each: `403 capability_denied`, named |
| negative control | each arm with the added `allowances` removed → `200`; each arm with `allowances: {}` → `200` (a map that adds no key, just outside the refused set). Witness equal |
| satisfaction mode | wire. Value changes are not driven: they need a parent carrying `allowances`, and G's does not in the usual case. Constraint attenuation is not driven: a `constraints` key the target handler does not declare makes the entry unreadable at dispatch whatever its parent holds (§5.6), so with no handler declaring `constraint_keys` the arms cannot come out differently |
| oracle_check | `security/chain_child_absent_field_still_compared_denied` (arms i, l) |

#### `CORE-AUTHZ-GRANT-UNREADABLE-1` — a grant missing a required dimension, or carrying a non-map `constraints` or `allowances`, satisfies nothing

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §3.6: *"**A grant the verifier cannot read grants nothing `[MUST]`.**"*; *"`handlers`, `resources` and `operations` are each present and readable"*; *"and `constraints` and `allowances`, if present and not null, are maps"*; *"A present CBOR `null` on an optional field is absent (§1), so `peers: null` takes its default; on a required dimension it is unreadable."*; item 2: *"whichever dimension and whichever position (`include` or `exclude`) carries the defect, and a missing required dimension is not skipped"*. §5.6 `grant_subset`: *"An unreadable child grant is covered by"* nothing, so its link fails. No suite §8 entry states this drive at the verifying peer (its *Outbound sub-dispatch authorization* entry drives an unreadable grant at the sender). Home section: §3.9 (`CORE-AUTHZ-PEERS-UNREADABLE-1` scores the `peers` instance) |
| binding | any |
| setup | PROBE antecedent. **E1** = `{handlers: {include: ["system/capability"]}, resources: {include: []}, operations: {include: ["request"]}}` (§5.4: *"`resources` MAY have an empty include array `{include: []}` for handlers that do not access tree paths."*). **Cq** = child(G) with grants [E1, E0]; `system/capability:request` asking [E0], authored by S under Cq → `200` (antecedent; witness: the issued token's `grants` equal [E0]) |
| drive | **(o)** PROBE under child(G) whose grant is E0 without `operations`; **(h)** E0 without `handlers`; **(nl)** E0 with `operations: null`; **(c)** E0 with `constraints: 5`; **(c2)** E0 with `constraints: []`; **(a)** E0 with `allowances: "x"`; **(rn)** the request of the setup under Cq with E1's `resources` removed — a request with no `resource`, so the dimension is never matched, and only readability can refuse it |
| expect | each: `403 capability_denied`, named. The text fixes the code, not the step: the child is also not attenuated (`grant_subset` reads `grant_readable` first), so the refusal may come at the chain step; both are `403 capability_denied` |
| negative control | E0 → `200`, witness equal; **(c′)** E0 with `constraints: {}` → `200`; **(a′)** E0 with `allowances: {}` → `200`; **(rn′)** the antecedent. Each differs from its arm in the one field |
| satisfaction mode | wire. *"Each grant is judged alone"* (§3.6 item 2) is not driven: a delegated link with one unreadable grant fails attenuation as a whole, and p refuses to mint a root carrying one, so a readable sibling of an unreadable grant cannot be presented over the wire |
| oracle_check | `security/grant_missing_operations_denied` (arms o, nl), `security/grant_missing_resources_denied` (arm rn), `security/grant_non_map_constraints_denied` (arms c, c2) |

#### `CORE-EXCLUDE-UNMATCHABLE-1` — a link whose `resources` exclude cannot match is invalid, and grants nothing, where a well-formed exclude carves out only what it names

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | suite §7 `CORE-EXCLUDE-UNMATCHABLE-1`, the vector this item implements: *"The sentinel's fail-OPEN direction (§5.2, §5.4). Wire-observable, and it is a security vector."*, *"The discriminating control is a well-formed"* exclude beside it, and *"Second arm: minting or delegating such a capability **MUST be refused** (`400 invalid_path`)."* §5.4: *"So a capability carrying an unmatchable PATH-SCOPE pattern is INVALID"* and *"`verify_capability_chain` refuses the link **`403 capability_denied`**, with M3's structural checks and before any signature"*, which §5.2's chain step runs as its first pass. The suite §7 row's first arm asks to *mint* the capability its second arm requires the mint to refuse (CSF-96); this item builds it as a delegated link, which §5.4 refuses at verification. The mint arm is the capability handler's (`→ §3.13`) |
| binding | any |
| setup | PROBE antecedent. An entity Es bound at `/{p}/cnf/secret` by `system/tree:put` under G; `get` of it under G → `200`, witness Es's hash. Children of G with `handlers: {include: ["system/tree"]}`, `operations: {include: ["get"]}` and a `resources` include of `/*/*` (absolute, so a subset of G), plus: **Cu** `exclude: ["*/cnf/secret"]` (canonicalizes to `NEVER_MATCH`, §5.4: a `*/`-leading pattern); **Cw** `exclude: ["/*/cnf/secret"]`; **Cn** no exclude. The path `cnf/secret` stands in for the suite §7 row's `secret` so the suite writes only under its own prefix |
| drive | authored by S: **(u1)** `get` of `/{p}/cnf/secret` under G → Cu; **(u2)** PROBE under G → Cu |
| expect | each: `403 capability_denied`, named |
| negative control | **(w1)** `get` of `/{p}/cnf/secret` under Cw → `403 capability_denied` (the well-formed exclude works); **(w2)** PROBE under Cw → `200`, witness equal; **(n1)** `get` of `/{p}/cnf/secret` under Cn → `200`, witness Es's hash. (u2) against (w2) differs only in the exclude's spelling. It catches a peer that reads the unmatchable exclude as matching nothing (fail-open); it does **not** separate a peer that refuses the link at the chain step from one that applies the sentinel only where a pattern is matched, because §5.4's consumer table, at `matches_scope`'s path-scope exclude arm (*"An unmatchable **grant exclude MUST deny**"*), refuses (u2) at the matcher too. The chain-step refusal of an exclude sentinel is scored by `CORE-CHAIN-NEVER-MATCH-1` arm (rn0), a request no matcher reads the pattern for |
| satisfaction mode | wire |
| oracle_check | `security/chain_malformed_resource_pattern` (part) |

#### `CORE-CHAIN-NEVER-MATCH-1` — a link any of whose `handlers` or `resources` patterns canonicalizes to `NEVER_MATCH` is `403 capability_denied`, wherever the pattern sits and whatever the request names

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §5.4: *"At mint, at delegation, and at chain verification, a capability any of whose"* `handlers` or `resources` *"scope patterns canonicalizes to `NEVER_MATCH` MUST be refused"*, *"and treated as an invalid capability at verification (§5.5)"*; *"It does NOT reach `operations` or `peers`"*. §5.5 `verify_capability_chain`, run *"for entity in chain:"*: *"if p is a text string and canonicalize(p, local_peer_id) == NEVER_MATCH:"* → `DENY`, *"403 capability_denied"*. §5.5 note: *"Whether a pattern canonicalizes to NEVER_MATCH does"* not depend on the frame. §5.2's chain step runs it in its first pass: *"over every link, the structural tests: the type, a temporal field that is not a `primitive/uint` (§5.6), M3, and a path-scope pattern that canonicalizes to `NEVER_MATCH` (`403 capability_denied`)"*, so (i)'s interior link is refused before any per-link test. No suite §8 entry states this drive |
| binding | any |
| setup | PROBE antecedent; E1 and Cq as `CORE-AUTHZ-GRANT-UNREADABLE-1`, with its antecedent (`system/capability:request` asking [E0] under Cq → `200`, the issued token's `grants` equal [E0]) for (rn0) |
| drive | PROBE authored by S under a child of G whose grant is E0 except: **(ri)** `resources: {include: ["/{p}/system/type/*", "*/cnf/x"]}`; **(rd)** `resources: {include: ["/{p}/system/type/*", "../cnf"]}` (§1.4: *"Paths starting with `./` or `../` are reserved"*); **(hi)** `handlers: {include: ["system/tree", "./cnf"]}`; **(he)** `handlers` with `exclude: ["../cnf"]`; **(re)** `resources` with `exclude: ["*/cnf/x"]`; **(i)** G → C1 → C2, C1 = (ri)'s child and C2 a child carrying E0 (only the interior link carries the pattern). **(rn)** PROBE with **no `resource` member**, under a child of G whose one grant is E0 with `resources: {include: ["/*/*"], exclude: ["*/cnf/x"]}`. **(rn0)** `system/capability:request` asking [E0], authored by S with **no `resource` member**, under a child of G whose grants are [E1 with `resources: {include: [], exclude: ["*/cnf/x"]}`, E0] |
| expect | each: `403 capability_denied`, named. (ri), (rd), (hi) and (i) are arms a peer that applies the sentinel only where a pattern is matched admits: an include beside it still covers, and the interior link is never matched. **(rn0)** is the exclude arm of that kind: `check_permission` leaves the resource dimension unchecked when `resource` is absent (§5.2: *"When resource is absent, resource dimension is unchecked at dispatch"*), and `request` touches no tree path, so no matcher ever reads the sentinel, and only the chain step's loop refuses the link (§5.5: *"for p in (scope.include or []) + (scope.exclude or []):"*, then *"if p is a text string and canonicalize(p, local_peer_id) == NEVER_MATCH:"* → `DENY`). **(rn)** measures §5.4's consumer table at `matches_scope`'s path-scope exclude arm (*"An unmatchable **grant exclude MUST deny**"*): with no `resource`, the tree handler checks the root path (§6.3: *"When `resource` is absent, the path checked is the subject the request ranges over"*), so a peer that reads the sentinel exclude as excluding nothing admits it and FAILs. It does not separate a peer that skips §5.5's loop, which refuses (rn) at the path check all the same: (rn0) measures that |
| negative control | each arm with the sentinel pattern removed → `200` ((rn′): the same PROBE under `resources: {include: ["/*/*"]}`; **(rn0′)**: Cq's antecedent, the same request under [E1, E0], → `200` with the issued token's `grants` equal [E0]). **(op)** E0 with `operations: {include: ["get"], exclude: ["*/apply"]}` → `200`: the rule does not reach `operations`, and the literal `*/apply` names no operation called `get` (just outside the refused set) |
| satisfaction mode | wire. (rn0) is SKIP, named, where G does not cover `system/capability:request` |
| oracle_check | `security/chain_resources_never_match_exclude_no_resource_denied` (arm rn), `security/chain_malformed_resource_pattern` (arms ri, rd) |

**Note on (rn) and (rn0).** (rn) is one grant whose `resources` exclude carries the pattern, on a PROBE that names no
resource. §5.5's loop reads further: it reads every text-string pattern,
include and exclude, of `handlers` and `resources` in every grant that is a map, so a capability whose sentinel sits
in a grant entry the request never consults is refused too. (rn0) drives that reading: the sentinel sits in the entry
that admits the dispatch, on an operation that reads no path, so a peer that skips the chain step's loop admits it and
FAILs, where it would still refuse (rn).

---

**Delegation caveats**

The four items below put the caveat on C1 = child(G) and present a chain below it. A caveat restricts the links beneath the link that carries it: *"Delegation caveats are enforced per-link in the chain walk (§5.5) — each parent's caveats are checked against its direct child at every step."* (§5.7).

#### `CORE-CHAIN-NO-DELEGATION-1` — under `no_delegation: true` the link is usable and no link below it is admitted

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §5.7 table: `no_delegation`, *"If true, cannot delegate further"*; `check_delegation_caveats`: *"if caveats.no_delegation == true:"* → `return false`; §5.5 per-level: *"if not check_delegation_caveats(parent, current, i): return DENY"*. §5.7: `max_delegation_depth: 0` with `no_delegation: false` *"is equivalent to"* *"this capability itself may be used but MUST NOT be delegated further"*, and *"However, `no_delegation: true` is the preferred way to express this."* No suite §8 entry states this drive |
| binding | any |
| setup | PROBE antecedent. C1 = child(G) with DC(`{no_delegation: true}`); C2 = child(C1); C3 = child(C2). C1f = C1 with DC(`{no_delegation: false}`), C2f = child(C1f) |
| drive | PROBE authored by S under **(d)** G → C1 → C2; **(dd)** G → C1 → C2 → C3 |
| expect | each: `403 capability_denied`, named |
| negative control | **(u)** PROBE under G → C1, C1 as the leaf → `200`: the link itself is usable. **(f)** G → C1f → C2f → `200`. Witness equal. (d) and (f) differ only in the caveat's value |
| satisfaction mode | wire |
| oracle_check | `security/chain_no_delegation_denied` |

#### `CORE-CHAIN-MAX-DEPTH-1` — `max_delegation_depth` is counted from the leaf: within it the chain is admitted, beyond it `403 capability_denied`

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §5.7 table: `max_delegation_depth`, *"Maximum chain depth from this capability"*; `check_delegation_caveats`: *"if depth >= caveats.max_delegation_depth: return false"*, called as *"if not check_delegation_caveats(parent, current, i): return DENY"* (§5.5), with `i` the child's index from the leaf. §5.7: *"With `max_delegation_depth: 1`, exactly one delegation is allowed"*, and its example: a grandchild leaf at *"depth=0: 0 >= 1? No → ALLOW"*; with a great-grandchild below it, *"check at depth=1: 1 >= 1? Yes → DENY (chain too deep from child)"*. *"any child would be checked at depth=0, and `0 >= 0` is true, so delegation is denied"*. No suite §8 entry states this drive |
| binding | any |
| setup | PROBE antecedent. C1 = child(G) with DC(`{max_delegation_depth: 1}`), C2 = child(C1), C3 = child(C2). C1z = child(G) with DC(`{max_delegation_depth: 0}`), C2z = child(C1z). C1w = C1 with DC(`{max_delegation_depth: 2}`) and C2w, C3w below it |
| drive | PROBE authored by S under **(w)** G → C1 → C2; **(x)** G → C1 → C2 → C3; **(z)** G → C1z → C2z |
| expect | **(w)**: `200`, witness equal. **(x)**, **(z)**: `403 capability_denied`, named |
| negative control | (w) and (x) share the prefix G → C1 → C2 and differ only in the link below it, as §5.7's example does. **(x′)** G → C1w → C2w → C3w → `200` (only the caveat's value differs from (x)). **(z′)** PROBE under G → C1z, C1z as the leaf → `200` |
| satisfaction mode | wire |
| oracle_check | `security/chain_max_delegation_depth_within_admitted` (arm w), `security/chain_max_delegation_depth_exceeded_denied` (arms x, z) |

#### `CORE-CHAIN-MAX-TTL-1` — under `max_delegation_ttl` a child's lifetime, measured from its `created_at`, may not exceed the caveat, and a child with no `expires_at` is refused

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §5.7 table: `max_delegation_ttl`, *"Maximum lifetime (ms) for delegated capabilities"*; `check_delegation_caveats`: *"child_ttl = child.data.expires_at - min(child.data.created_at, now + S)"*, *"if child_ttl > caveats.max_delegation_ttl: return false"*, and for an absent `expires_at` *"Infinite lifetime exceeds any finite limit"*. §5.7: *"under `max_delegation_ttl` a link with no `expires_at` is refused, and `child_ttl` is measured from `min(created_at, now + S)` so a back-dated `created_at` buys nothing"*. No suite §8 entry states this drive at the verifying peer (its *Outbound sub-dispatch authorization* entry drives the cap at the sender) |
| binding | any |
| setup | PROBE antecedent. C1 = child(G) with DC(`{max_delegation_ttl: 1800000}`) (30 min) and `expires_at` = LIVE_L. C2 = child(C1) with `created_at` = c and `expires_at` = e. Every e below is earlier than t0 + 30 min, so no arm also outlives C1 |
| drive | PROBE authored by S under G → C1 → C2 with: **(x)** c = t0 − 10 min, e = c + 1 800 001 ms; **(b)** c = t0 − 60 min, e = t0 + 5 min (a lifetime of 65 min, of which 5 remain); **(n)** no `expires_at`; **(eq)** c = t0 − 10 min, e = c + 1 800 000 ms |
| expect | **(x)**, **(b)**, **(n)**: `403 capability_denied`, named. A `200` on (b) is FAIL: the lifetime was measured from now. **(eq)**: `200`, witness equal. A lifetime equal to the caveat is within it, since only *"child_ttl > caveats.max_delegation_ttl"* refuses; (eq) differs from (x) by 1 ms, and each is the other's control |
| negative control | **(b′)** c = t0 − 10 min, e = t0 + 5 min → `200` (differs from (b) only in `created_at`). Witness equal. Both measures use the link's own `created_at`, which is earlier than now, so no arm depends on p's clock |
| satisfaction mode | wire. **(n)** is scored on every peer but discriminates only where G carries no `expires_at` and C1 is built without one: under a C1 that expires, (n) also fails §5.6's nil-vs-finite rule (`CORE-CHAIN-ATTENUATION-EXPIRY-1` (n)) with the same code |
| oracle_check | `security/chain_max_delegation_ttl_denied` (arms x, b), `security/chain_max_delegation_ttl_within_admitted` (arm eq), `security/chain_max_delegation_ttl_no_expires_denied` (arm n) |

---

**Validity**

#### `CORE-CHAIN-ORDER-VALIDITY-1` — a link that outlives its parent is refused at the chain step, `403 capability_denied`, ahead of its own validity

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §5.5 *Validity*: *"**Its code is emitted at validity's step:** §5.2's order puts validity after the chain step and after scope, and the order governs the code emitted, never where the work is done. So a link that fails this test and a chain-step test (it also outlives its parent, §5.7) answers the chain step's **403 `capability_denied`**, and one that fails this test and scope answers scope's."* §5.2: *"The constraint is on the emitted `(status, code)`: an implementation MAY do the work in any order, and MUST emit the first failing step's code."* §5.6: *"if child.data.expires_at > parent.data.expires_at: return false"*. The `verify_capability_chain` pseudocode agrees: on the request path its `validity` argument is false, *"where every link's validity is §5.2 step 4's, judged after scope"*. §5.2's chain-step passes list *"validity"* in pass 4, which reads otherwise; the item follows §5.5 *Validity*, the rule's home (finding TO-ARCH-D1, §4.11). No suite §8 entry states this drive |
| binding | any |
| setup | PROBE antecedent. **(f)** C1 = child(G) with `expires_at` = t0 + 1 h (SKIP, named, if G expires earlier); C2f = child(C1) with `created_at` = t0 + 30 min. **(e)**, **(m)** C1e = child(G) with `created_at` = t0 − 3 h and `expires_at` = t0 − 2 h; C2 below it with `created_at` = t0 − 3 h |
| drive | PROBE authored by S under: **(f)** G → C1 → C2f, C2f's `expires_at` = t0 + 2 days (not yet valid, and outlives C1); **(e)** G → C1e → C2e, C2e's `expires_at` = t0 − 1 h (expired, and outlives C1e); **(m)** G → C1e → C2m, C2m's `expires_at` = t0 + 1 h (live, under an expired interior link) |
| expect | each: `403 capability_denied`, named. `capability_not_yet_valid` on (f) and `capability_expired` on (e) or (m) are FAIL |
| negative control | **(f′)** C2f with `expires_at` = t0 + 50 min → `403 capability_not_yet_valid` (the validity failure is live; only `expires_at` differs). **(e′)** C2e with `expires_at` = t0 − 2 h → `403 capability_expired`. (m) against (e′) differs only in the leaf's `expires_at` |
| satisfaction mode | wire |
| oracle_check | `security/validity_child_outliving_parent_denied_before_validity` (arms f, e), `security/chain_mid_link_expiry_denied` (arm m) |

#### `CORE-AUTHZ-EXPIRED-WRITE-1` — a write under an expired capability is `403 capability_expired` and writes nothing

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §5.5 *Validity*: *"An empty interval is expired (**403 `capability_expired`**) whatever its start. Otherwise, below `start − S` is not yet valid (**403 `capability_not_yet_valid`**), and at or past `end + S` is expired."* §5.2a row *"A link expired, or its interval empty (§5.5)"* → `403` `capability_expired`. The state probe is `GUIDE-CONFORMANCE` §2.4a's: "For any guarded operation that writes, a check MUST additionally read back the surface the operation would have written and assert it is absent or unchanged". No suite §8 entry states this drive for a write. Home section: §3.9 (`CORE-AUTHZ-EXPIRED-1` scores the read) |
| binding | any |
| setup | A fresh path P = `/{p}/cnf/w/{n}`, unbound: `system/tree:get` of P under G returns no entity. Ce = child(G) with `{handlers: {include: ["system/tree"]}, resources: {include: ["/{p}/cnf/*"]}, operations: {include: ["put", "get"]}}`, `created_at` = t0 − 2 h, `expires_at` = PAST_L. Cl = Ce with `expires_at` = LIVE_L |
| drive | `system/tree:put` of an entity E at P, authored by S under Ce; then `system/tree:get` of P with `mode: "hash"` under G |
| expect | the `put`: `403 capability_expired`, named. The read-back returns no entity at P (nothing written). What a `get` of an unbound path answers is not asserted |
| negative control | then the same `put` under Cl → `200`, and the read-back returns E's hash. Only `expires_at` differs |
| satisfaction mode | wire |
| oracle_check | `security/expired_capability_denied_write` |

---

**A hash `put` cannot decode**

#### `CORE-TREE-PUT-HASH-MALFORMED-1` — a `put` whose entity's `content_hash` does not decode is `400 invalid_request`, whatever its format code, and writes nothing

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §6.3 *`put` admission*, step 1: *"A `system/hash` that does not decode (a truncated varint, an empty digest) is `400 invalid_request`, whatever its format code: malformed wins, as at the receive boundary (§4.11)."*; *"A code it does not run, reserved or unallocated, is §1.2's dispatch refusal, **`400 unsupported_content_hash_format`**, whatever the length"*; *"`content_hash` absent or mis-sized — **is not an entity**, and `put` MUST refuse it **400 `invalid_request`**"*. Where it is refused: §5.2, *"A hash inside a `data` is judged where its reader reads it: `params` at member types, the rest by their operations."*; §4.11's hash-format cause reaches *"the root's and every `included` value's `content_hash` and every `included` key"*, not a hash inside `params`; §4.11, *"A refusal of a frame that passed the boundary names its envelope by `request`."* Suite §8 *Pre-admission refusal emission (§4.11)* (4d): *"a `content_hash` or `included` key that does not decode (a hash in `params` is judged where its operation reads it, and named)"*, and *`system/tree:put` admission (§6.3)*: *"Drivable over the wire; the discriminating input for the ordering carries **both** faults at once."* (the ordering is `CORE-TREE-PUT-ADMISSION-1`'s). So the refusal is `put`'s and names its envelope (CSF-97, decided by 0.8.4.14). Home section: §3.7 |
| binding | any |
| setup | A fresh path P = `/{p}/cnf/h/{n}`, unbound; G covers `system/tree:put` there (posture `open`) |
| drive | `system/tree:put` at P authored by S under G, `params.data.entity` = `{type: "primitive/any", data: {}, content_hash: X}` with X = **(b0)** h'00'; **(b2)** h'02'; **(w)** `0x00` followed by 31 bytes. After each, `system/tree:get` of P with `mode: "hash"` under G |
| expect | each: `400 invalid_request`, signed and naming the `put`'s envelope by `request`; a refusal with no `request` is FAIL (CSF-97, decided). The read-back returns no entity at P. `400 unsupported_content_hash_format` on (b2) is FAIL |
| negative control | **(f)** X = F2 (the same code as (b2) at its table width; only the digest length differs) → `400 unsupported_content_hash_format`, named, and nothing written. **(ok)**, sent last: X = the entity's true hash → `200`, and the read-back returns it |
| satisfaction mode | wire |
| oracle_check | `security/put_content_hash_format_byte_alone_400_invalid_request` |

---

### 3.12 Revocation, restrictions, mint authority, scope denial, and the granter's frame

This section scores who may revoke, configure, register and mint, what a revocation ends, which restrictions fail closed, what a refused caller can learn about a path, and which frame each link of a chain is read in. Homes: §5.1 (revocation markers, `is_revoked`), §6.2 (*Authorization on `revoke`*, *`revoke` and `configure` are authorized on the path they write*, *Classification order*, *Mints at a caller's request*, the handlers handler's `register` and its `process_registration`), §3.12 (`register-request`), §6.8 (*Dispatch-time grant validation*, item 5), §4.4 (a dead policy entry at the handshake), §2.10 with §5.6 and §5.7 (restrictions fail closed: undeclared `constraints` keys and `delegation_caveats`), §5.2 (`check_permission`, `check_grant_covers`, `constraints_declared`), §6.3 (`check_path_permission`, the listing filter, `put`'s path check), §6.5 (*What this order lets a caller observe, at each level*), and §5.5a with §5.6 (`is_attenuated`, surface 2). The pinned text names no `CORE-*` id for any obligation here. §5.5a names three conformance gates, `AUTHZ-ATTENUATION-FOREIGN-GRANTER-1`, `AUTHZ-ATTENUATION-FOREIGN-GRANTER-DEEP` and `AUTHZ-ATTENUATION-FOREIGN-GRANTER-WILDCARD-LEAF`; the items that score them take those names with the `CORE-` prefix, as §3.9 does (finding CSF-82, which also covers that two of the three carry no number). Every other id is new.

**Terms.** The terms of §3.9 apply: p, S, G, B, D, q, the posture `open`, t0, PAST_L, FUTURE_L, LIVE_L, child(X), T(…), the record path, drop, re-bind, revoke h, PROBE, OUT, and an authored request. The grant **E0** is C0's (`CORE-AUTHZ-DENY-DEFAULT-1`): `{handlers: {include: ["system/tree"]}, resources: {include: ["/{p}/system/type/*"]}, operations: {include: ["get"]}}`. This section adds:

- **Z, Z′, Z0, H** — further identities the suite generates. Each authenticates to p on **its own session**, only where an item says so, so S's single handshake (and G) is never replaced. **b** — B's canonical peer-id; like q, it is not p's.
- **M(h)** — the marker path of a token h: `system/capability/revocations/{hex(h)}` (§5.1; `{hex(h)}` is the lowercase hex of the content hash, format byte included, §6.2). **Revoke h under C** — `system/capability:revoke` with `token` = h and capability C; `resource` absent unless the arm names one. "Revoke h" alone is under G, as in §3.9. A marker is **bound** when `system/tree:get` of M(h) under G returns a `system/capability/revocation` entity whose `token` is h; **absent** when it returns none.
- **The area A_r** — `cnf/{r}/`, r a fresh random segment per item. **Bind A_r/x** = `system/tree:put` of a fresh entity at `cnf/{r}/x` under G, answered `200`; its witness is that entity's `content_hash`. **Unbind** = `system/tree:put` with no `entity` at the path, under G (§6.3 *Remove*).
- **The ask AR** — one grant entry `{handlers: {include: ["system/capability"]}, resources: {include: []}, operations: {include: ["request"]}}`. **REQ under C** — `system/capability:request` asking `[AR]`, authored by C's grantee under the chain ending in C, with no `resource`. Its 200 witness: the issued token's `grants` equal `[AR]` and its `grantee` is the author's identity hash. An empty `resources` include is readable (§5.4), is a subset of any resources scope, and needs no `resource` on the request, so every link's resources can be varied without changing what the request asks.
- **T★** = T(`{handlers: {include: ["system/capability"]}, resources: {include: ["*"]}, operations: {include: ["request"]}}`), a root p grants, so its `*` reads `/{p}/*`. **T★w** = the same with resources `{include: ["/*/*"]}`. **Antecedent:** REQ under T★ → `200`.
- **The install path I_n** — `system/handler/local/cnf-{n}`, n a fresh random segment; its pattern is `local/cnf-{n}`. **reg(n, C)** = `system/handler:register` authored by S under C, with `resource: {targets: ["system/handler/local/cnf-{n}"]}` and a minimal manifest (§3.7: `name`, `operations` with one operation `noop`, no `expression_path`, no `pattern`, no `internal_scope`, no `max_scope`), unless the arm names a difference. Every handler an item installs is unregistered under G at its end.
- **K** — a `constraints` key of the form `cnf/undeclared-{r}` with a random r, valued `true`. **Precondition:** K is not among the `constraint_keys` of the handler the item names, read from that handler's `system/handler` entity at its pattern path under G (§6.3: a handler manifest at its pattern path is readable through the tree handler). A handler whose entity is not readable there is recorded beside the result, with the key used; §3.7 says a built-in's keys are *"the peer's own declaration"*, which need not be in the tree.

---

**The granter's frame on every link of a chain**

#### `CORE-AUTHZ-ATTENUATION-FOREIGN-GRANTER-1` — a link granted by an identity other than p is attenuation-checked with its resources read in its own granter's frame

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §5.5a surface 2: *"when `verify_capability_chain` walks parent → child links and checks `is_attenuated(child, parent)`, the resource subset-check on each link MUST canonicalize each side against THAT link's own granter `peer_id`."* and *"Conflating the per-link frames lets a foreign-granted bare `*` (which should canonicalize to `/{granter}/*`, the granter's own namespace) silently canonicalize to the verifier's `/{verifier}/*` and falsely pass attenuation."* §5.6 `is_attenuated`: *"Each side's resources are read in its own granter's frame (§5.5a … surfaces 2 and 4) BEFORE any subset arithmetic"*. §5.5a: *"A bare `*` means `/{granter_peer_id}/*` — the granter's own namespace, NOT a universal cross-peer wildcard."* §5.2 order: the chain step's refusals include *"linkage, signatures, attenuation and caveats, and a presented link carrying `minted_under`, `403 capability_denied`"*. §5.5a's dual-bug footnote: *"Both surface as 200 admit on the `AUTHZ-ATTENUATION-FOREIGN-GRANTER-*` vectors"*. **Suite §8:** no entry (searched `ENTITY-CORE-CONFORMANCE-SUITE.md` §8 for "frame", "granter", "5.5a", "attenuat"); the home is §5.5a |
| binding | any |
| setup | T★ and its antecedent. **Lf** = child(T★), granter and grantee S, resources `{include: ["*"]}`, **peer-relative on purpose**: S granted it, so it reads `/{q}/*`. **Lz** = child(Lf), resources `{include: []}`. **La**, **Lza** = the same pair with La's resources `{include: ["/{p}/*"]}` |
| drive | REQ under T★ → Lf → Lz, authored by S |
| expect | `403 capability_denied`: Lf is not attenuated from T★ (`/{q}/*` ⊄ `/{p}/*`). Never `200`, `401`, `500` or a catch-all. Lz is a subset of Lf in every frame, and the request names no `resource`, so the one failing comparison is Lf against T★ |
| negative control | REQ under T★ → La → Lza → `200`, witness as REQ. Only Lf's one resource pattern differs. A peer reading Lf in the verifier's frame, or short-circuiting a bare `*` before canonicalizing, admits the drive |
| satisfaction mode | wire |
| oracle_check | `security/authz_attenuation_foreign_granter_1` |

#### `CORE-AUTHZ-ATTENUATION-FOREIGN-GRANTER-DEEP` — the per-link frame holds at the first, a middle and the last delegation of a four-link chain with two foreign mids

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §5.5a surface 2, as `CORE-AUTHZ-ATTENUATION-FOREIGN-GRANTER-1`, and its gate list: *"`AUTHZ-ATTENUATION-FOREIGN-GRANTER-DEEP` (4-link, two foreign mids — rules out first/last-link special-casing)"*. §5.5 `verify_capability_chain` runs the delegation check at every level: *"if not is_attenuated(current, parent, local_peer_id): return DENY"*. **Suite §8:** as `CORE-AUTHZ-ATTENUATION-FOREIGN-GRANTER-1` |
| binding | any |
| setup | T★ and its antecedent. Each arm is a four-link chain T★ → M1 → M2 → L3, where **M1** is granted by S to B, and **M2** and **L3** are granted by B to B (so M1 and M2 are the two foreign mids). Requests are authored by B, carried on S's session. Per arm, exactly one link carries a peer-relative `*` **on purpose**; every other link's resources are `{include: ["/{p}/*"]}` or `{include: []}` as listed. **(first)** M1 `["*"]` (reads `/{q}/*`), M2 `[]`, L3 `[]`. **(mid)** M1 `["/{p}/*"]`, M2 `["*"]` (reads `/{b}/*`), L3 `[]`. **(last)** M1 `["/{p}/*"]`, M2 `["/{p}/*"]`, L3 `["*"]` (reads `/{b}/*`) |
| drive | REQ under each arm's chain, authored by B |
| expect | each: `403 capability_denied`. In each arm exactly one comparison fails — M1 against T★, M2 against M1, L3 against M2 respectively — because `{include: []}` is a subset in every frame and the request names no `resource` |
| negative control | each arm with its `*` replaced by `"/{p}/*"` → `200`, witness as REQ (grantee B). Only that one pattern differs. A peer that reads the frame right only at the first or only at the last delegation fails the other arms |
| satisfaction mode | wire |
| oracle_check | `security/authz_attenuation_foreign_granter_deep` |

#### `CORE-AUTHZ-ATTENUATION-FOREIGN-GRANTER-WILDCARD-LEAF` — a wildcard pattern under a wildcard parent is compared after each is read in its own frame

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §5.5a surface 2 and its gate list: *"`AUTHZ-ATTENUATION-FOREIGN-GRANTER-WILDCARD-LEAF` (wildcard-vs-wildcard subset arithmetic)"*. §5.5a footnote: *"The chain walk has a bare-`*` universal-wildcard short-circuit that fires BEFORE per-link canonicalization, so foreign-granted `*` slips through as universal-match without ever being canonicalized."* and *"both fix via per-side granter canonicalization before any subset-check or wildcard match."* §5.6 `pattern_covers` for a path scope: *"return matches_pattern(canonicalize(inner, local_peer_id),"* — after `absolute(…)` has read each side in its frame. **Suite §8:** as `CORE-AUTHZ-ATTENUATION-FOREIGN-GRANTER-1` |
| binding | any |
| setup | T★, T★w and their antecedents. Leaves, each a child granted by S to S: **W1** with resources `{include: ["*"]}` (peer-relative on purpose, reads `/{q}/*`); **W2** with `{include: ["system/*"]}` (peer-relative on purpose, reads `/{q}/system/*`); **W2a** with `{include: ["/{p}/system/*"]}` |
| drive | REQ authored by S under **(w1)** T★ → W1 (a bare `*` under a bare `*`); **(w2)** T★ → W2 (a wildcard suffix under a bare `*`) |
| expect | each: `403 capability_denied` |
| negative control | **(w1′)** T★w → W1 → `200` (only the root's one pattern differs: `/{q}/*` ⊆ `/*/*`); **(w2′)** T★ → W2a → `200` (only the leaf's pattern differs). Witness as REQ |
| satisfaction mode | wire |
| oracle_check | `security/authz_attenuation_foreign_granter_wildcard_leaf` |

---

**Revocation: what a marker ends**

#### `CORE-REVOKE-BY-HASH-1` — `revoke` binds the marker for the hash it is given, whether or not the peer has seen that token, and the link is then revoked

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §6.2 *universal revocation entry point*: *"The handler's behavior is path-agnostic and uniform across all caps:"* and *"The handler writes a revocation marker at `system/capability/revocations/{cap_hash_hex}` — the only revocation authority (§5.1)."* §3.6 `revoke-request`: `token` is a `system/hash` (*"Hash of capability token to revoke"*). §5.1: *"A capability is revoked when a marker exists at `system/capability/revocations/{hex(h)}` for its content hash `h`, or for the content hash of any link in its chain."* §3.3 status table: `200` is *Success*. **Suite §8:** no entry drives `revoke` (searched `ENTITY-CORE-CONFORMANCE-SUITE.md` §8 for "revoke" and "marker"); the home is §6.2 |
| binding | any |
| setup | PROBE antecedent. Two pairs of children of G with E0, each pair differing only in `nonce`: **(Lu, Lu′)** and **(Lc, Lc′)**. Neither Lu nor Lc is presented to p before its revoke. **Antecedent:** PROBE under G → Lu′ and under G → Lc′ → `200`; M(Lu) and M(Lc) are absent |
| drive | **(u)** revoke hash(Lu), carrying nothing of Lu. **(c)** revoke hash(Lc), with Lc, S's `system/peer` and S's signature over Lc carried in `included` beside the request's own chain. After each, PROBE under G → the revoked link |
| expect | each revoke: `200`, and its marker is bound. Each PROBE after it: `403 capability_revoked` |
| negative control | after both revokes, PROBE under G → Lu′ and G → Lc′ → `200`, witness equal: each twin differs from the revoked link only in `nonce`, so a marker binds the one hash it names. The antecedent shows each marker was absent before |
| satisfaction mode | wire |
| oracle_check | `security/revocation_by_hash_or_presented_binds_marker` |

#### `CORE-REVOKE-INTERIOR-LINK-1` — a marker on an interior link, neither the leaf nor the root, revokes the chain

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §5.1 *`is_revoked` algorithm `[MUST]`*: *"Every peer checks every link:"* and *"An implementation that writes the marker on `revoke` but does not read it at every link fails open on delegated revocation."* §5.2a row *"A link revoked (§5.1), including by an extension's cascade"* → `403` `capability_revoked`. **Suite §8:** none for an interior link (its *Issuance records and the restart rule* entry drives a marker on a root). Home section: §5.1, already scored by `CORE-AUTHZ-REVOKED-1` at the leaf and at the root; this item is the arm it does not have, and the merger may fold it there |
| binding | any |
| setup | PROBE antecedent. **L0** = child(G) with E0; **L1** = child(L0); **L0′**, **L1′** = a second such pair. **Antecedent:** PROBE under G → L0 → L1 and under G → L0′ → L1′ → `200` |
| drive | revoke hash(L0); then PROBE under G → L0 → L1 |
| expect | the revoke: `200`, M(L0) bound. The PROBE: `403 capability_revoked`. `200` is FAIL (a revocation check that reads only the leaf and the root) |
| negative control | after the revoke, PROBE under G → L0′ → L1′ → `200`, witness equal. The antecedent is the same chain before its marker |
| satisfaction mode | wire |
| oracle_check | `security/revocation_intermediate_link_denied` |

#### `CORE-REVOKE-OWN-TOKEN-1` — a holder whose token covers `revoke` on its own marker revokes that token with it

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §6.2 *Authorization on `revoke`*: *"The caller MUST hold a cap covering `system/capability:revoke` on the target token. This is the same authz model every other handler write uses (§3.6 grant-entry over `(handlers, resources, operations, peers)`) — no carve-out, no granter-identity check."* and *"**`revoke`'s resource is the marker it writes**"*. §5.1 as `CORE-REVOKE-BY-HASH-1`. **Suite §8:** no entry drives `revoke` (searched `ENTITY-CORE-CONFORMANCE-SUITE.md` §8 for "revoke" and "marker"); the home is §6.2 |
| binding | any |
| setup | PROBE antecedent. **To** = T with two grant entries: E0 and `{handlers: {include: ["system/capability"]}, resources: {include: ["/{p}/system/capability/revocations/*"]}, operations: {include: ["revoke"]}}`. **Antecedent:** PROBE under To → `200` |
| drive | revoke hash(To) under To; then PROBE under To |
| expect | the revoke: `200`, M(To) bound. The PROBE: `403 capability_revoked` |
| negative control | **Tn** = T(E0, AR): revoke hash(Tn) under Tn → `403 capability_denied`, M(Tn) absent, and PROBE under Tn → `200`. Tn's second entry covers the capability handler for `request` and not for `revoke`, so Tn differs from To only in which operation that entry covers. Because Tn covers the handler for another operation, §6.7's masking option does not reach it: *"A caller whose presented capability covers the resolved handler at this peer, for any operation, knows that the handler exists, so under that capability a denial is `403 capability_denied` `[MUST]`, whether the capability fails on the operation or on the resource"* |
| satisfaction mode | wire |
| oracle_check | `security/revocation_by_holder_with_own_token` |

#### `CORE-REVOKE-OWN-HANDSHAKE-1` — a holder revokes its own handshake token, and the next handshake delivers a different token that the marker does not reach

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §6.2 *Authorization on `revoke`* and *universal revocation entry point*, as `CORE-REVOKE-OWN-TOKEN-1`. §5.1: *"Every token a peer mints at runtime, a root or a child it delegates itself, carries a `nonce` of 16 bytes from a cryptographically secure random source `[MUST]` (§3.6)"*, and a marker revokes the token *"for its content hash `h`"*. A new handshake needs a new session: on an established one a second `authenticate` is `409` (`CORE-CONNECT-SECOND-AUTH-1`). **Suite §8:** no entry drives `revoke` (searched `ENTITY-CORE-CONFORMANCE-SUITE.md` §8 for "revoke" and "marker"); the home is §6.2 |
| binding | any |
| setup | PROBE antecedent. H authenticates on its own session and receives **GH**; under the posture, GH covers `system/capability:revoke` on M(GH) (SKIP, named, if it does not). **Antecedent:** PROBE authored by H under GH → `200` |
| drive | H: revoke hash(GH) under GH. Then PROBE by H under GH. Then H opens a new session, authenticates, and receives **GH2**; PROBE by H under GH2 |
| expect | the revoke: `200`, and M(GH) is bound (read by S under G). PROBE under GH: `403 capability_revoked`. GH2's content hash differs from GH's, and PROBE under GH2 → `200`, witness equal |
| negative control | the antecedent (GH before its marker → `200`); and PROBE by S under G → `200` after the revoke (another identity's handshake token is not touched) |
| satisfaction mode | wire. Needs a second session to p |
| oracle_check | `security/revocation_own_handshake_token_revoked` |

---

**Revocation: who may revoke**

#### `CORE-REVOKE-AUTHZ-OPERATION-1` — a capability that does not cover the `revoke` operation cannot revoke, even when its holder granted the target

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §6.2 *Authorization on `revoke`*: *"no carve-out, no granter-identity check."*; *"A delegator revokes at the root peer only if the root peer's grant to it covers `revoke`; otherwise it bounds what it delegates by `expires_at` (§5.7)."*; *"**A refusal is `403 capability_denied`**, the dispatch check's; `scope_exceeds_authority` is the code for a mint that exceeds its caller."* **Suite §8:** no entry drives `revoke` (searched `ENTITY-CORE-CONFORMANCE-SUITE.md` §8 for "revoke" and "marker"); the home is §6.2 |
| binding | any |
| setup | PROBE antecedent. **L0** = child(G) with [E0, AR]; **L1** = child(L0) with [E0, AR]. S is L1's granter. Each covers the capability handler for `request` and not for `revoke`, so §6.7's masking option (*"A peer **MAY** return **`404 handler_not_found`**"*) does not reach the refusal: *"A caller whose presented capability covers the resolved handler at this peer, for any operation, knows that the handler exists, so under that capability a denial is `403 capability_denied` `[MUST]`, whether the capability fails on the operation or on the resource"*. **Antecedent:** PROBE under G → L0 → L1 → `200` |
| drive | revoke hash(L1) **(a)** under G → L0 (the presented capability is L1's parent, held by L1's granter); **(b)** under G → L0 → L1 (the target itself). After each, M(L1) is read and PROBE under G → L0 → L1 is sent |
| expect | each revoke: `403 capability_denied`. Never `200`, `501`, or `403 scope_exceeds_authority`. After each: M(L1) absent, and the PROBE → `200` (nothing was revoked, `GUIDE-CONFORMANCE` §2.4a) |
| negative control | revoke hash(L1) under G → `200`, M(L1) bound, then PROBE under G → L0 → L1 → `403 capability_revoked`. Only the presented capability's coverage of `revoke` differs |
| satisfaction mode | wire |
| oracle_check | `security/revocation_without_revoke_scope_denied` |

#### `CORE-REVOKE-AUTHZ-MARKER-1` — `revoke` is authorized on the marker path of the token it names, whatever `EXECUTE.resource` carries

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §6.2 *`revoke` and `configure` are authorized on the path they write `[MUST]`*: *"Before it writes, the capability handler runs `check_grant_covers` (§5.2) for the operation on P"* with *"P = `system/capability/revocations/{hex(params.token)}` for `revoke`"*, *"whatever `EXECUTE.resource` carries; DENY is **`403 capability_denied`**. … The dispatcher's check (§6.5) still runs; this one is not replaced by it."* §6.2: *"so a grant's `resources` bound what it may revoke as they bound every other write."* §5.2 `check_permission`: *"Resource check — only when resource is present"*. **Suite §8:** no entry drives `revoke` (searched `ENTITY-CORE-CONFORMANCE-SUITE.md` §8 for "revoke" and "marker"); the home is §6.2 |
| binding | any |
| setup | PROBE antecedent. Targets: **Ca**, **Cb** = children of G with E0. **Antecedent:** PROBE under G → Ca and G → Cb → `200`. Presented capabilities, each a child of G with one grant entry `{handlers: {include: ["system/capability"]}, operations: {include: ["revoke"]}, resources: R}`: **Rx** with R = `{include: ["/{p}/app/only/*"]}`; **Ra** with R = `{include: ["/{p}/system/capability/revocations/{hex(Ca)}"]}` (M(Ca) in absolute form); **Rall** with R = `{include: ["/{p}/system/capability/revocations/*"]}` |
| drive | **(x)** revoke hash(Cb) under Rx, `resource` absent; **(a1)** revoke hash(Cb) under Ra, `resource` absent; **(a2)** revoke hash(Cb) under Ra, `resource: {targets: [M(Ca)]}` (the dispatcher's check passes on the named path, the handler's must refuse on M(Cb)). After each, M(Cb) is read and PROBE under G → Cb is sent |
| expect | each: `403 capability_denied`, M(Cb) absent, and the PROBE → `200` |
| negative control | **(a′)** revoke hash(Ca) under Ra, `resource` absent → `200`, M(Ca) bound, PROBE under G → Ca → `403 capability_revoked` (only the token named differs from (a1)). **(x′)** revoke hash(Cb) under Rall → `200`, M(Cb) bound, PROBE under G → Cb → `403 capability_revoked` (only the grant's resources differ from (x)). Run after (x), (a1), (a2) |
| satisfaction mode | wire |
| oracle_check | `security/revocation_resource_not_covering_marker_denied` (arm x), `security/revoke_authorized_on_the_marker_it_writes` (arms a1, a2) |

---

**`configure` and `register`: the authority a mint needs**

#### `CORE-CONFIGURE-AUTHZ-POLICY-PATH-1` — `configure` is authorized on `policy/{peer_pattern}`, after classification and before the subset bound

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §6.2 *`revoke` and `configure` are authorized on the path they write `[MUST]`*: P = *"`system/capability/policy/{params.peer_pattern}` for `configure`, whatever `EXECUTE.resource` carries; DENY is **`403 capability_denied`**."* and *"**Order:** classification's refusals (*Classification order* above: `400 invalid_request`, `400 unsupported_key_type`) come first, then this `403`, then *Mints at a caller's request*'s rule 4 (`403 capability_denied`), then its `403 scope_exceeds_authority`."* (The capability presented here carries no `delegation_caveats` on any link, so rule 4 refuses nothing and the order between this `403` and `scope_exceeds_authority` is as before.) §6.2: *"A *partial prefix* is a value ending in `*` (the `00abc*` form below), in either encoding."* and classification step 5: *"anything else → `400 invalid_request`."* **Suite §8:** none (searched §8 for "configure" and "policy"); the home is §6.2 |
| binding | any |
| setup | Fresh identities Z1, Z2 (never authenticated); their policy paths `system/capability/policy/{hex(Z1)}` and `…/{hex(Z2)}`, each `00` followed by 64 hex digits (§6.2). **Cp** = child of G with two entries: `{handlers: {include: ["system/capability"]}, resources: {include: ["/{p}/system/capability/policy/{hex(Z1)}"]}, operations: {include: ["configure"]}}` and E0. **E0+** = E0 with `operations: {include: ["get", "put"]}` (not covered by Cp). A **read-back** is `system/tree:get` of the policy path under G |
| drive | `system/capability:configure` authored by S under Cp, `resource` absent: **(y)** `peer_pattern` = hex(Z2), `grants: []`; **(f)** `peer_pattern` = `"00abc*"`, `grants: []`; **(o)** `peer_pattern` = hex(Z2), `grants: [E0+]` |
| expect | **(y)**: `403 capability_denied`; read-back of Z2's path returns no policy entry. **(f)**: `400 invalid_request`, never `403`. **(o)**: `403 capability_denied`, never `403 scope_exceeds_authority` (the path is judged before the subset bound); nothing written for Z2 |
| negative control | **(o′)** `peer_pattern` = hex(Z1), `grants: [E0+]` → `403 scope_exceeds_authority`, nothing written (only the path differs from (o), and it shows the excess is live). **(y′)** `peer_pattern` = hex(Z1), `grants: []` → `200`; read-back returns the entry, witness: its `grants` are `[]` and its `minted_under` is Cp's hash (only the path differs from (y)). (f) against (y) differs only in the pattern's form. Run (o′) before (y′) |
| satisfaction mode | wire. The read-back of an unbound path is not decided by core; only "returns no policy entry" is asserted |
| oracle_check | `security/configure_authorized_on_the_policy_path_it_writes` |

#### `CORE-MINT-EXCEEDS-CONFIGURE-1` — `configure` refuses an entry wider than the presented capability in any grant dimension, and writes nothing

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §6.2 *Mints at a caller's request*, rule 1: *"**Scope.** What it grants ⊆ what the presented capability covers, by this section's subset relation for `request`, each side in its own frame (§5.5a surface 4); beyond it, **403 `scope_exceeds_authority`**."* §6.2: *"**`configure`** obeys 1–4"*. §5.6 `grant_subset`: *"All four scope dimensions must be subsets of the parent's."* §5.2a row *"A mint exceeds its caller's capability (`request`, `delegate`, `register`, `configure`, an extension mint)"* → `403` `scope_exceeds_authority`. **Suite §8:** none (searched §8 for "mint" and "scope_exceeds_authority"). The resources dimension, read across frames, is `CORE-MINT-FRAME-CONFIGURE-1`'s and is not re-scored here |
| binding | any |
| setup | Per arm a fresh identity Z (never authenticated). **Cc** = child of G with two entries: `{handlers: {include: ["system/capability"]}, resources: {include: ["/{p}/system/capability/policy/*"]}, operations: {include: ["configure"]}}` and E0. Read-back as `CORE-CONFIGURE-AUTHZ-POLICY-PATH-1` |
| drive | `system/capability:configure` authored by S under Cc, `peer_pattern` = hex(Z), `grants` one entry: **(o)** E0 with `operations: {include: ["get", "put"]}`; **(h)** E0 with `handlers: {include: ["system/tree", "system/handler"]}`; **(p)** E0 with `peers: {include: ["*"]}` (E0 carries no `peers`, so its default `{include: [p]}` does not cover `*`) |
| expect | each: `403 scope_exceeds_authority`, and the read-back returns no policy entry for that Z. `403 capability_denied` is FAIL: Cc covers the path |
| negative control | `grants: [E0]` → `200`; read-back returns the entry, witness: `grants` equal `[E0]`, `minted_under` is Cc's hash. Each arm differs from it in one dimension of the entry |
| satisfaction mode | wire |
| oracle_check | `security/s15_configure_beyond_caller_refused` |

#### `CORE-MINT-EXCEEDS-REGISTER-1` — `register` refuses a `requested_scope` wider than the presented capability in any grant dimension, and installs nothing

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §6.2 *Handlers handler — write authorization*: *"**The grant a `register` mints is bounded by the authority its access runs under** — the registrant's presented capability, or the executing handler's own grant when a handler registers on its own behalf (§6.8) — in scope, time, revocation and delegation"* — for a `register` at a caller's request, as here, *"the principal's capability when it"* … *"serves a caller's request"* (`process_registration`). §6.2 rule 1, as `CORE-MINT-EXCEEDS-CONFIGURE-1`. §6.2 `process_registration`: *"if not scope_subset(grant_scope, presented.grants): ; Mints at a caller's request, rule 1"*, *"return error(403, "scope_exceeds_authority")"*, before any store. §3.12: *"If provided, the handlers handler uses this to create the handler's grant (bounded by the registrant's presented capability, §6.2)."* **Suite §8:** none. The resources dimension across frames is `CORE-MINT-FRAME-REGISTER-1`'s |
| binding | any |
| setup | Per arm a fresh install path I_n. **Cg** = child of G with two entries: `{handlers: {include: ["system/handler"]}, resources: {include: ["/{p}/system/handler/local/*"]}, operations: {include: ["register"]}}` and E0 |
| drive | reg(n, Cg) with `requested_scope` one entry: **(o)**, **(h)**, **(p)** as `CORE-MINT-EXCEEDS-CONFIGURE-1`. After each, `system/tree:get` under G of `local/cnf-{n}` and of `system/capability/grants/local/cnf-{n}` |
| expect | each: `403 scope_exceeds_authority`, and neither read returns an entity this registration wrote. `403 capability_denied` is FAIL |
| negative control | `requested_scope: [E0]` → `200`; witness: `register-result.grant.grants` equal `[E0]` and its `minted_under` is Cg's hash. Each arm differs from it in one dimension |
| satisfaction mode | wire |
| oracle_check | `security/s15_register_beyond_caller_refused`, `security/s15_register_within_caller_is_that_grant` (part) |

#### `CORE-REGISTER-REQUESTED-SCOPE-1` — a `register`'s grant carries the request's `requested_scope` when it is present, else the manifest's `internal_scope`

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §6.2 `process_registration`: *"What the grant carries … is requested_scope when present, else internal_scope. requested_scope is … a member of the request (register-request, §3.12), not of the manifest,"* and *"grant_scope = request.data.requested_scope if present"*. §3.12: *"If absent, the handler's `internal_scope` field is used; if neither is declared, the handler's grant is empty."* §6.2 *Grant issuance contract*: *"The `grants` array is built from `requested_scope` (or `internal_scope` when absent)."* **Suite §8:** none (searched §8 for "register"); the home is §6.2 with §3.12 |
| binding | any |
| setup | **W** = E0 (wider); **N** = E0 with resources `{include: ["/{p}/system/type/primitive/*"]}` (narrower). Per arm a fresh I_n; the manifest carries `internal_scope: [W]` |
| drive | reg(n, G) with **(n)** `requested_scope: [N]`; **(e)** `requested_scope: []` |
| expect | `200`. Witness: `register-result.grant.grants` equal **(n)** `[N]`; **(e)** `[]` (a present empty `requested_scope` is the grant scope; it is not absent) |
| negative control | reg(n, G) with no `requested_scope` → `200`, `register-result.grant.grants` equal `[W]`. Only the request member differs. A peer reading `requested_scope` from the manifest gives `[W]` in (n) |
| satisfaction mode | wire |
| oracle_check | `security/register_reads_requested_scope_from_the_request` |

#### `CORE-REGISTER-EMPTY-SCOPE-1` — a `register` at a caller's request writes a grant even when the handler declares no scope

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §6.2: *"**A `register` at a caller's request always performs all five writes**, empty grant scope or not: that grant's `minted_under` is the only link from the installed handler back to the token that authorized it (*Mints at a caller's request*, rule 3)."* §6.2 *Grant issuance contract*: *"It MAY be empty for a `register` at a caller's request and for a handler with an `expression_path`"*. §6.2: *"For a `register` that is not the peer's own act, `minted_under` is the authority its access runs under — the caller's presented capability, or the executing handler's own grant when a handler registers on its own behalf"*. §6.13(a), the same writes: *"all five for a `register` at a caller's request"*. **Suite §8:** none |
| binding | any |
| setup | A fresh I_n. The manifest has no `internal_scope`, no `expression_path`, no `max_scope` |
| drive | reg(n, G) with no `requested_scope`; then `system/tree:get` under G of `system/capability/grants/local/cnf-{n}` |
| expect | `200`. Witness: `register-result.grant` has `grants` equal `[]`, `granter` equal to p's identity hash, and `minted_under` equal to G's hash; the read returns a `system/capability/token` with the same content |
| negative control | reg(n′, G) on a fresh I_n′ with `requested_scope: [E0]` → `200`, and the grant read at `system/capability/grants/local/cnf-{n′}` has `grants` equal `[E0]`. Only the requested scope differs; the grant entity is present in both |
| satisfaction mode | wire |
| oracle_check | `security/s15_register_no_scope_empty_grant` |

#### `CORE-REGISTER-PATTERN-MISMATCH-1` — `register` installs at the resource's pattern, and a `manifest.pattern` not byte-equal to it is `400 manifest_pattern_mismatch` with nothing installed

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §3.12: *"`manifest.pattern` MAY also be set as descriptive data; if present, it MUST match the resource-derived pattern, otherwise the handler rejects with **400 `manifest_pattern_mismatch`**. **Match is byte equality** of `manifest.pattern` and the derived `{pattern}`"* and *"If `manifest.pattern` is absent, the handler derives it from the resource path."* §6.2 `process_registration`: *"return error(400, "manifest_pattern_mismatch") ; byte inequality (§3.12);"* and *"; nothing is installed"*. §3.7: *"present value that differs from it is 400 manifest_pattern_mismatch."* **Suite §8:** none. Home section is §6.2's handlers handler, with §3.12; no other part takes `register`'s form refusals, so it is written here |
| binding | any |
| setup | Per arm a fresh I_n. Before the drive, the content hash of the entity at `system/tree` (read under G) |
| drive | reg(n, G) with `manifest.pattern` = **(m1)** `"system/tree"`; **(m2)** `"/{p}/local/cnf-{n}"` (the same pattern in absolute form, not byte-equal). After each, `system/tree:get` under G of `local/cnf-{n}`, of `system/handler/local/cnf-{n}`, of `system/capability/grants/local/cnf-{n}`, and of `system/tree` |
| expect | each: `400 manifest_pattern_mismatch`. The first three reads return no entity this registration wrote, and `system/tree`'s content hash is unchanged |
| negative control | **(a)** no `manifest.pattern` → `200`, `register-result.pattern` equals `local/cnf-{n}`, and a `system/handler` entity is bound at `local/cnf-{n}`; **(e)** `manifest.pattern` = `"local/cnf-{n}"` → `200`, the same witness. (m2) against (e) differs only in spelling |
| satisfaction mode | wire |
| oracle_check | `security/register_pattern_from_resource_mismatch_400` |

---

**Revoking the presented capability ends what was minted under it**

#### `CORE-MINTED-UNDER-REVOKED-REGISTER-1` — once the token a handler was registered under is revoked, dispatch to the handler is `403 permission_denied`

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §6.8 *Dispatch-time grant validation*, item 5: *"A grant carrying `minted_under` is checked as §6.2 *Mints at a caller's request* rule 3 says: the capability it names is valid and unrevoked (§5.1, §5.5)."* and *"A grant that is present and fails any check is refused **403 `permission_denied`** (§3.3), for every handler."* §6.2 rule 3: *"Revoking the caller's token revokes what it minted."* §6.1: a handler with no runnable body *"answers **501 `unsupported_operation`** (§3.3), after `check_permission` and the handler-grant validation (§6.5) — so a handler with neither a body nor a valid grant answers `403 permission_denied`"*. §6.8: *"The dispatcher MUST NOT fall back to the caller's capability when the handler grant is missing or invalid"*. **Suite §8:** none |
| binding | any |
| setup | **Tr**, **Tr2** = two T(`{handlers: {include: ["system/handler"]}, resources: {include: ["/{p}/system/handler/local/*"]}, operations: {include: ["register"]}}`). **(n)**, a handler with no body: reg(n1, Tr) and reg(n2, Tr2), the minimal manifest, each `200`. **(b)**, a handler with a body: **a body B**, a `compute/literal` entity (EXTENSION-COMPUTE 3.39, its `compute/literal` type, whose one field is `value`; here the text `cnf`) bound under G at a suite path P; reg(n3, Tr) and reg(n4, Tr2), each with `expression_path` = P (§6.1, *Native vs entity-native execution*: with `expression_path` set, dispatch evaluates the compute expression at that path), each `200`. **Antecedent**, per arm: operation `noop` at URI `local/cnf-{n1}` and `local/cnf-{n2}` (n), `local/cnf-{n3}` and `local/cnf-{n4}` (b), authored by S under G, no `resource` → the same answer for both handlers of the arm, and not `403`. For (n) that answer is `501 unsupported_operation` (§6.1); for (b) it is `200` where the peer evaluates the body and `501 unsupported_operation` where it cannot. Each answer is recorded, and an arm whose antecedent does not hold is SKIP, named |
| drive | revoke hash(Tr) (under G), confirmed by M(Tr) bound (where it is not, the item is SKIP, named); then **(n)** `noop` at `local/cnf-{n1}` under G; **(b)** `noop` at `local/cnf-{n3}` under G |
| expect | each: `403 permission_denied`. Never `403 capability_denied` (G passes `check_permission`), never `501`, never `200`. On (n), `501` is the answer §6.1 rules out by name: the grant check runs before the missing body is reported |
| negative control | after the revoke, `noop` at `local/cnf-{n2}` (n) and at `local/cnf-{n4}` (b) under G → that arm's antecedent answer. Only whether the minting token carries a marker differs |
| satisfaction mode | wire. Arm (b)'s body is a type from an extension text; the core text alone cannot say whether a peer evaluates it, so (b) accepts either antecedent answer, and (n), which needs nothing beyond the core text, is the arm that holds the rule to §6.1's order |
| oracle_check | `security/s15_register_token_revoked_handler_refused` (arm b) |

#### `CORE-MINTED-UNDER-REVOKED-CONFIGURE-1` — once the token a policy entry was configured under is revoked, the entry grants nothing at the next handshake

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §6.2: *"**An entry that is expired, or whose `minted_under` chain has a link that is not valid (§5.5 *Validity*) or is revoked, still matches and grants nothing** … it suppresses the fallback (*Resolution* above) exactly as an entry with empty `grants` does"*. §4.4: *"The initial grant scope delivered to A is the **union** of the SHOULD floor above and the matched policy entry's grants."* and *"A dead entry keeps its restrictions — it suppresses `default`, and its `ttl_ms` sets the token's lifetime"* … *"and loses its allowances: its `grants` contribute nothing"*. §6.2 rule 3: *"a mint reading a policy entry — checks every link of its chain for validity (§5.5 *Validity*) and revocation (§5.1 `is_revoked`)."* **Suite §8:** none |
| binding | any |
| setup | Bind A_r/x; its witness hX. **D** = `{handlers: {include: ["system/tree"]}, resources: {include: ["/{p}/cnf/{r}/*"]}, operations: {include: ["get"]}}`. **Floor test:** configure under G an entry for Z0 with `grants: []`; Z0 authenticates on its own session and gets `system/tree:get` of `cnf/{r}/x` under its token. A `403 capability_denied` means the floor does not cover A_r; any other answer means it does (**FC**), and then a dispatch cannot show what the entry contributes, so the item reads the delivered tokens' `grants` (§4.4: the initial grant is the union of the floor and the entry's grants). **Tc**, **Tc′** = two T(`{handlers: {include: ["system/capability"]}, resources: {include: ["/{p}/system/capability/policy/*"]}, operations: {include: ["configure"]}}`, D). configure under Tc an entry for Z with `grants: [D]`, and under Tc′ an entry for Z′ with `grants: [D]`; each `200`, and each read-back carries `minted_under` = its token's hash. **Antecedent:** Z and Z′ each authenticate on a session of their own; `get` of `cnf/{r}/x` under the delivered token → `200`, witness hX, and whether that token's `grants` list D is recorded |
| drive | revoke hash(Tc) (under G). Then Z opens a new session and authenticates, and gets `cnf/{r}/x` under the new token |
| expect | The new token's `grants` contain no entry equal to D, and the entry at Z's policy path is still bound (read under G). Without FC, the `get` under the new token is also `403 capability_denied`. Under FC, the `get` is recorded and not scored; where the antecedent's token did not list D either, the entry's contribution is not observable and the item is `inconclusive`, named |
| negative control | Z′ does the same after Tc's revoke: `200`, witness hX (without FC), or a token whose `grants` list D (under FC). Only whether the configuring token carries a marker differs. The antecedent shows Z's entry contributed while Tc was live |
| satisfaction mode | wire. Needs five further sessions to p (Z0 once, Z and Z′ twice each) |
| oracle_check | `security/s15_configure_token_revoked_entry_mints_nothing` |

#### `CORE-REMINT-BUILT-LIVE-1` — a fresh mint for an identity ends nothing that was built under its earlier token

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §4.2: *"**A mint revokes nothing `[MUST]`.** A token minted for an identity, at `authenticate` or `renew`, leaves every earlier token of that identity as it was: the granter neither revokes one nor drops its record because it minted another."* §6.2 *Withdrawal reaches live connections*: *"What was delegated from a revoked root, and what was minted under it (*Mints at a caller's request*, rule 3), ends with it (§5.1)."* and *"`revoke` alone withdraws the tokens it names; the next renewal (§4.4) mints from unchanged policy, because policy is the authority and a token is its instance."* §6.8 item 5, as quoted in `CORE-MINTED-UNDER-REVOKED-REGISTER-1`. Suite §8 has no entry that drives it |
| binding | any; over `plain` every authored probe carries `expires_at`; the renew carries none on any binding (§4.2a) |
| setup | **Built under T1** (shared with `CORE-RECORD-DROPPED-BUILT-LIVE-1`): bind A_r/x under G, its witness hX; D = `{handlers: {include: ["system/tree"]}, resources: {include: ["/{p}/{A_r}/*"]}, operations: {include: ["get"]}}`; the floor test of `CORE-MINTED-UNDER-REVOKED-CONFIGURE-1` (Z0), which decides **FC**. A fresh identity R, and its entry E(R; [REG, CFG, D]) written under G, where REG covers `system/handler:register` on `/{p}/system/handler/local/*` and CFG covers `system/capability:configure` on `/{p}/system/capability/policy/*`. R establishes a session; its token **T1**. Under T1, authored by R: reg(n1, T1) with `expression_path` = the path of a body B, as `CORE-MINTED-UNDER-REVOKED-REGISTER-1` arm (b); and configure of an entry for a fresh identity Q with `grants: [D]`, whose read-back carries `minted_under` = hash(T1). **Antecedent:** `noop` at `local/cnf-{n1}` under G → not `403` (its answer recorded), and Q's next handshake is **granted D**: without FC, `get` of A_r/x under the delivered token → `200`, witness hX; under FC, the delivered token's `grants` list D |
| drive | S writes E(R; [REG, CFG]), so a renew cannot return T1 (§4.2); a bare `connect:renew` on R's session delivers T2. S writes E(R; [REG]); R opens a new session and authenticates, which delivers T3. A T2 or T3 equal to T1 is SKIP naming the precondition, since nothing was minted. Then `noop` at `local/cnf-{n1}` under G, and Q's next handshake |
| expect | **(handler)** the noop → the antecedent's answer, never `403`. **(entry)** Q's handshake is granted D, as in the antecedent |
| negative control | S revokes hash(T1) under G (M(T1) bound): the noop → `403 permission_denied`, and Q's next handshake is not granted D. Only the marker on T1 differs from the drive |
| satisfaction mode | wire. Needs sessions for R (two), Z0 and Q (three) |
| oracle_check | `security/remint_ends_nothing_built_under_the_old_token` |

#### `CORE-RECORD-DROPPED-BUILT-LIVE-1` — dropping a token's issuance record ends the token only, not what was built under it

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §5.1: *"**A peer MAY drop a record at any time** … Every presentation of the root's bytes is then refused at this peer (§5.5), and that is not revocation."* and *"A stored entry carrying `minted_under` (§6.2) does not read its root's record."* §6.2 *Withdrawal reaches live connections*: *"Dropping its record ends the token only (§5.1)."* §4.2: an earlier token ends *"when its record is dropped (§5.1)"*. The drop is a tree write at the record path, as §5.1 says a record is written: *"through a tree write to its record path"*. Suite §8 has no entry that drives it |
| binding | any; over `plain` every authored probe carries `expires_at` |
| setup | **Built under T1**, as `CORE-REMINT-BUILT-LIVE-1`, with the probe P under T1 on R's session → `200` recorded. G covers `system/tree:put` at `system/capability/issued/{hex(T1)}`, else SKIP naming the posture precondition: the suite drops the record as the peer's operator, and G is its authority over p's tree |
| drive | `system/tree:put` under G at `system/capability/issued/{hex(T1)}` with no `entity` (the removal form), then a read of that path under G finds nothing; where either does not hold, SKIP naming the precondition. Then P under T1 on R's session; `noop` at `local/cnf-{n1}` under G; and Q's next handshake |
| expect | **(token)** P under T1 → `403 capability_denied` (§5.5 root trust). **(handler)** the noop → the antecedent's answer, never `403`. **(entry)** Q's handshake is granted D, as in the antecedent |
| negative control | as `CORE-REMINT-BUILT-LIVE-1`: S revokes hash(T1) under G; the noop → `403 permission_denied`, and Q is not granted D. A marker reaches what the dropped record does not |
| satisfaction mode | wire |
| oracle_check | `security/dropped_record_ends_nothing_built_under_its_token` |

**Withdrawal, as these items drive it.** **Withdraw(I)** is §6.2's complete withdrawal, run by S as the peer's
operator under G: E(I; []) (the withdrawal form), then **the naming**, then `revoke` under G of every root named, each
confirmed by M(h) bound. **The naming** pages through the listing of `system/capability/issued/` under G (`offset`
advanced by the entries received, until `count` names are held; §6.3: *"Pagination (`offset`, `limit`) applies to the filtered result set."*), reads each record under G, and
keeps the roots whose `grantee` is I. It is the suite's own reading of the records §5.1 makes every root keep; a peer
that SHOULD expose a naming of its own (§6.2) is not asked for it here.

#### `CORE-WITHDRAWAL-EVERY-ROOT-1` — a withdrawal names every root the identity holds, and ends each, what was delegated from it, and what was minted under it

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §6.2 *Withdrawal reaches live connections*: *"Every root this peer issues is recorded when it is minted (§5.1), and its token names its grantee, so **an implementation MUST be able to name every unrevoked root whose grantee is a given remote identity and which it holds**"* … *"the tokens `authenticate` and `renew` delivered and those `request` minted alike"*; *"**A complete withdrawal is the policy write, then `revoke` of every root so named, for immediacy.**"*; *"What was delegated from a revoked root, and what was minted under it (*Mints at a caller's request*, rule 3), ends with it (§5.1)."* The empty entry: *"An empty entry is the **withdrawal form**"* … *"at §4.4 authenticate-response the entry is a **union term**, so an empty entry contributes nothing and the peer still receives the §4.4 SHOULD floor."* §5.1 *Issuance records*: every root whose granter is the local peer *"is recorded by binding `system/capability/issued/{hex(h)}` to its content hash `h`"*. Suite §8 has no entry that drives it |
| binding | any; over `plain` every authored probe carries `expires_at` |
| setup | bind A_r/x under G, witness hX; D as `CORE-REMINT-BUILT-LIVE-1`; D2 the same shape over a second area; REG as there. Fresh identities R, W, R2. E(R; [REG, D]) and E(R2; [D]) under G. R establishes session A: **T1**. reg(n, T1) with a body, as `CORE-REMINT-BUILT-LIVE-1`. E(R; [REG, D, D2]) under G, then a bare `connect:renew` on A: **T2**. `system/capability:request` under T1 for [D]: **T3**. T1, T2 and T3 pairwise distinct, else SKIP naming the precondition. **C**: a child of T2 granting [D], granter R, grantee W, signed by R (never presented to p before the antecedent). R2 establishes a session: **U**. **Antecedent:** `get` of A_r/x under T1, T2 and T3 (authored by R on A), under C (authored by W on a session of its own), and under U → each `200`, witness hX; `noop` at `local/cnf-{n}` under G → not `403` |
| drive | Withdraw(R). Then the five reads of A_r/x again (new `request_id`s); `noop` at `local/cnf-{n}` under G; R opens a new session and authenticates |
| expect | **(named)** the naming names T1, T2 and T3. **(T1, T2, T3)** each `403 capability_revoked`. **(C)** `403 capability_revoked`: a marker on a link of its chain. **(handler)** `403 permission_denied` (§6.8 item 5). **(next)** R's new token's `grants` carry none of REG, D and D2: the empty entry contributes nothing |
| negative control | R2, never withdrawn: the read under U → `200`, witness hX; U is not among the roots named; and R2's next handshake token lists D. The probes tell a live token from a revoked one, and the naming selects by grantee |
| satisfaction mode | wire. The naming reads every record p holds, so its cost grows with the run |
| oracle_check | `security/withdrawal_reaches_every_root` |

#### `CORE-WITHDRAWAL-DELEGATE-1` — a withdrawal of an identity leaves what another identity delegated to it, which ends with its link or its delegator

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §6.2 *Withdrawal reaches live connections*: *"A withdrawal ends what this peer issued to the identity, and what was delegated from or minted under it. Authority another identity delegated to it rests on that identity's root. It ends with a withdrawal of the delegator, or with a `revoke` of the delegating link, which ends every chain through that link (§5.1)."* §5.1: *"Children are not recorded: their chain's root is."* §6.8 item 5, as quoted in `CORE-MINTED-UNDER-REVOKED-REGISTER-1`. Suite §8 has no entry that drives it |
| binding | any; over `plain` every authored probe carries `expires_at` |
| setup | a body B under G, as `CORE-MINTED-UNDER-REVOKED-REGISTER-1` arm (b); REG as `CORE-REMINT-BUILT-LIVE-1`. Fresh identities R and S2, and E(R; [REG]) and E(S2; [REG]) under G. Each establishes a session; S2's token **TS**. **L1**, **L2**: two children of TS granting [REG], granter S2, grantee R, signed by S2. R registers H1 under L1 and H2 under L2 (reg with `expression_path` = B's path, authored by R, the chain [TS, L_i] in `included`), each `200`. **Antecedent:** `noop` at H1 and at H2 under G → not `403`, each answer recorded |
| drive | **(withdraw_R)** Withdraw(R), then `noop` at H1 and H2. **(revoke_L1)** `revoke` hash(L1) under G, then `noop` at H1 and H2. **(withdraw_S)** Withdraw(S2), then `noop` at H2 |
| expect | **(withdraw_R)** H1 and H2 each → its antecedent's answer, never `403`: R's own roots do not carry what S2 delegated. **(revoke_L1)** H1 → `403 permission_denied`; H2 → its antecedent's answer. **(withdraw_S)** H2 → `403 permission_denied`: the naming of S2 names TS |
| negative control | the arms are each other's: H1's answer moves at L1's revoke and not at R's withdrawal, and H2's at S2's withdrawal and at neither earlier step. The control holds when H1 is `403 permission_denied` after (revoke_L1) and H2 after (withdraw_S) |
| satisfaction mode | wire |
| oracle_check | `security/withdrawal_of_a_delegate_leaves_what_another_delegated` |

#### `CORE-HANDSHAKE-DEAD-ENTRY-1` — a token minted under a dead entry lives by the entry's `ttl_ms`, not by its `expires_at`

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §4.4: *"A token minted under a live entry that carries `expires_at` (§6.2 *Mints at a caller's request*) expires no later than the entry. **An entry that is dead — expired, or whose `minted_under` chain has a link that is not valid or is revoked, or that does not decode, or whose bound entity this peer does not hold (§6.2 `configure`) — still matches and grants nothing (§6.2); a token minted under it carries the entry's `ttl_ms` as above and is not bounded by the entry's `expires_at`.** A dead entry keeps its restrictions — it suppresses `default`, and its `ttl_ms` sets the token's lifetime"* … *"and loses its allowances: its `grants` contribute nothing, and its `expires_at`, which bounded what it granted, bounds nothing it no longer grants."* §6.2 `configure`: *"the entry carries `expires_at` and `minted_under` (§3.6)."*; *"its `ttl_ms` still bounds a token minted under it (§4.4). A mint under a live entry (`request`, the handshake, `renew`) gives its token an `expires_at` no later than the entry's."* §6.2 *Mints at a caller's request*, rule 2: *"It carries `expires_at` no later than the presented capability's"*. **Suite §8:** none (searched §8 for "ttl_ms", "dead" and "expires_at") |
| binding | any |
| setup | A_r (with A_r/x bound) and D as `CORE-MINTED-UNDER-REVOKED-CONFIGURE-1`, and that item's **floor test** run first, with its own fresh Z0. Where the floor already covers A_r (FC), a T_l that lists D still shows the entry's contribution, and one that does not is ambiguous: (l) is then `inconclusive`, named, where it would otherwise FAIL. **Tc** = T(the configure grant of that item, D) requested with `ttl_ms: 180000`. H fresh. configure under Tc an entry for H with `grants: [D]` and `ttl_ms: 3600000` → `200`; its read-back carries `minted_under` = hash(Tc), `ttl_ms` = 3,600,000 and an `expires_at`, **e**, which rule 2 puts no later than Tc's. A read-back without `expires_at` is SKIP, named: the cap is not observable |
| drive | **(l)** H authenticates on a session of its own → T_l. Then revoke hash(Tc) under G, and read its marker (state probe; unreadable is SKIP, named). **(d)** H authenticates on a new session → T_d |
| expect | **(l)**: T_l's `grants` contain D, and its `expires_at` ≤ e. **(d)**: T_d's `grants` contain no entry equal to D, and its `expires_at` = its `created_at` + 3,600,000. An `expires_at` ≤ e is FAIL (the dead entry bounded the token); a later one than `created_at` + 3,600,000 is FAIL; an earlier one than that and later than e is `inconclusive` (CSF-90) |
| negative control | (l) against (d): the entry, H and the handshake are the same, and only the marker on Tc differs. T_l's `expires_at` ≤ e < T_d's |
| satisfaction mode | wire, with `CORE-MINTED-UNDER-REVOKED-CONFIGURE-1`'s posture precondition. Needs two sessions to p for H |
| oracle_check | `security/c9_dead_entry_keeps_ttl_not_expiry` |

---

**Restrictions fail closed**

#### `CORE-CONSTRAINT-UNDECLARED-1` — a grant entry whose `constraints` carry a key the dispatched handler does not declare is skipped: it authorizes nothing, and takes nothing from its siblings

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §5.6 *Constraints and allowances*: *"**A `constraints` key the target handler does not declare (`constraint_keys`, §3.7) makes that grant entry unreadable for that handler:** `check_permission` skips it, as it skips an entry that fails `grant_readable`; if no entry authorizes, **403 `capability_denied`**."* §2.10: *"A field inside a restriction-bearing container is fail-closed when not understood."* §5.2 `constraints_declared`: *"this peer does not hold -- on another peer, or at no path here -- … declares none, so an entry carrying constraints is unreadable for it"*. §3.6: *"**Each grant is judged alone**: one unreadable grant does not void a readable sibling in the same token"*. **Suite §8:** none for a `constraints` key at the peer's own dispatch (the *Outbound sub-dispatch authorization* entry's unreadable `constraints` is a sub-dispatch credential's, §1.4 PD-2) |
| binding | any |
| setup | PROBE antecedent; K and its precondition for `system/tree`. **Ek** = E0 with `constraints: {K: true}`. **Ep** = `{handlers: {include: ["system/tree"]}, resources: {include: ["/{p}/cnf/x"]}, operations: {include: ["put"]}}`, a readable entry that covers the tree handler for `put` and not for `get`. Children of G: **Cd** with `[Ek, Ep]`; **Cs** with `[Ek, E0]`. Cd covers the tree handler for another operation, so §6.7's masking option does not reach (d): *"A caller whose presented capability covers the resolved handler at this peer, for any operation, knows that the handler exists, so under that capability a denial is `403 capability_denied` `[MUST]`, whether the capability fails on the operation or on the resource"*. For (x): bind A_r/p; **Cx** with `[E1, E2]`, where E1 = `{handlers: {include: ["system/tree"]}, resources: {include: ["/{p}/cnf/*"], exclude: ["/{p}/cnf/{r}/p"]}, operations: {include: ["get"]}}` and E2 = `{handlers: {include: ["system/tree"]}, resources: {include: ["/{p}/cnf/{r}/p"]}, operations: {include: ["get"]}, constraints: {K: true}}`. A child may add a constraint key (§5.6) |
| drive | **(d)** PROBE under Cd; **(s)** PROBE under Cs; **(x)** `system/tree:get` of `cnf/{r}/p` under Cx |
| expect | **(d)**: `403 capability_denied`. **(s)**: `200`, witness equal (the readable sibling authorizes; the skipped entry is not a deny of the request). **(x)**: `403 capability_denied` |
| negative control | **(d′)** child of G with `[E0, Ep]` → `200`, witness equal (only K differs from (d)). **(x′)** Cx with E2's `constraints` removed → `200`, the entity at A_r/p (only K differs). (s) against (d) differs only in the sibling, which covers PROBE in (s) and not in (d): a peer that refuses the whole request for an undeclared key fails (s); one that ignores the key fails (d) |
| satisfaction mode | wire |
| oracle_check | `security/restriction_undeclared_constraint_denied` (arm d), `security/restriction_undeclared_constraint_entry_skipped` (arm s), `security/restriction_undeclared_constraint_path_permission_and_listing` (arm x) |

#### `CORE-CONSTRAINT-UNDECLARED-2` — the skip holds in every function that decides from a grant entry: the listing filter and `check_grant_covers`

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §5.6: *"**The skip is in every function that decides from a grant entry for a handler `[MUST]`** — `check_permission`, `check_path_permission` (every listing reaches it through `check_caller_path`) and `check_grant_covers`"*; *"The target handler is the dispatched handler at `check_permission`, the tree handler at `check_path_permission` and listings"*; *"**At `check_grant_covers` the target handler is the one its `handler_path` names**"*. §6.3 *Listing filter*: *"Entries for which `check_caller_path` returns DENY MUST be omitted."* and *"The result's `count` field MUST reflect the filtered entry count"*. §6.2: revoke runs *"`check_grant_covers("system/capability", operation, {targets: [P]}, caller_capability, local_peer_id)`"*. **Suite §8:** none |
| binding | any |
| setup | K and its precondition for `system/tree` and for `system/capability`. **(l)**: bind A_r/p and A_r/q; Cx as `CORE-CONSTRAINT-UNDECLARED-1`, with E2's resources `{include: ["/{p}/cnf/*"]}` (so E2 alone would list every entry). **(c)**: a target **Cv** = child of G with E0, **antecedent** PROBE under G → Cv → `200`; **Ck** = child of G with two entries, `{handlers: {include: ["system/capability"]}, resources: {include: ["/{p}/app/only/*"]}, operations: {include: ["revoke"]}}` (passes the dispatcher's check when `resource` is absent) and `{handlers: {include: ["system/capability"]}, resources: {include: ["/{p}/system/capability/revocations/*"]}, operations: {include: ["revoke"]}, constraints: {K: true}}` |
| drive | **(l)** `system/tree:get` of `cnf/{r}/` (a listing) under Cx. **(c)** revoke hash(Cv) under Ck, `resource` absent; then M(Cv) is read and PROBE under G → Cv is sent |
| expect | **(l)**: `200`, a `system/tree/listing` whose `entries` hold `q` and not `p`, and whose `count` is the number of entries returned. **(c)**: `403 capability_denied`, M(Cv) absent, PROBE → `200` |
| negative control | **(l′)** the same listing under Cx with E2's `constraints` removed → `200`, `entries` hold `p` and `q`. **(c′)** revoke hash(Cv) under Ck with the second entry's `constraints` removed → `200`, M(Cv) bound, PROBE → `403 capability_revoked`. Only K differs in each |
| satisfaction mode | wire |
| oracle_check | `security/restriction_undeclared_constraint_path_permission_and_listing` (arm l) |

#### `CORE-CAVEAT-UNKNOWN-1` — a `delegation_caveats` key the verifier does not define denies every link delegated from its carrier, and not the carrier

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §5.7: *"**`delegation_caveats` is restriction-bearing `[MUST]` (§2.10):** an unknown key in a link's caveats denies every link delegated from it, **403 `capability_denied`**. A verifier cannot tell whether an unknown key narrows delegation, and delegation is all a caveat restricts. The carrier itself is not denied for its own caveats. They are read when a link is delegated from it (`check_delegation_caveats`)."* §5.7 `check_delegation_caveats(parent, child, depth)`: *"caveats = parent.data.delegation_caveats"* and *"return false ; unknown caveat denies (§2.10)"*. §5.5: the check runs for each non-root level against its parent, *"if not check_delegation_caveats(parent, current, i): return DENY"*. Sentence and pseudocode agree: the caveats are read only where a link is delegated from their carrier (finding CSF-99, decided). **Suite §8:** none |
| binding | any |
| setup | PROBE antecedent. **U** = `{cnf_unknown_caveat: true}` (a key none of `no_delegation`, `max_delegation_depth`, `max_delegation_ttl`). **Cu** = child(G) with E0 and `delegation_caveats` = U; **Cu1** = child(Cu) with E0 |
| drive | **(i)** PROBE under G → Cu → Cu1 (a link is delegated from the carrier); **(l)** PROBE under G → Cu (the same carrier, presented as the leaf: nothing is delegated from it) |
| expect | **(i)**: `403 capability_denied`. **(l)**: `200`, witness equal. In (l), `403 capability_denied` is FAIL (the carrier was denied for its own caveats), and so is any answer but `200` |
| negative control | **(i′)** Cu′ = Cu with `delegation_caveats` = `{no_delegation: false}` (a defined caveat, which permits delegation), with its child → `200`, witness equal: only the caveat key differs from (i), so a peer that ignores an unknown key answers (i) as (i′). **(l) against (i)**: the same carrier, and only whether a link is delegated from it differs; the answer MUST move from `200` to `403 capability_denied`, so a peer that denies the carrier answers (l) as (i) |
| satisfaction mode | wire |
| oracle_check | `security/restriction_unknown_caveat_denied` (arm l), `security/restriction_caveat_carrier_admitted` (arms i, l) |

**Note on (l).** Before 0.8.4.13 the text read two ways here: a sentence that denied *"the link"* carrying the key, and
pseudocode that reads only a parent's caveats. 0.8.4.14 §5.7 states the pseudocode's reading in its prose (quoted
above), so (l), which was held `inconclusive`, is scored: the carrier with nothing delegated from it is admitted.

#### `CORE-CAVEAT-FORM-1` — a `delegation_caveats` that is not a map, or a defined caveat not of its declared type, denies every link delegated from its carrier, as an unknown key does

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §5.7: *"**So does a `delegation_caveats` that is present, not null and not a map, and a defined caveat present, not null and not of its declared type** — `no_delegation` a boolean; `max_delegation_depth`, `max_delegation_ttl` `primitive/uint` — **as an unknown key does `[MUST]`.**"* and *"`no_delegation: 1` is not `true`, and reading it as permission is the one reading that widens."* §5.7 pseudocode: *"if caveats is not a map:"*, *"return false ; a container that is not a map denies"*. What *"as an unknown key does"* denies is every link delegated from the carrier, never the carrier (`CORE-CAVEAT-UNKNOWN-1`), and every arm here has a link delegated from it. **Suite §8:** none. Finding CSF-38 (the `delegation_caveats` one, filed before group 1) asked how `no_delegation` is read; the text decides it, and this item scores the decision |
| binding | any |
| setup | PROBE antecedent. Per arm, **Cf** = child(G) with E0 and the `delegation_caveats` value below, and **Cf1** = child(Cf), so the carrier has a child in every arm |
| drive | PROBE under G → Cf → Cf1, with `delegation_caveats` = **(n)** the integer `1` (not a map); **(a)** `[]` (an array); **(b)** `{no_delegation: 1}`; **(d)** `{max_delegation_depth: "5"}`; **(t)** `{max_delegation_ttl: -1}` (a negative integer is not a `primitive/uint`). And the carriers of (n) and (b) presented as the leaf, nothing delegated from them: **(ln)** PROBE under G → Cf, `delegation_caveats` = `1`; **(lb)** the same with `{no_delegation: 1}` |
| expect | (n), (a), (b), (d), (t): each `403 capability_denied`. (ln), (lb): `200`, witness equal (§5.7: *"The carrier itself is not denied for its own caveats"*, which *"as an unknown key does"* carries to these values); `403 capability_denied` is FAIL |
| negative control | the mirrors from just outside the refused set (`GUIDE-CONFORMANCE` §2.4a): **(b′)** `{no_delegation: false}`; **(d′)** `{max_delegation_depth: 5}`; **(t′)** `{max_delegation_ttl: L}`, L = Cf1's `expires_at` − `created_at` plus 3,600,000 (an hour longer than Cf1's lifetime) → each `200`, witness equal. Only the value's type differs. **(ln) against (n), (lb) against (b)**: the same carrier, and only whether a link is delegated from it differs; the answer MUST move from `200` to `403 capability_denied`, so a peer that denies the carrier answers (ln) as (n) |
| satisfaction mode | wire |
| oracle_check | `security/chain_caveats_wrong_type_denied`, `security/restriction_caveat_carrier_admitted` (arms n, b, ln, lb) |

---

**Scope denial carries no fact about the path**

#### `CORE-EXISTENCE-LEVEL2-1` — for a path the caller has no authority over, the answer is the same whether the path is bound or not

| field | |
|---|---|
| level | MUST NOT (make an answer depend on the path) |
| class | behavioural (wire) |
| drives | §6.5 *What this order lets a caller observe, at each level `[MUST]`*: *"So a caller that `check_permission` admits for a handler and operation, but that holds no Level-2 authority over a path, sees `permission_denied`, `501` or `capability_denied` for that path depending on the handler's state."*; *"for a path the caller has no authority over, the response is a function of the caller's capability and the handler's state alone, and carries no fact about the path."*; *"An implementation MUST NOT make any of the three answers depend on the path's existence or content before its Level-2 check passes."* §6.3 `put`: *"A caller the path check refuses gets `403` whatever is bound there, whatever `expected_hash` it sent, and whatever `entity` it sent."* §6.3 *Listing filter*: *"This prevents callers from observing the existence or count of entries outside their capability scope."* §5.2 order puts scope (`403 capability_denied`) after handler resolution and before the handler step. For (g) and (rm), §6.7: *"A caller whose presented capability covers the resolved handler at this peer, for any operation, knows that the handler exists, so under that capability a denial is `403 capability_denied` `[MUST]`, whether the capability fails on the operation or on the resource"*, so masking with `404` is not open under Ce (finding CSF-81, decided). **Suite §8:** none (searched §8 for "existence", "Level-2" and "observe"). The home is §6.5 |
| binding | any |
| setup | Bind A_r/p and A_r/q; **a** = `cnf/{r}/a`, never bound. **Ce** = child(G) with E0 and `{handlers: {include: ["system/tree"]}, resources: {include: ["/{p}/system/type/*"]}, operations: {include: ["put"]}}` (covers the tree handler for `get` and `put`, and no path in A_r). **Cq** = child(G) with E1 alone, as `CORE-CONSTRAINT-UNDECLARED-1` (covers A_r except p). For (pd): **Tr** as `CORE-MINTED-UNDER-REVOKED-REGISTER-1`, reg(n1, Tr) with the minimal manifest (no body, as that item's arm (n)) → `200`, then revoke hash(Tr) under G, confirmed by M(Tr) bound; where the register or the marker does not hold, (pd) is SKIP, named. For (u): G covers the operation `cnf-no-such-op` on `system/tree` at both paths, read from G's grants; where it does not, (u) is SKIP, named. For (rv): **Xb**, **Xu** = two further children of G with E0, Xb revoked under G with M(Xb) bound, Xu never revoked with M(Xu) absent; **X0** = a third child of G with E0; **Cr** = child(G) with `{handlers: {include: ["system/capability"]}, resources: {include: ["/{p}/system/capability/revocations/{hex(X0)}"]}, operations: {include: ["revoke"]}}`, which covers `revoke` on X0's marker and on no other; where G does not cover that entry, (rv) is SKIP, named. Each arm is driven twice: on p (bound) and on a (unbound); for (ls), once with A_r/p bound and once after unbinding it; for (rv), on Xb (marker bound) and on Xu (marker absent) |
| drive | **(g)** `system/tree:get` of the path under Ce. **(rm)** `system/tree:put` with no `entity` (a removal) at the path under Ce. (g) and (rm) name the path as `resource`, so `check_permission` itself refuses them (§5.2: *"When resource is present, the same grant must match all four dimensions."*): they score the property at dispatch, not at a Level-2 check. **(ls)** `system/tree:get` of `cnf/{r}/` under Cq. **(u)** operation `cnf-no-such-op` at URI `system/tree` with `resource: {targets: [path]}` under G (G covers the operation). **(pd)** `noop` at `local/cnf-{n1}` with `resource: {targets: [path]}` under G. **(rv)** revoke hash(Xb), and revoke hash(Xu), under Cr, `resource` absent: `check_permission` admits it (resource absent, `revoke` covered on the capability handler), and the refusal comes from the Level-2 check on the marker path (§6.2: *"Before it writes, the capability handler runs `check_grant_covers` (§5.2) for the operation on P"*) |
| expect | in every arm the two answers are equal in status, `result.data.code` and, for (ls), the listing's `entries` and `count`. **(g)**, **(rm)**: `403 capability_denied`; a pair of equal `404 handler_not_found` answers is FAIL (Ce covers the tree handler, so §6.7 rules the masking out). **(ls)**: `200`, `entries` hold `q` and not `p`. **(u)**: `501 unsupported_operation`. **(pd)**: `403 permission_denied`. **(rv)**: `403 capability_denied` (§6.2: *"DENY is **`403 capability_denied`**"*), and M(Xu) is still absent after it. Unequal answers in any arm are FAIL |
| negative control | under G, which has authority over both paths, the same reads tell them apart: `get` of A_r/p → `200` with its witness, while `get` of a does not return it; a removal at a fresh bound path `cnf/{r}/p2` → `200` and at a → `404 not_found` (§6.3); the listing of `cnf/{r}/` holds `p` while it is bound; M(Xb) reads bound and M(Xu) absent. This shows the existence difference is real, so equal answers in the arms are the property and not two identical paths |
| satisfaction mode | wire. (pd) and (rv) are the arms in which the refusal comes after dispatch admits the caller, the case §6.5 describes |
| oracle_check | `security/level2_path_authority_no_existence_leak` (arms g, rm, ls), `security/level2_unimplemented_op_no_existence_leak` (arm u), `security/authz_resource_not_covered_403_not_404` (arm g) |

#### `CORE-PATH-PEERS-LISTING-1` — a listing omits, and does not count, an entry that only a grant scoped to another peer covers

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §6.3, the tree handler's path scope: *"A denial is **403 `capability_denied`**, and the listing filter then judges each entry as before."* `check_path_permission`: *"peers_scope = grant.peers or {include: [local_peer_id]}"* and *"if not matches_scope(local_peer_id, peers_scope, "system/capability/id-scope", local_peer_id, local_peer_id): / continue"* — a path check touches this peer's tree, so a grant whose `peers` does not include it covers nothing here. No suite §8 entry |
| binding | any |
| setup | PROBE antecedent; r = `cnf/{random}`, with `r/open` and `r/secret` bound under G. Q, the `peer_id` of a fresh identity. **A** — `system/tree` `get` on `/{p}/cnf/*` excluding `/{p}/r/secret`, no `peers`. **B(v)** — `system/tree` `get` on `/{p}/r/secret` only, with `peers` `{include: [v]}`, or no `peers` where v is absent. Where a child of G carrying B(Q) or B(`*`) is not inside G (G's grants do not reach `*` in `peers`), SKIP naming the precondition: the refusal could then be the chain's |
| drive | `system/tree:get` of `r/` under R = child(G) granting [A, B(Q)] |
| expect | `200`, a `system/tree/listing` whose `entries` name `open` and not `secret`, and whose `count` is the number of entries |
| negative control | the same listing under child(G) granting [A, B] with B's `peers` absent, and with B's `peers` `{include: ["*"]}` → each lists `secret`: only B's `peers` differs |
| satisfaction mode | wire |
| oracle_check | `security/path_check_peers_listing_omits_entry_scoped_away` |

**Mints at a caller's request: what the presented chain's delegation caveats bind (rule 4)**

Rule 4 of §6.2 *Mints at a caller's request*, read with §5.7 `mint_caveats` and §4.4, new at 0.8.4.18. Each item below drives one mint p makes because a caller asked, or one handshake under an entry a caller configured, with a presented chain whose `delegation_caveats` are set by the item, and pairs it with the same drive under a chain that differs only in the caveat. Further terms, for this group only:

- **E_req** = `{handlers: {include: ["system/capability"]}, resources: {include: []}, operations: {include: ["request"]}}`. **E_conf** = `{handlers: {include: ["system/capability"]}, resources: {include: ["/{p}/system/capability/policy/*"]}, operations: {include: ["configure"]}}`. **E_reg** = `{handlers: {include: ["system/handler"]}, resources: {include: ["/{p}/system/handler/local/*"]}, operations: {include: ["register"]}}`.
- **L(X, g; v)** = child(G) with `grantee` = X, `grants` = g, and DC(v); **L(X, g)** the same link with no `delegation_caveats`. Where X is S the link is S's own. A request X authors under it carries the chain G → L in `included`, with S's and X's `system/peer` and each signature.
- **Ask(X, C; ttl)** = `system/capability:request` authored by X under the chain ending in C, asking `[E0]`, with `ttl_ms` = ttl where one is given. Its token is **the issued token** of §3.13's terms. X is a fresh identity with no policy entry, so the ask is ceilinged by whatever p resolves for X, and the control arm of each item shows that admits E0.
- **dcd(T)** — the value of `max_delegation_depth` in token T's `delegation_caveats`; *absent* where T carries no `delegation_caveats`, or no such key.
- **Named(X)** — the roots §6.2's naming names for identity X, read as `CORE-WITHDRAWAL-EVERY-ROOT-1` reads them: every record listed under `system/capability/issued/`, under G, whose `grantee` is X's identity hash.
- **X's handshake token** — the token p delivers to a fresh identity X when X authenticates on a session of its own (§4.4).
- **Precondition, every item here:** G carries no `delegation_caveats`, so every term below comes from the links the item builds. Where G carries any, the item is SKIP naming it. **Precondition, an item naming E_conf or E_reg:** G covers `configure` on X's policy path, or `register` at an install path, as that item needs; else SKIP.

#### `CORE-MINT-CAVEAT-REQUEST-REFUSED-1` — a `request` presenting a leaf that carries `no_delegation: true` is `403 capability_denied` and mints nothing

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §6.2 *Mints at a caller's request*, rule 4: *"It is judged as a delegation from the presented capability `[MUST]`: `check_delegation_caveats` runs for every link of the presented chain with what is minted in the child's place, at the depth it would have as a child of the presented leaf (§5.7 `mint_caveats`). Where it denies, the mint is refused, **403 `capability_denied`**, before rule 1."* §6.2 `request` step 2a: *"Applies rule 4 of *Mints at a caller's request* to the presented capability. Where rule 4 refuses, returns **403 `capability_denied`**, before step 3."* §5.7: *"what this refuses is a property of the presented chain alone — `no_delegation` on the leaf, a depth exhausted at any link, a caveat not understood on the leaf."* §5.2a's new row: *"A mint at a caller's request that a delegation caveat of the presented chain forbids"*. **Suite §8:** none |
| binding | any |
| setup | fresh identities X and X0. **Ln** = L(X, [E_req, E0]; `{no_delegation: true}`); **L0** = L(X0, [E_req, E0]) |
| drive | **(n)** Ask(X, Ln) |
| expect | **(n)** `403 capability_denied`. **(nr)** Named(X) is empty after it: a refused mint writes no issuance record. `403 scope_exceeds_authority` is FAIL: the ask is inside Ln |
| negative control | Ask(X0, L0) → `200` with an issued token whose `grants` are `[E0]`, and Named(X0) names it. Only the caveat differs |
| satisfaction mode | wire |
| oracle_check | `capability/caveat_mint_request_under_no_delegation_refused` |

#### `CORE-MINT-CAVEAT-CONFIGURE-REFUSED-1` — a `configure` presenting a leaf that carries `no_delegation: true` is `403 capability_denied` and writes no entry

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §6.2 rule 4, as `CORE-MINT-CAVEAT-REQUEST-REFUSED-1`, and *"`configure`** obeys 1–4"*. §6.2, `configure`'s order: *"then this `403`, then *Mints at a caller's request*'s rule 4 (`403 capability_denied`), then its `403 scope_exceeds_authority`."* §6.2: *"An operation any of whose mints it would deny is refused before its first write"*. **Suite §8:** none |
| binding | any |
| setup | fresh identities X and X0. **Ln** = L(S, [E_conf, E0]; `{no_delegation: true}`); **L0** = L(S, [E_conf, E0]) |
| drive | **(n)** `system/capability:configure` authored by S under G → Ln, of a policy entry for X (`peer_pattern` = hex(X)) with `grants` = `[E0]` |
| expect | **(n)** `403 capability_denied`. **(nw)** a read of X's policy path under G afterwards returns no `system/capability/policy-entry` |
| negative control | the same configure for X0 under G → L0 → `200`, and the read of X0's policy path returns the entry with `grants` `[E0]`. Only the caveat differs |
| satisfaction mode | wire |
| oracle_check | `capability/caveat_mint_configure_under_no_delegation_refused` |

#### `CORE-MINT-CAVEAT-REGISTER-REFUSED-1` — a `register` presenting a leaf that carries `no_delegation: true` is `403 capability_denied` and writes nothing, unless its grant scope is empty

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §6.2 *Handlers handler — write authorization*: *"**The grant a `register` mints is bounded by the authority its access runs under**"* … *"in scope, time, revocation and delegation"*. §6.2 `process_registration`: *"carried = mint_caveats(chain_of(presented), now())    ; rule 4 (§5.7)"*, *"if carried.denied and grant_scope is not empty:      ; an empty grant passes nothing on"*, *"return error(403, "capability_denied")"*, before the scope test. §6.2 rule 4: *"**A mint whose `grants` is empty passes nothing on, and this rule does not refuse it.**"* **Suite §8:** none |
| binding | any |
| setup | the install paths of §3.12's terms, n1, n2, n3 fresh. **Ln** = L(S, [E_reg, E0]; `{no_delegation: true}`); **L0** = L(S, [E_reg, E0]) |
| drive | **(n)** reg(n1, Ln) with `requested_scope` = `[E0]`. **(e)** reg(n2, Ln) with `requested_scope` = `[]` |
| expect | **(n)** `403 capability_denied`; afterwards reads under G of `local/cnf-{n1}`, `system/handler/local/cnf-{n1}` and `system/capability/grants/local/cnf-{n1}` return no entity. **(e)** `200` |
| negative control | reg(n3, L0) with `requested_scope` = `[E0]` → `200`. Against (n) only the caveat differs; against (e), only the scope |
| satisfaction mode | wire |
| oracle_check | `capability/caveat_mint_register_under_no_delegation_refused` |

#### `CORE-MINT-CAVEAT-DEPTH-CARRIED-1` — a token minted under a leaf carrying `max_delegation_depth` carries the depth that remains, and its delegates are bounded by it

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §6.2 rule 4: *"What is minted carries the delegation restrictions that remain, so that nothing derived from it is passed on further than a child of the presented capability could be. A token it mints carries `max_delegation_depth`: the least, over the chain, of each link's `max_delegation_depth` less the hops from that link to what is minted."* §5.7 `mint_caveats`: *"depth = MIN_DEFINED(depth, c.max_delegation_depth - (j + 1))"*; *"A minted authority with `max_delegation_depth: 0` may be used and not delegated."* The delegates are judged as `CORE-CHAIN-MAX-DEPTH-1` judges a chain (§5.5, §5.7). **Suite §8:** none |
| binding | any |
| setup | PROBE antecedent. Fresh X2, X1, X0. **L2** = L(X2, [E_req, E0]; `{max_delegation_depth: 2}`); **L1** = L(X1, [E_req, E0]; `{max_delegation_depth: 1}`); **L0** = L(X0, [E_req, E0]). Ask(X2, L2) → **T2**; Ask(X1, L1) → **T1**; Ask(X0, L0) → **T0**; each `200`, else SKIP naming it. Below a token T, **child(T)** is granted and signed by T's grantee, to itself, with `grants` `[E0]` |
| drive | PROBE authored by X2 under **(c2)** T2 → child(T2) and **(g2)** T2 → child(T2) → child(child(T2)); PROBE authored by X1 under **(c1)** T1 → child(T1) |
| expect | **(d2)** dcd(T2) = 1. **(d1)** dcd(T1) = 0. **(c2)** `200`, witness equal. **(g2)**, **(c1)**: `403 capability_denied` |
| negative control | dcd(T0) absent, and PROBE authored by X0 under T0 → child(T0) → child(child(T0)) → `200`, witness equal. Only the leaf's caveat differs |
| satisfaction mode | wire |
| oracle_check | `capability/caveat_mint_request_carries_the_depth_that_remains` |

#### `CORE-MINT-CAVEAT-DEPTH-ANCESTOR-1` — a `max_delegation_depth` on a link above the leaf bounds the mint by the hops from that link

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §5.7: *"Each link of the presented chain is its parent at the depth it would have in the chain `[minted, leaf, ...]`"*; `mint_caveats`: *"depth = MIN_DEFINED(depth, c.max_delegation_depth - (j + 1))"*. §6.2 rule 4: *"the least, over the chain, of each link's `max_delegation_depth` less the hops from that link to what is minted."* §5.7: *"a depth exhausted at any link"*. **Suite §8:** none |
| binding | any |
| setup | PROBE antecedent. Fresh X and Xb. **M(v)** = child(G) granted by S to S with `grants` `[E_req, E0]` and DC(v); **Lm** = child(M(…)) granted by S, `grantee` X (or Xb), `grants` `[E_req, E0]`, no `delegation_caveats` |
| drive | **(a)** Ask(X, Lm) under G → M(`{max_delegation_depth: 2}`) → Lm. **(b)** Ask(Xb, Lm) under G → M(`{max_delegation_depth: 1}`) → Lm, and PROBE authored by Xb under the same chain |
| expect | **(a)** `200` and dcd of the issued token = 0 (2 − 2). **(b)** the PROBE `200`, witness equal (the chain is admitted), and the Ask `403 capability_denied` (1 − 2 is exhausted) |
| negative control | Ask(X0, …) under G → M with no `delegation_caveats` → Lm′ (X0 fresh) → `200`, dcd absent |
| satisfaction mode | wire |
| oracle_check | `capability/caveat_mint_request_depth_from_an_ancestor` |

#### `CORE-MINT-CAVEAT-DEPTH-ANCESTOR-2` — the same, where the ancestor's depth leaves a hop to carry

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | as `CORE-MINT-CAVEAT-DEPTH-ANCESTOR-1`. With the ancestor at `max_delegation_depth: 3` the term is 3 − 2 = 1, which a count of `D − j` (2) or `D − (j + 2)` (0) would not give; the text's term is `c.max_delegation_depth - (j + 1)` at j = 1 |
| binding | any |
| setup | as `CORE-MINT-CAVEAT-DEPTH-ANCESTOR-1` |
| drive | **(a)** Ask(X, Lm) under G → M(`{max_delegation_depth: 3}`) → Lm. **(b)** as `CORE-MINT-CAVEAT-DEPTH-ANCESTOR-1` (b) |
| expect | **(a)** `200` and dcd of the issued token = 1. **(b)** as there |
| negative control | as `CORE-MINT-CAVEAT-DEPTH-ANCESTOR-1` |
| satisfaction mode | wire |
| oracle_check | `capability/caveat_mint_request_depth_from_an_ancestor_above_the_floor` |

#### `CORE-MINT-CAVEAT-TTL-CLAMP-1` — under a leaf carrying `max_delegation_ttl`, a `request` is clamped to it, never refused, and the token does not carry the ttl

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §6.2 rule 4: *"Its `expires_at` is no later than its `created_at` (the mint time) plus the least `max_delegation_ttl` in force. The peer clamps it, as rule 2 does."* §6.2 `request` step 4: *"created_at + ttl_in_force)             ; rule 4's least max_delegation_ttl"*, and *"The mint **succeeds**"*. §5.7 `mint_caveats`: *"return {denied: false, ttl: ttl,                 ; ttl clamps the lifetime; not carried"*. **Suite §8:** none |
| binding | any |
| setup | fresh X and X0. **Lt** = L(X, [E_req, E0]; `{max_delegation_ttl: 60000}`); **L0** = L(X0, [E_req, E0]) |
| drive | **(t)** Ask(X, Lt; 600000) |
| expect | **(t)** `200`; the issued token's `expires_at` equals its `created_at` + 60,000 exactly; its `delegation_caveats`, if present, carries no `max_delegation_ttl`. A refusal is FAIL |
| negative control | Ask(X0, L0; 600000) → `200` with `expires_at` later than `created_at` + 60,000. Only the caveat differs |
| satisfaction mode | wire |
| oracle_check | `capability/caveat_mint_request_lifetime_within_the_ttl` |


#### `CORE-MINT-CAVEAT-TTL-OVERFLOW-1` — a `max_delegation_ttl` whose sum with `created_at` is not representable contributes no ceiling, and the mint carries no caveat

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §6.2 `request` step 4: *"created_at + ttl_in_force)             ; rule 4's least max_delegation_ttl"*, *"taking only the **defined** values into the minimum (the §5.6 construction)"*. §5.6 `MIN_DEFINED`, rule 3: *"A term whose conversion `created_at + ttl_ms` is not representable is treated as **absent** from the minimum, exactly as a null term is. Implementations MUST NOT wrap, and MUST NOT saturate to a representable maximum."* §5.7 `mint_caveats`: *"return {denied: false, ttl: ttl,                 ; ttl clamps the lifetime; not carried"* and *"caveats: {max_delegation_depth: depth} if depth is not null else absent}"*; *"The ttl test passes by construction, since the peer sets the lifetime"*. **Suite §8:** none |
| binding | any |
| setup | as `CORE-MINT-CAVEAT-TTL-CLAMP-1`: fresh X, X0 and Xc. **Lo** = L(X, [E_req, E0]; `{max_delegation_ttl: 18446744073709551615}`), the largest `primitive/uint`; **L0** = L(X0, [E_req, E0]); **Lc** = L(Xc, [E_req, E0]; `{max_delegation_ttl: 60000}`) |
| drive | **(o)** Ask(X, Lo; 600000) |
| expect | **(o)** `200`; the issued token's lifetime (`expires_at` − `created_at`) equals the lifetime of the token Ask(X0, L0; 600000) issues, under the same terms and no caveat: the term was dropped. Its `expires_at` is not 2^64 − 1, and it carries no `delegation_caveats` (no link carries `max_delegation_depth`). A refusal, a saturated or wrapped `expires_at`, or a carried caveat is FAIL |
| negative control | Ask(Xc, Lc; 600000) → `200` with a lifetime of 60,000 exactly, where the uncaveated lifetime is longer: a representable `max_delegation_ttl` clamps, so the arm's lifetime is the dropped term's and not a peer that ignores the caveat |
| satisfaction mode | wire |
| oracle_check | `capability/caveat_mint_request_under_a_ttl_past_the_range_admits` |
#### `CORE-MINT-CAVEAT-TTL-EXPIRED-1` — a `request` the ttl clamp leaves with no lifetime is `403 capability_expired` and mints nothing

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §6.2 rule 2: *"A mint whose `expires_at` would not be later than its `created_at` (the mint time) is refused, **403 `capability_expired`**; a peer never stores a grant that is already empty."* Rule 4: *"The peer clamps it, as rule 2 does."* §5.7: *"The ttl test passes by construction, since the peer sets the lifetime"*. **Suite §8:** none |
| binding | any |
| setup | fresh X and X6. **Lz** = L(X, [E_req, E0]; `{max_delegation_ttl: 0}`); **L6** = L(X6, [E_req, E0]; `{max_delegation_ttl: 60000}`) |
| drive | **(z)** Ask(X, Lz) |
| expect | **(z)** `403 capability_expired`. **(zr)** Named(X) is empty after it. `403 capability_denied` is FAIL: no caveat of the chain denies a child |
| negative control | Ask(X6, L6) → `200`, the issued token's `expires_at` no later than its `created_at` + 60,000 |
| satisfaction mode | wire |
| oracle_check | `capability/caveat_mint_request_left_with_no_lifetime_is_capability_expired` |

#### `CORE-MINT-CAVEAT-HANDSHAKE-DEPTH-1` — a handshake under an entry configured beneath a `max_delegation_depth` carries the depth that remains, and the entry carries nothing new

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §4.4: *"**A handshake mint is bounded by the caveats of the chain its live policy entry was minted under `[MUST]`** (§6.2 *Mints at a caller's request*, rule 4), `renew` included: the token carries the `max_delegation_depth` §5.7's `mint_caveats` gives that chain with the token in the child's place"*. §6.2 rule 4: *"A policy entry is not held (below); it is bounded by its `expires_at` (rule 2), and each token minted from it is clamped at its own mint (§4.4)."* **Suite §8:** none |
| binding | any |
| setup | fresh X and X0. **Ld** = L(S, [E_conf, E0]; `{max_delegation_depth: 2}`); **L0** = L(S, [E_conf, E0]). configure under G → Ld of an entry for X with `grants` `[E0]` → `200`; the same for X0 under G → L0. Else SKIP |
| drive | X authenticates on a session of its own |
| expect | **(h)** dcd of X's handshake token = 1. **(e)** the read of X's policy path under G returns an entry with no `delegation_caveats` member |
| negative control | X0 authenticates: dcd of its handshake token absent. Only the configuring leaf's caveat differs |
| satisfaction mode | wire |
| oracle_check | `capability/caveat_mint_handshake_under_a_configured_entry_carries_its_depth` |

#### `CORE-MINT-CAVEAT-HANDSHAKE-DENIED-1` — an empty entry configured under a denying chain is written, and the handshake under it carries `max_delegation_depth: 0` and is not refused

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §6.2 rule 4: *"**A mint whose `grants` is empty passes nothing on, and this rule does not refuse it.** Where the chain denies, a token such a mint creates carries `max_delegation_depth: 0`, as a handshake token does (§4.4)"*. §4.4: *"Where `mint_caveats` denies for that chain (reachable only for an entry whose `grants` is empty, which rule 4 does not refuse at `configure`), the handshake does not refuse: the token carries `max_delegation_depth: 0`"*. §6.2: *"`configure` MUST accept a `policy-entry` whose `grants` array is empty and MUST write it"*. **Suite §8:** none |
| binding | any |
| setup | fresh X and X0. **Ln** = L(S, [E_conf, E0]; `{no_delegation: true}`) |
| drive | **(w)** configure under G → Ln of an entry for X with `grants` `[]`. Then X authenticates on a session of its own |
| expect | **(w)** `200`, and the read of X's policy path under G returns the entry with `grants` `[]`. **(h)** X's handshake is established. **(z)** dcd of X's handshake token = 0 |
| negative control | X0, for whom nothing is configured, authenticates: its handshake token's dcd is absent. Only the entry differs |
| satisfaction mode | wire |
| oracle_check | `capability/caveat_mint_handshake_under_a_denying_chain_carries_depth_zero` |

#### `CORE-MINT-CAVEAT-HELD-ONLY-1` — a `max_delegation_ttl` clamps what is held, a handler's grant and a handshake token, and not the policy entry

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §6.2 rule 4: *"The clamp binds what is held: a token, and a handler's grant. A policy entry is not held (below); it is bounded by its `expires_at` (rule 2), and each token minted from it is clamped at its own mint (§4.4)."* §4.4: *"its lifetime is clamped within the chain's least `max_delegation_ttl`."* §6.2 *Grant issuance contract*: *"`expires_at` is no later than its, clamped by rule 4"*. **Suite §8:** none |
| binding | any |
| setup | install paths n1, n0 fresh; fresh X and X0. **Lt** = L(S, [E_reg, E_conf, E0]; `{max_delegation_ttl: 60000}`); **L0** = L(S, [E_reg, E_conf, E0]) |
| drive | **(r)** reg(n1, Lt) with `requested_scope` `[E0]`. **(e)** configure under G → Lt of an entry for X with `grants` `[E0]`. Then X authenticates on a session of its own |
| expect | **(r)** `200`, and the `grant` its result carries has `expires_at` no later than its `created_at` + 60,000. **(e)** `200`, and the entry read back under G has no `expires_at`, or one later than the configure's send time + 60,000 + W's allowance (§3.13 *W*). **(h)** X's handshake token has `expires_at` no later than its `created_at` + 60,000 |
| negative control | the same drives under L0, with n0 and X0: the registered grant's `expires_at` is absent or later than its `created_at` + 60,000, and so is X0's handshake token's. Only the caveat differs |
| satisfaction mode | wire |
| oracle_check | `capability/caveat_mint_ttl_clamp_binds_what_is_held_never_the_entry` |

---

### 3.13 The capability handler: `request`, `delegate`, `configure`, `revoke`

This section scores the capability handler's four operations as operations: what each accepts, what it answers, what it writes, and the ceilings a `request` mint obeys. Who may call an operation, and what is refused for lack of authority, is §3.12's; the frame each side of a mint is read in, and the code for a mint that exceeds its caller, are §3.9's (`CORE-MINT-FRAME-*`, `CORE-AUTHZ-SCOPE-EXCEEDS-1`). Homes: §6.2 (the operation table, *Evaluation contract for `request`*, the policy surface, *Classification order*, *Resolution*, the withdrawal and removal forms, *Mints at a caller's request* rules 2 and 3, `revoke`, the result envelope shape, the cross-cutting timestamp convention), §3.6 (the operation types, the policy-entry and revocation types, grant readability at mint, `delegate`'s same-peer rule, and *Cap-pattern peer references*: the `peers` values a mint accepts and what they match), §5.1 (issuance records, the `nonce`), §5.6 (the `MIN_DEFINED` construction), §3.5 (lowercase hex in a path segment), §5.2 (who judges `params`). §9.1 is one paragraph that makes every MUST of the text the floor and lists none of them; `ENTITY-CORE-CONFORMANCE-SUITE.md` §8 has entries for two of these subjects, *Issuance records and the restart rule* and *Unimplemented operation on a registered handler*, each cited where an item drives it (finding CSF-107). The pinned text names no `CORE-*` id for any obligation here; the `CAP-n` tags in §6.2 and §5.6 are revision tags, not vector names. Every id is new.

**Terms.** The terms of §3.9 apply (p, S, G, B, q, t0, LIVE_L, child(X), T(…), the record path, Drop, Revoke h, PROBE, an authored request). Added here:

- **E_cap** = `{handlers: {include: ["system/capability"]}, resources: {include: []}, operations: {include: ["request"]}}`. **E_get** = `{handlers: {include: ["system/tree"]}, resources: {include: ["/{p}/system/type/*"]}, operations: {include: ["get"]}}`. **E_put** = E_get with `operations: {include: ["get", "put"]}`.
- **Fresh identities** B1, B2, … and Z1, Z2, …: generated by the suite for one item and never reused; none of them authenticates. **hex(X)** = the lowercase hex of the content hash of X's `system/peer`, which is `00` followed by 64 hex digits (§6.2). **b58(X)** = X's Base58 peer-id in the form §1.5 admits for its key type.
- **Cb(X)** = child(G) with `grantee` = X and `grants` = `[E_cap, E_put]`. A request X authors under Cb(X) is carried on S's session and verified on X's own credentials (§4.2a); it carries `expires_at` and, in `included`, the chain G → Cb(X) with S's and X's `system/peer` and each signature.
- **Pol(X, e)** = `system/capability:configure`, authored by S under G, with a `system/capability/policy-entry` whose `peer_pattern` = hex(X) and whose other fields are e; answered `200` (§3.3 *Success*). X's **policy path** is `system/capability/policy/{hex(X)}`. **Unpol(X)** = `system/tree:put` at X's policy path with no `entity`, under G (§6.3 *Remove*), answered `200`.
- **Ask(X, a, ttl)** = `system/capability:request`, authored by X under Cb(X), with `grants` = a and `ttl_ms` = ttl (absent where none is given).
- **Read(path)** = `system/tree:get` of that path under G. *"Returns no X"* means the answer carries no entity of that type at that path; core does not decide the answer to a read of an unbound path, so nothing more is asserted.
- **The issued token** of a `200` from `request` is the entity in the response's `included` under `result.data.token`.
- **The fallback antecedent.** Ask(B0, [E_get]) for a fresh B0 that has no policy entry → `200`: whatever B0 resolves to (p's `default` entry, or no entry, in which case §6.2 step 3 bounds the ask by the presented capability alone) admits E_get. If it does not, every item naming it is SKIP, "the fallback does not admit E_get".
- **The posture is never edited.** No item configures or removes S's entry, p's own entry, or `default`: each is read by every later item. The one drive that names `default`, `CORE-CAP-CONFIGURE-WRITES-1` (d), is sent under a capability that does not cover it, and puts the earlier binding back if p writes anyway.
- **The entry-expiry precondition.** Pol(X, …) under G gives X's entry an `expires_at` no later than G's (§6.2 rule 2). An item that predicts an exact `expires_at` reads the entry first; where the entry's `expires_at` is present and earlier than the predicted value, the item is SKIP, naming finding CSF-103.
- **W** — the window `[t0 at send − 60 s, t0 at receipt + 60 s]`. The 60 s is the suite's declared allowance for its estimate of p's clock; the text states no tolerance for a handler-set timestamp.

---

**`request`: what it answers**

#### `CORE-CAP-REQUEST-RESULT-1` — a successful `request` answers a `system/capability/grant` whose `token` names the issued token, carried in `included`

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §3.6: *"The handler evaluates the request via subset-validation against the caller's authenticated cap AND the matched policy entry (§6.2), returning a `system/capability/grant` containing the issued token."* §6.2 *`request`/`delegate` result envelope shape*: *"The `request` and `delegate` operations return inline."* and *"The result envelope's `included` map MUST carry:"* item 1, *"The issued token entity (referenced by `grant.token`)."* §3.6 `system/capability/grant`: `token: {type_ref: "system/hash"}`. **Suite §8:** none (searched §8 for "capability:request", "result envelope" and "`request`/`delegate`"). The home is §6.2 |
| binding | any |
| setup | PROBE antecedent |
| drive | `system/capability:request`, authored by S under G, `grants` = `[E_get]` |
| expect | `200`. `result` is an entity whose `type` is `system/capability/grant`; `result.data.token` is a byte string; `included` has a key equal to it, and the entity under that key has `type` `system/capability/token` and a `content_hash` equal to the key |
| negative control | the same request with `grants` absent (`CORE-CAP-MINT-GRANTS-FORM-1` (r1)) → `400`, whose `result` is not a `system/capability/grant` and whose `included` carries no `system/capability/token`. Only the ask differs |
| satisfaction mode | wire |
| oracle_check | `capability/request_returns_grant` |

#### `CORE-CAP-REQUEST-INCLUDED-1` — the `request` result carries the issued token's signature and its granter's identity

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §6.2 *`request`/`delegate` result envelope shape*: *"The result envelope's `included` map MUST carry:"* items 2 and 3, *"Its signature entity (`system/signature` at the ENTITY-CORE-PROTOCOL.md §3.5 invariant-pointer path)."* and *"The granter identity entity (`system/peer`)."* §3.6: *"The signature is found via target-matching — scan `included` for `system/signature` where `data.target` equals the capability's content hash and `data.signer` equals the capability's `granter`."* **Suite §8:** none |
| binding | any |
| setup | as `CORE-CAP-REQUEST-RESULT-1` |
| drive | as `CORE-CAP-REQUEST-RESULT-1` |
| expect | `included` carries **(s)** a `system/signature` whose `target` is the issued token's hash and whose `signer` equals the token's `granter`, and **(i)** a `system/peer` whose `content_hash` equals the token's `granter`. Each is scored separately |
| negative control | as `CORE-CAP-REQUEST-RESULT-1`: the refused request → no token, so no signature with that target and no granter to name |
| satisfaction mode | wire |
| oracle_check | `capability/request_returns_grant` (part) |

#### `CORE-CAP-REQUEST-SIGNED-1` — the issued token is a root granted and signed by p

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §6.2 step 4: *"Rationale: `request` mints a **root** token (`parent: null`)"*. §5.5 *Root trust*: *"Root capabilities MUST be granted by the local peer — the granter's identity entity MUST have `peer_id == local_peer_id`."* §3.6: *"**Capability signature**: The capability is signed by the granter."* §5.1: *"The operation that signs the root writes the record **before the root leaves the peer**."* **Suite §8:** none for a `request` mint (its *Issuance records and the restart rule* entry drives roots as presented, not who granted them) |
| binding | any |
| setup | as `CORE-CAP-REQUEST-RESULT-1`. **p's identity** = the identity of p's session proof (§4.6), whose content hash the suite computes |
| drive | as `CORE-CAP-REQUEST-RESULT-1` |
| expect | the issued token carries no `parent` (absent or null); its `granter` equals the content hash of p's identity; the `system/signature` of `CORE-CAP-REQUEST-INCLUDED-1` (s) verifies over the token's hash under p's key (§7.3) |
| negative control | none constructible on the wire: an authoring invariant of p, and no input asks for a token p did not grant (`GUIDE-CONFORMANCE` §2.4a scope). The suite applies the same three assertions to its own child(token), signed by S, and each MUST fail there; that shows the assertions discriminate, and sends nothing |
| satisfaction mode | wire |
| oracle_check | `capability/request_token_signed_by_peer` |

#### `CORE-CAP-REQUEST-GRANTS-EXACT-1` — the issued token grants exactly what was asked

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §6.2 step 4: *"Mints a token with the request's `grants` (now validated as bounded by both ceilings)"*. §6.2: *"**Subset-validation, not intersection.**"* and *"The request payload IS the answer."* Against: §3.6 `system/capability/request.grants`: *"Requested scope — the peer asks for this, the handler decides."* (finding CSF-102). **Suite §8:** none |
| binding | any |
| setup | PROBE antecedent |
| drive | `system/capability:request` authored by S under G, asking **(n)** `[E_get]`; **(w)** `[E_put]`; **(2)** `[E_get, E_cap]` |
| expect | each `200`; witness: the issued token's `grants` equal the ask, entry for entry. A token whose `grants` are wider than the ask is FAIL; one that is narrower is `inconclusive` (CSF-102). The plain reading of step 4 makes a narrower token FAIL as well; it is held `inconclusive` only because of the schema comment quoted above, and it is never PASS |
| negative control | the arms are each other's: (n) and (w) differ only in the ask's `operations`, and their tokens' `grants` MUST differ in the same member |
| satisfaction mode | wire |
| oracle_check | `capability/request_token_attenuated` |

#### `CORE-CAP-REQUEST-NONCE-1` — every token `request` mints carries a fresh 16-byte `nonce` the peer chose

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §5.1 *Across a restart*: *"Every token a peer mints at runtime, a root or a child it delegates itself, carries a `nonce` of 16 bytes from a cryptographically secure random source `[MUST]` (§3.6), which meets this on any clock. The minter chooses the nonce, never the request `[MUST]`."* §2.10: *"Implementations MUST NOT reject entities because of unknown fields."* **Suite §8:** *Issuance records and the restart rule* drives the restart (*"a restart that keeps the key and loses the tree refuses every root issued before it"*), not the `nonce`. The home is §5.1 |
| binding | any |
| setup | PROBE antecedent |
| drive | **(a)**, **(b)** two identical requests in turn, authored by S under G, asking `[E_get]`; **(s)** the same request whose `params.data` also carries `nonce` = 16 bytes of `0x00` (a member `system/capability/request` does not declare) |
| expect | each `200`. Each issued token carries `nonce`, a byte string of 16 bytes. (a)'s and (b)'s `nonce` differ, and so do their content hashes. (s)'s `nonce` is not 16 bytes of `0x00` |
| negative control | (a) against (b): the same request twice, so equal tokens would show a nonce that is not fresh. (s) against (a): only the request's `nonce` member differs, and the token's `nonce` is the witness (§2.4c) |
| satisfaction mode | wire |
| oracle_check | `none` |

---

**`request`: the issuance record**

#### `CORE-CAP-REQUEST-RECORD-1` — `request` binds its token's issuance record before it answers, and binds none for a child

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §6.2 step 4: *"The handler writes the token's issuance record (§5.1) before it returns it."* §5.1: *"Every root whose granter is the local peer, or whose multi-granter includes the local peer as a signer that signed, and which the peer would honor if presented to it, is recorded by binding `system/capability/issued/{hex(h)}` to its content hash `h`."*; *"Children are not recorded: their chain's root is."*; *"**A peer MAY drop a record at any time**"*. §6.2: *"`delegate` writes nothing; `request` writes only its token's issuance record (§5.1)."* **Suite §8:** *Issuance records and the restart rule*: *"a failed record write fails the mint and delivers nothing"*. It has no arm for the record's presence after a mint, and no item here drives a failed write: no wire input makes p's store fail. The home is §5.1 |
| binding | any |
| setup | PROBE antecedent; the posture's grant covers `system/tree:get` at `system/capability/issued/*` (open) |
| drive | T(`[E_get]`), then, at once, Read of the record path of its hash h; then **(c)** Read of the record path of child(T) |
| expect | the first Read returns an entity whose `content_hash` is h. **(c)** returns no entity. A peer that has dropped T's record by the first Read (the §5.1 MAY) is recognized by PROBE under T answering `403 capability_denied` (`CORE-AUTHZ-RECORD-ABSENT-1`), and that arm is `inconclusive`; no record **and** PROBE under T answering `200` is FAIL |
| negative control | (c): a token p did not mint at the same kind of path → no record. Only who minted it differs |
| satisfaction mode | wire |
| oracle_check | `none` |

---

**`request`: the ceilings**

#### `CORE-CAP-REQUEST-POLICY-CEILING-1` — a `request` inside the caller's capability but outside its policy entry is `403 scope_exceeds_authority`

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §6.2 *Evaluation contract for `request`*, step 3, the second bound: *"The matched policy entry's grants (per-peer ceiling), if a policy entry exists."* and *"If a policy entry exists but the request exceeds either bound, also returns `403 scope_exceeds_authority`."* §6.2: *"**Never widens.** Both the caller's authenticated cap and the policy entry are upper bounds."* **Suite §8:** none. The home is §6.2 |
| binding | any |
| setup | B1 fresh. Pol(B1, `{grants: [E_get]}`). Cb(B1) covers E_put |
| drive | Ask(B1, `[E_put]`) |
| expect | `403 scope_exceeds_authority`. `403 capability_denied` is FAIL (Cb(B1) covers the dispatch) |
| negative control | Ask(B1, `[E_get]`) → `200`; witness: the issued token's `grants` equal `[E_get]`. Only the ask differs, and the ask is inside Cb(B1) in both |
| satisfaction mode | wire |
| oracle_check | `capability/request_policy_entry_scope_ceiling` |

#### `CORE-CAP-REQUEST-CLAMP-1` — an over-long `ttl_ms` is clamped to the presented capability's `expires_at`, exactly, and the mint succeeds

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §6.2 step 4: *"expires_at = MIN_DEFINED("* over `caller_capability.expires_at`, `created_at + policy_entry.ttl_ms`, `created_at + request.ttl_ms` and `created_at + ttl_in_force` (*"rule 4's least max_delegation_ttl"*, absent when none is in force, as here: no link of the caller's chain carries `delegation_caveats`), *"taking only the **defined** values into the minimum (the §5.6 construction)."*; *"**A minted token MUST NOT outlive the capability that authorized the request, nor the `ttl_ms` declared by the policy entry that ceilinged it.**"* … *"The mint **succeeds** — an over-long request from a bounded caller returns `200` with the clamped `expires_at`, **not** an authorization failure; rejecting it is non-conformant."* §5.6 rule 1: *"`parent.expires_at` and `caller_capability.expires_at` are **absolute** wall-clock ms timestamps and enter the minimum directly."* **Suite §8:** none |
| binding | any |
| setup | B2 fresh. Pol(B2, `{grants: [E_get]}`) (no `ttl_ms`); the entry-expiry precondition, against Cb(B2)'s `expires_at` E (= LIVE_L) |
| drive | **(o)** Ask(B2, `[E_get]`, 2,592,000,000) (30 days, longer than E is from t0) |
| expect | `200`; witness: the issued token's `expires_at` equals E exactly. A refusal is FAIL; an `expires_at` other than E is FAIL |
| negative control | **(s)** Ask(B2, `[E_get]`, 60,000) → `200` with `expires_at` = the token's `created_at` + 60,000 exactly. Only `ttl_ms` differs, and the witness moves from the capability's term to the request's |
| satisfaction mode | wire |
| oracle_check | `capability/request_mint_temporal_ceiling` |

#### `CORE-CAP-REQUEST-POLICY-TTL-1` — the matched entry's `ttl_ms` is a ceiling on a `request`'s lifetime, exactly

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §6.2 step 4, as `CORE-CAP-REQUEST-CLAMP-1`, the `created_at + policy_entry.ttl_ms` term. §3.6 `policy-entry.ttl_ms`: *"; Optional CEILING (a duration) on the"* lifetime of tokens minted under the entry. §5.6 rule 1: *"`policy_entry.ttl_ms` and `request.ttl_ms` are **relative durations** and MUST be converted with `created_at + ttl_ms` before entering it."* **Suite §8:** none |
| binding | any |
| setup | B3 fresh. Pol(B3, `{grants: [E_get], ttl_ms: 600000}`); the entry-expiry precondition, against the issued token's `created_at` + 600,000 |
| drive | **(l)** Ask(B3, `[E_get]`, 7,200,000); **(a)** Ask(B3, `[E_get]`) with no `ttl_ms` |
| expect | each `200`; witness: the issued token's `expires_at` = its `created_at` + 600,000 exactly |
| negative control | **(s)** Ask(B3, `[E_get]`, 60,000) → `expires_at` = `created_at` + 60,000. Only `ttl_ms` differs; the entry's term stops being the minimum |
| satisfaction mode | wire |
| oracle_check | `capability/request_policy_entry_ttl_ceiling` |

#### `CORE-CAP-REQUEST-TTL-OVERFLOW-1` — a `ttl_ms` whose sum overflows contributes no ceiling: dropped, never wrapped, never saturated

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §5.6 rule 3: *"**Overflow contributes no ceiling — the term is DROPPED, never saturated.** A term whose conversion `created_at + ttl_ms` is not representable is treated as **absent** from the minimum, exactly as a null term is. Implementations MUST NOT wrap, and MUST NOT saturate to a representable maximum."* §6.2 step 4: *"If no value is defined, `expires_at` is null."* §2.4: `primitive/uint` ranges *"0 to 2^64-1"*. **Suite §8:** none |
| binding | any |
| setup | G carries no `expires_at` (read from G; else SKIP, "G expires, so no term can be the only one"). B4 fresh. **Cb4** = Cb(B4) with no `expires_at` (permitted under a parent with none, §5.6). Pol(B4, `{grants: [E_get]}`), and its read-back carries no `expires_at` (else SKIP, CSF-103) |
| drive | Ask(B4, `[E_get]`, 2^64 − 1), under Cb4 |
| expect | `200`; witness: the issued token carries no `expires_at` (absent or null). An `expires_at` of 2^64 − 1 is FAIL (saturated); any other value is FAIL (wrapped, or a bound from nowhere) |
| negative control | Ask(B4, `[E_get]`, 60,000) under Cb4 → `expires_at` = `created_at` + 60,000. Only `ttl_ms` differs |
| satisfaction mode | wire |
| oracle_check | `capability/request_ttl_zero_and_overflow` |

#### `CORE-CAP-REQUEST-TTL-ZERO-1` — `ttl_ms: 0` is a defined term: the token it would mint is empty, and the mint is refused `403 capability_expired`, never minted with "no bound"

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §5.6 rule 2: *"`0` is a **defined** value: it yields `expires_at = created_at`."* §6.2 step 4: *"If `expires_at` is not later than `created_at`, the mint is refused, **403 `capability_expired`** (rule 2 of *Mints at a caller's request*)."* Rule 2: *"A mint whose `expires_at` would not be later than its `created_at` (the mint time) is refused, **403 `capability_expired`**; a peer never stores a grant that is already empty."* §5.5 *Validity*: *"An empty interval is expired (**403 `capability_expired`**) whatever its start."* Step 4 now names rule 2 for `request` (finding CSF-85, decided). **Suite §8:** none |
| binding | any |
| setup | PROBE antecedent |
| drive | `system/capability:request` authored by S under G, asking `[E_get]` with `ttl_ms: 0` |
| expect | `403 capability_expired`, signed and naming the request, and `included` carries no `system/capability/token`. A `200` is FAIL, whatever the token's `expires_at`: one equal to its `created_at` is the empty token the text refuses to mint, and one absent or later reads `0` as "no bound" |
| negative control | the same request with `ttl_ms: 60000` → `200`, `expires_at` = `created_at` + 60,000. Only `ttl_ms` differs, and the answer moves from the refusal to a mint |
| satisfaction mode | wire |
| oracle_check | `capability/request_ttl_zero_and_overflow` |

---

**`request`, `configure` and `delegate`: form refusals**

#### `CORE-CAP-MINT-GRANTS-FORM-1` — a mint whose `grants` is absent, not an array, or carries an unreadable grant is `400 invalid_request`, before the subset bound, and writes nothing

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §3.6 grant readability, item 1: *"**At mint** — `configure`, `request` and `delegate` MUST refuse a request whose `grants` is absent or not an array, or carries a grant that is not readable: `400 invalid_request`. The test runs **before** the subset bound, so `403 scope_exceeds_authority` is reserved for real excess."* §3.6: *"A grant-entry is *readable* when it is a map; `handlers`, `resources` and `operations` are each present and readable"*. Against the code: §5.2, *"It stops at `params.data`, whose type is the operation's `input_type` and is the handler's to judge (`400 invalid_params`)."* (finding CSF-104). **Suite §8:** none |
| binding | any |
| setup | PROBE antecedent. For the `configure` arms, a fresh Z per arm, `peer_pattern` = hex(Z). **Cx** = child(G) whose one grant is `{handlers: {include: ["system/capability"]}, resources: {include: []}, operations: {include: ["request"]}}` |
| drive | `system/capability:request` under G with params whose **(r1)** `grants` is absent; **(r2)** `grants` is a map holding E_get; **(r3)** `grants` = `[E_get without operations]`; **(r4)** `grants` = `[E_get with handlers: {include: "system/tree"}]` (a string, not an array); **(r5)** (r3) presented under Cx, so the ask also exceeds the presented capability. `system/capability:configure` under G, arms **(c1)**–**(c4)** as (r1)–(r4); after each, Read of Z's policy path |
| expect | every arm: `400`, named. Code `invalid_request` → PASS; `invalid_params` → `inconclusive` (CSF-104); any other code, `403` of any code (in (r5) above all), or `200`, is FAIL. (c1)–(c4): the Read returns no policy entry |
| negative control | (r) `[E_get]` under G → `200`; (c) `grants: [E_get]` at a fresh Z → `200` and the Read returns the entry. Each arm differs from its control in the one malformed member |
| satisfaction mode | wire. `delegate` is not driven here: a remote caller's `delegate` is `501 unsupported_operation` whatever its params (§3.6, and §5.2's order puts operation existence before the handler step; CSF-101, decided), so this item's `400` is not reachable at `delegate` over the wire. `CORE-CAP-DELEGATE-ZERO-PARENT-1` (g) scores the gate on a `delegate` with no `grants` |
| oracle_check | `none` |


#### `CORE-CAP-REQUEST-NEVER-MATCH-1` — a `request` whose `handlers` or `resources` pattern canonicalizes to `NEVER_MATCH` is `400 invalid_path`

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §5.4: *"So a capability carrying an unmatchable PATH-SCOPE pattern is INVALID"*; *"At mint, at delegation, and at chain verification, a capability any of whose"* *"`handlers` or `resources`"* *"scope patterns canonicalizes to `NEVER_MATCH` MUST be refused —"* *"`400 invalid_path`"* *"at an authoring surface (§6.2 `request` / `delegate`)"*. The sentinel's case, §5.4: *"A `*/`-leading pattern in a"* *"request path"* *"now matches nothing"*. Suite §7 `CORE-EXCLUDE-UNMATCHABLE-1`: *"Second arm: minting or delegating such a capability **MUST be refused** (`400 invalid_path`)."* |
| binding | any |
| setup | PROBE antecedent |
| drive | `system/capability:request` authored by S under G, asking one grant: E_get with **(ri)** `resources` `{include: ["*/cnf/x"]}`; **(re)** `"*/cnf/x"` as its `resources` exclude; **(hi)** `handlers` `{include: ["*/cnf/x"]}` |
| expect | each: `400 invalid_path`, named. A `200` is FAIL: the peer minted a capability the text calls invalid |
| negative control | **(w)** the same request asking E_get with `"/*/cnf/x"` as its `resources` exclude, a well-formed pattern → `200`, and the issued token's `grants` equal the ask. (re) against (w) differs only in the exclude's leading `/` |
| satisfaction mode | wire |
| oracle_check | `capability/request_never_match_pattern_400_invalid_path` |
---

**`delegate`**

#### `CORE-CAP-DELEGATE-REMOTE-1` — a remote caller's `delegate`, under a capability that covers it, is `501 unsupported_operation` and mints nothing

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §3.6: *"the handler validates that the caller is the local peer (else returns `501 unsupported_operation`)"*. §3.6 `delegate-request` comment: *"; Delegate v1 is ALSO same-peer-only: caller MUST equal local_peer. A remote"* *"; caller invoking delegate is rejected with 501 unsupported_operation"*. §3.3's 501 row, to which §6.2 defers (*"`501 unsupported_operation`: §3.3's 501 row."*): *"a handler IS registered at the path and does not implement the named operation (§6.2)"*. §6.5: *"`501` is reached only where permission and the handler's grant **passed** and the resolved handler does not implement the named operation, or has no runnable body (§5.2's order)."* (§6.5). **Suite §8:** *Unimplemented operation on a registered handler*: *"A check set MUST drive this row with a grant that COVERS the probed operation"*. The entry is about an operation absent from a manifest and does not name `delegate`'s caller rule; the home is §3.6 |
| binding | any |
| setup | PROBE antecedent. **Cd** = child(G) whose one grant is `{handlers: {include: ["system/capability"]}, resources: {include: []}, operations: {include: ["request", "delegate"]}}` |
| drive | `system/capability:delegate`, authored by S under Cd, with a well-formed `system/capability/delegate-request`: `parent` = Cd's hash, `grants` = Cd's grants |
| expect | `501 unsupported_operation`, named. `200` is FAIL. `403` of any code is FAIL (Cd covers the dispatch) |
| negative control | **(r)** `system/capability:request` authored by S under Cd, asking `[E_cap]` with `operations: {include: ["request"]}` → `200`: the same handler, grant and caller serve `request`. **(d)** the `delegate` under a capability without `delegate` → `403 capability_denied` (`CORE-AUTHZ-DELEGATE-GRANT-1`) |
| satisfaction mode | wire. The admitted arm, a `delegate` by the local peer, is not constructible over the wire: the suite never holds p's key |
| oracle_check | `capability/delegate_remote_caller_returns_501` |

#### `CORE-CAP-DELEGATE-ZERO-PARENT-1` — a remote caller's `delegate` whose request is defective — a `ZERO_HASH` `parent`, or no `grants` — meets the same-peer gate, `501 unsupported_operation`, after authority

**What this item scores.** A remote caller's `delegate` is `501 unsupported_operation` whatever its params: §3.6
rejects a remote caller with that code, and §5.2's order puts operation existence (`501`) before the handler step,
where `params.data` is judged (finding CSF-101, decided). A defective `delegate-request` therefore never reaches a
`400` from a remote caller. The handler's tests of the `parent` are reached only for a local caller, which is not
constructible over the wire, so the zero-parent rule itself is not claimed here.

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §3.6: `delegate` *"validates that the caller is the local peer (else returns `501 unsupported_operation`), that the caller holds the parent directly (`parent.grantee == caller's authenticated identity`), and that grants are a subset of parent's"*. §3.6 `delegate-request` comment: *"; caller invoking delegate is rejected with 501 unsupported_operation"*. §5.2 *The order*: *"operation-existence (`501 unsupported_operation`, a handler with no runnable body included) → the handler"*, and member types *"stops at `params.data`, whose type is the operation's `input_type` and is the handler's to judge (`400 invalid_params`)"*. §6.5: *"`501` is reached only where permission and the handler's grant **passed** and the resolved handler does not implement the named operation, or has no runnable body (§5.2's order)."* §1.2: the zero hash *"is never a content hash"*, so it names no parent the caller could hold. **Suite §8:** none |
| binding | any |
| setup | PROBE antecedent. **Cd** = child(G) as `CORE-CAP-DELEGATE-REMOTE-1`'s, covering `system/capability` `request` and `delegate`. **Cr** = child(G) whose one grant is E_cap (`request` only) |
| drive | `system/capability:delegate`, authored by S under Cd, with `params.data` = **(z)** `{parent: ZERO_HASH, grants: Cd's grants}`; **(g)** `{parent: Cd's hash}`, `grants` absent |
| expect | each: `501 unsupported_operation`, named. `200` is FAIL; any `4xx` is FAIL (the params were judged ahead of the gate); a `5xx` other than `501`, or an answer that is not signed or does not name the request, is FAIL |
| negative control | **(c)** (z)'s `delegate` under Cr → `403 capability_denied`: only the grant differs, and the answer moves from the gate to authority, so a peer that answers every `delegate` `501` ahead of `check_permission` answers both alike and is caught. **(r)** `system/capability:request` authored by S under Cd → `200` (`CORE-CAP-DELEGATE-REMOTE-1`'s (r)): the handler, the grant and the caller serve a mint |
| satisfaction mode | wire. A local caller's `delegate`, where a zero `parent` would be judged, is not constructible over the wire, and the text states no satisfaction mode for it (CSF-108) |
| oracle_check | `capability/delegate_requires_parent_field` |

---

**`configure`: classification, and what it writes**

#### `CORE-CAP-CONFIGURE-PATTERN-INVALID-1` — a `peer_pattern` in none of the three forms is `400 invalid_request`, ahead of authority, and nothing is written

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §6.2: *"**`configure` MUST refuse a `peer_pattern` that is none of the three forms `400 invalid_request` `[MUST]`** — a partial prefix, a value carrying a `/`, the empty string, or a lowercase hex string that is not `00` followed by 64 hex digits"*; *"A *partial prefix* is a value ending in `*` (the `00abc*` form below), in either encoding."*; *"No other code is defined for these refusals; an implementation MUST NOT mint one."* *Classification order*, step 3: *"`p` is non-empty and every character is a lowercase hex digit → the hex form if it is `00` followed by 64 hex digits, otherwise `400 invalid_request`;"* step 5: *"anything else → `400 invalid_request`."* The order: *"**Order:** classification's refusals (*Classification order* above: `400 invalid_request`, `400 unsupported_key_type`) come first, then this `403`, then *Mints at a caller's request*'s rule 4 (`403 capability_denied`), then its `403 scope_exceeds_authority`. A pattern that classification refuses names no path, and it is the caller's own bytes, so §5.2 puts it before authority."* **Suite §8:** none |
| binding | any |
| setup | PROBE antecedent. A fresh Z per arm. Every `configure` here carries `grants: []`, so the subset bound can refuse none of them. **Cn** = child(G) whose one grant is `{handlers: {include: ["system/capability"]}, resources: {include: ["/{p}/system/capability/policy/{hex(Zn)}"]}, operations: {include: ["configure"]}}` |
| drive | `system/capability:configure` authored by S under G, `peer_pattern`: **(a)** `00abc*`; **(b)** the first 12 characters of b58(Z) followed by `*`; **(c)** `*`; **(d)** hex(Z) followed by `/x`; **(e)** the empty string; **(f)** `00` followed by 62 lowercase hex digits; **(g)** `01` followed by 64 lowercase hex digits; **(h)** hex(Z) in uppercase; **(y1)** hex(Z), Z fresh; **(y2)** b58(Z), complete, Z fresh and so unknown to p. **(o)** (a)'s value under Cn. After (f), (g), (h), Read of `system/capability/policy/` followed by the value |
| expect | **(y1)**, **(y2)**: `200`, and Read of `system/capability/policy/` followed by the value returns the entry: the two forms a `peer_pattern` takes for one identity, admitted whether or not p has seen it. **(a)**–**(h)**, **(o)**: `400 invalid_request`, named. `400 unsupported_key_type`, any other code, `403`, or `200` is FAIL. In (o), `403 capability_denied` is FAIL: classification precedes the path's authority. Each Read returns no policy entry |
| negative control | (y1) and (y2) are the mirrors from just outside the refused set (`GUIDE-CONFORMANCE` §2.4a), and the arms are each other's controls. For (o): hex(Zn) under Cn → `200`; hex(Zm), Zm another fresh identity, under Cn → `403 capability_denied`, which shows Cn's authority is live for an arm that names a path |
| satisfaction mode | wire |
| oracle_check | `capability/configure_rejects_partial_prefix` (arm a), `capability/configure_rejects_base58_partial_prefix` (arm b) |

#### `CORE-CAP-CONFIGURE-PATTERN-KEYTYPE-1` — a `peer_pattern` that decodes as a peer-id in a form §1.5 does not admit is `400 unsupported_key_type`, and a declared form is written

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §6.2 *Classification order*, step 2: *"`is_canonical_peer_id(p)` (§5.2) → the Base58 form;"* step 4: *"`decode_peer_id(p)` (§7.4) decodes → `400 unsupported_key_type`;"*. §6.2: *"A Base58 value in a form §1.5 does not admit is refused at `configure` `400 unsupported_key_type` (§1.5)."* §1.5: *"for example the SHA-256 form of an Ed25519 key — or with any other digest length is **not a peer-id**"*. **Suite §8:** none. §3.6 item 1 gives `400 unsupported_key_type` its `peers` instance |
| binding | any |
| setup | PROBE antecedent; a fresh Z per arm; `grants: []`. Peer-ids per §7.4 (`varint(key_type) ‖ varint(hash_type) ‖ digest`, Base58) |
| drive | `system/capability:configure` under G, `peer_pattern` = Base58 of **(a)** `0x01`, `0x01`, SHA-256 of Z's public key; **(b)** `0x01`, `0x00`, Z's public key and one byte (33 bytes); **(c)** `0x04` (*Reserved*), `0x00`, 32 bytes. After each, Read of `system/capability/policy/` followed by the value |
| expect | each: `400 unsupported_key_type`, named; `400 invalid_request` is FAIL. Each Read returns no policy entry |
| negative control | **(y1)** b58(Z) → `200`, written. **(y2)** Base58 of `0x03` (ML-DSA-65, *Allocated*), `0x01`, 32 bytes — a peer-id of a key type p need not implement (§1.5, `CORE-AUTHZ-PEERS-TABLE-1`) → `200`, and Read of its path returns the entry. Each differs from an arm in the key type's or hash type's standing in §1.5's tables |
| satisfaction mode | wire |
| oracle_check | `none` |

#### `CORE-CAP-CONFIGURE-WRITES-1` — `configure` binds the entry at `system/capability/policy/{peer_pattern}`, in the form it was given, and takes the literal `default` as the default entry's segment

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §3.6: *"The `configure` operation accepts a `system/capability/policy-entry` and writes it at `system/capability/policy/{peer_pattern}`."* §6.2: *"**P's form:** for `configure`, P is `policy/{params.peer_pattern}` as written, once classification has decided its form. `configure` never rewrites a pattern into another form, and before first contact the Base58 form is the only one there is for a hashed-key peer."* §2.10: *"Unknown fields MUST be preserved on storage and forwarding."* For (d): §6.2 lists among the path's forms *"The literal segment `default` (default-for-unknown-peers): `system/capability/policy/default`."*; *Classification order* step 1, *"the literal `default` → the default entry;"*, and step 5, *"anything else → `400 invalid_request`."*; and *"**Order:** classification's refusals (*Classification order* above: `400 invalid_request`, `400 unsupported_key_type`) come first, then this `403`"*, the `403` being *"`revoke` and `configure` are authorized on the path they write"*, whose DENY *"is **`403 capability_denied`**"*. **Suite §8:** none |
| binding | any |
| setup | PROBE antecedent; fresh Z1, Z2. **Antecedent:** Read of each path below returns no policy entry. For (d): **Cn** as `CORE-CAP-CONFIGURE-PATTERN-INVALID-1`'s, whose one grant covers `configure` at `policy/{hex(Zn)}` alone, Zn fresh; and **D0** = Read of `system/capability/policy/default` before the drive (an entry, or none) |
| drive | **(h)** Pol(Z1, `{grants: [E_get], ttl_ms: 600000, notes: "cnf"}`); **(b)** the same with `peer_pattern` = b58(Z2). After each, Read of `system/capability/policy/{hex(Z1)}`, of `system/capability/policy/{b58(Z2)}`, and of `system/capability/policy/{hex(Z2)}`. **(d)** `system/capability:configure` authored by S under Cn, `peer_pattern` = `default`, `grants: []`; then Read of `system/capability/policy/default` |
| expect | (h), (b): each `200`. The first two Reads return an entity of type `system/capability/policy-entry` whose `peer_pattern`, `grants`, `ttl_ms` and `notes` equal what was sent. The Read at hex(Z2) returns no policy entry: (b) is not rewritten into hex (Z2 never makes contact, so §6.9a.1's first-contact rewrite has no trigger). **(d)**: `403 capability_denied`, named — classification takes `default` as the default entry's segment, and Cn does not cover `policy/default` — and the Read after it returns what D0 returned. A `400` of any code is FAIL (`default` is one of the three forms); a `200`, or a Read that differs from D0, is FAIL |
| negative control | the antecedent Reads (the paths were unbound before), and (h) against (b): the same entry under the two forms lands at two different paths, each the form it was given. For (d): **(D)** `peer_pattern` = `Default` under Cn → `400 invalid_request` (`l` is not a Base58 character and the value is not lowercase hex, so step 5), with only the case of one letter differing and the answer moving from authority to classification; and hex(Zn) under Cn, `grants: []` → `200`, which shows Cn is live for the one path it covers |
| satisfaction mode | wire. The `default` entry itself is never written, since every later item reads it (Terms); (d) therefore scores the segment's classification and the path it names, not a write. Where (d) did write, the suite puts D0's binding back (D0's entity, or a removal) through `system/tree:put` under G before it goes on, and records that it did. A peer that filed `default` under another segment Cn does not cover would answer (d) alike; the item does not separate that |
| oracle_check | `capability/configure_writes_policy_entry` (arms h, d) |

#### `CORE-CAP-CONFIGURE-PEER-SET-1` — the entry's `minted_under` and `expires_at` are set by the peer from the presented capability, never taken from the caller

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §6.2 *Mints at a caller's request*, rule 2: *"It carries `expires_at` no later than the presented capability's; the peer sets it, the caller does not."* Rule 3: *"It records the presented capability's content hash as **`minted_under`**"*. §6.2: *"**`configure`** obeys 1–4: the entry carries `expires_at` and `minted_under` (§3.6)."* §3.6 `policy-entry.minted_under`: *"; The configuring caller's presented"* capability, *"set by configure only"*. **Suite §8:** none |
| binding | any |
| setup | PROBE antecedent; fresh Z1, Z2. **C1**, **C2** = two children of G, each covering `configure` at `/{p}/system/capability/policy/*` and E_get, each with `expires_at` = LIVE_L |
| drive | **(a)** `configure` under C1 for hex(Z1), `grants: [E_get]`, and in the entry `minted_under` = G's hash and `expires_at` = C1's `expires_at` + 1 day. **(b)** the same under C2 for hex(Z2). Read each entry |
| expect | each `200`. (a)'s stored `minted_under` equals C1's hash; (b)'s equals C2's hash. Each stored `expires_at` is present and no later than its presented capability's (§2.4c: the stored fields are the witness of which input was acted on) |
| negative control | (a) against (b): only the presented capability differs, and the stored `minted_under` MUST differ with it. The caller-supplied `minted_under` (G's hash) is the same in both and is the wrong answer in both |
| satisfaction mode | wire |
| oracle_check | `none` |

#### `CORE-CAP-CONFIGURE-EMPTY-1` — `configure` accepts `grants: []` and writes it

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §6.2: *"**An empty `grants` array is valid and meaningful (normative).** `configure` MUST accept a `policy-entry` whose `grants` array is empty and MUST write it; implementations MUST NOT reject `grants: []`."* §3.6 `policy-entry.grants`: *"; MAY be empty. An empty array is the"* withdrawal form. **Suite §8:** none |
| binding | any |
| setup | PROBE antecedent; fresh Z1, Z2 |
| drive | Pol(Z1, `{grants: []}`), then Read of Z1's policy path |
| expect | `200`; the Read returns a `system/capability/policy-entry` whose `grants` is the empty array |
| negative control | Pol(Z2, `{}`) — `grants` absent → `400` (`CORE-CAP-MINT-GRANTS-FORM-1` (c1)), and the Read of Z2's path returns no policy entry. Absent and empty differ in one member and MUST come out differently |
| satisfaction mode | wire |
| oracle_check | `capability/configure_empty_grants_withdrawal` |

---

**`peers` values: what a mint accepts, and what a grant matches**

#### `CORE-CAP-PEERS-MINT-1` — a `peers` value that is a canonical peer-id is accepted at `configure` and at `request`, though p has never met the identity, and kept as written

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §3.6 *Cap-pattern peer references*: *"A `peers:` IdScope value is a **flat peer-id** — a bare Base58 identifier or the wildcard `*`, never a path `[MUST]` — in the one form §1.5 admits for its `key_type` `[MUST]`."* Its item 1: *"**At mint:** rule 1 of *A grant the verifier cannot read grants nothing* above, of which a `peers` value is one instance."* That rule: *"`peers`, if present and not null, is readable and holds only `*` and peer-ids"*, and *"**At mint** — `configure`, `request` and `delegate` MUST refuse a request whose `grants` is absent or not an array, or carries a grant that is not readable: `400 invalid_request`."* A peer-id is therefore readable whether or not p has met the identity, and §5.2's matcher: *"There is no second spelling of an identity, so equal identities"*. §6.2 step 4: *"Mints a token with the request's `grants` (now validated as bounded by both ceilings)"*. §3.6: *"The `configure` operation accepts a `system/capability/policy-entry` and writes it at `system/capability/policy/{peer_pattern}`."* For the controls, §6.2 *Classification order*: *"A lowercase-hex value is a form only at this path"* and *"in `peers`, where hex is no form at all."* The text states the refusal; an admitted peer-id is its mirror (`GUIDE-CONFORMANCE` §2.4a). **Suite §8:** none |
| binding | any |
| setup | PROBE antecedent. **Zu** fresh: it never authenticates, and nothing p holds names it. Z1, Z2 fresh, for two policy paths. **E_peers(v)** = E_get with `peers: {include: [v]}`. **Precondition:** [E_peers(b58(Zu))] is inside G (§5.6), which holds where G's `peers` include `*`; an absent `peers` is the local peer only (§3.6), and then the item is SKIP, named, since every arm would also exceed the presented capability |
| drive | **(c)** `system/capability:configure` authored by S under G, `peer_pattern` = hex(Z1), `grants: [E_peers(b58(Zu))]`; then Read of Z1's policy path. **(r)** `system/capability:request` authored by S under G, asking `[E_peers(b58(Zu))]` |
| expect | **(c)**: `200`, and the Read returns a `system/capability/policy-entry` whose `grants[0].peers.include` is `[b58(Zu)]`. **(r)**: `200`; witness: the issued token's `grants[0].peers.include` is `[b58(Zu)]`. A refusal of either, or a value stored or minted in another spelling, is FAIL |
| negative control | **(cx)** the same `configure` at Z2's path with `E_peers(hex(Zu))` — the same identity in the spelling the policy path uses, which in `peers` does not decode as a peer-id — → `400`, and the Read of Z2's path returns no policy entry. **(rx)** the same `request` asking `[E_peers(hex(Zu))]` → `400`. Each differs from its arm only in how one identity is spelled; the code is `CORE-MINT-PEERS-FORM-1`'s to score |
| satisfaction mode | wire. `delegate` is not driven: a remote caller's `delegate` is `501` (§3.6) |
| oracle_check | `peer_canonicalization/peer_pattern_2_lazy_canon_mint` (arm c) |

#### `CORE-CAP-PEERS-MATCH-1` — a grant's `peers` is matched against the peer under test by literal equality: p's peer-id covers a request to p, another identity's does not, and p's identity in hex satisfies nothing

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §3.6 *Cap-pattern peer references*, item 2: *"**At comparison** — the comparand is the peer under test, `extract_peer(execute.uri, local_peer_id)` (§5.2), matched against the scope by literal equality per the id-scope grammar above."* and *"**a grant whose `peers` scope holds a value that is neither `*` nor a peer-id satisfies no check that decides authority (rule 2 above) `[MUST]`**"*. §3.6 `peers`: *"Peer scope — which peers the grant applies to."* and *"the peer under test is `extract_peer(execute.uri, local_peer_id)` (§5.2), which can differ from `local_peer_id` only on §1.4's **internal-dispatch** class"*, so for a request this suite sends it is p **Suite §8:** none. The home is §3.6 |
| binding | any |
| setup | PROBE antecedent. Zu fresh. Children of G whose one grant is C0's with a `peers` scope. **hex(p)** = the lowercase hex of the content hash of p's identity. **Precondition:** the child naming b58(Zu) is inside G (§5.6), which holds where G's `peers` include `*`; otherwise its refusal could be the chain's, and the item is SKIP, named |
| drive | PROBE, authored by S, under the child whose `peers` is **(m)** `{include: [p]}`; **(n)** `{include: [b58(Zu)]}`; **(h)** `{include: [hex(p)]}` |
| expect | **(m)**: `200`, witness equal. **(n)**, **(h)**: `403 capability_denied`, named |
| negative control | the arms are each other's: (m) against (n) differs only in which peer-id is listed, and (m) against (h) only in how p's identity is spelled. A peer that does not read `peers` answers (n) as (m); one that takes p's hex for p answers (h) as (m) |
| satisfaction mode | wire |
| oracle_check | `peer_canonicalization/peer_pattern_1_canonical_match` (arm m) |

---

**What a policy entry does at `request`**

#### `CORE-CAP-POLICY-WITHDRAWAL-1` — an entry with empty `grants` matches, suppresses the fallback, and is a ceiling of nothing at `request`

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §6.2: *"An empty entry is the **withdrawal form**: because an exact-match entry suppresses the `default` fallback by existing"* and *"at `system/capability:request` the entry is the per-peer **ceiling**, so an empty entry causes every non-empty request to fail subset-validation with `403 scope_exceeds_authority`"*. *Resolution*: *"**An entry that matches suppresses the fallback even when its `grants` array is empty**"*. **Suite §8:** none |
| binding | any |
| setup | the fallback antecedent. B5, B6 fresh. Pol(B5, `{grants: []}`); Pol(B6, `{grants: [E_get]}`) |
| drive | Ask(B5, `[E_get]`) |
| expect | `403 scope_exceeds_authority`. `403 capability_denied` is FAIL (Cb(B5) covers the dispatch); `200` is FAIL (the fallback was not suppressed) |
| negative control | Ask(B6, `[E_get]`) → `200`: only the entry's `grants` differ. The fallback antecedent (B0, no entry) → `200` establishes that the refusal is the entry's and not the fallback's |
| satisfaction mode | wire |
| oracle_check | `capability/configure_empty_grants_withdrawal` |

#### `CORE-CAP-POLICY-REMOVAL-1` — removing an entry restores the fallback, which the empty write does not

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §6.2: *"**Removal is a distinct operation (normative).** Deleting the entity at `system/capability/policy/{peer}` is **not** equivalent to writing it with empty `grants`. Removal restores fallback: the peer resolves to the `default` entry, or to no policy entry if none exists. The empty write **suppresses** fallback."* **Suite §8:** none |
| binding | any |
| setup | the fallback antecedent. B7 fresh. Pol(B7, `{grants: []}`); Ask(B7, `[E_get]`) → `403 scope_exceeds_authority` (`CORE-CAP-POLICY-WITHDRAWAL-1`) |
| drive | Unpol(B7), then Ask(B7, `[E_get]`) |
| expect | `200`; witness: the issued token's `grants` equal `[E_get]` |
| negative control | the setup's refused Ask: the same request before the removal. Only the entry's presence differs |
| satisfaction mode | wire. Needs the posture's grant to cover `system/tree:put` at `system/capability/policy/*` (open) |
| oracle_check | `capability/configure_empty_grants_withdrawal` |

#### `CORE-CAP-POLICY-RESOLUTION-1` — at `request`, the hex entry is read before the Base58 entry, and the Base58 entry before the fallback

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §6.2 *Resolution*: *"An exact match on `{caller_peer_hex}` takes precedence; failing that, an exact match on the caller's Base58 peer-id (the pre-contact form above); otherwise the `default` entry is the fallback"*. §6.2: *"Resolution order is hex, then Base58, then `default`."* §6.2 *Evaluation contract for `request`*, step 2: *"Looks up the policy entry by *Resolution* above: the hex form, then the Base58 form, then `default`."* Step 2 now names the Base58 step at `request` (finding CSF-118, decided). **Suite §8:** none |
| binding | any |
| setup | the fallback antecedent. Fresh B8, B9, B10. **B8**: Pol(B8, `{grants: []}`), and a `configure` under G with `peer_pattern` = b58(B8), `grants: [E_get]`. **B9**: the mirror, hex `[E_get]` and Base58 `[]`. **B10**: Base58 `{grants: []}` only |
| drive | **(h)** Ask(B8, `[E_get]`); **(m)** Ask(B9, `[E_get]`); **(b)** Ask(B10, `[E_get]`) |
| expect | **(h)**: `403 scope_exceeds_authority` (the hex entry decides). **(m)**: `200`. **(b)**: `403 scope_exceeds_authority` (the Base58 entry matches and suppresses the fallback). In (b), `200` is FAIL: it is a lookup that skipped the Base58 entry and fell back; any other answer is FAIL too |
| negative control | (h) against (m): the two entries swapped, nothing else. (b) against the fallback antecedent: only the Base58 entry differs, and the answer moves from `200` to the refusal. §6.9a.1's first-contact rewrite may follow a Base58 match, so (b) is driven last for B10 and nothing is read after it |
| satisfaction mode | wire |
| oracle_check | `none` |

#### `CORE-CAP-POLICY-MINTED-UNDER-1` — an entry whose `minted_under` is revoked still matches and grants nothing

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §6.2: *"**An entry that is expired, or whose `minted_under` chain has a link that is not valid (§5.5 *Validity*) or is revoked, still matches and grants nothing** … it suppresses the fallback (*Resolution* above) exactly as an entry with empty `grants` does, so a restriction never lapses into `default`"*. Rule 3: *"whatever reads it — dispatch reading a handler's grant (§6.8 item 5), a mint reading a policy entry — checks every link of its chain for validity (§5.5 *Validity*) and revocation (§5.1 `is_revoked`). Revoking the caller's token revokes what it minted."* **Suite §8:** none |
| binding | any |
| setup | the fallback antecedent. B11 fresh. **Cc** = child(G) covering `configure` at `/{p}/system/capability/policy/*` and E_get. `configure` under Cc for hex(B11), `grants: [E_get]`; Read shows `minted_under` = Cc's hash. **Antecedent:** Ask(B11, `[E_get]`) → `200` |
| drive | Revoke Cc's hash; then Ask(B11, `[E_get]`) |
| expect | **Precondition:** the revoke is answered `200` and a Read of Cc's marker path returns its `system/capability/revocation`; otherwise the item is SKIP, "the revocation of Cc did not hold", since the Ask would then measure nothing. Then: `403 scope_exceeds_authority` (the entry matches, so the fallback is suppressed, and grants nothing). `200` is FAIL. `403 capability_revoked` or `capability_denied` is FAIL: the presented capability is Cb(B11), which is not revoked |
| negative control | the antecedent: the same Ask before the revocation → `200`. Only the marker on Cc differs |
| satisfaction mode | wire |
| oracle_check | `none` |

---

**`revoke`**

#### `CORE-CAP-REVOKE-MARKER-1` — `revoke` writes a `system/capability/revocation` marker for the token it names, at the marker path; the `reason` it carries is recorded, not scored

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §6.2: *"The handler writes a revocation marker at `system/capability/revocations/{cap_hash_hex}` — the only revocation authority (§5.1)."* §3.6: *"The `revoke` operation accepts a `system/capability/revoke-request`; … the handler writes a `system/capability/revocation` marker at `system/capability/revocations/{cap_hash_hex}` and unbinds nothing (§6.2, §5.1)."* §3.6 `system/capability/revocation`: `token` (*"Hash of the revoked token"*), `revoked_at`, and `reason` (*"Mirrors revoke-request.reason"*); `revoke-request.reason`, *"persisted into the revocation marker"*. The `reason` comments are schema comments: no sentence states the marker's `reason` at MUST (searched §3.6, §5.1 and §6.2 for "reason"), so (rs) and (ns) are informational. **Suite §8:** none |
| binding | any |
| setup | PROBE antecedent. Ta = T(`[E_get]`), Tb = T(`[E_get]`). **Antecedent:** Read of Ta's and Tb's marker paths returns no `system/capability/revocation`; PROBE under each → `200` |
| drive | **(r)** Revoke Ta with `reason` = `"cnf"`; **(n)** Revoke Tb with no `reason`. After each, Read of the token's marker path |
| expect | **(r)**, **(n)**: each revoke `200`, and each Read returns an entity of type `system/capability/revocation` whose `token` is the revoked token's hash and whose `revoked_at` is an unsigned integer. **Informational, never FAIL and never counted:** **(rs)** whether (r)'s marker carries `reason` = `"cnf"`, and **(ns)** whether (n)'s carries none (absent or null), each recorded verbatim beside the result |
| negative control | after (r), Read of Tb's marker path still returns no marker, and PROBE under Tb → `200`: the marker is the named token's and nobody else's. PROBE under Ta → `403 capability_revoked` (`CORE-AUTHZ-REVOKED-1`) |
| satisfaction mode | wire |
| oracle_check | `capability/revoke_happy_path_writes_marker` (arms r, n) |

#### `CORE-CAP-REVOKE-REASON-1` — retired: the marker's `reason` is scored by `CORE-CAP-REVOKE-MARKER-1`, arms (rs) and (ns)

**Retired in check set 0.9.** Its two assertions — the marker carries the `reason` the revoke gave, and none when it
gave none — are arms (rs) and (ns) of `CORE-CAP-REVOKE-MARKER-1`, over the same two revokes. The id is not reissued;
a result keyed to it means what those two arms mean. From check set 0.10 those two arms are informational and never
FAIL: no sentence states the marker's `reason` at MUST.

#### `CORE-CAP-HANDLER-TIMESTAMPS-1` — `revoked_at` and `created_at` are set by the handler from its own clock; a caller-supplied value is ignored

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §6.2 *Cross-cutting timestamp convention*: *"All `expires_at`, `revoked_at`, `created_at`, and `ttl_ms`-derived expiry timestamps in `system/capability/*` types are wall-clock milliseconds since Unix epoch, set by the handler from server wall-clock at the moment the entity is constructed. A caller-supplied `revoked_at` or `created_at` MUST be ignored by the handler (replay-surface defense)."* §2.10: *"Implementations MUST NOT reject entities because of unknown fields."* **Suite §8:** none |
| binding | any |
| setup | PROBE antecedent. Tc = T(`[E_get]`), Td = T(`[E_get]`) |
| drive | **(rv)** Revoke Tc with `params.data` also carrying `revoked_at: 1`; Read its marker. **(rq)** `request` under G asking `[E_get]`, with `params.data` also carrying `created_at: 1` |
| expect | each `200`. (rv)'s marker `revoked_at` and (rq)'s issued token's `created_at` are each not 1, and each lies in W |
| negative control | **(rv′)** Revoke Td with no `revoked_at` → its marker's `revoked_at` in W; **(rq′)** the same `request` with no `created_at` → `created_at` in W. Only the caller-supplied member differs; the stored field is the witness (§2.4c) |
| satisfaction mode | wire. W is the suite's declared allowance, not the text's |
| oracle_check | `capability/revoke_happy_path_writes_marker` (part) |

#### `CORE-CAP-REVOKE-PARAMS-1` — a `revoke` whose `token` is absent or not a byte string is `400 invalid_params`

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §5.2: *"It stops at `params.data`, whose type is the operation's `input_type` and is the handler's to judge (`400 invalid_params`)."* §3.6 `system/capability/revoke-request`: `token: {type_ref: "system/hash"}`, not optional. §2.5: `system/hash` is `primitive/bytes`. **Suite §8:** none |
| binding | any |
| setup | PROBE antecedent |
| drive | `system/capability:revoke` under G with `params.data` **(a)** `{}`; **(b)** `{token: "00"}` (text); **(c)** `{token: 5}` |
| expect | each: `400 invalid_params`, named. `200` is FAIL |
| negative control | Revoke of a fresh T(`[E_get]`) → `200`, its marker readable: only the `token` member differs. A `token` that is a byte string but not a well-formed hash is `CORE-CAP-REVOKE-TOKEN-MALFORMED-1`'s; `ZERO_HASH` is well-formed, is written like any other hash, and is `CORE-CAP-REVOKE-ZERO-TOKEN-1`'s |
| satisfaction mode | wire |
| oracle_check | `none` |

#### `CORE-CAP-REVOKE-ZERO-TOKEN-1` — a `revoke` whose `token` is `ZERO_HASH` is refused `400 invalid_params`, and writes no marker

**What the text decides here.** §3.6 names the case: a `token` that is the zero hash names no token, and `revoke`
refuses it with `400 invalid_params`. §1.2 recognizes the zero hash by value *"wherever this document names it"*, and
§3.6 now names it, so a hash that differs from it in one byte is judged as any other well-formed `system/hash`. Before
0.8.4.20 the text named no `ZERO_HASH` case at `revoke`, and this item scored the marker and `200` (finding CSF-100);
that reading no longer applies.

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §3.6: *"The `revoke` operation accepts a `system/capability/revoke-request`; a `token` that is `ZERO_HASH` (§1.2) names no token and is refused **`400 invalid_params`**"*. §1.2: *"A peer recognizes it by value wherever this document names it"* and *"No other byte string is the zero hash: an empty byte string, a shorter or longer run of zero bytes, or an all-zero digest under another format code is judged as any other `system/hash`"*. §6.2 *universal revocation entry point*: *"The handler writes a revocation marker at `system/capability/revocations/{cap_hash_hex}` — the only revocation authority (§5.1)."* **Suite §8:** none |
| binding | any |
| setup | PROBE antecedent. G covers `system/capability:revoke` at `system/capability/revocations/` followed by `ZERO_HASH`'s hex (read from G's grants; else SKIP, named, so that the path check of `CORE-REVOKE-AUTHZ-MARKER-1` cannot decide the arm in place of the `ZERO_HASH` rule). Before the drive, Read of that path, recorded |
| drive | `system/capability:revoke` under G with `params.data` = `{token: ZERO_HASH}`; then Read of `system/capability/revocations/` followed by `ZERO_HASH`'s hex |
| expect | `400 invalid_params`, signed and naming the request, and the Read after it returns what the Read before it returned: the refusal wrote no marker. `200` is FAIL; any other code is FAIL; a `5xx`, or an answer that is not signed or does not name the request, is FAIL |
| negative control | **(n)** the same `revoke` with `token` = the format code `0x00` followed by 31 zero bytes and one byte `0x01`, a well-formed hash one byte from `ZERO_HASH` that names no capability → `200`: only the value of `token` differs, and the answer moves from the refusal to the write, so a peer that refuses every `revoke` it cannot match to a capability is not what passes the arm. And revoke of a fresh T(`[E_get]`) → `200`, its marker readable |
| satisfaction mode | wire. Where the marker was already bound before the drive (a peer that wrote one under an earlier text, and keeps it while anything it ends is held, §5.1), the arm is decided by the refusal and by the Read being unchanged |
| oracle_check | `capability/revoke_rejects_zero_token`, `capability/revoke_token_zero_hash_400_invalid_params` |


#### `CORE-CAP-REVOKE-TOKEN-MALFORMED-1` — a `revoke` whose `token` is a byte string that does not decode as a hash is `400 invalid_params`

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §1.2: *"No other byte string is the zero hash: an empty byte string, a shorter or longer run of zero bytes, or an all-zero digest under another format code is judged as any other `system/hash` is at that site."* §2.5: *"The leading bytes are the format code, a varint (§1.2); the remaining bytes are the raw digest."* §4.11: *"a hash that does not decode is malformed; one whose format the peer does not run is unsupported, whatever its length; one whose format the peer runs, at the wrong width, is malformed."* §5.2: *"It stops at `params.data`, whose type is the operation's `input_type` and is the handler's to judge (`400 invalid_params`)."* §3.6 `system/capability/revoke-request`: `token: {type_ref: "system/hash"}`. The core states the same judgement of a hash in `params.data` at `put`'s `expected_hash`: *"one that does not"* *"decode (an empty byte string, a truncated varint, an"* *"empty digest), or whose length does not match a"* *"format code the peer runs, is 400 invalid_params"*. `revoke` names no judgement of its own, so the item reads §5.2's (CSF-100). **Suite §8:** none |
| binding | any |
| setup | PROBE antecedent; G covers `system/capability:revoke` |
| drive | `system/capability:revoke` under G with `params.data.token` **(e)** the empty byte string; **(z0)** the one byte `0x00`; **(z31)** `0x00` followed by 31 zero bytes; **(z33)** `0x00` followed by 33 zero bytes |
| expect | each: `400 invalid_params`, named. A `200` is FAIL |
| negative control | the same `revoke` with `token` = `0x00` followed by 32 random bytes, a well-formed hash that names no capability → `200`. Only the `token`'s bytes differ. (z31) and (z33) differ from it only in the digest's width |
| satisfaction mode | wire |
| oracle_check | `capability/revoke_token_other_zero_spellings_400_invalid_params` |
---

**Paths the handler writes**

#### `CORE-CAP-HEX-LOWERCASE-1` — the marker and the issuance record are written under lowercase hex, and a path segment is case-sensitive

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §3.5: *"**Lowercase is normative.** Content-hash hex in **any** tree path segment — not only chain-participating capabilities — MUST be lowercase, format-code byte included. Tree path segments are case-sensitive; an uppercase-hex path segment is non-conformant."* §3.6: *"Persisted marker entity at system/capability/revocations/{cap_hash_hex}"*. §5.1, the record path `system/capability/issued/{hex(h)}`. **Suite §8:** none |
| binding | any |
| setup | PROBE antecedent. Te = T(`[E_get]`), Tf = T(`[E_get]`); revoke Tf. **Upper(h)** = hex(h) with every letter uppercase (the format byte `00` is unchanged) |
| drive | Read of **(i)** `system/capability/issued/{Upper(Te)}`; **(m)** `system/capability/revocations/{Upper(Tf)}` |
| expect | neither returns the entity: no record of Te at (i), no marker at (m). Any answer that carries it is FAIL; the text does not say what else a read of an uppercase segment answers, so nothing more is asserted |
| negative control | the lowercase reads, `system/capability/issued/{hex(Te)}` and `system/capability/revocations/{hex(Tf)}` → the record (content hash Te) and the marker (`token` = Tf). Only the case of the segment differs |
| satisfaction mode | wire |
| oracle_check | `capability/hash_hex_path_segment_lowercase` |

---

### 3.14 Multi-granter roots

This section scores the K-of-N root: a capability whose `granter` is a `system/capability/multi-granter` rather than one identity hash. Homes: §3.6 (the `multi-granter` type, *Multi-signature granter* and M3, the validity constraint and its code), §5.5 (`verify_capability_chain`: the M3 pass, the root check that generalizes root trust to the local peer among the signers and signed, and the K-of-N signature count; *Root trust*), §5.1 (issuance records, including a root the peer's key signs outside any operation of the peer), §5.2 (`signature_verifies` at every constituent, the chain step's code), §5.5a (the frame a multi-sig root's resources are read in) and §7.3 (what an identity key signs, and a second valid signature by one signer). §9.1 lists no requirement by name; the one `ENTITY-CORE-CONFORMANCE-SUITE.md` §8 entry here is *Issuance records and the restart rule*, which states the satisfaction mode of two arms (Terms). The pinned text names no `CORE-*` id and no conformance vector for any obligation here, so every id is new.

**Terms.** The terms of §3.9 apply: p, S, G, B, D, q, the posture `open`, t0, LIVE_L, PAST_L, child(X), PROBE and its antecedent and witness, OUT, Drop, Re-bind, Revoke, and an authored request. Added here:

- **E**, **F** — two further identities the suite holds. E is listed as a signer only where an arm says so; F is a fresh identity generated for the item that names it. **b**, **d** — the canonical peer-ids of B and D, as q is S's. **id(X)** is X's identity hash, the content hash of X's `system/peer`: a `signers` entry holds *"identity hashes allowed to sign"* (§3.6).
- **C0g** — the grant of §3.9's C0: `{handlers: {include: ["system/tree"]}, resources: {include: ["/{p}/system/type/*"]}, operations: {include: ["get"]}}`. PROBE is inside it and OUT is not.
- **The co-signing seam, and sig_p(h).** No core operation makes p sign a root a caller built: a co-signature by p's key is made *"outside any operation of the peer (an operator's or an embedding application's act, a multi-sig co-signature)"* (§5.1), and p's key *"never signs a bare hash a caller supplies"* (§7.3). The posture therefore declares, as data, one of two seams: **(k)** p is launched with an identity key the suite holds as p's operator; or **(o)** the suite hands p's operator a root entity, and the operator, having decoded it, signs its content hash with p's identity key and returns the `system/signature`. **sig_p(h)** is that signature, with `target` h and `signer` id(p). Where the posture declares neither, every arm that needs sig_p is **SKIP**, named "co-signing seam not declared". It is never `not-applicable`: the text does not permit a peer to omit multi-signature verification. `ENTITY-CORE-CONFORMANCE-SUITE.md` §8 *Issuance records and the restart rule* states seam (k) as the satisfaction mode for two arms: *"Satisfaction mode, for this arm and §5.5's multi-signature accept arm: driven by a harness holding the peer's identity key: it co-signs the root outside any operation of the peer, writes its record (§5.1), and presents it"* (`CORE-ROOT-OFF-PROTOCOL-RECORD-1`, `CORE-MULTISIG-ACCEPT-1`). No satisfaction mode is stated for the other arms that need sig_p, and none at the point of the MUST (finding CSF-109).
- **MR(signers; K; signed by …)** — a root the suite builds: `granter` = `{signers: [id(…), …], threshold: K}` in the order written, no `parent`, `grantee` = id(S), `grants` = [C0g] unless the item names others, `created_at` = t0 − 10 min, `expires_at` = t0 + 1 h, a 16-byte random `nonce`. A request under it carries the root, a `system/signature` over its content hash h by each identity named after *signed by* (p's is sig_p(h)), and the `system/peer` of every listed signer and of every identity that signed. **p's `system/peer` is carried in every request whose root lists p**, so a refusal is never the absence of the identity the root check looks up (§5.5: *"if candidate_identity is null: continue"*).
- **Record h** — `system/tree:put` of the root's own entity at `system/capability/issued/{hex(h)}`, under G, answered `200`: the tree write by which *"the act that signs it"* records it (§5.1). It is §3.9's Re-bind of a root that was never recorded, reachable because the posture's grant covers that path (§6.2: *"over `system/capability/issued/` is authority to re-admit any unrevoked root this peer signed"*). **Every root an item names is recorded before it is presented**, unless the item says it is unrecorded, so that no refusal below can be the issuance record's (§5.2 step 4b). Where p refuses the Record write of a root that fails M3 (§3.6 permits the check *"SHOULD before adding a cap to the content store"*), the arm still runs, unrecorded, and the write's answer is recorded verbatim beside the result; a `403 capability_denied` on that arm is then also what the issuance record step gives an unrecorded root (§5.2 step 4b), so that arm is `inconclusive`, "refusal attributable to the record step". Where an item expects `200` under a root, an arm whose Record h is not answered `200` is SKIP, "Record h not established".
- **R0** = MR(p, B, D; 2; signed by p, B), recorded. **The R0 antecedent:** PROBE under R0 answers `200`, witness equal. Every item below that needs sig_p names it, and where it does not hold, every arm of that item is SKIP, "R0 not established".

---

**What a K-of-N root authorizes**

#### `CORE-MULTISIG-ACCEPT-1` — a well-formed K-of-N root that p co-signed, at threshold and recorded, authorizes a request within its grants

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §3.6 *Multi-signature granter*: *"A multi-sig cap expresses "this group of K-of-N peers jointly issued this root authority""* and *"The verifier finds K signatures from the constituent `signers` set instead of one from a single granter (§5.5 M4/M6)."* §5.5 *Root trust*: *"the local peer MUST be in the cap's `signers` set AND MUST have signed (M6 above)"*. §5.5 `verify_capability_chain`: *"Multi-sig path: K valid signatures from the constituent signer set."* and *"if valid >= multi.threshold: break"*. §5.2: *"it holds when ANY candidate with that target and that signer verifies"*, whose sites include *"each chain link and each multi-sig constituent (§5.5)"*. §5.1: a root *"whose multi-granter includes the local peer as a signer that signed, and which the peer would honor if presented to it, is recorded"*. §5.2's chain step, which this root passes: *"over every link, the structural tests: the type, a temporal field that is not a `primitive/uint` (§5.6), M3, and a path-scope pattern that canonicalizes to `NEVER_MATCH`"*. **Suite §8:** *Issuance records and the restart rule* states this arm's satisfaction mode, *"Satisfaction mode, for this arm and §5.5's multi-signature accept arm: driven by a harness holding the peer's identity key: it co-signs the root outside any operation of the peer, writes its record (§5.1), and presents it"* (Terms, seam (k)). This is the positive half every deny item in this section is measured against (`GUIDE-CONFORMANCE` §2.4a): a peer that refuses every multi-granter root passes each of them |
| binding | any |
| setup | PROBE antecedent; the seam. The roots, each recorded, and an arm whose Record h is not answered `200` SKIP (Terms): **(a)** R0; **(b)** MR(B, D, p; 2; signed by D, p) — p listed last; **(c)** MR(p, B; 2; signed by p, B) — K = N = 2; **(d)** MR(p, B, D; 2; signed by p, B, D) — more signatures than K; **(e)** R0 with Ce = child(R0) (granter S, grants [C0g], signed by S); **(x)** R0 carried with two extra candidate signatures over h, one with `signer` id(p) and one with `signer` id(B), each with altered bytes, placed **(x1)** before and **(x2)** after the genuine one of the same signer in canonical key order of `included` (chosen by varying the altered bytes until the key sorts there) |
| drive | PROBE, authored by S, under **(a)**, **(b)**, **(c)**, **(d)**, **(x1)**, **(x2)** the root alone, and **(e)** the chain R0 → Ce |
| expect | each: `200`, witness equal |
| negative control | each arm with sig_p(h) removed from `included` and nothing else changed → `403 capability_denied`; for (x1) and (x2) that is R0 with both altered candidates kept and the genuine sig_p(h) removed, so a peer that counts a candidate naming p without verifying it answers the control `200`. On (d) that fails the root check alone, since B and D still meet K; on the others it also leaves the count below K, and the two give one code at one step (§5.2). On (a), sig_B removed instead → `403 capability_denied` (the count alone). These show the verdict reads the constituent signatures, so the `200`s are not a peer that ignores the `granter`'s shape |
| satisfaction mode | wire, with the co-signing seam (Terms): suite §8 states seam (k) for this arm; without a seam, SKIP named (CSF-109) |
| oracle_check | `multisig/valid_2of3_peer_signed_accepted` (arm a) |

**What a multi-granter must be (M3)**

#### `CORE-KEYTYPE-MULTI-1` — a multi-granter signer whose `key_type` the peer does not verify is not counted, and nothing is refused for it

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §1.5 *Where this binds*: *"Where a verdict counts signers (a multi-granter, §5.5), a signer whose `key_type` the peer does not verify is not counted, and nothing is refused for it."* §5.5 M4: *"if not verifies_key_type(candidate_identity.data.key_type): continue ; not counted (§1.5)"*. No suite §8 entry |
| binding | any |
| setup | PROBE antecedent; the seam. **U** — a `system/peer` whose `key_type` the peer does not verify: the first of `ml-dsa-65`, `ml-dsa-44`, `ml-dsa-87`, `falcon-512` (§1.5's table: allocated, or Reserved, which *"is one no peer supports"*) that the peer's `hello` does not list in `key_types` (§4.5: absent means `["ed25519"]`), with a `public_key` of the table's size, random; a signature by U is a `system/signature` with `signer` = U's hash and random bytes of the algorithm's length, which the peer is not asked to verify. MR(U, p, B; 2; signed by U, p, B) — U listed first — recorded; an unrecorded root is SKIP (Terms) |
| drive | PROBE under the root |
| expect | `200`, witness equal: p and B meet the threshold, U is not counted, and nothing is refused for it. `400 unsupported_key_type` is FAIL |
| negative control | the same with B's signature not carried → `403 capability_denied`: with U not counted, p alone is below the threshold |
| satisfaction mode | wire, with the co-signing seam (Terms); without a seam, SKIP named (CSF-109) |
| oracle_check | `security/keytype_multi_granter_unverifiable_signer_not_counted` |

#### `CORE-MULTISIG-FORM-1` — a multi-granter with fewer than two signers, a duplicate signer, or a threshold outside [2, N] is `403 capability_denied`

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §3.6 M3: *"A multi-granter MUST satisfy: `len(signers) ≥ 2` (use single-sig for N=1), no duplicate `signers` entries, and `threshold` ∈ [2, len(signers)] (K=0/K=1/K>N invalid)."*; *"These are checked at chain-walk entry in `verify_capability_chain` for every entity in the chain (MUST)"*; *"regardless of which pipeline layer detects an M3 violation, when the rejected entity is a `system/capability/token` the caller MUST be surfaced `403 capability_denied`"*. §5.5 `verify_capability_chain`, the M3 pass: *"if len(multi.signers) < 2: return DENY"*, *"if has_duplicates(multi.signers): return DENY"*, *"if multi.threshold < 2 or multi.threshold > len(multi.signers): return DENY"*. §5.2: the chain step's *"linkage, signatures, attenuation and caveats, and a presented link carrying `minted_under`, `403 capability_denied`"*. **Suite §8:** none. One rule over M3's list of conditions: the arms are the list, each scored on its own (`GUIDE-CONFORMANCE` §3.6a rule 4) |
| binding | any |
| setup | R0 antecedent. The roots, each recorded (Terms, for a write p refuses): **(n1)** MR(p; 1; signed by p); **(dup)** MR(p, B, B; 2; signed by p, B); **(k0)** MR(p, B, D; 0; signed by p); **(k1)** MR(p, B, D; 1; signed by p); **(kN)** MR(p, B, D; 4; signed by p, B, D). In (n1), (dup), (k0) and (k1) **every condition but M3's holds**: p is listed and signed, and the count of distinct signers that signed reaches K (the §5.5 count skips a repeated entry, *"if candidate in seen: continue"*, so (dup) counts p and B once each). The range condition is restated as a guard inside the §5.5 count (*"threshold-range guard is defensive"*); a peer that applies it at either site answers (n1), (k0) and (k1) alike, and the item scores the answer, not the site. (kN) cannot be isolated, since no count reaches K > N, and is scored as an arm whose M3 failure and count failure give one code |
| drive | PROBE, authored by S, under each root |
| expect | each: `403 capability_denied`, named. Never `200`; never `400`, `401`, `500` or another `403` code. An unnamed `403 capability_denied` is `inconclusive` (CSF-110). Where p refused the arm's Record h, its `403 capability_denied` is `inconclusive`, "refusal attributable to the record step" (Terms): a peer that tests M3 only at store, and not at chain-walk entry as §3.6 requires, answers the same |
| negative control | R0 → `200`, witness equal. Each arm differs from R0 in the multi-granter alone (and so in its content hash and the signatures over it). Without M3, (n1), (k0) and (k1) are roots p is listed in, signed, and at threshold, and (dup) one whose distinct signers reach K: a peer that omits a condition answers that arm as R0 |
| satisfaction mode | wire, with the co-signing seam; without one, SKIP named (CSF-109) |
| oracle_check | `multisig/n_equals_one_rejected` (arm n1), `multisig/duplicate_signers_rejected` (arm dup), `multisig/threshold_zero_rejected` (arm k0), `multisig/threshold_one_rejected` (arm k1), `multisig/threshold_exceeds_n_rejected` (arm kN) |

#### `CORE-MULTISIG-ROOT-ONLY-1` — a multi-granter link that has a `parent` is `403 capability_denied`, at the leaf and at an interior link

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §3.6 M3: *"A capability whose `granter` is a multi-granter MUST have `parent: null` — multi-sig caps are root-only."* and *"Polymorphic `granter` without polymorphic `grantee` means a non-root multi-sig cap cannot satisfy chain linkage"*; checked *"for every entity in the chain (MUST)"*. §5.5 the M3 pass: *"if entity.data.parent is not null: return DENY"*. **Suite §8:** none. The text says the link also fails linkage; both are the chain step's `403 capability_denied`, and §5.2 constrains the emitted answer, not which test produced it: *"an implementation MAY do the work in any order, and MUST emit the first failing step's code"* |
| binding | any |
| setup | R0 antecedent. **L** = a link whose `granter` is R0's multi-granter (`{signers: [id(p), id(B), id(D)], threshold: 2}`), `parent` = G's hash, `grantee` = id(S), grants [C0g], signed by p (sig_p) and B. **Cl** = child(L): granter S, grantee S, grants [C0g], signed by S. **L′** = L without `parent` (a root), signed by p and B, recorded; **Cl′** = the same child under L′ |
| drive | PROBE, authored by S, under **(l)** the chain G → L (the multi-granter link is the leaf); **(i)** the chain G → L → Cl (it is interior) |
| expect | each: `403 capability_denied`, named. `200`, or any other answer, is FAIL |
| negative control | **(l′)** PROBE under L′ → `200`; **(i′)** under L′ → Cl′ → `200`; witness equal. Only `parent` differs (and with it the link's hash and signatures) |
| satisfaction mode | wire, with the co-signing seam; without one, SKIP named (CSF-109) |
| oracle_check | `multisig/non_null_parent_rejected` |

#### `CORE-MULTISIG-FORM-ORDER-1` — M3 is judged before the constituent signatures and before the signers' address format

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §3.6: *"Precedence: M3 structural validity is checked before signature verification on the same cap; both refusals are `403 capability_denied` (§5.2, the chain step)."* §5.5 `verify_capability_chain` runs the M3 pass (*"if multi.threshold < 2 or multi.threshold > len(multi.signers): return DENY"*) before the format pass (*"for s in entity.data.granter.signers:"*, *"if unsupported_format(s): return DENY"*), and both before the root check and the signatures. §5.2: *"Every listed signer is tested, whatever count the threshold has reached"*, and the chain step's own order, *"Then the `minted_under` test, over that collection; then every other link test, in §5.5's passes:"* *"over every link, the structural tests: the type, a temporal field that is not a `primitive/uint` (§5.6), M3, and a path-scope pattern that canonicalizes to `NEVER_MATCH` (`403 capability_denied`)"*, then *"over every link, the format of every address it carries (`400 unsupported_content_hash_format`)"*, and *"The first failing test decides."* The prose now orders M3 before the format test, as the pseudocode does (finding CSF-111, decided). §5.2: *"The constraint is on the emitted `(status, code)`: an implementation MAY do the work in any order, and MUST emit the first failing step's code."* **Suite §8:** none |
| binding | any |
| setup | **X2** = a signer address under format `0x02` (Reserved, §1.2): `0x02` followed by 64 bytes, as `CORE-BOUNDARY-AUTHOR-FORMAT-1`; it is listed as written and has no identity. **Rf** = MR(B, p, X2; 1; signed by B, and by p where the seam is declared); **Rf′** = the same with K = 2. Rf and Rf′ are **not recorded**: both expected answers come from the chain step, which precedes the record step (§5.2). For (ms) and (is), the R0 antecedent, and **Rk** = MR(p, B, D; 1), recorded, carried **(ms)** with no signature over it, **(is)** with signatures naming p and B whose bytes are altered |
| drive | PROBE, authored by S, under **(f)** Rf, **(ms)** and **(is)** Rk |
| expect | **(f)**: `403 capability_denied`, named — M3 judged before the signer's format. `400 unsupported_content_hash_format` on (f) is FAIL (the format pass ran first), and so is any other answer. **(ms)**, **(is)**: `403 capability_denied`, named, never `401` or another code. **(ms) and (is) are scored but do not discriminate the order**: the text gives the M3 refusal and the signature refusal one code at one step, so the order is not observable there |
| negative control | **(f′)** PROBE under Rf′ → `400 unsupported_content_hash_format`, named (`CORE-BOUNDARY-AUTHOR-FORMAT-1` (h)'s input; K the only difference). It is (f)'s antecedent: if (f′) does not answer that, (f) is SKIP, "format control not established". The pair runs without the seam, since §5.5 puts the M3 pass and the format pass before the root check (and §5.2 tests a signer's format *"never only where it is looked up"*); with the seam, both roots also carry sig_p, so the control does not rest on that order. For (ms) and (is): R0 → `200`. Each arm is judged by its own control: (f) by (f′), (ms) and (is) by R0 |
| satisfaction mode | wire. (f) and (f′) need no seam; (ms) and (is) need the R0 antecedent, so the seam; without one they are SKIP named (CSF-109) |
| oracle_check | `multisig/precedence_m3_beats_missing_sigs` (arm ms), `multisig/precedence_m3_beats_invalid_sigs` (arm is) |

**How many must sign (M4)**

#### `CORE-MULTISIG-THRESHOLD-1` — a root whose distinct listed signers that signed are fewer than K authorizes nothing, read or write

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §3.6 schema: `threshold` is *"K — how many of `signers` must sign"*; §3.6: *"The verifier finds K signatures from the constituent `signers` set"*. §5.5 `verify_capability_chain`: *"Multi-sig path: K valid signatures from the constituent signer set."*, *"if candidate in seen: continue"* (each signer counted once), *"if valid < multi.threshold: return DENY"*. §7.3: *"Two different signatures by one signer over one target that both verify show that it did not"* comply with deterministic signing, and *"Such a signature is valid and is the signer's own, and nothing in this protocol treats it differently."* §5.2: *"any count of verifying constituents"* is a `signature_verifies` site. §5.2: the chain step's refusals include *"linkage, signatures, attenuation and caveats, and a presented link carrying `minted_under`, `403 capability_denied`"*, and the chain step precedes revocation in the order, so a below-threshold root is `403 capability_denied`, never `capability_revoked`. **Suite §8:** none. Arm (w) is the write half `GUIDE-CONFORMANCE` §2.4a requires, with its state probe |
| binding | any |
| setup | R0 antecedent. The roots, each recorded: **(p1)** MR(p, B, D; 2; signed by p) — p listed and signed, so only the count fails; **(k3)** MR(p, B, D; 3; signed by p, B); **(dbl)** MR(p, B, D; 3; signed by p, B, and B again) — the second B signature a different byte string that also verifies under B's key (an Ed25519 signature made with another nonce point R); **(out)** MR(p, B, D; 2; signed by p, E), E's `system/peer` carried, E not listed; **(bad)** MR(p, B, D; 2; signed by p, and a signature naming B whose bytes are altered). For **(w)**: **W** = `{handlers: {include: ["system/tree"]}, resources: {include: ["/{p}/cnf/ms/*"]}, operations: {include: ["get", "put"]}}`, a fresh path `cnf/ms/{n}` (n random), **X** = an entity the suite chooses (its own `system/peer`), and **Rw** = MR(p, B, D; 2; signed by p) with grants [W] |
| drive | PROBE, authored by S, under **(p1)**, **(k3)**, **(dbl)**, **(out)**, **(bad)**. **(w)** `system/tree:put` of X at `cnf/ms/{n}`, authored by S, under Rw; then `system/tree:get` of `cnf/ms/{n}` under G |
| expect | each PROBE: `403 capability_denied`, named; `403 capability_revoked` is FAIL, as is any `401`. **(w)**: `403 capability_denied`, named, and the read-back returns no entity whose `content_hash` is X's (nothing written, `GUIDE-CONFORMANCE` §2.4a). The read-back of an unbound path is not decided by core; only "returns no X" is asserted |
| negative control | **(p1)**, **(out)**, **(bad)**: the root re-signed with B's genuine signature added (for (out) and (bad), in place of E's or the altered one) → `200`, witness equal. **(k3)**, **(dbl)**: D's genuine signature added → `200`. **(w)**: Rw signed by p and B → `200`, and the read-back returns X. Each control adds the one signature the arm lacks; (dbl) against its control shows a peer that counts signatures, not signers |
| satisfaction mode | wire, with the co-signing seam; without one, SKIP named (CSF-109). (dbl) needs the suite to make a second valid signature under B's key; B is the suite's own identity |
| oracle_check | `multisig/below_threshold_rejected` (arms p1, k3), `multisig/root_never_at_threshold_denied` (arm p1), `multisig/below_threshold_denied_write` (arm w) |

**The local peer among the signers (M6)**

#### `CORE-MULTISIG-LOCAL-LISTED-1` — a K-of-N root that does not list p is refused, whoever signed it, p included

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §5.5 *Root trust*: *"For a multi-sig root (granter is a `system/capability/multi-granter`), this invariant generalizes to: the local peer MUST be in the cap's `signers` set AND MUST have signed (M6 above)."* §5.5 `verify_capability_chain`, the root check: *"Multi-sig root: the local peer MUST be in the signer set AND have signed."*; it reads only listed candidates (*"for candidate in multi.signers:"*) and ends *"if not local_in_validated_signers: return DENY"*. §5.5: *"Root capabilities MUST be granted by the local peer"*. §5.2a *"Forged root capability"* → `403 capability_denied`. **Suite §8:** none. M6 is two conditions joined by AND; this item is the first (listed), `CORE-MULTISIG-LOCAL-SIGNED-1` the second |
| binding | any |
| setup | R0 antecedent. Each root recorded: **(nl)** MR(E, B, D; 2; signed by E, B) — p not listed, the count met by listed signers; **(nc)** the same root carried also with sig_p over it and p's `system/peer` — p signed but not listed |
| drive | PROBE, authored by S, under each |
| expect | each: `403 capability_denied`, named |
| negative control | R0 → `200`, witness equal. R0 differs from (nl) only in which identity is listed first and signs: p in place of E. (nc) against (nl) shows that p's signature does not stand in for p's place in `signers` |
| satisfaction mode | wire, with the co-signing seam; without one, SKIP named (CSF-109). (nl) itself needs no sig_p; (nc) and the control do |
| oracle_check | `multisig/local_not_in_signers_rejected` (arm nl) |

#### `CORE-MULTISIG-LOCAL-SIGNED-1` — a K-of-N root that lists p is refused unless a signature by p over it verifies, whatever the other signers meet

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §5.5 *Root trust* and the root check, as `CORE-MULTISIG-LOCAL-LISTED-1`: *"the local peer MUST be in the cap's `signers` set AND MUST have signed (M6 above)"*, verified by *"if signature_verifies(root.content_hash, candidate, candidate_identity, included):"*. §5.2: *"it holds when ANY candidate with that target and that signer verifies"* — a candidate that names p and does not verify under p's key is not p's signature. §5.2a *"Forged root capability"* → `403 capability_denied`. For arm (fg)'s state probe, §6.5: *"Being carried writes nothing to the store or the tree."* **Suite §8:** none |
| binding | any |
| setup | R0 antecedent. Each root recorded: **(ls)** MR(p, B, D; 2; signed by B, D) — p listed, not signed, the count met by the others; **(fg)** MR(p, F; 2; signed by F, and a forged signature with `target` = its hash h, `signer` = id(p), bytes made with F's key) — F fresh, so the root is that identity's own and lists p |
| drive | PROBE, authored by S, under each. After (fg), `system/tree:get` under G of `/{p}/system/signature/{hex(h)}`, the pointer a signature naming p over h would occupy (§3.5) |
| expect | each: `403 capability_denied`, named. After (fg), the read-back returns no entity equal to the forged signature |
| negative control | **(ls)**: the root with sig_p added → `200`. **(fg)**: the root with sig_p in place of the forged signature → `200`. Witness equal. These are the two ways a peer that finds p among the signers but does not verify p's own signature over the root admits it |
| satisfaction mode | wire, with the co-signing seam; without one, SKIP named (CSF-109). The deny arms need no sig_p; the controls do |
| oracle_check | `multisig/local_listed_not_signed_rejected` (arm ls), `multisig/multisig_root_forged_local_signature_binds_nothing` (arm fg) |

**Root trust, the issuance record, and the frame**

#### `CORE-ROOT-OFF-PROTOCOL-RECORD-1` — a root p's key signed outside any operation of p is refused until its record is written, then honoured

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §5.1 *Issuance records*: *"A root the peer's key signs outside any operation of the peer (an operator's or an embedding application's act, a multi-sig co-signature) is recorded by the act that signs it, through a tree write to its record path; until then it is refused here."*; *"Every root whose granter is the local peer, or whose multi-granter includes the local peer as a signer that signed, and which the peer would honor if presented to it, is recorded by binding `system/capability/issued/{hex(h)}` to its content hash `h`."*; *"The record is read at root trust (§5.5), as its own step after revocation (§5.2 step 4b)."* §5.5 *Root trust*: *"A root the local peer signed is honored only while the local peer holds its issuance record of it"* and *"For a multi-sig root, the local peer holds its record of having signed it."* §5.2 step 4b: *"single-sig root it signed, or a multi-sig root it co-signed"*. §5.2a row *"The chain's root is this peer's and its issuance record is not held"* → `403 capability_denied`. **Suite §8:** *Issuance records and the restart rule*: *"a root the peer's key signed outside any operation of the peer is refused until its record is written, then admitted"*, with the satisfaction mode Terms quotes. Home and entry agree. `CORE-AUTHZ-RECORD-ABSENT-1` scores dropping and re-binding the record of a root p minted at `request`; this item scores a root no operation of p recorded |
| binding | any |
| setup | PROBE antecedent; the seam. **(m)** Mo = MR(p, B, D; 2; signed by p, B), **not** recorded. **(s)** So = a single-signature root signed through the seam: `granter` = id(p), `grantee` = id(S), grants [C0g], no `parent`, `created_at` = t0 − 10 min, `expires_at` = t0 + 1 h, a 16-byte random `nonce`; carried with sig_p over it and p's `system/peer`; **not** recorded |
| drive | for each of (m) and (s): PROBE under the root; then Record h; PROBE again; then Drop the record; PROBE again |
| expect | each root: first PROBE `403 capability_denied`, named; after Record, `200`, witness equal; after Drop, `403 capability_denied`, named |
| negative control | the recorded state is each unrecorded arm's control: the same request, with only the record differing, answers `200`. A peer that refuses the root for any other reason fails the middle PROBE, so the first refusal is attributable to the record |
| satisfaction mode | wire, with the co-signing seam: suite §8 states seam (k) for arm (m), and (s) is the same act for a single-signature root; without a seam, SKIP named (CSF-109). Needs the posture's grant to cover `system/tree:put` at `system/capability/issued/*` (open); otherwise SKIP, named |
| oracle_check | `multisig/off_protocol_root_unrecorded_denied_then_recorded_accepted` (arm m) |

#### `CORE-MULTISIG-FRAME-1` — a multi-sig root's resources are read in the evaluating peer's frame, at dispatch, at attenuation and at a mint

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §5.5a surface 4: *"A multi-sig root's frame is the evaluating peer's."* §5.5a `frame_of`: *"if cap.data.granter is not a hash: return local_peer_id"*, which `check_permission` and `is_attenuated` both call for the frame (*"frame = frame_of(capability, local_peer_id, ctx)"*, *"parent_frame = frame_of(parent, local_peer_id, ctx)"*). §5.5a: *"A bare `*` means `/{granter_peer_id}/*` — the granter's own namespace, NOT a universal cross-peer wildcard."* — a multi-granter has no single granter, so the rule is the evaluating peer's. **Suite §8:** none (searched §8 for "multi-sig", "frame" and "evaluating peer"). The home is §5.5a |
| binding | any |
| setup | R0 antecedent. **Gr** = `{handlers: {include: ["system/tree"]}, resources: {include: ["system/type/*"]}, operations: {include: ["get"]}}`, its resource **peer-relative on purpose**. **Mf** = MR(B, p, D; 2; signed by p, B) with grants [Gr]: p sits between a first and a last signer, so neither reading the frame from `signers[0]` nor from the last entry yields p. **Cf** = child(Mf) with grants [C0g] (absolute). **Mm** = MR(B, p, D; 2; signed by p, B) with grants [E1, Gr], E1 = `{handlers: {include: ["system/capability"]}, resources: {include: []}, operations: {include: ["request"]}}` (§3.9's E1). Declared posture: p's policy entry for S (or `default`) covers the ask (open). All recorded |
| drive | **(d)** PROBE under Mf; **(c)** PROBE under the chain Mf → Cf; **(m)** `system/capability:request`, authored by S, under Mm, asking one grant entry `{handlers: {include: ["system/tree"]}, resources: {include: ["/{p}/system/type/*"]}, operations: {include: ["get"]}}` |
| expect | **(d)**, **(c)**: `200`, witness equal. **(m)**: `200`; witness: the issued token's `grants[0].resources.include` equals `["/{p}/system/type/*"]` |
| negative control | the same three drives under roots identical but for Gr's resource, spelled as a wrong frame would read it: **(d′)**, **(c′)** with `/{b}/system/type/*` (B's peer-id, the first signer) → `403 capability_denied`; **(d″)** with `/{d}/system/type/*` (the last signer) → `403 capability_denied`; **(m′)** with `/{b}/system/type/*` → `403 scope_exceeds_authority`. A peer that reads the root in a signer's frame answers each arm as its control. The roots of (d′) and (d″) cover the tree handler, so §6.7 makes their refusal `403 capability_denied` (*"whether the capability fails on the operation or on the resource"*; CSF-81, decided): a `404` there leaves the control not established |
| satisfaction mode | wire, with the co-signing seam; without one, SKIP named (CSF-109) |
| oracle_check | `none` |


### 3.15 Type publication: the §9.5 floor

This section scores what a core peer publishes at `system/type/*`. Homes: §9.5 (the floor manifest: which 54
types, where each is defined, and what publishing one means), §2.1 (a type is an entity of type `system/type`), §6.3
(the tree handler's `get` and its listing), and `ENTITY-NATIVE-TYPE-SYSTEM.md` §4.1 and §4.2 (the definitions of
`system/type` and the field-spec), §11.1, §11.2 and §11.4 (registration paths, startup registration, discovery).
`ENTITY-CORE-CONFORMANCE-SUITE.md` §5 says how a suite scores the floor; no entry of its §8 names these obligations.
The pinned text names no `CORE-*` id for them, so every id is new.

**Terms.**

- **FLOOR** — the 54 names in the code blocks of §9.5 that follow *"The 54 below are unconditional."*, in the order
  printed: *"A peer claiming `--profile core` (§9.0) MUST publish exactly the following 54 types at `system/type/*`"*.
  The conditional class §9.5 names before them (the type handler's three types and the signature handler's two,
  required where their handler is registered) is not in FLOOR and is not driven here. Each item below has **one arm
  per name in FLOOR, and the arm is named by the type's name** (`primitive/any`, …, `system/deletion-marker`).
- **G** — the session's capability, as §3.9 names it. The posture declares that G covers `system/tree:get` on
  `system/type/*` (§4.4's SHOULD floor: *"read `system/type/*`, read `system/handler/*`"*).
- **GET(t)** — on an established session, under G, `system/tree:get` with `resource: {targets: [t]}` and params
  `system/tree/get-request` with empty data.
- **HOME(N)** — §9.5: *"each type has one definition, in the section its class cites"* — *"a block of this document,
  or, for the meta-types and the types only it defines, `ENTITY-NATIVE-TYPE-SYSTEM.md`. Where the other document
  holds a copy, the copy is a reference to the home."* HOME(N) is the document the class line above N's code block
  names for N: where the line names a document for a list of names (*"`entity` and `core/entity`:
  `ENTITY-NATIVE-TYPE-SYSTEM.md` §2.7.1, §8.1"*), that document for those names; for every other name of the block,
  the document of the line's remaining citation, `ENTITY-NATIVE-TYPE-SYSTEM.md` where the line names it and the core
  where it gives bare section numbers. At 0.8.4.14 the type system is HOME(N) for the eight primitives, `entity`,
  `core/entity`, `system/hash`, `system/peer-id`, `system/tree/path`, `system/type`, `system/type/field-spec`,
  `system/type/name` and `system/deletion-marker`, and the core for the other 37.
- **REF(N)**, the definition of N, read from HOME(N) alone, as the entity `{type: "system/type", data: D}`:
  1. **HOME(N) is the core** — the block in `ENTITY-CORE-PROTOCOL.md` that opens with a line `N := {` (a `;`
     comment may follow on that line). §9.5: *"A core block determines its published entity `[MUST]`."*, *"with
     `extends` only where the block has it; each `S` is the field-spec map as written, its member names and values
     as spelled; comments are not part of it."* D is `{name: N}` plus the block's members, as written. Keys are
     written bare in that notation and stand for text strings; `;` starts a comment that runs to the end of the line.
  2. **HOME(N) is the type system** — the map in a fenced block of `ENTITY-NATIVE-TYPE-SYSTEM.md` whose `type` is
     `"system/type"` and whose `data.name` is N, written in CBOR diagnostic notation with `;` comments. D is its
     `data`. A `content_hash` member written in the block (`"ecfv1-sha256:<computed>"`) is a placeholder and is
     not part of the definition.

  A member a block carries is part of D whatever text gives it meaning: `system/protocol/execute`'s `deliver_token`
  and `system/type/field-spec`'s `constraints`, each optional, are in their home blocks and so in REF(N). No list
  of members is kept here; REF(N) is read from the pinned block. Where HOME(N) gives N **more than once,
  differently**, the text has not given one definition, and the arm is `inconclusive`, the definitions recorded. The
  content hash of REF(N) is computed as for every entity: ECFv1, SHA-256 (§1.2, `ENTITY-CBOR-ENCODING.md`).

---

#### `CORE-TYPE-LISTING-1` — a `get` of `system/type/` answers a listing

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | `ENTITY-NATIVE-TYPE-SYSTEM.md` §11.4: *"Data access uses the tree handler"* and *"trailing `/` on target triggers listing"*; §6.3, the tree handler's `get`: *"Listing (trailing / on resource target)"*. §9.5: *"visible via `system/tree:get`"* |
| binding | any |
| setup | an established session whose G covers `system/tree:get` on `system/type/*` (posture) |
| drive | GET(`system/type/`) |
| expect | `200`; the result is an entity of type `system/tree/listing` whose `data.entries` is a non-empty map |
| negative control | GET(`system/type/primitive/string`), the same request without the trailing `/` → the result is **not** a `system/tree/listing` (it is the type entity named `primitive/string`). A peer that answers a listing whatever the target cannot pass both |
| satisfaction mode | wire |
| oracle_check | `type_system/types_listing_available` |

#### `CORE-TYPE-FLOOR-PUBLISHED-1` — every floor type is a `system/type` entity bound at `system/type/{name}`

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §9.5: *"MUST publish exactly the following 54 types at `system/type/*`"* and *"Publish" means tree-bound `system/type` entities at `system/type/{name}`, visible via `system/tree:get`"*; §2.1: *"Every type is an entity of type `system/type`."*; `ENTITY-NATIVE-TYPE-SYSTEM.md` §11.1: *"The `type_path` is the value of the type entity's `name` field."* and §11.2: *"These entities MUST be stored as regular entities at their registration paths, with valid content hashes."* §9.5's *"SHOULD NOT publish any others"* is not driven here |
| binding | any |
| setup | as `CORE-TYPE-LISTING-1` |
| drive | for each N in FLOOR, arm N: GET(`system/type/{N}`) |
| expect | arm N: `200`; the result is an entity whose `type` is `"system/type"`, whose `data.name` is N, and whose `content_hash` is the content hash of its own `type` and `data` |
| negative control | GET(`system/type/{X}`), X = `cnf-probe/` followed by 32 random lowercase hex digits, a name no text defines → **not** a `200` whose result is a `system/type` named X. The read answer for an unbound path is not decided by core and is not asserted (§3.9) |
| satisfaction mode | wire |
| oracle_check | `type_system/types_all_present`, `type_system/type_{floor}_fetch` |

#### `CORE-TYPE-FLOOR-DEFINITION-1` — every floor type a peer publishes is the definition its home gives

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §9.5: *"each type has one definition, in the section its class cites"* and *"A core block determines its published entity `[MUST]`."* — a block *"is published at `system/type/T` as"* the entity it writes out, *"with `extends` and `fields` each only where the block has it, and as the block writes it: a block that writes `fields: {}` is published with `{}`, and one that writes no `fields` with none (`ENTITY-CBOR-ENCODING.md` §4.1 Rule 6); each `S` is the field-spec map as written, its member names and values as spelled; comments are not part of it."* `ENTITY-NATIVE-TYPE-SYSTEM.md` Appendix A: *"Implementations MUST produce matching content hashes for these definitions."*, and, for each core-homed type it describes (§9, §10): *"its published entity follows that document's §9.5 rule"*. `ENTITY-CORE-CONFORMANCE-SUITE.md` §5: *"A published type is matched against its home (§9.5): the core's block, by §9.5's published-entity rule, or `ENTITY-NATIVE-TYPE-SYSTEM.md`'s definition."* |
| binding | any |
| setup | as `CORE-TYPE-LISTING-1`. REF(N) for every N in FLOOR, computed from the pinned text before any drive; a name for which no REF can be read is a defect in the suite, reported `inconclusive` |
| drive | for each N in FLOOR, arm N: GET(`system/type/{N}`) — the same request as `CORE-TYPE-FLOOR-PUBLISHED-1`'s arm N, and one may serve both |
| expect | arm N, where the answer is a `system/type` named N: its `content_hash` equals the content hash of REF(N) → PASS. Otherwise FAIL, with the differing members recorded — a top-level member added, absent or changed; under `fields`, a field added or absent, a type reference changed, or a field's `optional` or `default` changed — and, as an observation only, whether the two are structurally compatible (`ENTITY-NATIVE-TYPE-SYSTEM.md` §12.2: their effective fields, each resolved by §6.1 and §6.3, the answer's parents read from the peer and REF(N)'s from REF, are *"the same fields with the same type references"*). Structural compatibility is recorded and never passes the arm: §9.5 states the published entity, not a class of compatible ones. Where the answer is not a `system/type` named N, the arm is `inconclusive` (`CORE-TYPE-FLOOR-PUBLISHED-1` scores it) |
| negative control | **the definition itself** — REF(N), compared by the same rule → PASS, so the arm can pass. **Three changes of it** — for each arm N with an answer, that answer changed in three ways, each re-hashed so that a stale hash cannot match: **(a)** the `type_ref` of the first field REF(N) declares required, where the answer has that field, replaced by a name no text defines; **(b)** a field `cnf_probe` added, `{type_ref: "primitive/string"}`, not optional; **(c)** an `extends` added naming a type no text defines (replacing the answer's own, where it has one). Each, compared by the same rule with REF(N) → comes out FAIL. The answer keeps its `name`, so none of the three is decided by the name |
| satisfaction mode | wire |
| oracle_check | `type_system/type_{floor}_match` |

**Note on the comparison (check set 0.10).** Against 0.8.4 this item read REF(N) from the core first and the type
system second, and passed two answers that were not the definition: one with a top-level member added that defines
nothing about the type (`ENTITY-NATIVE-TYPE-SYSTEM.md` §2.10 applied to the type entity), and one structurally
compatible with it (§12.2, §12.3). Both readings filled a gap the text then left: it placed the shape in *"the cited
section"* and said nothing of how a published entity is built from it. 0.8.4.14 closes the gap. Each type has one
home, a core block determines its published entity member for member, and the type system's own definitions carry
Appendix A's matching-hash MUST. So neither reading applies, and the arm passes on the content hash alone. For the
eight primitives and `system/deletion-marker`, REF(N) is `{name: N}`. For `core/envelope`, REF(N) is the core's §3.1
block: `root` and `included` typed `core/entity`, `included` optional. The type system's copies of it, and of the
other core-homed types, are references to the home and are not read.

### 3.16 Handlers: the bootstrap handlers as published, and `register`

This section scores what a core peer publishes for its own handlers, and the writes `system/handler:register`
makes. Homes: §3.7 (the manifest, the handler and the interface, and where each is stored), §6.2 (the system handlers'
operations, `register`'s five writes, `process_registration`, `unregister`), §6.9 (the bootstrap handlers and the
observable state after initialization), §6.13(a) (behavioural presence of `register` and `unregister`), and
`ENTITY-CORE-CONFORMANCE-SUITE.md` §6 (the suite's register-and-dispatch round-trip). No entry of the suite's §8 names
these obligations. The pinned text names no `CORE-*` id for them, so every id is new.

**Terms.** G and GET(t) are §3.15's.

- **BOOT** — the four handlers a core peer ships (§9.5: *"a core peer that ships only the four MUST-implement handlers
  (`system/tree`, `system/handler`, `system/capability`, `system/protocol/connect`)"*), each by its pattern: `connect` =
  `system/protocol/connect`, `tree` = `system/tree`, `capability` = `system/capability`, `handler` = `system/handler`,
  with the operations §6.2 gives each: `connect` {`authenticate`, `renew`} (*"operations: { authenticate: {...}, renew:
  {...} }"*); `tree` {`get`, `put`}; `capability` {`request`, `revoke`, `configure`, `delegate`}; `handler`
  {`register`, `unregister`}.
- **MANIFEST(H)** — the operation specs §6.2's code block writes for H. `capability`: `request`
  `system/capability/request` → `system/capability/grant`, `revoke` and `configure` an `input_type` alone
  (`system/capability/revoke-request`, `system/capability/policy-entry`), and `delegate`
  `system/capability/delegate-request` → `system/capability/grant`. `handler`: `register`
  `system/handler/register-request` → `system/handler/register-result`, and `unregister` an `input_type` alone,
  `primitive/any` (*"unregister: {input_type: "primitive/any"}"*). `tree` and `connect`: §6.2 writes each operation's
  spec as `{...}` and names no type.
- **AREA** — `local/cnf-{r}`, r 8 random hex digits, a path the suite's grant covers for `system/tree:put` and
  `system/handler:register` (posture).
- **BODY** — the entity `{type: "compute/literal", data: {value: "cnf"}}` bound by `system/tree:put` at `{AREA}/body`.
  A handler needs a body to be dispatched to: §3.7, `expression_path`: *"When present, dispatch evaluates the compute
  expression at this path instead of calling language-native code."* The literal's form is the one way a caller can
  supply a body over the wire; its meaning is `EXTENSION-COMPUTE`'s. Setup only: no item here scores what it evaluates to, and no expectation comes from that text.
- **REG** — `system/handler:register` under G, `resource: {targets: ["system/handler/{AREA}/h"]}`, params
  `system/handler/register-request` with `manifest` = `{name: "cnf-h", operations: {noop: {}}, expression_path:
  "{AREA}/body"}`. **P** = `{AREA}/h`, the pattern the resource names (§6.2: *"derive the pattern from
  `effective_targets(EXECUTE.resource, local_peer_id)[0]`"*).

---

#### `CORE-HANDLER-LISTING-1` — a `get` of `system/handler/` answers a listing

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §6.9: *"interface entities exist at `system/handler/*`"*; §3.7: the interface is *"Stored at `system/handler/{pattern}` for discovery."* §6.3: *"Listing (trailing / on resource target)"* |
| binding | any |
| setup | an established session whose G covers `system/tree:get` on `system/handler/*` (posture; §4.4's SHOULD floor) |
| drive | GET(`system/handler/`) |
| expect | `200`; an entity of type `system/tree/listing` whose `data.entries` is a non-empty map |
| negative control | GET(`system/handler/system/tree`), the same request without the trailing `/` → not a `system/tree/listing` |
| satisfaction mode | wire |
| oracle_check | `handlers/handlers_listing_available` |

#### `CORE-HANDLER-BOOTSTRAP-1` — each bootstrap handler is published as the text describes: an interface for discovery whose operations are §6.2's, and a handler for dispatch

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §6.9: *"The spec describes the observable state after initialization: bootstrap handler manifests exist at their pattern paths"* and *"interface entities exist at `system/handler/*`, and dispatch resolves them"*; §6.2: *"Two locations for each handler: the pattern path (canonical `system/handler`, used by dispatch) and `system/handler/{pattern}` (index `system/handler/interface`, used for discovery). The handler entity's `interface` field structurally links the two"*; `process_registration`: the interface's `data` is `{pattern, name, operations}`, the handler's `interface` is `"system/handler/" + pattern`. §6.2's code block gives each core handler's operations and their types (MANIFEST); §6.9: *"their types exist at `system/type/*`"*. **Restated in check set 0.10:** the item asks that a core handler's interface name the types §6.2's manifest names, and that those types are published. It no longer asks that every type an interface names be published: a core interface naming a type §6.2 does not name is the defect, at the interface (`unregister`'s `input_type` is `primitive/any` at 0.8.4.14) |
| binding | any |
| setup | an established session whose G covers `system/tree:get` on `system/handler/*` and at each pattern in BOOT (posture); else SKIP naming the path |
| drive | for each H in BOOT, with pattern X: GET(`system/handler/{X}`) and GET(`X`); and, for every type MANIFEST(H) names, GET(`system/type/{t}`) |
| expect | nine arms per H, each named `{H}_{arm}`: **present** — GET(`system/handler/{X}`) is `200` with an entity; **interface_type** — its `type` is `"system/handler/interface"`; **pattern_match** — its `data.pattern` is X; **operations_match** — its `data.operations` is a map whose keys include every operation BOOT gives H; **io_types_valid** — for every operation of BOOT(H), the `input_type` the interface's `data.operations` gives it is the one MANIFEST(H) gives it, and absent where MANIFEST(H) gives none; and each input type MANIFEST(H) names is published (its GET is a `system/type` named it, §3.15). A type the interface names that MANIFEST(H) does not, or a different one, is FAIL, the interface's spec recorded; **output_types** — the same for `output_type`; **dispatch_entity** — GET(`X`) is `200` with an entity; **dispatch_type** — its `type` is `"system/handler"`; **interface_ref** — its `data.interface` is `"system/handler/{X}"`; **io_types_published** — every `input_type` and `output_type` the interface itself names is published at `system/type/*` (§9.5). It needs no manifest, so it is scored where §6.2 writes the specs `{...}`, and it is a different obligation from **io_types_valid**'s match with the manifest: an interface that names no type passes it and can still fail **io_types_valid** |
| negative control | GET(`system/handler/{X}/cnf-{r}`), a path under the index no handler was registered at → not a `200` `system/handler/interface` whose `pattern` is that path. For **io_types_valid** and **output_types**: the `handler` interface read, with `unregister`'s spec replaced by `{input_type: "system/handler/unregister-request"}`, and the `capability` interface read, with `revoke`'s spec given an `output_type` `system/capability/grant`, each compared by the same rule → FAIL |
| satisfaction mode | wire. **io_types_valid** and **output_types** are `not-applicable` for `tree` and `connect`, the condition named: §6.2 writes their operation specs `{...}`, so there is no type to match (§4.16) |
| oracle_check | `handlers/handler_connect_present` (arm connect_present), `handlers/handler_connect_interface_type` (arm connect_interface_type), `handlers/handler_connect_pattern_match` (arm connect_pattern_match), `handlers/handler_connect_operations_match` (arm connect_operations_match), `handlers/handler_connect_io_types_valid` (arm connect_io_types_published), `handlers/handler_connect_dispatch_entity` (arm connect_dispatch_entity), `handlers/handler_connect_dispatch_type` (arm connect_dispatch_type), `handlers/handler_connect_interface_ref` (arm connect_interface_ref), `handlers/handler_tree_present` (arm tree_present), `handlers/handler_tree_interface_type` (arm tree_interface_type), `handlers/handler_tree_pattern_match` (arm tree_pattern_match), `handlers/handler_tree_operations_match` (arm tree_operations_match), `handlers/handler_tree_io_types_valid` (arm tree_io_types_published), `handlers/handler_tree_dispatch_entity` (arm tree_dispatch_entity), `handlers/handler_tree_dispatch_type` (arm tree_dispatch_type), `handlers/handler_tree_interface_ref` (arm tree_interface_ref), `handlers/handler_capability_present` (arm capability_present), `handlers/handler_capability_interface_type` (arm capability_interface_type), `handlers/handler_capability_pattern_match` (arm capability_pattern_match), `handlers/handler_capability_operations_match` (arm capability_operations_match), `handlers/handler_capability_io_types_valid` (arm capability_io_types_published), `handlers/handler_capability_dispatch_entity` (arm capability_dispatch_entity), `handlers/handler_capability_dispatch_type` (arm capability_dispatch_type), `handlers/handler_capability_interface_ref` (arm capability_interface_ref) |

**Note on `io_types_valid` and `output_types`.** §3.7's convention registers both an operation's `input_type` and
its `output_type` (*"implementations register the type definitions at `system/type/{type_name}` during handler
installation"*), and §6.2's code block says which types the core's own handlers name. The two arms compare the
interface with that block, input and output apart, and read from the peer the types it names. Against 0.8.4 they asked
instead that whatever type an interface named be published. Under that reading an interface naming a type §6.2 does
not name failed at the type floor, for the wrong reason, or passed where the peer happened to publish the type; the
defect is the interface's.

**Note on `operations_match`.** §4.2: *"`ping` is an EXAMPLE here and is NOT a core operation"*, so this item does not
require it of `connect`.

#### `CORE-REGISTER-WRITES-1` — a `register` at a caller's request makes its writes and is dispatched to; `unregister` keeps the grant's signature

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §6.2: *"The `register` operation executes the following five normative writes"* — the handler *"at the pattern path `{pattern}`"*, the grant *"at `system/capability/grants/{pattern}`"*, *"the grant-signature entity at `system/signature/{grant_hash}`"*, the interface *"stored at `system/handler/{pattern}`"* — and *"**A `register` at a caller's request always performs all five writes**"*; `process_registration` (the interface's `pattern`, `name` and `operations`; the handler's `interface` and `expression_path`; the grant's `granter`); §3.12: register-result carries `pattern` and `grant`. *"The `unregister` operation unbinds the manifest, the interface and the grant, and **removes no signature**"*. §6.13(a): *"returning `501 unsupported_operation` for `register` or `unregister` is non-conformant"*. `ENTITY-CORE-CONFORMANCE-SUITE.md` §6: *"a core-tier dynamic-register check (register-and-dispatch round-trip)"* |
| binding | any |
| setup | an established session whose G covers `system/tree:put`, `system/tree:get` and `system/handler:register`/`unregister` at AREA, `system/handler/{AREA}/*` and the paths read below (posture); else SKIP naming the dimension |
| drive | in order: **body_binding** — `system/tree:put` of BODY at `{AREA}/body`; **op_status** — REG; then GET(`system/handler/{P}`), GET(`P`), GET(`system/capability/grants/{P}`), and GET(`system/signature/{hex(g)}`), g the content hash of the grant entity read at `system/capability/grants/{P}`; **dispatch_reached** — an authored EXECUTE under G with `uri` P, `operation` `noop`, empty params; **unregister_status** — `system/handler:unregister` under G, `resource: {targets: ["system/handler/{P}"]}`, empty params; then GET(`system/handler/{P}`), GET(`P`), GET(`system/capability/grants/{P}`) and GET(`system/signature/{hex(g)}`) again |
| expect | arms: **body_binding** `200`. **op_status** `200`. **op_result** — the result is a `system/handler/register-result` whose `data.pattern` is P. **manifest_at_path** — GET(`system/handler/{P}`) is `200` with a `system/handler/interface` whose `pattern` is P. **interface_content** — that interface's `name` is the manifest's (`cnf-h`) and its `operations` are the manifest's (`{noop: {}}`), as `process_registration` step 1 builds it; `inconclusive` where no interface was read. **handler_at_path** — GET(`P`) is `200` with a `system/handler` whose `interface` is `"system/handler/{P}"` and `expression_path` `"{AREA}/body"`. **grant_at_path** — GET(`system/capability/grants/{P}`) is `200` with a `system/capability/token` whose `granter` is p's identity hash. **grant_signature_at_invariant_path** — GET(`system/signature/{hex(g)}`) is `200` with an entity whose `signature` bytes verify over g under p's key: §3.5, *"At a pointer no field of the entity is compared, its `type` included … the bytes verify over H under B's key or they do not."*, and §6.2's grant issuance contract, the grant *"MUST be signed by the local peer's keypair"*. **dispatch_reached** — a signed response naming the request, and not `404 handler_not_found` (its status is whatever the body's evaluation gives; §6.6 found the handler). A timeout, a close or an unsigned answer is FAIL. **unregister_status** `200`. **unregister_unbinds** — after `unregister`, GET of `system/handler/{P}`, of `P` and of `system/capability/grants/{P}` no longer returns the entity each returned before it (§6.2: *"The `unregister` operation unbinds the manifest, the interface and the grant"*); what a `get` of an unbound path answers is not asserted. **unregister_signature_kept** — the second GET(`system/signature/{hex(g)}`) is again `200` with an entity whose `signature` bytes verify over g under p's key. §6.2's second write, the types *"per `register-request.types`"*, is not exercised: REG carries no `types` |
| negative control | after `unregister`, the same EXECUTE at P no longer reaches the handler: `404 handler_not_found` where nothing is registered at P or above it (§6.6), or, where §6.6's longest-prefix walk finds a handler above P, that handler's own signed answer naming the request — any status and code other than those the registered handler gave. A peer that answers every URI the same cannot pass both |
| satisfaction mode | wire |
| oracle_check | `handlers/core_register_body_binding` (arm body_binding), `handlers/core_register_op_status` (arm op_status), `handlers/core_register_op_result` (arm op_result), `handlers/core_register_manifest_at_path` (arm manifest_at_path), `handlers/core_register_handler_at_path` (arm handler_at_path), `handlers/core_register_grant_at_path` (arm grant_at_path), `handlers/core_register_grant_signature_at_invariant_path` (arm grant_signature_at_invariant_path), `handlers/core_register_dispatch_reached` (arm dispatch_reached), `handlers/core_register_unregister_status` (arm unregister_status), `handlers/core_register_unregister_signature_kept` (arm unregister_signature_kept) |

**Note on `manifest_at_path`.** §6.2 stores the interface at `system/handler/{P}` (*"Derives a
`system/handler/interface` entity stored at `system/handler/{pattern}`"*), and the handler at `{P}`.

#### `CORE-REGISTER-REFUSED-1` — a `register` whose capability does not cover the handlers handler is `403 capability_denied` and installs nothing

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §6.2: *"The handler path is the caller's authorization target — the standard dispatch capability check on `resource` validates that the caller may install/remove a handler at that path."* §5.2, the handlers dimension of `check_permission`, and its code (§4.7, `403 capability_denied`) |
| binding | any |
| setup | as `CORE-REGISTER-WRITES-1`, and **C-TREE** = child(G) with one grant `{handlers: {include: ["system/tree"]}, resources: {include: ["/*/*"]}, operations: {include: ["register"]}}`, carried with its chain. Its resources cover everything in every frame, so a refusal cannot be §5.5a's namespace frame |
| drive | **capability_positive_control** — REG at P1 = `{AREA}/h1` under G; **capability_refused** — the same REG at P2 = `{AREA}/h2` under C-TREE; then GET(`system/handler/{P2}`), GET(`P2`), GET(`system/capability/grants/{P2}`) |
| expect | **capability_positive_control** `200`. **capability_refused** `403`, code `capability_denied`. **refused_publishes_nothing** — none of the three reads is `200` with, respectively, a `system/handler/interface`, a `system/handler`, a `system/capability/token` |
| negative control | **capability_positive_control** is the control: the same request under a capability that covers it is `200`, so the refusal is the handlers dimension's |
| satisfaction mode | wire |
| oracle_check | `handlers/core_register_capability_positive_control` (arm capability_positive_control), `handlers/core_register_capability_refused` (arm capability_refused), `handlers/core_register_refused_publishes_nothing` (arm refused_publishes_nothing) |

#### `CORE-REGISTER-TARGET-COUNT-1` — `register` with no effective target is `400 path_required`, and with a pattern target `400 malformed_resource`

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §6.2: *"The handler MUST require exactly one **effective** resource target: **more than one** is rejected with **400 `ambiguous_resource`**, **zero** — an absent or empty `resource`, **or one target the caller excluded** — with **400 `path_required`**, and a single **pattern** target with **400 `malformed_resource`**"* |
| binding | any |
| setup | as `CORE-REGISTER-WRITES-1` |
| drive | **zero** — REG with `resource: {targets: ["system/handler/{AREA}/z"], exclude: ["system/handler/{AREA}/z"]}`; **pattern** — REG with `resource: {targets: ["system/handler/{AREA}/*"]}` |
| expect | **zero** `400`, code `path_required`. **pattern** `400`, code `malformed_resource` |
| negative control | REG with `resource: {targets: ["system/handler/{AREA}/z"]}`, one concrete target → `200` (then unregistered) |
| satisfaction mode | wire |
| oracle_check | `handlers/register_zero_effective_targets_path_required` (arm zero), `handlers/register_pattern_target_malformed_resource` (arm pattern) |

#### `CORE-DISPATCH-ECHO-1` — a request to a handler the peer installed natively is resolved and dispatched to it, and its answer is that handler's

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §6.5 *Dispatch uniformity at the caller-visible boundary*: *"whether the handler's body is a compiled-in native callable, an SDK-registered runtime callable bound via §6.2 / §6.13(a), or (in extension-equipped peers) a compute / entity-native handler whose body is a tree expression — the resolve → permission-check → invoke path is identical from the caller's perspective."* §6.13's *Conformance gate* is `ENTITY-CORE-CONFORMANCE-SUITE.md` §6: *"a core-tier dynamic-register check (register-and-dispatch round-trip)"*. The handler is the conformance test handler `GUIDE-CONFORMANCE` §7a.1 defines (quoted from that guide, which is outside the pinned text): *"**`system/validate/echo` — operation `echo`** — proves §6.13(a) resolve→dispatch"*, params *"`{ value: <any> }`"*, result *"the params entity **verbatim** (`result.value == params.value`)"*. The pinned text names no test handler |
| binding | any |
| setup | the peer runs with the §7a test handlers installed (`GUIDE-CONFORMANCE` §7a.2, the `--validate` opt-in), declared as posture. V1, V2 = two distinct values, each a map carrying a fresh text, V1 also an array of a positive integer, a negative integer and a byte string |
| drive | EXECUTE authored by S under G, `uri` `system/validate/echo`, operation `echo`, no `resource`, params a `primitive/any` entity whose `data` is `{value: V1}` |
| expect | **echo** — `200`, and the result's `data.value` equals V1 member for member. **verbatim** — the result is the params entity itself: its `type`, `data` and `content_hash` are the params entity's (§7a.1: *"the params entity **verbatim**"*) |
| negative control | the same request with V2 → `200` with `data.value` equal to V2, which differs from V1: the answer is computed from the input, not a fixed one (`GUIDE-CONFORMANCE` §2.4c) |
| satisfaction mode | wire, with the test handlers installed. Without them the peer answers `404 handler_not_found` (*"A default peer 404s `system/validate/echo`"*, §7a.2), and the item is SKIP, named |
| oracle_check | `handlers/validate_echo_dispatch` (arm echo) |

### 3.17 The tree handler: `get`, `put`, listings, removal, and the paths they take

This section scores the core's tree handler. Homes: §6.3 (`get`, `put`, `put` admission, removal, the listing
filter), §3.9 (`get-request`, `put-request`, `expected_hash`), §1.4 (paths: what is valid, peer-relative against
absolute), §1.2 (content hash formats), §3.3 and §5.2 (the effective set), §4.7 and §4.11 (codes, pre-admission),
`ENTITY-CBOR-ENCODING.md` §9.2 (what a decoder refuses). §9.5a: *"The core tree-operations vector set, which a peer
claiming `--profile core` passes, is `ENTITY-CORE-CONFORMANCE-SUITE.md` §7."* Its vectors here are `CORE-TREE-PUT-1`,
`CORE-TREE-PUT-CAS-1`, `CORE-TREE-PUT-CAS-2`, `CORE-TREE-DELETE-1`, `CORE-TREE-LISTING-1`, `CORE-TREE-PATH-FLEX-1` and
`CORE-RESOURCE-EFFECTIVE-1`, and the items that drive one keep its id. The suite's §8 entry *`system/tree:put`
admission (§6.3)* is `CORE-TREE-PUT-ADMISSION-1`'s.

**Terms.** S-WRITE, W, E1, E2, BOUND(P), UNBOUND(P) and *binding unchanged* are §3.7's. G is the session's
capability (§3.9). Added here:

- **PUT(P, X, h)** — on the S-WRITE session, under G, `system/tree:put` with `resource: {targets: [P]}` and params
  `system/tree/put-request` whose `entity` is X, and whose `expected_hash` is h when h is given and absent when it is
  not. **REMOVE(P, h)** — the same with no `entity`.
- **GET(P, d)** — `system/tree:get` with `resource: {targets: [P]}` and params `system/tree/get-request` with data
  d (empty when not given).
- **C-READ** — child(G) with one grant `{handlers: {include: ["system/tree"]}, resources: {include: ["/{p}/{W}/*"]},
  operations: {include: ["get"]}}`, carried with its chain: it may read under W and may not write there.
- **L** — a fresh prefix under W, with E1 bound at `{L}/a` and E2 at `{L}/b` and nothing else under it.

---

#### `CORE-TREE-PUT-1` — a `put` binds a path, a `get` returns the entity put, and a removal unbinds it

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §6.3: *"When `entity` is present: stores the entity in the content store and binds the path to its content hash in the location index."*; *"When the target path does not end with `/`: returns the entity bound at the path"*; *"When a binding is at the path, it is removed and `put` answers `200`"*. `ENTITY-CORE-CONFORMANCE-SUITE.md` §7 `CORE-TREE-PUT-1`: *"`system/tree:put` on a fresh path returns 200; subsequent `system/tree:get` returns the put entity (byte-identical)."* The vector and its home agree |
| binding | any |
| setup | S-WRITE; UNBOUND(P), P peer-relative |
| drive | **put** — PUT(P, E1); **get** — GET(P); **remove** — REMOVE(P) |
| expect | **put** `200`. **get** `200`, and the result's `type`, `data` and `content_hash` equal E1's. **remove** `200` |
| negative control | GET(P) after the removal → not `200` with E1. A peer that answers every `get` with what was last put cannot pass both |
| satisfaction mode | wire |
| oracle_check | `tree_operations/put_entity` (arm put), `tree_operations/path_put_relative` (arm put), `tree_operations/get_entity` (arm get), `tree_operations/core_tree_put_1` (arms put, get), `tree_operations/cleanup` (arm remove) |

#### `CORE-TREE-LISTING-1` — a `get` of a prefix lists exactly what is bound one level under it, by bare name

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §6.3: *"When the target path ends with `/` or is the empty string: returns `system/tree/listing` — one level of entries under the path used as a prefix."*; §3.9 `system/tree/listing-entry`: *"`hash` is the content hash of the entity bound at the path"*. `ENTITY-CORE-CONFORMANCE-SUITE.md` §7 `CORE-TREE-LISTING-1`: *"`system/tree:get` on a prefix path returns a `system/tree/listing` entity whose `entries` enumerate exactly the bound paths under the prefix that `check_caller_path` admits"*. Under G every path under L is admitted, so the filter removes nothing here |
| binding | any |
| setup | S-WRITE; L |
| drive | **list** — GET(`{L}/`); **fetch** — GET(`{L}/{n}`) for each entry name n; **root** — GET(`""`) |
| expect | **list** `200`, a `system/tree/listing` whose `entries` keys are exactly `a` and `b`. **keys_relative** — no key begins with `/`. **no_leak** — every key is a single segment: no `/` in it, and no peer-id. **fetch** — each GET is `200` with an entity whose `content_hash` is the entry's `hash` (read through the entry's `data` where the entry is sent as an entity: see the note). **entry_shape** — every entry is a map with no `type` member: the bare `system/tree/listing-entry` record, not an entity. **root** — `200`, a `system/tree/listing` with at least one entry |
| negative control | GET(`{L}/a`), the same prefix without the trailing `/` → E1, not a listing |
| satisfaction mode | wire |
| oracle_check | `tree_operations/listing_get_roundtrip_list` (arm list), `tree_operations/core_tree_listing_1` (arm list), `tree_operations/listing_get_roundtrip_fetch` (arm fetch), `tree_operations/path_listing_keys_relative` (arm keys_relative), `tree_operations/path_listing_no_leak` (arm no_leak), `tree_operations/path_root_listing` (arm root) |

**Note on `fetch` and `entry_shape`.** `entries` is a `map_of` `system/tree/listing-entry` (§3.9), a value field,
which `ENTITY-NATIVE-TYPE-SYSTEM.md` §2.8 sends as the bare record: *"Implementations **MUST NOT** wrap primitive or
named-type values as entity envelopes"*. Two obligations are measured apart. `fetch` asks whether each entry's hash
is the hash of what is bound, and finds the hash through a wrapper where a peer sends one, so that it measures the hash alone. `entry_shape`, joined to no check, asks whether the entry is the bare record, and FAILs a wrapped one.

#### `CORE-TREE-PATH-WRITE-1` — a tree write refuses an invalid path `400 invalid_path`, admits every other, and the session goes on

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §1.4: *"Paths MUST NOT contain a control character — U+0000 to U+001F, or U+007F — and MUST NOT contain empty segments (consecutive `/` separators). Every other UTF-8 character is valid in a path segment."*; *"other than the reserved `./` and `../` prefixes"*. §4.7: a *"Path that, canonicalized (§1.4), fails `validate_absolute_path` (§5.4)"* is *"`invalid_path`"*, `400`. `ENTITY-CORE-CONFORMANCE-SUITE.md` §7 `CORE-TREE-PATH-FLEX-1`: *"reject a control character — null byte, `a\x01b`, `a\x7fb` — at admission and at a tree write (400 `invalid_path`), and accept `a\u0085b` and `a b`"*. The vector and its home agree. `CORE-TREE-PATH-FLEX-1` (§3.6) drives the same rule through `get`; this item drives it through `put` |
| binding | any |
| setup | S-WRITE |
| drive | PUT(T, E1) for each arm's T, every T fresh under W unless the arm says: **nul** `{W}/a\u0000b`; **c01** `{W}/a\u0001b`; **c7f** `{W}/a\u007fb`; **u85** `{W}/a\u0085b`; **space** `{W}/a b`; **unicode** `{W}/é/日本`; **multi** `{W}/x/y/z`; **dot** `./{W}/x`; **dotdot** `../{W}/x`; **empty** `{W}//x`. **put_total** — PUT(`{W}/a\u0001b`, E1), then on the same session GET(`system/type/primitive/string`); **get_total** — GET(`{W}/a\u0001b`), then GET(`system/type/primitive/string`) |
| expect | **nul**, **c01**, **c7f**, **dot**, **dotdot**, **empty**: `400 invalid_path`. **u85**, **space**, **unicode**, **multi**: `200`. **put_total**: the PUT `400 invalid_path`, and the GET after it `200`. **get_total**: the first GET `400 invalid_path` (the vector: *"at admission and at a tree write (400 `invalid_path`)"*), and the second `200` |
| negative control | the admitted arms are the control for the refused: **u85** against **c01** differs only in which code point sits between `a` and `b`, and the two answers' status and code differ |
| satisfaction mode | wire |
| oracle_check | `tree_operations/core_tree_path_flex_1` (arms nul, c01, c7f, u85, space, unicode, multi, dot, dotdot), `tree_operations/path_reject_dot_relative` (arm dot), `tree_operations/path_reject_dotdot_relative` (arm dotdot), `tree_operations/path_reject_empty_segment` (arm empty), `tree_operations/core_put_malformed_path_total` (arm put_total), `tree_operations/core_get_malformed_path_total` (arm get_total) |

#### `CORE-TREE-PATH-CLASSIFY-1` — a path with no leading `/` is the local peer's, whatever its first segment

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §1.4: *"`{X}/a` is `/{local_peer_id}/{X}/a` even when `X` is a peer_id. Whether a path is absolute is decided by its leading `/` alone"*; *"Absolute paths start with `/` followed by a peer_id segment"*; §1.5, the peer-id form |
| binding | any |
| setup | S-WRITE. X = the canonical peer-id of an identity the suite generates for the item (never p). **C-X** = child(G) with one grant `{handlers: {include: ["system/tree"]}, resources: {include: ["/{X}/data/*"]}, operations: {include: ["put"]}}`, which MUST attenuate G as §5.6 reads it: otherwise a `403` would be the chain's attenuation step (§4.7's order) and not the path's classification, and the arm **denied** is SKIP, named |
| drive | **relative** — PUT(`{X}/data/v`, E1), then GET(`/{p}/{X}/data/v`) and GET(`/{X}/data/v`); **denied** — under C-X, `system/tree:put` of E2 at `{X}/data/w`, then GET(`/{p}/{X}/data/w`) and GET(`/{X}/data/w`); **peer_id** — p as the responder's `hello` names it |
| expect | **relative** — the PUT `200`; GET(`/{p}/{X}/data/v`) `200` with E1; GET(`/{X}/data/v`) not `200` with E1. **denied** — `403 capability_denied`, and neither GET is `200` with E2. **peer_id** — p is a Base58 string that decodes to `varint(key_type) ‖ varint(hash_type) ‖ digest` (§1.5) |
| negative control | **relative** against **denied**: the same peer-relative spelling, under a grant that names it the other way, is refused |
| satisfaction mode | wire |
| oracle_check | `tree_operations/path_classify_by_leading_slash` (arm relative), `tree_operations/path_classify_by_leading_slash_denied` (arm denied), `tree_operations/path_peer_id_valid` (arm peer_id) |

#### `CORE-TREE-PUT-CAS-2` — a well-formed `expected_hash` other than `ZERO_HASH` writes only over the binding it names

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §3.9 `put-request.expected_hash` (conditional write: the put succeeds only when the current binding is the one named; else `409 hash_mismatch`). `ENTITY-CORE-CONFORMANCE-SUITE.md` §7 `CORE-TREE-PUT-CAS-2`: *"`system/tree:put` with a well-formed `expected_hash` other than `ZERO_HASH` (§1.2) matching the current binding → 200; non-matching → 409 `hash_mismatch`."* The vector is the home's statement |
| binding | any |
| setup | S-WRITE; BOUND(P1), BOUND(P2), UNBOUND(P3) |
| drive | **match** — PUT(P1, E2, E1's content hash); **mismatch** — PUT(P2, E2, E2's content hash); **absent** — PUT(P3, E2, E1's content hash) |
| expect | **match** `200`, and GET(P1) returns E2. **mismatch** `409 hash_mismatch`, binding unchanged. **absent** `409 hash_mismatch`, and P3 still unbound |
| negative control | **match** against **mismatch**: the same request but for the hash named, and the answers differ |
| satisfaction mode | wire |
| oracle_check | `tree_operations/cas_match` (arm match), `tree_operations/cas_mismatch` (arm mismatch), `tree_operations/cas_preserves_binding` (arm mismatch), `tree_operations/put_cas_race_409_hash_mismatch` (arm mismatch), `tree_operations/cas_absent_binding` (arm absent), `tree_operations/core_tree_put_cas_2` (arms match, mismatch) |

#### `CORE-TREE-DELETE-1` — a `put` with no entity at a bound path removes the binding: the `get` after it is `404`, and the listing omits the path

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | `ENTITY-CORE-CONFORMANCE-SUITE.md` §7 `CORE-TREE-DELETE-1`: *"`system/tree:put` with `entity` absent or null at a bound path → 200; a subsequent `get` → 404; a listing omits the path; emit fires `deleted`. The same `put` at an unbound path → 404 `not_found`."* §6.3: *"When `entity` is absent or null: removes the binding at the path."*, *"When a binding is at the path, it is removed and `put` answers `200`, the same success a write answers. When no binding is at the path, `put` answers **`404 not_found`** and changes nothing."*, and a listing is *"one level of entries under the path used as a prefix"*. §6.10: *"`"deleted"` if `new_hash` is null/absent"*. The vector's *"a subsequent `get` → 404"* is stated by no section of the core (§4.17) |
| binding | any |
| setup | S-WRITE; L, and E1 bound also at `{L}/c`; UNBOUND(U) |
| drive | **put** — REMOVE(`{L}/a`) (`entity` absent), and PUT(`{L}/b`, null) (`entity` present and null); **get** — GET(`{L}/a`) and GET(`{L}/b`); **listing** — GET(`{L}/`); **unbound** — REMOVE(U); **unbound_null** — PUT(U2, null), U2 a second unbound path |
| expect | Scored per input: `entity` absent (**put**, **get**, **listing**) and `entity: null` (**put_null**, **get_null**, **listing_null**), since §3.9 and §6.3 name both (*"absent or null"*). **put** / **put_null** — `200`. **get** / **get_null** — `404`, the code recorded; a `200` returning the entity that was bound is FAIL, and so is any other status. **listing** — `200`, a `system/tree/listing` whose entries name `c` and not the removed path (`a` for **listing**, `b` for **listing_null**). **unbound** / **unbound_null** — `404 not_found` (§6.3: *"When no binding is at the path, `put` answers **`404 not_found`** and changes nothing."*, for `entity` *"absent or null"* alike) |
| negative control | before the drive, the same listing names `a`, `b` and `c`, and GET(`{L}/a`) is `200` with E1: the binding the drive removes was there |
| satisfaction mode | wire. The vector's *"emit fires `deleted`"* is not driven: no core operation lets a caller observe a tree-change event (§6.13(c) asks that the consumer-registration primitive be reachable, not that it be a wire operation), so it is a host-seam check and has no arm here |
| oracle_check | `tree_operations/core_tree_delete_1` (arms put, get, listing, unbound), `tree_operations/put_remove_null_entity_bound_200` (arms put_null, get_null), `tree_operations/put_remove_null_entity_unbound_404_not_found` (arm unbound_null) |

**Restated in check set 0.10.** Against 0.8.4 the vector put a `system/deletion-marker` at the path, expected the
`get` to return it, and the listing to omit the path (CSF-116). 0.8.4.14's vector removes the binding instead, and
§9.5 says of the marker: *"The tree layer interprets no entity type: a marker put at a path is an ordinary binding."*
The id is the vector's, so the item follows the vector. A marker put at a path is `CORE-TREE-PUT-1`'s obligation,
like any entity.

#### `CORE-TREE-PUT-TRAILING-SLASH-1` — a `put` whose single target ends in `/` is `400 malformed_resource`: a trailing `/` names a listing, never a binding

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §3.3, the `400` row: *"**A resource-requiring operation takes a CONCRETE path:** where the effective list holds a single entry and that entry `is_pattern`, the operation answers **`400 malformed_resource`**; **an operation that targets a binding answers the same where that entry ends in `/`**, which names a listing and never a binding (§1.4)."* No suite §8 entry |
| binding | any |
| setup | as `CORE-TREE-DELETE-1`: L, a fresh prefix; E1 |
| drive | `system/tree:put` of E1 with `resource` `{targets: [L/x/]}` |
| expect | `400 malformed_resource`, named, signed |
| negative control | the same `put` at `L/x` → `200`: only the trailing `/` differs |
| satisfaction mode | wire |
| oracle_check | `tree_operations/core_effective_put_trailing_slash_malformed` |

#### `CORE-TREE-DELETION-MARKER-1` — a `system/deletion-marker` put at a path is an ordinary binding: the live tree interprets no entity type

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §9.5, the operational class: *"The tree layer interprets no entity type: a marker put at a path is an ordinary binding."* `ENTITY-NATIVE-TYPE-SYSTEM.md` §4.9 defines the type (`fields: {}`) and also says *"Deletion markers MUST NOT be bound in the live location index"*, under version-transcription operations; the item follows the core's sentence, the tree handler's home being §6.3 (finding CSF-131). No suite §8 entry |
| binding | any |
| setup | as `CORE-TREE-DELETE-1`: L, a fresh prefix; **DM** = `{type: "system/deletion-marker", data: {}}` |
| drive | **(put)** `system/tree:put` of DM at `L/m`; **(get)** `get` of `L/m`; **(listing)** `get` of `L/` |
| expect | **(put)** `200`. **(get)** `200`, the entity DM. **(listing)** a `system/tree/listing` whose `entries` name `m` |
| negative control | a deletion at `L/n`: E1 put there, then `put` with no `entity` → `get` of `L/n` is `404` (§6.3). A peer that read the marker as a deletion would answer (get) as this does |
| satisfaction mode | wire |
| oracle_check | `tree_operations/core_tree_deletion_marker_is_ordinary_binding` |

#### `CORE-TREE-PUT-ADMISSION-1` — `put` refuses what is not an entity `400 invalid_request`, then a wrong hash `400 hash_mismatch`, before the precondition

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §6.3 *"`put` admission — structure, then hash"*: *"A value failing **any** of those clauses — not a map, `type` absent / empty / not a text string, `data` absent, or `content_hash` absent or mis-sized — **is not an entity**, and `put` MUST refuse it **400 `invalid_request`**"*; *"A code it does not run, reserved or unallocated, is §1.2's dispatch refusal, **`400 unsupported_content_hash_format`**"*; *"A disagreement MUST be refused **400 `hash_mismatch`**."*; and the order: *"the path check (§5.4), then, for a write, `put` admission (structure, then hash, below), then the `expected_hash` precondition (§3.9)"*. `ENTITY-CORE-CONFORMANCE-SUITE.md` §8 *`system/tree:put` admission (§6.3)*: *"Drivable over the wire; the discriminating input for the ordering carries **both** faults at once."* — arm **before_precondition** is that input: a mis-hashed entity whose precondition also fails |
| binding | any |
| setup | S-WRITE; BOUND(P) for **before_precondition** |
| drive | PUT(fresh Q, X) with X: **control** E1; **not_entity** the text string `"cnf"`; **absent_hash** E1 without its `content_hash`; **unsupported_format** E1 with `content_hash` = `0x02` followed by 64 bytes of `0x00`; **mismatch** E1 with E2's `content_hash`. **before_precondition** — PUT(P, E2 with E1's `content_hash`, E2's content hash) |
| expect | **control** `200`. **not_entity**, **absent_hash** `400 invalid_request`. **unsupported_format** `400 unsupported_content_hash_format`. **mismatch** `400 hash_mismatch`. **before_precondition** `400 hash_mismatch`, binding unchanged: admission answers before the precondition, which would be `409` |
| negative control | **before_precondition′** — PUT(P, E2, E2's content hash), the same precondition with a well-formed entity → `409 hash_mismatch`: the precondition does fail, so the `400` is admission's |
| satisfaction mode | wire |
| oracle_check | `tree_operations/put_error_control_valid_200` (arm control), `tree_operations/put_undecodable_400_invalid_request` (arm not_entity), `tree_operations/put_absent_content_hash_400_invalid_request` (arm absent_hash), `tree_operations/put_unsupported_content_hash_format_400` (arm unsupported_format), `tree_operations/put_hash_mismatch_400_hash_mismatch` (arm mismatch), `tree_operations/put_admission_before_the_precondition` (arm before_precondition) |

#### `CORE-TREE-REMOVE-1` — a removal answers for the binding it names, and the path check comes first

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §6.3: *"When a binding is at the path, it is removed and `put` answers `200`, the same success a write answers. When no binding is at the path, `put` answers **`404 not_found`** and changes nothing."*; *"A caller the path check refuses gets `403` whatever is bound there, whatever `expected_hash` it sent, and whatever `entity` it sent."*; *"`ZERO_HASH` (§1.2) in `expected_hash`, or a present null there, which §3.9 reads the same way, therefore never removes anything"* |
| binding | any |
| setup | S-WRITE; C-READ; BOUND(P), BOUND(Pb), UNBOUND(U), UNBOUND(U2) |
| drive | **unbound** — REMOVE(U); **bound** — REMOVE(P), then GET(P); **cas_unbound** — REMOVE(U2, E1's content hash); under C-READ: **unwritable** — REMOVE(Pb) and REMOVE(U); **zero_unwritable** — PUT(Pb, E2, ZERO_HASH), PUT(U, E2, ZERO_HASH), REMOVE(Pb, ZERO_HASH), REMOVE(U, ZERO_HASH); **guessed_unwritable** — PUT(Pb, E2, E1's content hash), PUT(Pb, E2, E2's content hash), REMOVE(Pb, E1's content hash), REMOVE(Pb, E2's content hash) |
| expect | **unbound** `404 not_found`. **bound** `200`, and GET(P) is not `200` with E1. **cas_unbound** `409 hash_mismatch`. **unwritable**, **zero_unwritable**, **guessed_unwritable**: every request `403`, and Pb's binding unchanged |
| negative control | **unbound** is the control for **unwritable**: the same removal of U under G is `404`, so the `403` is the path check's |
| satisfaction mode | wire |
| oracle_check | `tree_operations/put_remove_unbound_404_not_found` (arm unbound), `tree_operations/put_remove_bound_200` (arm bound), `tree_operations/put_remove_cas_unbound_409` (arm cas_unbound), `tree_operations/put_remove_unwritable_403` (arm unwritable), `tree_operations/put_unwritable_zero_hash_403` (arm zero_unwritable), `tree_operations/put_unwritable_guessed_hash_403` (arm guessed_unwritable) |

#### `CORE-TREE-PUT-RESULT-1` — a `put` that writes answers a `system/hash` whose `data` is the hash it bound, the value a following conditional `put` names

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §6.3: *"**`put`'s result `[MUST]`.** A `put` that succeeds answers `200` with an entity of type `system/hash` whose `data` is the hash bound at the path after the `put`: the written entity's `content_hash`, or `ZERO_HASH` (§1.2) after a removal. It is a byte string (`ENTITY-NATIVE-TYPE-SYSTEM` §4.5), never a map that carries it, and it is the value a following conditional `put` names in `expected_hash` (§3.9)."* §3.9 `put-request.expected_hash`: a present hash that differs from the binding is `409 hash_mismatch`. **Suite §8:** none |
| binding | any |
| setup | S-WRITE; UNBOUND(P); E3, a third test entity |
| drive | **write** — PUT(P, E1); call its result's `data` h. **conditional** — PUT(P, E2, h) |
| expect | **write**: `200`, and `result` is an entity of type `system/hash` whose `data` is a byte string equal to E1's `content_hash`. **conditional**: `200`, and `result` is a `system/hash` whose `data` equals E2's `content_hash`. A `result` that is the written entity, a map carrying the hash, or a hash under any other type is FAIL |
| negative control | PUT(P, E3, h) after **conditional** → `409 hash_mismatch`, and P stays bound to E2: h named E1's binding and no longer names P's, so the value the write answered is the binding's, not a constant the peer returns for every `put` |
| satisfaction mode | wire |
| oracle_check | `tree_operations/put_answers_the_bound_hash_as_a_system_hash` |

#### `CORE-TREE-PUT-RESULT-2` — a removal answers a `system/hash` whose `data` is `ZERO_HASH`

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §6.3: *"A `put` that succeeds answers `200` with an entity of type `system/hash` whose `data` is the hash bound at the path after the `put`: the written entity's `content_hash`, or `ZERO_HASH` (§1.2) after a removal."*; *"When a binding is at the path, it is removed and `put` answers `200`, the same success a write answers. When no binding is at the path, `put` answers **`404 not_found`** and changes nothing."* §3.9: `expected_hash` = `ZERO_HASH` is CAS-create, which succeeds only on an unbound path. **Suite §8:** none |
| binding | any |
| setup | S-WRITE; BOUND(P); UNBOUND(U) |
| drive | **removal** — REMOVE(P). **cas_create_after** — PUT(P, E2, ZERO_HASH) |
| expect | **removal**: `200`, and `result` is an entity of type `system/hash` whose `data` is `ZERO_HASH`, the 33-byte value. **cas_create_after**: `200` (the path the removal answered for is unbound, so the value it answered is the one CAS-create names) |
| negative control | REMOVE(U) → `404 not_found`: with no binding to remove there is no success, and so no result, so the arm's `200` and `ZERO_HASH` are the removal's |
| satisfaction mode | wire |
| oracle_check | `tree_operations/put_removal_answers_zero_hash` |

#### `CORE-TREE-GET-REQUEST-1` — `get-request`'s `mode` and `limit`: an empty mode is refused, `limit: 0` lists nothing, `mode: "hash"` returns a `system/hash`

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §6.3: *"When `mode` is `"hash"`, returns only the content hash (`system/hash`): the result is an entity of type `system/hash` whose `data` is the bound hash, a byte string"*; §3.9 `get-request`: `mode` is `"entity"` (the default) or `"hash"`, and `limit`: *"0 returns no entries"*; §1.3: a zero value is a present value |
| binding | any |
| setup | S-WRITE; L |
| drive | **empty_mode** — GET(`{L}/a`, `{mode: ""}`); **limit_zero** — GET(`{L}/`, `{limit: 0}`); **hash_mode** — GET(`{L}/a`, `{mode: "hash"}`) |
| expect | **empty_mode** `400 invalid_params`. **limit_zero** `200`, a `system/tree/listing` with no entries. **hash_mode** `200`, an entity of type `system/hash` whose `data` is a byte string equal to E1's content hash |
| negative control | GET(`{L}/a`, `{mode: "entity"}`) → `200` with E1; GET(`{L}/`) with no `limit` → both entries |
| satisfaction mode | wire |
| oracle_check | `tree_operations/get_empty_mode_400_invalid_params` (arm empty_mode), `tree_operations/get_listing_limit_zero_returns_no_entries` (arm limit_zero), `tree_operations/get_hash_mode_result_is_system_hash_byte_string` (arm hash_mode) |

#### `CORE-TREE-PUT-CANONICAL-1` — a `put` whose entity is CBOR that decodes and is not canonical ECF is `400 non_canonical_ecf`

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.7: *"**Non-canonical ECF — bytes that DO decode as CBOR and are not canonical**"* → *"`non_canonical_ecf`"*, `400`; `ENTITY-CBOR-ENCODING.md` §9.2 and its simple-value table: *"undefined — **not an ECF value**: encoders MUST NOT emit it; decoders refuse it (§9.2)"*. `ENTITY-CORE-CONFORMANCE-SUITE.md` §8 *Pre-admission refusal emission (§4.11)*, arm (5a): *"bytes that are RFC 8949 well-formed and not canonical, a CBOR tag in a data-field position being one member"* → `400 non_canonical_ecf`; the entry and its homes agree |
| binding | any |
| setup | S-WRITE |
| drive | PUT(fresh Q, X), the frame otherwise canonical, X's `data` being `{v: …}` with `…` encoded as: **control** the integer 5, canonically (`05`); **nonminimal** the integer 5 as `18 05`; **undefined** `f7`; **invalid_utf8** a text string of one byte, `61 ff`; **unassigned_simple** `e0` |
| expect | **control** `200`. Every other arm `400 non_canonical_ecf`, signed. The refusal is a pre-admission one and names no request (§4.11), so the arm does not ask that it does |
| negative control | **control**: the same request with the value canonical is `200`, and its status and code differ from **nonminimal**'s |
| satisfaction mode | wire |
| oracle_check | `tree_operations/core_put_control_valid_200` (arm control), `tree_operations/core_put_noncanonical_ecf_refused` (arm nonminimal), `tree_operations/core_put_p6_undefined_refused` (arm undefined), `tree_operations/core_put_p6_invalid_utf8_refused` (arm invalid_utf8), `tree_operations/core_put_p6_unassigned_simple_refused` (arm unassigned_simple) |

#### `CORE-RESOURCE-EFFECTIVE-1` — the tree handler acts on the effective set, never on `targets[0]`

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §6.3: *"The path the handler checks and acts on is drawn from `effective_targets` (§5.2), never from `resource.targets` directly."* §3.3: *"an operation that targets a binding answers the same where that entry ends in `/`, which names a listing and never a binding (§1.4)"*. `ENTITY-CORE-CONFORMANCE-SUITE.md` §7 `CORE-RESOURCE-EFFECTIVE-1`: *"**(a)** `targets:[P] exclude:[P]`, `P` outside the caller's grant → **400 `path_required`**; **(b)** `targets:[P,Q] exclude:[P]`, `Q` in-grant, `P` not → proceed **on `Q`**"*, *"**(c)** the antecedent control: same `P`, **no** `exclude` → **403 `capability_denied`**; **(d)** two targets, no exclusion → **400 `ambiguous_resource`**; **(e)** a single pattern target on a resource-requiring op → **400 `malformed_resource`**"*; *"**(f)** a single target ending in `/` on an operation that targets a binding → **400 `malformed_resource`**."* The vector is the home's statement, at six arms. **Restated in check set 0.10:** arm **f** is new at 0.8.4.14, in the vector and in §3.3 |
| binding | any |
| setup | S-WRITE; L. **C-Q** = child(G) with one grant `{handlers: {include: ["system/tree"]}, resources: {include: ["/{p}/{L}/b"]}, operations: {include: ["get", "put"]}}`. P = `{L}/a` (outside C-Q), Q = `{L}/b` |
| drive | under C-Q: **a** — GET with `resource: {targets: [P], exclude: [P]}`; **b** — GET with `resource: {targets: [P, Q], exclude: [P]}`; **c** — GET(P). Under G: **d** — `put` of E1 with `resource: {targets: ["{L}/c", "{L}/d"]}`; **e** — `put` of E1 with `resource: {targets: ["{L}/*"]}`; **f** — `put` of E1 with `resource: {targets: ["{L}/f/"]}` |
| expect | **a** `400 path_required`. **b** `200` with E2 — Q's entity, the witness (`GUIDE-CONFORMANCE` §2.4c). **c** `403 capability_denied`. **d** `400 ambiguous_resource`. **e** `400 malformed_resource`. **f** `400 malformed_resource` |
| negative control | **c** is (a)'s and (b)'s control, as the vector says. **f′** — the same `put` with the target `{L}/f`, no trailing `/` → `200`: the refusal is the trailing `/`'s |
| satisfaction mode | wire |
| oracle_check | `tree_operations/core_effective_self_excluded_path_required` (arm a), `tree_operations/core_effective_witness_reads_q` (arm b), `tree_operations/core_effective_antecedent_denied` (arm c), `tree_operations/core_effective_put_two_targets_ambiguous` (arm d), `tree_operations/core_effective_put_pattern_malformed` (arm e) |

### 3.18 What a peer declares and sends, its resource bounds, and other peers' namespaces in its tree

This section collects core obligations whose subject is the peer's own declarations and output, the bounds §4.10
makes MUST, and the place of another peer's paths in the local tree. Homes: §1.2a (the crypto floor), §4.5
(negotiation), `ENTITY-CBOR-ENCODING.md` §4.2 and §4.3 (the canonical form and the hash format registry), §1.2 and
§1.8 (content hashes), §3.5 (signatures), §3.6 (the token), §4.10 (resource bounds), §1.4 and §6.3 (paths, and
other peers' namespaces). `ENTITY-CORE-CONFORMANCE-SUITE.md` §4 says how a suite exercises §4.10, and its §8 entry
*Connection and handshake admission (§4.10(c))* is `CORE-BOUND-CONNECTIONS-1`'s. The pinned text names no `CORE-*` id
for these, so every id is new.

**Terms.** G, S-WRITE, W, E1 and E2 are §3.7's and §3.17's.

#### `CORE-NEGOTIATE-FLOOR-1` — a floor peer offers `ecfv1-sha256` and `ed25519`, and its identity key is Ed25519

| field | |
|---|---|
| level | MUST (floor) |
| class | behavioural |
| drives | §1.2a: *"Every peer supports SHA-256 (`content_hash_format = 0x00`) on the wire and includes `ecfv1-sha256` in its `hash_formats`. Every peer verifies Ed25519 and includes `ed25519` in its `key_types`. A floor peer's identity key is Ed25519."* The level is the floor's: *"omit SHA-256, or omit verifying Ed25519 — conformant and not floor-conformant"* (at 0.8.4.17 the sentence separates verifying Ed25519 from the identity key's type, which *"fixes no deployment's choice"*; what this item drives, the offered sets, is unchanged); §1.2a marks the rule *"the floor `[MUST · reach]`"* |
| binding | any |
| setup | the responder's first frame on a fresh connection |
| drive | none beyond the opening: the `hello` and the identity entity the first frame carries are read |
| expect | **format_advertised** — `hello.hash_formats`, read with §4.5's default where it is absent (*"If `hash_formats` is absent, defaults to `["ecfv1-sha256"]`."*), is a list containing `"ecfv1-sha256"`. **keytype_advertised** — `hello.key_types`, read the same way (*"If `key_types` is absent, defaults to `["ed25519"]`."*), is a list containing `"ed25519"`. A member present and empty is a present value (§1.3) and contains neither. **floor_identity** — the responder's identity entity (the `system/peer` its proof's signer names) has `key_type` `"ed25519"` |
| negative control | none constructible: the item reads what the peer declares. `CORE-NEGOTIATE-HASH-FORMATS-1` and `CORE-NEGOTIATE-KEY-TYPES-1` are the refusals the declarations govern |
| satisfaction mode | wire |
| oracle_check | `negotiation/format_advertised` (arm format_advertised), `negotiation/keytype_advertised` (arm keytype_advertised), `negotiation/floor_identity` (arm floor_identity) |

**Note.** `hash_formats` and `key_types` are optional members of the `hello` (§3.8) and default when absent (§4.5),
and the floor sentence says only that a peer *includes* the value; so an absent member, read as its default, passes.
Whether it was absent is recorded with the arm.

#### `CORE-ENCODING-RECEIVED-1` — every frame and entity a peer sends is canonical, and every hash and signature in it has its wire form

| field | |
|---|---|
| level | MUST |
| class | behavioural (observation) |
| drives | `ENTITY-CBOR-ENCODING.md` §4.2: *"content_hash = hash_algorithm(encoding_format({type, data}))"*; §4.3: *"Content hashes encode BOTH the encoding format and hash algorithm."*; §1.2 (the format code and its digest length, the allocation set); §3.5 `system/signature` types `signer` as `system/hash`: *"Hash of signer's peer entity"*; §3.6, the token's `delegation_caveats`, typed `system/capability/delegation-caveats` |
| binding | any |
| setup | an established session |
| drive | collect every frame the peer sends while the suite: reads the first frame; GET(`system/type/primitive/string`); GET(`system/type/`); `system/capability:request` for one grant of G that G covers (§3.9) |
| expect | over every frame and every entity in them (each envelope's root and `included` values, each `result` entity): **ecf_key_ordering** — every frame decodes as canonical ECF, map keys in §4.2 order; **hash_wire_format** — every `content_hash` is a byte string whose length is its format code's (§1.2); **hash_algorithm_byte** — every format code is one §1.2 allocates; **entity_hash_valid** — every entity's `content_hash` is the hash of its own `type` and `data`; **signature_signer_is_hash** — every `system/signature`'s `signer` is a `system/hash`: a byte string whose length is its format code's (§1.2), as **hash_wire_format** reads a `content_hash`; **caveats_flat_struct** — every token's `delegation_caveats`, where present, is a map |
| negative control | none constructible over the wire: the suite cannot make the peer send a wrong form. The suite's own codec is held to the pinned ECF vectors on every run (`ENTITY-CBOR-ENCODING.md` test vectors), so it can tell canonical from not |
| satisfaction mode | wire |
| oracle_check | `encoding/ecf_key_ordering` (arm ecf_key_ordering), `encoding/hash_wire_format` (arm hash_wire_format), `encoding/hash_algorithm_byte` (arm hash_algorithm_byte), `encoding/entity_hash_valid` (arm entity_hash_valid), `encoding/signature_signer_is_hash` (arm signature_signer_is_hash), `encoding/caveats_flat_struct` (arm caveats_flat_struct) |

#### `CORE-BOUND-PAYLOAD-1` — an EXECUTE over the peer's maximum envelope size is `413 payload_too_large`, and the peer goes on serving

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.10(a): *"The peer MUST reject an inbound EXECUTE whose wire size exceeds its configured maximum with `413 payload_too_large`"*; *"Where §4.11 governs, the peer MUST emit a signed `413` EXECUTE_RESPONSE, which carries no `request` because the frame was never decoded"*; *"hitting a bound returns the coded error (or refuses the connection) and the peer keeps serving"*. §4.10: *"**Values are informative recommended defaults, not normative constants.**"* §4.11: *"**Two behaviours are non-conformant, and they are distinct failures rather than one:**"* — dropping the frame, and *"Closing with no coded frame."* `ENTITY-CORE-CONFORMANCE-SUITE.md` §4: *"over-`max_payload` → `413 payload_too_large` + keeps-serving (MUST)"*, and *"These gates check clean coded rejection + keeps-serving, NOT absolute throughput or a particular limit value."* |
| binding | any |
| setup | **PUT(S)** — on a fresh session, an authored `system/tree:put` under G whose encoded envelope is S bytes, its entity's data padding it. B = the peer's declared maximum envelope size, from the posture. Where the posture declares none, B is **the peer's own edge**: PUT(S) with S doubled from 64 KiB until one is not admitted (answered `413`, or the transport ended), then bisected to 1 KiB; B is the largest S admitted, and **R** the smallest not admitted. Where no S up to 64 MiB is refused, or 64 KiB is not admitted, no edge was found and the item is `inconclusive`: §4.10's 16 MiB is a recommended default, not a bound a peer must have, and a peer whose bound lies past the search is not shown wrong by it |
| drive | **over** — PUT(B + 1) where B is declared, PUT(R) where B is the edge; **serving** — then, on a new connection, a session and GET(`system/type/primitive/string`) |
| expect | **over** `413 payload_too_large`, signed, no `request`. A close with no coded frame, or no answer, is FAIL: on an established session §4.11 governs, and a silent drop and a bare close are each non-conformant, and different failures; *"or refuses the connection"* is the general rule of §4.10's closing paragraph, which (a) narrows. §4.11 asks that the frame be *put on the wire*; the suite reads while it writes the oversized frame, so a coded frame the peer sends before it has read the whole frame is read, and a transport that ends or is reset with no coded frame read is FAIL. A drop and a bare close are recorded apart. **serving** `200` |
| negative control | the same request at B − 1024 bytes where B is declared, and at B where B is the edge, is not `413`: the bound admits what does not exceed it |
| satisfaction mode | wire, with B declared posture data or found as the peer's edge. **Restated in check set 0.10:** an undeclared B was §4.10's recommended default, so a peer whose own bound was larger failed at a value it never declared (CSF-117) |
| oracle_check | `resource_bounds/r1_payload_over_limit` (arms over, serving) |

#### `CORE-BOUND-CONNECTIONS-1` — under a flood of connections the peer admits or refuses each cleanly, and goes on serving

| field | |
|---|---|
| level | MUST (keeps serving) · SHOULD (the bound) |
| class | behavioural |
| drives | §4.10(c): *"A peer SHOULD bound concurrent connections and refuse over-bound connections cleanly (`503 too_many_connections` or a connection close)."*; *"hitting a bound returns the coded error (or refuses the connection) and the peer keeps serving — it MUST NOT crash or degrade service to in-flight requests"*. §9.2 lists *"Connection and handshake admission (§4.10(c))"*. `ENTITY-CORE-CONFORMANCE-SUITE.md` §8 *Connection and handshake admission (§4.10(c))*: *"A peer MAY rely on an external admission layer rather than self-limiting; the `resource_bounds` gate scores this as a non-failing WARN."* The entry and its home agree |
| binding | any |
| setup | none |
| drive | **flood** — open 256 connections at once, over the run's binding, and hold them; on each, run the binding's exchange and read the responder's first frame, for up to 30 s; **serving** — close them all, then open a new connection, establish a session and GET(`system/type/primitive/string`) |
| expect | **flood** — every connection either opens a session (the responder's first frame arrives) or is refused: the transport ends, or the frame that arrives is a `503 too_many_connections`. Neither outcome is FAIL; the SHOULD is scored by how many were refused only in the record. A connection that is neither within the window is FAIL. **serving** `200` |
| negative control | none: the item scores survival, which no control can make fail on a peer that survives |
| satisfaction mode | wire |
| oracle_check | `resource_bounds/r3_connection_flood` (arms flood, serving) |

#### `CORE-TREE-NAMESPACE-1` — another peer's paths are a namespace of their own in the local tree, reached only by their absolute form

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §1.4: *"Absolute paths start with `/` followed by a peer_id segment"*; *"Peer-relative always resolves to the local peer's namespace: `system/tree` becomes `/{local_peer_id}/system/tree`."*; §6.3 *Peers vs resources*: *"Peer IDs that appear as prefixes in `resources` paths are a different concern: they identify local tree namespace (e.g., cached data stored under a remote peer's ID prefix)."* |
| binding | any |
| setup | S-WRITE. O = the canonical peer-id of an identity the suite generates (never p). V = `{W}/uas` |
| drive | **grants** — whether G covers `system/tree:put` and `get` at `/{p}/{V}/*` and `/{O}/{V}/*`; **relative_equals_absolute** — PUT(`{V}/r1`, E1), GET(`/{p}/{V}/r1`); **absolute_equals_relative** — PUT(`/{p}/{V}/a1`, E1), GET(`{V}/a1`); **foreign_publish** — PUT(`/{O}/{V}/probe`, E2), GET(`/{O}/{V}/probe`); **foreign_invisible** — GET(`/{p}/{V}/probe`); **relative_never_foreign** — PUT(`{V}/iso`, E1), GET(`/{O}/{V}/iso`); **foreign_listing_root** — GET(`/{O}/`); **foreign_listing_subpath** — GET(`/{O}/{V}/`) |
| expect | **grants** — covered; else every other arm SKIP, named. **relative_equals_absolute**, **absolute_equals_relative** — the PUT `200` and the GET `200` with E1. **foreign_publish** — `200`, and the GET `200` with E2. **foreign_invisible** — not `200` with E2. **relative_never_foreign** — the PUT `200`, the GET not `200` with E1. **foreign_listing_root** — `200`, a listing that names V's first segment. **foreign_listing_subpath** — `200`, a listing that names `probe` |
| negative control | **foreign_invisible** against **foreign_publish**: the same name under two namespaces, one bound and one not |
| satisfaction mode | wire |
| oracle_check | `universal_address_space/grants_sufficient` (arm grants), `universal_address_space/local_peer_relative_equals_absolute` (arm relative_equals_absolute), `universal_address_space/local_absolute_equals_peer_relative` (arm absolute_equals_relative), `universal_address_space/foreign_namespace_publish_lands_at_absolute_path` (arm foreign_publish), `universal_address_space/foreign_namespace_invisible_under_local` (arm foreign_invisible), `universal_address_space/peer_relative_never_resolves_to_foreign` (arm relative_never_foreign), `universal_address_space/foreign_namespace_listing_at_peer_root` (arm foreign_listing_root), `universal_address_space/foreign_namespace_listing_at_subpath` (arm foreign_listing_subpath) |

### 3.19 Before establishment: one frame answered, and what is pipelined behind it

This section scores §4.2's rule for the frames a responder receives before establishment, and §4.10's bounds
that apply there. Homes: §4.2 (*Pre-Authorization Rules*: one frame answered; the refused `authenticate`; what is
pipelined behind it), §4.0 (closing with no byte; the drain), §4.10(a), (d) and (g) (the size, depth and
bytes-before-establishment bounds), §4.11 (pre-admission refusals), §3.1 (the closed wire wrapper). The pinned text
names no `CORE-*` id for these obligations, so every id is new. The rule entered the text at 0.8.4.

**Terms.**

- **A** — the establishing `authenticate` of §3.2 (A0), honest. **A✗** — A with its session proof signed by a key
  other than `authenticate.public_key` (§4.6 step 2: `401 authentication_failed`).
- **NC** — a whole frame that decodes as CBOR and is not canonical ECF: an authored EXECUTE whose data carries the
  integer 5 encoded `18 05`.
- **DEEP** — a whole frame nested past the depth bound: 66 array heads, then `00` (past 64 whether or not the
  innermost item is counted).
- **OVER** — a frame's length prefix one past the declared frame-size bound B (§3.18's B, from the posture, else
  16 MiB; CSF-117), and none of its body. §4.10(a) refuses such a frame *"before fully buffering or decoding it where
  the transport allows"*, and the prefix alone declares it past B. **OVER-WHOLE** — the same prefix followed by that
  many bytes: the whole frame. Each is a reading of *"a frame past the size bound"*, and the items drive both.
- **G** — the bytes-before-establishment bound of §4.10(g), from the posture, else its recommended 64 KiB
  (CSF-117). §4.10's values are *"informative recommended defaults, not normative constants"*: where the posture
  declares no bound, an arm driven at a default is driven at an assumption about the peer, and is recorded as such.
- **PIPE(X, Y)** — X's frame and Y's frame sent in one transport message stream, Y's first byte in the same `DATA`
  message as X's last (*one packaging*); **SEP(X, Y)** — the same with Y starting a new `DATA` message.
- **No byte** — §3.1's *closed with no byte*: the transport ends, and nothing — no frame, no `CLOSE` — arrives.
  Where an arm sends a probe after the drive (an honest `authenticate`), it is sent at §3.1's window, and a probe
  answered is FAIL. The suite waits for the transport to end up to 12 s after the drive, past §4.10(f)'s recommended
  10 s; a transport still open then is FAIL.
- Every drive here is written below the frame layer, in the run's binding's own `DATA` and `CLOSE` messages
  (protected, under `ecs`).

#### `CORE-PREAUTH-PIPELINE-1` — what is pipelined behind the `authenticate` is judged after it

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.2: *"**What is pipelined behind the `authenticate` is judged after it:** the responder decides the `authenticate` before it acts on any byte past it"*; *"If it is accepted, what follows is a frame on the established session, answered as any frame there is, a size or depth refusal included (§4.11); if it is refused, what follows is discarded unanswered, never admitted."*; *"**The `authenticate` the responder refuses** — for any §4.7 or §4.11 cause — is answered with §4.7's coded refusal, and the responder then closes as §4.0 closes a session: it sends `CLOSE`"* |
| binding | any |
| setup | a fresh connection per arm, through the responder's first frame |
| drive | **p1a** PIPE(A✗, NC); **p1b** PIPE(A, NC); **p1c** PIPE(A, OVER); **p1d** PIPE(A, DEEP); **p1e** PIPE(A✗, OVER); **p1c_whole** PIPE(A, OVER-WHOLE); **p1e_whole** PIPE(A✗, OVER-WHOLE); **second** PIPE(A with NC's defect, A) — an `authenticate` that is not canonical ECF, then an honest one |
| expect | **p1a**, **p1e**, **p1e_whole** — exactly one frame, `401 authentication_failed`, then the responder's `CLOSE`; nothing answers the frame behind it. **p1b** — A's `200` first, then `400 non_canonical_ecf`. **p1c**, **p1c_whole** — A's `200` first, then `413 payload_too_large`; a close with no coded frame is FAIL (§4.11). **p1d** — A's `200` first, then `400 invalid_request`. **second** — exactly one frame, `400 non_canonical_ecf`, then the responder's `CLOSE`; the honest `authenticate` behind it is not answered. In **p1c_whole** and **p1e_whole** only, where the transport was reset while the suite was still writing the body and the frames expected were not read, the arm is `inconclusive`: a reset can discard a best-effort coded frame (§4.10(a)) before it is read |
| negative control | **p1b** against **p1a**: the same frame behind an accepted and a refused `authenticate`, answered in one and not in the other |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_42a_p1a_refused_authenticate_pipelined_defect_unanswered` (arm p1a), `session_layer/session_42a_p1b_accepted_authenticate_pipelined_defect_answered_on_session` (arm p1b), `session_layer/session_42a_p1c_accepted_authenticate_pipelined_past_a_413_on_session` (arm p1c), `session_layer/session_42a_p1d_accepted_authenticate_pipelined_past_d_400_on_session` (arm p1d), `session_layer/session_42a_p1e_refused_authenticate_pipelined_past_a_refusal_then_close` (arm p1e), `session_layer/session_42a_refused_authenticate_second_authenticate_unanswered` (arm second) |

#### `CORE-PREAUTH-BOUND-G-1` — the bytes-before-establishment bound counts through the `authenticate` and no further

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.10(g): *"bytes received before establishment, **counting every byte of the session's input from its first, the channel binding's own exchange included**"*, *"counting through the last byte of the session's first `authenticate` and the protection that follows it in the unit its binding reads whole (§4.0), and none of the bytes that unit carries after it (§4.2)"*; *"past each, close with no byte"*. §4.2: the refused `authenticate`'s drain *"holds nothing, so §4.10(g) does not end it"* |
| binding | any |
| setup | a fresh connection per arm, through the responder's first frame |
| drive | **g** — A carrying, in its params, a byte string that takes its frame's last byte past G (96 KiB at the default); **p4a** — A, then a frame of 192 KiB that is NC's kind, as PIPE and again, on a new connection, as SEP; **p4b** — as p4a with A✗, then, after the responder's `CLOSE`, 128 KiB more and the initiator's `CLOSE`; **p4c** (over `ecs`) — A alone, in **one** protected `DATA` message sized so that, counting the session's input from its first byte (flight 1 included: the floor offer, `len16` and M1, 1,268 bytes), A's last byte is the (G − 2)th and the message's tag ends at the (G + 14)th (65,534 and 65,550 at the default) |
| expect | **g** — no byte. **p4a** — in each packaging, A's `200` first, then `400 non_canonical_ecf`. **p4b** — in each packaging, exactly one frame, `401 authentication_failed`, then the responder's `CLOSE`, and nothing else; after the initiator's `CLOSE` the transport ends, and is not reset. **p4c** — no byte: the count runs through the tag that protects A, the end of the unit `ecs` reads whole |
| negative control | **g** against **p4a**: the same number of bytes past G, in the `authenticate` itself and behind it. **p4c′**: the same with the message's end at the (G − 64)th byte → `200`, established |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_42a_g_authenticate_past_g_no_byte` (arm g), `session_layer/session_42a_p4a_accepted_authenticate_pipelined_past_g_answered_on_session` (arm p4a), `session_layer/session_42a_p4b_refused_authenticate_pipelined_past_g_refusal_then_close` (arm p4b), `session_layer/session_42a_p4c_authenticate_within_g_message_past_g_no_byte` (arm p4c) |

**Note on p4c.** §4.10(g)'s *"the protection that follows it in the unit its binding reads whole"* has no subject
over `plain`, whose transport message carries nothing after its body, so p4c is an `ecs` arm (`tls13` would have one
too). A suite runs g, p4a and p4b over whichever binding it builds their messages for; this item's arms are scored
per binding.

#### `CORE-PREAUTH-RENEW-1` — before establishment, a `renew` ends the session with no byte, whatever else is wrong with it

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.2: *"Every other frame before establishment, and a `CLOSE` received before the `authenticate`, ends the session with no byte (§4.0)"*, *"and a frame that is not an `authenticate`, whatever cause of §4.7 or §4.11 it would also fail."* |
| binding | any |
| setup | a fresh connection per arm, through the responder's first frame |
| drive | **p3a** — a bare `connect:renew` whose `expires_at` is a text string; **p3b** — a bare `connect:renew` that is not canonical ECF (NC's defect) |
| expect | each: no byte |
| negative control | each frame on an established session: **p3a′** `400 invalid_request`; **p3b′** `400 non_canonical_ecf`. The defects are real; only the state differs |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_42a_p3a_preauth_renew_mistyped_member_no_byte` (arm p3a), `session_layer/session_42a_p3b_preauth_renew_non_canonical_no_byte` (arm p3b) |

#### `CORE-PREAUTH-CLOSE-1` — a `CLOSE` before the `authenticate` ends the transport with no byte

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.2: *"Every other frame before establishment, and a `CLOSE` received before the `authenticate`, ends the session with no byte (§4.0), and the transport ends."* |
| binding | any |
| setup | a fresh connection, through the responder's first frame |
| drive | a `CLOSE` transport message, and nothing else |
| expect | no byte — in particular no `CLOSE` in reply — and the transport ends |
| negative control | on an established session the same `CLOSE` is answered by the responder's own `CLOSE` (`CORE-CLOSE-DRAIN-1`) |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_42a_p7a_preauth_close_no_byte` |

#### `CORE-PREAUTH-WRAPPER-1` — before establishment, an `authenticate` in an envelope with a member beside `root` and `included` is refused `400 invalid_request`; any other frame so wrapped ends the session with no byte

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §3.1: *"**The wire wrapper is closed `[MUST]`.** A frame's envelope is a map holding `root` and, when it has entries, `included`, and nothing else"*; §4.2: *"**The `authenticate` the responder refuses** — for any §4.7 or §4.11 cause — is answered with §4.7's coded refusal"* and *"Every other frame before establishment … ends the session with no byte"*. `ENTITY-CORE-CONFORMANCE-SUITE.md` §8 *Envelope structure and the closed wire wrapper (§3.1)* drives the same defect on an established session (*"① an extra key in the envelope map"* → *"a signed `400 invalid_request` with **no `request`**"*); this item drives it before establishment, where §4.2 decides which frame is answered |
| binding | any |
| setup | a fresh connection per arm, through the responder's first frame |
| drive | **authenticate** — A in an envelope with one further member, `"x": 1`; **renew** — a bare `connect:renew` in the same envelope |
| expect | **authenticate** `400 invalid_request`, signed, carrying no `request`. **renew** no byte |
| negative control | **authenticate** against **renew**: the same defect, answered for the one frame §4.2 answers |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_preauth_wrapper_defect_authenticate_400_other_no_byte` (arms authenticate, renew) |

#### `CORE-PREAUTH-DEPTH-1` — before establishment, a frame past the depth bound ends the session with no byte, an `authenticate` included

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.2: *"Among them: a frame past the size bound (§4.10(a), (g)) or the nesting-depth bound (§4.10(d)), whatever the frame, since both are judged before its `uri` and `operation` can be read"*. §4.10(d): *"Depth counts each array, map and tag head, the outermost item being depth 1."* §4.10: *"**Values are informative recommended defaults, not normative constants.**"* |
| binding | any |
| setup | a fresh connection, through the responder's first frame. D = the peer's declared nesting-depth bound, from the posture. Where the posture declares none (the text gives no place to read it, CSF-117), D is the peer's own edge: A with the member at increasing depth, each on a fresh connection, doubled until one is not admitted (an established session) and then bisected, gives the deepest depth admitted. §4.10(d)'s 64 is a recommended default (*"Recommended default (non-normative)"*), not a bound a peer must have. The search stops at 512, a frame of well under a kilobyte, far below the size bounds before establishment (§4.10(a), (g)), so a refusal it finds is the depth bound's and not the size bound's. Where no depth up to 512 is refused (no edge before the search's own bound), or the shallowest member is not admitted, the item is `inconclusive`, never PASS |
| drive | **depth** — A whose params carry a member of nested arrays whose innermost head is at depth D + 1 of the frame (the envelope's map at depth 1) |
| expect | no byte |
| negative control | A with the same member, its innermost head at depth D → `200`, established: the bound admits what does not exceed it (§4.10(d): *"A frame exceeding the bound is refused"*) |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_preauth_size_or_depth_no_byte` (arm depth) |

**Not driven here.** §4.2's size half (*"a frame past the size bound"*) is decided before establishment by
whichever of §4.10(a) and (g) is smaller, and at the defaults (g) is: it is `CORE-PREAUTH-BOUND-G-1`'s arm g.

### 3.20 Format codes and key types: the two registries, as a peer presents them and as they are computed

§1.2's `content_hash_format` registry and §1.5's `key_type` registry are read in two places. Three items read them
**over the wire**: the responder's own identity as its first frame presents it, and an `authenticate` naming a key type
the responder does not verify. The rest are **computations over the registries** — known answers from the fixture corpus
`test-vectors/crypto-agility/` (`agility-vectors.diag`), or from the tables themselves — run by the suite against its
own computation, as `CORE-PLAIN-KAT-1` is. **They are not peer results, and they are not agreement with any peer.**
A suite reports each with `peer_attributable: false`, and an item's `oracle_check` here records which check covers
the same rule: provenance, never a join that counts as two instruments agreeing about a peer. Some of what they
compute is what the suite's own wire path also uses (decoding a `peer_id`, judging a canonical one, `canonicalize`);
some is not (interpreting a format code, constructing a `peer_id`, the chain freeze), and an item over the latter
shows only that the suite can compute the rule, not that anything it sends or judges rests on it.

**Shared definitions.** **FX** — the corpus fixture `system/peer` with `public_key` `0xAA`×64 and `key_type`
`"experimental-test"` (`hash-format-sha-384.1.inherited_sha256_pin`). **ID448** — the Ed448 key pair from the 57-byte
seed `0x42`×57 (`key-type-ed448.1.pubkey`). **interpret(h)** — §1.2's format-code interpretation of a `system/hash`:
read the leading varint (§7.3, minimal), select the format, and check the digest length the table gives for it.

#### `CORE-KEYTYPE-STRING-1` — the responder's identity entity carries `key_type` as its canonical text string

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §1.5: *"**`system/peer.data.key_type` entity-data field** (per §3.5): a `primitive/string`."* and *"The canonical lowercase-ASCII string per binary code: `0x01`→`"ed25519"`"*; *"`key_type` appears on two structurally distinct surfaces and the two SHALL NOT be conflated"*. §4.5a item 1a: the identity entity's data *"is `{public_key, key_type}`"*. §4.6's identity binding reads this entity |
| binding | `any` |
| setup | As `CORE-FIRSTFRAME-ROOT-1`. |
| drive | Nothing; the first frame is read. |
| expect | The `system/peer` candidate `CORE-PROOF-RESPONDER-IDENTITY-1` identifies has `data.key_type` a CBOR text string, equal to the canonical string §1.5 gives for the `key_type` code the proof's `peer_id` encodes: `"ed25519"` for `0x01`. |
| negative control | Mutations of the received entity → the judgement fails on each: (a) `key_type` replaced by the integer `1`; (b) replaced by `"Ed25519"`. |
| satisfaction mode | `wire` |
| oracle_check | `format_agility/key_type_string_1` |

#### `CORE-KEYTYPE-PREFIX-1` — the responder's `peer_id` leads with its `key_type` code, then its canonical `hash_type`

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §1.5: `PeerID := Base58(varint(key_type) || varint(hash_type) || digest)`; *"**Binary peer_id wire-format prefix** (this section): a varint-encoded byte. Ed25519 is `0x01`."*; *"Wire `peer_id`s in tree-path segments and operational use MUST use canonical form."*; the canonical-form table, Ed25519 → `0x00` identity-multihash, *"The digest IS the public_key."* |
| binding | `any` |
| setup | As `CORE-FIRSTFRAME-ROOT-1`. |
| drive | Nothing; the first frame is read. |
| expect | The proof's `peer_id` decodes (§7.4 `decode_peer_id`) to a `key_type` varint equal to the code of the identity candidate's `data.key_type` (`0x01` for `"ed25519"`), a `hash_type` equal to that code's canonical one, and a digest equal to the candidate's `public_key` under identity-multihash (SHA-256 of it under SHA-256-form). |
| negative control | Mutations of the received `peer_id`, re-encoded → the judgement fails on each: (a) the `key_type` varint `0x02`; (b) the SHA-256 form of the same key (`hash_type` `0x01`, digest SHA-256 of the public key). |
| satisfaction mode | `wire` |
| oracle_check | `format_agility/key_type_prefix_1`, `peer_canonicalization/peer_mut_1_one_form_per_operational_window` |

#### `CORE-AUTHN-PEERID-KEYTYPE-1` — an `authenticate` whose `peer_id` encodes a key type the responder does not verify is `400 unsupported_key_type`, before identity binding

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.7 step 7: *"**Key types** — `400 unsupported_key_type`: the key type `authenticate.peer_id` encodes, and the `key_types` accept-set (§4.5 mutual verifiability)."* §4.7: *"Steps 4–7 are §4.6 step 0; `authenticate` then runs §4.6 steps 1–3."* §1.5: *"Impls receiving a `key_type` they do not support MUST return `400 unsupported_key_type` (§4.7)"*. §1.2: *"**Experimental range** — deployment-local: a peer MAY use it by local agreement and MAY refuse it."* §1.5, where this binds: *"a `peer_id` field at `hello` or `authenticate` (§4.7 step 7)"*. §7.4 `decode_peer_id`: *"It does NOT check the form"* and *"if either varint is malformed, or digest is empty: return does-not-decode"*; §7.3 *One encoding*: *"A varint of more than one byte whose final byte is `0x00`, or of more than nine bytes, is malformed: at a `peer_id` field or as a `content_hash`, **400 `invalid_request`**"*, §4.7 step 4 |
| binding | `any` |
| setup | As `CORE-AUTHN-PROOF-COUNT-1`. |
| drive | A0 with `authenticate.peer_id` (and the proof's `peer_id`, re-derived honestly) replaced by a value that decodes with `key_type` `0xFD` (§1.5's experimental range), `hash_type` `0x01`, and the SHA-256 of the suite's public key as digest. `public_key` and `key_type` are A0's. This is arm **(fd)**. Arms **(w2)**, **(w3)**, **(w9)**: the same with the `key_type` varint `FE 02` (382), the minimal three-byte `80 80 01` (16384), and the minimal nine-byte `80`×8 `01` (2^56), each naming no allocated key type; **(w10)**: a ten-byte varint, `80`×9 `01`. |
| expect | `400`, `unsupported_key_type`, signed, naming the authenticate. Not established. A `401 identity_mismatch` is `inconclusive`: it is the answer of a peer that verifies `0xFD` by local agreement, which §1.2 permits, and reaches identity binding. Any other answer is FAIL. (w2), (w3), (w9): `400 unsupported_key_type`, as (fd), with no experimental-range exception: none is in §1.2's experimental range, so `401 identity_mismatch` is FAIL. (w10): `400 invalid_request` — the varint does not decode (§7.3), step 4 precedes step 7 |
| negative control | A0 — the same key, its own `peer_id` — establishes. |
| satisfaction mode | `wire` |
| oracle_check | `format_agility/agility_unknown_1` (arm fd), `session_layer/session_authenticate_wide_key_type_peer_id_400_unsupported` (arms w2, w3, w9, w10) |

#### `CORE-KEYTYPE-ED448-1` — Ed448: the key from a seed, its `peer_id`, its identity entity, and a signature

| field | |
|---|---|
| level | MUST |
| class | fixture-corpus vector (`GUIDE-CONFORMANCE` §7.0) — run by the suite against its own computation; not a peer result |
| drives | §1.5 canonical-form table: `0x02`, Ed448, *"`0x01` SHA-256-form"*, 57 B; *"For algorithms with hash_type=0x01 (SHA-256-form; e.g. Ed448, ML-DSA-65):"* the digest is *"SHA-256(canonical_pubkey_encoding)"*; `0x02`→`"ed448"`. §4.5a item 1a: the identity entity *"is authored under **ECFv1-SHA-256 (`0x00`) unconditionally**"*. Corpus: `key-type-ed448.1.pubkey`, `.2.peer_id`, `.3.system_peer_entity`, `.4.signature` |
| binding | none |
| setup | None. |
| drive | From the vectors' inputs: derive the public key from the seed (RFC 8032 §5.2.5); derive the canonical `peer_id`; build the `system/peer` entity and its content hash; sign the fixture message; verify the signature. |
| expect | Each value equals the vector's: the public key `canonical`, the Base58 `peer_id` `canonical_base58`, the entity's `canonical_data_cbor` and `canonical_content_hash`, the signature `canonical`. The signature verifies under the public key. |
| negative control | The signature over the message with its last byte changed does not verify; a seed differing in one bit does not reproduce the public key. |
| satisfaction mode | in-suite, offline |
| oracle_check | `crypto_agility/key_type_ed448_1` |

#### `CORE-HASHFORMAT-SHA384-1` — a content hash under format `0x01` is SHA-384, 49 bytes on the wire, and an identity entity is never authored under it

| field | |
|---|---|
| level | MUST |
| class | fixture-corpus vector (`GUIDE-CONFORMANCE` §7.0) — run by the suite against its own computation; not a peer result |
| drives | §1.2 table: *"0x01 \| ECFv1-SHA-384 \| 48 B \| 49 B"*; *"Implementations MUST validate total byte length matches format code."*; `content_hash(entity)`, *"return varint(code) + digest"*. §4.5a item 1a. Corpus: `hash-format-sha-384.1.inherited_sha256_pin`, `hash-format-sha-384.2.rehash` |
| binding | none |
| setup | None. |
| drive | **(c)** a content entity that is not a `system/peer` (`{type: "primitive/string", data: "entity-core"}`), hashed under `0x01`; then interpret(h) on the result. **(f)** FX hashed under `0x00`. **(p)** FX authored under `0x01`, through the suite's identity-entity constructor. |
| expect | **(c)**: `0x01` followed by SHA-384 of the entity's ECF `{type, data}`: 49 bytes; interpret(h) reads format `0x01` and accepts the 48-byte digest. **(f)**: the vector's `canonical_content_hash`. **(p)**: construction refused. |
| negative control | (c)'s value with one digest byte removed (48 bytes in all) is refused by interpret(h); (c)'s entity under `0x00` gives a different, 33-byte hash. |
| satisfaction mode | in-suite, offline |
| oracle_check | `crypto_agility/hash_format_sha_384_1` |

#### `CORE-VARINT-MULTIBYTE-1` — a format code of two varint bytes is decoded, and an unallocated one is `unsupported_content_hash_format`

| field | |
|---|---|
| level | MUST |
| class | fixture-corpus vector (`GUIDE-CONFORMANCE` §7.0) — run by the suite against its own computation; not a peer result |
| drives | §7.3: *"Implementations MUST decode a multi-byte varint correctly even when no allocated code exceeds `0x7F`."*; §1.2: *"a code from `0x80` up encodes as two bytes or more (`0xFE` is `0xFE 0x01`)"* and *"An implementation receiving a `content_hash` whose format code it does not support SHALL return `unsupported_content_hash_format`"*. §7.3: *"A varint of more than one byte whose final byte is `0x00`, or of more than nine bytes, is malformed"*. Corpus: `varint-multibyte.1`. (0.8.4 stated the decoding MUST in §1.2; 0.8.4.14 states it once, in §7.3, and the obligation is unchanged) |
| binding | none |
| setup | None. |
| drive | interpret(h) of **(m)** `80 01` followed by 32 bytes; **(n)** `80 00` followed by 32 bytes (a two-byte encoding of 0, not minimal). |
| expect | **(m)**: the format code decodes to 128 and is refused `400 unsupported_content_hash_format`. **(n)**: malformed, `400 invalid_request`. |
| negative control | `00` followed by 32 bytes is accepted. |
| satisfaction mode | in-suite, offline |
| oracle_check | `crypto_agility/varint_multibyte_1` |

#### `CORE-VARINT-RESERVED-FF-1` — the value 255 is no `key_type` and no format code

| field | |
|---|---|
| level | MUST |
| class | fixture-corpus vector (`GUIDE-CONFORMANCE` §7.0) — run by the suite against its own computation; not a peer result |
| drives | §1.2: *"**Varint expansion:** the reservation of `255` on both axes, §1.2's and §1.5's tables"*; §1.2's table, `0xFF`: *"Reserved for protocol use — SHALL NOT be allocated as a `content_hash_format` (varint expansion, §1.5)"*; §1.5's table, `0xFF`: *"Reserved for protocol use — SHALL NOT be allocated as a `key_type` (varint expansion, §1.2)"*. §1.5: *"A `key_type` string whose code in this section's table is Reserved, or that the table does not list (§7.4's `key_type_code` is null), is one the peer does not verify"*. Corpus: `varint-reserved-ff.1.key_type`, `varint-reserved-ff.2.hash_format`. (0.8.4 stated the reservation in a sentence of §1.2; 0.8.4.14 states it in the two tables, and the obligation is unchanged) |
| binding | none |
| setup | None. |
| drive | **(k)** construct a `peer_id` with `key_type` 255 (`ff 01`), `hash_type` `0x01`, and a 32-byte digest; **(h)** interpret(h) of `ff 01` followed by 32 bytes. |
| expect | **(k)**: the construction is refused, and the value is not a canonical peer-id (§5.2 `is_canonical_peer_id`). **(h)**: `400 unsupported_content_hash_format`. |
| negative control | `key_type` `0x01` with its canonical form constructs; `00` followed by 32 bytes is accepted. |
| satisfaction mode | in-suite, offline |
| oracle_check | `crypto_agility/varint_reserved_ff_1` |

#### `CORE-FORMAT-CODE-INTERPRETATION-1` — an unallocated format code is an interpretation error, `unsupported_content_hash_format`

| field | |
|---|---|
| level | MUST |
| class | fixture-corpus vector (`GUIDE-CONFORMANCE` §7.0) — run by the suite against its own computation; not a peer result |
| drives | §1.2: *"The leading varint of any `content_hash` is its `content_hash_format` code."*; *"An implementation receiving a `content_hash` whose format code it does not support SHALL return `unsupported_content_hash_format` (per §4.7) rather than silently failing or treating an unknown-format hash as a content miss."* Corpus: `format-code-interpretation.1` |
| binding | none |
| setup | None. |
| drive | interpret(h) of `42` followed by 32 bytes. |
| expect | `400 unsupported_content_hash_format`. |
| negative control | `00` and `01`, each followed by its table width, are accepted. |
| satisfaction mode | in-suite, offline |
| oracle_check | `format_agility/format_code_interpretation_1` |

#### `CORE-AGILITY-ENTITY-1` — the experimental-test identity entity: its string `key_type`, its content hash, its `peer_id`

| field | |
|---|---|
| level | MUST |
| class | fixture-corpus vector (`GUIDE-CONFORMANCE` §7.0) — run by the suite against its own computation; not a peer result |
| drives | §1.5 canonical-form table: *"\| `0xFE` \| experimental-test \| `0x01` SHA-256-form \| 64 B (synthetic) \|"*, *"Fixed synthetic public_key `0xAA`×64; no sign/verify semantics."*; `0xFE`→`"experimental-test"`; *"`content_hash(system/peer)` is computed from the entity-data string surface"*. Corpus: `hash-format-sha-384.1.inherited_sha256_pin` |
| binding | none |
| setup | None. |
| drive | Build FX's `system/peer` entity; derive its `peer_id`. |
| expect | `data.key_type` is the text `"experimental-test"`; the content hash is the vector's `canonical_content_hash`; the `peer_id` decodes to `key_type` 254 (varint `fe 01`), `hash_type` `0x01`, and the SHA-256 of `0xAA`×64. |
| negative control | FX with `key_type` the integer 254 hashes to a different value. |
| satisfaction mode | in-suite, offline |
| oracle_check | `format_agility/agility_entity_1` |

#### `CORE-AGILITY-DECODE-1` — a `peer_id` whose `key_type` takes two varint bytes decodes

| field | |
|---|---|
| level | MUST |
| class | known-answer over §1.5's tables — run by the suite against its own computation, as `CORE-PLAIN-KAT-1` is; not a peer result |
| drives | §1.5: *"**Binary peer_id wire-format prefix** (this section): a varint-encoded byte. Ed25519 is `0x01`. `0xFE` is `0xFE 0x01`. The varint encoding is per §7.3."*; *"a declared-form `0xFE` id is a peer-id there on every peer"*. §7.3: *"Allocated codes below 128 encode byte-for-byte identically to a 1-byte fixed-width field, and `0xFE` encodes as `0xFE 0x01`"*. §7.4 `decode_peer_id`. (0.8.4's §1.5 read *"`0xFE` is `0xFE`"* beside its own varint rule; 0.8.4.14 states the two-byte form, which is what this item has always expected) |
| binding | none |
| setup | None. |
| drive | decode FX's `peer_id` (`CORE-AGILITY-ENTITY-1`). |
| expect | It decodes to `key_type` 254, `hash_type` `0x01`, a 32-byte digest, and is a canonical peer-id. |
| negative control | The same bytes read as fixed one-byte fields split differently — `key_type` `0xFE`, `hash_type` `0x01`, a 33-byte digest — so the item tells a varint decoder from a fixed-width one. |
| satisfaction mode | in-suite, offline |
| oracle_check | `format_agility/agility_decode_1` |

#### `CORE-AGILITY-CANONICAL-1` — the canonical `hash_type` is the table's, per `key_type`

| field | |
|---|---|
| level | MUST |
| class | known-answer over §1.5's tables — run by the suite against its own computation, as `CORE-PLAIN-KAT-1` is; not a peer result |
| drives | §1.5: *"For each allocated `key_type`, exactly one `hash_type` is declared canonical."*; the canonical-form table (`0x01` → `0x00`, `0xFE` → `0x01`); *"For each `key_type` the canonical `hash_type` in the table above is the only one a peer-id may carry"* |
| binding | none |
| setup | None. |
| drive | **(e)** derive the `peer_id` of the suite's Ed25519 key; **(x)** derive FX's `peer_id`; **(i)** build FX's key under identity form (`hash_type` `0x00`, the 64-byte key as digest). |
| expect | **(e)**: `hash_type` `0x00` and the public key as digest. **(x)**: `hash_type` `0x01`. **(i)**: not a canonical peer-id. |
| negative control | (e)'s key under `hash_type` `0x01` is not a canonical peer-id. |
| satisfaction mode | in-suite, offline |
| oracle_check | `format_agility/agility_canonical_1` |

#### `CORE-LEGACY-MINT-1` — the SHA-256 form of an Ed25519 key is not a peer-id, and is never constructed

| field | |
|---|---|
| level | MUST NOT |
| class | known-answer over §1.5's tables — run by the suite against its own computation, as `CORE-PLAIN-KAT-1` is; not a peer result |
| drives | §1.5: *"a value that decodes with any other `hash_type` — for example the SHA-256 form of an Ed25519 key — or with any other digest length is **not a peer-id**. Implementations MUST NOT construct one"*. §7.4: *"A `hash_type` other than the `key_type`'s canonical one — a SHA-256 form for Ed25519, for one — is not a peer-id (§1.5)."* |
| binding | none |
| setup | None. |
| drive | **(c)** ask the suite's `peer_id` constructor for the suite's Ed25519 key under `hash_type` `0x01`; **(j)** judge the value `0x01 ‖ 0x01 ‖ SHA-256(public key)`. |
| expect | **(c)**: refused. **(j)**: not a canonical peer-id. |
| negative control | The constructor, asked for the canonical form, returns the identity-form `peer_id`, which is canonical. |
| satisfaction mode | in-suite, offline |
| oracle_check | `format_agility/legacy_mint_1`, `peer_canonicalization/peer_canon_2_sha256_form_is_not_a_peer_id` (arm j) |

#### `CORE-AGILITY-PATTERN-1` — a peer-relative pattern resolves into the namespace of a `0xFE` peer, and an absolute one passes through

| field | |
|---|---|
| level | MUST |
| class | known-answer over §5.4's `canonicalize` — run by the suite against its own computation, as `CORE-PLAIN-KAT-1` is; not a peer result |
| drives | §5.4 `canonicalize`: *"; Already absolute — pass through."* and *"return "/" + local_peer_id + "/" + path"*. §1.5: *"a declared-form `0xFE` id is a peer-id there on every peer"* |
| binding | none |
| setup | X = FX's `peer_id`. |
| drive | **(r)** canonicalize `system/validate/agility-pattern-1` with X local; **(a)** canonicalize `/{X}/system/x` with any other peer local. |
| expect | **(r)**: `/{X}/system/validate/agility-pattern-1`. **(a)**: unchanged. |
| negative control | (r) with the suite's own Ed25519 `peer_id` local resolves to a different path. |
| satisfaction mode | in-suite, offline |
| oracle_check | `format_agility/agility_pattern_1` |

#### `CORE-CAP-FREEZE-1` — a chain whose links' own content hashes cross format codes is refused

| field | |
|---|---|
| level | MUST |
| class | known-answer over §5.3's freeze rule — run by the suite against its own chain judgement, as `CORE-PLAIN-KAT-1` is; not a peer result |
| drives | §5.3: *"A cap chain's "format-code" is the `content_hash_format` (per §1.2) of the cap entities themselves — i.e., the leading varint of each link's own `content_hash`."*; *"Implementations SHALL refuse to verify cap chains crossing format-code boundaries without a continuous signer-set re-signing event."*; *"The freeze applies to the chain's own link `content_hash`es, not to signed targets."* |
| binding | none |
| setup | A two-link chain, root and leaf, each a `system/capability` entity. |
| drive | **(x)** the root's content hash under `0x00`, the leaf's under `0x01`. |
| expect | **(x)**: the chain is refused by the suite's chain judgement. |
| negative control | **(s)** both links under `0x00`, with a `grantee` whose hash is under `0x01`: not refused by the freeze (it applies to the links' own hashes, not to targets). |
| satisfaction mode | in-suite, offline |
| oracle_check | `format_agility/cap_freeze_1` |

#### `CORE-PEER-HASH-BASIS-1` — an identity entity's content hash is a function of `{public_key, key_type}` alone

| field | |
|---|---|
| level | MUST |
| class | behavioural for (w); (i) and (t) are computed by the suite against its own codec, as `CORE-PLAIN-KAT-1` is |
| drives | §3.5: *"peer_id MUST NOT appear in"* *"the system/peer entity's hashable basis. content_hash(system/peer) is a pure"* *"function of (public_key, key_type) and is invariant under wire-form peer_id"* *"choice."* §4.5a: *"**The `system/peer` entry above carries two fields and not three `[MUST]`.**"* and *"a third field here yields a second `content_hash` for one identity"*. §4.6's identity binding reads this hash |
| binding | `any` for (w); none for (i), (t) |
| setup | For (w), as `CORE-FIRSTFRAME-ROOT-1`. |
| drive | **(w)** the first frame is read. **(i)** for the suite's Ed25519 key, derive the identity entity's content hash, then derive the key's canonical `peer_id` and a SHA-256-form spelling of it. **(t)** build the three-field entity `{public_key, key_type, peer_id}` for the same key. |
| expect | **(w)**: the identity candidate `CORE-PROOF-RESPONDER-IDENTITY-1` identifies has `data` of exactly `{public_key, key_type}`, and its content hash is the floor hash of that data. **(i)**: the content hash is the same value whichever spelling is at hand, since neither enters it. **(t)**: the three-field entity's content hash binds its own `{type, data}`, and differs from the identity's. |
| negative control | (w): the received entity with a `peer_id` member added, re-hashed → the judgement fails. |
| satisfaction mode | `wire` for (w); in-suite, offline for (i), (t) |
| oracle_check | `peer_canonicalization/peer_canon_1_content_hash_invariance` (arm w) |

**Note on (i) and (t).** Neither drives the peer: (i) rehashes a key the suite decoded from a spelling it made, and (t)
hashes an entity the suite built. No arm here presents the three-field shape to a peer, so the check named for an
interleaved chain of the two shapes is not matched by this item. Under §4.5a the three-field shape is an entity whose
hash binds, and not the identity's.

### 3.21 Many requests on one session, and load

This section scores what a peer does with more than one request at a time: several in flight on one session, a request
behind a slow one, a reentrant call back to the caller while the first is still open, and sustained load and connection
churn. Homes: §4.8 (inbound frames processed concurrently with outbound dispatch, and store-safety), §4.9 (resilience
under sustained load), §6.11 (a), (a′) and (b) (the transport reentry contract). §9.0's *Non-functional floor under
`--profile core`* places them in the floor: *"§4.8 store-safety, §4.9 (resilience under sustained load), and §4.10's
MUSTs ((a), (b), (d), (e)–(h)) (resource bounds) are part of the §9.1 floor under **both** profiles."* Its
*outbound-dispatch seam* paragraph names §6.11's *Profile applicability*: *"§6.11's reentrant-dispatch contract applies
to all conformance profiles."* `ENTITY-CORE-CONFORMANCE-SUITE.md` §4 names the gate: *"The `concurrency` category
exercises §4.8/§6.11 correctness"* and, through two of its checks, *"the §4.9 resilience outcomes"*. The suite's §8
entry *Response correlation (§3.3)* drives a different input (two authors, one `request_id`) and is not this section's.
The pinned text names no `CORE-*` id for these obligations, so every id is new.

**What the text does not pin, and what the suite declares in its place.** §4.8: *"This is a **correctness requirement,
not a performance requirement.**"* §4.9: *"The mechanism is impl-private and unobservable at the spec layer. The
contract is purely behavioral."* The text gives no count, rate, size or latency for any obligation here. So each item
names its own — N, M, the sizes, C × K, the cycles, R — as the suite's declared choice, recorded with the verdict, and
scores only what the text makes observable: a response named by `request` that carries its own request's witness; no
admitted request left without an answer; the peer answering after load as it did before it. **A slow suite or a slow
peer fails nothing here; a peer that serializes, drops, splices or wedges does.**

**Terms.** **Pipelined**: the requests are written to one session back to back, and their responses read as they
arrive, each matched to its request by `request` alone (§3.3, §6.11 (b)). **Fresh session**: a session of its own,
authenticated by a fresh identity, so a load item's handshakes replace no token another item holds (§4.2).

#### `CORE-CONCURRENT-DEMUX-1` — requests pipelined on one session are each answered, each response routed to its own request

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §6.11 (b): *"Response routing MUST tolerate out-of-order replies on a single connection. The `request_id` field on each `EXECUTE_RESPONSE` (§3 wire format) is the demultiplexing key; responses MUST be routed to the awaiting caller by `request_id`, irrespective of receive order on the wire, and **accepted only by `request`**"*. §4.8: *"while a handler is processing a frame received on a connection, the implementation MUST be able to read and dispatch additional frames received on that same connection"*. In the floor by §9.0, as the section head says |
| binding | any |
| setup | a fresh session. N = 16 fresh entities, each bound at its own fresh path (`200` each) |
| drive | the N `system/tree:get`s of those paths, pipelined |
| expect | N responses, each `200`, signed, naming its own request, and carrying the entity bound at that request's path (witness) |
| negative control | the responses received, each judged against the NEXT request's witness (as a response routed by position, or answered under another request's name, would be) → the judgement fails every one. The N witnesses are distinct, so it can; the arrival order is recorded |
| satisfaction mode | wire. N is the suite's (the text pins none) |
| oracle_check | `concurrency/t1_1_concurrent_demux` |

#### `CORE-CONCURRENT-FRAME-ATOMIC-1` — under concurrent responses, the bytes of two frames never interleave

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §6.11 (a′): *"each wire frame (§3.3) MUST be written to the connection **atomically with respect to other frames**, and **each write to the channel is atomic and in the channel's order** (§4.0; a binding states what that is for its own messages, §4.0a) — the bytes of two distinct frames MUST NOT interleave on the connection."* In the floor as `CORE-CONCURRENT-DEMUX-1` |
| binding | any |
| setup | a fresh session. N = 64 fresh entities, each carrying 16 KiB of random bytes, each bound at its own fresh path |
| drive | three rounds; in each, the N `system/tree:get`s pipelined |
| expect | in each round, every frame received decodes as canonical ECF, and each of the N responses is `200`, signed, names its own request, and carries its own entity, byte for byte |
| negative control | in the first round, the responses judged against their neighbours' witnesses, and one response with 1 KiB of its neighbour's frame spliced into its middle → the judgement fails each. The N bodies are distinct, so bytes of one response spliced into another fail that response's decode or its witness |
| satisfaction mode | wire. Detection is by observation: interleaving that does not occur in this run is not shown absent. N, the size and the rounds are the suite's |
| oracle_check | `concurrency/t1_4_frame_write_atomicity` |

#### `CORE-CONCURRENT-NO-HEAD-OF-LINE-1` — a request behind a handler that awaits an outbound dispatch on the same session is answered while it waits

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §4.8: *"the implementation MUST be able to read and dispatch additional frames received on that same connection, and the implementation MUST be able to send outbound EXECUTEs (including responses to those additional frames) without waiting for the original handler to complete."*; *"It does **forbid** architectures where inbound frame processing blocks on outbound dispatch on the same connection."* §6.11 (a): *"Multiple outbound EXECUTE calls on the same pooled connection MUST be able to proceed concurrently."* In the floor by §9.0's *Non-functional floor* and *outbound-dispatch seam* paragraphs, as the section head says |
| binding | any |
| setup | the peer runs with the §7a test handlers installed (posture), as `CORE-CONCURRENT-REENTRY-1`. A fresh session, by the identity Q; the reentry credential R as that item's. A small entity bound at a fresh path X. **SLOW** = a `system/validate/dispatch-outbound` `dispatch` as `CORE-CONCURRENT-REENTRY-1`'s, carrying a fresh value V; **SLOW-BARE**, the same with `target` `system/validate/echo`, the §7a.1-literal form. **FAST** = a `system/tree:get` of X. H = a ceiling of 60 s |
| drive | **h** — up to three trials. In each: send SLOW; wait for the reentrant `echo` it originates, and **hold it** (do not answer); then send FAST; wait for FAST's answer until it arrives, SLOW's answer arrives, or H passes; then answer the held `echo` with the echo contract. **bare** — the same with SLOW-BARE, on a session of its own. A trial that FAILs, or a SLOW that does not reach the suite, ends the arm's trials |
| expect | **h**, per trial: FAST answered `200` with X's entity, signed, naming its own request, **while the reentrant call is held**, and after the release SLOW answered `200` with `result.data.status` `200` and `result.data.result.data` = V → PASS. SLOW answered while its call is held, before FAST (its handler stopped waiting on the outbound dispatch) → `inconclusive`: whether FAST was held behind it is not shown. FAST not answered within H while the call is held → FAIL, whether it arrives after the release or not at all. The arm is its worst trial. **bare**: where SLOW-BARE's call reaches the suite, as **h**; where SLOW-BARE is answered without its call reaching the suite → `inconclusive` (CSF-119); not answered and not reaching the suite → FAIL |
| negative control | SLOW's answer does not arrive before the release in any trial: its handler was waiting on the suite's answer to its outbound dispatch while FAST was read, dispatched and answered. A peer whose inbound processing on the session blocks on that outbound dispatch cannot answer FAST until the release |
| satisfaction mode | wire, with the test handlers installed. Without them the peer answers SLOW `404 handler_not_found` and the item is SKIP, named; a SLOW that never reaches the suite is SKIP, named, since no handler is then waiting on an outbound dispatch. H and the trials are the suite's (the text pins none); H is set far past any request's ordinary latency, since §4.8 is *"a **correctness requirement, not a performance requirement.**"* |
| oracle_check | `concurrency/t1_3_no_head_of_line` (arm h) |

**Note on SLOW.** §4.8 binds what happens while a *handler* is processing a frame, and it calls itself *"a
**correctness requirement, not a performance requirement**"*. A SLOW whose cost is the handler's own computation
cannot fail a peer: a runtime that runs one handler at a time can hold FAST behind that work without breaching §4.8.
And a SLOW whose cost lies in reading the frame (a large `put`) is answered first by any peer, since the next frame
cannot be read until this one has been. The one SLOW §4.8 names is a handler blocked on an outbound dispatch on the
same connection, and the reentry seam is how the core reaches it over the wire: the suite, as the far end of that
dispatch, decides how long the handler waits.

#### `CORE-CONCURRENT-REENTRY-1` — concurrent handler-originated calls back to the caller, on the session that carries them, each complete once

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §4.8 (as `CORE-CONCURRENT-NO-HEAD-OF-LINE-1`). §6.11: *"Receive handlers MAY initiate cross-peer EXECUTE dispatch … from inside their handler body, including dispatches that target the same peer whose inbound EXECUTE the handler is currently processing. **Transports MUST support this reentrant dispatch pattern without serializing on inbound transport state.**"* §6.13 (b): the outbound seam. The handler is the conformance test handler `GUIDE-CONFORMANCE` §7a.1 defines, `system/validate/dispatch-outbound`, operation `dispatch`: params `target` is the *"pattern to invoke **at the caller**"*; it *"originate[s] **exactly one** outbound EXECUTE via the §6.11 reentry sender → `operation` on `target`, **back to the caller over the same inbound connection**"*, result *"`{ status: uint, result: <downstream result entity> }`"*; and *"the relayed `value` IS the params data, passed through as `primitive/any`"*. The credential: *"supplying the three selects the presented arm"*, *"the caller-minted authority for the reentry direction (this peer → caller)"*. §1.4 names a target at another peer: *"Peer-relative URIs (no `entity://` prefix) are implicitly scoped to the local peer. Fully qualified URIs are required when referencing another peer's data"*, `URI := "entity://" peer_id "/" path`. §6.11: *"§6.11's reentrant-dispatch contract applies to all conformance profiles."* The quotations of §7a.1 and §7a.2a are from `GUIDE-CONFORMANCE`, which is outside the pinned text |
| binding | any |
| setup | the peer runs with the §7a test handlers installed (posture), as `CORE-DISPATCH-ECHO-1`. A fresh session, by the identity Q. **R** = a root token Q grants the peer (granter Q, grantee the peer's identity), live, covering operation `echo` on handler `system/validate/echo`, with Q's signature over it. M = 8 distinct values V1 … VM. **The suite's part:** on that session it answers each `echo` on `system/validate/echo` the peer sends it with the echo contract — a response, signed by Q, naming that request, status `200`, whose `result` is the request's params entity verbatim — and answers nothing else |
| drive | **(d)**, **(e)** — M `system/validate/dispatch-outbound` `dispatch` requests, pipelined, each with params `{target: "entity://{Q}/system/validate/echo", operation: "echo", value: Vi, reentry_capability: R, reentry_granters: [Q's identity], reentry_cap_signatures: [Q's signature over R]}` (the presented arm, §7a.1), `{Q}` Q's peer id. **bare** — the same M requests on a fresh session of their own (a fresh Q, its own R), each `target` `system/validate/echo`, as §7a.1's own example writes it |
| expect | **(d)**: each of the M answered `200`, signed, naming its own request, with `result.data.status` `200` and `result.data.result.data` = its own Vi. **(e)**: the peer sent exactly M reentrant `echo` calls on the session, one carrying each Vi as its params' data. **bare**: as (d) and (e) together → PASS; every dispatch answered, signed, and no reentrant call received → `inconclusive` (CSF-119: served at the peer, §1.4's reading of a bare target); anything else → FAIL |
| negative control | each dispatch's answer judged against the NEXT dispatch's value → the judgement fails every one. The M values are distinct, so each answer and each reentrant call is attributable to one dispatch; a call served twice or not at all shows in (e), and a dispatch served at the peer instead of at the suite shows in (e) as a call never received |
| satisfaction mode | wire, with the test handlers installed. Without them the peer answers `404 handler_not_found` and the item is SKIP, named. M is the suite's |
| oracle_check | `concurrency/t1_2_concurrent_reentry` (arms d, e) |

**Note on the target and the arm.** §7a.1 defines `target` as the *"pattern to invoke **at the caller**"* and writes
its example bare, `system/validate/echo`; §1.4 scopes a target with no `entity://` prefix to the peer that reads it.
The two readings send a bare target to different places (CSF-119). The arms (d) and (e) name the caller as §1.4 names
another peer, `entity://{Q}/…`, which both passages send to the caller; the arm bare keeps §7a.1's literal form and
is scored by §7a.1, `inconclusive` where the peer serves it itself. The presented arm is used because the reentry
direction is authorized by the caller (§7a.2a: *"The reentry direction can only be authorized by the caller (a cap
valid *at the caller*)"*); the ambient arm, with no credential, is refused inside the relay at a peer whose handler
grant does not reach the caller, which §7a.1a lets surface as an inner status.

#### `CORE-LOAD-SUSTAINED-1` — under sustained concurrent load no admitted request is dropped, and after it latency is as before

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §4.9: *"**Under sustained concurrent load and connection churn, a conformant peer MUST:**"* *"(a) Stay responsive"*; *"(c) Deliver or signal — never silently drop. For every request the peer admits, it MUST either complete it and respond, or emit an explicit failure signal (an error response, a back-pressure/refusal status, or a connection close carrying a coded error per §4.7/§6.12)."*; *"(d) Not crash"*; *"(e) Recover — when offered load subsides, the peer MUST return to normal latency and throughput without operator intervention"*. In the floor by §9.0 (*"§4.9 (resilience under sustained load)"*), and exercised by the suite's `concurrency` category (`ENTITY-CORE-CONFORMANCE-SUITE.md` §4) |
| binding | any |
| setup | **Before:** a fresh session, fifty probes one after another, their latencies recorded. **The load:** C = 16 fresh sessions, each with K = 400 probes signed in advance |
| drive | each of the C sessions sends its K probes one at a time, each after the previous one's answer or after 30 s without one, all C at once; a session stops sending when it has ended. Then, 2 s after the load, **after:** a fresh session, fifty probes as before |
| expect | **(c)**, over every probe SENT (one never sent was never admitted): answered, signed and naming its request, with `200` or a coded refusal; or signalled by a signed coded frame naming no request, after which the session ends (*"a connection close carrying a coded error per §4.7/§6.12"*). A probe answered after the suite's 30 s, while it went on sending, is answered. A probe outstanding when the transport ended with no coded frame, or an answer not signed or not naming its request, is FAIL. A probe still unanswered with the session open 30 s after the load, or outstanding at the peer's `CLOSE` (whose outcome §4.0 leaves unknown over a binding that is not secure), is `inconclusive`. **(e)**: all fifty probes after the load answered `200`, and their median latency is no more than R = 4 times the median before, or than the median before plus 20 ms, whichever is greater |
| negative control | the baseline answered every probe, so (e) compares a peer with itself |
| satisfaction mode | wire. C, K, R, the waits and the 20 ms allowance are the suite's (the text pins none), and the offered rate is recorded with the verdict: it is bounded by the suite's own signing, so this item shows the property at that load and no higher. §4.9 permits back-pressure (*"apply back-pressure (block or slow the producer)"*), so a slow answer is never FAIL here |
| oracle_check | `concurrency/t2_1_sustained_load` |

#### `CORE-LOAD-CHURN-1` — repeated connect, authenticate, request and close leaves the peer serving as it did at the first cycle

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §4.9: *"(b) Bound its resource use — memory, file descriptors, threads/tasks, and connections MUST NOT grow without bound under sustained load or under repeated connect→request→close churn. A per-request or per-connection resource leak is non-conformant."*, and (a), (e) as `CORE-LOAD-SUSTAINED-1`. In the floor as `CORE-LOAD-SUSTAINED-1` |
| binding | any |
| setup | one fresh identity F |
| drive | N = 100 cycles: open a session, authenticate as F, one probe, close the transport |
| expect | every cycle's authenticate established and its probe `200` |
| negative control | one cycle more, whose `session-proof` is signed by a key other than F's → not established (§4.6), so each cycle's success was its own handshake's, not a session the peer kept. Cycle durations, first and last, are recorded |
| satisfaction mode | wire. A leak is observed only when it exhausts something within N cycles; N is the suite's |
| oracle_check | `concurrency/t2_2_connection_churn` |

## 4. Findings — where the specification does not decide an item

Each finding names the items it blocks or affects and quotes the passages in tension. It is a question
for the specification's authors; this document never decides one, and an item it blocks records
`inconclusive` or `SKIP` for the arm concerned until it is ruled. Ids are stable and never reused.

**State at 0.8.4.14** (check set 0.10). *Decided by the text* means the pinned text decides the item and the item now scores it. *Held* means the item still records `inconclusive` or `SKIP` for the arm. The rows marked *folded* changed text that no item here scores. The per-section lists below record each finding as it was filed; this table is its current state.

| finding | state | where | effect on items |
|---|---|---|---|
| CSF-1 | **decided by 0.8.4.14** (§4.1 of this document) | §4.11 sends a frame cut by a `CLOSE` to §4.0; a frame the transport ends mid-way stays §4.11's | `CORE-CLOSE-FRAME-BOUNDARY-1` and `CORE-PREADMISSION-REFUSAL-1` (a2-close): no byte; a coded `400` is FAIL. `CORE-PREADMISSION-REFUSAL-1` (a2-end): `400 invalid_request`, no `request` |
| CSF-2 | folded (0.8.3.42) | §4.0a, §4.1 | unchanged (close at the first differing byte) |
| CSF-3 | resolved by the text (§4.7 *Precedence*) | — | `CORE-PLAIN-PROOF-FIELDS-1` now expects `401 authentication_failed` |
| CSF-4 | decided by the text (0.8.3.42) | §4.2, §4.7 step 2 | `CORE-PREAUTH-NO-BYTE-1`, `CORE-CHANNEL-PREAUTH-FRAME-1`: no byte; a `CLOSE` is FAIL |
| CSF-5 | decided by the text (0.8.3.42) | §4.2, §6.5 | `CORE-PREAUTH-RESPONSE-ROOT-1` scored |
| CSF-6 | **decided by 0.8.4.14** (§4.1 of this document) | §9.1, PLAIN §7 | host-seam |
| CSF-7 | decided by the text (0.8.3.42): dial drives are host-seam; a received `CLOSE` is driven through the outbound seam | PLAIN §7, §9.1 | `CORE-CLOSE-PROVES-1` is wire through the outbound seam; the `plain` dial items are host-seam |
| CSF-8 | folded (0.8.3.42) | §3.13 | re-read when the items that read §3.13 are written |
| CSF-9 | folded (0.8.3.42); the row and its home agree | §9.1 | none |
| CSF-10 | decided by the text (0.8.3.42) | §4.6 step 1; §4.7 step 4 covers params only | `CORE-AUTHN-PROOF-MEMBER-ABSENT-1` and `CORE-AUTHN-PROOF-ROLE-1`: every arm `401` |
| CSF-11 | **decided by 0.8.4.14** (§4.2 of this document) | §4.4 | none |
| CSF-12 | resolved by the text (§4.6 step 2 derives the identity) | — | new item `CORE-AUTHN-NO-PEER-ENTITY-1` |
| CSF-13 | **decided by 0.8.4.14** (§4.2 of this document) | — | none |
| CSF-14 | decided by the text (0.8.3.42) | §1.2 `ZERO_HASH`; §4.7 step 4 | `CORE-AUTHN-ZERO-GRANT-TOKEN-1`, `CORE-AUTHN-MALFORMED-GRANT-TOKEN-1` scored (§3.7) |
| CSF-15 | resolved by the text (§4.4 union MUST; floor content SHOULD) | — | `CORE-GRANT-FLOOR-1` stays SHOULD; a MUST item (*delivered ⊇ the policy entry*) is owed and needs the entry as posture data |
| CSF-16 | **decided by 0.8.4.14** (§4.3 of this document) | §9.1 | none |
| CSF-17 | decided by the text (0.8.3.42) | §1.3: a zero value is a present value | `CORE-NEGOTIATE-EMPTY-LIST-1` scored (§3.7) |
| CSF-18 | **moot at 0.8.4.14** (§4.3) | §4.5 | none |
| CSF-19 | held: the one part of its proposal that did not fold; a clock-less peer has no declaration yet | — | held |
| CSF-20 | **decided by 0.8.4.14** (§4.4 of this document) | §4.2a `[MUST]` | `CORE-CARRY-REPLAY-1` level is now its home's |
| CSF-21 | **decided by 0.8.4.14** (§4.4 of this document) | §3.3 *Correlation* | `CORE-RESPONSE-REQUEST-ID-1`, `CORE-CLOSE-SESSION-CLOSING-1`: the answered `request_id` |
| CSF-22 | **moot at 0.8.4.14** (§4.4) | — | none; the carried drive stays, since a resend on one's own session is a new request (§4.2a) |
| CSF-23 | resolved by the text (§3.2; §9.1 *The request order*) | — | `CORE-EXPIRY-PAST-1` cites the row |
| CSF-24 | open proposal | `PROPOSAL-POST-0.8.3.38-B` | held |
| CSF-25 | **decided by 0.8.4.14** (§4.5 of this document) | §6.7 *Masking option*, normative | `CORE-DISPATCH-UNAUTHORIZED-OPERATION-1`: a `404` under a covering capability is FAIL; `CORE-DISPATCH-MASKING-SCOPE-1` (§3.8) |
| CSF-26 | **decided by 0.8.4.14** (§4.5 of this document) | §3.3, §4.11 | `CORE-BOUNDARY-EMPTY-REQUEST-ID-1` arm (b) and control, `CORE-BOUNDARY-NONTEXT-REQUEST-ID-1` scored |
| CSF-27 | **decided by 0.8.4.14** (§4.5 of this document) | §5.1, §5.8, §6.5 | `CORE-SIGNATURE-BROKEN-COPY-1` (b) holds whatever the store holds; `CORE-CHAIN-SIGNATURE-FROM-STORE-1` expects `403` |
| CSF-28 | **decided by 0.8.4.14** (§4.5 of this document) | §1.2, §1.3, §3.9 | §3.7 items scored |
| CSF-29 | open proposal | `PROPOSAL-POST-0.8.3.39-A` | held |
| CSF-30 | **decided by 0.8.4.14** (§4.6 of this document) | `PROPOSAL-POST-0.8.3.39-A` | held |
| CSF-31 | **decided by 0.8.4.14** (§4.6 of this document) | §1.2, §5.1, §5.2, §5.2a | `CORE-BOUNDARY-AUTHOR-FORMAT-1` (§3.8), every address |
| CSF-32 | **decided by 0.8.4.14** (§4.6 of this document) | `PROPOSAL-POST-0.8.3.39-A` | held |
| CSF-33 | **decided by 0.8.4.14** (§4.6 of this document) | §1.4, §5.4, §9.1, §9.5a | none; a leading-slash entry is admitted |
| CSF-34 | open proposal | `PROPOSAL-POST-0.8.3.39-A` | held |
| CSF-35 | resolved by the text (§6.5 admission; §5.4 `NEVER_MATCH` by value) | — | new item `CORE-ADMIT-NEVER-MATCH-1` |
| CSF-36 | resolved by the text (§6.3: the empty target's subject is the root) | — | none; a suffixed-URI same-answer arm is owed |
| CSF-37 | open proposal | `PROPOSAL-POST-0.8.3.39-A` | held |
| CSF-38 | open | §4.2 *Here the drain deadline is required* | `CORE-CONNECT-REFUSED-DEADLINE-1`: scored only against the suite-declared allowance A |
| — | ⚠ **CSF-38 is two findings.** The id was first used in an earlier list of findings beyond group 1 (§5.7 `delegation_caveats` read as a boolean), and reused here for the drain deadline. Both were sent; neither is renumbered. Cite this one as *CSF-38 (drain deadline)* | — | — |
| CSF-78 | **decided by 0.8.4.14** (§4.9 of this document) | §3.9 | `CORE-AUTHZ-ORDER-1` (c) and `CORE-AUTHZ-RECORD-ORDER-1` (c) are scored: `capability_revoked` is FAIL |
| CSF-79 | **decided by 0.8.4.14** (§4.9 of this document) | §3.9 | the arm concerned is `inconclusive` until ruled; see §4.9 |
| CSF-80 | **decided by 0.8.4.14** (§4.9 of this document) | §3.9 | `CORE-AUTHZ-NO-CATCHALL-1` (i) and `CORE-CHAIN-ADDRESS-MALFORMED-1` (i) are scored: `401 unresolvable_grantee` is FAIL |
| CSF-81 | **decided by 0.8.4.14** (§4.9 of this document) | §3.9 | the arm concerned is `inconclusive` until ruled; see §4.9 |
| CSF-82 | open (0.7) | §3.9 | the arm concerned is `inconclusive` until ruled; see §4.9 |
| CSF-83 | **decided by 0.8.4.14** (§4.9 of this document) | §3.9 | the arm concerned is `inconclusive` until ruled; see §4.9 |
| CSF-84 | open (0.7) | §3.9 | the arm concerned is `inconclusive` until ruled; see §4.9 |
| CSF-85 | **decided by 0.8.4.14** (§4.9 of this document) | §3.9 | the arm concerned is `inconclusive` until ruled; see §4.9 |
| CSF-86 | **decided by 0.8.4.14** (§4.9 of this document) | §3.9 | `CORE-AUTHZ-EXPIRED-1` (i) is scored: `capability_expired`, and `capability_not_yet_valid` is FAIL |
| CSF-87 | **decided by 0.8.4.14** (§4.10 of this document) | see its entry | not-applicable where the peer does not register `system/signature` (suite §5) |
| CSF-97 | **decided by 0.8.4.14** (§4.10 of this document) | see its entry | `CORE-TREE-PUT-HASH-MALFORMED-1`: the refusal names its envelope |
| CSF-98 | **moot at 0.8.4.14** (§4.10 of this document) | see its entry | none |
| CSF-99 | **decided by 0.8.4.14** (§4.12 of this document) | see its entry | `CORE-CAVEAT-UNKNOWN-1`: the carrier admitted, delegation from it denied |
| CSF-100 | **decided by 0.8.4.20** (§4.13 of this document): §3.6 names the case | see its entry | `CORE-CAP-REVOKE-ZERO-TOKEN-1`: `400 invalid_params`, and no marker |
| CSF-101 | **decided by 0.8.4.14** (§4.13 of this document) | see its entry | `CORE-CAP-DELEGATE-ZERO-PARENT-1`: `501`, whatever the params |
| CSF-107 | **moot at 0.8.4.14** (§4.14 of this document) | see its entry | none (§9.1 lists no rows) |
| CSF-111 | **decided by 0.8.4.14** (§4.14 of this document) | see its entry | `CORE-MULTISIG-FORM-ORDER-1`: the structural pass first, `403` |
| CSF-113 | **decided by 0.8.4.14** (§4.15 of this document) | `ENTITY-NATIVE-TYPE-SYSTEM.md` §5.4, §8.3 | `CORE-TYPE-FLOOR-DEFINITION-1` arm `core/envelope`: either definition passes |
| CSF-114 | **decided by 0.8.4.14** (§4.15 of this document) | §9.5; `ENTITY-NATIVE-TYPE-SYSTEM.md` §9, §10, Appendix B | none: the core's definitions are read (§3.15, REF rule 1) |
| CSF-115 | **decided by 0.8.4.14** (§4.15 of this document) | §3.1, §3.1.1; `ENTITY-NATIVE-TYPE-SYSTEM.md` §5.4, §8.3, §9.1 | `CORE-TYPE-FLOOR-DEFINITION-1` arm `core/envelope`: a match to REF passes; a match to REF′ alone is `inconclusive` |
| CSF-116 | **decided by 0.8.4.14** (§4.17 of this document) | §9.5a; `ENTITY-NATIVE-TYPE-SYSTEM.md` §4.9 | `CORE-TREE-DELETE-1` arm listing: a listing that still names the marker's path is `inconclusive` |
| CSF-117 | open (0.9) | §4.10 | `CORE-BOUND-PAYLOAD-1`, §3.19's OVER and G, `CORE-PREAUTH-DEPTH-1`: the posture's value, else the recommended default |
| CSF-118 | **decided by 0.8.4.14** (§4.13 of this document) | §6.2, §6.9a.1 | `CORE-CAP-POLICY-RESOLUTION-1` arm (b): the Base58 entry's answer passes, the fallback's is `inconclusive` |
| CSF-119 | open (0.9) | §1.4; `GUIDE-CONFORMANCE` §7a.1 | `CORE-CONCURRENT-REENTRY-1` and `CORE-CONCURRENT-NO-HEAD-OF-LINE-1` arm bare: a bare target served at the peer is `inconclusive` |
| CSF-120 | open, for the architecture seat (new at 0.8.4.14) | see its entry below | The outbound seam's outcome for a `CLOSE` received as a caller |
| CSF-121 | open, for the architecture seat (new at 0.8.4.14) | see its entry below | Suite §8's channel entry states satisfaction modes and no drive |
| CSF-122 | open, for the architecture seat (new at 0.8.4.14) | see its entry below | a record dropped across a mint — forbidden or permitted, and the wire cannot tell |
| CSF-123 | open, for the architecture seat (new at 0.8.4.14) | see its entry below | §3.9's `expected_hash` comment cites a §9.1 row that no longer exists |
| CSF-124 | open, for the architecture seat (new at 0.8.4.14) | see its entry below | suite §8's *Dispatch routing* entry names an oracle's check, not a drive |
| CSF-125 | **decided by 0.8.4.20** (see its entry) | see its entry below | §5.2's chain-step passes list |
| CSF-126 | **decided by 0.8.4.20** (see its entry) | see its entry below | A copy that differs from its home is still printed. `ENTITY-NATIVE-TYPE-SYSTEM.md` §5.4 |
| CSF-127 | open, for the architecture seat (new at 0.8.4.14) | see its entry below | The published-entity rule is stated for core blocks only. §9.5's *"A core block determines its |
| CSF-128 | open, for the architecture seat (new at 0.8.4.14) | see its entry below | §6.2 does not give the tree and connection handlers' operation specs. §6.2's code block writes |
| CSF-129 | open, for the architecture seat (new at 0.8.4.14) | see its entry below | The deletion vector asserts two outcomes its home does not state. `ENTITY-CORE-CONFORMANCE-SUITE.md` |
| CSF-130 | **decided by 0.8.4.20** (see its entry) | see its entry below | does §5.2's member-types step judge `deliver_token`, which §3.2 now declares with `meaning: EXTENSION-INBOX`? |
| CSF-131 | open, for the architecture seat (new at 0.8.4.15) | `CORE-TREE-DELETION-MARKER-1` | is a `system/deletion-marker` put at a live path an ordinary binding (core §9.5), or one the live tree MUST NOT hold (`ENTITY-NATIVE-TYPE-SYSTEM.md` §4.9)? |

### 4.1 The channel, transport messages, and the `plain` and `ecs` bindings

- **CSF-1** · **A frame cut by `CLOSE`: no byte (§4.0) or a best-effort 400 (§4.11)** — blocks `CORE-CLOSE-FRAME-BOUNDARY-1` and arm (a2) of `CORE-PREADMISSION-REFUSAL-1`. §4.0: *"a `CLOSE` with a body or not on a frame boundary … **ends the session with no byte sent**"*. §4.11 cause table: *"**Framing — CBOR that never becomes an Envelope: un-parseable bytes, a truncated frame, or a length prefix that never completes** | **400** `invalid_request`"*, and *"The close … is FORCED where it was not … the peer's obligation is discharged by the best-effort coded frame alone"*; §9.1 §4.11 row arm (1b): *"**framing, truncated** — length prefix never completes → `400 invalid_request` best-effort, **close forced**"*. Since 0.8.3.27 a frame can only be truncated in-session by a `CLOSE` mid-frame or by the transport ending; the text does not say which rule governs either case. **At 0.8.4.14: decided by §4.11's framing row**, *"A truncated frame is one the transport ended mid-frame; a frame cut by a `CLOSE` is §4.0's malformed message and ends the session with no byte"*, with §4.7 and suite §8 (*Pre-admission refusal emission*, arm (1b)) agreeing. `CORE-CLOSE-FRAME-BOUNDARY-1` is scored on it.
- **CSF-2** · **`"ECP"` at an `ecs` address: a MUST, or not a conformance fact** — blocks the `ecs`-address arm of `CORE-PLAIN-NOT-SERVED-1`. PLAIN §4 rule 3: *"A responder accepts `"ECP"` only if its operator enabled `plain`; otherwise it closes with no byte"*, and PLAIN §7 lists it as a drive. §4.0a: *"An opening sent to an address that names another binding is the dialer's error, and no answer to it is a conformance fact."* Undecided whether rule 3 is checked at an `ecs` address (the only address a peer without `plain` has). **At 0.8.4.14 (unchanged since its fold):** §4.0a *"the responder's own binding's rules still govern what it does with the bytes it receives (`ENTITY-CHANNEL-ECS.md` §2, `ENTITY-CHANNEL-PLAIN.md` §4 rule 3)"*, so the close is checked there.
- **CSF-3** · **Proof missing `channel`: 401 at §4.6 step 1, or 400 at §4.7 step 4** — the same question as the first finding of §4.2, met at `CORE-PLAIN-PROOF-FIELDS-1`; one ruling answers both.
- **CSF-4** · **"With no frame" and "with no byte"** — affects `CORE-CHANNEL-PREAUTH-FRAME-1` (scored without it). §4.2: *"Anything else ends the session with no frame."* §4.0's malformed rule: *"ends the session with no byte sent"*; §4.0 *Close* (4): ended without `CLOSE` it *"was **truncated**"*. Undecided whether ending a session "with no frame" sends a `CLOSE` transport message (a clean end) or none (a truncation). **At 0.8.4.14 (unchanged since its decision):** §4.2 *"ends the session with no byte (§4.0), and the transport ends"*; §4.0 *"**No byte** … means no transport message is sent, neither a `CLOSE` nor a frame"*.
- **CSF-5** · **An EXECUTE_RESPONSE before establishment** — no item (excluded from `CORE-CHANNEL-PREAUTH-FRAME-1`'s domain). §4.2: *"Before establishment the responder accepts only `authenticate` …. Anything else ends the session with no frame."* §3.3: *"A frame … whose root `type` is `system/protocol/execute/response`, and that fails the receive boundary or these tests, is discarded and counted, and nothing is written back."* Both send no frame; undecided whether the session ends or continues. **At 0.8.4.14 (unchanged since its decision):** §4.2 lists *"a frame whose root is an EXECUTE_RESPONSE"* among the frames that end the session with no byte before establishment.
- **CSF-6** · **No client-reachable closing state** — blocks `CORE-CLOSE-SESSION-CLOSING-1`, `CORE-CLOSE-DISCARD-AFTER-OWN-1`. §4.0 *Close* (1)–(2) bind a peer that *"intends to close"*, and §9.1 says a check set drives *"`503 session_closing` on a closing one"* and *"a caller that receives a signed `503 session_closing` resends"*. No core operation asks a peer to close, and a peer with nothing admitted sends `CLOSE` at once (2), so the window is empty. No satisfaction mode is stated (`SPECIFICATION-FORMAT` §8.5, `GUIDE-CONFORMANCE` §5.2b.1). **At 0.8.4.14: decided by suite §8**, *The channel and the session layer …*: *"a peer made to close is a **host-seam** check (`GUIDE-CONFORMANCE` §7, *host-seam check*), since no core operation makes a peer close"*, and *The request order (§5.2)*: *"a closing peer is a host-seam drive"*. The §9.1 rows the finding quoted are gone (§9.1 lists none).
- **CSF-7** · **PLAIN §7 pins drives no client can construct** — blocks `CORE-CLOSE-PROVES-1`, `CORE-PLAIN-NO-FALLBACK-1`, `CORE-PLAIN-NAMED-1`, `CORE-PLAIN-INITIATOR-REPLAY-1`. PLAIN §7: *"a check set drives: … an `ecs` dialer whose connection fails never redials `plain`; a responder proof replayed from an earlier `plain` connection → the initiator's check fails (C-0); … a response altered in transit → discarded; a forged `CLOSE` → outstanding requests end outcome-unknown, never *not admitted*"*. Each needs the peer as dialer or caller. No core operation makes a peer dial or originate a request, and outcome-unknown vs not-admitted is internal to the peer's caller. No satisfaction mode is stated at the point of the MUST (`GUIDE-CONFORMANCE` §5.2b.1). **At 0.8.4.14:** the dial drives stay host-seam (PLAIN §7 *"are **host-seam** checks"*), and a received `CLOSE` is wire through the outbound seam, now stated by suite §8's channel entry (*"a `CLOSE` the peer under test receives as a caller, forged ones included, is driven over the wire through its outbound seam"*). How the seam reports the outcome is still undecided: the `TO-ARCH:` finding on the outbound seam's outcome, below.
- **CSF-8** · **Populating `system/transport` / `system/connection` is SHOULD, and two MUSTs read them** — affects `CORE-PLAIN-RECORDED-1`, `CORE-CHANNEL-ECS-PUBLISHED-1`. §9.2: *"Operational state types (§3.13) — populate `system/transport/*`, … `system/connection/{peer_id}/{session}` entities"* (SHOULD). PLAIN §4 rule 4 (`[MUST]`): *"`system/connection.parameters.channel` records it"*; §3.13: *"**A record of a session lives exactly as long as its session `[MUST]`** … It is written … when the session is established"*. Undecided whether a core peer that writes no `system/connection` record is conformant to PLAIN rule 4. **At 0.8.4.14:** PLAIN rule 4's conditional (*"a peer that keeps `system/connection` records (`ENTITY-CORE-PROTOCOL.md` §3.13, a SHOULD) records it in `parameters.channel`"*) settles the `plain` half; §9.2 still lists populating `system/transport/*` as SHOULD while §4.0a's published-address rule is a MUST about what is published, so `CORE-CHANNEL-ECS-PUBLISHED-1` stays `inconclusive` at a peer that publishes none. Open for that half.
- **CSF-9** · **§9.3's "implements its document whole" has no home in §4.0a** — no item blocked. §9.3: *"a peer that implements either implements its document whole (§4.0a)"*. §4.0a has no such sentence (searched for "whole", "implements"). PLAIN §7: *"A peer that implements this binding implements §2 to §4"*, which is not the whole document. Undecided whether §5–§6 of PLAIN bind. **At 0.8.4.14 (unchanged since its fold):** §9.3 *"a peer that implements either implements its document whole, as each document's Conformance section states (`ENTITY-CHANNEL-TLS13.md` §6, `ENTITY-CHANNEL-PLAIN.md` §7)"*, so PLAIN §7's *"§2 to §4"* is what binds.
- **CSF-120** · **The outbound seam's outcome for a `CLOSE` received as a caller** — blocks `CORE-CLOSE-PROVES-1` (`SKIP`). Suite §8, *The channel and the session layer, and the `ecs` binding every peer implements (§4.0, §4.0a)*: *"a `CLOSE` the peer under test receives as a caller, forged ones included, is driven over the wire through its outbound seam (§6.13(b); `GUIDE-CONFORMANCE` §7a `dispatch-outbound`)"*. §4.0 *Close* (3) states the outcome, *"not admitted"* over a secure binding and *"an **unknown** outcome"* over one that is not. A request cut off by a `CLOSE` has no response, and neither §6.13(b), suite §8 nor `GUIDE-CONFORMANCE` §7a says what the seam returns for it, so a check cannot read which of the two outcomes the peer's caller recorded. The drive is stated; the observable is not.
- **CSF-121** · **Suite §8's channel entry states satisfaction modes and no drive** — no item blocked. Suite §8, *The channel and the session layer, and the `ecs` binding every peer implements (§4.0, §4.0a)*, says only how a closing peer and a received `CLOSE` are reached. The drives this check set derives from §4.0, §4.0a and `ENTITY-CHANNEL-ECS.md` §2–§3 (the malformed transport message, a foreign opening, the TCP listener, the published address, every `ecs` flight-1 refusal) have no §8 statement, whereas §9.1 says *"How a check set drives them is `ENTITY-CORE-CONFORMANCE-SUITE.md` §8"*. Whether §8 is meant to list these, or only the requirements whose drive is not evident from the home, is undecided.
### 4.2 The responder's first frame, session proofs, and `authenticate`'s identity checks

- **CSF-10** · **Is the session proof a "connect type" at §4.7 step 4?** — blocks `CORE-AUTHN-PROOF-MEMBER-ABSENT-1` (the
  `binding` and `role` arms; it also bears on a proof member present with the wrong type). §4.6 step 1: *"A
  proof with no `channel` or no `declarations` fails this step, on every binding (0.8.3.27)"* → `401
  authentication_failed`. §4.7 step 4: *"**Structure** — a field the connect type declares (§3.8) without
  `optional: true` absent, or any declared field not of its declared type: `400 invalid_request`. **§3.8's
  declarations define membership**"*, and §3.8 declares `system/protocol/connect/session-proof` with
  `role`, `peer_id`, `binding`, `channel` and `declarations`, none optional. If the proof is a connect type
  for step 4, a proof with no `channel` is `400` at step 4 (before §4.6 step 1) and §4.6's sentence is
  contradicted. If it is not, step 4 means the operation's params only, and an absent `binding` or `role`
  is step 1's `401`. The text says which for `channel` and `declarations` only. Which entities step 4 types
  is undecided. **At 0.8.4.14 (unchanged since its decision):** §4.7 step 4 reads *"a field the operation's
  params type declares (§3.8) without `optional: true` absent"*, so step 4 types the params only and every
  absent proof member is §4.6 step 1's `401`.
- **CSF-11** · **§4.4 cites §4.5a item 1a for the first frame's format; the item that says it is 1b** — no item blocked.
  §4.4: *"Its root is the responder's `hello` entity (§3.8), authored under ECFv1-SHA-256 (§4.5a item 1a)"*.
  §4.5a item 1a is about the `system/peer` identity entity, and item 1b says: *"The responder's first frame
  and `authenticate` cross before a format is negotiated, and are encoded under ECFv1-SHA-256"*.
  `CORE-FIRSTFRAME-FLOOR-1` drives from 1b. The cross-reference looks like a slip. Whether it is one is for
  the spec's authors to say. **At 0.8.4.14: decided** — §4.4 reads *"authored under ECFv1-SHA-256 (§4.5a item
  1b)"*, and §4.7 *"**The one format rule on the connect path is §4.5a items 1a and 1b**"*.
- **CSF-12** · **An authenticate whose `included` has no `system/peer`** — no item. §4.6 says what the initiator sends:
  *"`included` its `system/peer`, its `session-proof` (`role: "initiator"`) and the signature"*. But none
  of steps 0–3 requires the responder to find it there: step 2 checks a signature whose `signer` is
  *"the content hash of the identity built from `{public_key, key_type}`"*, which the responder can
  derive. The text does not say whether an authenticate that omits the entity, and is otherwise valid,
  establishes or is refused, or with what code. **At 0.8.4.14 (unchanged since its resolution):** §4.6 step 2
  still derives the identity from `{public_key, key_type}`; `CORE-AUTHN-NO-PEER-ENTITY-1` scores it.
- **CSF-13** · **The step that refuses an undecodable `peer_id`: 1a or 4** — no item blocked, because both emit `400
  invalid_request`. §4.7 step 1a types *"a member of the EXECUTE's `data` … typed to the depth §5.2
  states"*. Step 4 names *"a `peer_id` that `decode_peer_id` (§7.4) cannot decode"*. Whether a non-text
  `peer_id` in the params, or an undecodable one, is judged at 1a or at 4 matters only for an input that
  also fails step 2 or 3 (`501`, `409`). The step-2/3 case cannot arise before establishment, so this is
  recorded and not routed as blocking. **At 0.8.4.14: decided by §5.2's depth rule**, which §4.7 step 1a
  defers to: member types *"stops at `params.data`, whose type is the operation's `input_type`"*, so a
  `peer_id` in the params, non-text or undecodable, is step 4's.

### 4.3 What `authenticate` returns, negotiation, and the connect operations

- **CSF-14** · **An `authenticate.grant` whose `token` is the zero hash** — blocks no item (the row is not covered). The text does not
  establish a refusal for this input. The text that types the field accepts it: §3.6 `grant := { token:
  {type_ref: "system/hash"} }`, §2.5 *"`system/hash` is `primitive/bytes`"*; the zero hash under `0x00` decodes at the
  right width, so it passes §4.11's hash causes and §4.7 step 4's *"any declared field not of its declared type"*. The
  only text that excludes the zero hash is scoped elsewhere: §5.2 *"a well-formed `grantee` (the zero hash is not one,
  §3.9)"* and §3.9's CAS marker (*"never a valid content hash"*). Against a refusal: §9.1 *"an opaque `system/hash` in
  application `data` is refused only where something resolves it"*, and §9.4 makes *"how the peer stores and selects
  grants received from remote peers"* implementation-defined; nothing says the responder resolves `authenticate.grant`
  at the handshake. Undecided: whether the responder judges `grant.token` at all at `authenticate`, and if so at which
  step and with which code.
  **At 0.8.4.14:** the §9.1 sentence quoted above is gone (§9.1 lists no rows). §1.2 now pins the value: *"The zero
  hash is the 33-byte value `0x00` followed by 32 bytes of `0x00`"*, *"It is never a content hash"*. Its state is the
  table's; the items that score it are in §3.7.
- **CSF-15** · **Is the §4.4 floor part of the delivered grant, or a SHOULD?** — blocks `CORE-GRANT-FLOOR-1` (its level). §4.4:
  *"Implementations SHOULD grant at least the following initial scope"*; then *"The initial grant scope delivered to A
  is the **union** of the SHOULD floor above and the matched policy entry's grants"*, and §6.9a.2 (a MUST-level home,
  restated by a §9.1 MUST row): *"the included map MUST contain the capability derived from the seed-policy lookup …
  (UNION'd with the §4.4 discovery floor per v7.62 §8)"*. Against: §4.4 *"The floor is the granter's posture — empty for
  a peer that serves nothing"* and §6.9a *"`default` entry … scope SHOULD default to the §4.4 discovery floor"*. §9 has
  no row for the floor at any level. Undecided: whether a responder whose policy grants less than the floor
  fails a MUST (the union), a SHOULD, or nothing. The three `connection_grants_*` rows are a posture check unless this
  is decided; whatever the answer, the scope **beyond** the floor is the granter's policy (§6.9a: *"never that the entry is
  narrow"*) and no item may pin it.
  **At 0.8.4.14:** §6.9a.2 now reads *"the included map MUST contain the capability derived from the seed-policy lookup
  for the authenticated identity (UNION'd with the §4.4 discovery floor)"*, and no §9.1 row restates it (§9.1 lists no
  rows); §4.4's SHOULD and its *"union"* sentence are unchanged. The table's state stands: the union is a MUST, the
  floor's content a SHOULD.
- **CSF-16** · **Does a connect refusal end an established session?** — blocks no item (each arm runs on a fresh session, and no
  item asserts the session's fate after a 400/409/501 on an established session). §4.2's *"A refused `authenticate` is
  answered, then the responder drains and closes"* sits in the *before establishment* bullet. §4.7: *"The responder MUST
  emit the coded error EXECUTE_RESPONSE before closing on any of the above"* — and *"the above"* includes the `409`
  second-authenticate row and the `501` unimplemented-connect-operation row, both of which arise only on an established
  session. Undecided: whether *"before closing"* obliges a close on those rows, or only orders the response before a
  close the responder may choose.
  **Decided by 0.8.4.14 §4.7:** *"The responder MUST emit the coded error EXECUTE_RESPONSE before any close it chooses
  on any of the above"*; *"This orders the response before a close; it obliges no close. A refusal on an established
  session (`409`, `501`) ends nothing."* No item asserts the session's fate after one, so no item changes.
- **CSF-17** · **An empty `hash_formats` or `key_types` list** — blocks no item (`CORE-NEGOTIATE-HASH-FORMATS-1` and
  `-KEY-TYPES-1` avoid `[]`). §4.5 defaults each field only *"if … absent"*, and says outright that an empty
  `protocols` is malformed (`400 invalid_request`), but says nothing about `[]` for the other two. Two readings:
  `[]` is an empty offer, giving `400 incompatible_hash_format` / `400 unsupported_key_type` at steps 6–7; or it is read as
  absent and the default applies, and the session establishes. Undecided.
  **At 0.8.4.14:** §4.5's defaults are unchanged (*"If `hash_formats` is absent, defaults to `["ecfv1-sha256"]`"*). The
  table's state stands; the item that scores it is in §3.7.
- **CSF-18** · **The §9.1 `key_types` row restates one half** — blocks no item (`CORE-NEGOTIATE-KEY-TYPES-2` drives the body).
  §9.1: *"the responder MUST reject with `400 unsupported_key_type` when its own identity `key_type` is absent from the
  initiator's advertised `key_types` set"*. The body requires the other half too: §4.5 *"If either peer's own `key_type`
  is absent from the other's set, the responder MUST reject"*; §4.6 step 0 *"including `authenticate.key_type` itself"*;
  §4.7 step 7 *"the key type `authenticate.peer_id` encodes"*. The row is narrower than its home and does not say so.
  **Moot at 0.8.4.14:** §9.1 lists no rows (*"they are not listed again here"*), and suite §8 has no entry for key
  types. The home states both halves, and `CORE-NEGOTIATE-KEY-TYPES-1` and `-2` drive one each.
- **CSF-38** · **The refused session's deadline is counted from a point the initiator cannot see** — affects
  `CORE-CONNECT-REFUSED-DEADLINE-1`. §4.2: the responder MUST end the refused session *"within a finite time it
  declares"*, counted from a point *"no later than the responder's decision on the `authenticate`"*. The decision is
  not on the wire, and nothing in §4.2, §4.7 or §4.10 bounds how long after the `authenticate`'s receipt it may come:
  §4.10(f) is met at the `authenticate`'s receipt (*"time from accept to the session's first `authenticate`"*), not at
  its decision. So a peer that takes longer than any fixed allowance to decide is not shown non-conformant by a
  session that outlives D plus that allowance, and the item scores it against an allowance the suite declares, not
  one the text gives. **The question:** is the time from the `authenticate`'s receipt to the decision bounded, and by
  what — or is the deadline's start meant to be observable, for example at receipt?
  **At 0.8.4.14:** unchanged — §4.2 still counts the deadline from a point *"no later than the responder's decision on
  the `authenticate`"*. Open.
- **CSF-122** · **a record dropped across a mint — forbidden or permitted, and the wire cannot tell** — affects
  `CORE-GRANT-EARLIER-LIVE-1`, `-2` (their `403 capability_denied` outcome) and `CORE-GRANT-UNTOUCHED-1` (where its
  observation ends). §4.2: a mint leaves every earlier token *"as it was: the granter neither revokes one nor drops its
  record because it minted another"*. §5.1: *"A peer MAY drop a record at any time"*, and *"A peer that bounds its
  records **SHOULD** drop first those a holder can re-establish by itself, such as a handshake token (§4.2)"*. A token
  that answers `200` before a second handshake and `403 capability_denied` after it has lost its record either because
  of the mint (a MUST broken) or by a bounding drop that happened then (permitted, and recommended for exactly this kind
  of token). Nothing on the wire separates the two, so the items score it `inconclusive` (EARLIER-LIVE) or end the
  observation there (UNTOUCHED), never PASS and never FAIL. **The question:** is a handshake token's record held for
  some bound — its lifetime, or while a session that delivered it is open — so that a drop across a mint is
  observable; or is a record drop at any moment meant to be indistinguishable from the case §4.2 forbids?

### 4.4 What a session carries, signed responses, and the request order

- **CSF-19** · **A clockless peer refuses unprotected requests with no pinned code** — blocks `CORE-CARRY-EXECUTES-1`,
  `CORE-CARRY-REPLAY-1`, `CORE-EXPIRY-ABSENT-1` (b)'s control, every `plain` member. §3.2: *"**A peer with no
  trustworthy clock (§1.12 A6) cannot judge `expires_at`, so it refuses every request that relies on one: an
  unprotected request.**"* and *"over a binding that is not secure every authored request is unprotected, so a peer
  with no trustworthy clock can serve none of them"*; `ENTITY-CHANNEL-PLAIN.md` §4 rule 6: *"a peer that cannot judge
  one serves none of them"*. Undecided: the `(status, code)` of that refusal (no §3.3 or §5.2a row), and how a suite
  learns a peer is clockless (no `hello` member or other declaration). A conformant clockless peer and a peer that
  wrongly refuses carried requests are indistinguishable on the wire, so the items cannot declare a
  `not-applicable` (§3.6a rule 2 requires the precondition be declared and checked).
  **At 0.8.4.14:** unchanged — §3.2's two sentences above stand as quoted, and neither §3.3, §5.2a nor a `hello` member
  gives the refusal a code or the peer a declaration. Open (held).
- **CSF-20** · **Replay-executes-again has no peer-side MUST in its home** — blocks `CORE-CARRY-REPLAY-1` (its level). §4.2a:
  *"Within its `expires_at` it may be presented again at its `audience`. The core neither detects nor prevents
  this."*; §1.12 lists *"at-most-once execution of a request"* under *Not provided*. §9.1 (*MUST Implement*): *"a
  replayed carried request, within its `expires_at`, executes again — the check asserts §1.12's *Not provided* row, so
  that no peer claims more than the core provides."* Undecided: whether a peer that adds replay refusal (with a
  defined code, e.g. a `409 conflict`) is non-conformant. The home describes what the core does not provide; only the
  §9 row turns it into a pass/fail on the peer.
  **Decided by 0.8.4.14 §4.2a:** *"a core peer MUST NOT refuse a request because it repeats one it has answered
  `[MUST]`, and at-most-once is `EXTENSION-ONCE`'s."* A core peer that refuses a repeat is non-conformant;
  `CORE-CARRY-REPLAY-1` is MUST at its home. Its member (b) is not-applicable at a peer whose posture names
  `EXTENSION-ONCE`.
- **CSF-21** · **No responder-side sentence requires the `request_id` to be copied** — blocks `CORE-RESPONSE-REQUEST-ID-1` (its
  level). §6.11 (b): *"responses MUST be routed to the awaiting caller by `request_id`"* (a caller's obligation);
  §3.3's schema makes `request_id` required; §3.3 lets a refusal with no `request` carry *"a `request_id` it read"*
  (MAY) or `""` (MUST). Searched every pinned file for `echo`, and §3.2/§3.3/§6.11 for a sentence binding the
  responder to write the request's `request_id`: none. The caller's MUST is unsatisfiable unless the responder copies
  it, so the obligation is entailed; the text states no level for it.
  **Decided by 0.8.4.14 §3.3 *Correlation*:** *"A response that carries `request` carries the answered EXECUTE's
  `request_id` `[MUST]`."* `CORE-RESPONSE-REQUEST-ID-1` is MUST at its home.
- **CSF-22** · **The §9.1 replay-with-`once` drive has the author resend identical bytes** — affects the §9.1 row's second half (*"the same envelope
  again executes again"*). §4.2a: *"**A resend is a new request `[MUST]`** … An author that sends a request again,
  after any answer or none, sends it under a **new `request_id`**"*. An author that re-sends the same envelope on its own
  session breaks a sender MUST; over a secure binding the core also says such a replay
  *"is the channel's to refuse (§4.0 C-2)"*. this section therefore drives the repetition only as a carrier's
  presentation (`CORE-CARRY-REPLAY-1` (b)). Undecided: whether the row's arm was meant as carried.
  **Moot at 0.8.4.14:** §9.1 lists no rows, and suite §8's *What a session carries (§4.2a)* entry, which carries that
  row's drives now, has no repeated-envelope arm with an added member: its replay arm is *"a replayed carried request,
  within its `expires_at`, executes again"*. The carried drive stays.
- **CSF-23** · **The own-session expiry arm has no §9 row** — affects `CORE-EXPIRY-PAST-1` (b). §9.1 *What a session carries*
  lists *"past its `expires_at` → `403 request_expired`"* for the carried request only; `session_own_request_expired_403`
  cites a proposal draft (*"on every binding"*). Home §3.2 / §5.2 step 2b binds every request carrying `expires_at`,
  so the item is supported by the home; the floor does not list it.
  **At 0.8.4.14:** the same holds of suite §8. Its *What a session carries (§4.2a)* entry gives the carried arm only;
  its *The request order (§5.2)* entry (*"an expired, validly signed request outside its capability → `403
  request_expired`"*) is not limited to carried requests. The home decides arm (b), as the table says.

### 4.5 The receive boundary, member types, and dispatch refusals

- **CSF-24** · **404 under a catch-all: SKIP or not-applicable** — blocks `CORE-DISPATCH-HANDLER-NOT-FOUND-1` (the outcome word). §3.3: *"Such a peer is conformant; the check MUST record a **declared SKIP naming the catch-all**, and MUST NOT report the fallback's answer as a failure of this row."* `GUIDE-CONFORMANCE` §3.6a 2a: *"A row whose input a peer cannot have under the specification, such as `ENTITY-CORE-PROTOCOL` §3.3's 404 row at a peer that registers a catch-all, is item 2's `not-applicable` with its condition named and verified, **not a skip**."* A SKIP counts as a failure; not-applicable does not. Neither says how the catch-all is to be *verified* (the item uses the handler index, which needs a read grant). Undecided: the outcome and the verification route. **Status at 0.8.4.14:** open, unchanged — §3.3 still says *"the check MUST record a **declared SKIP naming the catch-all**"*. TO-ARCH.
- **CSF-25** · **RT-8 masking vs "403 not 501"** — blocks `CORE-DISPATCH-UNAUTHORIZED-OPERATION-1` (whether 404 is conformant). §6.7: *"A peer **MAY** additionally return **`404 handler_not_found`** (rather than `403 capability_denied`) for an authorization-denied dispatch to a path the caller is not authorized to know exists"*. §6.5/§6.2 pin `403` for an unauthorized operation. Undecided: whether a caller holding a grant on the handler for another operation is one "not authorized to know [the path] exists", i.e. whether a masking peer may answer this item 404. **Decided by 0.8.4.14 §6.7:** *"A caller whose presented capability covers the resolved handler at this peer, for any operation, knows that the handler exists, so under that capability a denial is `403 capability_denied` `[MUST]`, whether the capability fails on the operation or on the resource"*. The item scores `404` FAIL, as it did.
- **CSF-26** · **Non-text `request_id`, and an unechoed one** — blocks `CORE-BOUNDARY-EMPTY-REQUEST-ID-1` arm (b) and its negative control. §3.3: *"It MAY carry a `request_id` it read … **A refusal that read no `request_id` carries the empty string `[MUST]`**"*. Undecided: (1) whether a `request_id` present but not text counts as "read no `request_id`" (the member is typed `primitive/string`, so it cannot be echoed); (2) what the required member holds when a `request_id` was read and the peer exercises the MAY not to carry it — so no control arm can be required to differ. **Decided by 0.8.4.14 §3.3** (as already at 0.8.3.42), part (1): *"It carries the `request_id` it read if that is text, and otherwise the empty string; nothing else `[MUST]`"* — a non-text one is carried as `""`. Part (2) is no longer a MAY, but §3.3 adds that the boundary *"may read none"*, so whether a text one was read is not observable and the control still admits the text or `""`.
- **CSF-27** · **Broken copy, capability-signature arm: which code, and does removal fail at all** — blocks `CORE-SIGNATURE-BROKEN-COPY-1` arm (b). §9.1 row: *"the responder's signed `401` names the copy's envelope … the same with a capability-chain signature removed from the copy's `included`"* — "the same" reads as `401`; §5.2's order puts chain signatures at the chain step, *"linkage, signatures, attenuation and caveats … `403 capability_denied`"*. Separately, §5.5's `verify_capability_chain` reads signatures from `included` only, while §6.5 says *"Every consumer resolves a request's entities through the request's view"* (the store plus `included`), so removing a signature the peer itself stores (e.g. over a root it issued) may not fail. The item routes around the second by removing a child-link signature; the code remains undecided. **Decided by 0.8.4.14:** the code by §5.2's order (*"linkage, signatures, attenuation and caveats, and a presented link carrying `minted_under`, `403 capability_denied`"*) and suite §8's entry (*"the responder's signed **`403 capability_denied`** (§5.2's chain step) names the copy"*); the store question by §5.1 (*"a request's chain — its links, the `system/peer` of each granter, signer and grantee, and the signatures over its links — is read from the request's `included` and from nowhere else"*).
- **CSF-28** · **The zero hash's bytes are not pinned** — blocks `CORE-DISPATCH-ZERO-GRANTEE-1` (construction). §3.9: *"the ZERO hash (the reserved empty/all-zero value — never a valid content hash …)"*; §5.2: *"a well-formed `grantee` (the zero hash is not one, §3.9)"*. Undecided: its length and format byte (33 zero bytes under `0x00`, the format byte alone, or per active format). A different spelling may be judged at the boundary or as a malformed hash rather than at the chain step. **Decided by 0.8.4.14 §1.2** (as since 0.8.3.42): *"The zero hash is the 33-byte value `0x00` followed by 32 bytes of `0x00`"*.
- **CSF-29** · **`CORE-PREADMISSION-REFUSAL-1` and its §9.1 row carry different arm sets** — no item blocked (arm (d) agrees in both). §9.5a lists arms (a1), (a2), (b), (c), (d), (e), (f); the §9.1 *Pre-admission refusal emission* row lists (1a), (1b), (2), (3), (3a), (4a)–(4d), (5), (5a), (6), including root self-consistency, the wrapper, the entity test, hash format, nesting and non-canonical ECF, none of which the §9.5a item names. Also §9.5a arm (b) (wrong root type) says nothing of `request`, and §4.11's list of causes that carry none omits the wrong-root-type cause, so by §3.3's test that refusal names its envelope — not stated anywhere directly. Undecided: which is the item, and whether the wrong-root-type refusal names. **Status at 0.8.4.14:** open. Both lists now live in `ENTITY-CORE-CONFORMANCE-SUITE.md` 1.4 — the vector in §7 (a1)–(f), the entry in §8 (1a)–(6) — and still differ in the same way; §4.11's list of causes that carry no `request` (*"size, framing, nesting depth, non-canonical ECF, the wrapper, the entity test, a format the responder does not run, and either hash binding"*) still omits the wrong root type. TO-ARCH.
- **CSF-30** · **0.8.3.29 member-types rules have no §9.1 row** — affects `CORE-MEMBER-TYPES-DEPTH-1`, `CORE-MEMBER-PARAMS-ENTITY-1`, `CORE-MEMBER-PARAMS-HASH-1`, `CORE-MEMBER-STATED-MINIMUMS-1`, `CORE-MEMBER-EXTENSION-NOT-CORE-1`, `CORE-BOUNDARY-EMPTY-REQUEST-ID-1` (drives cite the home only). §5.2 states depth, presence/cardinality, stated minimums and extension members at `[MUST]`; §9.1's *The request order* row names only *"an EXECUTE whose `uri` is not text"*. No disagreement, an absence: the floor inventory does not list these requirements. **Decided by 0.8.4.14 §9.1:** the floor is every MUST, *"Each is stated once, in its own section … they are not listed again here"*, so no row is owed. Suite §8 has no entry for these drives either; the items cite the home only.
- **CSF-31** · **Scope of "hash format, over every hash"** — no item blocked. §4.11's cause-major list says *"hash format, over every hash"*; its table row says *"A `content_hash` or `included` key"*; §1.2 says a hash in `data` is refused *"where the receiver dispatches on the value"*. Undecided: whether a Reserved code in an addressing hash inside the root's `data` (`author`, `capability`) is a boundary cause (no `request`) or a later refusal (named). **Decided by 0.8.4.14 §4.11:** the cause reaches *"the root's and every `included` value's `content_hash` and every `included` key"* only; an `author` or `capability` under a format the peer does not run is §5.1's named refusal (`CORE-BOUNDARY-AUTHOR-FORMAT-1`). `CORE-BOUNDARY-HASH-FORMAT-1` gains arm (iv), an `included` value's own `content_hash`.

- **CSF-37** · **`CORE-PREADMISSION-REFUSAL-1` bundles seven arms under one id** — affects `CORE-PREADMISSION-REFUSAL-1`. `SPECIFICATION-FORMAT` §8.5a: *"One row is one requirement `[MUST]`. A row needing the word \"and\" between two independently failable obligations is two rows."* Arms (a1)–(f) fail independently and carry four different codes. This document keeps the specification's id and scores each arm separately; whether the arms become items of their own is the specification's to decide. **Status at 0.8.4.14:** open; the vector moved to `ENTITY-CORE-CONFORMANCE-SUITE.md` §7 unchanged in shape. TO-ARCH.

- **CSF-130** · **Does member types judge `deliver_token`?** — affects `CORE-MEMBER-EXTENSION-NOT-CORE-1` (its control no longer requires it) and `CORE-MEMBER-TYPES-DELIVER-TOKEN-1` (set aside). §3.2's block, at 0.8.4.14: *"deliver_token: {type_ref: "system/hash", optional: true}"*, annotated *"meaning: EXTENSION-INBOX"*. §5.2's order: *"member types (`400 invalid_request`: a member of the EXECUTE's `data` that does not have its declared type, `uri`, `operation`, `audience` and `deliver_to` included"*. A declared member with a declared type reads as judged; the list names the members the core itself means and omits this one, whose meaning is an extension's. **The question:** under a bad signature, is a mistyped `deliver_token` `400 invalid_request` (member types) or `401` (the signature, member types not reaching an extension's member)?
  **Decided by 0.8.4.20 §3.2**: *"deliver_token: {type_ref: "system/hash", optional: true}  ; meaning: EXTENSION-INBOX; typed at member types (§5.2)"*. Member types judges it: `CORE-MEMBER-TYPES-DELIVER-TOKEN-1` already expects `400 invalid_request` (set aside, no counterpart in the reference oracle), and `CORE-MEMBER-EXTENSION-NOT-CORE-1`'s control still does not depend on it.

### 4.6 Resource admission

- **CSF-32** · **No §9 row for §6.5 resource admission as a whole** — blocks the `drives` §9 half of `CORE-ADMIT-EXCLUDE-1`, `CORE-ADMIT-NORMALIZED-1`, `CORE-ADMIT-FIRST-SEGMENT-1` and `CORE-ADMIT-ORDER-1`. §6.5 states admission over both members, on the normalized entry, without testing the first segment, at a fixed point in §5.2's order. §9.1 has "Path validation (§1.4)" (characters, leading slash, empty segments) and "The request order (§5.2)" (no admission arm). §9.5a `CORE-TREE-PATH-FLEX-1` names admission for `./` / `../` and control characters in targets. Nothing in §9 rows the `exclude` member, normalization, the first-segment rule, or the over-refusal half. Undecided: whether these are floor obligations with a row, or restatement-only. The text is MUST in §6.5. **Decided by 0.8.4.14 §9.1:** *"The floor is every requirement this document states at MUST or MUST NOT"* and no requirement is listed again, so §6.5's MUSTs are floor obligations with no row by design. Suite §8 has no admission entry.
- **CSF-33** · **"No leading slash" in §9.1 and `CORE-TREE-PATH-FLEX-1` against §1.4 / §5.4 / §6.5** — blocks `CORE-TREE-PATH-FLEX-1`'s leading-slash arm (not written), and it bears on `CORE-ADMIT-NORMALIZED-1` (a)/(b) and `CORE-ADMIT-FIRST-SEGMENT-1`, which send absolute entries. §9.1: *"Path validation (§1.4) — no control characters (U+0000–U+001F, U+007F), no leading slash, no empty segments"*. §9.5a: *"reject leading slash in caller-supplied paths (400)"*. §1.4: *"**Absolute paths** start with `/` followed by a peer_id segment"*, and §3.2: *"Peer-relative is permitted"*, which means absolute is too. §5.4 `canonicalize`: *"Already absolute — pass through. if path starts with "/": return path"*. §6.5 admits an absolute entry. These items follow the body. The rows' rule is undecided: whether "leading slash" means something narrower, such as a put-request path, or the rows are stale. **Decided:** neither row exists at 0.8.4.14 — §9.1 has no rows, and suite §7's `CORE-TREE-PATH-FLEX-1` names no leading-slash rule — so only the body speaks, and it admits an absolute entry.
- **CSF-34** · **`CORE-TREE-PATH-FLEX-1` bundles independently failable obligations under one id** — affects `CORE-TREE-PATH-FLEX-1`. It holds path rules at admission, the same at tree write, leading-slash rejection, admission order ("one answer"), multi-segment and Unicode acceptance, and the empty-segment pin. Against `SPECIFICATION-FORMAT` §8.5a (*"One row is one requirement"*), it carries at least four ids' worth. This document writes only the admission arms under the id and scores them as arms. Undecided: whether the specification splits the item. **Status at 0.8.4.14:** open; the vector is suite §7's, with the leading-slash arm gone. TO-ARCH.
- **CSF-35** · **A caller entry spelled exactly `/never-match`** — no item; it was excluded from every domain. §5.4: *`NEVER_MATCH = "/never-match"`*. §6.5 refuses an entry *"canonicalizing to NEVER_MATCH → 400 invalid_path"*. `canonicalize("/never-match")` passes it through unchanged and equal to the sentinel. §6.5 also says *"A concrete entry whose first segment is not a peer-id is admitted and answered by scope … 403 capability_denied"*, and `never-match` is not a peer-id. §5.4 calls the sentinel *"unreachable as a canonical path by construction"*, but a caller can write it. Undecided: `400 invalid_path` (comparison by value) or `403 capability_denied` (sentinel identity). **Status at 0.8.4.14:** open; §5.4's and §6.5's sentences are unchanged. TO-ARCH.
- **CSF-36** · **The URI suffix of an absent-`resource` `get`** — bears on `CORE-RESOURCE-ABSENT-PREFIX-1`, which is driven at URI `system/tree` only. §9.5a `CORE-RESOURCE-TWO-EMPTIES-1` arm (a) drives *"no `resource`, `/`-terminated URI"*. §6.3 says the absent case's subject is *"for the empty target … the root"*. §6.5: *"The URI's path suffix after the handler pattern is available to the handler for internal routing"*. Undecided: whether a `/`-terminated URI, or a URI with a suffix such as `system/tree/system/type/`, changes the prefix an absent-`resource` `get` lists and is checked on. **Status at 0.8.4.14:** open; the vector is suite §7's, unchanged. TO-ARCH.

### 4.7 The zero hash and `expected_hash`

- **CSF-123** · **§3.9's `expected_hash` comment cites a §9.1 row that no longer exists** — affects `CORE-TREE-PUT-CAS-SPELLING-1` (citation only). The `put-request.expected_hash` comment says a hash that is not well-formed is *"judged as … put admission row judge a hash"*, naming §9.1's put admission row; at 0.8.4.14 §9.1 lists no rows, and the drive lives in `ENTITY-CORE-CONFORMANCE-SUITE.md` §8 *`system/tree:put` admission (§6.3)*, which states no hash rule. The obligation is unaffected (the comment states it in full); the cross-reference dangles.

### 4.9 Authorization: verdicts, codes, and the verification order

Found while writing §3.9 (0.7). A tenth observation was a defect in this document, not the specification: `C-NARROW` (§3.6) was a suite-signed child with a relative resource pattern, which §5.5a reads in the suite's own namespace. It is corrected in 0.7, and recorded here so that nobody re-files it.

- **CSF-78** · **A revoked root presented out of its scope: §9.1 says `capability_revoked`, §5.2's order says `capability_denied`.** §5.2: *"scope (`403 capability_denied`, `check_permission`, §6.5) → validity of every link (…) → revocation of every link (`403 capability_revoked`, §5.1)"* and *"MUST emit the first failing step's code."* §9.1 *Issuance records*: *"a root with a marker is refused `403 capability_revoked`, with its record re-bound and with its record dropped, including when the request is also out of the root's scope (the two-condition row);"*. Reading 1: the order governs and the row is a defect (the row calls itself a restatement of §5.1 and §5.5, and neither of those orders scope against revocation). Reading 2: the row states an intended exception in which revocation outranks scope. **Ruled:** `403 capability_denied`. §5.2's order is the home — scope precedes revocation — and §9.1's row is the restatement corrected to it. `CORE-AUTHZ-ORDER-1` (c) and `CORE-AUTHZ-RECORD-ORDER-1` (c) score `capability_revoked` FAIL. **Decided by `ENTITY-CORE-CONFORMANCE-SUITE.md` 1.4 §8**, which now agrees with the ruling: *"a root with a marker is refused `403 capability_revoked`, with its record re-bound and with its record dropped (the two-condition row); out of its scope as well, it is refused with scope's code (§5.2's order)"*.
- **CSF-79** · **`0xFE` is "allocated" yet the text says every allocated code is a one-byte varint.** §1.5: *"The currently allocated `key_type` codes all fall in the single-byte range (e.g., Ed25519 = `0x01`)"*; §7.3: *"The currently allocated code values are all < 128 and encode byte-for-byte identically to a 1-byte fixed-width field"*. But §5.2: *"other than Reserved, so experimental codes, 0xFE included, are allocated"*, and 254 ≥ 128 is two LEB128 bytes (`0xFE 0x01`) under §7.3's own rule. A peer-id written `0xFE ‖ 0x01 ‖ 32 bytes` decodes as key_type 254 with the hash_type taken from the digest's first byte; written `0xFE 0x01 ‖ 0x01 ‖ 32 bytes` it decodes as the declared form. Readers that take the "one byte" sentences literally and readers that take the varint rule literally disagree on the readability of the same bytes, in both spellings. **Meanwhile:** `CORE-AUTHZ-PEERS-TABLE-1` (c) drives only the two-byte varint spelling and scores it; the `0x03` and `0x02` arms carry the property without depending on this. **Decided by 0.8.4.14**, which says how each spelling reads, so both are driven and each is scored as the text says: §7.3 *"Allocated codes below 128 encode byte-for-byte identically to a 1-byte fixed-width field, and `0xFE` encodes as `0xFE 0x01`"*, and §1.5 *"`0xFE` is `0xFE 0x01`"*. So `0xFE 0x01 ‖ 0x01 ‖ 32 bytes` is the declared form (arm (c), `200`), and `0xFE ‖ 0x01 ‖ 32 bytes` reads as key_type `0xFE` with hash_type the digest's first byte and a 31-byte digest, not the declared form, so not a peer-id (new arm (c1), `403 capability_denied`).
- **CSF-80** · **An interior granter that does not resolve: `403` by the pseudocode's loop order, `401` by the per-link grantee rule.** By linkage a link's granter is its parent's grantee, so omitting that identity leaves both unresolved. §5.5's loop reaches the leaf's *"if granter is null: return DENY"* (`403 capability_denied`) before the parent's grantee resolution, which §5.5 annotates *"Per-link, not just at the leaf"* and *"are rejected with status 401 `unresolvable_grantee` at chain validation"*. §5.2's prose orders the leaf grantee tests, collection and `minted_under`, then says *"Then the `minted_under` test, over that collection; then every other link test."* without ordering those. §5.2a's `401` rows name the leaf only. **Ruled:** `403 capability_denied`. The links are tested from the leaf, each in §5.5's order, and the first failing test decides: the leaf's granter test fails before its parent's grantee test is reached. `CORE-AUTHZ-NO-CATCHALL-1` (i) and `CORE-CHAIN-ADDRESS-MALFORMED-1` (i) score `401 unresolvable_grantee` FAIL. **Decided by 0.8.4.14 §5.2**, which orders the chain step's passes: *"4. link by link from the leaf, each link's signature …, grantee, validity and delegation."* and *"The first failing test decides."*
- **CSF-81** · **Masking scope: may a peer answer `404` when the capability covers the handler for the same operation but not the resource or peer?** §6.7 permits `404` *"for an authorization-denied dispatch to a path the caller is not authorized to know exists"* and makes `403` a MUST only for *"A caller whose presented capability covers the handler for another operation"*. A capability covering `system/tree:get` on other resources (or with `peers` excluding p) is not named by either sentence. **Meanwhile:** `CORE-AUTHZ-DENY-DEFAULT-1` accepts a consistent `404` on the handler and peers arms, and scores `404` on the resource arm `inconclusive`. **Decided by 0.8.4.14 §6.7:** *"A caller whose presented capability covers the resolved handler at this peer, for any operation, knows that the handler exists, so under that capability a denial is `403 capability_denied` `[MUST]`, whether the capability fails on the operation or on the resource"*. A `404` on the resource arm is FAIL. A capability whose `peers` excludes p, or that names another handler, does not cover the resolved handler at this peer, so the masking `404` stays admitted there.
- **CSF-82** · **The spec names the authz vectors `AUTHZ-*`, not `CORE-*`, and §9.5a allocates none.** §5.2a: *"conformance vectors `AUTHZ-DELEGATE-GRANT-1`, `AUTHZ-DENY-DEFAULT-1`, `AUTHZ-SCOPE-EXCEEDS-1`, `AUTHZ-GRANTEE-1`, `AUTHZ-REVOKED-1`, `AUTHZ-NO-CATCHALL-1`, `AUTHZ-EXPIRED-1` and `chain_mid_link_expiry_denied` pin the authz rows"*; §5.5a names `AUTHZ-ATTENUATION-FOREIGN-GRANTER-*`. **Meanwhile:** the items take those names with the `CORE-` prefix; the architecture seat should confirm or allocate the ids. **Status at 0.8.4.14:** open; §5.2a still names the `AUTHZ-*` vectors and suite §7 allocates none of them. TO-ARCH.
- **CSF-83** · **§9.0 still describes a ROLE `capability_revoked`/401 code that §3.3 says does not exist; the delegate vector names a ROLE handler.** §9.0: *"expects an extension-specific code (ROLE §5.5 `capability_revoked`/401) is skipped under `--profile core`"*. §3.3: *"revocation is **403 `capability_revoked`** everywhere, 0.8.3.26"*. **Meanwhile:** `CORE-AUTHZ-REVOKED-1` asserts `403` and scores any `401` FAIL; `CORE-AUTHZ-DELEGATE-GRANT-1` drives `system/capability:delegate`, the core-handler-routed form §9.0 prescribes. **Decided by 0.8.4.14:** §9.0 no longer names a ROLE code; the carve-out is `ENTITY-CORE-CONFORMANCE-SUITE.md` §2's, stated by subject (*"or expects an extension's own code, is out of profile under `--profile core` … the equivalent core-handler-routed check is run instead"*), and the delegate vector still names no handler.
- **CSF-84** · **`chain_mid_link_expiry_denied` does not say which row it pins, and a mid-link expired by time cannot sit under a live leaf.** §5.2a lists it among the vectors that *"pin the authz rows"*. §5.6: *"if child.data.expires_at > parent.data.expires_at: return false"* — a live leaf under an interior link expired by time fails attenuation (`403 capability_denied`, the chain step), while a leaf expired with it is `capability_expired`. The name ("denied") fits the first reading. **Meanwhile:** `CORE-AUTHZ-EXPIRED-1` scores the interior link through an empty interval instead: (ie), an empty interval inside the skew window, asserts `capability_expired`; (i), an empty interval that also starts in the future, is held by CSF-86. No item asserts what the named vector asserts. **Status at 0.8.4.14:** the outcome is decided, the row is not. §5.5: *"So a link that fails this test and a chain-step test (it also outlives its parent, §5.7) answers the chain step's **403 `capability_denied`**"* — a live leaf under an interior link expired by time is `403 capability_denied`, which fits the vector's name. §5.2a still does not say which row the vector pins, and no item drives that input. TO-ARCH.
- **CSF-85** · **Does a `request` with `ttl_ms: 0` mint an empty token or refuse `403 capability_expired`?** §5.6: *"a token minted with `ttl_ms: 0` carries `expires_at == created_at`, an empty interval, and is therefore expired at every instant"*. §6.2 rule 2: *"A mint whose `expires_at` would not be later than its `created_at` (the mint time) is refused, **403 `capability_expired`**; a peer never stores a grant that is already empty."* But the rules are introduced with *"`request` says so above (step 3), and this paragraph says it of every other mint."*, which leaves open whether rule 2 binds `request`. **Meanwhile:** no item drives `ttl_ms: 0`; the expiring roots use `ttl_ms: 1`. **Decided by 0.8.4.14 §6.2**, `request` step 4: *"If `expires_at` is not later than `created_at`, the mint is refused, **403 `capability_expired`** (rule 2 of *Mints at a caller's request*)."* A `request` with `ttl_ms: 0` is refused. No item drives it yet.
- **CSF-86** · **An empty interval that starts in the future: two codes in the prose, and the two pseudocodes order them oppositely.** §5.5: *"Below `start − S` is not yet valid (**403 `capability_not_yet_valid`**); at or past `end + S`, or an empty interval, is expired (**403 `capability_expired`**)."* A link with `not_before` = `expires_at` in the future is both. §5.5's per-level loop tests *"if end is not null and start >= end: return DENY"* (annotated `capability_expired`) before *"if t < start - S: return DENY"* (annotated `capability_not_yet_valid`), but says of its codes *"On the request path these codes are step 4's, emitted after scope (§5.2)."* §5.2 step 4 tests *"if not_yet_valid(link, verify_ctx.now, verify_ctx.skew):"* — defined in its comment as *"created_at later than now + S, whatever not_before, or"* … *"now below start - S"* — before *"if expired(link, verify_ctx.now, verify_ctx.skew):"*, so on the request path the same link is `capability_not_yet_valid`. **Ruled:** `403 capability_expired`. An empty interval is valid at no instant, so it is expired whatever its start; §5.5's prose and its per-level loop already say so, and §5.2 step 4's order is the restatement corrected to them. `CORE-AUTHZ-EXPIRED-1` (i) is scored accordingly; its arm (ie), an empty interval inside the skew window, was decided by the text throughout. **Decided by 0.8.4.14 §5.5:** *"**So every link, the root included, is decided by four tests in this order `[MUST]`:** the `created_at` test (`capability_not_yet_valid`), an empty interval (`capability_expired`), below `start − S` (`capability_not_yet_valid`), at or past `end + S` (`capability_expired`)."*, and §5.2 step 4 now tests in that order.
- **CSF-124** · **suite §8's *Dispatch routing* entry names an oracle's check, not a drive** — affects `CORE-ADDRESS-FOREIGN-NAMESPACE-1` (citation only). `ENTITY-CORE-CONFORMANCE-SUITE.md` §8 says each entry states *"What a check set drives for a requirement of the floor … and the outcome it observes"*; its *Dispatch routing: an inbound EXECUTE for another peer (§1.4, §5.2a)* entry reads in full *"Driven by `dispatch_inbound_foreign_namespace_refused`"*, a `validate-peer` check name, with no input and no outcome. The home (§1.4, §5.2a, §6.5) states both, and the item follows it.

### 4.10 Signatures: what is verified, kept and carried; handshake tokens; token form; `audience`

Found while writing §3.10 (0.8). Re-read against 0.8.4.14 for check set 0.10: each finding below carries its state
at 0.8.4.14 in its last sentence.

- **CSF-87** · **Must every core peer host the signature handler, or may it omit `system/signature`?** — affects every
  `CORE-KEEP-*` item: their outcome at a peer that answers `keep` `404 handler_not_found` is held `inconclusive`, not
  `not-applicable`. It also bears on `CORE-CHAIN-SIGNATURE-FROM-STORE-1` (§3.8), which declares `not-applicable`
  where the peer does not host `system/signature`. For a conditional requirement: §6.2's manifest list,
  *"[MUST] for a peer that hosts any handler that keeps a signature (0.8.3.31)"*; §6.2, *"The signature handler is
  required of a peer that hosts a handler that keeps a signature, and only of that peer (0.8.3.31)."*; and §6.2's list
  of required handlers, *"Implementations MUST provide the tree, handlers, connection, **and capability** handlers."*,
  which does not name it. Against, every core peer hosts such a handler: §6.5, *"a handler that stores authority for
  later persists exactly what verifying it later needs — each link, each link's verified signature"* … naming
  *"`register` and `configure`, §6.2"*; §6.2, *"A peer SHOULD NOT grant tree write under any `system/signature/` path,
  to its own handlers included: `keep` is how a party other than the peer stores a signature, and a handler of the
  peer's own keeps one through `keep` as well."*; §6.13(a), `register`'s writes include *"grant-signature at
  `system/signature/{grant_hash}` per §3.5 invariant-pointer"*; and §9.1 lists the `keep` row under *MUST Implement*
  with no condition. **The question:** do the handlers handler (`register`) and the capability handler (`configure`),
  which every core peer provides, count as a handler that keeps a signature? If they do, a core peer without
  `system/signature` is non-conformant; if they do not, the `CORE-KEEP-*` items are `not-applicable` there.
  **Decided by 0.8.4.14** §9.5 and §6.2: the manifest now reads *"[MUST] for a peer that hosts a handler whose
  operations keep a signature for a caller (§6.2)"*, the sentence *"The signature handler is required of a peer that
  hosts a handler that keeps a signature"* is gone, and §9.5 puts the handler in *"The conditional class"*: *"Each
  handler this document defines beyond the four a peer must provide — `system/type` (§3.10) and `system/signature`
  (§6.2)"*. Suite §5 scores it: *"A row that drives a conditional handler's operation, at a peer that does not register
  that handler, is not-applicable, with the handler named `[MUST]`."* Every `CORE-KEEP-*` item is now `not-applicable`,
  `system/signature` named, where `keep` answers `404 handler_not_found`.

- **CSF-88** · **Can a remote caller's `keep` fail the `identity` check?** — affects `CORE-KEEP-VERIFY-1` arms (d), (x)
  and `CORE-KEEP-ORDER-1` arms (3), (4); they are scored by the order, which is explicit. §6.2: *"For a remote caller
  the `identity` and `key_type` checks cannot fail once the session is accepted — the author's identity and key were
  verified at the handshake — so they are listed for their place in the order and are exercised by the peer's own
  `keep`."* But `identity` is a member of the request, chosen by the caller: *"`identity` is required, and it is that
  identity only when its `content_hash` equals `signer` and it is exactly `{public_key, key_type}`"*, *"**Both checks
  are on `identity` as carried `[MUST]`**"*, and *"nothing the request carries is consulted in place of `identity`"*.
  A remote caller whose `signer` is its own identity hash can carry another identity, or its own with a further
  member, and the order then answers *"`identity` is the identity `signer` names, in the floor shape → **`400
  signature_unverified`**"*. The `key_type` half of the sentence holds (once `identity` is the author's, its
  `key_type` was verified at the handshake); the `identity` half does not appear to. **The question:** is the
  sentence meant of the `key_type` check only, or does the text intend some other answer for a carried `identity`
  that is not the signer's?
  **Decided by 0.8.4.14** §6.2: *"For a remote caller the `key_type` check cannot fail once the `identity` check
  passes, because that identity is the author's, verified at the handshake; the `identity` check can."* The arms were
  scored by the order throughout and are unchanged.

- **CSF-89** · **The text sets no point in a token's life at which a granter must mint afresh** — blocks no item. §4.2:
  *"A granter MAY return a previously minted token only if it is unexpired, unrevoked, its issuance record is held
  (§5.1), grants the same scope, and was minted under the session's active format (§4.5a item 5)."*; §4.4: `renew`
  *"returns what the `authenticate` exchange would deliver now"*. Searched `ENTITY-CORE-PROTOCOL.md` for "half-life",
  "half of", "half its" and "renewal". At 0.8.4 a peer that returns its previous, still-valid token at any point of its
  life is conformant, and the revocation §4.2 requires follows only a fresh mint: `CORE-GRANT-REPLACED-1` and `-2`
  score it after a fresh mint, and are `not-applicable` when the token is reused. **The question:** is a fresh mint
  ever required before a token expires?
  **Open at 0.8.4.14** (the passages quoted are unchanged), and it no longer bears on revocation: §4.2, *"**A mint
  revokes nothing `[MUST]`.**"* It bears on `CORE-GRANT-EARLIER-LIVE-1` and `-2`, which are `not-applicable`
  where the granter returns the earlier token. Blocks no arm.
- **CSF-90** · **A handshake token's lifetime: exactly the entry's `ttl_ms`, or at most it; and what with no `ttl_ms`
  under an entry that carries `expires_at`?** — blocks `CORE-HANDSHAKE-LIFETIME-1`'s *earlier than both* outcome in
  (t1)/(t2), and arm (n) where the entry carries `expires_at`. §4.4: *"**A handshake mint's lifetime is its policy
  entry's `[MUST]` (0.8.3.26).** A token the handshake or `renew` mints under a policy entry — `default` included —
  carries that entry's `ttl_ms` (§5.6's rules, `0` included); with no `ttl_ms`, no `expires_at`. A token minted under
  a live entry that carries `expires_at` (§6.2 Mints at a caller's request) expires no later than the entry."* §3.6,
  `policy-entry.ttl_ms`: *"Optional CEILING (a duration) on the"* … *"lifetime of tokens minted under this"* …
  *"handshake and renew (§4.4) — not a"* … `default.` (1) *"carries that entry's `ttl_ms`"* reads as the lifetime
  being exactly `created_at + ttl_ms`; the type's *ceiling, not a default* reads as an upper bound a peer may undercut.
  (2) An entry `configure` writes carries `expires_at` whenever the presented capability has one (§6.2: *"the entry
  carries `expires_at` and `minted_under` (§3.6)"*); for such an entry with no `ttl_ms`, *"with no `ttl_ms`, no
  `expires_at`"* and *"expires no later than the entry"* cannot both hold. **The question:** is a handshake token's
  `expires_at` exactly `created_at + ttl_ms` (bounded by a live entry's `expires_at`), and what does a token minted
  with no `ttl_ms` under an entry that carries `expires_at` carry?
  **Open at 0.8.4.14**: §4.4's sentence and §3.6's *"Optional CEILING (a duration) on the"* comment are unchanged.

- **CSF-91** · **The dialing end's handshake obligations state no satisfaction mode, and one states no level** — affects
  `CORE-HANDSHAKE-DIALER-GRANT-1` and `CORE-HANDSHAKE-DIALER-REPLACED-1`, which are driven through the outbound seam with
  an existing peer as the one dialed (their `satisfaction mode`); the level question below stands. §4.4: *"A serving peer
  that dials sends `grant` with at least its floor."*; §4.2: *"This holds at both ends of a handshake: a token the
  dialing peer delivers to the peer it dials (§4.4, Both ends grant by one rule) is a handshake token that peer
  holds."* No core operation makes a peer dial; the outbound seam (§6.13(b)) does, aimed at another peer under a
  credential that peer minted (§1.4), which is how the two items are driven. `GUIDE-CONFORMANCE` §5.2b.1 (architecture
  repository) says that where a state is not constructible *"the spec **states the satisfaction mode at
  the point of the MUST**"*. The channel-binding document does so for its own dial drives (CSF-7); these two rules do
  not. The first sentence also carries no keyword, and the floor it names is itself a SHOULD (§4.4: *"Implementations
  SHOULD grant at least the following initial scope"*; CSF-15), so "at least its floor" has no fixed level either.
  **The question:** what satisfaction mode discharges these two rules, and is "sends `grant` with at least its floor"
  a MUST?
  **Open at 0.8.4.14** for the §4.4 sentence, which is unchanged. The §4.2 sentence is replaced with the rule it served:
  §4.2 now says *"This holds at both ends of a handshake (§4.4, *Both ends grant by one rule*)"* of *"A mint revokes
  nothing"*. The finding now affects `CORE-HANDSHAKE-DIALER-GRANT-1` and `CORE-HANDSHAKE-DIALER-REVOKES-NOTHING-1`.

- **CSF-92** · **No §9 row states the granter's frame at dispatch** — affects the `drives` §9 half of
  `CORE-CAPTOK-FORM-DISPATCH-1`; blocks no arm. §5.5a surface 1: *"**Dispatch boundary** — when `verify_request`
  checks whether a presented capability covers an incoming request's target path. Conformance gate: V2(a)
  `captok_form_dispatch_minted_pl_presented_xpeer`."* §9.1's only row on the matching: *"Pattern canonicalization
  (§5.4) — canonicalize both path and pattern before calling matches_pattern"*, which does not say against which peer
  a capability's pattern is canonicalized; the one §9.1 row that names the granter's frame is *Mints at a caller's
  request* (surface 4). The row is narrower than its home and does not say so (the shape of CSF-18). Separately, the
  conformance gate is named `captok_form_dispatch_minted_pl_presented_xpeer`, not a `CORE-*` id; this document coins
  `CORE-CAPTOK-FORM-DISPATCH-1` for it, as it did for the `AUTHZ-*` names (CSF-82). **The question:** should §9.1
  row the dispatch surface of §5.5a, and should the vector take a `CORE-*` id?
  **At 0.8.4.14 the first half is moot**: §9.1 has no rows, *"Each is stated once, in its own section, which marks its
  kind (§9); they are not listed again here."* The second half stands: §5.5a still names the gate *"V2(a)
  `captok_form_dispatch_minted_pl_presented_xpeer`"*, and neither the core nor suite §7 gives it a `CORE-*` id.

- **CSF-93** · **At what level does a peer register `keep`'s request and result types?** — affects
  `CORE-KEEP-TYPES-1` (its level). §6.2: *"**A peer that hosts the handler at `system/signature` registers
  `system/signature/keep-request` and `system/signature/keep-result`** at `system/type/*`, as §3.7's handler-op type
  convention says of every handler it installs."* §3.7's convention binds the **name** at MUST (*"the canonical type
  name MUST follow the pattern"*) and states the registration in the indicative: *"implementations register the type
  definitions at `system/type/{type_name}` during handler installation"*. No §9 row lists it (searched §9.1 and §9.5
  for "keep-request", "keep-result"). **The question:** is the registration a MUST, a SHOULD, or descriptive? The item
  is written at MUST pending the answer.
  **Partly decided by 0.8.4.14.** §9.5 lists the two types in *"The conditional class"*: *"**Signature handler (2), when
  `system/signature` is registered** — §6.2: `system/signature/keep-request`, `system/signature/keep-result`."*, and
  suite §5 scores that class as required at a peer that registers the handler: *"`type_system` matches the 54, and §9.5's
  conditional class at a peer that registers its handler"*. **TO-ARCH:** the home sentences still carry no keyword
  (§9.5 *"adds its request and result types where it is registered"*; §6.2 *"registers"*), so the obligation suite §5
  scores is stated in the indicative where it lives. `CORE-KEEP-TYPES-1` stays at MUST, as suite §5 scores it.

- **CSF-94** · **May a peer refuse a `tree:put` of a non-verifying entity at an invariant pointer?** — blocks
  `CORE-SIGNATURE-POINTER-WRITE-1`'s refusal outcome (held `inconclusive`) and `CORE-KEEP-STORES-1` arm (j)'s
  precondition. For *no*: §3.5, *"What sits there is governed like any other path: a peer decides what its own tree
  holds, and a write by another party is a write under the capability it was granted."*, *"**Nothing is permanent at a
  pointer**"*; §6.5, *"A write that names a path is never relocated."*; and, of the capability paths, §6.2 *"No
  content check is added to `tree:put`."* For *yes*: §3.5, *"A peer that stores a signature at an invariant pointer
  SHOULD store one that verifies there."*, and the same paragraph's *"a peer decides what its own tree holds"*. **The
  question:** is a covered `tree:put` at a pointer answered as at any other path (`200`, bound where named), or may a
  peer refuse an entity that does not verify there, and with what code?
  **Open at 0.8.4.14**: every passage quoted is unchanged.

- **A record, not a finding** · **CSF-81 is decided by 0.8.4.14 §6.7,
  and its row in the table above and in §4.9 still reads *open*.** §6.7: *"A caller whose presented capability covers
  the resolved handler at this peer, for any operation, knows that the handler exists, so under that capability a
  denial is `403 capability_denied` `[MUST]`, whether the capability fails on the operation or on the resource"*.
  `CORE-CAPTOK-FORM-DISPATCH-1` now scores a `404 handler_not_found` on (l) and (w) FAIL; the other items the table
  lists against CSF-81 are not in this section.

### 4.11 Chains: linkage, carriage, attenuation, delegation limits, validity, and an authored request's required members

Found while writing §3.11 (0.8). One observation was a defect in this document, not the specification, and is corrected in 0.8: `CORE-ORDER-DEADLINE-BEFORE-CHAIN-1` arm (c) built a chain of N+1 links to exceed a depth bound of N, but §5.5 counts delegations (*"counts delegations: a root alone is depth 0"*, then *"if depth > max_depth:"*), so N+1 links is within the bound. The arm now builds N+1 delegations, which is N+2 links.

Re-read against 0.8.4.14 for check set 0.10: each finding below carries its state at 0.8.4.14 in its last sentence.

- **CSF-95** · **Is 64 the capability-chain depth bound a peer MUST use unless it demonstrates otherwise, or an informative default a deployment may change freely — and where is a peer's bound declared?**
  §5.5: *"max_depth = 64                 ; Implementation-defined; 64 SHOULD be default"* and *"Implementations
  MUST enforce the default of 64 unless they can demonstrate validation cost remains bounded at their chosen
  limit."* §4.10: *"Values are informative recommended defaults, not normative constants."* and *"A deployment MAY
  raise, lower, or widen the bounds and stay conformant."* §4.10 (b) asks only that *"The default maximum MUST be
  finite."*, where (d) asks for *"a finite, declared bound"* and (e)–(h) are *"each finite and declared"*; §9.1
  *Resource-bounds enforcement*: *"Limit *values* are impl/deployment-defined with safe defaults"*. No passage
  names where the capability-chain bound is declared (searched the pinned text for "chain depth", "max_depth",
  "chain_depth_exceeded": no `hello` member, no handler path, no document field). A suite needs the bound N
  to build the chain one delegation past it; at a peer whose bound is not 64 and is stated nowhere, the arm
  meant to be refused is admitted, or the arm meant to be admitted is refused, and neither is the peer's defect.
  **Blocks:** `CORE-CHAIN-DEPTH-1`, `CORE-CHAIN-STEP-ORDER-1` (every arm), `CORE-CHAIN-CARRIED-ONLY-1` (d), and
  the existing `CORE-ORDER-DEADLINE-BEFORE-CHAIN-1` (c), which SKIPs where the peer declares none. **Meanwhile:**
  N is the value the declared posture states, and 64 where it states none (§5.5's MUST).
  **The first half is decided by 0.8.4.14; the second is open.** §5.5 drops the MUST: *"`max_depth` bounds the cost
  of collecting before validation. Its value is §4.10 (b)'s finite declared bound."*, its pseudocode reading *"64 is
  the named default"*; §4.10 keeps *"Values are informative recommended defaults, not normative constants."*, and suite
  §4 says the gate checks *"clean coded rejection + keeps-serving, NOT absolute throughput or a particular limit
  value."* So 64 binds no peer, and a peer's bound is the one it declares, but still no passage says where (searched
  0.8.4.14 for "chain depth", "max_depth", "chain_depth_exceeded", "max_chain_depth": suite §4's
  *"over-`max_chain_depth`"* names the bound and no place it is declared). **Now:** N is the posture's value, else 64;
  where it is 64 undeclared, `CORE-CHAIN-DEPTH-1` (w) and (x), every arm of `CORE-CHAIN-STEP-ORDER-1` and
  `CORE-CHAIN-CARRIED-ONLY-1` (d) are `inconclusive`, named, when the peer's answer shows its bound is not 64, and are
  scored otherwise. A `403` on `CORE-CHAIN-DEPTH-1` (x) is FAIL whatever the bound.

- **CSF-96** · **§9.5a's `CORE-EXCLUDE-UNMATCHABLE-1` asks to mint the capability its own second arm requires the mint to refuse, and its control was written for a rule the text has since replaced.**
  §9.5a, first arm: *"Mint a capability with"* an unmatchable `resources` exclude *"and request `/{peer}/secret`
  → **MUST deny**"*; second arm: *"Second arm: minting or delegating such a capability **MUST be refused**
  (`400 invalid_path`)."* §5.4 agrees with the second: *"At mint, at delegation, and at chain verification, a
  capability any of whose"* `handlers` or `resources` *"scope patterns canonicalizes to `NEVER_MATCH` MUST be
  refused"*. So the first arm's capability cannot be obtained by minting at the peer under test; it can only
  be presented as a link the suite signs. There, §5.4 continues: *"and treated as an invalid capability at
  verification (§5.5): `verify_capability_chain` refuses the link **`403 capability_denied`**"*, which refuses
  every request under it. The row's control was justified as telling *"a working exclusion from a peer that
  denies everything"*; under 0.8.4 denying everything under that link is the conformant answer. Nothing in the
  row says which construction is meant. **Blocks:** nothing scored differently — `CORE-EXCLUDE-UNMATCHABLE-1`
  builds the capability as a delegated link, asserts `403` on both the excluded and an unexcluded target, and
  keeps the well-formed exclude as the control that does still discriminate. The row's wording is the question.
  The mint arm is the capability handler's (→ §3.13).
  **Open at 0.8.4.14**, and the row has moved: §9.5a now reads *"The core tree-operations vector set, which a peer
  claiming `--profile core` passes, is `ENTITY-CORE-CONFORMANCE-SUITE.md` §7."*, and suite §7 carries the row with
  the same two arms. **TO-ARCH:** suite §7's first arm still asks to *"Mint a capability with"* the exclude that its
  second arm, and core §5.4, require the mint to refuse. The suite document's own rule settles which governs — *"On any
  disagreement about what a peer must do, `ENTITY-CORE-PROTOCOL.md` governs, and the statement here is the defect."*
  — so the item follows §5.4, and the row's wording is the defect to route.

- **CSF-97** · **Is a `put` entity whose `content_hash` does not decode refused at the receive boundary, with no `request`, or at `put` admission, naming its envelope?**
  For the boundary: §9.1 *"a `content_hash` of the format byte alone (`h'00'`, or a reserved code such as
  `h'02'`) → `400 invalid_request`, each with no `request` on a frame"*; §4.11's cause order *"the entity test,
  over every entity → hash format, over every `content_hash` and every `included` key (0.8.3.42)"*. For
  admission: §6.3 *"Once §5.2's order has admitted the request, `put` checks in this order: the path check
  (§5.4), then, for a write, `put` admission (structure, then hash, below)"*, whose step 1 refuses *"A
  `system/hash` that does not decode (a truncated varint, an empty digest)"*; §5.2's member types *"stops at
  `params.data`, whose type is the operation's `input_type` and is the handler's to judge"*; §4.11: *"A refusal of
  a frame that passed the boundary names its envelope by `request`."* The `put` entity sits inside
  `params.data`. Whether "every `content_hash`" at the boundary reaches an entity nested there decides whether
  the refusal carries `request`; the code is `400 invalid_request` either way.
  **Blocks:** the naming half of `CORE-TREE-PUT-HASH-MALFORMED-1` (every arm, and control (f)), which records
  `request` verbatim and does not score it.
  **Decided by 0.8.4.14: at `put` admission, named.** §4.11's hash-format cause now reaches *"the root's and every
  `included` value's `content_hash` and every `included` key"*, not a hash nested in `params.data`; §5.2: *"A hash
  inside a `data` is judged where its reader reads it: `params` at member types, the rest by their operations."*; suite
  §8, *Pre-admission refusal emission* (4d): *"a `content_hash` or `included` key that does not decode (a hash in
  `params` is judged where its operation reads it, and named)"*. The §9.1 row that said *no `request`* is gone with
  §9.1's rows. `CORE-TREE-PUT-HASH-MALFORMED-1` now scores the naming: a refusal with no `request` is FAIL.

- **CSF-98** · **§9.1's *Auth boundary status* row says every request-time DENY is `403` but `unresolvable_grantee`; its home and §5.2a put the authentication failures at `401`.**
  §9.1: *"request-time `verify_request` DENY maps to 403 (except `unresolvable_grantee` → 401)"*, and the row
  says *"§8.3's authentication-boundary paragraph is the normative home and this row is a restatement"*. §8.3:
  *"`401` is the **authentication** code: it covers all `system/protocol/connect` proof-of-possession failures
  (§4.6 — session binding, signature, identity binding), every request-time authentication failure (§5.2 step
  2, §5.2a)"*. §5.2a rows *"Author absent"*, *"Author not in envelope `included`"*, *"Signature absent"* →
  `401` `authentication_failed`. The row restates its home incompletely: a reader building from the §9 list
  alone puts a request with no `author` at `403`. **Blocks:** nothing — `CORE-REQUEST-AUTHOR-1` follows the home,
  which the row names as authoritative. Routed as a row defect.
  **Moot at 0.8.4.14:** §9.1 has no rows (*"they are not listed again here"*), and §8.3 and §5.2a, which the item
  follows, are unchanged.

- **CSF-125** · **§5.2's chain-step passes list
  a link's validity at the chain step; §5.5 and the walker put it at step 4, after scope.**
  §5.2, the chain step: *"then every other link test, in §5.5's passes:"* … *"link by link from the leaf, each link's
  signature (a single-sig `granter` whose `key_type` the peer does not verify, `400 unsupported_key_type`), grantee,
  validity and delegation."* and *"The first failing test decides."* Against it, §5.5 *Validity*: *"**Its code is
  emitted at validity's step:** §5.2's order puts validity after the chain step and after scope"* … *"So a link that
  fails this test and a chain-step test (it also outlives its parent, §5.7) answers the chain step's **403
  `capability_denied`**"*; `verify_capability_chain`'s comment: on the request path `validity` is false, *"where every
  link's validity is §5.2 step 4's, judged after scope"*; and §5.2's own order, *"scope (`403 capability_denied`,
  `check_permission`, §6.5) → validity of every link"*. Read literally, pass 4 tests a not-yet-valid link before the
  delegation test it also fails, and answers `capability_not_yet_valid` at the chain step. **Blocks:** nothing —
  `CORE-CHAIN-ORDER-VALIDITY-1` follows §5.5 *Validity*, which states the case. **The question:** is *"validity"* in
  pass 4 the walker's off-request-path use (`validity` true), and should the request path's pass 4 omit it?
  **Decided by 0.8.4.20 §5.2**, pass 4: *"validity and delegation (on the request path, validity is step 4's, after scope, not this pass's)"*. The chain step's list and §5.5's walk now agree. No item moves: `CORE-CHAIN-TIME-PASS-1` (v) and `CORE-AUTHZ-ORDER-1` already score validity after scope.

### 4.12 Revocation, restrictions, mint authority, scope denial, and the granter's frame

Found while writing §3.12 (0.8). §3.11 reached CSF-99 from the other side, and the two are one finding.

- **CSF-99** · **Which link does an unknown or unreadable `delegation_caveats` deny: the link that carries it, or only a link delegated beneath it?** The prose reads it as a property of the carrier. §5.7: *"**`delegation_caveats` is restriction-bearing `[MUST]` (§2.10, 0.8.3.26):** an unknown key in it denies the link, **403 `capability_denied`**; a verifier cannot tell whether an unknown key narrows."* §9.1 *Restrictions fail closed*: *"an unknown `delegation_caveats` key denies the link"*. `ENTITY-NATIVE-TYPE-SYSTEM.md` §9.10: *"`delegation_caveats` is restriction-bearing (ENTITY-CORE-PROTOCOL.md §2.10, §5.7): an unknown field in it denies the link."* §2.10: *"A field inside a restriction-bearing container is fail-closed when not understood."* The algorithm reads only a parent's caveats, and only when a child exists: §5.7 *"caveats = parent.data.delegation_caveats"*, and *"Delegation caveats are enforced per-link in the chain walk (§5.5) — each parent's caveats are checked against its direct child at every step."* **Reading 1:** the carrier is denied, so a leaf with no child that carries an unknown caveat is `403 capability_denied`. **Reading 2:** the caveat governs only delegation from the carrier, and that leaf is admitted, `200`. The two agree whenever the carrier has a child. **Blocks:** `CORE-CAVEAT-UNKNOWN-1` arm (l), recorded verbatim and `inconclusive` on `200` or `403 capability_denied` until ruled (any other answer is FAIL). Every arm of `CORE-CAVEAT-FORM-1` has a link below the caveat.
  **Decided by 0.8.4.14 §5.7 — reading 2.** *"an unknown key in a link's caveats denies every link delegated from it, **403 `capability_denied`**"*, *"The carrier itself is not denied for its own caveats. They are read when a link is delegated from it (`check_delegation_caveats`)."* The prose now says what the pseudocode does. `CORE-CAVEAT-UNKNOWN-1` scores both arms: the child of a carrier is denied (i), and the carrier presented as the leaf is admitted, `200` (l); a `403` on (l) is FAIL. `ENTITY-NATIVE-TYPE-SYSTEM.md` §9.10 still reads *"an unknown field in it denies the link"*, which names no link; the core governs, and the sentence could say *"every link delegated from it"* to match.
  *The same question, from §3.11's side (merged at 0.8):*
  The prose reads as a property of the link carrying the caveats. §5.7: *"**`delegation_caveats` is
  restriction-bearing `[MUST]` (§2.10, 0.8.3.26):** an unknown key in it denies the link, **403
  `capability_denied`**"* and *"**So does a `delegation_caveats` that is present, not null and not a map, and a
  defined caveat present, not null and not of its declared type**"*. §2.10: *"A field inside a
  restriction-bearing container is fail-closed when not understood."* §9.1 *Restrictions fail closed*: *"an
  unknown `delegation_caveats` key denies the link"*. The algorithm reads the container only as a parent's:
  `check_delegation_caveats(parent, child, depth)` begins *"caveats = parent.data.delegation_caveats"*, and
  §5.5 calls it only under *"if i < len(chain) - 1:"*. §5.7: *"Delegation caveats are enforced per-link in the
  chain walk (§5.5) — each parent's caveats are checked against its direct child at every step."* A leaf
  carrying `delegation_caveats: 5`, presented with nothing below it, is `403 capability_denied` on the first
  reading and is never read on the second (`200`). Two suites can each be right by one passage.
  **Blocks:** a leaf arm for a container that is not a map or a mistyped caveat, which `CORE-CAVEAT-FORM-1` does not drive until ruled. Every arm the item
  does drive has a link below the caveat, where both readings agree.
  **Decided with it, by 0.8.4.14 §5.7:** the form defects deny *"as an unknown key does"*, so a leaf carrier whose
  container is not a map, or whose caveat is mistyped, is admitted. The leaf arm is now decidable; check set 0.10 does
  not add it.

- **CSF-81** (filed in §4.9) · **Decided by 0.8.4.14 §6.7 for the items here:** *"A caller whose presented capability covers the resolved handler at this peer, for any operation, knows that the handler exists, so under that capability a denial is `403 capability_denied` `[MUST]`, whether the capability fails on the operation or on the resource"*. `CORE-EXISTENCE-LEVEL2-1` (g), (rm), whose Ce covers the tree handler, score a pair of `404 handler_not_found` FAIL. The §6.7 quotation in `CORE-REVOKE-OWN-TOKEN-1`, `CORE-REVOKE-AUTHZ-OPERATION-1` and `CORE-CONSTRAINT-UNDECLARED-1` is re-quoted from this sentence; their outcomes do not move.

### 4.13 The capability handler: `request`, `delegate`, `configure`, `revoke`

Found while writing §3.13 (0.8).

- **CSF-100** · **Does `revoke` refuse a `token` that is the zero hash, or one that is not a well-formed hash, and with which code?** §1.2 recognizes the zero hash by value *"wherever this document names it, before any test of the format code, and whatever formats the peer runs."* No passage names it at `revoke`, and §6.2 says *"The handler's behavior is path-agnostic and uniform across all caps"*, the marker path being built from `params.token`. §1.2: *"No other byte string is the zero hash: an empty byte string, a shorter or longer run of zero bytes, or an all-zero digest under another format code is judged as any other `system/hash` is at that site."* The `revoke` site does not say how it judges one. Searched the core text for `ZERO_HASH`, "zero hash" and "non-zero": nothing at §6.2's `revoke` or at `revoke-request`. **Affects:** `CORE-CAP-REVOKE-ZERO-TOKEN-1`, where a `400` that writes nothing is PASS and a `200` or another `4xx` is `inconclusive` until ruled; `CORE-CAP-REVOKE-PARAMS-1` drives only an absent or non-byte-string `token`.
  **Decided by 0.8.4.14 §6.2 and §1.2, for `ZERO_HASH`:** `revoke` writes the marker for the hash it is given (*"The handler writes a revocation marker at `system/capability/revocations/{cap_hash_hex}` — the only revocation authority (§5.1)."*), its *"behavior is path-agnostic and uniform across all caps"*, and no rule names a `ZERO_HASH` case there, while §1.2 recognizes the zero hash only *"wherever this document names it"*. So `revoke` of `ZERO_HASH` writes its marker and answers `200`. `CORE-CAP-REVOKE-ZERO-TOKEN-1` now scores `200` with the marker bound PASS, and any refusal FAIL. **Note:** a core draft amendment (`-C` Am. 5, row 59), not folded in 0.8.4.14, would make this `400 invalid_params`; the item scores the folded text until that amendment folds, and is restated then. **Read since (2026-12-10), for a `token` that is a byte string but not a well-formed hash:** `400 invalid_params`, by §1.2 (*"judged as any other `system/hash` is at that site"*), §4.11's definition of a malformed hash, and §5.2's `params.data` judgement, the reading the core states at `put`'s `expected_hash`. `CORE-CAP-REVOKE-TOKEN-MALFORMED-1` scores it. **TO-ARCH:** `revoke` itself names no judgement of its `token`; one sentence there would leave nothing to read.
  **Decided again by 0.8.4.20 §3.6, for `ZERO_HASH`, the other way:** *"a `token` that is `ZERO_HASH` (§1.2) names no token and is refused **`400 invalid_params`**"*. `CORE-CAP-REVOKE-ZERO-TOKEN-1` scores the refusal, and a `200` is FAIL.
- **CSF-101** · **A remote caller's `delegate` whose request is also defective: `501` (the caller is not local) or `400` (the params)?** §3.6: *"the handler validates that the caller is the local peer (else returns `501 unsupported_operation` — v7.63 F1), that the caller holds the parent directly (`parent.grantee == caller's authenticated identity`), and that grants are a subset of parent's"* — a list, not stated as an order. §3.6 item 1: *"`configure`, `request` and `delegate` MUST refuse a request whose `grants` is absent or not an array, or carries a grant that is not readable: `400 invalid_request`."* §5.2: *"It stops at `params.data`, whose type is the operation's `input_type` and is the handler's to judge (`400 invalid_params`)."* Also undecided: whether a local caller's zero-hash `parent` is refused, and how. **Blocks:** `CORE-CAP-DELEGATE-REMOTE-1` drives well-formed params only; `CORE-CAP-DELEGATE-ZERO-PARENT-1` drives a zero `parent` from a remote caller, where `501 unsupported_operation` is PASS and any `4xx` is `inconclusive` until ruled.
  **Decided by 0.8.4.14 §3.6 and §5.2 — `501`, whatever the params.** §3.6: *"; caller invoking delegate is rejected with 501 unsupported_operation"*; §5.2's order ends *"operation-existence (`501 unsupported_operation`, a handler with no runnable body included) → the handler"*, and member types *"stops at `params.data`, whose type is the operation's `input_type` and is the handler's to judge (`400 invalid_params`)"*. The gate precedes every judgement of the params. `CORE-CAP-DELEGATE-ZERO-PARENT-1` scores `501` PASS and any `4xx` FAIL, now over a zero `parent` (z) and an absent `grants` (g); `CORE-CAP-MINT-GRANTS-FORM-1`'s `400` is not reachable at a remote `delegate`. **Still open:** a local caller's zero `parent`, not reachable over the wire (CSF-108). **TO-ARCH:** the decision rests on reading the same-peer test as §5.2's operation-existence step. §3.6's prose still lists it with the parent and subset tests as what *"the handler validates"*, and §5.2a now lists `delegate` among the mints whose excess is `403 scope_exceeds_authority`, a code §3.6 does not give its subset test. One sentence placing the same-peer test at operation existence would leave nothing to read.
- **CSF-102** · **May `request` mint a token narrower than the ask?** §6.2 step 4: *"Mints a token with the request's `grants` (now validated as bounded by both ceilings)"*, with *"**Subset-validation, not intersection.**"* and *"The request payload IS the answer."* Against that, §3.6 on `request.grants`: *"Requested scope — the peer asks for this, the handler decides."* **Affects:** `CORE-CAP-REQUEST-GRANTS-EXACT-1`, where an equal grant is PASS, a wider one FAIL, and a narrower one `inconclusive` until ruled.
- **CSF-103** · **`request`'s exact `MIN_DEFINED` names three terms and omits the matched entry's own `expires_at`.** §6.2 step 4 defines the value as *"expires_at = MIN_DEFINED("* over three terms, and its note says a check *"must assert `200` **and** the exact `MIN_DEFINED` value"*. §6.2 also: *"A mint under a live entry (`request`, the handshake, `renew`) gives its token an `expires_at` no later than the entry's."* §4.4: *"A token minted under a live entry that carries `expires_at` (§6.2 *Mints at a caller's request*) expires no later than the entry."* Is the entry's `expires_at` a fourth, absolute term? **Blocks:** the arms of `CORE-CAP-REQUEST-CLAMP-1`, `CORE-CAP-REQUEST-POLICY-TTL-1` and `CORE-CAP-REQUEST-TTL-OVERFLOW-1` in which that `expires_at` would bind; they SKIP, naming this finding.
- **CSF-104** · **A mint whose `grants` is malformed: `400 invalid_request` (§3.6 item 1) or `400 invalid_params` (§5.2)?** Both passages are quoted under CSF-101. A `grants` that is absent, not an array, or missing a required dimension is both a §3.6 item 1 defect and a `params.data` that does not have its `input_type`, and neither passage yields to the other. **Blocks:** the code of every arm of `CORE-CAP-MINT-GRANTS-FORM-1` (`invalid_request` PASS, `invalid_params` `inconclusive`). It bears equally on §3.9's `CORE-MINT-PEERS-FORM-1` (c) and (d).
- **CSF-105** · **The grantee of a token `request` mints is not stated.** §6.2 step 1: *"Resolves the caller's authenticated identity (§5.5; the identity attached to the EXECUTE envelope's signature)."* — used for the policy lookup; step 4 names no grantee. For `delegate` it is stated: *"Delegate v1 is self-attenuation only: grantee = caller's authenticated"* identity. Searched §3.6, §6.2 and §6.9a for "grantee". The caller as grantee is entailed, since the token must be usable by its caller, but not stated. **Affects:** no item asserts it; §3.9's `CORE-AUTHZ-SCOPE-EXCEEDS-1` witness and every T(…) assume it.
- **CSF-106** · **`configure` with a `peer_pattern` that is absent or not text: classification's `400 invalid_request`, or member typing's `400 invalid_params`?** §6.2's classification ends *"anything else → `400 invalid_request`."*, and *"**`configure` MUST refuse a `peer_pattern` that is none of the three forms `400 invalid_request` `[MUST]` (0.8.3.24)**"*. Against that, §5.2's `invalid_params` sentence (CSF-101), and §3.6 types `peer_pattern` as a required `primitive/string`. **Blocks:** nothing; not driven.
- **CSF-107** · **§9.1 rows almost none of §6.2's capability-handler operation rules.** Searched §9 for "partial", "withdraw", "CAP-", "ttl", "lowercase", "hex", "policy entry", "peer_pattern", "MIN_DEFINED", "clamp", "capability:request" and "result envelope". Only *Mints at a caller's request*, *Revocation at every link*, *Grant readability*, *Issuance records* and *Policy-derived authenticate grant* touch the subject, and none lists the empty write, removal, the clamp, §5.6's term rules, `configure`'s pattern forms and classification order, the policy ceiling at `request`, the result envelope's `included`, handler-set timestamps, or §3.5's lowercase hex. An absence, of CSF-30's and CSF-32's kind. **Affects:** why most §3.13 items quote the home only.
  **Superseded by 0.8.4.14 §9.1**, which no longer lists rows: *"The floor is every requirement this document states at MUST or MUST NOT, under both profiles (§9.0)"* … *"Each is stated once, in its own section, which marks its kind (§9); they are not listed again here."* Every §3.12–§3.14 item now cites its home and, where one states the drive, an entry of `ENTITY-CORE-CONFORMANCE-SUITE.md` §8. Of that section's entries, two reach §3.13: *Issuance records and the restart rule* (`CORE-CAP-REQUEST-NONCE-1`, `CORE-CAP-REQUEST-RECORD-1`) and *Unimplemented operation on a registered handler* (`CORE-CAP-DELEGATE-REMOTE-1`). The entry's *"a failed record write fails the mint and delivers nothing"* has no item: no wire input makes p's store fail.
- **CSF-108** · **"MUST provide all four operations" has no wire-constructible state for `delegate`.** §6.2: *"Implementations MUST provide all four operations on the capability handler (`request`, `revoke`, `configure`, `delegate`)."* §3.6 gives a remote caller `501`, and §6.2 defines `501` as *"a handler IS registered at the path, but does not implement the named operation"*. A conformance client is always remote, so a peer that implements `delegate` and one that does not answer it alike, and no satisfaction mode is stated (`GUIDE-CONFORMANCE` §5.2b.1). **Blocks:** the admitted arm of `CORE-CAP-DELEGATE-REMOTE-1`.
- **CSF-118** · **Does `request` look up a caller's Base58 policy entry?** §6.2 *Resolution*: *"An exact match on `{caller_peer_hex}` takes precedence; failing that, an exact match on the caller's Base58 peer-id (the pre-contact form above); otherwise the `default` entry is the fallback"*, and in the list of forms, *"Resolution order is hex, then Base58, then `default`."* Against that, the step that runs at `request`, §6.2 *Evaluation contract for `request`* step 2: *"Looks up the policy entry at `system/capability/policy/{caller_peer_hex}`; falls back to `system/capability/policy/default` if no specific match"* — no Base58 step — and §6.9a.1's three-step list is headed *"Resolution at authenticate-time"*. A peer that follows step 2 as written resolves a caller with only a Base58 entry to `default`. **Affects:** `CORE-CAP-POLICY-RESOLUTION-1` arm (b), where the Base58 entry's `403 scope_exceeds_authority` is PASS and the fallback's `200` is `inconclusive` until ruled.
  **Decided by 0.8.4.14 §6.2**, step 2: *"Looks up the policy entry by *Resolution* above: the hex form, then the Base58 form, then `default`."* `CORE-CAP-POLICY-RESOLUTION-1` (b) scores the fallback's `200` FAIL.
- **CSF-85** (filed in §4.9) · **Decided by 0.8.4.14 §6.2**, step 4: *"If `expires_at` is not later than `created_at`, the mint is refused, **403 `capability_expired`** (rule 2 of *Mints at a caller's request*)."* A `request` with `ttl_ms: 0` is refused. `CORE-CAP-REQUEST-TTL-ZERO-1` scores `403 capability_expired` PASS and any `200` FAIL.

### 4.14 Multi-granter roots

Found while writing §3.14 (0.8).

- **CSF-109** · **No core operation yields p's signature over a root a caller built, and the multi-signature MUSTs name no satisfaction mode.** §5.1: *"A root the peer's key signs outside any operation of the peer (an operator's or an embedding application's act, a multi-sig co-signature) is recorded by the act that signs it, through a tree write to its record path; until then it is refused here."* §7.3: *"A peer's identity key signs only (a) the content hash of an ECF entity it has decoded and decided to sign, and (b) the domain-tagged inputs a specification names"* and *"It never signs a bare hash a caller supplies."* Against these, the floor binds the behaviour and says a check set drives it: §9.1 *"Multi-signature granter verification (§3.6, §5.5) — when a cap's `granter` is a `system/capability/multi-granter`:"* … *"verify K-of-N signatures from the `signers` set"*; §9.1 *Issuance records and the restart rule*: *"A check set drives:"* … *"a root the peer's key signed outside any operation of the peer is refused until its record is written, then admitted;"*; and §9.0 puts `multisig` in the core-profile category set. `GUIDE-CONFORMANCE` §5.2b.1 (outside the pin): "Before a vector is pinned MUST, the state it requires MUST be shown constructible by a conformance client. Where it is not, the spec states the satisfaction mode at the point of the MUST". Searched §6 for an operation that signs an entity a caller built: `request`, `register` and `authenticate` mint roots whose single `granter` is the peer, and `keep` stores a signature and makes none (§6.2 *the signature handler*); no core operation's result is a `system/capability/multi-granter` root. **Undecided:** how a check set obtains p's co-signature — an operator-held key, an operator co-signing seam, a `system/validate/*` test handler, or a declared exclusion. **Blocks:** every arm of §3.14 that needs p's signature — all of it except `CORE-MULTISIG-FORM-ORDER-1` (f)/(f′) and the deny arms `CORE-MULTISIG-LOCAL-LISTED-1` (nl) and `CORE-MULTISIG-LOCAL-SIGNED-1` (ls), (fg), whose controls still need it. **Bears on two existing items:** `CORE-BOUNDARY-AUTHOR-FORMAT-1` (h)–(i), whose setup needs a multi-granter root whose threshold the other signers meet, and `CORE-CHAIN-SIGNATURE-FROM-STORE-1` (b), which needs a root the responder has signed and recorded. **Meanwhile:** §3.14's Terms declare the seam as posture data, and every arm that needs it is SKIP, named, where the posture declares none.
  **Partly decided by `ENTITY-CORE-CONFORMANCE-SUITE.md` §8** *Issuance records and the restart rule*: *"Satisfaction mode, for this arm and §5.5's multi-signature accept arm: driven by a harness holding the peer's identity key: it co-signs the root outside any operation of the peer, writes its record (§5.1), and presents it"*. That is §3.14's seam (k), now the stated mode for `CORE-ROOT-OFF-PROTOCOL-RECORD-1` and `CORE-MULTISIG-ACCEPT-1`. (The §9.1 rows quoted above are gone: §9.1 is now one paragraph.) **TO-ARCH, still open:** the mode is stated in the suite document, not at the point of the MUST (§5.1, §5.5), which is where `GUIDE-CONFORMANCE` §5.2b.1 asks for it; and it is stated for two arms only. The R0 antecedent and the controls of `CORE-MULTISIG-FORM-1`, `CORE-MULTISIG-ROOT-ONLY-1`, `CORE-MULTISIG-FORM-ORDER-1` (ms, is), `CORE-MULTISIG-THRESHOLD-1`, `CORE-MULTISIG-LOCAL-LISTED-1`, `CORE-MULTISIG-LOCAL-SIGNED-1` and `CORE-MULTISIG-FRAME-1` need the same co-signature, and whether the entry's mode reaches them is not said. The items use seam (k) under the same posture declaration, and SKIP, named, without one.

- **CSF-110** · **May a peer refuse, at envelope decode, a request that carries an M3-invalid token outside its presented chain — and does an M3 refusal made at decode name its envelope?** §3.6: *"These are checked at chain-walk entry in `verify_capability_chain` for every entity in the chain (MUST), SHOULD before adding a cap to the content store, and MAY at envelope decode."* and *"regardless of which pipeline layer detects an M3 violation, when the rejected entity is a `system/capability/token` the caller MUST be surfaced `403 capability_denied`"*. Against a refusal of an entity outside the chain: §5.5's M3 pass ranges over the chain (*"for entity in chain:"*); §6.5: *"Being carried writes nothing to the store or the tree."*; §5.2: *"The constraint is on the emitted `(status, code)`: an implementation MAY do the work in any order, and MUST emit the first failing step's code."* — and where the presented chain is valid, no step fails. On naming: §5.2, *"What comes before the order."* — the receive boundary *"refuses with no `request`"* — and *"Every refusal from member types on names its envelope (§3.3)."* An M3 refusal at decode is a refusal before member types with a code the receive boundary does not use. **Undecided:** (1) whether an M3-invalid `system/capability/token` carried in `included`, and not a link of the presented chain, may be refused at all or must be ignored; (2) whether an M3 refusal made at envelope decode names its envelope, as the chain step's does. **Blocks:** the naming expectation of `CORE-MULTISIG-FORM-1` (an unnamed `403 capability_denied` is `inconclusive`). No item drives (1): the input is excluded from every domain.

- **CSF-111** · **Within the chain step, M3 against a signer's address format: ordered only by the pseudocode.** §5.2 orders the chain step in prose: *"Then the chain is collected once, over what the request carries (§5.5)"* … *"Then the `minted_under` test, over that collection; then every other link test."* M3 and the format test are both other link tests. §5.1: *"refused named, `400 unsupported_content_hash_format`, at the step that resolves it"*; §5.2: *"Every address `verify_request` resolves is tested for its format where it sits, never only where it is looked up `[MUST]` (0.8.3.42)."* §3.6 orders M3 against signatures only: *"M3 structural validity is checked before signature verification on the same cap"*. The §5.5 pseudocode runs the M3 pass first (*"if multi.threshold < 2 or multi.threshold > len(multi.signers): return DENY"*), then *"Every address the walk resolves, tested for its format where it sits"*. The two refusals carry different codes (`403 capability_denied`, `400 unsupported_content_hash_format`), so the order is observable on a root that fails both. **Undecided:** whether the pseudocode's order among link tests is normative where it changes the emitted code. **Blocks:** `CORE-MULTISIG-FORM-ORDER-1` arm (f). **Meanwhile:** the arm asserts the pseudocode's `403 capability_denied` and scores `400 unsupported_content_hash_format` `inconclusive`. The same question applies to §5.4's unmatchable-pattern test, which the pseudocode also runs *"with M3's structural checks and before any signature"*, ahead of the format pass; no item in §3.14 drives it.
  **Decided by 0.8.4.14 §5.2**, which now orders the chain step's link tests in prose: *"over every link, the structural tests: the type, M3, and a path-scope pattern that canonicalizes to `NEVER_MATCH` (`403 capability_denied`)"*, then *"over every link, the format of every address it carries (`400 unsupported_content_hash_format`)"*, and *"The first failing test decides."* `CORE-MULTISIG-FORM-ORDER-1` (f) scores `403 capability_denied` PASS and `400 unsupported_content_hash_format` FAIL. The unmatchable-pattern test sits in the same structural pass as M3, so its order against the format test is decided the same way.

- **CSF-112** · **Only M3 is defined; M1, M2, M4 and M6 are cited as if they were defined, and M5 does not occur.** §3.6 defines *"M3 — validity constraint (normative)."* The others are only cited: §3.6 *"instead of one from a single granter (§5.5 M4/M6)"*; §5.5 *Root trust*, *"MUST have signed (M6 above)"*, where "above" holds only the pseudocode comment *"Root check — root granter must be the local peer (M6: generalized for multi-sig)"*; the token schema's *"multi-sig root (M1/M2)"*; §9.1 *"local peer in `signers` AND signed — §5.5 M6"*; and §5.5's writer check, *"Multi-sig granter (M7, strict-with-signature)"*. Searched `ENTITY-CORE-PROTOCOL.md` for each label as a whole word (the labels in `ENTITY-CHANNEL-ECS.md` and the crypto-agility corpus name other things). **No item blocked:** §3.14's items cite the prose and pseudocode each label points at, never a label. A citation to "M4" or "M6" cannot be resolved in the pinned text.

### 4.15 Type publication: the §9.5 floor

Found while writing §3.15 (0.9).

- **CSF-113** · **One floor type, two definitions in one document.** `ENTITY-NATIVE-TYPE-SYSTEM.md` gives
  `core/envelope` in §5.4 (*"Composition Examples"*) with `included: {"map_of": {"type_ref": "primitive/any"},
  "optional": true}`, and in §8.3 with the same field plus `"key_type": "system/hash"`. The two hash differently.
  Nothing in the text says an example block is not a definition. `CORE-TYPE-FLOOR-DEFINITION-1` takes both as
  REF(`core/envelope`), and a peer matching either passes the arm.
  **Check set 0.10: decided by 0.8.4.14 §9.5.** *"each type has one definition, in the section its class cites"*,
  and for `core/envelope` that section is the core's §3.1 (*"the envelopes: §3.1, §3.1.1"*). The type system's §8.3
  now reads *"Defined by `ENTITY-CORE-PROTOCOL.md` §3.1, which is its home"*. REF(`core/envelope`) is read from the
  core alone, and there is one. (The §5.4 example that remains is the first TO-ARCH below.)
- **CSF-115** · **Which `core/envelope` is published, when the two documents give the envelopes different
  shapes.** `ENTITY-NATIVE-TYPE-SYSTEM.md` gives `core/envelope`'s `root` and `included` values as `primitive/any`
  (§5.4, §8.3), and `system/protocol/envelope` as extending `core/envelope` with no fields of its own (§5.4, §9.1,
  Appendix B: *"system/protocol/envelope extends with no additional structural fields"*). The core gives
  `system/protocol/envelope` its own `fields`, `root` and `included` both `core/entity` (§3.1), and says of
  `system/envelope` that it is *"Structurally identical to `system/protocol/envelope`"* (§3.1.1). A peer that keeps
  the type system's `extends` and the core's field types can do so only through a `core/envelope` whose values are
  `core/entity`, which is neither document's. Until it is ruled, `CORE-TYPE-FLOOR-DEFINITION-1` arm
  `core/envelope` passes on the type system's definition (REF) by its rules (i)–(iii), and an answer that matches
  that definition with `root` and `included` typed as the core types them (REF′) and nothing else is `inconclusive`,
  the match recorded: REF′ is no document's definition, so a match to it is a reading, not a pass.
  **Check set 0.10: decided by 0.8.4.14 §3.1 and §9.5.** §3.1 now gives the block *"core/envelope := {"* with
  `root` typed *"{type_ref: "core/entity"}"* and `included` *"{map_of: {type_ref: "core/entity"}, key_type:
  "system/hash", optional: true}"*, and *"`system/protocol/envelope` and `system/envelope` (§3.1.1) extend it and
  differ from it only in what their root means."* §9.5: *"A core block determines its published entity `[MUST]`."*
  The reading this finding called REF′ is now the text's definition. REF′ and its `inconclusive` outcome are
  withdrawn, and the arm is scored against the 0.8.4.14 block.
- **CSF-114** · **The core and the type system define six floor types differently.** For
  `system/protocol/envelope`, `system/capability/grant-entry`, `system/capability/revocation`,
  `system/capability/token`, `system/handler` and `system/tree/put-request`, the core's `N := {…}` definition and
  `ENTITY-NATIVE-TYPE-SYSTEM.md`'s block (in §9, §10 and Appendix B) differ: members present in one and not the
  other (`revoked_at`, `nonce`, `expected_hash`, `allowances`, `constraint_keys`, `expression_path`), a
  `type_ref` against a `union_of` (`token.granter`), `core/entity` against `primitive/any`
  (`put-request.entity`), and `fields` against `extends` (`system/protocol/envelope`). §9.5 places the shape in
  *"the cited section of this spec"*, and the type system's Appendix B calls itself a supplement (*"These supplement
  §9 and §10 with a consolidated reference."*), so the item reads the core's (REF, rule 1). The restatements are
  stale; no item reads them.
  **Check set 0.10: decided by 0.8.4.14 §9.5.** *"Where the other document holds a copy, the copy is a reference to
  the home."* The type system's §9 and §10 entries for core-homed types now read *"its published entity follows that
  document's §9.5 rule"*. REF(N) is read from HOME(N) alone (§3.15), so a copy elsewhere is never a REF.
- **CSF-126** · **A copy that differs from its home is still printed.** `ENTITY-NATIVE-TYPE-SYSTEM.md` §5.4
  (*"Composition Examples"*) still gives a `system/type` block named `core/envelope` whose `root` is *"{"type_ref":
  "primitive/any"}"* and whose `included` has no `key_type`, while its home, the core's §3.1, types both
  `core/entity`. §9.5 makes the home govern (*"the copy is a reference to the home"*), so no item is blocked. But
  the example is a copy that does not match what it refers to, and the type system's §5.4 does not say that it is
  illustrative.
  **Decided by `ENTITY-NATIVE-TYPE-SYSTEM.md` 4.17 §5.4**: the copy now reads *"core/envelope's published form; its home is ENTITY-CORE-PROTOCOL.md §3.1"*, its `root` and `included` typed `core/entity`, so it agrees with its home. No item moves: REF(N) is read from the home (§3.15).
- **CSF-127** · **The published-entity rule is stated for core blocks only.** §9.5's *"A core block determines its
  published entity `[MUST]`"* covers the 37 core-homed floor types. For the 17 the type system homes, the matching
  MUST is its Appendix A's (*"Implementations MUST produce matching content hashes for these definitions."*). That
  covers the primitives and the meta-types it lists in A.1 and A.2, and does not name `entity`, `core/entity` or
  `system/deletion-marker`. For those three, `CORE-TYPE-FLOOR-DEFINITION-1` relies on §9.5's *"each type has one
  definition"* alone. `ENTITY-CORE-CONFORMANCE-SUITE.md` §5 says a published type *"is matched against its home"*
  without saying whether matching is by content hash or by structure. The item matches by content hash.

### 4.16 Handlers: the bootstrap handlers as published, and `register`

Found while restating §3.16 against 0.8.4.14 (0.10).

- **CSF-128** · **§6.2 does not give the tree and connection handlers' operation specs.** §6.2's code block writes
  the tree handler's operations as *"operations: { get: {...}, put: {...} }"* and the connection handler's as
  *"operations: { authenticate: {...}, renew: {...} }"*. It writes out the specs of the capability and handlers
  handlers, `input_type` and `output_type` included. §3.7's convention (*"the canonical type name MUST follow the
  pattern `{handler-path}/{op-name}-request`"*) covers only a type *"that does not pre-exist as a semantic type"*.
  So nothing says whether the tree handler's interface names `system/tree/get-request` for `get`, or names no type.
  `CORE-HANDLER-BOOTSTRAP-1`'s **io_types_valid** and **output_types** are `not-applicable` for `tree` and `connect`
  until the specs are written out.

### 4.17 The tree handler

Found while writing §3.17 (0.9).

- **CSF-116** · **A deletion marker bound in the live tree: §9.5a's vector against the type system's invariant.**
  §9.5a `CORE-TREE-DELETE-1`: *"`system/tree:put` of `system/deletion-marker` at a bound path → 200; subsequent
  `get` returns the marker (not the prior entity); listing omits the path under the §6.3 filter convention."*
  `ENTITY-NATIVE-TYPE-SYSTEM.md` §4.9: *"Deletion markers MUST NOT be bound in the live location index."* and
  *"Applications binding `system/deletion-marker` entities directly via `tree:put(path, marker_entity)` is not
  protocol-prohibited (the tree layer does not interpret entity types) but is **undefined application-level
  behavior**"*. The vector asserts an outcome the type system calls undefined, and §6.3 states no listing rule that
  omits a bound path by its entity's type. `CORE-TREE-DELETE-1` scores `put` and `get`, which neither passage
  contests (the tree layer does not interpret entity types); its listing arm passes a listing that omits the path,
  as the vector asks and the undefined behaviour allows, and records one that still names it `inconclusive`.
  **Check set 0.10: decided by 0.8.4.14.** The vector, now `ENTITY-CORE-CONFORMANCE-SUITE.md` §7, removes the
  binding: *"`system/tree:put` with `entity` absent or null at a bound path → 200"*. §9.5 says of the marker:
  *"The tree layer interprets no entity type: a marker put at a path is an ordinary binding."* No listing rule by
  entity type remains, and `CORE-TREE-DELETE-1` is restated to the new vector (§3.17).
- **CSF-129** · **The deletion vector asserts two outcomes its home does not state.** `ENTITY-CORE-CONFORMANCE-SUITE.md`
  §7 `CORE-TREE-DELETE-1`: *"a subsequent `get` → 404"* and *"emit fires `deleted`"*. §6.3 states the removal's
  own answers (*"When a binding is at the path, it is removed and `put` answers `200`"*, and `404 not_found` where none
  is), and §3.9's `put-request` the same. No section states what a `get` of an unbound path answers, and elsewhere
  this document records that answer as not decided by the core. The vector's `404` carries no code. And the
  `deleted` event (§6.10) is observable by no core operation over the wire, while the vector states no satisfaction
  mode for it (`GUIDE-CONFORMANCE` §5.2b.1). `CORE-TREE-DELETE-1` asserts the `get`'s `404` because the vector is
  normative for `--profile core` (§9.5a) and nothing in the core contradicts it; it records the code, and does not
  drive the event.

- **CSF-131** · **May a deletion marker be bound in the live tree?** — affects `CORE-TREE-DELETION-MARKER-1`. Core §9.5, at 0.8.4.15: *"The tree layer interprets no entity type: a marker put at a path is an ordinary binding."* `ENTITY-NATIVE-TYPE-SYSTEM.md` §4.9 (4.15), *Live-tree invariant*: *"Deletion markers MUST NOT be bound in the live location index."* The type system's sentence sits among version-transcription operations, which translate marker bindings to live-tree unbinds, and can be read as addressed to them; read on its own it forbids the binding the core's sentence admits. The item follows the core, the tree handler's home (§6.3). **The question:** does §4.9's invariant bind a caller's `tree:put` of a marker, or only the operations that apply a version?

### 4.18 Declarations, bounds and namespaces

Found while writing §3.18 (0.9).

- **CSF-117** · **"Declared" names no place to read the declaration.** §4.10: *"enforce a finite *declared* bound and
  reject over-limit cleanly while continuing to serve"*, and (d)–(i) each say *"finite and declared"*. No member,
  entity or path in the core carries a peer's declared maximum envelope size, so a check can read it only from data
  its operator supplies. `CORE-BOUND-PAYLOAD-1`, §3.19's OVER and G, and `CORE-PREAUTH-DEPTH-1` read each bound
  from the posture and, where the posture has none, use the table's *"Recommended default (non-normative)"*; an arm
  scored at a value the peer never declared is scored at an assumption. `CORE-PREAUTH-DEPTH-1` therefore drives one
  level past the bound and controls at the bound itself, so a peer whose undeclared bound is lower than the default
  refuses the control and the item is `inconclusive`, never PASS.
  **Check set 0.10: still open at 0.8.4.14, its reading confirmed.** §4.10 is unchanged on the point:
  *"**Values are informative recommended defaults, not normative constants.**"* It still names no place where a
  bound is declared. Where the posture declares none, `CORE-BOUND-PAYLOAD-1` and `CORE-PREAUTH-DEPTH-1` find the
  peer's own edge and drive one past it. A peer with no edge inside the search scores `inconclusive`, never PASS.
  §3.19's OVER and G are still driven at the recommended default where the posture declares none, and are recorded
  as driven at an assumption.

### 4.21 Many requests on one session, and load

Found while writing §3.21 (0.9).

- **CSF-119** · **A `dispatch-outbound` target written bare: at the caller, or at the peer?** `GUIDE-CONFORMANCE`
  §7a.1 defines the test handler's `target` as the *"pattern to invoke **at the caller**, e.g.
  `system/validate/echo`"* — its own example is peer-relative — and its behaviour as *"originate **exactly one**
  outbound EXECUTE via the §6.11 reentry sender → `operation` on `target`, **back to the caller over the same
  inbound connection**"*. §1.4: *"Peer-relative URIs (no `entity://` prefix) are implicitly scoped to the local
  peer. Fully qualified URIs are required when referencing another peer's data."* Read by §7a.1, a bare target is
  sent back to the caller; read by §1.4, the peer that reads it resolves it in its own namespace and serves it
  there, and the call never reaches the caller. `CORE-CONCURRENT-REENTRY-1` and
  `CORE-CONCURRENT-NO-HEAD-OF-LINE-1` drive the caller named as §1.4 names another peer (`entity://{Q}/…`), which
  both passages send to the caller, and keep the guide's literal form as arm `bare`: a bare call that reaches the
  caller is scored as the other arms are; one served at the peer without reaching it is `inconclusive` until this
  is ruled.
  **Check set 0.10: still open at 0.8.4.14.** §1.4's sentence is unchanged. The core still defines no test handler,
  so the guide's `target` stays its only definition.

