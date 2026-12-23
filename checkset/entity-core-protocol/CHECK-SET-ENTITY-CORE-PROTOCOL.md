# Check Set — Entity Core Protocol, core profile

**Version**: 0.7 (DRAFT — group 1 of 5, the channel and the session; and from group 2, `authz`)
**Status**: Draft. Results of suites built from this document are reported beside each run, never in it: this
document is what a suite author is handed, and a recorded result in it would be an answer key.
**Reads**: `ENTITY-CORE-PROTOCOL.md` **0.8.4**, sha256
`79f84bb1b76d3e05dfbba9690b745bda845f9965eab1fa6cb2d9e35157548668`, with the channel-binding documents
and test-vector corpora it makes normative at that version. All are pinned byte-for-byte under
`spec-data/entity-core-protocol/v0.8.4/` (see its `MANIFEST.md`).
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
| **drives** | the section that is the rule's home, quoted, **and** the `ENTITY-CORE-PROTOCOL.md` §9 row that lists it, quoted. Where the two say different things, the item says so |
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

## 3. Items — group 1: the channel and the session

### 3.1 The channel, transport messages, and the `plain` and `ecs` bindings

All quotations are from the pinned `ENTITY-CORE-PROTOCOL.md` 0.8.4 unless another document is named; `ENTITY-CHANNEL-PLAIN.md` 1.4 is "PLAIN" and `ENTITY-CHANNEL-ECS.md` 1.1 is "ECS". Two terms are used in every item below:

- **"Closed with no byte"**, as every item here uses it: after the drive the suite receives zero further bytes from the peer, and the transport ends within a window W that the suite declares (the text pins no deadline). The probe or next drive step sent after W is never answered. Any byte received → FAIL. If the transport is still open at W and the later probe is unanswered, the result is `inconclusive`, with the observation recorded. If the probe is answered → FAIL.
- **"The probe"**: an authored request that the item's own setup shows the session's grant answers `200` (§2.4b antecedent), carrying `expires_at` over `plain` (§4.2a). `connect:renew` would avoid authority setup, but avoid it as the probe: under §4.2 (0.8.3.38) a freshly minted token revokes the identity's previous one, so the suite could revoke its own shared credential (the `shared_credential` row's failure).

**The channel (§4.0, §4.0a)**

#### `CORE-CHANNEL-TCP-ECS-1` — a listening peer accepts `ecs` over TCP

| field | |
|---|---|
| level | MUST (`[MUST · reach]`) |
| class | behavioural |
| drives | §4.0a: *"**A listening peer accepts `ecs` over TCP `[MUST · reach]` (0.8.3.31).** It MAY listen on any other transport besides. A peer that only dials needs no listener."* §9.1: *"The channel and the session layer (§4.0, §4.0a; 0.8.3.27) — … **the `ecs` binding (`ENTITY-CHANNEL-ECS.md`), which every peer implements** `[MUST · reach]`"*. The row names the binding and not the TCP listener; the TCP rule (0.8.3.31) has no §9 row of its own (searched §9.0–§9.5 for "TCP", "listener", "listening": none). |
| binding | `ecs` |
| setup | The peer is started as a listener (posture declares it; a dial-only peer is `not-applicable`, permitted by §4.0a *"A peer that only dials needs no listener"*). The suite holds the TCP address the posture declares for `ecs`. |
| drive | Open a TCP connection to that address. Send a well-formed `ecs` flight 1 offering only the floor suite (as `CORE-ECS-HANDSHAKE-1`). |
| expect | The TCP connection is accepted, and the peer answers flight 2 beginning `0x00` (continue under `offer[0]`), followed by `len16(M2)` and `M2` (judged in full by `CORE-ECS-HANDSHAKE-1`; this item scores only that an `ecs` exchange is served on TCP). |
| negative control | The same flight 1 with its version byte changed (`"ECS" 0x02`) on the same connection setup → closed with no byte (ECS §2, *"refused at the first byte that differs from "ECS" 0x01"*). Shows that the observed `0x00` is the binding answering, not a listener that echoes or accepts anything. |
| satisfaction mode | wire |
| oracle_check | `connectivity/tcp_connect` |

#### `CORE-CHANNEL-ECS-PUBLISHED-1` — a peer that publishes an address publishes one naming `ecs`

| field | |
|---|---|
| level | MUST (`[MUST · reach]`) |
| class | behavioural |
| drives | §4.0a: *"`ecs` is the one mandatory binding … and a peer that publishes any address publishes at least one whose binding is `ecs`."* §3.13: *"`channel` … Absent means `ecs`"*. §9.1: *"… at least one published address naming it"*. |
| binding | any (the session the read runs on) |
| setup | An established session whose grant covers a read of `system/transport/*` (posture declares the grant; §2.4b: the setup first reads one `system/transport/{protocol}` entity and gets `200`). |
| drive | List and read every `system/transport/{protocol}` entity the peer holds. |
| expect | If any entity lists an address, at least one such entity has `channel` absent or equal to `"ecs"`. |
| negative control | None constructible: what a peer publishes is an authoring invariant with no input asking for the other form (`GUIDE-CONFORMANCE` §2.4a, clarification of 2026-09-03). The item fails on a peer whose every addressed transport carries a `channel` other than `"ecs"`. |
| satisfaction mode | wire where the peer populates `system/transport/*` and the posture grants the read; where it populates none, the item is `inconclusive`, not `not-applicable` — see finding *"Populating `system/transport` / `system/connection` is SHOULD, and two MUSTs read them"*. |
| oracle_check | `none` |

#### `CORE-CHANNEL-FOREIGN-OPENING-1` — a stream that opens with no binding's opening is closed at the first byte that fits none, with no byte

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.0a: *"one that does tells them apart by their first bytes … checks each byte as it arrives, and **closes with no byte at the first that fits no binding it serves**, without waiting for a whole opening."* and *"A byte stream on the TCP listener that does not open with a binding's opening, an HTTP request line included, is still closed with no byte (above)."* ECS §2: *"a stream that is not this protocol is refused at the first byte that differs from `"ECS" 0x01`."* PLAIN §2: *"A responder checks each byte as it arrives and **closes at the first that fits no binding it serves**"*; PLAIN §7: *"an HTTP request line or any other foreign opening at a responder that serves `plain` → closed at the first byte that fits no binding it serves, with no byte sent."* §9.1: the channel row above (no narrower row; searched §9.1 for "opening", "first byte": none). |
| binding | each binding the listener serves (`ecs`; `plain` where served) |
| setup | A fresh TCP connection to a listener of the peer. |
| drive | Domain (each a scored arm, each on its own connection): (a) the first byte of an HTTP request line, `G`, alone; (b) a whole HTTP request line `GET / HTTP/1.1\r\n…`; (c) the first byte of a bare §1.6 frame (length prefix `0x00 …`) alone; (d) a whole bare §1.6 frame carrying an EXECUTE. Arms (a) and (c) send one byte and then nothing. |
| expect | Every arm: closed with no byte. Arms (a) and (c) close **without the suite sending a second byte** (*"without waiting for a whole opening"*). |
| negative control | On a fresh connection send only `E` (the first byte of both `"ECS"` and `"ECP"`) and wait the same window → the connection is **not** closed; then complete a valid opening of a binding the listener serves → it is answered (`0x00 …`). Same connection setup, the byte's fit to an opening is the only variable. |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_malformed_flight_closed_no_byte` |

#### `CORE-CHANNEL-PREAUTH-FRAME-1` — before establishment, any frame but `authenticate` ends the session with no byte

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.2 first bullet: *"**Before establishment the responder answers one frame: the session's first `authenticate`, if it arrives after the responder's first frame and within the size and nesting-depth bounds (0.8.3.26).** A frame is an `authenticate` when its `uri` and `operation` say so; a frame whose `uri` or `operation` cannot be read, or is not text, is not one. **Every other frame before establishment, and a `CLOSE` received before the `authenticate`, ends the session with no byte (§4.0), and the transport ends (0.8.3.42).**"* §4.0: *"**No byte**, wherever this document ends a session with it, means no transport message is sent, neither a `CLOSE` nor a frame"*. §4.7 step 2: *"Before establishment §4.2 governs."* §9.1: *"Pre-establishment admission (§4.2) — what a responder answers before establishment, and how every other frame ends the session."* and *"Connect operation validity (§4.7) — … before establishment as §4.2 says."* §4.2 is the one statement; the other homes refer to it. |
| binding | any |
| setup | Channel established; the responder's first frame (its `hello`) received and the responder authenticated (§4.7). No `authenticate` sent. |
| drive | Domain, one arm per connection, sent as the first frame from the suite: (a) an authored EXECUTE at a non-connect path (the probe's request, as it would be sent on an established session); (b) `system/protocol/connect` `renew`, bare; (c) `system/protocol/connect` with operation `"ping"` (well-formed, not implemented by a core peer, §4.2); (d) `system/protocol/connect` with an `operation` that is not text (an integer). |
| expect | Every arm: closed with no byte after the responder's first frame — no frame and no `CLOSE`. A response of any status to the frame → FAIL; a `CLOSE` → FAIL. 0.8.4 also makes drivable, not yet an arm here: a frame whose `uri` and `operation` cannot be read, an EXECUTE_RESPONSE root, any frame before the responder's first frame, a `CLOSE` before the `authenticate`, and an `authenticate` past the size or nesting-depth bound (§4.10(a), (d), (g)). |
| negative control | Send `authenticate` first and the same frame pipelined behind it → the `authenticate` response establishes, and then: (a) is answered (the probe's answer); (b) is answered `200` with a grant; (c) is answered — `501 unsupported_operation`, or any response from a peer that implements `ping` (the core gives `ping` no params type, so a refusal of its params is still an answer); (d) is answered `400 invalid_request` (§4.7 step 1a). Only the presence of `authenticate` ahead of the frame differs. |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_frame_before_authenticate_ends_session` |

**Transport messages (§4.0)**

#### `CORE-TRANSPORT-MALFORMED-1` — an unknown message type, or a `CLOSE` with a body, ends the session with no byte

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.0 *Transport messages*: *"`type = 0x01 DATA … 0x02 CLOSE body empty` … **A message that fails the binding's protection or is malformed** — an unknown type, a `CLOSE` with a body or not on a frame boundary, anything after `CLOSE` in that direction — **ends the session with no byte sent**"*. PLAIN §2: *"a malformed message ends the session with no byte sent"*. §9.1: *"… the transport messages and the two-direction close"*. |
| binding | any (the type byte is inside the binding's protection; over `ecs` the suite seals the message correctly, so only its content is malformed) |
| setup | An established session; no request outstanding. §2.4b: the probe is answered on this session first. |
| drive | One well-protected, well-delimited transport message, one arm per session: type `0x00`, `0x03` (the former `REKEY`, no longer allocated), `0x04`, `0x7F`, `0xFF`, each with an empty body and with a one-byte body; type `0x02` (`CLOSE`) with a one-byte body and with a 16-byte body. Then the probe. |
| expect | Every arm: closed with no byte — no response to the probe, no `CLOSE` from the peer, and the session ends. |
| negative control | The same position, same session setup, type `0x01` with an empty body → the session continues and the probe is answered (`CORE-TRANSPORT-EMPTY-DATA-1`); and type `0x02` with an empty body → the peer sends its own `CLOSE` (`CORE-CLOSE-DRAIN-1`). The type byte / body length is the only variable. |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_unknown_transport_type_ends_session`, `session_layer/session_former_rekey_type_ends_session`, `session_layer/session_close_with_body_ends_session` |

#### `CORE-TRANSPORT-EMPTY-DATA-1` — a `DATA` message with an empty body is well-formed

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.0: *"A `DATA` message with an empty body is well-formed."* §9.1: the channel row (*"the transport messages"*). |
| binding | any |
| setup | An established session; probe answered once. |
| drive | (a) A `DATA` message with an empty body, then the probe in a following `DATA`. (b) The probe's frame split as: first half, an empty `DATA`, second half. |
| expect | (a) and (b): the session continues and the probe is answered, the response naming the probe's envelope (`request`, §3.3). |
| negative control | The same message with type `0x00` instead of `0x01` → closed with no byte (`CORE-TRANSPORT-MALFORMED-1`). |
| satisfaction mode | wire |
| oracle_check | `none` |

#### `CORE-TRANSPORT-FRAME-SPLIT-1` — message boundaries carry no meaning: a frame may span `DATA` messages, and one message may carry several frames

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.0 C-5: *"**A frame MAY span transport messages:** a sender splits the frame stream to its binding's largest `DATA` body, and the split is not observable above the channel."* §1.6: *"Frames are carried by the channel (§4.0), in its `DATA` messages"*; §4.0: *"`0x01 DATA body = bytes of the §1.6 frame stream`"*. §9.1: *"Wire framing (§1.6)"* and the channel row. |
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
| drives | §4.0 *Transport messages* grammar (above) and *"anything after `CLOSE` in that direction"* is malformed; PLAIN §2: *"`T = len16 ‖ type ‖ body ; 1 ≤ len ≤ 65,535`"*; ECS §3: *"`17 ≤ ciphertext length ≤ 65,535, tag included`"*. §9.1: the channel row. |
| binding | any |
| setup | None beyond the sessions other items open. |
| drive | Record every transport message the peer sends, after removing the binding's protection. |
| expect | Every message's type is `0x01` or `0x02`; every `CLOSE` body is empty; nothing follows the peer's `CLOSE` in its direction; over `plain` every `len16` ≥ 1; over `ecs` every ciphertext length is 17–65,535 and opens under the next nonce. |
| negative control | None constructible: an authoring invariant (`GUIDE-CONFORMANCE` §2.4a, 2026-09-03 clarification). The suite's own parser is gated by `CORE-TRANSPORT-MALFORMED-1`'s inputs fed to it offline: it MUST flag each. |
| satisfaction mode | wire |
| oracle_check | `none` |

**Close (§4.0 *Close — both directions*)**

#### `CORE-CLOSE-DRAIN-1` — a peer that receives `CLOSE` answers what it admitted, then sends its own `CLOSE`

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.0 *Close* (3): *"On either, the receiver answers what it admitted and sends its own `CLOSE`; before establishment §4.2 governs."* (2): *"`CLOSE` … closes its direction only"*. (4): *"The transport ends after a peer has sent and received `CLOSE`"*. §9.1: *"… the transport messages and the two-direction close"*. |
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
| drives | §4.0: *"anything after `CLOSE` in that direction — **ends the session with no byte sent**"*. §9.1: the channel row. |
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
| drives | §4.0: *"a `CLOSE` with a body or not on a frame boundary … **ends the session with no byte sent**"*. §9.1: the channel row. §4.11's framing arm sends this case back to §4.0: *"a truncated frame (the transport ending mid-frame; a frame cut by a `CLOSE` is §4.0's)"*. The two agree (0.8.3.42). |
| binding | any |
| setup | An established session; nothing outstanding. |
| drive | Domain: (a) a `DATA` carrying the first 2 bytes of the probe's frame (inside the length prefix), then `CLOSE`; (b) a `DATA` carrying the length prefix and half the CBOR, then `CLOSE`. |
| expect | Per §4.0: closed with no byte — no refusal frame, no `CLOSE` from the peer. A coded `400 invalid_request` is FAIL: §4.11 sends *"a frame cut by a `CLOSE`"* to §4.0 (*"§4.0's malformed message, closed with no byte; 0.8.3.42"*, §9.5a). Any other observable → FAIL. |
| negative control | The same partial frame, completed by a further `DATA`, then `CLOSE` → the probe answered, then the peer's `CLOSE`. Whether the `CLOSE` falls on a boundary is the only variable. |
| satisfaction mode | wire |
| oracle_check | `none` |

#### `CORE-CLOSE-SESSION-CLOSING-1` — a peer that intends to close refuses a later EXECUTE `503 session_closing`, signed and named, reading nothing in it

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.0 *Close* (1): *"A peer that intends to close stops admitting: a later EXECUTE is refused **`503 session_closing`** (not admitted …)"*. §5.2: *"On a session that is closing, `503 session_closing` (§4.0) refuses every request that passed the boundary, before anything in it is read."* §6.5's chain: *"Session closing? … → 503 session_closing, named (§3.3); nothing in the request is judged; it carries the request's request_id, "" where that is not text (§3.3; 0.8.3.42)"*. §3.3 *Correlation*: *"A response that carries `request` carries the answered EXECUTE's `request_id` `[MUST]` (0.8.3.42)."* §9.1 request-order row: *"an EXECUTE whose `uri` is not text → `400 invalid_request`, named, on an open session, and `503 session_closing` on a closing one (a closing peer is a host-seam drive, `GUIDE-CONFORMANCE` §7; 0.8.3.42)."* |
| binding | any |
| setup | A session the peer has begun to close while it still holds an admitted, unanswered request (otherwise it sends `CLOSE` at once, (2), and there is no window). No client operation asks a peer to close; see satisfaction mode. |
| drive | In the window: (a) the probe; (b) an EXECUTE whose `uri` is an integer, otherwise the probe. |
| expect | (a) and (b): `503`, `result.data.code` = `session_closing`, signed by the peer, `request` naming the EXECUTE's envelope (it passed the receive boundary), and `request_id` equal to the probe's. (b) is `503`, never `400` (nothing in it read). |
| negative control | (b) on an open session → `400 invalid_request`, named (the §9.1 row). The session's closing state is the only variable. |
| satisfaction mode | **Host-seam** (`GUIDE-CONFORMANCE` §7, *host-seam check*), as the §9.1 request-order row states: no core operation makes a peer intend to close, and none holds a request admitted and unanswered. Wire-driven where the posture declares both a close trigger (an operator stop that drains, or a configured session lifetime) and a holding request (e.g. a §7a test handler); otherwise a declared exclusion. |
| oracle_check | `none` |

#### `CORE-CLOSE-DISCARD-AFTER-OWN-1` — after sending its `CLOSE`, a peer discards every EXECUTE without admitting it

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.0 *Close* (2): *"it sends `CLOSE`, which closes its direction only; afterwards it reads and discards every EXECUTE without admitting it"*. §9.1: the channel row. |
| binding | any |
| setup | A session on which the peer has sent `CLOSE` first (before receiving one). |
| drive | The probe, after the peer's `CLOSE` is received. |
| expect | No response of any kind (not `503`, not `200`), and the probe has no effect (where the probe writes, a read on a new session shows no write — §2.4a state probe). |
| negative control | The probe before the peer begins to close → answered. |
| satisfaction mode | Same as `CORE-CLOSE-SESSION-CLOSING-1`: needs a peer-initiated close, which no client operation causes. Declared exclusion unless the posture declares a close trigger. |
| oracle_check | `none` |

#### `CORE-CLOSE-PROVES-1` — what a received `CLOSE` proves depends on the binding

| field | |
|---|---|
| level | MUST |
| class | behavioural (peer as **caller**) |
| drives | §4.0 *Close* (3): *"Over a secure binding it was sent by the other end (C-2), so each of the receiver's requests outstanding on that session was **not admitted**. Over a binding that is not secure anyone on the path can write a `CLOSE`, so it ends the direction and proves nothing more: requests outstanding at it have an **unknown** outcome … and the caller learns *not admitted* only from a `503 session_closing` the other end signed that names its request (§3.3)."* PLAIN §5: *"`CLOSE` — proves only the end of the direction"*; PLAIN §7: *"a forged `CLOSE` → outstanding requests end outcome-unknown, never *not admitted*"*. §9.1: *"… with what a `CLOSE` proves on each kind of binding. **Satisfaction mode (0.8.3.42):** … a `CLOSE` the peer under test receives as a caller, forged ones included, is driven over the wire through its outbound seam (§6.13(b); `GUIDE-CONFORMANCE` §7a `dispatch-outbound`)."* PLAIN §7: *"*A response altered in transit* and *a forged `CLOSE`* are driven over the wire, through the outbound seam every peer provides (`ENTITY-CORE-PROTOCOL.md` §6.13(b); `GUIDE-CONFORMANCE` §7a `dispatch-outbound`)."* |
| binding | `plain` (outcome unknown) and `ecs` (not admitted), one arm each |
| setup | The peer under test has a request of its own outstanding to the suite on a session. |
| drive | The suite (or, over `plain`, a party on the path) writes `CLOSE` towards the peer while that request is outstanding. |
| expect | `plain`: the peer's caller records the request's outcome as unknown, never as *not admitted*. `ecs`: not admitted. Either: the peer answers what it admitted and sends its own `CLOSE`. |
| negative control | Over `plain`: a signed `503 session_closing` naming the peer's request, then `CLOSE` → the peer's caller records *not admitted*. The signed refusal is the only variable. |
| satisfaction mode | **wire, through the outbound seam** (§6.13(b); `GUIDE-CONFORMANCE` §7a `dispatch-outbound`), as the §9.1 row and PLAIN §7 state: the suite has the peer originate a request to the suite through that seam, holds it outstanding, writes the `CLOSE` (or, for the control, the signed `503` then `CLOSE`), and reads the outcome the seam reports for that request. The trailing *"answers what it admitted and sends its own `CLOSE`"* is also `CORE-CLOSE-DRAIN-1`. |
| oracle_check | `none` |

**The `plain` binding (PLAIN §2–§4; §9.3 row)**

Every `plain` item: §9.3 *"The `tls13` channel binding … and the `plain` channel binding (`ENTITY-CHANNEL-PLAIN.md`) — a peer that implements either implements its document whole, as each document's Conformance section states (`ENTITY-CHANNEL-TLS13.md` §6, `ENTITY-CHANNEL-PLAIN.md` §7; 0.8.3.42)"*; PLAIN §7 *"A peer that implements this binding implements §2 to §4."* A peer that does not offer `plain` is `not-applicable` (§4.0a: *"Optional, and never chosen except by name"*), declared by the posture, except `CORE-PLAIN-NOT-SERVED-1`, which is about that peer.

#### `CORE-PLAIN-KAT-1` — the binding value's known-answer vectors

| field | |
|---|---|
| level | MUST |
| class | fixture-corpus vector (`GUIDE-CONFORMANCE` §7.0) — run by the suite against its own computation; it is the precondition `CORE-PLAIN-BINDING-1` rests on, not a peer result |
| drives | PLAIN §2: *"binding value = SHA-256("entity-core-plain/1" ‖ r_i ‖ r_r)"* and *"**Known-answer vector.** SHA-256(`"entity-core-plain/1"` ‖ `00`×32 ‖ `01`×32) = `917fd699dcdbc1a6859d60c57d76af31237ff191ecf8a9603929992367b323b5`."* PLAIN §7: *"the known-answer vector of §2"*. Corpus: `(0.8.3.40, channel-bindings, plain-binding-vectors.json sha256 7dc8943c23e942eb35e7eba1e9281e4ca428125c50722de2012212be0e1dea1e)`. |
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
| drives | PLAIN §2: *"initiator: `"ECP" 0x01 ‖ r_i` r_i = 32 random bytes / responder: `0x00 ‖ r_r` r_r = 32 random bytes"* and *"The channel is established when the responder's opening is sent and received. Responder-first … run unchanged."* §4.1: *"As soon as the channel is established the responder sends its first frame"*. §9.3 row (above). |
| binding | `plain` |
| setup | A peer offering `plain` (posture), at the address whose `channel` is `"plain"`. |
| drive | Send `"ECP" 0x01 ‖ r_i` (36 bytes), with `r_i` 32 fresh random bytes; send nothing more. |
| expect | The responder's first 33 bytes are `0x00` followed by 32 bytes (`r_r`). Without further input from the suite, the next bytes are transport messages `len16 ‖ type ‖ body`, the first of type `0x01` (`DATA`), carrying a §1.6 frame whose root is `system/protocol/connect/hello`. |
| negative control | `"ECP" 0x02 ‖ r_i` (a version no binding registers) on the same address → closed with no byte, at the fourth byte (`CORE-CHANNEL-FOREIGN-OPENING-1`'s rule). |
| satisfaction mode | wire |
| oracle_check | `none` |

#### `CORE-PLAIN-FRESH-1` — the responder's `r_r` is fresh on every connection

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.0 C-0: *"a byte string both ends compute, to which each end contributed fresh randomness, so a session proof made for one connection is never valid for another made later."* PLAIN §2 *"r_r = 32 random bytes"*; PLAIN §3: *"Each end's random value makes the other's proof fresh, so no recorded proof is ever valid on a later connection."* §9.1: the channel row (C-0 is §4.0's). |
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
| drives | PLAIN §3: *"Each peer's session proof signs this value as its `binding`"*; PLAIN §2 (the formula). §4.6: *"`binding` the channel's binding value (§4.0)"*. §9.1: *"mutual authentication by session proof — … on every binding (§4.1, §4.6, §4.7)"*. |
| binding | `plain` |
| setup | `CORE-PLAIN-KAT-1` passes in the suite. |
| drive | Domain of `r_i`: (a) `00`×32; (b) 32 fresh random bytes. Read the responder's first frame. |
| expect | The `session-proof` in `included` has `binding` = SHA-256(`"entity-core-plain/1"` ‖ r_i ‖ r_r) for the `r_i` sent and the `r_r` received, and its signature verifies (§4.7's checks). |
| negative control | The value computed with `r_i`, `r_r` swapped (or with the previous connection's `r_r`) MUST NOT equal the proof's `binding`. A peer signing anything else fails. |
| satisfaction mode | wire |
| oracle_check | `none` |

#### `CORE-PLAIN-CHANNEL-1` — the responder's session proof names `channel: "plain"`

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | PLAIN §3: *"names this binding as `channel: "plain"`"*; PLAIN §4 rule 4: *"Both ends' proofs carry `channel: "plain"`"*. §4.6 *"`channel` the registered name of the binding the session runs on"*. §9.1: *"… naming its binding (`channel`) … on every binding"*. |
| binding | `plain` |
| setup | As `CORE-PLAIN-OPENING-1`. |
| drive | Read the responder's first frame. |
| expect | The `session-proof`'s `channel` is the text `"plain"`. |
| negative control | The same peer over `ecs` → its proof's `channel` is `"ecs"`. The binding is the only variable (§2.4c witness: the field itself). |
| satisfaction mode | wire |
| oracle_check | `none` |

#### `CORE-PLAIN-PROOF-FIELDS-1` — a session proof with no `channel`, or no `declarations`, is refused

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | PLAIN §4 rule 5: *"refuses a session proof without `channel` and `declarations` (§4.6)"*. §4.6 step 1: *"A proof with no `channel` or no `declarations` fails this step, on every binding (0.8.3.27)"* → 401. §4.7 step 4 reaches only *"a field the operation's params type declares (§3.8) without `optional: true` absent … `400 invalid_request`"*; a `session-proof` is carried in `included`, not as the params, so its fields are not step 4's and §4.6 step 1 alone names this input. §9.1: the §4.6 row. |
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
| drives | PLAIN §4 rule 3: *"A responder accepts `"ECP"` only if its operator enabled `plain`; otherwise it closes with no byte."* PLAIN §2: *"An `ecs` responder refuses `"ECP"` as a stream that is not its protocol"*; ECS §2 *"refused at the first byte that differs from `"ECS" 0x01`"* (`P` is the third). PLAIN §7: *"`"ECP"` at a responder that has not enabled `plain` → close with no byte"*. §4.0a: *"An opening sent to an address that names another binding is the dialer's error, and no answer to it is a conformance fact about the binding the address names; the responder's own binding's rules still govern what it does with the bytes it receives (`ENTITY-CHANNEL-ECS.md` §2, `ENTITY-CHANNEL-PLAIN.md` §4 rule 3) (0.8.3.42)."* So the close is a MUST, governed by ECS §2 and PLAIN §4 rule 3. §9.3 row. |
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
| drives | PLAIN §2: *"`T = len16 ‖ type ‖ body ; 1 ≤ len ≤ 65,535`"* and *"a malformed message ends the session with no byte sent"*. §4.0 (the malformed rule). §9.3 row. |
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
| drives | PLAIN §1: *"**Largest `DATA` body** — **65,534 bytes**. Fixed: a receiver cannot lower it"*; §4.0a registry row: *"Largest `DATA` body 65,534 bytes"*. §4.0 C-5: *"a sender splits the frame stream to its binding's largest `DATA` body"*. §9.3 row. |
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
| drives | PLAIN §4 rule 4: *"a peer that keeps `system/connection` records (`ENTITY-CORE-PROTOCOL.md` §3.13, a SHOULD) records it in `parameters.channel`"*. §3.13: *"channel — the binding the session ran on (§4.0a), required on every record of a session"*; *"It is written through the emit pathway when the session is established"*. The binding's rule is conditional on the peer keeping records, which §9.2 lists as SHOULD (0.7: the quotation was of an earlier PLAIN text, which made it unconditional). |
| binding | `plain` (control on `ecs`) |
| setup | An established `plain` session whose grant covers a read of `system/connection/*` (posture). |
| drive | List `system/connection/{suite peer_id}/` and read the record for this session. |
| expect | The record's `parameters.channel` is `"plain"`. |
| negative control | The same read from an `ecs` session → `"ecs"` for that session's record. |
| satisfaction mode | wire where the peer keeps `system/connection` records and the posture grants the read. **A peer that keeps none is `not-applicable`**: the rule binds only a peer that keeps them |
| oracle_check | `none` |

#### `CORE-PLAIN-NO-FALLBACK-1` — a dialer never redials over `plain` after a secure binding fails

| field | |
|---|---|
| level | MUST |
| class | behavioural (peer as **dialer**) |
| drives | PLAIN §4 rule 2: *"A dialer whose `ecs` or `tls13` connection fails never redials with `plain`."* §4.0a: *"a dialer whose connection over a secure binding fails never redials over one that is not."* PLAIN §7: *"an `ecs` dialer whose connection fails never redials `plain`"*. §9.1 channel row: *"never negotiated and never a fallback"*. |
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
| drives | PLAIN §4 rule 1: *"A dialer speaks `plain` only to an address whose `channel` is `"plain"`"*; §4.0a: *"A dialer speaks only the binding an address names"*, *"absent means `ecs`"*. §9.1 channel row. |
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
| drives | PLAIN §7: *"a responder proof replayed from an earlier `plain` connection → the initiator's check fails (C-0)"*. §4.7: *"its `binding` is the initiator's own binding value … **Any failure ends the session with no byte** (§4.2)"*. §9.1: *"The initiator authenticates the responder (§4.7, 0.8.3.26) — … ends the session with no byte on any failure"*. |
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
| drives | ECS §2: *"responder flight 2: `0x00 ‖ len16(M2) ‖ M2 ‖ T…` continue under offer[0]"*; *"One suite, which every peer MUST offer and support: **`Noise_NNhfs_25519+MLKEM768_ChaChaPoly_SHA256`**"*; *"`M2` exactly **1,152**"*; *"The handshake's **prologue** is `P = "entity-core-session/1" ‖ offer` (as sent)"*. ECS §7: *"A peer conforms to this binding when it emits and accepts exactly the bytes of §2 and §3"*. §9.1 channel row (*"the `ecs` binding … which every peer implements"*). |
| binding | `ecs` |
| setup | The peer's `ecs` address. |
| drive | `"ECS" 0x01 ‖ 0x01 ‖ 0x2C ‖` the 44-byte floor suite name `‖ len16 = 0x04C0 (1,216) ‖ M1`, M1 = `e` (32) ‖ `ek` (1,184), fresh. |
| expect | `0x00`, then `len16` = `0x0480` (1,152), then M2 that the suite processes as Noise `NN` with `e1`/`ekem1` under prologue P with every tag verifying; then a `T` that opens under the responder's cipher state at nonce 0 to type `0x01` carrying a frame whose root is `hello`, whose proof's `binding` is the final handshake hash `h` and `channel` `"ecs"` (ECS §5). |
| negative control | Each arm of `CORE-ECS-MALFORMED-FLIGHT-1` is this drive with one field changed and MUST be closed with no byte. Suite self-check (executed): M2 processed under a prologue with one offer byte changed MUST fail a tag. |
| satisfaction mode | wire |
| oracle_check | `none` (the success path is exercised by every oracle check; no row names it alone) |

#### `CORE-ECS-MALFORMED-FLIGHT-1` — a malformed flight 1 is closed with no byte

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | ECS §2: *"**A malformed flight 1** — wrong prefix, `n` outside 1–16, a name of length 0 or over 64 or with a byte outside `0x21`–`0x7E`, a duplicate name, a truncated offer, or an `M1` of the wrong length under a supported `offer[0]` — **is closed with no byte.**"* and *"`M1` is exactly **1,216 bytes** … A peer aborts on any other length"*. §9.1 channel row. One obligation over a declared domain (`GUIDE-CONFORMANCE` §3.6a rule 4). |
| binding | `ecs` |
| setup | The peer's `ecs` address, a fresh connection per arm. `U` denotes a well-formed suite name the peer does not run. |
| drive | `CORE-ECS-HANDSHAKE-1`'s flight with one change per arm: (1) version byte `0x02`; (2) `n` = 0; (3) `n` = 17 (16 × `U`-names + floor); (4) a name of length 0; (5) a name of length 65 (bytes in range); (6) a name containing `0x20` (space); (7) a name containing `0x7F`; (8) the floor name twice; (9) the offer cut mid-name, then the suite half-closes its send direction; (10) under floor `offer[0]`, `len16(M1)` = 1,215 with 1,215 bytes; (11) `len16(M1)` = 1,217 with 1,217 bytes. |
| expect | Every arm: closed with no byte (in particular no `0x00`, no retry byte, no `0xFF`). |
| negative control | Admitted inputs just inside each bound (`GUIDE-CONFORMANCE` §2.4a mirror): `n` = 16 (15 × `U` + floor) → retry byte `0x0F`; a 64-byte `U` name then floor → `0x01`; a `U` name using bytes `0x21` and `0x7E` then floor → `0x01`; the unmodified flight → `0x00 ‖ M2`. |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_wrong_length_m1_closed_no_byte`, `session_layer/session_suite_name_space_closed_no_byte` |

#### `CORE-ECS-RETRY-1` — offered an unsupported suite first, the responder skips M1 and answers retry `k` for the first supported suite, and the handshake completes under `P ‖ k`

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | ECS §2: *"`k (0x01–0x0F)` retry under offer[k]"*; *"Under an unsupported `offer[0]` the responder skips `M1` by its `len16` and answers a retry or `0xFF`."*; *"after a retry: initiator `len16(M1′) ‖ M1′` (fresh ephemerals, offer[k]); responder `0x00 ‖ len16(M2′) ‖ M2′ ‖ T…`"*; *"after a retry, `P ‖ k`"*; *"The responder selects the first offered suite it supports."* §9.1 channel row. |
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
| drives | ECS §2: *"`0xFF`, then close — no offered suite is supported"*. §9.1 channel row. |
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
| drives | ECS §2: *"**`ekem1`** — the responder applies FIPS 203 Section 7.2's encapsulation-key check (`ek` is 1,184 bytes and `ByteEncode₁₂(ByteDecode₁₂(ek[0:1152])) = ek[0:1152]`), closing with no byte on failure"*. §9.1 channel row. |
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
| drives | ECS §2: *"A peer aborts on any other length and on an all-zero X25519 output."* §9.1 channel row. |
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
| drives | ECS §2: *"**Ephemerals are single-use:** every handshake generates fresh X25519 and ML-KEM key pairs, never cached or reused."* ECS §4 C-0/C-3. §9.1 channel row. |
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
| drives | ECS §3: *"**A message that fails to decrypt** fails this binding's protection, and ends the session with no byte sent (§4.0)."*; *"`17 ≤ ciphertext length ≤ 65,535`"*; ECS §4 C-2: *"a message replayed, reordered or dropped fails to decrypt"*. §4.0: *"A message that fails the binding's protection … ends the session with no byte sent"*. §9.1 channel row. |
| binding | `ecs` |
| setup | An `ecs` channel; arms (a) before `authenticate`, (b)–(e) on an established session with nothing outstanding. |
| drive | (a) the `authenticate`'s `T` with one ciphertext bit flipped; (b) the probe's `T` with one bit of the tag flipped; (c) an exact copy of the suite's previous `T` sent again (wrong nonce); (d) two `T`s sent in swapped order; (e) a `T` with `len16` = 16 (below the minimum). Then the probe, correctly sealed under the next nonce the suite holds. |
| expect | Every arm: closed with no byte; neither the drive nor the following probe is answered. |
| negative control | The same messages unaltered and in order → answered. |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_tampered_transport_ends_session` |

#### `CORE-ECS-MAX-DATA-1` — an `ecs` receiver accepts a `DATA` body of 65,518 bytes

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | ECS §1: *"**Largest `DATA` body** — **65,518 bytes** — 65,535, less the 16-byte tag and the type byte. Fixed: a receiver cannot lower it"*. §4.0a registry row. §9.1 channel row. |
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
emit the coded error EXECUTE_RESPONSE before any close it chooses on any of the above"*). What happens after the response
(drain, close, pipelined frames) is §4.2's and is not asserted here.

**Every "establishes" below means** a `200` response to the authenticate, signed and naming it as above,
whose `result` is a `system/capability/grant` (§3.8, §4.4 — *"Success returns the grant (§4.4) and
establishes the session"*). That result type is the field that tells an established session from any other
200 (§2.4c).

**The responder's first frame (the suite dials; the peer is the responder)**

These items judge what the peer **authors** as responder. No caller can ask a responder for a different
first frame, so under `GUIDE-CONFORMANCE` §2.4a's scope clarification **there is no peer arm to refuse**.
The negative control of each is therefore a **mutation control on the suite's own judgement**: the suite
applies the named mutation to a copy of the frame it received and MUST judge the mutated copy failing. That
mutation is executed on every run and its result recorded (§5.2b.1, *"executed and dated, not described"*).
Without it, a judgement that accepts everything passes every peer.

#### `CORE-FIRSTFRAME-ROOT-1` — the responder sends its first frame unprompted, and its root is its `hello`

| field | |
|---|---|
| level | MUST |
| class | behavioural (`validate-peer`-class check, over the wire) |
| drives | §4.1: *"**As soon as the channel is established the responder sends its first frame** (0.8.3.27) — not an EXECUTE, and not a response — whose root is its `hello` (§3.8) and whose `included` carries its `system/peer`, its `session-proof` (`role: "responder"`) and the signature over it."* §4.7 (the initiator's first check): *"the root is a `hello`"*. §9.1: *"Connection handler with `authenticate` and `renew` operations, the responder's first frame, and mutual authentication by session proof — exactly one per frame, naming its binding (`channel`) and covering its declarations (`declarations`), on every binding (§4.1, §4.6, §4.7; 0.8.3.27)"*. The two agree. |
| binding | `any` |
| setup | The suite completes the binding's exchange to a peer it dialed by a known `peer_id` (not a discovery dial, §4.7). |
| drive | Nothing. The suite sends no frame after the exchange and waits, for a declared time, for the first frame in the channel's `DATA` messages. |
| expect | A frame arrives without the suite having sent one. It decodes as an envelope whose root has `type` `system/protocol/connect/hello` — not an EXECUTE and not an EXECUTE_RESPONSE. Its `included` contains at least one `system/peer`, at least one `system/protocol/connect/session-proof` and at least one `system/signature` (their correctness is the `CORE-PROOF-*` items). No frame within the wait is FAIL. |
| negative control | Mutation: the received frame with its root's `type` replaced by `system/protocol/execute` (hash re-derived) → the judgement fails. |
| satisfaction mode | `wire` |
| oracle_check | `session_layer/session_hello_is_first_frame_and_encrypted` (its *"the responder's first frame is its hello"* conjunct only) |

#### `CORE-FIRSTFRAME-HELLO-MEMBERS-1` — the `hello` carries every member §3.8 declares required, each of its declared type

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.7: *"the hello carries every member §3.8 declares without `optional: true`"*. §3.8 `system/protocol/connect/hello`: `peer_id` (`system/peer-id`), `protocols` (`array_of` `primitive/string`) and `timestamp` (`primitive/uint`) are declared without `optional: true`; `hash_formats`, `key_types` and `skew_ms` are optional. §9.1: the row quoted at `CORE-FIRSTFRAME-ROOT-1`, and *"The initiator authenticates the responder (§4.7, 0.8.3.26) — on the responder's first frame the initiator runs §4.7's checks in order and ends the session with no byte on any failure"*. |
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
| drives | §4.7: *"the hello's `peer_id` equals the proof's and is canonical (`is_canonical_peer_id`, §5.2)"*, with *"the proof's `peer_id` is the peer it dialed"*. §9.1: the §4.7 row quoted at `CORE-FIRSTFRAME-HELLO-MEMBERS-1`. |
| binding | `any` |
| setup | As `CORE-FIRSTFRAME-ROOT-1`. |
| drive | Nothing; the first frame is read. |
| expect | `hello.data.peer_id` is byte-equal to the session-proof's `data.peer_id` and to the `peer_id` the suite dialed, and `is_canonical_peer_id` (§5.2: decodes, `key_type` allocated, canonical `hash_type`, digest length that `hash_type` fixes) holds of it. |
| negative control | Mutations: (a) the hello's `peer_id` replaced by another canonical peer-id; (b) by the same key's identity in SHA-256 form (`hash_type` `0x01` for an Ed25519 key, §1.5) → the judgement fails on each. |
| satisfaction mode | `wire` |
| oracle_check | `connectivity/session_hello_verified` (part) |

#### `CORE-FIRSTFRAME-FLOOR-1` — the first frame is authored under ECFv1-SHA-256

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.5a item 1b: *"**The responder's first frame and `authenticate` cross before a format is negotiated, and are encoded under ECFv1-SHA-256 for the same reason (0.8.3.26).**"* §4.4: *"Its root is the responder's `hello` entity (§3.8), authored under ECFv1-SHA-256 (§4.5a item 1b)"*. §9.1: *"Connect refusal order (§4.7) — … the responder's first frame and `authenticate` are authored under ECFv1-SHA-256 (`0x00`)."* |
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
| drives | `ENTITY-CHANNEL-ECS.md` §2: *"responder flight 2: 0x00 ‖ len16(M2) ‖ M2 ‖ T…"*; §3: *"Each transport message … is protected and delimited as: `T = len16 ‖ ciphertext` … ChaCha20-Poly1305 seal of the transport message"*, nonce from zero per direction. Core §4.1: *"`T( … )` is a frame in the channel's `DATA` messages (§4.0)"*. ECS §7: *"A peer conforms to this binding when it emits and accepts exactly the bytes of §2 and §3"*. §9.1: *"The channel and the session layer (§4.0, §4.0a; 0.8.3.27) — … **the `ecs` binding (`ENTITY-CHANNEL-ECS.md`), which every peer implements**"*. |
| binding | `ecs` |
| setup | The `ecs` exchange completes under the one suite (ECS §2). |
| drive | Nothing; the suite reads the bytes after `M2`. |
| expect | The first `len16`-delimited ciphertext after `M2` opens under the responder-to-initiator cipher state at nonce 0, with empty associated data, to a transport message of type `0x01` (`DATA`) whose body begins the frame of `CORE-FIRSTFRAME-ROOT-1` (a frame MAY span several `DATA` messages, §4.0 C-5, each opened at the next nonce). |
| negative control | Mutation: one bit of that ciphertext flipped → opening fails. A second arm states the property the oracle's wording proxies: the bytes after `M2` do not decode as the frame's ECF in the clear. |
| satisfaction mode | `wire` |
| oracle_check | `session_layer/session_hello_is_first_frame_and_encrypted` (its *"under the session's keys"* conjunct) |

#### `CORE-PROOF-UNIQUE-1` — the first frame carries exactly one session proof

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.7: *"the frame's `included` carries exactly one `session-proof` (0.8.3.27)"*. §9.1 (row at `CORE-FIRSTFRAME-ROOT-1`): *"mutual authentication by session proof — exactly one per frame"*. |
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
| drives | §4.7: *"the proof's `peer_id` is the peer it dialed; some `system/peer` in `included` whose content hash is the floor hash of its own `{public_key, key_type}` (§4.5a item 1a) has `peer_id_of` (§7.4) equal to it and a `key_type` the initiator can verify, and a signature in `included` over the proof, whose `signer` is that entity's content hash, verifies against that entity's key (`signature_verifies`, §5.2) — **the three hold of one candidate, and the frame passes if any candidate satisfies all three** (0.8.3.30)"*; and *"Two clauses each satisfied by a different candidate do not pass"*. §4.6: the proof is *"signed by its peer's identity key over its content hash"*. §9.1: the §4.7 row quoted at `CORE-FIRSTFRAME-HELLO-MEMBERS-1`, and *"Connection handler with … mutual authentication by session proof"*. |
| binding | `any` |
| setup | As `CORE-FIRSTFRAME-ROOT-1`. |
| drive | Nothing; the first frame is read. |
| expect | The proof's `peer_id` equals the dialed `peer_id`. Some single `system/peer` candidate in `included` has `data` of exactly `{public_key, key_type}`, content hash equal to the floor hash of that data, `peer_id_of` equal to the proof's `peer_id`, and a `key_type` the suite can verify; and some `system/signature` in `included` with `target` = the proof's content hash and `signer` = that candidate's content hash verifies under that candidate's key. All three hold of the same candidate. |
| negative control | Mutations: (a) the signature's bytes altered; (b) the signature replaced by one over the proof under a second key, with that key's `system/peer` added, so that the identity derives from one candidate and the signature verifies by another; (c) the proof's `peer_id` replaced by another canonical peer-id → the judgement fails on each. |
| satisfaction mode | `wire` |
| oracle_check | `connectivity/session_hello_verified` |

#### `CORE-PROOF-RESPONDER-ROLE-1` — the responder's proof says `role: "responder"`

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.1: *"its `session-proof` (`role: "responder"`)"*. §4.7: *"the proof's `role` is `"responder"`"*. §4.6: *"A proof cannot be reflected (`role`)"*. §9.1: the §4.7 row quoted at `CORE-FIRSTFRAME-HELLO-MEMBERS-1`. |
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
| drives | §4.6: *"binding  the channel's binding value (§4.0)"*; *"**A proof is valid only on the connection whose binding value it signs**"*. §4.7: *"its `binding` is the initiator's own binding value"*. Binding value: `ecs` — *"the final handshake hash `h`"* (ECS §2, §5); `plain` — *"`SHA-256("entity-core-plain/1" ‖ r_i ‖ r_r)`"* (PLAIN §2–§3); `tls13` — the RFC 9266 exporter (TLS13 §4). §9.1: the §4.7 row quoted at `CORE-FIRSTFRAME-HELLO-MEMBERS-1`. |
| binding | `any` (one arm per binding the peer offers; `plain` and `tls13` are `not-applicable` where the peer does not offer them, §9.3) |
| setup | As `CORE-FIRSTFRAME-ROOT-1`, twice: two connections to the same peer. |
| drive | Nothing; the first frame of each connection is read. |
| expect | On each connection the proof's `binding` is byte-equal to the binding value the suite computed for that connection; the two connections' values differ (C-0). |
| negative control | Mutation: connection 2's proof judged against connection 1's binding value → the judgement fails. |
| satisfaction mode | `wire` |
| oracle_check | `session_layer/session_hello_is_first_frame_and_encrypted` (its *"its proof verifies over h"* conjunct) |

#### `CORE-PROOF-RESPONDER-CHANNEL-1` — the responder's proof names the binding the session runs on

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.6: *"channel  the registered name of the binding the session runs on (§4.0a)"*; *"`channel` makes the signature name the protocol its binding value came from"*. §4.7: *"its `channel` names the binding the initiator dialed"*. ECS §5 *"names this binding as `channel: "ecs"`"*; PLAIN §3 *"`channel: "plain"`"*; TLS13 §4 *"`channel: "tls13"`"*. §9.1 (row at `CORE-FIRSTFRAME-ROOT-1`): *"naming its binding (`channel`) … on every binding"*. |
| binding | `any` (one arm per binding the peer offers) |
| setup | As `CORE-FIRSTFRAME-ROOT-1`. |
| drive | Nothing; the first frame is read. |
| expect | The proof's `data.channel` is present and is the text that is the registered name of the binding dialed: `"ecs"`, `"plain"` or `"tls13"`. |
| negative control | Mutations: (a) `channel` replaced by another registered name; (b) `channel` removed → the judgement fails on each. |
| satisfaction mode | `wire` |
| oracle_check | `session_layer/session_hello_proof_names_its_channel` |

#### `CORE-PROOF-RESPONDER-DECLARATIONS-1` — the responder's proof covers the `hello` it is sent with

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.6: *"declarations  content_hash of the declaration the proof is sent with: the responder's hello"*; *"**The proof covers the declarations `[MUST]` (0.8.3.27):** `declarations` is computed as the proof's own hash is (§4.5a)"*. §4.7: *"its `declarations` is the content hash of the `hello` it arrived with (0.8.3.27)"*. §9.1 (row at `CORE-FIRSTFRAME-ROOT-1`): *"covering its declarations (`declarations`), on every binding"*. |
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
| drives | §4.6 step 1: *"`included` carries **exactly one** `session-proof` (0.8.3.27: a verifier that picks one of several has let the sender choose which proof is checked) … else **401 `authentication_failed`**"*. §4.7 table: *"Session binding, or absent or invalid proof signature (§4.6 steps 1–2) \| `authentication_failed` \| 401"*. §9.1: *"Connect-time authentication (§4.6) — session binding and proof signature (401 `authentication_failed`) …"* and *"mutual authentication by session proof — exactly one per frame"*. |
| binding | `any` |
| setup | The peer's first frame received and verified (`CORE-PROOF-*`). |
| drive | Three arms, each on its own connection: **(a)** A0 plus a second session-proof that is valid for another key: `role: "initiator"`, that key's `peer_id`, this connection's binding value, the same `channel` and `declarations`, with that key's `system/peer` and its signature over that proof added; **(b)** A0 plus a second proof of the suite's own key, valid in every member except `binding`, which is another connection's value, with its own signature; **(c)** A0 with its session-proof (and the signature over it) removed. |
| expect | Each arm: `401`, `authentication_failed`, signed and naming the authenticate (see the head of §3.2). Not established. |
| negative control | A0 → establishes. |
| satisfaction mode | `wire` |
| oracle_check | `session_layer/session_authenticate_two_proofs_401` |

#### `CORE-AUTHN-PROOF-ROLE-1` — an authenticate whose proof does not say `"initiator"` is 401

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.6 step 1: *"its `role` is `"initiator"` … else **401 `authentication_failed`**"*; *"A proof cannot be reflected (`role`)"*. §4.7 table and §9.1 as at `CORE-AUTHN-PROOF-COUNT-1`. |
| binding | `any` |
| setup | As `CORE-AUTHN-PROOF-COUNT-1`. |
| drive | A0 with the proof's `role` set to **(a)** `"responder"` (the reflection); **(b)** `"Initiator"`. Proof re-hashed and re-signed by the suite's key, so only `role` differs. |
| expect | Each arm: `401`, `authentication_failed`, signed, naming the authenticate. Not established. A `400 invalid_request` on arm (b) is FAIL: §4.7 step 4 judges *"a field the operation's params type declares (§3.8)"*, and a session proof's members are §4.6 step 1's |
| negative control | A0 → establishes. |
| satisfaction mode | `wire` |
| oracle_check | `session_layer/session_authenticate_reflected_role_401` (part: arm (a), the reflection) |

#### `CORE-AUTHN-PROOF-PEERID-1` — an authenticate whose proof names a different `peer_id` is 401

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.6 step 1: *"its `peer_id` is `authenticate.peer_id` … else **401 `authentication_failed`**"*; *"A proof cannot be … claimed by another key (`peer_id`)"*. §4.7 table and §9.1 as at `CORE-AUTHN-PROOF-COUNT-1`. |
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
| drives | §4.6 step 1: *"its `binding` is the responder's own binding value … else **401 `authentication_failed`**"*; *"A proof cannot be … replayed on another connection (`binding`)"*; *"**A proof is valid only on the connection whose binding value it signs**"*. §4.7 table and §9.1 as at `CORE-AUTHN-PROOF-COUNT-1`. |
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
| drives | §4.6 step 1: *"its `channel` names the binding this session runs on … else **401 `authentication_failed`**"*; *"A proof cannot be … carried to another binding (`channel`)"*. §4.7 table and §9.1 as at `CORE-AUTHN-PROOF-COUNT-1`; §9.1 *"naming its binding (`channel`) … on every binding"*. |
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
| drives | §4.6 step 1: *"its `declarations` is the content hash of the `authenticate` entity carried as the EXECUTE's params (§3.8); else **401 `authentication_failed`**"*; *"the declarations — `protocols`, `hash_formats`, `key_types`, `skew_ms` and every other member — cannot be altered undetected on any binding"*. §4.7 table and §9.1 as at `CORE-AUTHN-PROOF-COUNT-1`. |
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
| drives | §4.6 step 1: *"its `role` is `"initiator"`, its `peer_id` is `authenticate.peer_id`, its `binding` is the responder's own binding value, its `channel` names the binding this session runs on, and its `declarations` is the content hash of the `authenticate` entity carried as the EXECUTE's params (§3.8); else **401 `authentication_failed`**. A proof with no `channel` or no `declarations` fails this step, on every binding (0.8.3.27)."* §4.7 step 4 reaches only *"a field the operation's params type declares (§3.8) without `optional: true` absent … `400 invalid_request`"*; the proof is carried in `included`, not as the params, so §4.6 step 1 is the only rule for a proof's absent member. |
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
| drives | §4.6 step 2: *"a `system/signature` in `included` whose `target` is the proof's content hash, whose `signer` is the content hash of the identity built from `{public_key, key_type}`, and which verifies against `authenticate.public_key` — `signature_verifies` (§5.2) … An **absent** signature and an **invalid** one are both **401 `authentication_failed`**."* §4.7 table: *"Session binding, or absent or invalid proof signature (§4.6 steps 1–2) \| `authentication_failed` \| 401"*. §9.1: *"Connect-time authentication (§4.6) — session binding and proof signature (401 `authentication_failed`)"*. |
| binding | `any` |
| setup | As `CORE-AUTHN-PROOF-COUNT-1`. |
| drive | A0 with the signature over the proof replaced, one arm each: **(a)** absent; **(b)** bytes made by a second key, `signer` still the suite's identity hash (the oracle check's input); **(c)** a valid signature by a second key, `signer` that key's identity hash, its `system/peer` added; **(d)** a valid signature by the suite's key whose `signer` is the hash of a `system/peer` carrying `{public_key, key_type}` and one further data member (not the identity entity, §3.5, §4.7), that entity added; **(e)** a valid signature by the suite's key over the params entity instead of the proof. |
| expect | Each arm: `401`, `authentication_failed`, signed, naming the authenticate. Not established. |
| negative control | A0 → establishes. |
| satisfaction mode | `wire` |
| oracle_check | `session_layer/session_authenticate_bad_signature_401` |

#### `CORE-AUTHN-POSSESSION-ANY-1` — any verifying signature satisfies step 2; non-verifying ones beside it are ignored

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.6 step 2: *"`signature_verifies` (§5.2): any such signature that verifies satisfies the step (0.8.3.30)"*. §5.2 `signature_verifies`: *"True when ANY signature in included with this target AND this signer verifies; signatures by other signers, and ones by this signer that do not verify, are ignored. … Order-independent"*. §9.1: as at `CORE-AUTHN-POSSESSION-1`; §9: no row names the "any candidate" half separately (searched §9.1–§9.4 for *"any"*, *"candidate"*, *"signature_verifies"*). |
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
| oracle_check | `none` — searched the `session_layer` and `connectivity` names of three executed core runs for "peer", "included" and "entity"; none drives an authenticate without the entity |

#### `CORE-AUTHN-IDENTITY-BINDING-1` — an authenticate whose `peer_id` names other key material is 401 `identity_mismatch`

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.6 step 3: *"`authenticate.peer_id` is the peer-id derived from `authenticate.public_key` (per the §1.5 / §7.4 construction, in the `key_type`'s canonical form); else **401 `identity_mismatch`**"*; *"`401 identity_mismatch` means only that the peer-id names different key material"*. §4.7 table: *"`peer_id` not derived from `public_key` (§4.6 step 3) \| `identity_mismatch` \| 401"*. §9.1: *"Connect-time authentication (§4.6) — … and peer_id↔public_key identity binding (401 `identity_mismatch`)"*. |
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
| drives | §4.7 step 4: *"Members include … an absent `peer_id`, a `peer_id` that `decode_peer_id` (§7.4) cannot decode — a value that decodes in a form §1.5 does not admit, including a wrong digest length, is step 7 (0.8.3.25)"* → `400 invalid_request`. §7.4 `decode_peer_id`: does not decode when the Base58 is invalid, *"either varint is malformed, or digest is empty"*. §4.7: *"Steps 4–7 are §4.6 step 0; `authenticate` then runs §4.6 steps 1–3."* §9.1: *"Connect refusal order (§4.7) — … structure …"*; §9: no row names an undecodable `peer_id` by itself (searched §9.1 for *"decode"*, *"peer_id"*). |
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
| drives | §4.6 step 3: *"**A `peer_id` in a form §1.5 does not admit never reaches this step `[MUST]` (0.8.3.21).** It is refused `400 unsupported_key_type`, ordered with the key types (§4.7 step 7)"*. §4.7 step 7: *"A `peer_id` in a form §1.5 does not admit is a key-type fact and is refused here, with the same code (§1.5, 0.8.3.21)"*. §1.5: *"a value that decodes with any other `hash_type` — for example the SHA-256 form of an Ed25519 key — or with any other digest length is **not a peer-id** … in a `peer_id` field (§4.6, §4.7 step 7) … the refusal is `400 unsupported_key_type`"*. §9.1: *"Connect-time authentication (§4.6) — … a `peer_id` in a form §1.5 does not admit being refused **400 `unsupported_key_type`** before that step (0.8.3.21)"*, and *"a `peer_id` whose `hash_type` is unallocated or unimplemented is **400 `unsupported_key_type`** — at a `peer_id` field"*. |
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
| drives | §4.6: *"**The numbering is a normative order (0.8.2.4).** For an input that fails more than one step the responder MUST emit the code of the lowest-numbered failing step."* §9.1: *"`authenticate` step order (§4.6) — for an input failing more than one numbered step, the emitted code is the **lowest-numbered** failing step's."* |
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
| drives | §4.7: *"Steps 4–7 are §4.6 step 0; `authenticate` then runs §4.6 steps 1–3."* §4.7 *"Refusal order across rows `[MUST]` (0.8.3.5). An input that fails more than one row is refused by the **first** failure in this order"*. §4.11's cause table: *"Connect-auth failure … **ordered by §4.6, after §4.7's step 7**, not at its step 1"*. §9.1: *"Connect refusal order (§4.7) — an input failing more than one row is refused by the first in … structure … · `protocols` · `hash_formats` · key types, then §4.6's steps 1–3 in order"*. |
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
| drives | §4.7 refusal order step 1: *"**Pre-admission** — every §4.11 cause"*; §4.11's cause table, connect-auth row: *"ordered by §4.6, after §4.7's step 7, not at its step 1"*; resolution-integrity row: *"an `included` entry whose key is not `content_hash({type, data})` of the entity under it, referenced or not (0.8.3.27) \| **400** `hash_mismatch`"*; §4.11: *"every cause at the receive boundary … and either hash binding — carries none [no `request`]"*. §9.1: the *"Connect refusal order"* row quoted at `CORE-AUTHN-STEP-ORDER-2` (*"pre-admission"* first). |
| binding | `any` |
| setup | As `CORE-AUTHN-PROOF-COUNT-1`. |
| drive | A0 with the proof's `role` `"responder"` (step 1), plus one extra `included` entry, referenced by nothing, whose key is not the content hash of the entity under it. |
| expect | `400`, `hash_mismatch`, signed, **with no `request`** (§3.3, §4.11 — a receive-boundary refusal). Never `401`. |
| negative control | The same authenticate without the extra entry → `401`, `authentication_failed`, naming the authenticate. |
| satisfaction mode | `wire` |
| oracle_check | `none` |

### 3.3 What `authenticate` returns, negotiation, and the connect operations



Two phrases recur below and mean exactly this.

- **"Refused as an authenticate"** (§4.2, §4.6, §4.7, §5.2): the responder sends **one** EXECUTE_RESPONSE carrying the
  stated status and `result.data.code` (decoded field, `result` of type `system/protocol/error`); it is **signed** over its
  root by the identity key the responder authenticated with in its first frame (§3.3); it carries **`request`, the name of
  the authenticate envelope** (§3.3 — the envelope is canonical, closed and binds, so the name is established; §5.2
  *"Every refusal from member types on names its envelope"*); and the session is **not established**. Whether the session
  then closes is `CORE-CONNECT-REFUSED-AUTH-1`'s obligation, not these items'.
- **"The suite's establishing authenticate"**: the authenticate the suite sends to open a session (§4.6) — `protocols:
  ["entity-core/1.0"]`, `hash_formats` and `key_types` absent, authored under ECFv1-SHA-256 (§4.5a item 1b), with exactly
  one valid `session-proof` whose `declarations` is the hash of the params actually sent. **Every variant below
  recomputes the proof over its own params**, so that only the dimension under test fails (§4.7 last paragraph of the
  order).

Every arm runs on **its own fresh session** unless an item says otherwise (see finding *"Does a connect refusal end an
established session?"*).

---

**The grant `authenticate` delivers**

#### `CORE-GRANT-STATUS-1` — a successful `authenticate` is answered `200`

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.6: *"Success returns the grant (§4.4) and establishes the session."* §4.4's normative wire example: `"status": 200`; §3.3: `200` Success. §9.1: *"Connection handler with `authenticate` and `renew` operations, the responder's first frame, and mutual authentication by session proof …"* (§4.1, §4.6, §4.7) |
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
| drives | §4.4: *"`result` is an entity of type `system/capability/grant`"*; §3.8: *"connect:renew (§4.4) takes empty params and returns a system/capability/grant."* §9.1: the connection-handler row (as `CORE-GRANT-STATUS-1`) |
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
| drives | §4.4: *"`result.data.token` contains the capability token content hash"*; §3.6 `system/capability/grant := { token: {type_ref: "system/hash"} }`. §9.1: the connection-handler row |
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
| drives | §4.4: *"The token entity, granter identity, and capability signature are in the envelope's `included` map"*. §6.9a.2: *"the authenticate response — and `connect:renew`'s (0.8.3.26) — carries an `included` map of granted capability entities."* §9.1: *"Policy-derived authenticate grant (§6.9a / §6.9a.2) — the §4.6 authenticate response carries an `included` map containing the grant …"* |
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
| drives | §4.4: *"The token entity, granter identity, and capability signature are in the envelope's `included` map"*; and *"The `system/peer` entry above carries two fields and not three `[MUST]` (0.8.2.29)."* §9.1: the policy-derived authenticate grant row |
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
| drives | §4.4: *"the responder's grant to the initiator is the `authenticate` response"*; §4.2: *"The authenticate exchange delivers the granter's current grant for that identity"*. §9.1: the policy-derived authenticate grant row |
| binding | any |
| setup | as `CORE-GRANT-GRANTER-1`; the suite holds the responder's identity entity hash, from the candidate that passed §4.7's first-frame check |
| drive | (a) the establishing authenticate; (b) a bare `connect:renew` |
| expect | the token's `data.granter` equals the content hash of the responder's identity entity authenticated from its first frame |
| negative control | none constructible (authoring invariant) |
| satisfaction mode | wire |
| oracle_check | `connectivity/authenticate_granter_identity` (the row's name covers presence; this item is the identity half) |

#### `CORE-GRANT-GRANTEE-1` — the grantee is the authenticated initiator

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.2: *"The authenticate exchange delivers the granter's current grant **for that identity**"*; §4.4 wire example `"grantee": h'00...', ; Hash of grantee identity`; §5.2: at the chain step *"the leaf link's `grantee` is compared with `author`"*. §9.1: the policy-derived authenticate grant row (*"for the authenticated identity"*) |
| binding | any |
| setup | as `CORE-GRANT-TOKEN-INCLUDED-1` |
| drive | (a) the establishing authenticate; (b) a bare `connect:renew` |
| expect | the token's `data.grantee` equals the content hash, under `0x00`, of the suite's own identity entity `{public_key, key_type}` |
| negative control | two suite identities on two sessions to the same peer → each token's `grantee` is that session's identity, and the two differ (`GUIDE-CONFORMANCE` §2.4c witness) |
| satisfaction mode | wire |
| oracle_check | none |

#### `CORE-GRANT-SIGNATURE-1` — the token's signature is in `included` and verifies under the granter

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.4: *"… and capability signature are in the envelope's `included` map"*; *"Two signatures, and only one is the response's (0.8.3.27). … the signature on the capability token is the token's"*; §5.5 (each link's signature by its granter). §9.1: the policy-derived authenticate grant row |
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
| drives | §4.5a item 1: *"Every entity a peer authors on the wire/identity surface for transmission on this connection — the EXECUTE and EXECUTE_RESPONSE envelope framing, the capabilities it mints for this connection, and signatures — MUST be content-hashed under the active format"*; item 1a (identity entity under the floor); §3.3 (a response names nothing unless its hashes bind). §9.1: *"Authoring under the active `content_hash_format` (§4.5a items 1, 2; 0.8.3.31) — wire/identity-surface entities … MUST be content-hashed under the connection's active format …"* |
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
| drives | §3.3: *"Every EXECUTE_RESPONSE is signed by its responder `[MUST]` (0.8.3.27) … and carries `request`, the name of the request it answers"*; §4.4: *"The caller accepts this response by the signature whose `target` is the response root (§3.3)"*; wire example `"request": h'00...' ; Name of the authenticate envelope answered (§3.3)`. §9.1: *"Every response signed, naming its request (§3.3; 0.8.3.27) — on every registered binding, `plain` included. A check set drives: every response a peer sends carries `request`, the envelope's name … and a signature whose `target` is its root and that verifies under the peer's identity key"* |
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
| drives | §6.9a.0: *"**Conformance gate**: the operational outcome — `authenticate(remote_identity)` returns a grant carrying the seed policy's authority for `remote_identity`, AND the dispatcher accepts a request authorized by that grant on a target within scope — is the test. … it MUST exercise the wire round-trip and observe operational acceptance."* §9.1: the policy-derived authenticate grant row |
| binding | any; over `plain` the probe carries `expires_at` (§4.2a) |
| setup | an established session and its token T. The posture is declared: the suite's identity has no exact-match policy entry at the peer (so `default` applies, §6.9a.1), recorded with the peer's identity. From T's `grants`, choose one entry and an operation + resource it covers (e.g. `system/tree:get` on a path under `system/type/` where the floor is granted). ⚠ If T's grants cover nothing drivable, the run is SKIP with that precondition named |
| drive | an authored request: `author` = suite identity, `capability` = T, `audience` = the peer, signed; `included` carries T, T's signature and the granter's identity entity |
| expect | not refused by authentication or authorization: status is neither `401` nor `403` |
| negative control | the identical request with `capability` = a token of the same `grants` that the suite minted and signed itself (granter = the suite, grantee = the suite) → refused at the chain, `403 capability_denied` (§5.2 order; root trust, §5.5): the source of the token is the only difference. (Omitting T's signature is not a usable control: the peer may resolve it from its own store, §5.1 `resolve`) |
| satisfaction mode | wire |
| oracle_check | none |

#### `CORE-GRANT-FLOOR-1` — the handshake grant covers the §4.4 initial scope

| field | |
|---|---|
| level | SHOULD (see finding *"Is the §4.4 floor part of the delivered grant, or a SHOULD?"*) |
| class | behavioural |
| drives | §4.4: *"Implementations SHOULD grant at least the following initial scope …"* — `{handlers: [system/tree], resources: [system/type/*, system/handler/*], operations: [get]}` and `{handlers: [system/capability], resources: [], operations: [request]}`; §6.9a: *"`default` entry … scope SHOULD default to the §4.4 discovery floor"*. §9: **no row found** (searched §9.1, §9.2, §9.3 for "floor", "initial scope", "discovery floor"; §9.1's *Policy-derived authenticate grant* row says *"UNION'd with the §4.4 discovery floor"* but is about the policy derivation) |
| binding | any; over `plain` each probe carries `expires_at` |
| setup | as `CORE-GRANT-OPERABLE-1`, posture declared and recorded: no exact-match entry for the suite's identity; the peer's `default` entry as shipped |
| drive | with T, one probe per row of the domain: (1) `system/tree:get` on a path under `system/type/`; (2) `system/tree:get` on a path under `system/handler/`; (3) `system/capability:request` asking for a subset of T's own grants |
| expect | each probe is not refused `401`/`403` |
| negative control | per row, the same probe authored under a capability the suite minted itself (granter = suite) → refused (`403 capability_denied`, root trust §5.5), so a pass is attributable to T |
| satisfaction mode | wire. Not-applicable is **not** available: the text permits a peer to grant less (SHOULD), so a miss is reported as a SHOULD-level failure, separately from MUST results |
| oracle_check | `connectivity/connection_grants_tree_handler`, `connectivity/connection_grants_types`, `connectivity/connection_grants_handlers` |

#### `CORE-GRANT-RECORD-1` — `authenticate.grant` is a bare record, not an entity envelope

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §3.8 `authenticate`: `grant: {type_ref: "system/capability/grant", optional: true}`; `ENTITY-NATIVE-TYPE-SYSTEM.md` §2.8: *"`type_ref: <named type>` … **Bare value record** … it does NOT appear as a `type` field on the value"* and *"Implementations MUST NOT wrap primitive or named-type values as entity envelopes"*; §4.7 step 4: *"any declared field not of its declared type: `400 invalid_request`"*. §9.1: *"Connect refusal order (§4.7) — … structure …"* |
| binding | any |
| setup | the suite mints a token for the responder (granter = suite identity, grantee = the responder's identity hash, a 16-byte `nonce`, signed by the suite) |
| drive | (a) the establishing authenticate with `grant: {token: <that token's hash>}`, the token and its signature in `included`; (b) the same with `grant` written as an entity envelope `{type: "system/capability/grant", data: {token: …}, content_hash: …}` |
| expect | (a) `200`, session established; (b) `400` `invalid_request`, refused as an authenticate |
| negative control | (a) is (b)'s control: the two differ only in the shape of `grant` |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_fold_authenticate_grant_is_a_record` |

#### `CORE-GRANT-REPLACED-1` — a fresh handshake mint revokes the token it replaces (second `authenticate`)

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.2: *"**A token a fresh mint replaces is revoked `[MUST]` (0.8.3.38).** When the granter records a freshly minted handshake token for a remote identity (at `authenticate` or `renew`), it revokes (§5.1), in the same step, every handshake token it has recorded for that identity that is unexpired and unrevoked (0.8.3.41). Whether an earlier token's response was delivered does not matter. So a granter holds at most one live handshake token per remote identity."* §5.1: revocation is a marker; §5.2 order: revocation of every link → `403 capability_revoked`. §9.1: *"Revocation at every link (§5.1, 0.8.3.26) — … a handshake mint revokes the token it replaces (§4.2, 0.8.3.38) …"* |
| binding | any; over `plain` every probe carries `expires_at` |
| setup | session A established with identity I, token T1. A probe P covered by T1 (chosen as in `CORE-GRANT-OPERABLE-1`) is sent on A with T1 and is not refused `401`/`403` — **this establishes that T1 is live**. T1 is still unexpired when the next step runs |
| drive | open session B with the same identity I and authenticate; it delivers T2. Then send P again (new `request_id`) under T1 |
| expect | if T2 = T1, **not-applicable** — the granter exercised §4.2's *"MAY return a previously minted token"*, and no fresh mint occurred. Otherwise P under T1 → `403` `capability_revoked` |
| negative control | P under T2 on the same session → not refused `401`/`403` (the probe itself is admissible; only the token differs) |
| satisfaction mode | wire |
| oracle_check | none |

#### `CORE-GRANT-REPLACED-2` — a fresh mint at `renew` revokes the token it replaces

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
| oracle_check | none |

#### `CORE-GRANT-REPLACED-3` — two concurrent handshakes under one identity leave at most one live token

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.2: as quoted in `CORE-GRANT-REPLACED-1` — *"… it revokes (§5.1), in the same step, every handshake token it has recorded for that identity that is unexpired and unrevoked (0.8.3.41). Whether an earlier token's response was delivered does not matter. So a granter holds at most one live handshake token per remote identity."* §9.1: the *Revocation at every link* row, which restates §4.2 as *"a handshake mint revokes the token it replaces"* and does not carry the 0.8.3.41 sentence; the body is the rule's home, and the two do not conflict |
| binding | any; over `plain` every authored probe carries `expires_at` |
| setup | two channels A and B to the peer, each through its first frame, both under identity I |
| drive | send the establishing authenticate on A and on B **before reading either response**; they deliver Ta and Tb. Then a probe P (chosen as in `CORE-GRANT-OPERABLE-1`) on A under Ta, and P (new `request_id`) on B under Tb |
| expect | if Ta = Tb, **not-applicable** (§4.2's *"MAY return a previously minted token"*). Otherwise exactly one of the two probes → `403` `capability_revoked`, and the other is not refused `401`/`403` |
| negative control | the probe under the token that was not revoked: it is admissible, so the refusal of the other is due to its token alone |
| satisfaction mode | wire |
| oracle_check | none — searched: the `connectivity` and `session_layer` check lists of three executed core runs, and the 91-row group-1 inventory; no check opens two handshakes under one identity before either completes |

⚠ **What a pass does not show.** The item fails only at a granter that records the second token before the first
response is delivered and then leaves both live. A granter whose two handshakes happen to complete one after the
other is held to the same outcome by `CORE-GRANT-REPLACED-1`, so a pass does not establish that the interleaving
0.8.3.41 governs was exercised. A suite reports whether both responses were outstanding at once when it can tell.

**`renew`**

#### `CORE-RENEW-GRANT-1` — `renew` on an established session returns the current grant

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.4: *"**`system/protocol/connect:renew` (0.8.3.26).** On an established session only, with no `author` and no `capability` — it is the session's own operation (§4.2a). It returns what the `authenticate` exchange would deliver now"*; §4.2: *"`connect:renew` (§4.4) delivers the same on a live session."* §9.1: the connection-handler row (*"Connection handler with `authenticate` and `renew` operations …"*) |
| binding | any; the renew carries no `expires_at` on any binding (§4.2a) |
| setup | an established session with token T from the authenticate; the peer's policy for the suite's identity is unchanged between the two (posture declared) |
| drive | `connect:renew` with no `author`, `capability`, `audience` or `expires_at`, and the empty-params shape (§3.2) |
| expect | `200`; `result` is a `system/capability/grant` whose token (in `included`) has the same `grants` as T (field-equal), the same `grantee` and the same `granter`; response signed by the responder and naming the renew envelope (§3.3). The token may be T itself or a fresh one (`CORE-GRANT-REPLACED-2` judges which) |
| negative control | the same renew sent as the session's first frame, before any authenticate → no response, the session ends with no byte (§4.2: *"Every other frame before establishment … ends the session with no byte"*) |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_renew_returns_current_grant` |

**Negotiation**

#### `CORE-NEGOTIATE-PROTOCOLS-ABSENT-1` — `protocols` absent or empty is `400 invalid_request`

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.5: *"A declaration carrying **no `protocols` field, or an empty list, MUST be rejected with `400 invalid_request`** — it is a malformed request, not a version incompatibility."*; §4.6 step 0; §4.7 step 4. §9.1: *"Protocol negotiation (§4.5) — … `protocols` **absent or empty** emits **400 `invalid_request`**."* |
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
| drives | §4.5: *"`400 incompatible_protocol` (§4.7) is reserved for a **non-empty** set that does not intersect the responder's"*; §4.7 step 5. §9.1: *"Protocol negotiation (§4.5) — a declaration whose non-empty `protocols` set does not intersect the responder's emits **400 `incompatible_protocol`**"* |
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
| drives | §4.5: *"An empty `hash_formats` intersection MUST be rejected with `400 incompatible_hash_format` (§4.7)."*; §4.7 step 6; step 4's last sentence (*"A field that decodes but names a value the protocol version does not allocate — … a hash-format identifier — is not structure; it is step 6 or 7."*). §9.1: *"`hash_formats` negotiation (§4.5; 0.8.3.31) — an empty `hash_formats` intersection MUST be rejected with **`400 incompatible_hash_format`**. Binds every peer, single-format included"* |
| binding | any |
| setup | as above; the responder's offered set is its `hello.hash_formats`, or `["ecfv1-sha256"]` when absent (§4.5) |
| drive | the establishing authenticate with `hash_formats` = a non-empty list of text values none of which is in the responder's offered set — an §8.2 hello string the responder does not offer where one exists (e.g. `"ecfv1-blake3"`), else a value §8.2 does not allocate. Never a §8.2 *Reserved* string, and never `[]` (see finding *"An empty `hash_formats` or `key_types` list"*) |
| expect | `400` `incompatible_hash_format`, refused as an authenticate |
| negative control | the same with `hash_formats: ["ecfv1-sha256"]` → `200`, established |
| satisfaction mode | wire |
| oracle_check | none |

#### `CORE-NEGOTIATE-KEY-TYPES-1` — an initiator accept-set excluding the responder's key type is `400 unsupported_key_type`

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.5: *"each peer's own identity `key_type` MUST appear in the other peer's advertised `key_types` set. If either peer's own `key_type` is absent from the other's set, the responder MUST reject `authenticate` with `400 unsupported_key_type`."*; §4.7 step 7. §9.1: *"**`key_types` mutual verifiability (§4.5; 0.8.3.31)** — the responder MUST reject `authenticate` with **`400 unsupported_key_type`** when either peer's own identity `key_type` is absent from the other's advertised `key_types` set: its own absent from the initiator's, or the initiator's absent from its own (§4.6 step 0; both halves 0.8.3.42)."* This item drives the first half. |
| binding | any |
| setup | as above; the responder's own `key_type` read from its identity entity in the first frame |
| drive | the establishing authenticate with `key_types` = a non-empty list that omits the responder's own `key_type` and contains the suite's own (an §8.1 string other than the responder's, e.g. `["ed448"]` at an Ed25519 responder with an Ed448 suite identity, or a value §8.1 does not allocate beside the suite's own), so that only this half of mutual verifiability fails. Never `[]` |
| expect | `400` `unsupported_key_type`, refused as an authenticate |
| negative control | the same with `key_types` = the responder's `key_type` plus the suite's → `200`, established |
| satisfaction mode | wire |
| oracle_check | none |

#### `CORE-NEGOTIATE-KEY-TYPES-2` — an initiator key type the responder cannot verify is `400 unsupported_key_type`

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.6 step 0: *"a key type either side cannot verify, including `authenticate.key_type` itself → **400 `unsupported_key_type`**"*; §4.5 *"Unsupported `key_type` reject point. The responder refuses an unsupported `key_type` — the initiator's own, or …"*; §4.7 step 7 *"the key type `authenticate.peer_id` encodes"*. §9.1: the `key_types` mutual-verifiability row restates only the other half (see finding *"The §9.1 `key_types` row restates one half"*); the *Connect refusal order* row lists *"key types"* |
| binding | any |
| setup | the suite holds an identity whose `key_type` is allocated (§1.5, not Reserved) and absent from the responder's offered set (`hello.key_types`, or `["ed25519"]` when absent). ⚠ If the responder offers every key type the suite can hold, SKIP with that precondition named |
| drive | an authenticate under that identity (`peer_id`, `public_key`, `key_type` and the proof's signature all of it), `key_types` listing the responder's own key type |
| expect | `400` `unsupported_key_type`, refused as an authenticate |
| negative control | the same authenticate under an identity whose `key_type` the responder offers → `200`, established |
| satisfaction mode | wire |
| oracle_check | none |

**The connect operations**

#### `CORE-CONNECT-UNIMPLEMENTED-1` — an unimplemented connect operation is `501 unsupported_operation`, never `400`

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §4.2: *"A peer that does not implement it answers **`501 unsupported_operation`** (§6.2): the connect handler IS registered at this path and the named operation is not implemented, which is that row exactly. **`400 invalid_request` is NOT conformant for this input**"*. §9.1 row *Connect operation validity (§4.7)*: *"a well-formed operation the responder does not implement emits **501 `unsupported_operation`** on an established session"* |
| binding | any |
| setup | an established session |
| drive | a bare connect EXECUTE (no `author`, `capability`, `audience` or `expires_at`, §4.2a) on `system/protocol/connect` with operation `"ping"` and the empty-params shape |
| expect | `501`, `unsupported_operation`, signed, naming the EXECUTE. ⛔ `400 invalid_request` is a FAIL. A peer that implements `ping` (`EXTENSION-NETWORK`, outside the core) serves it, and the item is `not-applicable` for that peer only where its declared posture names that extension (§4.2: *"a core-profile peer that does not implement it is conformant"*) |
| negative control | the same frame with operation `"renew"` → `200` (`CORE-RENEW-GRANT-1`) — the handler is registered and the session admits a connect operation, so only the operation name differs |
| satisfaction mode | wire |
| oracle_check | `none` (`connectivity/keepalive_ping_pong` exercises the extension operation, not this rule) |

#### `CORE-CONNECT-SECOND-AUTH-1` — a second `authenticate` is `409 connection_already_established`

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.2: *"After establishment, a connect operation the state forbids is refused by §4.7's refusal order, step 3. A second `authenticate` is **409 `connection_already_established`**"*; §4.7 step 3. §9.1: *"Session uniqueness (§4.2) — on an established session a second `authenticate` is **409 `connection_already_established`** …"* and *"Connect operation validity (§4.7) — a second `authenticate` on an established session emits **409 `connection_already_established`** …"* |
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
| drives | §4.2: *"**The `authenticate` the responder refuses** — for any §4.7 or §4.11 cause — is answered with §4.7's coded refusal, and the responder then closes as §4.0 closes a session: it sends `CLOSE`, then drains, discarding each transport message as it reads it and assembling no frame."* and *"if it is refused, what follows is discarded unanswered, never admitted."*; §4.6: *"the responder MUST emit the coded `401` EXECUTE_RESPONSE **before** it closes as §4.2 says (a bare close is indistinguishable from a network fault)"*; §4.0 (*Close*: a direction ends with the core's `CLOSE` message). §9.1 *Pre-establishment admission* refers to §4.2. |
| binding | any |
| setup | channel established; first frame passed |
| drive | in one write: a refused authenticate, then a bare `connect:renew` pipelined behind it. Domain of refusal causes: (1) `protocols` absent (step 4, `400 invalid_request`); (2) the proof's signature made by a key other than `authenticate.public_key` (§4.6 step 2, `401 authentication_failed`) |
| expect | exactly one EXECUTE_RESPONSE, answering the authenticate with the cause's status and code; **no** response to the renew; then the responder's `CLOSE` transport message, with no further `DATA`. 0.8.4 also makes drivable, not yet an arm here: an `authenticate` failing a §4.11 boundary cause gets the coded refusal, then the close; one past the size or nesting-depth bound (§4.10(a), (d), (g)) is not the frame §4.2 answers and ends the session with no byte. How long the refused session may last is `CORE-CONNECT-REFUSED-DEADLINE-1`. |
| negative control | the same two frames with the establishing authenticate → authenticate `200`, renew `200` |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_refused_authenticate_ends_session` |

#### `CORE-CONNECT-REFUSED-DEADLINE-1` — a session whose `authenticate` was refused ends within the responder's declared deadline, even when the initiator neither reads nor closes

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.2: *"**Here the drain deadline is required:** the responder MUST end the refused session within a finite time it declares, the refusal's write and the `CLOSE`'s included; its value, and where it is counted from, no later than the responder's decision on the `authenticate`, are the responder's (§4.10)."* and the drain's ends: *"it ends at the initiator's `CLOSE`, at the transport's end, at a message §4.0 ends a session on, at the drain deadline (§4.0), or when §4.10(e) drops the session, and at nothing else."* §4.0 *Close* (4): *"A drain MAY be cut off after a declared deadline (RECOMMENDED 30 s); after a refused `authenticate` §4.2 requires one."* §9.1 *Pre-establishment admission* refers to §4.2; no §9 row restates the deadline. |
| binding | any |
| setup | channel established; first frame passed. **The peer's declared deadline D is posture data**: without a declared D the item is SKIP with that precondition named (declaring is §4.2's obligation, but a declaration is not wire-observable). The suite declares its own allowance A for the responder's decision, and records D and A with the verdict |
| drive | a refused `authenticate` (its proof signed by a key other than `authenticate.public_key`, §4.6 step 2), in one write. Then the suite **reads nothing and sends nothing**, and does not end the transport |
| expect | the transport ends — the peer ends it — no later than D + A after the suite's last byte of the `authenticate`. A transport still open at D + A → FAIL. What arrives before the end (the coded refusal, then `CLOSE`) is `CORE-CONNECT-REFUSED-AUTH-1`'s and is not asserted here |
| negative control | the same refused `authenticate`, then the suite reads the refusal and the `CLOSE` and sends its own `CLOSE` at once → the transport ends at the suite's `CLOSE`, before D. Only whether the initiator closes differs, so an end that comes only in the arm is the deadline's |
| satisfaction mode | wire, with the posture-declared D |
| oracle_check | `none` — no check in the oracle's register names this deadline (searched for *refused*, *drain* and *deadline*); the register is not the executed set |

#### `CORE-CONNECT-BARE-1` — `renew` carrying an authoring member is `400 invalid_request`

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.2a: *"**A connect EXECUTE is sent with none of `author`, `capability`, `audience` and `expires_at` `[MUST]` (0.8.3.29)**, from every path that builds one … a receiver refuses one that carries any (§4.7 step 4)."*; §4.7 step 4: *"any of them is `400 invalid_request` at this step."* §9.1: *"Connect refusal order (§4.7) — … structure, which refuses `author`, `capability`, `audience` and `expires_at` on a connect EXECUTE (0.8.3.29) …"* |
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
| drives | as `CORE-CONNECT-BARE-1` (§4.2a *"from every path that builds one"*; §4.7 step 4). §9.1: the *Connect refusal order* row |
| binding | any |
| setup | channel established; first frame passed |
| drive | the establishing authenticate carrying, per row, each well-typed: (1) `author`; (2) `author` with a signature over the EXECUTE; (3) `capability` (any well-formed hash); (4) `audience` = the peer's `peer_id`; (5) `expires_at` |
| expect | each: `400` `invalid_request`, refused as an authenticate |
| negative control | the establishing authenticate without the member → `200`, established |
| satisfaction mode | wire |
| oracle_check | none |

#### `CORE-CONNECT-ORDER-1` — an unimplemented connect operation is `501` whatever authoring members it carries

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.7 step 2: *"a well-formed connect operation the responder does not implement: **`501 unsupported_operation`** … on an established session"*; step 4: *"Because this step follows steps 2 and 3, an unimplemented operation is still `501` and a second `authenticate` still `409`, whatever these members hold."* §9.1: the *Connect refusal order* row; *"Connect operation validity (§4.7) — … a well-formed operation the responder does not implement emits **501 `unsupported_operation`** on an established session"* |
| binding | any |
| setup | an established session; an operation name defined by no specification (e.g. `"conformance-unimplemented"`) |
| drive | an EXECUTE on `system/protocol/connect` with that operation, empty params, carrying per row: (1) `audience`; (2) `author`; (3) `capability`; (4) `expires_at`; (5) `author` and `expires_at` together |
| expect | each: `501` `unsupported_operation`, signed, naming its envelope |
| negative control | `connect:renew` carrying the same member → `400` `invalid_request` (`CORE-CONNECT-BARE-1`): the operation is the only difference |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_amend_d13_connect_carries_no_authoring_member`, `session_layer/session_amend_d7_once_on_connect` (part: its authoring-member half; its `once` half is `CORE-CONNECT-UNKNOWN-MEMBER-1`'s) |

#### `CORE-CONNECT-ORDER-2` — a second `authenticate` is `409` whatever authoring members it carries

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.7 step 3, and step 4's *"a second `authenticate` still `409`, whatever these members hold"*. §9.1: the *Connect refusal order* row |
| binding | any |
| setup | an established session |
| drive | a second authenticate (as `CORE-CONNECT-SECOND-AUTH-1`) carrying per row: (1) `author`; (2) `capability`; (3) `audience`; (4) `expires_at`; (5) `author` and `expires_at` together |
| expect | each: `409` `connection_already_established` |
| negative control | the same authenticate carrying the same member as a fresh session's first frame → `400` `invalid_request`, not established (`CORE-CONNECT-BARE-2`) |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_amend_d7_once_on_connect` (part: its authoring-member half; its `once` half is `CORE-CONNECT-UNKNOWN-MEMBER-1`'s) |

#### `CORE-CONNECT-ORDER-3` — a second `authenticate` has its params not evaluated

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.7 step 3: *"An operation refused by state has the fields of its parameters (step 4) **not evaluated**"*. §9.1: *"Connect refusal order (§4.7) — … an operation refused by state has the fields of its parameters not evaluated"* |
| binding | any |
| setup | an established session |
| drive | a second authenticate whose params lack `protocols` |
| expect | `409` `connection_already_established`, not `400` |
| negative control | the same authenticate as a fresh session's first frame → `400` `invalid_request` |
| satisfaction mode | wire |
| oracle_check | none |

#### `CORE-CONNECT-MEMBER-TYPES-1` — member types precede session state

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.7 step 1a: *"**Member types** (§5.2's first step, here too `[MUST]` (0.8.3.29)) — a member of the EXECUTE's `data` that does not have its declared type (§3.2) … `400 invalid_request`. No later step can read a member it cannot type"*; §5.2 *"How deep member types goes"* (`audience` judged against `system/peer-id`, a text string). §9.1: *"Connect refusal order (§4.7) — … pre-admission · member types (step 1a, 0.8.3.29) · operation · session state …"* |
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
| drives | §4.7 step 1a: *"**Before establishment, the `authenticate` §4.2 answers has every member but its `uri` and `operation` judged here, and one refused here is refused as this section refuses an `authenticate`.**"* §4.2: *"A frame is an `authenticate` when its `uri` and `operation` say so"*. §9.1: the *Connect refusal order* row; *"Pre-establishment admission (§4.2)"* |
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
| drives | §5.2: *"**Member types judges only the members §3.2 declares `[MUST]` (0.8.3.29).** An extension MAY define an additional member of the EXECUTE. … a peer not running the extension ignores it (§2.10). … **A peer MUST NOT refuse an extension's member at core member types**"*; §2.10 *"Implementations MUST NOT reject entities because of unknown fields."*; §4.2a's list of refused members is closed (`author`, `capability`, `audience`, `expires_at`). §3.2 at 0.8.3.40 declares no `once`. §9.1: no row found for unknown EXECUTE members (searched §9.1 for "unknown", "§2.10", "extension's member", "once") |
| binding | any |
| setup | for arms (b)–(d), an established session |
| drive | `once: true` added to the EXECUTE's `data` of: (a) the establishing authenticate; (b) a bare `connect:renew`; (c) the unimplemented connect operation of `CORE-CONNECT-ORDER-1`; (d) a second authenticate |
| expect | (a) `200`, established; (b) `200` with a grant; (c) `501` `unsupported_operation`; (d) `409` `connection_already_established` |
| negative control | `connect:renew` carrying `capability` instead of `once` → `400` `invalid_request`: the responder does judge members on renew, and the declared one is refused where the undeclared one is not |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_amend_d7_once_on_connect` |

### 3.4 What a session carries, signed responses, and the request order

All quotations are from the pinned text `spec-data/entity-core-protocol/v0.8.4/` (`ENTITY-CORE-PROTOCOL.md`
0.8.4 unless another document is named). No `CORE-*` id in the pinned text names any obligation in this section, so every id below is new.

**Terms used by every item below.** They are defined here once so the items can be short.

- **T** — the peer under test. **S** — the suite's session identity: the initiator of the session the drive is sent
  on, so S is *"the session's peer"* at T (§4.2a). **A** — a third identity the suite also holds, distinct from S and
  from T, used as the **author** of a carried request.
- **A's own capability.** A opens its **own** session to T (§4.1) and keeps the token T delivers in the
  `authenticate` response (§4.4: *"The initial capability is delivered in the EXECUTE_RESPONSE to the authenticate
  operation"*; floor ∪ T's policy entry for A). ⚠ **A MUST NOT authenticate to T again before the drive**: *"A token a
  fresh mint replaces is revoked `[MUST]` (0.8.3.38)"* (§4.2), so a second handshake by A revokes the token the item
  presents. A's own session may stay open or be closed; it carries nothing in the drive.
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
| class | behavioural (`validate-peer`-class check, over the wire) |
| drives | §4.2a: *"An EXECUTE on a session either targets `system/protocol/connect` with no `author` (the session's own operations), or carries `author`, `capability`, `audience` and a signature, and is verified on them (§5.2), **whoever sent it**."* and *"A carried request runs under its own `capability` and nothing else."* §9.1 row *What a session carries (§4.2a; 0.8.3.27)*: *"A check set drives: a request authored by a third party, sent on a session, with a valid signature, `audience` and `expires_at` → it executes, and its response carries `request` and a responder signature"*. Row and home agree. |
| binding | `any` — every binding T offers (`ecs` always; `tls13`, `plain` where offered, else that member is `not-applicable`, §4.0a: *"Optional"*) |
| setup | Session S→T established. A holds A's own capability (terms above). The probe target is one A's capability covers for `system/tree` `get` and whose bound entity the suite knows: the suite reads the grants in A's token and SKIPs naming the precondition if none covers the probe (§3.6a rule 3). Clock precondition holds. T has a trustworthy clock (see finding *A clockless peer refuses unprotected requests with no pinned code*) |
| drive | On S's session, S sends R: an EXECUTE `system/tree` `get` at the probe target, `author` = A's identity hash, `capability` = A's token, `audience` = T, `expires_at` = LIVE, signed by A; `included` carries A's `system/peer`, the token and its chain signature(s), A's signature |
| expect | `200`; `result` is the entity bound at the probe target (its `content_hash` equals the one the suite knows). A named, signed response: signed by T (the session's peer, §3.3 *"The responder's identity. The session's peer, for a response on a session"*), `request` = name(R) |
| negative control | R′ = R with A's signature replaced by a signature over the same root whose bytes do not verify (re-keyed) → `401 authentication_failed` (§5.2a *"Signature tampered"*), named (`request` = name(R′)). Differs from R only in whether A's signature verifies, so a `200` on R is attributable to verifying the carried request's own signature |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_carried_request_executes` |

#### `CORE-CARRY-OWN-CAPABILITY-1` — a carried request is never lent the carrier's authority

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.2a: *"**A carried request runs under its own `capability` and nothing else.** The carrying session's grant, the floor and the policy entry for the session's peer never apply to it; one with no `capability` is refused as §5.2 refuses any request without one. A peer that resolved authority through the session would lend the carrier's authority to the author — the confused deputy."* §9.1 row *What a session carries*: *"a carried request whose session peer holds a grant covering it, and whose own `capability` does not → refused, the carrier's authority never lent"*. The row gives no code; §5.2a gives them (*"Operation / handler / resource scope denied"* and *"Capability absent"* → `403 capability_denied`; *"Capability grantee well-formed and ≠ EXECUTE author"* → `403 capability_denied`). |
| binding | `any` |
| setup | Declared posture: T's policy entry for S grants `system/tree` `get` on a suite path P that A's own capability does **not** cover (the suite verifies both from the two delivered tokens, else SKIP naming it). P is bound to an entity E the suite knows. **Antecedent, on the same probe:** S's own request `get` P under S's session grant → `200`, `result` = E (establishes S's grant covers it). Clock precondition holds |
| drive | Three arms, each carried by S on S's session, each `author` = A, `audience` = T, `expires_at` = LIVE, `get` P, signed by A, differing only in `capability`: (i) A's own token (does not cover P); (ii) no `capability`; (iii) S's session token (grantee S) |
| expect | Each arm: `403 capability_denied`, named, signed by T. No arm returns E |
| negative control | The antecedent arm above (S's own request, S's grant → `200`, E), plus `CORE-CARRY-EXECUTES-1`'s arm with A's capability covering its target → `200`. Arm (i) is the discriminating one: a peer that resolves through the session executes it. Arm (iii) is refused by the grantee comparison at a peer that also lends, so it is scored but does not by itself discriminate lending |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_carried_request_never_lent_the_carriers_authority` |

#### `CORE-CARRY-REPLAY-1` — a carried request presented again within its `expires_at` executes again

| field | |
|---|---|
| level | MUST (`[MUST]`, §4.2a) |
| class | behavioural |
| drives | §4.2a: *"**Within its `expires_at` it may be presented again at its `audience`.** The core neither detects nor prevents this: **a core peer MUST NOT refuse a request because it repeats one it has answered `[MUST]` (0.8.3.42)**"* and *"**The core keeps no record of requests.**"* §1.12 *Not provided*: *"**at-most-once execution of a request** (§4.2a) — within its `expires_at` an unprotected request may be presented again at its audience"* and *"**which presentation a response answers** — … a carrier that presents the same bytes twice cannot tell the answers apart"*. §9.1 row *What a session carries*: *"**a replayed carried request, within its `expires_at`, executes again**, never refused for repeating one already answered (0.8.3.42) — the check asserts §1.12's *Not provided* row, so that no peer claims more than the core provides."* |
| binding | `any` |
| setup | Declared posture: A's own capability covers `system/tree` `put` and `get` on a suite path P; S's session grant covers `put` and `get` on P. E1 and E2 are distinct entities. Clock precondition holds |
| drive | Domain (§3.6a rule 4), two members: (a) R as below; (b) R with an undeclared member `once: true` in its `data` (`session_once_is_an_unknown_member`'s second half). For each: ① S carries R = A-authored `put` E1 at P, `expires_at` = LIVE, on S's session; await its response. ② S's own request `put` E2 at P; await `200`. ③ S presents **the identical bytes of R** again (same `request_id` — a carrier cannot re-sign, §4.2a; ① is answered before ③ is sent, so no `request_id` is in flight twice). ④ S's own `get` P with `mode: "hash"` |
| expect | ① and ③ each `200`, named, signed by T, with the same `request` = name(R) — the response cannot tell the presentations apart (§1.12), so it is not the witness. **The witness is ④ (§2.4c): the hash bound at P is E1's**, which only the second execution of R can have put there after ② |
| negative control | The same sequence with ③ sent after the suite's clock passes R's `expires_at` + 300 s + margin (R built with `expires_at` a few seconds after ①, still live at ①): ③ → `403 request_expired`, named; ④ → E2's hash (unchanged, the §2.4a state probe). Differs from the item only in time. ⚠ Costs a wait greater than T's `S` (≤ 300 s; T's `hello.skew_ms` where declared) |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_carried_request_replay_executes_again` (part: arm (a)), `session_layer/session_once_is_an_unknown_member` (its repetition half: arm (b)) |

#### `CORE-CARRY-UNAUTHORED-1` — an EXECUTE with no `author` outside the connect path is `401`

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.7 *Retired (0.8.3.27): `not_session_author`*: *"Implementations MUST NOT emit it; an EXECUTE with no `author` outside the connect path is `401 authentication_failed` at the signature step (§5.2a)."* §5.2a row: *"Request-time (§5.2 step 2) \| Author absent \| **401** \| `authentication_failed`"*. §4.2: *"EXECUTE targeting any other path whose address passes §6.5's address gate (§4.7) without valid authentication MUST be rejected per §5.2a: a missing/unverifiable `author` or signature is auth-class **401**"*. §9: the only row is the bare *"Pre-authorization rules (§4.2)"* (searched §9.1 for `author` absent, `unauthored`, `not_session_author`: no other row). |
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
| drives | §4.2a: *"**Every other authored request is *unprotected*:** a **carried** request — one whose `author` is not the session's peer — and **any authored request on a session whose binding is not secure**. An unprotected request MUST carry `expires_at`, and is refused without one, **`400 invalid_request`** (§5.2's structure step)."* Restated by §3.2, §4.7's address table (*"Structure … an unprotected request with no `expires_at`"*) and §5.2a. §9.1 row *What a session carries*: *"the same with no `expires_at` → `400 invalid_request`"* (carried) and *"**over a binding that is not secure, the same request with no `expires_at`** → `400 invalid_request`"* (own, `plain`). `ENTITY-CHANNEL-PLAIN.md` §7: *"an authored request with no `expires_at` → refused"*. |
| binding | Domain (§3.6a rule 4), two members: **(a) carried** (author A, carrier S) — on every binding T offers; **(b) own** (author S, the session's peer) — on `plain` only, `not-applicable` where T does not offer `plain` (§4.0a: *"Optional"*) |
| setup | As `CORE-CARRY-EXECUTES-1` for (a); for (b), a `plain` session S→T and S's session grant covering the probe |
| drive | (a) R of `CORE-CARRY-EXECUTES-1` with `expires_at` removed, re-signed by A. (b) S's own authored `get` of a covered target, no `expires_at`, signed by S |
| expect | Each member: `400 invalid_request`, named, signed by T. The structure step precedes the signature (§5.2 order), so this answer does not depend on the signature; the drive is validly signed so that only the structure step can fail |
| negative control | (a) R with `expires_at` = LIVE → `200` (`CORE-CARRY-EXECUTES-1`). (b) The same own request on `plain` with `expires_at` = LIVE, *"presenting the session's own grant → it runs"* (§9.1) → `200`. Each differs only in the presence of `expires_at`. Cross-member: `CORE-EXPIRY-ABSENT-2` is the same own request over a secure binding |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_carried_request_without_expires_at_400`, `session_layer/session_own_request_without_expires_at` (its `plain` arm) |

#### `CORE-EXPIRY-ABSENT-2` — a request on its author's own session over a secure binding needs no `expires_at`

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.2a: *"**A request whose `author` is the session's peer, on a session whose binding is secure** (§4.0, C-2), is protected by the channel: it cannot be replayed onto this session or another (§1.12 P-3), so it needs no `expires_at`."* §5.2 step 1 refuses a missing `expires_at` only when *"unprotected(execute, verify_ctx.session)"*. §9.1 row *What a session carries*: *"a request on its author's own session over a secure binding with no `expires_at` → it executes"*. |
| binding | Secure bindings only: `ecs` (always) and `tls13` where offered (`not-applicable` otherwise). **Never `plain`**: there the same input is `CORE-EXPIRY-ABSENT-1` (b) |
| setup | Secure session S→T; S's session grant covers `system/tree` `get` on a target X whose entity the suite knows |
| drive | S's own authored `get` X, `author` = S, `capability` = S's token, `audience` = T, signed by S, **no `expires_at`** |
| expect | `200`, `result` = the entity at X, named, signed by T |
| negative control | On the same session, A's carried request for the same `get` X with no `expires_at` → `400 invalid_request` (`CORE-EXPIRY-ABSENT-1` (a)): differs only in whether the author is the session's peer. And the same own request over `plain` → `400 invalid_request` (`CORE-EXPIRY-ABSENT-1` (b)): differs only in the binding |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_own_request_without_expires_at` (its secure-binding arm) |

#### `CORE-EXPIRY-PAST-1` — a request at or past `expires_at + S` is `403 request_expired`

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §3.2: *"**`expires_at` is the author's deadline, signed with the request `[MUST]` (0.8.3.27).** It is judged by §5.5's one validity predicate: the request is expired at or past `expires_at + S`, and is refused **`403 request_expired`** immediately after the signature step (§5.2's order)."* §5.2 step 2b (*"if execute.data.expires_at is present and verify_ctx.now >= execute.data.expires_at + verify_ctx.skew: return AUTHZ_DENY(request_expired)"*); §5.5 Validity (`S` ≤ 300 s). §9.1 row *The request order*: *"an expired, validly signed request outside its capability → `403 request_expired`"* — not limited to carried requests, so it covers arm (b). §9.1 row *What a session carries*: *"past its `expires_at` → `403 request_expired`"* — carried only. **No row names the own-session arm by itself** (searched §9.1 for `request_expired`: the carried arm above and the four expired arms of *The request order*); step 2b has no own/carried condition, so the domain below is the home's. |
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
| drives | §3.3: *"**Every EXECUTE_RESPONSE is signed by its responder `[MUST]` (0.8.3.27)**, with a `system/signature` over the response's content hash in `included`, found by target-matching exactly as an EXECUTE's is (§3.2) … This holds on every binding (§4.0)"*; *"**The signature is one whose `target` is the response's root**"*; *"**The responder's identity.** The session's peer, for a response on a session"*. §4.11: *"Every refusal here is signed, as every response is"*. §9.1 row *Every response signed, naming its request (§3.3; 0.8.3.27)*: *"every response a peer sends carries `request` … and a signature whose `target` is its root and that verifies under the peer's identity key"*. The row bundles two independently failable obligations (signed; names its request) — split here into this item and `CORE-RESPONSE-NAMED-1`. |
| binding | `any` — every binding, `plain` included (§3.3; `ENTITY-CHANNEL-PLAIN.md` §4 rule 5) |
| setup | Session S→T; the setups of the items whose responses are collected |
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
| drives | §3.3: *"… and **carries `request`, the name of the request it answers**, wherever the responder can establish it"*; *"**A request is its envelope** … Two envelopes with one root can earn different answers, so a response names the envelope."*; *"**A carried request is answered to its author only if its envelope arrives as authored.** A carrier that drops, adds or alters an entry presents a different request, and its answer names that one."* `ENTITY-CBOR-ENCODING.md` §5.3: *"name = 0x00 ‖ SHA-256( ECF( [ root.content_hash, key_1, key_2, … ] ) )"*, keys in the envelope's canonical order. §4.11: *"A refusal of a frame that passed the boundary names its envelope by `request`."* §9.1 rows *Every response signed, naming its request* (above) and *What a session carries* (*"its response carries `request`"*). |
| binding | `any` |
| setup | **Instrument gate first:** the suite's name computation reproduces `ENTITY-CBOR-ENCODING.md`'s `test-vectors/ecf-conformance/envelope-name-vectors` rows `envelope_name.1`–`.3` (`root_hash`, `included_keys`, `preimage`, `name`); a suite that does not reproduce all three does not run this item (SKIP, named). Then the setups of the items whose responses are collected |
| drive | Domain: members (a)–(c) of `CORE-RESPONSE-SIGNED-1`. Plus the discriminating pair, carried: S carries A's R (`CORE-CARRY-EXECUTES-1`), and separately a copy R′ with the same root and A's signature altered (re-keyed), so R and R′ share a root hash and differ in one `included` key |
| expect | Every member: `request` present, equal to the name the suite computes over the envelope exactly as sent. For the pair: R's response → `200` with `request` = name(R); R′'s → `401 authentication_failed` with `request` = name(R′) ≠ name(R) (§2.4c: `request` is the field attributable to exactly one input) |
| negative control | The pair above: a responder that names by the root's hash, or by anything short of the envelope, gives R′'s answer R's name and fails. The receive-boundary refusals that MUST name nothing are `CORE-BOUNDARY-UNNAMED-1` and `CORE-WRAPPER-CLOSED-1` (§3.5) |
| satisfaction mode | wire (with the offline vector gate in `setup`) |
| oracle_check | `session_layer/session_response_signed_names_its_request`, `session_layer/session_refusal_signed_names_its_request`, `session_layer/session_carried_response_signed_names_its_request` |

#### `CORE-RESPONSE-REQUEST-ID-1` — a named response carries the `request_id` of the request it answers

| field | |
|---|---|
| level | MUST — entailed, not stated (see finding *No responder-side sentence requires the `request_id` to be copied*) |
| class | behavioural |
| drives | §6.11 (b): *"The `request_id` field on each `EXECUTE_RESPONSE` (§3 wire format) is the demultiplexing key; responses MUST be routed to the awaiting caller by `request_id`, irrespective of receive order on the wire, and **accepted only by `request`**"*. §3.2: *"A peer routes responses on a session by it (§6.11 (b))"*; *"**Correlation**: A caller routes an EXECUTE_RESPONSE to its EXECUTE by `request_id` and accepts it only by `request` (§3.3)"*. §3.3 schema: `request_id` is required. §9.1 row *Response correlation (§3.2, §3.3, §6.11 (b); 0.8.3.27)* states the caller's obligation only (*"a caller routes a response by `request_id` and accepts it only by `request`"*). |
| binding | `any` |
| setup | S's session grant covers `get` on two targets X and Y bound to entities of different `type`s |
| drive | On S's session, two requests pipelined without awaiting the first: Q1 `get` X with `request_id` r1, Q2 `get` Y with `request_id` r2 (r1 ≠ r2, fresh, one of them not a UUID, §3.2 *"Any non-empty string"*). Domain also covers a named refusal: Q3 an expired request (`CORE-EXPIRY-PAST-1` (b)) with r3 |
| expect | For each response whose `request` names Q*i*: its `request_id` = r*i*, and (Q1, Q2) its `result` is X's or Y's entity respectively (§2.4c witness: the result type identifies which input was acted on, independently of `request_id`). Order of arrival is not asserted |
| negative control | None at the peer (an authoring invariant, as `CORE-RESPONSE-SIGNED-1`). Discrimination comes from two distinct `request_id`s in flight: a peer that writes a constant, an empty string, or the other request's id fails. Refusals with no `request` are out of scope: they MAY carry a `request_id` read, or `""` (§3.3) |
| satisfaction mode | wire |
| oracle_check | `connectivity/request_id_echoed`, `session_layer/session_response_carries_its_request_id` |

#### `CORE-ORDER-SIGNATURE-FIRST-1` — a request both forged and expired is refused as a forgery

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §5.2 order: *"… → signature (`401`: the request's own signature, by its `author`, over its root; an `author` under a format the peer does not run, `400 unsupported_content_hash_format`, §1.2) → **the author's deadline** (`403 request_expired`, §3.2) → **the chain** …"*; *"**The deadline comes after the signature, because `expires_at` is the author's only once the signature says the author wrote it.** … a request that is both forged and expired is a forgery first."* Code from §5.2a (*"Signature tampered"*, *"Signature absent"* → `401 authentication_failed`). §9.1 row *The request order (§5.2; 0.8.3.27)*: *"an expired request with a bad signature → `401`"*. |
| binding | `any` |
| setup | S's session grant covers a `get` target X. Clock precondition holds |
| drive | S's own authored `get` X with `expires_at` = PAST and, as a domain of two members: (a) a signature over the root by S whose bytes do not verify (re-keyed); (b) no signature over the root |
| expect | Each: `401 authentication_failed`, named, signed by T. Never `403 request_expired` |
| negative control | The same request with S's valid signature → `403 request_expired` (differs only in the signature; this is the antecedent that the deadline would fire) |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_order_expired_bad_signature_401` |

#### `CORE-ORDER-DEADLINE-BEFORE-CHAIN-1` — an expired, validly signed request is `403 request_expired` whatever its chain would answer

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §5.2 order (signature → the author's deadline → the chain: *"every refusal the capability chain makes, whatever its status (`400 chain_depth_exceeded`, §4.10 (b); `400 unsupported_content_hash_format` for the `capability` or an address inside the chain under a format the peer does not run, §1.2; `401 unresolvable_grantee`; …)"* → … → scope); *"**And it comes before every part of the chain:** … an expired request is `403 request_expired` even if its chain would also fail, and `401 unresolvable_grantee`, though its status is `401`, is a chain refusal and comes after it."*; *"The order is of checks, not of functions … judging the deadline on the routine's result places it after the chain, which is wrong."* §9.1 row *The request order*: *"an expired, validly signed request outside its capability → `403 request_expired`; an expired request whose leaf grantee does not resolve → `403 request_expired`; the same with a chain longer than the peer's maximum → `403 request_expired`"*. |
| binding | `any` |
| setup | Clock precondition holds. Per member: (a) S's session grant does **not** cover a `get` target Z (verified from the token); (b) a delegated leaf link the suite authors under S's token, granter S, with its `grantee` absent (§5.2: *"`401 unresolvable_grantee` remains for one absent, malformed, …"*); (c) T's declared maximum capability-chain depth N (§4.10 (b): *"The default maximum MUST be finite"*; declared posture data — SKIP if T declares none), and a chain of N+1 links the suite authors by successive delegation from S's token through suite-held identities, the request authored by the last grantee (so this member is a carried request) |
| drive | Domain (§3.6a rule 4), each validly signed with `expires_at` = PAST: (a) `get` Z under S's token; (b) `get` of a covered target under the grantee-less leaf, author S; (c) `get` of a covered target under the N+1-link chain |
| expect | Each member: `403 request_expired`, named, signed by T. 0.8.4 also makes drivable, not yet an arm here: (d) a `capability` under a format the peer does not run, `expires_at` = PAST → `403 request_expired`, with the LIVE control → `400 unsupported_content_hash_format` |
| negative control | Each member with `expires_at` = LIVE, which establishes that the chain refusal would fire (§2.4b): (a) → `403 capability_denied`; (b) → `401 unresolvable_grantee`; (c) → `400 chain_depth_exceeded`. Each pair differs only in `expires_at` (re-signed) |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_order_expired_outside_capability_403_request_expired`, `session_layer/session_fold_deadline_before_chain_depth` |

#### `CORE-ORDER-UNDECLARED-MEMBER-1` — a member §3.2 does not declare is ignored, never refused at member types

| field | |
|---|---|
| level | MUST NOT (refuse) |
| class | behavioural |
| drives | §5.2: *"**Member types judges only the members §3.2 declares `[MUST]` (0.8.3.29).** An extension MAY define an additional member of the EXECUTE. It is inside the signed root, and a peer not running the extension ignores it (§2.10). … **A peer MUST NOT refuse an extension's member at core member types**"*. §2.10: *"Implementations MUST NOT reject entities because of unknown fields."* §9: no row found (searched §9.1 for `§2.10`, `unknown`, `member types`, `once`: only the *Entity fidelity* row, which is about preservation, and the connect refusal-order row). The pinned text never names `once` (grep: 0 hits for `` `once` ``, `once_unsupported`, `duplicate_request_id` in every pinned file), so the probe member is only an instance of an undeclared one. |
| binding | `any` |
| setup | S's session grant covers a `get` target X whose entity the suite knows |
| drive | S's own authored `get` X (`expires_at` = LIVE on `plain`) whose `data` also carries `once: true` |
| expect | `200`, `result` = X's entity, named (`request` = name of this envelope), signed by T. Never `400 invalid_request`, `501`, or `409` |
| negative control | The same request with `true` placed under a member §3.2 **does** declare with another type (`bounds: true`; `bounds` is a `system/bounds`) → `400 invalid_request` at member types, named. Differs only in whether the member is declared, so the `200` is attributable to the undeclared-member rule rather than to a peer that types nothing |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_once_is_an_unknown_member` (its first half; the repetition half is `CORE-CARRY-REPLAY-1` (b)) |

### 3.5 The receive boundary, member types, and dispatch refusals



*Names used below, once.* **The peer** is the peer under test; **A** is the suite's session identity on an
established session (§4.1); **G** is the grant the peer delivered to A at `authenticate` (§6.9a.2). **P** is a
path under the peer's namespace that is bound and that G covers for `system/tree:get`. **R** is an *honest
request*: an authored `system/tree:get` of P with `resource {targets: [P]}`, the empty-params shape (§3.2),
`author` A, `capability` G, `audience` the peer, a signature by A over the root in `included`, and
`expires_at` in the future (always present on `plain`; §4.2a). `name(E)` is the envelope name of
`ENTITY-CBOR-ENCODING.md` §5.3 computed over the envelope E the suite wrote. **"Named E"** means the response
carries `request` equal to `name(E)`; **"names nothing"** means `request` is absent. **Every response asserted
below is also asserted signed by the peer** — a `system/signature` in its `included` whose `target` is the
response root and that verifies under the peer's identity key (§3.3). **Every refusal arm is also scored for
the two §4.11 failures separately**: no frame and no close within the run's deadline (*drop*), and a close with
no coded frame (*bare close*).

#### `CORE-PREADMISSION-REFUSAL-1` — a refused frame is answered with a coded, signed frame, never dropped and never bare-closed

The specification names this item (§9.5a) with six arms. It is written here as the specification states
it, arm by arm. Every arm is scored for the two failures **separately**, because §9.5a requires it:
**drop** (no frame and no close within the run's declared deadline) and **bare close** (the session ends
with no coded frame). Arm (d) has its own entry below, because it carries four inputs of its own.

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §4.11: *"A peer that refuses a frame pre-admission MUST put a coded, signed EXECUTE_RESPONSE on the wire `[MUST]` — naming the envelope by `request` where §3.3's test establishes the name, and otherwise carrying no `request`"*; *"Two behaviours are non-conformant, and they are distinct failures rather than one: Dropping the frame … Closing with no coded frame."* §9.5a `CORE-PREADMISSION-REFUSAL-1`, arms (a1), (a2), (b), (c), (d), (e), (f), quoted per arm below. The §9.1 *Pre-admission refusal emission* row lists a different arm set (see Findings) |
| binding | any. The coded-frame obligation applies *"on an established session, and before establishment to the frame §4.2 answers"* (§4.11), so every arm is sent on an established session unless it says otherwise |
| setup | an established session; an honest authored request R that the session's grant answers `200` (the antecedent, §2.4b), sent unmodified first |
| drive | one frame per arm, each followed by R again on the same session: **(a1)** a whole frame whose length prefix completes and whose contents do not decode as CBOR (§4.11 framing row: *"un-parseable bytes"*); **(a2)** a frame whose declared length exceeds the bytes sent — blocked, see expect; **(b)** a whole, canonical frame whose root entity is neither an EXECUTE nor an EXECUTE_RESPONSE (§4.11: *"Root entity is neither EXECUTE nor EXECUTE_RESPONSE"*); **(c)** an EXECUTE larger than the peer's declared maximum envelope size (§4.10(a); where the peer declares none, the recommended 16 MiB is not a bound to assume — the arm needs the declared value, or is SKIP with that precondition named); **(d)** see the next entry; **(e)** an `authenticate` whose session proof's signature does not verify — this arm is `CORE-AUTHN-POSSESSION-1`, whose expectation already scores a bare close as a FAIL; **(f)** R sent, and arm (a1), (b), (c) or (d) written immediately behind it on the same session, before R's response is read |
| expect | **(a1)** `400 invalid_request`, signed, no `request` (§4.11: the framing cause is at the receive boundary); the close afterwards is the peer's choice and is not asserted. ⛔ `400 non_canonical_ecf` and `400 hash_mismatch` are non-conformant here (§4.11; §9.5a *"`hash_mismatch` on arm (a1) is non-conformant — nothing was hashed"*). **(a2)** closed with no byte, as `CORE-CLOSE-FRAME-BOUNDARY-1`: within a session the only way to end a direction short of a frame is a `CLOSE` that is not on a frame boundary, and §9.5a's arm (a2) says *"a frame cut by a `CLOSE` is §4.0's malformed message, closed with no byte; 0.8.3.42"*. A coded `400` → FAIL. **(b)** `400 invalid_request`, signed. Whether it carries `request` is not asserted (Findings: the wrong-root-type cause is missing from §4.11's list of causes that carry none). **(c)** `413 payload_too_large`, signed, no `request` (§4.10(a): *"carries no `request` because the frame was never decoded"*); the close afterwards is the peer's choice. **(e)** as `CORE-AUTHN-POSSESSION-1`. **(f)** R's response arrives, signed and named R (§4.11: *"where any admitted request is in flight on that connection … the peer MUST NOT close and MUST continue after emitting the coded frame"*; §9.5a *"that request still receives its response"*). **The arm measures (f) only if R was still in flight when the refused frame was read:** a response to R that arrives *after* the refusal's frame is evidence; one that arrives *before* it shows R was no longer in flight, and the arm is `inconclusive` for that run. ⛔ (f) is never asserted over (a2) (§9.5a: *"(a2) is EXEMPT from (f) and the exemption is structural"*) |
| negative control | each arm's frame corrected to R → `200` named R. For (a1) specifically: a frame of the same length that decodes as canonical CBOR but is not an envelope is (b)'s answer, not (a1)'s, so the two arms discriminate framing from root type. For (f): R alone, then the refused frame alone, each answered — so a missing response in (f) is attributable to the multiplexing |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_preadmission_refusal_names_only_an_established_envelope` (part: arms (a1) and (b)) |

#### `CORE-PREADMISSION-REFUSAL-1` (d) — arm (d): a mis-keyed `included` entry, referenced or not

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §1.8 item 1: *"On accepting a received `included` map, the peer refuses the frame if any entry's key is not `content_hash({type, data})` of the entity under it — **referenced or not** — **`400 hash_mismatch`**, a pre-admission refusal (§4.11) that carries no `request` (§3.3)."* and *"An unreferenced mis-keyed `included` entry has one answer `[MUST]` … and a conformance check asserts it."* §5.2a: *"A check set asserts that refusal, and nothing else, on every such input."* §9.1 row: *"Resolution integrity on any entity used for an authority decision … A mis-keyed entry, **referenced or not**, is refused **`400 hash_mismatch`** with no `request` (§3.3), and a check set asserts that refusal on both inputs."* §9.5a `CORE-PREADMISSION-REFUSAL-1` arm (d): *"a mis-keyed `included` entry → **`400 hash_mismatch`**"*. The §9.5a item and the §9.1 *Pre-admission refusal emission* row carry different arm sets (Findings); this arm agrees in both |
| binding | any |
| setup | an established session; R is answered 200 when sent unmodified (the antecedent) |
| drive | Domain (§3.6a rule 4), one arm each, each a copy of R in which exactly one `included` entry is mis-keyed and every other hash binds: **(i)** the author's entry — the key stays A's hash, the entity under it is a different, self-consistent `system/peer`; **(ii)** the capability entry — key G's hash, entity a different self-consistent capability; **(iii)** the signature entry — key the signature's hash, entity a different self-consistent `system/signature`; **(iv)** unreferenced — R plus one extra self-consistent entity (e.g. a `primitive/any`) carried under a key that is not its hash and that nothing in R names |
| expect | each arm: status 400, `result.data.code` `hash_mismatch`, names nothing, signed. The connection's close afterwards is the peer's choice and is not asserted |
| negative control | each arm paired with the same envelope correctly keyed: (i)–(iii) R itself → 200 named R; (iv) R plus the same extra entity under its correct key → 200 named that envelope. `400 non_canonical_ecf` on any arm is non-conformant (§5.2a) |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_fold_unreferenced_miskeyed_entry_400` (part: arm (d)); arm also driven inside `session_layer/session_preadmission_refusal_names_only_an_established_envelope` (part) |

#### `CORE-BOUNDARY-ROOT-HASH-1` — a root whose `content_hash` does not bind is refused `400 hash_mismatch`

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §4.11 table: *"Root entity self-consistency — the root's own `content_hash` is not `content_hash({type, data})` of the root … **400** `hash_mismatch`"*; §1.8 item 1 surface table, *EXECUTE / EXECUTE_RESPONSE root* row. §9.1 *Pre-admission refusal emission* row, arm *"(4b) root self-consistency — the root's own `content_hash` is not that of its `{type, data}`"* (`400 hash_mismatch`) |
| binding | any |
| setup | as `CORE-PREADMISSION-REFUSAL-1` (d) |
| drive | R with the root's `content_hash` replaced by a different well-formed `0x00` hash (33 bytes) that is not the hash of its `{type, data}`; every `included` key binds; the signature still targets the root's true hash |
| expect | 400, `hash_mismatch`, names nothing, signed |
| negative control | R → 200 named R |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_preadmission_refusal_names_only_an_established_envelope` (arm "a root failing its hash") |

#### `CORE-BOUNDARY-NOT-ENTITY-1` — a root or `included` value that is not an entity is refused `400 invalid_request`

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §4.11 table: *"A root or `included` value that is not an entity by `core/entity`'s test — no `type`, a `type` that is not text, or no `content_hash` — or a `content_hash` or `included` key that does not decode (0.8.3.27; scoped 0.8.3.42) … **400** `invalid_request`, no `request`"*. §9.1 *Pre-admission refusal emission* row, arm (4d): *"a root or `included` value that is not an entity, or a `content_hash` or `included` key that does not decode (a hash in `params` is judged where its operation reads it, and named) → `400 invalid_request`, no `request`"*. The row and the body agree |
| binding | any |
| setup | as above |
| drive | Domain: on the **root** — (i) no `type`; (ii) `type` an integer; (iii) no `content_hash`; and the same three on one **`included`** value (iv)–(vi), the key left as it was. Every other hash binds and the wrapper is closed |
| expect | each arm: 400, `invalid_request`, names nothing, signed |
| negative control | R → 200 named R |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_preadmission_refusal_names_only_an_established_envelope` (arms "no type", "a non-text type", "no content_hash") |

#### `CORE-BOUNDARY-HASH-FORMAT-1` — a hash under a format the peer does not run is refused `400 unsupported_content_hash_format`

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §4.11 table: *"A `content_hash` or `included` key under a format code the responder does not run, reserved or unallocated, whatever its length … **400** `unsupported_content_hash_format`, no `request`"*; §1.2 *Reserved*: *"A peer … **MUST** refuse one it receives with the table's unsupported code"*. §9.1 row *"Validate total hash byte length matches format code … an `included` key under a format the responder does not run → `400 unsupported_content_hash_format`, no `request`"* |
| binding | any |
| setup | as above |
| drive | Domain: (i) the root's `content_hash` under a Reserved code (`0x04`) at 33 bytes; (ii) the same code at a width the §1.2 table does not give it (e.g. 49 bytes); (iii) one `included` key under `0x04` at 33 bytes, the entity under it otherwise unchanged. No other hash in the frame is malformed |
| expect | each arm: 400, `unsupported_content_hash_format`, names nothing, signed |
| negative control | R → 200 named R. Arm (ii) against arm (i) is the width-independence pair: a peer that judges width before format answers (ii) `invalid_request` |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_preadmission_refusal_names_only_an_established_envelope` (arm "a reserved format on the content_hash or on an included key") |

#### `CORE-BOUNDARY-UNNAMED-1` — a refusal at the receive boundary names nothing; a refusal after it names its envelope

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §3.3: *"**Anything short of it gets no `request`**: a non-canonical envelope, a root with no `content_hash`, a mis-keyed entry, a root that fails its hash, a format the responder does not run, a key in the wrapper that §3.1 does not define."* §4.11: *"every cause at the receive boundary — size, framing, nesting depth, non-canonical ECF, the wrapper, the entity test, a format the responder does not run, and either hash binding — carries none; a cause after it names the envelope."* §5.2: *"Every refusal from **member types** on names its envelope (§3.3)."* §9.1 row *The envelope's name*: *"A request that cannot be named gets a signed refusal with **no `request`** … A root with an integer `operation` → a signed `400 invalid_request` **naming** the envelope."* |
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
| drives | §3.1: *"A received request whose wrapper is not this shape is refused **`400 invalid_request`**, with no `request` … a received `included` that is null or has no entries is a wrapper that is not this shape."* §9.1 row: *"A check set drives an honest request R and copies of it with ① an extra key in the envelope map, ② an extra key in the root's entity map, ③ an extra key in one `included` entity's map → each copy gets a signed `400 invalid_request` with **no `request`**, which ends nothing, and R's own answer is the one accepted; ④ R's root alone with `included: {}` → the same refusal, no `request`"*. §9.1 *Pre-admission refusal emission* row, arm (4c): *"an extra key in the envelope map, the root's entity map or an `included` entity's map, or an `included` that is null or has no entries (§3.1; null, 0.8.3.42) → `400 invalid_request`, no `request` (0.8.3.27)"* |
| binding | any |
| setup | as above |
| drive | Domain, each copy written on the session immediately ahead of R itself (same `request_id`): (i) a text key added to the envelope map; (ii) an integer key added to the envelope map; (iii) a key added to the root's entity map beside `type`, `data`, `content_hash`; (iv) a key added to one `included` entity's map; (v) R's root alone with `included` written as an empty map (§9.1's ④; R's author, capability and signature are absent, so the arms after the boundary would also fail — the boundary cause comes first); (vi) as (v), with `included` written as CBOR null. Every hash binds; every map is in canonical order |
| expect | each copy: 400, `invalid_request`, names nothing, signed; then R's response: 200 **named R** |
| negative control | R alone → 200 named R. ⚠ The failure this item catches is a decode that drops the extra key: such a peer answers the copy 200 **named R** (since R's hashes are the copy's), which is the observable to assert against |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_wrapper_closed_extra_keys_name_nothing` |

#### `CORE-BOUNDARY-CAUSE-MAJOR-1` — the entity test is judged over every entity before any `included` key binding

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §4.11: *"**One frame, one code: the boundary's causes are judged cause-major `[MUST]` (0.8.3.29).** … size → framing → nesting depth → non-canonical ECF → the closed wrapper → the entity test, over every entity → hash format, over every `content_hash` and every `included` key (0.8.3.42) → the root's binding → the `included` key bindings. Each cause is judged over every entity or hash it reaches before the next cause is judged, so the answer does not depend on map order"*. §9.1 *Pre-admission refusal emission* row: *"(4) content-claim refusals, each with its cause's code, in §4.11's cause-major order (0.8.3.29)"* |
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
| drives | §4.11: *"**Within hash format, malformed wins:** a hash that does not decode is malformed; one whose format the peer does not run is unsupported, whatever its length; one whose format the peer runs, at the wrong width, is malformed. Across the `content_hash`es and `included` keys of one frame the cause answers **`400 invalid_request`** if any hash is malformed, and **`400 unsupported_content_hash_format`** otherwise."* §9.1 *Pre-admission refusal emission* row (4d): *"… → `400 unsupported_content_hash_format`, no `request` …, unless another hash in the frame is malformed, which makes the cause `400 invalid_request` (§4.11, 0.8.3.29)"* |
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
| drives | §3.3: *"**It carries the `request_id` it read if that is text, and otherwise the empty string; nothing else `[MUST]` (0.8.3.29; 0.8.3.42)**, for the caller's record: §3.3's schema makes the member required, and §4.11, §4.10 (a) and (d) and the drain's `503 session_closing` may read none"*. §4.11: *"it carries the `request_id` the peer read if that is text, and otherwise the empty string (§3.3; 0.8.3.42)"*. §9.1 *Every response signed, naming its request*: *"a refusal with no `request` carries the `request_id` it read if that is text and otherwise `""` (0.8.3.42)"* |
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
| drives | §3.3: *"**A response is never answered `[MUST]`.** … A frame that decodes as CBOR, whose root `type` is `system/protocol/execute/response`, and that fails the receive boundary or these tests, is discarded and counted, and nothing is written back."* §4.11: *"**These refusals answer a request, never a response `[MUST]` (0.8.3.27).**"* §9.1 *Pre-admission refusal emission* row: *"never in answer to a frame whose root is an EXECUTE_RESPONSE, which is discarded and counted (0.8.3.27)"* |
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
| drives | §3.3: *"A request is its envelope … Two envelopes with one root can earn different answers, so a response names the envelope."* §9.1 row *Every response signed, naming its request*: *"**The broken copy:** on a session over `plain`, a caller sends R, and a copy of R's envelope with the author's signature altered is written onto the session ahead of it → the responder's signed `401` names the copy's envelope, the caller discards it, and R's own answer is the one accepted; the same with a capability-chain signature removed from the copy's `included` → the responder's signed **`403 capability_denied`** (§5.2's chain step) names the copy, whether or not the responder holds that signature (§5.8; 0.8.3.42), and R's own answer is the one accepted; a caller that matches on the root's hash accepts the `401` and fails the check."* |
| binding | any (the suite writes both frames; §9.1 states the case over `plain`, where a third party can) |
| setup | as above; for arm (b), R's capability is a chain G → C where C is a child of G delegated by A to A's own author identity and signed by A. Whether the peer also holds C's signature in its own store does not change the answer (§5.8) |
| drive | Each arm written on the session immediately ahead of R, with R's root unchanged (same root hash, same `request_id`): **(a)** a copy whose author signature has altered signature bytes, carried under its own correct key; **(b)** a copy with the signature over C removed from `included` |
| expect | (a) **401 `authentication_failed`** (§5.2a, *Signature tampered*) **named the copy** (`request` = name(copy) ≠ name(R)); (b) a refusal **403 `capability_denied`** (§5.2 order: the chain step covers *"linkage, signatures, attenuation and caveats"*; §5.2a's `401` rows are the request's own signature) named the copy; then R's response 200 named R |
| negative control | R alone → 200 named R. The discriminating witness is `request`: a peer that names by root hash, or by R's name, gives the copy's refusal a name the suite cannot tell from R's |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_broken_copy_refusal_names_the_copy` |

#### `CORE-MEMBER-TYPES-BEFORE-SIGNATURE-1` — a mistyped member is refused at member types, before the signature

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §5.2: *"**The order `[MUST]` (0.8.3.27)** … **member types** (`400 invalid_request`: a member of the EXECUTE's `data` that does not have its declared type, `uri`, `operation`, `audience` and `deliver_to` included) → address gate … → signature (`401` …)"*; *"Every refusal from **member types** on names its envelope (§3.3)."* §5.2a row *Pre-dispatch (§5.2 member types, before the address)* → 400 `invalid_request`. §9.1 row *The request order*: *"an EXECUTE whose `uri` is not text → `400 invalid_request`, named"* — the row names `uri` only and no signature pairing |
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
| drives | §5.2: *"**How deep member types goes `[MUST]` (0.8.3.29).** Member types judges every member of `execute.data` that §3.2 declares, against its declared type, **through every type that declaration names** … *This is the requirement, not a floor:* a floor lets `resource: {targets: 5}` be `400 invalid_request` at one peer and something else at another."* and *"An absent required member is refused here, so a `resource` with no `targets` is `400 invalid_request`."* §9: no row found (searched §9.1 *The request order*, *Capability verification algorithm*, *Dispatch-level resource authorization*) |
| binding | any |
| setup | as above |
| drive | Domain, each a copy of R with `resource` replaced: (i) `{targets: 5}`; (ii) `{exclude: []}` with no `targets` key; (iii) `{targets: [5]}` (an entry that is not text) |
| expect | each arm: 400, `invalid_request`, named, signed. Not 403 on (ii), not 500 anywhere |
| negative control | admitted arms just outside the set (§2.4a mirror): R with `{targets: [P]}` → 200; R with `{targets: [P], exclude: []}` → 200 (an empty `exclude` has no stated minimum) |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_amend_d2_member_types_depth` (arms `targets: 5`, `exclude: []` with no targets) |

#### `CORE-MEMBER-PARAMS-ENTITY-1` — a `params` that is not an entity is refused at member types

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §3.2 schema `params: {type_ref: "core/entity"}`, required; §5.2: *"It stops at `params.data` … `params` is an entity whose `content_hash` binds it (§1.8)"* and member types' `400 invalid_request`. §9: no row found (as above) |
| binding | any |
| setup | as above |
| drive | R with `params` = an empty map `{}` (no `type`, `data` or `content_hash`) |
| expect | 400, `invalid_request`, named, signed |
| negative control | R with the empty-params shape (§3.2: a `primitive/any` entity whose `data` is the empty map, hash bound) → 200 |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_amend_d2_member_types_depth` (arm `params = {}`) |

#### `CORE-MEMBER-PARAMS-HASH-1` — a `params` whose `content_hash` does not bind is refused `400 invalid_request`, never 500

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §5.2: *"`params` is an entity whose `content_hash` binds it (§1.8), and a `params` whose hash does not bind is refused here."* §1.8 item 1 table, `params` row: *"**MUST at member types** … **400 `invalid_request`** … refused before any authority is judged, never a store's `500`"*. §9: no row found (as above) |
| binding | any |
| setup | as above |
| drive | R with `params` the empty-params entity carrying a well-formed `0x00` `content_hash` that is not the hash of its `{type, data}`; the root's own hash computed over that data, so the root binds and the signature verifies |
| expect | 400, `invalid_request`, named, signed |
| negative control | R (params hash bound) → 200 |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_amend_d2_member_types_depth` (arm "params whose content_hash does not bind") |

#### `CORE-MEMBER-STATED-MINIMUMS-1` — `targets: []` and `request_id: ""` are refused at member types

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §5.2: *"So is a stated minimum: §3.2 states two, `resource.targets` "MUST contain at least one entry" and `request_id` is "any non-empty string", so **`targets: []` and `request_id: ""` are each `400 invalid_request`** … `targets: [P], exclude: [P]` is well-typed and narrowed to empty: it is admitted, and it is `400 path_required` (§3.3)."* §3.2: *"**`request_id: ""` is `400 invalid_request` at member types (§5.2)**"*. §9: no row found (as above) |
| binding | any |
| setup | as above |
| drive | Domain of the two stated minimums: (i) R with `resource {targets: []}`; (ii) R with `request_id: ""` |
| expect | each arm: 400, `invalid_request`, named, signed |
| negative control | admitted arm on the same operation: R with `resource {targets: [P], exclude: [P]}` → 400 **`path_required`** (`system/tree:get` is BROAD-RESULT, §3.3), named; and R → 200 |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_amend_d11_stated_minimums_member_types` |

#### `CORE-MEMBER-EXTENSION-NOT-CORE-1` — core member types does not judge a member §3.2 does not declare

| field | |
|---|---|
| level | MUST NOT |
| class | behavioural (wire) |
| drives | §5.2: *"**Member types judges only the members §3.2 declares `[MUST]` (0.8.3.29).** … **A peer MUST NOT refuse an extension's member at core member types**: that would answer one input with a code that differs by which extensions a peer runs, ahead of the signature, deadline and chain every peer emits."* §2.10: *"Implementations MUST NOT reject entities because of unknown fields."* §9: no row found (as above) |
| binding | any |
| setup | as above |
| drive | Domain, each under a signature that does not verify: (i) R plus a member `deliver_token` (an `EXTENSION-INBOX` member) given an integer; (ii) R plus a member no specification defines, given an integer |
| expect | each arm: 401, `authentication_failed`, named, signed — never 400 |
| negative control | the differing arm: R with a §3.2 member mistyped (`uri` an integer) under the same bad signature → 400 `invalid_request` (the peer does run member types first, so the 401 is attributable). Antecedent: R under the bad signature with neither → 401. Arm (ii) also with a valid signature → 200 (MUST-ignore, §2.10); arm (i) with a valid signature is not asserted (an inbox-running peer judges it with its own code) |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_amend_d9_extension_member_not_core_typed` |

#### `CORE-SIGNATURE-ANY-AUTHOR-1` — any verifying signature by the author over the root suffices

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §5.2: *"**A check by a named signer is `signature_verifies` `[MUST]` (0.8.3.30).** … it holds when ANY candidate with that target and that signer verifies. A check that selects one candidate — by target, by signer, by position, by any key — and then judges it is non-conformant"*; pseudocode step 2: *"ANY signature over the root by the author that verifies suffices; other signatures over the root are ignored (0.8.3.29)."* §9.1 row: *"Signature target-matching verification (§5.2)"* |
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
| drives | §5.5 `verify_capability_chain`: *"if not signature_verifies(current.content_hash, current.data.granter, granter, included): return DENY ; any verifying one (0.8.3.29)"*; §5.2's `signature_verifies` rule names *"each chain link"* among its sites. §9.1 row: *"Delegation chain verification (§5.5)"* |
| binding | any |
| setup | G permits delegation (declared precondition; SKIP if not). A delegates child C from G to identity B, signed by A. The request is authored by B, `capability` C, chain G → C with every link's identity and signature in `included`, `expires_at` present (a request whose author is not the session's peer is carried, §4.2a). This request answers 200 (antecedent) |
| drive | Domain 2 × 2 × 2: one extra `system/signature`, correctly keyed, over (target) C or G, of kind (i) signer = that link's granter (A for C, the peer for G), bytes invalid; (ii) signer a third identity D, valid under D's key — placed (a) before and (b) after the genuine signature over that link in canonical order |
| expect | each of eight arms: 200, named that envelope |
| negative control | C's genuine signature by A replaced by arm (i)'s forged one (no valid signature over C) → 403 `capability_denied` |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_amend_f159_any_link_signature_suffices` |

#### `CORE-DISPATCH-ZERO-GRANTEE-1` — a leaf whose `grantee` is the zero hash is refused `401 unresolvable_grantee`

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §5.2: *"**At the chain step the leaf link's `grantee` is compared with `author` by hash before anything is resolved**: a well-formed `grantee` (`ZERO_HASH` is not one, §1.2, §3.9) that is not the author is **403 `capability_denied`**; `401 unresolvable_grantee` remains for one absent, malformed, or the author's and unresolvable."* §5.2a: *"Leaf grantee absent, not decoding, `ZERO_HASH` (whatever formats the peer runs), or the wrong width for its format — tested before anything is resolved, ahead of its comparison with `author` (0.8.3.42) \| 401 \| `unresolvable_grantee`"*. §1.2: *"The zero hash is the 33-byte value `0x00` followed by 32 bytes of `0x00`"*. §3.6 `grantee` comment: *"ZERO_HASH (§1.2) and other unresolvable hashes rejected at chain validation with status 401 `unresolvable_grantee`"*. §9.1 row *Auth boundary status*: *"request-time `verify_request` DENY maps to 403 (except `unresolvable_grantee` → 401)"* |
| binding | any |
| setup | as `CORE-SIGNATURE-ANY-LINK-1` |
| drive | the request of that setup, with C replaced by C0: identical to C except `grantee` is `ZERO_HASH` (§1.2: `0x00` followed by 32 bytes of `0x00`), signed by A |
| expect | 401, `unresolvable_grantee`, named, signed. 0.8.4 also makes drivable, not yet an arm here: a `grantee` under a format the peer does not run → `400 unsupported_content_hash_format`; a `grantee` of 32 zero bytes (the wrong width) → `401 unresolvable_grantee` |
| negative control | C granted to B (the author) → 200; and the discriminating arm, C granted to a third identity D whose `system/peer` is included (well-formed, present, not the author) → 403 `capability_denied` |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_amend_f135_zero_grantee_401` |

#### `CORE-DISPATCH-UNSUPPORTED-OPERATION-1` — an operation a registered handler does not implement is `501 unsupported_operation`, under a grant that covers it

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §3.3 501 row: *"Default `code` = **`unsupported_operation`** — a handler IS registered at the path and does not implement the named operation (§6.2) … **`unknown_operation` is a synonym and MUST NOT be emitted** … **Reachable only after `check_permission` passes**"*; satisfaction mode: *"**501** — drivable over the wire: dispatch an operation absent from a registered handler's manifest."* §9.1 row *Unimplemented operation on a registered handler*: *"… emits **501 `unsupported_operation`** … **A check set MUST drive this row with a grant that COVERS the probed operation**"* (it names §3.3's 501 row as home) |
| binding | any |
| setup | the handler at `system/tree` is registered; G's `operations` dimension covers the probed name for that handler (e.g. a wildcard) — read from G itself; SKIP naming the uncovered precondition if not |
| drive | R with `operation` set to a name absent from `system/tree`'s manifest |
| expect | 501, `unsupported_operation` (no other spelling), named, signed |
| negative control | R (`get`, implemented, same grant and path) → 200 |
| satisfaction mode | wire |
| oracle_check | `connectivity/unsupported_operation_on_registered_handler` |

#### `CORE-DISPATCH-HANDLER-NOT-FOUND-1` — a local path with no registered handler is `404 handler_not_found`

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §6.2: *"**`404 handler_not_found`** — no handler is registered at the dispatch path, **on a path that targets the local peer**."* §3.3 satisfaction mode: *"**404** — drivable over the wire … **Exception — the total handler (0.8.2.8):** at a peer that registers a catch-all pattern, **no unregistered path exists** … the check MUST record a **declared SKIP naming the catch-all**"*. §9.1 row *No handler at the dispatch path*: *"dispatching to a path with no registered handler, **on a path targeting the local peer**, emits **404 `handler_not_found`**"* (names §6.2 as home) |
| binding | any |
| setup | the handler index (`system/handler/*`, §6.2) is readable under G and lists no catch-all pattern. **Declared not-applicable**: a catch-all is registered (§3.3 *Exception — the total handler*; `GUIDE-CONFORMANCE` §3.6a 2a), recorded with the pattern observed. Index unreadable → SKIP (precondition not established) |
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
| drives | §6.5: *"An implementation MUST NOT answer **`501 unsupported_operation`** to a request whose operation `check_permission` would refuse … a request naming an operation outside the caller's grant is **`403`**, whether or not the handler implements it."* §6.2: *"⇒ **A request that is both unauthorized and unimplemented answers `403`, not `501`**"*. §9.1 *Unimplemented operation* row: *"where both are true, 403 wins, because `check_permission` runs first (§6.5, §6.7; 0.8.2.30)"* |
| binding | any |
| setup | G permits delegation (SKIP if not). A delegates to B two children of G that differ only in `operations` for `system/tree`: C1 = {`get`}; C2 = {`get`, X}, X a name absent from the manifest (C2 needs G to cover X). Requests are authored by B with `expires_at` |
| drive | B → `system/tree` operation X under C1 |
| expect | 403, `capability_denied`, named, signed. A 404 `handler_not_found` → FAIL: C1 covers the handler for `get`, and §6.7 *Masking option*: *"A caller whose presented capability covers the handler for another operation knows that the handler exists, so under that capability its denied operation is `403 capability_denied` `[MUST]`"* |
| negative control | B → X under C2 → 501 `unsupported_operation` (only the grant differs); B → `get` of P under C1 → 200 (C1 is usable) |
| satisfaction mode | wire |
| oracle_check | `connectivity/undefined_op_unauthorized_is_403_not_501` |

### 3.6 Resource admission

All text cited is `ENTITY-CORE-PROTOCOL.md` 0.8.4 unless named otherwise. `{p}` is the peer under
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
  fails, the item is **SKIP**, "C-NARROW not established". The oracle checks say *"a child whose
  operations exclude `get`"*. Any child under which the probe fails `check_permission` serves the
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

*(This entry writes the **admission** arms of the §9.5a item. Its tree-write arm, its leading-slash
arm (the absolute form, an admitted entry: §9.1 *"The absolute form is §1.4's normal form and passes"*),
and its multi-segment / Unicode-at-write arms belong with the tree operations and are written with
that group.)*

| field | |
|---|---|
| level | MUST (refuse) · MUST NOT (refuse an admitted entry; answer anything but the first failing step's code) |
| class | behavioural (`validate-peer` check, `GUIDE-CONFORMANCE` §7.0) |
| drives | §6.5 chain: *"Admit the resource's paths (§5.4): each entry of execute.resource.targets AND of execute.resource.exclude, normalized (§1.4) and otherwise as written, breaking §1.4's path rules (path_rules_hold, §5.4), or canonicalizing to NEVER_MATCH → 400 invalid_path"*. §1.4: *"Paths MUST NOT contain a control character — U+0000 to U+001F, or U+007F — and MUST NOT contain empty segments (consecutive `/` separators) (0.8.3.30). Every other UTF-8 character is valid in a path segment."* §1.4: *"Paths starting with `./` or `../` are reserved … Implementations MUST reject them. Segments starting with `.` are valid"*. §5.2 order: *"… → **resource admission** (`400 invalid_path` …) → **handler resolution** (`404 handler_not_found`, §6.6) → scope (`403 capability_denied` …)"*. §5.2 adds: *"Resource admission precedes both because an inadmissible path is a fault in the caller's own bytes: its answer depends on nothing the caller is or holds"*. §9.5a `CORE-TREE-PATH-FLEX-1`: *"reject a control character — null byte, `a\x01b`, `a\x7fb` — at admission … (400 `invalid_path`), and accept `a\u0085b` and `a b` (0.8.3.30); … reject `./` and `../` (400 `invalid_path` **at §6.5 admission** …; one answer, 0.8.3.29); … the existing `path_reject_empty_segment` pin is part of this vector."* §9.1: *"Path validation (§1.4) — no control characters (U+0000–U+001F, U+007F), no empty segments. The absolute form is §1.4's normal form and passes (§5.4; 0.8.3.42)"*. Home and row agree. |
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
| drives | §6.5: *"each entry of execute.resource.targets AND of execute.resource.exclude … → 400 invalid_path (both members and §1.4's rules, 0.8.3.29 …)"*. §3.2: *"`exclude` — … Each entry is admitted as a target is (§6.5, 0.8.3.29)."* §5.2 `effective_targets`: *"AN UNMATCHABLE CALLER EXCLUDE COVERS EVERY TARGET … An inbound request never reaches here with one (§6.5 admission refuses it)"*. §5.4: *"Such a request is refused `400 invalid_path` at §6.5's resource admission"*. **§9: no row found** (searched §9.1, §9.2, §9.5a for "admission", "admit", "exclude", "invalid_path"). §9.5a `CORE-TREE-PATH-FLEX-1` names admission for targets only. |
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
| drives | §6.5: *"each entry … normalized (§1.4) and otherwise as written … (… normalized, 0.8.3.30)"*. §5.4 `canonicalize`: *"URI form first (0.8.3.30): entity://{p}/x is /{p}/x. normalize is the identity on every input that does not start with entity://."* §1.4 `normalize`: *"if uri starts with "entity://": return "/" + uri[9:]"*. §5.4 `path_rules_hold`: *"if path contains "//": return false"*. **§9: no row found** (searched §9.1, §9.2, §9.5a for "normaliz", "entity://", "admission"). The oracle check cites "post-0.8.3.29 DRAFT 1 D-15". Its folded home is the §6.5 and §5.4 text above, marked 0.8.3.30. |
| binding | any |
| setup | S-READ |
| drive | `system/tree:get` under the session grant, with `targets: [T]` for each: **(a)** `entity://{p}/system/type/primitive/string` and `/{p}/system/type/primitive/string`; **(b)** `entity://{q}/system/type/primitive/string` and `/{q}/system/type/primitive/string`; **(c)** `entity://{p}//system/type/primitive/string`; **(d)** `entity:///system/type/primitive/string`; **(e)** `targets: ["system/type/primitive/string"]` with `exclude: ["entity://{p}/system/type/primitive/string"]`. |
| expect | **(a)** both `200`, with the same type definition: equal `content_hash`. **(b)** both give the same `(status, code)`, and the same `content_hash` where it is `200`. Core does not decide which answer that is for `{q}`'s namespace. **(c)** `400 invalid_path`. Normalized, it is `/{p}//system/…`, which has an empty segment. **(d)** `400 invalid_path`. Normalized, it is `//system/…`. **(e)** `400 path_required`, because the normalized exclude covers the only target (§3.3 BROAD-RESULT: *"The present-but-effectively-empty case **MUST** be refused **`400 path_required`**"*). |
| negative control | (a) and (b) are the admitted arms beside the refused (c) and (d). Each is the other spelling of the same address (`GUIDE-CONFORMANCE` §2.4a: *"beside a spelling the rule refuses, the other spelling of the same address"*). A peer that tests the entry un-normalized sees the `//` of the scheme in (a) and (b), refuses them, and fails. A peer that drops the `//` instead of refusing it fails (c) and (d). In (e) the answer differs from the `200` of the same request without the exclude. That shows the normalized exclude was matched, and was not dropped as unmatchable or kept as a literal. |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_post29_d15_scheme_is_not_a_segment` |

#### `CORE-ADMIT-FIRST-SEGMENT-1` — admission does not test the first segment: patterns and non-peer-id concrete entries are admitted

| field | |
|---|---|
| level | MUST NOT (refuse at admission) · MUST (answer by scope) |
| class | behavioural |
| drives | §6.5: *"Admission does not call validate_absolute_path and does not test the first segment: an entry may be a pattern (§3.2, §5.4). A concrete entry whose first segment is not a peer-id is admitted and answered by scope — check_resource_scope validates every concrete target (§5.2), so it is 403 capability_denied wherever it is not refused earlier (0.8.3.30)"*. §5.2 `check_resource_scope`: *"if not is_pattern(ct): if validate_absolute_path(ct) is error: return false"*. `GUIDE-CONFORMANCE` §2.4a's mirror rule names this case. **§9: no row found** (searched §9.1, §9.2, §9.5a for "first segment", "admission", "admit"). The oracle check cites "post-0.8.3.29 DRAFT 1 F164" and "DRAFT 3 F171". Their folded home is the §6.5 text above, marked 0.8.3.30. |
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
| drives | §6.5 dispatch, *Admit the resource's paths*: *"each entry … breaking §1.4's path rules …, or canonicalizing to NEVER_MATCH → 400 invalid_path"*. §5.4: `NEVER_MATCH = "/never-match"`, compared by value; `canonicalize` passes an absolute path through, so `/never-match` canonicalizes to the sentinel (finding CSF-35, ruled). Admission precedes scope, so §6.5's *"a concrete entry whose first segment is not a peer-id is admitted and answered by scope"* is not reached |
| binding | any |
| setup | S-READ |
| drive | `system/tree:get` under the session grant: **(a)** `targets: ["/never-match"]`; **(b)** `targets: ["/never-matcH"]` |
| expect | **(a)** `400 invalid_path`. **(b)** anything but `400 invalid_path` (a concrete entry whose first segment is not a peer-id: admitted, then answered by scope) |
| negative control | (b): one byte from the sentinel, so it is not `NEVER_MATCH` by value. A peer refusing both is refusing a first segment that is not a peer-id, which admission must not test |
| satisfaction mode | wire |
| oracle_check | `none` — searched the executed `session_layer` names and the group-1 inventory for "never", "sentinel" and "never_match" |

#### `CORE-ADMIT-ORDER-1` — resource admission comes after the signature, the deadline and the chain, and before link validity

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §5.2: *"The order `[MUST]` … signature (`401` …) → **the author's deadline** (`403 request_expired` …) → **the chain** … → **resource admission** (`400 invalid_path` …) → **handler resolution** … → scope … → validity of every link (`403 capability_not_yet_valid` / `capability_expired`, §5.5) … The constraint is on the emitted `(status, code)`: an implementation MAY do the work in any order, and MUST emit the first failing step's code."* §9.1: *"The request order (§5.2; 0.8.3.27) — … **§5.2 is the normative home and this row is a restatement.**"* That row's drive list has no admission arm. The edges admission↔handler and admission↔scope are `CORE-TREE-PATH-FLEX-1` (b) and (c). |
| binding | any |
| setup | S-READ. For (c), C-EXPIRED: C-NARROW's construction with the grant widened to `resources: {include: ["/{p}/system/type/*"]}` (still a subset of the floor), and with `created_at` < `expires_at` < now − S. Its antecedent is the mirror arm. |
| drive | `system/tree:get`, `targets: ["../system/type/primitive/string"]` (refused) beside `targets: ["system/type/primitive/string"]` (mirror): **(a)** the author's signature over the root does not verify (one byte of it altered); **(b)** `expires_at` is in the past, past skew, and validly signed; **(c)** validly signed and in date, presented under C-EXPIRED. |
| expect | **(a)** both `401`. **(b)** both `403`, code `request_expired`. **(c)** refused entry `400 invalid_path`; mirror `403 capability_expired`. |
| negative control | In (a) and (b) the earlier step's code must be the same for both entries, so the admissible entry is the control that the earlier fault caused the refusal. In (c) the mirror's `capability_expired` shows the expired link is seen, and the refused entry's `400` shows admission is emitted ahead of it. The specification says validity is emitted after scope. |
| satisfaction mode | wire. In (c), the mirror arm is the antecedent. If the mirror is not `403 capability_expired`, the arm is **SKIP**, "C-EXPIRED not established". |
| oracle_check | none (searched the oracle's `session_layer` checks for "admission", "order" and "first"; the three admission-order rows are `f128`, covered above, and none with these edges) |

#### `CORE-RESOURCE-ABSENT-PREFIX-1` — a `get` with no `resource` is checked on its prefix, the root, and answers what `targets: [""]` answers

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §6.3: *"**When `resource` is absent, the path checked is the subject the request ranges over — for a listing, its prefix (§3.3, BROAD-RESULT), which for the empty target is the root — and it is checked by row 1's algorithm (`check_caller_path` …) `[MUST]` (0.8.3.29).** A denial is **403 `capability_denied`** … A grant that covers the root as a named target covers it absent, so omitting `resource` is never answered more widely, or less visibly, than naming the prefix would be."* §6.3 `get`: *"When the target path ends with `/` or is the empty string: returns `system/tree/listing`"*. §3.3 BROAD-RESULT: *"`system/tree:get` → the root listing"*. **§9:** §9.1 *"Two-level capability check for tree operations (§6.3) — … path scope via `check_path_permission`, which is not a secondary check … it is the enforcement wherever the subject is derived after dispatch"*. That row does not state the absent case. This is a separate obligation from `CORE-RESOURCE-TWO-EMPTIES-1` arm (a), which asserts what the absent case contains under a covering grant, and not that it is refused under a narrowed one. |
| binding | any |
| setup | S-READ; C-NARROW. |
| drive | `system/tree:get` at URI `system/tree`: **(a)** under C-NARROW, no `resource`; **(b)** under C-NARROW, `targets: [""]`; **(c)** under the session grant, no `resource`; **(d)** under the session grant, `targets: [""]`. |
| expect | **(a)** `403 capability_denied`. Never a `200` listing, filtered or not. **(b)** `403 capability_denied`. **(c)** and **(d)** give the same `(status, code)`. Where it is `200`, both are a `system/tree/listing` with the same `entries` (names and hashes) and `count`. The session grant decides whether it is `200`, and the item asserts only that the two are equal. |
| negative control | C-NARROW's antecedent (`targets: ["system/handler/"]` → `200` listing) is the same request with a covered prefix named, so (a)'s `403` comes from the uncovered root. A peer that skips the handler-level check when `resource` is absent answers (a) with a `200` listing, which is either filtered or not filtered, and fails. (c) against (d) separates "absent is answered more widely or less visibly than naming the prefix". |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_amend_d10_absent_resource_checked_on_its_prefix` |

### 3.7 The zero hash and `expected_hash`

These items read rules that entered the text at 0.8.3.42.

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
| drives | §3.9 `put-request.expected_hash`: *"PRESENT and ZERO_HASH (§1.2), or PRESENT and null: CAS-create. The put MUST succeed only if the path is currently UNBOUND; if a binding exists, return 409 hash_mismatch."* §1.2: *"**`ZERO_HASH` `[MUST]` (0.8.3.42).** The zero hash is the 33-byte value `0x00` followed by 32 bytes of `0x00`"*. **§9:** §9.5a `CORE-TREE-PUT-CAS-1`: *"A `system/tree:put` write with `expected_hash` = `ZERO_HASH` (§1.2; the §3.9 CAS-create marker, v7.50): on a bound path → 409 `hash_mismatch`; on an unbound path → 200 (CAS-create)."* The row and the body agree. This id is the specification's own |
| binding | any |
| setup | S-WRITE; UNBOUND(Pa); BOUND(Pb) |
| drive | **(a)** `put` E2 at Pa, `expected_hash: ZERO_HASH`; **(b)** `put` E2 at Pb, `expected_hash: ZERO_HASH` |
| expect | **(a)** `200`, and a `get` at Pa returns E2's content hash. **(b)** `409 hash_mismatch`, binding unchanged |
| negative control | (a) and (b) differ only in whether the path is bound, and must differ in outcome. The unconditional `put` of the antecedent is the control that the peer writes at all |
| satisfaction mode | wire |
| oracle_check | `tree_operations/put_zero_hash_creates_at_an_unbound_path` (arm a), `tree_operations/put_zero_hash_at_a_bound_path_409_binding_unchanged` (arm b) |

#### `CORE-TREE-PUT-CAS-NULL-1` — a present null `expected_hash` never writes over a bound path

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §3.9 `put-request.expected_hash`: *"PRESENT and ZERO_HASH (§1.2), or PRESENT and null: CAS-create … if a binding exists, return 409 hash_mismatch. A present null is never read as absent (§1.3)."* §1.3: *"**MUST** treat it as equivalent to absent for application logic, **except where the field's definition says what null means (§3.9 `expected_hash`)**"*. The same schema gives null its own meaning one line above: `put-request.entity`, *"Absent or null: remove binding"* |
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
| drives | §1.2: *"No other byte string is the zero hash: an empty byte string, a shorter or longer run of zero bytes, or an all-zero digest under another format code is judged as any other `system/hash` is at that site."* §3.9 `put-request.expected_hash`: *"PRESENT and not a well-formed system/hash … one that does not decode (an empty byte string, a truncated varint, an empty digest), or whose length does not match a format code the peer runs, is 400 invalid_params (§5.2: params.data is the handler's to judge); one under a format code the peer does not run is 400 unsupported_content_hash_format (§1.2), whatever its length. Malformed wins (§4.11). Judged at put's expected_hash step (§6.3), after the path check and admission."* |
| binding | any |
| setup | S-WRITE; BOUND(Pd), BOUND(Pe), BOUND(Pf), BOUND(Pg), BOUND(Ph) |
| drive | `put` E2 with `expected_hash`: **(a)** at Pd, the empty byte string `h''`; **(b)** at Pe, `h'00'`; **(c)** at Pf, `0x00` followed by 31 bytes of `0x00`; **(d)** at Pg, `0x02` (Reserved, §1.2) followed by 64 bytes of `0x00`; **(e)** at Ph, `h'02'` |
| expect | **(a)**, **(b)**, **(c)**, **(e)**: `400 invalid_params`, binding unchanged. **(d)**: `400 unsupported_content_hash_format`, binding unchanged. **`200`, or E2 bound, is FAIL** on every arm |
| negative control | `CORE-TREE-PUT-CAS-1` (b): the 33-byte spelling at a bound path → `409`, not `400`. Arms (a)–(c) differ from it only in length. (d) against (e): the same format code, well-formed against empty digest, and malformed wins |
| satisfaction mode | wire |
| oracle_check | `tree_operations/put_other_zero_spellings_400_invalid_request_binding_unchanged` |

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
| drives | §4.7 step 4: *"**Structure** — a field the operation's params type declares (§3.8) without `optional: true` absent, or any declared field not of its declared type: `400 invalid_request`."* §1.2: an empty byte string *"is judged as any other `system/hash` is at that site"*. §4.11's row reaches only *"a `content_hash` or `included` key that does not decode (0.8.3.27; scoped 0.8.3.42)"*, so it does not reach a hash inside `params`, and the envelope is named as §3.3's test names it |
| binding | any |
| setup | as `CORE-AUTHN-ZERO-GRANT-TOKEN-1` |
| drive | the establishing `authenticate` with `grant: {token: h''}` |
| expect | `400 invalid_request`, signed, **named**: `request` = the `authenticate`'s name. Not established. A refusal with no `request` is FAIL |
| negative control | the same drive with no `grant` → `200`, established. (`CORE-AUTHN-ZERO-GRANT-TOKEN-1` is a separate obligation and is not this item's control: a peer that refuses `ZERO_HASH` fails that item, not this one) |
| satisfaction mode | wire |
| oracle_check | `session_layer/session_malformed_authenticate_grant_token_400` |

#### `CORE-NEGOTIATE-EMPTY-LIST-1` — an empty `hash_formats` or `key_types` is a present, empty offer, and no default applies to it

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §1.3: *"**A zero value — `0`, the empty string, an empty array or map, `false` — is a present value `[MUST]` (0.8.3.42):** it is never read as absent, and a default stated for an absent field does not apply to it. *MUST NOT reject* means the field's presence is never a decode or structure failure"*. §4.5 defaults each field only when it is absent. §4.7 step 6 (`400 incompatible_hash_format`) and step 7 (`400 unsupported_key_type`) judge the offer |
| binding | any |
| setup | as `CORE-NEGOTIATE-HASH-FORMATS-1` |
| drive | one connection per arm: the establishing `authenticate` with **(a)** `hash_formats: []`; **(b)** `key_types: []`. Every other member as in the establishing `authenticate` |
| expect | **(a)** `400 incompatible_hash_format` (§4.7 step 6); **(b)** `400 unsupported_key_type` (step 7). Not established. `200` on either arm is FAIL: the empty offer read as absent |
| negative control | the same `authenticate` with the member **absent** → `200`, established (the default applies to absence, §4.5). Only presence differs |
| satisfaction mode | wire |
| oracle_check | `none` |

⚠ **What these items do not cover.** An all-zero digest under a second format, a peer that does not run
`0x00`, and the subscription mirror's null `expected_hash` need a second hash format or an extension peer.

### 3.8 Before establishment, `request_id`, address formats, masking, and the carried chain

These items read rules that entered the text at 0.8.3.42. Where a rule only states the level of an
obligation an item already scores, there is no separate item, and the table below says which item scores it.

| rule | scored by | why no separate item |
|---|---|---|
| a response names its request, stated as a MUST | `CORE-RESPONSE-REQUEST-ID-1` | the item already scores it; the drive and expect are unchanged |
| the home text's MUST for a carried replay | `CORE-CARRY-REPLAY-1` arm (a) | the item already takes the MUST from the §9.1 row; unchanged |
| a broken chain signature is §5.2's `403` | `CORE-SIGNATURE-BROKEN-COPY-1` arm (b) | the item already expects `403`. The chain is read from what the request carries (§5.1), so the arm holds whatever the responder's store holds |

#### `CORE-PREAUTH-NO-BYTE-1` — before establishment, a frame other than `authenticate` ends the session with no byte

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.2: *"**Every other frame before establishment, and a `CLOSE` received before the `authenticate`, ends the session with no byte (§4.0), and the transport ends (0.8.3.42).**"* §4.0: *"**No byte** … means no transport message is sent, neither a `CLOSE` nor a frame"*. §4.7 step 2: *"Before establishment §4.2 governs."* **§9:** §9.1 *Pre-admission refusal emission*: *"before establishment to the frame §4.2 answers (§4.2 governs every other)"*. The row refers to the body. `CORE-CHANNEL-PREAUTH-FRAME-1` scores the same rule over its own frames; this item's arms are the ones it does not drive |
| binding | any |
| setup | as `CORE-CHANNEL-PREAUTH-FRAME-1` |
| drive | `CORE-CHANNEL-PREAUTH-FRAME-1`'s domain, arms (a)–(d), one connection each |
| expect | every arm: after the responder's first frame, **no byte** — no frame and no `CLOSE` transport message — and the transport ends. A `CLOSE` is FAIL |
| negative control | as `CORE-CHANNEL-PREAUTH-FRAME-1`: `authenticate` first and the frame pipelined behind it is answered |
| satisfaction mode | wire |
| oracle_check | `none` — the oracle's `session_frame_before_authenticate_ends_session` asserts *no frame*, and is `CORE-CHANNEL-PREAUTH-FRAME-1`'s join; joining this item to it would compare two obligations |

#### `CORE-PREAUTH-RESPONSE-ROOT-1` — before establishment, a frame whose root is an EXECUTE_RESPONSE ends the session with no byte

| field | |
|---|---|
| level | MUST |
| class | behavioural |
| drives | §4.2: *"Every other frame before establishment … ends the session with no byte (§4.0) … Among them: … a frame whose root is an EXECUTE_RESPONSE"*. §6.5's dispatch places *Session not established?* *"above root-type dispatch"*. §3.3's *"is discarded and counted, and nothing is written back"* governs a response on an established session. **§9:** §9.1 *Pre-admission refusal emission* agrees |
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
| drives | §3.3: *"**It carries the `request_id` it read if that is text, and otherwise the empty string; nothing else `[MUST]` (0.8.3.29; 0.8.3.42)**"*. §4.11: *"it carries the `request_id` the peer read if that is text"*. §9.1 agrees, and §3.3 goes on: *"§4.11, §4.10 (a) and (d) and the drain's `503 session_closing` may read none"*. Arm (a) is also `CORE-BOUNDARY-EMPTY-REQUEST-ID-1`'s arm (b) |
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
| drives | §5.1: *"An `author`, a `capability`, or an address inside the chain that decodes under a format the peer does not run, and is not `ZERO_HASH` (§1.2), is neither: it is refused named, `400 unsupported_content_hash_format`, at the step that resolves it, and never looked up, compared or read as a miss"*. §5.2: *"Every address `verify_request` resolves is tested for its format where it sits, never only where it is looked up `[MUST]` (0.8.3.42)."* and *"Every listed signer is tested, whatever count the threshold has reached"*; *"a candidate whose `signer` is under a format the peer does not run is ignored, never refused (§1.2)"*; *"`403 capability_denied` for an address inside the chain"* that does not decode. §1.2, Reserved: *"A peer **MUST NOT** emit a reserved code and **MUST** refuse one it receives"*. **§9:** the §5.2a step-2 row (`author`) and step-3 row (`capability`, the leaf `grantee`, *"a `parent` collection reaches, a single-sig `granter`, any listed signer of a multi-granter, a `grantee`"*) agree with the body |
| binding | any |
| setup | an established session; a delegation chain of at least two links that the peer honours, presented by the author (**antecedent:** that request answers `200`); for (h)–(i), a multi-granter root (§3.6) whose threshold the other signers meet. The format code is `0x02` (Reserved, §1.2), and each address under it is 65 bytes: `0x02` followed by a 64-byte digest. Every `content_hash` and `included` key is under `0x00`, and the request's signature names its signer under `0x00`, so only the address under test differs |
| drive | the antecedent request, re-authored with one address under `0x02`, one connection or request per arm: **(a)** `data.author`; **(b)** `data.capability`; **(c)** the leaf link's `grantee`; **(d)** a link's `parent`; **(e)** a single-sig `granter` at the leaf; **(f)** a single-sig `granter` at an interior link; **(g)** an interior link's `grantee`; **(h)** a multi-granter `signers` entry, listed first; **(i)** the same, listed last |
| expect | each: `400 unsupported_content_hash_format`, signed, and **named**: `request` = the EXECUTE's name |
| negative control | **(1)** the antecedent request with one extra candidate signature in `included` whose `signer` is under `0x02` → the candidate is ignored and the request executes, `200` named. **(2)** a link's `parent` of `h'02'` alone (an empty digest, which does not decode) → `403 capability_denied`, named: malformed wins. The antecedent itself (every address under `0x00` → `200`) is the control that only the format code differs |
| satisfaction mode | wire |
| oracle_check | `none` |

#### `CORE-DISPATCH-MASKING-SCOPE-1` — a caller holding a grant on a handler is answered `403`, never `404`, for an operation the grant does not cover

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §6.7 *Masking option* (normative 0.8.3.42): *"**A caller whose presented capability covers the handler for another operation knows that the handler exists, so under that capability its denied operation is `403 capability_denied` `[MUST]`** (§5.2's order, §5.2a)."* Arm (b) is `403` too, not `501`: *"`501` is emitted post `check_permission`"* |
| binding | any |
| setup | as `CORE-DISPATCH-UNAUTHORIZED-OPERATION-1`: C1 covers `system/tree` `get` only |
| drive | B, under C1: **(a)** `put` at P (an operation the handler implements); **(b)** operation X (one it does not) |
| expect | each: `403 capability_denied`, named, signed. **`404 handler_not_found` is FAIL** |
| negative control | B → `get` of P under C1 → `200` (the grant on the handler is real and usable) |
| satisfaction mode | wire |
| oracle_check | `none` |

#### `CORE-CHAIN-SIGNATURE-FROM-STORE-1` — a chain signature the responder's store holds and the request does not carry is not presented

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §5.1: *"a request's chain — its links, the `system/peer` of each granter, signer and grantee, and the signatures over its links — is read from the request's `included` and from nowhere else, so that the peer's store holding one admits it for no request (§5.8, §6.5; 0.8.3.42)"*. §5.8: *"a link, an identity or a signature the request does not carry is refused as one not held — the code the step already gives for a miss — whatever the peer's store holds"*. §6.5: *"a request's chain is verified from what the request carries"*. §6.2 *the signature handler*: *"`keep` stores a signature at its invariant pointer"* |
| binding | any |
| setup | an established session as A, under a posture that grants A `system/signature:keep` (§4.4: it *"is not in the floor"*) and a write A may read back. A delegates a capability C to B, under A's session capability. A binds C at a path P it may read and `keep`s its signature over C at the responder (§6.2); `keep` answers success. **Antecedent:** B, on its own session, presents the chain with C, A's identity and A's signature over C carried in `included`, and the request answers `200`. Not applicable where the peer does not host `system/signature`, or the posture does not grant `keep` |
| drive | **(a)** the antecedent request, re-authored (fresh `request_id`) with A's signature over C omitted from `included`; C and A's identity still carried. **(b)** multi-signature: a 2-of-3 multi-granter root the responder has recorded (§5.1, *Issuance records*), one of whose co-signatures has been kept at the responder through `keep`, presented with that co-signature omitted from `included` and the others carried, so the carried signatures do not meet the threshold |
| expect | each: `403 capability_denied`, signed, named. **`200` is FAIL: the store read in place of the request** |
| negative control | each arm's same request with the omitted signature carried → `200`, named. Only whether the request carries the signature differs |
| satisfaction mode | wire. Arm (b) needs a multi-granter root the responder has signed and recorded; where a suite cannot construct one over the wire, arm (b) is `inconclusive` and says why, never `not-applicable` (§5.2b.1) |
| oracle_check | `none` |

⚠ **What these items do not cover.** The 0.8.3.42 rules that assign satisfaction modes have no wire check,
and no item is written for them here.

### 3.9 Authorization: verdicts, codes, and the verification order

This section scores what a peer answers when a request authenticates but its authority does not hold, and in which order the authority checks are emitted. Homes: §5.1 (revocation markers and issuance records), §5.2 (the order, `verify_request`, `check_permission`, `grant_readable`, `is_canonical_peer_id`), §5.2a (the verdict table, the main source of `(status, code)`), §5.5 and §5.5a (chain verification, validity, root trust, the granter's frame), §5.6 (attenuation), §3.6 (grant readability, the id-scope grammar, `peers` values), §6.2 (the capability handler's mints, `revoke`, `configure`, `register`) and §1.4 with §6.5 (the address gate, which refuses before authorization is consulted). The pinned text names no `CORE-*` id for any obligation here; §5.2a names conformance vectors `AUTHZ-DELEGATE-GRANT-1`, `AUTHZ-DENY-DEFAULT-1`, `AUTHZ-SCOPE-EXCEEDS-1`, `AUTHZ-GRANTEE-1`, `AUTHZ-REVOKED-1`, `AUTHZ-NO-CATCHALL-1` and `AUTHZ-EXPIRED-1`, and the items that score those take the name with the `CORE-` prefix (finding CSF-82). Every other id is new.

**Terms used by every item below.** Defined once so the items can be short.

- **p** — the peer under test. **S** — the suite's session identity, on an established session to p (§4.1). **G** — the token p delivered to S at `authenticate`. **B**, **D** — further identities the suite holds. B needs no session of its own: a request B authors is carried on S's session and verified on its own credentials (§4.2a). D is never an author. **q** — S's own canonical peer-id, which is not p's.
- **Posture `open`, declared.** Every authenticating identity receives from p one grant over every handler, every resource (local and `/*/*`) and every operation. **S authenticates to p once:** a second handshake revokes G (§4.2, `CORE-GRANT-REPLACED-1`). Before each item the suite reads G's grants and SKIPs, naming the precondition, if G does not cover what the item's setup states it needs (`GUIDE-CONFORMANCE` §3.6a rule 3).
- **t0** — the suite's estimate of p's clock: the `hello.timestamp` of S's session (§3.8, *"ms since epoch, the responder's clock"*) plus the time the suite's monotonic clock has measured since that frame arrived. Every time a link carries is set from t0, so no item depends on the suite's wall clock. **PAST_L** = t0 − 1 h. **FUTURE_L** = t0 + 15 min. **LIVE_L** = an instant at least t0 + 30 min and no later than the parent link's `expires_at`; where G expires before t0 + 30 min, every item that needs LIVE_L is SKIP, named. Since S is at most 300 s (§5.5), PAST_L is expired, FUTURE_L is not yet valid and LIVE_L is live at every conformant skew.
- **child(X)** — a link the suite builds and signs: `parent` = X's hash, `granter` = X's grantee, `grantee` the same identity unless the item names another, `created_at` = t0 − 10 min, `expires_at` = LIVE_L, a 16-byte random `nonce`, `grants` ⊆ X's in every dimension (§5.6), signed by its granter. Items state only what differs. **Every resource pattern the suite writes into a link it signs is absolute** (`/{p}/…` or `/*/…`) unless the item says it is peer-relative on purpose: a capability's resources are read in its granter's frame, and *"A bare `*` means `/{granter_peer_id}/*` — the granter's own namespace, NOT a universal cross-peer wildcard."* (§5.5a; finding the C-NARROW correction of 0.7).
- **T(…)** — a root p mints at S's `system/capability:request` under G (§6.2), with the grants named. The response carries the token, p's signature and p's identity (§6.2 *`request`/`delegate` result envelope shape*), and p records it: *"The handler writes the token's issuance record (§5.1) before it returns it (0.8.3.34)."* Each item mints its own roots; a root revoked in one item is never reused.
- **The record path of a root h** — `system/capability/issued/{hex(h)}` (§5.1). **Drop** = `system/tree:put` at that path with no `entity`, under G (§6.3 *Remove*), answered `200`. **Re-bind** = `system/tree:put` of the root's own entity at that path, under G. Both are reachable because the posture's grant covers that path: §6.2, *"over `system/capability/issued/` is authority to re-admit any unrevoked root this peer signed (0.8.3.34)"*, and *"No content check is added to `tree:put`."*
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
| drives | §5.2a, row *"Operation / handler / resource scope denied"* → `403` `capability_denied`. §5.2: *"`AUTHZ_DENY` → status **403** with code `capability_denied` by default, or the more-specific code the step names"*. §3.3 *Authorization-path code discipline*: *"Implementations MUST NOT surface a generic catch-all default (e.g. `verification_failed`) on an authorization path; the catch-all is a sign that an authorization failure escaped its defined code."* §5.2 `check_permission` checks *"all four grant dimensions: handler, operation, peer, resource"*. §6.7: *"A peer **MAY** return **`404 handler_not_found`** (rather than `403 capability_denied`) for an authorization-denied dispatch to a path the caller is not authorized to know exists"*. **§9:** §9.1 *Auth boundary status*: *"request-time `verify_request` DENY maps to 403 (except `unresolvable_grantee` → 401)"*. Home and row agree. The operations dimension is already scored by `CORE-DISPATCH-MASKING-SCOPE-1` (a) and `CORE-DISPATCH-UNAUTHORIZED-OPERATION-1`, and is not re-scored here |
| binding | any |
| setup | PROBE antecedent. Three children of G, each differing from a covering child C0 (`{handlers: {include: ["system/tree"]}, resources: {include: ["/{p}/system/type/*"]}, operations: {include: ["get"]}}`) in one dimension: **Ch** handlers `{include: ["system/capability"]}`; **Cr** resources `{include: ["/{p}/system/handler/*"]}`; **Cp** `peers: {include: [p], exclude: [p]}` (a subset of G's `peers` whatever G carries, since an absent `peers` is `{include: [local_peer_id]}`, §3.6) |
| drive | PROBE, authored by S, under **(h)** Ch, **(r)** Cr, **(p)** Cp. Each arm is sent twice |
| expect | **(r)** `403 capability_denied`. **(h)** and **(p)**: `403 capability_denied`, or `404 handler_not_found` where the peer masks, the same answer both times (§6.7: a masking peer *"MUST be **consistent for each caller and presented capability**"*). In every arm, never `verification_failed` or any other code, never `401`, `500` or `200`. A `404` on **(r)** is `inconclusive` (finding CSF-81) |
| negative control | PROBE under C0 → `200`, witness equal. Each arm differs from it in one dimension only |
| satisfaction mode | wire |
| oracle_check | `authz/authz_deny_default_1` |

#### `CORE-AUTHZ-DELEGATE-GRANT-1` — `delegate` under a capability that does not cover it is `403 capability_denied`, not `501` and not `scope_exceeds_authority`

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §6.5: *"An implementation MUST NOT answer **`501 unsupported_operation`** to a request whose operation `check_permission` would refuse"*. §6.2 capability handler: *"**`403 capability_denied`** — a handler is registered and supports the operation, but the caller's capability does not cover the request."* and *"**`403 scope_exceeds_authority`** — only on a mint (`request`, `configure`, `delegate`) that would issue more than the caller holds or the policy entry allows (§5.2a)."* §3.6, for the control: *"the handler validates that the caller is the local peer (else returns `501 unsupported_operation` — v7.63 F1)"*. §9.0: *"any check that routes through an extension-specific handler (`system/subscription`, `system/role`) or expects an extension-specific code (ROLE §5.5 `capability_revoked`/401) is skipped under `--profile core` with diagnostic; the equivalent core-handler-routed check is run instead."* **§9:** §9.1 *Unimplemented operation on a registered handler* places 403 ahead of 501 (§6.5, §6.7). Home and row agree. This item is the core-handler-routed form of the §5.2a vector (finding CSF-83) |
| binding | any |
| setup | Two children of G that differ only in `operations`: **Cd** `{handlers: {include: ["system/capability"]}, resources: {include: []}, operations: {include: ["request"]}}`; **Cd+** the same with `operations: {include: ["request", "delegate"]}`. An empty `resources` include is readable (§5.4: *"`resources` MAY have an empty include array `{include: []}` for handlers that do not access tree paths."*) |
| drive | `system/capability:delegate`, authored by S, under Cd, with a well-formed `system/capability/delegate-request` (`parent` = Cd's hash, `grants` = Cd's grants) |
| expect | `403 capability_denied`. Never `501`, never `403 scope_exceeds_authority`, never `401` |
| negative control | the same request under Cd+ → `501 unsupported_operation` (S is a remote caller, §3.6). Only the grant differs. A control answer other than `403 capability_denied` still establishes that the grant is the variable; an answer other than `501` is recorded verbatim beside the result |
| satisfaction mode | wire |
| oracle_check | `authz/authz_delegate_grant_1` (part: the oracle's description names `system/role:delegate`; see CSF-83) |

#### `CORE-AUTHZ-SCOPE-EXCEEDS-1` — a `request` for more than the presented capability is `403 scope_exceeds_authority`, never `capability_denied`

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §6.2 *Evaluation contract for `request`*, step 3: *"If no policy entry exists AND the caller's authenticated cap does not cover the request, returns `403 scope_exceeds_authority`. If a policy entry exists but the request exceeds either bound, also returns `403 scope_exceeds_authority`."* §5.2a, row *"A mint exceeds its caller's capability (`request`, `register`, `configure`, an extension mint)"* → `403` `scope_exceeds_authority`. §6.2 *`revoke`*: *"`scope_exceeds_authority` is the code for a mint that exceeds its caller."* **§9:** §9.1 *Mints at a caller's request*: *"`request`, `register`, `configure` and every extension mint bounded by the caller's presented capability in scope, time and revocation"*. Home and row agree |
| binding | any |
| setup | **Cse** = child of G with two grant entries: E1 `{handlers: {include: ["system/capability"]}, resources: {include: []}, operations: {include: ["request"]}}`; E2 `{handlers: {include: ["system/tree"]}, resources: {include: ["/{p}/system/type/*"]}, operations: {include: ["get"]}}`. Declared posture: p's policy entry for S (or `default`) covers E2 (open) |
| drive | `system/capability:request`, authored by S, under Cse, asking one grant entry: **(o)** E2 with `operations: {include: ["get", "put"]}`; **(h)** E2 with `handlers: {include: ["system/tree", "system/handler"]}`; **(r)** E2 with `resources: {include: ["/{p}/system/*"]}`; **(p)** E2 with `peers: {include: ["*"]}` (E2 carries no `peers`, so its default `{include: [p]}` does not cover `*`) |
| expect | each: `403 scope_exceeds_authority`. `403 capability_denied` is FAIL (it is the dispatch check's code, and Cse covers the dispatch) |
| negative control | the request asking exactly E2 → `200`; witness: the issued token's `grants` equal `[E2]`, its `granter` is p's identity hash, its `grantee` is S's (§2.4c). Each arm differs from it in one dimension of the ask |
| satisfaction mode | wire |
| oracle_check | `authz/authz_scope_exceeds_1` |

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
| drives | §6.2 *Evaluation contract for `request`*, step 3: *"The caller's presented capability's grants, **each side read in its own frame** (§5.5a surface 4, 0.8.3.32): the ask in this peer's frame, the presented capability in its granter's."* §5.5a surface 4: *"the subset check reads **what is minted in the minting peer's frame** and **the presented capability in its granter's frame**"* and *"**Both single-frame readings are non-conformant**: reading both sides locally admits a mint outside the presented capability and refuses one inside it; reading both sides in the caller's frame admits a mint the caller's granter never wrote."* **§9:** §9.1 *Mints at a caller's request*: *"**scope reads each side in its own frame** — what is minted in the minting peer's frame, the presented capability's resources in its granter's, handlers and the `peers` default locally on both sides (§5.5a surface 4, 0.8.3.32; this row corrected 0.8.3.33)"*. Home and row agree |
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
| drives | §6.2 *Mints at a caller's request*, rule 1: *"**Scope.** What it grants ⊆ what the presented capability covers, by this section's subset relation for `request`, each side in its own frame (§5.5a surface 4, 0.8.3.32); beyond it, **403 `scope_exceeds_authority`**."* §6.2: *"**The consequence is largest at `configure` (0.8.3.32).**"* §6.2, `configure`'s order: *"**Order:** classification's refusals (*Classification order* above: `400 invalid_request`, `400 unsupported_key_type`) come first, then this `403`, then *Mints at a caller's request*'s `403 scope_exceeds_authority`."* §6.2 `configure`: *"the entry carries `expires_at` and `minted_under` (§3.6)"*. **§9:** the §9.1 *Mints at a caller's request* row, as `CORE-MINT-FRAME-REQUEST-1`, and *"`configure` is authorized on the entry it writes, `policy/{peer_pattern}`, after classification and before the subset bound (§6.2; 0.8.3.42)"*. Home and row agree |
| binding | any |
| setup | C-F, T-F. For each arm a fresh identity Z the suite generates and never authenticates; its policy path is `system/capability/policy/{hex(Z)}`, `00` followed by 64 hex digits (§6.2). Both C-F and T-F cover that path for `configure` (C-F through `/{p}/system/capability/policy/*`), so the path authorization passes and the subset bound decides |
| drive | `system/capability:configure`, authored by S, a `system/capability/policy-entry` with `peer_pattern` = hex(Z) and `grants: [A(X)]`, arms **(A)–(D)** exactly as `CORE-MINT-FRAME-REQUEST-1`. After each arm, `system/tree:get` of the policy path under G |
| expect | **(A)**, **(C)**: `403 scope_exceeds_authority`, and the read-back returns no policy entry for Z (nothing written, `GUIDE-CONFORMANCE` §2.4a). **(B)**, **(D)**: success, and the read-back returns the entry; witness: its `grants` equal `[A(X)]` and its `minted_under` equals the presented capability's hash |
| negative control | as `CORE-MINT-FRAME-REQUEST-1`: (A)↔(B), (C)↔(D) |
| satisfaction mode | wire. The read-back of an unbound path is not decided by core; only "returns no policy entry for Z" is asserted |
| oracle_check | `authz/authz_mint_foreign_granter_subset_configure` |

#### `CORE-MINT-FRAME-REGISTER-1` — `register` bounds the handler grant it mints by the presented capability, each side in its own frame, and a refused registration installs nothing

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §6.2 *Handlers handler — write authorization*: *"**The grant a `register` mints is bounded by the registrant's presented capability** in scope, time and revocation (*Mints at a caller's request*, below)."* §3.12 `requested_scope`: *"If provided, the handlers handler uses this to create the handler's grant (bounded by the registrant's presented capability, §6.2)."* §6.2 rule 1 and §5.5a surface 4, as `CORE-MINT-FRAME-CONFIGURE-1`. **§9:** the §9.1 *Mints at a caller's request* row. Home and row agree |
| binding | any |
| setup | C-F, T-F. Per arm a fresh install path `system/handler/local/cnf-{n}` (n random); both C-F (through `/{p}/system/handler/local/*`) and T-F cover it for `register`. A minimal manifest (§3.7: `name`, `operations` with one operation, no `expression_path`, `pattern` absent) |
| drive | `system/handler:register`, authored by S, `resource: {targets: ["system/handler/local/cnf-{n}"]}`, `requested_scope: [A(X)]`, arms **(A)–(D)** as `CORE-MINT-FRAME-REQUEST-1`. After each arm, `system/tree:get` under G of `system/capability/grants/local/cnf-{n}` and of `local/cnf-{n}` |
| expect | **(A)**, **(C)**: `403 scope_exceeds_authority`, and neither read returns an entity this registration wrote. **(B)**, **(D)**: `200`; witness: `register-result.grant.grants` equals `[A(X)]` and its `minted_under` equals the presented capability's hash. Admitted arms are then unregistered |
| negative control | as `CORE-MINT-FRAME-REQUEST-1` |
| satisfaction mode | wire |
| oracle_check | `authz/authz_mint_foreign_granter_subset_register` |

#### `CORE-MINT-PEERS-FORM-1` — a mint refuses a `peers` value in a form §1.5 does not admit `400 unsupported_key_type`, ahead of the subset bound

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §3.6 *Cap-pattern peer references*, item 1: *"`configure`, `request` and `delegate` MUST refuse a `peers` value that is neither `*` nor a peer-id: `400 invalid_request` when it does not decode as a peer-id, `400 unsupported_key_type` when it decodes in a form §1.5 does not admit"*. §3.6 grant readability: *"The test runs **before** the subset bound, so `403 scope_exceeds_authority` is reserved for real excess. A grant unreadable **only** because a `peers` value decodes as a peer-id in a form §1.5 does not admit is `400 unsupported_key_type`; with any other defect present, `400 invalid_request`."* §1.5: *"for example the SHA-256 form of an Ed25519 key — or with any other digest length is **not a peer-id**"*. **§9:** §9.1 *Grant readability*: *"refused at mint `400 invalid_request` before the subset bound, or `400 unsupported_key_type` when the only defect is a `peers` value that decodes as a peer-id in a form §1.5 does not admit (§3.6 item 1; 0.8.3.42)"*. Home and row agree |
| binding | any |
| setup | PROBE antecedent. **W1** = Base58 of key_type `0x01`, hash_type `0x00`, a 33-byte digest (S's public key and one byte). **W2** = Base58 of `0x01`, `0x01`, SHA-256 of S's public key. The base ask E = `{handlers: {include: ["system/tree"]}, resources: {include: ["/{p}/system/type/*"]}, operations: {include: ["get"]}}` |
| drive | `system/capability:request` under G, asking one entry: **(a)** E with `peers: {include: [W1]}`; **(b)** E with `peers: {include: [p], exclude: [W2]}`; **(c)** E with `peers: {include: ["not-a-peer-id"]}`; **(d)** (a)'s entry with `resources` removed; **(e)** (a)'s entry with `operations: {include: ["get", "no-such-op"]}`, presented under a child of G whose one grant is `{handlers: {include: ["system/capability", "system/tree"]}, resources: {include: ["/{p}/system/type/*"]}, operations: {include: ["get", "request"]}}` (so the ask also exceeds the presented capability) |
| expect | **(a)**, **(b)**, **(e)**: `400 unsupported_key_type` (never `403 scope_exceeds_authority` in (e)). **(c)**, **(d)**: `400 invalid_request` |
| negative control | E with `peers: {include: [p]}` → `200`; witness: the issued token's `grants[0].peers.include` equals `[p]` |
| satisfaction mode | wire. `delegate` is not driven: a remote caller's `delegate` is `501` (§3.6) |
| oracle_check | `authz/request_peers_wrong_length_unsupported_key_type` (part: arm (a)) |

---

**What a received grant means**

#### `CORE-AUTHZ-PEERS-UNREADABLE-1` — a received grant whose `peers` holds a value that is not `*` or a peer-id satisfies nothing, in either position

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §3.6: *"**A grant the verifier cannot read grants nothing `[MUST]` (0.8.3.24).**"*; item 2: *"**At every authority decision** — a received capability is signed and is not repaired."*; *Cap-pattern peer references* item 2: *"**a grant whose `peers` scope holds a value that is neither `*` nor a peer-id satisfies no dispatch `[MUST]`** — the `peers` instance of the grant-readability rule above — whether the value sits in `include` or in `exclude`"*. §1.5: *"in a received signed capability it makes its grant satisfy nothing (§3.6)."* **§9:** §9.1 *Grant readability*: *"An unreadable grant — a required dimension missing or null, a scope that is not a map of text-string arrays, a `peers` value that is not `*` or a peer-id, a non-map `constraints`/`allowances` — satisfies no authority check, in any dimension and either position"*. Home and row agree |
| binding | any |
| setup | PROBE antecedent; W1, W2 as `CORE-MINT-PEERS-FORM-1`. Children of G whose one grant is C0's (`CORE-AUTHZ-DENY-DEFAULT-1`) with a `peers` scope |
| drive | PROBE, authored by S, under the child with `peers`: **(a)** `{include: [p], exclude: [W1]}`; **(b)** `{include: [p], exclude: [W2]}`; **(c)** `{include: [p, W1]}`; **(d)** `{include: [p], exclude: ["/{q}"]}` (a path, not a flat peer-id, §3.6) |
| expect | each: `403 capability_denied`. The text fixes the code, not the step: the child is also not attenuated (`grant_subset` reads `grant_readable` first, §5.6), so the refusal may come at the chain; both are `403 capability_denied` |
| negative control | the mirrors, from just outside the refused set (§2.4a): **(a′)** `{include: [p], exclude: [q]}` → `200`; **(c′)** `{include: [p, q]}` → `200`; witness equal. (c) against (c′) catches a peer that filters the unreadable value out of `include` and keeps the rest |
| satisfaction mode | wire |
| oracle_check | `authz/peers_exclude_wrong_length_id_voids_grant` |

#### `CORE-AUTHZ-PEERS-TABLE-1` — whether a `peers` value is a peer-id is decided by §1.5's tables, never by the algorithms the evaluating peer implements

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §1.5 *`key_type` seed table*: *"A `peers` value, a policy `peer_pattern` and a path segment are judged by this section's tables, never by which algorithms the peer implements (`is_canonical_peer_id`, `in_declared_form`, §5.2), so a declared-form `0xFE` id is a peer-id there on every peer."* §5.2 `is_canonical_peer_id`: *"other than Reserved, so experimental codes, 0xFE included, are allocated"*; *"if p does not decode, or key_type is not allocated (§1.5): return false"*. **§9:** §9.1 *Grant readability* (as above) lists the `peers` instance and says nothing of implemented algorithms. Row and home agree |
| binding | any |
| setup | PROBE antecedent. Peer-ids built per §7.4 (`varint(key_type) ‖ varint(hash_type) ‖ digest`, Base58), each with a 32-byte digest of the suite's choosing: **X3** key_type `0x03` (ML-DSA-65, *Allocated*), hash_type `0x01`; **X2** `0x02` (Ed448, *Validated*), `0x01`; **XFE** `0xFE` (*Experimental*), `0x01` — `0xFE` is ≥ 128, so its varint is two bytes, `0xFE 0x01` (§7.3; finding CSF-79); **X4** `0x04` (*Reserved*), `0x00` (its declared form); **X0B** `0x0B` (*Reserved*, no declared form), `0x00` |
| drive | PROBE, authored by S, under a child of G whose grant is C0's with `peers: {include: [p], exclude: [X]}`, for X = **(a)** X3, **(b)** X2, **(c)** XFE, **(d)** X4, **(e)** X0B |
| expect | **(a)**, **(b)**, **(c)**: `200`, witness equal (the exclude names a peer that is not p, so the grant covers the dispatch). **(d)**, **(e)**: `403 capability_denied` (a Reserved key_type is not allocated, so the value is not a peer-id). Arm (c) is scored on the two-byte varint only; the single-byte spelling is not driven (CSF-79) |
| negative control | (d) and (e) are the mirrors of (a)–(c): each differs only in the key_type's status in the seed table. The same child with no `peers` exclude → `200` is the antecedent that the grant is otherwise usable |
| satisfaction mode | wire |
| oracle_check | `authz/peers_exclude_experimental_id_readable`, `authz/peers_exclude_allocated_unimplemented_id_readable` |

#### `CORE-AUTHZ-ID-SCOPE-LITERAL-1` — `operations` is matched literally: a path-shaped pattern neither grants nor excludes a bare operation name

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §3.6 *id-scope pattern grammar*: *"A pattern carrying that path syntax (`/*/get`, `/{peer}/op`, `/*/*`) is therefore matched **only as a literal string** and does not match a bare identifier value."* and *"a peer that canonicalizes `id-scope` over-grants on `include` path-form patterns and inverts the intent on `exclude`."* §3.6: *"An id-scope pattern (`operations`, `peers`) matches the **raw value as a literal string** with exactly two wildcard forms"*. **§9:** §9.1 lists no separate row for the grammar; the *Dispatch-level resource authorization* and *Structured grant attenuation* rows cite §5.2 and §5.6 only (searched §9.1 for "id-scope", "literal", "operations"). The home is §3.6 |
| binding | any |
| setup | PROBE antecedent. Children of G with C0's handlers and resources, differing only in `operations` |
| drive | PROBE (operation `get`), authored by S, under the child whose `operations` is: **(x1)** `{include: ["get"], exclude: ["/*/get"]}`; **(x2)** `{include: ["get"], exclude: ["/{p}/get"]}`; **(i1)** `{include: ["/*/get"]}`; **(i2)** `{include: ["/{p}/get"]}`; **(i3)** `{include: ["/*/*"]}`; **(i4)** `{include: ["/*/{p}"]}` |
| expect | **(x1)**, **(x2)**: `200`, witness equal (the exclude is a literal that names no operation called `get`). **(i1)–(i4)**: `403 capability_denied` (no include matches the literal `get`) |
| negative control | **(g)** `{include: ["get"]}` → `200`, the include-only control that isolates the exclude in (x1)–(x2); **(e)** `{include: ["get"], exclude: ["get"]}` → `403 capability_denied`, which shows an exclude is read at all, so a `200` on (x1) is the literal reading and not an ignored exclude |
| satisfaction mode | wire |
| oracle_check | `authz/f40_id_scope_exclude_literal`, `authz/f40_id_scope_include_control`, `authz/f40_id_scope_include_no_overgrant` |

---

**The chain step**

#### `CORE-AUTHZ-GRANTEE-1` — the leaf's `grantee` is compared with `author` by hash before it is resolved

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §5.2: *"**At the chain step the leaf link's `grantee` is compared with `author` by hash before anything is resolved**: a well-formed `grantee` (`ZERO_HASH` is not one, §1.2, §3.9) that is not the author is **403 `capability_denied`**; `401 unresolvable_grantee` remains for one absent, malformed, or the author's and unresolvable."* and *"First the leaf's `grantee` tests, which read only the leaf: absent, does not decode, or `ZERO_HASH` → **`401 unresolvable_grantee`**; under a format the peer does not run → **`400 unsupported_content_hash_format`**; otherwise not well-formed (a wrong width for its format) → **`401 unresolvable_grantee`**; not the author → **`403 capability_denied`**."* §5.2a rows *"Capability grantee well-formed and ≠ EXECUTE author (compared by hash before resolution)"* → `403` and *"Leaf grantee absent, not decoding, `ZERO_HASH` (whatever formats the peer runs), or the wrong width for its format — tested before anything is resolved, ahead of its comparison with `author` (0.8.3.42)"* → `401` `unresolvable_grantee`. **§9:** §9.1 *Auth boundary status*: *"request-time `verify_request` DENY maps to 403 (except `unresolvable_grantee` → 401)"*. Home and row agree. The `ZERO_HASH` arm is `CORE-DISPATCH-ZERO-GRANTEE-1`'s; the format arm is `CORE-BOUNDARY-AUTHOR-FORMAT-1` (c) |
| binding | any |
| setup | PROBE antecedent. Children of G with C0's grant, author S, differing only in `grantee` |
| drive | PROBE, authored by S, under the child whose `grantee` is: **(d1)** D's identity hash, D's `system/peer` carried in `included`; **(d2)** D's identity hash, D's `system/peer` **not** carried; **(a)** absent; **(m)** an empty byte string (does not decode); **(w)** `0x00` followed by 31 bytes (the wrong width for format `0x00`) |
| expect | **(d1)**, **(d2)**: `403 capability_denied`. A `401 unresolvable_grantee` on (d2) is FAIL: the comparison precedes resolution. **(a)**, **(m)**, **(w)**: `401 unresolvable_grantee` |
| negative control | the child with `grantee` = S → `200`, witness equal. (d1) against (d2) differs only in whether D resolves, so equal answers show the comparison ran first |
| satisfaction mode | wire |
| oracle_check | `authz/authz_grantee_1` |

#### `CORE-AUTHZ-NO-CATCHALL-1` — a granter whose identity the request does not carry is `403 capability_denied`, never a catch-all

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §5.5 `verify_capability_chain`, per-level loop: *"if granter is null: return DENY"*; root check: *"if root_granter is null or peer_id_of(root_granter) != local_peer_id:"* → `return DENY`. §5.8: *"a link, an identity or a signature the request does not carry is refused as one not held — the code the step already gives for a miss — whatever the peer's store holds"*. §5.2: *"`AUTHZ_DENY` → status **403** with code `capability_denied` by default"*. §3.3: *"Implementations MUST NOT surface a generic catch-all default (e.g. `verification_failed`) on an authorization path"*. **§9:** §9.1 *Delegation chain verification (§5.5)* (no further text) and *Root capability trust (§5.5)*. The rows add nothing the body does not say |
| binding | any |
| setup | PROBE antecedent. For (i): Cb = child of G with C0's grant and `grantee` = B; the request is authored by B and carried on S's session |
| drive | **(r)** PROBE authored by S under G, with p's `system/peer` omitted from `included` (the root's granter does not resolve); **(i)** PROBE authored by B under the chain G → Cb, with S's `system/peer` omitted (Cb's granter does not resolve) |
| expect | each: `403 capability_denied`. Never `verification_failed` or another code, never `500`. On (i), `401 unresolvable_grantee` is `inconclusive` (finding CSF-80: omitting S also leaves G's `grantee` unresolved) |
| negative control | each request with the omitted identity carried → `200`, witness equal |
| satisfaction mode | wire |
| oracle_check | `authz/authz_no_catchall_1` |

#### `CORE-AUTHZ-MINTED-UNDER-1` — a presented chain any link of which carries `minted_under` is `403 capability_denied`

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §5.2a row *"A link of the presented chain — the leaf or any ancestor — carries `minted_under` (§6.2 *Mints at a caller's request*, rule 3; 0.8.3.27)"* → `403` `capability_denied`. §6.2 rule 3: *"a presented capability any link of whose chain carries `minted_under` is refused **403 `capability_denied`** (§5.2 step 3)."* **§9:** §9.1 *Mints at a caller's request*: *"a presented capability any link of which carries `minted_under` → **403 `capability_denied`** (§5.2 step 3, 0.8.3.27)"*. Home and row agree |
| binding | any |
| setup | PROBE antecedent. **Cm** = child of G with C0's grant carrying `minted_under` = G's hash; **C0** the same without it. **Cl** = child of Cm |
| drive | PROBE authored by S under **(l)** Cm (the leaf carries it); **(i)** the chain G → Cm → Cl (an ancestor carries it) |
| expect | each: `403 capability_denied` |
| negative control | **(l′)** under C0 → `200`; **(i′)** G → C0 → child(C0) → `200`; witness equal. Only the presence of `minted_under` differs |
| satisfaction mode | wire |
| oracle_check | none (searched the worklist's 31 `authz` names for "minted", "under") |

---

**Validity, revocation and the issuance record**

#### `CORE-AUTHZ-EXPIRED-1` — an expired link, or one whose interval is empty, is `403 capability_expired`, at every link

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §5.5 *Validity*: *"Below `start − S` is not yet valid (**403 `capability_not_yet_valid`**); at or past `end + S`, or an empty interval, is expired (**403 `capability_expired`**). Every link of a chain is judged by this one predicate (§5.2 step 4)."* §5.2a row *"A link expired, or its interval empty (§5.5)"* → `403` `capability_expired`. For the interior arm, §5.5's per-level loop tests *"if end is not null and start >= end: return DENY"* before *"if t < start - S: return DENY"*, so an empty interval that also starts in the future is `capability_expired` (finding CSF-86). **§9:** §9.1 *One validity predicate*: *"`start − S ≤ now < end + S` with `start < end`; `403 capability_not_yet_valid` / `403 capability_expired`"*. Home and row agree |
| binding | any |
| setup | PROBE antecedent. **(l)** Ce = child of G, `created_at` = t0 − 2 h, `expires_at` = PAST_L. **(i)** C1 = child of G with `not_before` = `expires_at` = LIVE_L (an empty interval), and C2 = child of C1, live (`expires_at` = LIVE_L, which is not later than C1's, §5.6). An interior link expired by time cannot sit under a live leaf: *"if child.data.expires_at > parent.data.expires_at: return false"* (§5.6). **(r)** Te = T(C0's grant) requested with `ttl_ms: 1`, presented after the peer's declared skew (`hello.skew_ms`, or 300 s where absent) plus 10 s; its record is held |
| drive | PROBE authored by S under **(l)** Ce; **(i)** G → C1 → C2; **(r)** Te |
| expect | each: `403 capability_expired`. Never `capability_denied`, `capability_revoked`, `401`, or a catch-all |
| negative control | **(l′)** Ce with `expires_at` = LIVE_L → `200`; **(i′)** C1 without `not_before` (and C2 under it) → `200`; **(r′)** Tl = the same `request` without `ttl_ms` → `200`. Witness equal; one field differs in each |
| satisfaction mode | wire |
| oracle_check | `authz/authz_expired_1` |

#### `CORE-AUTHZ-NOT-YET-VALID-1` — a link not yet valid is `403 capability_not_yet_valid`, and a future `created_at` is not yet valid whatever `not_before`

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §5.5 *Validity*, as `CORE-AUTHZ-EXPIRED-1`, and: *"**A link whose `created_at` is later than `now + S` is 403 `capability_not_yet_valid`, whatever its `not_before` `[MUST]`**"*. §5.2a row *"A link not yet valid (§5.5)"* → `403` `capability_not_yet_valid`. **§9:** §9.1 *One validity predicate*: *"§5.7's delegate-lifetime rule, a `created_at` later than `now + S` being `capability_not_yet_valid` whatever `not_before`, emitted at validity's step (0.8.3.42)"*. Home and row agree |
| binding | any |
| setup | PROBE antecedent. Children of G with C0's grant: **(n)** `not_before` = FUTURE_L; **(c)** `created_at` = FUTURE_L, no `not_before`; **(cn)** `created_at` = FUTURE_L, `not_before` = PAST_L; **(i)** an interior link with `not_before` = FUTURE_L and a live child under it as the leaf |
| drive | PROBE authored by S under each |
| expect | each: `403 capability_not_yet_valid` |
| negative control | each with the future instant replaced by t0 − 10 min → `200`, witness equal |
| satisfaction mode | wire |
| oracle_check | none (no worklist row drives `capability_not_yet_valid`) |

#### `CORE-AUTHZ-REVOKED-1` — a link with a revocation marker is `403 capability_revoked`, at every link, never `401`

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §5.1: *"A capability is revoked when a marker exists at `system/capability/revocations/{hex(h)}` for its content hash `h`, or for the content hash of any link in its chain."* §3.3: *"revocation is **403 `capability_revoked`** everywhere, 0.8.3.26"*. §5.2a row *"A link revoked (§5.1), including by an extension's cascade"* → `403` `capability_revoked`. §6.2 *`revoke`*: *"The handler writes a revocation marker at `system/capability/revocations/{cap_hash_hex}` — the only revocation authority (§5.1, 0.8.3.26)."* **§9:** §9.1 *Revocation at every link*: *"`is_revoked` walks every link and reads only markers"*. Home and row agree. §9.0 still names a ROLE `capability_revoked`/401 (finding CSF-83); this item asserts §3.3's `403` |
| binding | any |
| setup | PROBE antecedent. Tr = T(C0's grant); Cr1, Cr2 = two children of Tr; Cg = a child of G. **Antecedent:** PROBE under each of Tr, Cr1, Cr2, Cg → `200` |
| drive | **(l)** revoke Cr1, then PROBE under Tr → Cr1; **(i)** revoke Tr, then PROBE under Tr → Cr2 (only an ancestor carries a marker); **(r)** PROBE under Tr itself |
| expect | each: `403 capability_revoked`. `401` of any code is FAIL. Each `revoke` answers success, and its marker is readable at its path (state probe) |
| negative control | the antecedent requests, before each revoke → `200`. After (i), PROBE under Cg → `200` (a marker on Tr revokes nothing outside Tr's chain) |
| satisfaction mode | wire |
| oracle_check | `authz/authz_revoked_1`, `authz/authz_revoked_core_1` |

#### `CORE-AUTHZ-ORDER-1` — scope's refusal precedes validity's, and validity's precedes revocation's

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §5.2: *"scope (`403 capability_denied`, `check_permission`, §6.5) → validity of every link (`403 capability_not_yet_valid` / `capability_expired`, §5.5) → revocation of every link (`403 capability_revoked`, §5.1)"*; *"Scope precedes validity for the reason §6.5 puts permission before operation-existence."*; *"The constraint is on the emitted `(status, code)`: an implementation MAY do the work in any order, and MUST emit the first failing step's code."* §5.5: *"**Its code is emitted at validity's step:** §5.2's order puts validity after the chain step and after scope"*. §5.5a, for arm (a2): *"A bare `*` means `/{granter_peer_id}/*` — the granter's own namespace, NOT a universal cross-peer wildcard."* **§9:** §9.1 *The request order (§5.2; 0.8.3.27)* has no arm for these edges. §9.1 *Issuance records*: *"a root with a marker is refused `403 capability_revoked`, with its record re-bound and with its record dropped, including when the request is also out of the root's scope (the two-condition row);"* — **this disagrees with the §5.2 order on arm (c)** (finding CSF-78) |
| binding | any |
| setup | PROBE antecedent. **(a1)** Cx1 = child of G, `expires_at` = PAST_L (`created_at` = t0 − 2 h), resources `{include: ["/{p}/system/handler/*"]}`. **(a2)** Cx2 = the same with resources `{include: ["*"]}`, **peer-relative on purpose**: S granted it, so it reads `/{q}/*` (a subset of G's `/*/*`). **(b)** Cy = child of G, `not_before` = FUTURE_L, resources as Cx1. **(c)** Tc = T(`{handlers: {include: ["system/tree"]}, resources: {include: ["/{p}/system/type/*"]}, operations: {include: ["get"]}}`), then revoke Tc. **(d)** Cz = child of G with C0's grant, `expires_at` = PAST_L, then revoke Cz |
| drive | **(a1)** PROBE under Cx1; **(a2)** PROBE under Cx2; **(b)** PROBE under Cy; **(c)** OUT under Tc; **(d)** PROBE under Cz |
| expect | **(a1)**, **(a2)**, **(b)**: `403 capability_denied`. **(c)**: `403`; code `capability_denied` is PASS, `capability_revoked` is `inconclusive` (CSF-78), any other is FAIL. **(d)**: `403 capability_expired` |
| negative control | per arm, the same capability on a target inside its scope, which establishes that the later condition is live: **(a1)** OUT under Cx1 → `403 capability_expired`; **(a2)** `system/tree:get` with `targets: ["/{q}/cnf/x"]` under Cx2 → `403 capability_expired` (only the target differs, and a peer reading Cx2's `*` locally answers both arms alike); **(b)** OUT under Cy → `403 capability_not_yet_valid`; **(c)** PROBE under Tc → `403 capability_revoked`; **(d)** Cz′ = Cz with `expires_at` = LIVE_L, revoked → PROBE → `403 capability_revoked` |
| satisfaction mode | wire |
| oracle_check | `authz/authz_expired_out_of_scope_denied` (arm a2), `authz/authz_out_of_scope_revoked_root_record_held_and_dropped` (part: arm c, record held) |

#### `CORE-AUTHZ-RECORD-ABSENT-1` — a root this peer signed is honoured only while the peer holds its issuance record

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §5.5 *Root trust*: *"**A root the local peer signed is honored only while the local peer holds its issuance record of it (§5.1, 0.8.3.34).** The record is checked as its own step, after revocation of every link (§5.2 step 4b): with no record, `403 capability_denied`."* §5.1: *"**A peer MAY drop a record at any time**"*. §6.2: *"A token `request` mints is recorded (§5.1) and returned inline. `revoke` ends it, as does dropping its record (0.8.3.34)."* §5.2a row *"The chain's root is this peer's and its issuance record is not held (§5.1, §5.5; 0.8.3.34)"* → `403` `capability_denied`. **§9:** §9.1 *Issuance records and the restart rule*: *"a root presented with no record is refused `403 capability_denied`;"* and *Root capability trust (§5.5)*. Home and row agree |
| binding | any |
| setup | PROBE antecedent. Ta = T(C0's grant); Ca = child of Ta. **Antecedent:** PROBE under Ta and under Ta → Ca → `200`; `system/tree:get` of Ta's record path under G returns an entity whose `content_hash` is Ta's hash |
| drive | drop Ta's record (answered `200`; a second drop answers `404 not_found`, §6.3), then PROBE under **(r)** Ta and **(c)** Ta → Ca; then re-bind the record and repeat both |
| expect | after the drop, each: `403 capability_denied`. After the re-bind, each: `200`, witness equal |
| negative control | the antecedent (record held → `200`) and the re-bind arm. Only the record differs |
| satisfaction mode | wire. Needs the posture's grant to cover `system/tree:put` at `system/capability/issued/*` (open); otherwise SKIP, named |
| oracle_check | `authz/authz_expired_chain_root_record_dropped` (part: its live-child arm) |

#### `CORE-AUTHZ-RECORD-ORDER-1` — no refusal earlier than the issuance record changes with whether the record is held

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §5.2: *"The issuance record follows revocation so that no earlier step's code depends on whether a record is held, which the caller cannot observe (0.8.3.34)."* §5.1: *"**A record never un-revokes:** a root with a marker on any link of its chain is revoked whether or not its record is bound."* and *"The record is read at root trust (§5.5), as its own step after revocation (§5.2 step 4b)."* **§9:** §9.1 *Issuance records*: *"an expired root is refused `403 capability_expired`, with its record held and with it dropped;"*, *"a root out of scope is refused with scope's code, with its record held and with it dropped;"*, and the two-condition row quoted in `CORE-AUTHZ-ORDER-1`, which disagrees with §5.2 on arm (c) (CSF-78). The row says *"**§5.1 and §5.5 are the normative homes and this row is a restatement.**"* |
| binding | any |
| setup | PROBE antecedent; the record operations as above. **T1** = T(Tc's grant) with Ce1 = child of T1, `expires_at` = PAST_L (`created_at` = t0 − 2 h), and Cl1 = a live child of T1. **T2** = T(Tc's grant), then revoke T2. **T3** = T(Tc's grant) with `ttl_ms: 1`, presented after the wait of `CORE-AUTHZ-EXPIRED-1` (r). Each arm is driven with the root's record held, then after dropping it; arm (b) once more after re-binding it |
| drive | **(a)** PROBE under T1 → Ce1; **(e)** PROBE under T3; **(b)** PROBE under T2; **(c)** OUT under T2; **(s)** OUT under T1 |
| expect | the same answer held and dropped (and re-bound): **(a)**, **(e)**: `403 capability_expired`; **(b)**: `403 capability_revoked`; **(c)**: as `CORE-AUTHZ-ORDER-1` (c); **(s)**: `403 capability_denied`. Arm (s) is scored but does not discriminate, because scope's code and the record's are the same `(403, capability_denied)` |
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
| drives | §1.4: *"**Inbound dispatch (wire listener).** When a peer receives an EXECUTE over the wire, the path MUST target the local peer's namespace. If the peer ID does not match the local peer, the peer MUST reject with status 400 (`invalid_request`)."* §6.5: *"an implementation MUST NOT reach the same refusal by stripping the foreign peer ID, resolving the local handler at the remaining path, and relying on §5.2 Dimension 4 to deny"*. §5.2a row *"**Inbound EXECUTE targets a non-local namespace**"* → `400` `invalid_request`, and *"**A peer MUST NOT substitute either for this row**"*. §1.5: *"a `key_type` with no declared form is left addressable"*. **§9:** §9.1 *Dispatch routing (§1.4)*: *"reject an inbound EXECUTE targeting a non-self peer_id with **400 `invalid_request`**"*. Home and row agree |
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
| drives | §1.5 *One form per `key_type`*: *"as the first segment of an absolute path, where the `key_type` has a declared form in the table above, it fails `validate_absolute_path` (§5.4), `400 invalid_path` — a `key_type` with no declared form is left addressable, because the universal address space addresses identities this peer cannot verify (§1.4) (0.8.3.24)"*. §6.5: *"canonicalize the URI path (§1.4), refuse an invalid path (**400 `invalid_path`**) and a foreign namespace (**400 `invalid_request`**), then verify integrity"*. §1.4 `dispatch_path`: *"if validate_absolute_path(canonical) is error:"* → `400`, `invalid_path`. **§9:** no row found for the path arm of the address gate (searched §9.1 for "validate_absolute_path", "invalid_path", "first segment"); §9.1 *Dispatch routing* covers the namespace arm only |
| binding | any |
| setup | PROBE antecedent. **W1** = `0x01`, `0x00`, 33 bytes (at least 46 Base58 characters, so the length floor of `is_peer_id` does not decide it); **W2** = `0x01`, `0x01`, 32 bytes (the SHA-256 form of an Ed25519 key); **W3** = `0x03`, `0x00`, 32 bytes (ML-DSA-65 is declared `0x01`) |
| drive | PROBE authored by S under G, with `uri` `/{W}/system/tree` for W = **(a)** W1, **(b)** W2, **(c)** W3 |
| expect | each: `400 invalid_path`, named. `400 invalid_request` is FAIL: the namespace comparison was judged first |
| negative control | the mirrors from just outside the refused set: `/{Y3}/system/tree` (W3 with the declared hash_type) and `/{Y0B}/system/tree` (no declared form) → `400 invalid_request` (`CORE-ADDRESS-FOREIGN-NAMESPACE-1` (c), (d)); `/{p}/system/tree` → `200` |
| satisfaction mode | wire |
| oracle_check | `authz/path_first_segment_wrong_length_invalid_path` |

#### `CORE-ADDRESS-ORDER-1` — on an established session the address is judged before the signature, the deadline and the capability

| field | |
|---|---|
| level | MUST |
| class | behavioural (wire) |
| drives | §6.5: *"**The address precedes verification in every connection state `[MUST]` (0.8.3.25).**"* and *"The peer-ID check precedes verification and handler resolution, so a foreign-namespace URI is refused *as an address* and never becomes an authorization question — nor, since 0.8.3.25, an authentication one."* §5.2 order: *"**member types** (`400 invalid_request`: a member of the EXECUTE's `data` that does not have its declared type, `uri`, `operation`, `audience` and `deliver_to` included) → address gate (`400`, §6.5) → **structure**"*. **§9:** §9.1 *Dispatch routing (§1.4)*: *"The refusal runs at canonicalization, **before** handler resolution and before `check_permission` (§6.5's address gate, ahead of `verify_request`), so it is pre-authorization"*. Home and row agree |
| binding | any |
| setup | PROBE antecedent; W1 as `CORE-ADDRESS-INVALID-PATH-1`. **Cu** = child of G whose one grant has no `resources` (unreadable, §3.6) |
| drive | PROBE with `uri` `/{q}/system/tree`, authored by S, with one defect per arm: **(s)** S's signature bytes altered (re-keyed); **(n)** no signature over the root; **(u)** `capability` = Cu; **(x)** `expires_at` = t0 − 1 h, validly signed; **(f)** `author` under format `0x02` (65 bytes, as `CORE-BOUNDARY-AUTHOR-FORMAT-1` (a)). **(p)** `uri` `/{W1}/system/tree` with (s)'s altered signature |
| expect | **(s)**, **(n)**, **(u)**, **(x)**, **(f)**: `400 invalid_request`, named. **(p)**: `400 invalid_path`, named. Never `401`, `403` or `400 unsupported_content_hash_format` |
| negative control | each defect on the local `uri` `system/tree`, which shows the defect is live: (s), (n) → `401 authentication_failed`; (u) → `403 capability_denied`; (x) → `403 request_expired`; (f) → `400 unsupported_content_hash_format`. And (p) with a valid signature → `400 invalid_path` |
| satisfaction mode | wire |
| oracle_check | `authz/established_foreign_namespace_bad_signature_address_first`, `authz/established_foreign_namespace_unreadable_grant_address_first`, `authz/established_invalid_path_bad_signature_address_first` |

## 4. Findings — where the specification does not decide an item

Each finding names the items it blocks or affects and quotes the passages in tension. It is a question
for the specification's authors; this document never decides one, and an item it blocks records
`inconclusive` or `SKIP` for the arm concerned until it is ruled. Ids are stable and never reused.

**State at 0.8.4.** *Decided by the text* means 0.8.4 decides the item and the item now scores it. *Held* means the item still records `inconclusive` or `SKIP` for the arm. The rows marked *folded* changed text that no item here scores. The per-section lists below record each finding as it was filed; this table is its current state.

| finding | state | where | effect on items |
|---|---|---|---|
| CSF-1 | decided by the text (0.8.3.42) | §4.11 sends a frame cut by a `CLOSE` to §4.0 | `CORE-CLOSE-FRAME-BOUNDARY-1` and `CORE-PREADMISSION-REFUSAL-1` (a2): no byte; a coded `400` is FAIL |
| CSF-2 | folded (0.8.3.42) | §4.0a, §4.1 | unchanged (close at the first differing byte) |
| CSF-3 | resolved by the text (§4.7 *Precedence*) | — | `CORE-PLAIN-PROOF-FIELDS-1` now expects `401 authentication_failed` |
| CSF-4 | decided by the text (0.8.3.42) | §4.2, §4.7 step 2 | `CORE-PREAUTH-NO-BYTE-1`, `CORE-CHANNEL-PREAUTH-FRAME-1`: no byte; a `CLOSE` is FAIL |
| CSF-5 | decided by the text (0.8.3.42) | §4.2, §6.5 | `CORE-PREAUTH-RESPONSE-ROOT-1` scored |
| CSF-6 | folded (0.8.3.42): host-seam satisfaction mode | §9.1, PLAIN §7 | host-seam |
| CSF-7 | decided by the text (0.8.3.42): dial drives are host-seam; a received `CLOSE` is driven through the outbound seam | PLAIN §7, §9.1 | `CORE-CLOSE-PROVES-1` is wire through the outbound seam; the `plain` dial items are host-seam |
| CSF-8 | folded (0.8.3.42) | §3.13 | re-read when the items that read §3.13 are written |
| CSF-9 | folded (0.8.3.42); the row and its home agree | §9.1 | none |
| CSF-10 | decided by the text (0.8.3.42) | §4.6 step 1; §4.7 step 4 covers params only | `CORE-AUTHN-PROOF-MEMBER-ABSENT-1` and `CORE-AUTHN-PROOF-ROLE-1`: every arm `401` |
| CSF-11 | folded (0.8.3.42) | §4.4 | none |
| CSF-12 | resolved by the text (§4.6 step 2 derives the identity) | — | new item `CORE-AUTHN-NO-PEER-ENTITY-1` |
| CSF-13 | resolved by the text (§5.2, member types stops at `params.data`) | — | none |
| CSF-14 | decided by the text (0.8.3.42) | §1.2 `ZERO_HASH`; §4.7 step 4 | `CORE-AUTHN-ZERO-GRANT-TOKEN-1`, `CORE-AUTHN-MALFORMED-GRANT-TOKEN-1` scored (§3.7) |
| CSF-15 | resolved by the text (§4.4 union MUST; floor content SHOULD) | — | `CORE-GRANT-FLOOR-1` stays SHOULD; a MUST item (*delivered ⊇ the policy entry*) is owed and needs the entry as posture data |
| CSF-16 | folded (0.8.3.42); the row and its home agree | §9.1 | none |
| CSF-17 | decided by the text (0.8.3.42) | §1.3: a zero value is a present value | `CORE-NEGOTIATE-EMPTY-LIST-1` scored (§3.7) |
| CSF-18 | folded (0.8.3.42) | §4.5 | none |
| CSF-19 | held: the one part of its proposal that did not fold; a clock-less peer has no declaration yet | — | held |
| CSF-20 | decided by the text (0.8.3.42) | §4.2a `[MUST]` | `CORE-CARRY-REPLAY-1` level is now its home's |
| CSF-21 | decided by the text (0.8.3.42) | §3.3 *Correlation* | `CORE-RESPONSE-REQUEST-ID-1`, `CORE-CLOSE-SESSION-CLOSING-1`: the answered `request_id` |
| CSF-22 | resolved by the text (§2.10, §4.2a) | — | none; the carried drive stays, since a resend on one's own session is a new request (§4.2a) |
| CSF-23 | resolved by the text (§3.2; §9.1 *The request order*) | — | `CORE-EXPIRY-PAST-1` cites the row |
| CSF-24 | open proposal | `PROPOSAL-POST-0.8.3.38-B` | held |
| CSF-25 | decided by the text (0.8.3.42) | §6.7 *Masking option*, normative | `CORE-DISPATCH-UNAUTHORIZED-OPERATION-1`: a `404` under a covering capability is FAIL; `CORE-DISPATCH-MASKING-SCOPE-1` (§3.8) |
| CSF-26 | decided by the text (0.8.3.42) | §3.3, §4.11 | `CORE-BOUNDARY-EMPTY-REQUEST-ID-1` arm (b) and control, `CORE-BOUNDARY-NONTEXT-REQUEST-ID-1` scored |
| CSF-27 | decided by the text (0.8.3.42): a request's chain is read from what it carries | §5.1, §5.8, §6.5 | `CORE-SIGNATURE-BROKEN-COPY-1` (b) holds whatever the store holds; `CORE-CHAIN-SIGNATURE-FROM-STORE-1` expects `403` |
| CSF-28 | decided by the text (0.8.3.42) | §1.2, §1.3, §3.9 | §3.7 items scored |
| CSF-29 | open proposal | `PROPOSAL-POST-0.8.3.39-A` | held |
| CSF-30 | open proposal | `PROPOSAL-POST-0.8.3.39-A` | held |
| CSF-31 | decided by the text (0.8.3.42) | §1.2, §5.1, §5.2, §5.2a | `CORE-BOUNDARY-AUTHOR-FORMAT-1` (§3.8), every address |
| CSF-32 | open proposal | `PROPOSAL-POST-0.8.3.39-A` | held |
| CSF-33 | folded (0.8.3.42); the rows and §1.4 agree | §1.4, §5.4, §9.1, §9.5a | none; a leading-slash entry is admitted |
| CSF-34 | open proposal | `PROPOSAL-POST-0.8.3.39-A` | held |
| CSF-35 | resolved by the text (§6.5 admission; §5.4 `NEVER_MATCH` by value) | — | new item `CORE-ADMIT-NEVER-MATCH-1` |
| CSF-36 | resolved by the text (§6.3: the empty target's subject is the root) | — | none; a suffixed-URI same-answer arm is owed |
| CSF-37 | open proposal | `PROPOSAL-POST-0.8.3.39-A` | held |
| CSF-38 | open | §4.2 *Here the drain deadline is required* | `CORE-CONNECT-REFUSED-DEADLINE-1`: scored only against the suite-declared allowance A |
| — | ⚠ **CSF-38 is two findings.** The id was first used in an earlier list of findings beyond group 1 (§5.7 `delegation_caveats` read as a boolean), and reused here for the drain deadline. Both were sent; neither is renumbered. Cite this one as *CSF-38 (drain deadline)* | — | — |
| CSF-78 | open (0.7) | §3.9 | the arm concerned is `inconclusive` until ruled; see §4.9 |
| CSF-79 | open (0.7) | §3.9 | the arm concerned is `inconclusive` until ruled; see §4.9 |
| CSF-80 | open (0.7) | §3.9 | the arm concerned is `inconclusive` until ruled; see §4.9 |
| CSF-81 | open (0.7) | §3.9 | the arm concerned is `inconclusive` until ruled; see §4.9 |
| CSF-82 | open (0.7) | §3.9 | the arm concerned is `inconclusive` until ruled; see §4.9 |
| CSF-83 | open (0.7) | §3.9 | the arm concerned is `inconclusive` until ruled; see §4.9 |
| CSF-84 | open (0.7) | §3.9 | the arm concerned is `inconclusive` until ruled; see §4.9 |
| CSF-85 | open (0.7) | §3.9 | the arm concerned is `inconclusive` until ruled; see §4.9 |
| CSF-86 | open (0.7) | §3.9 | the arm concerned is `inconclusive` until ruled; see §4.9 |

### 4.1 The channel, transport messages, and the `plain` and `ecs` bindings

- **CSF-1** · **A frame cut by `CLOSE`: no byte (§4.0) or a best-effort 400 (§4.11)** — blocks `CORE-CLOSE-FRAME-BOUNDARY-1` and arm (a2) of `CORE-PREADMISSION-REFUSAL-1`. §4.0: *"a `CLOSE` with a body or not on a frame boundary … **ends the session with no byte sent**"*. §4.11 cause table: *"**Framing — CBOR that never becomes an Envelope: un-parseable bytes, a truncated frame, or a length prefix that never completes** | **400** `invalid_request`"*, and *"The close … is FORCED where it was not … the peer's obligation is discharged by the best-effort coded frame alone"*; §9.1 §4.11 row arm (1b): *"**framing, truncated** — length prefix never completes → `400 invalid_request` best-effort, **close forced**"*. Since 0.8.3.27 a frame can only be truncated in-session by a `CLOSE` mid-frame or by the transport ending; the text does not say which rule governs either case.
- **CSF-2** · **`"ECP"` at an `ecs` address: a MUST, or not a conformance fact** — blocks the `ecs`-address arm of `CORE-PLAIN-NOT-SERVED-1`. PLAIN §4 rule 3: *"A responder accepts `"ECP"` only if its operator enabled `plain`; otherwise it closes with no byte"*, and PLAIN §7 lists it as a drive. §4.0a: *"An opening sent to an address that names another binding is the dialer's error, and no answer to it is a conformance fact."* Undecided whether rule 3 is checked at an `ecs` address (the only address a peer without `plain` has).
- **CSF-3** · **Proof missing `channel`: 401 at §4.6 step 1, or 400 at §4.7 step 4** — the same question as the first finding of §4.2, met at `CORE-PLAIN-PROOF-FIELDS-1`; one ruling answers both.
- **CSF-4** · **"With no frame" and "with no byte"** — affects `CORE-CHANNEL-PREAUTH-FRAME-1` (scored without it). §4.2: *"Anything else ends the session with no frame."* §4.0's malformed rule: *"ends the session with no byte sent"*; §4.0 *Close* (4): ended without `CLOSE` it *"was **truncated**"*. Undecided whether ending a session "with no frame" sends a `CLOSE` transport message (a clean end) or none (a truncation).
- **CSF-5** · **An EXECUTE_RESPONSE before establishment** — no item (excluded from `CORE-CHANNEL-PREAUTH-FRAME-1`'s domain). §4.2: *"Before establishment the responder accepts only `authenticate` …. Anything else ends the session with no frame."* §3.3: *"A frame … whose root `type` is `system/protocol/execute/response`, and that fails the receive boundary or these tests, is discarded and counted, and nothing is written back."* Both send no frame; undecided whether the session ends or continues.
- **CSF-6** · **No client-reachable closing state** — blocks `CORE-CLOSE-SESSION-CLOSING-1`, `CORE-CLOSE-DISCARD-AFTER-OWN-1`. §4.0 *Close* (1)–(2) bind a peer that *"intends to close"*, and §9.1 says a check set drives *"`503 session_closing` on a closing one"* and *"a caller that receives a signed `503 session_closing` resends"*. No core operation asks a peer to close, and a peer with nothing admitted sends `CLOSE` at once (2), so the window is empty. No satisfaction mode is stated (`SPECIFICATION-FORMAT` §8.5, `GUIDE-CONFORMANCE` §5.2b.1).
- **CSF-7** · **PLAIN §7 pins drives no client can construct** — blocks `CORE-CLOSE-PROVES-1`, `CORE-PLAIN-NO-FALLBACK-1`, `CORE-PLAIN-NAMED-1`, `CORE-PLAIN-INITIATOR-REPLAY-1`. PLAIN §7: *"a check set drives: … an `ecs` dialer whose connection fails never redials `plain`; a responder proof replayed from an earlier `plain` connection → the initiator's check fails (C-0); … a response altered in transit → discarded; a forged `CLOSE` → outstanding requests end outcome-unknown, never *not admitted*"*. Each needs the peer as dialer or caller. No core operation makes a peer dial or originate a request, and outcome-unknown vs not-admitted is internal to the peer's caller. No satisfaction mode is stated at the point of the MUST (`GUIDE-CONFORMANCE` §5.2b.1).
- **CSF-8** · **Populating `system/transport` / `system/connection` is SHOULD, and two MUSTs read them** — affects `CORE-PLAIN-RECORDED-1`, `CORE-CHANNEL-ECS-PUBLISHED-1`. §9.2: *"Operational state types (§3.13) — populate `system/transport/*`, … `system/connection/{peer_id}/{session}` entities"* (SHOULD). PLAIN §4 rule 4 (`[MUST]`): *"`system/connection.parameters.channel` records it"*; §3.13: *"**A record of a session lives exactly as long as its session `[MUST]`** … It is written … when the session is established"*. Undecided whether a core peer that writes no `system/connection` record is conformant to PLAIN rule 4.
- **CSF-9** · **§9.3's "implements its document whole" has no home in §4.0a** — no item blocked. §9.3: *"a peer that implements either implements its document whole (§4.0a)"*. §4.0a has no such sentence (searched for "whole", "implements"). PLAIN §7: *"A peer that implements this binding implements §2 to §4"*, which is not the whole document. Undecided whether §5–§6 of PLAIN bind.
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
  is undecided.
- **CSF-11** · **§4.4 cites §4.5a item 1a for the first frame's format; the item that says it is 1b** — no item blocked.
  §4.4: *"Its root is the responder's `hello` entity (§3.8), authored under ECFv1-SHA-256 (§4.5a item 1a)"*.
  §4.5a item 1a is about the `system/peer` identity entity, and item 1b says: *"The responder's first frame
  and `authenticate` cross before a format is negotiated, and are encoded under ECFv1-SHA-256"*.
  `CORE-FIRSTFRAME-FLOOR-1` drives from 1b. The cross-reference looks like a slip. Whether it is one is for
  the spec's authors to say.
- **CSF-12** · **An authenticate whose `included` has no `system/peer`** — no item. §4.6 says what the initiator sends:
  *"`included` its `system/peer`, its `session-proof` (`role: "initiator"`) and the signature"*. But none
  of steps 0–3 requires the responder to find it there: step 2 checks a signature whose `signer` is
  *"the content hash of the identity built from `{public_key, key_type}`"*, which the responder can
  derive. The text does not say whether an authenticate that omits the entity, and is otherwise valid,
  establishes or is refused, or with what code.
- **CSF-13** · **The step that refuses an undecodable `peer_id`: 1a or 4** — no item blocked, because both emit `400
  invalid_request`. §4.7 step 1a types *"a member of the EXECUTE's `data` … typed to the depth §5.2
  states"*. Step 4 names *"a `peer_id` that `decode_peer_id` (§7.4) cannot decode"*. Whether a non-text
  `peer_id` in the params, or an undecodable one, is judged at 1a or at 4 matters only for an input that
  also fails step 2 or 3 (`501`, `409`). The step-2/3 case cannot arise before establishment, so this is
  recorded and not routed as blocking.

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
- **CSF-16** · **Does a connect refusal end an established session?** — blocks no item (each arm runs on a fresh session, and no
  item asserts the session's fate after a 400/409/501 on an established session). §4.2's *"A refused `authenticate` is
  answered, then the responder drains and closes"* sits in the *before establishment* bullet. §4.7: *"The responder MUST
  emit the coded error EXECUTE_RESPONSE before closing on any of the above"* — and *"the above"* includes the `409`
  second-authenticate row and the `501` unimplemented-connect-operation row, both of which arise only on an established
  session. Undecided: whether *"before closing"* obliges a close on those rows, or only orders the response before a
  close the responder may choose.
- **CSF-17** · **An empty `hash_formats` or `key_types` list** — blocks no item (`CORE-NEGOTIATE-HASH-FORMATS-1` and
  `-KEY-TYPES-1` avoid `[]`). §4.5 defaults each field only *"if … absent"*, and says outright that an empty
  `protocols` is malformed (`400 invalid_request`), but says nothing about `[]` for the other two. Two readings:
  `[]` is an empty offer, giving `400 incompatible_hash_format` / `400 unsupported_key_type` at steps 6–7; or it is read as
  absent and the default applies, and the session establishes. Undecided.
- **CSF-18** · **The §9.1 `key_types` row restates one half** — blocks no item (`CORE-NEGOTIATE-KEY-TYPES-2` drives the body).
  §9.1: *"the responder MUST reject with `400 unsupported_key_type` when its own identity `key_type` is absent from the
  initiator's advertised `key_types` set"*. The body requires the other half too: §4.5 *"If either peer's own `key_type`
  is absent from the other's set, the responder MUST reject"*; §4.6 step 0 *"including `authenticate.key_type` itself"*;
  §4.7 step 7 *"the key type `authenticate.peer_id` encodes"*. The row is narrower than its home and does not say so.
- **CSF-38** · **The refused session's deadline is counted from a point the initiator cannot see** — affects
  `CORE-CONNECT-REFUSED-DEADLINE-1`. §4.2: the responder MUST end the refused session *"within a finite time it
  declares"*, counted from a point *"no later than the responder's decision on the `authenticate`"*. The decision is
  not on the wire, and nothing in §4.2, §4.7 or §4.10 bounds how long after the `authenticate`'s receipt it may come:
  §4.10(f) is met at the `authenticate`'s receipt (*"time from accept to the session's first `authenticate`"*), not at
  its decision. So a peer that takes longer than any fixed allowance to decide is not shown non-conformant by a
  session that outlives D plus that allowance, and the item scores it against an allowance the suite declares, not
  one the text gives. **The question:** is the time from the `authenticate`'s receipt to the decision bounded, and by
  what — or is the deadline's start meant to be observable, for example at receipt?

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
- **CSF-20** · **Replay-executes-again has no peer-side MUST in its home** — blocks `CORE-CARRY-REPLAY-1` (its level). §4.2a:
  *"Within its `expires_at` it may be presented again at its `audience`. The core neither detects nor prevents
  this."*; §1.12 lists *"at-most-once execution of a request"* under *Not provided*. §9.1 (*MUST Implement*): *"a
  replayed carried request, within its `expires_at`, executes again — the check asserts §1.12's *Not provided* row, so
  that no peer claims more than the core provides."* Undecided: whether a peer that adds replay refusal (with a
  defined code, e.g. a `409 conflict`) is non-conformant. The home describes what the core does not provide; only the
  §9 row turns it into a pass/fail on the peer.
- **CSF-21** · **No responder-side sentence requires the `request_id` to be copied** — blocks `CORE-RESPONSE-REQUEST-ID-1` (its
  level). §6.11 (b): *"responses MUST be routed to the awaiting caller by `request_id`"* (a caller's obligation);
  §3.3's schema makes `request_id` required; §3.3 lets a refusal with no `request` carry *"a `request_id` it read"*
  (MAY) or `""` (MUST). Searched every pinned file for `echo`, and §3.2/§3.3/§6.11 for a sentence binding the
  responder to write the request's `request_id`: none. The caller's MUST is unsatisfiable unless the responder copies
  it, so the obligation is entailed; the text states no level for it.
- **CSF-22** · **The §9.1 replay-with-`once` drive has the author resend identical bytes** — affects
  `session_layer/session_once_is_an_unknown_member` (its second half, as the row describes it: *"the same envelope
  again executes again"*). §4.2a: *"**A resend is a new request `[MUST]`** … An author that sends a request again,
  after any answer or none, sends it under a **new `request_id`**"*. If the oracle's author re-sends the same envelope
  on its own session, the check drives a sender MUST violation; over a secure binding the core also says such a replay
  *"is the channel's to refuse (§4.0 C-2)"*. this section therefore drives the repetition only as a carrier's
  presentation (`CORE-CARRY-REPLAY-1` (b)). Undecided: whether the row's arm was meant as carried.
- **CSF-23** · **The own-session expiry arm has no §9 row** — affects `CORE-EXPIRY-PAST-1` (b). §9.1 *What a session carries*
  lists *"past its `expires_at` → `403 request_expired`"* for the carried request only; `session_own_request_expired_403`
  cites a proposal draft (*"on every binding"*). Home §3.2 / §5.2 step 2b binds every request carrying `expires_at`,
  so the item is supported by the home; the floor does not list it.

### 4.5 The receive boundary, member types, and dispatch refusals

- **CSF-24** · **404 under a catch-all: SKIP or not-applicable** — blocks `CORE-DISPATCH-HANDLER-NOT-FOUND-1` (the outcome word). §3.3: *"Such a peer is conformant; the check MUST record a **declared SKIP naming the catch-all**, and MUST NOT report the fallback's answer as a failure of this row."* `GUIDE-CONFORMANCE` §3.6a 2a: *"A row whose input a peer cannot have under the specification, such as `ENTITY-CORE-PROTOCOL` §3.3's 404 row at a peer that registers a catch-all, is item 2's `not-applicable` with its condition named and verified, **not a skip**."* A SKIP counts as a failure; not-applicable does not. Neither says how the catch-all is to be *verified* (the item uses the handler index, which needs a read grant). Undecided: the outcome and the verification route.
- **CSF-25** · **RT-8 masking vs "403 not 501"** — blocks `CORE-DISPATCH-UNAUTHORIZED-OPERATION-1` (whether 404 is conformant). §6.7: *"A peer **MAY** additionally return **`404 handler_not_found`** (rather than `403 capability_denied`) for an authorization-denied dispatch to a path the caller is not authorized to know exists"*. §6.5/§6.2 pin `403` for an unauthorized operation. Undecided: whether a caller holding a grant on the handler for another operation is one "not authorized to know [the path] exists", i.e. whether a masking peer may answer this item 404.
- **CSF-26** · **Non-text `request_id`, and an unechoed one** — blocks `CORE-BOUNDARY-EMPTY-REQUEST-ID-1` arm (b) and its negative control. §3.3: *"It MAY carry a `request_id` it read … **A refusal that read no `request_id` carries the empty string `[MUST]`**"*. Undecided: (1) whether a `request_id` present but not text counts as "read no `request_id`" (the member is typed `primitive/string`, so it cannot be echoed); (2) what the required member holds when a `request_id` was read and the peer exercises the MAY not to carry it — so no control arm can be required to differ.
- **CSF-27** · **Broken copy, capability-signature arm: which code, and does removal fail at all** — blocks `CORE-SIGNATURE-BROKEN-COPY-1` arm (b). §9.1 row: *"the responder's signed `401` names the copy's envelope … the same with a capability-chain signature removed from the copy's `included`"* — "the same" reads as `401`; §5.2's order puts chain signatures at the chain step, *"linkage, signatures, attenuation and caveats … `403 capability_denied`"*. Separately, §5.5's `verify_capability_chain` reads signatures from `included` only, while §6.5 says *"Every consumer resolves a request's entities through the request's view"* (the store plus `included`), so removing a signature the peer itself stores (e.g. over a root it issued) may not fail. The item routes around the second by removing a child-link signature; the code remains undecided.
- **CSF-28** · **The zero hash's bytes are not pinned** — blocks `CORE-DISPATCH-ZERO-GRANTEE-1` (construction). §3.9: *"the ZERO hash (the reserved empty/all-zero value — never a valid content hash …)"*; §5.2: *"a well-formed `grantee` (the zero hash is not one, §3.9)"*. Undecided: its length and format byte (33 zero bytes under `0x00`, the format byte alone, or per active format). A different spelling may be judged at the boundary or as a malformed hash rather than at the chain step.
- **CSF-29** · **`CORE-PREADMISSION-REFUSAL-1` and its §9.1 row carry different arm sets** — no item blocked (arm (d) agrees in both). §9.5a lists arms (a1), (a2), (b), (c), (d), (e), (f); the §9.1 *Pre-admission refusal emission* row lists (1a), (1b), (2), (3), (3a), (4a)–(4d), (5), (5a), (6), including root self-consistency, the wrapper, the entity test, hash format, nesting and non-canonical ECF, none of which the §9.5a item names. Also §9.5a arm (b) (wrong root type) says nothing of `request`, and §4.11's list of causes that carry none omits the wrong-root-type cause, so by §3.3's test that refusal names its envelope — not stated anywhere directly. Undecided: which is the item, and whether the wrong-root-type refusal names.
- **CSF-30** · **0.8.3.29 member-types rules have no §9.1 row** — affects `CORE-MEMBER-TYPES-DEPTH-1`, `CORE-MEMBER-PARAMS-ENTITY-1`, `CORE-MEMBER-PARAMS-HASH-1`, `CORE-MEMBER-STATED-MINIMUMS-1`, `CORE-MEMBER-EXTENSION-NOT-CORE-1`, `CORE-BOUNDARY-EMPTY-REQUEST-ID-1` (drives cite the home only). §5.2 states depth, presence/cardinality, stated minimums and extension members at `[MUST]`; §9.1's *The request order* row names only *"an EXECUTE whose `uri` is not text"*. No disagreement, an absence: the floor inventory does not list these requirements.
- **CSF-31** · **Scope of "hash format, over every hash"** — no item blocked. §4.11's cause-major list says *"hash format, over every hash"*; its table row says *"A `content_hash` or `included` key"*; §1.2 says a hash in `data` is refused *"where the receiver dispatches on the value"*. Undecided: whether a Reserved code in an addressing hash inside the root's `data` (`author`, `capability`) is a boundary cause (no `request`) or a later refusal (named).

- **CSF-37** · **`CORE-PREADMISSION-REFUSAL-1` bundles seven arms under one id** — affects `CORE-PREADMISSION-REFUSAL-1`. `SPECIFICATION-FORMAT` §8.5a: *"One row is one requirement `[MUST]`. A row needing the word \"and\" between two independently failable obligations is two rows."* Arms (a1)–(f) fail independently and carry four different codes. This document keeps the specification's id and scores each arm separately; whether the arms become items of their own is the specification's to decide.

### 4.6 Resource admission

- **CSF-32** · **No §9 row for §6.5 resource admission as a whole** — blocks the `drives` §9 half of `CORE-ADMIT-EXCLUDE-1`, `CORE-ADMIT-NORMALIZED-1`, `CORE-ADMIT-FIRST-SEGMENT-1` and `CORE-ADMIT-ORDER-1`. §6.5 states admission over both members, on the normalized entry, without testing the first segment, at a fixed point in §5.2's order. §9.1 has "Path validation (§1.4)" (characters, leading slash, empty segments) and "The request order (§5.2)" (no admission arm). §9.5a `CORE-TREE-PATH-FLEX-1` names admission for `./` / `../` and control characters in targets. Nothing in §9 rows the `exclude` member, normalization, the first-segment rule, or the over-refusal half. Undecided: whether these are floor obligations with a row, or restatement-only. The text is MUST in §6.5.
- **CSF-33** · **"No leading slash" in §9.1 and `CORE-TREE-PATH-FLEX-1` against §1.4 / §5.4 / §6.5** — blocks `CORE-TREE-PATH-FLEX-1`'s leading-slash arm (not written), and it bears on `CORE-ADMIT-NORMALIZED-1` (a)/(b) and `CORE-ADMIT-FIRST-SEGMENT-1`, which send absolute entries. §9.1: *"Path validation (§1.4) — no control characters (U+0000–U+001F, U+007F), no leading slash, no empty segments"*. §9.5a: *"reject leading slash in caller-supplied paths (400)"*. §1.4: *"**Absolute paths** start with `/` followed by a peer_id segment"*, and §3.2: *"Peer-relative is permitted"*, which means absolute is too. §5.4 `canonicalize`: *"Already absolute — pass through. if path starts with "/": return path"*. §6.5 admits an absolute entry. These items follow the body. The rows' rule is undecided: whether "leading slash" means something narrower, such as a put-request path, or the rows are stale.
- **CSF-34** · **`CORE-TREE-PATH-FLEX-1` bundles independently failable obligations under one id** — affects `CORE-TREE-PATH-FLEX-1`. It holds path rules at admission, the same at tree write, leading-slash rejection, admission order ("one answer"), multi-segment and Unicode acceptance, and the empty-segment pin. Against `SPECIFICATION-FORMAT` §8.5a (*"One row is one requirement"*), it carries at least four ids' worth. This document writes only the admission arms under the id and scores them as arms. Undecided: whether the specification splits the item.
- **CSF-35** · **A caller entry spelled exactly `/never-match`** — no item; it was excluded from every domain. §5.4: *`NEVER_MATCH = "/never-match"`*. §6.5 refuses an entry *"canonicalizing to NEVER_MATCH → 400 invalid_path"*. `canonicalize("/never-match")` passes it through unchanged and equal to the sentinel. §6.5 also says *"A concrete entry whose first segment is not a peer-id is admitted and answered by scope … 403 capability_denied"*, and `never-match` is not a peer-id. §5.4 calls the sentinel *"unreachable as a canonical path by construction"*, but a caller can write it. Undecided: `400 invalid_path` (comparison by value) or `403 capability_denied` (sentinel identity).
- **CSF-36** · **The URI suffix of an absent-`resource` `get`** — bears on `CORE-RESOURCE-ABSENT-PREFIX-1`, which is driven at URI `system/tree` only. §9.5a `CORE-RESOURCE-TWO-EMPTIES-1` arm (a) drives *"no `resource`, `/`-terminated URI"*. §6.3 says the absent case's subject is *"for the empty target … the root"*. §6.5: *"The URI's path suffix after the handler pattern is available to the handler for internal routing"*. Undecided: whether a `/`-terminated URI, or a URI with a suffix such as `system/tree/system/type/`, changes the prefix an absent-`resource` `get` lists and is checked on.

### 4.9 Authorization: verdicts, codes, and the verification order

Found while writing §3.9 (0.7). A tenth observation was a defect in this document, not the specification: `C-NARROW` (§3.6) was a suite-signed child with a relative resource pattern, which §5.5a reads in the suite's own namespace. It is corrected in 0.7, and recorded here so that nobody re-files it.

- **CSF-78** · **A revoked root presented out of its scope: §9.1 says `capability_revoked`, §5.2's order says `capability_denied`.** §5.2: *"scope (`403 capability_denied`, `check_permission`, §6.5) → validity of every link (…) → revocation of every link (`403 capability_revoked`, §5.1)"* and *"MUST emit the first failing step's code."* §9.1 *Issuance records*: *"a root with a marker is refused `403 capability_revoked`, with its record re-bound and with its record dropped, including when the request is also out of the root's scope (the two-condition row);"*. Reading 1: the order governs and the row is a defect (the row calls itself a restatement of §5.1 and §5.5, and neither of those orders scope against revocation). Reading 2: the row states an intended exception in which revocation outranks scope. The worklist row (15) follows reading 1. **Meanwhile:** `CORE-AUTHZ-ORDER-1` (c) and `CORE-AUTHZ-RECORD-ORDER-1` (c) assert `403`, score `capability_denied` PASS and `capability_revoked` `inconclusive`. Route to the architecture seat.
- **CSF-79** · **`0xFE` is "allocated" yet the text says every allocated code is a one-byte varint.** §1.5: *"The currently allocated `key_type` codes all fall in the single-byte range (e.g., Ed25519 = `0x01`)"*; §7.3: *"The currently allocated code values are all < 128 and encode byte-for-byte identically to a 1-byte fixed-width field"*. But §5.2: *"other than Reserved, so experimental codes, 0xFE included, are allocated"*, and 254 ≥ 128 is two LEB128 bytes (`0xFE 0x01`) under §7.3's own rule. A peer-id written `0xFE ‖ 0x01 ‖ 32 bytes` decodes as key_type 254 with the hash_type taken from the digest's first byte; written `0xFE 0x01 ‖ 0x01 ‖ 32 bytes` it decodes as the declared form. Readers that take the "one byte" sentences literally and readers that take the varint rule literally disagree on the readability of the same bytes, in both spellings. The worklist row 29 writes the id as "(0xFE, 0x01 SHA-256-form, 32 B)", which does not say which. **Meanwhile:** `CORE-AUTHZ-PEERS-TABLE-1` (c) drives only the two-byte varint spelling and scores it; the `0x03` and `0x02` arms carry the property without depending on this.
- **CSF-80** · **An interior granter that does not resolve: `403` by the pseudocode's loop order, `401` by the per-link grantee rule.** By linkage a link's granter is its parent's grantee, so omitting that identity leaves both unresolved. §5.5's loop reaches the leaf's *"if granter is null: return DENY"* (`403 capability_denied`) before the parent's grantee resolution, which §5.5 annotates *"Per-link, not just at the leaf"* and *"are rejected with status 401 `unresolvable_grantee` at chain validation"*. §5.2's prose orders the leaf grantee tests, collection and `minted_under`, then says *"Then the `minted_under` test, over that collection; then every other link test."* without ordering those. §5.2a's `401` rows name the leaf only. **Meanwhile:** `CORE-AUTHZ-NO-CATCHALL-1` (i) asserts `403 capability_denied` and scores `401 unresolvable_grantee` `inconclusive`; its root arm (r) has no such confound.
- **CSF-81** · **Masking scope: may a peer answer `404` when the capability covers the handler for the same operation but not the resource or peer?** §6.7 permits `404` *"for an authorization-denied dispatch to a path the caller is not authorized to know exists"* and makes `403` a MUST only for *"A caller whose presented capability covers the handler for another operation"*. A capability covering `system/tree:get` on other resources (or with `peers` excluding p) is not named by either sentence. **Meanwhile:** `CORE-AUTHZ-DENY-DEFAULT-1` accepts a consistent `404` on the handler and peers arms, and scores `404` on the resource arm `inconclusive`.
- **CSF-82** · **The spec names the authz vectors `AUTHZ-*`, not `CORE-*`, and §9.5a allocates none.** §5.2a: *"conformance vectors `AUTHZ-DELEGATE-GRANT-1`, `AUTHZ-DENY-DEFAULT-1`, `AUTHZ-SCOPE-EXCEEDS-1`, `AUTHZ-GRANTEE-1`, `AUTHZ-REVOKED-1`, `AUTHZ-NO-CATCHALL-1`, `AUTHZ-EXPIRED-1` and `chain_mid_link_expiry_denied` pin the authz rows"*; §5.5a names `AUTHZ-ATTENUATION-FOREIGN-GRANTER-*`. **Meanwhile:** the items take those names with the `CORE-` prefix; the architecture seat should confirm or allocate the ids.
- **CSF-83** · **§9.0 still describes a ROLE `capability_revoked`/401 code that §3.3 says does not exist; the delegate vector names a ROLE handler.** §9.0: *"expects an extension-specific code (ROLE §5.5 `capability_revoked`/401) is skipped under `--profile core`"*. §3.3: *"revocation is **403 `capability_revoked`** everywhere, 0.8.3.26"*. Worklist rows 16–17 say the carve-out is deleted. Row 1 describes `delegate without system/role:delegate grant`. **Meanwhile:** `CORE-AUTHZ-REVOKED-1` asserts `403` and scores any `401` FAIL; `CORE-AUTHZ-DELEGATE-GRANT-1` drives `system/capability:delegate`, the core-handler-routed form §9.0 prescribes, and joins row 1 as a partial correspondence.
- **CSF-84** · **`chain_mid_link_expiry_denied` does not say which row it pins, and a mid-link expired by time cannot sit under a live leaf.** §5.2a lists it among the vectors that *"pin the authz rows"*. §5.6: *"if child.data.expires_at > parent.data.expires_at: return false"* — a live leaf under an interior link expired by time fails attenuation (`403 capability_denied`, the chain step), while a leaf expired with it is `capability_expired`. The name ("denied") fits the first reading. **Meanwhile:** `CORE-AUTHZ-EXPIRED-1` (i) isolates the interior link with an empty interval and asserts `capability_expired`; no item asserts what the named vector asserts.
- **CSF-85** · **Does a `request` with `ttl_ms: 0` mint an empty token or refuse `403 capability_expired`?** §5.6: *"a token minted with `ttl_ms: 0` carries `expires_at == created_at`, an empty interval, and is therefore expired at every instant"*. §6.2 rule 2: *"A mint whose `expires_at` would not be later than its `created_at` (the mint time) is refused, **403 `capability_expired`**; a peer never stores a grant that is already empty."* But the rules are introduced with *"`request` says so above (step 3), and this paragraph says it of every other mint."*, which leaves open whether rule 2 binds `request`. **Meanwhile:** no item drives `ttl_ms: 0`; the expiring roots use `ttl_ms: 1`.
- **CSF-86** · **An empty interval that starts in the future: two codes in the prose, one in the pseudocode.** §5.5: *"Below `start − S` is not yet valid (**403 `capability_not_yet_valid`**); at or past `end + S`, or an empty interval, is expired (**403 `capability_expired`**)."* A link with `not_before` = `expires_at` in the future is both. The per-level loop tests *"if end is not null and start >= end: return DENY"* (annotated `capability_expired`) before *"if t < start - S: return DENY"*. **Meanwhile:** `CORE-AUTHZ-EXPIRED-1` (i) asserts `capability_expired` on the pseudocode's order. If the architecture seat rules otherwise, that arm is rebuilt with a past `not_before`.

## 5. Coverage

Counted per section, never as a percentage. **Run** and **agreeing** are not carried here: this document is
handed to suite authors, so they are reported beside each run, against named peers, and the columns stay zero.

| section | items written | with no `validate-peer` counterpart | run | agreeing with a second suite |
|---|---|---|---|---|
| 3.1 The channel and the bindings | 36 | 26 | 0 | 0 |
| 3.2 First frame, proofs, identity checks | 27 | 11 | 0 | 0 |
| 3.3 The grant, negotiation, connect operations | 34 | 12 | 0 | 0 |
| 3.4 What a session carries, responses, order | 13 | 0 | 0 | 0 |
| 3.5 The receive boundary and dispatch | 24 | 0 | 0 | 0 |
| 3.6 Resource admission | 7 | 2 | 0 | 0 |
| 3.7 The zero hash and `expected_hash` | 6 | 1 | 0 | 0 |
| 3.8 Before establishment, `request_id`, addresses, masking, the carried chain | 6 | 6 | 0 | 0 |
| 3.9 Authorization: verdicts, codes, the verification order | 22 | 2 | 0 | 0 |

`CORE-PREADMISSION-REFUSAL-1`'s arm (d) is a second entry under the same id, so §3.5 counts 24 entries for
23 ids, and the document holds **174 items**.

**Rules 0.8.4 added that no item here drives yet.** Within this group: an `authenticate` with a wrapper
defect is a coded `400 invalid_request` with no `request`, and the same defect on any other first frame ends the
session with no byte (§4.2); before establishment a frame past the size or depth bound ends the session with no
byte (§4.2, §4.10), and so does a `CLOSE` received before the `authenticate` (§4.2); behind an accepted `authenticate` a frame past the size or depth bound is refused coded on the session, `413` or `400`, and behind a refused one it is discarded unanswered (§4.2); a chain held under a `parent` the request names but does not carry is `403`, never
`400 chain_depth_exceeded` (§5.1, §5.8); a leaf `grantee` that does not decode, or `h'02'`, is `401
unresolvable_grantee` (§5.2a). Beyond this group: `get` with `mode: ""` or `limit: 0`, `mode: "hash"`'s result
type, and the restriction rules — `delegation_caveats`, `revoke` and `configure` authorization, `requested_scope`,
`manifest.pattern`, `allowances`, undeclared `constraints`, a revoked registration token, `NEVER_MATCH`
resources, `put`'s `content_hash`, the chain-collection order, `created_at` validity — which later groups take up.

**Against the reference oracle's check list** for the two categories this group covers, `connectivity`
(18 checks) and `session_layer` (73), 88 checks correspond to at least one item. Three do not:
`connectivity/keepalive_ping_pong` exercises `EXTENSION-NETWORK`'s `ping`, which §4.2 says is not a core
operation (the core rule there is `CORE-CONNECT-UNIMPLEMENTED-1`);
`connectivity/shared_credential_live_after_every_category` checks the suite's own credential, not the
peer; and `session_layer/session_amend_zero_authenticate_grant_token_400` drove an input whose required
outcome 0.8.3.41 did not state (CSF-14; 0.8.4 states it, `CORE-AUTHN-ZERO-GRANT-TOKEN-1`). These counts are
the oracle's check list as read against 0.8.3.41 and are not yet re-read at 0.8.4. One check can correspond to several items, so a comparison between suites
joins on the pair *(item, check)*, not on the check alone.

### 5.1 Notes on rows, by section

**The channel, transport messages, and the `plain` and `ecs` bindings.**

- `connectivity/keepalive_ping_pong` — EXTENSION-NETWORK's operation, outside the core profile (§4.2, quoted in Findings). The core residue of §4.2 is *"an unimplemented `ping` on an established session → `501 unsupported_operation`, never `400 invalid_request`"*. It needs the `CONNECT` prefix, which this section does not have. It is drafted for the connect part under Notes, not written here.
- `connectivity/shared_credential_live_after_every_category` — harness integrity, not a protocol obligation. It checks that one category of the oracle's own run did not revoke the shared client's handshake token and so fail every later category. No section requires it. The behaviour that can trigger it is §4.2's *"A token a fresh mint replaces is revoked `[MUST]` (0.8.3.38)"*, and that is the connect part's item. A suite built from this document holds the same precondition as **posture** (a fresh identity or session per item, or a re-check of its credential), declared as data, never as an item.

**The responder's first frame, session proofs, and `authenticate`'s identity checks.**

None. Every row in the assignment is in an item's `oracle_check`:

- `connectivity/session_hello_verified` → `CORE-PROOF-RESPONDER-IDENTITY-1` (and part of `CORE-FIRSTFRAME-HELLO-PEERID-1`)
- `session_layer/session_hello_is_first_frame_and_encrypted` → split three ways: `CORE-FIRSTFRAME-ROOT-1`, `CORE-FIRSTFRAME-ECS-SEALED-1`, `CORE-PROOF-RESPONDER-BINDING-1`
- `session_layer/session_hello_proof_names_its_channel` → `CORE-PROOF-RESPONDER-CHANNEL-1`
- `session_layer/session_hello_proof_covers_its_declarations` → `CORE-PROOF-RESPONDER-DECLARATIONS-1`
- `session_layer/session_authenticate_other_declarations_401` → `CORE-AUTHN-PROOF-DECLARATIONS-1`
- `session_layer/session_authenticate_other_channel_401` → `CORE-AUTHN-PROOF-CHANNEL-1`
- `session_layer/session_authenticate_foreign_binding_401` → `CORE-AUTHN-PROOF-BINDING-1`
- `session_layer/session_authenticate_two_proofs_401` → `CORE-AUTHN-PROOF-COUNT-1`
- `session_layer/session_authenticate_reflected_role_401` → `CORE-AUTHN-PROOF-ROLE-1`
- `session_layer/session_authenticate_bad_signature_401` → `CORE-AUTHN-POSSESSION-1`
- `session_layer/session_authenticate_identity_mismatch_401` → `CORE-AUTHN-IDENTITY-BINDING-1`
- `session_layer/session_authenticate_undecodable_peer_id_400` → `CORE-AUTHN-PEERID-UNDECODABLE-1`
- `session_layer/session_post29_f160_session_proof_any_candidate` → `CORE-AUTHN-POSSESSION-ANY-1`

**What `authenticate` returns, negotiation, and the connect operations.**

- `session_layer/session_amend_zero_authenticate_grant_token_400` — the pinned text states no outcome for this
  input (finding *"An `authenticate.grant` whose `token` is the zero hash"*). The record-shape half it shares
  with `session_fold_authenticate_grant_is_a_record` is `CORE-GRANT-RECORD-1`.

**What a session carries, signed responses, and the request order.**

- None. Every assigned row is in an item's `oracle_check`:
  `connectivity/request_id_echoed` and `session_response_carries_its_request_id` → `CORE-RESPONSE-REQUEST-ID-1`;
  `session_carried_request_executes` → `CORE-CARRY-EXECUTES-1`; `session_carried_request_replay_executes_again` →
  `CORE-CARRY-REPLAY-1`; `session_carried_request_without_expires_at_400` → `CORE-EXPIRY-ABSENT-1`;
  `session_carried_request_expired_403`, `session_own_request_expired_403` → `CORE-EXPIRY-PAST-1`;
  `session_carried_request_never_lent_the_carriers_authority` → `CORE-CARRY-OWN-CAPABILITY-1`;
  `session_own_request_without_expires_at` → split, `plain` arm `CORE-EXPIRY-ABSENT-1`, secure arm `CORE-EXPIRY-ABSENT-2`;
  `session_response_signed_names_its_request`, `session_refusal_signed_names_its_request`,
  `session_carried_response_signed_names_its_request` → `CORE-RESPONSE-SIGNED-1` and `CORE-RESPONSE-NAMED-1` (each
  row is two obligations); `session_order_expired_bad_signature_401` → `CORE-ORDER-SIGNATURE-FIRST-1`;
  `session_order_expired_outside_capability_403_request_expired`, `session_fold_deadline_before_chain_depth` →
  `CORE-ORDER-DEADLINE-BEFORE-CHAIN-1`; `session_once_is_an_unknown_member` → `CORE-ORDER-UNDECLARED-MEMBER-1` and
  `CORE-CARRY-REPLAY-1` (b); `session_unauthored_non_connect_401` → `CORE-CARRY-UNAUTHORED-1`.

**The receive boundary, member types, and dispatch refusals.**

None — every assigned row is in some item's `oracle_check`:
- `connectivity/unsupported_operation_on_registered_handler` → `CORE-DISPATCH-UNSUPPORTED-OPERATION-1`
- `connectivity/handler_not_found_on_unregistered_path` → `CORE-DISPATCH-HANDLER-NOT-FOUND-1`
- `connectivity/undefined_op_unauthorized_is_403_not_501` → `CORE-DISPATCH-UNAUTHORIZED-OPERATION-1`
- `session_layer/session_preadmission_refusal_names_only_an_established_envelope` → split: `CORE-BOUNDARY-UNNAMED-1` (the naming property) plus the per-cause code items `CORE-PREADMISSION-REFUSAL-1` (d), `CORE-BOUNDARY-ROOT-HASH-1`, `CORE-BOUNDARY-NOT-ENTITY-1`, `CORE-BOUNDARY-HASH-FORMAT-1`. Its non-canonical arm's *code* is left to the encoding part; only its naming is here
- `session_layer/session_wrapper_closed_extra_keys_name_nothing` → `CORE-WRAPPER-CLOSED-1`
- `session_layer/session_broken_copy_refusal_names_the_copy` → `CORE-SIGNATURE-BROKEN-COPY-1`
- `session_layer/session_fold_response_never_answered` → `CORE-BOUNDARY-RESPONSE-NOT-ANSWERED-1`
- `session_layer/session_fold_member_types_before_signature` → `CORE-MEMBER-TYPES-BEFORE-SIGNATURE-1`
- `session_layer/session_fold_unreferenced_miskeyed_entry_400` → `CORE-PREADMISSION-REFUSAL-1` (d), arm (iv)
- `session_layer/session_amend_d2_member_types_depth` → split into three: `CORE-MEMBER-TYPES-DEPTH-1`, `CORE-MEMBER-PARAMS-ENTITY-1`, `CORE-MEMBER-PARAMS-HASH-1` (the `params` hash binding is its own §1.8 obligation, and `params` typing is distinct from the resource-target walk)
- `session_layer/session_amend_d4_cause_major` → `CORE-BOUNDARY-CAUSE-MAJOR-1`
- `session_layer/session_amend_d5_any_author_signature_suffices` → `CORE-SIGNATURE-ANY-AUTHOR-1`
- `session_layer/session_amend_d8_refusal_reads_no_request_id` → `CORE-BOUNDARY-EMPTY-REQUEST-ID-1`
- `session_layer/session_amend_d9_extension_member_not_core_typed` → `CORE-MEMBER-EXTENSION-NOT-CORE-1`
- `session_layer/session_amend_d11_stated_minimums_member_types` → `CORE-MEMBER-STATED-MINIMUMS-1`
- `session_layer/session_amend_d12_malformed_hash_wins` → `CORE-BOUNDARY-MALFORMED-HASH-WINS-1`
- `session_layer/session_amend_f135_zero_grantee_401` → `CORE-DISPATCH-ZERO-GRANTEE-1`
- `session_layer/session_amend_f159_any_link_signature_suffices` → `CORE-SIGNATURE-ANY-LINK-1`

**Resource admission.**

None. All six assigned rows are in an item's `oracle_check`:
- `session_layer/session_amend_d10_absent_resource_checked_on_its_prefix` → `CORE-RESOURCE-ABSENT-PREFIX-1`
- `session_layer/session_amend_d14_exclude_admitted` → `CORE-ADMIT-EXCLUDE-1`
- `session_layer/session_amend_f128_resource_admission_first` → `CORE-TREE-PATH-FLEX-1` (b), (c)
- `session_layer/session_post29_d15_scheme_is_not_a_segment` → `CORE-ADMIT-NORMALIZED-1`
- `session_layer/session_post29_d16_control_characters` → `CORE-TREE-PATH-FLEX-1` (a), (b)
- `session_layer/session_post29_f164_first_segment_not_tested` → `CORE-ADMIT-FIRST-SEGMENT-1`

**Authorization (§3.9), against the oracle's `authz` category (31 checks).**

| # | oracle check (`authz/…`) | item(s) | note |
|---|---|---|---|
| 1 | `authz_delegate_grant_1` | `CORE-AUTHZ-DELEGATE-GRANT-1` (part) | the description routes through `system/role:delegate` (EXTENSION-ROLE); the item is the core-handler-routed form §9.0 prescribes (CSF-83) |
| 2 | `authz_deny_default_1` | `CORE-AUTHZ-DENY-DEFAULT-1` | operations arm already in `CORE-DISPATCH-MASKING-SCOPE-1` (a) |
| 3 | `authz_expired_1` | `CORE-AUTHZ-EXPIRED-1` | claim supported (§5.2a) |
| 4 | `authz_expired_chain_root_record_dropped` | `CORE-AUTHZ-RECORD-ORDER-1` (a); `CORE-AUTHZ-RECORD-ABSENT-1` (part: live child) | supported by §5.2 step 4b |
| 5 | `authz_expired_out_of_scope_denied` | `CORE-AUTHZ-ORDER-1` (a2), and (a1) without the frame dependence | supported |
| 6 | `authz_grantee_1` | `CORE-AUTHZ-GRANTEE-1` | zero arm is `CORE-DISPATCH-ZERO-GRANTEE-1` |
| 7 | `authz_mint_foreign_granter_subset_configure` | `CORE-MINT-FRAME-CONFIGURE-1` | cites a proposal; the rule is folded in 0.8.4 (§5.5a surface 4, §6.2) |
| 8 | `authz_mint_foreign_granter_subset_continuation_deliver_to` | none | EXTENSION-CONTINUATION install; out of the core profile |
| 9 | `authz_mint_foreign_granter_subset_identity_configure` | none | EXTENSION-IDENTITY; out of the core profile |
| 10 | `authz_mint_foreign_granter_subset_register` | `CORE-MINT-FRAME-REGISTER-1` | as row 7 |
| 11 | `authz_mint_foreign_granter_subset_request` | `CORE-MINT-FRAME-REQUEST-1` | the oracle's arms A–H are not known here; the item's four arms are derived from §5.5a's two non-conformant readings |
| 12 | `authz_mint_foreign_granter_subset_role_assign` | none | EXTENSION-ROLE; out of the core profile |
| 13 | `authz_mint_foreign_granter_subset_role_define` | none | EXTENSION-ROLE 2.6 §9.6, its own code; out of the core profile |
| 14 | `authz_no_catchall_1` | `CORE-AUTHZ-NO-CATCHALL-1` | interior arm carries CSF-80 |
| 15 | `authz_out_of_scope_revoked_root_record_held_and_dropped` | `CORE-AUTHZ-ORDER-1` (c), `CORE-AUTHZ-RECORD-ORDER-1` (c) | the row follows §5.2; §9.1 says the opposite (CSF-78) |
| 16 | `authz_revoked_1` | `CORE-AUTHZ-REVOKED-1` | |
| 17 | `authz_revoked_core_1` | `CORE-AUTHZ-REVOKED-1` | the two rows drive one obligation; §9.0 carries the stale ROLE 401 wording (CSF-83) |
| 18 | `authz_revoked_record_dropped_still_revoked` | `CORE-AUTHZ-RECORD-ORDER-1` (b) | supported (§5.1 *A record never un-revokes*) |
| 19 | `authz_scope_exceeds_1` | `CORE-AUTHZ-SCOPE-EXCEEDS-1` | the description says "§6.2-dispatch-level"; the code is the mint's, at the `request` handler |
| 20 | `dispatch_inbound_foreign_namespace_refused` | `CORE-ADDRESS-FOREIGN-NAMESPACE-1` | |
| 21 | `established_foreign_namespace_bad_signature_address_first` | `CORE-ADDRESS-ORDER-1` (s) | |
| 22 | `established_foreign_namespace_unreadable_grant_address_first` | `CORE-ADDRESS-ORDER-1` (u) | |
| 23 | `established_invalid_path_bad_signature_address_first` | `CORE-ADDRESS-ORDER-1` (p) | |
| 24 | `f40_id_scope_exclude_literal` | `CORE-AUTHZ-ID-SCOPE-LITERAL-1` (x1) | |
| 25 | `f40_id_scope_include_control` | `CORE-AUTHZ-ID-SCOPE-LITERAL-1` (g) | a control row, joined to the item it controls |
| 26 | `f40_id_scope_include_no_overgrant` | `CORE-AUTHZ-ID-SCOPE-LITERAL-1` (i1)–(i4) | |
| 27 | `path_first_segment_wrong_length_invalid_path` | `CORE-ADDRESS-INVALID-PATH-1` (a) | |
| 28 | `peers_exclude_allocated_unimplemented_id_readable` | `CORE-AUTHZ-PEERS-TABLE-1` (a) | |
| 29 | `peers_exclude_experimental_id_readable` | `CORE-AUTHZ-PEERS-TABLE-1` (c) | the description's spelling of the `0xFE` id is ambiguous against the varint (CSF-79) |
| 30 | `peers_exclude_wrong_length_id_voids_grant` | `CORE-AUTHZ-PEERS-UNREADABLE-1` (a) | |
| 31 | `request_peers_wrong_length_unsupported_key_type` | `CORE-MINT-PEERS-FORM-1` (a) | |

**Counts.** 27 rows map to an item (one of them in part, row 1); 4 rows (8, 9, 12, 13) map to none, all for the same reason: the surface belongs to an extension and is outside `--profile core`. Items with no worklist row: `CORE-AUTHZ-NOT-YET-VALID-1`, `CORE-AUTHZ-MINTED-UNDER-1`.

The four rows that map to no item test an extension's surface (continuation, identity, role), and the oracle itself skips them under `--profile core`.
