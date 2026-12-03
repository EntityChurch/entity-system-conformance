# Fixtures — external test vectors a suite checks its own substrate against

Vectors published by a standard that is not this project's specification, copied here so that a suite
author can reach them without opening another suite. They are inputs, never expected peer behaviour.

The format is the specification corpus's own for a fixture: a `.diag` source in CBOR diagnostic notation
(RFC 8949 §8) and the canonical `.cbor` built from it. The `.diag` is the source of truth, and the two are
committed together.

| file | what | source |
|---|---|---|
| `rfc8032-7.1.diag` → `rfc8032-7.1.cbor` | the five Ed25519 test vectors of RFC 8032 §7.1 (secret key, public key, message, signature, as byte strings) | extracted verbatim from the RFC text; the `header` records the digest of the text it was taken from |

The specification's own vectors (the encoding corpus, the channel-binding known answers, the
crypto-agility corpus) are not here. They are part of the pinned specification, under
`spec-data/<spec>/v<version>/test-vectors/`.
