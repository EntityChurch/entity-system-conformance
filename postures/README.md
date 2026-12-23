# Postures — the grants a peer under test runs with, as data

A posture is an input that decides outcomes, so it is declared here and recorded in every run, never
typed into a command line by hand. Each posture is one `.diag` file (CBOR diagnostic notation, RFC 8949
§8). `tools/peer-run.py up --posture <name>` hands it to the peer and records what it did beside the run.

| posture | what every authenticating identity receives |
|---|---|
| `open` (`open.diag`) | one grant over every handler, resource (local and `/*/*`), operation and peer |
| `signoff` (`signoff.diag`) | each peer's own open-grants floor, started by the flag its owner's sign-off run uses; and a `conformance` start: a persistent name, the peer's §7a test handlers, and its identity key provisioned where a client can read it |

**How a posture reaches a peer.** The `seed_policy` member is the grant policy itself. The ground-up
peers read a seed-policy file, and they read it as JSON, so `up` writes that JSON beside the run from
the `.diag` and records the digest of the `.diag`. The keystone hosts take a flag instead, named in the
`keystone` member. The JSON is derived and never authored. A posture with no `seed_policy` (`signoff`)
hands each peer its own flag, declared per peer in `tools/peer-hosts.diag`.

## The record a suite reads — `UP.diag`

`up` writes `output/peers/<peer>/UP.diag`, and a suite is handed it as `-posture`. It is copied verbatim into the
verdict. Members a suite may read:

| member | what it is |
|---|---|
| `peer`, `lineage`, `repo`, `commit`, `tree_clean`, `image`, `image_id`, `built_with` | the peer's build identity |
| `channel`, `port`, `server_argv`, `init_argv`, `started_at` | how it was started |
| `posture.name`, `posture.file`, `posture.sha256`, `posture.realized_by` | the posture, and its digest |
| `posture.co_signing_seam` | present under a `conformance` start: `{kind: "k", seed: h'…'}`, the Ed25519 seed of the identity key the peer was started with. The peer's `peer_id` is derived from it, and the items that need a signature by the peer use it |
| `posture.home` | where the peer's home directory is, beside the run |
| `partner` | present where the run started a second party: its build identity, `name`, `addr` (`127.0.0.1:9001`), `channel`, `posture`, `server_argv` |
| `extensions` | where present, the extension texts the peer declares; an item whose outcome depends on one reads it |

A member that is absent is absent: a suite never defaults it. An item that needs one that is absent is `SKIP`, naming
it.
