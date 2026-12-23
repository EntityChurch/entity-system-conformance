# Postures — the grants a peer under test runs with, as data

A posture is an input that decides outcomes, so it is declared here and recorded in every run, never
typed into a command line by hand. Each posture is one `.diag` file (CBOR diagnostic notation, RFC 8949
§8). `tools/peer-run.py up --posture <name>` hands it to the peer and records what it did beside the run.

| posture | what every authenticating identity receives |
|---|---|
| `open` (`open.diag`) | one grant over every handler, resource (local and `/*/*`), operation and peer |

**How a posture reaches a peer.** The `seed_policy` member is the grant policy itself. The ground-up
peers read a seed-policy file, and they read it as JSON, so `up` writes that JSON beside the run from
the `.diag` and records the digest of the `.diag`. The keystone hosts take a flag instead, named in the
`keystone` member. The JSON is derived and never authored.
