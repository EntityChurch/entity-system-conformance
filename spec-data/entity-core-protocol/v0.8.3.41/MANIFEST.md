# SNAPSHOT `entity-core-protocol/v0.8.3.41`

**Taken:** 2026-11-29 · **Source:** `entity-core-protocol` `specs/`, the whole tree, copied unchanged
from the `0.8.3.41` fold (exported from the commit, not from a worktree; `diff -r` against the source
empty at copy time).

**This is a pin, not a track.** Nothing here is edited, and nothing is re-synced in place. When upstream
moves, a new version directory is taken beside this one. The older snapshots stay.

**Why this one:** it is the pin the core check set (`checkset/entity-core-protocol/`) is written
against, moved forward one minor revision from `v0.8.3.40`. Scope is the whole `specs/` tree, as for
`v0.8.3.40` and for the same reason.

**What moved from `v0.8.3.40`:** exactly three documents, and no wire form —
`ENTITY-CORE-PROTOCOL.md` (§4.2: recording a freshly minted handshake token revokes every other live
handshake token for that remote identity, delivered or not; §5.7: a sentence that contradicted the
section's own requirement on unknown `delegation_caveats` fields is deleted), `ENTITY-NATIVE-TYPE-SYSTEM.md`
(the matching `delegation_caveats` sentence), and `channels/ENTITY-CHANNEL-PLAIN.md` (the threat table's
row on injected `connect` operations). Every other file is byte-identical to `v0.8.3.40`.

## The documents

| File | Version header | sha256 |
|---|---|---|
| `channels/ENTITY-CHANNEL-ECS.md` | 1.1 | `314fea309ac1b928749898078d3cd66e02d0a1b678ee9989daf50a9a1920049b` |
| `channels/ENTITY-CHANNEL-PLAIN.md` | 1.3 | `4051eeceabc332a96f55a55bdb76a6565943b4d6e1b644c36e0c844e28b86d1d` |
| `channels/ENTITY-CHANNEL-TLS13.md` | 1.1 | `9e811df831c8d437340121c38aefe86cf2ec77a1578f1b3d86bfab468197aae3` |
| `ENTITY-CBOR-ENCODING.md` | 1.17 | `ce88fc86decf3737c26f5b6431f96fc3b3b73129612a93fe0174809eb77fd530` |
| `ENTITY-CORE-PROTOCOL.md` | 0.8.3.41 | `054e124457022771a03000c8271c4e2eb918b9522f3b5e89c2d288c52e6bfbbc` |
| `ENTITY-NATIVE-TYPE-SYSTEM.md` | 4.13 | `36e95bd3c618bf8b562e534611220a049fb3154787b08afcb80e9c83c8848223` |
| `test-vectors/channel-bindings/CHANGELOG.md` | — | `3d7e511e4122e821a9599011e3ca56aa882bea08e8c5c311f0120e551a2b6e09` |
| `test-vectors/channel-bindings/plain-binding-vectors.json` | — | `7dc8943c23e942eb35e7eba1e9281e4ca428125c50722de2012212be0e1dea1e` |
| `test-vectors/channel-bindings/README.md` | — | `ab44c5973d4acc604919ad493d66ff257c7efc89168b6b0b34648e5460f80f78` |
| `test-vectors/channel-bindings/tls13-exporter-vectors.json` | — | `7a548dc1c9fa7e7f18ffdd4cb81885457e1858e5fc9adec6837f40383b16efa5` |
| `test-vectors/crypto-agility/agility-vectors.cbor` | — | `b5484e84dd2cddfa7d3cc8a041deba92cb29615aedb2180e31d8b6910ac5b648` |
| `test-vectors/crypto-agility/agility-vectors.diag` | — | `c4f52b1a8aaf057e7209352b53f7db469c6dc73b32bb297779b7a2228e5fca90` |
| `test-vectors/crypto-agility/CHANGELOG.md` | — | `6c7963acd2c32dc0df0d35d9d73e9b2fbed0b9b29cb5dc8f1d0379c69948a1e6` |
| `test-vectors/crypto-agility/README.md` | 1.0 | `ac196957e10f5402bb6705a3c4ab2a9f702d5ffe2d46687953df6cd6b4766ec6` |
| `test-vectors/crypto-agility/SEEDS.md` | 1.0 | `d9bb90b8f82a672131783f57adba6a5b11107524555402a845630fc0563b09b6` |
| `test-vectors/ecf-conformance/CHANGELOG.md` | — | `0e5c87988f89c3ddc2f446d98f6a6f33b6dad3d3c8369a3721a0d391fae8a51f` |
| `test-vectors/ecf-conformance/conformance-vectors.cbor` | — | `9695b1f1d939cfdfdd4297f8ad32122d424b1ec180cfae74c92d509d88f7c6dc` |
| `test-vectors/ecf-conformance/conformance-vectors.diag` | — | `da521d67aa8193a3bf9acd232088d8515d50333f0294c65a5df3b45f46a1a87b` |
| `test-vectors/ecf-conformance/envelope-name-vectors.cbor` | — | `346f33526860339a78f4fa45530ae4218205d983f8138c1404c64863a1d3ea90` |
| `test-vectors/ecf-conformance/envelope-name-vectors.diag` | — | `9eda4f6b46a8ad4f6659a9e4ba53a92b077e71aef91df626a18e03b69627fd49` |

The digests are the pin; version headers are recorded for the reader and are not checked
(`make lint-spec-data` checks the digests). Files under `test-vectors/` are covered by `LICENSE-CODE`;
the prose documents by `LICENSE` (see `../PROVENANCE.md`).

## Known gaps in what this snapshot can hold

- **The `ecs` binding's known-answer vectors are not here**, as at `v0.8.3.40`: they are published with
  the binding's session conformance corpus, which is not in the source `specs/` tree.
