# SNAPSHOT `entity-core-protocol/v0.8.4` — pre-fold, NOT the released text

> **Superseded before release, kept so that its digests still resolve.** After this was taken, one amendment
> was folded into `0.8.4` under the same version header (§4.2, before establishment), and four files moved.
> The released text is `../v0.8.4/`. This directory was moved here from `v0.8.4/` on 2026-12-03; the files
> below are unchanged.

**Taken:** 2026-12-02 · **Source:** `entity-core-protocol` `specs/`, the whole tree, copied unchanged
from the `0.8.4` release cut (exported from the commit, not from a worktree; the file set is the same as
`v0.8.3.41`'s).

**This is a pin, not a track.** Nothing here is edited, and nothing is re-synced in place. When upstream
moves, a new version directory is taken beside this one. The older snapshots stay.

**Why this one:** `0.8.4` is the released number. Its normative text is the `0.8.3.42` revision under the
release number: the cut changed one line, `ENTITY-CORE-PROTOCOL.md`'s version header. No `v0.8.3.42`
directory is taken, because it would differ from this one by that line alone.

**What moved from `v0.8.3.41`:** seven files. Three folds landed in `0.8.3.42`: the zero hash has one
spelling and a present `expected_hash` never writes unconditionally; the rows follow their homes and six
inputs get one answer; and a restriction no reading drops. They move `ENTITY-CORE-PROTOCOL.md`,
`ENTITY-CBOR-ENCODING.md` (1.17 → 1.18), `ENTITY-NATIVE-TYPE-SYSTEM.md` (4.13 → 4.14),
`channels/ENTITY-CHANNEL-PLAIN.md` (1.3 → 1.4), `channels/ENTITY-CHANNEL-TLS13.md` (1.1 → 1.2) and
`test-vectors/ecf-conformance/CHANGELOG.md`. `test-vectors/channel-bindings/README.md` changed wording
only: it no longer points at an `ecs` vector corpus that is not published. **No vector file moved.**
`channels/ENTITY-CHANNEL-ECS.md` and every other file are byte-identical to `v0.8.3.41`.

## The documents

| File | Version header | sha256 |
|---|---|---|
| `channels/ENTITY-CHANNEL-ECS.md` | 1.1 | `314fea309ac1b928749898078d3cd66e02d0a1b678ee9989daf50a9a1920049b` |
| `channels/ENTITY-CHANNEL-PLAIN.md` | 1.4 | `feff1113aeaa6d3f269e10920a5ab0f65f1b69959d3ccec21afa20191cf5597d` |
| `channels/ENTITY-CHANNEL-TLS13.md` | 1.2 | `cb48ee909a9a171ae413245a44cc44ee41d9bea39d5c3f2f3861b29d70245e9c` |
| `ENTITY-CBOR-ENCODING.md` | 1.18 | `f9f9d1b15bc61752d7f1f39f8e5ea6379439dc1a42a9dba07b05edc9996da55e` |
| `ENTITY-CORE-PROTOCOL.md` | 0.8.4 | `583c6994a98b9db05768c0196014c427e8349e00c178589f80a77884bc54b916` |
| `ENTITY-NATIVE-TYPE-SYSTEM.md` | 4.14 | `8b006781b5662f29dc6b1df45f1a271cbbbdcde618d7a6c6f93b4cfb587dc2b1` |
| `test-vectors/channel-bindings/CHANGELOG.md` | — | `3d7e511e4122e821a9599011e3ca56aa882bea08e8c5c311f0120e551a2b6e09` |
| `test-vectors/channel-bindings/plain-binding-vectors.json` | — | `7dc8943c23e942eb35e7eba1e9281e4ca428125c50722de2012212be0e1dea1e` |
| `test-vectors/channel-bindings/README.md` | — | `1a5c72ba621162a9d08f0086d602ca728a766c01e32cbbb311d213bb0dafba19` |
| `test-vectors/channel-bindings/tls13-exporter-vectors.json` | — | `7a548dc1c9fa7e7f18ffdd4cb81885457e1858e5fc9adec6837f40383b16efa5` |
| `test-vectors/crypto-agility/agility-vectors.cbor` | — | `b5484e84dd2cddfa7d3cc8a041deba92cb29615aedb2180e31d8b6910ac5b648` |
| `test-vectors/crypto-agility/agility-vectors.diag` | — | `c4f52b1a8aaf057e7209352b53f7db469c6dc73b32bb297779b7a2228e5fca90` |
| `test-vectors/crypto-agility/CHANGELOG.md` | — | `6c7963acd2c32dc0df0d35d9d73e9b2fbed0b9b29cb5dc8f1d0379c69948a1e6` |
| `test-vectors/crypto-agility/README.md` | 1.0 | `ac196957e10f5402bb6705a3c4ab2a9f702d5ffe2d46687953df6cd6b4766ec6` |
| `test-vectors/crypto-agility/SEEDS.md` | 1.0 | `d9bb90b8f82a672131783f57adba6a5b11107524555402a845630fc0563b09b6` |
| `test-vectors/ecf-conformance/CHANGELOG.md` | — | `51eabe53f4b847b774f6ecda53190521ce5d12361ba2689846c7c2317aadbbeb` |
| `test-vectors/ecf-conformance/conformance-vectors.cbor` | — | `9695b1f1d939cfdfdd4297f8ad32122d424b1ec180cfae74c92d509d88f7c6dc` |
| `test-vectors/ecf-conformance/conformance-vectors.diag` | — | `da521d67aa8193a3bf9acd232088d8515d50333f0294c65a5df3b45f46a1a87b` |
| `test-vectors/ecf-conformance/envelope-name-vectors.cbor` | — | `346f33526860339a78f4fa45530ae4218205d983f8138c1404c64863a1d3ea90` |
| `test-vectors/ecf-conformance/envelope-name-vectors.diag` | — | `9eda4f6b46a8ad4f6659a9e4ba53a92b077e71aef91df626a18e03b69627fd49` |

The digests are the pin; version headers are recorded for the reader and are not checked
(`make lint-spec-data` checks the digests). Files under `test-vectors/` are covered by `LICENSE-CODE`;
the prose documents by `LICENSE` (see `../PROVENANCE.md`).

## Known gaps in what this snapshot can hold

- **No `ecs` known-answer vectors.** Upstream publishes none: `ENTITY-CHANNEL-ECS.md` §7 states what a
  conformant `ecs` stack emits and accepts.
