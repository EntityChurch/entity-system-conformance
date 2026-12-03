# SNAPSHOT `entity-core-protocol/v0.8.4`

**Taken:** 2026-12-03 · **Source:** `entity-core-protocol` `specs/`, the whole tree, copied unchanged
from the `0.8.4` release text (exported from the commit, not from a worktree; the file set is the same as
`v0.8.3.41`'s). `ENTITY-CORE-PROTOCOL.md` at this text has the sha256 below, which is the digest the
release names.

**This is a pin, not a track.** Nothing here is edited, and nothing is re-synced in place. When upstream
moves, a new version directory is taken and the pin moves to it; an older copy stays only while something
in this repository still reads it (`spec-data/README.md`, rule 2).

**Why this one:** `0.8.4` is the released number. Its normative text is the `0.8.3.42` revision plus one
amendment folded under the same number before release: before a session is established, a responder
answers only the session's first `authenticate` (§4.2), and a session whose `authenticate` it refused MUST
end within a finite time it declares. Four files moved against the earlier take: the core, and the three
channel documents (`ecs` 1.2, `plain` 1.5, `tls13` 1.3). No vector file moved.

**An earlier take was removed.** A text carrying the same `0.8.4` header was taken on 2026-12-02, before
the amendment was folded. It was not the released text, nothing here reads it any longer, and it is no
longer carried; this directory is the only `0.8.4` text in this repository.

| File | Version header | sha256 |
|---|---|---|
| `channels/ENTITY-CHANNEL-ECS.md` | 1.2 | `f29db13305b8e3495d5fb85f123cf52bac7367d37ab850f332e6f7b4a1635516` |
| `channels/ENTITY-CHANNEL-PLAIN.md` | 1.5 | `d0413876ff7ff440abdf2559834864aca3b0fbec0a37b0d84b50a827d9230bc4` |
| `channels/ENTITY-CHANNEL-TLS13.md` | 1.3 | `3b2cf07b5215aa664338ce8249a1b71d6f2197e263244a863e4c6075286c1e7f` |
| `ENTITY-CBOR-ENCODING.md` | 1.18 | `f9f9d1b15bc61752d7f1f39f8e5ea6379439dc1a42a9dba07b05edc9996da55e` |
| `ENTITY-CORE-PROTOCOL.md` | 0.8.4 | `79f84bb1b76d3e05dfbba9690b745bda845f9965eab1fa6cb2d9e35157548668` |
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
