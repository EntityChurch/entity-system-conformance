# SNAPSHOT `entity-core-protocol/v0.8.4.18`

**Taken:** 2026-12-21 · **Source:** `entity-core-protocol` `specs/`, the whole tree, copied unchanged (exported from
the commit, not from a worktree). `ENTITY-CORE-PROTOCOL.md` at this text is **0.8.4.18**, and the conformance-suite
document it makes binding, `ENTITY-CORE-CONFORMANCE-SUITE.md`, is **1.4**.

**This is a pin, not a track.** Nothing here is edited, and nothing is re-synced in place. When upstream moves, a new
version directory is taken and the pin moves to it; an older copy stays only while something in this repository still
reads it (`spec-data/README.md`, rule 2).

**Why this one:** it is the text the reference implementations build to as of this date. Against `v0.8.4.15`, one file
moved: `ENTITY-CORE-PROTOCOL.md` folds three proposals. At 0.8.4.16 a grant grants what each of its entries grants: the
entry that authorizes an access is the first that admits it, and a handler reads an entry's terms so that delegation
cannot widen them (§3.6, §5.2). At 0.8.4.17, wording only: a key pair's form is its key type's (§1.2a, §1.4, §1.5,
§8.1). At 0.8.4.18 a mint at a caller's request is judged as a delegation from the presented capability, and what is
minted carries the delegation restrictions that remain (§4.4, §5.7 `mint_caveats`, §6.2 rule 4). Every other file is
byte-identical.

| File | Version header | sha256 |
|---|---|---|
| `channels/ENTITY-CHANNEL-ECS.md` | 1.3 | `19fb5db2fa7f2343c8dc5c017eacdc2d69f077325c1e9d2f3f59a65d1e07a647` |
| `channels/ENTITY-CHANNEL-PLAIN.md` | 1.7 | `c60f2588e514ffe2c47286019067d5abd2fa99ad0d4879f7bae41585346d7224` |
| `channels/ENTITY-CHANNEL-TLS13.md` | 1.3 | `3b2cf07b5215aa664338ce8249a1b71d6f2197e263244a863e4c6075286c1e7f` |
| `ENTITY-CBOR-ENCODING.md` | 1.18 | `16107fd79dd7c21f47f81e729f38cd18a9add171d2ebe83a9001983f99c05f0b` |
| `ENTITY-CORE-CONFORMANCE-SUITE.md` | 1.4 | `002d6fe1e14eebc144bc75251fadc4e063fa5d1f85a153f7de4b970dcba544ef` |
| `ENTITY-CORE-PROTOCOL.md` | 0.8.4.18 | `968d25c567ac1678facc657031c5e717407d0a5534a27803a2c4d727b3c96cb2` |
| `ENTITY-NATIVE-TYPE-SYSTEM.md` | 4.15 | `e91e96a0cc8f3f0355f935c86b7ab7424c158abb053f21308e4da8467a476acc` |
| `test-vectors/channel-bindings/CHANGELOG.md` | — | `5725e6caf64cbda4582727ae9d4781980db5b4cd41540d7458a9c2f3c227a10d` |
| `test-vectors/channel-bindings/ecs-session-vectors.json` | — | `9039a18e24a9e549966259c2d77cefcb524b0782b0427bb8c3f8a20d028bf3a6` |
| `test-vectors/channel-bindings/plain-binding-vectors.json` | — | `7dc8943c23e942eb35e7eba1e9281e4ca428125c50722de2012212be0e1dea1e` |
| `test-vectors/channel-bindings/README.md` | — | `b10910cbc2b4ad84541ecd85f5527259e500dde1f25e6f7c376f953ddd343469` |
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
