"""Substrate vectors: the codec against the pinned ECF corpus, the envelope name against its rows, Ed25519 against
RFC 8032 §7.1 and §7.3's strict refusals, and the plain binding value against its known answers
(CORE-PLAIN-KAT-1 is scored from the same computation at run time)."""

import hashlib
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ecp import cbor, diag, ed25519, model, paths, plain  # noqa: E402


def _load(path):
    with open(path, "rb") as f:
        return cbor.decode(f.read())


class ECFCorpus(unittest.TestCase):
    def setUp(self):
        self.vectors = _load(paths.ECF_VECTORS)

    def test_corpus_digest_is_the_pinned_one(self):
        self.assertEqual(paths.sha256_file(paths.ECF_VECTORS).hex(),
                         "9695b1f1d939cfdfdd4297f8ad32122d424b1ec180cfae74c92d509d88f7c6dc")

    def test_artifact_reencodes_to_itself(self):
        with open(paths.ECF_VECTORS, "rb") as f:
            raw = f.read()
        self.assertEqual(cbor.encode(cbor.decode(raw)), raw)

    def test_diag_sources(self):
        # conformance-vectors.diag writes comments such as "/ f16 / f32 / f64 boundaries /": an RFC 8949 §8
        # comment ends at the next "/", so the file is not strict diagnostic notation (FINDINGS.diag F-SUB-2).
        # It is declared non-normative (Appendix E.2); the .cbor is what this suite loads. The suite records
        # that the strict parse fails, and checks the envelope-name source, which is strict, against its .cbor.
        with open(paths.ECF_VECTORS_DIAG, encoding="utf-8") as f:
            with self.assertRaises(diag.DiagError):
                diag.parse(f.read())
        with open(paths.NAME_VECTORS_DIAG, encoding="utf-8") as f:
            self.assertEqual(cbor.encode(diag.parse(f.read())), cbor.encode(_load(paths.NAME_VECTORS)))

    def test_every_vector(self):
        n = 0
        for v in self.vectors:
            vid = v["id"]
            cat = vid.split(".")[0]
            with self.subTest(vid):
                if v["kind"] == "decode_reject":
                    with self.assertRaises(cbor.CBORError):
                        cbor.decode(v["canonical"])
                    continue
                inp = v["input"]
                if cat == "content_hash":
                    got = model.content_hash(inp["type"], inp["data"], inp.get("format_code", 0))
                elif cat == "peer_id":
                    got = cbor.encode(model.peer_id_from_parts(inp["key_type"], inp["hash_type"], inp["digest"]))
                elif cat == "signature":
                    # KNOWN-DIVERGENT in the pinned corpus (its CHANGELOG, 2026-09-16): these three rows sign
                    # ECF({type, data}), not the content_hash §7.3 names. The suite signs per §7.3 on the wire;
                    # here it reproduces the artifact's bytes to show its Ed25519 agrees with them, and checks
                    # that the §7.3 message gives a different signature (FINDINGS.diag F-SUB-1).
                    e = inp["entity"]
                    ecf = cbor.encode({"type": e["type"], "data": e["data"]})
                    got = ed25519.sign(inp["seed"], ecf)
                    self.assertNotEqual(ed25519.sign(inp["seed"], model.content_hash(e["type"], e["data"])),
                                        v["canonical"])
                else:
                    got = cbor.encode(inp)
                self.assertEqual(got.hex(), v["canonical"].hex())
                n += 1
        self.assertGreater(n, 60)

    def test_peer_id_round_trip(self):
        for v in self.vectors:
            if v["id"].startswith("peer_id."):
                s = cbor.decode(v["canonical"])
                kt, ht, dg = model.decode_peer_id(s)
                self.assertEqual((kt, ht, dg), (v["input"]["key_type"], v["input"]["hash_type"], v["input"]["digest"]))

    def test_mutation_is_caught(self):
        """The comparison can fail: a one-byte change to an input changes the bytes."""
        v = [x for x in self.vectors if x["id"] == "content_hash.2"][0]
        self.assertNotEqual(model.content_hash("test/v1", {"value": 43}), v["canonical"])
        # bytewise (RFC 8949 §4.2.1) ordering would differ from length-first on a mixed-type pair
        self.assertEqual(cbor.encode({"a": 1, b"\x00\x00\x00\x00\x00": 2})[1:3], b"\x61\x61")


class StrictDecoder(unittest.TestCase):
    def nc(self, hexs):
        with self.assertRaises(cbor.NonCanonical):
            cbor.decode(bytes.fromhex(hexs))

    def test_non_canonical(self):
        self.nc("1801")          # non-minimal int
        self.nc("9f0102ff")      # indefinite array
        self.nc("fa3fc00000")    # 1.5 in f32
        self.nc("a2616201616102")  # keys out of order
        self.nc("a2616101616102")  # duplicate key
        self.nc("f7")            # undefined
        self.nc("c100")          # tag
        self.nc("62c328")        # invalid utf-8

    def test_not_well_formed(self):
        for h in ("18", "5820", "ff", "1c"):
            with self.assertRaises(cbor.CBORError):
                cbor.decode(bytes.fromhex(h))


class EnvelopeName(unittest.TestCase):
    def test_rows(self):
        self.assertEqual(paths.sha256_file(paths.NAME_VECTORS).hex(),
                         "346f33526860339a78f4fa45530ae4218205d983f8138c1404c64863a1d3ea90")
        for v in _load(paths.NAME_VECTORS):
            with self.subTest(v["id"]):
                r = v["input"]["root"]
                rh = model.content_hash(r["type"], r["data"])
                self.assertEqual(rh, v["root_hash"])
                keys = [model.content_hash(e["type"], e["data"]) for e in v["input"]["included"]]
                ordered = [cbor.decode(k) for k in cbor.key_order([cbor.encode(k) for k in keys])]
                self.assertEqual(ordered, v["included_keys"])
                self.assertEqual(model.envelope_name(rh, keys), v["name"])
                # negative: dropping a key changes the name
                if keys:
                    self.assertNotEqual(model.envelope_name(rh, keys[1:]), v["name"])


class Ed25519(unittest.TestCase):
    def test_rfc8032_7_1(self):
        with open(paths.RFC8032, encoding="utf-8") as f:
            fx = diag.parse(f.read())
        with open(paths.RFC8032_CBOR, "rb") as f:
            self.assertEqual(cbor.encode(fx), f.read())
        for t in fx["vectors"]:
            with self.subTest(t["test"]):
                self.assertEqual(ed25519.public_key(t["secret_key"]), t["public_key"])
                self.assertEqual(ed25519.sign(t["secret_key"], t["message"]), t["signature"])
                self.assertTrue(ed25519.verify(t["public_key"], t["message"], t["signature"]))
                bad = bytearray(t["signature"])
                bad[0] ^= 1
                self.assertFalse(ed25519.verify(t["public_key"], t["message"], bytes(bad)))
                self.assertFalse(ed25519.verify(t["public_key"], t["message"] + b"x", t["signature"]))

    def test_strict_refusals(self):
        sk = bytes(32)
        pk = ed25519.public_key(sk)
        m = b"m"
        sig = ed25519.sign(sk, m)
        s = int.from_bytes(sig[32:], "little")
        self.assertFalse(ed25519.verify(pk, m, sig[:32] + (s + ed25519.L).to_bytes(32, "little")))  # S >= L
        ident = (1).to_bytes(32, "little")  # (0, 1): small order
        self.assertFalse(ed25519.verify(ident, m, sig))
        self.assertFalse(ed25519.verify(pk, m, ident + sig[32:]))
        noncanon_y = (ed25519.p + 1).to_bytes(32, "little")  # y >= p
        self.assertFalse(ed25519.verify(noncanon_y, m, sig))


class PlainKAT(unittest.TestCase):
    def test_vectors(self):
        self.assertEqual(paths.sha256_file(paths.PLAIN_VECTORS).hex(),
                         "7dc8943c23e942eb35e7eba1e9281e4ca428125c50722de2012212be0e1dea1e")
        res = plain.kat()
        self.assertTrue(res["pass"], res)
        self.assertTrue(res["control_differed"], res)


class Diag(unittest.TestCase):
    def test_round_trip(self):
        v = {"a": [1, -2, 1.5, h] if (h := b"\x00\xff") else None, "b": {b"\x01": "x\"y"}, "c": None,
             "d": True, "e": float("inf")}
        self.assertEqual(cbor.encode(diag.parse(diag.emit(v))), cbor.encode(v))
        self.assertEqual(diag.parse("/c/ {\"k\": h'00 01' # x\n}"), {"k": b"\x00\x01"})


if __name__ == "__main__":
    unittest.main()
