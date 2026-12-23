"""Substrate vectors: the codec against the pinned ECF corpus, the envelope name against its rows, Ed25519 against
RFC 8032 §7.1 and §7.3's strict refusals, and the plain binding value against its known answers
(CORE-PLAIN-KAT-1 is scored from the same computation at run time)."""

import hashlib
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ecp import cbor, chachapoly, diag, ecs, ed25519, mlkem, model, paths, plain, x25519  # noqa: E402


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


H = bytes.fromhex


class X25519(unittest.TestCase):
    """RFC 7748 §5.2 and §6.1."""

    def test_rfc7748_5_2(self):
        for k, u, out in (("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
                           "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
                           "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"),
                          ("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d",
                           "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493",
                           "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957")):
            self.assertEqual(x25519.x25519(H(k), H(u)).hex(), out)
        self.assertEqual(x25519.x25519(x25519.BASE, x25519.BASE).hex(),
                         "422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079")

    def test_rfc7748_6_1(self):
        a = H("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
        b = H("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
        self.assertEqual(x25519.public(a).hex(), "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
        self.assertEqual(x25519.public(b).hex(), "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
        k = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
        self.assertEqual(x25519.x25519(a, x25519.public(b)).hex(), k)
        self.assertEqual(x25519.x25519(b, x25519.public(a)).hex(), k)


class ChaChaPoly(unittest.TestCase):
    """RFC 8439 §2.8.2, and the negative control: one flipped bit of the tag or the AAD is refused."""
    PT = (b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, "
          b"sunscreen would be it.")
    KEY, NONCE, AAD = bytes(range(0x80, 0xA0)), H("070000004041424344454647"), H("50515253c0c1c2c3c4c5c6c7")

    def test_rfc8439_2_8_2(self):
        sealed = chachapoly.seal(self.KEY, self.NONCE, self.PT, self.AAD)
        self.assertEqual(sealed[:16].hex(), "d31a8d34648e60db7b86afbc53ef7ec2")
        self.assertEqual(sealed[-18:-16].hex(), "6116")
        self.assertEqual(sealed[-16:].hex(), "1ae10b594f09e26a7e902ecbd0600691")
        self.assertEqual(chachapoly.open_(self.KEY, self.NONCE, sealed, self.AAD), self.PT)

    def test_tamper_refused(self):
        sealed = chachapoly.seal(self.KEY, self.NONCE, self.PT, self.AAD)
        with self.assertRaises(chachapoly.TagError):
            chachapoly.open_(self.KEY, self.NONCE, sealed[:-1] + bytes([sealed[-1] ^ 1]), self.AAD)
        with self.assertRaises(chachapoly.TagError):
            chachapoly.open_(self.KEY, self.NONCE, sealed, b"Q" + self.AAD[1:])


class MLKEM768(unittest.TestCase):
    """FIPS 203 against a subset of NIST's ACVP vectors (tests/vectors/mlkem768-acvp.diag)."""

    @classmethod
    def setUpClass(cls):
        with open(os.path.join(os.path.dirname(__file__), "vectors", "mlkem768-acvp.diag"), encoding="utf-8") as f:
            cls.v = diag.parse(f.read())

    def test_keygen(self):
        for t in self.v["keyGen"]:
            ek, dk = mlkem.keygen(t["d"], t["z"])
            self.assertEqual((hashlib.sha256(ek).digest(), hashlib.sha256(dk).digest()), (t["ek_sha256"], t["dk_sha256"]))

    def test_encaps(self):
        for t in self.v["encapsulation"]:
            k, c = mlkem.encaps(t["ek"], t["m"])
            self.assertEqual((k, hashlib.sha256(c).digest()), (t["k"], t["c_sha256"]))

    def test_decaps(self):
        for t in self.v["decapsulation"]:
            self.assertEqual(mlkem.decaps(t["dk"], t["c"]), t["k"], t["reason"])

    def test_ek_check(self):
        for t in self.v["encapsulationKeyCheck"]:
            self.assertEqual(mlkem.ek_check(t["ek"]), t["passed"], t["reason"])


class NoiseNNhfs(unittest.TestCase):
    """The ecs exchange against a responder written here from the binding's §2 (test-only), and its lengths."""

    def _respond(self, prologue, m1):
        sym = ecs.Symmetric(ecs.SUITE)
        sym.mix_hash(prologue)
        ie, ek = m1[:32], m1[32:]
        sym.mix_hash(ie)
        sym.decrypt_and_hash(ek)
        sym.decrypt_and_hash(b"")
        self.assertTrue(mlkem.ek_check(ek))
        e = os.urandom(32)
        re = x25519.public(e)
        sym.mix_hash(re)
        sym.mix_key(x25519.x25519(e, ie))
        ss, ct = mlkem.encaps(ek)
        c = sym.encrypt_and_hash(ct)
        sym.mix_key(ss)
        m2 = re + c + sym.encrypt_and_hash(b"")
        i_to_r, r_to_i = sym.split()                  # Split(): the first key is the initiator's sending key
        return m2, sym.h, i_to_r, r_to_i

    def test_handshake_and_transport(self):
        prologue = ecs.PROLOGUE + ecs.offer_bytes([ecs.SUITE])
        hs = ecs.Initiator(prologue)
        m1 = hs.m1()
        self.assertEqual(len(m1), 1216)
        m2, h_r, r_from_i, r_to_i = self._respond(prologue, m1)
        self.assertEqual(len(m2), 1152)
        h_i, send, recv = hs.read_m2(m2)
        self.assertEqual(h_i, h_r)
        c = send.seal(b"\x01hello")
        self.assertEqual(r_from_i.open(c), b"\x01hello")
        self.assertEqual(recv.open(r_to_i.seal(b"\x02")), b"\x02")

    def test_altered_prologue_fails_m2(self):
        prologue = ecs.PROLOGUE + ecs.offer_bytes([ecs.SUITE])
        hs = ecs.Initiator(prologue)
        m2 = self._respond(prologue + b"\x01", hs.m1())[0]
        with self.assertRaises(ecs.HandshakeFailed):
            hs.read_m2(m2)
