"""Offline checks of the instrument: IMPLEMENTS matches the registry, every id is one the check set defines,
the transport parser flags CORE-TRANSPORT-MALFORMED-1's inputs, the first-frame judges fail their mutations,
and the invocation contract refuses to run without a posture."""

import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ecp import model, paths, plain, runner, session as S  # noqa: E402
from ecp import items as I  # noqa: E402
from ecp.items import s31  # noqa: E402


class Registry(unittest.TestCase):
    def test_implements_file_is_the_registry(self):
        with open(os.path.join(paths.SUITE, "IMPLEMENTS"), encoding="utf-8") as f:
            listed = [ln.strip() for ln in f if ln.strip() and not ln.startswith("#")]
        self.assertEqual(listed, runner.implemented())

    def test_every_id_is_a_check_set_heading(self):
        with open(paths.CHECK_SET, encoding="utf-8") as f:
            text = f.read()
        headings = set(re.findall(r"^#### `(CORE-[A-Z0-9-]+)`", text, re.M))
        # the section each item is registered under is the `### 3.N` heading it sits beneath in the document
        home, sec = {}, None
        for ln in text.splitlines():
            m = re.match(r"^### (3\.\d+) ", ln)
            if m:
                sec = m.group(1)
            m = re.match(r"^#### `(CORE-[A-Z0-9-]+)`", ln)
            if m:
                home.setdefault(m.group(1), sec)
        for r in I.REGISTRY:
            self.assertIn(r["id"], headings)
            self.assertEqual(r["section"], home[r["id"]], r["id"])

    def test_oracle_check_is_copied_from_the_item(self):
        with open(paths.CHECK_SET, encoding="utf-8") as f:
            text = f.read()
        text = text.split("\n## 4. ")[0]
        for r in I.REGISTRY:
            cited = []
            # every entry under the id (an arm may be written as an entry of its own): the union of their names
            for m in re.finditer(r"^#### `%s`" % re.escape(r["id"]), text, re.M):
                block = text[m.start():]
                block = block[:block.index("\n#### ", 5)] if "\n#### " in block[5:] else block
                row = [ln for ln in block.splitlines() if ln.startswith("| oracle_check |")][0]
                field = row[len("| oracle_check |"):].strip()
                if re.match(r"`?none\b", field):
                    continue      # `none`, then commentary naming a check that is NOT the item's (the row says so)
                cited += [x for x in re.findall(r"`([a-z_]+/[A-Za-z0-9_{}]+)`", field) if x not in cited]
            ours = [x.strip() for x in r["oracle_check"].split(",")]
            self.assertEqual(ours, cited or ["none"], r["id"])


class Transport(unittest.TestCase):
    def test_parser_flags_malformed(self):
        for t in (0x00, 0x03, 0x04, 0x7F, 0xFF):
            self.assertTrue(s31._parser_flags(plain.message(t)))
        self.assertTrue(s31._parser_flags(plain.message(plain.CLOSE, b"\x00")))
        self.assertTrue(s31._parser_flags(b"\x00\x00"))
        self.assertFalse(s31._parser_flags(plain.message(plain.DATA, b"\x00\x00\x00\x00")))

    def test_data_split(self):
        b = plain.data_messages(bytes(70000))
        self.assertEqual(b[:3], b"\xff\xff\x01")


class FirstFrameJudges(unittest.TestCase):
    def frame(self):
        ident = model.Identity(bytes(32))
        binding = bytes(range(32))
        hello = model.entity(S.HELLO, {"peer_id": ident.peer_id, "protocols": [S.PROTOCOL], "timestamp": 1})
        proof = model.entity(S.PROOF, {"role": "responder", "peer_id": ident.peer_id, "binding": binding,
                                       "channel": "plain", "declarations": hello["content_hash"]})
        env = model.make_envelope(hello, [ident.peer, proof, ident.signature_entity(proof["content_hash"])])
        return env, binding, ident

    def test_a_self_built_frame_passes_and_mutations_fail(self):
        env, b, ident = self.frame()
        j = S.judge_first_frame(env, b, "plain", ident.peer_id)
        self.assertTrue(all(v[0] for v in j.values()), j)
        m = S.deep(env)
        S.the_proof(m)["data"]["role"] = "initiator"
        self.assertFalse(S.j_role(m)[0])
        self.assertFalse(S.j_binding(env, bytes(32))[0])
        self.assertFalse(S.j_identity(env, model.Identity(b"\x01" * 32).peer_id)[0])


class ChainReading(unittest.TestCase):
    """The suite's own §5.6 / §1.5 reading, used only for setup checks, can be made to fail."""

    def test_attenuation(self):
        from ecp import chain
        p = model.Identity(bytes(32)).peer_id
        q = model.Identity(b"\x01" * 32).peer_id
        parent = {"grants": [{"handlers": {"include": ["*"]}, "resources": {"include": ["*"]},
                              "operations": {"include": ["*"]}}]}
        inside = {"grants": [{"handlers": {"include": ["system/tree"]}, "resources": {"include": ["/%s/system/type/*" % p]},
                              "operations": {"include": ["get"]}}]}
        foreign = {"grants": [{"handlers": {"include": ["system/tree"]}, "resources": {"include": ["/%s/x/*" % q]},
                               "operations": {"include": ["get"]}}]}
        self.assertTrue(chain.attenuated(inside, parent, p, q, p))
        self.assertFalse(chain.attenuated(foreign, parent, p, q, p))     # parent's bare * is /{p}/* (§5.5a)
        peers_q = {"grants": [dict(inside["grants"][0], peers={"include": [p, q]})]}
        self.assertFalse(chain.attenuated(peers_q, parent, p, q, p))     # parent's peers default {include: [p]}
        self.assertFalse(chain.attenuated(dict(inside, expires_at=None), dict(parent, expires_at=5), p, q, p))

    def test_reserved_key_type_is_not_a_peer_id(self):
        d = bytes(32)
        self.assertTrue(model.is_canonical_peer_id(model.b58encode(b"\x01\x00" + d)))
        self.assertFalse(model.is_canonical_peer_id(model.b58encode(b"\x04\x00" + d)))
        self.assertTrue(model.is_canonical_peer_id(model.b58encode(b"\x03\x01" + d)))
        self.assertTrue(model.is_canonical_peer_id(model.b58encode(b"\xfe\x01\x01" + d)))
        self.assertFalse(model.is_canonical_peer_id(model.b58encode(b"\x01\x01" + d)))


class Contract(unittest.TestCase):
    def test_no_posture_exits_2(self):
        self.assertEqual(runner.main(["-addr", "127.0.0.1:1", "-channel", "plain", "-profile", "core",
                                      "-out", "/tmp/x"]), 2)

    def test_ecs_exits_2(self):
        self.assertEqual(runner.main(["-addr", "127.0.0.1:1", "-channel", "ecs", "-profile", "core",
                                      "-posture", "/dev/null", "-out", "/tmp/x"]), 2)

    def test_double_dash_flags(self):
        o = runner.parse_args(["--addr", "h:1", "-items=CORE-PLAIN-KAT-1", "--list-items"])
        self.assertEqual(o["addr"], "h:1")
        self.assertTrue(o["list-items"])


class StrictConstructions(unittest.TestCase):
    """CORE-SIGNATURE-STRICT-1's cases, judged by the suite's own §7.3 verifier: each refused case is refused and
    (mo) verifies; and each refused case is refused for the rule it names, not by the equation failing — the
    cofactorless equation (lenient decoding, s reduced mod L) holds for every case but (npa), (npr), (mr), (cf),
    and (mr), (cf) satisfy the cofactored one, so a verifier lenient on exactly that rule would accept them."""

    def test_arms(self):
        import secrets
        from ecp import ed25519 as E
        from ecp.items import s310
        Sx = model.Identity(secrets.token_bytes(32))
        M = model.content_hash("test/x", {"n": 1})
        self.assertTrue(E.verify(Sx.public, M, Sx.sign_hash(M)))
        B0, Bm = s310._strict_parts(None, None)
        cases = s310._strict_cases(Sx, B0, Bm)
        self.assertEqual([c[0] for c in cases],
                         ["sl", "id", "nca", "npa", "a8", "as", "rs", "ncr", "npr", "mr", "cf", "mo"])
        equation_fails = {"npa": None, "npr": None, "mr": 8, "cf": 8}
        for name, K, served in cases:
            for _ in range(3):         # fresh randomness each time
                sg = K.fn(M)
                self.assertEqual(E.verify(K.public, M, sg), served, name)
                if name in equation_fails:
                    self.assertFalse(E.equation_holds(K.public, M, sg), name)
                    if equation_fails[name]:
                        self.assertTrue(E.equation_holds(K.public, M, sg, cofactor=8), name)
                else:
                    self.assertTrue(E.equation_holds(K.public, M, sg), name)


class ControlRule(unittest.TestCase):
    """Contract rules 4 and 7: an arm's PASS stands only if its own control, or else the item's, discriminated."""

    def run_with(self, res):
        return runner.run_item(None, {"id": "CORE-X-1", "oracle_check": "none", "peer_attributable": True,
                                      "fn": lambda ctx: res})

    def test_arm_pass_under_a_same_control_is_inconclusive_whatever_the_item(self):
        out = self.run_with(I.Result("FAIL", "m", {}, I.ctl(True, False, {}), {"a": "PASS", "b": "FAIL"}))
        self.assertEqual(out["arms"], {"a": "inconclusive", "b": "FAIL"})

    def test_arm_with_its_own_discriminating_control_stands(self):
        out = self.run_with(I.Result("FAIL", "m", {}, I.ctl(True, False, {}), {"a": "PASS", "b": "FAIL"},
                                     arm_controls={"a": "differed", "b": "same"}))
        self.assertEqual(out["arms"], {"a": "PASS", "b": "FAIL"})
        self.assertEqual(out["arm_controls"], {"a": "differed", "b": "same"})

    def test_arm_with_its_own_same_control_is_inconclusive(self):
        out = self.run_with(I.Result("PASS", "m", {}, I.ctl(True, True, {}), {"a": "PASS"}, arm_controls={"a": "same"}))
        self.assertEqual(out["arms"], {"a": "inconclusive"})


if __name__ == "__main__":
    unittest.main()
