"""Where the pinned inputs are. The suite reads only these (and its own tree)."""

import hashlib
import os

SUITE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO = os.path.dirname(os.path.dirname(SUITE))
SPEC_VERSION = "0.8.4.18"
SPEC_DIR = os.path.join(REPO, "spec-data", "entity-core-protocol", "v" + SPEC_VERSION)
CORE_SPEC = os.path.join(SPEC_DIR, "ENTITY-CORE-PROTOCOL.md")
CORE_SPEC_SHA256 = "968d25c567ac1678facc657031c5e717407d0a5534a27803a2c4d727b3c96cb2"  # the check-set header's pin
CHECK_SET = os.path.join(REPO, "checkset", "entity-core-protocol", "CHECK-SET-ENTITY-CORE-PROTOCOL.md")
CHECK_SET_VERSION = "0.11"
ECF_VECTORS = os.path.join(SPEC_DIR, "test-vectors", "ecf-conformance", "conformance-vectors.cbor")
ECF_VECTORS_DIAG = os.path.join(SPEC_DIR, "test-vectors", "ecf-conformance", "conformance-vectors.diag")
NAME_VECTORS = os.path.join(SPEC_DIR, "test-vectors", "ecf-conformance", "envelope-name-vectors.cbor")
NAME_VECTORS_DIAG = os.path.join(SPEC_DIR, "test-vectors", "ecf-conformance", "envelope-name-vectors.diag")
PLAIN_VECTORS = os.path.join(SPEC_DIR, "test-vectors", "channel-bindings", "plain-binding-vectors.json")
RFC8032 = os.path.join(REPO, "fixtures", "rfc8032-7.1.diag")
RFC8032_CBOR = os.path.join(REPO, "fixtures", "rfc8032-7.1.cbor")


def check_set_header():
    """(version, sha256 hex of the core text it reads), from the check-set document's own header."""
    import re
    with open(CHECK_SET, encoding="utf-8") as f:
        head = f.read(2000)
    v = re.search(r"\*\*Version\*\*: ([0-9.]+)", head)
    d = re.search(r"sha256\s+`([0-9a-f]{64})`", head)
    return (v.group(1) if v else None), (d.group(1) if d else None)


def sha256_file(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).digest()


def source_digest():
    """sha256 over the suite's own source (*.py under ecp/, run.py), in sorted path order."""
    h = hashlib.sha256()
    files = [os.path.join(SUITE, "run.py")]
    for dp, _, fns in os.walk(os.path.join(SUITE, "ecp")):
        files += [os.path.join(dp, f) for f in fns if f.endswith(".py")]
    for f in sorted(files):
        h.update(os.path.relpath(f, SUITE).encode() + b"\0")
        with open(f, "rb") as fh:
            h.update(hashlib.sha256(fh.read()).digest())
    return h.digest()
