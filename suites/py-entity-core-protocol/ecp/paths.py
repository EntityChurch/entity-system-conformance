"""Where the pinned inputs are. The suite reads only these (and its own tree)."""

import hashlib
import os

SUITE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO = os.path.dirname(os.path.dirname(SUITE))
SPEC_VERSION = "0.8.3.41"
SPEC_DIR = os.path.join(REPO, "spec-data", "entity-core-protocol", "v" + SPEC_VERSION)
CORE_SPEC = os.path.join(SPEC_DIR, "ENTITY-CORE-PROTOCOL.md")
CORE_SPEC_SHA256 = "054e124457022771a03000c8271c4e2eb918b9522f3b5e89c2d288c52e6bfbbc"  # the check-set header's pin
CHECK_SET = os.path.join(REPO, "checkset", "entity-core-protocol", "CHECK-SET-ENTITY-CORE-PROTOCOL.md")
CHECK_SET_VERSION = "0.4"
ECF_VECTORS = os.path.join(SPEC_DIR, "test-vectors", "ecf-conformance", "conformance-vectors.cbor")
ECF_VECTORS_DIAG = os.path.join(SPEC_DIR, "test-vectors", "ecf-conformance", "conformance-vectors.diag")
NAME_VECTORS = os.path.join(SPEC_DIR, "test-vectors", "ecf-conformance", "envelope-name-vectors.cbor")
NAME_VECTORS_DIAG = os.path.join(SPEC_DIR, "test-vectors", "ecf-conformance", "envelope-name-vectors.diag")
PLAIN_VECTORS = os.path.join(SPEC_DIR, "test-vectors", "channel-bindings", "plain-binding-vectors.json")
RFC8032 = os.path.join(REPO, "fixtures", "rfc8032-7.1.diag")
RFC8032_CBOR = os.path.join(REPO, "fixtures", "rfc8032-7.1.cbor")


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
