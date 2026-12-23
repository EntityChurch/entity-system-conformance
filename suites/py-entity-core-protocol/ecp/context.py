"""The run context: the peer under test, the suite's identities, and every channel opened (for the
transport-form observation, CORE-TRANSPORT-SENT-FORM-1)."""

import hashlib

from . import model


def declared_peer_id(posture):
    """The peer_id the run declares for the peer under test, or None: §7.4 over the Ed25519 key whose seed the posture
    record carries as `co_signing_seam` (postures/README.md)."""
    seam = (posture or {}).get("co_signing_seam")
    if isinstance(seam, dict) and seam.get("kind") == "k" and isinstance(seam.get("seed"), bytes) \
            and len(seam["seed"]) == 32:
        from . import ed25519
        return model.derive_peer_id(ed25519.public_key(seam["seed"]), 1)
    return None


class Ctx:
    def __init__(self, addr, posture):
        self.addr = addr
        self.posture = posture
        self.peer_id = None          # learnt on the run's discovery dial (§4.7 trust on first use)
        # The peer the run DECLARES it dials (check set §3.2, *The peer dialed*): derived (§7.4) from the identity key
        # the posture record says the peer was launched with. None when the run declares none.
        self.declared_peer_id = declared_peer_id(posture)
        self.channels = []
        self.channel = "plain"       # the binding sessions are opened over: -channel plain | ecs
        # Fixed, run-independent seeds so a verdict's inputs are reproducible; distinct roles.
        self.ident = model.Identity(hashlib.sha256(b"py-entity-core-protocol/identity/1").digest())
        self.ident2 = model.Identity(hashlib.sha256(b"py-entity-core-protocol/identity/2").digest())
        self.ident3 = model.Identity(hashlib.sha256(b"py-entity-core-protocol/identity/3").digest())
        # D of check-set §3.9: an identity that is never an author and never authenticates
        self.ident4 = model.Identity(hashlib.sha256(b"py-entity-core-protocol/identity/4").digest())
        self.notes = []
        self.partner = None          # UP.diag `partner`: an existing peer p can dial (tools/peer-run.py partner)
