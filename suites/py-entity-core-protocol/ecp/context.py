"""The run context: the peer under test, the suite's identities, and every channel opened (for the
transport-form observation, CORE-TRANSPORT-SENT-FORM-1)."""

import hashlib

from . import model


class Ctx:
    def __init__(self, addr, posture):
        self.addr = addr
        self.posture = posture
        self.peer_id = None          # learnt on the run's discovery dial (§4.7 trust on first use)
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
