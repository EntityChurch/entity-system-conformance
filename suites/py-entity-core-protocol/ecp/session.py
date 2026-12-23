"""The session, as the initiator (ENTITY-CORE-PROTOCOL.md 0.8.4 §4.1, §4.4, §4.6, §4.7), over `plain`.

Builds the honest authenticate A0 (check-set §3.2 head), authored requests (check-set §2: author, capability,
audience, a signature over the root, and expires_at over a binding that is not secure), and judges the
responder's first frame and every response (§3.3).
"""

import copy
import secrets
import time
import uuid

from . import cbor, ecs, model, plain

HELLO = "system/protocol/connect/hello"
PROOF = "system/protocol/connect/session-proof"
AUTH = "system/protocol/connect/authenticate"
EXECUTE = "system/protocol/execute"
RESPONSE = "system/protocol/execute/response"
CONNECT = "system/protocol/connect"
PROTOCOL = "entity-core/1.0"  # §8.4

# Declared timeouts (README): every wait in the suite is one of these.
T_CONNECT = 5.0      # TCP connect
T_FIRST = 5.0        # the responder's first frame after the opening
T_RESPONSE = 5.0     # a response to a request
W_CLOSE = 3.0        # "closed with no byte": the window W after the drive
T_PROBE = 2.0        # the probe sent after W, waiting for an answer


def now_ms():
    return int(time.time() * 1000)


def new_request_id():
    return str(uuid.uuid4())


def empty_params():
    """§3.2 empty-params shape: a primitive/any entity whose data is the empty map."""
    return model.entity("primitive/any", {})


# ---------------------------------------------------------------- frames

def encode_env(env):
    return cbor.encode(env)


def decode_frame(fb):
    """(env or None, violations, error)."""
    try:
        v, viol = cbor.decode_report(fb)
    except cbor.CBORError as e:
        return None, [], str(e)
    return v, viol, None


# ---------------------------------------------------------------- first-frame judgement (pure functions)

def _proofs(env):
    inc = env.get("included") if isinstance(env, dict) else None
    if not isinstance(inc, dict):
        return []
    return [(k, e) for k, e in inc.items() if isinstance(e, dict) and e.get("type") == PROOF]


def the_proof(env):
    ps = _proofs(env)
    return ps[0][1] if ps else None


def j_root(env):
    """CORE-FIRSTFRAME-ROOT-1."""
    if not isinstance(env, dict) or not isinstance(env.get("root"), dict):
        return False, "frame is not an envelope with a root"
    t = env["root"].get("type")
    if t != HELLO:
        return False, "root type %r" % (t,)
    inc = env.get("included") or {}
    types = [e.get("type") for e in inc.values() if isinstance(e, dict)]
    for need in ("system/peer", PROOF, "system/signature"):
        if need not in types:
            return False, "included lacks %s" % need
    return True, "root is hello; included carries system/peer, session-proof, signature"


def _is_uint(x):
    return isinstance(x, int) and not isinstance(x, bool) and x >= 0


def _is_text_list(x):
    return isinstance(x, list) and all(isinstance(s, str) for s in x)


def j_hello_members(env):
    """CORE-FIRSTFRAME-HELLO-MEMBERS-1."""
    d = env.get("root", {}).get("data")
    if not isinstance(d, dict):
        return False, "hello data is not a map"
    errs = []
    if not isinstance(d.get("peer_id"), str):
        errs.append("peer_id absent or not text")
    if "protocols" not in d or not _is_text_list(d["protocols"]):
        errs.append("protocols absent or not an array of text")
    if "timestamp" not in d or not _is_uint(d["timestamp"]):
        errs.append("timestamp absent or not an unsigned integer")
    for k in ("hash_formats", "key_types"):
        if k in d and not _is_text_list(d[k]):
            errs.append("%s present and not an array of text" % k)
    if "skew_ms" in d and not _is_uint(d["skew_ms"]):
        errs.append("skew_ms present and not an unsigned integer")
    return (not errs), ("; ".join(errs) or "required members present, declared types")


def j_hello_peer_id(env, dialed):
    """CORE-FIRSTFRAME-HELLO-PEERID-1."""
    hp = env.get("root", {}).get("data", {}).get("peer_id")
    pr = the_proof(env)
    pp = pr.get("data", {}).get("peer_id") if pr else None
    if hp != pp:
        return False, "hello peer_id %r != proof peer_id %r" % (hp, pp)
    if dialed is not None and hp != dialed:
        return False, "hello peer_id %r != dialed %r" % (hp, dialed)
    if not model.is_canonical_peer_id(hp):
        return False, "hello peer_id %r is not canonical" % (hp,)
    return True, "equal to the proof's%s, canonical" % ("" if dialed is None else " and the dialed")


def j_floor(env):
    """CORE-FIRSTFRAME-FLOOR-1."""
    ents = [("root", env.get("root"))] + [(k, e) for k, e in (env.get("included") or {}).items()]
    for k, e in ents:
        if not isinstance(e, dict):
            return False, "non-entity under %r" % (k,)
        h = e.get("content_hash")
        if model.hash_format(h) != 0 or (k != "root" and model.hash_format(k) != 0):
            return False, "format code not 0x00 at %s" % (k if k == "root" else k.hex())
        if not model.hash_binds(e):
            return False, "content_hash does not bind at %s" % (k if k == "root" else k.hex())
        if k != "root" and k != h:
            return False, "included key != content_hash at %s" % k.hex()
    return True, "every hash 0x00 and binding under ECFv1-SHA-256"


def j_proof_unique(env):
    n = len(_proofs(env))
    return n == 1, "%d session-proof entities" % n


def find_identity(env, peer_id):
    """§4.7's three clauses held by ONE system/peer candidate. Returns the candidate entity or None."""
    pr = the_proof(env)
    if pr is None:
        return None
    inc = env.get("included") or {}
    for k, e in inc.items():
        if not isinstance(e, dict) or e.get("type") != "system/peer":
            continue
        d = e.get("data")
        if not isinstance(d, dict) or set(d.keys()) != {"public_key", "key_type"}:
            continue
        if e.get("content_hash") != model.content_hash("system/peer", d) or k != e.get("content_hash"):
            continue
        if model.peer_id_of(d) != peer_id or d.get("key_type") != "ed25519":
            continue
        if model.signature_verifies(pr["content_hash"], e["content_hash"], e, inc):
            return e
    return None


def j_identity(env, dialed):
    """CORE-PROOF-RESPONDER-IDENTITY-1."""
    pr = the_proof(env)
    if pr is None:
        return False, "no proof"
    pp = pr.get("data", {}).get("peer_id")
    if dialed is not None and pp != dialed:
        return False, "proof peer_id %r != dialed %r" % (pp, dialed)
    if not model.hash_binds(pr):
        return False, "proof content_hash does not bind"
    c = find_identity(env, pp)
    if c is None:
        return False, "no single system/peer candidate derives the peer_id and verifies the proof signature"
    return True, "one candidate derives the peer_id and its signature over the proof verifies"


def j_role(env):
    pr = the_proof(env)
    r = pr.get("data", {}).get("role") if pr else None
    return r == "responder", "role %r" % (r,)


def j_binding(env, binding):
    pr = the_proof(env)
    b = pr.get("data", {}).get("binding") if pr else None
    return b == binding, "proof binding %s; computed %s" % (b.hex() if isinstance(b, bytes) else repr(b),
                                                              binding.hex() if binding else None)


def j_channel(env, channel):
    pr = the_proof(env)
    d = pr.get("data", {}) if pr else {}
    if "channel" not in d:
        return False, "channel absent"
    return d["channel"] == channel, "channel %r" % (d["channel"],)


def j_declarations(env):
    pr = the_proof(env)
    d = pr.get("data", {}) if pr else {}
    r = env.get("root", {})
    if "declarations" not in d:
        return False, "declarations absent"
    want = model.content_hash(r.get("type"), r.get("data"))
    return d["declarations"] == want, "declarations %s; hello hash %s" % (
        d["declarations"].hex() if isinstance(d["declarations"], bytes) else repr(d["declarations"]), want.hex())


def judge_first_frame(env, binding, channel, dialed):
    """All §4.7 initiator checks, each separately (the order is §4.7's)."""
    out = {}
    out["root"] = j_root(env)
    if not out["root"][0] and not (isinstance(env, dict) and isinstance(env.get("root"), dict)):
        return out
    out["proof_unique"] = j_proof_unique(env)
    out["identity"] = j_identity(env, dialed)
    out["role"] = j_role(env)
    out["binding"] = j_binding(env, binding)
    out["channel"] = j_channel(env, channel)
    out["declarations"] = j_declarations(env)
    out["hello_peer_id"] = j_hello_peer_id(env, dialed)
    out["hello_members"] = j_hello_members(env)
    out["floor"] = j_floor(env)
    return out


def rehash(e):
    e["content_hash"] = model.content_hash(e["type"], e["data"])
    return e


def rekey(env):
    """Re-key included after mutations (each entry under its own content_hash)."""
    inc = env.get("included")
    if inc:
        env["included"] = {e["content_hash"]: e for e in inc.values()}
    return env


# ---------------------------------------------------------------- responses

class Response:
    """A decoded EXECUTE_RESPONSE frame and the suite's judgement of it."""

    def __init__(self, raw, env, violations, err, responder, sent_name):
        self.raw = raw
        self.env = env
        self.violations = violations
        self.err = err
        root = env.get("root") if isinstance(env, dict) else None
        data = root.get("data") if isinstance(root, dict) else None
        self.is_response = isinstance(root, dict) and root.get("type") == RESPONSE and isinstance(data, dict)
        self.data = data if isinstance(data, dict) else {}
        self.status = self.data.get("status")
        res = self.data.get("result")
        self.result = res if isinstance(res, dict) else {}
        rd = self.result.get("data")
        self.code = rd.get("code") if isinstance(rd, dict) and self.result.get("type") == "system/protocol/error" else None
        self.request = self.data.get("request")
        self.request_id = self.data.get("request_id")
        inc = env.get("included") if isinstance(env, dict) else None
        self.included = inc if isinstance(inc, dict) else {}
        self.signed = False
        if self.is_response and responder is not None and isinstance(root.get("content_hash"), bytes):
            self.signed = (model.hash_binds(root) and model.signature_verifies(
                root["content_hash"], responder["content_hash"], responder, self.included))
        self.names_sent = sent_name is not None and self.request == sent_name

    def summary(self):
        d = {"status": self.status, "code": self.code, "signed": self.signed,
             "request": self.request.hex() if isinstance(self.request, bytes) else self.request,
             "names_the_request": self.names_sent, "result_type": self.result.get("type")}
        if self.err:
            d["decode_error"] = self.err
        if self.violations:
            d["non_canonical"] = self.violations[:3]
        msg = self.result.get("data", {}).get("message") if isinstance(self.result.get("data"), dict) else None
        if isinstance(msg, str):
            d["message"] = msg[:200]
        return d


# ---------------------------------------------------------------- the session

class Session:
    def __init__(self, ctx, r_i=None):
        self.ctx = ctx
        self.channel = getattr(ctx, "channel", "plain")
        self.ch = (ecs.Channel(ctx.addr, timeout=T_CONNECT) if self.channel == "ecs" else
                   plain.Channel(ctx.addr, r_i=r_i, timeout=T_CONNECT))
        ctx.channels.append(self.ch)
        self.first = None        # first frame envelope
        self.first_raw = None
        self.judgement = None
        self.responder = None    # the identity candidate that passed
        self.responder_peer_id = None
        self.grant = None        # (token entity, included entities for authored requests)
        self.token = None
        self.auth_resp = None
        self.ident = None
        self.sent = {}           # request_id -> envelope name
        self.late = []           # responses to earlier requests that arrived while waiting for a later one

    # -- channel and first frame
    def open(self):
        ok = self.ch.open(time.monotonic() + T_FIRST)
        return ok

    def read_first(self, timeout=T_FIRST):
        ev = self.ch.next_event(time.monotonic() + timeout)
        if ev[0] != "frame":
            return ev
        self.first_raw = ev[1]
        self.first_mono = time.monotonic()   # when the first frame arrived (the §3.9 t0 estimate)
        env, viol, err = decode_frame(ev[1])
        self.first = env
        if env is None:
            return ("undecodable", err)
        return ("frame", env)

    def judge_first(self):
        # A dial names the declared peer when the run declares one (check set §3.2 *The peer dialed*); otherwise the
        # discovery dial's peer_id, which shows only that the peer says the same thing twice.
        dialed = getattr(self.ctx, "declared_peer_id", None) or self.ctx.peer_id
        self.judgement = judge_first_frame(self.first, self.ch.binding, self.channel, dialed)
        ok = all(v[0] for v in self.judgement.values())
        if ok:
            pid = self.first["root"]["data"]["peer_id"]
            self.responder = find_identity(self.first, pid)
            self.responder_peer_id = pid
            if self.ctx.peer_id is None:  # trust on first use: the discovery dial (§4.7)
                self.ctx.peer_id = pid
        return ok

    def ready(self):
        """Open the channel, read and judge the first frame. Returns None on success or a reason."""
        try:
            if not self.open():
                return ("plain opening not answered 0x00 ‖ r_r" if self.channel == "plain" else
                        "ecs exchange did not complete: %r" % (self.ch.flight2,))
        except OSError as e:
            return "connect failed: %s" % e
        ev = self.read_first()
        if ev[0] != "frame":
            return "no first frame: %r" % (ev,)
        if not self.judge_first():
            bad = {k: v[1] for k, v in self.judgement.items() if not v[0]}
            return "first frame failed the initiator's checks: %r" % bad
        return None

    # -- sending
    def send(self, env, close_after=False):
        rid = env["root"]["data"].get("request_id") if isinstance(env["root"].get("data"), dict) else None
        name = model.name_of(env)
        self.sent[rid] = name
        self.ch.send_frame(encode_env(env), close_after=close_after)
        return name

    def next(self, timeout=T_RESPONSE, sent_name=None):
        """The next event; a frame is decoded and judged as a response."""
        ev = self.ch.next_event(time.monotonic() + timeout)
        if ev[0] != "frame":
            return ev
        env, viol, err = decode_frame(ev[1])
        if env is None:
            return ("undecodable", err)
        r = Response(ev[1], env, viol, err, self.responder, sent_name)
        if sent_name is None and r.is_response:
            r.names_sent = r.request in self.sent.values()
        return ("response", r)

    def call(self, env, timeout=T_RESPONSE):
        """Send env and return its response (or the event that came instead). A response that names an EARLIER
        request this session sent (a late answer, §3.3: a caller accepts a response only by `request`) is set aside
        in `self.late` and the wait continues; any other frame is returned as it is."""
        name = self.send(env)
        deadline = time.monotonic() + timeout
        while True:
            ev = self.next(max(0.01, deadline - time.monotonic()), name)
            if ev[0] == "response" and ev[1].is_response and ev[1].request != name and \
                    ev[1].request in self.sent.values():
                self.late.append(ev[1].summary())
                continue
            if ev[0] == "response" and not ev[1].is_response:
                root = ev[1].env.get("root") if isinstance(ev[1].env, dict) else None
                d = root.get("data") if isinstance(root, dict) and isinstance(root.get("data"), dict) else {}
                if isinstance(root, dict) and root.get("type") == EXECUTE:
                    # a request the peer sends on the session (§4.2a: a session carries both directions); the
                    # suite serves nothing, and such a frame is not the answer to the request awaited
                    seen = {"uri": d.get("uri"), "operation": d.get("operation")}
                    self.late.append({"peer_request": seen})
                    note = "the peer sent a request of its own on a session (not answered by the suite): %r" % (seen,)
                    if note not in self.ctx.notes:
                        self.ctx.notes.append(note)
                    continue
            return ev[1] if ev[0] == "response" else ev

    # -- authenticate
    def build_auth(self, ident, *, params=None, params_del=(), proof=None, proof_del=(), execute=None,
                   execute_del=(), sign_proof=True, proof_signer=None, extra_included=(), drop=(),
                   declarations=None, peer_id=None, binding=None, request_id=None):
        """A0 with the named changes, re-derived honestly (check-set §3.2 head) unless a change is to the
        re-derived value itself."""
        pid = peer_id if peer_id is not None else ident.peer_id
        pdata = {"peer_id": pid, "public_key": ident.public, "key_type": "ed25519",
                 "protocols": [PROTOCOL], "timestamp": now_ms()}
        for k in params_del:
            pdata.pop(k, None)
        if params:
            pdata.update(params)
        pent = model.entity(AUTH, pdata)
        prdata = {"role": "initiator", "peer_id": pdata.get("peer_id", pid),
                  "binding": binding if binding is not None else self.ch.binding,
                  "channel": self.channel, "declarations": declarations if declarations is not None else pent["content_hash"]}
        if proof:
            prdata.update(proof)
        for k in proof_del:
            prdata.pop(k, None)
        prent = model.entity(PROOF, prdata)
        inc = [ident.peer, prent]
        if sign_proof:
            signer = proof_signer or ident
            inc.append(signer.signature_entity(prent["content_hash"], signer=signer.hash))
        inc += list(extra_included)
        edata = {"request_id": request_id or new_request_id(), "uri": CONNECT, "operation": "authenticate",
                 "params": pent}
        if execute:
            edata.update(execute)
        for k in execute_del:
            edata.pop(k, None)
        root = model.entity(EXECUTE, edata)
        env = model.make_envelope(root, [e for e in inc if e["content_hash"] not in drop])
        return env, {"params": pent, "proof": prent}

    def authenticate(self, ident, env=None):
        """Send A0 (or env) and record the grant on success. Returns the Response or an event tuple."""
        self.ident = ident
        if env is None:
            env, _ = self.build_auth(ident)
        r = self.call(env)
        if isinstance(r, Response):
            self.auth_resp = r
            if established(r):
                self.take_grant(r)
        return r

    def take_grant(self, r):
        th = r.result.get("data", {}).get("token")
        tok = r.included.get(th)
        if not isinstance(tok, dict):
            return
        self.token = tok
        granter_h = tok.get("data", {}).get("granter")
        extra = [tok]
        if granter_h in r.included:
            extra.append(r.included[granter_h])
        for e in r.included.values():
            if e.get("type") == "system/signature" and e.get("data", {}).get("target") == th:
                extra.append(e)
        self.grant = extra

    def establish(self, ident):
        """ready() then A0. Returns None or a reason."""
        why = self.ready()
        if why:
            return why
        r = self.authenticate(ident)
        if not isinstance(r, Response):
            return "authenticate not answered: %r" % (r,)
        if not established(r):
            return "authenticate not established: %r" % (r.summary(),)
        if self.token is None:
            return "grant token not found in included"
        return None

    # -- authored requests
    def authored(self, uri="system/tree", operation="get", resource=None, params=None, *, expires=True,
                 expires_at=None, data_over=None, data_del=(), ident=None, capability=None, extra_included=(),
                 sign=True, request_id=None, audience=None):
        ident = ident or self.ident
        d = {"request_id": request_id or new_request_id(), "uri": uri, "operation": operation,
             "params": params or model.entity("system/tree/get-request", {}),
             "author": ident.hash,
             "capability": capability if capability is not None else self.token["content_hash"],
             "audience": audience if audience is not None else self.responder_peer_id}
        if resource is not None:
            d["resource"] = resource
        if expires:
            d["expires_at"] = expires_at if expires_at is not None else now_ms() + 120000
        if data_over:
            d.update(data_over)
        for k in data_del:
            d.pop(k, None)
        root = model.entity(EXECUTE, d)
        inc = [ident.peer] + list(self.grant or [])
        if sign:
            inc.append(ident.signature_entity(root["content_hash"]))
        inc += list(extra_included)
        return model.make_envelope(root, inc)

    def probe(self, **kw):
        """The probe (check-set §3.1 head): an authored system/tree:get the grant answers 200."""
        return self.authored("system/tree", "get", {"targets": ["system/type/"]}, **kw)

    def renew(self, data_over=None, data_del=()):
        d = {"request_id": new_request_id(), "uri": CONNECT, "operation": "renew", "params": empty_params()}
        if data_over:
            d.update(data_over)
        for k in data_del:
            d.pop(k, None)
        return model.make_envelope(model.entity(EXECUTE, d))

    def t0(self):
        """check-set §3.9 t0: the responder's hello.timestamp (its clock, §3.8) plus the time the suite's monotonic
        clock has measured since that frame arrived. None when the hello carries no usable timestamp."""
        ts = self.first.get("root", {}).get("data", {}).get("timestamp") if isinstance(self.first, dict) else None
        if not isinstance(ts, int) or isinstance(ts, bool):
            return None
        return ts + int((time.monotonic() - self.first_mono) * 1000)

    def close(self):
        self.ch.close()


def established(r):
    """check-set §3.2 head: a 200, signed and naming the authenticate, whose result is a grant."""
    return (isinstance(r, Response) and r.status == 200 and r.signed and r.names_sent
            and r.result.get("type") == "system/capability/grant")


def answered_ok(r):
    return isinstance(r, Response) and r.status == 200 and r.signed and r.names_sent


def refused_as(r, status, code):
    return isinstance(r, Response) and r.status == status and r.code == code and r.signed and r.names_sent


def refused_coded(r):
    """A signed, coded 4xx naming the request: a negative control's refusal (GUIDE-CONFORMANCE §2.4a asks the negative
    half to be refused, not refused with a particular code; where the code is an obligation, another arm scores it)."""
    return isinstance(r, Response) and 400 <= r.status < 500 and bool(r.code) and r.signed and r.names_sent


def ev_summary(x):
    if isinstance(x, Response):
        return x.summary()
    return {"event": x[0], "detail": x[1] if len(x) > 1 else None}


def deep(x):
    return copy.deepcopy(x)


def random_bytes(n):
    return secrets.token_bytes(n)
