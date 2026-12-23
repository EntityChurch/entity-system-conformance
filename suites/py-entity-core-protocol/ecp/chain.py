"""Capability chains as the suite builds them, and the suite's own reading of grant coverage.

Written from ENTITY-CORE-PROTOCOL.md 0.8.4 §3.6 (token, grant-entry, scopes, readability), §5.2 (matches_scope,
scope_value_matches, grant_readable), §5.4 (canonicalize, matches_pattern), §5.5a (granter frames), §5.6
(is_attenuated, grant_subset, scope_subset, pattern_covers) and §6.2 (the capability handler's request, revoke).

The coverage functions are used ONLY to decide whether an item's declared setup holds (a child the suite builds
is attenuated from its parent, G covers what an item needs), so that an item whose setup does not hold is SKIP
rather than a peer result (GUIDE-CONFORMANCE §3.6a rule 3). They never decide an expected value.
"""

import secrets

from . import model, session as S

TOKEN = "system/capability/token"
NEVER_MATCH = "/never-match"
MIN = 60 * 1000
HOUR = 60 * MIN


# ---------------------------------------------------------------- §5.4 paths and patterns

def normalize(uri):
    if uri.startswith("entity://"):
        return "/" + uri[9:]
    return uri


def canonicalize(path, frame):
    path = normalize(path)
    if path.startswith("./") or path.startswith("../") or path.startswith("*/"):
        return NEVER_MATCH
    if path.startswith("/"):
        return path
    return "/" + frame + "/" + path


def matches_pattern(path, pattern):
    if path == NEVER_MATCH or pattern == NEVER_MATCH:
        return False
    if pattern == "*":
        return True
    if pattern.startswith("/*/"):
        remainder = pattern[3:]
        i = path[1:].find("/")
        if i < 0:
            return False
        return matches_pattern(path[i + 2:], remainder)
    if pattern.endswith("/*"):
        return path.startswith(pattern[:-1])
    return path == pattern


def _id_matches(value, pattern):
    if pattern == "*":
        return True
    if pattern.endswith("/*"):
        return value.startswith(pattern[:-1])
    return value == pattern


def _scope_readable(scope, is_peers):
    if not isinstance(scope, dict):
        return False
    inc = scope.get("include")
    if not isinstance(inc, list):
        return False
    exc = scope.get("exclude")
    if exc is not None and not isinstance(exc, list):
        return False
    for p in inc + (exc or []):
        if not isinstance(p, str):
            return False
        if is_peers and p != "*" and not model.is_canonical_peer_id(p):
            return False
    return True


def grant_readable(g):
    if not isinstance(g, dict):
        return False
    for k in ("handlers", "resources", "operations"):
        if not _scope_readable(g.get(k), False):
            return False
    if g.get("peers") is not None and not _scope_readable(g["peers"], True):
        return False
    for k in ("constraints", "allowances"):
        if g.get(k) is not None and not isinstance(g[k], dict):
            return False
    return True


def _pattern_covers(outer, inner, path_scope, frame_outer, frame_inner):
    if not path_scope:
        if outer == "*":
            return True
        if outer.endswith("/*"):
            return inner.startswith(outer[:-1])
        return inner == outer
    return matches_pattern(canonicalize(inner, frame_inner), canonicalize(outer, frame_outer))


def _scope_subset(child, parent, path_scope, fc, fp):
    for cp in child.get("include", []):
        if not any(_pattern_covers(pp, cp, path_scope, fp, fc) for pp in parent.get("include", [])):
            return False
    for pe in parent.get("exclude") or []:
        if not any(_pattern_covers(ce, pe, path_scope, fc, fp) for ce in child.get("exclude") or []):
            return False
    return True


def grant_subset(child, parent, local, child_frame, parent_frame):
    """§5.6 grant_subset with §5.5a frames: resources read in each side's granter frame; handlers, operations
    and the peers default locally."""
    if not grant_readable(child) or not grant_readable(parent):
        return False
    if not _scope_subset(child["handlers"], parent["handlers"], True, local, local):
        return False
    if not _scope_subset(child["operations"], parent["operations"], False, local, local):
        return False
    if not _scope_subset(child["resources"], parent["resources"], True, child_frame, parent_frame):
        return False
    cpeers = child.get("peers") or {"include": [local]}
    ppeers = parent.get("peers") or {"include": [local]}
    if not _scope_subset(cpeers, ppeers, False, local, local):
        return False
    pc, cc = parent.get("constraints") or {}, child.get("constraints") or {}
    for k in pc:
        if k not in cc or S.cbor.encode(pc[k]) != S.cbor.encode(cc[k]):
            return False
    ca, pa = child.get("allowances") or {}, parent.get("allowances") or {}
    for k in ca:
        if k not in pa or S.cbor.encode(ca[k]) != S.cbor.encode(pa[k]):
            return False
    return True


def attenuated(child_data, parent_data, local, child_frame, parent_frame):
    """§5.6 is_attenuated over token data maps."""
    for cg in child_data.get("grants", []):
        if not any(grant_subset(cg, pg, local, child_frame, parent_frame) for pg in parent_data.get("grants", [])):
            return False
    pe = parent_data.get("expires_at")
    if pe is not None:
        ce = child_data.get("expires_at")
        if ce is None or ce > pe:
            return False
    return True


def covers(token_data, frame, local, handler, operation, target=None):
    """§5.2 check_permission's reading, for a setup check: does some readable grant of the token cover
    (handler, operation, target) at the local peer? Resources are read in `frame` (the token's granter)."""
    for g in token_data.get("grants", []):
        if not grant_readable(g):
            continue
        if not any(_id_matches(operation, p) for p in g["operations"]["include"]):
            continue
        if any(_id_matches(operation, p) for p in g["operations"].get("exclude") or []):
            continue
        hp = canonicalize(handler, local)
        if not any(matches_pattern(hp, canonicalize(p, local)) for p in g["handlers"]["include"]):
            continue
        if any(matches_pattern(hp, canonicalize(p, local)) for p in g["handlers"].get("exclude") or []):
            continue
        peers = g.get("peers") or {"include": [local]}
        if not any(_id_matches(local, p) for p in peers["include"]) or \
                any(_id_matches(local, p) for p in peers.get("exclude") or []):
            continue
        if target is not None:
            ct = canonicalize(target, local)
            if not any(matches_pattern(ct, canonicalize(p, frame)) for p in g["resources"]["include"]):
                continue
            if any(matches_pattern(ct, canonicalize(p, frame)) for p in g["resources"].get("exclude") or []):
                continue
        return True
    return False


# ---------------------------------------------------------------- addresses under another format

def respell(h_or_entity, code=0x02):
    """An address re-spelled under format `code` (§1.2): code 0x02 is ECFv1-SHA-512, Reserved, 65 bytes total.
    The digest is SHA-512 over the ECF of the entity's {type, data} when an entity is given, else 64 bytes
    derived from the hash it re-spells."""
    import hashlib
    if isinstance(h_or_entity, dict):
        basis = S.cbor.encode({"type": h_or_entity["type"], "data": h_or_entity["data"]})
    else:
        basis = h_or_entity
    return model.varint(code) + hashlib.sha512(basis).digest()


# ---------------------------------------------------------------- the seat: S's session, G, t0, links

class Seat:
    """check-set §3.9 terms: S's one session to p, G, t0, and the links and requests every item builds."""

    def __init__(self, ctx, need=(), ident=None, need_live=True):
        """`ident` opens the seat as another identity (check-set §3.10 terms: H, a fresh identity with a session of
        its own); by default it is S."""
        from .items import established, Skip
        self.ctx = ctx
        self.Skip = Skip
        self.s = established(ctx, ident=ident, probe=False)
        self.S = ident or ctx.ident
        self.G = self.s.token
        self.G_inc = list(self.s.grant)                 # G, p's identity, p's signature over G
        self.p = self.s.responder_peer_id
        self.p_entity = self.s.responder
        self.q = self.S.peer_id
        self.known = {}                                 # identity hash -> peer-id, for identities generated per item
        t0 = self.s.t0()
        if t0 is None:
            self.close()
            raise Skip("precondition: the responder's hello carries no timestamp, so t0 (§3.9 terms) is undefined")
        self._t0_at = t0
        ge = self.G["data"].get("expires_at")
        live = t0 + 45 * MIN
        if isinstance(ge, int):
            live = min(live, ge)
        if live < t0 + 30 * MIN and need_live:
            self.close()
            raise Skip("precondition: G expires before t0 + 30 min, so LIVE_L (§3.9 terms) does not exist")
        self.LIVE_L = live
        self.PAST_L = t0 - HOUR
        self.FUTURE_L = t0 + 15 * MIN
        for (handler, op, target) in need:
            if not covers(self.G["data"], self.p, self.p, handler, op, target):
                self.close()
                raise Skip("precondition: G does not cover %s:%s%s (§3.9 terms: the suite reads G's grants and "
                           "SKIPs when G does not cover what the item's setup needs)"
                           % (handler, op, "" if target is None else " at " + target))
        self.witness = None

    # -- clock
    def t0(self):
        return self.s.t0()

    def exp(self):
        """expires_at of every request this seat sends: t0 + 1 h (§3.9 terms)."""
        return self.t0() + HOUR

    # -- grants the items name
    def C0(self):
        return {"handlers": {"include": ["system/tree"]}, "resources": {"include": ["/%s/system/type/*" % self.p]},
                "operations": {"include": ["get"]}}

    def A(self, x):
        return {"handlers": {"include": ["system/tree"]}, "resources": {"include": [x]},
                "operations": {"include": ["get"]}}

    # -- links
    def child(self, parent, grants, *, granter=None, grantee=None, check=True, omit=(), **fields):
        """child(X) of the §3.9 terms: parent = X's hash, granter = X's grantee (the suite identity holding it),
        grantee the same unless named, created_at t0 - 10 min, expires_at LIVE_L, 16-byte nonce, signed by its
        granter. `fields` override or add (value None removes the field). Returns (entity, [entity, sig, granter's
        system/peer])."""
        granter = granter or self.S
        d = {"grants": grants, "granter": granter.hash,
             "grantee": grantee if grantee is not None else granter.hash,
             "parent": parent["content_hash"], "created_at": self.t0() - 10 * MIN,
             "expires_at": min(self.LIVE_L, parent["data"]["expires_at"]) if isinstance(
                 parent["data"].get("expires_at"), int) else self.LIVE_L,
             "nonce": secrets.token_bytes(16)}
        if "granter_field" in fields:            # the `granter` member re-spelled; still signed by `granter`
            d["granter"] = fields.pop("granter_field")
        if "parent_field" in fields:             # the `parent` member re-spelled or malformed
            d["parent"] = fields.pop("parent_field")
        d.update(fields)
        for k in omit:
            d.pop(k, None)
        c = model.entity(TOKEN, d)
        if check and grant_readable_all(grants):
            pf = self.frame_of(parent)
            if pf is None or not attenuated(d, parent["data"], self.p, granter.peer_id, pf):
                raise self.Skip("precondition: the child the item builds is not a subset of its parent as the suite "
                                "reads §5.6 (parent grants %r, child grants %r)" % (parent["data"].get("grants"), grants))
        return c, [c, granter.signature_entity(c["content_hash"]), granter.peer]

    def frame_of(self, tok):
        g = tok["data"].get("granter")
        if g == self.p_entity["content_hash"]:
            return self.p
        for ident in (self.ctx.ident, self.ctx.ident2, self.ctx.ident3, self.ctx.ident4, self.S):
            if g == ident.hash:
                return ident.peer_id
        return self.known.get(g)

    def know(self, *idents):
        for i in idents:
            self.known[i.hash] = i.peer_id

    # -- requests
    def authored(self, cap, inc, *, author=None, uri="system/tree", operation="get", targets=None, params=None,
                 expires_at="default", sign=True, sig_bytes=None, data_over=None, data_del=(), drop=(), extra=(),
                 sig_fn=None, resource=None):
        """An authored request (§3.9 terms): author, capability, audience = p, the author's signature over the
        root, and every link of the chain with its granter identity and signature in `included`. `sig_fn(root_hash)`
        returns the entities carried in place of the author's signature; `resource` replaces the whole member."""
        author = author or self.S
        d = {"request_id": S.new_request_id(), "uri": uri, "operation": operation,
             "params": params if params is not None else model.entity("system/tree/get-request", {}),
             "author": author.hash, "capability": cap["content_hash"] if isinstance(cap, dict) else cap,
             "audience": self.p}
        if targets is not None:
            d["resource"] = {"targets": list(targets)}
        if resource is not None:
            d["resource"] = resource
        if expires_at == "default":
            d["expires_at"] = self.exp()
        elif expires_at is not None:
            d["expires_at"] = expires_at
        if data_over:
            d.update(data_over)
        for k in data_del:
            d.pop(k, None)
        root = model.entity(S.EXECUTE, d)
        ents = [author.peer] + list(inc) + list(extra)
        if sig_fn is not None:
            ents += list(sig_fn(root["content_hash"]))
        elif sign:
            ents.append(author.signature_entity(root["content_hash"], sig=sig_bytes))
        ents = [e for e in ents if e["content_hash"] not in drop]
        return model.make_envelope(root, ents)

    def probe_env(self, cap, inc, **kw):
        """PROBE: system/tree:get at URI system/tree, targets ["system/type/primitive/string"]."""
        kw.setdefault("targets", ["system/type/primitive/string"])
        return self.authored(cap, inc, **kw)

    def out_env(self, cap, inc, **kw):
        """OUT: the same request with targets ["system/handler/"]."""
        kw["targets"] = ["system/handler/"]
        return self.authored(cap, inc, **kw)

    def call(self, env):
        return self.s.call(env)

    def antecedent(self):
        """The PROBE antecedent: PROBE under G answers 200 with the type definition named primitive/string."""
        r = self.call(self.probe_env(self.G, self.G_inc))
        res = r.result if isinstance(r, S.Response) else {}
        d = res.get("data") if isinstance(res.get("data"), dict) else {}
        if not (S.answered_ok(r) and res.get("type") == "system/type" and d.get("name") == "primitive/string"):
            raise self.Skip("PROBE not established: PROBE under G was not 200 with the type definition named "
                            "primitive/string: %r" % (S.ev_summary(r),))
        self.witness = res.get("content_hash")
        return r

    def probe_ok(self, r):
        """A 200 PROBE whose witness (§2.4c) equals the antecedent's."""
        return S.answered_ok(r) and r.result.get("content_hash") == self.witness

    # -- capability handler operations, under G unless told otherwise
    def request_mint(self, grants, *, ttl_ms=None, cap=None, inc=None):
        params = {"grants": grants}
        if ttl_ms is not None:
            params["ttl_ms"] = ttl_ms
        env = self.authored(cap or self.G, inc if inc is not None else self.G_inc, uri="system/capability",
                            operation="request", params=model.entity("system/capability/request", params))
        return self.call(env)

    def T(self, grants, ttl_ms=None):
        """A root p mints at S's request under G. Returns (token, included chain) or raises Skip."""
        r = self.request_mint(grants, ttl_ms=ttl_ms)
        tok = issued_token(r)
        if tok is None:
            raise self.Skip("setup: system/capability:request under G did not mint a root: %r" % (S.ev_summary(r),))
        sig = [e for e in r.included.values() if e.get("type") == "system/signature"
               and e.get("data", {}).get("target") == tok["content_hash"]]
        gr = r.included.get(tok["data"].get("granter"))
        if not sig or not isinstance(gr, dict):
            raise self.Skip("setup: the minted root's signature or granter identity is not in included: %r"
                            % (S.ev_summary(r),))
        return tok, [tok, sig[0], gr]

    def record_path(self, h):
        return "system/capability/issued/" + h.hex()

    def marker_path(self, h):
        return "system/capability/revocations/" + h.hex()

    def tree_put(self, path, entity=None, **extra):
        d = {}
        if entity is not None:
            d["entity"] = entity
        d.update(extra)
        env = self.authored(self.G, self.G_inc, operation="put", targets=[path],
                            params=model.entity("system/tree/put-request", d))
        return self.call(env)

    def tree_get(self, path):
        return self.call(self.authored(self.G, self.G_inc, targets=[path]))

    def revoke(self, h):
        env = self.authored(self.G, self.G_inc, uri="system/capability", operation="revoke",
                            targets=[self.marker_path(h)],
                            params=model.entity("system/capability/revoke-request", {"token": h}))
        r = self.call(env)
        m = self.tree_get(self.marker_path(h))
        md = m.result.get("data") if isinstance(m, S.Response) else None
        ok = isinstance(r, S.Response) and r.status == 200 and S.answered_ok(m) and \
            isinstance(md, dict) and md.get("token") == h
        return ok, {"revoke": S.ev_summary(r), "marker_read": S.ev_summary(m)}

    def close(self):
        self.s.close()


def grant_readable_all(grants):
    return isinstance(grants, list) and all(grant_readable(g) for g in grants)


def issued_token(r):
    """The token a request/delegate response delivers (§6.2 result envelope shape), or None."""
    if not (S.answered_ok(r) and r.result.get("type") == "system/capability/grant"):
        return None
    th = r.result.get("data", {}).get("token") if isinstance(r.result.get("data"), dict) else None
    tok = r.included.get(th) if isinstance(th, bytes) else None
    if not isinstance(tok, dict) or tok.get("type") != TOKEN or not model.hash_binds(tok):
        return None
    return tok


def code(r):
    if isinstance(r, S.Response):
        return [r.status, r.code]
    return [r[0] if isinstance(r, tuple) else repr(r), None]


# ---------------------------------------------------------------- check-set §3.10 terms

def fresh():
    """A fresh identity the suite generates (H, F, Z, … of the §3.10 terms); never reused across items."""
    return model.Identity(secrets.token_bytes(32))


def ptr(signer_peer_id, h):
    """ptr(Y, X): the invariant pointer /{peer-id of Y}/system/signature/{hex(X)} (§3.5), lowercase hex with the
    format code."""
    return "/%s/system/signature/%s" % (signer_peer_id, h.hex())


def sig(target_hash, signer, sig_bytes=None, signer_hash=None, **extra_data):
    """σ(X, Y) as a system/signature entity (§7.3): Y's signature over X's content hash; the `signer` member, the
    bytes and further data members may be overridden for mutations (the entity is re-keyed: its hash is computed)."""
    d = {"target": target_hash, "signer": signer_hash if signer_hash is not None else signer.hash,
         "signature": sig_bytes if sig_bytes is not None else signer.sign_hash(target_hash)}
    d.update(extra_data)
    return model.entity("system/signature", d)


def s_plus_l(sig_bytes):
    """The same signature with its scalar s replaced by s + L (§7.3's first refusal)."""
    from . import ed25519
    s_ = int.from_bytes(sig_bytes[32:], "little") + ed25519.L
    return sig_bytes[:32] + s_.to_bytes(32, "little")


def test_entity(tag):
    """A fresh entity of a type p admits at put, carrying 16 random bytes in its data (K, E, J of the terms)."""
    return model.entity("test/py-entity-core-protocol", {"tag": tag, "nonce": secrets.token_bytes(16)})


def read_state(r):
    """What a tree:get answered, as the items compare it: ('entity', content_hash) when it returned an entity;
    ('none', [status, code]) when it answered, signed and named, with no entity (404, or 200 with no entity);
    ('other', summary) otherwise (a refusal of the read, or no answer)."""
    if isinstance(r, S.Response) and r.signed and r.names_sent:
        res = r.result
        if r.status == 200 and isinstance(res, dict) and isinstance(res.get("content_hash"), bytes) \
                and isinstance(res.get("type"), str) and res.get("type") != "system/tree/listing":
            return ("entity", res["content_hash"])
        if r.status == 404 or (r.status == 200 and not res):
            return ("none", [r.status, r.code])
    return ("other", S.ev_summary(r))


def entry_path(ident_hash):
    return "system/capability/policy/" + ident_hash.hex()


def configure_entry(st, ident_hash, grants, ttl_ms=None, cap=None, inc=None):
    """E(H; g; ttl) of the §3.10 terms: S's system/capability:configure under G (or `cap`) of an exact-match policy
    entry for H (peer_pattern = hex(H)). Returns (ok, response, the entry read back under G or None)."""
    hx = ident_hash.hex()
    d = {"peer_pattern": hx, "grants": grants}
    if ttl_ms is not None:
        d["ttl_ms"] = ttl_ms
    entry = model.entity("system/capability/policy-entry", d)
    r = st.call(st.authored(cap or st.G, inc if inc is not None else st.G_inc, uri="system/capability",
                            operation="configure", targets=[entry_path(ident_hash)], params=entry))
    rb = st.tree_get(entry_path(ident_hash))
    rd = rb.result.get("data") if isinstance(rb, S.Response) and S.answered_ok(rb) else None
    found = isinstance(rd, dict) and rd.get("peer_pattern") == hx and rd.get("grants") == grants
    return (S.answered_ok(r) and found), r, (rd if found else None)


def keep_params(signature, identity, drop=()):
    """system/signature/keep-request: `signature` and `identity` written as the bare records their type_refs name."""
    d = {"signature": signature["data"] if isinstance(signature, dict) and "data" in signature else signature,
         "identity": identity}
    for k in drop:
        d.pop(k, None)
    return model.entity("system/signature/keep-request", d)
