"""A party on the path of a `plain` connection (ENTITY-CHANNEL-PLAIN §3: *"a party on the path who relays both halves
unchanged leaves both proofs valid. That party gains a seat on the connection and no identity"*).

The items whose subject is the peer as DIALER (check-set `CORE-HANDSHAKE-DIALER-*`) need to see what p sends the peer it
dials. That peer is an existing one, declared in the run (`ctx.partner`), never one built here: the tap only relays the
bytes between the two, unchanged, and keeps what each direction carried. It answers nothing, signs nothing and holds no
key, so it is not a responder.
"""

import socket
import threading
import time

from . import plain


class Tap:
    """Listens on 127.0.0.1 (an ephemeral port); every connection made to it is relayed to `upstream`."""

    def __init__(self, upstream):
        h, pt = upstream.rsplit(":", 1)
        self.upstream = (h, int(pt))
        self.ls = socket.socket()
        self.ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.ls.bind(("127.0.0.1", 0))
        self.ls.listen(8)
        self.addr = "127.0.0.1:%d" % self.ls.getsockname()[1]
        self.conns = []           # {"i2r": bytes p sent, "r2i": bytes the partner sent, "socks": (p's, partner's)}
        self.lock = threading.Lock()
        self.closed = False
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while not self.closed:
            try:
                c, _ = self.ls.accept()
            except OSError:
                return
            try:
                u = socket.create_connection(self.upstream, timeout=5)
                u.settimeout(None)
            except OSError:
                c.close()
                continue
            rec = {"i2r": bytearray(), "r2i": bytearray(), "socks": (c, u), "at": time.monotonic()}
            with self.lock:
                self.conns.append(rec)
            threading.Thread(target=self._pump, args=(c, u, rec["i2r"]), daemon=True).start()
            threading.Thread(target=self._pump, args=(u, c, rec["r2i"]), daemon=True).start()

    def _pump(self, a, b, buf):
        try:
            while True:
                d = a.recv(65536)
                if not d:
                    break
                buf += d
                b.sendall(d)
        except OSError:
            pass
        for x in (a, b):
            try:
                x.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def count(self):
        with self.lock:
            return len(self.conns)

    def since(self, n):
        with self.lock:
            return list(self.conns[n:])

    def cut(self):
        """End every relayed connection, both halves (so p's next dispatch to the partner dials again)."""
        with self.lock:
            cs = list(self.conns)
        for c in cs:
            for x in c["socks"]:
                try:
                    x.shutdown(socket.SHUT_RDWR)
                    x.close()
                except OSError:
                    pass

    def close(self):
        self.closed = True
        self.cut()
        try:
            self.ls.close()
        except OSError:
            pass



class SeatTap(Tap):
    """A Tap that also uses the seat it has (ENTITY-CHANNEL-PLAIN §3): on a relayed connection it can send p a frame of
    its own, between two of the partner's frames, and keep p's answer to it from the partner. It relays frame by frame
    (each half re-framed whole, so an inserted frame never splits one of the partner's) and records, as the Tap does,
    every byte each half sent. It still holds no key and signs nothing: what it sends is a connect operation, which has
    no author (core §4.2a), and the partner remains an existing peer the run declares."""

    def _accept(self):
        while not self.closed:
            try:
                c, _ = self.ls.accept()
            except OSError:
                return
            try:
                u = socket.create_connection(self.upstream, timeout=5)
            except OSError:
                c.close()
                continue
            rec = {"i2r": bytearray(), "r2i": bytearray(), "socks": (c, u), "at": time.monotonic(),
                   "inject": [], "held": {}, "watch": set(), "cv": threading.Condition()}
            with self.lock:
                self.conns.append(rec)
            threading.Thread(target=self._relay, args=(c, u, rec), daemon=True).start()

    @staticmethod
    def _half(head_len):
        return {"buf": bytearray(), "head": head_len, "frames": bytearray(), "open": True}

    def _relay(self, c, u, rec):
        import select
        halves = {c: (u, self._half(len(plain.OPENING) + 32), rec["i2r"]),
                  u: (c, self._half(33), rec["r2i"])}
        for x in (c, u):
            x.setblocking(False)

        def out(sock, b):
            sock.setblocking(True)
            try:
                sock.sendall(b)
            finally:
                sock.setblocking(False)
        try:
            while any(h["open"] for _, h, _ in halves.values()):
                rd, _, _ = select.select([x for x, (_, h, _) in halves.items() if h["open"]], [], [], 0.05)
                for x in rd:
                    dst, h, log = halves[x]
                    try:
                        d = x.recv(65536)
                    except BlockingIOError:
                        continue
                    if not d:
                        h["open"] = False
                        try:
                            dst.shutdown(socket.SHUT_WR)
                        except OSError:
                            pass
                        continue
                    log += d
                    h["buf"] += d
                    self._pump_framed(h, dst, out, rec, from_p=(x is c))
                ph = halves[u][1]                           # the partner's half, toward p
                if rec["inject"] and not ph["frames"] and ph["head"] == 0:
                    with rec["cv"]:
                        pending, rec["inject"] = rec["inject"], []
                    for f in pending:
                        out(c, plain.data_messages(plain.frame(f)))
        except OSError:
            pass
        for x in (c, u):
            try:
                x.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def _pump_framed(self, h, dst, out, rec, from_p):
        if h["head"]:
            n = min(h["head"], len(h["buf"]))
            out(dst, bytes(h["buf"][:n]))
            del h["buf"][:n]
            h["head"] -= n
        while len(h["buf"]) >= 2:
            n = int.from_bytes(h["buf"][:2], "big")
            if n == 0 or len(h["buf"]) < 2 + n:
                break
            m = bytes(h["buf"][2:2 + n])
            del h["buf"][:2 + n]
            if m[0] != plain.DATA:
                if h["frames"]:                             # never reached on a well-formed stream
                    out(dst, plain.data_messages(bytes(h["frames"])))
                    h["frames"].clear()
                out(dst, n.to_bytes(2, "big") + m)
                continue
            h["frames"] += m[1:]
            while len(h["frames"]) >= 4:
                k = int.from_bytes(h["frames"][:4], "big")
                if len(h["frames"]) < 4 + k:
                    break
                f = bytes(h["frames"][4:4 + k])
                del h["frames"][:4 + k]
                rid = _response_request_id(f) if from_p and rec["watch"] else None
                if rid is not None and rid in rec["watch"]:
                    with rec["cv"]:
                        rec["held"][rid] = f
                        rec["cv"].notify_all()
                    continue                                 # p's answer to the tap's own frame: not the partner's
                out(dst, plain.data_messages(plain.frame(f)))

    def send(self, rec, frame_bytes, request_id, timeout):
        """Send p, on relayed connection `rec`, one frame of the tap's own; return p's answer to it (the frame whose
        response carries `request_id`), kept from the partner, or None at the timeout."""
        with rec["cv"]:
            rec["watch"].add(request_id)
            rec["inject"].append(frame_bytes)
            end = time.monotonic() + timeout
            while request_id not in rec["held"]:
                left = end - time.monotonic()
                if left <= 0:
                    return None
                rec["cv"].wait(left)
            return rec["held"].pop(request_id)


def _response_request_id(f):
    """The `request_id` of a frame that is an EXECUTE_RESPONSE, else None. Decoding is the suite's codec."""
    from . import session as S
    try:
        e, _, _ = S.decode_frame(f)
    except Exception:
        return None
    root = e.get("root") if isinstance(e, dict) else None
    if not (isinstance(root, dict) and root.get("type") == S.RESPONSE and isinstance(root.get("data"), dict)):
        return None
    return root["data"].get("request_id")

def frames(stream):
    """The frames one half of a `plain` connection carried (ENTITY-CHANNEL-PLAIN §2): after the 36-byte opening (the
    initiator's) or the 33-byte answer (the responder's), transport messages `len16 ‖ type ‖ body`; the DATA bodies are
    the frame stream, each frame `len32 ‖ bytes`. Returns the whole frames, in order."""
    b = bytes(stream)
    if b[:len(plain.OPENING)] == plain.OPENING:
        i = len(plain.OPENING) + 32
    elif b[:1] == b"\x00":
        i = 33
    else:
        return []
    fs, out = bytearray(), []
    while i + 2 <= len(b):
        n = int.from_bytes(b[i:i + 2], "big")
        if n == 0 or i + 2 + n > len(b):
            break
        m = b[i + 2:i + 2 + n]
        i += 2 + n
        if m[0] == plain.DATA:
            fs += m[1:]
    while len(fs) >= 4:
        n = int.from_bytes(fs[:4], "big")
        if len(fs) < 4 + n:
            break
        out.append(bytes(fs[4:4 + n]))
        del fs[:4 + n]
    return out
