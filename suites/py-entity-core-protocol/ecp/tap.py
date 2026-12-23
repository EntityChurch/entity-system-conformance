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
