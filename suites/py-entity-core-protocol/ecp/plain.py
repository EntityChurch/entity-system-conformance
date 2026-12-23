"""The `plain` channel binding (ENTITY-CHANNEL-PLAIN.md 1.2 §1-§4) and the core's transport messages
(ENTITY-CORE-PROTOCOL.md 0.8.3.40 §4.0), as a client over TCP.

    initiator:  "ECP" 0x01 ‖ r_i          responder: 0x00 ‖ r_r
    binding value = SHA-256("entity-core-plain/1" ‖ r_i ‖ r_r)
    T = len16 ‖ type ‖ body ; 1 ≤ len ≤ 65,535      type 0x01 DATA, 0x02 CLOSE (empty body)
    frame = 4-byte big-endian length ‖ CBOR (§1.6), carried in DATA bodies; boundaries carry no meaning
"""

import hashlib
import json
import secrets
import socket
import time

from . import paths

PREFIX = b"entity-core-plain/1"
OPENING = b"ECP\x01"
MAX_DATA = 65534
DATA, CLOSE = 0x01, 0x02


def binding_value(r_i, r_r):
    return hashlib.sha256(PREFIX + r_i + r_r).digest()


def kat():
    """CORE-PLAIN-KAT-1, offline: the pinned vectors and the PLAIN §2 printed value, with the item's
    negative control (r_i/r_r swapped, and one bit of r_r flipped, MUST NOT reproduce either value)."""
    with open(paths.PLAIN_VECTORS, encoding="utf-8") as f:
        doc = json.load(f)
    ok = doc["prefix_utf8"].encode() == PREFIX and bytes.fromhex(doc["prefix_hex"]) == PREFIX
    rows = []
    control = True
    for v in doc["vectors"]:
        r_i, r_r = bytes.fromhex(v["r_i_hex"]), bytes.fromhex(v["r_r_hex"])
        bv = binding_value(r_i, r_r)
        row = {"id": v["id"],
               "binding_value": bv == bytes.fromhex(v["binding_value_hex"]),
               "initiator_opening": OPENING + r_i == bytes.fromhex(v["initiator_opening_hex"]),
               "responder_opening": b"\x00" + r_r == bytes.fromhex(v["responder_opening_hex"])}
        if v["id"] == "spec-known-answer":
            row["printed_value"] = bv.hex() == "917fd699dcdbc1a6859d60c57d76af31237ff191ecf8a9603929992367b323b5"
        ok = ok and all(x for k, x in row.items() if k != "id")
        flipped = bytes([r_r[0] ^ 1]) + r_r[1:]
        for alt in (binding_value(r_r, r_i), binding_value(r_i, flipped)):
            if alt in (bv, bytes.fromhex(v["binding_value_hex"])):
                control = False
        rows.append(row)
    return {"pass": ok, "rows": rows, "control_differed": control,
            "control_ran_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}


class Closed(Exception):
    pass


class Conn:
    """One TCP connection, with deadline-bounded reads. Records every byte the peer sent."""

    def __init__(self, addr, connect_timeout=5.0):
        host, port = addr.rsplit(":", 1)
        self.sock = socket.create_connection((host, int(port)), timeout=connect_timeout)
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.buf = bytearray()
        self.eof = False
        self.reset = False
        self.received_total = 0

    read_while_sending = False

    def send(self, b):
        if self.read_while_sending and len(b) > 65536:
            return self._send_reading(b)
        try:
            self.sock.sendall(b)
            return True
        except OSError:
            return False

    def _send_reading(self, b, chunk=65536):
        """Send b in chunks, draining whatever the peer sends between them into buf. A peer that answers a frame it
        refuses before the frame is all in, and then closes, has its answer read before the reset that follows can
        discard it (CORE-BOUND-PAYLOAD-1). False if the transport ended before b was all sent."""
        import select
        view, sent = memoryview(b), 0
        self.sock.settimeout(None)
        self.sock.setblocking(False)
        try:
            while sent < len(b):
                r, w, _ = select.select([self.sock], [self.sock], [], 30.0)
                if not r and not w:
                    return False
                if r:
                    try:
                        got = self.sock.recv(65536)
                    except (ConnectionResetError, OSError):
                        self.eof = self.reset = True
                        return False
                    if not got:
                        self.eof = True
                        return False
                    self.buf += got
                    self.received_total += len(got)
                if w:
                    try:
                        sent += self.sock.send(view[sent:sent + chunk])
                    except BlockingIOError:
                        pass
                    except OSError:
                        self.reset = True
                        return False
            return True
        finally:
            self.sock.setblocking(True)

    def _fill(self, deadline):
        """Read more bytes into buf. Returns True if bytes arrived, False on EOF/timeout."""
        if self.eof:
            return False
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False
        self.sock.settimeout(remaining)
        try:
            chunk = self.sock.recv(65536)
        except socket.timeout:
            return False
        except (ConnectionResetError, OSError):
            self.eof = True
            self.reset = True
            return False
        if not chunk:
            self.eof = True
            return False
        self.buf += chunk
        self.received_total += len(chunk)
        return True

    def read_exact(self, n, deadline):
        while len(self.buf) < n:
            if not self._fill(deadline):
                return None
        out = bytes(self.buf[:n])
        del self.buf[:n]
        return out

    def peek(self, n, deadline):
        """The first n buffered bytes, reading until they are in, WITHOUT consuming them; None on EOF or timeout
        (the buffer is left as it was, so a later read resumes at the same byte)."""
        while len(self.buf) < n:
            if not self._fill(deadline):
                return None
        return bytes(self.buf[:n])

    def wait_eof(self, deadline):
        """Wait until EOF or deadline. Returns ('eof'|'timeout', extra_bytes)."""
        while not self.eof:
            if not self._fill(deadline):
                break
        extra = bytes(self.buf)
        self.buf.clear()
        return ("eof" if self.eof else "timeout"), extra

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


def message(mtype, body=b""):
    m = bytes([mtype]) + body
    return len(m).to_bytes(2, "big") + m


def data_messages(stream, size=MAX_DATA):
    out = bytearray()
    for i in range(0, len(stream), size):
        out += message(DATA, stream[i:i + size])
    if not stream:
        out += message(DATA, b"")
    return bytes(out)


def frame(cbor_bytes):
    return len(cbor_bytes).to_bytes(4, "big") + cbor_bytes


class Channel:
    """The plain channel: opening, then transport messages and the frame stream above them."""

    def __init__(self, addr, r_i=None, timeout=5.0):
        self.conn = Conn(addr, timeout)
        self.r_i = r_i if r_i is not None else secrets.token_bytes(32)
        self.r_r = None
        self.binding = None
        self.fstream = bytearray()      # reassembled frame stream from the peer
        self.peer_closed = False        # peer sent CLOSE
        self.malformed = []             # transport-form violations in what the peer sent (CORE-TRANSPORT-SENT-FORM-1)
        self.messages_seen = 0
        self.after_close_bytes = 0

    def open(self, deadline):
        """Send the opening and read the responder's. Returns True on 0x00 ‖ r_r."""
        self.conn.send(OPENING + self.r_i)
        b = self.conn.read_exact(33, deadline)
        if b is None or b[0] != 0:
            self.opening_reply = b
            return False
        self.r_r = b[1:]
        self.binding = binding_value(self.r_i, self.r_r)
        return True

    def send_frame(self, cbor_bytes, close_after=False):
        out = data_messages(frame(cbor_bytes))
        if close_after:
            out += message(CLOSE)
        return self.conn.send(out)

    def send_raw(self, b):
        return self.conn.send(b)

    def _pump(self, deadline):
        """Read one transport message. Returns 'data', 'close', 'eof', 'timeout' or 'malformed'.
        Nothing is consumed until the whole message is in: a deadline that falls mid-message leaves the header in the
        buffer, and a message is recorded as truncated only when the stream ends inside it."""
        hdr = self.conn.peek(2, deadline)
        if hdr is None:
            if self.conn.eof and self.conn.buf:
                self.malformed.append("truncated transport message")
                self.conn.buf.clear()
            return "eof" if self.conn.eof else "timeout"
        n = int.from_bytes(hdr, "big")
        if n == 0:
            del self.conn.buf[:2]
            self.malformed.append("len16 = 0")
            return "malformed"
        whole = self.conn.peek(2 + n, deadline)
        if whole is None:
            if self.conn.eof:
                self.malformed.append("truncated transport message")
                self.conn.buf.clear()
                return "eof"
            return "timeout"
        del self.conn.buf[:2 + n]
        m = whole[2:]
        self.messages_seen += 1
        if self.peer_closed:
            self.after_close_bytes += 2 + n
            self.malformed.append("message after the peer's CLOSE")
        t, body = m[0], m[1:]
        if t == DATA:
            self.fstream += body
            return "data"
        if t == CLOSE:
            if body:
                self.malformed.append("CLOSE with a body")
            self.peer_closed = True
            return "close"
        self.malformed.append("unknown transport type 0x%02x" % t)
        return "malformed"

    def next_event(self, deadline):
        """('frame', bytes) | ('close',) | ('eof',) | ('timeout',) | ('malformed',)."""
        while True:
            if len(self.fstream) >= 4:
                n = int.from_bytes(self.fstream[:4], "big")
                if len(self.fstream) >= 4 + n:
                    fb = bytes(self.fstream[4:4 + n])
                    del self.fstream[:4 + n]
                    return ("frame", fb)
            ev = self._pump(deadline)
            if ev == "data":
                continue
            return (ev,)

    def close(self):
        self.conn.close()
