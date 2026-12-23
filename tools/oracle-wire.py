#!/usr/bin/env python3
"""oracle-wire — what validate-peer actually sent and what the peer actually answered, from the wire, not its source.

    tools/peer-run.py up <peer> --channel plain --posture signoff
    tools/peer-run.py py <peer> -- /repo/tools/oracle-wire.py relay /out/capture/<name> [idle_s]     (in the background)
    tools/peer-run.py oracle <peer> -- -addr 127.0.0.1:9100 -category <cat> -only <cat>.<check>
    tools/oracle-wire.py frames output/capture/<name> [--grep TEXT]

`relay` listens on 127.0.0.1:9100 inside the peer's pod, relays every connection to the peer at :9000 byte for byte, keeps
both directions per connection, and exits after `idle_s` (default 60) with no traffic. It answers nothing and signs
nothing. `frames` reads a capture made over `plain` (ENTITY-CHANNEL-PLAIN: the opening, then len16 ‖ type ‖ body
transport messages, DATA bodies carrying 4-byte-length-prefixed CBOR frames) and prints each request with the answer
whose `request_id` matches it. Its CBOR reader is deliberately lenient (it shows tags and negative integers as they are),
because a capture is read to see what was sent, never to judge it.

Why: validate-peer's message is a summary written by the same judgement that scores the check. Where it and our
observation disagree, read the frames before treating either as the fact (prohibition 3 still holds: this reads its run,
never its code). Host python3 / the pinned interpreter, stdlib only.
"""

import os
import socket
import sys
import threading
import time
from pathlib import Path


def relay(out, idle=60.0):
    os.makedirs(out, exist_ok=True)
    last, n = [time.time()], [0]

    def pump(a, b, f):
        with open(f, "ab") as fh:
            while True:
                try:
                    d = a.recv(65536)
                except OSError:
                    d = b""
                if not d:
                    try:
                        b.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass
                    return
                fh.write(d)
                fh.flush()
                last[0] = time.time()
                try:
                    b.sendall(d)
                except OSError:
                    return

    ls = socket.socket()
    ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind(("127.0.0.1", 9100))
    ls.listen(64)
    ls.settimeout(1)
    print("relay up on 127.0.0.1:9100 -> 127.0.0.1:9000", flush=True)
    while time.time() - last[0] < idle:
        try:
            c, _ = ls.accept()
        except socket.timeout:
            continue
        u = socket.create_connection(("127.0.0.1", 9000))
        n[0] += 1
        k = n[0]
        threading.Thread(target=pump, args=(c, u, f"{out}/{k:04d}.c2s"), daemon=True).start()
        threading.Thread(target=pump, args=(u, c, f"{out}/{k:04d}.s2c"), daemon=True).start()
    print(f"relay idle, {n[0]} connection(s)", flush=True)


def _item(b, i):
    ib = b[i]
    mt, ai = ib >> 5, ib & 31
    i += 1
    if ai < 24:
        n = ai
    elif ai in (24, 25, 26, 27):
        w = 1 << (ai - 24)
        n = int.from_bytes(b[i:i + w], "big")
        i += w
    else:
        raise ValueError(f"indefinite or reserved length (0x{ib:02x})")
    if mt == 0:
        return n, i
    if mt == 1:
        return ("NEG", -1 - n), i
    if mt == 2:
        return ("BYTES", bytes(b[i:i + n])), i + n
    if mt == 3:
        return b[i:i + n].decode("utf8", "replace"), i + n
    if mt == 4:
        out = []
        for _ in range(n):
            v, i = _item(b, i)
            out.append(v)
        return out, i
    if mt == 5:
        out = {}
        for _ in range(n):
            k, i = _item(b, i)
            v, i = _item(b, i)
            out[k if isinstance(k, (str, int)) else repr(k)] = v
        return out, i
    if mt == 6:
        v, i = _item(b, i)
        return ("TAG", n, v), i
    return {20: False, 21: True, 22: None}.get(ai, ("SIMPLE", n)), i


def frames_of(raw, initiator):
    raw = raw[36:] if initiator else raw[33:]          # "ECP" 0x01 ‖ r_i  /  0x00 ‖ r_r
    stream, i = bytearray(), 0
    while i + 3 <= len(raw):
        ln, t = int.from_bytes(raw[i:i + 2], "big"), raw[i + 2]
        if t == 0x01:
            stream += raw[i + 3:i + 2 + ln]
        i += 2 + ln
    out, j = [], 0
    while j + 4 <= len(stream):
        ln = int.from_bytes(stream[j:j + 4], "big")
        fb = bytes(stream[j + 4:j + 4 + ln])
        j += 4 + ln
        try:
            out.append(_item(fb, 0)[0])
        except (ValueError, IndexError) as e:
            out.append(("UNDECODABLE", str(e), fb[:40].hex()))
    return out


def _short(v):
    if isinstance(v, tuple) and v and v[0] == "BYTES":
        return "h'" + v[1][:8].hex() + ("…'" if len(v[1]) > 8 else "'")
    if isinstance(v, tuple):
        return [_short(x) for x in v]
    if isinstance(v, dict):
        return {str(k)[:24]: _short(x) for k, x in v.items()}
    if isinstance(v, list):
        return [_short(x) for x in v]
    return v


def frames(d, grep=None):
    for cf in sorted(Path(d).glob("*.c2s")):
        sent = frames_of(cf.read_bytes(), True)
        got = frames_of(cf.with_suffix(".s2c").read_bytes(), False) if cf.with_suffix(".s2c").is_file() else []
        answers = {}
        for f in got:
            try:
                answers[f["root"]["data"]["request_id"]] = f["root"]["data"]
            except (KeyError, TypeError):
                pass
        for f in sent:
            try:
                r = f["root"]["data"]
            except (KeyError, TypeError):
                continue
            a = answers.get(r.get("request_id"))
            if grep and grep not in repr(f) + repr(a):
                continue
            print(f"{cf.stem} {r.get('operation')} {r.get('uri')}")
            print(f"    sent:   {_short(f)}")
            if a:
                res = a.get("result", {})
                print(f"    answer: {a.get('status')} {res.get('type')} {_short(res.get('data'))}")
            else:
                print("    answer: none on this connection")


if __name__ == "__main__":
    if len(sys.argv) >= 3 and sys.argv[1] == "relay":
        relay(sys.argv[2], float(sys.argv[3]) if len(sys.argv) > 3 else 60.0)
    elif len(sys.argv) >= 3 and sys.argv[1] == "frames":
        frames(sys.argv[2], sys.argv[4] if len(sys.argv) > 4 and sys.argv[3] == "--grep" else None)
    else:
        print(__doc__)
        sys.exit(2)
