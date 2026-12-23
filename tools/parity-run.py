#!/usr/bin/env python3
"""parity-run — run validate-peer and the suite over the declared peer set, the way a parity number is made.

    tools/parity-run.py --run <name> [--decl tools/parity-run.diag] [--peers a,b] [--modes plain,ecs]

Reads the run from tools/parity-run.diag (peers, partners, batches, modes, items) and writes everything under
output/parity/<name>/:

    CHECK-SET.md                   the check set the run read, copied at its start
    RUN.diag                       what ran: repo commit, check-set / declaration / IMPLEMENTS digests, items per
                                   mode, each instrument's exit, start and finish
    <channel>/oracle/<peer>.json   validate-peer's report, and <peer>.provenance.diag beside it
    <channel>/suites/<suite>/<peer>.diag   the suite's verdict
    logs/<peer>.<channel>.log

Per peer and channel, each instrument gets a FRESH peer: up (posture) → partner → validate-peer → down, then
up → partner → suite → down. Neither instrument runs on state the other left behind.

Refused, before any pod starts:
  - uncommitted changes under checkset/, the suite, tools/ or postures/ — a run's inputs must be recoverable from git;
  - an existing output/parity/<name>/ — runs are never overwritten;
  - a `cnf-<peer>` pod that is already up — it may be someone else's.
At the end it runs tools/parity.py over the run. A run over every declared peer and mode writes
docs/status/PARITY.md; a partial run writes output/parity/<name>/PARITY.md only.

Host python3, stdlib only. Exit: 0 ran and scored · 1 an instrument did not run, or the run could not be scored ·
2 refused.
"""

from __future__ import annotations

import argparse
import hashlib
import subprocess
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cbordiag  # noqa: E402

sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parent.parent
PR = [sys.executable, str(ROOT / "tools/peer-run.py")]
CHECKSET = ROOT / "checkset/entity-core-protocol/CHECK-SET-ENTITY-CORE-PROTOCOL.md"


def die(msg: str, code: int = 2):
    print(f"parity-run: {msg}", file=sys.stderr)
    sys.exit(code)


def sha256(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def git(*args) -> str:
    return subprocess.run(["git", "-C", str(ROOT), *args], check=True, text=True, capture_output=True).stdout


def pod_up(peer: str) -> bool:
    return subprocess.run(["podman", "pod", "exists", f"cnf-{peer}"], capture_output=True).returncode == 0


def items_for(mode: dict, suite: str) -> list[str]:
    parity = subprocess.run([sys.executable, str(ROOT / "tools/parity.py"), "--list-items", "--suite", suite],
                            check=True, text=True, capture_output=True).stdout.strip().split(",")
    if mode["items"] == "parity":
        return parity
    unknown = [i for i in mode["items"] if i not in parity]
    if unknown:
        die(f"mode {mode['channel']}: not parity items of {suite} (no validate-peer join, or not in IMPLEMENTS): "
            + ", ".join(unknown))
    return list(mode["items"])


def step(log, argv: list[str], timeout: int | None = None) -> int:
    log.write(f"== {time.strftime('%T')} {' '.join(argv[1:])}\n")
    log.flush()
    try:
        return subprocess.run(argv, stdout=log, stderr=subprocess.STDOUT, timeout=timeout, cwd=ROOT).returncode
    except subprocess.TimeoutExpired:
        log.write(f"== TIMEOUT after {timeout} s\n")
        return 124


def one(decl: dict, run: Path, peer: str, mode: dict, items: list[str], exits: dict):
    ch, suite = mode["channel"], decl["suite"]
    odir, sdir = run / ch / "oracle", run / ch / "suites" / suite
    rec = exits.setdefault(f"{peer}.{ch}", {})

    def start(log) -> bool:
        if step(log, PR + ["up", peer, "--channel", ch, "--posture", decl["posture"]]) != 0:
            return False
        return not mode.get("partner") or step(log, PR + ["partner", peer, decl["partner"][peer]]) == 0

    with open(run / "logs" / f"{peer}.{ch}.log", "w") as log:
        try:
            if not start(log):
                rec["oracle"] = rec["suite"] = "did not start"
                return
            rec["oracle"] = step(log, PR + ["oracle", peer], decl["timeouts_s"]["oracle"])
            src = ROOT / "output/runs/pods/validate-peer"
            for f in (f"{peer}.json", f"{peer}.provenance.diag"):
                if (src / f).is_file():
                    (odir / f).write_bytes((src / f).read_bytes())
            step(log, PR + ["down", peer])
            if not start(log):
                rec["suite"] = "did not start"
                return
            out = "/out/" + str((sdir / peer).relative_to(ROOT / "output"))
            rec["suite"] = step(log, PR + ["py", "--cwd", f"suites/{suite}", peer, "--", "run.py",
                                           "-addr", "127.0.0.1:9000", "-channel", ch, "-profile", "core",
                                           "-posture", f"/out/peers/{peer}/UP.diag", "-items", ",".join(items),
                                           "-out", out], decl["timeouts_s"]["suite"])
        finally:
            step(log, PR + ["down", peer])


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--run", required=True, help="the run's name: output/parity/<name>/")
    ap.add_argument("--decl", type=Path, default=ROOT / "tools/parity-run.diag")
    ap.add_argument("--peers", help="a subset of the declared peers, comma-separated")
    ap.add_argument("--modes", help="a subset of the declared channels, comma-separated")
    a = ap.parse_args()

    decl = cbordiag.parse(a.decl.read_text())
    suite = decl["suite"]
    declared = [p for b in decl["batches"] for p in b]
    peers = a.peers.split(",") if a.peers else declared
    if set(peers) - set(declared):
        die("not declared: " + ", ".join(sorted(set(peers) - set(declared))))
    modes = [m for m in decl["modes"] if not a.modes or m["channel"] in a.modes.split(",")]
    if not modes:
        die(f"no declared mode in {a.modes!r}")
    dirty = git("status", "--porcelain", "--", "checkset", f"suites/{suite}", "tools", "postures").strip()
    if dirty:
        die("uncommitted changes in the run's inputs — commit them first, so the run can be recovered:\n" + dirty)
    run = ROOT / "output" / "parity" / a.run
    if run.exists():
        die(f"{run.relative_to(ROOT)} exists; runs are never overwritten")
    busy = [p for p in peers if pod_up(p)]
    if busy:
        die("pod(s) already up, possibly someone else's: " + ", ".join(f"cnf-{p}" for p in busy))
    items = {m["channel"]: items_for(m, suite) for m in modes}

    for m in modes:
        (run / m["channel"] / "oracle").mkdir(parents=True)
        (run / m["channel"] / "suites" / suite).mkdir(parents=True)
    (run / "logs").mkdir()
    # the check set the verdicts will read, beside them: tools/parity.py --run scores against this copy, and refuses if
    # its digest is not the one every verdict records
    (run / "CHECK-SET.md").write_bytes(CHECKSET.read_bytes())
    head = {"repo_commit": git("rev-parse", "HEAD").strip(), "check_set_sha256": sha256(CHECKSET),
            "decl": str(a.decl.relative_to(ROOT)), "decl_sha256": sha256(a.decl),
            "implements_sha256": sha256(ROOT / "suites" / suite / "IMPLEMENTS"), "suite": suite,
            "posture": decl["posture"], "peers": peers,
            "partners": {p: decl["partner"][p] for p in peers}, "items": items,
            "started_at": int(time.time())}
    cbordiag_write(run / "RUN.diag", head)

    exits: dict = {}
    for m in modes:
        for batch in decl["batches"]:
            ts = [threading.Thread(target=one, args=(decl, run, p, m, items[m["channel"]], exits))
                  for p in batch if p in peers]
            for t in ts:
                t.start()
            for t in ts:
                t.join()
            ch = m["channel"]
            done = [(p, exits.get(p + "." + ch, {})) for p in batch if p in peers]
            if not done:
                continue
            print("parity-run: %s batch done: " % ch + ", ".join(
                "%s oracle %s suite %s" % (p, e.get("oracle"), e.get("suite")) for p, e in done), flush=True)
    head["exits"] = exits
    head["finished_at"] = int(time.time())
    cbordiag_write(run / "RUN.diag", head)
    left = [p for p in peers if pod_up(p)]
    if left:
        print("parity-run: ⚠ pods still up: " + ", ".join(f"cnf-{p}" for p in left), file=sys.stderr)

    full = set(peers) == set(declared) and len(modes) == len(decl["modes"])
    argv = [sys.executable, str(ROOT / "tools/parity.py"), "--run", str(run)]
    if not full:
        argv += ["--out", str(run / "PARITY.md")]
    r = subprocess.run(argv, cwd=ROOT)
    # the suite exits 0 (every item passed), 1 (it ran; some did not pass) or 2 (it could not run); validate-peer's FAILs
    # are parity.py's to refuse. Anything else — a timeout, a peer that did not start — is a run that did not happen
    bad = any(e.get("suite") not in (0, 1) for e in exits.values()) or \
        any(not isinstance(v, int) for e in exits.values() for v in e.values())
    return 1 if bad or r.returncode != 0 else 0


def cbordiag_write(path: Path, rec: dict):
    text = cbordiag.emit(rec) + "\n"
    if cbordiag.parse(text) != rec:
        die(f"{path} does not round-trip through the diag codec")
    path.write_text(text)


if __name__ == "__main__":
    sys.exit(main())
