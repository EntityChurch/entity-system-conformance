#!/usr/bin/env python3
"""peer-run — build a peer, start it, and run a suite or the reference oracle against it.

    tools/peer-run.py list
    tools/peer-run.py build <peer>... [--allow-dirty]
    tools/peer-run.py up <peer> [--channel plain] [--posture open]
    tools/peer-run.py py [--cwd suites/<name>] <peer> -- <script.py> [args...]   pinned interpreter, in the peer's pod
    tools/peer-run.py local [--cwd suites/<name>] -- <script.py> [args...]      pinned interpreter, no peer, no network
    tools/peer-run.py local --image <image> [--cwd suites/<name>] -- <argv...>  any argv in <image>, no peer, no network
    tools/peer-run.py exec [--image <image>] [--cwd suites/<name>] <peer> -- <argv...>
                                                                                 any argv, in the peer's pod: in <image>
                                                                                 (a suite's own runtime), else a minimal
                                                                                 musl image (a static x86_64 binary)
    tools/peer-run.py oracle <peer> [-- <extra validate-peer args>]
    tools/peer-run.py identity <peer>
    tools/peer-run.py partner <peer> <other>                                     <other> as a second party in <peer>'s pod
    tools/peer-run.py down <peer>

Every peer runs in its own pod with NO network (`podman pod create --network none`): the server and the
client share only the pod's loopback, so a run cannot reach anything but the peer under test. Inside the
pod the peer is at 127.0.0.1:<port> (default 9000).

Peers are declared in tools/peer-hosts.diag. Keystone's hosts are built from keystone's own table, read in
place, with keystone's tree mounted READ-ONLY; build caches and outputs live under output/peers/. The
ground-up peers are built from `git archive HEAD` of their repository, so their uncommitted work never
reaches a run.

What is RECORDED, because a verdict names a peer's identity and not just its name (ADR-0003 §7):
  output/peers/<peer>/IDENTITY.diag   at build: repo, commit, whether the tree was clean, artifact digest
  output/peers/<peer>/UP.diag         at up: identity + channel, posture (name and file digest), server argv
`identity` prints UP.diag if the peer is up, else IDENTITY.diag. Every record is CBOR diagnostic
notation (RFC 8949 §8), the corpus format; the one JSON file written is the seed policy a peer reads.

⛔ A dirty source tree is refused unless --allow-dirty, and then the dirty paths are recorded in the
identity: a peer built from uncommitted edits is not a pinned identity, and the record says so. A
ground-up peer is built from `git archive HEAD`, so its checkout's uncommitted paths never reach the
artifact: `tree_clean` stays true, and the paths are recorded as `checkout_paths_excluded`.

Host python3, stdlib only. Read-only on every sibling tree. Exit: 0 ok · 1 failed · 2 could not look.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import importlib.util
import json
import os
import shlex
import shutil
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cbordiag  # noqa: E402  — tools' own codec

sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parent.parent
CHURCH = ROOT.parent
HOSTS = ROOT / "tools" / "peer-hosts.diag"
OUT = ROOT / "output"
PEERS_OUT = OUT / "peers"
POSTURES = ROOT / "postures"
PYRT_TGZ = OUT / "cache" / "pyrt.tgz"
LOADER = OUT / "cache" / "ld-musl-x86_64.so.1"
PYRT = OUT / "pyrt"
# Pinned in the Makefile too (MUSL_IMAGE); the client container. One value, read from there.
PORT = 9000
CAPS = ["--memory=2g", "--memory-swap=2g", "--pids-limit=1024"]
NOLABEL = ["--security-opt", "label=disable"]


def die(msg: str, code: int = 1):
    print(f"peer-run: {msg}", file=sys.stderr)
    sys.exit(code)


def sh(argv: list[str], check=True, capture=False, **kw) -> subprocess.CompletedProcess:
    r = subprocess.run(argv, text=True, capture_output=capture, **kw)
    if check and r.returncode != 0:
        if capture:
            sys.stderr.write(r.stdout + r.stderr)
        die(f"command failed ({r.returncode}): {shlex.join(argv)[:300]}")
    return r


def musl_image() -> str:
    for line in (ROOT / "Makefile").read_text().splitlines():
        if line.startswith("MUSL_IMAGE"):
            return line.split("=", 1)[1].strip()
    die("could not read MUSL_IMAGE from the Makefile", 2)


def catalog() -> dict:
    cfg = cbordiag.parse(HOSTS.read_text())
    ks = cfg["keystone"]
    kroot = CHURCH / ks["repo"]
    table = kroot / ks["table"]
    peers = {}
    if not table.is_file():
        print(f"peer-run: ⚠ could not look at keystone's table {table} — keystone peers unavailable", file=sys.stderr)
    else:
        rows = [l.split("\t") for l in table.read_text().splitlines() if l and not l.startswith("#")]
        head, body = rows[0], rows[1:]
        for r in body:
            row = dict(zip(head, r))
            if row["peer"] in ks["peers"]:
                peers[row["peer"]] = {"kind": "keystone", "repo": ks["repo"], "root": kroot,
                                      "lineage": "keystone (generated)", "posture": ks["posture"], **row}
        missing = set(ks["peers"]) - peers.keys()
        if missing:
            die(f"keystone's table has no row for {sorted(missing)} — the catalog names a peer keystone does not", 2)
    for name, g in cfg["ground-up"].items():
        peers[name] = {"kind": "ground-up", "root": CHURCH / g["repo"], "lineage": f"ground-up ({g['repo']})", **g}
    return peers


def peer(name: str) -> dict:
    cat = catalog()
    if name not in cat:
        die(f"no peer {name!r}; declared: {', '.join(cat)}", 2)
    return cat[name]


def git(root: Path, *args) -> str:
    return sh(["git", "-C", str(root), *args], capture=True).stdout.strip()


def sha256(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def image_id(ref: str) -> str:
    return sh(["podman", "image", "inspect", "--format", "{{.Id}}", ref], capture=True).stdout.strip()


# ── build ──────────────────────────────────────────────────────────────────────────────────────────


def build(name: str, allow_dirty: bool, ref: str = "HEAD"):
    """`ref` rebuilds a commit other than the checkout's HEAD (a frozen run's build whose image is gone), by
    `git archive <ref>`: read-only in the peer's tree, and its checkout is not moved."""
    p = peer(name)
    root = p["root"]
    if not (root / ".git").exists():
        die(f"could not look: no repository at {root}", 2)
    commit = git(root, "rev-parse", "--verify", ref + "^{commit}")
    if ref != "HEAD" and p["kind"] != "ground-up":
        die(f"{name} is built from its live tree, so --commit cannot rebuild it", 2)
    dirty = [l for l in git(root, "status", "--porcelain").splitlines() if l.strip()]
    # A ground-up peer is built from `git archive HEAD`: uncommitted edits cannot reach it, and the commit pins it.
    # A keystone host is built from the LIVE tree (its build reads untracked artifacts), so there dirt is identity.
    if ref != "HEAD":
        print(f"   {p['repo']}: built from {commit[:12]}, not the checkout's HEAD; the checkout is not touched")
    if p["kind"] == "ground-up" and dirty:
        print(f"   {p['repo']}: {len(dirty)} uncommitted path(s) in the checkout, EXCLUDED by git archive")
        excluded, dirty = dirty, []
    else:
        excluded = []
    if dirty and not allow_dirty:
        die(f"{p['repo']} has {len(dirty)} uncommitted path(s) — a peer built from them is not a pinned identity.\n"
            f"  first: {dirty[:5]}\n  Re-run with --allow-dirty to build anyway; the dirty paths are then recorded.")
    d = PEERS_OUT / name
    d.mkdir(parents=True, exist_ok=True)
    ident = {"peer": name, "lineage": p["lineage"], "repo": p["repo"], "commit": commit,
             "tree_clean": not dirty, "built_at": int(time.time())}
    if dirty:
        ident["dirty_paths"] = dirty
    if excluded:  # the artifact is HEAD, so tree_clean holds; the checkout's state is still recorded, never hidden
        ident["checkout_paths_excluded"] = excluded
    if p["kind"] == "keystone":
        (d / "build").mkdir(exist_ok=True)
        bin_ = d / "bin"
        sh(["rm", "-rf", str(bin_)])
        bin_.mkdir()
        print(f"== build keystone {name} @ {commit[:12]} in {p['image']}")
        sh(["podman", "run", "--rm", *NOLABEL, "-v", f"{root}:/work:ro", "-v", f"{d/'build'}:/build",
            "-v", f"{bin_}:/out", p["image"], "sh", "-c", p["build"]])
        if not (bin_ / "host").exists():
            die(f"keystone {name}'s build left no /out/host")
        ident.update(image=p["image"], image_id=image_id(p["image"]),
                     artifacts={f.name: sha256(f) for f in sorted(bin_.iterdir()) if f.is_file()})
    else:
        tag = f"localhost/cnf-{name}:{commit[:12]}"
        print(f"== build {name} @ {commit[:12]} -> {tag}")
        if p.get("build") == "go-outside-buildah":
            build_go_outside_buildah(root, d, tag, commit)
            ident.update(image=tag, image_id=image_id(tag), built_with="go-outside-buildah")
            write_record(d / "IDENTITY.diag", ident)
            print(f"   {name}: {ident['image_id'][:12]} recorded in {d/'IDENTITY.diag'}")
            return
        arch = subprocess.Popen(["git", "-C", str(root), "archive", "--format=tar", commit], stdout=subprocess.PIPE)
        argv = ["podman", "build", "-q", "-t", tag, "-f", "Dockerfile"]
        if p.get("target"):
            argv += ["--target", p["target"]]
        r = subprocess.run(argv + ["-"], stdin=arch.stdout)
        arch.wait()
        if r.returncode != 0 or arch.returncode != 0:
            die(f"build of {name} failed")
        ident.update(image=tag, image_id=image_id(tag))
    write_record(d / "IDENTITY.diag", ident)
    print(f"   {name}: {ident.get('image_id', '')[:12] or ''} recorded in {d/'IDENTITY.diag'}")


def build_go_outside_buildah(root: Path, d: Path, tag: str, commit: str):
    """core-go's Dockerfile, its two stages run by hand. On this host buildah's persistent `/go/pkg/mod` cache
    mount is stale and every module resolves to "no required module provides package"; a plain container with a
    cache of OUR OWN builds the same tree. Same base images, same build command, same runtime layout."""
    src, cache, bins = d / "src", d / "gocache", d / "gobin"
    sh(["rm", "-rf", str(src), str(bins)])
    src.mkdir(parents=True); bins.mkdir(); cache.mkdir(exist_ok=True)
    arch = subprocess.Popen(["git", "-C", str(root), "archive", "--format=tar", commit], stdout=subprocess.PIPE)
    sh(["tar", "-x", "-C", str(src)], stdin=arch.stdout)
    arch.wait()
    sh(["podman", "run", "--rm", *NOLABEL, "-v", f"{src}:/src", "-v", f"{cache}:/cache", "-v", f"{bins}:/out",
        "-e", "GOMODCACHE=/cache/mod", "-e", "GOCACHE=/cache/build", "docker.io/library/golang:1.25-alpine",
        "sh", "-c", "apk add --no-cache git >/dev/null && cd /src/cmd && CGO_ENABLED=0 GOOS=linux "
                    "go build -trimpath -ldflags='-s -w' -o /out/ ./..."])
    (d / "Containerfile").write_text(
        "FROM docker.io/library/alpine:3.20\n"
        "RUN apk add --no-cache ca-certificates tzdata && addgroup -S entity && adduser -S -G entity -h /home/entity entity"
        " && mkdir -p /home/entity/.entity && chown -R entity:entity /home/entity\n"
        "COPY gobin/ /usr/local/bin/\nUSER entity\nWORKDIR /home/entity\nENV HOME=/home/entity\n")
    sh(["podman", "build", "-q", "-t", tag, "-f", str(d / "Containerfile"), str(d)])


def identity_of(name: str) -> dict:
    f = PEERS_OUT / name / "IDENTITY.diag"
    if not f.is_file():
        die(f"{name} is not built (no {f}); run: tools/peer-run.py build {name}", 2)
    return cbordiag.parse(f.read_text())


def write_record(path: Path, rec: dict):
    """A run record, as diag. Parsed back and compared before it is trusted: a record that does not
    round-trip is not a record."""
    text = cbordiag.emit(rec) + "\n"
    if cbordiag.parse(text) != rec:
        die(f"record for {path} does not round-trip through the diag codec", 2)
    path.write_text(text)


# ── up / down ──────────────────────────────────────────────────────────────────────────────────────


def pod(name: str) -> str:
    return f"cnf-{name}"


def ensure_pyrt():
    if (PYRT / "python" / "bin" / "python3.12").exists():
        return
    if not PYRT_TGZ.is_file() or not LOADER.is_file():
        die("the pinned interpreter is not cached; run `make build` once (it needs network the first time)", 2)
    PYRT.mkdir(parents=True, exist_ok=True)
    sh(["tar", "-xzf", str(PYRT_TGZ), "-C", str(PYRT)])
    sh(["install", "-m", "0755", str(LOADER), str(PYRT / "ld-musl-x86_64.so.1")])


def fill(argv: list[str], **kv) -> list[str]:
    out = []
    for a in argv:
        for k, v in kv.items():
            a = a.replace("{" + k + "}", str(v))
        out.append(a)
    return out


# ---------------------------------------------------------------- the peer's key, where validate-peer looks for it
# A posture that declares `conformance` starts the peer under a fixed name with its §7a test handlers on, the way the
# owners' sign-off runs do, and gives it a home directory that is mounted into the oracle's container too:
# validate-peer finds the peer's key under $HOME/.entity/peers/*/keypair or $HOME/.entity/identities/* and co-signs
# as the peer (the multisig accept path). The suite gets the same key as `co_signing_seam` in UP.diag.
HOME_IN = "/home/cnf"
KS_SEED = bytes([0x11]) * 32          # keystone hosts' default identity seed (their run-s4.sh provisions the same)
PEM = ("-----BEGIN ENTITY PRIVATE KEY-----", "-----END ENTITY PRIVATE KEY-----")


def _ed25519_public(seed: bytes) -> bytes:
    spec = importlib.util.spec_from_file_location("cnf_ed25519", ROOT / "suites/py-entity-core-protocol/ecp/ed25519.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m.public_key(seed)


def provision_key(home: Path, how: str, seed: bytes):
    """Write p's key where the peer reads it: `peers/<n>` (keystone, Go convention) or `identities/<n>` (core-py)."""
    kind, name = how.split(":", 1)
    body = "\n".join([PEM[0], base64.b64encode(seed).decode(), PEM[1]]) + "\n"
    if kind == "peers":
        d = home / ".entity" / "peers" / name
        d.mkdir(parents=True, exist_ok=True)
        (d / "keypair").write_text(body)
    elif kind == "identities":
        d = home / ".entity" / "identities"
        d.mkdir(parents=True, exist_ok=True)
        (d / name).write_text(body)
        (d / f"{name}.json").write_text(json.dumps({"peer_id": "", "public_key":
                                                    base64.b64encode(_ed25519_public(seed)).decode()}) + "\n")
    else:
        die(f"unknown key provisioning {how!r}", 2)


def read_key_seed(home: Path) -> bytes | None:
    """The Ed25519 seed of the one key the peer holds in its home, or None."""
    found = list((home / ".entity" / "peers").glob("*/keypair")) + \
        [f for f in (home / ".entity" / "identities").glob("*") if f.is_file() and f.suffix != ".json"]
    seeds = set()
    for f in found:
        lines = f.read_text().strip().splitlines()
        if len(lines) == 3 and lines[0].strip() == PEM[0]:
            sd = base64.b64decode(lines[1])
            if len(sd) == 32:
                seeds.add(sd)
    return seeds.pop() if len(seeds) == 1 else None


def _start_server(name: str, in_pod: str, srv: str, port: int, channel: str, posture: str, state: Path,
                  fresh_pod: bool, conformance: bool = True):
    """Start peer `name`'s server as container `srv` in pod(in_pod), listening on 127.0.0.1:`port`, and wait until it
    listens. `state` holds its derived seed policy and its home. `conformance=False` starts it without the posture's
    §7a start and key provisioning, so it holds a key of its own (a partner, never the peer under test)."""
    p = peer(name)
    ident = identity_of(name)
    pf = POSTURES / f"{posture}.diag"
    if not pf.is_file():
        die(f"no posture {posture!r} (no {pf})", 2)
    pdecl = cbordiag.parse(pf.read_text())
    state.mkdir(parents=True, exist_ok=True)
    # The peers' --seed-policy flags read JSON (keystone's shared schema), so the policy is DERIVED here
    # from the declared .diag; it is never authored as JSON.
    seed = state / "seed-policy.json"
    # A posture with no seed policy hands the peer its own flag instead (`signoff`): nothing to derive.
    seed.write_text(json.dumps(pdecl.get("seed_policy", {}), indent=2) + "\n")
    if fresh_pod:
        down(in_pod, quiet=True)
    conf = conformance and bool(pdecl.get("conformance"))
    home = state / "home"
    shutil.rmtree(home, ignore_errors=True)
    home.mkdir(parents=True)
    homev = ["-e", f"HOME={HOME_IN}", "-v", f"{home}:{HOME_IN}"]
    if fresh_pod:
        sh(["podman", "pod", "create", "--name", pod(in_pod), "--network", "none", "--userns=keep-id"], capture=True)
    if p["kind"] == "keystone":
        # Every keystone row's argv carries --debug-open-grants; a posture that names that flag is what it runs.
        if pdecl.get("keystone") != "--debug-open-grants":
            die(f"keystone hosts start under --debug-open-grants only (their table's argv); {posture!r} declares {pdecl.get('keystone')!r}", 2)
        argv = fill(shlex.split(p["server"]), HOST="/host/host", PORT=port, CHANNEL=channel)
        if conf:
            argv += pdecl["conformance"]["keystone"]
            provision_key(home, pdecl["conformance"]["keystone_key"], KS_SEED)
        run = ["podman", "run", "-d", "--pod", pod(in_pod), "--name", srv, *NOLABEL, *CAPS, *homev,
               "-v", f"{PEERS_OUT/name/'bin'}:/host:ro", ident["image"], *argv]
    else:
        if channel != "plain":
            argv = [a for a in p["server"] if a != "--accept-plain"]
        else:
            argv = list(p["server"])
        argv = fill(argv + p["posture"][posture], PORT=port, POSTURE_FILE="/posture/policy.json")
        if conf:
            cf = p.get("conformance")
            if not cf:
                die(f"{name} declares no `conformance` start in tools/peer-hosts.diag; posture {posture!r} needs one", 2)
            argv += cf["argv"]
            if cf.get("provision"):
                provision_key(home, cf["provision"], KS_SEED)
        if p.get("init"):
            launch = ["--entrypoint", "sh", ident["image"], "-c", f"{shlex.join(p['init'])} && exec {shlex.join(argv)}"]
        else:
            launch = ["--entrypoint", argv[0], ident["image"], *argv[1:]]
        run = ["podman", "run", "-d", "--pod", pod(in_pod), "--name", srv, *NOLABEL, *CAPS,
               # The pod maps our uid in (keep-id), so the image's home may not be writable: give it one.
               *(homev if conf else ["-e", "HOME=/tmp"]), "-v", f"{seed}:/posture/policy.json:ro", *launch]
    sh(run, capture=True)
    ensure_pyrt()
    probe = ("import socket,sys,time\n"
             "for i in range(240):\n"
             "  try: socket.create_connection(('127.0.0.1',%d),timeout=1).close(); sys.exit(0)\n"
             "  except OSError: time.sleep(0.25)\n"
             "sys.exit(1)\n" % port)
    r = client(in_pod, ["python", "-c", probe], check=False)
    if r.returncode != 0:
        logs = sh(["podman", "logs", srv], check=False, capture=True)
        sys.stderr.write((logs.stdout + logs.stderr)[-3000:])
        die(f"{name} did not listen on 127.0.0.1:{port} within 60 s")
    return pf, pdecl, argv, conf, home


def up(name: str, channel: str, posture: str):
    pf, pdecl, argv, conf, home = _start_server(name, name, f"{pod(name)}-server", PORT, channel, posture,
                                                PEERS_OUT / name, fresh_pod=True)
    p = peer(name)
    ident = identity_of(name)
    rec = {**ident, "channel": channel, "port": PORT, "server_argv": argv, "init_argv": p.get("init", []),
           "posture": {"name": posture, "file": str(pf.relative_to(ROOT)), "sha256": sha256(pf),
                       "realized_by": f"{pdecl['keystone']} (keystone table argv)" if p["kind"] == "keystone"
                       else "seed-policy file derived from the .diag"},
           "started_at": int(time.time())}
    if conf:
        sd = read_key_seed(home)
        if sd is None:
            die(f"{name}: posture {posture!r} needs the peer's key in its home, and {home} holds no single Ed25519 key", 2)
        rec["posture"]["co_signing_seam"] = {"kind": "k", "seed": sd}
        rec["posture"]["home"] = str(home.relative_to(ROOT))
    write_record(PEERS_OUT / name / "UP.diag", rec)
    print(f"{name} up: pod {pod(name)}, 127.0.0.1:{PORT} over {channel}, posture {posture} "
          f"({ident['repo']} @ {ident['commit'][:12]}{'' if ident['tree_clean'] else ', DIRTY'})")


PARTNER_PORT = 9001


def partner(name: str, other: str):
    """Start `other` as a SECOND PARTY in `name`'s pod, at 127.0.0.1:PARTNER_PORT, under `name`'s channel and posture
    but with a key of its own, and record it in `name`'s UP.diag. It is an existing peer, never one built here: the
    items that need a counterpart `name` dials (CORE-HANDSHAKE-DIALER-*) use it as the listener (AGENTS.md, *The
    dependency question*). Its identity is recorded beside the peer's, since a cross-peer result names both."""
    require_up(name)
    rec = cbordiag.parse((PEERS_OUT / name / "UP.diag").read_text())
    if rec.get("partner"):
        die(f"{name} already has a partner ({rec['partner']['name']}); `down {name}` and `up` again to change it", 2)
    srv = f"{pod(name)}-partner"
    pf, pdecl, argv, _, _ = _start_server(other, name, srv, PARTNER_PORT, rec["channel"], rec["posture"]["name"],
                                          PEERS_OUT / name / "partner" / other, fresh_pod=False, conformance=False)
    rec["partner"] = {**identity_of(other), "name": other, "addr": f"127.0.0.1:{PARTNER_PORT}",
                      "channel": rec["channel"], "posture": rec["posture"]["name"], "server_argv": argv,
                      "started_at": int(time.time())}
    write_record(PEERS_OUT / name / "UP.diag", rec)
    print(f"{other} up as {name}'s partner: 127.0.0.1:{PARTNER_PORT} in pod {pod(name)}, own key")


def down(name: str, quiet=False):
    sh(["podman", "pod", "rm", "-f", "-t", "2", pod(name)], check=False, capture=True)
    (PEERS_OUT / name / "UP.diag").unlink(missing_ok=True)
    if not quiet:
        print(f"{name} down")


def require_up(name: str):
    if not (PEERS_OUT / name / "UP.diag").is_file():
        die(f"{name} is not up; run: tools/peer-run.py up {name}", 2)


# ── clients in the pod ─────────────────────────────────────────────────────────────────────────────


def client(name: str, argv: list[str], cwd: str = "", check=True, image: str = "") -> subprocess.CompletedProcess:
    """argv[0] == 'python' runs the pinned interpreter. The repo is mounted read-only at /repo, output/ at /out. `image`
    runs argv in a suite's own image instead of the minimal musl one; it has no network either way."""
    if argv and argv[0] == "python":
        argv = ["/pyrt/ld-musl-x86_64.so.1", "--library-path", "/pyrt/python/lib",
                "/pyrt/python/bin/python3.12", "-s", "-B", *argv[1:]]
    env = ["-e", "PYTHONHOME=/pyrt/python", "-e", "PYTHONDONTWRITEBYTECODE=1", "-e", f"PEER_ADDR=127.0.0.1:{PORT}"] if name else ["-e", "PYTHONHOME=/pyrt/python", "-e", "PYTHONDONTWRITEBYTECODE=1"]
    where = ["--pod", pod(name)] if name else ["--network", "none", "--userns=keep-id"]
    run = ["podman", "run", "--rm", *where, *NOLABEL, *CAPS,
           "--user", f"{os.getuid()}:{os.getgid()}", "-v", f"{ROOT}:/repo:ro", "-v", f"{OUT}:/out",
           "-v", f"{PYRT}:/pyrt:ro", *env, "-w", f"/repo/{cwd}" if cwd else "/repo", image or musl_image(), *argv]
    return subprocess.run(run, text=True)


def oracle(name: str, extra: list[str]):
    require_up(name)
    rec = cbordiag.parse((PEERS_OUT / name / "UP.diag").read_text())
    go = identity_of("core-go")
    dest = OUT / "runs" / "pods" / "validate-peer"
    dest.mkdir(parents=True, exist_ok=True)
    out = f"/out/runs/pods/validate-peer/{name}.json"
    argv = ["validate-peer", "-addr", f"127.0.0.1:{PORT}", "-channel", rec["channel"], "--profile", "core",
            "-json-out", out, *extra]
    home = rec.get("posture", {}).get("home")
    homev = ["-e", f"HOME={HOME_IN}", "-v", f"{ROOT / home}:{HOME_IN}:ro"] if home else []
    run = ["podman", "run", "--rm", "--pod", pod(name), *NOLABEL, *CAPS, *homev,
           "--user", f"{os.getuid()}:{os.getgid()}", "-v", f"{OUT}:/out", "--entrypoint", argv[0], go["image"], *argv[1:]]
    r = subprocess.run(run, text=True)
    prov = {"instrument": "validate-peer", "instrument_identity": go, "peer": rec, "argv": argv,
            "exit": r.returncode, "ran_at": int(time.time())}
    write_record(dest / f"{name}.provenance.diag", prov)
    print(f"oracle on {name}: exit {r.returncode}, report {dest/(name + '.json')}")
    return r.returncode


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list")
    b = sub.add_parser("build"); b.add_argument("peers", nargs="+"); b.add_argument("--allow-dirty", action="store_true")
    b.add_argument("--commit", default="HEAD", help="build this commit of the peer's repo, not its checkout's HEAD")
    u = sub.add_parser("up"); u.add_argument("peer"); u.add_argument("--channel", default="plain", choices=["plain", "ecs"])
    u.add_argument("--posture", default="open")
    pa = sub.add_parser("partner"); pa.add_argument("peer"); pa.add_argument("other")
    for c in ("down", "identity"):
        sub.add_parser(c).add_argument("peer")
    for c in ("py", "exec", "oracle", "local"):
        s = sub.add_parser(c)
        if c in ("py", "local", "exec"):
            s.add_argument("--cwd", default="")
        if c in ("exec", "local"):
            s.add_argument("--image", default="", help="run in this image (a suite's own runtime), not the minimal one")
        if c != "local":
            s.add_argument("peer")
        s.add_argument("rest", nargs=argparse.REMAINDER)
    a = ap.parse_args()
    rest = [x for x in getattr(a, "rest", []) or []]
    if rest and rest[0] == "--":
        rest = rest[1:]
    if a.cmd == "list":
        for n, p in catalog().items():
            built = (PEERS_OUT / n / "IDENTITY.diag").is_file()
            isup = (PEERS_OUT / n / "UP.diag").is_file()
            print(f"{n:10} {p['lineage']:32} {'built' if built else '-':6} {'UP' if isup else ''}")
    elif a.cmd == "build":
        for n in a.peers:
            build(n, a.allow_dirty, a.commit)
    elif a.cmd == "up":
        up(a.peer, a.channel, a.posture)
    elif a.cmd == "partner":
        partner(a.peer, a.other)
    elif a.cmd == "down":
        down(a.peer)
    elif a.cmd == "identity":
        f = PEERS_OUT / a.peer / "UP.diag"
        print((f if f.is_file() else PEERS_OUT / a.peer / "IDENTITY.diag").read_text(), end="")
    elif a.cmd == "py":
        require_up(a.peer); ensure_pyrt()
        sys.exit(client(a.peer, ["python", *rest], cwd=a.cwd, check=False).returncode)
    elif a.cmd == "local":
        ensure_pyrt()
        argv = rest if a.image else ["python", *rest]
        sys.exit(client(None, argv, cwd=a.cwd, check=False, image=a.image).returncode)
    elif a.cmd == "exec":
        require_up(a.peer); ensure_pyrt()
        sys.exit(client(a.peer, rest, cwd=a.cwd, check=False, image=a.image).returncode)
    elif a.cmd == "oracle":
        sys.exit(oracle(a.peer, rest))


if __name__ == "__main__":
    main()
