#!/usr/bin/env python3
"""checkset-quotes — every quotation a check-set item makes, looked up in the pinned text it claims to quote.

    tools/checkset-quotes.py [--checkset checkset/entity-core-protocol/CHECK-SET-ENTITY-CORE-PROTOCOL.md]
                             [--items ID,ID,...] [--section 3.9] [-v]

A quotation is `*"…"*` (italic, double-quoted), the form items use. It is split at `…` into fragments; each
fragment of four or more words must occur in the pinned text after both sides are normalized (whitespace
collapsed; markdown emphasis `**`, `*` and `_` dropped; a diagram's leading `|  +-` tree prefix dropped;
typographic quotes and dashes kept, since they are text).
The pinned text is every `.md` under the directory the check set's header names (`spec-data/<spec>/v<version>/`).

A quotation that does not match is printed with its item id. It is either a misquote, a quotation of a document
outside the pin (say which, in the item), or a paraphrase in quotation marks; each is a defect in the item.

Host python3, stdlib only. Exit: 0 every fragment found · 1 some not found · 2 could not look.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def norm(s: str) -> str:
    s = re.sub(r"\*\*|(?<![\w`])\*|\*(?![\w`])|(?<![\w])_|_(?![\w])", "", s)
    s = s.replace("\\|", "|")
    return re.sub(r"\s+", " ", s).strip()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--checkset", default="checkset/entity-core-protocol/CHECK-SET-ENTITY-CORE-PROTOCOL.md")
    ap.add_argument("--items", default="")
    ap.add_argument("--section", default="")
    ap.add_argument("-v", action="store_true")
    a = ap.parse_args()
    cs = ROOT / a.checkset
    if not cs.is_file():
        print(f"checkset-quotes: COULD NOT LOOK — {cs} not found", file=sys.stderr)
        return 2
    text = cs.read_text()
    m = re.search(r"`(spec-data/[^`]+?/v[0-9][^`/]*)/?`", text[:3000])
    if not m:
        print("checkset-quotes: COULD NOT LOOK — the header names no spec-data directory", file=sys.stderr)
        return 2
    pin = ROOT / m.group(1)
    docs = sorted(pin.rglob("*.md"))
    if not docs:
        print(f"checkset-quotes: COULD NOT LOOK — no documents under {pin}", file=sys.stderr)
        return 2
    # Code-block diagrams carry their prose behind a tree prefix (`  |   +- `) on every line; a quotation of
    # that prose reads across the line breaks, so the prefix is dropped before the comparison.
    raw = "\n".join(d.read_text() for d in docs)
    corpus = norm(re.sub(r"(?m)^[ \t|+-]*(?=\S)", "", raw))

    end = text.find("\n## 4. Findings")
    body = text[: end if end > 0 else len(text)]
    want = {i for i in a.items.split(",") if i}
    item, section, checked, missing = None, None, 0, []
    for line in body.splitlines():
        h = re.match(r"### (\d+\.\d+)", line)
        if h:
            section = h.group(1)
        h = re.match(r"#### `(CORE-[A-Z0-9-]+)`", line)
        if h:
            item = h.group(1)
        if item is None or (want and item not in want) or (a.section and section != a.section):
            continue
        for q in re.findall(r'(?<![\w"\[])\*"(.+?)"\*(?![\w"\]])', line):
            for frag in re.split(r"…|\.\.\.", q):
                f = norm(frag).strip(" ,;:.")
                if len(f.split()) < 4:
                    continue
                checked += 1
                if f not in corpus:
                    missing.append((item, f))
                elif a.v:
                    print(f"ok   {item}: {f[:90]}")
    for item, f in missing:
        print(f"MISS {item}: {f[:160]}")
    print(f"checkset-quotes: {checked} fragment(s) checked against {len(docs)} document(s) under "
          f"{pin.relative_to(ROOT)}; {len(missing)} not found")
    return 1 if missing else 0


if __name__ == "__main__":
    sys.exit(main())
