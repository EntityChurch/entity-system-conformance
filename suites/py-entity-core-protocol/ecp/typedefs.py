"""Check-set §3.15 terms (check set 0.11, reading ENTITY-CORE-PROTOCOL.md 0.8.4.18), read from the pinned text: FLOOR
(§9.5's 54 unconditional names), HOME(N) (the document §9.5's class line cites for N) and REF(N), N's definition there.

§9.5: "each type has one definition, in the section its class cites". REF(N) is `{type: "system/type", data: D}`,
D read from HOME(N) alone:
  1. HOME(N) the core: the `N := {` block (a `;` comment may follow on that line), whose members are among fields,
     extends, layout, type_params, type_args, every `fields` value a field-spec. Bare keys are text strings; `;`
     comments run to the end of the line. D = {name: N} plus the members as written (§9.5, "A core block determines
     its published entity"). Any other core form is passed over.
  2. HOME(N) the type system: a map in a fenced block of ENTITY-NATIVE-TYPE-SYSTEM.md with type "system/type" and
     data.name N (CBOR diagnostic notation with `;` comments). D is its data; a written content_hash is a
     placeholder, not read.
A copy in the other document is a reference to the home and is never read. Where HOME(N) gives N more than once,
differently, every distinct D is returned, and the item reports the arm inconclusive: the text has not given one.
"""

import os
import re

from . import diag, model, paths

NATIVE_SPEC = os.path.join(paths.SPEC_DIR, "ENTITY-NATIVE-TYPE-SYSTEM.md")
TYPE_MEMBERS = {"fields", "extends", "layout", "type_params", "type_args"}
FIELD_SPEC_KINDS = {"type_ref", "array_of", "map_of", "union_of", "type_param"}
HEAD = re.compile(r"^([a-z][a-z0-9/\-]*|entity) := \{\s*(;.*)?$")


UNCONDITIONAL = "The 54 below are unconditional."
NATIVE_DOC = "ENTITY-NATIVE-TYPE-SYSTEM.md"
CORE_DOC = "ENTITY-CORE-PROTOCOL.md"


def _floor_region(core_text):
    """§9.5 from `The 54 below are unconditional.` to `### 9.5a`: the conditional class printed before it is not FLOOR."""
    a = core_text.index("\n### 9.5 ")
    b = core_text.index("\n### 9.5a", a)
    s = core_text.index(UNCONDITIONAL, a, b)
    return core_text[s:b]


def floor(core_text):
    """§9.5's 54 unconditional names, in the order printed: the words in the code blocks after `The 54 below are
    unconditional.`"""
    return [n for n, _ in floor_homes(core_text)]


def _class_line_homes(line):
    """A class line, `**Class (k)** — seg; seg; …:` → ({name: doc} for names a segment lists, default doc or None).
    A segment `names: citation` assigns its backquoted names; a segment with no backquoted names before a `:` (`the
    envelopes: §3.1`, `§3.9`, `` `ENTITY-NATIVE-TYPE-SYSTEM.md` §3 ``) is the block's remaining names' citation. The
    document is the type system where the segment names it, and the core where it gives bare section numbers."""
    rest = line.split(" — ", 1)[1].rstrip().rstrip(":")
    named, default = {}, None
    for seg in rest.split("; "):
        doc = NATIVE_DOC if NATIVE_DOC in seg else CORE_DOC
        m = re.match(r"^(.*?):\s+(.*)$", seg)
        names = re.findall(r"`([^`]+)`", m.group(1)) if m else []
        if names:
            for n in names:
                named[n] = doc
        else:
            default = doc
    return named, default


def floor_homes(core_text):
    """[(N, HOME(N))] for FLOOR, in the order printed; HOME None where the class line assigns N no document."""
    out, inblock, line_homes = [], False, ({}, None)
    for line in _floor_region(core_text).splitlines():
        if line.startswith("```"):
            inblock = not inblock
        elif inblock:
            out += [(n, line_homes[0].get(n, line_homes[1])) for n in line.split()]
        elif line.startswith("**") and " — " in line:
            line_homes = _class_line_homes(line)
    return out


def strip_comment(line):
    """The line up to a `;` that is outside a "string"."""
    q = False
    for i, ch in enumerate(line):
        if ch == '"' and (i == 0 or line[i - 1] != "\\"):
            q = not q
        elif ch == ";" and not q:
            return line[:i]
    return line


# ---------------------------------------------------------------- source 1: the core's `N := { … }`

_TOK = re.compile(r'\s*(?:(?P<s>"(?:[^"\\]|\\.)*")|(?P<n>-?\d+)|(?P<p>[{}\[\]:,])|(?P<i>[A-Za-z_][A-Za-z0-9_/.\-]*))')


def _tokens(s):
    out, i, s = [], 0, s.rstrip()
    while i < len(s):
        m = _TOK.match(s, i)
        if not m or m.end() == i:
            raise ValueError("unreadable at %r" % s[i:i + 30])
        i = m.end()
        for k in "snpi":
            if m.group(k) is not None:
                out.append((k, m.group(k)))
    return out


def _value(ts, pos):
    k, v = ts[pos]
    if v == "{":
        pos += 1
        d = {}
        while ts[pos][1] != "}":
            if ts[pos][1] == ",":
                pos += 1
                continue
            kk, kv = ts[pos]
            key = kv[1:-1] if kk == "s" else kv
            if kk not in "si" or ts[pos + 1][1] != ":":
                raise ValueError("not a member at %r" % (kv,))
            d[key], pos = _value(ts, pos + 2)
        return d, pos + 1
    if v == "[":
        pos += 1
        a = []
        while ts[pos][1] != "]":
            if ts[pos][1] == ",":
                pos += 1
                continue
            x, pos = _value(ts, pos)
            a.append(x)
        return a, pos + 1
    if k == "s":
        return v[1:-1], pos + 1
    if k == "n":
        return int(v), pos + 1
    if v in ("true", "false", "null"):
        return {"true": True, "false": False, "null": None}[v], pos + 1
    raise ValueError("a bare word as a value: %r" % (v,))


def _is_field_spec(x):
    return isinstance(x, dict) and len(FIELD_SPEC_KINDS & set(x)) == 1


def core_definitions(core_text):
    """{N: [D, …]} for every core `N := {` block in the definition form; other forms are passed over."""
    out = {}
    lines = core_text.splitlines()
    for i, line in enumerate(lines):
        m = HEAD.match(line)
        if not m:
            continue
        buf, depth = [], 0
        for j in range(i, len(lines)):
            s = "{" if j == i else strip_comment(lines[j])
            buf.append(s)
            depth += s.count("{") - s.count("}")
            if depth == 0:
                break
        try:
            v, _ = _value(_tokens("\n".join(buf)), 0)
        except (ValueError, IndexError):
            continue                     # a schema sketch, not a definition
        if not (isinstance(v, dict) and set(v) <= TYPE_MEMBERS
                and all(_is_field_spec(f) for f in (v.get("fields") or {}).values())):
            continue
        d = {"name": m.group(1)}
        d.update(v)
        out.setdefault(m.group(1), []).append(d)
    return out


# ---------------------------------------------------------------- source 2: the type system's blocks

def _top_maps(s):
    res, depth, start, q = [], 0, None, False
    for i, ch in enumerate(s):
        if ch == '"' and (i == 0 or s[i - 1] != "\\"):
            q = not q
        if q:
            continue
        if ch == "{":
            if depth == 0:
                start = i
            depth += 1
        elif ch == "}" and depth:
            depth -= 1
            if depth == 0:
                res.append(s[start:i + 1])
    return res


def native_definitions(native_text):
    """{N: [D, …]} for every `system/type` map in a fenced block."""
    out = {}
    lines = native_text.splitlines()
    i = 0
    while i < len(lines):
        if not lines[i].startswith("```"):
            i += 1
            continue
        j = i + 1
        while j < len(lines) and not lines[j].startswith("```"):
            j += 1
        body = "\n".join(strip_comment(x) for x in lines[i + 1:j])
        if '"system/type"' in body:
            for src in _top_maps(body):
                try:
                    v = diag.parse(src)
                except Exception:
                    continue             # not a value (an elided sketch): not a definition
                if isinstance(v, dict) and v.get("type") == "system/type" and isinstance(v.get("data"), dict) \
                        and isinstance(v["data"].get("name"), str):
                    out.setdefault(v["data"]["name"], []).append(v["data"])
        i = j + 1
    return out


def _distinct(ds):
    out = []
    for d in ds:
        if d not in out:
            out.append(d)
    return out


def load():
    """(FLOOR, {N: [(source, D, content_hash), …]}), each REF read from HOME(N) alone. A floor name with no REF in
    its home, or no home, has an empty list; one its home gives more than once, differently, has more than one."""
    with open(paths.CORE_SPEC, encoding="utf-8") as f:
        core = f.read()
    with open(NATIVE_SPEC, encoding="utf-8") as f:
        native = f.read()
    homes = floor_homes(core)
    c, n = core_definitions(core), native_definitions(native)
    refs = {}
    for name, home in homes:
        ds = c.get(name, []) if home == CORE_DOC else n.get(name, []) if home == NATIVE_DOC else []
        refs[name] = [(home, d, model.content_hash("system/type", d)) for d in _distinct(ds)]
    return [name for name, _ in homes], refs


def _optional(spec):
    return isinstance(spec, dict) and spec.get("optional") is True


def compare(data, ref_data):
    """check-set CORE-TYPE-FLOOR-DEFINITION-1 expect (ii), and the residue it does not decide:
      ("tolerated", notes) — `data` differs from `ref_data` only by top-level members added that are not
          type-defining (§2.10: an entity MAY carry members its type does not define); `fields`, `extends`,
          `layout`, `type_params` and `type_args` are type-defining and never tolerated as added;
      ("open", notes)      — it differs, besides, only under `fields`: a field declared `optional: true` added, a
          field the text declares optional absent, or a field's `optional` or `default` changed;
      ("differs", diffs)   — anything else: a required field added or absent, a type reference changed, a
          type-defining member added, absent or changed.
    Field-specs are compared by their type references (§12.2)."""
    if not isinstance(data, dict):
        return "differs", ["data is not a map"]
    diffs, notes, opens = [], [], []
    for k in sorted(set(data) | set(ref_data)):
        if k == "fields":
            continue
        if k not in ref_data:
            if k in TYPE_MEMBERS:
                diffs.append("added %s: %r (a type-defining member the text does not give)" % (k, data[k]))
            else:
                notes.append("added " + k)
            continue
        if k not in data:
            diffs.append("%s: absent (the text: %r)" % (k, ref_data[k]))
        elif data[k] != ref_data[k]:
            diffs.append("%s: %r (the text: %r)" % (k, data[k], ref_data[k]))
    if "fields" in data and "fields" not in ref_data:
        # a type-defining member the text does not give; (iii) still reconciles an empty one
        diffs.append("added fields: %r (the text gives none)" % (data["fields"],))
    mine, theirs = data.get("fields") or {}, ref_data.get("fields") or {}
    if not isinstance(mine, dict):
        return "differs", diffs + ["fields is not a map"]
    for fk in sorted(set(mine) | set(theirs)):
        if fk not in theirs:
            if _optional(mine[fk]):
                opens.append("added optional fields.%s: %r" % (fk, mine[fk]))
            else:
                diffs.append("added required fields.%s: %r" % (fk, mine[fk]))
        elif fk not in mine:
            if _optional(theirs[fk]):
                opens.append("absent optional fields." + fk)
            else:
                diffs.append("fields.%s: absent (the text declares it required: %r)" % (fk, theirs[fk]))
        elif type_references(mine[fk]) != type_references(theirs[fk]):
            diffs.append("fields.%s: %r (the text: %r)" % (fk, mine[fk], theirs[fk]))
        elif mine[fk] != theirs[fk]:
            opens.append("fields.%s: %r (the text: %r)" % (fk, mine[fk], theirs[fk]))
    if diffs:
        return "differs", diffs
    return ("open", notes + opens) if opens else ("tolerated", notes)


# ---------------------------------------------------------------- §6.1 resolution, §12.2 structural compatibility

TYPE_REFERENCE = {"type_ref", "array_of", "map_of", "union_of", "type_param", "type_args", "key_type"}


def resolve(name, lookup, visited=()):
    """`ENTITY-NATIVE-TYPE-SYSTEM.md` §6.1 and §6.3: the effective fields of `name`, parents first, through
    `lookup(name) -> data or None`. Raises ValueError on a missing type, a cycle or a field collision."""
    if name in visited:
        raise ValueError("circular extends at %s" % name)
    d = lookup(name)
    if not isinstance(d, dict):
        raise ValueError("type not found: %s" % name)
    own = d.get("fields") or {}
    if not isinstance(own, dict):
        raise ValueError("fields of %s is not a map" % name)
    if "extends" not in d:
        return dict(own)
    parent = resolve(d["extends"], lookup, tuple(visited) + (name,))
    for k in own:
        if k in parent:
            raise ValueError("field collision: %s in %s and its parent" % (k, name))
    out = dict(parent)
    out.update(own)
    return out


def type_references(spec):
    """A field-spec reduced to its type references (§12.2), recursively; `optional`, `default` and the rest dropped."""
    if isinstance(spec, dict):
        return {k: type_references(v) for k, v in spec.items() if k in TYPE_REFERENCE}
    if isinstance(spec, list):
        return [type_references(x) for x in spec]
    return spec


def structural(fields):
    return {k: type_references(v) for k, v in fields.items()}
