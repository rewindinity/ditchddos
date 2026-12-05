#!/usr/bin/env python3
"""Writes .agent/signatures.md and .agent/schema_summary.md from the sources. Stdlib only."""

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / ".agent"
L7 = ROOT / "ditchddos-l7"
L3 = ROOT / "ditchddos-l3"

STD_TRAITS = {
    "Default", "Debug", "Display", "Clone", "Copy", "From", "Into", "TryFrom", "Drop",
    "PartialEq", "Eq", "PartialOrd", "Ord", "Hash", "Serialize", "Deserialize", "FromStr",
    "Error", "Deref", "DerefMut", "AsRef", "Borrow", "Iterator", "IntoIterator", "Future",
    "Stream", "Write", "Read", "AsyncRead", "AsyncWrite", "Body", "Service", "Send", "Sync",
    "Visitor", "Extend", "FromIterator", "Index", "Not", "BitOr", "Add", "Sub",
}


def strip_code(text, rust=True):
    """Blanks comments and literal contents, keeping offsets and newlines, so that braces and
    semicolons in the result are real code."""
    out = list(text)
    i, n = 0, len(text)

    def blank(a, b):
        for k in range(a, b):
            if out[k] != "\n":
                out[k] = " "

    while i < n:
        c = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if c == "/" and nxt == "/":
            j = text.find("\n", i)
            j = n if j < 0 else j
            blank(i, j)
            i = j
        elif c == "/" and nxt == "*":
            depth, j = 1, i + 2
            while j < n and depth:
                if text.startswith("/*", j) and rust:
                    depth, j = depth + 1, j + 2
                elif text.startswith("*/", j):
                    depth, j = depth - 1, j + 2
                else:
                    j += 1
            blank(i, j)
            i = j
        elif rust and (m := re.match(r'b?r(#*)"', text[i:i + 260])) and (
            i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_")
        ):
            end = text.find('"' + m.group(1), i + m.end())
            end = n if end < 0 else end + 1 + len(m.group(1))
            blank(i + m.end(), end - 1 - len(m.group(1)))
            i = end
        elif c == '"':
            j = i + 1
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            blank(i + 1, j)
            i = j + 1
        elif c == "'":
            if nxt == "\\":
                j = text.find("'", i + 3)
                j = n if j < 0 else j
                blank(i + 1, j)
                i = j + 1
            elif i + 2 < n and text[i + 2] == "'":
                blank(i + 1, i + 2)
                i += 3
            else:
                i += 1
        else:
            i += 1
    return "".join(out)


def squash(s):
    s = re.sub(r"\s+", " ", s).strip()
    s = re.sub(r"\(\s+", "(", s)
    s = re.sub(r",\s*\)", ")", s)
    s = re.sub(r"\s+,", ",", s)
    return s


def line_of(text, pos):
    return text.count("\n", 0, pos) + 1


ITEM_RE = re.compile(
    r"(?P<vis>pub(?:\((?:crate|super|self|in [\w:]+)\))?\s+)?"
    r"(?P<quals>(?:default\s+|const\s+|async\s+|unsafe\s+|extern\s+\"\w*\"\s+)*)"
    r"(?P<kind>fn|struct|enum|union|trait|impl|mod|type|const|static|macro_rules!|use)\b"
)


def sig_end(clean, start, stop_at_eq=False):
    """Offset of the `{` or `;` that ends the item header starting at `start`."""
    depth, i = 0, start
    while i < len(clean):
        c = clean[i]
        if c in "([":
            depth += 1
        elif c in ")]":
            depth -= 1
        elif depth == 0 and c in "{;":
            return i
        elif stop_at_eq and depth == 0 and c == "=" and clean[i + 1:i + 2] != ">":
            return i
        i += 1
    return len(clean)


def rust_items(text):
    """Public items of one file, test modules left out."""
    clean = strip_code(text)
    stack = []  # kinds of the open blocks
    out = []
    pending_test = False
    impl_buf = None  # (header line, collected methods, trait impl?)
    i, n = 0, len(clean)
    at_line_start = True
    while i < n:
        c = clean[i]
        if at_line_start:
            j = i
            while j < n and clean[j] in " \t":
                j += 1
            i = j
            at_line_start = False
            ctx = stack[-1] if stack else "mod"
            if "skip" in stack:
                ctx = "skip"
            if ctx in ("mod", "impl", "trait") and clean.startswith("#[cfg(test)]", i):
                pending_test = True
            elif ctx in ("mod", "impl", "trait") and (m := ITEM_RE.match(clean, i)):
                kind = m.group("kind")
                end = sig_end(clean, i, kind in ("const", "static", "type"))
                header = squash(clean[i:end])
                vis = (m.group("vis") or "").strip()
                closer = clean[end] if end < n else ";"
                block = "other"
                if kind == "mod":
                    block = "skip" if pending_test else "mod"
                elif kind == "impl":
                    block = "skip" if pending_test else "impl"
                    tm = re.match(r"(?:unsafe\s+)?impl\s*(?:<.*?>\s*)?(.+?)\s+for\s+", header)
                    trait = tm.group(1).split("::")[-1].split("<")[0] if tm else None
                    if block == "impl":
                        impl_buf = [line_of(text, i), header, [], trait]
                elif kind == "trait":
                    block = "trait" if vis.startswith("pub") and not pending_test else "skip"
                    if block == "trait":
                        out.append((line_of(text, i), re.sub(r"^pub(\((\w+)\))? ", lambda v: f"({v.group(2)}) " if v.group(2) else "", header)))
                elif kind == "fn":
                    block = "fn"
                show = not pending_test and kind not in ("mod", "impl", "use", "macro_rules!", "trait")
                if show and ctx == "mod":
                    show = vis in ("pub", "pub(crate)")
                elif show and ctx == "impl":
                    show = kind in ("fn", "const", "type") and vis in ("pub", "pub(crate)") and impl_buf
                elif show and ctx == "trait":
                    show = kind in ("fn", "type", "const")
                if show:
                    if kind in ("struct", "enum", "union", "type"):
                        header = re.sub(r"\s*\{.*", "", header)
                    entry = (line_of(text, i), header.replace("pub(crate) ", "(crate) ").replace("pub ", "", 1))
                    if ctx == "impl":
                        impl_buf[2].append(entry)
                    else:
                        out.append(entry if ctx == "mod" else (entry[0], "  " + entry[1]))
                pending_test = False
                if closer == "{":
                    stack.append(block)
                    i = end + 1
                    continue
                i = end + 1 if closer == ";" else end
                continue
            elif ctx == "mod" and (sm := re.compile(r"settings_with_override!\s*\{").match(clean, i)):
                body_end = clean.find("\n}", sm.end())
                names = re.findall(r"pub struct (\w+);", clean[sm.end():body_end])
                merge = re.search(r"pub fn (\w+);", clean[sm.end():body_end])
                if len(names) == 2 and merge:
                    config, over = names
                    line = line_of(text, i)
                    out.append((line, f"struct {config} (settings_with_override!)"))
                    out.append((line, f"struct {over} (settings_with_override!)"))
                    out.append((line, f"impl {over}"))
                    out.append((line, f"  fn {merge.group(1)}(&self, base: &{config}) -> {config}"))
                    out.append((line, "  fn is_empty(&self) -> bool"))
                stack.append("skip")
                i = sm.end()
                continue
            elif ctx == "mod" and (cm := re.compile(r"channels!\(([\w\s,]*)\);").match(clean, i)):
                line = line_of(text, i)
                for name in re.findall(r"\w+", cm.group(1)):
                    out.append((line, f"impl {name} (channels!)"))
                    out.append((line, "  fn wants(&self, event: NotificationEvent, domain: Option<&str>) -> bool"))
                i = cm.end()
                continue
            elif clean.startswith("#[", i) or clean.startswith("#![", i):
                pass
            elif ctx in ("mod", "impl", "trait") and clean[i:i + 1] not in ("", "\n"):
                pending_test = pending_test and clean.startswith("#", i)
            continue
        if c == "\n":
            at_line_start = True
        elif c == "{":
            stack.append("other")
        elif c == "}":
            if stack:
                closed = stack.pop()
                if closed == "impl" and impl_buf is not None:
                    line, header, methods, trait = impl_buf
                    if methods:
                        out.append((line, header))
                        out.extend((ln, "  " + s) for ln, s in methods)
                    elif trait and trait not in STD_TRAITS and not header.startswith("impl<"):
                        out.append((line, header))
                    elif trait and trait not in STD_TRAITS:
                        out.append((line, header))
                    impl_buf = None
        i += 1
    return out


def c_items(text):
    """Function definitions at file scope, with their SEC() section when they have one."""
    clean = strip_code(text, rust=False)
    clean = re.sub(r"(?m)^[ \t]*#(?:.*\\\n)*.*$", lambda m: re.sub(r"[^\n]", " ", m.group(0)), clean)
    out, depth, stmt_start = [], 0, 0
    for i, c in enumerate(clean):
        if c == "{":
            if depth == 0:
                head = squash(clean[stmt_start:i])
                if "(" in head and "=" not in head and not re.match(r"(struct|union|enum|typedef)\b", head):
                    raw_head = text[stmt_start:i]
                    sec = re.search(r'SEC\("([^"]+)"\)', raw_head)
                    head = re.sub(r"^SEC\(\s*\)\s*", "", head)
                    line = line_of(text, stmt_start + len(clean[stmt_start:i]) - len(clean[stmt_start:i].lstrip()))
                    out.append((line, (f'SEC("{sec.group(1)}") ' if sec else "") + head))
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                stmt_start = i + 1
        elif c == ";" and depth == 0:
            stmt_start = i + 1
    return out


def js_items(text):
    out = []
    for no, line in enumerate(text.splitlines(), 1):
        m = re.match(r"export\s+(?:default\s+)?(async\s+function\*?|function\*?|const|let|class)\s+(\w+)\s*(\(.*\)(?=\s*\{\s*$)|\([^)]*\))?", line)
        if m:
            kind, name, params = m.group(1), m.group(2), m.group(3)
            if params is None and kind in ("const", "let"):
                am = re.match(r".*?=\s*(async\s*)?(\([^)]*\)|\w+)\s*=>", line)
                params = am.group(2) if am else ""
                if params and not params.startswith("("):
                    params = f"({params})"
            out.append((no, f"{kind} {name}{params or ''}"))
    return out


def rel(p):
    return p.relative_to(ROOT).as_posix()


def tracked(base, pattern):
    return sorted(p for p in base.glob(pattern) if "target" not in p.parts and "build" not in p.parts)


def build_signatures():
    lines = [
        "# Code skeleton",
        "",
        "Generated by `.agent/update_map.py`; do not edit. `Lnn` is the line in that file. Items are",
        "`pub` unless marked `(crate)`; test modules, private items and bodies are left out. Under an",
        "`impl` header its public methods are indented. Grep this file for a symbol, then read only",
        "that range of the source.",
        "",
    ]
    sections = [
        ("ditchddos-l7 (Rust)", tracked(L7 / "src", "**/*.rs"), rust_items),
        ("ditchddos-l7 benches and examples", tracked(L7 / "benches", "*.rs") + tracked(L7 / "examples", "*.rs"), rust_items),
        ("Panel and setup JavaScript (ES modules, exports only)",
         tracked(L7 / "src" / "panel" / "assets" / "js", "**/*.js"), js_items),
        ("ditchddos-l3 (C, eBPF and loader)", tracked(L3 / "src", "*.c"), c_items),
    ]
    for title, files, fn in sections:
        lines += [f"## {title}", ""]
        for path in files:
            if path.name == "tests.rs":
                continue
            items = fn(path.read_text(encoding="utf-8"))
            if not items:
                continue
            lines.append(f"### {rel(path)}")
            lines += [f"L{ln} {sig}" if not sig.startswith("  ") else f"  L{ln} {sig.strip()}" for ln, sig in items]
            lines.append("")

    lines += ["## Integration tests (tests run, `#[ignore]`d)", ""]
    for path in tracked(L7 / "tests", "*.rs"):
        text = path.read_text(encoding="utf-8")
        tests = len(re.findall(r"#\[(?:tokio::)?test\b", text))
        ignored = len(re.findall(r"#\[ignore", text))
        lines.append(f"- {rel(path)}: {tests}" + (f", {ignored} ignored" if ignored else ""))
    for path in tracked(L3 / "tests", "*"):
        lines.append(f"- {rel(path)}")
    return "\n".join(lines) + "\n"


ROUTE_RE = re.compile(
    r"\(\s*(&?Method::\w+(?:\s*\|\s*&?Method::\w+)*)\s*,\s*(\[[^\]]*\]|\"[^\"]*\")\s*,?\s*\)\s*(?:=>|\{)"
)
NOT_HANDLERS = {"reply", "json_body", "Ok", "Err", "Some", "match", "Box", "pin", "Refusal", "from",
                "new", "into_body", "clone", "as_deref", "to_canonical", "ip", "uri", "query", "map",
                "host_of", "with_header", "find_map", "split", "unwrap_or_default", "and_then", "load",
                "to_owned", "session_token", "query_param", "read_body", "strip_prefix", "from_config",
                "headers", "get", "is_some", "unwrap_or", "parse", "to_string", "as_str", "snapshot"}


def routes(path, prefix, where=""):
    text = path.read_text(encoding="utf-8")
    out = []
    for m in ROUTE_RE.finditer(text):
        methods = "|".join(x.split("::")[1] for x in re.split(r"\s*\|\s*", m.group(1)))
        pat = m.group(2)
        if pat.startswith('"'):
            route = pat.strip('"')
        else:
            segs = [s.strip() for s in pat.strip("[]").split(",") if s.strip()]
            route = "/".join(s.strip('"') if s.startswith('"') else ("**" if s == ".." else "{" + s.split("@")[0].strip() + "}") for s in segs)
        tail = text[m.end():m.end() + 500]
        handler = ""
        for call in (r"self\.(\w+)\s*(?:::<[^>]*>)?\(", r"(?:Self::|super::(?:\w+::)*)?(\w+)\s*(?:::<[^>]*>)?\("):
            for hm in re.finditer(call, tail[:re.search(r"\n\s*\(&?Method::|$", tail).start()]):
                if hm.group(1) not in NOT_HANDLERS:
                    handler = hm.group(1)
                    break
            if handler:
                break
        out.append(f"{methods:<7} {prefix}{route} -> {handler} ({where}L{line_of(text, m.start())})")
    return out


def panel_routes():
    """The top-level router in api.rs first, then each area file with an `<area>_route`."""
    panel = L7 / "src" / "panel"
    files = [panel / "api.rs", panel / "signin.rs", panel / "account.rs", panel / "capabilities.rs"]
    files += [f for f in tracked(panel, "*.rs") if f not in files and re.search(r"fn \w+_route\(", f.read_text(encoding="utf-8"))]
    out = []
    for f in files:
        if f.exists():
            out += routes(f, "/api/", f"{f.name} ")
    return out


def sql_tables():
    out = []
    for path in tracked(L7 / "src", "**/*.rs"):
        text = path.read_text(encoding="utf-8")
        for m in re.finditer(r"CREATE TABLE IF NOT EXISTS (\w+) \((.*?)\n\s*\);", text, re.S):
            cols = []
            for col in m.group(2).split("\n"):
                col = col.strip().rstrip(",")
                if not col:
                    continue
                if col.startswith("PRIMARY KEY"):
                    cols.append(col)
                    continue
                parts = col.split()
                extra = " ".join(w for w in parts[2:] if w in ("PRIMARY", "KEY", "NOT", "NULL", "IDENTITY"))
                cols.append(f"{parts[0]} {parts[1]}" + (" PK" if "PRIMARY" in extra else "") + ("" if "NOT NULL" in " ".join(parts) or "PRIMARY" in extra else "?"))
            name = m.group(1)
            for am in re.finditer(rf"ALTER TABLE {name} ADD COLUMN IF NOT EXISTS (\w+) (\w+)", text):
                cols.append(f"{am.group(1)} {am.group(2)}?")
            idx = [im.group(1) for im in re.finditer(rf"CREATE (?:UNIQUE )?INDEX IF NOT EXISTS \w+ ON {name} \(([^)]*)\)", text)]
            out.append(f"- **{name}** ({rel(path)} L{line_of(text, m.start())}): " + ", ".join(cols)
                       + (f"; index on {', '.join(idx)}" if idx else ""))
        for m in re.finditer(r"pg_notify\('(\w+)'", text):
            out.append(f"  - NOTIFY channel `{m.group(1)}` ({rel(path)})")
    return out


def settings_fields(clean, pos, name):
    """Fields of a struct declared by `settings_with_override!`, or None outside one."""
    start = clean.rfind("settings_with_override!", 0, pos)
    if start < 0:
        return None
    end = clean.find("\n}", start)
    if end < pos:
        return None
    block = clean[start:end]
    structs = re.findall(r"pub struct (\w+);", block)
    merge = list(re.finditer(r"pub fn \w+;", block))
    if len(structs) != 2 or not merge:
        return None
    rows, depth, cur = [], 0, ""
    for ch in block[merge[-1].end():]:
        if ch in "(<[":
            depth += 1
        elif ch in ")>]":
            depth -= 1
        if ch == "," and depth == 0:
            rows.append(cur)
            cur = ""
        else:
            cur += ch
    over = name == structs[1]
    fields = []
    for row in rows:
        f = re.match(r"\s*(@opt\s+)?(\w+)\s*:\s*([^=]+?)\s*=", re.sub(r"#\[[^\]]*\]", "", row), re.S)
        if f:
            ty = squash(f.group(3))
            fields.append(f"{f.group(2)}: {f'Option<{ty}>' if over and not f.group(1) else ty}")
    return fields


def serde_types(path):
    """Types deriving Serialize/Deserialize, with their fields or variants."""
    text = path.read_text(encoding="utf-8")
    clean = strip_code(text)
    out = []
    for m in re.finditer(r"#\[derive\(([^)]*)\)\]((?:\s*#\[[^\]]*\])*)\s*pub(?:\(\w+\))?\s+(struct|enum)\s+(\w+)[^{;(]*([{;(])", clean):
        if "Serialize" not in m.group(1) and "Deserialize" not in m.group(1):
            continue
        attrs = text[m.start(2):m.end(2)]
        kind, name = m.group(3), m.group(4)
        tag = ""
        for key in ("rename_all", "tag", "untagged", "transparent"):
            am = re.search(rf'\b{key}\b(?:\s*=\s*"([^"]+)")?', attrs)
            if am:
                tag += f" [{key}{'=' + am.group(1) if am.group(1) else ''}]"
        if m.group(5) == ";" and (fields := settings_fields(clean, m.start(), name)) is not None:
            out.append(f"- struct {name} (settings_with_override!, L{line_of(text, m.start())}): {{{', '.join(fields)}}}")
            continue
        if m.group(5) != "{":
            out.append(f"- {kind} {name}{tag}: (tuple)")
            continue
        start, depth, i = m.end(), 1, m.end()
        while i < len(clean) and depth:
            depth += {"{": 1, "}": -1}.get(clean[i], 0)
            i += 1
        body = clean[start:i - 1]
        # Only the block's own level.
        flat, d = [], 0
        for ch in body:
            if ch in "{(":
                d += 1
            if d == 0:
                flat.append(ch)
            if ch in "})":
                d -= 1
        flat = "".join(flat)
        flat = re.sub(r"#\[[^\]]*\]", "", flat)
        if kind == "struct":
            parts, depth, cur = [], 0, ""
            for k, ch in enumerate(flat):
                if ch == "<":
                    depth += 1
                elif ch == ">" and flat[k - 1] != "-":
                    depth -= 1
                if ch == "," and depth == 0:
                    parts.append(cur)
                    cur = ""
                else:
                    cur += ch
            parts.append(cur)
            fields = [re.match(r"\s*(?:pub(?:\(\w+\))?\s+)?(\w+)\s*:\s*(.+)", p, re.S) for p in parts]
            items = [f"{f.group(1)}: {squash(f.group(2))}" for f in fields if f]
        else:
            items = re.findall(r"\b([A-Z]\w*)\b\s*(?:,|=|$|\s)", flat.replace("\n", " "))
            items = list(dict.fromkeys(items))
        out.append(f"- {kind} {name}{tag} (L{line_of(text, m.start())}): " + ("{" + ", ".join(items) + "}" if kind == "struct" else " | ".join(items)))
    return out


def bpf_maps():
    text = (L3 / "src" / "ditchddos_kern.bpf.c").read_text(encoding="utf-8")
    out = []
    for m in re.finditer(r"struct \{(.*?)\} (\w+) SEC\(\"\.maps\"\)", text, re.S):
        body = m.group(1)
        f = dict(re.findall(r"__(?:uint|type)\((\w+),\s*([^)]+)\)", body))
        if m.group(2) == "name":
            continue
        out.append(f"- {m.group(2)}: {f.get('type', '?').replace('BPF_MAP_TYPE_', '')} "
                   f"key={f.get('key', '-')} value={f.get('value', '-')} max={f.get('max_entries', '-')}")
    for m in re.finditer(r"^BUCKET_MAP\((\w+),\s*(\w+)\);", text, re.M):
        out.append(f"- {m.group(1)}: LRU_HASH key=struct bucket_key value=struct bucket max={m.group(2)}")
    return out


def c_structs(path):
    text = strip_code(path.read_text(encoding="utf-8"), rust=False)
    out = []
    for m in re.finditer(r"^struct (\w+) \{(.*?)^\};", text, re.S | re.M):
        fields = [squash(f) for f in m.group(2).split(";") if f.strip()]
        out.append(f"- struct {m.group(1)} {{{'; '.join(fields)}}}")
    return out


def c_defines(path, prefixes):
    text = path.read_text(encoding="utf-8")
    pat = rf"^#define ((?:{'|'.join(prefixes)})\w*)\s+(.+?)\s*(?:/\*.*)?$"
    return [f"{a}={b}" for a, b in re.findall(pat, text, re.M)]


def layout_paths():
    text = (L7 / "src" / "layout.rs").read_text(encoding="utf-8")
    consts = dict(re.findall(r'const (\w+): &str = "([^"]*)";', text))
    out = []
    for m in re.finditer(r"pub fn (\w+)\(&self\) -> &?Path(?:Buf)?\s*\{(.*?)\n    \}", text, re.S):
        body = m.group(2)
        joins = re.findall(r'(self\.\w+|\w+)\s*\.join\(\s*("([^"]*)"|\w+)', body)
        if joins:
            base, arg, lit = joins[0]
            out.append(f"{m.group(1)} = {base.replace('self.', '')}/{lit or consts.get(arg, arg)}")
        else:
            fm = re.search(r"&?self\.(\w+)", body)
            out.append(f"{m.group(1)} = {fm.group(1) if fm else '?'}")
    dirs = {"base_dir": "base_dir"}
    for m in re.finditer(r'let (\w+) = (\w+)\.join\(\s*("([^"]*)"|\w+)\s*\)', text):
        name, base, arg, lit = m.groups()
        dirs[name] = f"{dirs.get(base, base)}/{lit or consts.get(arg, arg)}"
    resolved = []
    for line in out:
        name, _, target = line.partition(" = ")
        head, _, tail = target.partition("/")
        if head in dirs and head != name:
            target = dirs[head] + ("/" + tail if tail else "")
        elif target == name and name in dirs:
            target = dirs[name]
        resolved.append(f"{name} = {target}")
    return sorted(set(resolved))


def fixed_paths():
    out = []
    for path in tracked(L7 / "src", "**/*.rs"):
        text = path.read_text(encoding="utf-8")
        for m in re.finditer(r'const (\w+): &str = "(/[^"]*)";', text):
            out.append(f"- `{m.group(2)}` {m.group(1)} ({rel(path)})")
    return out


def build_schema():
    lines = [
        "# Data and API schema",
        "",
        "Generated by `.agent/update_map.py`; do not edit.",
        "",
        "## PostgreSQL (raw SQL through tokio-postgres; no ORM, no migration files)",
        "",
        "Each schema is applied with `CREATE ... IF NOT EXISTS` when its store connects. `?` = nullable.",
        "",
        *sql_tables(),
        "",
        "## HTTP routes",
        "",
        "Matched as `(method, path segments)` tuples; `{x}` is a captured segment, `-> name` the handler.",
        "",
        "### Panel API, `/api/` (ditchddos-l7/src/panel/: `api.rs` dispatches by prefix to `<area>_route` in",
        "each area file; login, passkey sign-in and session are reachable signed out, the rest need a",
        "session or an API token, see panel/tokens.rs)",
        "",
        *panel_routes(),
        "",
        "### Cluster worker API, `/cluster/v1/` (ditchddos-l7/src/cluster/worker/router.rs, client in cluster/client.rs)",
        "",
        *routes(L7 / "src" / "cluster" / "worker" / "router.rs", "/cluster/v1/"),
        "",
        "### First-run setup, `/api/setup/` (ditchddos-l7/src/setup/web.rs)",
        "",
        *routes(L7 / "src" / "setup" / "web.rs", "/api/setup/"),
        "",
        "### Fixed paths and prefixes",
        "",
        *fixed_paths(),
        "",
        "## Config file (`config.json`, serde types under ditchddos-l7/src/config/)",
        "",
        "Root is `DitchConfig`. Fields are `name: Type`; `[rename_all=...]` etc. are serde attributes.",
        "",
    ]
    for path in tracked(L7 / "src" / "config", "**/*.rs"):
        types = serde_types(path)
        if types:
            lines += [f"### {rel(path)}", *types, ""]
    lines += ["## Cluster wire types (ditchddos-l7/src/cluster/wire.rs)", "", *serde_types(L7 / "src" / "cluster" / "wire.rs"), ""]
    lines += [
        "## On-disk layout (ditchddos-l7/src/layout.rs, `DirectoryLayout`)",
        "",
        "Default base dir /etc/ditchddos. " + "; ".join(layout_paths()),
        "",
        "## XDP / eBPF (ditchddos-l3; pinned under /sys/fs/bpf/ditchddos, read by ditchddos-l7/src/xdp/maps/)",
        "",
        "Presets: " + ", ".join(c_defines(L3 / "include" / "ditchddos_maps.h", ["PRESET_"])),
        "",
        "CIDR actions and ban flags: " + ", ".join(c_defines(L3 / "include" / "ditchddos_maps.h", ["CIDR_ACTION_", "BAN_FLAG_", "SYNPROXY_"])),
        "",
        "### Maps",
        *bpf_maps(),
        "",
        "### Shared structs (include/ditchddos_maps.h)",
        *c_structs(L3 / "include" / "ditchddos_maps.h"),
        "",
    ]
    return "\n".join(lines) + "\n"


def main():
    OUT.mkdir(exist_ok=True)
    for name, body in (("signatures.md", build_signatures()), ("schema_summary.md", build_schema())):
        (OUT / name).write_text(body, encoding="utf-8")
        print(f"{rel(OUT / name)}: {body.count(chr(10))} lines, {len(body)} bytes")
    return 0


if __name__ == "__main__":
    sys.exit(main())
