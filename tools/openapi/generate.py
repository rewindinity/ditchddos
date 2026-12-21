#!/usr/bin/env python3
"""Generates ditchddos-l7/docs/api/openapi.yaml. Stdlib only.

Sources, so the spec cannot drift from the code or the docs:
  - every route, method and handler: .agent/schema_summary.md (written by `make map` from the
    routers in the code);
  - the token permission of each panel route: ditchddos-l7/docs/api/permissions.md;
  - summaries, descriptions and the page of each route: the `METHOD /path` headings of the
    Markdown pages in ditchddos-l7/docs/api/.

Request and response bodies are documented on the Markdown pages that each operation links to
(externalDocs); the spec describes them as JSON objects. Run with `make openapi`; CI checks that
the committed file is current.
"""

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SUMMARY = ROOT / ".agent" / "schema_summary.md"
DOCS = ROOT / "ditchddos-l7" / "docs" / "api"
OUT = DOCS / "openapi.yaml"
REPO_DOCS = "https://github.com/rewindinity/ditchddos/blob/main/ditchddos-l7/docs/api/"

ROUTE_LINE = re.compile(r"^([A-Z|]+)\s+(/\S+)\s+->\s*(\w*)")
METHOD_PATH = re.compile(r"`((?:GET|POST|PUT|DELETE|PATCH)(?:\s*\|\s*[A-Z]+)*)\s+(/[^`\s]+)`")
SECTION = {
    "### Panel API": "panel",
    "### Cluster worker API": "cluster",
    "### First-run setup": "setup",
}
# Panel routes reachable without a session or token.
PUBLIC = {("POST", "/api/login"), ("POST", "/api/login/passkey/options"),
          ("POST", "/api/login/passkey"), ("GET", "/api/session")}
SESSION_ONLY_PREFIXES = ("/api/account", "/api/password", "/api/logout", "/api/login", "/api/session")


# Tag name -> (description, page), filled by read_docs.
TAG_TEXT = {
    "Cluster worker API": ("", "cluster.md"),
    "First-run setup": ("", "setup.md"),
}


def norm(path):
    """Path template with every parameter named by position, for matching docs to routes."""
    path = re.split(r"[?\[]", path)[0].rstrip("/")
    return re.sub(r"\{[^}]*\}", "{}", path)


def read_routes():
    routes, kind = [], None
    for line in SUMMARY.read_text(encoding="utf-8").splitlines():
        for prefix, name in SECTION.items():
            if line.startswith(prefix):
                kind = name
        if line.startswith("### ") and not any(line.startswith(p) for p in SECTION):
            kind = None
        m = ROUTE_LINE.match(line)
        if kind and m:
            for method in m.group(1).split("|"):
                routes.append((kind, method, m.group(2), m.group(3)))
    seen, unique = set(), []
    for r in routes:
        key = (r[1], r[2])
        if key not in seen:
            seen.add(key)
            unique.append(r)
    return unique


def slug(heading):
    s = heading.strip().lower()
    s = re.sub(r"[^\w\- ]", "", s)
    return s.replace(" ", "-")


def first_paragraph(lines, start):
    para = []
    for line in lines[start:]:
        if line.startswith("#"):
            break
        if not line.strip():
            if para:
                break
            continue
        if line.startswith(("|", "```", "-", ">")):
            if para:
                break
            continue
        para.append(line.strip())
    return " ".join(para)


def first_sentence(text):
    m = re.match(r"(.+?[.!?])(\s|$)", text)
    s = m.group(1) if m else text
    return s if len(s) <= 120 else s[:117].rstrip() + "..."


def read_docs():
    """(method, normalised path) -> (page, anchor, title, description)."""
    docs, titles = {}, {}
    for page in sorted(DOCS.rglob("*.md")):
        rel = page.relative_to(DOCS).as_posix()
        lines = page.read_text(encoding="utf-8").splitlines()
        titles[rel] = next((l[2:].strip() for l in lines if l.startswith("# ")), rel)
        TAG_TEXT[titles[rel]] = (first_paragraph(lines, 1), rel)
        for i, line in enumerate(lines):
            if not re.match(r"#{2,4} ", line):
                continue
            heading = line.lstrip("#").strip()
            text = first_paragraph(lines, i + 1)
            for methods, path in METHOD_PATH.findall(heading):
                for method in re.split(r"\s*\|\s*", methods):
                    key = (method, norm(path))
                    if key not in docs:
                        docs[key] = (rel, slug(heading), text)
            # (handled below for every line)
            # "`POST /a/x` and `…/y`" headings: the second path shares the first one's prefix.
            m = re.search(r"`((?:GET|POST|PUT|DELETE|PATCH))\s+(/[^`]+)`\s+and\s+`…(/[^`]+)`", heading)
            if m:
                base = m.group(2).rsplit("/", 1)[0]
                key = (m.group(1), norm(base + m.group(3)))
                docs.setdefault(key, (rel, slug(heading), text))
    # Lower priority: routes named in tables or text, linked to the nearest heading above them.
    for page in sorted(DOCS.rglob("*.md")):
        rel = page.relative_to(DOCS).as_posix()
        if rel == "permissions.md":
            continue
        heading = ""
        for line in page.read_text(encoding="utf-8").splitlines():
            if re.match(r"#{1,4} ", line):
                heading = line.lstrip("#").strip()
                continue
            cells = [c.strip() for c in line.strip().strip("|").split("|")] if line.startswith("|") else []
            label = cells[0] if cells and not METHOD_PATH.search(cells[0]) else ""
            for methods, path in METHOD_PATH.findall(line):
                for method in re.split(r"\s*\|\s*", methods):
                    key = (method, norm(path))
                    if key not in docs:
                        text = (label + ".") if label and not label.endswith(".") else label
                        docs[key] = (rel, slug(heading) if heading else "", text)
    return docs, titles


def find_doc(docs, method, path):
    """The docs entry of a route; a route with a generic segment ({action}) matches a page that
    names one concrete value of it."""
    key = (method, norm(path))
    if key in docs:
        return docs[key]
    want = norm(path).split("/")
    for (m, p), doc in docs.items():
        got = p.split("/")
        if m == method and len(got) == len(want) and all("{}" in (w, g) or w == g for w, g in zip(want, got)):
            return doc
    return None


def find_perm(perms, method, path):
    return find_doc(perms, method, path)


def read_permissions():
    """permissions.md rows: | METHOD[, METHOD] | `/path`[, `/path`] | access[; notes] | [domain] |"""
    perms, area = {}, None
    for line in (DOCS / "permissions.md").read_text(encoding="utf-8").splitlines():
        m = re.match(r"### `(\w+)`", line)
        if m:
            area = m.group(1)
            continue
        if not (area and line.startswith("|")):
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) < 3 or not re.fullmatch(r"[A-Z]+(\s*[,|]\s*[A-Z]+)*", cells[0]):
            continue
        access = re.match(r"\w*", cells[2]).group(0)
        if access not in ("read", "write"):
            continue
        domain = cells[3] if len(cells) > 3 else ""
        note = cells[2][len(access):].lstrip("; ").strip()
        for method in re.split(r"\s*[,|]\s*", cells[0]):
            for path in re.findall(r"`(/[^`]+)`", cells[1]):
                perms[(method, norm(path))] = (area, access, domain, note)
    # Routes whose own page names the permission in the same table row (`area: access`).
    for page in sorted(DOCS.rglob("*.md")):
        if page.name == "permissions.md":
            continue
        for line in page.read_text(encoding="utf-8").splitlines():
            if not line.startswith("|"):
                continue
            grant = re.search(r"`(\w+): (read|write)`", line)
            if not grant:
                continue
            for methods, path in METHOD_PATH.findall(line):
                for method in re.split(r"\s*\|\s*", methods):
                    perms.setdefault((method, norm(path)), (grant.group(1), grant.group(2), "", ""))
    return perms


def humanize(handler, method, path):
    if not handler:
        return f"{method} {path}"
    words = handler.replace("_", " ")
    return words[0].upper() + words[1:]


def params(path):
    names, out = re.findall(r"\{(\w+)\}", path), []
    for n in names:
        out.append({"name": n, "in": "path", "required": True, "schema": {"type": "string"}})
    return out


def operation(kind, method, path, handler, docs, titles, perms, op_ids):
    key = (method, norm(path))
    doc = find_doc(docs, method, path)
    op = {}
    if kind == "panel":
        page = doc[0] if doc else None
        tag = titles.get(page, "Other") if page else ("Account" if path.startswith(SESSION_ONLY_PREFIXES) else "Other")
    else:
        tag = {"cluster": "Cluster worker API", "setup": "First-run setup"}[kind]
    op["tags"] = [tag]
    base_id = handler or re.sub(r"\W+", "_", f"{method}_{path}").strip("_").lower()
    op_id, n = base_id, 2
    while op_id in op_ids:
        op_id, n = f"{base_id}_{n}", n + 1
    op_ids.add(op_id)
    op["operationId"] = op_id
    text = doc[2] if doc else ""
    op["summary"] = first_sentence(text) if text else humanize(handler, method, path)
    desc = []
    if text and first_sentence(text) != text:
        desc.append(text)
    if kind == "panel":
        perm = find_perm(perms, method, path)
        if (method, path) in PUBLIC:
            op["security"] = [{}]
        elif path.startswith(SESSION_ONLY_PREFIXES):
            op["security"] = [{"session": []}]
            desc.append("Browser session only: no API token reaches this route.")
        elif (method, path) == ("GET", "/api/token"):
            desc.append("Any valid token, whatever its permissions.")
        elif perm:
            area, access, domain, note = perm
            op["x-token-permission"] = {"area": area, "access": access}
            line = f"Token permission: `{area}: {access}`"
            line += f" ({note})." if note else "."
            if domain:
                line += f" Domain-limited tokens: {domain}."
            desc.append(line)
    elif kind == "setup" and path == "/api/setup/session":
        op["security"] = [{}]
        desc.append("Exchanges the one-time setup token for the `ditch_setup` session cookie.")
    if doc:
        anchor = f"#{doc[1]}" if doc[1] else ""
        op["externalDocs"] = {"url": f"{REPO_DOCS}{doc[0]}{anchor}"}
    if desc:
        op["description"] = "\n\n".join(desc)
    p = params(path)
    if p:
        op["parameters"] = p
    if method in ("POST", "PUT", "PATCH"):
        op["requestBody"] = {"$ref": "#/components/requestBodies/Json"}
    op["responses"] = {"200": {"$ref": "#/components/responses/Ok"},
                       "4XX": {"$ref": "#/components/responses/Error"},
                       "5XX": {"$ref": "#/components/responses/Error"}}
    return op, tag


def tag_object(name):
    text, page = TAG_TEXT.get(name, ("", ""))
    tag = {"name": name}
    if text:
        tag["description"] = text
    if page:
        tag["externalDocs"] = {"url": REPO_DOCS + page}
    return tag


def build():
    routes = read_routes()
    docs, titles = read_docs()
    perms = read_permissions()
    paths, tags, op_ids = {}, [], set()
    undocumented = []
    for kind, method, path, handler in routes:
        op, tag = operation(kind, method, path, handler, docs, titles, perms, op_ids)
        if kind == "panel" and not find_doc(docs, method, path):
            undocumented.append(f"{method} {path}")
        if tag not in tags:
            tags.append(tag)
        paths.setdefault(path, {})[method.lower()] = op
    spec = {
        "openapi": "3.1.0",
        "info": {
            "title": "DitchDDoS API",
            "version": "1",
            "summary": "Panel API, cluster worker API and first-run setup API of ditchddos-l7.",
            "description": (
                "Generated by tools/openapi/generate.py from the routers in the code (through "
                ".agent/schema_summary.md) and the pages in docs/api/; do not edit by hand, run "
                "`make openapi`.\n\n"
                "**Panel API** (`/api/`, on `listeners.panel_bind`): send an API token as "
                "`Authorization: Bearer ddp_<id>.<secret>`, or use the browser session cookie "
                "`ditch_panel`, in which case unsafe requests also need the `X-Ditch-Panel` header "
                "and a same-origin `Origin`. Each operation names the token permission it needs "
                "(`x-token-permission`). Conventions, errors and body fields: docs/api/README.md and "
                "the page each operation links to.\n\n"
                "**Cluster worker API** (`/cluster/v1/`, on `cluster.api_bind`, mutual TLS with the "
                "cluster CA): the panel sends the node's key as `Authorization: Bearer <key>`. See "
                "docs/cluster.md.\n\n"
                "**First-run setup API** (`/api/setup/`, only while setup runs): the setup page "
                "exchanges the setup token for the `ditch_setup` cookie; later requests also send "
                "the `X-Ditch-Setup` header. See docs/setup.md."
            ),
            "license": {"name": "See LICENSE", "url": "https://github.com/rewindinity/ditchddos/blob/main/LICENSE"},
        },
        "servers": [{"url": "https://panel.example.com:8998", "description": "Panel listener"}],
        "security": [{"apiToken": []}, {"session": []}],
        "tags": [tag_object(t) for t in tags],
        "paths": dict(sorted(paths.items(), key=lambda kv: kv[0])),
        "components": {
            "securitySchemes": {
                "apiToken": {"type": "http", "scheme": "bearer",
                             "description": "Panel API token `ddp_<id>.<secret>` (docs/api/authentication.md)."},
                "session": {"type": "apiKey", "in": "cookie", "name": "ditch_panel",
                            "description": "Browser session; unsafe requests also send `X-Ditch-Panel`."},
                "clusterKey": {"type": "http", "scheme": "bearer",
                               "description": "The node's cluster API key (cluster.api_key), over mutual TLS."},
                "setupSession": {"type": "apiKey", "in": "cookie", "name": "ditch_setup",
                                 "description": "Setup session from POST /api/setup/session."},
            },
            "requestBodies": {
                "Json": {"required": True, "description": "JSON, at most 2 MiB unless the route's page says otherwise. Unknown fields are refused.",
                         "content": {"application/json": {"schema": {"type": "object"}}}},
            },
            "responses": {
                "Ok": {"description": "Success. The body is JSON unless the route's page says otherwise (downloads, previews).",
                       "content": {"application/json": {"schema": {}}}},
                "Error": {"description": "Refused: 400, 401, 403, 404, 409, 413, 422 or 502 (docs/api/README.md#errors).",
                          "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Error"}}}},
            },
            "schemas": {
                "Error": {"type": "object", "required": ["error"],
                          "properties": {"error": {"type": "string", "description": "One English sentence that says what to do."}}},
            },
        },
    }
    for path, ops in spec["paths"].items():
        if path.startswith("/cluster/"):
            for op in ops.values():
                op["security"] = [{"clusterKey": []}]
        elif path.startswith("/api/setup/") and path != "/api/setup/session":
            for op in ops.values():
                op["security"] = [{"setupSession": []}]
    return spec, undocumented


def to_yaml(value, indent=0):
    """Small YAML emitter: block mappings and sequences, JSON-quoted strings."""
    pad = "  " * indent
    out = []
    if isinstance(value, dict):
        if not value:
            return " {}"
        for k, v in value.items():
            key = k if re.fullmatch(r"[A-Za-z_][\w.\-]*", k) else json.dumps(k)
            if isinstance(v, (dict, list)) and v:
                out.append(f"{pad}{key}:" + "\n" + to_yaml(v, indent + 1))
            else:
                out.append(f"{pad}{key}:" + to_yaml(v, indent + 1))
        return "\n".join(out)
    if isinstance(value, list):
        if not value:
            return " []"
        for v in value:
            if isinstance(v, dict) and v:
                inner = to_yaml(v, indent + 1).split("\n")
                inner[0] = pad + "- " + inner[0].lstrip()
                out.append("\n".join(inner))
            else:
                out.append(f"{pad}-" + to_yaml(v, indent + 1))
        return "\n".join(out)
    if isinstance(value, bool):
        return " true" if value else " false"
    if isinstance(value, (int, float)):
        return f" {value}"
    if value is None:
        return " null"
    return " " + json.dumps(value, ensure_ascii=False)


def main():
    spec, undocumented = build()
    text = "# Generated by tools/openapi/generate.py; do not edit by hand. Run `make openapi`.\n" + to_yaml(spec) + "\n"
    if "--check" in sys.argv:
        if not OUT.exists() or OUT.read_text(encoding="utf-8") != text:
            print(f"{OUT.relative_to(ROOT)} is stale: run make openapi", file=sys.stderr)
            return 1
    else:
        OUT.write_text(text, encoding="utf-8")
    n = sum(len(v) for v in spec["paths"].values())
    print(f"{OUT.relative_to(ROOT)}: {n} operations, {len(undocumented)} panel routes without a docs heading")
    for r in undocumented:
        print(f"  undocumented: {r}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
