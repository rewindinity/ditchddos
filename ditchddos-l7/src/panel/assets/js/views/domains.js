import { api } from "../api.js";
import { clear, el, icon } from "../dom.js";
import { ago, bytes, count, duration, percent } from "../format.js";
import {
  button,
  confirmDialog,
  editor,
  empty,
  field,
  formDialog,
  header,
  input,
  linesInput,
  notice,
  numberInput,
  section,
  segmented,
  select,
  statusDot,
  table,
  toast,
  toggle,
} from "../ui.js";

const MIB = 1024 * 1024;

function target(domain) {
  if (domain.mode.type !== "proxy") return domain.mode.root_dir;
  const backends = (domain.mode.backend_url ? 1 : 0) + (domain.mode.backends?.length ?? 0);
  return backends > 1 ? `${backends} backends` : domain.mode.backend_url || domain.mode.backends?.[0]?.url || "";
}

function protocolsLabel(protocols) {
  const http = [
    protocols.http1 && "HTTP/1.1",
    protocols.http2 && "HTTP/2",
    protocols.http3 && "HTTP/3",
  ];
  return http.filter(Boolean).join(", ");
}

function addDomain() {
  const draft = { domain: "", type: "proxy", target: "" };
  formDialog({
    title: "Add domain",
    fields: [
      field("Domain", input("", (value) => { draft.domain = value; }, {
        required: true,
        placeholder: "example.com",
      }), "Use *.example.com to cover its subdomains."),
      field("How it is served", select("proxy", [
        ["proxy", "Reverse proxy to a backend"],
        ["static", "Static files from this server"],
      ], (value) => { draft.type = value; })),
      field("Backend address or files directory", input("", (value) => { draft.target = value; }, {
        required: true,
        placeholder: "http://10.0.0.5:8080",
      })),
    ],
    submit: "Add domain",
    onSubmit: async () => {
      const mode = draft.type === "proxy"
        ? { type: "proxy", backend_url: draft.target }
        : { type: "static", root_dir: draft.target };
      const created = await api.createDomain({ domain: draft.domain, mode });
      toast(`Added ${created.domain.domain}`);
      location.hash = `#/domains/${encodeURIComponent(created.domain.domain)}`;
    },
  });
}

async function renderList(root) {
  const domains = await api.domains();
  root.append(
    header(
      "Domains",
      "Every site this cluster protects, and how its traffic is served.",
      button("Add domain", async () => addDomain(), { kind: "primary", name: "bx-plus" }),
    ),
    domains.length === 0
      ? empty("No domains yet", "Add the first one to start protecting it.")
      : table(
          [
            {
              title: "Domain",
              cell: ({ domain }) =>
                el("a", { href: `#/domains/${encodeURIComponent(domain.domain)}` }, domain.domain),
            },
            {
              title: "Serves",
              cell: ({ domain }) => (domain.mode.type === "proxy" ? "Reverse proxy" : "Static files"),
            },
            { title: "Target", mono: true, cell: ({ domain }) => target(domain) },
            {
              title: "Certificate",
              cell: ({ domain }) => (domain.tls.mode === "acme" ? "Let's Encrypt" : "Custom"),
            },
            { title: "Protocols", cell: ({ domain }) => protocolsLabel(domain.protocols) },
          ],
          domains,
          { rowKey: ({ domain }) => domain.domain },
        ),
  );
}

const BALANCING = [
  ["round_robin", "Weighted round robin"],
  ["least_connections", "Fewest active requests"],
  ["ip_hash", "Same backend per client"],
];
const HEALTH_REFRESH_MS = 10_000;

function backendHealth(state) {
  if (!state) return statusDot("idle", "No traffic yet");
  if (state.cooling_down_secs) return statusDot("bad", `Out for ${state.cooling_down_secs}s after errors`);
  if (state.probe_healthy === false) return statusDot("bad", "Health check failing");
  if (!state.up) return statusDot("bad", "Down");
  const busy = state.active_requests > 0 ? `, ${state.active_requests} in flight` : "";
  return statusDot("good", `Up${busy}`);
}

// The single backend_url becomes the first entry of the list once the list is edited.
function upstreamEditor(domain, touch, health) {
  const proxy = domain.mode;
  proxy.backends ??= [];
  const cells = [];
  const holder = el("div");
  const listed = () =>
    proxy.backend_url
      ? [{ url: proxy.backend_url, weight: 1, backup: false }, ...proxy.backends]
      : proxy.backends;
  const asList = () => {
    if (proxy.backend_url) {
      proxy.backends = listed();
      proxy.backend_url = "";
    }
    return proxy.backends;
  };

  const drawHealth = () => {
    for (const { url, cell } of cells) {
      cell.replaceChildren(
        ...health.nodes.map((node) => {
          const state = node.domains
            ?.find((entry) => entry.domain === domain.domain)
            ?.backends.find((backend) => backend.url === url);
          const dot = node.error ? statusDot("warn", "Unknown") : backendHealth(state);
          return health.nodes.length > 1 ? el("div", el("span.hint", `${node.node}: `), dot) : dot;
        }),
      );
    }
  };

  const draw = () => {
    cells.length = 0;
    const rows = listed().map((backend, index) => ({ ...backend, index }));
    holder.replaceChildren(
      rows.length === 0
        ? el("p.hint", "Add at least one backend.")
        : table(
            [
              {
                title: "Backend",
                cell: (row) => input(row.url, (value) => { asList()[row.index].url = value.trim(); touch(); }, {
                  class: "input mono",
                  placeholder: "http://10.0.0.5:8080",
                  "aria-label": "Backend address",
                }),
              },
              {
                title: "Weight",
                cell: (row) => numberInput(row.weight, (value) => { asList()[row.index].weight = Math.max(1, value); touch(); }, { min: 1, "aria-label": "Weight" }),
              },
              {
                title: "Backup",
                cell: (row) => toggle(row.backup, (value) => { asList()[row.index].backup = value; touch(); }, "Backup", "Used only while every primary is down", { hideLabel: true }),
              },
              {
                title: "Health",
                cell: (row) => {
                  const cell = el("div.backend-health");
                  cells.push({ url: row.url, cell });
                  return cell;
                },
              },
              {
                title: "",
                cell: (row) => button("", async () => {
                  asList().splice(row.index, 1);
                  draw();
                  touch();
                }, { name: "bx-x", title: "Remove this backend", kind: "quiet" }),
              },
            ],
            rows,
          ),
      button("Add backend", async () => {
        asList().push({ url: "", weight: 1, backup: false });
        draw();
        touch();
      }, { name: "bx-plus" }),
    );
    drawHealth();
  };
  draw();

  const set = (key) => (value) => {
    proxy[key] = value;
    touch();
  };
  return {
    drawHealth,
    node: el(
      "div.limit-fields",
      holder,
      el(
        "div.field-grid",
        field("Balancing", select(proxy.balancing ?? "round_robin", BALANCING, set("balancing"))),
        field("Errors before taking one out", numberInput(proxy.max_fails ?? 3, set("max_fails")), "Connect errors, timeouts or 5xx in a row. 0 turns passive checks off."),
        field("Kept out for (seconds)", numberInput(proxy.fail_cooldown_secs ?? 10, set("fail_cooldown_secs"))),
        field("Health check path", input(proxy.health_path ?? "", (value) => set("health_path")(value.trim() || null), { class: "input mono", placeholder: "Off" }), "A GET every interval while the domain has traffic."),
        field("Health check every (seconds)", numberInput(proxy.health_interval_secs ?? 10, set("health_interval_secs"), { min: 1 })),
      ),
      el("h3.subhead", "HTTPS backends"),
      toggle(proxy.verify_tls ?? true, set("verify_tls"), "Verify backend certificates"),
      el(
        "div.field-grid",
        field("CA file", input(proxy.ca_path ?? "", (value) => set("ca_path")(value.trim() || null), { class: "input mono", placeholder: "System roots" })),
        field("Server name (SNI)", input(proxy.sni ?? "", (value) => set("sni")(value.trim() || null), { placeholder: "The backend's host" })),
      ),
    ),
  };
}

function modeSection(domain, touch, health) {
  const holder = el("div");
  let upstream = null;
  const draw = () => {
    const proxy = domain.mode.type === "proxy";
    upstream = proxy ? upstreamEditor(domain, touch, health) : null;
    holder.replaceChildren(
      proxy
        ? upstream.node
        : field("Files directory", input(domain.mode.root_dir, (value) => {
            domain.mode.root_dir = value;
            touch();
          }, { placeholder: "/var/www/example" }), "An absolute path on each worker."),
    );
  };
  draw();
  health.redraw = () => upstream?.drawHealth();

  return section(
    "Where traffic goes",
    null,
    segmented(domain.mode.type, [["proxy", "Reverse proxy"], ["static", "Static hosting"]], (value) => {
      domain.mode = value === "proxy"
        ? { type: "proxy", backend_url: "", backends: [] }
        : { type: "static", root_dir: "" };
      draw();
      touch();
    }, "How this domain is served"),
    holder,
  );
}

function protocolsSection(domain, touch) {
  const flip = (key) => (value) => {
    domain.protocols[key] = value;
    touch();
  };
  const { protocols } = domain;
  return section(
    "Protocols",
    "HTTP/3 needs TLS 1.3.",
    el(
      "div.toggle-grid",
      toggle(protocols.http1, flip("http1"), "HTTP/1.1"),
      toggle(protocols.http2, flip("http2"), "HTTP/2"),
      toggle(protocols.http3, flip("http3"), "HTTP/3"),
      toggle(protocols.tls12, flip("tls12"), "TLS 1.2"),
      toggle(protocols.tls13, flip("tls13"), "TLS 1.3"),
    ),
  );
}

function uploadCertificate(name, onDone) {
  const pair = { cert: "", key: "" };
  const fileInto = (key) =>
    el("input", {
      type: "file",
      accept: ".pem,.crt,.key",
      onchange: async (event) => {
        const [file] = event.target.files;
        if (file) pair[key] = await file.text();
      },
    });
  formDialog({
    title: "Upload certificate",
    intro: "Use PEM files. The chain goes first in the certificate file.",
    fields: [
      field("Certificate", fileInto("cert")),
      field("Private key", fileInto("key")),
    ],
    submit: "Upload certificate",
    onSubmit: async () => {
      const view = await api.uploadCertificate(name, pair.cert, pair.key);
      toast("Certificate uploaded");
      onDone(view);
    },
  });
}

function certificateSection(view, touch, reload) {
  const { domain } = view;
  const holder = el("div");
  const draw = () => {
    holder.replaceChildren(
      domain.tls.mode === "acme"
        ? el("p.hint", "Issued and renewed automatically. The domain must already point at this cluster.")
        : el(
            "div",
            el("p.hint.mono", domain.tls.cert_path ?? "No certificate uploaded"),
            button("Upload certificate", async () => uploadCertificate(domain.domain, reload), {
              name: "bx-upload",
            }),
          ),
    );
  };
  draw();

  return section(
    "Certificate",
    "Uploaded certificates stay on this node. Workers report any they are missing on the Overview.",
    segmented(domain.tls.mode, [["acme", "Let's Encrypt"], ["custom", "Custom certificate"]], (value) => {
      domain.tls = value === "acme" ? { mode: "acme" } : { mode: "custom", cert_path: "", key_path: "" };
      draw();
      touch();
    }, "Certificate source"),
    holder,
  );
}

function limitsSection(domain, touch) {
  const { limits } = domain;
  const set = (key, scale = 1) => (value) => {
    limits[key] = value * scale;
    touch();
  };
  return section(
    "Limits",
    "Requests over a limit are refused before they reach the backend.",
    el(
      "div.field-grid",
      field("Largest request body (MiB)", numberInput(limits.max_request_body_size / MIB, set("max_request_body_size", MIB), { step: "any" })),
      field("Connect timeout (ms)", numberInput(limits.connect_timeout_ms, set("connect_timeout_ms"))),
      field("Read timeout (ms)", numberInput(limits.read_timeout_ms, set("read_timeout_ms"))),
      field("Write timeout (ms)", numberInput(limits.write_timeout_ms, set("write_timeout_ms"))),
    ),
  );
}

function websocketSection(domain, touch) {
  const { limits } = domain;
  const set = (key) => (value) => {
    limits[key] = value;
    touch();
  };
  return section(
    "WebSockets",
    "Going over a frame limit closes that connection.",
    el(
      "div.field-grid",
      field("Connections per IP", numberInput(limits.max_ws_connections_per_ip, set("max_ws_connections_per_ip"))),
      field("Frames per second", numberInput(limits.max_ws_frames_per_sec, set("max_ws_frames_per_sec"))),
      field("Largest frame (bytes)", numberInput(limits.max_ws_frame_size, set("max_ws_frame_size"))),
    ),
  );
}

const CACHE_MATCH_TYPES = [
  ["", "Any path"],
  ["exact", "Exact path"],
  ["prefix", "Path prefix"],
  ["contains", "Path contains"],
  ["regex", "Path regex"],
];

function formatQueryKey(q) {
  if (!q || q === "include") return "include";
  if (q === "ignore") return "ignore";
  if (q.only) return `only:${q.only.join(",")}`;
  if (q.except) return `except:${q.except.join(",")}`;
  return "include";
}

function parseQueryKey(mode, paramsStr) {
  const list = paramsStr.split(",").map((s) => s.trim()).filter(Boolean);
  if (mode === "ignore") return "ignore";
  if (mode === "only") return { only: list };
  if (mode === "except") return { except: list };
  return "include";
}

function formatStatusTtl(map) {
  if (!map) return "";
  return Object.entries(map).map(([k, v]) => `${k}=${v}`).join("\n");
}

function parseStatusTtl(lines) {
  const out = {};
  for (const line of lines) {
    const [k, v] = line.split("=").map((s) => s.trim());
    if (k && v !== undefined && !Number.isNaN(Number(v))) {
      out[k] = Math.max(0, Math.round(Number(v)));
    }
  }
  return out;
}

function formatHeaderConds(headers) {
  if (!headers) return "";
  return headers.map((h) => (h.equals != null ? `${h.name}=${h.equals}` : h.name)).join("\n");
}

function parseHeaderConds(lines) {
  return lines.map((line) => {
    const eq = line.indexOf("=");
    if (eq === -1) return { name: line.trim() };
    return { name: line.slice(0, eq).trim(), equals: line.slice(eq + 1).trim() };
  }).filter((h) => h.name);
}

function editCacheRuleDialog(existing, onSave) {
  const rule = existing
    ? structuredClone(existing)
    : {
        id: "",
        when: { extensions: [], methods: [], hosts: [], headers: [], cookies: [] },
        action: "cache",
        edge_ttl: { mode: "respect_origin", default_secs: 3600 },
        browser_ttl: { mode: "respect" },
        status_ttl: {},
        key: { query: "include", headers: [], cookies: [] },
        bypass_on_cookies: [],
        strip_set_cookie: false,
        ignore_vary: false,
      };
  rule.when ??= {};
  rule.key ??= { query: "include", headers: [], cookies: [] };
  const qRaw = formatQueryKey(rule.key.query);
  let qMode = qRaw.startsWith("only:") ? "only" : qRaw.startsWith("except:") ? "except" : qRaw;
  let qParams = qRaw.includes(":") ? qRaw.slice(qRaw.indexOf(":") + 1) : "";
  let edgeMode = rule.edge_ttl?.mode ?? "respect_origin";
  let edgeSecs = edgeMode === "override" ? (rule.edge_ttl?.secs ?? 3600) : (rule.edge_ttl?.default_secs ?? 3600);
  let browserMode = rule.browser_ttl?.mode ?? "respect";
  let browserSecs = rule.browser_ttl?.secs ?? 3600;
  let statusLines = formatStatusTtl(rule.status_ttl).split("\n").filter(Boolean);
  let headerCondLines = formatHeaderConds(rule.when.headers).split("\n").filter(Boolean);

  formDialog({
    title: existing ? `Edit cache rule ${existing.id}` : "Add cache rule",
    fields: [
      field("Rule ID", input(rule.id, (v) => { rule.id = v.trim(); }, { required: true, class: "input mono", placeholder: "static-assets" })),
      field("Action", select(rule.action, [["cache", "Cache"], ["bypass", "Bypass cache"]], (v) => { rule.action = v; })),
      field("Path match", select(rule.when.match_type ?? "", CACHE_MATCH_TYPES, (v) => {
        rule.when.match_type = v || null;
      })),
      field("Path pattern", input(rule.when.pattern ?? "", (v) => {
        rule.when.pattern = v.trim() || null;
      }, { class: "input mono", placeholder: "/assets/" })),
      field("File extensions", input((rule.when.extensions ?? []).join(", "), (v) => {
        rule.when.extensions = v.split(",").map((s) => s.trim()).filter(Boolean);
      }, { class: "input mono", placeholder: ".css, .js, .woff2" })),
      field("HTTP methods", input((rule.when.methods ?? []).join(", "), (v) => {
        rule.when.methods = v.split(",").map((s) => s.trim().toUpperCase()).filter(Boolean);
      }, { class: "input mono", placeholder: "GET, HEAD" })),
      field("Query condition", select(rule.when.query ?? "", [
        ["", "Any"],
        ["present", "Query string present"],
        ["absent", "Query string absent"],
      ], (v) => { rule.when.query = v || null; })),
      field("Required headers (name or name=value per line)", linesInput(headerCondLines, (v) => { headerCondLines = v; }, { rows: 2 })),
      field("Required cookies (comma-separated)", input((rule.when.cookies ?? []).join(", "), (v) => {
        rule.when.cookies = v.split(",").map((s) => s.trim()).filter(Boolean);
      }, { class: "input mono" })),
      field("Edge TTL mode", select(edgeMode, [
        ["respect_origin", "Respect origin Cache-Control (with fallback)"],
        ["override", "Override origin TTL"],
      ], (v) => { edgeMode = v; })),
      field("Edge TTL (seconds)", numberInput(edgeSecs, (v) => { edgeSecs = Math.max(0, v); })),
      field("Browser TTL mode", select(browserMode, [
        ["respect", "Keep origin Cache-Control"],
        ["override", "Rewrite client Cache-Control max-age"],
      ], (v) => { browserMode = v; })),
      field("Browser TTL (seconds, when overriding)", numberInput(browserSecs, (v) => { browserSecs = Math.max(0, v); })),
      field("Per-status TTLs (code=secs or 5xx=secs per line)", linesInput(statusLines, (v) => { statusLines = v; }, { rows: 2 })),
      field("Cache key query string", select(qMode, [
        ["include", "Include all parameters (sorted)"],
        ["ignore", "Ignore query string"],
        ["only", "Include only listed parameters"],
        ["except", "Include all except listed parameters"],
      ], (v) => { qMode = v; })),
      field("Query parameters for only/except (comma-separated)", input(qParams, (v) => { qParams = v; }, { class: "input mono", placeholder: "page, sort" })),
      field("Cache key headers (comma-separated)", input((rule.key.headers ?? []).join(", "), (v) => {
        rule.key.headers = v.split(",").map((s) => s.trim()).filter(Boolean);
      }, { class: "input mono", placeholder: "accept-language" })),
      field("Cache key cookies (comma-separated)", input((rule.key.cookies ?? []).join(", "), (v) => {
        rule.key.cookies = v.split(",").map((s) => s.trim()).filter(Boolean);
      }, { class: "input mono" })),
      field("Bypass cache on cookies (comma-separated, * suffix for prefix)", input((rule.bypass_on_cookies ?? []).join(", "), (v) => {
        rule.bypass_on_cookies = v.split(",").map((s) => s.trim()).filter(Boolean);
      }, { class: "input mono", placeholder: "session*, wp_logged_in_*" })),
      toggle(Boolean(rule.strip_set_cookie), (v) => { rule.strip_set_cookie = v; }, "Strip Set-Cookie from cached responses"),
      toggle(Boolean(rule.ignore_vary), (v) => { rule.ignore_vary = v; }, "Ignore Vary headers outside the cache key"),
    ],
    submit: existing ? "Save rule" : "Add rule",
    onSubmit: async () => {
      if (!rule.id) throw new Error("Give the rule an ID.");
      rule.edge_ttl = edgeMode === "override"
        ? { mode: "override", secs: edgeSecs }
        : { mode: "respect_origin", default_secs: edgeSecs };
      rule.browser_ttl = browserMode === "override"
        ? { mode: "override", secs: browserSecs }
        : { mode: "respect" };
      rule.status_ttl = parseStatusTtl(statusLines);
      rule.when.headers = parseHeaderConds(headerCondLines);
      rule.key.query = parseQueryKey(qMode, qParams);
      onSave(rule);
    },
  });
}

function purgeCacheDialog(domainName) {
  const draft = { mode: "all", lines: [] };
  formDialog({
    title: `Purge cache for ${domainName}`,
    fields: [
      field("Purge scope", select("all", [
        ["all", "Everything for this domain"],
        ["urls", "Exact URLs or paths (one per line)"],
        ["prefixes", "Path prefixes (one per line)"],
        ["tags", "Cache-Tag values (one per line)"],
      ], (v) => { draft.mode = v; })),
      field("Targets (when not purging everything)", linesInput([], (v) => { draft.lines = v; }, { rows: 4 }), "Leave empty when purging everything."),
    ],
    submit: "Purge",
    onSubmit: async () => {
      const target = {};
      if (draft.mode === "urls") target.urls = draft.lines;
      else if (draft.mode === "prefixes") target.prefixes = draft.lines;
      else if (draft.mode === "tags") target.tags = draft.lines;
      const nodes = await api.purgeCache(domainName, target);
      const failed = nodes.filter((node) => node.error);
      if (failed.length > 0) toast(`Not purged on ${failed.map((node) => node.node).join(", ")}`, "bad");
      else toast("Cache purged");
    },
  });
}

function cacheRuleTester(domainName) {
  const draft = { url: "/", method: "GET", cookie: "" };
  const resultBox = el("div.hint");
  return el(
    "div",
    el("h3.subhead", "Which rule matches this URL?"),
    el(
      "div.field-grid",
      field("Path or URL", input(draft.url, (v) => { draft.url = v.trim() || "/"; }, { class: "input mono", placeholder: "/assets/app.js?v=1" })),
      field("Method", select(draft.method, [["GET", "GET"], ["HEAD", "HEAD"], ["POST", "POST"]], (v) => { draft.method = v; })),
      field("Cookies (optional, name=value; ...)", input(draft.cookie, (v) => { draft.cookie = v; }, { class: "input mono", placeholder: "session=abc" })),
    ),
    button("Test URL", async () => {
      try {
        const cookies = {};
        for (const part of draft.cookie.split(";")) {
          const [k, v] = part.split("=").map((s) => s.trim());
          if (k && v !== undefined) cookies[k] = v;
        }
        const res = await api.testCacheRule(domainName, { url: draft.url, method: draft.method, cookies });
        if (!res.matched_rule) {
          resultBox.textContent = "No cache rule matched (request bypasses cache).";
        } else {
          const parts = [`Rule: ${res.matched_rule}`, `Action: ${res.action}`];
          if (res.bypassed_by_cookie) parts.push("bypassed by cookie");
          if (res.cache_key) parts.push(`Key: ${res.cache_key}`);
          resultBox.textContent = parts.join(" · ");
        }
      } catch (err) {
        toast(err.message, "bad");
      }
    }, { name: "bx-search" }),
    resultBox,
  );
}

function optimizationSection(view, touch) {
  const { domain } = view;
  const { optimization } = domain;
  optimization.cache ??= {
    rules: null,
    serve_stale: { while_revalidate_secs: 0, if_error_secs: 0 },
    collapse_misses: true,
    max_object_bytes: 64 * MIB,
    collapse_max_bytes: 8 * MIB,
    collapse_wait_ms: 5000,
  };
  optimization.cache.serve_stale ??= { while_revalidate_secs: 0, if_error_secs: 0 };
  const set = (key) => (value) => {
    optimization[key] = value;
    touch();
  };

  const statsRows = view.cache_stats ?? [];
  const totalHits = statsRows.reduce((s, r) => s + r.hits, 0);
  const totalMisses = statsRows.reduce((s, r) => s + r.misses, 0);
  const statsBox = statsRows.length === 0
    ? el("p.hint", "No cache hits or misses recorded for this domain yet.")
    : el(
        "div",
        el("p.hint", `Domain hit ratio: ${percent(totalHits, totalHits + totalMisses)} (${count(totalHits)} hits, ${count(totalMisses)} misses)`),
        table(
          [
            { title: "Rule", mono: true, cell: (r) => r.rule },
            { title: "Hit ratio", cell: (r) => percent(r.hits, r.hits + r.misses) },
            { title: "Hits", cell: (r) => count(r.hits) },
            { title: "Misses", cell: (r) => count(r.misses) },
            { title: "Stale served", cell: (r) => count(r.stale) },
            { title: "Collapsed", cell: (r) => count(r.collapsed) },
            { title: "Bytes served", cell: (r) => bytes(r.bytes_served) },
          ],
          statsRows,
          { rowKey: (r) => r.rule },
        ),
      );

  const rulesHolder = el("div");
  const drawRules = () => {
    const rules = optimization.cache.rules ?? [];
    rulesHolder.replaceChildren(
      rules.length === 0
        ? el("p.hint", "No explicit cache rules configured; using the legacy extension list above.")
        : table(
            [
              { title: "#", cell: (_, i) => String(i + 1) },
              { title: "ID", mono: true, cell: (r) => r.id },
              { title: "Action", cell: (r) => (r.action === "cache" ? "Cache" : "Bypass") },
              {
                title: "When",
                mono: true,
                cell: (r) => {
                  const parts = [];
                  if (r.when?.match_type && r.when?.pattern) parts.push(`${r.when.match_type}:${r.when.pattern}`);
                  if (r.when?.extensions?.length) parts.push(`ext:${r.when.extensions.join(",")}`);
                  if (r.when?.query) parts.push(`query:${r.when.query}`);
                  return parts.join(" ") || "*";
                },
              },
              {
                title: "Edge TTL",
                cell: (r) => r.action === "bypass"
                  ? "—"
                  : r.edge_ttl?.mode === "override"
                    ? `override ${duration(r.edge_ttl.secs)}`
                    : `origin (default ${duration(r.edge_ttl?.default_secs ?? 0)})`,
              },
              {
                title: "",
                cell: (r, idx) =>
                  el(
                    "div.row-actions",
                    button("Up", () => {
                      if (idx === 0) return;
                      const list = optimization.cache.rules;
                      [list[idx - 1], list[idx]] = [list[idx], list[idx - 1]];
                      drawRules();
                      touch();
                    }, { kind: "quiet", disabled: idx === 0 }),
                    button("Down", () => {
                      const list = optimization.cache.rules;
                      if (idx >= list.length - 1) return;
                      [list[idx + 1], list[idx]] = [list[idx], list[idx + 1]];
                      drawRules();
                      touch();
                    }, { kind: "quiet", disabled: idx >= rules.length - 1 }),
                    button("Edit", () => editCacheRuleDialog(r, (updated) => {
                      optimization.cache.rules[idx] = updated;
                      drawRules();
                      touch();
                    }), { name: "bx-edit", kind: "quiet" }),
                    button("Delete", () => {
                      optimization.cache.rules.splice(idx, 1);
                      if (optimization.cache.rules.length === 0) optimization.cache.rules = null;
                      drawRules();
                      touch();
                    }, { name: "bx-trash", kind: "quiet" }),
                  ),
              },
            ],
            rules,
            { rowKey: (r) => r.id },
          ),
      button("Add cache rule", () => {
        editCacheRuleDialog(null, (added) => {
          optimization.cache.rules ??= [];
          optimization.cache.rules.push(added);
          drawRules();
          touch();
        });
      }, { name: "bx-plus" }),
    );
  };
  drawRules();

  return section(
    "Speed & Cache Rules",
    "Rules are evaluated top-to-bottom and the first match decides. Without explicit rules, the cached file types list acts as one rule.",
    toggle(optimization.gzip_enabled, set("gzip_enabled"), "Compress text responses with gzip"),
    toggle(optimization.cache_enabled, set("cache_enabled"), "Enable response cache"),
    toggle(
      optimization.override_cache_control,
      set("override_cache_control"),
      "Ignore the backend's Cache-Control (legacy rule)",
    ),
    el(
      "div.field-grid",
      field("Compress responses over (bytes)", numberInput(optimization.gzip_min_bytes, set("gzip_min_bytes"))),
      field("Legacy cache lifetime (seconds)", numberInput(optimization.cache_ttl_secs, set("cache_ttl_secs"))),
      field("Legacy cached file types", linesInput(optimization.cached_extensions, set("cached_extensions"), { rows: 3 }), "One per line, such as .css"),
      field("Stale-while-revalidate (seconds)", numberInput(optimization.cache.serve_stale.while_revalidate_secs, (v) => {
        optimization.cache.serve_stale.while_revalidate_secs = Math.max(0, v);
        touch();
      })),
      field("Stale-if-error (seconds)", numberInput(optimization.cache.serve_stale.if_error_secs, (v) => {
        optimization.cache.serve_stale.if_error_secs = Math.max(0, v);
        touch();
      })),
      field("Max cached object (MiB)", numberInput(Math.round((optimization.cache.max_object_bytes ?? 64 * MIB) / MIB), (v) => {
        const bytesVal = Math.max(1, v) * MIB;
        optimization.cache.max_object_bytes = bytesVal;
        if ((optimization.cache.collapse_max_bytes ?? 0) > bytesVal) {
          optimization.cache.collapse_max_bytes = bytesVal;
        }
        touch();
      })),
    ),
    toggle(optimization.cache.collapse_misses ?? true, (v) => {
      optimization.cache.collapse_misses = v;
      touch();
    }, "Collapse concurrent cache misses to one origin request"),
    el("h3.subhead", "Ordered cache rules"),
    rulesHolder,
    el("h3.subhead", "Cache performance"),
    statsBox,
    cacheRuleTester(domain.domain),
    el(
      "div.row-actions",
      button("Purge cache…", () => purgeCacheDialog(domain.domain), { name: "bx-refresh" }),
    ),
  );
}

function underAttackDomainSection(domain, touch) {
  domain.waf ??= {};
  domain.waf.under_attack ??= {};
  const ua = domain.waf.under_attack;
  const statusBox = el("div");

  const refreshStatus = async () => {
    try {
      const view = await api.underAttack();
      const entry = (view.domains ?? []).find((d) => d.domain === domain.domain);
      const active = entry?.active;
      clear(statusBox).append(
        el(
          "div.table-tools",
          statusDot(
            active ? "warn" : "good",
            active
              ? `Under Attack (${active.source}${active.until ? `, until ${ago(active.until)}` : ""})`
              : "Normal operation",
          ),
          el(
            "div.row-actions",
            button("15 min", async () => {
              await api.switchDomainUnderAttack(domain.domain, { mode: "on", duration_secs: 900 });
              window.dispatchEvent(new CustomEvent("under-attack-changed"));
              await refreshStatus();
            }, { kind: "quiet" }),
            button("1 h", async () => {
              await api.switchDomainUnderAttack(domain.domain, { mode: "on", duration_secs: 3600 });
              window.dispatchEvent(new CustomEvent("under-attack-changed"));
              await refreshStatus();
            }, { kind: "quiet" }),
            button("6 h", async () => {
              await api.switchDomainUnderAttack(domain.domain, { mode: "on", duration_secs: 21600 });
              window.dispatchEvent(new CustomEvent("under-attack-changed"));
              await refreshStatus();
            }, { kind: "quiet" }),
            button("Until turned off", async () => {
              await api.switchDomainUnderAttack(domain.domain, { mode: "on" });
              window.dispatchEvent(new CustomEvent("under-attack-changed"));
              await refreshStatus();
            }, { kind: "quiet" }),
            button("Automatic", async () => {
              await api.switchDomainUnderAttack(domain.domain, { mode: "auto" });
              window.dispatchEvent(new CustomEvent("under-attack-changed"));
              await refreshStatus();
            }, { kind: "quiet" }),
            button("Turn off", async () => {
              await api.switchDomainUnderAttack(domain.domain, { mode: "off" });
              window.dispatchEvent(new CustomEvent("under-attack-changed"));
              await refreshStatus();
            }, { kind: "quiet" }),
          ),
        ),
      );
    } catch {
      clear(statusBox);
    }
  };
  refreshStatus();

  return section(
    "Under Attack mode",
    "Switch Under Attack mode for this domain or override how it tightens defenses here.",
    statusBox,
    el(
      "div.field-grid",
      field("Automatic activation", select(ua.auto === undefined || ua.auto === null ? "" : String(ua.auto), [
        ["", "Inherit cluster setting"],
        ["true", "On"],
        ["false", "Off"],
      ], (v) => {
        ua.auto = v === "" ? null : v === "true";
        touch();
      })),
      field("Challenge when Under Attack", select(ua.challenge ?? "", [
        ["", "Inherit cluster setting"],
        ["js_pow", "JS Proof-of-Work"],
        ["total_basic", "Click to verify"],
        ["math", "Math Captcha"],
        ["color", "Color Captcha"],
        ["balloons", "Balloons Captcha"],
        ["turnstile", "Cloudflare Turnstile"],
      ], (v) => {
        ua.challenge = v || null;
        touch();
      })),
      field("Cache anonymous HTML (seconds, blank inherits)", input(ua.cache_anonymous_html_secs ?? "", (v) => {
        const t = v.trim();
        ua.cache_anonymous_html_secs = t === "" ? null : Math.max(0, Math.round(Number(t) || 0));
        touch();
      }, { class: "input mono", placeholder: "Inherit" })),
    ),
  );
}

// Which lists name the monitors, and for feeds how fresh they are, so that a stale feed explains
// a monitor that suddenly reaches the backend.
function monitorSources(monitor) {
  const box = el("div.monitor-sources");
  const draw = async () => {
    if (!monitor.enabled || monitor.verify_mode === "ua_only") {
      clear(box).append(el("p.hint", monitor.enabled
        ? "Monitors are recognized by User-Agent alone, so no address list is used."
        : ""));
      return;
    }
    let sets;
    let feeds;
    try {
      [sets, feeds] = await Promise.all([api.ipSets(), api.feeds().catch(() => null)]);
    } catch {
      clear(box);
      return;
    }
    const states = new Map();
    for (const node of feeds?.nodes ?? []) {
      for (const feed of node.report?.feeds ?? []) {
        if (node.local || !states.has(feed.name)) states.set(feed.name, feed);
      }
    }
    const monitors = sets.filter((set) => set.category === "uptime");
    if (monitors.length === 0) {
      clear(box).append(notice("warn", "No monitor addresses",
        "Add an uptime monitor feed or upload a list under IP sets, or no monitor is recognized."));
      return;
    }
    const freshness = (set) => {
      if (!set.feed) return "";
      const state = states.get(set.feed)?.state;
      if (state?.held) return "an update is held for review";
      if (state?.last_error) return `failing: ${state.last_error}`;
      return state?.last_success ? `checked ${ago(state.last_success)}` : "not fetched yet";
    };
    clear(box).append(
      el("p.hint", "Monitor addresses come from:"),
      table([
        { title: "File", mono: true, cell: (set) => set.file },
        { title: "Source", cell: (set) => (set.feed ? `feed ${set.feed}` : "uploaded") },
        { title: "Prefixes", cell: (set) => count(set.ipv4_prefixes + set.ipv6_prefixes) },
        { title: "State", cell: freshness },
      ], monitors, { rowKey: (set) => set.file }),
    );
  };
  draw();
  return { box, draw };
}

function uptimeSection(domain, touch) {
  const monitor = domain.uptime_monitor;
  const sources = monitorSources(monitor);
  const set = (key) => (value) => {
    monitor[key] = value;
    touch();
    sources.draw();
  };
  return section(
    "Uptime monitors",
    "Verified monitors get a two-byte answer from a shared health check, so their polling never reaches the backend.",
    toggle(monitor.enabled, set("enabled"), "Answer uptime monitors directly"),
    el(
      "div.field-grid",
      field("Verify monitors by", select(monitor.verify_mode, [
        ["ip_only", "IP address"],
        ["ua_only", "User-Agent"],
        ["ip_and_ua", "Both"],
      ], set("verify_mode"))),
      field("Health check path", input(monitor.healthcheck_path, set("healthcheck_path"))),
      field("Reuse a result for (seconds)", numberInput(monitor.cache_ttl_secs, set("cache_ttl_secs"))),
    ),
    sources.box,
  );
}

async function renderEditor(root, name) {
  const domains = await api.domains();
  let view = domains.find(({ domain }) => domain.domain === name);
  if (!view) {
    root.append(
      header("Domain not found"),
      empty(`No domain named ${name}`, "It may have been removed.", el("a", { href: "#/domains" }, "Back to domains")),
    );
    return;
  }

  const body = el("div");
  const health = { nodes: [], redraw: () => {} };
  let healthTimer = null;
  const loadHealth = async () => {
    try {
      health.nodes = await api.upstreams();
      health.redraw();
    } catch {
      health.nodes = [];
    }
    healthTimer = setTimeout(loadHealth, HEALTH_REFRESH_MS);
  };
  const form = editor(async () => {
    view = await api.updateDomain(name, view.domain, view.revision);
    toast("Changes saved");
    if (view.domain.domain !== name) {
      form.clean();
      location.hash = `#/domains/${encodeURIComponent(view.domain.domain)}`;
      return;
    }
    // The controls hold the previous object, so a later edit would never reach this one.
    draw();
  });

  function draw() {
    const touch = form.touch;
    const { domain } = view;
    clear(body).append(
      section(
        "Name",
        null,
        field("Domain", input(domain.domain, (value) => { domain.domain = value; touch(); })),
      ),
      modeSection(domain, touch, health),
      protocolsSection(domain, touch),
      certificateSection(view, touch, (updated) => {
        view = updated;
        form.clean();
        draw();
      }),
      limitsSection(domain, touch),
      websocketSection(domain, touch),
      underAttackDomainSection(domain, touch),
      optimizationSection(view, touch),
      uptimeSection(domain, touch),
      section(
        "Delete domain",
        null,
        button("Delete this domain", async () => {
          const sure = await confirmDialog({
            title: `Delete ${name}?`,
            body: "It stops being served on every node as soon as they sync.",
            action: "Delete domain",
          });
          if (!sure) return;
          await api.deleteDomain(name);
          form.clean();
          toast(`Deleted ${name}`);
          location.hash = "#/domains";
        }, { kind: "danger", name: "bx-trash" }),
      ),
    );
  }

  form.onDiscard(async () => {
    const fresh = await api.domains();
    view = fresh.find(({ domain }) => domain.domain === name);
    form.clean();
    draw();
  });
  draw();

  root.append(
    header(
      name,
      null,
      el("a.button.button-plain", { href: `#/waf/${encodeURIComponent(name)}` }, icon("bx-shield-quarter"), "WAF rules"),
      el("a.button.button-plain", { href: `#/challenge/${encodeURIComponent(name)}` }, icon("bx-key"), "Captcha & PoW"),
      el("a.button.button-plain", { href: `#/edge/${encodeURIComponent(name)}` }, icon("bx-transfer-alt"), "CORS & headers"),
    ),
    body,
    form.bar,
  );
  loadHealth();
  return () => {
    clearTimeout(healthTimer);
    form.clean();
  };
}

export async function render(root, [name]) {
  try {
    return await (name ? renderEditor(root, name) : renderList(root));
  } catch (err) {
    root.append(notice("bad", "Domains could not be loaded", err.message));
    return null;
  }
}

