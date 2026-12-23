import { api } from "../../api.js";
import { clear, el } from "../../dom.js";
import { ago, bytes, count, duration, percent } from "../../format.js";
import {
  advanced,
  button,
  durationInput,
  field,
  fold,
  formDialog,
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
} from "../../ui.js";
import { t } from "../../i18n.js";

const MIB = 1024 * 1024;

const BALANCING = [
  ["round_robin", t("Weighted round robin")],
  ["least_connections", t("Fewest active requests")],
  ["ip_hash", t("Same backend per client")],
];
export const HEALTH_REFRESH_MS = 10_000;

export function backendHealth(state) {
  if (!state) return statusDot("idle", t("No traffic yet"));
  if (state.cooling_down_secs) return statusDot("bad", t("Out for {seconds}s after errors", { seconds: state.cooling_down_secs }));
  if (state.probe_healthy === false) return statusDot("bad", t("Health check failing"));
  if (!state.up) return statusDot("bad", t("Down"));
  const busy = state.active_requests > 0 ? t(", {requests} in flight", { requests: state.active_requests }) : "";
  return statusDot("good", `${t("Up")}${busy}`);
}

const ROUTE_MATCHES = [
  ["prefix", t("Starts with")],
  ["exact", t("Is exactly")],
  ["regex", t("Matches regex")],
];

// One backend per line: the address, then optionally "weight=N" and "backup".
function backendLines(route) {
  const lines = [];
  if (route.backend_url) lines.push(route.backend_url);
  for (const backend of route.backends ?? []) {
    const extra = [backend.weight > 1 ? `weight=${backend.weight}` : "", backend.backup ? "backup" : ""].filter(Boolean);
    lines.push([backend.url, ...extra].join(" "));
  }
  return lines;
}

function readBackendLines(route, lines) {
  route.backend_url = "";
  route.backends = lines.map((line) => {
    const [url, ...words] = line.trim().split(/\s+/);
    const weight = Number(words.find((word) => word.startsWith("weight="))?.slice(7));
    return { url, weight: Number.isInteger(weight) && weight > 0 ? weight : 1, backup: words.includes("backup") };
  }).filter((backend) => backend.url);
}

// Paths with backends of their own, as nginx location blocks with proxy_pass.
function routesEditor(domain, touch, health) {
  const proxy = domain.mode;
  proxy.routes ??= [];
  const holder = el("div");
  const cells = [];
  const drawHealth = () => {
    for (const { route, cell } of cells) {
      const key = `${domain.domain} ${route.path}`;
      const states = health.nodes.flatMap((node) => node.domains?.find((entry) => entry.domain === key)?.backends ?? []);
      cell.replaceChildren(...(route.backends ?? []).map((backend) => {
        const state = states.find((entry) => entry.url === backend.url);
        return el("div", el("span.hint.mono", `${backend.url} `), backendHealth(state));
      }));
    }
  };
  const draw = () => {
    cells.length = 0;
    holder.replaceChildren(
      ...proxy.routes.map((route, index) => {
        if (route.backend_url) readBackendLines(route, backendLines(route));
        const cell = el("div.backend-health");
        cells.push({ route, cell });
        const set = (key) => (value) => {
          if (value === null || value === false || value === "prefix") delete route[key];
          else route[key] = value;
          touch();
        };
        return el(
          "div.route-card",
          el(
            "div.field-grid",
            field(t("Path"), input(route.path, (value) => { route.path = value.trim(); touch(); }, { class: "input mono", placeholder: "/api" })),
            field(t("Match"), select(route.match_type ?? "prefix", ROUTE_MATCHES, set("match_type"))),
          ),
          field(t("Backends"), linesInput(backendLines(route), (lines) => { readBackendLines(route, lines); touch(); }, {
            class: "input mono",
            rows: 2,
            placeholder: "http://127.0.0.1:8081\nhttp://127.0.0.1:8082 weight=2 backup",
          }), t("One per line. Add weight=N to send it more requests, and backup to use it only while the others are down.")),
          cell,
          el(
            "div.field-grid",
            field(t("Balancing"), select(route.balancing ?? "", [["", t("As the domain")], ...BALANCING], (value) => set("balancing")(value || null))),
            field(t("Health check path"), input(route.health_path ?? "", (value) => set("health_path")(value.trim() === "" ? null : value.trim()), { class: "input mono", placeholder: t("As the domain") })),
          ),
          toggle(!!route.strip_prefix, set("strip_prefix"), t("Strip the prefix"), t("/api/users reaches the backend as /users. Only for paths that start with the prefix.")),
          button(t("Remove this route"), async () => {
            proxy.routes.splice(index, 1);
            draw();
            touch();
          }, { name: "bx-trash", kind: "quiet" }),
        );
      }),
      button(t("Add a route"), async () => {
        proxy.routes.push({ path: "/api", backend_url: "", backends: [] });
        draw();
        touch();
      }, { name: "bx-plus" }),
    );
    drawHealth();
  };
  draw();
  return { drawHealth, node: holder };
}

// The single backend_url becomes the first entry of the list once the list is edited.
export function upstreamEditor(domain, touch, health) {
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
          const dot = node.error ? statusDot("warn", t("Unknown")) : backendHealth(state);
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
        ? el("p.hint", t("Add at least one backend."))
        : table(
            [
              {
                title: t("Backend"),
                cell: (row) => input(row.url, (value) => { asList()[row.index].url = value.trim(); touch(); }, {
                  class: "input mono",
                  placeholder: "http://10.0.0.5:8080",
                  "aria-label": t("Backend address"),
                }),
              },
              {
                title: t("Weight"),
                cell: (row) => numberInput(row.weight, (value) => { asList()[row.index].weight = Math.max(1, value); touch(); }, { min: 1, "aria-label": t("Weight") }),
              },
              {
                title: t("Backup"),
                cell: (row) => toggle(row.backup, (value) => { asList()[row.index].backup = value; touch(); }, t("Backup"), t("Used only while every primary is down"), { hideLabel: true }),
              },
              {
                title: t("Health"),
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
                }, { name: "bx-x", title: t("Remove this backend"), kind: "quiet" }),
              },
            ],
            rows,
          ),
      button(t("Add backend"), async () => {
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
  const routes = routesEditor(domain, touch, health);
  return {
    drawHealth: () => {
      drawHealth();
      routes.drawHealth();
    },
    node: el(
      "div.limit-fields",
      holder,
      advanced(
        t("Paths with their own backends"),
        el("p.hint", t("Like nginx location blocks: an exact path wins, then the first regex that matches, then the longest prefix. Every other path goes to the backends above. Each route keeps the settings below unless it sets its own balancing or health check.")),
        routes.node,
      ),
      advanced(
        t("Load balancing and health checks"),
        el(
          "div.field-grid",
          field(t("Balancing"), select(proxy.balancing ?? "round_robin", BALANCING, set("balancing"))),
          field(t("Errors before taking one out"), numberInput(proxy.max_fails ?? 3, set("max_fails")), t("Connect errors, timeouts or 5xx in a row. 0 turns passive checks off.")),
          field(t("Kept out for"), durationInput(proxy.fail_cooldown_secs ?? 10, set("fail_cooldown_secs"))),
          field(t("Health check path"), input(proxy.health_path ?? "", (value) => set("health_path")(value.trim() || null), { class: "input mono", placeholder: t("Off") }), t("A GET every interval while the domain has traffic.")),
          field(t("Health check every"), durationInput(proxy.health_interval_secs ?? 10, set("health_interval_secs"), { min: 1 })),
        ),
      ),
      advanced(
        t("Connections and headers to the backend"),
        el(
          "div.field-grid",
          field(t("Idle connections kept per backend"), numberInput(proxy.keepalive_connections ?? 64, set("keepalive_connections"), { min: 0 }), t("0 closes each connection after its request.")),
          field(t("Requests at once per backend"), numberInput(proxy.max_requests_per_backend ?? 0, set("max_requests_per_backend"), { min: 0 }), t("More wait up to the connect timeout for one to end, then get 503. 0 is unlimited.")),
          field(t("Requests at once per client"), numberInput(proxy.max_requests_per_client ?? 256, set("max_requests_per_client"), { min: 0 }), t("Across all backends; more get 503 at once. 0 is unlimited.")),
          field(t("Client proxy headers to pass"), linesInput(proxy.pass_client_headers ?? [], set("pass_client_headers"), { class: "input mono", rows: 3, placeholder: "X-Forwarded-Port" }),
            t("One per line. Removed by default: X-Forwarded-Port, X-Forwarded-Scheme, X-Forwarded-Ssl, X-Client-IP, True-Client-IP, CF-Connecting-IP, X-Cluster-Client-IP and Fastly-Client-IP unless a trusted proxy sent the request, and X-Original-URL, X-Rewrite-URL and X-Original-Host always.")),
        ),
      ),
      advanced(
        t("HTTPS backends"),
        toggle(proxy.verify_tls ?? true, set("verify_tls"), t("Verify backend certificates")),
        toggle(proxy.http2 ?? true, set("http2"), t("Use HTTP/2 when the backend offers it")),
        el(
          "div.field-grid",
          field(t("CA file"), input(proxy.ca_path ?? "", (value) => set("ca_path")(value.trim() || null), { class: "input mono", placeholder: t("System roots") })),
          field(t("Server name (SNI)"), input(proxy.sni ?? "", (value) => set("sni")(value.trim() || null), { placeholder: t("The backend's host") })),
        ),
      ),
    ),
  };
}

export function modeSection(domain, touch, health) {
  const holder = el("div");
  let upstream = null;
  const draw = () => {
    const proxy = domain.mode.type === "proxy";
    upstream = proxy ? upstreamEditor(domain, touch, health) : null;
    holder.replaceChildren(
      proxy
        ? upstream.node
        : field(t("Files directory"), input(domain.mode.root_dir, (value) => {
            domain.mode.root_dir = value;
            touch();
          }, { placeholder: "/var/www/example" }), t("An absolute path on each worker.")),
    );
  };
  draw();
  health.redraw = () => upstream?.drawHealth();

  return section(
    t("Where traffic goes"),
    null,
    segmented(domain.mode.type, [["proxy", t("Reverse proxy")], ["static", t("Static hosting")]], (value) => {
      domain.mode = value === "proxy"
        ? { type: "proxy", backend_url: "", backends: [] }
        : { type: "static", root_dir: "" };
      draw();
      touch();
    }, t("How this domain is served")),
    holder,
  );
}

export function protocolsSection(domain, touch) {
  const flip = (key) => (value) => {
    domain.protocols[key] = value;
    touch();
  };
  const { protocols } = domain;
  return section(
    t("Protocols"),
    t("HTTP/3 needs TLS 1.3."),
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

// Reads a PEM pair from files or pasted text; both are checked by the node before they are kept.
export function certificateFields(pair) {
  const source = (key, label, accept) => {
    const pasted = el("textarea.input.mono", {
      rows: 4,
      placeholder: key === "cert" ? "-----BEGIN CERTIFICATE-----" : "-----BEGIN PRIVATE KEY-----",
      "aria-label": label,
      oninput: (event) => { pair[key] = event.target.value; },
    });
    const picker = el("input", {
      type: "file",
      accept,
      onchange: async (event) => {
        const [file] = event.target.files;
        if (!file) return;
        pair[key] = await file.text();
        pasted.value = pair[key];
      },
    });
    return field(label, el("div.cert-source", picker, pasted));
  };
  return [
    source("cert", t("Certificate"), ".pem,.crt,.cer"),
    source("key", t("Private key"), ".pem,.key"),
  ];
}

export function uploadCertificate(name, onDone) {
  const pair = { cert: "", key: "" };
  formDialog({
    title: t("Upload certificate"),
    intro: t("Choose PEM files or paste their text. The chain goes first in the certificate file."),
    fields: certificateFields(pair),
    submit: t("Upload certificate"),
    onSubmit: async () => {
      if (!pair.cert.trim() || !pair.key.trim()) throw new Error(t("Give both the certificate and its private key."));
      const view = await api.uploadCertificate(name, pair.cert, pair.key);
      toast(t("Certificate uploaded"));
      onDone(view);
    },
  });
}

export function certificateSection(view, touch, reload) {
  const { domain } = view;
  const holder = el("div");
  // "Own certificate" changes nothing until a pair is uploaded, which switches the domain to it.
  let choice = domain.tls.mode;
  const draw = () => {
    const upload = button(t("Upload certificate"), async () => uploadCertificate(domain.domain, reload), { name: "bx-upload" });
    let body;
    if (choice === "acme") {
      body = el("p.hint", t("Issued and renewed automatically. The domain must already point at this cluster."));
    } else if (choice === "none") {
      body = notice("warn", t("No certificate yet"), t("The domain answers over plain HTTP only, and HTTPS visitors get a TLS error. Challenges need HTTPS, so a challenged client is refused. Upload a certificate or switch to Let's Encrypt when you can."), upload);
    } else if (domain.tls.mode === "custom") {
      body = el("div", el("p.hint.mono", domain.tls.cert_path), upload);
    } else {
      body = el("div", el("p.hint", t("Upload your certificate and key; the domain switches to them once they are checked and stored.")), upload);
    }
    holder.replaceChildren(body);
  };
  draw();

  return section(
    t("Certificate"),
    t("Uploaded certificates stay on this node. Workers report any they are missing on the Overview."),
    segmented(choice, [["acme", t("Let's Encrypt")], ["custom", t("Custom certificate")], ["none", t("None (HTTP only)")]], (value) => {
      choice = value;
      if (value === "acme" && domain.tls.mode !== "acme") {
        domain.tls = { mode: "acme" };
        touch();
      } else if (value === "none" && domain.tls.mode !== "none") {
        domain.tls = { mode: "none" };
        touch();
      }
      draw();
    }, t("Certificate source")),
    holder,
  );
}

export function limitsSection(domain, touch) {
  const { limits } = domain;
  const set = (key, scale = 1) => (value) => {
    limits[key] = value * scale;
    touch();
  };
  return section(
    t("Limits"),
    t("Requests over a limit are refused before they reach the backend."),
    el(
      "div.field-grid",
      field(t("Largest upload (MiB)"), numberInput(limits.max_request_body_size / MIB, set("max_request_body_size", MIB), { step: "any" }), t("Raise it when large uploads fail with error 413.")),
      field(t("Connect timeout (ms)"), numberInput(limits.connect_timeout_ms, set("connect_timeout_ms"))),
      field(t("Read timeout (ms)"), numberInput(limits.read_timeout_ms, set("read_timeout_ms"))),
      field(t("Write timeout (ms)"), numberInput(limits.write_timeout_ms, set("write_timeout_ms")), t("Also how long a client may take nothing of a response before its connection is closed.")),
      field(t("Longest response"), durationInput(limits.max_response_secs ?? 0, set("max_response_secs"), { min: 0 }), t("However steadily it moves. 0 is unlimited.")),
      field(t("Slowest request body (bytes/s)"), numberInput(limits.body_min_rate_bytes ?? 512, set("body_min_rate_bytes"), { min: 0 }), t("The average a request body must keep after its grace, or it gets a 408 and the connection is closed. 0 is unlimited.")),
      field(t("Request body grace"), durationInput(limits.body_grace_secs ?? 10, set("body_grace_secs"), { min: 0 }), t("Also before the response rate below applies.")),
      field(t("Slowest response (bytes/s)"), numberInput(limits.send_min_rate_bytes ?? 1024, set("send_min_rate_bytes"), { min: 0 }), t("A client taking a response slower than this, over 30 seconds of waiting on it, has its connection reset. Waiting on the backend does not count. 0 is unlimited.")),
    ),
  );
}

const REDIRECT_STATUSES = [
  ["301", t("301 Moved permanently")],
  ["302", t("302 Found (temporary)")],
  ["307", t("307 Temporary, keeps the method")],
  ["308", t("308 Permanent, keeps the method")],
  ["303", t("303 See other")],
];

export function redirectsSection(domain, touch) {
  domain.redirects ??= [];
  const holder = el("div");
  const draw = () => {
    holder.replaceChildren(
      domain.redirects.length === 0
        ? el("p.hint", t("No redirects."))
        : table(
            [
              {
                title: t("From"),
                cell: (row) => el(
                  "div.stack-tight",
                  select(row.match_type ?? "prefix", ROUTE_MATCHES, (value) => {
                    if (value === "prefix") delete row.match_type;
                    else row.match_type = value;
                    touch();
                  }, { "aria-label": t("Match") }),
                  input(row.from, (value) => { row.from = value.trim(); touch(); }, { class: "input mono", placeholder: "/old", "aria-label": t("From") }),
                ),
              },
              {
                title: t("To"),
                cell: (row) => input(row.to, (value) => { row.to = value.trim(); touch(); }, { class: "input mono", placeholder: "https://example.com/new", "aria-label": t("To") }),
              },
              {
                title: t("Status"),
                cell: (row) => select(String(row.status ?? 301), REDIRECT_STATUSES, (value) => { row.status = Number(value); touch(); }, { "aria-label": t("Status") }),
              },
              {
                title: t("Keep query"),
                cell: (row) => toggle(row.keep_query ?? true, (value) => {
                  if (value) delete row.keep_query;
                  else row.keep_query = false;
                  touch();
                }, t("Keep query"), null, { hideLabel: true }),
              },
              {
                title: "",
                cell: (row) => button("", async () => {
                  domain.redirects.splice(domain.redirects.indexOf(row), 1);
                  draw();
                  touch();
                }, { name: "bx-x", title: t("Remove this redirect"), kind: "quiet" }),
              },
            ],
            domain.redirects,
          ),
      button(t("Add a redirect"), async () => {
        domain.redirects.push({ from: "/", to: "", status: 301 });
        draw();
        touch();
      }, { name: "bx-plus" }),
    );
  };
  draw();
  return section(
    t("Redirects"),
    t("Checked in order after the WAF; the first that matches answers. A prefix carries the rest of the path: /old to /new sends /old/a to /new/a, and / to https://new.example.com moves the whole domain. A regex can use $1 to $9, and any target {host}, {path}, {query} and {request_uri}."),
    holder,
  );
}

export function waitingRoomSection(domain, touch) {
  domain.waiting_room ??= {};
  const room = domain.waiting_room;
  const set = (key) => (value) => {
    room[key] = value;
    touch();
  };
  return section(
    t("Waiting room"),
    t("During a rush, lets a set number of visitors in at once and queues the rest on a page that checks again by itself, first come, first served. Bans, the WAF and redirects come first. Each node counts its own visitors."),
    toggle(!!room.enabled, set("enabled"), t("Queue visitors past the limit")),
    el(
      "div.field-grid",
      field(t("Visitors inside at once"), numberInput(room.max_active ?? 500, set("max_active"), { min: 1 }), t("Per node.")),
      field(t("A visitor leaves after"), durationInput(room.session_secs ?? 300, set("session_secs"), { min: 10 }), t("Counted from their last request.")),
      field(t("The queue page checks every"), durationInput(room.refresh_secs ?? 15, set("refresh_secs"), { min: 5 })),
      field(t("Paths that never wait"), linesInput(room.exempt_paths ?? [], set("exempt_paths"), { class: "input mono", rows: 3, placeholder: "/api\n/webhooks" }), t("One prefix per line, such as an API, webhooks or health checks. Requests that do not take HTML get 503 with Retry-After instead of the page.")),
    ),
  );
}

export function websocketSection(domain, touch) {
  const { limits } = domain;
  const set = (key) => (value) => {
    limits[key] = value;
    touch();
  };
  return section(
    t("WebSockets"),
    t("Going over a frame limit closes that connection."),
    el(
      "div.field-grid",
      field(t("Connections per IP"), numberInput(limits.max_ws_connections_per_ip, set("max_ws_connections_per_ip"))),
      field(t("Frames per second"), numberInput(limits.max_ws_frames_per_sec, set("max_ws_frames_per_sec"))),
      field(t("Largest frame (bytes)"), numberInput(limits.max_ws_frame_size, set("max_ws_frame_size"))),
    ),
  );
}

const CACHE_MATCH_TYPES = [
  ["", t("Any path")],
  ["exact", t("Exact path")],
  ["prefix", t("Path prefix")],
  ["regex", t("Path regex")],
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
        cache_private: false,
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
    title: existing ? t("Edit cache rule {id}", { id: existing.id }) : t("Add cache rule"),
    fields: [
      field(t("Rule ID"), input(rule.id, (v) => { rule.id = v.trim(); }, { required: true, class: "input mono", placeholder: "static-assets" })),
      field(t("Action"), select(rule.action, [["cache", t("Cache")], ["bypass", t("Bypass cache")]], (v) => { rule.action = v; })),
      field(t("Path match"), select(rule.when.match_type ?? "", CACHE_MATCH_TYPES, (v) => {
        rule.when.match_type = v || null;
      })),
      field(t("Path pattern"), input(rule.when.pattern ?? "", (v) => {
        rule.when.pattern = v.trim() || null;
      }, { class: "input mono", placeholder: "/assets/" })),
      field(t("File extensions"), input((rule.when.extensions ?? []).join(", "), (v) => {
        rule.when.extensions = v.split(",").map((s) => s.trim()).filter(Boolean);
      }, { class: "input mono", placeholder: ".css, .js, .woff2" })),
      field(t("HTTP methods"), input((rule.when.methods ?? []).join(", "), (v) => {
        rule.when.methods = v.split(",").map((s) => s.trim().toUpperCase()).filter(Boolean);
      }, { class: "input mono", placeholder: "GET, HEAD" })),
      field(t("Hosts (comma-separated, empty for any)"), input((rule.when.hosts ?? []).join(", "), (v) => {
        rule.when.hosts = v.split(",").map((s) => s.trim()).filter(Boolean);
      }, { class: "input mono", placeholder: "static.example.com" })),
      field(t("Query condition"), select(rule.when.query ?? "", [
        ["", t("Any")],
        ["present", t("Query string present")],
        ["absent", t("Query string absent")],
      ], (v) => { rule.when.query = v || null; })),
      field(t("Required headers (name or name=value per line)"), linesInput(headerCondLines, (v) => { headerCondLines = v; }, { rows: 2 })),
      field(t("Required cookies (comma-separated)"), input((rule.when.cookies ?? []).join(", "), (v) => {
        rule.when.cookies = v.split(",").map((s) => s.trim()).filter(Boolean);
      }, { class: "input mono" })),
      field(t("Edge TTL mode"), select(edgeMode, [
        ["respect_origin", t("Respect origin Cache-Control (with fallback)")],
        ["override", t("Override origin TTL")],
      ], (v) => { edgeMode = v; })),
      field(t("Edge TTL"), durationInput(edgeSecs, (v) => { edgeSecs = Math.max(0, v); })),
      field(t("Browser TTL mode"), select(browserMode, [
        ["respect", t("Keep origin Cache-Control")],
        ["override", t("Rewrite client Cache-Control max-age")],
      ], (v) => { browserMode = v; })),
      field(t("Browser TTL (seconds, when overriding)"), numberInput(browserSecs, (v) => { browserSecs = Math.max(0, v); })),
      field(t("Per-status TTLs (code=secs or 5xx=secs per line)"), linesInput(statusLines, (v) => { statusLines = v; }, { rows: 2 })),
      field(t("Cache key query string"), select(qMode, [
        ["include", t("Include all parameters (sorted)")],
        ["ignore", t("Ignore query string")],
        ["only", t("Include only listed parameters")],
        ["except", t("Include all except listed parameters")],
      ], (v) => { qMode = v; })),
      field(t("Query parameters for only/except (comma-separated)"), input(qParams, (v) => { qParams = v; }, { class: "input mono", placeholder: "page, sort" })),
      field(t("Cache key headers (comma-separated)"), input((rule.key.headers ?? []).join(", "), (v) => {
        rule.key.headers = v.split(",").map((s) => s.trim()).filter(Boolean);
      }, { class: "input mono", placeholder: "accept-language" })),
      field(t("Cache key cookies (comma-separated)"), input((rule.key.cookies ?? []).join(", "), (v) => {
        rule.key.cookies = v.split(",").map((s) => s.trim()).filter(Boolean);
      }, { class: "input mono" })),
      field(t("Bypass cache on cookies (comma-separated, * suffix for prefix)"), input((rule.bypass_on_cookies ?? []).join(", "), (v) => {
        rule.bypass_on_cookies = v.split(",").map((s) => s.trim()).filter(Boolean);
      }, { class: "input mono", placeholder: "session*, wp_logged_in_*" })),
      toggle(Boolean(rule.strip_set_cookie), (v) => { rule.strip_set_cookie = v; }, t("Strip Set-Cookie from cached responses")),
      toggle(Boolean(rule.ignore_vary), (v) => { rule.ignore_vary = v; }, t("Ignore Vary headers outside the cache key")),
      toggle(Boolean(rule.cache_private), (v) => { rule.cache_private = v; }, t("Store private responses under an overridden edge TTL")),
    ],
    submit: existing ? t("Save rule") : t("Add rule"),
    onSubmit: async () => {
      if (!rule.id) throw new Error(t("Give the rule an ID."));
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

export function purgeCacheDialog(domainName) {
  const draft = { mode: "all", lines: [] };
  formDialog({
    title: t("Purge cache for {domain}", { domain: domainName }),
    fields: [
      field(t("Purge scope"), select("all", [
        ["all", t("Everything for this domain")],
        ["urls", t("Exact URLs or paths (one per line)")],
        ["prefixes", t("Path prefixes (one per line)")],
        ["tags", t("Cache-Tag values (one per line)")],
      ], (v) => { draft.mode = v; })),
      field(t("Targets (when not purging everything)"), linesInput([], (v) => { draft.lines = v; }, { rows: 4 }), t("Leave empty when purging everything.")),
    ],
    submit: t("Purge"),
    onSubmit: async () => {
      const target = {};
      if (draft.mode === "urls") target.urls = draft.lines;
      else if (draft.mode === "prefixes") target.prefixes = draft.lines;
      else if (draft.mode === "tags") target.tags = draft.lines;
      const nodes = await api.purgeCache(domainName, target);
      const failed = nodes.filter((node) => node.error);
      if (failed.length > 0) toast(t("Not purged on {nodes}", { nodes: failed.map((node) => node.node).join(", ") }), "bad");
      else toast(t("Cache purged"));
    },
  });
}

export function cacheRuleTester(domainName) {
  const draft = { url: "/", method: "GET", cookie: "" };
  const resultBox = el("div.hint");
  return el(
    "div",
    el("h3.subhead", t("Which rule matches this URL?")),
    el("p.hint", t("Tests the saved rules.")),
    el(
      "div.field-grid",
      field(t("Path or URL"), input(draft.url, (v) => { draft.url = v.trim() || "/"; }, { class: "input mono", placeholder: "/assets/app.js?v=1" })),
      field(t("Method"), select(draft.method, [["GET", "GET"], ["HEAD", "HEAD"], ["POST", "POST"]], (v) => { draft.method = v; })),
      field(t("Cookies (optional, name=value; ...)"), input(draft.cookie, (v) => { draft.cookie = v; }, { class: "input mono", placeholder: "session=abc" })),
    ),
    button(t("Test URL"), async () => {
      try {
        const cookies = {};
        for (const part of draft.cookie.split(";")) {
          const [k, v] = part.split("=").map((s) => s.trim());
          if (k && v !== undefined) cookies[k] = v;
        }
        const res = await api.testCacheRule(domainName, { url: draft.url, method: draft.method, cookies });
        if (!res.matched_rule) {
          resultBox.textContent = t("No cache rule matched (request bypasses cache).");
        } else {
          const parts = [t("Rule: {rule}", { rule: res.matched_rule }), t("Action: {action}", { action: res.action })];
          if (res.bypassed_by_cookie) parts.push(t("bypassed by cookie"));
          if (res.cache_key) parts.push(t("Key: {key}", { key: res.cache_key }));
          resultBox.textContent = parts.join(" · ");
        }
      } catch (err) {
        toast(err.message, "bad");
      }
    }, { name: "bx-search" }),
    resultBox,
  );
}

export function optimizationSection(view, touch) {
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
    ? el("p.hint", t("No cache hits or misses recorded for this domain yet."))
    : el(
        "div",
        table(
          [
            { title: t("Rule"), mono: true, cell: (r) => r.rule },
            { title: t("Hit ratio"), cell: (r) => percent(r.hits, r.hits + r.misses) },
            { title: t("Hits"), cell: (r) => count(r.hits) },
            { title: t("Misses"), cell: (r) => count(r.misses) },
            { title: t("Stale served"), cell: (r) => count(r.stale) },
            { title: t("Collapsed"), cell: (r) => count(r.collapsed) },
            { title: t("Bytes served"), cell: (r) => bytes(r.bytes_served) },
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
        ? el("p.hint", t("No rules of your own: the file types above are kept."))
        : table(
            [
              { title: "#", cell: (r) => String(rules.indexOf(r) + 1) },
              { title: "ID", mono: true, cell: (r) => r.id },
              { title: t("Action"), cell: (r) => (r.action === "cache" ? t("Cache") : t("Bypass")) },
              {
                title: t("When"),
                mono: true,
                cell: (r) => {
                  const parts = [];
                  if (r.when?.match_type && r.when?.pattern) parts.push(`${r.when.match_type}:${r.when.pattern}`);
                  if (r.when?.extensions?.length) parts.push(`ext:${r.when.extensions.join(",")}`);
                  if (r.when?.query) parts.push(`query:${r.when.query}`);
                  if (r.when?.methods?.length) parts.push(`method:${r.when.methods.join(",")}`);
                  if (r.when?.hosts?.length) parts.push(`host:${r.when.hosts.join(",")}`);
                  for (const h of r.when?.headers ?? []) parts.push(`header:${h.name}${h.equals != null ? `=${h.equals}` : ""}`);
                  if (r.when?.cookies?.length) parts.push(`cookie:${r.when.cookies.join(",")}`);
                  return parts.join(" ") || "*";
                },
              },
              {
                title: t("Key"),
                mono: true,
                cell: (r) => {
                  if (r.action === "bypass") return "—";
                  const parts = [`query:${formatQueryKey(r.key?.query)}`];
                  if (r.key?.headers?.length) parts.push(`headers:${r.key.headers.join(",")}`);
                  if (r.key?.cookies?.length) parts.push(`cookies:${r.key.cookies.join(",")}`);
                  return parts.join(" ");
                },
              },
              {
                title: t("Edge TTL"),
                cell: (r) => r.action === "bypass"
                  ? "—"
                  : r.edge_ttl?.mode === "override"
                    ? t("override {duration}", { duration: duration(r.edge_ttl.secs) })
                    : t("origin (default {duration})", { duration: duration(r.edge_ttl?.default_secs ?? 0) }),
              },
              {
                title: "",
                cell: (r) => {
                  const idx = rules.indexOf(r);
                  return el(
                    "div.row-actions",
                    button(t("Up"), () => {
                      if (idx === 0) return;
                      const list = optimization.cache.rules;
                      [list[idx - 1], list[idx]] = [list[idx], list[idx - 1]];
                      drawRules();
                      touch();
                    }, { kind: "quiet" }),
                    button(t("Down"), () => {
                      const list = optimization.cache.rules;
                      if (idx >= list.length - 1) return;
                      [list[idx + 1], list[idx]] = [list[idx], list[idx + 1]];
                      drawRules();
                      touch();
                    }, { kind: "quiet" }),
                    button(t("Edit"), () => editCacheRuleDialog(r, (updated) => {
                      if (rules.some((other, at) => at !== idx && other.id === updated.id)) throw new Error(t("A rule is already called {id}.", { id: updated.id }));
                      optimization.cache.rules[idx] = updated;
                      drawRules();
                      touch();
                    }), { name: "bx-edit", kind: "quiet" }),
                    button(t("Delete"), () => {
                      optimization.cache.rules.splice(idx, 1);
                      if (optimization.cache.rules.length === 0) optimization.cache.rules = null;
                      drawRules();
                      touch();
                    }, { name: "bx-trash", kind: "quiet" }),
                  );
                },
              },
            ],
            rules,
            { rowKey: (r) => r.id },
          ),
      button(t("Add cache rule"), () => {
        editCacheRuleDialog(null, (added) => {
          if ((optimization.cache.rules ?? []).some((other) => other.id === added.id)) throw new Error(t("A rule is already called {id}.", { id: added.id }));
          optimization.cache.rules ??= [];
          optimization.cache.rules.push(added);
          drawRules();
          touch();
        });
      }, { name: "bx-plus" }),
    );
  };
  drawRules();

  const ownRules = (optimization.cache.rules ?? []).length > 0;
  return [section(
    t("Speed"),
    t("Keeps copies of images, styles and scripts on this server, so pages load faster and your backend does less. Pages themselves are not kept unless a rule says so."),
    toggle(optimization.cache_enabled, set("cache_enabled"), t("Keep static files in the cache")),
    toggle(optimization.gzip_enabled, set("gzip_enabled"), t("Compress text before sending it"), t("Smaller pages, styles and scripts for every visitor.")),
    ownRules
      ? el("p.hint", t("Your own cache rules decide what is kept, so the file types below do not apply."))
      : el(
          "div.field-grid",
          field(t("Keep files for"), durationInput(optimization.cache_ttl_secs, set("cache_ttl_secs")), t("Unless the backend says otherwise.")),
          field(t("File types to keep"), linesInput(optimization.cached_extensions, set("cached_extensions"), { rows: 3 }), t("One per line, such as .css")),
        ),
    el("p.hint", statsRows.length === 0
      ? t("No cache hits or misses recorded for this domain yet.")
      : t("Domain hit ratio: {ratio} (hits: {hits}, misses: {misses})", { ratio: percent(totalHits, totalHits + totalMisses), hits: count(totalHits), misses: count(totalMisses) })),
  ), fold(
    t("Cache rules and fine-tuning"),
    t("Rules per path, what happens when the backend fails, more compression formats and a rule tester."),
    section(
    t("Fine-tuning"),
    null,
    toggle(optimization.brotli_enabled ?? true, set("brotli_enabled"), t("Also keep cached text as Brotli")),
    toggle(optimization.zstd_enabled ?? true, set("zstd_enabled"), t("Also keep cached text as Zstandard")),
    toggle(
      optimization.override_cache_control,
      set("override_cache_control"),
      t("Ignore the backend's Cache-Control (legacy rule)"),
    ),
    el(
      "div.field-grid",
      field(t("Compress responses over (bytes)"), numberInput(optimization.gzip_min_bytes, set("gzip_min_bytes"))),
      field(t("Stale-while-revalidate"), durationInput(optimization.cache.serve_stale.while_revalidate_secs, (v) => {
        optimization.cache.serve_stale.while_revalidate_secs = Math.max(0, v);
        touch();
      })),
      field(t("Stale-if-error"), durationInput(optimization.cache.serve_stale.if_error_secs, (v) => {
        optimization.cache.serve_stale.if_error_secs = Math.max(0, v);
        touch();
      })),
      field(t("Max cached object (MiB)"), numberInput(Math.round((optimization.cache.max_object_bytes ?? 64 * MIB) / MIB), (v) => {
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
    }, t("Collapse concurrent cache misses to one origin request")),
    ),
    section(
      t("Cache rules"),
      t("Rules are evaluated top-to-bottom and the first match decides. Without explicit rules, the cached file types list acts as one rule."),
      rulesHolder,
      cacheRuleTester(domain.domain),
    ),
    section(t("Cache performance"), null, statsBox),
  )];
}

// Which lists name the monitors, and for feeds how fresh they are, so that a stale feed explains
// a monitor that suddenly reaches the backend.
export function monitorSources(monitor) {
  const box = el("div.monitor-sources");
  const draw = async () => {
    if (!monitor.enabled) {
      clear(box);
      return;
    }
    if (monitor.verify_mode === "ua_only") {
      clear(box).append(
        notice("warn", t("Any client can pass as a monitor"),
          t("A User-Agent is the client's word, so anyone who copies a monitor's gets the health answer without WAF rules or rate limits. Prefer IP address or Both.")),
        el("p.hint", t("Monitors are recognized by User-Agent alone, so no address list is used.")),
      );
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
      clear(box).append(notice("warn", t("No monitor addresses"),
        t("Add an uptime monitor feed or upload a list under IP sets, or no monitor is recognized.")));
      return;
    }
    const freshness = (set) => {
      if (!set.feed) return "";
      const state = states.get(set.feed)?.state;
      if (state?.held) return t("an update is held for review");
      if (state?.last_error) return t("failing: {error}", { error: state.last_error });
      return state?.last_success ? t("checked {ago}", { ago: ago(state.last_success) }) : t("not fetched yet");
    };
    clear(box).append(
      el("p.hint", t("Monitor addresses come from:")),
      table([
        { title: t("File"), mono: true, cell: (set) => set.file },
        { title: t("Source"), cell: (set) => (set.feed ? t("feed {feed}", { feed: set.feed }) : t("uploaded")) },
        { title: t("Prefixes"), cell: (set) => count(set.ipv4_prefixes + set.ipv6_prefixes) },
        { title: t("State"), cell: freshness },
      ], monitors, { rowKey: (set) => set.file }),
    );
  };
  draw();
  return { box, draw };
}

export function uptimeSection(domain, touch) {
  const monitor = domain.uptime_monitor;
  const sources = monitorSources(monitor);
  const set = (key) => (value) => {
    monitor[key] = value;
    touch();
    sources.draw();
  };
  return section(
    t("Uptime monitors"),
    t("Verified monitors are answered before any WAF rule, so they never meet a challenge or a rate limit, and get a two-byte answer from one shared health check instead of reaching the backend."),
    toggle(monitor.enabled, set("enabled"), t("Answer uptime monitors directly")),
    el(
      "div.field-grid",
      field(t("Verify monitors by"), select(monitor.verify_mode, [
        ["ip_only", t("IP address")],
        ["ua_only", t("User-Agent")],
        ["ip_and_ua", t("Both")],
      ], set("verify_mode"))),
      field(t("Health check path"), input(monitor.healthcheck_path, set("healthcheck_path"))),
      field(t("Reuse a result for"), durationInput(monitor.cache_ttl_secs, set("cache_ttl_secs"))),
    ),
    sources.box,
  );
}

