import { api } from "../api.js";
import { el } from "../dom.js";
import { ago, bytes } from "../format.js";
import { ACCENTS, THEMES, WIDTHS, choose, chooseLanguage, current } from "../theme.js";
import { telemetrySection } from "./logs.js";
import { receiverSection, workerScopes } from "./edgesync.js";
import {
  button,
  confirmDialog,
  copyButton,
  empty,
  field,
  header,
  infoDialog,
  input,
  linesInput,
  notice,
  numberInput,
  pageLanguageOptions,
  section,
  segmented,
  select,
  statusDot,
  table,
  toast,
  toggle,
} from "../ui.js";
import { language, LANGUAGES, t } from "../i18n.js";

const MIB = 1024 * 1024;

function swatches(options, chosen, onPick, label, dot) {
  const group = el("div.swatches", { role: "radiogroup", "aria-label": label });
  const draw = (value) => {
    group.replaceChildren(
      ...options.map(([key, text]) =>
        el(
          "button.swatch",
          {
            type: "button",
            role: "radio",
            "aria-checked": key === value ? "true" : "false",
            onclick: async () => {
              draw(key);
              try {
                await onPick(key);
              } catch (err) {
                toast(err.message, "bad");
                draw(value);
              }
            },
          },
          dot(key),
          text,
        ),
      ),
    );
  };
  draw(chosen);
  return group;
}

function appearanceSection() {
  const now = current();
  return section(
    t("Appearance"),
    t("Saved with your account, so another browser looks the same after you sign in. The page width stays in this browser."),
    field(t("Theme"), swatches(THEMES, now.theme, (theme) => choose({ theme }), t("Theme"), (key) => el("span.swatch-dot", { class: `swatch-dot swatch-theme-${key}` }))),
    field(t("Accent color"), swatches(ACCENTS, now.accent, (accent) => choose({ accent }), t("Accent color"), (key) => el("span.swatch-dot", { "data-accent": key }))),
    field(t("Page width"), segmented(now.width, WIDTHS, (width) => choose({ width }), t("Page width")), t("Full width uses every pixel of a large monitor.")),
    field(t("Panel language"), select(language, LANGUAGES.map(({ code, name }) => [code, name]), (code) => {
      chooseLanguage(code).catch((err) => toast(err.message, "bad"));
    }), t("The page reloads in the new language.")),
  );
}

function pagesSection(pages, reload) {
  const draft = { ...pages };
  return section(
    t("Visitor pages"),
    t("The language of challenge and error pages for every domain. A domain can pick its own under Captcha & PoW."),
    field(t("Language"), select(draft.language, pageLanguageOptions(), (value) => { draft.language = value; }), t("A browser language without a translation gets English.")),
    saveButton(t("Save visitor pages"), async () => {
      await api.savePages(draft);
      toast(t("Visitor pages saved"));
      await reload();
    }),
  );
}
const PROXY_PROTOCOL = [["off", t("Off")], ["v1", "v1"], ["v2", "v2"], ["any", t("v1 or v2")]];
const CLIENT_IP_HEADERS = [["x-forwarded-for", "X-Forwarded-For"], ["forwarded", "Forwarded"], ["none", t("None")]];
const RESTART_NAMES = {
  node_id: t("the node name in statistics, metrics and drop history"),
  "listeners.http_bind": t("the HTTP listener address"),
  "listeners.https_bind": t("the HTTPS listener address"),
  "listeners.panel_bind": t("the panel address"),
  "ipv6.prefer": t("preferring IPv6 on the metrics and cluster listeners"),
  "listeners.post_quantum": t("post-quantum key exchange"),
  "panel.tls": t("switching the panel between plaintext and TLS"),
  "panel.http3": t("HTTP/3 on the panel"),
  "cluster.api_bind": t("the cluster API address"),
  "cluster.tls": t("cluster TLS"),
  metrics: t("the metrics listener"),
  logging: t("the log format"),
};

const optionalText = (value) => (value.trim() === "" ? null : value.trim());

function saveButton(label, action) {
  return button(label, action, { kind: "primary", name: "bx-save" });
}

function nodeState(status) {
  if (!status) return statusDot("idle", t("Not synced yet"));
  if (status.error) return statusDot("bad", t("Not syncing"));
  return status.in_sync ? statusDot("good", t("In sync")) : statusDot("warn", t("Out of sync"));
}

function identitySection(settings, reload) {
  let name = settings.node_id;
  return section(
    t("Node name"),
    t("How this node appears in the panel, statistics, metrics and alerts. Statistics already stored keep the old name."),
    el(
      "div.field-grid",
      field(t("Name"), input(name, (value) => { name = value.trim(); }, { class: "input mono", maxlength: 64, placeholder: "edge-pl-1" }),
        t("Letters, digits, -, _ and . only, up to 64 characters.")),
    ),
    saveButton(t("Save the name"), async () => {
      if (!name || name === settings.node_id) return;
      await api.updateNodeSection("identity", { node_id: name });
      toast(t("This node is now {node_id}", { node_id: name }));
      await reload();
    }),
  );
}

function clusterSection(settings, reload) {
  const cluster = settings.cluster;
  const draft = {
    worker_nodes: [...cluster.worker_nodes],
    api_bind: cluster.api_bind,
    sync_interval_secs: cluster.sync_interval_secs,
    tls: cluster.tls ? { ...cluster.tls } : { cert_path: null, key_path: null, ca_path: null },
    peer_scopes: structuredClone(cluster.peer_scopes ?? {}),
    redraw: () => drawWorkers(),
  };
  const workers = el("div");
  let adding = "";
  const drawWorkers = () => {
    const statuses = new Map(cluster.statuses.map((status) => [status.url, status]));
    workers.replaceChildren(
      draft.worker_nodes.length === 0
        ? empty(t("No workers"), t("This node serves alone. Add the cluster API address of each worker."))
        : table(
            [
              { title: t("Worker"), mono: true, cell: (url) => url },
              { title: t("Node"), cell: (url) => statuses.get(url)?.node_id ?? "" },
              { title: t("State"), cell: (url) => nodeState(statuses.get(url)) },
              { title: t("Last in sync"), cell: (url) => ago(statuses.get(url)?.last_success_unix_secs) },
              { title: t("Details"), cell: (url) => [statuses.get(url)?.error ?? "", ...(statuses.get(url)?.warnings ?? []).map((line) => el("p.hint", line))] },
              { title: t("What it gets"), cell: (url) => workerScopes(cluster, draft, url) },
              {
                title: "",
                cell: (url) => button("", async () => {
                  draft.worker_nodes = draft.worker_nodes.filter((other) => other !== url);
                  drawWorkers();
                }, { name: "bx-x", title: t("Remove {url}", { url }), kind: "quiet" }),
              },
            ],
            draft.worker_nodes,
            { rowKey: (url) => url },
          ),
    );
  };
  drawWorkers();
  const newWorker = input("", (value) => { adding = value; }, {
    class: "input mono",
    placeholder: "https://10.0.0.2:9443",
    "aria-label": t("Worker address"),
  });
  const tlsPath = (key, label) =>
    field(label, input(draft.tls[key] ?? "", (value) => { draft.tls[key] = optionalText(value); }, { class: "input mono" }));

  const rotate = async () => {
    const sure = await confirmDialog({
      title: t("Rotate the cluster API key?"),
      body: t("A new key goes to every worker first. If any worker refuses it, the others get the old key back and nothing changes."),
      action: t("Rotate key"),
      danger: false,
    });
    if (!sure) return;
    const result = await api.rotateApiKey();
    const failed = result.nodes.filter((node) => node.error);
    if (result.switched) toast(t("Every node now uses the new API key"));
    else toast(t("The key was not rotated: {nodes}", { nodes: failed.map((node) => `${node.node} (${node.error})`).join(", ") }), "bad");
    await reload();
  };

  return section(
    t("Node and cluster"),
    t("This node is {node_id}, running {mode}. The panel pushes the configuration to every worker.", { node_id: settings.node_id, mode: String(settings.mode).toLowerCase().replace("_", "-") }),
    workers,
    el(
      "div.table-tools",
      newWorker,
      button(t("Add worker"), async () => {
        const url = adding.trim();
        if (!url) return;
        if (!draft.worker_nodes.includes(url)) draft.worker_nodes.push(url);
        newWorker.value = "";
        adding = "";
        drawWorkers();
      }, { name: "bx-plus" }),
    ),
    el(
      "div.field-grid",
      field(t("Cluster API address"), input(draft.api_bind, (value) => { draft.api_bind = value; }, { class: "input mono" }), t("Where a worker listens for its panel.")),
      field(t("Sync every (seconds)"), numberInput(draft.sync_interval_secs, (value) => { draft.sync_interval_secs = value; }, { min: 1 })),
    ),
    el("h3.subhead", t("Mutual TLS")),
    el("div.field-grid", tlsPath("cert_path", t("Certificate")), tlsPath("key_path", t("Private key")), tlsPath("ca_path", t("CA that signs the other side"))),
    saveButton(t("Save cluster settings"), async () => {
      const tls = Object.values(draft.tls).some(Boolean) ? draft.tls : null;
      const { redraw, ...body } = draft;
      await api.updateNodeSection("cluster", { ...body, tls, accept: cluster.accept ?? null, local_paths: cluster.local_paths ?? [] });
      toast(t("Cluster settings saved"));
      await reload();
    }),
    el("h3.subhead", t("API key")),
    el("p.hint", cluster.api_key_set ? t("A key is set. It never leaves the nodes.") : t("No key is set, so workers cannot be managed.")),
    button(cluster.api_key_set ? t("Rotate the API key") : t("Generate an API key"), rotate, { name: "bx-key" }),
  );
}

function postQuantumHint({ post_quantum_active: active, post_quantum: pq, total }) {
  const what = t("Offers X25519MLKEM768 first on every TLS connection of this node, so traffic recorded today cannot be decrypted by a future quantum computer. Clients without it get X25519 as before. Applies after a restart.");
  if (!active) return `${what} ${t("Off on this node right now.")}`;
  if (total === 0) return `${what} ${t("On; no handshakes since the node started.")}`;
  return `${what} ${t("On; {percent}% of {total} handshakes since start used it.", { percent: Math.round((pq * 100) / total), total })}`;
}

function listenersSection(settings, reload) {
  const draft = structuredClone(settings.listeners);
  const number = (object, key, label, hint, props) =>
    field(label, numberInput(object[key], (value) => { object[key] = value; }, props), hint);
  return section(
    t("Listeners"),
    t("Addresses and limits of the HTTP, HTTPS and HTTP/3 listeners."),
    el(
      "div.field-grid",
      field(t("HTTP address"), input(draft.http_bind, (value) => { draft.http_bind = value; }, { class: "input mono" })),
      field(t("HTTPS and HTTP/3 address"), input(draft.https_bind, (value) => { draft.https_bind = value; }, { class: "input mono" })),
    ),
    el("h3.subhead", t("Connections")),
    el(
      "div.field-grid",
      field(t("Open connections in all"), input(draft.max_connections ?? "", (value) => {
        draft.max_connections = value.trim() === "" ? null : Number(value);
      }, { type: "number", min: 1, placeholder: t("From the open file limit") }),
      t("Now {count}. Empty derives it from the open file limit and memory. Past three quarters of it, idle and header timeouts are halved.", { count: settings.max_connections_effective })),
      number(draft, "max_connections_per_ip", t("Per address or IPv6 /{client_prefix}", { client_prefix: settings.ipv6.client_prefix }), t("0 is unlimited. Trusted proxies are exempt.")),
      number(draft.connection_flood_ban, "factor", t("Ban after refusals of"), t("Times the per-address limit within 10 seconds. 0 is off.")),
      number(draft.connection_flood_ban, "ban_secs", t("Flood ban length (seconds)")),
    ),
    el("h3.subhead", "HTTP/1.1"),
    el(
      "div.field-grid",
      number(draft.http1, "header_read_timeout_secs", t("Request head timeout (s)")),
      number(draft.http1, "keep_alive_timeout_secs", t("Keep-alive timeout (s)")),
      number(draft.http1, "max_requests_per_connection", t("Requests per connection")),
    ),
    el("h3.subhead", "HTTP/2"),
    el(
      "div.field-grid",
      number(draft.http2, "max_concurrent_streams", t("Concurrent streams")),
      number(draft.http2, "idle_timeout_secs", t("Idle timeout (s)")),
      number(draft.http2, "max_pending_accept_reset_streams", t("Rapid resets allowed")),
      number(draft.http2, "max_resets_per_sec", t("Resets per second")),
      number(draft.http2, "max_settings_per_sec", t("SETTINGS per second")),
      number(draft.http2, "max_pings_per_sec", t("PINGs per second")),
    ),
    el("h3.subhead", "HTTP/3"),
    el(
      "div.field-grid",
      number(draft.quic, "max_concurrent_bidi_streams", t("Concurrent streams")),
      number(draft.quic, "idle_timeout_secs", t("Idle timeout (s)")),
      number(draft.quic, "retry_above_handshakes", t("Retry above handshakes"), t("Unvalidated clients must answer a Retry beyond this. 0 is off.")),
    ),
    el("h3.subhead", t("Encryption")),
    toggle(draft.post_quantum, (on) => { draft.post_quantum = on; }, t("Post-quantum key exchange"), postQuantumHint(settings.tls_handshakes)),
    el("h3.subhead", t("Behind a proxy or load balancer")),
    field(t("Trusted proxies"), linesInput(draft.trusted_proxies, (values) => { draft.trusted_proxies = values; }, { class: "input mono", rows: 3 }), t("Subnets, or names of sets under IP sets, Trusted proxies. Only these may name the client.")),
    el(
      "div.field-grid",
      field(t("Client address header"), select(draft.client_ip_header, CLIENT_IP_HEADERS, (value) => { draft.client_ip_header = value; })),
      field(t("PROXY protocol on HTTP"), select(draft.proxy_protocol.http, PROXY_PROTOCOL, (value) => { draft.proxy_protocol.http = value; })),
      field(t("PROXY protocol on HTTPS"), select(draft.proxy_protocol.https, PROXY_PROTOCOL, (value) => { draft.proxy_protocol.https = value; })),
    ),
    saveButton(t("Save listener settings"), async () => {
      await api.updateNodeSection("listeners", draft);
      toast(t("Listener settings saved"));
      await reload();
    }),
  );
}

function ipv6Section(settings, reload) {
  const draft = { ...settings.ipv6 };
  return section(
    t("IPv6"),
    t("A subscriber is usually given a whole IPv6 prefix and may rotate through it, so DitchDDoS counts that prefix as one client."),
    el(
      "div.field-grid",
      field(t("One client is an IPv6 /"), numberInput(draft.client_prefix, (value) => { draft.client_prefix = value; }, { min: 32, max: 128 }),
        t("Rate limits, connection caps, path scanner counts and automatic bans cover this prefix. 64 suits most networks; 128 keeps every address apart. Applies to every node. A ban never widens over this node, a cluster node or a trusted proxy.")),
      field(t("Also count each IPv6 /"), numberInput(draft.network_prefix, (value) => { draft.network_prefix = value; }, { min: 32, max: 128 }),
        t("Rate limits and the path scanner also count this wider network as a whole, so rotating through client prefixes inside one allocation still reaches them. Off when not shorter than a client.")),
      field(t("With limits this many times higher"), numberInput(draft.network_factor, (value) => { draft.network_factor = value; }, { min: 0 }),
        t("0 turns the wider count off.")),
    ),
    toggle(draft.prefer, (value) => { draft.prefer = value; }, t("Prefer IPv6 on this node"),
      t("The metrics and cluster listeners on 0.0.0.0 also take IPv6 (after a restart), and backends, feeds and notifications are dialled over IPv6 first, falling back to IPv4 within a quarter second. The panel and the public HTTP, HTTPS and QUIC listeners always take both.")),
    saveButton(t("Save IPv6 settings"), async () => {
      await api.updateNodeSection("ipv6", draft);
      toast(t("IPv6 settings saved"));
      await reload();
    }),
  );
}

function panelSection(settings, reload) {
  const draft = structuredClone(settings.panel);
  const mode = draft.tls?.mode ?? "auto";
  const tls = { mode, domain: draft.tls?.domain ?? "", cert_path: draft.tls?.cert_path ?? "", key_path: draft.tls?.key_path ?? "" };
  const extra = el("div.field-grid");
  const drawExtra = () => {
    extra.replaceChildren(
      ...(tls.mode === "acme"
        ? [field(t("Panel domain"), input(tls.domain, (value) => { tls.domain = value.trim(); }, { placeholder: "panel.example.com" }), t("Not one of the protected domains."))]
        : tls.mode === "custom"
          ? [
              field(t("Certificate"), input(tls.cert_path, (value) => { tls.cert_path = value.trim(); }, { class: "input mono" })),
              field(t("Private key"), input(tls.key_path, (value) => { tls.key_path = value.trim(); }, { class: "input mono" })),
            ]
          : []),
    );
  };
  drawExtra();
  return section(
    t("Panel"),
    t("Where this panel listens and how it is encrypted."),
    el(
      "div.field-grid",
      field(t("Panel address"), input(draft.panel_bind, (value) => { draft.panel_bind = value; }, { class: "input mono" })),
      field(t("Reached at"), input(draft.host ?? "", (value) => { draft.host = value; }, { placeholder: t("panel.example.com or 203.0.113.7") }), t("Named by the self-signed certificate.")),
      field(t("Sessions last (seconds)"), numberInput(draft.session_ttl_secs, (value) => { draft.session_ttl_secs = value; }, { min: 60 })),
    ),
    field(t("Who may connect"), linesInput(draft.allowed_networks ?? [], (values) => { draft.allowed_networks = values; }, { class: "input mono", rows: 3, placeholder: "203.0.113.7\n2001:db8::/48" }),
      t("Addresses or CIDRs, one per line. Empty lets anyone. Loopback always may, so an SSH tunnel still reaches the panel. Takes effect at once.")),
    field("TLS", segmented(mode, [["auto", t("Automatic")], ["self_signed", t("Self-signed")], ["acme", t("Let's Encrypt")], ["custom", t("Custom")]], (value) => {
      tls.mode = value;
      drawExtra();
    }, t("Panel TLS")), t("Automatic is plaintext on loopback and self-signed anywhere else.")),
    extra,
    toggle(Boolean(draft.http3), (value) => { draft.http3 = value; }, t("HTTP/3 (QUIC)"),
      t("Also serve the panel over QUIC on the same port number, over UDP. HTTP/2 needs nothing: browsers pick it over TLS by themselves. Needs TLS and a restart; open the UDP port in any firewall in front of the node. Browsers use HTTP/3 only with a certificate they trust, such as one from Let's Encrypt.")),
    saveButton(t("Save panel settings"), async () => {
      const chosen = {
        auto: null,
        self_signed: { mode: "self_signed" },
        acme: { mode: "acme", domain: tls.domain },
        custom: { mode: "custom", cert_path: tls.cert_path, key_path: tls.key_path },
      }[tls.mode];
      await api.updateNodeSection("panel", { ...draft, host: draft.host || null, tls: chosen });
      toast(t("Panel settings saved"));
      await reload();
    }),
  );
}

function acmeSection(settings, reload) {
  const draft = { ...settings.acme };
  return section(
    t("Let's Encrypt"),
    t("Shared by every domain that takes its certificate from ACME. A domain can override renewal under Certificates."),
    el(
      "div.field-grid",
      field(t("Contact email"), input(draft.contact_email ?? "", (value) => { draft.contact_email = optionalText(value); }, { type: "email" })),
      field(t("Renew this many days before expiry"), numberInput(draft.renew_before_days, (value) => { draft.renew_before_days = value; }, { min: 1, max: 365 }), t("Capped at half a certificate's lifetime. A window the CA suggests comes first.")),
    ),
    toggle(draft.auto_renew, (value) => { draft.auto_renew = value; }, t("Renew automatically")),
    toggle(draft.staging, (value) => { draft.staging = value; }, t("Use the staging CA"), t("For testing. Browsers do not trust its certificates.")),
    saveButton(t("Save ACME settings"), async () => {
      await api.updateNodeSection("acme", draft);
      toast(t("ACME settings saved"));
      await reload();
    }),
  );
}

function cacheSection(settings, reload) {
  const { cache } = settings;
  const thresholds = [...new Set(cache.domains.map((domain) => domain.gzip_min_bytes))];
  const draft = { global_cache_max_bytes: cache.global_cache_max_bytes, gzip_min_bytes: null };
  return section(
    t("Cache and compression"),
    t("The memory cache is shared by every domain on a node."),
    el(
      "div.field-grid",
      field(t("Cache size (MiB)"), numberInput(Math.round(cache.global_cache_max_bytes / MIB), (value) => { draft.global_cache_max_bytes = value * MIB; })),
      field(t("Compress responses over (bytes), for every domain"), input(thresholds.length === 1 ? String(thresholds[0]) : "", (value) => {
        draft.gzip_min_bytes = value.trim() === "" ? null : Number(value);
      }, {
        type: "number",
        min: 0,
        placeholder: thresholds.length > 1 ? t("Differs by domain; leave empty to keep") : "",
      }), thresholds.length > 1 ? t("Now {sizes}.", { sizes: thresholds.map((value) => bytes(value)).join(", ") }) : t("Each domain can still change its own under Cache & uptime.")),
    ),
    saveButton(t("Save cache settings"), async () => {
      await api.updateNodeSection("cache", draft);
      toast(t("Cache settings saved"));
      await reload();
    }),
  );
}

function threatsSection(settings, reload) {
  const draft = {
    report_enabled: settings.report_enabled,
    report_threshold: settings.report_threshold,
    report_cooldown_secs: settings.report_cooldown_secs,
  };
  const keys = {};
  const keyField = (label, name, isSet) => field(label, input("", (value) => { keys[name] = value.trim(); }, {
    type: "password",
    autocomplete: "off",
    class: "input mono",
    placeholder: isSet ? t("Saved. Leave empty to keep it.") : t("API key"),
  }));
  const removeKey = (label, name, isSet) => isSet && button(t("Remove the {label} key", { label }), async () => {
    await api.saveThreatSettings({ ...draft, report_enabled: false, [name]: "" });
    toast(t("{label} key removed", { label }));
    await reload();
  }, { kind: "quiet" });
  return section(
    t("Threat reporting"),
    t("Reports addresses the threat database caught to AbuseIPDB and SniffCat. Keys apply to every node, and each node reports what it banned."),
    toggle(draft.report_enabled, (value) => { draft.report_enabled = value; }, t("Report offending addresses")),
    el(
      "div.field-grid",
      field(t("Violations before a report"), numberInput(draft.report_threshold, (value) => { draft.report_threshold = value; }, { min: 1 }), t("Counted per address, from WAF blocks, rate limits and floods.")),
      field(t("Hours between reports of one address"), numberInput(draft.report_cooldown_secs / 3600, (value) => { draft.report_cooldown_secs = Math.round(value * 3600); }, { min: 0.5, step: 0.5 }), t("Both services refuse a repeat within 20 minutes.")),
      keyField(t("AbuseIPDB API key"), "abuseipdb_api_key", settings.abuseipdb_key_set),
      keyField(t("SniffCat API key"), "sniffcat_api_key", settings.sniffcat_key_set),
    ),
    removeKey("AbuseIPDB", "abuseipdb_api_key", settings.abuseipdb_key_set),
    removeKey("SniffCat", "sniffcat_api_key", settings.sniffcat_key_set),
    saveButton(t("Save threat reporting"), async () => {
      const body = { ...draft };
      for (const [name, value] of Object.entries(keys)) if (value) body[name] = value;
      await api.saveThreatSettings(body);
      toast(t("Threat reporting saved"));
      await reload();
    }),
  );
}

function scanSection(settings, reload) {
  const draft = { ...settings };
  return section(
    t("Path scanner protection"),
    t("Bans a client that collects many 404 answers from one domain, which is how a directory scanner behaves. The ban is enforced by XDP where it is active, and the address enters the threat database. A domain can use its own numbers under WAF rules."),
    toggle(draft.enabled, (value) => { draft.enabled = value; }, t("Ban path scanners")),
    el(
      "div.field-grid",
      field(t("404 answers before a ban"), numberInput(draft.threshold, (value) => { draft.threshold = value; }, { min: 1 })),
      field(t("Within this many seconds"), numberInput(draft.window_secs, (value) => { draft.window_secs = value; }, { min: 1 })),
      field(t("Ban for this many seconds"), numberInput(draft.ban_secs, (value) => { draft.ban_secs = value; }, { min: 1 }), t("3600 is one hour.")),
    ),
    saveButton(t("Save scanner protection"), async () => {
      await api.saveScanProtection(draft);
      toast(t("Scanner protection saved"));
      await reload();
    }),
  );
}

const QUERIES = [
  [t("Requests per second by action"), "sum by (action) (rate(ditchddos_requests_total[1m]))"],
  [t("Share of requests stopped"), 'sum(rate(ditchddos_requests_total{action!="pass"}[5m])) / sum(rate(ditchddos_requests_total[5m]))'],
  [t("Challenges per second"), "sum by (domain) (rate(ditchddos_requests_total{action=\"challenge\"}[1m]))"],
  [t("Top rules that stopped requests"), "topk(10, sum by (rule) (rate(ditchddos_requests_total{action!=\"pass\"}[5m])))"],
  [t("XDP drops per second by preset"), "sum by (preset) (rate(ditchddos_xdp_dropped_packets_total[1m]))"],
  [t("Response time, 95th percentile"), "histogram_quantile(0.95, sum by (le, domain) (rate(ditchddos_request_duration_seconds_bucket[5m])))"],
  [t("Days until a certificate expires"), "(ditchddos_certificate_expiry_timestamp_seconds - time()) / 86400"],
];

function codeBlock(title, text) {
  return el("div.guide-block", el("div.table-tools", el("strong", title), copyButton(text)), el("pre.code-block", text));
}

function scrapeConfig(guide) {
  const port = guide.bind.split(":").pop();
  const host = guide.bind.replace(/:\d+$/, "");
  const self = ["0.0.0.0", "[::]"].includes(host) ? t("<this node>:{port}", { port }) : guide.bind;
  const workers = guide.workers.map((url) => {
    try {
      return `${new URL(url).hostname}:${port}`;
    } catch {
      return null;
    }
  }).filter(Boolean);
  const targets = [self, ...workers].map((target) => `"${target}"`).join(", ");
  return [
    "scrape_configs:",
    "  - job_name: ditchddos",
    "    scrape_interval: 15s",
    ...(guide.tls ? ["    scheme: https", "    tls_config:", "      ca_file: /etc/prometheus/ditchddos-ca.crt"] : []),
    ...(guide.token_set ? ["    authorization:", "      type: Bearer", "      credentials_file: /etc/prometheus/ditchddos.token"] : []),
    "    static_configs:",
    `      - targets: [${targets}]`,
    "",
  ].join("\n");
}

async function metricsGuide() {
  const guide = await api.metricsGuide();
  const groups = [...new Set(guide.families.map((family) => family.group))];
  const dialog = infoDialog(
    t("Prometheus and Grafana"),
    guide.enabled
      ? ""
      : notice("warn", t("Metrics are off on this node"), t("Turn on Serve Prometheus metrics below first.")),
    el(
      "ol.guide-steps",
      el("li", t("Each node serves its own metrics at {scheme}://{bind}/metrics. Prometheus scrapes every node; the panel does not gather them.", { scheme: guide.tls ? "https" : "http", bind: guide.bind })),
      el("li", guide.tls
        ? t("TLS is on: give Prometheus the CA that signed each node's metrics certificate.")
        : t("Outside loopback the endpoint needs TLS, so set a certificate below before scraping over the network.")),
      el("li", guide.token_set
        ? t("A bearer token is set: put it alone in the credentials file, readable only by Prometheus.")
        : t("No bearer token is set, so anyone who reaches the port reads the metrics. Set one of 16 or more characters below.")),
      el("li", t("In Grafana, add a Prometheus data source pointing at your Prometheus (Connections, Data sources), then build panels from the queries below. A dashboard variable from label_values(ditchddos_requests_total, domain) switches between domains.")),
    ),
    codeBlock("prometheus.yml", scrapeConfig(guide)),
    codeBlock(t("Check the endpoint from the node"), `curl -s${guide.tls ? "k" : ""}${guide.token_set ? ' -H "Authorization: Bearer $TOKEN"' : ""} ${guide.tls ? "https" : "http"}://${guide.bind.replace(/^0\.0\.0\.0|^\[::\]/, "127.0.0.1")}/metrics | head`),
    el("h3.subhead", t("Queries for Grafana")),
    table(
      [
        { title: t("Panel"), cell: ([label]) => label },
        { title: t("PromQL"), cell: ([, query]) => el("div.table-tools", el("code", query), copyButton(query, "")) },
      ],
      QUERIES,
      { rowKey: ([label]) => label },
    ),
    el("h3.subhead", t("Every metric")),
    el("p.hint", t("Counters count since the node started, or since the XDP maps were created, so take a rate() of them. A family appears once it has a value.")),
    groups.map((group) => el(
      "div",
      el("h4", group),
      table(
        [
          { title: t("Metric"), mono: true, cell: (family) => family.name },
          { title: t("Type"), cell: (family) => family.kind },
          { title: t("Labels"), mono: true, cell: (family) => family.labels.join(", ") || t("none") },
          { title: t("Meaning"), cell: (family) => family.help },
        ],
        guide.families.filter((family) => family.group === group),
        { rowKey: (family) => family.name },
      ),
    )),
    el("p.hint", t("The same guide, with alert rules, is docs/prometheus.md in the source.")),
  );
  dialog.classList.add("dialog-wide");
}

function observabilitySection(settings, reload) {
  const draft = { ...settings.observability, metrics_tls: settings.observability.metrics_tls ? { ...settings.observability.metrics_tls } : null };
  delete draft.metrics_token_set;
  const tls = { cert_path: draft.metrics_tls?.cert_path ?? "", key_path: draft.metrics_tls?.key_path ?? "" };
  return section(
    t("Metrics and logs"),
    t("Prometheus metrics and the format of this node's log."),
    toggle(draft.metrics_enabled, (value) => { draft.metrics_enabled = value; }, t("Serve Prometheus metrics")),
    el(
      "div.field-grid",
      field(t("Metrics address"), input(draft.metrics_bind, (value) => { draft.metrics_bind = value; }, { class: "input mono" }), t("Outside loopback it needs TLS.")),
      field(t("Bearer token"), input("", (value) => { draft.metrics_bearer_token = value; }, {
        type: "password",
        autocomplete: "off",
        placeholder: settings.observability.metrics_token_set ? t("Saved. Leave empty to keep it.") : t("At least 16 characters"),
      })),
      field(t("TLS certificate"), input(tls.cert_path, (value) => { tls.cert_path = value.trim(); }, { class: "input mono" })),
      field(t("TLS key"), input(tls.key_path, (value) => { tls.key_path = value.trim(); }, { class: "input mono" })),
      field(t("Log format"), select(draft.logging.format, [["text", t("Text")], ["json", "JSON"]], (value) => { draft.logging = { format: value }; })),
    ),
    settings.observability.metrics_token_set &&
      button(t("Remove the bearer token"), async () => {
        await api.updateNodeSection("observability", { ...draft, metrics_bearer_token: "" });
        toast(t("Bearer token removed"));
        await reload();
      }, { kind: "quiet" }),
    button(t("Prometheus and Grafana guide"), metricsGuide, { name: "bx-book-open" }),
    saveButton(t("Save metrics and logs"), async () => {
      const body = { ...draft, metrics_tls: tls.cert_path && tls.key_path ? tls : null };
      if (!body.metrics_bearer_token) delete body.metrics_bearer_token;
      await api.updateNodeSection("observability", body);
      toast(t("Metrics and log settings saved"));
      await reload();
    }),
  );
}

export async function render(root) {
  const body = el("div");
  async function reload() {
    let settings;
    let shared;
    try {
      [settings, shared] = await Promise.all([api.nodeSettings(), api.settings()]);
    } catch (err) {
      body.replaceChildren(notice("bad", t("Settings could not be loaded"), err.message));
      return;
    }
    const restart = settings.restart_required.map((name) => RESTART_NAMES[name] ?? name);
    body.replaceChildren(
      restart.length > 0
        ? notice("warn", t("Restart this node to apply every saved change"), t("Read only at start: {settings}.", { settings: restart.join(", ") }))
        : "",
      appearanceSection(),
      telemetrySection(shared.telemetry),
      pagesSection(shared.pages, reload),
      scanSection(shared.scan_protection, reload),
      threatsSection(shared.threats, reload),
      identitySection(settings, reload),
      clusterSection(settings, reload),
      settings.mode === "All" || settings.mode === "WafOnly" ? receiverSection(settings.cluster, reload) : "",
      listenersSection(settings, reload),
      ipv6Section(settings, reload),
      panelSection(settings, reload),
      acmeSection(settings, reload),
      cacheSection(settings, reload),
      observabilitySection(settings, reload),
    );
  }
  root.append(header(t("Settings"), t("Appearance, language, statistics, and this node and cluster. Each section saves on its own; node settings stay on this node, the rest reaches every worker.")), body);
  await reload();
  return null;
}
