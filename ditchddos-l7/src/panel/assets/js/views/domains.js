import { api } from "../api.js";
import { clear, el, icon } from "../dom.js";
import { bytes } from "../format.js";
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

function modeSection(domain, touch) {
  const holder = el("div");
  const draw = () => {
    const proxy = domain.mode.type === "proxy";
    holder.replaceChildren(
      proxy
        ? field("Backend address", input(domain.mode.backend_url, (value) => {
            domain.mode.backend_url = value;
            touch();
          }, { placeholder: "http://10.0.0.5:8080" }))
        : field("Files directory", input(domain.mode.root_dir, (value) => {
            domain.mode.root_dir = value;
            touch();
          }, { placeholder: "/var/www/example" }), "An absolute path on each worker."),
    );
  };
  draw();

  return section(
    "Where traffic goes",
    null,
    segmented(domain.mode.type, [["proxy", "Reverse proxy"], ["static", "Static hosting"]], (value) => {
      domain.mode = value === "proxy"
        ? { type: "proxy", backend_url: "" }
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

function optimizationSection(domain, touch) {
  const { optimization } = domain;
  const set = (key) => (value) => {
    optimization[key] = value;
    touch();
  };
  return section(
    "Speed",
    `Gzip applies to text over ${bytes(optimization.gzip_min_bytes)}.`,
    toggle(optimization.gzip_enabled, set("gzip_enabled"), "Compress responses with gzip"),
    toggle(optimization.cache_enabled, set("cache_enabled"), "Cache static files in memory"),
    toggle(
      optimization.override_cache_control,
      set("override_cache_control"),
      "Ignore the backend's Cache-Control",
    ),
    el(
      "div.field-grid",
      field("Cache lifetime (seconds)", numberInput(optimization.cache_ttl_secs, set("cache_ttl_secs"))),
      field("Cached file types", linesInput(optimization.cached_extensions, set("cached_extensions"), { rows: 3 }), "One per line, such as .css"),
    ),
    button("Purge cache", async () => {
      const nodes = await api.purgeCache(domain.domain);
      const failed = nodes.filter((node) => node.error);
      if (failed.length > 0) toast(`Not purged on ${failed.map((node) => node.node).join(", ")}`, "bad");
      else toast("Cache purged");
    }, { name: "bx-refresh" }),
  );
}

function uptimeSection(domain, touch) {
  const monitor = domain.uptime_monitor;
  const set = (key) => (value) => {
    monitor[key] = value;
    touch();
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
      modeSection(domain, touch),
      protocolsSection(domain, touch),
      certificateSection(view, touch, (updated) => {
        view = updated;
        form.clean();
        draw();
      }),
      limitsSection(domain, touch),
      websocketSection(domain, touch),
      optimizationSection(domain, touch),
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
    ),
    body,
    form.bar,
  );
  return () => form.clean();
}

export async function render(root, [name]) {
  try {
    return await (name ? renderEditor(root, name) : renderList(root));
  } catch (err) {
    root.append(notice("bad", "Domains could not be loaded", err.message));
    return null;
  }
}

