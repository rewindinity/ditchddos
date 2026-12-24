import { api } from "../../api.js";
import { clear, el } from "../../dom.js";
import { facts, field, notice, section, segmented, textarea, toggle } from "../../ui.js";
import { domainEditor } from "./common.js";
import { HEALTH_REFRESH_MS, limitsSection, modeSection, redirectsSection, waitingRoomSection, websocketSection } from "./sections.js";
import { later } from "../../poll.js";
import { t } from "../../i18n.js";

const ERROR_STATUSES = [403, 429, 502];
const PROXY_PROTOCOL = { off: t("Off"), v1: "v1", v2: "v2", any: t("v1 or v2") };

function templateName(domainName, status) {
  const folder = domainName.replace("*.", "wildcard.");
  return `${folder}/${status}.html`;
}

function protocolsSection(domain, touch) {
  const flip = (key) => (value) => {
    domain.protocols[key] = value;
    touch();
  };
  const { protocols } = domain;
  return section(
    t("HTTP versions"),
    t("What clients may speak to this domain. HTTP/3 needs TLS 1.3, under SSL/TLS."),
    el(
      "div.toggle-grid",
      toggle(protocols.http1, flip("http1"), "HTTP/1.1"),
      toggle(protocols.http2, flip("http2"), "HTTP/2"),
      toggle(protocols.http3, flip("http3"), "HTTP/3"),
    ),
  );
}

// Listeners belong to the node, so they are shown here and edited under Settings.
function listeningSection(settings) {
  if (!settings) return null;
  const { listeners } = settings;
  const proxy = listeners.proxy_protocol ?? {};
  return section(
    t("Listening"),
    t("Shared by every domain on the node. Change them under Settings, Listeners."),
    facts([
      ["HTTP", el("span.mono", listeners.http_bind)],
      [t("HTTPS and HTTP/3"), el("span.mono", listeners.https_bind)],
      [t("PROXY protocol"), `HTTP ${PROXY_PROTOCOL[proxy.http] ?? proxy.http ?? "off"}, HTTPS ${PROXY_PROTOCOL[proxy.https] ?? proxy.https ?? "off"}`],
      [t("Client address from"), listeners.client_ip_header === "none" ? t("The connection") : listeners.client_ip_header],
      [t("Trusted proxies"), listeners.trusted_proxies?.length ? listeners.trusted_proxies.join(", ") : t("None")],
    ]),
    el("a.button", { href: "#/settings/node" }, t("Open listener settings")),
  );
}

function errorPagesSection(view, touch, context) {
  const { domain } = view;
  const pending = new Map();
  context.beforeSave(async () => {
    for (const [template, html] of pending) await api.saveTemplate(template, html);
    pending.clear();
  });
  const holder = el("div");
  let shown = ERROR_STATUSES[0];
  const frame = el("iframe.page-preview", { title: t("Error page preview"), sandbox: "", loading: "lazy" });
  const loadPreview = () => {
    frame.src = `/api/domains/${encodeURIComponent(domain.domain)}/error-pages/${shown}?t=${Date.now()}`;
  };
  const preview = el(
    "div.preview",
    el(
      "div.table-tools",
      el("strong", t("Preview")),
      el("span.hint", t("Shows the saved pages; save to see an edit.")),
      el("div.table-tools-end", segmented(String(shown), ERROR_STATUSES.map((status) => [String(status), String(status)]), (value) => {
        shown = Number(value);
        loadPreview();
      }, t("Status to preview"))),
    ),
    frame,
  );

  async function drawCustom() {
    clear(holder);
    holder.append(el("p.hint", t("Placeholders: {{status}}, {{reason}}, {{description}}, {{ray_id}}, {{client_ip}}.")));
    for (const status of ERROR_STATUSES) {
      const name = domain.error_pages.templates?.[status];
      let html = "";
      try {
        html = (await api.template(name ?? `${status}.html`)).html;
      } catch (err) {
        // An empty editor would replace the page that could not be read.
        if (name) {
          holder.append(notice("bad", t("{status} page", { status }), err.message));
          continue;
        }
      }
      holder.append(
        field(t("{status} page", { status }), textarea(html, (value) => {
          const target = templateName(domain.domain, status);
          domain.error_pages.templates[status] = target;
          pending.set(target, value);
          touch();
        }, { class: "input mono", rows: 6 })),
      );
    }
  }

  const draw = () => {
    clear(holder);
    preview.hidden = domain.error_pages.mode === "empty_body";
    if (domain.error_pages.mode === "default_template") {
      holder.append(
        toggle(domain.error_pages.show_client_ip ?? false, (value) => {
          domain.error_pages.show_client_ip = value;
          touch();
        }, t("Show visitors their IP address")),
      );
    } else if (domain.error_pages.mode === "custom_html") {
      drawCustom();
    } else {
      holder.append(el("p.hint", t("Sends only the status code, which saves the most bandwidth during an attack.")));
    }
  };

  const modes = {
    empty_body: () => ({ mode: "empty_body" }),
    default_template: () => ({ mode: "default_template", show_client_ip: false }),
    custom_html: () => ({ mode: "custom_html", templates: {} }),
  };
  draw();
  loadPreview();

  return section(
    t("Error and block pages"),
    t("What a refused visitor sees for 403 (blocked), 429 (rate limited) and 502 (backend unreachable). The challenge page is set under Challenges."),
    segmented(domain.error_pages.mode, [
      ["empty_body", t("Empty response")],
      ["default_template", t("Default page")],
      ["custom_html", t("Custom HTML")],
    ], (value) => {
      domain.error_pages = modes[value]();
      draw();
      touch();
    }, t("Error page format")),
    holder,
    preview,
  );
}

export async function render(root, { domain: name, params }) {
  const settings = await api.nodeSettings().catch(() => null);
  return domainEditor(root, name, {
    scopes: ["domain_backends", "domains"],
    view: "endpoint",
    title: t("Origin"),
    intro: t("Where this domain's traffic goes, how clients reach it, and what refused visitors see."),
    tab: params?.[0],
    tabs: [
      {
        key: "origin",
        label: t("Origin"),
        hint: t("Your backend servers or a directory of static files. Most sites only need the backend address."),
        build: (view, touch, context) => {
          const health = { nodes: [], redraw: () => {} };
          let timer = null;
          let stopped = false;
          const loadHealth = async () => {
            try {
              health.nodes = await api.upstreams();
              health.redraw();
            } catch {
              health.nodes = [];
            }
            if (!stopped) timer = later(loadHealth, HEALTH_REFRESH_MS);
          };
          context.onLeave(() => {
            stopped = true;
            timer?.();
          });
          const mode = modeSection(view.domain, touch, health);
          loadHealth();
          return [mode];
        },
      },
      {
        key: "routing",
        label: t("Redirects & waiting room"),
        hint: t("Answers some requests before the backend: redirects, and a queue when too many visitors arrive at once."),
        build: (view, touch) => [redirectsSection(view.domain, touch), waitingRoomSection(view.domain, touch)],
      },
      {
        key: "protocols",
        label: t("Protocols & limits"),
        hint: t("HTTP versions, request sizes and timeouts, WebSockets, and where this node listens."),
        build: (view, touch) => [protocolsSection(view.domain, touch), limitsSection(view.domain, touch), websocketSection(view.domain, touch), listeningSection(settings)],
      },
      {
        key: "pages",
        label: t("Error pages"),
        hint: t("What visitors see when a request is refused or the backend fails."),
        build: (view, touch, context) => [errorPagesSection(view, touch, context)],
      },
    ],
  });
}
