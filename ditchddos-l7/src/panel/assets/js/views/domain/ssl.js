import { api } from "../../api.js";
import { el } from "../../dom.js";
import { button, facts, notice, section, segmented, toast, toggle } from "../../ui.js";
import { autoRenewControl, expiry, renewal } from "../certificates.js";
import { domainEditor } from "./common.js";
import { certificateSection } from "./sections.js";
import { t } from "../../i18n.js";

const ORIGIN_MODES = [
  ["flexible", t("Flexible")],
  ["full", t("Full")],
  ["strict", t("Full (strict)")],
];
const ORIGIN_HINTS = {
  flexible: t("Visitors reach this domain over HTTPS, and DitchDDoS talks to the backend over plain HTTP."),
  full: t("HTTPS to the backend, accepting any certificate it presents, self-signed included."),
  strict: t("HTTPS to the backend, whose certificate must be valid for its name."),
};

function backendUrls(proxy) {
  return [proxy.backend_url, ...(proxy.backends ?? []).map((backend) => backend.url)].filter(Boolean);
}

function originMode(proxy) {
  const urls = backendUrls(proxy);
  // One plain backend is enough for traffic to cross the network unencrypted.
  if (urls.some((url) => url.startsWith("http://"))) return "flexible";
  return proxy.verify_tls ? "strict" : "full";
}

const withScheme = (url, scheme) => url.replace(/^https?:\/\//, `${scheme}://`);

function originSection(domain, touch) {
  if (domain.mode.type !== "proxy") {
    return section(t("Connection to the origin"), null, el("p.hint", t("This domain serves static files, so there is no backend connection to secure.")));
  }
  const proxy = domain.mode;
  const hint = el("p.hint", ORIGIN_HINTS[originMode(proxy)]);
  const strictFields = el("p.hint", t("A private CA and the server name sent to the backend are set under Origin, HTTPS backends."));
  const drawExtras = () => {
    const mode = originMode(proxy);
    hint.textContent = ORIGIN_HINTS[mode];
    strictFields.hidden = mode !== "strict";
  };
  drawExtras();
  return section(
    t("Connection to the origin"),
    t("Switching between Flexible and Full rewrites http:// and https:// in the backend addresses; check their ports under Origin."),
    segmented(originMode(proxy), ORIGIN_MODES, (value) => {
      const scheme = value === "flexible" ? "http" : "https";
      if (proxy.backend_url) proxy.backend_url = withScheme(proxy.backend_url, scheme);
      for (const backend of proxy.backends ?? []) backend.url = withScheme(backend.url, scheme);
      proxy.verify_tls = value === "strict";
      drawExtras();
      touch();
    }, t("Origin SSL mode")),
    hint,
    strictFields,
  );
}

function versionsSection(domain, touch) {
  const flip = (key) => (value) => {
    domain.protocols[key] = value;
    touch();
  };
  const preset = domain.headers?.security_preset ?? "off";
  return section(
    t("TLS versions and HSTS"),
    t("TLS 1.3 is needed for HTTP/3. Older versions are not offered at all."),
    el(
      "div.toggle-grid",
      toggle(domain.protocols.tls12, flip("tls12"), "TLS 1.2"),
      toggle(domain.protocols.tls13, flip("tls13"), "TLS 1.3"),
    ),
    toggle(preset === "strict", (on) => {
      domain.headers.security_preset = on ? "strict" : preset === "strict" ? "basic" : preset;
      touch();
    }, t("Send HSTS"), t("Tells browsers to use HTTPS only. On through the Strict security header preset, which also sends Cross-Origin-Opener-Policy; see CORS & headers.")),
  );
}

function statusSection(row, shared, reload) {
  if (!row) {
    return section(t("Certificate in use"), null, notice("info", t("No certificate report"), t("This node does not serve the domain, or the certificate list could not be loaded.")));
  }
  return section(
    t("Certificate in use"),
    { acme: t("Issued by Let's Encrypt and renewed automatically."), none: t("No certificate: the domain answers over plain HTTP only.") }[row.source] ?? t("Uploaded here; renew it by uploading a new one."),
    facts([
      [t("Issuer"), row.held?.self_signed ? t("Self-signed") : row.held?.issuer ?? t("Not issued yet")],
      [t("Expires"), expiry(row.held)],
      row.source === "acme" && [t("Renewal"), renewal(row.renewal) || t("Not attempted yet")],
      row.source === "acme" && [t("Auto-renew"), autoRenewControl(row, shared, reload)],
    ]),
    row.source === "acme" && button(t("Renew now"), async () => {
      const nodes = await api.renewCertificate(row.domain);
      const failed = nodes.filter((node) => node.error);
      if (failed.length > 0) toast(t("Not renewed on {nodes}", { nodes: failed.map((node) => `${node.node}: ${node.error}`).join("; ") }), "bad");
      else toast(t("Renewed {domain}", { domain: row.domain }));
      await reload();
    }, { name: "bx-refresh" }),
  );
}

export async function render(root, { domain: name }) {
  const status = el("div");
  async function drawStatus() {
    try {
      const data = await api.tls();
      status.replaceChildren(statusSection(data.domains.find((row) => row.domain === name), data.acme?.auto_renew, drawStatus));
    } catch (err) {
      status.replaceChildren(notice("bad", t("Certificate state could not be loaded"), err.message));
    }
  }
  drawStatus();
  return domainEditor(root, name, {
    scopes: ["certificates"],
    view: "ssl",
    title: "SSL/TLS",
    intro: t("The certificate visitors see, the TLS versions offered, and how the backend is reached."),
    build: (view, touch, context) => [
      status,
      certificateSection(view, touch, (updated) => {
        context.replace(updated);
        drawStatus();
      }),
      versionsSection(view.domain, touch),
      originSection(view.domain, touch),
    ],
  });
}
