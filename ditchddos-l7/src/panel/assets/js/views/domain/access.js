import { el } from "../../dom.js";
import { field, input, linesInput, notice, numberInput, section, select, textarea, toggle } from "../../ui.js";
import { domainEditor, domainHref } from "./common.js";
import { t } from "../../i18n.js";

const MODES = [
  ["off", t("Open to everyone")],
  ["oidc", t("Sign-in with OpenID Connect")],
  ["client_certificate", t("Client certificate (mTLS)")],
];

const DEFAULTS = () => ({
  mode: "off",
  public_paths: [],
  user_header: "X-Access-User",
  oidc: {
    issuer: "",
    client_id: "",
    scopes: "openid email profile",
    allowed_emails: [],
    allowed_groups: [],
    groups_claim: "groups",
    allow_any_account: false,
    session_secs: 28800,
  },
  client_certificate: { ca_pem: "", allowed: [] },
});

function oidcSection(view, access, touch) {
  const { oidc } = access;
  const set = (key) => (value) => {
    oidc[key] = value;
    touch();
  };
  const text = (key, props) => input(oidc[key], (value) => set(key)(value.trim()), props);
  const callback = `https://${view.domain.domain}/_ditch/access/callback`;
  return [
    section(
      t("Identity provider"),
      t("Register this site at the provider as a web application with the authorization code flow."),
      el(
        "div.field-grid",
        field(t("Issuer URL"), text("issuer", { class: "input mono", placeholder: "https://id.example.com/realms/main" })),
        field(t("Client ID"), text("client_id", { class: "input mono" })),
        field(t("Client secret"), input("", (value) => {
          if (value) oidc.client_secret = value;
          else delete oidc.client_secret;
          touch();
        }, {
          type: "password",
          autocomplete: "off",
          placeholder: view.oidc_secret_set ? t("Saved. Leave empty to keep it.") : "",
        }), t("Leave empty for a public client, which uses PKCE alone.")),
        field(t("Scopes"), text("scopes", { class: "input mono" })),
      ),
      field(t("Redirect URL to register"), input(callback, () => {}, { class: "input mono", readonly: true })),
    ),
    section(
      t("Who gets in"),
      t("Checked on every request, so removing someone here ends their session at once."),
      el(
        "div.field-grid",
        field(t("E-mail addresses"), linesInput(oidc.allowed_emails ?? [], set("allowed_emails"), { class: "input mono", rows: 5, placeholder: "ada@example.com\n@example.com" }), t("One per line; @example.com lets in every address of that domain.")),
        field(t("Groups"), linesInput(oidc.allowed_groups ?? [], set("allowed_groups"), { class: "input mono", rows: 5 }), t("One per line, as the provider names them.")),
      ),
      toggle(oidc.allow_any_account, set("allow_any_account"), t("Let in every account of the provider"), t("With a public provider such as Google that is everyone on the internet.")),
      el(
        "div.field-grid",
        field(t("Claim with the groups"), text("groups_claim", { class: "input mono" })),
        field(t("Session length (seconds)"), numberInput(oidc.session_secs, set("session_secs"), { min: 300, max: 2592000 })),
      ),
    ),
  ];
}

function certificateSection(access, touch) {
  const certificate = access.client_certificate;
  return section(
    t("Client certificates"),
    t("The browser presents a certificate in the TLS handshake. Behind a CDN that ends TLS this cannot work. HTTP/3 stays off for this domain."),
    field(t("Certificate authorities (PEM)"), textarea(certificate.ca_pem, (value) => {
      certificate.ca_pem = value;
      touch();
    }, { class: "input mono", rows: 8, placeholder: "-----BEGIN CERTIFICATE-----" }), t("Certificates these authorities signed are accepted. Never paste a private key here.")),
    field(t("Certificates let in"), linesInput(certificate.allowed ?? [], (values) => {
      certificate.allowed = values;
      touch();
    }, { class: "input mono", rows: 4 }), t("Common names, e-mail addresses or SHA-256 fingerprints, one per line. Empty lets in every certificate the authorities signed.")),
  );
}

export function render(root, { domain: name }) {
  return domainEditor(root, name, {
    view: "access",
    title: t("Access gate"),
    intro: t("Lets only known people reach this site. The WAF, bans and rate limits still apply to them."),
    scopes: ["domains"],
    build: (view, touch, context) => {
      const defaults = DEFAULTS();
      view.domain.access = { ...defaults, ...view.domain.access };
      const { access } = view.domain;
      access.oidc = { ...defaults.oidc, ...access.oidc };
      access.client_certificate = { ...defaults.client_certificate, ...access.client_certificate };
      return [
        section(
          t("Who may open this site"),
          null,
          field(t("Access"), select(access.mode, MODES, (value) => {
            access.mode = value;
            if (value === "client_certificate") view.domain.protocols.http3 = false;
            touch();
            context.redraw();
          })),
          access.mode === "off" ? "" : notice(
            "info",
            t("Keep the backend unreachable from elsewhere"),
            t("The gate guards what passes through this node. Whoever can reach the backend directly walks around it."),
            el("a.button", { href: domainHref(name, "endpoint") }, t("Origin")),
          ),
        ),
        ...(access.mode === "oidc" ? oidcSection(view, access, touch) : []),
        access.mode === "client_certificate" && certificateSection(access, touch),
        access.mode !== "off" && section(
          t("Backend and exceptions"),
          null,
          field(t("Public paths"), linesInput(access.public_paths ?? [], (values) => {
            access.public_paths = values;
            touch();
          }, { class: "input mono", rows: 3, placeholder: "/webhooks" }), t("One path prefix per line that anyone may reach, such as a webhook.")),
          field(t("Header with the visitor's name"), input(access.user_header, (value) => {
            access.user_header = value.trim();
            touch();
          }, { class: "input mono" }), t("Sent to the backend. What visitors send under this name is removed.")),
        ),
      ];
    },
  });
}
