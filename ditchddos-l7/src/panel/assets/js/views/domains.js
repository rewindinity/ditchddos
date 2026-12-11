import { api } from "../api.js";
import { el, icon } from "../dom.js";
import {
  button,
  empty,
  field,
  formDialog,
  header,
  input,
  notice,
  pill,
  searchInput,
  segmented,
  select,
  skeleton,
  table,
  toast,
  toggle,
} from "../ui.js";
import { domainHref, domainsChanged } from "./domain/common.js";
import { certificateFields } from "./domain/sections.js";
import { sslState } from "./overview.js";
import { isActive } from "./underattack.js";
import { t, tn } from "../i18n.js";

const PAGE_SIZE = 25;
const FILTERS = [
  ["all", t("All")],
  ["active", t("Active")],
  ["attack", t("Under Attack")],
  ["ssl", t("SSL problems")],
  ["paused", t("Paused")],
];

function target(domain) {
  if (domain.mode.type !== "proxy") return domain.mode.root_dir;
  const backends = (domain.mode.backend_url ? 1 : 0) + (domain.mode.backends?.length ?? 0);
  return backends > 1 ? tn(backends, "{n} backend", "{n} backends") : domain.mode.backend_url || domain.mode.backends?.[0]?.url || "";
}

const sslProblem = (tls) => {
  const held = tls?.held;
  if (!tls) return false;
  if (!held) return true;
  return held.expires_at - Date.now() / 1000 < 14 * 86_400;
};

const CERTIFICATE_CHOICES = [
  ["acme", t("Let's Encrypt")],
  ["upload", t("Custom certificate")],
  ["none", t("None (HTTP only)")],
];

export function addDomain() {
  const draft = { domain: "", kind: "website", type: "proxy", target: "", certificate: "acme" };
  const pair = { cert: "", key: "" };
  const uploadFields = el("div", certificateFields(pair));
  const certificateHint = el("p.hint", { "aria-live": "polite" });
  const showCertificate = () => {
    uploadFields.hidden = draft.certificate !== "upload";
    certificateHint.textContent = {
      acme: t("Issued and renewed automatically. The domain must already point at this cluster."),
      upload: t("Choose PEM files or paste their text. The chain goes first in the certificate file."),
      none: t("No certificate: the domain answers over plain HTTP only."),
    }[draft.certificate];
  };
  showCertificate();
  // Offered only on a node that sends to others.
  const localSlot = el("div", { hidden: true });
  api.cluster().then((cluster) => {
    if (!cluster?.nodes?.length) return;
    localSlot.append(toggle(false, (value) => { draft.local = value; }, t("Keep on this node only"), t("The cluster nodes do not get it. You can change this on the domain's settings page.")));
    localSlot.hidden = false;
  }).catch(() => {});
  formDialog({
    title: t("Add domain"),
    fields: [
      field(t("Domain"), input("", (value) => { draft.domain = value.trim(); }, {
        required: true,
        placeholder: "example.com",
        autocapitalize: "none",
        spellcheck: "false",
      }), t("Use *.example.com to cover its subdomains.")),
      field(t("What runs on it"), select("website", [
        ["website", t("A website or web app")],
        ["api", t("An API or a mobile app backend")],
      ], (value) => { draft.kind = value; }), t("An API is never challenged: its clients cannot solve a challenge, so they are limited or blocked instead.")),
      field(t("How it is served"), select("proxy", [
        ["proxy", t("Reverse proxy to a backend")],
        ["static", t("Static files from this server")],
      ], (value) => { draft.type = value; })),
      field(t("Backend address or files directory"), input("", (value) => { draft.target = value.trim(); }, {
        required: true,
        class: "input mono",
        placeholder: "http://10.0.0.5:8080",
      })),
      field(t("Certificate"), segmented(draft.certificate, CERTIFICATE_CHOICES, (value) => {
        draft.certificate = value;
        showCertificate();
      }, t("Certificate"))),
      certificateHint,
      uploadFields,
      localSlot,
    ],
    submit: t("Add domain"),
    onSubmit: async () => {
      if (draft.certificate === "upload" && (!pair.cert.trim() || !pair.key.trim())) {
        throw new Error(t("Give both the certificate and its private key."));
      }
      const mode = draft.type === "proxy"
        ? { type: "proxy", backend_url: draft.target }
        : { type: "static", root_dir: draft.target };
      const body = { domain: draft.domain, mode };
      if (draft.certificate === "none") body.tls = { mode: "none" };
      const certificate = draft.certificate === "upload" ? { certificate_pem: pair.cert, private_key_pem: pair.key } : null;
      // Before the domain exists, so that no sync round sends it first.
      if (draft.local) await api.setLocalDomain(draft.domain, true);
      const created = await api.createDomain(body, certificate);
      const name = created.domain.domain;
      if (draft.kind === "api") {
        const { waf } = created.domain;
        Object.assign(waf.anti_bot, { cli_tools_action: "pass", ja4_mismatch_action: "pass" });
        waf.rate_limit.soft_limit_action = "drop";
        await api.updateDomain(name, created.domain, created.revision);
      }
      toast(t("Added {domain}", { domain: name }));
      domainsChanged();
      location.hash = domainHref(name);
    },
  });
}

export async function render(root, [action]) {
  const loading = skeleton(5);
  root.append(
    header(
      t("Domains"),
      t("Every site this cluster protects. Open one to manage its endpoint, certificate and rules."),
      button(t("Add domain"), async () => addDomain(), { kind: "primary", name: "bx-plus" }),
    ),
    loading,
  );

  let domains;
  let underAttack;
  let tls;
  let cluster;
  try {
    [domains, underAttack, tls, cluster] = await Promise.all([
      api.domains(),
      api.underAttack().catch(() => null),
      api.tls().catch(() => null),
      api.cluster().catch(() => null),
    ]);
  } catch (err) {
    loading.replaceWith(notice("bad", t("Domains could not be loaded"), err.message));
    return null;
  }
  loading.remove();

  const uaRows = new Map((underAttack?.domains ?? []).map((row) => [row.domain, row]));
  const tlsRows = new Map((tls?.domains ?? []).map((row) => [row.domain, row]));
  const rows = domains
    .map((view) => {
      const name = view.domain.domain;
      return {
        name,
        domain: view.domain,
        ua: uaRows.get(name),
        tls: tlsRows.get(name),
      };
    })
    .sort((a, b) => a.name.localeCompare(b.name));

  // On a node that takes pushes, which domains came from its source and which are its own.
  const managed = cluster?.managed_domains ?? {};
  const receiving = Boolean(cluster?.source) && Object.keys(managed).length > 0;
  const kept = new Set(cluster?.nodes?.length ? cluster.local_domains ?? [] : []);
  const origin = (name) => {
    if (kept.has(name)) return el("span.domain-origin", { title: t("The cluster nodes do not get it") }, pill("idle", t("this node only")));
    if (!receiving) return "";
    return name in managed
      ? el("span.domain-origin", { title: t("Synced from {source}", { source: cluster.source }) }, pill("idle", t("from {source}", { source: cluster.source })))
      : el("span.domain-origin", { title: t("Added on this node; its source never changes it") }, pill("idle", t("this node")));
  };

  const state = { search: "", filter: "all", page: 0 };
  const listHolder = el("div");

  const matches = (row) => {
    if (state.search && !row.name.toLowerCase().includes(state.search.toLowerCase())) return false;
    const paused = Boolean(row.domain.waf?.paused);
    const attacked = Boolean(row.ua && isActive(row.ua));
    switch (state.filter) {
      case "active":
        return !paused && !attacked;
      case "attack":
        return attacked;
      case "ssl":
        return sslProblem(row.tls);
      case "paused":
        return paused;
      default:
        return true;
    }
  };

  function draw() {
    const found = rows.filter(matches);
    const pages = Math.max(1, Math.ceil(found.length / PAGE_SIZE));
    state.page = Math.min(state.page, pages - 1);
    const shown = found.slice(state.page * PAGE_SIZE, (state.page + 1) * PAGE_SIZE);

    if (rows.length === 0) {
      listHolder.replaceChildren(
        empty(t("No domains yet"), t("Add the first one to start protecting it."), button(t("Add domain"), async () => addDomain(), { kind: "primary", name: "bx-plus" })),
      );
      return;
    }
    const frame = table(
      [
        {
          title: t("Domain"),
          cell: (row) => el(
            "div.domain-cell",
            el("a.row-link", { href: domainHref(row.name) }, row.name, origin(row.name)),
            el("span.hint.mono", target(row.domain)),
          ),
        },
        {
          title: t("Status"),
          cell: (row) => row.domain.waf?.paused
            ? pill("warn", t("Paused"))
            : row.ua && isActive(row.ua)
              ? pill("bad", t("Under Attack"))
              : pill("good", t("Active")),
        },
        { title: t("Serving Type"), cell: (row) => (row.domain.mode.type === "proxy" ? t("Reverse Proxy") : t("Static")) },
        {
          title: "SSL",
          cell: (row) => el(
            "div.domain-cell",
            sslState(row.tls),
            el("span.hint", { acme: t("Let's Encrypt"), custom: t("Custom"), none: t("None (HTTP only)") }[row.domain.tls.mode] ?? row.domain.tls.mode),
          ),
        },
        {
          title: t("Rules"),
          cell: (row) => el("a.button.button-small", { href: domainHref(row.name, "waf") }, icon("bx-shield-quarter"), t("Rules")),
        },
        {
          title: t("Manage"),
          cell: (row) => el("a.button.button-small", { href: domainHref(row.name) }, t("Manage")),
        },
      ],
      shown,
      { rowKey: (row) => row.name },
    );
    frame.classList.add("table-sticky");
    listHolder.replaceChildren(...[
      found.length === 0 ? empty(t("No domain matches these filters"), t("Clear the search or pick another status.")) : frame,
      pages > 1 ? el(
        "div.pager",
        el("span", t("{first} to {last} of {total}", { first: state.page * PAGE_SIZE + 1, last: Math.min(found.length, (state.page + 1) * PAGE_SIZE), total: found.length })),
        button(t("Previous"), () => {
          state.page = Math.max(0, state.page - 1);
          draw();
        }, { name: "bx-chevron-left" }),
        button(t("Next"), () => {
          state.page = Math.min(pages - 1, state.page + 1);
          draw();
        }, { name: "bx-chevron-right" }),
      ) : null,
    ].filter(Boolean));
  }

  root.append(
    el(
      "section.panel",
      el(
        "div.table-tools",
        searchInput("", (value) => {
          state.search = value;
          state.page = 0;
          draw();
        }, t("Find a domain")),
        segmented("all", FILTERS, (value) => {
          state.filter = value;
          state.page = 0;
          draw();
        }, t("Status")),
      ),
      listHolder,
    ),
  );
  draw();
  if (action === "new") {
    history.replaceState(null, "", "#/domains");
    addDomain();
  }
  return null;
}
