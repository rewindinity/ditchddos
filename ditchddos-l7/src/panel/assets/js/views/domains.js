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
import { sslState } from "./overview.js";
import { isActive } from "./underattack.js";

const PAGE_SIZE = 25;
const FILTERS = [
  ["all", "All"],
  ["active", "Active"],
  ["attack", "Under Attack"],
  ["ssl", "SSL problems"],
  ["paused", "Paused"],
];

function target(domain) {
  if (domain.mode.type !== "proxy") return domain.mode.root_dir;
  const backends = (domain.mode.backend_url ? 1 : 0) + (domain.mode.backends?.length ?? 0);
  return backends > 1 ? `${backends} backends` : domain.mode.backend_url || domain.mode.backends?.[0]?.url || "";
}

const sslProblem = (tls) => {
  const held = tls?.held;
  if (!tls) return false;
  if (!held) return true;
  return held.expires_at - Date.now() / 1000 < 14 * 86_400;
};

export function addDomain() {
  const draft = { domain: "", type: "proxy", target: "", acme: true };
  formDialog({
    title: "Add domain",
    intro: "Point the domain's DNS at this cluster first, so the certificate can be issued.",
    fields: [
      field("Domain", input("", (value) => { draft.domain = value.trim(); }, {
        required: true,
        placeholder: "example.com",
        autocapitalize: "none",
        spellcheck: "false",
      }), "Use *.example.com to cover its subdomains."),
      field("How it is served", select("proxy", [
        ["proxy", "Reverse proxy to a backend"],
        ["static", "Static files from this server"],
      ], (value) => { draft.type = value; })),
      field("Backend address or files directory", input("", (value) => { draft.target = value.trim(); }, {
        required: true,
        class: "input mono",
        placeholder: "http://10.0.0.5:8080",
      })),
      toggle(true, (on) => { draft.acme = on; }, "Issue a Let's Encrypt certificate", "Turn off to upload your own certificate afterwards, under SSL/TLS."),
    ],
    submit: "Add domain",
    onSubmit: async () => {
      const mode = draft.type === "proxy"
        ? { type: "proxy", backend_url: draft.target }
        : { type: "static", root_dir: draft.target };
      const body = { domain: draft.domain, mode };
      if (!draft.acme) body.tls = { mode: "custom", cert_path: "", key_path: "" };
      const created = await api.createDomain(body);
      toast(`Added ${created.domain.domain}`);
      domainsChanged();
      location.hash = domainHref(created.domain.domain);
    },
  });
}

export async function render(root, [action]) {
  const loading = skeleton(5);
  root.append(
    header(
      "Domains",
      "Every site this cluster protects. Open one to manage its endpoint, certificate and rules.",
      button("Add domain", async () => addDomain(), { kind: "primary", name: "bx-plus" }),
    ),
    loading,
  );

  let domains;
  let underAttack;
  let tls;
  try {
    [domains, underAttack, tls] = await Promise.all([
      api.domains(),
      api.underAttack().catch(() => null),
      api.tls().catch(() => null),
    ]);
  } catch (err) {
    loading.replaceWith(notice("bad", "Domains could not be loaded", err.message));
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
        empty("No domains yet", "Add the first one to start protecting it.", button("Add domain", async () => addDomain(), { kind: "primary", name: "bx-plus" })),
      );
      return;
    }
    const frame = table(
      [
        {
          title: "Domain",
          cell: (row) => el("div.domain-cell", el("a.row-link", { href: domainHref(row.name) }, row.name), el("span.hint.mono", target(row.domain))),
        },
        {
          title: "Status",
          cell: (row) => row.domain.waf?.paused
            ? pill("warn", "Paused")
            : row.ua && isActive(row.ua)
              ? pill("bad", "Under Attack")
              : pill("good", "Active"),
        },
        { title: "Serving Type", cell: (row) => (row.domain.mode.type === "proxy" ? "Reverse Proxy" : "Static") },
        {
          title: "SSL",
          cell: (row) => el(
            "div.domain-cell",
            sslState(row.tls),
            el("span.hint", row.domain.tls.mode === "acme" ? "Let's Encrypt" : "Custom"),
          ),
        },
        {
          title: "Rules",
          cell: (row) => el("a.button.button-small", { href: domainHref(row.name, "waf") }, icon("bx-shield-quarter"), "Rules"),
        },
        {
          title: "Manage",
          cell: (row) => el("a.button.button-small", { href: domainHref(row.name) }, "Manage"),
        },
      ],
      shown,
      { rowKey: (row) => row.name },
    );
    frame.classList.add("table-sticky");
    listHolder.replaceChildren(
      found.length === 0 ? empty("No domain matches these filters", "Clear the search or pick another status.") : frame,
      pages > 1 ? el(
        "div.pager",
        el("span", `${state.page * PAGE_SIZE + 1} to ${Math.min(found.length, (state.page + 1) * PAGE_SIZE)} of ${found.length}`),
        button("Previous", () => {
          state.page = Math.max(0, state.page - 1);
          draw();
        }, { name: "bx-chevron-left" }),
        button("Next", () => {
          state.page = Math.min(pages - 1, state.page + 1);
          draw();
        }, { name: "bx-chevron-right" }),
      ) : null,
    );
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
        }, "Find a domain"),
        segmented("all", FILTERS, (value) => {
          state.filter = value;
          state.page = 0;
          draw();
        }, "Status"),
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
