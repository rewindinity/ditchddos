import { api } from "../api.js";
import { el, icon } from "../dom.js";
import { ago, dateTime } from "../format.js";
import {
  button,
  empty,
  facts,
  header,
  infoDialog,
  notice,
  panel,
  pill,
  searchInput,
  section,
  segmented,
  select,
  skeleton,
  statusDot,
  table,
  toast,
  toggle,
} from "../ui.js";
import { domainHref } from "./domain/common.js";
import { t, tn } from "../i18n.js";
import { nodeName } from "../nodes.js";

const DAY = 86_400;
const SOURCES = { acme: t("Let's Encrypt"), custom: t("Custom"), none: t("None (HTTP only)") };
const PANEL_MODES = { plaintext: t("No TLS (loopback)"), self_signed: t("Self-signed"), acme: t("Let's Encrypt"), custom: t("Custom") };
const SOON_DAYS = 14;
const FILTERS = [
  ["all", t("All")],
  ["healthy", t("Healthy")],
  ["soon", t("Expiring soon")],
  ["expired", t("Expired or missing")],
];

function daysLeft(held) {
  return held ? Math.floor((held.expires_at - Date.now() / 1000) / DAY) : null;
}

export function health(held) {
  const days = daysLeft(held);
  if (days === null) return "expired";
  if (days < 0) return "expired";
  return days < SOON_DAYS ? "soon" : "healthy";
}

export function expiry(held) {
  if (!held) return pill("idle", t("Not held on this node"));
  const days = daysLeft(held);
  const badge = days < 0
    ? pill("bad", tn(-days, "Expired {n} day ago", "Expired {n} days ago"))
    : days < SOON_DAYS
      ? pill("warn", tn(days, "Expiring soon, {n} day left", "Expiring soon, {n} days left"))
      : pill("good", tn(days, "Healthy, {n} day left", "Healthy, {n} days left"));
  return el("div.domain-cell", badge, el("span.hint", dateTime(held.expires_at)));
}

export function renewal(status) {
  if (!status) return "";
  const parts = [];
  if (status.last_attempt) parts.push(t("tried {ago}", { ago: ago(status.last_attempt) }));
  if (status.next_attempt) parts.push(t("next {at}", { at: dateTime(status.next_attempt) }));
  return el(
    "div",
    status.last_error ? statusDot("bad", status.last_error) : parts.length > 0 ? statusDot("good", t("Renewing as planned")) : "",
    parts.length > 0 && el("div.hint", parts.join(", ")),
    status.consecutive_failures > 1 && el("div.hint", tn(status.consecutive_failures, "{n} failure in a row", "{n} failures in a row")),
  );
}

// "", true or false: the domain's own setting, with "" following the shared one.
export function autoRenewControl(row, shared, reload) {
  return select(row.auto_renew === null || row.auto_renew === undefined ? "" : String(row.auto_renew), [
    ["", shared ? t("As set for all (on)") : t("As set for all (off)")],
    ["true", t("On")],
    ["false", t("Off")],
  ], async (value) => {
    try {
      await api.updateTlsPolicy(row.domain, {
        auto_renew: value === "" ? null : value === "true",
        renew_before_days: row.renew_before_days ?? null,
      });
      toast(t("Auto-renew of {domain} saved", { domain: row.domain }));
      await reload();
    } catch (err) {
      toast(err.message, "bad");
    }
  }, { "aria-label": t("Auto-renew {domain}", { domain: row.domain }) });
}

async function renewNow(row, reload) {
  const nodes = await api.renewCertificate(row.domain);
  const failed = nodes.filter((node) => node.error);
  if (failed.length > 0) toast(t("Not renewed on {nodes}", { nodes: failed.map((node) => `${nodeName(node.node)}: ${node.error}`).join("; ") }), "bad");
  else toast(t("Renewed {domain}", { domain: row.domain }));
  await reload();
}

function details(row) {
  infoDialog(
    row.domain,
    facts([
      [t("Source"), SOURCES[row.source] ?? row.source],
      [t("Issuer"), row.held?.self_signed ? t("Self-signed") : row.held?.issuer ?? t("None")],
      [t("Expires"), row.held ? dateTime(row.held.expires_at) : t("Not held")],
      [t("Renewal"), renewal(row.renewal) || t("Not renewed here")],
      [t("Sent to workers"), row.source === "custom" ? (row.sync_to_workers ? t("Yes, over TLS") : t("No")) : row.source === "none" ? t("No certificate yet") : t("Each worker orders its own")],
    ]),
  );
}

function domainsTable(rows, data, reload) {
  if (rows.length === 0) return empty(t("No certificate matches"), t("Clear the search or pick another state."));
  const frame = table(
    [
      { title: t("Domain"), cell: (row) => el("a.row-link", { href: domainHref(row.domain, "ssl") }, row.domain) },
      { title: t("Issuer"), cell: (row) => el("div.domain-cell", el("span", row.held?.self_signed ? t("Self-signed") : row.held?.issuer ?? t("None yet")), el("span.hint", SOURCES[row.source] ?? row.source)) },
      { title: t("Expires"), cell: (row) => expiry(row.held) },
      {
        title: t("Auto-renew"),
        cell: (row) => (row.source === "acme"
          ? autoRenewControl(row, data.acme.auto_renew, reload)
          : el("span.hint", row.source === "none" ? t("No certificate yet") : t("Upload a new one to renew"))),
      },
      {
        title: t("Send to workers"),
        cell: (row) =>
          row.source === "none"
            ? el("span.hint", t("No certificate yet"))
            : row.source !== "custom"
            ? el("span.hint", t("Each worker orders its own"))
            : !row.syncable
              ? el("span.hint", t("Upload it here to send it"))
              : toggle(row.sync_to_workers, async (on) => {
                  try {
                    await api.updateTlsPolicy(row.domain, { sync_to_workers: on });
                    toast(on ? t("{domain} goes to workers over TLS", { domain: row.domain }) : t("{domain} stays on this node", { domain: row.domain }));
                  } catch (err) {
                    toast(err.message, "bad");
                  }
                  await reload();
                }, t("Send {domain} to workers", { domain: row.domain }), t("Only to workers reached over https, since it holds the private key."), { hideLabel: true }),
      },
      {
        title: "",
        cell: (row) => el(
          "div.row-actions",
          row.source === "acme" && button(t("Renew"), () => renewNow(row, reload), { name: "bx-refresh" }),
          button("", async () => details(row), { name: "bx-detail", title: t("Details of {domain}", { domain: row.domain }), kind: "quiet" }),
          el("a.button.button-small", { href: domainHref(row.domain, "ssl") }, icon("bx-cog"), t("SSL settings")),
        ),
      },
    ],
    rows,
    { rowKey: (row) => row.domain },
  );
  frame.classList.add("table-sticky");
  return frame;
}

function workersTable(data) {
  const rows = data.workers.flatMap((worker) =>
    worker.error
      ? [{ node: worker.node, error: worker.error }]
      : (worker.certificates ?? []).map((status) => ({ node: worker.node, status })),
  );
  if (rows.length === 0) return empty(t("No worker reports certificates"));
  return table(
    [
      { title: t("Worker"), mono: true, cell: (row) => row.node },
      { title: t("Domain"), cell: (row) => row.status?.domain ?? "" },
      {
        title: t("Expires"),
        cell: (row) => (row.error ? statusDot("bad", row.error) : row.status.expires_at ? expiry({ expires_at: row.status.expires_at }) : statusDot("warn", t("None yet"))),
      },
      { title: t("Renewal"), cell: (row) => renewal(row.status) },
    ],
    rows,
  );
}

export async function render(root) {
  const body = el("div");
  const state = { search: "", filter: "all" };
  body.append(skeleton(4));
  async function reload() {
    let data;
    try {
      data = await api.tls();
    } catch (err) {
      body.replaceChildren(notice("bad", t("Certificates could not be loaded"), err.message));
      return;
    }
    const list = el("div");
    const counts = { healthy: 0, soon: 0, expired: 0 };
    for (const row of data.domains) counts[health(row.held)] += 1;
    const drawList = () => {
      const rows = data.domains.filter((row) =>
        row.domain.toLowerCase().includes(state.search.toLowerCase())
        && (state.filter === "all" || health(row.held) === state.filter));
      list.replaceChildren(data.domains.length === 0 ? empty(t("No domains yet")) : domainsTable(rows, data, reload));
    };
    drawList();
    const panelTls = data.panel;
    body.replaceChildren(
      !data.local_node
        ? notice("info", t("This panel serves no domains itself"), t("Issuers and expiry come from the nodes that hold the certificates, listed below."))
        : "",
      el(
        "div.metrics",
        el("div.metric", el("span.metric-label", t("Certificates")), el("span.metric-value", String(data.domains.length))),
        el("div.metric", el("span.metric-label", t("Healthy")), el("span.metric-value", String(counts.healthy))),
        el("div.metric", el("span.metric-label", t("Expiring within 14 days")), el("span.metric-value", String(counts.soon))),
        el("div.metric", el("span.metric-label", t("Expired or missing")), el("span.metric-value", String(counts.expired))),
      ),
      panel(
        t("Domains"),
        t("Certificates this node serves. Workers order their own Let's Encrypt certificates."),
        el(
          "div.table-tools",
          searchInput(state.search, (value) => {
            state.search = value;
            drawList();
          }, t("Find a domain")),
          segmented(state.filter, FILTERS, (value) => {
            state.filter = value;
            drawList();
          }, t("Certificate state")),
        ),
        list,
      ),
      section(
        t("Panel"),
        t("The certificate of this panel's own address."),
        facts([
          ["TLS", PANEL_MODES[panelTls.mode] ?? panelTls.mode],
          panelTls.domain && [t("Domain"), panelTls.domain],
          panelTls.held && [t("Issuer"), panelTls.held.self_signed ? t("Self-signed") : panelTls.held.issuer],
          panelTls.held && [t("Expires"), expiry(panelTls.held)],
          panelTls.renewal && [t("Renewal"), renewal(panelTls.renewal)],
        ]),
      ),
      section(t("Workers"), t("What each worker reports for its Let's Encrypt certificates."), workersTable(data)),
    );
  }
  root.append(header(t("SSL certificates"), t("Every certificate in the cluster, when it expires and how it is renewed.")), body);
  await reload();
  return null;
}
