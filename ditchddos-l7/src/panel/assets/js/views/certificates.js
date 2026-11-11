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

const DAY = 86_400;
const SOURCES = { acme: "Let's Encrypt", custom: "Custom" };
const PANEL_MODES = { plaintext: "No TLS (loopback)", self_signed: "Self-signed", acme: "Let's Encrypt", custom: "Custom" };
const SOON_DAYS = 14;
const FILTERS = [
  ["all", "All"],
  ["healthy", "Healthy"],
  ["soon", "Expiring soon"],
  ["expired", "Expired or missing"],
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
  if (!held) return pill("idle", "Not held on this node");
  const days = daysLeft(held);
  const badge = days < 0
    ? pill("bad", `Expired ${-days} days ago`)
    : days < SOON_DAYS
      ? pill("warn", `Expiring soon, ${days} days left`)
      : pill("good", `Healthy, ${days} days left`);
  return el("div.domain-cell", badge, el("span.hint", dateTime(held.expires_at)));
}

export function renewal(status) {
  if (!status) return "";
  const parts = [];
  if (status.last_attempt) parts.push(`tried ${ago(status.last_attempt)}`);
  if (status.next_attempt) parts.push(`next ${dateTime(status.next_attempt)}`);
  return el(
    "div",
    status.last_error ? statusDot("bad", status.last_error) : parts.length > 0 ? statusDot("good", "Renewing as planned") : "",
    parts.length > 0 && el("div.hint", parts.join(", ")),
    status.consecutive_failures > 1 && el("div.hint", `${status.consecutive_failures} failures in a row`),
  );
}

// "", true or false: the domain's own setting, with "" following the shared one.
export function autoRenewControl(row, shared, reload) {
  return select(row.auto_renew === null || row.auto_renew === undefined ? "" : String(row.auto_renew), [
    ["", `As set for all (${shared ? "on" : "off"})`],
    ["true", "On"],
    ["false", "Off"],
  ], async (value) => {
    try {
      await api.updateTlsPolicy(row.domain, {
        auto_renew: value === "" ? null : value === "true",
        renew_before_days: row.renew_before_days ?? null,
      });
      toast(`Auto-renew of ${row.domain} saved`);
      await reload();
    } catch (err) {
      toast(err.message, "bad");
    }
  }, { "aria-label": `Auto-renew ${row.domain}` });
}

async function renewNow(row, reload) {
  const nodes = await api.renewCertificate(row.domain);
  const failed = nodes.filter((node) => node.error);
  if (failed.length > 0) toast(`Not renewed on ${failed.map((node) => `${node.node}: ${node.error}`).join("; ")}`, "bad");
  else toast(`Renewed ${row.domain}`);
  await reload();
}

function details(row) {
  infoDialog(
    row.domain,
    facts([
      ["Source", SOURCES[row.source] ?? row.source],
      ["Issuer", row.held?.self_signed ? "Self-signed" : row.held?.issuer ?? "None"],
      ["Expires", row.held ? dateTime(row.held.expires_at) : "Not held"],
      ["Renewal", renewal(row.renewal) || "Not renewed here"],
      ["Sent to workers", row.source === "custom" ? (row.sync_to_workers ? "Yes, over TLS" : "No") : "Each worker orders its own"],
    ]),
  );
}

function domainsTable(rows, data, reload) {
  if (rows.length === 0) return empty("No certificate matches", "Clear the search or pick another state.");
  const frame = table(
    [
      { title: "Domain", cell: (row) => el("a.row-link", { href: domainHref(row.domain, "ssl") }, row.domain) },
      { title: "Issuer", cell: (row) => el("div.domain-cell", el("span", row.held?.self_signed ? "Self-signed" : row.held?.issuer ?? "None yet"), el("span.hint", SOURCES[row.source] ?? row.source)) },
      { title: "Expires", cell: (row) => expiry(row.held) },
      {
        title: "Auto-renew",
        cell: (row) => (row.source === "acme" ? autoRenewControl(row, data.acme.auto_renew, reload) : el("span.hint", "Upload a new one to renew")),
      },
      {
        title: "Send to workers",
        cell: (row) =>
          row.source !== "custom"
            ? el("span.hint", "Each worker orders its own")
            : !row.syncable
              ? el("span.hint", "Upload it here to send it")
              : toggle(row.sync_to_workers, async (on) => {
                  try {
                    await api.updateTlsPolicy(row.domain, { sync_to_workers: on });
                    toast(on ? `${row.domain} goes to workers over TLS` : `${row.domain} stays on this node`);
                  } catch (err) {
                    toast(err.message, "bad");
                  }
                  await reload();
                }, `Send ${row.domain} to workers`, "Only to workers reached over https, since it holds the private key.", { hideLabel: true }),
      },
      {
        title: "",
        cell: (row) => el(
          "div.row-actions",
          row.source === "acme" && button("Renew", () => renewNow(row, reload), { name: "bx-refresh" }),
          button("", async () => details(row), { name: "bx-detail", title: `Details of ${row.domain}`, kind: "quiet" }),
          el("a.button.button-small", { href: domainHref(row.domain, "ssl") }, icon("bx-cog"), "SSL settings"),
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
  if (rows.length === 0) return empty("No worker reports certificates");
  return table(
    [
      { title: "Worker", mono: true, cell: (row) => row.node },
      { title: "Domain", cell: (row) => row.status?.domain ?? "" },
      {
        title: "Expires",
        cell: (row) => (row.error ? statusDot("bad", row.error) : row.status.expires_at ? expiry({ expires_at: row.status.expires_at }) : statusDot("warn", "None yet")),
      },
      { title: "Renewal", cell: (row) => renewal(row.status) },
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
      body.replaceChildren(notice("bad", "Certificates could not be loaded", err.message));
      return;
    }
    const list = el("div");
    const counts = { healthy: 0, soon: 0, expired: 0 };
    for (const row of data.domains) counts[health(row.held)] += 1;
    const drawList = () => {
      const rows = data.domains.filter((row) =>
        row.domain.toLowerCase().includes(state.search.toLowerCase())
        && (state.filter === "all" || health(row.held) === state.filter));
      list.replaceChildren(data.domains.length === 0 ? empty("No domains yet") : domainsTable(rows, data, reload));
    };
    drawList();
    const panelTls = data.panel;
    body.replaceChildren(
      !data.local_node
        ? notice("info", "This panel serves no domains itself", "Issuers and expiry come from the nodes that hold the certificates, listed below.")
        : "",
      el(
        "div.metrics",
        el("div.metric", el("span.metric-label", "Certificates"), el("span.metric-value", String(data.domains.length))),
        el("div.metric", el("span.metric-label", "Healthy"), el("span.metric-value", String(counts.healthy))),
        el("div.metric", el("span.metric-label", "Expiring within 14 days"), el("span.metric-value", String(counts.soon))),
        el("div.metric", el("span.metric-label", "Expired or missing"), el("span.metric-value", String(counts.expired))),
      ),
      panel(
        "Domains",
        "Certificates this node serves. Workers order their own Let's Encrypt certificates.",
        el(
          "div.table-tools",
          searchInput(state.search, (value) => {
            state.search = value;
            drawList();
          }, "Find a domain"),
          segmented(state.filter, FILTERS, (value) => {
            state.filter = value;
            drawList();
          }, "Certificate state"),
        ),
        list,
      ),
      section(
        "Panel",
        "The certificate of this panel's own address.",
        facts([
          ["TLS", PANEL_MODES[panelTls.mode] ?? panelTls.mode],
          panelTls.domain && ["Domain", panelTls.domain],
          panelTls.held && ["Issuer", panelTls.held.self_signed ? "Self-signed" : panelTls.held.issuer],
          panelTls.held && ["Expires", expiry(panelTls.held)],
          panelTls.renewal && ["Renewal", renewal(panelTls.renewal)],
        ]),
      ),
      section("Workers", "What each worker reports for its Let's Encrypt certificates.", workersTable(data)),
    );
  }
  root.append(header("SSL certificates", "Every certificate in the cluster, when it expires and how it is renewed."), body);
  await reload();
  return null;
}
