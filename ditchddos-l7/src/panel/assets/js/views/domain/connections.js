import { api } from "../../api.js";
import { addBanDialog } from "../../bans.js";
import { el } from "../../dom.js";
import { bytes, count, duration } from "../../format.js";
import { later } from "../../poll.js";
import { button, empty, header, notice, panel, searchInput, skeleton, table, toggle } from "../../ui.js";
import { t, tn } from "../../i18n.js";

const SEARCH_DELAY_MS = 300;
const REFRESH_MS = 5000;

const seconds = (ms) => duration(Math.floor(ms / 1000));
const peerIp = (peer) => peer.replace(/:\d+$/, "").replace(/^\[|\]$/g, "");

async function ban(ip) {
  const { nodes } = await api.manualBans();
  addBanDialog({ target: ip, nodes });
}

function banButton(ip) {
  return button("", () => ban(ip), {
    kind: "quiet",
    name: "bx-block",
    title: t("Ban {client_ip} on every domain", { client_ip: ip }),
  });
}

function connectionsTable(rows) {
  const frame = table(
    [
      {
        title: t("Client"),
        mono: true,
        cell: (row) => {
          const peer = peerIp(row.peer);
          return peer === row.client ? row.client : el("span", row.client, el("span.hint", t(" via {proxy}", { proxy: peer })));
        },
      },
      {
        title: t("Protocol"),
        cell: (row) =>
          el(
            "div.domain-cell",
            el("span", row.protocol ?? row.transport.toUpperCase()),
            el("span.hint", [row.tls_version, row.post_quantum ? t("Post-quantum") : null, `:${row.local_port}`].filter(Boolean).join(" · ")),
          ),
      },
      { title: t("Age"), cell: (row) => seconds(row.age_ms) },
      { title: t("Idle"), cell: (row) => seconds(row.idle_ms) },
      { title: t("Requests"), cell: (row) => count(row.requests) },
      { title: t("In flight"), cell: (row) => count(row.in_flight) },
      { title: t("Sent"), cell: (row) => bytes(row.sent_bytes) },
      {
        title: t("Last request"),
        cell: (row) =>
          el(
            "div.domain-cell",
            el("span.mono", row.last_request ?? ""),
            row.other_domains?.length ? el("span.hint", t("Also carries {domains}", { domains: row.other_domains.join(", ") })) : null,
          ),
      },
      {
        title: t("Fingerprints"),
        mono: true,
        cell: (row) => el(
          "div.domain-cell",
          el("span", { title: "JA4" }, row.ja4 ?? ""),
          row.http2_fingerprint ? el("span.hint", { title: "HTTP/2" }, row.http2_fingerprint) : null,
        ),
      },
      { title: "", cell: (row) => banButton(row.client) },
    ],
    rows,
    { rowKey: (row) => `${row.peer}-${row.age_ms}` },
  );
  frame.classList.add("table-sticky");
  return frame;
}

function addressesTable(rows) {
  return table(
    [
      { title: t("Address"), mono: true, cell: (row) => row.client },
      { title: t("Connections"), cell: (row) => count(row.connections) },
      { title: t("Requests"), cell: (row) => count(row.requests) },
      { title: t("In flight"), cell: (row) => count(row.in_flight) },
      { title: "", cell: (row) => banButton(row.client) },
    ],
    rows,
    { rowKey: (row) => row.client },
  );
}

function nodeBlock(node, filter) {
  if (node.error) return notice("warn", t("{node} did not answer", { node: node.node }), node.error);
  const { listing } = node;
  const summary = [
    tn(listing.total, "{n} connection", "{n} connections"),
    tn(listing.addresses, "{n} address", "{n} addresses"),
  ];
  if (listing.matching > listing.connections.length) {
    summary.push(t("{shown} of {matching} shown", { shown: count(listing.connections.length), matching: count(listing.matching) }));
  }
  const heading = el("div.table-tools", el("strong", node.node), el("span.hint", summary.join(" · ")));
  if (listing.total === 0) return el("div", heading, el("p.hint", t("No open connections for this domain.")));
  return el(
    "div",
    heading,
    listing.by_address.length > 1
      ? el("details", el("summary", t("Busiest addresses")), addressesTable(listing.by_address))
      : null,
    listing.connections.length === 0
      ? el("p.hint", filter ? t("No connection matches.") : t("No open connections for this domain."))
      : connectionsTable(listing.connections),
  );
}

export async function render(root, { domain: name }) {
  const body = el("div");
  let filter = "";
  let searchTimer = null;
  let cancelRefresh = null;
  let refreshing = false;
  let left = false;
  let loading = false;
  let again = false;
  let shown = false;

  async function load() {
    if (loading) {
      // The filter may have changed since the running request was sent.
      again = true;
      return;
    }
    loading = true;
    again = false;
    if (!shown) body.replaceChildren(skeleton(3));
    try {
      const data = await api.domainConnections(name, filter);
      shown = true;
      body.replaceChildren(
        ...(data.nodes.length === 0
          ? [empty(t("No node to ask"), t("This panel runs no WAF itself and has no workers yet."))]
          : data.nodes.map((node) => nodeBlock(node, filter))),
      );
    } catch (err) {
      body.replaceChildren(notice("bad", t("The connections could not be listed"), err.message));
    } finally {
      loading = false;
    }
    if (left) return;
    if (again) await load();
    else schedule();
  }

  function schedule() {
    cancelRefresh?.();
    cancelRefresh = refreshing ? later(load, REFRESH_MS) : null;
  }

  function autoRefresh(on) {
    refreshing = on;
    schedule();
  }

  root.append(
    header(
      t("Connections"),
      t("Client connections open on each node for {name} right now. A connection shows here once it sent a request for this domain, or while its TLS handshake chose it and no request came yet.", { name }),
    ),
    panel(
      null,
      null,
      el(
        "div.table-tools",
        searchInput("", (value) => {
          filter = value.trim();
          clearTimeout(searchTimer);
          searchTimer = setTimeout(load, SEARCH_DELAY_MS);
        }, t("Filter by address")),
        el(
          "div.table-tools-end",
          toggle(false, autoRefresh, t("Refresh every 5 seconds")),
          button(t("Refresh"), load, { name: "bx-refresh" }),
        ),
      ),
      body,
    ),
  );
  await load();
  return () => {
    clearTimeout(searchTimer);
    left = true;
    cancelRefresh?.();
  };
}
