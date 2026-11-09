import { api } from "../api.js";
import {
  ACTION_COLORS,
  drawFlow,
  drawLines,
  legend,
  seriesTable,
} from "../charts.js";
import { clear, el } from "../dom.js";
import { ago, bytes, compact, count, rangeName } from "../format.js";
import { empty, header, notice, segmented, statusDot, table } from "../ui.js";
import { overviewSection } from "./underattack.js";

const REFRESH_MS = 10_000;
const RANGES = [
  ["1", "1 hour"],
  ["6", "6 hours"],
  ["24", "24 hours"],
  ["168", "7 days"],
];

function nodeRows(data) {
  const rows = data.nodes.map((node) => ({
    name: node.node_id ?? node.url,
    url: node.url,
    state: node.error
      ? statusDot("bad", "Not syncing")
      : node.in_sync
        ? statusDot("good", "In sync")
        : statusDot("warn", "Out of sync"),
    xdp: node.xdp_active,
    seen: ago(node.last_success_unix_secs),
    detail: node.error ?? node.warnings.join("; "),
  }));
  if (data.local_node) {
    rows.unshift({
      name: data.local_node,
      url: "This process",
      state: statusDot("good", "Running"),
      xdp: data.xdp.active,
      seen: "now",
      detail: "",
    });
  }
  return rows;
}

function storeStatus(telemetry) {
  if (telemetry.store.state === "connected") return statusDot("good", "Connected");
  if (telemetry.store.state === "none") return statusDot("idle", "Not configured");
  return statusDot("bad", "Unreachable");
}

function xdpStatus(xdp) {
  if (xdp.enforced) return statusDot("good", "Dropping packets");
  if (xdp.active) return statusDot("warn", "No interface attached, bans enforced at L7 only");
  return statusDot("idle", "Not attached");
}

export function render(root) {
  let hours = 24;
  let timer = null;
  let latest = null;
  let stale = false;

  const statsNote = el("div");
  const lead = el("p.flow-lead");
  const flow = el("div.flow");
  const flowFoot = el("p.flow-foot");
  const l7 = el("div.chart");
  const l7Legend = el("div");
  const l7Table = el("div");
  const l3 = el("div.chart");
  const l3Table = el("div");
  const services = el("dl.services");
  const nodes = el("div");
  const uaBox = overviewSection();

  root.append(
    header(
      "Overview",
      null,
      segmented(String(hours), RANGES, (value) => {
        hours = Number(value);
        refresh();
      }, "Time range"),
    ),
    statsNote,
    el("section.hero", lead, flow, flowFoot),
    el(
      "div.charts",
      el("section", el("h2", "Requests per second"), l7Legend, l7, l7Table),
      el("section", el("h2", "Packets dropped per second at L3"), l3, l3Table),
    ),
    uaBox.node,
    el(
      "div.overview-status",
      el("section", el("h2", "Services"), services),
      el("section", el("h2", "Nodes"), nodes),
    ),
  );

  function drawTraffic() {
    const data = latest;
    if (!data) return;
    drawPackets(data);
    const summary = data.summary;
    if (!summary) {
      flow.replaceChildren();
      return;
    }

    if (summary.total === 0) {
      clear(flow);
      lead.textContent = `No requests in the last ${rangeName(hours)}.`;
      flowFoot.textContent = "";
    } else {
      lead.textContent = `${count(summary.total)} requests in the last ${rangeName(hours)}`;
      drawFlow(
        flow,
        [
          { key: "pass", name: "Allowed", value: summary.pass },
          { key: "challenge", name: "Challenged", value: summary.challenge },
          { key: "drop", name: "Blocked at L7", value: summary.drop },
          {
            key: "fulldrop",
            name: data.xdp.enforced ? "Blocked at L3" : "Blocked and banned",
            value: summary.fulldrop,
          },
        ],
        summary.total,
      );
      const packets = data.xdp.drops.packets > 0
        ? `, plus ${count(data.xdp.drops.packets)} packets dropped by XDP`
        : "";
      flowFoot.textContent = `${bytes(summary.bytes)} transferred${packets}.`;
    }

    if (data.series.length > 0) {
      const series = [
        { name: "Allowed", color: ACTION_COLORS.pass, values: data.series.map((point) => point.allowed) },
        { name: "Blocked or challenged", color: ACTION_COLORS.fulldrop, values: data.series.map((point) => point.blocked) },
      ];
      const times = data.series.map((point) => point.t);
      l7Legend.replaceChildren(legend(series));
      drawLines(l7, { times, series, unit: "requests per second" });
      l7Table.replaceChildren(seriesTable(times, series, "req/s"));
    }
  }

  function drawPackets(data) {
    const drops = data.xdp.drops;
    if (drops.times.length > 1 && (data.xdp.enforced || drops.packets > 0)) {
      const series = [{ name: "Dropped packets", color: ACTION_COLORS.fulldrop, values: drops.total }];
      drawLines(l3, { times: drops.times, series, unit: "packets per second" });
      l3Table.replaceChildren(seriesTable(drops.times, series, "packets/s"));
    } else if (data.xdp.enforced) {
      l3.replaceChildren(empty("Collecting", "The panel samples every node every 10 seconds; rates appear after two samples."));
      l3Table.replaceChildren();
    } else {
      l3Table.replaceChildren();
      l3.replaceChildren(
        empty(
          "Nothing is dropping packets at L3",
          `${count(data.xdp.banned)} bans are recorded, but no XDP program is attached to an interface.`,
        ),
      );
    }
  }

  function drawStatus(data) {
    services.replaceChildren(
      el("div", el("dt", "Statistics database"), el("dd", storeStatus(data.telemetry))),
      el("div", el("dt", "XDP"), el("dd", xdpStatus(data.xdp))),
      el("div", el("dt", "Active bans"), el("dd", compact(data.xdp.banned))),
    );

    const rows = nodeRows(data);
    nodes.replaceChildren(
      rows.length === 0
        ? empty("No nodes yet", "Add workers to cluster.worker_nodes in config.json.")
        : table(
            [
              { title: "Node", cell: (row) => el("div", el("strong", row.name), el("div.hint", row.url)) },
              { title: "State", cell: (row) => row.state },
              {
                title: "XDP",
                cell: (row) => (row.xdp === null || row.xdp === undefined ? "Unknown" : row.xdp ? "Enabled" : "Disabled"),
              },
              { title: "Last in sync", cell: (row) => row.seen },
              { title: "Details", cell: (row) => row.detail },
            ],
            rows,
          ),
    );
  }

  function drawStatsNote(telemetry) {
    const { mode, store, database_configured: configured } = telemetry;
    const logsLink = el("a", { href: "#/logs" }, "Open statistics settings");
    if (store.state === "none" || !configured) {
      statsNote.replaceChildren(
        notice("info", "No traffic data yet", "Connect a PostgreSQL database and turn statistics on to see traffic here.", logsLink),
      );
    } else if (store.state === "unreachable") {
      statsNote.replaceChildren(
        notice("bad", "The statistics database is unreachable", store.error, null),
      );
    } else if (mode === "off") {
      statsNote.replaceChildren(
        notice("info", "Statistics are off", "This shows what was recorded before they were turned off.", logsLink),
      );
    } else {
      clear(statsNote);
    }
  }

  async function refresh() {
    clearTimeout(timer);
    root.classList.toggle("refreshing", latest !== null);
    try {
      const [overviewData, uaData] = await Promise.all([
        api.overview(hours),
        api.underAttack().catch(() => null),
      ]);
      latest = overviewData;
      if (stale) return;
      if (uaData) uaBox.update(uaData);
      drawStatsNote(latest.telemetry);
      drawTraffic();
      drawStatus(latest);
    } catch (err) {
      if (stale) return;
      statsNote.replaceChildren(notice("bad", "This page could not refresh", err.message));
    } finally {
      root.classList.remove("refreshing");
      if (!stale) timer = setTimeout(refresh, REFRESH_MS);
    }
  }

  const resize = new ResizeObserver(() => drawTraffic());
  resize.observe(flow);
  refresh();

  return () => {
    stale = true;
    clearTimeout(timer);
    resize.disconnect();
    root.classList.remove("refreshing");
  };
}
