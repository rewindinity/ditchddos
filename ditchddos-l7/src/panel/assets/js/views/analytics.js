import { api } from "../api.js";
import { ACTION_COLORS, bars, drawLines, legend, seriesTable } from "../charts.js";
import { el } from "../dom.js";
import { bytes, compact, percent, rangeName } from "../format.js";
import { header, notice, panel, segmented, select, skeleton } from "../ui.js";
import { logViewer } from "./logs.js";

const RANGES = [
  ["1", "1 hour"],
  ["24", "24 hours"],
  ["168", "7 days"],
  ["720", "30 days"],
];

const regions = new Intl.DisplayNames(["en"], { type: "region" });
function countryName(code) {
  try {
    return `${regions.of(code)} (${code})`;
  } catch {
    return code;
  }
}

const STATUS_NAMES = { 200: "OK", 301: "Moved", 302: "Found", 304: "Not modified", 403: "Forbidden", 404: "Not found", 429: "Too many requests", 500: "Server error", 502: "Bad gateway", 503: "Unavailable", 504: "Gateway timeout" };
const ACTION_NAMES = { pass: "Allowed", challenge: "Challenged", drop: "Blocked", "full-drop": "Blocked and banned" };

function metric(label, value, note) {
  return el("div.metric", el("span.metric-label", label), el("span.metric-value", value), note && el("span.metric-note", note));
}

export async function render(root) {
  let hours = 24;
  let domain = "";
  let stale = false;

  let domains = [];
  try {
    domains = await api.domains();
  } catch {
    domains = [];
  }

  const note = el("div");
  const metrics = el("div.metrics");
  const chart = el("div.chart");
  const chartLegend = el("div");
  const chartTable = el("div");
  const tops = {
    domains: el("div"),
    countries: el("div"),
    asns: el("div"),
    clients: el("div"),
    paths: el("div"),
    rules: el("div"),
    statuses: el("div"),
    actions: el("div"),
  };
  const viewer = logViewer();

  root.append(
    header(
      "Analytics & logs",
      "Who reached your domains, who was stopped, and by which rule. Recording is set under Settings.",
      select("", [["", "Every domain"], ...domains.map(({ domain: entry }) => [entry.domain, entry.domain])], (value) => {
        domain = value;
        refresh();
      }, { "aria-label": "Domain" }),
      segmented(String(hours), RANGES, (value) => {
        hours = Number(value);
        refresh();
      }, "Time range"),
    ),
    note,
    metrics,
    panel("Requests over time", null, chartLegend, chart, chartTable),
    el(
      "div.grid-2",
      panel("Most attacked domains", "By requests stopped.", tops.domains),
      panel("Top countries", "By requests stopped.", tops.countries),
    ),
    el(
      "div.grid-3",
      panel("Top networks (AS)", null, tops.asns),
      panel("Top clients", null, tops.clients),
      panel("Top paths", null, tops.paths),
    ),
    el(
      "div.grid-3",
      panel("Rules that stopped most", null, tops.rules),
      panel("Status codes", null, tops.statuses),
      panel("Actions taken", null, tops.actions),
    ),
    viewer.node,
  );

  async function refresh() {
    for (const holder of Object.values(tops)) holder.replaceChildren(skeleton(3));
    let data;
    try {
      data = await api.analytics(hours, domain || undefined);
    } catch (err) {
      note.replaceChildren(notice("bad", "Analytics could not be loaded", err.message));
      return;
    }
    if (stale) return;
    const { telemetry, analytics, drops } = data;
    const store = telemetry.store.state;
    note.replaceChildren(
      store === "connected"
        ? telemetry.mode !== "full"
          ? notice("info", "Top lists need request logs", "Statistics record totals only. Set them to Full under Settings for countries, networks, clients and paths.", el("a", { href: "#/settings" }, "Open statistics settings"))
          : ""
        : notice(store === "none" ? "info" : "bad", store === "none" ? "No statistics database" : "The statistics database is unreachable", telemetry.store.error ?? "Connect PostgreSQL under Settings to record traffic.", el("a", { href: "#/settings" }, "Open statistics settings")),
    );

    const series = analytics?.series ?? [];
    const allowed = series.reduce((sum, point) => sum + point.allowed, 0);
    const blocked = series.reduce((sum, point) => sum + point.blocked, 0);
    const challenged = series.reduce((sum, point) => sum + point.challenged, 0);
    const total = allowed + blocked + challenged;
    const traffic = (analytics?.domains ?? []).reduce((sum, row) => sum + row.bytes, 0);
    metrics.replaceChildren(
      metric("Requests", compact(total), `last ${rangeName(hours)}`),
      metric("Stopped at L7", compact(blocked + challenged), `${percent(blocked + challenged, total)} of requests`),
      metric("Dropped at L3", compact(drops?.packets ?? 0), "packets, every domain"),
      metric("Bandwidth", bytes(traffic)),
    );

    if (series.length > 1) {
      const lines = [
        { name: "Allowed", color: ACTION_COLORS.pass, values: series.map((point) => point.allowed) },
        { name: "Challenged", color: ACTION_COLORS.challenge, values: series.map((point) => point.challenged) },
        { name: "Blocked", color: ACTION_COLORS.fulldrop, values: series.map((point) => point.blocked) },
      ];
      const times = series.map((point) => point.t);
      chartLegend.replaceChildren(legend(lines));
      drawLines(chart, { times, series: lines, unit: `requests per ${analytics.bucket_secs / 60} minutes`, long: hours > 24 });
      chartTable.replaceChildren(seriesTable(times, lines, "requests"));
    } else {
      chartLegend.replaceChildren();
      chartTable.replaceChildren();
      chart.replaceChildren(el("p.hint", "Not enough data in this range yet."));
    }

    const top = analytics?.top ?? {};
    tops.domains.replaceChildren(bars((analytics?.domains ?? []).map((row) => ({
      key: row.domain,
      count: row.total,
      stopped: row.blocked + row.challenged,
    })).filter((row) => row.count > 0).slice(0, 10)));
    tops.countries.replaceChildren(bars(top.countries ?? [], { label: (entry) => countryName(entry.key) }));
    tops.asns.replaceChildren(bars(top.asns ?? [], { mono: true }));
    tops.clients.replaceChildren(bars(top.clients ?? [], { mono: true }));
    tops.paths.replaceChildren(bars(top.paths ?? [], { mono: true }));
    tops.rules.replaceChildren(bars(top.rules ?? [], { mono: true }));
    tops.statuses.replaceChildren(bars(top.statuses ?? [], { label: (entry) => `${entry.key} ${STATUS_NAMES[entry.key] ?? ""}`.trim() }));
    tops.actions.replaceChildren(bars(top.actions ?? [], { label: (entry) => ACTION_NAMES[entry.key] ?? entry.key }));
  }

  refresh();
  viewer.start();
  return () => {
    stale = true;
  };
}
