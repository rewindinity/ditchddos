import { api } from "../api.js";
import { ACTION_COLORS, bars, drawLines, legend, seriesTable } from "../charts.js";
import { el } from "../dom.js";
import { bytes, compact, percent, rangeName } from "../format.js";
import { ruleName } from "../explain.js";
import { fold, header, notice, paneTabs, panel, segmented, select, skeleton } from "../ui.js";
import { logViewer } from "./logs.js";
import { domainHref } from "./domain/common.js";
import {
  LONG_RANGES, change, domainTable, encryptionBars, encryptionLines, keyExchangeName, metric, nodeTable, pqMetric, sourceHint,
} from "../stats.js";
import { language, t } from "../i18n.js";

const regions = new Intl.DisplayNames([language], { type: "region" });
function countryName(code) {
  try {
    return `${regions.of(code)} (${code})`;
  } catch {
    return code;
  }
}

const STATUS_NAMES = { 200: "OK", 301: t("Moved"), 302: t("Found"), 304: t("Not modified"), 403: t("Forbidden"), 404: t("Not found"), 429: t("Too many requests"), 500: t("Server error"), 502: t("Bad gateway"), 503: t("Unavailable"), 504: t("Gateway timeout") };
const ACTION_NAMES = { pass: t("Allowed"), challenge: t("Challenged"), drop: t("Blocked"), "full-drop": t("Blocked and banned") };

function bucketUnit(secs) {
  if (secs >= 86_400) return t("requests per day");
  if (secs >= 3600) return t("requests per {hours} h", { hours: secs / 3600 });
  return t("requests per {minutes} min", { minutes: secs / 60 });
}

export async function render(root, [tab, wanted] = []) {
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
  const chartHint = el("div");
  const encryption = el("div.chart");
  const encryptionLegend = el("div");
  const encryptionTable = el("div");
  const domainList = el("div");
  const nodeList = el("div");
  const nodesPanel = panel(t("Nodes"), t("What each node of the cluster handled in this range."), nodeList);
  const tops = {
    domains: el("div"),
    countries: el("div"),
    asns: el("div"),
    clients: el("div"),
    paths: el("div"),
    rules: el("div"),
    statuses: el("div"),
    actions: el("div"),
    key_exchanges: el("div"),
  };
  const viewer = logViewer({ ip: tab === "ip" ? wanted ?? "" : "" });
  const tabs = paneTabs([
    ["traffic", t("Statistics"), t("How much traffic came in, and who and what was stopped.")],
    ["logs", t("Request logs"), t("Single requests, newest first, with the reason for each answer.")],
  ], tab === "ip" ? "logs" : tab);
  const range = segmented(String(hours), LONG_RANGES, (value) => {
    hours = Number(value);
    refresh();
  }, t("Time range"));
  const scope = select("", [["", t("Every domain")], ...domains.map(({ domain: entry }) => [entry.domain, entry.domain])], (value) => {
    domain = value;
    refresh();
  }, { "aria-label": t("Domain") });

  root.append(
    header(
      t("Analytics & logs"),
      t("Who reached your domains, who was stopped, and by which rule. Recording is set under Settings."),
    ),
    note,
    ...tabs.nodes,
  );
  tabs.pane("logs").append(viewer.node);
  tabs.pane("traffic").append(
    el("div.table-tools", scope, range),
    metrics,
    panel(t("Requests over time"), null, chartHint, chartLegend, chart, chartTable),
    panel(t("Domains"), t("Every domain in this range, busiest first. Open one for its own statistics."), domainList),
    nodesPanel,
    el(
      "div.grid-3",
      panel(t("Why requests were stopped"), null, tops.rules),
      panel(t("Top clients"), null, tops.clients),
      panel(t("Top countries"), t("By requests stopped."), tops.countries),
    ),
    fold(
      t("Technical details"),
      t("Paths, networks, status codes and encryption."),
      el(
        "div.grid-2",
        panel(t("Most attacked domains"), t("By requests stopped."), tops.domains),
        panel(t("Top paths"), null, tops.paths),
      ),
      el(
        "div.grid-3",
        panel(t("Top networks (AS)"), null, tops.asns),
        panel(t("Status codes"), null, tops.statuses),
        panel(t("Actions taken"), null, tops.actions),
      ),
      panel(
        t("Encryption and post-quantum TLS"),
        t("Requests by how their connection was secured. Post-quantum TLS uses the X25519MLKEM768 key exchange, which a future quantum computer cannot break."),
        encryptionLegend,
        encryption,
        encryptionTable,
      ),
      panel(t("TLS key exchanges"), t("From request logs, for requests over TLS."), tops.key_exchanges),
    ),
  );

  async function refresh() {
    for (const holder of Object.values(tops)) holder.replaceChildren(skeleton(3));
    let data;
    try {
      data = await api.analytics(hours, domain || undefined);
    } catch (err) {
      note.replaceChildren(notice("bad", t("Analytics could not be loaded"), err.message));
      return;
    }
    if (stale) return;
    const { telemetry, analytics, drops } = data;
    const store = telemetry.store.state;
    note.replaceChildren(
      store === "connected"
        ? telemetry.mode !== "full"
          ? notice("info", t("Top lists need request logs"), t("Statistics record totals only. Set them to Full under Settings for countries, networks, clients and paths."), el("a", { href: "#/settings/statistics" }, t("Open statistics settings")))
          : ""
        : notice(store === "none" ? "info" : "bad", store === "none" ? t("No statistics database") : t("The statistics database is unreachable"), telemetry.store.error ?? t("Connect PostgreSQL under Settings to record traffic."), el("a", { href: "#/settings/statistics" }, t("Open statistics settings"))),
    );

    const series = analytics?.series ?? [];
    const summary = analytics?.summary;
    const previous = analytics?.previous;
    const stoppedOf = (totals) => (totals ? totals.drop + totals.fulldrop + totals.challenge : 0);
    const total = summary?.total ?? 0;
    const stopped = stoppedOf(summary);
    metrics.replaceChildren(
      metric(t("Requests"), compact(total), [rangeName(hours), change(total, previous?.total)].filter(Boolean).join(" · ")),
      metric(t("Stopped at L7"), compact(stopped), [t("{share} of requests", { share: percent(stopped, total) }), change(stopped, stoppedOf(previous))].filter(Boolean).join(" · ")),
      metric(t("Dropped at L3"), compact(drops?.packets ?? 0), t("packets, every domain")),
      metric(t("Bandwidth"), bytes(summary?.bytes ?? 0), change(summary?.bytes ?? 0, previous?.bytes)),
      pqMetric(summary, previous),
    );
    chartHint.replaceChildren(sourceHint(analytics?.source));

    if (series.length > 1) {
      const lines = [
        { name: t("Allowed"), color: ACTION_COLORS.pass, values: series.map((point) => point.allowed) },
        { name: t("Challenged"), color: ACTION_COLORS.challenge, values: series.map((point) => point.challenged) },
        { name: t("Blocked"), color: ACTION_COLORS.fulldrop, values: series.map((point) => point.blocked) },
      ];
      const times = series.map((point) => point.t);
      const unit = bucketUnit(analytics.bucket_secs);
      chartLegend.replaceChildren(legend(lines));
      drawLines(chart, { times, series: lines, unit, long: hours > 24 });
      chartTable.replaceChildren(seriesTable(times, lines, t("requests")));
      const secured = encryptionLines(series);
      encryptionLegend.replaceChildren(legend(secured));
      drawLines(encryption, { times, series: secured, unit, long: hours > 24 });
      encryptionTable.replaceChildren(seriesTable(times, secured, t("requests")));
    } else {
      chartLegend.replaceChildren();
      chartTable.replaceChildren();
      chart.replaceChildren(el("p.hint", t("Not enough data in this range yet.")));
      encryptionLegend.replaceChildren();
      encryptionTable.replaceChildren();
      encryption.replaceChildren(encryptionBars(summary));
    }
    domainList.replaceChildren(domainTable(analytics?.domains ?? [], (name) => domainHref(name)));
    const nodes = analytics?.nodes ?? [];
    nodesPanel.hidden = nodes.length < 2;
    nodeList.replaceChildren(nodeTable(nodes));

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
    tops.rules.replaceChildren(bars(top.rules ?? [], { label: (entry) => ruleName(entry.key) }));
    tops.statuses.replaceChildren(bars(top.statuses ?? [], { label: (entry) => `${entry.key} ${STATUS_NAMES[entry.key] ?? ""}`.trim() }));
    tops.actions.replaceChildren(bars(top.actions ?? [], { label: (entry) => ACTION_NAMES[entry.key] ?? entry.key }));
    tops.key_exchanges.replaceChildren(bars(top.key_exchanges ?? [], { label: (entry) => keyExchangeName(entry.key) }));
  }

  // A chart drawn while its tab is hidden has no width.
  let drawn = tabs.active === "traffic";
  const onTab = () => {
    if (drawn || tabs.active !== "traffic") return;
    drawn = true;
    refresh();
  };
  window.addEventListener("tab-changed", onTab);
  if (drawn) refresh();
  viewer.start();
  return () => {
    stale = true;
    window.removeEventListener("tab-changed", onTab);
  };
}
