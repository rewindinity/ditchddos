import { api } from "../../api.js";
import { ACTION_COLORS, bars, drawLines, legend, seriesTable } from "../../charts.js";
import { el } from "../../dom.js";
import { bytes, compact, percent, rangeName, rate } from "../../format.js";
import { CHALLENGE_TYPES, failure, facts, notice, panel, pill, segmented, select, skeleton } from "../../ui.js";
import { sslState } from "../overview.js";
import { applySwitch, isActive, stateLabel } from "../underattack.js";
import { domainHref, loadDomain, missing } from "./common.js";

const REFRESH_MS = 10_000;
const RANGES = [
  ["1", "1 hour"],
  ["24", "24 hours"],
  ["168", "7 days"],
];
const DURATIONS = [
  ["on", "Until turned off"],
  ["on:900", "For 15 minutes"],
  ["on:3600", "For 1 hour"],
  ["on:21600", "For 6 hours"],
];

function metric(label, value, note) {
  return el("div.metric", el("span.metric-label", label), el("span.metric-value", value), note && el("span.metric-note", note));
}

function originHealth(name, upstreams) {
  const states = upstreams.flatMap((node) =>
    (node.domains ?? []).filter((entry) => entry.domain === name).flatMap((entry) => entry.backends ?? []),
  );
  if (states.length === 0) return pill("idle", "No traffic yet");
  const down = states.filter((state) => !state.up || state.probe_healthy === false || state.cooling_down_secs).length;
  if (down === 0) return pill("good", "Healthy");
  return down === states.length ? pill("bad", "Down") : pill("warn", `${down} of ${states.length} down`);
}

function cacheRatio(view) {
  const rows = view.cache_stats ?? [];
  const hits = rows.reduce((sum, row) => sum + row.hits, 0);
  const misses = rows.reduce((sum, row) => sum + row.misses, 0);
  if (!view.domain.optimization.cache_enabled) return "Cache off";
  return hits + misses === 0 ? "No requests yet" : `${percent(hits, hits + misses)} hits`;
}

function attackBand(name, onChanged) {
  const node = el("section.emergency");
  let duration = "on";
  let row = null;
  function draw() {
    const active = Boolean(row && isActive(row));
    node.classList.toggle("engaged", active);
    node.replaceChildren(
      el(
        "div.emergency-state",
        el("h2", active ? "Under Attack" : "Normal protection"),
        row ? stateLabel(row) : el("p", "The state of Under Attack mode could not be read."),
        el("p", active
          ? "Every visitor without a clearance is challenged, and rate limits are tighter, on this domain."
          : "Turning it on challenges every visitor without a clearance and tightens rate limits, on this domain alone."),
      ),
      el(
        "div.emergency-controls",
        select(duration, DURATIONS, (value) => { duration = value; }, { "aria-label": "How long it stays on" }),
        el(
          "label.lever",
          el("input", {
            type: "checkbox",
            role: "switch",
            checked: active,
            disabled: !row,
            onchange: async (event) => {
              const on = event.target.checked;
              event.target.disabled = true;
              try {
                const choice = on ? duration : row.active?.source === "auto" ? "off:3600" : "auto";
                const view = await applySwitch(name, choice);
                row = view.domains?.find((entry) => entry.domain === name) ?? row;
                onChanged?.();
                draw();
              } catch (err) {
                failure(err);
                event.target.checked = !on;
                event.target.disabled = false;
              }
            },
          }),
          el("span.lever-track", { "aria-hidden": "true" }, el("span", "Off"), el("span", "On")),
          el("span.screen-reader", `Under Attack mode for ${name}`),
        ),
        el("a.button", { href: domainHref(name, "settings") }, "Settings"),
      ),
    );
  }
  draw();
  return {
    node,
    update(next) {
      row = next;
      draw();
    },
  };
}

export async function render(root, { domain: name }) {
  let hours = 24;
  let timer = null;
  let stale = false;
  const loading = skeleton(4);
  root.append(loading);

  let view;
  try {
    view = await loadDomain(name);
  } catch (err) {
    loading.replaceWith(notice("bad", "This domain could not be loaded", err.message));
    return null;
  }
  loading.remove();
  if (!view) {
    missing(root, name);
    return null;
  }

  const { domain } = view;
  const proxied = domain.mode.type === "proxy";
  const target = proxied
    ? [domain.mode.backend_url, ...(domain.mode.backends ?? []).map((backend) => backend.url)].filter(Boolean).join(", ")
    : domain.mode.root_dir;

  const band = attackBand(name);
  const statusFacts = el("div");
  const statsNote = el("div");
  const l7Metrics = el("div.metrics");
  const l3Metrics = el("div.metrics");
  const chart = el("div.chart");
  const chartLegend = el("div");
  const chartTable = el("div");
  const topClients = el("div");
  const topPaths = el("div");
  const topRules = el("div");

  root.append(
    el(
      "header.page-header",
      el("div", el("h1", name), el("p.intro.mono", `${proxied ? "Proxied to" : "Files from"} ${target}`)),
      el("div.page-tools", segmented(String(hours), RANGES, (value) => {
        hours = Number(value);
        refresh();
      }, "Time range")),
    ),
    domain.waf?.paused
      ? notice("warn", "Protection is paused", "Requests reach the backend without WAF rules, challenges or Under Attack mode. Bans still apply.", el("a", { href: domainHref(name, "settings") }, "Resume protection"))
      : "",
    band.node,
    panel("Status", null, statusFacts),
    statsNote,
    el("div.metric-layer", el("span.layer-tag", "L7"), el("h2", "Requests to this domain")),
    l7Metrics,
    el("div.metric-layer", el("span.layer-tag", "L3/L4"), el("h2", "Packet filtering"), el("span.hint", "for the whole cluster, as packets carry no host name")),
    l3Metrics,
    panel("Requests and blocks per second", "The last 15 minutes.", chartLegend, chart, chartTable),
    el(
      "div.grid-3",
      panel("Top stopped clients", null, topClients),
      panel("Top stopped paths", null, topPaths),
      panel("Rules that stopped most", null, topRules),
    ),
  );

  async function refresh() {
    clearTimeout(timer);
    try {
      const [overview, analytics, ua, upstreams, tls, fresh] = await Promise.all([
        api.overview(hours, name),
        api.analytics(hours, name).catch(() => null),
        api.underAttack().catch(() => null),
        api.upstreams().catch(() => []),
        api.tls().catch(() => null),
        loadDomain(name).catch(() => view),
      ]);
      if (stale) return;
      view = fresh ?? view;
      band.update(ua?.domains?.find((row) => row.domain === name) ?? null);

      statusFacts.replaceChildren(facts([
        ["Protection", view.domain.waf?.paused ? pill("warn", "Paused") : pill("good", "Active")],
        ["Origin", proxied ? originHealth(name, upstreams) : pill("idle", "Static files")],
        ["SSL", sslState(tls?.domains?.find((row) => row.domain === name))],
        ["Cache", cacheRatio(view)],
        ["Protocols", ["http1", "http2", "http3"].filter((key) => view.domain.protocols[key]).map((key) => ({ http1: "HTTP/1.1", http2: "HTTP/2", http3: "HTTP/3" })[key]).join(", ")],
        ["Challenge", CHALLENGE_TYPES.find(([value]) => value === view.domain.challenge?.active_type)?.[1] ?? view.domain.challenge?.active_type ?? ""],
      ]));

      const store = overview.telemetry.store.state;
      statsNote.replaceChildren(
        store === "connected"
          ? ""
          : notice("info", "No traffic data", store === "none" ? "Connect a statistics database to see this domain's traffic." : overview.telemetry.store.error ?? "The statistics database is unreachable.", el("a", { href: "#/settings" }, "Open statistics settings")),
      );

      const summary = overview.summary;
      l7Metrics.replaceChildren(
        metric("Requests", summary ? compact(summary.total) : "–", `last ${rangeName(hours)}`),
        metric("Allowed", summary ? compact(summary.pass) : "–"),
        metric("Challenged", summary ? compact(summary.challenge) : "–"),
        metric("Blocked", summary ? compact(summary.drop + summary.fulldrop) : "–"),
        metric("Bandwidth", summary ? bytes(summary.bytes) : "–"),
      );
      const drops = overview.xdp.drops;
      l3Metrics.replaceChildren(
        metric("Packets dropped", compact(drops.packets ?? 0), `last ${rangeName(hours)}`),
        metric("Dropping now", drops.total?.length ? `${rate(drops.total.at(-1))}/s` : "–"),
        metric("Active bans", compact(overview.xdp.banned)),
      );

      if (overview.series.length > 0) {
        const series = [
          { name: "Allowed", color: ACTION_COLORS.pass, values: overview.series.map((point) => point.allowed) },
          { name: "Blocked or challenged", color: ACTION_COLORS.fulldrop, values: overview.series.map((point) => point.blocked) },
        ];
        const times = overview.series.map((point) => point.t);
        chartLegend.replaceChildren(legend(series));
        drawLines(chart, { times, series, unit: "requests per second" });
        chartTable.replaceChildren(seriesTable(times, series, "req/s"));
      } else {
        chart.replaceChildren(el("p.hint", "No traffic recorded yet."));
      }

      const top = analytics?.analytics?.top;
      const full = analytics?.telemetry?.mode === "full";
      const fallback = el("p.hint", full ? "Nothing recorded in this range." : "Needs request logs: set statistics to Full under Settings.");
      const stopped = (entries) => (entries ?? []).filter((entry) => entry.stopped > 0);
      topClients.replaceChildren(top && full ? bars(stopped(top.clients), { mono: true }) : fallback.cloneNode(true));
      topPaths.replaceChildren(top && full ? bars(stopped(top.paths), { mono: true }) : fallback.cloneNode(true));
      topRules.replaceChildren(top && full ? bars(stopped(top.rules), { mono: true }) : fallback.cloneNode(true));
    } catch (err) {
      if (!stale) statsNote.replaceChildren(notice("bad", "This page could not refresh", err.message));
    } finally {
      if (!stale) timer = setTimeout(refresh, REFRESH_MS);
    }
  }
  refresh();
  return () => {
    stale = true;
    clearTimeout(timer);
  };
}
