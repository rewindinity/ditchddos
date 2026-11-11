import { api } from "../api.js";
import { ACTION_COLORS, drawFlow, drawLines, legend, seriesTable, sparkline } from "../charts.js";
import { clear, el, icon } from "../dom.js";
import { ago, bytes, compact, count, rangeName, rate } from "../format.js";
import {
  button,
  empty,
  failure,
  header,
  notice,
  panel,
  pill,
  searchInput,
  segmented,
  select,
  skeleton,
  statusDot,
  table,
  toggle,
} from "../ui.js";
import { domainHref } from "./domain/common.js";
import { applySwitch, isActive, settingsDialog, switchPicker } from "./underattack.js";

const REFRESH_MS = 10_000;
const RANGES = [
  ["1", "1 hour"],
  ["6", "6 hours"],
  ["24", "24 hours"],
  ["168", "7 days"],
];
const DURATIONS = [
  ["on", "Until turned off"],
  ["on:900", "For 15 minutes"],
  ["on:3600", "For 1 hour"],
  ["on:21600", "For 6 hours"],
];
const DAY = 86_400;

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

function metric(label, value, note) {
  return el("div.metric", el("span.metric-label", label), el("span.metric-value", value), note && el("span.metric-note", note));
}

export function sslState(row) {
  const held = row?.held;
  if (!row) return pill("idle", "Unknown");
  if (!held) return row.source === "acme" ? pill("warn", "Not issued yet") : pill("bad", "No certificate");
  const days = Math.floor((held.expires_at - Date.now() / 1000) / DAY);
  if (days < 0) return pill("bad", "Expired");
  if (days < 14) return pill("warn", `${days} days left`);
  return pill("good", "Valid");
}

// Turning off sends the domain back to automatic, unless the detector turned it on: then
// automatic is held off for an hour, or it would turn straight back on.
function domainSwitch(row, onChanged) {
  const control = toggle(isActive(row), async (on) => {
    const input = control.querySelector("input");
    input.disabled = true;
    try {
      const choice = on ? "on" : row.active?.source === "auto" ? "off:3600" : "auto";
      onChanged(await applySwitch(row.domain, choice));
    } catch (err) {
      failure(err);
      input.checked = !on;
    } finally {
      input.disabled = false;
    }
  }, `Under Attack mode for ${row.domain}`, null, { hideLabel: true });
  return control;
}

function emergencyBand(onChanged) {
  const node = el("section.emergency", { "aria-labelledby": "emergency-title" });
  let duration = "on";
  let view = null;

  function draw() {
    if (!view) {
      node.replaceChildren(skeleton(2));
      return;
    }
    const rows = view.domains ?? [];
    const active = rows.filter(isActive);
    const globalOn = view.global?.mode === "on";
    node.classList.toggle("engaged", active.length > 0);

    const title = active.length === 0
      ? "Normal protection"
      : globalOn
        ? "Under Attack on every domain"
        : `Under Attack on ${active.length === 1 ? active[0].domain : `${active.length} domains`}`;
    const automatic = view.settings?.auto ? "Turns on automatically when the detector opens an incident." : "Automatic activation is off.";
    const text = active.length === 0
      ? `Challenges only what your rules challenge. ${automatic}`
      : "Every visitor without a clearance is challenged, and rate limits are tighter until it turns off.";

    const lever = el("input", {
      type: "checkbox",
      role: "switch",
      checked: globalOn,
      "aria-label": "Under Attack mode for every domain",
      onchange: async (event) => {
        const on = event.target.checked;
        event.target.disabled = true;
        try {
          view = await applySwitch(null, on ? duration : "auto");
          onChanged(view);
          draw();
        } catch (err) {
          failure(err);
          event.target.checked = !on;
        } finally {
          event.target.disabled = false;
        }
      },
    });

    node.replaceChildren(
      el(
        "div.emergency-state",
        el("h2", { id: "emergency-title" }, title),
        el("p", text),
        view.global && globalOn && el("p", view.global.until ? `The switch for every domain lasts until ${new Date(view.global.until * 1000).toLocaleTimeString("en-GB")}.` : "The switch for every domain stays on until turned off."),
      ),
      el(
        "div.emergency-controls",
        select(duration, DURATIONS, (value) => { duration = value; }, { "aria-label": "How long it stays on" }),
        el(
          "label.lever",
          lever,
          el("span.lever-track", { "aria-hidden": "true" }, el("span", "Off"), el("span", "On")),
          el("span.screen-reader", "Under Attack mode for every domain"),
        ),
        button("", () => settingsDialog(view, (next) => {
          view = next;
          onChanged(next);
          draw();
        }), { name: "bx-slider-alt", title: "Under Attack settings" }),
      ),
    );
  }

  draw();
  return {
    node,
    update(next) {
      view = next;
      draw();
    },
  };
}

function domainMatrix() {
  const node = el("div");
  let filter = "";
  const state = { domains: [], ua: null, traffic: new Map(), tls: new Map() };

  function rows() {
    const uaRows = new Map((state.ua?.domains ?? []).map((row) => [row.domain, row]));
    return state.domains
      .map(({ domain }) => ({
        name: domain.domain,
        domain,
        ua: uaRows.get(domain.domain),
        series: state.traffic.get(domain.domain),
        tls: state.tls.get(domain.domain),
      }))
      .filter((row) => row.name.toLowerCase().includes(filter.toLowerCase()));
  }

  function draw() {
    const list = rows();
    node.replaceChildren(
      el(
        "div.table-tools",
        searchInput(filter, (value) => {
          filter = value;
          drawTable();
        }, "Find a domain"),
        el("div.table-tools-end", el("a.button", { href: "#/domains" }, icon("bx-list-ul"), "All domains")),
      ),
      tableHolder,
    );
    drawTable(list);
  }

  const tableHolder = el("div");
  function drawTable(list = rows()) {
    if (state.domains.length === 0) {
      tableHolder.replaceChildren(empty("No domains yet", "Add the first one to start protecting it.", el("a.button.button-primary", { href: "#/domains/new" }, "Add domain")));
      return;
    }
    tableHolder.replaceChildren(
      list.length === 0
        ? empty("No domain matches", "Try another part of its name.")
        : table(
            [
              {
                title: "Domain",
                cell: (row) => el(
                  "div.domain-cell",
                  el("a.row-link", { href: domainHref(row.name) }, row.name),
                  el("span.hint", row.domain.mode.type === "proxy" ? "Reverse proxy" : "Static files"),
                ),
              },
              {
                title: "Status",
                cell: (row) => row.domain.waf?.paused
                  ? pill("warn", "Paused")
                  : row.ua && isActive(row.ua)
                    ? pill("bad", "Under Attack")
                    : pill("good", "Protected"),
              },
              {
                title: "Traffic, 15 min",
                cell: (row) => {
                  if (!row.series || row.series.length === 0) return el("span.hint", "No data");
                  const totals = row.series.map((point) => point.allowed + point.blocked);
                  const last = row.series.at(-1);
                  return el(
                    "div.domain-cell",
                    sparkline(totals, ACTION_COLORS.pass, `${row.name}: requests per second over 15 minutes`),
                    el("span.hint", `${rate(last.allowed + last.blocked)} req/s, ${rate(last.blocked)} stopped`),
                  );
                },
              },
              { title: "SSL", cell: (row) => sslState(row.tls) },
              {
                title: "Under Attack",
                cell: (row) => row.ua
                  ? el("div.ua-cell", domainSwitch(row.ua, (next) => {
                      state.ua = next;
                      drawTable();
                    }), switchPicker(row.name, (next) => {
                      state.ua = next;
                      drawTable();
                    }))
                  : el("span.hint", "Unknown"),
              },
            ],
            list,
            { rowKey: (row) => row.name },
          ),
    );
    tableHolder.querySelector(".table-frame")?.classList.add("table-sticky");
  }

  return {
    node,
    draw,
    update(next) {
      Object.assign(state, next);
      if (!node.firstChild) draw();
      else drawTable();
    },
  };
}

export function render(root) {
  let hours = 24;
  let timer = null;
  let latest = null;
  let stale = false;

  const statsNote = el("div");
  const l7Metrics = el("div.metrics");
  const l3Metrics = el("div.metrics");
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
  const matrix = domainMatrix();
  const band = emergencyBand((view) => matrix.update({ ua: view }));

  root.append(
    header(
      "Overview",
      "Traffic and mitigation across every domain this cluster protects.",
      segmented(String(hours), RANGES, (value) => {
        hours = Number(value);
        refresh();
      }, "Time range"),
    ),
    band.node,
    statsNote,
    el("div.metric-layer", el("span.layer-tag", "L7"), el("h2", "HTTP and HTTPS")),
    l7Metrics,
    el("div.metric-layer", el("span.layer-tag", "L3/L4"), el("h2", "XDP packet filtering")),
    l3Metrics,
    panel("Domains", "Click a domain to manage it. The switch turns Under Attack mode on for that domain alone.", matrix.node),
    el("section.panel.hero", lead, flow, flowFoot),
    el(
      "div.charts",
      el("section", el("h2", "Requests per second"), l7Legend, l7, l7Table),
      el("section", el("h2", "Packets dropped per second at L3"), l3, l3Table),
    ),
    el(
      "div.overview-status",
      el("section", el("h2", "Services"), services),
      el("section", el("h2", "Nodes"), nodes),
    ),
  );

  function drawMetrics(data) {
    const summary = data.summary;
    const blocked = summary ? summary.drop + summary.fulldrop : 0;
    l7Metrics.replaceChildren(
      metric("Requests", summary ? compact(summary.total) : "–", `last ${rangeName(hours)}`),
      metric("Allowed", summary ? compact(summary.pass) : "–"),
      metric("Challenged", summary ? compact(summary.challenge) : "–"),
      metric("Blocked", summary ? compact(blocked) : "–", summary && summary.fulldrop > 0 ? `${compact(summary.fulldrop)} also banned` : null),
      metric("Bandwidth", summary ? bytes(summary.bytes) : "–"),
    );
    const drops = data.xdp.drops;
    const now = drops.total?.length ? drops.total.at(-1) : null;
    l3Metrics.replaceChildren(
      metric("Packets dropped", compact(data.xdp.drops.packets ?? 0), `last ${rangeName(hours)}`),
      metric("Dropping now", now === null ? "–" : `${rate(now)}/s`),
      metric("Active bans", compact(data.xdp.banned)),
      metric("XDP", data.xdp.enforced ? "Enforcing" : data.xdp.active ? "Loaded" : "Off", data.xdp.enforced ? "attached to an interface" : "bans enforced at L7"),
    );
  }

  function drawTraffic() {
    const data = latest;
    if (!data) return;
    drawPackets(data);
    const summary = data.summary;
    if (!summary) {
      flow.replaceChildren();
      lead.textContent = "Traffic appears here once statistics are recorded.";
      flowFoot.textContent = "";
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
          el("a.button", { href: "#/xdp" }, "Open XDP filtering"),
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
    const settingsLink = el("a", { href: "#/settings" }, "Open statistics settings");
    if (store.state === "none" || !configured) {
      statsNote.replaceChildren(
        notice("info", "No traffic data yet", "Connect a PostgreSQL database and turn statistics on to see traffic here.", settingsLink),
      );
    } else if (store.state === "unreachable") {
      statsNote.replaceChildren(notice("bad", "The statistics database is unreachable", store.error, null));
    } else if (mode === "off") {
      statsNote.replaceChildren(notice("info", "Statistics are off", "This shows what was recorded before they were turned off.", settingsLink));
    } else {
      clear(statsNote);
    }
  }

  async function refresh() {
    clearTimeout(timer);
    root.classList.toggle("refreshing", latest !== null);
    try {
      const [overviewData, uaData, domainList, traffic, tls] = await Promise.all([
        api.overview(hours),
        api.underAttack().catch(() => null),
        api.domains().catch(() => []),
        api.trafficByDomain().catch(() => null),
        api.tls().catch(() => null),
      ]);
      latest = overviewData;
      if (stale) return;
      if (uaData) band.update(uaData);
      matrix.update({
        domains: domainList,
        ua: uaData,
        traffic: new Map((traffic?.domains ?? []).map((entry) => [entry.domain, entry.series])),
        tls: new Map((tls?.domains ?? []).map((row) => [row.domain, row])),
      });
      drawStatsNote(latest.telemetry);
      drawMetrics(latest);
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

