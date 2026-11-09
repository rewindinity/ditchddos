import { api } from "../api.js";
import {
  ACTION_COLORS,
  drawFlow,
  drawLines,
  legend,
  seriesTable,
} from "../charts.js";
import { clear, el } from "../dom.js";
import { ago, bytes, compact, count, dateTime, duration, rangeName } from "../format.js";
import {
  CHALLENGE_TYPES,
  button,
  empty,
  field,
  header,
  notice,
  numberInput,
  section,
  segmented,
  select,
  statusDot,
  table,
  toast,
  toggle,
} from "../ui.js";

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

const UA_CHOICES = [
  ["auto", "Automatic"],
  ["on:900", "On for 15 min"],
  ["on:3600", "On for 1 hour"],
  ["on:21600", "On for 6 hours"],
  ["on", "On until turned off"],
  ["off:3600", "Off (hold auto 1 hour)"],
  ["off", "Off until changed"],
];

function parseUaChoice(choice) {
  const [mode, secs] = choice.split(":");
  return secs ? { mode, for_secs: Number(secs) } : { mode };
}

function uaStatusCell(row, now) {
  if (row.active) {
    const how = row.active.source === "auto" ? "Auto" : "Manual";
    const left = row.active.until && row.active.until > now
      ? ` (${duration(row.active.until - now)} left)`
      : "";
    return statusDot("bad", `Under Attack · ${how}${left}`);
  }
  if (row.auto_suppressed && row.auto_suppressed > now) {
    return statusDot("warn", `Off (auto held ${duration(row.auto_suppressed - now)})`);
  }
  return statusDot("good", row.auto ? "Normal (auto ready)" : "Normal (manual only)");
}

function underAttackSection() {
  const box = el("div");
  let ua = null;

  async function applySwitch(domain, choice) {
    const req = parseUaChoice(choice);
    ua = domain
      ? await api.switchDomainUnderAttack(domain, req)
      : await api.switchUnderAttack(req);
    window.dispatchEvent(new CustomEvent("under-attack-changed"));
    toast(`Updated Under Attack mode for ${domain ?? "every domain"}`);
    draw();
  }

  function draw() {
    if (!ua) return;
    const now = ua.now ?? Math.floor(Date.now() / 1000);
    const globalState = ua.global
      ? statusDot("bad", `Global manual ${ua.global.mode.toUpperCase()}${ua.global.until ? ` (${duration(Math.max(0, ua.global.until - now))} left)` : ""}`)
      : statusDot("good", "Following per-domain / automatic state");

    const globalPicker = select(
      ua.global ? ua.global.mode : "auto",
      [["", "Switch every domain…"], ...UA_CHOICES],
      (val) => {
        if (val) applySwitch(null, val);
      },
      { "aria-label": "Under Attack mode for every domain" },
    );

    const domainTable = (ua.domains ?? []).length === 0
      ? empty("No domains configured")
      : table(
          [
            { title: "Domain", cell: (d) => el("strong", d.domain) },
            { title: "State", cell: (d) => uaStatusCell(d, now) },
            { title: "Trigger", cell: (d) => d.active?.trigger ?? el("span.hint", "None") },
            {
              title: "Switch",
              cell: (d) =>
                select(
                  "",
                  [["", "Change…"], ...UA_CHOICES],
                  (val) => {
                    if (val) applySwitch(d.domain, val);
                  },
                  { "aria-label": `Switch Under Attack for ${d.domain}` },
                ),
            },
          ],
          ua.domains,
          { rowKey: (d) => d.domain },
        );

    const draft = structuredClone(ua.settings ?? {});
    const settingsBlock = el(
      "details.ua-settings",
      el("summary", "Automatic activation & tightening settings"),
      el(
        "div.toggle-list",
        toggle(Boolean(draft.auto), (v) => { draft.auto = v; }, "Activate automatically when an L7 attack is detected"),
        toggle(Boolean(draft.auto_on_l3), (v) => { draft.auto_on_l3 = v; }, "Also activate on L3 packet floods"),
        toggle(Boolean(draft.cluster_wide), (v) => { draft.cluster_wide = v; }, "Activate across the whole cluster when any node detects an attack"),
        toggle(Boolean(draft.synproxy), (v) => { draft.synproxy = v; }, "Turn XDP SYN proxy on while Under Attack is active"),
      ),
      el(
        "div.field-grid",
        field("Challenge served", select(draft.challenge ?? "js_pow", CHALLENGE_TYPES, (v) => { draft.challenge = v; })),
        field("Minimum active time (s)", numberInput(draft.min_active_secs ?? 300, (v) => { draft.min_active_secs = v; })),
        field("Cooldown after attack (s)", numberInput(draft.cooldown_secs ?? 120, (v) => { draft.cooldown_secs = v; })),
        field("Rate limit divisor", numberInput(draft.rate_limit_divisor ?? 2, (v) => { draft.rate_limit_divisor = Math.max(1, v); }, { min: 1 })),
        field("Max connections per IP", numberInput(draft.max_connections_per_ip ?? 32, (v) => { draft.max_connections_per_ip = v; })),
        field("Cache anonymous HTML (s)", numberInput(draft.cache_anonymous_html_secs ?? 0, (v) => { draft.cache_anonymous_html_secs = v; })),
      ),
      button("Save Under Attack settings", async () => {
        ua = await api.saveUnderAttackSettings(draft);
        window.dispatchEvent(new CustomEvent("under-attack-changed"));
        toast("Saved Under Attack settings");
        draw();
      }, { kind: "primary", name: "bx-save" }),
    );

    const history = ua.history ?? [];
    const historyBlock = history.length === 0
      ? null
      : el(
          "div",
          el("h3.subhead", "Recent activations"),
          table(
            [
              { title: "Domain", cell: (h) => el("strong", h.domain) },
              { title: "Source", cell: (h) => h.source },
              { title: "Trigger", cell: (h) => h.trigger ?? "" },
              { title: "Started", cell: (h) => dateTime(h.started_at) },
              { title: "Ended", cell: (h) => (h.ended_at ? dateTime(h.ended_at) : statusDot("bad", "Active")) },
            ],
            history,
          ),
        );

    clear(box).append(
      section(
        "Under Attack mode",
        "Challenges visitors without a clearance cookie, tightens rate and connection limits, turns the XDP SYN proxy on, and widens stale caching.",
        el("div.table-tools", globalState, el("div.table-tools-end", globalPicker)),
        domainTable,
        settingsBlock,
        historyBlock,
      ),
    );
  }

  return {
    node: box,
    update: (next) => {
      ua = next;
      draw();
    },
  };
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
  const uaBox = underAttackSection();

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
