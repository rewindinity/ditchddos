import { api } from "../../api.js";
import { attackMap } from "../../attackmap.js";
import { ACTION_COLORS, bars, drawLines, seriesTable } from "../../charts.js";
import { el } from "../../dom.js";
import { bytes, compact, percent, rangeName } from "../../format.js";
import { ruleName } from "../../explain.js";
import { stoppedFeed } from "../../livefeed.js";
import { later } from "../../poll.js";
import { CHALLENGE_TYPES, button, confirmDialog, failure, facts, notice, panel, pill, segmented, select, skeleton, toast } from "../../ui.js";
import { sslState } from "../overview.js";
import { applySwitch, isActive, stateLabel } from "../underattack.js";
import { accessDialog } from "./accessrules.js";
import { domainHref, domainsChanged, loadDomain, missing } from "./common.js";
import { applyLevel, currentLevel, levelName, LEVEL_CHOICES } from "./level.js";
import { LONG_RANGES, change, encryptionBars, encryptionLines, metric, nodeTable, pqMetric, sourceHint, trend, wholeBuckets } from "../../stats.js";
import { t } from "../../i18n.js";
import { saveDomain } from "./impact.js";

const REFRESH_MS = 10_000;
const RANGES = LONG_RANGES;
const DURATIONS = [
  ["on", t("Until turned off")],
  ["on:900", t("For 15 minutes")],
  ["on:3600", t("For 1 hour")],
  ["on:21600", t("For 6 hours")],
];

function bucketUnit(secs) {
  if (secs >= 86_400) return t("requests per day");
  if (secs >= 3600) return t("requests per {hours} h", { hours: secs / 3600 });
  return t("requests per {minutes} min", { minutes: secs / 60 });
}

function originHealth(name, upstreams) {
  const states = upstreams.flatMap((node) =>
    (node.domains ?? []).filter((entry) => entry.domain === name).flatMap((entry) => entry.backends ?? []),
  );
  if (states.length === 0) return pill("idle", t("No traffic yet"));
  const down = states.filter((state) => !state.up || state.probe_healthy === false || state.cooling_down_secs).length;
  if (down === 0) return pill("good", t("Healthy"));
  return down === states.length ? pill("bad", t("Down")) : pill("warn", t("{down} of {total} down", { down, total: states.length }));
}

function cacheRatio(view) {
  const rows = view.cache_stats ?? [];
  const hits = rows.reduce((sum, row) => sum + row.hits, 0);
  const misses = rows.reduce((sum, row) => sum + row.misses, 0);
  if (!view.domain.optimization.cache_enabled) return t("Cache off");
  return hits + misses === 0 ? t("No requests yet") : t("{share} hits", { share: percent(hits, hits + misses) });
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
        el("h2", active ? t("Under Attack mode is on") : t("Under Attack mode is off")),
        row ? stateLabel(row) : el("p", t("The state of Under Attack mode could not be read.")),
        el("p", active
          ? t("Every visitor without a clearance is challenged, and rate limits are tighter, on this domain.")
          : t("Turning it on challenges every visitor without a clearance and tightens rate limits, on this domain alone.")),
      ),
      el(
        "div.emergency-controls",
        select(duration, DURATIONS, (value) => { duration = value; }, { "aria-label": t("How long it stays on") }),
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
          el("span.lever-track", { "aria-hidden": "true" }, el("span", t("Off")), el("span", t("On"))),
          el("span.screen-reader", t("Under Attack mode for {name}", { name })),
        ),
        el("a.button", { href: domainHref(name, "settings") }, t("Settings")),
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

// The everyday jobs of one domain, saved at once.
function quickActions(name, onChanged) {
  const node = el("section.quick-actions");

  async function change(edit, done) {
    const fresh = await loadDomain(name);
    if (!fresh) throw new Error(t("{name} is no longer configured.", { name }));
    edit(fresh.domain);
    const view = await saveDomain(name, fresh);
    toast(done);
    domainsChanged();
    onChanged(view);
    update(view);
  }

  function update(view) {
    const { waf } = view.domain;
    const level = currentLevel(waf);
    const choices = level === "custom" ? [...LEVEL_CHOICES, ["custom", t("Custom")]] : LEVEL_CHOICES;
    node.replaceChildren(
      el("h2.screen-reader", t("Quick actions")),
      el(
        "div.quick-level",
        el("div", el("strong", t("Security level")), el("span.hint", t("How strictly bots and busy clients are treated."))),
        segmented(level, choices, async (value) => {
          if (value === "custom" || value === level) return;
          try {
            if (level === "custom" && !(await confirmDialog({
              title: t("Replace your own bot and rate rules?"),
              body: t("The {level} level sets every one of them again.", { level: levelName(value) }),
              action: t("Set the level"),
              danger: false,
            }))) {
              update(view);
              return;
            }
            await change((domain) => applyLevel(domain.waf, value), t("Security level: {level}", { level: levelName(value) }));
          } catch (err) {
            failure(err);
            update(view);
          }
        }, t("Security level")),
      ),
      el(
        "div.quick-buttons",
        button(t("Allow or block a visitor"), async () => accessDialog(name), { name: "bx-user-check" }),
        button(t("Clear the cache"), async () => {
          const failed = (await api.purgeCache(name)).filter((entry) => entry.error);
          if (failed.length > 0) toast(t("Not purged on {nodes}", { nodes: failed.map((entry) => entry.node).join(", ") }), "bad");
          else toast(t("Cache cleared"));
        }, { name: "bx-trash" }),
        waf.paused
          ? button(t("Resume protection"), () => change((domain) => { domain.waf.paused = false; }, t("Protection is on again")), { name: "bx-play", kind: "primary" })
          : button(t("Pause protection"), async () => {
              const sure = await confirmDialog({
                title: t("Pause protection of {name}?", { name }),
                body: t("Requests go straight to the backend, without rules or challenges, until you resume it."),
                action: t("Pause protection"),
              });
              if (sure) await change((domain) => { domain.waf.paused = true; }, t("Protection is paused"));
            }, { name: "bx-pause" }),
        el("a.button", { href: domainHref(name, "logs") }, el("i.bx.bx-list-ul", { "aria-hidden": "true" }), t("See requests")),
      ),
    );
  }
  return { node, update };
}

export async function render(root, { domain: name }) {
  let hours = 24;
  let timer = null;
  let stale = false;
  const map = attackMap();
  const feed = stoppedFeed(name);
  const loading = skeleton(4);
  root.append(loading);

  let view;
  try {
    view = await loadDomain(name);
  } catch (err) {
    loading.replaceWith(notice("bad", t("This domain could not be loaded"), err.message));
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
  const pausedNote = el("div");
  const showPaused = (paused) => pausedNote.replaceChildren(paused
    ? notice("warn", t("Protection is paused"), t("Requests reach the backend without WAF rules, challenges or Under Attack mode. Bans still apply."))
    : "");
  showPaused(domain.waf?.paused);
  const quick = quickActions(name, (next) => {
    view = next;
    showPaused(next.domain.waf.paused);
    refresh();
  });
  quick.update(view);
  const statusFacts = el("div");
  const statsNote = el("div");
  const l7Metrics = el("div.metrics");
  const chart = el("div.chart");
  const chartLegend = el("div");
  const chartTable = el("div");
  const topClients = el("div");
  const topPaths = el("div");
  const topRules = el("div");
  const history = el("div.chart");
  const historyLegend = el("div");
  const historyHint = el("div");
  const historyTable = el("div");
  const encryption = el("div.chart");
  const encryptionLegend = el("div");
  const nodeList = el("div");
  const nodesPanel = panel(t("Nodes"), t("What each node handled for this domain in this range."), nodeList);

  root.append(
    el(
      "header.page-header",
      el("div", el("h1", name), el("p.intro.mono", proxied ? t("Proxied to {target}", { target }) : t("Files from {target}", { target }))),
      el("div.page-tools", segmented(String(hours), RANGES, (value) => {
        hours = Number(value);
        refresh();
      }, t("Time range"))),
    ),
    pausedNote,
    el("section.panel.domain-status", el("h2.screen-reader", t("Status")), statusFacts),
    el("div.status-board", band.node, quick.node),
    statsNote,
    l7Metrics,
    panel(t("Requests and blocks per second"), t("The last 15 minutes."), chartLegend, chart, chartTable),
    el(
      "div.grid-3",
      panel(t("Why requests were stopped"), null, topRules),
      panel(t("Top stopped clients"), null, topClients),
      panel(t("Top stopped paths"), null, topPaths),
    ),
    panel(t("Where requests come from"), null, map.node),
    feed.node,
    panel(t("Requests over the range"), null, historyHint, historyLegend, history, historyTable),
    panel(
      t("Encryption and post-quantum TLS"),
      t("Requests by how their connection was secured. Post-quantum TLS uses the X25519MLKEM768 key exchange, which a future quantum computer cannot break."),
      encryptionLegend,
      encryption,
    ),
    nodesPanel,
  );

  function drawHistory(data) {
    const series = wholeBuckets(data, hours);
    historyHint.replaceChildren(sourceHint(data?.source));
    if (series.length > 1) {
      const times = series.map((point) => point.t);
      const unit = bucketUnit(data.bucket_secs);
      const lines = [
        { name: t("Allowed"), color: ACTION_COLORS.pass, values: series.map((point) => point.allowed) },
        { name: t("Challenged"), color: ACTION_COLORS.challenge, values: series.map((point) => point.challenged) },
        { name: t("Blocked"), color: ACTION_COLORS.fulldrop, values: series.map((point) => point.blocked) },
      ];
      drawLines(history, { times, series: lines, unit, long: hours > 24, legend: historyLegend, group: "domain" });
      historyTable.replaceChildren(seriesTable(times, lines, t("requests")));
      const secured = encryptionLines(series);
      drawLines(encryption, { times, series: secured, unit, long: hours > 24, legend: encryptionLegend, group: "domain" });
    } else {
      historyLegend.replaceChildren();
      historyTable.replaceChildren();
      history.replaceChildren(el("p.hint", t("Not enough data in this range yet.")));
      encryptionLegend.replaceChildren();
      encryption.replaceChildren(encryptionBars(data?.summary));
    }
    const nodes = data?.nodes ?? [];
    nodesPanel.hidden = nodes.length < 2;
    nodeList.replaceChildren(nodeTable(nodes));
  }

  async function refresh() {
    timer?.();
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
        [t("Protection"), view.domain.waf?.paused ? pill("warn", t("Paused")) : pill("good", t("Active"))],
        [t("Backend server"), proxied ? originHealth(name, upstreams) : pill("idle", t("Static files"))],
        ["SSL", sslState(tls?.domains?.find((row) => row.domain === name))],
        [t("Cache"), cacheRatio(view)],
        [t("Protocols"), ["http1", "http2", "http3"].filter((key) => view.domain.protocols[key]).map((key) => ({ http1: "HTTP/1.1", http2: "HTTP/2", http3: "HTTP/3" })[key]).join(", ")],
        [t("Challenge"), CHALLENGE_TYPES.find(([value]) => value === view.domain.challenge?.active_type)?.[1] ?? view.domain.challenge?.active_type ?? ""],
      ]));

      const store = overview.telemetry.store.state;
      statsNote.replaceChildren(
        store === "connected"
          ? ""
          : notice("info", t("No traffic data"), store === "none" ? t("Connect a statistics database to see this domain's traffic.") : overview.telemetry.store.error ?? t("The statistics database is unreachable."), el("a", { href: "#/settings/statistics" }, t("Open statistics settings"))),
      );

      const summary = overview.summary;
      const previous = analytics?.analytics?.previous;
      const points = wholeBuckets(analytics?.analytics, hours);
      l7Metrics.replaceChildren(
        metric(t("Requests"), summary ? compact(summary.total) : "–", [rangeName(hours), summary && previous && change(summary.total, previous.total)], trend(points, (point) => point.allowed + point.blocked + point.challenged, ACTION_COLORS.pass)),
        metric(t("Allowed"), summary ? compact(summary.pass) : "–", null, trend(points, (point) => point.allowed, ACTION_COLORS.pass)),
        metric(t("Challenged"), summary ? compact(summary.challenge) : "–", null, trend(points, (point) => point.challenged, ACTION_COLORS.challenge)),
        metric(t("Blocked"), summary ? compact(summary.drop + summary.fulldrop) : "–", summary && previous ? change(summary.drop + summary.fulldrop, previous.drop + previous.fulldrop) : null, trend(points, (point) => point.blocked, ACTION_COLORS.fulldrop)),
        metric(t("Bandwidth"), summary ? bytes(summary.bytes) : "–", null, trend(points, (point) => point.bytes, ACTION_COLORS.pass)),
        pqMetric(summary, previous),
      );
      drawHistory(analytics?.analytics);

      if (overview.series.length > 0) {
        const series = [
          { name: t("Allowed"), color: ACTION_COLORS.pass, values: overview.series.map((point) => point.allowed) },
          { name: t("Blocked or challenged"), color: ACTION_COLORS.fulldrop, values: overview.series.map((point) => point.blocked) },
        ];
        const times = overview.series.map((point) => point.t);
        drawLines(chart, { times, series, unit: t("requests per second"), legend: chartLegend, live: true });
        chartTable.replaceChildren(seriesTable(times, series, t("req/s")));
      } else {
        chart.replaceChildren(el("p.hint", t("No traffic recorded yet.")));
      }

      const top = analytics?.analytics?.top;
      const full = analytics?.telemetry?.mode === "full";
      map.update(top?.countries ?? [], analytics?.analytics?.unlocated);
      feed.refresh(full);
      const fallback = el("p.hint", full ? t("Nothing recorded in this range.") : t("Needs request logs: set statistics to Full under Settings."));
      const stopped = (entries) => (entries ?? []).filter((entry) => entry.stopped > 0);
      topClients.replaceChildren(top && full ? bars(stopped(top.clients), { mono: true }) : fallback.cloneNode(true));
      topPaths.replaceChildren(top && full ? bars(stopped(top.paths), { mono: true }) : fallback.cloneNode(true));
      topRules.replaceChildren(top && full ? bars(stopped(top.rules), { label: (entry) => ruleName(entry.key) }) : fallback.cloneNode(true));
    } catch (err) {
      if (!stale) statsNote.replaceChildren(notice("bad", t("This page could not refresh"), err.message));
    } finally {
      if (!stale) timer = later(refresh, REFRESH_MS);
    }
  }
  refresh();
  return () => {
    stale = true;
    timer?.();
  };
}
