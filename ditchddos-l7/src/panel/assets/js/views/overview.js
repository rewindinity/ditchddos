import { api } from "../api.js";
import { attackMap } from "../attackmap.js";
import { ACTION_COLORS, bars, drawDefence, drawLines, seriesTable, sparkline } from "../charts.js";
import { clear, el, icon } from "../dom.js";
import { ago, bytes, clock, compact, inRange, percent, rangeName, rate } from "../format.js";
import { ruleName } from "../explain.js";
import { stoppedFeed } from "../livefeed.js";
import { later } from "../poll.js";
import { metric, pqMetric } from "../stats.js";
import {
  button,
  empty,
  failure,
  fold,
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
import { t, tn } from "../i18n.js";

const REFRESH_MS = 10_000;
const ORIGINS_MS = 60_000;
const RANGES = [
  ["1", t("1 hour")],
  ["6", t("6 hours")],
  ["24", t("24 hours")],
  ["168", t("7 days")],
  ["720", t("30 days")],
];
const DURATIONS = [
  ["on", t("Until turned off")],
  ["on:900", t("For 15 minutes")],
  ["on:3600", t("For 1 hour")],
  ["on:21600", t("For 6 hours")],
];
const DAY = 86_400;

function nodeRows(data) {
  const rows = data.nodes.map((node) => ({
    name: node.node_id ?? node.url,
    url: node.url,
    state: node.error
      ? statusDot("bad", t("Not syncing"))
      : node.in_sync
        ? statusDot("good", t("In sync"))
        : statusDot("warn", t("Out of sync")),
    xdp: node.xdp_active,
    seen: ago(node.last_success_unix_secs),
    detail: node.error ?? node.warnings.join("; "),
  }));
  if (data.local_node) {
    rows.unshift({
      name: data.local_node,
      url: t("This process"),
      state: statusDot("good", t("Running")),
      xdp: data.xdp.active,
      seen: t("just now"),
      detail: "",
    });
  }
  return rows;
}

function storeStatus(telemetry) {
  if (telemetry.store.state === "connected") return statusDot("good", t("Connected"));
  if (telemetry.store.state === "none") return statusDot("idle", t("Not configured"));
  return statusDot("bad", t("Unreachable"));
}

function xdpStatus(xdp) {
  if (xdp.active && xdp.stale_maps) return statusDot("warn", t("The filter was reloaded; restart ditchddos so L7 uses its new maps"));
  if (xdp.enforced) return statusDot("good", xdp.interfaces?.length ? t("Dropping packets on {attached}", { attached: xdp.interfaces.join(", ") }) : t("Dropping packets"));
  if (xdp.active) return statusDot("warn", t("No interface attached, bans enforced at L7 only"));
  return statusDot("idle", t("Not attached"));
}

export function sslState(row) {
  const held = row?.held;
  if (!row) return pill("idle", t("Unknown"));
  if (!held) return row.source === "acme" ? pill("warn", t("Not issued yet")) : pill("bad", t("No certificate"));
  const days = Math.floor((held.expires_at - Date.now() / 1000) / DAY);
  if (days < 0) return pill("bad", t("Expired"));
  if (days < 14) return pill("warn", tn(days, "{n} day left", "{n} days left"));
  return pill("good", t("Valid"));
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
  }, t("Under Attack mode for {domain}", { domain: row.domain }), null, { hideLabel: true });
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
      ? t("Under Attack mode is off")
      : globalOn
        ? t("Under Attack on every domain")
        : active.length === 1
          ? t("Under Attack on {domain}", { domain: active[0].domain })
          : tn(active.length, "Under Attack on {n} domain", "Under Attack on {n} domains");
    const automatic = view.settings?.auto ? t("Turns on automatically when the detector opens an incident.") : t("Automatic activation is off.");
    const text = active.length === 0
      ? t("Turn it on when a site is slow or flooded: every new visitor then has to pass a short check. {automatic}", { automatic })
      : t("Every visitor without a clearance is challenged, and rate limits are tighter until it turns off.");

    const lever = el("input", {
      type: "checkbox",
      role: "switch",
      checked: globalOn,
      "aria-label": t("Under Attack mode for every domain"),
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
        view.global && globalOn && el("p", view.global.until ? t("The switch for every domain lasts until {time}.", { time: clock(view.global.until) }) : t("The switch for every domain stays on until turned off.")),
      ),
      el(
        "div.emergency-controls",
        select(duration, DURATIONS, (value) => { duration = value; }, { "aria-label": t("How long it stays on") }),
        el(
          "label.lever",
          lever,
          el("span.lever-track", { "aria-hidden": "true" }, el("span", t("Off")), el("span", t("On"))),
          el("span.screen-reader", t("Under Attack mode for every domain")),
        ),
        button("", () => settingsDialog(view, (next) => {
          view = next;
          onChanged(next);
          draw();
        }), { name: "bx-slider-alt", title: t("Under Attack settings") }),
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
        }, t("Find a domain")),
        el("div.table-tools-end", el("a.button", { href: "#/domains" }, icon("bx-list-ul"), t("All domains"))),
      ),
      tableHolder,
    );
    drawTable(list);
  }

  const tableHolder = el("div");
  function drawTable(list = rows()) {
    if (state.domains.length === 0) {
      tableHolder.replaceChildren(empty(t("No domains yet"), t("Add the first one to start protecting it."), el("a.button.button-primary", { href: "#/domains/new" }, t("Add domain"))));
      return;
    }
    tableHolder.replaceChildren(
      list.length === 0
        ? empty(t("No domain matches"), t("Try another part of its name."))
        : table(
            [
              {
                title: t("Domain"),
                cell: (row) => el(
                  "div.domain-cell",
                  el("a.row-link", { href: domainHref(row.name) }, row.name),
                  el("span.hint", row.domain.mode.type === "proxy" ? t("Reverse proxy") : t("Static files")),
                ),
              },
              {
                title: t("Status"),
                card: "bare",
                cell: (row) => row.domain.waf?.paused
                  ? pill("warn", t("Paused"))
                  : row.ua && isActive(row.ua)
                    ? pill("bad", t("Under Attack"))
                    : pill("good", t("Protected")),
              },
              {
                title: t("Traffic, 15 min"),
                cell: (row) => {
                  if (!row.series || row.series.length === 0) return el("span.hint", t("No data"));
                  const totals = row.series.map((point) => point.allowed + point.blocked);
                  const last = row.series.at(-1);
                  return el(
                    "div.domain-cell",
                    sparkline(totals, ACTION_COLORS.pass, t("{name}: requests per second over 15 minutes", { name: row.name })),
                    el("span.hint", t("{rate} req/s, {stopped} stopped", { rate: rate(last.allowed + last.blocked), stopped: rate(last.blocked) })),
                  );
                },
              },
              { title: "SSL", card: "inline", cell: (row) => sslState(row.tls) },
              {
                title: t("Under Attack"),
                cell: (row) => row.ua
                  ? el("div.ua-cell", domainSwitch(row.ua, (next) => {
                      state.ua = next;
                      drawTable();
                    }), el("div.expert-only", switchPicker(row.name, (next) => {
                      state.ua = next;
                      drawTable();
                    })))
                  : el("span.hint", t("Unknown")),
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

// From the statistics database when it answers, else from this node's handshakes since it started.
function postQuantum(data) {
  if (data.summary) return pqMetric(data.summary);
  const handshakes = data.tls_handshakes;
  if (!handshakes?.total) return metric(t("Post-quantum TLS"), "–", handshakes?.post_quantum_active === false ? t("turned off on this node") : null);
  return metric(t("Post-quantum TLS"), percent(handshakes.post_quantum, handshakes.total), t("of TLS handshakes on this node since it started"));
}

// What an administrator should look at, worst first: [kind, title, what it means, address, button,
// address of its own setting].
function problems({ overview, domains, tls, upstreams }) {
  const found = [];
  const add = (kind, title, body, href, action = t("Open"), setting = null) => found.push([kind, title, body, href, action, setting]);
  const { xdp, telemetry, blocked_share: share } = overview;

  if (telemetry.store.state === "unreachable") {
    add("bad", t("The statistics database is unreachable"), telemetry.store.error ?? "", "#/settings/statistics");
  }
  for (const node of overview.nodes) {
    if (node.error) add("bad", t("{node} is not syncing", { node: node.node_id ?? node.url }), node.error, "#/clusters");
  }
  for (const { domain } of domains) {
    const name = domain.domain;
    if (domain.mode.type === "proxy") {
      const backends = upstreams
        .flatMap((node) => node.domains ?? [])
        .filter((entry) => entry.domain === name)
        .flatMap((entry) => entry.backends ?? []);
      const down = backends.filter((state) => !state.up || state.probe_healthy === false || state.cooling_down_secs).length;
      if (down > 0) {
        add(
          down === backends.length ? "bad" : "warn",
          t("The server behind {name} does not answer", { name }),
          t("Visitors see an error page. Check that it runs and that its address is right."),
          domainHref(name, "endpoint"),
          t("Check address"),
        );
      }
    }
    const row = tls?.get(name);
    if (row && domain.tls.mode !== "none") {
      const days = row.held ? Math.floor((row.held.expires_at - Date.now() / 1000) / DAY) : null;
      if (days === null) add("warn", t("{name} has no certificate yet", { name }), t("Point its DNS at this server, or upload a certificate."), domainHref(name, "ssl"));
      else if (days < 0) add("bad", t("The certificate of {name} has expired", { name }), t("Browsers warn every visitor until it is renewed."), domainHref(name, "ssl"));
      else if (days < 14) add("warn", tn(days, "The certificate of {name} expires in {n} day", "The certificate of {name} expires in {n} days", { name }), "", domainHref(name, "ssl"));
    }
    if (domain.waf?.paused) {
      add("warn", t("Protection of {name} is paused", { name }), t("Requests reach the backend without rules or challenges."), domainHref(name, "settings"), t("Resume"));
    }
  }
  if (xdp.active && xdp.stale_maps) add("warn", t("Restart ditchddos"), t("The filter was reloaded; restart ditchddos so L7 uses its new maps"), "#/xdp/status");
  else if (xdp.active && !xdp.enforced) add("warn", t("The network firewall is not attached"), t("It runs on no network interface, so floods of packets reach the server."), "#/xdp/status");
  if (share?.exceeded) {
    add(
      "warn",
      t("{percent}% of requests were blocked {range}", { percent: share.percent, range: inRange(share.hours) }),
      t("{blocked} of {total} requests. This is either an attack or a rule that is too strict.", { blocked: compact(share.blocked), total: compact(share.total) }),
      "#/analytics",
      t("See why"),
      "#/notifications/blocked",
    );
  }
  return found.sort((a, b) => (a[0] === b[0] ? 0 : a[0] === "bad" ? -1 : 1));
}

// One answer to "is everything all right?", with what to do when it is not.
function healthCard() {
  const node = el("section.health", { "aria-live": "polite" }, skeleton(2));
  let shown = "";
  return {
    node,
    update(data) {
      const found = problems(data);
      const worst = found.some(([kind]) => kind === "bad") ? "bad" : found.length > 0 ? "warn" : "good";
      const line = tn(data.domains.length, "{n} domain", "{n} domains");
      // The page refreshes on a timer; an unchanged card keeps the focus of its links.
      const key = JSON.stringify([found, line]);
      if (key === shown) return;
      shown = key;
      node.dataset.kind = worst;
      node.replaceChildren(
        el(
          "div.health-head",
          icon({ good: "bxs-check-circle", warn: "bxs-error", bad: "bxs-error-circle" }[worst]),
          el(
            "div",
            el("h2", found.length === 0 ? t("Everything is working") : tn(found.length, "{n} thing needs your attention", "{n} things need your attention")),
            el("p.hint", line),
          ),
        ),
        ...(found.length === 0 ? [] : [el(
          "ul.health-list",
          found.map(([kind, title, body, href, action, setting]) => el(
            "li",
            { "data-kind": kind },
            icon(kind === "bad" ? "bx-error-circle" : "bx-error"),
            el("div", el("strong", title), body && el("span.hint", body), setting && el("a.hint", { href: setting }, t("Change or turn off this notice"))),
            el("a.button.button-small", { href }, action),
          )),
        )]),
      );
    },
  };
}

const CHECKLIST_HIDDEN = "ditch-checklist-hidden";

// The steps that take a new installation to full protection, each ticked from live state. Steps
// whose state this user cannot read are left out.
// A browser that refuses storage shows the checklist again on the next visit.
let checklistHidden = false;
try {
  checklistHidden = localStorage.getItem(CHECKLIST_HIDDEN) === "1";
} catch {
  // Shown.
}

function hideChecklist() {
  checklistHidden = true;
  try {
    localStorage.setItem(CHECKLIST_HIDDEN, "1");
  } catch {
    // Hidden until the page is loaded again.
  }
}

function gettingStarted() {
  const node = el("section.panel.checklist");
  let notificationChannels = null;
  let account = null;
  let backups = null;
  api.notifications()
    .then((view) => {
      notificationChannels = Object.values(view).filter(Array.isArray).reduce((sum, list) => sum + list.length, 0);
    })
    .catch(() => {});
  api.account().then((view) => { account = view; }).catch(() => {});
  api.restorePoints().then((view) => { backups = view; }).catch(() => {});

  function update({ domains, tls, overview }) {
    if (checklistHidden) {
      node.hidden = true;
      return;
    }
    const names = domains.map(({ domain }) => domain.domain);
    const steps = [
      [names.length > 0, t("Add a domain"), t("Point it at your backend. It starts with the Medium security level."), "#/domains/new"],
      tls && names.length > 0
        ? [names.every((name) => tls.get(name)?.held), t("Get certificates"), t("Point each domain's DNS at this node; Let's Encrypt then issues its certificate on its own."), "#/certificates"]
        : null,
      typeof account?.totp_enabled === "boolean"
        ? [account.totp_enabled || (account.passkeys ?? []).length > 0, t("Protect your sign-in"), t("Add a second factor, so a stolen password is not enough."), "#/account"]
        : null,
      backups ? [backups.schedule.every_hours > 0 || backups.points.length > 0, t("Turn on automatic backups"), t("A restore point every day lets you undo any change."), "#/backup"] : null,
      [Boolean(overview.telemetry.database_configured && overview.telemetry.mode !== "off"), t("Turn on statistics"), t("Connect PostgreSQL to see traffic, attacks and request logs."), "#/settings/statistics"],
      [Boolean(overview.xdp.enforced), t("Attach the network firewall"), t("Attach XDP on each node, so floods are dropped before they reach the WAF."), "#/xdp/status"],
      notificationChannels === null
        ? null
        : [notificationChannels > 0, t("Get notified of attacks"), t("Discord, ntfy or email when an attack starts and ends."), "#/notifications"],
    ].filter(Boolean);
    const left = steps.filter(([finished]) => !finished);
    node.hidden = left.length === 0;
    node.replaceChildren(
      el(
        "div.checklist-head",
        el("div", el("h2", t("Getting started")), el("p.hint", t("{done} of {total} done", { done: steps.length - left.length, total: steps.length }))),
        button(t("Hide"), () => {
          hideChecklist();
          node.hidden = true;
        }, { kind: "quiet" }),
      ),
      el(
        "ul.checklist-steps",
        left.map(([, title, hint, href]) => el(
          "li",
          el("a", { href }, el("strong", title, icon("bx-chevron-right")), el("span.hint", hint)),
        )),
      ),
    );
  }

  return { node, update };
}

export function render(root) {
  let hours = 24;
  let timer = null;
  let latest = null;
  let stale = false;

  const statsNote = el("div");
  const l3Metrics = el("div.metrics");
  const moreMetrics = el("div.metrics");
  const lead = el("h2.flow-lead");
  const flow = el("div.flow");
  const flowFoot = el("p.flow-foot");
  const l7 = el("div.chart");
  const l7Legend = el("div");
  const l3Legend = el("div");
  const clients = el("div");
  const map = attackMap();
  const rules = el("div");
  const feed = stoppedFeed();
  const mapNote = el("div");
  let originsAt = 0;
  const l7Table = el("div");
  const l3 = el("div.chart");
  const l3Table = el("div");
  const services = el("dl.services");
  const nodes = el("div");
  const matrix = domainMatrix();
  const band = emergencyBand((view) => matrix.update({ ua: view }));
  const checklist = gettingStarted();
  const health = healthCard();

  root.append(
    header(
      t("Overview"),
      t("Traffic and mitigation across every domain this cluster protects."),
      segmented(String(hours), RANGES, (value) => {
        hours = Number(value);
        originsAt = 0;
        refresh();
      }, t("Time range")),
    ),
    el("div.status-board", health.node, band.node),
    checklist.node,
    statsNote,
    el("section.panel.hero", el("div.flow-head", lead, flowFoot), flow),
    el(
      "div.charts",
      el("section", el("h2", t("Requests per second")), l7Legend, l7, l7Table),
      el("section", el("h2", t("Packets dropped per second at L3")), l3Legend, l3, l3Table),
    ),
    panel(t("Domains"), t("Click a domain to manage it. The switch turns Under Attack mode on for that domain alone."), matrix.node),
    panel(t("Where requests come from"), null, mapNote, map.node),
    el(
      "div.grid-feed",
      feed.node,
      el("div.panel-stack", panel(t("Why requests were stopped"), null, rules), panel(t("Top stopped clients"), null, clients)),
    ),
    fold(
      t("Technical details"),
      t("Bandwidth, packet counters, services and nodes."),
      moreMetrics,
      el("div.metric-layer", el("span.layer-tag", "L3/L4"), el("h2", t("Network firewall"))),
      l3Metrics,
      el(
        "div.overview-status",
        el("section", el("h2", t("Services")), services),
        el("section", el("h2", t("Nodes")), nodes),
      ),
    ),
  );

  function drawMetrics(data) {
    const summary = data.summary;
    moreMetrics.replaceChildren(
      metric(t("Bandwidth"), summary ? bytes(summary.bytes) : "–", rangeName(hours)),
      postQuantum(data),
    );
    const drops = data.xdp.drops;
    const now = drops.total?.length ? drops.total.at(-1) : null;
    l3Metrics.replaceChildren(
      metric(t("Packets dropped"), compact(data.xdp.drops.packets ?? 0), rangeName(hours)),
      metric(t("Dropping now"), now === null ? "–" : `${rate(now)}/s`),
      metric(t("Active bans"), compact(data.xdp.banned)),
      metric(
        "XDP",
        data.xdp.enforced ? t("Enforcing") : data.xdp.active ? t("Loaded") : t("Off"),
        data.xdp.enforced
          ? data.xdp.interfaces?.join(", ") || t("attached to an interface")
          : data.xdp.stale_maps
            ? t("restart ditchddos")
            : t("bans enforced at L7"),
      ),
    );
  }

  function drawTraffic() {
    const data = latest;
    if (!data) return;
    drawPackets(data);
    const summary = data.summary;
    if (!summary) {
      flow.replaceChildren();
      lead.textContent = t("Traffic appears here once statistics are recorded.");
      flowFoot.textContent = "";
      return;
    }

    if (summary.total === 0) {
      clear(flow);
      lead.textContent = t("No requests {range}.", { range: inRange(hours) });
      flowFoot.textContent = "";
    } else {
      lead.textContent = tn(summary.total, "{n} request {range}", "{n} requests {range}", { range: inRange(hours) });
      drawDefence(
        flow,
        [
          {
            key: "fulldrop",
            gate: data.xdp.enforced ? t("Bans and XDP") : t("Bans"),
            name: data.xdp.enforced ? t("Blocked at L3") : t("Blocked and banned"),
            value: summary.fulldrop,
          },
          { key: "drop", gate: t("WAF rules"), name: t("Blocked at L7"), value: summary.drop },
          { key: "challenge", gate: t("Challenges"), name: t("Challenged"), value: summary.challenge },
        ],
        { key: "pass", name: t("Allowed"), value: summary.pass },
        summary.total,
      );
      const packets = data.xdp.drops.packets > 0
        ? tn(data.xdp.drops.packets, ", plus {n} packet dropped by XDP", ", plus {n} packets dropped by XDP")
        : "";
      flowFoot.textContent = t("{bytes} transferred{packets}.", { bytes: bytes(summary.bytes), packets });
    }

    if (data.series.length > 0) {
      const series = [
        { name: t("Allowed"), color: ACTION_COLORS.pass, values: data.series.map((point) => point.allowed) },
        { name: t("Blocked or challenged"), color: ACTION_COLORS.fulldrop, values: data.series.map((point) => point.blocked) },
      ];
      const times = data.series.map((point) => point.t);
      drawLines(l7, { times, series, unit: t("requests per second"), legend: l7Legend, live: true });
      l7Table.replaceChildren(seriesTable(times, series, t("req/s")));
    }
  }

  function drawPackets(data) {
    const drops = data.xdp.drops;
    // Without a filter there is no curve to stand beside the requests, only a line to read.
    l3.closest(".charts").classList.toggle("charts-single", !data.xdp.enforced && !(drops.packets > 0));
    if (drops.times.length > 1 && (data.xdp.enforced || drops.packets > 0)) {
      const series = [{ name: t("Dropped packets"), color: ACTION_COLORS.fulldrop, values: drops.total }];
      drawLines(l3, { times: drops.times, series, unit: t("packets per second"), legend: l3Legend, live: true });
      l3Table.replaceChildren(seriesTable(drops.times, series, t("packets/s")));
    } else if (data.xdp.enforced) {
      l3Legend.replaceChildren();
      l3.replaceChildren(empty(t("Collecting"), t("The panel samples every node every 10 seconds; rates appear after two samples.")));
      l3Table.replaceChildren();
    } else {
      l3Legend.replaceChildren();
      l3Table.replaceChildren();
      l3.replaceChildren(
        empty(
          t("Nothing is dropping packets at L3"),
          tn(data.xdp.banned, "{n} ban is recorded, but no XDP program is attached to an interface.", "{n} bans are recorded, but no XDP program is attached to an interface."),
          el("a.button", { href: "#/xdp" }, t("Open the network firewall")),
        ),
      );
    }
  }

  function drawStatus(data) {
    services.replaceChildren(
      el("div", el("dt", t("Statistics database")), el("dd", storeStatus(data.telemetry))),
      el("div", el("dt", "XDP"), el("dd", xdpStatus(data.xdp))),
      el("div", el("dt", t("Active bans")), el("dd", compact(data.xdp.banned))),
    );

    const rows = nodeRows(data);
    nodes.replaceChildren(
      rows.length === 0
        ? empty(t("No nodes yet"), t("Add workers to cluster.worker_nodes in config.json."))
        : table(
            [
              { title: t("Node"), cell: (row) => el("div", el("strong", row.name), el("div.hint", row.url)) },
              { title: t("State"), cell: (row) => row.state },
              {
                title: "XDP",
                cell: (row) => (row.xdp === null || row.xdp === undefined ? t("Unknown") : row.xdp ? t("Enabled") : t("Disabled")),
              },
              { title: t("Last in sync"), cell: (row) => row.seen },
              { title: t("Details"), cell: (row) => row.detail },
            ],
            rows,
          ),
    );
  }

  function drawStatsNote(telemetry) {
    const { mode, store, database_configured: configured } = telemetry;
    const settingsLink = el("a", { href: "#/settings/statistics" }, t("Open statistics settings"));
    if (store.state === "none" || !configured) {
      statsNote.replaceChildren(
        notice("info", t("No traffic data yet"), t("Connect a PostgreSQL database and turn statistics on to see traffic here."), settingsLink),
      );
    } else if (mode === "off") {
      statsNote.replaceChildren(notice("info", t("Statistics are off"), t("This shows what was recorded before they were turned off."), settingsLink));
    } else {
      clear(statsNote);
    }
  }

  // The lists read from the request logs cost the database more than the totals, so they are asked
  // for once a minute.
  async function drawOrigins() {
    if (Date.now() - originsAt < ORIGINS_MS) return;
    originsAt = Date.now();
    const wanted = hours;
    const data = await api.analytics(wanted).catch(() => null);
    if (stale || wanted !== hours) return;
    const full = data?.telemetry.mode === "full";
    const top = data?.analytics?.top;
    mapNote.replaceChildren(full ? "" : el("p.hint", t("Needs request logs: set statistics to Full under Settings.")));
    map.update(top?.countries ?? [], data?.analytics?.unlocated);
    const stopped = (entries) => (entries ?? []).filter((entry) => entry.stopped > 0).slice(0, 5);
    rules.replaceChildren(bars(stopped(top?.rules), { label: (entry) => ruleName(entry.key) }));
    clients.replaceChildren(bars(stopped(top?.clients), { mono: true }));
  }

  async function refresh() {
    timer?.();
    root.classList.toggle("refreshing", latest !== null);
    try {
      const [overviewData, uaData, domainList, traffic, tls, upstreams] = await Promise.all([
        api.overview(hours),
        api.underAttack().catch(() => null),
        api.domains().catch(() => []),
        api.trafficByDomain().catch(() => null),
        api.tls().catch(() => null),
        api.upstreams().catch(() => []),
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
      const state = {
        domains: domainList,
        tls: tls ? new Map(tls.domains.map((row) => [row.domain, row])) : null,
        overview: latest,
        upstreams,
        hours,
      };
      health.update(state);
      checklist.update(state);
      drawStatsNote(latest.telemetry);
      drawMetrics(latest);
      drawTraffic();
      drawStatus(latest);
      feed.refresh(latest.telemetry.mode === "full");
      drawOrigins();
    } catch (err) {
      if (stale) return;
      statsNote.replaceChildren(notice("bad", t("This page could not refresh"), err.message));
    } finally {
      root.classList.remove("refreshing");
      if (!stale) timer = later(refresh, REFRESH_MS);
    }
  }

  const resize = new ResizeObserver(() => drawTraffic());
  resize.observe(flow);
  refresh();

  return () => {
    stale = true;
    timer?.();
    resize.disconnect();
    root.classList.remove("refreshing");
  };
}

