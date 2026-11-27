import { api } from "../api.js";
import { captureLink } from "./xdpfirewall.js";
import { ACTION_COLORS, bars, drawLines, legend, seriesTable } from "../charts.js";
import { el } from "../dom.js";
import { compact, count, dateTime, duration, layerName, percent } from "../format.js";
import {
  button,
  confirmDialog,
  empty,
  facts,
  field,
  header,
  input,
  notice,
  numberInput,
  panel,
  pill,
  section,
  table,
  toast,
} from "../ui.js";
import { language, t, tn } from "../i18n.js";

const regions = new Intl.DisplayNames([language], { type: "region" });
function countryName(code) {
  if (code === "Unknown") return t("Not located");
  try {
    return `${regions.of(code)} (${code})`;
  } catch {
    return code;
  }
}

const STATES = {
  banned_xdp: ["bad", t("Banned at XDP")],
  banned_l7: ["bad", t("Banned at L7")],
  blocked: ["warn", t("Blocked")],
  challenged: ["warn", t("Challenged")],
  passed: ["idle", t("Passed")],
};

const what = (report) => (report.kind === "l3" ? t("Packet flood (L3)") : report.domain ?? t("Attack"));
const lasted = (report) => (report.ended_at ? duration(report.ended_at - report.started_at) : t("ongoing"));

function settingsSection(view, reload) {
  const draft = { retention_days: view.retention_days };
  let token = "";
  return section(
    t("Report settings"),
    t("Reports are kept on this panel node. Addresses the local GeoIP and ASN sets do not place can be looked up with ipinfo.io Lite, whose free token you get at ipinfo.io."),
    el(
      "div.field-grid",
      field(t("Keep reports for (days)"), numberInput(draft.retention_days, (value) => { draft.retention_days = value; }, { min: 1, max: 3650 })),
      field(t("ipinfo.io token"), input("", (value) => { token = value.trim(); }, {
        type: "password",
        autocomplete: "off",
        class: "input mono",
        placeholder: view.ipinfo_token_set ? t("Saved. Leave empty to keep it.") : t("Optional"),
      }), t("Only the addresses of a report you open are sent, at most 100, and each answer is kept for a month.")),
    ),
    el(
      "div.table-tools",
      button(t("Save report settings"), async () => {
        await api.saveReportSettings({ ...draft, ipinfo_token: token || undefined });
        toast(t("Report settings saved"));
        await reload();
      }, { kind: "primary", name: "bx-save" }),
      view.ipinfo_token_set && button(t("Remove the ipinfo.io token"), async () => {
        await api.saveReportSettings({ ...draft, ipinfo_token: "" });
        toast(t("ipinfo.io token removed"));
        await reload();
      }, { kind: "quiet" }),
    ),
  );
}

async function renderList(root) {
  const body = el("div");
  async function reload() {
    let view;
    try {
      view = await api.reports();
    } catch (err) {
      body.replaceChildren(notice("bad", t("Reports could not be loaded"), err.message));
      return;
    }
    body.replaceChildren(
      section(
        t("Attacks"),
        t("Every attack a node detected, with what the cluster did about it. A report is written while the attack lasts and once more when it ends."),
        view.reports.length === 0
          ? empty(t("No attacks recorded"), t("Reports appear here when a node detects an L7 or L3 attack."))
          : table(
              [
                {
                  title: t("Started"),
                  cell: (report) => el("div", dateTime(report.started_at), el("div.hint", lasted(report))),
                },
                {
                  title: t("Attack"),
                  cell: (report) => el(
                    "div",
                    el("a", { href: `#/reports/${encodeURIComponent(report.id)}` }, what(report)),
                    el("div.hint", t("{layer}, on {nodes}", { layer: layerName(report.layer), nodes: report.nodes.join(", ") })),
                  ),
                },
                {
                  title: t("State"),
                  cell: (report) => {
                    if (!report.ended_at) return pill("bad", t("Ongoing"));
                    return report.interrupted ? pill("warn", t("Cut short")) : pill("idle", t("Ended"));
                  },
                },
                {
                  title: t("Peak"),
                  cell: (report) => (report.kind === "l3"
                    ? t("{rate} packets/s", { rate: compact(report.peak.pps) })
                    : t("{rate} req/s", { rate: compact(report.peak.rps) })),
                },
                {
                  title: t("Stopped"),
                  cell: (report) => (report.kind === "l3"
                    ? tn(report.totals.dropped_packets, "{n} packet", "{n} packets", { n: compact(report.totals.dropped_packets) })
                    : t("{share} of {total}", { share: percent(report.totals.blocked + report.totals.challenged, report.totals.requests), total: compact(report.totals.requests) })),
                },
              ],
              view.reports,
              { rowKey: (report) => report.id },
            ),
      ),
      settingsSection(view, reload),
    );
  }
  root.append(header(t("DDoS reports"), t("Attack sessions with their timeline, offending addresses and where they came from.")), body);
  await reload();
  return null;
}

function timelineSection(report, live) {
  const points = report.timeline;
  const step = report.resolution_secs;
  const perSecond = (key) => points.map((point) => point[key] / step);
  const lines = report.incident.kind === "l3"
    ? [
        { name: t("Dropped"), color: ACTION_COLORS.fulldrop, values: perSecond("dropped") },
        { name: t("Passed"), color: ACTION_COLORS.pass, values: perSecond("passed") },
      ]
    : [
        { name: t("Passed"), color: ACTION_COLORS.pass, values: perSecond("passed") },
        { name: t("Challenged"), color: ACTION_COLORS.challenge, values: perSecond("challenged") },
        { name: t("Blocked"), color: ACTION_COLORS.fulldrop, values: perSecond("blocked") },
      ];
  const unit = report.incident.kind === "l3" ? t("packets/s") : t("requests/s");
  const times = points.map((point) => point.at);
  const chart = el("div.chart");
  const span = times.length ? times[times.length - 1] - times[0] : 0;
  // drawLines measures its container, which must be in the page first.
  requestAnimationFrame(() => drawLines(chart, { times, series: lines, unit, long: span > 86_400, seconds: span < 600 }));
  return panel(
    t("Timeline"),
    step > 1
      ? `${t("Each point averages {step} seconds of a long attack.", { step })}${live ? t(" Still growing.") : ""}`
      : `${t("Second by second, every node added up.")}${live ? t(" Still growing.") : ""}`,
    points.length === 0 ? empty(t("No seconds recorded")) : el("div", legend(lines), chart, seriesTable(times, lines, unit)),
  );
}

function clientsSection(report) {
  const l3 = report.incident.kind === "l3";
  const columns = [
    { title: t("Address"), mono: true, cell: (client) => client.ip },
    { title: t("Country"), cell: (client) => (client.country ? countryName(client.country) : el("span.hint", t("Unknown"))) },
    {
      title: t("Network"),
      cell: (client) => (client.asn
        ? el("div", el("span.mono", client.asn), client.as_name && el("div.hint", client.as_name))
        : el("span.hint", t("Unknown"))),
    },
    ...(l3
      ? [{ title: t("Packets dropped"), cell: (client) => count(client.dropped_packets) }]
      : [
          { title: t("Requests"), cell: (client) => count(client.requests) },
          { title: t("Passed"), cell: (client) => count(client.passed) },
          { title: t("Challenged"), cell: (client) => count(client.challenged) },
          { title: t("Blocked"), cell: (client) => count(client.blocked) },
        ]),
    {
      title: t("In the end"),
      cell: (client) => {
        const [kind, label] = STATES[client.state] ?? ["idle", t("Unknown")];
        return pill(kind, label);
      },
    },
  ];
  return panel(
    t("Offending addresses"),
    l3
      ? t("The bans that dropped the most packets while the flood lasted.")
      : t("The heaviest clients, from a sample weighted to the flood's rate, with what each met and how it ended."),
    report.clients.length === 0
      ? empty(t("No addresses recorded"))
      : table(columns, report.clients, { rowKey: (client) => client.ip }),
  );
}

async function renderReport(root, id) {
  const body = el("div");
  async function reload() {
    let detail;
    try {
      detail = await api.report(id);
    } catch (err) {
      body.replaceChildren(notice("bad", t("The report could not be loaded"), err.message));
      return;
    }
    const { report, live } = detail;
    const incident = report.incident;
    const totals = incident.totals;
    const summary = incident.kind === "l3"
      ? [
          [t("Packets dropped"), count(totals.dropped_packets)],
          [t("Peak"), t("{rate} packets/s", { rate: count(incident.peak.pps) })],
          [t("Caught by"), layerName(incident.layer)],
        ]
      : [
          [t("Requests"), count(totals.requests)],
          [t("Blocked"), `${count(totals.blocked)} (${percent(totals.blocked, totals.requests)})`],
          [t("Challenged"), count(totals.challenged)],
          [t("Bans issued"), count(totals.bans)],
          [t("Peak"), t("{rate} req/s", { rate: count(incident.peak.rps) })],
          [t("Caught by"), layerName(incident.layer)],
        ];
    body.replaceChildren(
      live ? notice("warn", t("This attack is still going on"), t("Reload to see the latest seconds.")) : "",
      report.interrupted
        ? notice("warn", t("The panel restarted during this attack"), t("The report ends at the last second written before the restart. A new report starts if the attack went on."))
        : "",
      panel(
        t("Summary"),
        t("{start} to {end}, {lasted}, on {nodes}.", { start: dateTime(incident.started_at), end: incident.ended_at ? dateTime(incident.ended_at) : t("now"), lasted: lasted(incident), nodes: incident.nodes.join(", ") }),
        facts(summary),
      ),
      timelineSection(report, live),
      el(
        "div.grid-2",
        panel(t("Countries"), t("Where the offending addresses are, by their share of the attack."), bars(detail.countries, { label: (entry) => countryName(entry.key) })),
        panel(t("Networks"), t("Autonomous systems of the offending addresses."), bars(detail.networks, {
          label: (entry) => (entry.label ? `${entry.key} ${entry.label}` : entry.key),
          mono: true,
        })),
      ),
      clientsSection(report),
      (detail.captures ?? []).length
        ? panel(t("Packet captures"), t("Taken on this node while the attack went on."), el("ul", detail.captures.map((file) => el("li", captureLink(file)))))
        : "",
      el(
        "div.table-tools",
        button(t("Reload"), reload, { name: "bx-refresh" }),
        !live && button(t("Delete report"), async () => {
          const sure = await confirmDialog({
            title: t("Delete this report?"),
            body: t("Its timeline and addresses are gone for good."),
            action: t("Delete report"),
          });
          if (!sure) return;
          await api.deleteReport(id);
          toast(t("Report deleted"));
          location.hash = "#/reports";
        }, { kind: "danger", name: "bx-trash" }),
      ),
    );
  }
  root.append(
    header(t("Attack report"), el("a", { href: "#/reports" }, t("All reports"))),
    body,
  );
  await reload();
  return null;
}

export async function render(root, params) {
  return params?.[0] ? renderReport(root, params[0]) : renderList(root);
}
