import { api } from "../api.js";
import { ACTION_COLORS, bars, drawLines, legend, seriesTable } from "../charts.js";
import { el } from "../dom.js";
import { compact, count, dateTime, duration, percent } from "../format.js";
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

const regions = new Intl.DisplayNames(["en"], { type: "region" });
function countryName(code) {
  if (code === "Unknown") return "Not located";
  try {
    return `${regions.of(code)} (${code})`;
  } catch {
    return code;
  }
}

const STATES = {
  banned_xdp: ["bad", "Banned at XDP"],
  banned_l7: ["bad", "Banned at L7"],
  blocked: ["warn", "Blocked"],
  challenged: ["warn", "Challenged"],
  passed: ["idle", "Passed"],
};

const what = (report) => (report.kind === "l3" ? "Packet flood (L3)" : report.domain ?? "Attack");
const lasted = (report) => (report.ended_at ? duration(report.ended_at - report.started_at) : "ongoing");

function settingsSection(view, reload) {
  const draft = { retention_days: view.retention_days };
  let token = "";
  return section(
    "Report settings",
    "Reports are kept on this panel node. Addresses the local GeoIP and ASN sets do not place can be looked up with ipinfo.io Lite, whose free token you get at ipinfo.io.",
    el(
      "div.field-grid",
      field("Keep reports for (days)", numberInput(draft.retention_days, (value) => { draft.retention_days = value; }, { min: 1, max: 3650 })),
      field("ipinfo.io token", input("", (value) => { token = value.trim(); }, {
        type: "password",
        autocomplete: "off",
        class: "input mono",
        placeholder: view.ipinfo_token_set ? "Saved. Leave empty to keep it." : "Optional",
      }), "Only the addresses of a report you open are sent, at most 100, and each answer is kept for a month."),
    ),
    el(
      "div.table-tools",
      button("Save report settings", async () => {
        await api.saveReportSettings({ ...draft, ipinfo_token: token || undefined });
        toast("Report settings saved");
        await reload();
      }, { kind: "primary", name: "bx-save" }),
      view.ipinfo_token_set && button("Remove the ipinfo.io token", async () => {
        await api.saveReportSettings({ ...draft, ipinfo_token: "" });
        toast("ipinfo.io token removed");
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
      body.replaceChildren(notice("bad", "Reports could not be loaded", err.message));
      return;
    }
    body.replaceChildren(
      section(
        "Attacks",
        "Every attack a node detected, with what the cluster did about it. A report is written while the attack lasts and once more when it ends.",
        view.reports.length === 0
          ? empty("No attacks recorded", "Reports appear here when a node detects an L7 or L3 attack.")
          : table(
              [
                {
                  title: "Started",
                  cell: (report) => el("div", dateTime(report.started_at), el("div.hint", lasted(report))),
                },
                {
                  title: "Attack",
                  cell: (report) => el(
                    "div",
                    el("a", { href: `#/reports/${encodeURIComponent(report.id)}` }, what(report)),
                    el("div.hint", `${report.layer}, on ${report.nodes.join(", ")}`),
                  ),
                },
                {
                  title: "State",
                  cell: (report) => {
                    if (!report.ended_at) return pill("bad", "Ongoing");
                    return report.interrupted ? pill("warn", "Cut short") : pill("idle", "Ended");
                  },
                },
                {
                  title: "Peak",
                  cell: (report) => (report.kind === "l3"
                    ? `${compact(report.peak.pps)} packets/s`
                    : `${compact(report.peak.rps)} req/s`),
                },
                {
                  title: "Stopped",
                  cell: (report) => (report.kind === "l3"
                    ? `${compact(report.totals.dropped_packets)} packets`
                    : `${percent(report.totals.blocked + report.totals.challenged, report.totals.requests)} of ${compact(report.totals.requests)}`),
                },
              ],
              view.reports,
              { rowKey: (report) => report.id },
            ),
      ),
      settingsSection(view, reload),
    );
  }
  root.append(header("DDoS reports", "Attack sessions with their timeline, offending addresses and where they came from."), body);
  await reload();
  return null;
}

function timelineSection(report, live) {
  const points = report.timeline;
  const step = report.resolution_secs;
  const perSecond = (key) => points.map((point) => point[key] / step);
  const lines = report.incident.kind === "l3"
    ? [
        { name: "Dropped", color: ACTION_COLORS.fulldrop, values: perSecond("dropped") },
        { name: "Passed", color: ACTION_COLORS.pass, values: perSecond("passed") },
      ]
    : [
        { name: "Passed", color: ACTION_COLORS.pass, values: perSecond("passed") },
        { name: "Challenged", color: ACTION_COLORS.challenge, values: perSecond("challenged") },
        { name: "Blocked", color: ACTION_COLORS.fulldrop, values: perSecond("blocked") },
      ];
  const unit = report.incident.kind === "l3" ? "packets/s" : "requests/s";
  const times = points.map((point) => point.at);
  const chart = el("div.chart");
  const span = times.length ? times[times.length - 1] - times[0] : 0;
  // drawLines measures its container, which must be in the page first.
  requestAnimationFrame(() => drawLines(chart, { times, series: lines, unit, long: span > 86_400, seconds: span < 600 }));
  return panel(
    "Timeline",
    step > 1
      ? `Each point averages ${step} seconds of a long attack.${live ? " Still growing." : ""}`
      : `Second by second, every node added up.${live ? " Still growing." : ""}`,
    points.length === 0 ? empty("No seconds recorded") : el("div", legend(lines), chart, seriesTable(times, lines, unit)),
  );
}

function clientsSection(report) {
  const l3 = report.incident.kind === "l3";
  const columns = [
    { title: "Address", mono: true, cell: (client) => client.ip },
    { title: "Country", cell: (client) => (client.country ? countryName(client.country) : el("span.hint", "Unknown")) },
    {
      title: "Network",
      cell: (client) => (client.asn
        ? el("div", el("span.mono", client.asn), client.as_name && el("div.hint", client.as_name))
        : el("span.hint", "Unknown")),
    },
    ...(l3
      ? [{ title: "Packets dropped", cell: (client) => count(client.dropped_packets) }]
      : [
          { title: "Requests", cell: (client) => count(client.requests) },
          { title: "Passed", cell: (client) => count(client.passed) },
          { title: "Challenged", cell: (client) => count(client.challenged) },
          { title: "Blocked", cell: (client) => count(client.blocked) },
        ]),
    {
      title: "In the end",
      cell: (client) => {
        const [kind, label] = STATES[client.state] ?? ["idle", "Unknown"];
        return pill(kind, label);
      },
    },
  ];
  return panel(
    "Offending addresses",
    l3
      ? "The bans that dropped the most packets while the flood lasted."
      : "The heaviest clients, from a sample weighted to the flood's rate, with what each met and how it ended.",
    report.clients.length === 0
      ? empty("No addresses recorded")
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
      body.replaceChildren(notice("bad", "The report could not be loaded", err.message));
      return;
    }
    const { report, live } = detail;
    const incident = report.incident;
    const totals = incident.totals;
    const summary = incident.kind === "l3"
      ? [
          ["Packets dropped", count(totals.dropped_packets)],
          ["Peak", `${count(incident.peak.pps)} packets/s`],
          ["Caught by", incident.layer],
        ]
      : [
          ["Requests", count(totals.requests)],
          ["Blocked", `${count(totals.blocked)} (${percent(totals.blocked, totals.requests)})`],
          ["Challenged", count(totals.challenged)],
          ["Bans issued", count(totals.bans)],
          ["Peak", `${count(incident.peak.rps)} req/s`],
          ["Caught by", incident.layer],
        ];
    body.replaceChildren(
      live ? notice("warn", "This attack is still going on", "Reload to see the latest seconds.") : "",
      report.interrupted
        ? notice("warn", "The panel restarted during this attack", "The report ends at the last second written before the restart. A new report starts if the attack went on.")
        : "",
      panel(
        "Summary",
        `${dateTime(incident.started_at)} to ${incident.ended_at ? dateTime(incident.ended_at) : "now"}, ${lasted(incident)}, on ${incident.nodes.join(", ")}.`,
        facts(summary),
      ),
      timelineSection(report, live),
      el(
        "div.grid-2",
        panel("Countries", "Where the offending addresses are, by their share of the attack.", bars(detail.countries, { label: (entry) => countryName(entry.key) })),
        panel("Networks", "Autonomous systems of the offending addresses.", bars(detail.networks, {
          label: (entry) => (entry.label ? `${entry.key} ${entry.label}` : entry.key),
          mono: true,
        })),
      ),
      clientsSection(report),
      el(
        "div.table-tools",
        button("Reload", reload, { name: "bx-refresh" }),
        !live && button("Delete report", async () => {
          const sure = await confirmDialog({
            title: "Delete this report?",
            body: "Its timeline and addresses are gone for good.",
            action: "Delete report",
          });
          if (!sure) return;
          await api.deleteReport(id);
          toast("Report deleted");
          location.hash = "#/reports";
        }, { kind: "danger", name: "bx-trash" }),
      ),
    );
  }
  root.append(
    header("Attack report", el("a", { href: "#/reports" }, "All reports")),
    body,
  );
  await reload();
  return null;
}

export async function render(root, params) {
  return params?.[0] ? renderReport(root, params[0]) : renderList(root);
}
