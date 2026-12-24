import { api } from "../api.js";
import { el } from "../dom.js";
import { ago, count, dateTime } from "../format.js";
import {
  button,
  confirmDialog,
  empty,
  header,
  notice,
  pill,
  searchInput,
  section,
  table,
  toast,
} from "../ui.js";
import { t, tn } from "../i18n.js";

const PAGE_SIZE = 50;
const EXPORT_LIMIT = 200_000;

function reasons(record) {
  return Object.entries(record.reasons)
    .sort((a, b) => b[1] - a[1])
    .map(([reason, times]) => `${reason} ×${times}`)
    .join(", ");
}

function reported(record) {
  const marks = Object.entries(record.reports ?? {});
  if (marks.length === 0) return el("span.hint", t("Not reported"));
  return el("span", marks.map(([service, mark]) => `${service} ${ago(mark.at)}`).join(", "));
}

function csvField(value) {
  // A spreadsheet runs a text that starts like a formula.
  const text = typeof value === "string" && /^[=+\-@\t\r]/.test(value) ? `'${value}` : String(value);
  return /[",\r\n]/.test(text) ? `"${text.replaceAll('"', '""')}"` : text;
}

function exportText(records, format) {
  if (format === "txt") return `${records.map((record) => record.ip).join("\n")}\n`;
  const rows = records.map((record) => [
    record.ip,
    record.violations,
    new Date(record.first_seen * 1000).toISOString(),
    new Date(record.last_seen * 1000).toISOString(),
    Object.entries(record.reasons).map(([reason, times]) => `${reason}:${times}`).join(";"),
    Object.keys(record.reports ?? {}).join(";"),
    record.promoted,
  ].map(csvField).join(","));
  return `${["ip,violations,first_seen,last_seen,reasons,reported_to,blocklisted", ...rows].join("\n")}\n`;
}

function download(name, text, type) {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const link = el("a", { href: url, download: name, hidden: true });
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export async function render(root) {
  const results = el("div");
  const state = { search: "", page: 0, data: null };

  const load = async (limit) => api.threats(limit);

  const exportAs = (format) => async () => {
    const { records } = await load(EXPORT_LIMIT);
    if (records.length === 0) {
      toast(t("There is nothing to export yet."), "bad");
      return;
    }
    download(`ditchddos-threats.${format}`, exportText(records, format), format === "csv" ? "text/csv" : "text/plain");
  };

  // Searching and paging filter what was loaded; only changes to the database fetch it again.
  async function refresh() {
    try {
      state.data = await load(5000);
    } catch (err) {
      state.data = null;
      results.replaceChildren(notice("bad", t("The threat database could not be loaded"), err.message));
      return;
    }
    paint();
  }

  const promote = async (body) => {
    const result = await api.promoteThreats(body);
    toast(tn(result.added, "{n} address added to {set}", "{n} addresses added to {set}", { set: result.set }));
    await refresh();
  };

  function paint() {
    const data = state.data;
    if (!data) return;
    const needle = state.search.trim().toLowerCase();
    const found = data.records.filter((record) =>
      !needle || record.ip.includes(needle) || reasons(record).toLowerCase().includes(needle));
    const pages = Math.max(1, Math.ceil(found.length / PAGE_SIZE));
    state.page = Math.min(state.page, pages - 1);
    const shown = found.slice(state.page * PAGE_SIZE, (state.page + 1) * PAGE_SIZE);

    const rows = found.length === 0
      ? empty(t("No addresses recorded"), t("An address appears here once a WAF rule, rate limit or flood ban catches it."))
      : table([
        { title: t("Address"), mono: true, cell: (record) => record.ip },
        { title: t("Violations"), cell: (record) => count(record.violations) },
        { title: t("Reasons"), cell: reasons },
        { title: t("First seen"), cell: (record) => dateTime(record.first_seen) },
        { title: t("Last seen"), cell: (record) => ago(record.last_seen) },
        { title: t("Reported"), cell: reported },
        {
          title: t("Blocklist"),
          cell: (record) => record.promoted
            ? pill("good", t("Permanent"))
            : button(t("Block permanently"), () => promote({ ips: [record.ip] }), { kind: "small" }),
        },
        {
          title: "",
          cell: (record) => button("", async () => {
            await api.forgetThreats({ ips: [record.ip] });
            await refresh();
          }, { name: "bx-trash", title: t("Forget {ip}", { ip: record.ip }), kind: "quiet" }),
        },
      ], shown, { rowKey: (record) => record.ip });

    results.replaceChildren(...[
      rows,
      pages > 1 ? el(
        "div.pager",
        el("span", t("{first} to {last} of {total}", { first: state.page * PAGE_SIZE + 1, last: Math.min(found.length, (state.page + 1) * PAGE_SIZE), total: found.length })),
        button(t("Previous"), () => {
          state.page = Math.max(0, state.page - 1);
          paint();
        }, { name: "bx-chevron-left" }),
        button(t("Next"), () => {
          state.page = Math.min(pages - 1, state.page + 1);
          paint();
        }, { name: "bx-chevron-right" }),
      ) : null,
      data.total > data.records.length
        ? notice("info", t("Showing the {shown} worst of {total} addresses", { shown: count(data.records.length), total: count(data.total) }), t("Exports include every address."))
        : null,
    ].filter(Boolean));
  }

  const tools = el(
    "div.table-tools",
    searchInput(state.search, (value) => {
      state.search = value;
      state.page = 0;
      paint();
    }, t("Find an address or reason")),
    el(
      "div.row-actions",
      button(t("Refresh"), refresh, { name: "bx-refresh" }),
      button(t("Export .txt"), exportAs("txt"), { name: "bx-download" }),
      button(t("Export .csv"), exportAs("csv"), { name: "bx-download" }),
      button(t("Block all with 5+ violations"), async () => {
        const sure = await confirmDialog({
          title: t("Block every address with 5 or more violations?"),
          body: t("They go to {blocklist}, a list every domain's WAF rules can name. It is also sent to XDP, so they are dropped before any request.", { blocklist: state.data?.blocklist ?? "" }),
          action: t("Block them"),
          danger: false,
        });
        if (sure) await promote({ min_violations: 5, xdp: true });
      }, { kind: "primary", name: "bx-block" }),
      button(t("Clear all"), async () => {
        const sure = await confirmDialog({
          title: t("Forget every recorded address?"),
          body: t("Counts start again from zero. Addresses already on the permanent blocklist stay blocked."),
          action: t("Clear the database"),
        });
        if (!sure) return;
        await api.forgetThreats({ all: true });
        await refresh();
      }, { kind: "quiet", name: "bx-trash" }),
    ),
  );

  root.append(
    header(
      t("Threat database"),
      t("Addresses this node banned for rate limits, flooding or WAF blocks. Counts are kept per node and survive restarts."),
    ),
    section(
      t("Public reporting"),
      t("Addresses that reach the violation threshold are reported to AbuseIPDB and SniffCat, each at most once per cooldown. Set the keys and the threshold under Settings."),
      el("a.button", { href: "#/settings/security" }, t("Open settings")),
    ),
    tools,
    results,
  );
  await refresh();
  return null;
}
