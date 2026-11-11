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
  if (marks.length === 0) return el("span.hint", "Not reported");
  return el("span", marks.map(([service, mark]) => `${service} ${ago(mark.at)}`).join(", "));
}

function csvField(value) {
  const text = String(value);
  return /[",\n]/.test(text) ? `"${text.replaceAll('"', '""')}"` : text;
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
  const holder = el("div");
  const state = { search: "", page: 0, data: null };

  const load = async (limit) => api.threats(limit);

  const exportAs = (format) => async () => {
    const { records } = await load(EXPORT_LIMIT);
    if (records.length === 0) {
      toast("There is nothing to export yet.", "bad");
      return;
    }
    download(`ditchddos-threats.${format}`, exportText(records, format), format === "csv" ? "text/csv" : "text/plain");
  };

  const promote = async (body, done) => {
    const result = await api.promoteThreats(body);
    toast(`${result.added} address${result.added === 1 ? "" : "es"} added to ${result.set}`);
    await done();
  };

  async function draw() {
    let data;
    try {
      data = await load(5000);
    } catch (err) {
      holder.replaceChildren(notice("bad", "The threat database could not be loaded", err.message));
      return;
    }
    state.data = data;
    const needle = state.search.trim().toLowerCase();
    const found = data.records.filter((record) =>
      !needle || record.ip.includes(needle) || reasons(record).toLowerCase().includes(needle));
    const pages = Math.max(1, Math.ceil(found.length / PAGE_SIZE));
    state.page = Math.min(state.page, pages - 1);
    const shown = found.slice(state.page * PAGE_SIZE, (state.page + 1) * PAGE_SIZE);

    const rows = found.length === 0
      ? empty("No addresses recorded", "An address appears here once a WAF rule, rate limit or flood ban catches it.")
      : table([
        { title: "Address", mono: true, cell: (record) => record.ip },
        { title: "Violations", cell: (record) => count(record.violations) },
        { title: "Reasons", cell: reasons },
        { title: "First seen", cell: (record) => dateTime(record.first_seen) },
        { title: "Last seen", cell: (record) => ago(record.last_seen) },
        { title: "Reported", cell: reported },
        {
          title: "Blocklist",
          cell: (record) => record.promoted
            ? pill("good", "Permanent")
            : button("Block permanently", () => promote({ ips: [record.ip] }, draw), { kind: "small" }),
        },
        {
          title: "",
          cell: (record) => button("", async () => {
            await api.forgetThreats({ ips: [record.ip] });
            await draw();
          }, { name: "bx-trash", title: `Forget ${record.ip}`, kind: "quiet" }),
        },
      ], shown, { rowKey: (record) => record.ip });

    holder.replaceChildren(
      el(
        "div.table-tools",
        searchInput(state.search, (value) => {
          state.search = value;
          state.page = 0;
          draw();
        }, "Find an address or reason"),
        el(
          "div.row-actions",
          button("Export .txt", exportAs("txt"), { name: "bx-download" }),
          button("Export .csv", exportAs("csv"), { name: "bx-download" }),
          button("Block all with 5+ violations", async () => {
            const sure = await confirmDialog({
              title: "Block every address with 5 or more violations?",
              body: `They go to ${data.blocklist}, a list every domain's WAF rules can name. It is also sent to XDP, so they are dropped before any request.`,
              action: "Block them",
              danger: false,
            });
            if (sure) await promote({ min_violations: 5, xdp: true }, draw);
          }, { kind: "primary", name: "bx-block" }),
          button("Clear all", async () => {
            const sure = await confirmDialog({
              title: "Forget every recorded address?",
              body: "Counts start again from zero. Addresses already on the permanent blocklist stay blocked.",
              action: "Clear the database",
            });
            if (!sure) return;
            await api.forgetThreats({ all: true });
            await draw();
          }, { kind: "quiet", name: "bx-trash" }),
        ),
      ),
      rows,
      pages > 1 ? el(
        "div.pager",
        el("span", `${state.page * PAGE_SIZE + 1} to ${Math.min(found.length, (state.page + 1) * PAGE_SIZE)} of ${found.length}`),
        button("Previous", () => {
          state.page = Math.max(0, state.page - 1);
          draw();
        }, { name: "bx-chevron-left" }),
        button("Next", () => {
          state.page = Math.min(pages - 1, state.page + 1);
          draw();
        }, { name: "bx-chevron-right" }),
      ) : null,
      data.total > data.records.length
        ? notice("info", `Showing the ${count(data.records.length)} worst of ${count(data.total)} addresses`, "Exports include every address.")
        : null,
    );
  }

  root.append(
    header(
      "Threat database",
      "Addresses this node banned for rate limits, flooding or WAF blocks. Counts are kept per node and survive restarts.",
    ),
    section(
      "Public reporting",
      "Addresses that reach the violation threshold are reported to AbuseIPDB and SniffCat, each at most once per cooldown. Set the keys and the threshold under Settings.",
      el("a.button", { href: "#/settings" }, "Open settings"),
    ),
    holder,
  );
  await draw();
  return null;
}
