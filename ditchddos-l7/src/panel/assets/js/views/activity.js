import { api } from "../api.js";
import { el } from "../dom.js";
import { dateTime } from "../format.js";
import { button, empty, header, notice, panel, segmented, table } from "../ui.js";

const KINDS = {
  config: "Configuration",
  ban: "Ban",
  unban: "Unban",
  flush: "Flush",
  sign_in: "Sign-in",
  sign_in_failed: "Failed sign-in",
  sign_out: "Sign-out",
  sessions: "Sessions",
  import: "Import",
  api_key: "API key",
  feed: "Feed",
  account: "Account",
};

const FILTERS = [
  ["all", "Everything", () => true],
  ["config", "Configuration", (kind) => kind === "config" || kind === "import" || kind === "api_key" || kind === "feed"],
  ["bans", "Bans", (kind) => kind === "ban" || kind === "unban" || kind === "flush"],
  ["access", "Sign-ins", (kind) => kind.startsWith("sign_") || kind === "sessions" || kind === "account"],
];

function changes(entry) {
  if (!entry.changes?.length) return "";
  return el(
    "details.activity-changes",
    el("summary", `${entry.changes.length} ${entry.changes.length === 1 ? "change" : "changes"}`),
    el(
      "dl.activity-diff",
      entry.changes.map((change) =>
        el(
          "div",
          el("dt.mono", change.path),
          el("dd", el("span.mono.diff-before", change.before ?? "not set"), " → ", el("span.mono.diff-after", change.after ?? "not set")),
        ),
      ),
    ),
  );
}

export async function render(root) {
  let entries = [];
  let filter = "all";
  const list = el("div");
  const more = el("div");
  const message = el("div");

  function draw() {
    const keep = FILTERS.find(([key]) => key === filter)[2];
    const shown = entries.filter((entry) => keep(entry.kind));
    list.replaceChildren(
      shown.length === 0
        ? empty("Nothing recorded yet", "Changes, bans and sign-ins appear here.")
        : table(
            [
              { title: "Time", cell: (entry) => dateTime(entry.at) },
              { title: "What", cell: (entry) => el("span.activity-kind", { "data-kind": entry.kind }, KINDS[entry.kind] ?? entry.kind) },
              { title: "From", mono: true, cell: (entry) => entry.actor ?? "Console" },
              { title: "Summary", cell: (entry) => el("div", entry.summary, changes(entry)) },
            ],
            shown,
            { rowKey: (entry) => String(entry.id) },
          ),
    );
  }

  async function load(older) {
    message.replaceChildren();
    try {
      const before = older && entries.length > 0 ? entries[entries.length - 1].id : undefined;
      const page = await api.activity(before);
      entries = older ? [...entries, ...page.entries] : page.entries;
      draw();
      more.replaceChildren(page.entries.length === 100 ? button("Show older", () => load(true)) : "");
    } catch (err) {
      message.replaceChildren(notice("bad", "The activity log could not be read", err.message));
    }
  }

  root.append(
    header("Activity", "Configuration changes, bans, unbans, flushes and sign-ins. Stored in the statistics database when there is one, otherwise in state/activity.jsonl on this node.", button("Refresh", () => load(false), { name: "bx-refresh" })),
    message,
    panel(
      null,
      null,
      el("div.table-tools", segmented(filter, FILTERS.map(([key, label]) => [key, label]), (value) => {
        filter = value;
        draw();
      }, "Show")),
      list,
      more,
    ),
  );
  await load(false);
  return null;
}
