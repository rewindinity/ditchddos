import { api } from "../api.js";
import { el } from "../dom.js";
import { dateTime } from "../format.js";
import { button, empty, header, notice, panel, segmented, table } from "../ui.js";
import { t, tn } from "../i18n.js";

const KINDS = {
  config: t("Configuration"),
  ban: t("Ban"),
  unban: t("Unban"),
  flush: t("Flush"),
  sign_in: t("Sign-in"),
  sign_in_failed: t("Failed sign-in"),
  sign_out: t("Sign-out"),
  sessions: t("Sessions"),
  import: t("Import"),
  api_key: t("API key"),
  feed: t("Feed"),
  account: t("Account"),
  simulation: t("Protection check"),
};

const FILTERS = [
  ["all", t("Everything"), () => true],
  ["config", t("Configuration"), (kind) => kind === "config" || kind === "import" || kind === "api_key" || kind === "feed"],
  ["bans", t("Bans"), (kind) => kind === "ban" || kind === "unban" || kind === "flush"],
  ["access", t("Sign-ins"), (kind) => kind.startsWith("sign_") || kind === "sessions" || kind === "account"],
];

function changes(entry) {
  if (!entry.changes?.length) return "";
  return el(
    "details.activity-changes",
    el("summary", tn(entry.changes.length, "{n} change", "{n} changes")),
    el(
      "dl.activity-diff",
      entry.changes.map((change) =>
        el(
          "div",
          el("dt.mono", change.path),
          el("dd", el("span.mono.diff-before", change.before ?? t("not set")), " → ", el("span.mono.diff-after", change.after ?? t("not set"))),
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
        ? empty(t("Nothing recorded yet"), t("Changes, bans and sign-ins appear here."))
        : table(
            [
              { title: t("Time"), cell: (entry) => dateTime(entry.at) },
              { title: t("What"), cell: (entry) => el("span.activity-kind", { "data-kind": entry.kind }, KINDS[entry.kind] ?? entry.kind) },
              { title: t("From"), mono: true, cell: (entry) => entry.actor ?? t("Console") },
              { title: t("Summary"), cell: (entry) => el("div", entry.summary, changes(entry)) },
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
      more.replaceChildren(page.entries.length === 100 ? button(t("Show older"), () => load(true)) : "");
    } catch (err) {
      message.replaceChildren(notice("bad", t("The activity log could not be read"), err.message));
    }
  }

  root.append(
    header(t("Activity"), t("Configuration changes, bans, unbans, flushes and sign-ins. Stored in the statistics database when there is one, otherwise in state/activity.jsonl on this node."), button(t("Refresh"), () => load(false), { name: "bx-refresh" })),
    message,
    panel(
      null,
      null,
      el("div.table-tools", segmented(filter, FILTERS.map(([key, label]) => [key, label]), (value) => {
        filter = value;
        draw();
      }, t("Show"))),
      list,
      more,
    ),
  );
  await load(false);
  return null;
}
