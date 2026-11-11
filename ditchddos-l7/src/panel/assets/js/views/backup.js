import { api } from "../api.js";
import { el, icon } from "../dom.js";
import { ago, bytes, dateTime } from "../format.js";
import { button, confirmDialog, empty, field, header, notice, numberInput, pill, section, select, table, toast, toggle } from "../ui.js";

const KINDS = {
  geoip: "Country set",
  malicious: "Bad network or your set",
  bots: "Known bots",
  asn: "ASN set",
  uptime: "Uptime monitors",
  proxies: "Trusted proxies",
  template: "Error page",
};

function exportSection() {
  const options = { redact: true, sets: true, templates: true };
  const configLink = el("a.button.button-primary", { download: "ditchddos-config.json" }, "Download config.json");
  const archiveLink = el("a.button.button-plain", { download: "ditchddos-backup.tar.gz" }, "Download archive (.tar.gz)");
  const update = () => {
    configLink.href = `/api/backup/config?redact=${options.redact}`;
    archiveLink.href = `/api/backup/archive?redact=${options.redact}&sets=${options.sets}&templates=${options.templates}`;
  };
  update();
  const option = (key, label, hint) =>
    toggle(options[key], (on) => {
      options[key] = on;
      update();
    }, label, hint);
  return section(
    "Export",
    "The configuration of this node, as config.json or with its IP sets and error pages.",
    option("redact", "Hide secrets", "Passwords, keys, tokens and webhook URLs become <redacted>. Importing such a file keeps the secrets in force here."),
    option("sets", "Include IP sets in the archive"),
    option("templates", "Include custom error pages in the archive"),
    el("div.table-tools", configLink, archiveLink),
  );
}

function changesTable(changes) {
  if (changes.length === 0) return empty("No changes", "The configuration in the file matches the one in force.");
  return table(
    [
      { title: "Setting", mono: true, cell: (change) => change.path },
      { title: "Now", mono: true, cell: (change) => change.before ?? el("span.hint", "Not set") },
      { title: "After import", mono: true, cell: (change) => change.after ?? el("span.hint", "Not set") },
    ],
    changes,
  );
}

// What applying would change, and the button that applies it.
function previewResult(preview, apply, result) {
  const changedFiles = preview.files.filter((entry) => entry.status !== "same");
  return el(
    "div.import-preview",
    notice("info", "The backup is valid", preview.redacted_secrets_kept
      ? "Secrets it hides are kept as they are on this node."
      : "Nothing changes until you apply it."),
    el("h3.subhead", "Configuration"),
    changesTable(preview.changes),
    preview.files.length > 0 && el("h3.subhead", "Files"),
    preview.files.length > 0 &&
      table(
        [
          { title: "File", mono: true, cell: (entry) => entry.name },
          { title: "Kind", cell: (entry) => KINDS[entry.kind] ?? entry.kind },
          { title: "", cell: (entry) => ({ new: "New", changed: "Replaces the file here", same: "Unchanged" })[entry.status] },
        ],
        preview.files,
      ),
    button("Apply this backup", async () => {
      const sure = await confirmDialog({
        title: "Apply this backup?",
        body: `${preview.changes.length} settings and ${changedFiles.length} files change, and the result reaches every worker.`,
        action: "Apply backup",
      });
      if (!sure) return;
      await apply();
      toast("Backup applied");
      result.replaceChildren(notice("info", "Backup applied", "Every change is in the activity log."));
    }, { kind: "danger", name: "bx-upload" }),
  );
}

const EVERY = [
  ["0", "Off"],
  ["6", "Every 6 hours"],
  ["12", "Every 12 hours"],
  ["24", "Every day"],
  ["168", "Every week"],
];

function restorePointsSection() {
  const body = el("div");
  const result = el("div");
  let data = null;

  async function load() {
    try {
      data = await api.restorePoints();
      draw();
    } catch (err) {
      body.replaceChildren(notice("bad", "Restore points could not be loaded", err.message));
    }
  }

  function draw() {
    const schedule = structuredClone(data.schedule);
    const options = EVERY.some(([value]) => Number(value) === schedule.every_hours)
      ? EVERY
      : [...EVERY, [String(schedule.every_hours), `Every ${schedule.every_hours} hours`]];
    const keepNode = { on: true };
    body.replaceChildren(
      el(
        "div.field-grid",
        field("Make one automatically", select(String(schedule.every_hours), options, (value) => { schedule.every_hours = Number(value); })),
        field("Keep the newest", numberInput(schedule.keep, (value) => { schedule.keep = value; }, { min: 1, max: 365 }), "Automatic ones only; those made by hand stay until deleted."),
      ),
      toggle(schedule.include_sets, (on) => { schedule.include_sets = on; }, "Include IP sets"),
      toggle(schedule.include_templates, (on) => { schedule.include_templates = on; }, "Include custom error pages"),
      el(
        "div.table-tools",
        button("Save schedule", async () => {
          data = await api.saveBackupSchedule(schedule);
          toast("Backup schedule saved");
          draw();
        }, { kind: "primary", name: "bx-save" }),
        el("span.hint", data.next_automatic ? `Next automatic one ${dateTime(data.next_automatic)}` : "No automatic restore points."),
        el("div.table-tools-end", button("Make a restore point now", async () => {
          data = await api.createRestorePoint();
          toast("Restore point made");
          draw();
        }, { name: "bx-plus" })),
      ),
      toggle(true, (on) => { keepNode.on = on; }, "Keep this node's own settings when restoring", "Its identity, listeners, panel account, cluster key and webhooks stay as they are."),
      data.points.length === 0
        ? empty("No restore points yet", "Make one now, or turn the schedule on.")
        : table(
            [
              { title: "Made", cell: (point) => el("div.domain-cell", el("span", dateTime(point.created)), el("span.hint", ago(point.created))) },
              { title: "How", cell: (point) => (point.origin === "manual" ? pill("good", "By hand") : pill("idle", "Automatic")) },
              { title: "Size", cell: (point) => bytes(point.bytes) },
              {
                title: "",
                cell: (point) => el(
                  "div.row-actions",
                  button("Restore", async () => {
                    let preview;
                    try {
                      preview = await api.previewRestorePoint(point.name, keepNode.on);
                    } catch (err) {
                      result.replaceChildren(notice("bad", "This restore point cannot be applied", err.message));
                      return;
                    }
                    result.replaceChildren(
                      el("h3.subhead", `Restoring ${dateTime(point.created)}`),
                      previewResult(preview, () => api.applyRestorePoint(point.name, keepNode.on), result),
                    );
                    result.scrollIntoView({ behavior: "smooth", block: "start" });
                  }, { name: "bx-history" }),
                  el("a.button", { href: `/api/backup/points/${encodeURIComponent(point.name)}`, download: point.name }, icon("bx-download"), "Download"),
                  button("", async () => {
                    const sure = await confirmDialog({
                      title: "Delete this restore point?",
                      body: `The one made ${dateTime(point.created)} is removed from this node.`,
                      action: "Delete",
                    });
                    if (!sure) return;
                    data = await api.deleteRestorePoint(point.name);
                    toast("Restore point deleted");
                    draw();
                  }, { name: "bx-trash", title: "Delete this restore point", kind: "quiet" }),
                ),
              },
            ],
            data.points,
            { rowKey: (point) => point.name },
          ),
      result,
    );
    body.querySelector(".table-frame")?.classList.add("table-sticky");
  }

  load();
  return section(
    "Restore points",
    "Archives kept on this node with their secrets, made on a schedule or by hand. Restoring shows what changes first.",
    body,
  );
}

function importSection() {
  const state = { file: null, keepNode: true };
  const result = el("div");
  const picker = el("input", {
    type: "file",
    accept: ".json,.gz,.tgz,application/json,application/gzip",
    onchange: (event) => {
      [state.file] = event.target.files;
      result.replaceChildren();
    },
  });

  const check = async () => {
    if (!state.file) {
      toast("Choose a config.json or an archive first.", "bad");
      return;
    }
    const file = state.file;
    let preview;
    try {
      preview = await api.previewImport(file, state.keepNode);
    } catch (err) {
      result.replaceChildren(notice("bad", "This backup cannot be imported", err.message));
      return;
    }
    result.replaceChildren(previewResult(preview, async () => {
      await api.applyImport(file, state.keepNode);
      picker.value = "";
      state.file = null;
    }, result));
  };

  return section(
    "Import",
    "Checked in full, as a save would be, and shown as a diff before anything changes.",
    field("Backup file", picker),
    toggle(state.keepNode, (on) => { state.keepNode = on; result.replaceChildren(); }, "Keep this node's own settings", "Its identity, listeners, panel account, cluster key and webhooks stay as they are. Turn off to restore a whole node."),
    button("Check backup", check, { kind: "primary", name: "bx-check-shield" }),
    result,
  );
}

export function render(root) {
  root.append(
    header("Backup", "Restore points on a schedule, exports to keep elsewhere, and imports with a diff before anything changes."),
    restorePointsSection(),
    exportSection(),
    importSection(),
  );
  return null;
}
