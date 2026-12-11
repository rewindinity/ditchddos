import { api } from "../api.js";
import { el, icon } from "../dom.js";
import { ago, bytes, dateTime } from "../format.js";
import { button, confirmDialog, empty, field, header, notice, numberInput, pill, section, select, table, toast, toggle } from "../ui.js";
import { t, tn } from "../i18n.js";

const KINDS = {
  geoip: t("Country set"),
  malicious: t("Bad network or your set"),
  bots: t("Known bots"),
  asn: t("ASN set"),
  uptime: t("Uptime monitors"),
  proxies: t("Trusted proxies"),
  template: t("Error page"),
};

function exportSection() {
  const options = { redact: true, sets: true, templates: true };
  const configLink = el("a.button.button-primary", { download: "ditchddos-config.json" }, t("Download config.json"));
  const archiveLink = el("a.button.button-plain", { download: "ditchddos-backup.tar.gz" }, t("Download archive (.tar.gz)"));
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
    t("Export"),
    t("The configuration of this node, as config.json or with its IP sets and error pages."),
    option("redact", t("Hide secrets"), t("Passwords, keys, tokens and webhook URLs become <redacted>. Importing such a file keeps the secrets in force here.")),
    option("sets", t("Include IP sets in the archive")),
    option("templates", t("Include custom error pages in the archive")),
    el("div.table-tools", configLink, archiveLink),
  );
}

export function changesTable(changes) {
  if (changes.length === 0) return empty(t("No changes"), t("The configuration in the file matches the one in force."));
  return table(
    [
      { title: t("Setting"), mono: true, cell: (change) => change.path },
      { title: t("Now"), mono: true, cell: (change) => change.before ?? el("span.hint", t("Not set")) },
      { title: t("After import"), mono: true, cell: (change) => change.after ?? el("span.hint", t("Not set")) },
    ],
    changes,
  );
}

// What applying would change, and the button that applies it.
function previewResult(preview, apply, result) {
  const changedFiles = preview.files.filter((entry) => entry.status !== "same");
  return el(
    "div.import-preview",
    notice("info", t("The backup is valid"), preview.redacted_secrets_kept
      ? t("Secrets it hides are kept as they are on this node.")
      : t("Nothing changes until you apply it.")),
    el("h3.subhead", t("Configuration")),
    changesTable(preview.changes),
    preview.files.length > 0 && el("h3.subhead", t("Files")),
    preview.files.length > 0 &&
      table(
        [
          { title: t("File"), mono: true, cell: (entry) => entry.name },
          { title: t("Kind"), cell: (entry) => KINDS[entry.kind] ?? entry.kind },
          { title: "", cell: (entry) => ({ new: t("New"), changed: t("Replaces the file here"), same: t("Unchanged") })[entry.status] },
        ],
        preview.files,
      ),
    button(t("Apply this backup"), async () => {
      const sure = await confirmDialog({
        title: t("Apply this backup?"),
        body: t("{settings} and {files} change, and the result reaches every worker.", {
          settings: tn(preview.changes.length, "{n} setting", "{n} settings"),
          files: tn(changedFiles.length, "{n} file", "{n} files"),
        }),
        action: t("Apply backup"),
      });
      if (!sure) return;
      await apply();
      toast(t("Backup applied"));
      result.replaceChildren(notice("info", t("Backup applied"), t("Every change is in the activity log.")));
    }, { kind: "danger", name: "bx-upload" }),
  );
}

const EVERY = [
  ["0", t("Off")],
  ["6", t("Every 6 hours")],
  ["12", t("Every 12 hours")],
  ["24", t("Every day")],
  ["168", t("Every week")],
];

function restorePointsSection() {
  const body = el("div.stack");
  const result = el("div");
  let data = null;

  async function load() {
    try {
      data = await api.restorePoints();
      draw();
    } catch (err) {
      body.replaceChildren(notice("bad", t("Restore points could not be loaded"), err.message));
    }
  }

  function draw() {
    const schedule = structuredClone(data.schedule);
    const options = EVERY.some(([value]) => Number(value) === schedule.every_hours)
      ? EVERY
      : [...EVERY, [String(schedule.every_hours), tn(schedule.every_hours, "Every hour", "Every {n} hours")]];
    const keepNode = { on: true };
    body.replaceChildren(
      el(
        "div.field-grid",
        field(t("Make one automatically"), select(String(schedule.every_hours), options, (value) => { schedule.every_hours = Number(value); })),
        field(t("Keep the newest"), numberInput(schedule.keep, (value) => { schedule.keep = value; }, { min: 1, max: 365 }), t("Automatic ones only; those made by hand stay until deleted.")),
      ),
      toggle(schedule.include_sets, (on) => { schedule.include_sets = on; }, t("Include IP sets")),
      toggle(schedule.include_templates, (on) => { schedule.include_templates = on; }, t("Include custom error pages")),
      el(
        "div.table-tools",
        button(t("Save schedule"), async () => {
          data = await api.saveBackupSchedule(schedule);
          toast(t("Backup schedule saved"));
          draw();
        }, { kind: "primary", name: "bx-save" }),
        el("span.hint", data.next_automatic ? t("Next automatic one {next_automatic}", { next_automatic: dateTime(data.next_automatic) }) : t("No automatic restore points.")),
        el("div.table-tools-end", button(t("Make a restore point now"), async () => {
          data = await api.createRestorePoint();
          toast(t("Restore point made"));
          draw();
        }, { name: "bx-plus" })),
      ),
      toggle(true, (on) => { keepNode.on = on; }, t("Keep this node's own settings when restoring"), t("Its identity, listeners, panel account, cluster key and webhooks stay as they are.")),
      data.points.length === 0
        ? empty(t("No restore points yet"), t("Make one now, or turn the schedule on."))
        : table(
            [
              { title: t("Made"), cell: (point) => el("div.domain-cell", el("span", dateTime(point.created)), el("span.hint", ago(point.created))) },
              { title: t("How"), cell: (point) => (point.origin === "manual" ? pill("good", t("By hand")) : pill("idle", t("Automatic"))) },
              { title: t("Size"), cell: (point) => bytes(point.bytes) },
              {
                title: "",
                cell: (point) => el(
                  "div.row-actions",
                  button(t("Restore"), async () => {
                    let preview;
                    try {
                      preview = await api.previewRestorePoint(point.name, keepNode.on);
                    } catch (err) {
                      result.replaceChildren(notice("bad", t("This restore point cannot be applied"), err.message));
                      return;
                    }
                    result.replaceChildren(
                      el("h3.subhead", t("Restoring {created}", { created: dateTime(point.created) })),
                      previewResult(preview, () => api.applyRestorePoint(point.name, keepNode.on), result),
                    );
                    result.scrollIntoView({ behavior: "smooth", block: "start" });
                  }, { name: "bx-history" }),
                  el("a.button", { href: `/api/backup/points/${encodeURIComponent(point.name)}`, download: point.name }, icon("bx-download"), t("Download")),
                  button("", async () => {
                    const sure = await confirmDialog({
                      title: t("Delete this restore point?"),
                      body: t("The one made {created} is removed from this node.", { created: dateTime(point.created) }),
                      action: t("Delete"),
                    });
                    if (!sure) return;
                    data = await api.deleteRestorePoint(point.name);
                    toast(t("Restore point deleted"));
                    draw();
                  }, { name: "bx-trash", title: t("Delete this restore point"), kind: "quiet" }),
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
    t("Restore points"),
    t("Archives kept on this node with their secrets, made on a schedule or by hand. Restoring shows what changes first."),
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
      toast(t("Choose a config.json or an archive first."), "bad");
      return;
    }
    const file = state.file;
    let preview;
    try {
      preview = await api.previewImport(file, state.keepNode);
    } catch (err) {
      result.replaceChildren(notice("bad", t("This backup cannot be imported"), err.message));
      return;
    }
    result.replaceChildren(previewResult(preview, async () => {
      await api.applyImport(file, state.keepNode);
      picker.value = "";
      state.file = null;
    }, result));
  };

  return section(
    t("Import"),
    t("Checked in full, as a save would be, and shown as a diff before anything changes."),
    field(t("Backup file"), picker),
    toggle(state.keepNode, (on) => { state.keepNode = on; result.replaceChildren(); }, t("Keep this node's own settings"), t("Its identity, listeners, panel account, cluster key and webhooks stay as they are. Turn off to restore a whole node.")),
    button(t("Check backup"), check, { kind: "primary", name: "bx-check-shield" }),
    result,
  );
}

export function render(root) {
  root.append(
    header(t("Backup"), t("Restore points on a schedule, exports to keep elsewhere, and imports with a diff before anything changes.")),
    restorePointsSection(),
    exportSection(),
    importSection(),
  );
  return null;
}
