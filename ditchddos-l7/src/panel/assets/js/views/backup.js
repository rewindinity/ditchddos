import { api } from "../api.js";
import { el } from "../dom.js";
import { button, confirmDialog, empty, field, header, notice, section, table, toast, toggle } from "../ui.js";

const KINDS = {
  geoip: "Country set",
  malicious: "Malicious set",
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
    const changedFiles = preview.files.filter((entry) => entry.status !== "same");
    result.replaceChildren(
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
        await api.applyImport(file, state.keepNode);
        toast("Backup applied");
        result.replaceChildren(notice("info", "Backup applied", "Every change is in the activity log."));
        picker.value = "";
        state.file = null;
      }, { kind: "danger", name: "bx-upload" }),
    );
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
  root.append(header("Backup", null), exportSection(), importSection());
  return null;
}
