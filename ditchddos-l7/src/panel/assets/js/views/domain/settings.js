import { api } from "../../api.js";
import { el, icon } from "../../dom.js";
import { dateTime } from "../../format.js";
import { button, confirmDialog, field, input, notice, section, select, toast, toggle, typeToConfirm } from "../../ui.js";
import { changesTable } from "../backup.js";
import { domainSection } from "../underattack.js";
import { domainClusterSection } from "../clusters.js";
import { domainEditor, domainsChanged } from "./common.js";
import { t } from "../../i18n.js";

// Shows what a backup would change in this domain, and applies it once confirmed.
function restorePreview(name, source, result) {
  const show = async () => {
    let preview;
    try {
      preview = await api.domainRestore(name, "preview", source);
    } catch (err) {
      result.replaceChildren(notice("bad", t("This backup cannot be restored"), err.message));
      return;
    }
    result.replaceChildren(
      preview.copied_from
        ? notice("info", t("Settings of another domain"), t("The backup holds {other}; its settings are copied onto {name}.", { other: preview.copied_from, name }))
        : false,
      ...preview.warnings.map((warning) => notice("warn", t("Kept as it is"), warning)),
      changesTable(preview.changes),
      preview.changes.length > 0 && button(t("Restore these settings"), async () => {
        const sure = await confirmDialog({
          title: t("Restore {name}?", { name }),
          body: t("Every setting of this domain is replaced by the backup's, and the result reaches every worker. Secrets the backup hides stay as they are."),
          action: t("Restore"),
        });
        if (!sure) return;
        await api.domainRestore(name, "apply", source);
        window.dispatchEvent(new CustomEvent("dirty", { detail: false }));
        toast(t("Restored {name}", { name }));
        location.reload();
      }, { kind: "danger", name: "bx-history" }),
    );
  };
  show();
}

function backupSection(name) {
  const result = el("div");
  const points = el("div");
  const picker = el("input", {
    type: "file",
    accept: ".json,.gz,application/json,application/gzip",
    "aria-label": t("Backup file"),
    onchange: async (event) => {
      const [file] = event.target.files;
      if (file) restorePreview(name, { body: new Uint8Array(await file.arrayBuffer()) }, result);
    },
  });
  api.restorePoints().then((data) => {
    if (data.points.length === 0) return;
    let chosen = data.points[0].name;
    points.replaceChildren(
      field(t("Or from a restore point"), el(
        "div.table-tools",
        select(chosen, data.points.map((point) => [point.name, dateTime(point.created)]), (value) => { chosen = value; }),
        button(t("Show changes"), async () => restorePreview(name, { point: chosen }, result), { name: "bx-search" }),
      )),
    );
  }).catch(() => {});
  return section(
    t("Backup"),
    t("Download this domain's settings with secrets hidden, or bring them back from such a file, a config.json, a backup archive or a restore point. A file from another domain copies its settings here. You see every change before it applies."),
    el("a.button", { href: `/api/domains/${encodeURIComponent(name)}/export`, download: `${name.replace("*.", "wildcard.")}.json` }, icon("bx-download"), t("Download configuration")),
    field(t("Restore from a file"), picker),
    points,
    result,
  );
}

export async function render(root, { domain: name }) {
  return domainEditor(root, name, {
    scopes: ["domains"],
    view: "settings",
    title: t("Settings"),
    intro: t("This domain's name, whether it is protected, its Under Attack behavior, and removal."),
    build: (view, touch) => {
      const { domain } = view;
      return [
        section(
          t("Name"),
          t("Renaming moves every rule with it. Point the new name's DNS at the cluster first."),
          field(t("Domain"), input(domain.domain, (value) => {
            domain.domain = value.trim();
            touch();
          }, { autocapitalize: "none", spellcheck: "false" })),
        ),
        section(
          t("Protection"),
          t("Pausing forwards every request without WAF rules, challenges or Under Attack mode, for example while finding a false positive. Bans and limits on connections still apply."),
          toggle(!domain.waf.paused, (on) => {
            domain.waf.paused = !on;
            touch();
          }, t("Protect this domain"), domain.waf.paused ? t("Paused: save to resume.") : t("On: every rule applies.")),
        ),
        domainSection(domain, touch),
        domainClusterSection(name),
        backupSection(name),
        el(
          "section.section.danger-zone",
          el("div.section-side", el("h2", t("Danger zone")), el("p.hint", t("Deleting stops serving the domain on every node as soon as they sync. It cannot be undone, but an export or a restore point brings it back."))),
          el(
            "div.section-body",
            button(t("Delete this domain"), async () => {
              const sure = await typeToConfirm({
                title: t("Delete {name}?", { name }),
                body: t("Its endpoint, certificate settings and every rule are removed."),
                name,
                action: t("Delete domain"),
              });
              if (!sure) return;
              await api.deleteDomain(name);
              window.dispatchEvent(new CustomEvent("dirty", { detail: false }));
              toast(t("Deleted {name}", { name }));
              domainsChanged();
              location.hash = "#/domains";
            }, { kind: "danger", name: "bx-trash" }),
          ),
        ),
      ];
    },
  });
}
