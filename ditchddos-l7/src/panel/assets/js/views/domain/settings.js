import { api } from "../../api.js";
import { el } from "../../dom.js";
import { button, downloadJson, field, input, section, toast, toggle, typeToConfirm } from "../../ui.js";
import { domainSection } from "../underattack.js";
import { domainEditor, domainsChanged } from "./common.js";
import { t } from "../../i18n.js";

const SECRET_KEYS = ["turnstile_secret_key"];

function exportable(domain) {
  const copy = structuredClone(domain);
  for (const key of SECRET_KEYS) {
    if (copy.challenge?.[key]) copy.challenge[key] = "<redacted>";
  }
  return copy;
}

export async function render(root, { domain: name }) {
  return domainEditor(root, name, {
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
        section(
          t("Export"),
          t("This domain's configuration as JSON, with secrets redacted, for review or to add it elsewhere."),
          button(t("Download configuration"), async () => {
            downloadJson(`${domain.domain.replace("*.", "wildcard.")}.json`, exportable(domain));
            toast(t("Configuration downloaded"));
          }, { name: "bx-download" }),
        ),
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
