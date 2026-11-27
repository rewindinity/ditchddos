import { api } from "../../api.js";
import { clear, el } from "../../dom.js";
import { editor, empty, header, notice, skeleton, toast } from "../../ui.js";
import { t } from "../../i18n.js";

export const domainHref = (name, view = "overview") => `#/d/${encodeURIComponent(name)}/${view}`;

export function domainsChanged() {
  window.dispatchEvent(new CustomEvent("domains-changed"));
}

export async function loadDomain(name) {
  const domains = await api.domains();
  return domains.find(({ domain }) => domain.domain === name) ?? null;
}

export function missing(root, name) {
  root.append(
    header(t("Domain not found")),
    empty(t("No domain named {name}", { name }), t("It may have been renamed or removed."), el("a.button", { href: "#/domains" }, t("Back to all domains"))),
  );
}

// One editable page of a domain. `build` draws its sections from the domain view, and is called
// again after every save: the controls hold the object they were drawn from, so a later edit would
// otherwise never reach the saved one.
export async function domainEditor(root, name, { view: page, title, intro, tools = [], build, saved = t("Changes saved") }) {
  const loading = skeleton(4);
  root.append(header(title, intro, ...tools), loading);
  let view;
  try {
    view = await loadDomain(name);
  } catch (err) {
    loading.remove();
    root.append(notice("bad", t("This domain could not be loaded"), err.message));
    return null;
  }
  loading.remove();
  if (!view) {
    clear(root);
    missing(root, name);
    return null;
  }

  const body = el("div");
  const beforeSave = [];
  const cleanups = [];
  const context = {
    get view() {
      return view;
    },
    beforeSave: (hook) => beforeSave.push(hook),
    onLeave: (cleanup) => cleanups.push(cleanup),
    replace: (next) => {
      view = next;
      form.clean();
      draw();
    },
  };

  const form = editor(async () => {
    for (const hook of beforeSave) await hook(view);
    view = await api.updateDomain(name, view.domain, view.revision);
    toast(saved);
    if (view.domain.domain !== name) {
      form.clean();
      domainsChanged();
      location.hash = domainHref(view.domain.domain, page);
      return;
    }
    domainsChanged();
    draw();
  });

  function draw() {
    for (const cleanup of cleanups.splice(0)) cleanup();
    beforeSave.length = 0;
    clear(body).append(...build(view, form.touch, context).filter(Boolean));
  }

  form.onDiscard(async () => {
    const fresh = await loadDomain(name);
    if (fresh) view = fresh;
    form.clean();
    draw();
  });
  draw();
  root.append(body, form.bar);
  return () => {
    for (const cleanup of cleanups.splice(0)) cleanup();
    form.clean();
  };
}
