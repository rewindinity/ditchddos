import { api } from "../../api.js";
import { clear, el } from "../../dom.js";
import { editor, empty, header, notice, paneTabs, skeleton, toast } from "../../ui.js";
import { t } from "../../i18n.js";
import { scopeName } from "../edgesync.js";
import { previewButton, saveDomain } from "./impact.js";

export const domainHref = (name, view = "overview") => `#/d/${encodeURIComponent(name)}/${view}`;

export function domainsChanged() {
  window.dispatchEvent(new CustomEvent("domains-changed"));
}

export async function loadDomain(name) {
  try {
    return await api.domain(name);
  } catch (err) {
    if (err.status === 404) return null;
    throw err;
  }
}

export function missing(root, name) {
  root.append(
    header(t("Domain not found")),
    empty(t("No domain named {name}", { name }), t("It may have been renamed or removed."), el("a.button", { href: "#/domains" }, t("Back to all domains"))),
  );
}

// What the source of this node manages of a domain it sent, or null. Without access to the
// cluster, or on a node that takes no pushes, nothing is managed.
async function managedBySource(name) {
  try {
    const overview = await api.cluster();
    const scopes = overview.managed_domains?.[name];
    return scopes ? { source: overview.source, scopes } : null;
  } catch {
    return null;
  }
}

// One editable page of a domain. `build` draws its sections from the domain view, and is called
// again after every save: the controls hold the object they were drawn from, so a later edit would
// otherwise never reach the saved one.
// With `tabs` ([{ key, label, hint, build }]) each tab draws its own sections, and `build` draws what
// stays above them. Every tab stays drawn, so a save covers edits made on any of them.
// `scopes` are the sync scopes this page edits. When the source manages all of them, the page is
// read-only here: a save would be refused, and the next push would undo it.
export async function domainEditor(root, name, { view: page, title, intro, tools = [], build, tabs = null, tab = null, saved = t("Changes saved"), scopes = [] }) {
  const loading = skeleton(4);
  root.append(header(title, intro, ...tools), loading);
  let view;
  let managed;
  try {
    [view, managed] = await Promise.all([loadDomain(name), scopes.length ? managedBySource(name) : null]);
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

  const covered = managed ? scopes.filter((scope) => managed.scopes.includes(scope)) : [];
  const locked = covered.length > 0 && covered.length === scopes.length;
  if (covered.length) {
    root.append(notice(
      "info",
      t("Managed by {source}", { source: managed.source }),
      locked
        ? t("This page follows {source}: change it there, or promote this node on its Clusters page to edit it here.", { source: managed.source })
        : t("Some settings on this page follow {source} and are refused here: {scopes}.", { source: managed.source, scopes: covered.map(scopeName).join(", ") }),
    ));
  }
  const body = locked ? el("fieldset.locked", { disabled: true }) : el("div");
  const top = el("div");
  const tabbed = tabs ? paneTabs(tabs.map(({ key, label, hint }) => [key, label, hint]), tab) : null;
  body.append(top, ...(tabbed?.nodes ?? []));
  const beforeSave = [];
  const cleanups = [];
  const context = {
    get view() {
      return view;
    },
    beforeSave: (hook) => beforeSave.push(hook),
    // Draws every section again from the same unsaved view, after one control changed others.
    redraw: () => draw(),
    onLeave: (cleanup) => cleanups.push(cleanup),
    replace: (next) => {
      view = next;
      form.clean();
      draw();
    },
  };

  const form = editor(async () => {
    for (const hook of beforeSave) await hook(view);
    view = await saveDomain(name, view);
    toast(saved);
    if (view.domain.domain !== name) {
      form.clean();
      domainsChanged();
      location.hash = domainHref(view.domain.domain, page);
      return;
    }
    domainsChanged();
    draw();
  }, previewButton(name, () => view));

  function draw() {
    for (const cleanup of cleanups.splice(0)) cleanup();
    beforeSave.length = 0;
    clear(top).append(...(build?.(view, form.touch, context) ?? []).filter(Boolean));
    for (const entry of tabs ?? []) {
      clear(tabbed.pane(entry.key)).append(...entry.build(view, form.touch, context).filter(Boolean));
    }
  }

  form.onDiscard(async () => {
    const fresh = await loadDomain(name);
    if (fresh) view = fresh;
    form.clean();
    draw();
  });
  draw();
  root.append(body, locked ? "" : form.bar);
  return () => {
    for (const cleanup of cleanups.splice(0)) cleanup();
    form.clean();
  };
}
