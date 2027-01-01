import { clear, el, icon } from "./dom.js";
import { LANGUAGES, t } from "./i18n.js";

const MAX_TOASTS = 3;
let toastRegion = null;

export function toast(message, kind = "good") {
  toastRegion ??= document.body.appendChild(
    el("div.toasts", { role: "status", "aria-live": "polite" }),
  );
  const names = { good: "bx-check", warn: "bx-error", bad: "bx-error" };
  const note = el(`div.toast.toast-${kind}`, icon(names[kind]), el("span", message));
  toastRegion.append(note);
  while (toastRegion.childElementCount > MAX_TOASTS) toastRegion.firstElementChild.remove();
  setTimeout(() => note.remove(), kind === "good" ? 3500 : 8000);
}

export function failure(err) {
  toast(err.message, "bad");
}

// Runs a button's action once at a time, so a double click cannot send it twice.
export function button(label, action, { kind = "plain", name, title } = {}) {
  const node = el(
    `button.button.button-${kind}`,
    { type: "button", title, "aria-label": name && !label ? title : undefined },
    name && icon(name),
    label,
  );
  node.addEventListener("click", async () => {
    node.disabled = true;
    try {
      await action();
    } catch (err) {
      failure(err);
    } finally {
      node.disabled = false;
    }
  });
  return node;
}

export function confirmDialog({ title, body, action, danger = true, cancel = t("Keep it") }) {
  return new Promise((resolve) => {
    const finish = (answer) => {
      dialog.close();
      dialog.remove();
      resolve(answer);
    };
    const dialog = el(
      "dialog.dialog",
      { oncancel: () => resolve(false) },
      el("h2", title),
      el("p", body),
      el(
        "div.dialog-actions",
        el("button.button.button-plain", { type: "button", onclick: () => finish(false) }, cancel),
        el(
          `button.button.${danger ? "button-danger" : "button-primary"}`,
          { type: "button", onclick: () => finish(true) },
          action,
        ),
      ),
    );
    document.body.append(dialog);
    dialog.showModal();
  });
}

export function formDialog({ title, intro, fields, submit, onSubmit }) {
  const error = el("p.form-error", { role: "alert", hidden: true });
  const form = el(
    "form.dialog-form",
    {
      onsubmit: async (event) => {
        event.preventDefault();
        error.hidden = true;
        try {
          await onSubmit();
          dialog.close();
          dialog.remove();
        } catch (err) {
          error.textContent = err.message;
          error.hidden = false;
        }
      },
    },
    el("h2", title),
    intro && el("p", intro),
    fields,
    error,
    el(
      "div.dialog-actions",
      el(
        "button.button.button-plain",
        {
          type: "button",
          onclick: () => {
            dialog.close();
            dialog.remove();
          },
        },
        t("Cancel"),
      ),
      el("button.button.button-primary", { type: "submit" }, submit),
    ),
  );
  const dialog = el("dialog.dialog", { oncancel: () => dialog.remove() }, form);
  document.body.append(dialog);
  dialog.showModal();
}

// Arrow keys, Home and End walk a row of tabs or choices, as screen readers announce them.
function arrowKeys(event) {
  const items = [...event.currentTarget.querySelectorAll("[role=tab], [role=radio]")];
  const at = items.indexOf(event.target);
  const next = { ArrowRight: at + 1, ArrowLeft: at - 1, Home: 0, End: items.length - 1 }[event.key];
  if (at < 0 || next === undefined) return;
  event.preventDefault();
  const strip = event.currentTarget;
  const index = (next + items.length) % items.length;
  items[index].click();
  // A choice may draw the row again, so the item is looked up once more.
  (strip.querySelectorAll("[role=tab], [role=radio]")[index] ?? items[index]).focus();
}

let nextId = 0;

export function field(label, control, hint) {
  nextId += 1;
  const id = `field-${nextId}`;
  // A control of several inputs is named through its first one.
  (control.classList.contains("duration") ? control.querySelector("input") : control).id = id;
  return el(
    "div.field",
    el("label", { for: id }, label),
    control,
    hint && el("p.hint", hint),
  );
}

export function input(value, onChange, props = {}) {
  return el("input.input", {
    type: "text",
    value: value ?? "",
    ...props,
    oninput: (event) => onChange(event.target.value),
  });
}

export function numberInput(value, onChange, props = {}) {
  return el("input.input.input-number", {
    type: "number",
    min: 0,
    value: value ?? 0,
    ...props,
    oninput: (event) => onChange(Number(event.target.value)),
  });
}

const DURATION_UNITS = [
  ["1", t("seconds")],
  ["60", t("minutes")],
  ["3600", t("hours")],
  ["86400", t("days")],
];

// Seconds shown in the largest unit that keeps them whole: 3600 reads "1 hours", not "3600".
export function durationInput(value, onChange, { min = 0, label } = {}) {
  const secs = Number(value) || 0;
  let unit = [86_400, 3600, 60].find((size) => secs >= size && secs % size === 0) ?? 1;
  let amount = secs / unit;
  const emit = () => onChange(Math.round(amount * unit));
  const least = () => Math.ceil(min / unit);
  const number = numberInput(amount, (next) => {
    amount = next;
    emit();
  }, { min: least(), step: "any", "aria-label": label });
  return el(
    "div.duration",
    number,
    select(String(unit), DURATION_UNITS, (next) => {
      unit = Number(next);
      number.min = least();
      emit();
    }, { "aria-label": t("Unit") }),
  );
}

export function textarea(value, onChange, props = {}) {
  return el("textarea.input", {
    rows: 4,
    value: value ?? "",
    spellcheck: "false",
    ...props,
    oninput: (event) => onChange(event.target.value),
  });
}

export function linesInput(values, onChange, props = {}) {
  return textarea(values.join("\n"), (text) => {
    onChange(text.split("\n").map((line) => line.trim()).filter(Boolean));
  }, props);
}

export function select(value, options, onChange, props = {}) {
  return el(
    "select.input",
    { ...props, onchange: (event) => onChange(event.target.value) },
    options.map(([optionValue, label]) =>
      el("option", { value: optionValue, selected: optionValue === value }, label),
    ),
  );
}

export function toggle(checked, onChange, label, hint, { hideLabel = false } = {}) {
  return el(
    "label.toggle",
    el("input", {
      type: "checkbox",
      checked,
      onchange: (event) => onChange(event.target.checked),
    }),
    el("span.toggle-track", { "aria-hidden": "true" }),
    el(
      hideLabel ? "span.toggle-text.screen-reader" : "span.toggle-text",
      el("span", label),
      hint && el("span.hint", hint),
    ),
  );
}

export function segmented(value, options, onChange, label) {
  const group = el("div.segmented", { role: "radiogroup", "aria-label": label, onkeydown: arrowKeys });
  const draw = (current) => {
    clear(group);
    for (const [optionValue, optionLabel] of options) {
      const active = optionValue === current;
      group.append(
        el(
          "button",
          {
            type: "button",
            role: "radio",
            "aria-checked": active ? "true" : "false",
            tabindex: active ? "0" : "-1",
            onclick: () => {
              draw(optionValue);
              onChange(optionValue);
            },
          },
          optionLabel,
        ),
      );
    }
  };
  draw(value);
  return group;
}

export function section(title, hint, ...content) {
  return el(
    "section.section",
    el("div.section-side", el("h2", title), hint && el("p.hint", hint)),
    el("div.section-body", content),
  );
}

export function notice(kind, title, body, action) {
  const names = { info: "bx-info-circle", warn: "bx-error", bad: "bx-error" };
  return el(
    `div.notice.notice-${kind}`,
    icon(names[kind]),
    el("div", el("strong", title), body && el("p", body), action),
  );
}

export function empty(title, body, action) {
  return el("div.empty", el("strong", title), body && el("p", body), action);
}

export function header(title, intro, ...tools) {
  return el(
    "header.page-header",
    el("div", el("h1", title), intro && el("p.intro", intro)),
    tools.length > 0 && el("div.page-tools", tools),
  );
}

// On phones each row is a card: its first cell is the heading, the others sit under their column's
// name. `card: "inline"` puts a short cell beside its neighbours, `card: "bare"` also drops its name.
export function table(columns, rows, { rowKey } = {}) {
  return el(
    "div.table-frame.table-cards",
    { tabindex: "0", role: "region", "aria-label": t("Scrollable table") },
    el(
      "table.table",
      el("thead", el("tr", columns.map((column) => el("th", { scope: "col" }, column.title)))),
      el(
        "tbody",
        rows.map((row) =>
          el(
            "tr",
            { "data-key": rowKey?.(row) },
            columns.map((column, index) =>
              el(
                `td${column.mono ? ".mono" : ""}.card-${column.card ?? (index === 0 ? "head" : "row")}`,
                typeof column.title === "string" && column.title ? { "data-label": column.title } : null,
                column.cell(row),
              ),
            ),
          ),
        ),
      ),
    ),
  );
}

// Renders and keeps a save bar, which only appears once something has changed.
// `extra` buttons stand between discarding and saving.
export function editor(onSave, ...extra) {
  let dirty = false;
  let onDiscard = null;
  const bar = el(
    "div.save-bar",
    { hidden: true },
    el("span", t("Unsaved changes")),
    button(t("Discard"), () => onDiscard?.(), { kind: "plain" }),
    ...extra,
    button(t("Save changes"), async () => {
      await onSave();
      setDirty(false);
    }, { kind: "primary" }),
  );

  function setDirty(next) {
    dirty = next;
    bar.hidden = !next;
    window.dispatchEvent(new CustomEvent("dirty", { detail: next }));
  }

  return {
    bar,
    touch: () => setDirty(true),
    clean: () => setDirty(false),
    onDiscard: (handler) => {
      onDiscard = handler;
    },
    get dirty() {
      return dirty;
    },
  };
}

export function actionOf(rule) {
  return typeof rule === "string" ? { action: rule, ban_secs: null } : rule;
}

const ACTIONS = [
  ["pass", t("Allow")],
  ["challenge", t("Challenge")],
  ["drop", t("Block")],
  ["full-drop", t("Block and ban")],
];

export const actionName = (value) =>
  ACTIONS.find(([action]) => action === value)?.[1] ?? value;

export const CHALLENGE_TYPES = [
  ["js_pow", t("Invisible proof of work")],
  ["total_basic", t("I'm not a robot")],
  ["math", t("Math problem")],
  ["color", t("Pick a color")],
  ["balloons", t("Pop the balloons")],
  ["turnstile", t("Cloudflare Turnstile")],
  ["managed", t("Managed: browser check, a puzzle only when in doubt")],
];

// A rule's challenge type, where "" means the domain's own.
export function challengeSelect(value, onChange, label) {
  return select(value ?? "", [["", t("Domain's challenge")], ...CHALLENGE_TYPES], onChange, {
    "aria-label": t("{label}: challenge type", { label }),
    title: t("The challenge this rule serves. A cookie for an easier one does not pass it."),
  });
}

// Edits a rule action, plus its ban length when it bans or its challenge type when it challenges.
export function actionControl(rule, onChange, label, { defaultBanSecs, actions = ACTIONS } = {}) {
  const current = actionOf(rule);
  const seconds = el("input.input.input-number", {
    type: "number",
    min: 0,
    placeholder: defaultBanSecs ? String(defaultBanSecs) : "",
    value: current.ban_secs ?? "",
    title: t("Ban length in seconds. Leave empty for the domain default."),
    "aria-label": t("{label}: ban length in seconds", { label }),
    hidden: current.action !== "full-drop",
    oninput: emit,
  });
  let challenge = current.challenge ?? "";
  const kind = challengeSelect(challenge, (value) => {
    challenge = value;
    emit();
  }, label);
  kind.hidden = current.action !== "challenge";
  const choice = select(current.action, actions, () => {
    seconds.hidden = choice.value !== "full-drop";
    kind.hidden = choice.value !== "challenge";
    emit();
  }, { "aria-label": label });

  function emit() {
    const banSecs = seconds.value === "" ? null : Number(seconds.value);
    if (choice.value === "full-drop" && banSecs !== null) {
      onChange({ action: choice.value, ban_secs: banSecs });
    } else if (choice.value === "challenge" && challenge) {
      onChange({ action: choice.value, challenge });
    } else {
      onChange(choice.value);
    }
  }

  return el("div.action-control", choice, seconds, kind);
}

// One stable place for the TLS stack of a JA4 entry: its last two sections.
export function ja4Stack(entry) {
  const parts = entry.trim().split("_");
  return parts.length >= 2 ? parts.slice(-2).join("_") : entry;
}

export function statusDot(kind, label) {
  const names = { good: "bx-check", warn: "bx-error", bad: "bx-x", idle: "bx-minus" };
  return el(`span.status.status-${kind}`, icon(names[kind]), label);
}

export function pill(kind, label) {
  const names = { good: "bx-check-circle", warn: "bx-error", bad: "bx-error-circle", idle: "bx-minus-circle" };
  return el(`span.pill.pill-${kind}`, icon(names[kind]), label);
}

export function panel(title, hint, ...content) {
  return el(
    "section.panel",
    (title || hint) && el("div.panel-head", title && el("h2", title), hint && el("p.hint", hint)),
    content,
  );
}

export function groupTitle(title, hint) {
  return el("div.group-title", el("h2", title), hint && el("p", hint));
}

export function facts(pairs) {
  return el(
    "dl.facts",
    pairs.filter(Boolean).map(([term, value]) => el("div", el("dt", term), el("dd", value))),
  );
}

export function skeleton(lines = 3) {
  return el("div.skeleton", { "aria-hidden": "true" }, Array.from({ length: lines }, () => el("span")));
}

export function searchInput(value, onInput, placeholder = t("Search")) {
  return el(
    "label.search",
    icon("bx-search"),
    el("span.screen-reader", placeholder),
    el("input.input", {
      type: "search",
      value: value ?? "",
      placeholder,
      oninput: (event) => onInput(event.target.value),
    }),
  );
}

// Tabs drawn as links keep the browser's history; `onSelect` tabs stay on one address.
export function tabs(items, current, onSelect) {
  return el(
    "div.tabs",
    { role: "tablist", onkeydown: arrowKeys },
    items.map(([value, label, extra]) => {
      const selected = value === current;
      const props = {
        role: "tab",
        "aria-selected": selected ? "true" : "false",
        tabindex: selected ? "0" : "-1",
      };
      const content = [label, extra !== undefined && extra !== null && el("span.tab-count", String(extra))];
      return onSelect
        ? el("button", { type: "button", ...props, onclick: () => onSelect(value) }, content)
        : el("a", { href: value, ...props }, content);
    }),
  );
}

export function downloadJson(fileName, value) {
  const blob = new Blob([`${JSON.stringify(value, null, 2)}\n`], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const link = el("a", { href: url, download: fileName, hidden: true });
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function copyButton(text, label = t("Copy")) {
  return button(label, async () => {
    await navigator.clipboard.writeText(text);
    toast(t("Copied"));
  }, { name: "bx-copy" });
}

// Asks for the exact name before an action that cannot be undone.
export function typeToConfirm({ title, body, name, action }) {
  return new Promise((resolve) => {
    let typed = "";
    const go = el("button.button.button-danger", { type: "submit", disabled: true }, action);
    const finish = (answer) => {
      dialog.close();
      dialog.remove();
      resolve(answer);
    };
    const dialog = el(
      "dialog.dialog",
      { oncancel: () => resolve(false) },
      el(
        "form.dialog-form",
        {
          onsubmit: (event) => {
            event.preventDefault();
            if (typed === name) finish(true);
          },
        },
        el("h2", title),
        el("p", body),
        field(t("Type {name} to confirm", { name }), input("", (value) => {
          typed = value.trim();
          go.disabled = typed !== name;
        }, { autocomplete: "off", spellcheck: "false" })),
        el(
          "div.dialog-actions",
          el("button.button.button-plain", { type: "button", onclick: () => finish(false) }, t("Keep it")),
          go,
        ),
      ),
    );
    document.body.append(dialog);
    dialog.showModal();
  });
}

const CAPTCHAS = CHALLENGE_TYPES.filter(([value]) => value !== "js_pow" && value !== "managed");

export const VERDICTS = [
  ["pass", t("Allow")],
  ["challenge", t("Challenge")],
  ["js", t("JS challenge")],
  ["captcha", t("Captcha")],
  ["drop", t("Block")],
  ["full-drop", t("Block + ban")],
];

function verdictOf(rule) {
  const { action, challenge } = actionOf(rule);
  if (action !== "challenge") return action;
  if (!challenge) return "challenge";
  return challenge === "js_pow" ? "js" : "captcha";
}

const BAN_LENGTHS = [
  ["", t("Default ban length")],
  ["600", t("10 minutes")],
  ["3600", t("1 hour")],
  ["86400", t("24 hours")],
  ["604800", t("7 days")],
  ["custom", t("Custom")],
];

// The usual ban lengths as a menu; any other length is typed. `null` follows the domain's default.
function banLength(secs, onChange, label) {
  const name = t("{label}: ban length", { label });
  const holder = el("div.ban-length");
  const custom = (value) => holder.replaceChildren(durationInput(value, onChange, { min: 1, label: name }));
  const known = secs === null || BAN_LENGTHS.some(([value]) => value === String(secs));
  if (!known) {
    custom(secs);
    return holder;
  }
  holder.append(select(secs === null ? "" : String(secs), BAN_LENGTHS, (value) => {
    if (value !== "custom") {
      onChange(value === "" ? null : Number(value));
      return;
    }
    custom(7200);
    onChange(7200);
  }, { "aria-label": name }));
  return holder;
}

// The rule matrix's action as a menu, its colour showing how strict it is, plus the ban length or the
// captcha kind where those apply. Emits the same shapes as `actionControl`.
export function verdictControl(rule, onChange, label, { allow = VERDICTS.map(([value]) => value) } = {}) {
  const current = actionOf(rule);
  let verdict = verdictOf(rule);
  let banSecs = current.ban_secs ?? null;
  let captcha = current.challenge && current.challenge !== "js_pow" ? current.challenge : "total_basic";

  const seconds = banLength(banSecs, (value) => {
    banSecs = value;
    emit();
  }, label);
  const kind = select(captcha, CAPTCHAS, (value) => {
    captcha = value;
    emit();
  }, { "aria-label": t("{label}: captcha kind", { label }) });
  const extra = el("div.verdict-extra");
  const choice = select(verdict, VERDICTS.filter(([value]) => allow.includes(value)), (value) => {
    verdict = value;
    draw();
    emit();
  }, { "aria-label": label });
  choice.classList.add("verdict-select");

  function emit() {
    if (verdict === "full-drop" && banSecs !== null) onChange({ action: "full-drop", ban_secs: banSecs });
    else if (verdict === "js") onChange({ action: "challenge", challenge: "js_pow" });
    else if (verdict === "captcha") onChange({ action: "challenge", challenge: captcha });
    else onChange(verdict);
  }

  function draw() {
    choice.dataset.verdict = verdict;
    extra.replaceChildren(
      ...(verdict === "full-drop" ? [seconds] : []),
      ...(verdict === "captcha" ? [kind] : []),
    );
  }
  draw();
  return el("div.matrix-controls", extra, choice);
}

// Keeps the chosen tab in the address without a new history entry, so a reload or a shared link
// opens the same tab.
function keepTab(key) {
  const parts = location.hash.replace(/^#\/?/, "").split("/");
  const base = parts[0] === "d" ? parts.slice(0, 3) : parts.slice(0, 1);
  history.replaceState(null, "", `#/${[...base, key].join("/")}`);
  window.dispatchEvent(new CustomEvent("tab-changed"));
}

// Tabs that only show and hide their panes: everything stays drawn, so saving works the same as on
// one long page. `items` are [key, label, hint].
export function paneTabs(items, current) {
  const known = items.some(([key]) => key === current) ? current : items[0][0];
  const panes = new Map(items.map(([key]) => [key, el("div.tab-pane", { "data-pane": key, hidden: key !== known })]));
  const strip = el("div.tabs.page-tabs", { role: "tablist", onkeydown: arrowKeys });
  const hint = el("p.hint.tab-hint");
  let active = known;

  function choose(key) {
    active = key;
    for (const [paneKey, pane] of panes) pane.hidden = paneKey !== key;
    keepTab(key);
    draw();
  }

  function draw() {
    strip.replaceChildren(
      ...items.map(([key, label]) => el(
        "button",
        {
          type: "button",
          role: "tab",
          "aria-selected": key === active ? "true" : "false",
          tabindex: key === active ? "0" : "-1",
          onclick: () => choose(key),
        },
        label,
      )),
    );
    const entry = items.find(([key]) => key === active);
    hint.textContent = entry?.[2] ?? "";
    hint.hidden = !entry?.[2];
    reveal();
  }
  // On a narrow screen the strip scrolls sideways; the open tab must not be the one cut off.
  function reveal() {
    const open = strip.querySelector("[aria-selected=true]");
    const before = open.getBoundingClientRect().left - strip.getBoundingClientRect().left;
    strip.scrollLeft += before - (strip.clientWidth - open.offsetWidth) / 2;
  }
  draw();
  requestAnimationFrame(reveal);
  return {
    nodes: [strip, hint, ...panes.values()],
    pane: (key) => panes.get(key),
    choose,
    get active() {
      return active;
    },
  };
}

const root = document.documentElement;

export const expertView = () => root.dataset.view === "expert";

// The simple view folds what most people never change; the expert view opens it all. Nothing is
// drawn again, so switching keeps unsaved edits.
export function setView(view) {
  root.dataset.view = view;
  try {
    localStorage.setItem("ditch.view", view);
  } catch {
    // Private windows refuse storage; the choice then lasts until a reload.
  }
  for (const part of document.querySelectorAll("details.advanced")) part.open = view === "expert";
  window.dispatchEvent(new CustomEvent("view-changed"));
}

export function viewSwitch() {
  return segmented(expertView() ? "expert" : "simple", [["simple", t("Simple")], ["expert", t("Expert")]], setView, t("Panel view"));
}

// Parts opened by hand stay open when a save draws the page again.
const opened = new Set();
const foldProps = (title) => ({
  open: expertView() || opened.has(title),
  ontoggle: (event) => {
    if (event.target !== event.currentTarget) return;
    if (event.target.open) opened.add(title);
    else opened.delete(title);
  },
});

// Settings most people never change, folded away until someone opens them.
export function advanced(summary, ...content) {
  return el("details.advanced", foldProps(summary), el("summary", summary), el("div.advanced-body", content));
}

// Whole sections folded the same way, with a line that says what is inside.
export function fold(title, hint, ...content) {
  return el(
    "details.advanced.fold",
    foldProps(title),
    el("summary", el("span.fold-title", el("strong", title), hint && el("span.hint", hint))),
    el("div.fold-body", content),
  );
}

export function matrixRow(name, hint, control) {
  return el("div.matrix-row", el("div.matrix-name", el("strong", name), hint && el("span.hint", hint)), control);
}

export function infoDialog(title, ...content) {
  const close = () => {
    dialog.close();
    dialog.remove();
  };
  const dialog = el(
    "dialog.dialog",
    { oncancel: () => dialog.remove() },
    el("h2", title),
    content,
    el("div.dialog-actions", el("button.button", { type: "button", onclick: close }, t("Close"))),
  );
  document.body.append(dialog);
  dialog.showModal();
  return dialog;
}

// For challenge and error pages: "auto" follows the visitor's Accept-Language.
export const pageLanguageOptions = () => [
  ["auto", t("The visitor's browser language")],
  ...LANGUAGES.map(({ code, name }) => [code, name]),
];
