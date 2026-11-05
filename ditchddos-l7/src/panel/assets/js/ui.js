import { clear, el, icon } from "./dom.js";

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

export function confirmDialog({ title, body, action, danger = true }) {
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
        el("button.button.button-plain", { type: "button", onclick: () => finish(false) }, "Keep it"),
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
        "Cancel",
      ),
      el("button.button.button-primary", { type: "submit" }, submit),
    ),
  );
  const dialog = el("dialog.dialog", { oncancel: () => dialog.remove() }, form);
  document.body.append(dialog);
  dialog.showModal();
}

let nextId = 0;

export function field(label, control, hint) {
  nextId += 1;
  const id = `field-${nextId}`;
  control.id = id;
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
  const group = el("div.segmented", { role: "radiogroup", "aria-label": label });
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

export function table(columns, rows, { rowKey } = {}) {
  return el(
    "div.table-frame",
    { tabindex: "0", role: "region", "aria-label": "Scrollable table" },
    el(
      "table.table",
      el("thead", el("tr", columns.map((column) => el("th", { scope: "col" }, column.title)))),
      el(
        "tbody",
        rows.map((row) =>
          el(
            "tr",
            { "data-key": rowKey?.(row) },
            columns.map((column) =>
              el(column.mono ? "td.mono" : "td", column.cell(row)),
            ),
          ),
        ),
      ),
    ),
  );
}

// Renders and keeps a save bar, which only appears once something has changed.
export function editor(onSave) {
  let dirty = false;
  let onDiscard = null;
  const bar = el(
    "div.save-bar",
    { hidden: true },
    el("span", "Unsaved changes"),
    button("Discard", () => onDiscard?.(), { kind: "plain" }),
    button("Save changes", async () => {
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
  ["pass", "Allow"],
  ["challenge", "Challenge"],
  ["drop", "Block"],
  ["full-drop", "Block and ban"],
];

export const actionName = (value) =>
  ACTIONS.find(([action]) => action === value)?.[1] ?? value;

export const CHALLENGE_TYPES = [
  ["js_pow", "Invisible proof of work"],
  ["total_basic", "I'm not a robot"],
  ["math", "Math problem"],
  ["color", "Pick a color"],
  ["balloons", "Pop the balloons"],
  ["turnstile", "Cloudflare Turnstile"],
];

// A rule's challenge type, where "" means the domain's own.
export function challengeSelect(value, onChange, label) {
  return select(value ?? "", [["", "Domain's challenge"], ...CHALLENGE_TYPES], onChange, {
    "aria-label": `${label}: challenge type`,
    title: "The challenge this rule serves. A cookie for an easier one does not pass it.",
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
    title: "Ban length in seconds. Leave empty for the domain default.",
    "aria-label": `${label}: ban length in seconds`,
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
