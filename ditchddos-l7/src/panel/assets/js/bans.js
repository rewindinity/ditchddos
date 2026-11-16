import { api } from "./api.js";
import { el } from "./dom.js";
import { dateTime, duration } from "./format.js";
import { field, formDialog, input, numberInput, select, toast, toggle } from "./ui.js";
import { t } from "./i18n.js";

const HOUR = 3600;
const DAY = 24 * HOUR;
const LENGTHS = [
  ["3600", t("1 hour")],
  ["86400", t("24 hours")],
  ["604800", t("7 days")],
  ["0", t("Permanent")],
  ["custom", t("Custom")],
];
const UNITS = [
  ["60", t("minutes")],
  [String(HOUR), t("hours")],
  [String(DAY), t("days")],
];
const FORCE_HINT = "send `force: true`";

export function scopeName(scope) {
  if (!scope || scope === "all") return t("All nodes");
  return scope.join(", ");
}

// A live ban names who wrote it; the manual list only says which user added a panel ban.
export function creatorName(creator, manual) {
  switch (creator?.kind ?? (manual ? "panel" : null)) {
    case "panel":
      return manual?.created_by ?? "admin";
    case "cli":
      return "CLI";
    case "rule":
      return t("WAF rule {rule}", { rule: creator.rule });
    case "l7":
      return "WAF";
    case "xdp":
      return t("XDP, over the {limit} limit", { limit: creator.cause });
    default:
      return t("Unknown");
  }
}

export function expiryName(ban) {
  if (ban.expires_at === null || ban.expires_at === undefined) return t("Permanent");
  return t("{at} ({left} left)", { at: dateTime(ban.expires_at), left: duration(ban.remaining_secs) });
}

// Returns the seconds chosen, `0` for permanent, or `null` to keep the current expiry.
function lengthControl(keepOption) {
  const state = { choice: keepOption ? "keep" : "86400", amount: 2, unit: String(HOUR) };
  const amount = numberInput(state.amount, (value) => { state.amount = value; }, {
    min: 1,
    "aria-label": t("Custom length"),
  });
  const unit = select(state.unit, UNITS, (value) => { state.unit = value; }, {
    "aria-label": t("Unit"),
  });
  const custom = el("div.action-control", { hidden: true }, amount, unit);
  const options = keepOption ? [["keep", t("Keep the current expiry")], ...LENGTHS] : LENGTHS;
  const choice = select(state.choice, options, (value) => {
    state.choice = value;
    custom.hidden = value !== "custom";
  });

  return {
    nodes: [field(keepOption ? t("New length, from now") : t("Length"), choice), custom],
    seconds() {
      if (state.choice === "keep") return null;
      if (state.choice !== "custom") return Number(state.choice);
      const seconds = Math.round(state.amount * Number(state.unit));
      if (!(seconds > 0)) throw new Error(t("Enter a length above zero."));
      return seconds;
    },
  };
}

function scopeControl(scope, nodes) {
  const chosen = new Set(scope === "all" || !scope ? [] : scope);
  let everywhere = scope === "all" || !scope;
  const known = [...new Set([...nodes, ...chosen])];
  const list = el(
    "div.toggle-list",
    { hidden: everywhere },
    known.map((node) =>
      toggle(chosen.has(node), (on) => {
        if (on) chosen.add(node);
        else chosen.delete(node);
      }, node),
    ),
  );
  const all = toggle(everywhere, (on) => {
    everywhere = on;
    list.hidden = on;
  }, t("Every node"), t("Off to pick the nodes that enforce it."));

  return {
    nodes: known.length > 0 ? [el("div.field", el("label", t("Where")), all, list)] : [],
    value() {
      if (everywhere || known.length === 0) return "all";
      if (chosen.size === 0) throw new Error(t("Pick at least one node, or turn on Every node."));
      return [...chosen];
    },
  };
}

function friendly(err, forceToggle) {
  if (!err.message.includes(FORCE_HINT)) return err;
  forceToggle.hidden = false;
  const reason = err.message.split(";")[0];
  return new Error(t("{reason}. Turn on \"Ban it anyway\" to go ahead.", { reason }));
}

export function addBanDialog({ target = "", nodes = [], onDone }) {
  const draft = { target, note: "", force: false };
  const length = lengthControl(false);
  const scope = scopeControl("all", nodes);
  const force = el(
    "div",
    { hidden: true },
    toggle(false, (on) => { draft.force = on; }, t("Ban it anyway"), t("It covers an address this node relies on.")),
  );

  formDialog({
    title: t("Add a ban"),
    intro: t("Addresses are dropped at L3 where XDP is attached, and at L7 everywhere."),
    fields: [
      field(t("IP address or subnet"), input(target, (value) => { draft.target = value; }, {
        class: "input mono",
        required: true,
        placeholder: t("192.0.2.1 or 198.51.100.0/24"),
        spellcheck: "false",
      })),
      ...length.nodes,
      field(t("Note"), input("", (value) => { draft.note = value; }, { maxlength: 512 }), t("Shown in the bans table.")),
      ...scope.nodes,
      force,
    ],
    submit: t("Add ban"),
    onSubmit: async () => {
      const ban = {
        target: draft.target.trim(),
        duration_secs: length.seconds(),
        note: draft.note,
        scope: scope.value(),
        force: draft.force,
      };
      try {
        await api.addBan(ban);
      } catch (err) {
        throw friendly(err, force);
      }
      toast(t("Banned {target}", { target: ban.target }));
      await onDone?.();
    },
  });
}

export function editBanDialog({ ban, nodes = [], onDone }) {
  const draft = { note: ban.note ?? "" };
  const length = lengthControl(true);
  const scope = scopeControl(ban.scope, nodes);

  formDialog({
    title: t("Change the ban of {target}", { target: ban.target }),
    intro: t("It now ends: {ban}.", { ban: expiryName(ban) }),
    fields: [
      ...length.nodes,
      field(t("Note"), input(draft.note, (value) => { draft.note = value; }, { maxlength: 512 })),
      ...scope.nodes,
    ],
    submit: t("Save"),
    onSubmit: async () => {
      const change = { note: draft.note, scope: scope.value() };
      const seconds = length.seconds();
      if (seconds !== null) change.duration_secs = seconds;
      await api.changeBan(ban.target, change);
      toast(t("Changed the ban of {target}", { target: ban.target }));
      await onDone?.();
    },
  });
}
