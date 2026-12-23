import { api } from "../api.js";
import { el } from "../dom.js";
import { count } from "../format.js";
import { field, input, notice, numberInput, section, segmented, select, toast, toggle } from "../ui.js";
import { t } from "../i18n.js";

const MODES = [["off", t("Off")], ["observe", t("Observe")], ["enforce", t("Enforce")]];
const modeName = (mode) => MODES.find(([value]) => value === mode)?.[1] ?? mode;
const RULES = ["adaptive:backend", "adaptive:behaviour", "adaptive:cost", "adaptive:cost:hard"];

const TITLE = t("Adaptive protection");
const INTRO = t("Follows what requests cost and how a client behaves, for attacks that stay under the limits on the number of requests.");
const BACKEND = [t("Protect a struggling backend"), t("While the backend is slower and busier than usual, it gets fewer requests at once. New clients are turned away first; those with a clearance or a good record keep their place.")];
const COST = [t("Backend time per client (seconds a minute)"), t("Over it a client is challenged, at four times as much it is refused. 0 switches this off.")];
const BEHAVIOUR = [t("Points for bot-like behaviour"), t("Random queries, changing User-Agents, pages without their images and many refusals add up within a minute. At this many points a client is challenged. 0 switches this off.")];

export function globalAdaptive(shared, reload, saveButton) {
  const adaptive = { ...shared.adaptive };
  const repeat = { ...shared.repeat_bans };
  const set = (key) => (value) => { adaptive[key] = value; };
  return section(
    TITLE,
    INTRO,
    segmented(adaptive.mode, MODES, set("mode"), TITLE),
    shared.adaptive.mode === "observe"
      ? notice("info", t("Only observing"), t("Nothing is stopped yet. Each domain counts what would have been, under Security rules → Rate limiting."))
      : "",
    toggle(adaptive.protect_backend, set("protect_backend"), ...BACKEND),
    el(
      "div.field-grid",
      field(COST[0], numberInput(adaptive.client_backend_secs, set("client_backend_secs"), { max: 3600 }), COST[1]),
      field(BEHAVIOUR[0], numberInput(adaptive.behaviour_score, set("behaviour_score"), { max: 1000 }), BEHAVIOUR[1]),
    ),
    toggle(
      repeat.enabled,
      (value) => { repeat.enabled = value; },
      t("Longer bans for repeat offenders"),
      t("Each further ban of the same client is {factor} times longer than the one before, up to {days} days.", { factor: repeat.factor, days: Math.round(repeat.max_ban_secs / 86400) }),
    ),
    saveButton(t("Save adaptive protection"), async () => {
      await api.saveAdaptive({ adaptive, repeat_bans: repeat });
      toast(t("Adaptive protection saved"));
      await reload();
    }),
  );
}

export function domainAdaptive(view, touch, redraw, global) {
  const waf = view.domain.waf;
  waf.adaptive ??= {};
  const own = waf.adaptive;
  const number = (key, [label, hint], max) => field(label, input(own[key] ?? "", (value) => {
    const parsed = Number(value);
    if (value.trim() === "" || !Number.isFinite(parsed) || parsed < 0) delete own[key];
    else own[key] = Math.round(parsed);
    touch();
  }, { type: "number", min: 0, max, placeholder: t("Global: {value}", { value: global[key] }) }), hint);
  const mode = own.mode ?? global.mode;
  const observed = RULES.reduce((sum, rule) => sum + (view.observed?.[rule] ?? 0), 0);
  const backend = own.protect_backend === undefined ? "inherit" : own.protect_backend ? "on" : "off";
  return section(
    TITLE,
    INTRO,
    field(t("Mode"), select(own.mode ?? "inherit", [
      ["inherit", t("Use the global setting ({mode})", { mode: modeName(global.mode) })],
      ...MODES,
    ], (value) => {
      if (value === "inherit") delete own.mode;
      else own.mode = value;
      touch();
      redraw();
    })),
    mode === "observe"
      ? notice("info", t("Only observing"), t("{n} requests would have been stopped since the start.", { n: count(observed) }))
      : "",
    mode === "off" ? "" : [
      field(BACKEND[0], select(backend, [
        ["inherit", global.protect_backend ? t("Use the global setting (on)") : t("Use the global setting (off)")],
        ["on", t("On for this domain")],
        ["off", t("Off for this domain")],
      ], (value) => {
        if (value === "inherit") delete own.protect_backend;
        else own.protect_backend = value === "on";
        touch();
      }), BACKEND[1]),
      el("div.field-grid", number("client_backend_secs", COST, 3600), number("behaviour_score", BEHAVIOUR, 1000)),
    ],
  );
}
