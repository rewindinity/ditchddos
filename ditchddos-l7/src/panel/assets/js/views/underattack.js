import { api } from "../api.js";
import { el } from "../dom.js";
import { dateTime, duration } from "../format.js";
import {
  advanced,
  CHALLENGE_TYPES,
  button,
  empty,
  failure,
  field,
  formDialog,
  linesInput,
  numberInput,
  section,
  select,
  statusDot,
  table,
  toast,
  toggle,
} from "../ui.js";
import { overrideFields } from "./xdplimits.js";
import { t } from "../i18n.js";

export const SWITCHES = [
  ["on:900", t("On for 15 min")],
  ["on:3600", t("On for 1 hour")],
  ["on:21600", t("On for 6 hours")],
  ["on", t("On until turned off")],
  ["off:3600", t("Off, hold automatic for 1 hour")],
  ["off", t("Off until changed")],
  ["auto", t("Back to automatic")],
];
const MATCH_TYPES = ["prefix", "exact", "regex"];
const NEW_CLIENT_POLICIES = [
  ["challenge", t("Challenge them")],
  ["drop", t("Refuse them")],
];

const API_ACTIONS = [
  ["pass", t("Let them through, rate limits only")],
  ["drop", t("Block them")],
];

const now = () => Math.floor(Date.now() / 1000);

export function announce() {
  window.dispatchEvent(new CustomEvent("under-attack-changed"));
}

export async function applySwitch(domain, choice) {
  const [mode, secs] = choice.split(":");
  const body = secs ? { mode, for_secs: Number(secs) } : { mode };
  const view = domain
    ? await api.switchDomainUnderAttack(domain, body)
    : await api.switchUnderAttack(body);
  announce();
  const named = SWITCHES.find(([value]) => value === choice)?.[1] ?? choice;
  toast(domain
    ? t("Under Attack mode for {domain}: {change}", { domain, change: named })
    : t("Under Attack mode for every domain: {change}", { change: named }));
  return view;
}

// A menu of switches that resets to its prompt, so the same choice can be made twice.
export function switchPicker(domain, onSwitched) {
  const picker = select("", [["", domain ? t("Switch…") : t("Switch every domain…")], ...SWITCHES], async (choice) => {
    if (!choice) return;
    picker.disabled = true;
    try {
      onSwitched(await applySwitch(domain, choice));
    } catch (err) {
      failure(err);
    } finally {
      picker.value = "";
      picker.disabled = false;
    }
  }, { "aria-label": domain ? t("Switch Under Attack mode for {domain}", { domain }) : t("Switch Under Attack mode for every domain") });
  return picker;
}

const left = (until) => t("{duration} left", { duration: duration(Math.max(0, until - now())) });

export const isActive = (row) => Boolean(row.active) || (row.active_on ?? []).length > 0;

export function stateLabel(row) {
  const { active, auto_suppressed: held } = row;
  const elsewhere = (row.active_on ?? []).length > 0 && !active;
  if (elsewhere) return statusDot("bad", t("Under Attack on {nodes}", { nodes: row.active_on.join(", ") }));
  const others = (row.active_on ?? []).length > 0 ? t(", also on {nodes}", { nodes: row.active_on.join(", ") }) : "";
  if (active) {
    const how = active.all_domains ? t("every domain") : active.source === "auto" ? t("automatic") : t("by hand");
    const until = active.until ? left(active.until) : active.source === "auto" ? t("while the incident lasts") : t("until turned off");
    return statusDot("bad", t("Under Attack, {how}, {until}{others}", { how, until, others }));
  }
  if (held) {
    return statusDot("warn", held.until ? t("Off, automatic held, {until}", { until: left(held.until) }) : t("Off until changed"));
  }
  return statusDot("good", row.auto ? t("Normal, automatic") : t("Normal"));
}

export function globalLabel(entry) {
  if (!entry) return statusDot("idle", t("No switch for every domain"));
  const until = entry.until ? left(entry.until) : t("until changed");
  return entry.mode === "on"
    ? statusDot("bad", t("Every domain on, {until}", { until }))
    : statusDot("warn", t("Every domain off, {until}", { until }));
}

function parseBypassPaths(lines) {
  return lines.map((line) => {
    const [first, ...rest] = line.split(/\s+/);
    return MATCH_TYPES.includes(first) && rest.length > 0
      ? { match_type: first, pattern: rest.join(" ") }
      : { match_type: "prefix", pattern: line };
  });
}

const formatBypassPaths = (paths) => (paths ?? []).map((path) => `${path.match_type} ${path.pattern}`);

function secondsField(label, draft, key, hint, props = {}) {
  return field(label, numberInput(draft[key], (value) => { draft[key] = value; }, props), hint);
}

function settingFields(draft) {
  return [
    toggle(draft.auto, (on) => { draft.auto = on; }, t("Turn on automatically"), t("When the attack detector opens an L7 incident for the domain, on the node that sees it.")),
    toggle(draft.auto_on_l3, (on) => { draft.auto_on_l3 = on; }, t("Also on L3 incidents"), t("A packet flood turns every domain on that node on.")),
    toggle(draft.cluster_wide, (on) => { draft.cluster_wide = on; }, t("Across the cluster"), t("This panel turns the mode on for every node when any node reports the incident.")),
    el(
      "div.field-grid",
      secondsField(t("Stays on at least (seconds)"), draft, "min_active_secs"),
      secondsField(t("Turns off after the incident (seconds)"), draft, "auto_off_after_secs"),
      field(t("Challenge"), select(draft.challenge, CHALLENGE_TYPES, (value) => { draft.challenge = value; })),
      secondsField(t("Extra proof-of-work zeros"), draft, "pow_extra_zeros", t("Added to the domain's difficulty, at most 4."), { max: 4 }),
      secondsField(t("Clearance lifetime (seconds)"), draft, "clearance_ttl_secs", t("For clearances issued while on. 0 keeps the domain's.")),
      field(t("Rate limit factor"), numberInput(draft.rate_limit_factor, (value) => { draft.rate_limit_factor = value; }, { step: 0.05, max: 1 }), t("Soft and hard limits are multiplied by this.")),
      secondsField(t("Cache anonymous HTML (seconds)"), draft, "cache_anonymous_html_secs", t("Pages for requests without cookies. 0 is off.")),
    ),
    toggle(draft.require_fresh, (on) => { draft.require_fresh = on; }, t("Require a fresh clearance"), t("Clearances issued before the mode turned on are refused.")),
    el(
      "div.field-grid",
      secondsField(t("Trust clean clients seen within (seconds)"), draft, "trusted_window_secs", t("Clients with no violation in this long before the mode turned on are never challenged, for apps that cannot solve one. 0 is off.")),
      secondsField(t("Trusted clients seen clean for at least (seconds)"), draft, "trusted_min_age_secs", t("Clients first seen shortly before the mode turned on are usually part of the attack, so they are challenged.")),
      field(t("Everyone else without a clearance"), select(draft.new_client_policy, NEW_CLIENT_POLICIES, (value) => { draft.new_client_policy = value; })),
    ),
    el(
      "div.field-grid",
      secondsField(t("Ban after unsolved challenges"), draft, "unsolved_challenges", t("A client served more challenges than this without solving one is banned. 0 is off.")),
      secondsField(t("Counted over (seconds)"), draft, "unsolved_window_secs"),
      secondsField(t("Ban length (seconds)"), draft, "unsolved_ban_secs"),
    ),
    field(
      t("Paths never challenged"),
      linesInput(formatBypassPaths(draft.bypass_paths), (lines) => { draft.bypass_paths = parseBypassPaths(lines); }, { class: "input mono", rows: 3, placeholder: "prefix /api/\nexact /healthz\nregex ^/v[0-9]+/" }),
      t("One per line: prefix, exact or regex, then the pattern. A fetch call cannot solve a challenge page."),
    ),
    field(t("Those paths"), select(draft.api_paths_action, API_ACTIONS, (value) => { draft.api_paths_action = value; })),
    field(
      t("Sources never challenged"),
      linesInput(draft.bypass_sets ?? [], (lines) => { draft.bypass_sets = lines; }, { class: "input mono", rows: 2, placeholder: "uptime-monitors\nAS13335\n203.0.113.0/24" }),
      t("IP sets, AS<n>, group:<name>, or addresses, one per line."),
    ),
  ];
}

// The draft lives in the dialog, so the pages that refresh around it cannot overwrite an edit.
export async function settingsDialog(view, onSaved) {
  const xdpView = await api.xdp().catch(() => null);
  const settings = structuredClone(view.settings);
  const xdp = structuredClone(view.xdp ?? { synproxy: "on" });
  const tighter = structuredClone(xdp.limits ?? {});
  const base = xdpView ? (xdpView.limits ?? xdpView.defaults) : null;
  formDialog({
    title: t("Under Attack settings"),
    intro: t("Every domain uses these unless its own Under Attack section says otherwise."),
    fields: [
      ...settingFields(settings),
      el("h3.subhead", t("At L3, on nodes where any domain is under attack")),
      toggle(xdp.synproxy === "on", (on) => { xdp.synproxy = on ? "on" : "off"; }, t("Force the SYN proxy on"), t("Otherwise the SYN proxy follows its own setting under Network firewall.")),
      base
        ? el(
            "details.ua-limits",
            el("summary", t("Tighter XDP limits while on")),
            el("p.hint", t("Leave a field empty to keep the node's own limit.")),
            overrideFields(tighter, base),
          )
        : el("p.hint", t("The XDP limits could not be loaded, so they are left as they are.")),
    ],
    submit: t("Save settings"),
    onSubmit: async () => {
      if (!(settings.rate_limit_factor > 0 && settings.rate_limit_factor <= 1)) {
        throw new Error(t("The rate limit factor is above 0 and at most 1."));
      }
      xdp.limits = Object.keys(tighter).length > 0 ? tighter : undefined;
      const saved = await api.saveUnderAttackSettings({ settings, xdp });
      announce();
      toast(t("Saved the Under Attack settings"));
      onSaved(saved);
    },
  });
}

export function historyTable(history) {
  if (!history?.length) return empty(t("No activations yet"), t("Turns on and off seen by this panel since it started are listed here."));
  return table(
    [
      { title: t("When"), cell: (event) => dateTime(event.at) },
      { title: t("Domain"), cell: (event) => el("strong", event.domain) },
      { title: t("Change"), cell: (event) => (event.on ? statusDot("bad", t("On")) : statusDot("good", t("Off"))) },
      { title: t("Source"), cell: (event) => (event.source === "auto" ? t("Automatic") : t("Manual")) },
      { title: t("Trigger"), mono: true, cell: (event) => event.incident ?? "" },
      { title: t("Nodes"), cell: (event) => event.nodes.join(", ") },
    ],
    history.slice(0, 20),
  );
}

// For the overview: refreshed with the page, while edits happen in dialogs.
const FEATURE_NAMES = {
  ja4: "JA4",
  user_agent: "User-Agent",
  header_order: t("Header order"),
  method: t("Method"),
  query_shape: t("Query parameters"),
};

const percent = (share) => `${(share * 100).toFixed(1)} %`;

/** Signatures found for attacks in progress or just ended, with their hits. */
function signaturesBox() {
  const box = el("div");
  async function load() {
    let list;
    try {
      list = await api.signatures();
    } catch {
      return;
    }
    const rows = list.flatMap((entry) => entry.signatures.map((signature) => ({ ...signature, domain: entry.domain })));
    box.replaceChildren(
      rows.length === 0
        ? el("p.hint", t("None. While a domain is attacked, the requests the attack shares and normal traffic lacks become a signature here."))
        : table(
            [
              { title: t("Domain"), cell: (row) => row.domain },
              {
                title: t("Matches"),
                mono: true,
                cell: (row) => row.parts.map(([feature, value]) => `${FEATURE_NAMES[feature] ?? feature} = ${value || "∅"}`).join("\n"),
              },
              { title: t("Of the attack"), cell: (row) => percent(row.coverage) },
              { title: t("Of normal traffic"), cell: (row) => percent(row.normal_rate) },
              { title: t("Hits"), cell: (row) => String(row.hits) },
              {
                title: "",
                cell: (row) => el(
                  "div.row-actions",
                  row.enforced
                    ? statusDot("good", row.action === "drop" ? t("Blocking") : t("Challenging"))
                    : button(t("Enforce"), async () => {
                        await api.enforceSignature(row.domain, row.id);
                        await load();
                      }, { kind: "primary", name: "bx-shield" }),
                  button(t("Remove"), async () => {
                    await api.removeSignature(row.domain, row.id);
                    await load();
                  }, { name: "bx-x" }),
                ),
              },
            ],
            rows,
            { rowKey: (row) => `${row.domain} ${row.id}` },
          ),
    );
  }
  load();
  return el("div", el("h3.subhead", t("Attack signatures")), box);
}

export function overviewSection() {
  const body = el("div");
  const signatures = signaturesBox();
  let view = null;

  function draw() {
    if (!view) return;
    const domains = view.domains ?? [];
    body.replaceChildren(
      el(
        "div.table-tools",
        globalLabel(view.global),
        el(
          "div.table-tools-end",
          switchPicker(null, update),
          button(t("Settings"), () => settingsDialog(view, update), { name: "bx-cog" }),
        ),
      ),
      domains.length === 0
        ? empty(t("No domains yet"))
        : table(
            [
              {
                title: t("Domain"),
                cell: (row) => el("a.row-link", { href: `#/d/${encodeURIComponent(row.domain)}/overview` }, row.domain),
              },
              { title: t("State"), cell: stateLabel },
              { title: t("Trigger"), mono: true, cell: (row) => row.active?.incident ?? "" },
              { title: "", cell: (row) => switchPicker(row.domain, update) },
            ],
            domains,
            { rowKey: (row) => row.domain },
          ),
      el("h3.subhead", t("Recent activations")),
      historyTable(view.history),
      signatures,
    );
  }

  function update(next) {
    view = next;
    draw();
  }

  return {
    node: el(
      "section.ua-overview",
      el("h2", t("Under Attack mode")),
      el("p.hint", t("Challenges every visitor without a clearance, tightens rate limits, widens stale caching and can force the SYN proxy on.")),
      body,
    ),
    update,
  };
}

const INHERIT = "";

function inheritedBool(override, key, label, global) {
  const value = override[key] === undefined || override[key] === null ? INHERIT : String(override[key]);
  return field(label, select(value, [
    [INHERIT, t("As for every domain ({value})", { value: global?.[key] ? t("yes") : t("no") })],
    ["true", t("Yes")],
    ["false", t("No")],
  ], (choice) => {
    if (choice === INHERIT) delete override[key];
    else override[key] = choice === "true";
  }));
}

function inheritedNumber(override, key, label, global, props = {}) {
  return field(label, el("input.input.input-number", {
    type: "number",
    min: 0,
    ...props,
    value: override[key] ?? "",
    placeholder: global ? String(global[key]) : "",
    oninput: (event) => {
      if (event.target.value === "") delete override[key];
      else override[key] = Number(event.target.value);
    },
  }));
}

// A domain's departures from the global settings, saved with the rest of the domain.
export function domainSection(domain, touch) {
  domain.waf.under_attack ??= {};
  const override = domain.waf.under_attack;
  const status = el("div");
  const fields = el("div");
  let view = null;

  function drawFields() {
    const global = view?.settings;
    const watch = (control) => {
      control.addEventListener("input", touch);
      control.addEventListener("change", touch);
      return control;
    };
    const opened = fields.querySelector("details.advanced")?.open ?? false;
    fields.replaceChildren(
      el("div.field-grid", watch(inheritedBool(override, "auto", t("Turn on automatically"), global))),
      advanced(
        t("Fine-tune Under Attack for this domain"),
        el(
          "div.field-grid",
          watch(inheritedBool(override, "auto_on_l3", t("Also on L3 incidents"), global)),
          watch(inheritedBool(override, "cluster_wide", t("Across the cluster"), global)),
          watch(field(t("Challenge"), select(override.challenge ?? INHERIT, [
            [INHERIT, t("As for every domain ({value})", { value: CHALLENGE_TYPES.find(([value]) => value === global?.challenge)?.[1] ?? "…" })],
            ...CHALLENGE_TYPES,
          ], (value) => {
            if (value === INHERIT) delete override.challenge;
            else override.challenge = value;
          }))),
          watch(inheritedNumber(override, "pow_extra_zeros", t("Extra proof-of-work zeros"), global, { max: 4 })),
          watch(inheritedBool(override, "require_fresh", t("Require a fresh clearance"), global)),
          watch(inheritedNumber(override, "trusted_window_secs", t("Trust clean clients seen within (seconds)"), global)),
          watch(inheritedNumber(override, "trusted_min_age_secs", t("Trusted clients seen clean for at least (seconds)"), global)),
          watch(inheritedNumber(override, "unsolved_challenges", t("Ban after unsolved challenges"), global)),
          watch(field(t("Everyone else without a clearance"), select(override.new_client_policy ?? INHERIT, [
            [INHERIT, t("As for every domain ({value})", { value: global?.new_client_policy === "drop" ? t("refuse") : t("challenge") })],
            ...NEW_CLIENT_POLICIES,
          ], (value) => {
            if (value === INHERIT) delete override.new_client_policy;
            else override.new_client_policy = value;
          }))),
          watch(inheritedNumber(override, "clearance_ttl_secs", t("Clearance lifetime (seconds)"), global)),
          watch(inheritedNumber(override, "rate_limit_factor", t("Rate limit factor"), global, { step: 0.05, max: 1 })),
          watch(inheritedNumber(override, "cache_anonymous_html_secs", t("Cache anonymous HTML (seconds)"), global)),
          watch(inheritedNumber(override, "min_active_secs", t("Stays on at least (seconds)"), global)),
          watch(inheritedNumber(override, "auto_off_after_secs", t("Turns off after the incident (seconds)"), global)),
        ),
        watch(field(
          t("Paths never challenged"),
          linesInput(formatBypassPaths(override.bypass_paths), (lines) => {
            if (lines.length === 0) delete override.bypass_paths;
            else override.bypass_paths = parseBypassPaths(lines);
          }, { class: "input mono", rows: 3, placeholder: formatBypassPaths(global?.bypass_paths).join("\n") || "prefix /api/" }),
          t("Empty uses the list for every domain. One per line: prefix, exact or regex, then the pattern."),
        )),
        watch(field(t("Those paths"), select(override.api_paths_action ?? INHERIT, [
          [INHERIT, t("As for every domain ({value})", { value: global?.api_paths_action === "drop" ? t("block") : t("let through") })],
          ...API_ACTIONS,
        ], (value) => {
          if (value === INHERIT) delete override.api_paths_action;
          else override.api_paths_action = value;
        }))),
        field(t("Attack signatures"), select(domain.waf.auto_signatures?.mode ?? "suggest", [
          ["suggest", t("Suggest them")],
          ["enforce", t("Enforce them at once")],
          ["off", t("Off")],
        ], (value) => {
          domain.waf.auto_signatures = { ...(domain.waf.auto_signatures ?? { action: "challenge" }), mode: value };
          touch();
        }), t("Never applied to clients with a clearance, at most five per domain, and ended ten minutes after the attack.")),
        field(t("A request that matches one"), select(domain.waf.auto_signatures?.action ?? "challenge", [
          ["challenge", t("Is challenged")],
          ["drop", t("Is blocked")],
        ], (value) => {
          domain.waf.auto_signatures = { ...(domain.waf.auto_signatures ?? { mode: "suggest" }), action: value };
          touch();
        })),
        watch(field(
          t("Sources never challenged"),
          linesInput(override.bypass_sets ?? [], (lines) => {
            if (lines.length === 0) delete override.bypass_sets;
            else override.bypass_sets = lines;
          }, { class: "input mono", rows: 2, placeholder: (global?.bypass_sets ?? []).join("\n") }),
          t("Empty uses the list for every domain."),
        )),
      ),
    );
    fields.querySelector("details.advanced").open = opened;
  }

  function drawStatus() {
    const row = view?.domains?.find((entry) => entry.domain === domain.domain);
    status.replaceChildren(
      el(
        "div.table-tools",
        row ? stateLabel(row) : statusDot("idle", t("Saved domains only")),
        row && el("div.table-tools-end", switchPicker(domain.domain, (next) => {
          view = next;
          drawStatus();
        })),
      ),
    );
  }

  api.underAttack().then((next) => {
    view = next;
    drawStatus();
    drawFields();
  }).catch(() => drawFields());
  drawStatus();
  drawFields();

  return section(
    t("Under Attack mode"),
    t("Switch it for this domain, or set how it differs here from the settings for every domain."),
    status,
    fields,
  );
}
