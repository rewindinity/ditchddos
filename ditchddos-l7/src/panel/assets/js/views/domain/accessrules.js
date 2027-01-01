import { api } from "../../api.js";
import { COUNTRY_CODES, countryLabel, countryName } from "../../countries.js";
import { el } from "../../dom.js";
import { actionOf, button, field, formDialog, input, panel, segmented, select, table, toast, verdictControl } from "../../ui.js";
import { language, t } from "../../i18n.js";
import { saveDomain } from "./impact.js";

// One place to let someone in or keep them out. It writes the same settings as the lists and
// matrices of the Access rules tab: the address lists, the country rules and the AS rules.

const KINDS = [
  ["ip", t("IP address")],
  ["country", t("Country")],
  ["asn", t("Network operator (AS)")],
];
const KIND_NAMES = Object.fromEntries(KINDS);
const DECISIONS = [
  ["drop", t("Block")],
  ["pass", t("Allow")],
];
const ADDRESS = /^(?:set:[\w.-]+|\d{1,3}(?:\.\d{1,3}){3}(?:\/\d{1,2})?|[0-9a-f:.]*:[0-9a-f:.]*(?:\/\d{1,3})?)$/i;

const countryOptions = () => COUNTRY_CODES
  .map((code) => [code, countryName(code)])
  .sort((a, b) => a[1].localeCompare(b[1], language));

const without = (list, value) => list.filter((entry) => entry !== value);

// A rule needs the country's set, so a country without one joins the RIPEstat list at once; the
// node fetches a newly listed country without waiting for the schedule.
export async function fetchCountry(code, loaded) {
  try {
    const { settings } = await api.countries();
    const next = structuredClone(settings ?? { provider: "ripe", codes: [], schedule: { every: "24h" } });
    next.codes ??= [];
    const assigned = next.codes.includes(code) || code in (next.overrides ?? {});
    if (!assigned) {
      next.codes.push(code);
      await api.saveCountries(next);
    }
    loaded.add(code);
    const source = next.overrides?.[code] ?? next.provider ?? "ripe";
    if (assigned && source !== "ripe") return;
    toast(source === "ripe"
      ? t("{country} is being fetched from RIPEstat", { country: countryName(code) })
      : t("{country} was added to the country list; its set comes from {source}", { country: countryName(code), source }));
  } catch (err) {
    toast(t("{country} could not be added to the country list: {error}", { country: countryName(code), error: err.message }), "bad");
  }
}

function normalized(draft) {
  const value = draft.value.trim();
  if (draft.kind === "country") {
    if (!value) throw new Error(t("Pick a country."));
    return value;
  }
  if (draft.kind === "asn") {
    const number = /^(?:AS)?(\d{1,10})$/i.exec(value);
    if (!number) throw new Error(t("Enter an AS number, such as AS16509."));
    return `AS${number[1]}`;
  }
  if (!ADDRESS.test(value)) throw new Error(t("Enter an address such as 203.0.113.10, or a network such as 203.0.113.0/24."));
  return value;
}

// Changes the domain's rules only; the lists a country or AS rule needs are fetched by `prepare`.
function apply(waf, { kind, value, action }) {
  if (kind === "country") {
    waf.geoip_rules[value] = action;
  } else if (kind === "asn") {
    waf.asn_rules ??= {};
    waf.asn_rules[value] = action;
  } else {
    waf.ip_whitelist = without(waf.ip_whitelist, value);
    waf.ip_blacklist = without(waf.ip_blacklist, value);
    waf[action === "pass" ? "ip_whitelist" : "ip_blacklist"].push(value);
  }
}

async function prepare({ kind, value }, sets) {
  const has = (category) => sets.some((set) => set.category === category && set.name.toLowerCase() === value.toLowerCase());
  if (kind === "country" && !has("geoip")) await fetchCountry(value, new Set());
  // The rule is saved all the same, but matches nothing until the set is there.
  if (kind === "asn" && !has("asn")) await api.addAsn(value, null).catch((err) => toast(err.message, "warn"));
}

function ruleFields(draft) {
  const holder = el("div.access-value");
  const draw = () => {
    if (draft.kind === "country") {
      holder.replaceChildren(field(t("Country"), select(draft.value, [["", t("Pick a country")], ...countryOptions()], (value) => { draft.value = value; })));
    } else {
      const asn = draft.kind === "asn";
      holder.replaceChildren(field(
        asn ? t("AS number") : t("Address or network"),
        input(draft.value, (value) => { draft.value = value; }, {
          class: "input mono",
          placeholder: asn ? "AS16509" : "203.0.113.10",
          autocapitalize: "none",
          spellcheck: "false",
        }),
      ));
    }
  };
  draw();
  return [
    field(t("Who"), select(draft.kind, KINDS, (value) => {
      draft.kind = value;
      draft.value = "";
      draw();
    })),
    holder,
    el("div.field", el("span.field-label", t("What to do")), segmented(draft.action, DECISIONS, (value) => { draft.action = value; }, t("What to do"))),
  ];
}

// The same form as a dialog, saved at once. For pages that are not an editor.
export function accessDialog(name, onDone) {
  const draft = { kind: "ip", value: "", action: "drop" };
  formDialog({
    title: t("Allow or block a visitor"),
    intro: t("Applies to {name}. An address you allow skips every other rule.", { name }),
    fields: ruleFields(draft),
    submit: t("Add rule"),
    onSubmit: async () => {
      const rule = { ...draft, value: normalized(draft) };
      const [domains, sets] = await Promise.all([api.domains(), api.ipSets().catch(() => [])]);
      const view = domains.find(({ domain }) => domain.domain === name);
      if (!view) throw new Error(t("{name} is no longer configured.", { name }));
      if (view.domain.waf.mode === "advanced") {
        throw new Error(t("This domain uses expression rules, which replace these lists. Add the rule under Security rules instead."));
      }
      apply(view.domain.waf, rule);
      await prepare(rule, sets);
      await saveDomain(name, view);
      toast(t("Rule added"));
      onDone?.();
    },
  });
}

function rowsOf(waf) {
  return [
    ...waf.ip_whitelist.map((value) => ({ kind: "ip", value, action: "pass" })),
    ...waf.ip_blacklist.map((value) => ({ kind: "ip", value, action: "drop" })),
    ...Object.entries(waf.geoip_rules).map(([value, action]) => ({ kind: "country", value, action })),
    ...Object.entries(waf.asn_rules ?? {}).map(([value, action]) => ({ kind: "asn", value, action })),
  ];
}

function remove(waf, { kind, value }) {
  if (kind === "country") delete waf.geoip_rules[value];
  else if (kind === "asn") delete waf.asn_rules[value];
  else {
    waf.ip_whitelist = without(waf.ip_whitelist, value);
    waf.ip_blacklist = without(waf.ip_blacklist, value);
  }
}

// `redraw` draws the page again, since the lists below this card hold the same rules.
export function accessRules(waf, sets, touch, redraw, prefill = "") {
  const draft = { kind: "ip", value: prefill, action: prefill ? "pass" : "drop" };
  const rows = rowsOf(waf);
  const others = actionOf(waf.geoip_default_action).action;
  const change = (edit) => {
    edit();
    touch();
    redraw();
  };
  return panel(
    t("Allow or block a visitor"),
    t("By address, country or network operator. An address you allow skips every other rule."),
    el(
      "div.access-form",
      ruleFields(draft),
      button(t("Add rule"), async () => {
        const rule = { ...draft, value: normalized(draft) };
        await prepare(rule, sets);
        change(() => apply(waf, rule));
      }, { kind: "primary", name: "bx-plus" }),
    ),
    rows.length > 0 && table(
      [
        { title: t("Who"), cell: (row) => el("div.domain-cell", el("strong", row.kind === "country" ? countryLabel(row.value) : row.value), el("span.hint", KIND_NAMES[row.kind])) },
        {
          title: t("What to do"),
          cell: (row) => (row.kind === "ip"
            ? select(row.action, DECISIONS, (action) => change(() => apply(waf, { ...row, action })), { "aria-label": t("Action for {name}", { name: row.value }) })
            : verdictControl(row.action, (value) => {
                (row.kind === "country" ? waf.geoip_rules : waf.asn_rules)[row.value] = value;
                touch();
              }, t("Action for {name}", { name: row.value }))),
        },
        {
          title: "",
          cell: (row) => button("", async () => change(() => remove(waf, row)), { name: "bx-trash", kind: "quiet", title: t("Remove the rule for {name}", { name: row.value }) }),
        },
      ],
      rows,
      { rowKey: (row) => `${row.kind} ${row.value}` },
    ),
    others !== "pass" && el("p.hint", t("Visitors from every other country are not simply allowed: see Countries, networks and lists below.")),
  );
}
