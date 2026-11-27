import { el } from "./dom.js";
import { language, t } from "./i18n.js";

// The table in feeds/iso.rs: ISO 3166-1 alpha-2, the 249 assigned codes, which RIPEstat accepts.
export const COUNTRY_CODES = (
  "AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ " +
  "CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR " +
  "GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP " +
  "KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT " +
  "MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW " +
  "SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG " +
  "UM US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW"
).split(" ");

const KNOWN = new Set(COUNTRY_CODES);
const RESULTS = 8;

function namer(locale) {
  try {
    const names = new Intl.DisplayNames([locale], { type: "region" });
    return (code) => {
      try {
        return names.of(code) ?? code;
      } catch {
        return code;
      }
    };
  } catch {
    return (code) => code;
  }
}

export const countryName = namer(language);
const englishName = namer("en");

export const countryLabel = (code) => (KNOWN.has(code) ? `${countryName(code)} (${code})` : code);

export function isCountryCode(raw) {
  return KNOWN.has(String(raw).trim().toUpperCase());
}

// Regional indicator letters, which most systems draw as the flag.
function flag(code) {
  return String.fromCodePoint(...[...code].map((letter) => 0x1f1e6 + letter.charCodeAt(0) - 65));
}

// Accents and case fold away, so "lodz" finds nothing wrong and "osterreich" finds Österreich.
const fold = (text) => text.normalize("NFD").replace(/\p{M}/gu, "").toLowerCase();

const INDEX = COUNTRY_CODES.map((code) => ({
  code,
  names: [...new Set([countryName(code), englishName(code)])].map(fold),
}));

function search(query, excluded) {
  const wanted = fold(query.trim());
  if (!wanted) return [];
  const scored = [];
  for (const entry of INDEX) {
    if (excluded.has(entry.code)) continue;
    let score = 0;
    if (entry.code.toLowerCase() === wanted) score = 4;
    else if (entry.names.some((name) => name.startsWith(wanted))) score = 3;
    else if (entry.names.some((name) => name.split(/[\s(),.-]+/).some((word) => word.startsWith(wanted)))) score = 2;
    else if (wanted.length > 2 && entry.names.some((name) => name.includes(wanted))) score = 1;
    if (score > 0) scored.push([score, entry.code]);
  }
  scored.sort((a, b) => b[0] - a[0] || countryName(a[1]).localeCompare(countryName(b[1]), language));
  return scored.slice(0, RESULTS).map(([, code]) => code);
}

let pickers = 0;

/** A combobox over every country by name in the panel's language, in English or by code. */
export function countrySearch(onPick, { exclude = () => [], note = () => "", placeholder = t("Find a country by name or code") } = {}) {
  const id = `country-options-${++pickers}`;
  const list = el("ul.country-options", { id, role: "listbox", hidden: true });
  let found = [];
  let active = -1;

  const field = el("input.input", {
    type: "search",
    role: "combobox",
    autocomplete: "off",
    spellcheck: "false",
    placeholder,
    "aria-label": placeholder,
    "aria-autocomplete": "list",
    "aria-expanded": "false",
    "aria-controls": id,
  });

  const close = () => {
    list.hidden = true;
    field.setAttribute("aria-expanded", "false");
    field.removeAttribute("aria-activedescendant");
    active = -1;
  };

  const pick = (code) => {
    field.value = "";
    close();
    onPick(code);
    field.focus();
  };

  const draw = () => {
    found = search(field.value, new Set(exclude()));
    active = found.length > 0 ? 0 : -1;
    if (!field.value.trim()) {
      close();
      return;
    }
    list.replaceChildren(
      ...(found.length === 0
        ? [el("li.country-none", t("No country matches"))]
        : found.map((code, index) => {
          const hint = note(code);
          return el(
            "li.country-option",
            {
              id: `${id}-${code}`,
              role: "option",
              "aria-selected": String(index === active),
              onmousedown: (event) => event.preventDefault(),
              onclick: () => pick(code),
            },
            el("span.country-flag", { "aria-hidden": "true" }, flag(code)),
            el("span.country-name", countryName(code)),
            el("span.country-code.mono", code),
            hint ? el("span.hint", hint) : null,
          );
        })),
    );
    list.hidden = false;
    field.setAttribute("aria-expanded", "true");
    highlight();
  };

  const highlight = () => {
    list.querySelectorAll(".country-option").forEach((option, index) => {
      option.setAttribute("aria-selected", String(index === active));
      if (index === active) {
        field.setAttribute("aria-activedescendant", option.id);
        option.scrollIntoView({ block: "nearest" });
      }
    });
  };

  field.addEventListener("input", draw);
  field.addEventListener("blur", close);
  field.addEventListener("keydown", (event) => {
    if (event.key === "ArrowDown" || event.key === "ArrowUp") {
      if (list.hidden) draw();
      if (found.length === 0) return;
      event.preventDefault();
      active = (active + (event.key === "ArrowDown" ? 1 : found.length - 1)) % found.length;
      highlight();
    } else if (event.key === "Enter") {
      // Inside a form dialog, Enter would otherwise submit it.
      event.preventDefault();
      if (active >= 0 && found[active]) pick(found[active]);
    } else if (event.key === "Escape" && !list.hidden) {
      event.preventDefault();
      event.stopPropagation();
      close();
    }
  });

  return el("div.country-search", field, list);
}

/** The chosen countries as removable chips, with a search to add more. */
export function countryChips(codes, onChange, { note } = {}) {
  const chosen = [...new Set(codes.map((code) => code.toUpperCase()))];
  const chips = el("ul.country-chips", { "aria-label": t("Chosen countries") });
  const draw = () => {
    chips.replaceChildren(
      ...(chosen.length === 0
        ? [el("li.hint", t("No country chosen yet."))]
        : [...chosen]
          .sort((a, b) => countryName(a).localeCompare(countryName(b), language))
          .map((code) => el(
            "li.country-chip",
            el("span.country-flag", { "aria-hidden": "true" }, KNOWN.has(code) ? flag(code) : ""),
            el("span", countryLabel(code)),
            el("button.chip-remove", {
              type: "button",
              title: t("Remove {name}", { name: countryName(code) }),
              "aria-label": t("Remove {name}", { name: countryName(code) }),
              onclick: () => {
                chosen.splice(chosen.indexOf(code), 1);
                draw();
                onChange([...chosen]);
              },
            }, "×"),
          ))),
    );
  };
  draw();
  return el(
    "div.country-picker",
    chips,
    countrySearch((code) => {
      chosen.push(code);
      draw();
      onChange([...chosen]);
    }, { exclude: () => chosen, note }),
  );
}
