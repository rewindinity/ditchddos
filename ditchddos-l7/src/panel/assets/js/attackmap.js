import { tip } from "./charts.js";
import { el, icon, svg } from "./dom.js";
import { compact, count, countryName, percent } from "./format.js";
import { segmented } from "./ui.js";
import { t } from "./i18n.js";
import { COLUMNS, LAND, ROWS } from "./world.js";

const DIGITS = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
const STEP = 8;
const LEVELS = 5;
const LISTED = 8;
const MODES = {
  stopped: { value: (entry) => entry.stopped, empty: t("Nothing was stopped in this range.") },
  count: { value: (entry) => entry.count, empty: t("Nothing recorded in this range.") },
};

// One path per country, each dot a line of no length with round ends: about 220 elements instead
// of 2400, which is what keeps the map cheap to draw.
function outline(runs) {
  let path = "";
  for (let at = 0; at < runs.length; at += 4) {
    const [row, high, low, length] = [...runs.slice(at, at + 4)].map((digit) => DIGITS.indexOf(digit));
    path += `M${(high * 62 + low + 0.5) * STEP},${(row + 0.5) * STEP}h0${`m${STEP},0h0`.repeat(length - 1)}`;
  }
  return path;
}

function advice(nothingFound) {
  return [
    el("p", nothingFound
      ? t("No address matched a country list. Download the lists to see where requests come from.")
      : t("Unidentified addresses are in none of the country lists on this server. Download more lists to identify them.")),
    el("p", t("Countries are looked up when a request is recorded, so earlier requests stay as they are. Private addresses have no country.")),
    el("a.button.button-small", { href: "#/ipsets/countries" }, icon("bx-globe"), t("Add country lists")),
  ];
}

// Where requests come from. `update` takes the "countries" top list of the analytics API and its
// `unlocated`: the requests whose address was in no country list.
export function attackMap() {
  let entries = [];
  let unlocated = { count: 0, stopped: 0 };
  let mode = "stopped";
  const countries = new Map();
  const map = svg("svg", { class: "world", viewBox: `0 0 ${COLUMNS * STEP} ${ROWS * STEP}`, role: "img" });
  for (const [code, runs] of Object.entries(LAND)) {
    const path = svg("path", { d: outline(runs), "data-country": code });
    countries.set(code, path);
    map.append(path);
  }
  const holder = el("div.world-map", map);
  const hint = tip(holder);
  const list = el("ol.country-list");
  const note = el("div.country-note", { hidden: true });
  const node = el(
    "div.attack-map",
    { "data-mode": mode },
    holder,
    el(
      "div.world-side",
      segmented(mode, [["stopped", t("Stopped")], ["count", t("All requests")]], (value) => {
        mode = value;
        draw();
      }, t("What the map shows")),
      list,
      note,
    ),
  );

  function light(code) {
    for (const path of map.querySelectorAll(".lit")) path.classList.remove("lit");
    for (const row of list.children) row.classList.toggle("lit", row.dataset.country === code);
    if (code) countries.get(code)?.classList.add("lit");
  }

  function draw() {
    const { value, empty } = MODES[mode];
    const ranked = entries.filter((entry) => value(entry) > 0).sort((a, b) => value(b) - value(a));
    const top = ranked.length > 0 ? value(ranked[0]) : 1;
    const unknown = value(unlocated);
    const longest = Math.max(top, unknown);
    const total = ranked.reduce((sum, entry) => sum + value(entry), unknown);
    node.dataset.mode = mode;
    for (const path of countries.values()) path.removeAttribute("data-level");
    for (const entry of ranked) {
      // A square root, so one loud country does not leave every other one dark.
      const level = Math.max(1, Math.ceil(Math.sqrt(value(entry) / top) * LEVELS));
      countries.get(entry.key)?.setAttribute("data-level", level);
    }
    const rows = ranked.slice(0, LISTED).map((entry) => ({ code: entry.key, name: countryName(entry.key), number: value(entry) }));
    if (unknown > 0) rows.push({ name: t("Unidentified"), number: unknown });
    map.setAttribute("aria-label", rows.map((row) => `${row.name}: ${count(row.number)}`).join(", ") || empty);
    list.replaceChildren(...(rows.length === 0
      ? [el("li.hint", empty)]
      : rows.map(({ code, name, number }) => {
          const fill = el("span.bar-fill");
          fill.style.width = `${(number / longest) * 100}%`;
          return el(
            code ? "li.country-row" : "li.country-row.country-unknown",
            { "data-country": code },
            el("span.country-name", name),
            el("span.country-share", percent(number, total)),
            el("strong", compact(number)),
            el("span.bar-track", { "aria-hidden": "true" }, fill),
          );
        })));
    note.hidden = unlocated.count === 0;
    if (!note.hidden) note.replaceChildren(...advice(entries.length === 0));
  }

  const over = (event) => {
    const code = event.target.closest?.("[data-country]")?.dataset.country;
    light(code);
    if (!code || !map.contains(event.target)) {
      hint.hide();
      return;
    }
    const entry = entries.find(({ key }) => key === code);
    hint.show(event, countryName(code), [
      [t("Requests"), count(entry?.count ?? 0)],
      [t("Stopped"), count(entry?.stopped ?? 0)],
    ]);
  };
  node.addEventListener("pointermove", over);
  node.addEventListener("pointerleave", () => {
    light(null);
    hint.hide();
  });

  return {
    node,
    update(next, unknown) {
      entries = next;
      unlocated = unknown ?? { count: 0, stopped: 0 };
      draw();
    },
  };
}
