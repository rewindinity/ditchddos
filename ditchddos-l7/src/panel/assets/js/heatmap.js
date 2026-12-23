import { tip } from "./charts.js";
import { el } from "./dom.js";
import { count, dayName, hourName } from "./format.js";
import { segmented } from "./ui.js";
import { t } from "./i18n.js";

const HOUR = 3600;
const DAYS = 7;
const LEVELS = 5;
const MODES = {
  all: (point) => point.allowed + point.blocked + point.challenged,
  stopped: (point) => point.blocked + point.challenged,
};
// Attacks are rare and tall, so a square root keeps the ordinary hours from going dark beside one.
const SHARES = { all: (share) => share, stopped: Math.sqrt };

// A week of hours, in the browser's own time: when the traffic comes, and when the attacks do.
// `update` takes the hourly series of the last 168 hours.
export function weekMap() {
  let points = new Map();
  let mode = "all";
  const peak = el("p.hint");
  const grid = el("div.week", { role: "img" });
  const holder = el("div.week-frame", grid);
  const hint = tip(holder);
  const node = el(
    "div.week-map",
    { "data-mode": mode },
    el("div.week-head", segmented(mode, [["all", t("All requests")], ["stopped", t("Stopped")]], (value) => {
      mode = value;
      draw();
    }, t("What the map shows")), peak),
    holder,
  );

  function draw() {
    const value = MODES[mode];
    node.dataset.mode = mode;
    const today = new Date();
    today.setHours(0, 0, 0, 0);
    const now = Date.now() / 1000;
    const top = Math.max(1, ...[...points.values()].map(value));
    let busiest = null;
    const cells = [el("span")];
    for (let hour = 0; hour < 24; hour += 1) cells.push(el("span.week-hour", hour % 6 === 0 ? hourName(hour) : ""));
    for (let back = DAYS - 1; back >= 0; back -= 1) {
      const day = new Date(today);
      day.setDate(day.getDate() - back);
      cells.push(el("span.week-day", dayName(day)));
      for (let hour = 0; hour < 24; hour += 1) {
        const at = new Date(day).setHours(hour) / 1000;
        const point = points.get(Math.floor(at / HOUR));
        const number = point ? value(point) : 0;
        if (point && (!busiest || number > busiest.number)) busiest = { at, number };
        cells.push(el("span.week-cell", {
          "data-at": at,
          "data-level": at > now ? "later" : number > 0 ? Math.max(1, Math.ceil(SHARES[mode](number / top) * LEVELS)) : 0,
        }));
      }
    }
    grid.replaceChildren(...cells);
    const said = busiest?.number > 0
      ? t("Busiest hour: {when}, {n} requests.", { when: moment(busiest.at), n: count(busiest.number) })
      : t("Nothing recorded in this range.");
    peak.textContent = said;
    grid.setAttribute("aria-label", said);
  }

  const moment = (at) => `${dayName(new Date(at * 1000))} ${hourName(new Date(at * 1000).getHours())}`;

  grid.addEventListener("pointermove", (event) => {
    const at = Number(event.target.dataset?.at);
    if (!at || event.target.dataset.level === "later") {
      hint.hide();
      return;
    }
    const point = points.get(Math.floor(at / HOUR));
    hint.show(event, moment(at), [
      [t("Requests"), count(point ? MODES.all(point) : 0)],
      [t("Stopped"), count(point ? MODES.stopped(point) : 0)],
    ]);
  });
  grid.addEventListener("pointerleave", () => hint.hide());

  return {
    node,
    update(series) {
      points = new Map(series.map((point) => [Math.floor(point.t / HOUR), point]));
      draw();
    },
  };
}
