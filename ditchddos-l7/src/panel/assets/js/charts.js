import { el, svg } from "./dom.js";
import { axisNumber, clock, compact, count, dateTime, percent, rate } from "./format.js";
import { t } from "./i18n.js";

export const ACTION_COLORS = {
  pass: "#27A0C4",
  challenge: "#8E6AF0",
  drop: "#CC7F16",
  fulldrop: "#EC4F86",
};

const MIN_BAND = 2;
const GAP = 2;

function bandThicknesses(values, total, available) {
  const shown = values.filter((value) => value > 0).length;
  const room = available - GAP * Math.max(0, shown - 1);
  const raw = values.map((value) => (value > 0 ? Math.max(MIN_BAND, (value / total) * room) : 0));
  const spare = raw.reduce((sum, thickness) => sum + thickness, 0) - room;
  if (spare <= 0) return raw;

  // Floors on tiny bands took room from the others, so the largest gives it back.
  const largest = raw.indexOf(Math.max(...raw));
  raw[largest] -= spare;
  return raw;
}

// A path in the diagram's own directions, along the traffic and across it. On phones the traffic
// runs down instead of to the right, so the same shape is drawn with the two swapped.
function pen(down) {
  const point = (along, across) => (down ? `${across.toFixed(1)},${along.toFixed(1)}` : `${along.toFixed(1)},${across.toFixed(1)}`);
  return {
    move: (...to) => `M${point(...to)}`,
    line: (...to) => `L${point(...to)}`,
    curve: (one, two, to) => `C${point(...one)} ${point(...two)} ${point(...to)}`,
  };
}

const TURN = 0.4477; // 1 minus the handle length that makes a cubic curve a quarter circle.

// A band that runs along the trunk to its gate and turns out of it, equally thick from end to end
// so that its width stays an honest share of the traffic.
function peel({ move, line, curve }, gate, start, thickness, end) {
  const inner = 10;
  const outer = inner + thickness;
  const far = start + thickness;
  return [
    move(0, start),
    line(gate, start),
    curve([gate + outer * (1 - TURN), start], [gate + outer, start + outer * TURN], [gate + outer, start + outer]),
    line(gate + outer, end),
    line(gate + inner, end),
    line(gate + inner, far + inner),
    curve([gate + inner, far + inner * TURN], [gate + inner * (1 - TURN), far], [gate, far]),
    line(0, far),
    "Z",
  ].join(" ");
}

// The hero of the overview: every request enters at one end and meets the layers in the order the
// node asks them. What a layer stops leaves there; the rest reaches the sites.
// `layers` are outermost first: { key, gate, name, value }; `passed` is { name, value }.
export function drawDefence(container, layers, passed, total) {
  const width = Math.max(container.clientWidth, 280);
  const down = width < 620;
  // Between a phone and a desktop the labels only fit with short numbers and the share below.
  const tight = !down && width < 1000;
  const trunk = down ? 84 : 92;
  const before = down ? 6 : 34;
  const length = down ? 356 : width;
  const gates = down ? [22, 122, 222] : (tight ? [0.14, 0.4, 0.66] : [0.17, 0.43, 0.69]).map((share) => share * width);
  const exit = trunk + (down ? 34 : 44);
  const height = down ? length + before : before + exit + (tight ? 72 : 52);
  const draw = pen(down);

  // The outermost layer's band lies on the side the bands leave by, so that none crosses another.
  const inside = [passed, ...[...layers].reverse()];
  const thicknesses = bandThicknesses(inside.map((band) => band.value), total, trunk);
  const chart = svg("svg", {
    class: "defence",
    viewBox: `0 0 ${width} ${height}`,
    role: "img",
    "aria-label": [...layers, passed].map((band) => `${band.name}: ${count(band.value)} (${percent(band.value, total)})`).join(", "),
  });
  const bands = svg("g", { transform: `translate(${down ? 8 : 0} ${before})` });
  chart.append(bands);

  const text = (x, y, kind, words, anchor = "start") => svg("text", { x, y, class: kind, "text-anchor": anchor }, words);
  const share = (band) => percent(band.value, total);
  const figure = (band) => (tight ? compact(band.value) : `${count(band.value)}  ${share(band)}`);
  let across = 0;
  inside.forEach((band, index) => {
    const thickness = thicknesses[index];
    const place = layers.indexOf(band);
    if (thickness > 0) {
      const shape = place < 0
        ? [draw.move(0, across), draw.line(length, across), draw.line(length, across + thickness), draw.line(0, across + thickness), "Z"].join(" ")
        : peel(draw, gates[place], across, thickness, exit);
      bands.append(svg("path", { class: place < 0 && "defence-passed", d: shape, fill: ACTION_COLORS[band.key] }, svg("title", {}, `${band.name}: ${count(band.value)} (${percent(band.value, total)})`)));
      if (place < 0) {
        for (const edge of [across, across + thickness]) {
          bands.append(svg("path", { class: "line", d: `${draw.move(0, edge)} ${draw.line(length, edge)}`, stroke: ACTION_COLORS[band.key] }));
        }
      }
      across += thickness + GAP;
    }
  });

  layers.forEach((layer, index) => {
    const at = gates[index];
    const bar = { width: down ? trunk + 12 : 8, height: down ? 8 : trunk + 16, rx: 4 };
    bands.append(svg("rect", { class: "defence-gate", x: down ? -6 : at - 4, y: down ? at - 4 : -8, ...bar }));
    if (down) {
      bands.append(
        text(exit + 14, at + 6, "defence-gate-name", layer.gate),
        text(exit + 14, at + 30, "defence-value", figure(layer)),
        text(exit + 14, at + 48, "defence-name", layer.name),
      );
    } else {
      chart.append(text(at, 14, "defence-gate-name", layer.gate, "middle"));
      bands.append(
        text(at + 10, exit + 26, "defence-value", figure(layer)),
        text(at + 10, exit + 46, "defence-name", layer.name),
      );
      if (tight) bands.append(text(at + 10, exit + 66, "defence-name", share(layer)));
    }
  });
  if (down) {
    bands.append(
      text(exit + 14, length - 22, "defence-value", figure(passed)),
      text(exit + 14, length - 4, "defence-name", passed.name),
    );
  } else {
    chart.append(text(width, 14, "defence-gate-name", t("Your sites"), "end"));
    bands.append(
      text(width, exit + 26, "defence-value", figure(passed), "end"),
      text(width, exit + 46, "defence-name", passed.name, "end"),
    );
    if (tight) bands.append(text(width, exit + 66, "defence-name", share(passed), "end"));
  }
  container.replaceChildren(chart);
  if (down || tight) return;
  // How much room the first gate's name leaves depends on the language.
  const entry = text(0, 14, "defence-gate-name", t("All requests"));
  chart.append(entry);
  const first = chart.querySelector(".defence-gate-name").getBoundingClientRect();
  if (entry.getBoundingClientRect().right + 16 > first.left) entry.remove();
}

// The small box that reads values under the pointer, kept inside its container.
export function tip(container) {
  const box = el("div.chart-tip", { hidden: true });
  container.append(box);
  return {
    box,
    hide() { box.hidden = true; },
    show(event, title, rows) {
      box.replaceChildren(
        el("div.chart-tip-time", title),
        ...rows.map(([name, value]) => el("div.chart-tip-row", el("strong", value), el("span", name))),
      );
      const area = container.getBoundingClientRect();
      const x = event.clientX - area.left;
      const y = event.clientY - area.top;
      box.hidden = false;
      box.style.left = `${Math.max(0, x > area.width / 2 ? x - box.offsetWidth - 14 : x + 14)}px`;
      box.style.top = `${Math.max(0, Math.min(y + 14, area.height - box.offsetHeight))}px`;
    },
  };
}

function niceTop(value) {
  if (value <= 0) return 1;
  const magnitude = 10 ** Math.floor(Math.log10(value));
  const step = [1, 1.2, 1.6, 2, 2.4, 3, 4, 5, 6, 8, 10].find((candidate) => candidate * magnitude >= value);
  return step * magnitude;
}

const CHART_HEIGHT = 220;
const MARGIN = { top: 12, right: 14, bottom: 26, left: 52 };
const MIN_ZOOM = 4;

// What a person did with a chart (series turned off, a zoomed range, the point being read), kept
// across the redraws that new data and new sizes cause.
const states = new WeakMap();
// Charts of the same page and group read out the same moment together.
const groups = new Map();
let gradients = 0;

// One tooltip reads every series at the hovered time, and the arrow keys walk it for keyboard
// users. Dragging across a stretch zooms into it. With `legend`, a node, the names of the series
// are drawn there as switches, and with `live` each carries its newest value.
export function drawLines(container, options) {
  const { series: all, unit, long = false, seconds = false, legend: names = null, live = false, group = null } = options;
  const state = states.get(container) ?? { hidden: new Set(), zoom: null, reading: null };
  states.set(container, state);
  const again = () => drawLines(container, options);

  let from = 0;
  let to = options.times.length;
  if (state.zoom) {
    from = options.times.findIndex((time) => time >= state.zoom[0]);
    const after = options.times.findIndex((time) => time > state.zoom[1]);
    to = after < 0 ? options.times.length : after;
    if (from < 0 || to - from < MIN_ZOOM) {
      state.zoom = null;
      from = 0;
      to = options.times.length;
    }
  }
  const times = options.times.slice(from, to);
  const series = all
    .filter((line) => !state.hidden.has(line.name))
    .map((line) => ({ ...line, values: line.values.slice(from, to) }));

  const width = Math.max(container.clientWidth, 280);
  const plotWidth = width - MARGIN.left - MARGIN.right;
  const plotHeight = CHART_HEIGHT - MARGIN.top - MARGIN.bottom;
  const top = niceTop(Math.max(...series.flatMap((line) => line.values), 0));
  const x = (index) => MARGIN.left + (index / Math.max(times.length - 1, 1)) * plotWidth;
  const y = (value) => MARGIN.top + plotHeight - (value / top) * plotHeight;

  const chart = svg("svg", {
    class: "line-chart",
    viewBox: `0 0 ${width} ${CHART_HEIGHT}`,
    tabindex: "0",
    role: "img",
    "aria-label": t("{series}, {unit}. Use the arrow keys to read values.", { series: series.map((line) => line.name).join(", "), unit }),
  });

  for (const tick of [0, 0.25, 0.5, 0.75, 1]) {
    const value = top * tick;
    chart.append(svg("line", { class: "grid-line", x1: MARGIN.left, x2: width - MARGIN.right, y1: y(value), y2: y(value) }));
    if (tick % 0.5 === 0) {
      chart.append(svg("text", { class: "axis-text", x: MARGIN.left - 8, y: y(value) + 4, "text-anchor": "end" }, axisNumber(value, top)));
    }
  }

  const tickEvery = Math.max(1, Math.floor(times.length / (width < 520 ? 3 : 5)));
  for (let index = 0; index < times.length; index += tickEvery) {
    chart.append(
      svg(
        "text",
        { class: "axis-text", x: x(index), y: CHART_HEIGHT - 6, "text-anchor": index === 0 ? "start" : "middle" },
        long ? dateTime(times[index]).slice(0, 12) : clock(times[index]).slice(0, seconds ? 8 : 5),
      ),
    );
  }

  const shades = svg("defs", {});
  chart.append(shades);
  for (const line of series) {
    const path = line.values
      .map((value, index) => `${index === 0 ? "M" : "L"}${x(index).toFixed(1)},${y(value).toFixed(1)}`)
      .join(" ");
    if (line.values.length > 1) {
      gradients += 1;
      const id = `shade-${gradients}`;
      shades.append(svg(
        "linearGradient",
        { id, x1: 0, x2: 0, y1: MARGIN.top, y2: MARGIN.top + plotHeight, gradientUnits: "userSpaceOnUse" },
        svg("stop", { offset: 0, "stop-color": line.color, "stop-opacity": 0.34 }),
        svg("stop", { offset: 1, "stop-color": line.color, "stop-opacity": 0.02 }),
      ));
      const floor = `L${x(line.values.length - 1).toFixed(1)},${y(0)} L${x(0).toFixed(1)},${y(0)} Z`;
      chart.append(svg("path", { d: `${path} ${floor}`, fill: `url(#${id})` }));
    }
    chart.append(svg("path", { class: "line", d: path, stroke: line.color }));
    const last = line.values.length - 1;
    if (last >= 0) {
      chart.append(svg("circle", { class: "end-dot", cx: x(last), cy: y(line.values[last]), r: 4, fill: line.color }));
    }
  }

  const crosshair = svg("line", { class: "crosshair", y1: MARGIN.top, y2: MARGIN.top + plotHeight, visibility: "hidden" });
  const picked = svg("rect", { class: "picked", y: MARGIN.top, height: plotHeight, visibility: "hidden" });
  chart.append(picked, crosshair);
  const tooltip = el("div.chart-tip", { hidden: true });
  const reset = state.zoom && el("button.button.button-small.zoom-reset", {
    type: "button",
    onclick: () => {
      state.zoom = null;
      again();
    },
  }, t("Reset zoom"));
  container.replaceChildren(...[chart, tooltip, reset].filter(Boolean));

  let active = null;
  const show = (index) => {
    if (times.length === 0) return;
    active = Math.min(Math.max(index, 0), times.length - 1);
    const position = x(active);
    crosshair.setAttribute("x1", position);
    crosshair.setAttribute("x2", position);
    crosshair.setAttribute("visibility", "visible");
    tooltip.replaceChildren(
      el("div.chart-tip-time", long ? dateTime(times[active]) : clock(times[active])),
      ...series.map((line) => {
        const key = el("span.chart-tip-key");
        key.style.background = line.color;
        return el("div.chart-tip-row", key, el("strong", rate(line.values[active])), el("span", line.name));
      }),
    );
    tooltip.hidden = false;
    const flip = position > width * 0.66;
    tooltip.style.left = flip ? "auto" : `${position + 12}px`;
    tooltip.style.right = flip ? `${width - position + 12}px` : "auto";
  };
  const hide = () => {
    crosshair.setAttribute("visibility", "hidden");
    tooltip.hidden = true;
    active = null;
  };
  // Tells the other charts of the group which moment is being read, or that none is.
  const share = () => {
    state.reading = active === null ? null : times[active];
    if (!group) return;
    for (const [other, follow] of groups.get(group)) {
      if (!other.isConnected) groups.get(group).delete(other);
      else if (other !== container) follow(state.reading);
    }
  };
  if (group) {
    if (!groups.has(group)) groups.set(group, new Map());
    groups.get(group).set(container, (time) => {
      const index = time === null ? -1 : times.findIndex((own) => own >= time);
      if (index < 0) hide();
      else show(index);
    });
  }

  const indexAt = (event) => {
    const box = chart.getBoundingClientRect();
    const offset = (event.clientX - box.left) * (width / box.width) - MARGIN.left;
    return Math.min(Math.max(Math.round((offset / plotWidth) * (times.length - 1)), 0), times.length - 1);
  };
  let start = null;
  chart.addEventListener("pointerdown", (event) => {
    // A finger scrolls the page instead.
    if (event.pointerType !== "mouse" || event.button !== 0 || times.length <= MIN_ZOOM) return;
    start = indexAt(event);
    chart.setPointerCapture(event.pointerId);
  });
  chart.addEventListener("pointermove", (event) => {
    const index = indexAt(event);
    show(index);
    share();
    if (start === null) return;
    picked.setAttribute("x", x(Math.min(start, index)));
    picked.setAttribute("width", Math.abs(x(index) - x(start)));
    picked.setAttribute("visibility", "visible");
  });
  chart.addEventListener("pointerup", (event) => {
    if (start === null) return;
    const [first, last] = [start, indexAt(event)].sort((one, two) => one - two);
    start = null;
    picked.setAttribute("visibility", "hidden");
    if (last - first + 1 < MIN_ZOOM) return;
    state.zoom = [times[first], times[last]];
    state.reading = null;
    again();
  });
  chart.addEventListener("pointercancel", () => {
    start = null;
    picked.setAttribute("visibility", "hidden");
  });
  const leave = () => {
    hide();
    share();
  };
  chart.addEventListener("pointerleave", leave);
  chart.addEventListener("blur", leave);
  chart.addEventListener("keydown", (event) => {
    if (event.key !== "ArrowLeft" && event.key !== "ArrowRight") return;
    event.preventDefault();
    const step = event.key === "ArrowLeft" ? -1 : 1;
    show(active === null ? times.length - 1 : active + step);
    share();
  });

  // New data must not take the value away from under the pointer.
  if (state.reading !== null) {
    const index = times.findIndex((time) => time >= state.reading);
    if (index >= 0) show(index);
  }

  if (names) {
    const focused = names.contains(document.activeElement) ? document.activeElement.dataset.line : null;
    names.replaceChildren(switches(all, state.hidden, again, live));
    if (focused) [...names.querySelectorAll("button")].find((entry) => entry.dataset.line === focused)?.focus();
  }
}

// The legend of a chart whose series can be turned off; the last one shown stays on.
function switches(series, hidden, redraw, live) {
  return el(
    live ? "ul.legend.legend-live" : "ul.legend",
    series.map((line) => {
      const swatch = el("span.legend-key");
      swatch.style.background = line.color;
      const shown = !hidden.has(line.name);
      return el("li", el("button", {
        type: "button",
        "aria-pressed": String(shown),
        "data-line": line.name,
        title: t("Show or hide this line"),
        onclick: () => {
          if (!shown) hidden.delete(line.name);
          else if (series.length - hidden.size > 1) hidden.add(line.name);
          redraw();
        },
      }, live && el("strong", rate(line.values.at(-1) ?? 0), el("span", "/s")), el("span.legend-name", swatch, line.name)));
    }),
  );
}

export function legend(series) {
  return el(
    "ul.legend",
    series.map((line) => {
      const swatch = el("span.legend-key");
      swatch.style.background = line.color;
      return el("li", swatch, line.name);
    }),
  );
}

export function seriesTable(times, series, unit) {
  const recent = times
    .map((time, index) => ({ time, index }))
    .slice(-12)
    .reverse();
  return el(
    "details.chart-table",
    el("summary", t("Show as a table")),
    el(
      "div.table-frame",
      el(
        "table.table",
        el(
          "thead",
          el("tr", el("th", t("Time")), series.map((line) => el("th", `${line.name} (${unit})`))),
        ),
        el(
          "tbody",
          recent.map(({ time, index }) =>
            el(
              "tr",
              el("td.mono", clock(time)),
              series.map((line) => el("td", rate(line.values[index]))),
            ),
          ),
        ),
      ),
    ),
  );
}

// A trend beside a name, too small for axes: its title and the row it sits in carry the numbers.
export function sparkline(values, color, label) {
  const width = 120;
  const height = 28;
  const top = Math.max(...values, 0) || 1;
  const x = (index) => (index / Math.max(values.length - 1, 1)) * width;
  const y = (value) => height - 2 - (value / top) * (height - 4);
  const line = values.map((value, index) => `${index === 0 ? "M" : "L"}${x(index).toFixed(1)},${y(value).toFixed(1)}`).join(" ");
  const area = values.length > 1 ? `${line} L${width},${height} L0,${height} Z` : "";
  const about = label ? { role: "img", "aria-label": label } : { "aria-hidden": "true" };
  return svg(
    "svg",
    { class: "spark", viewBox: `0 0 ${width} ${height}`, preserveAspectRatio: "none", ...about },
    label && svg("title", {}, label),
    area && svg("path", { class: "spark-area", d: area, fill: color }),
    svg("path", { d: line, stroke: color }),
  );
}

// Top lists as labelled bars: the stopped share of each entry drawn in its own color.
export function bars(entries, { label = (entry) => entry.key, mono = false } = {}) {
  if (entries.length === 0) return el("p.hint", t("Nothing recorded in this range."));
  const top = Math.max(...entries.map((entry) => entry.count), 1);
  const showsBoth = entries.some((entry) => entry.stopped > 0) && entries.some((entry) => entry.stopped < entry.count);
  return el(
    "div",
    showsBoth && legend([
      { name: t("Stopped"), color: ACTION_COLORS.fulldrop },
      { name: t("Passed"), color: ACTION_COLORS.pass },
    ]),
    el(
    "ol.bars",
    entries.map((entry) => {
      const passed = Math.max(0, entry.count - entry.stopped);
      const stoppedBar = el("span.bar-fill");
      stoppedBar.style.width = `${(entry.stopped / top) * 100}%`;
      stoppedBar.style.background = ACTION_COLORS.fulldrop;
      const passedBar = el("span.bar-fill");
      passedBar.style.width = `${(passed / top) * 100}%`;
      passedBar.style.background = ACTION_COLORS.pass;
      return el(
        "li",
        { title: t("{label}: {requests} requests, {stopped} stopped", { label: label(entry), requests: count(entry.count), stopped: count(entry.stopped) }) },
        el(mono ? "span.bar-label.mono" : "span.bar-label", label(entry)),
        el(
          "span.bar-value",
          el("span.bar-count", count(entry.count)),
          showsBoth && entry.stopped > 0 && el("span.bar-share", t("{share} stopped", { share: percent(entry.stopped, entry.count) })),
        ),
        el("span.bar-track", { "aria-hidden": "true" }, entry.stopped > 0 && stoppedBar, passed > 0 && passedBar),
      );
    }),
    ),
  );
}
