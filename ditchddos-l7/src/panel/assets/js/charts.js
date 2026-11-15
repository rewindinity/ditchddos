import { clear, el, svg } from "./dom.js";
import { axisNumber, clock, count, dateTime, percent, rate } from "./format.js";
import { t } from "./i18n.js";

export const ACTION_COLORS = {
  pass: "#27A0C4",
  challenge: "#8E6AF0",
  drop: "#CC7F16",
  fulldrop: "#EC4F86",
};

const FLOW_LABEL_WIDTH = 228;
const FLOW_MIN_ROW = 44;
const FLOW_ROW_PADDING = 14;
const FLOW_TRUNK_HEIGHT = 132;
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

// One shape per band, so that no seam can show, and the same thickness from end to end, so that
// its width stays an honest share of the traffic.
function bandPath({ x0, x1, x2, x3 }, y0, y1, thickness) {
  const middle = (x1 + x2) / 2;
  return [
    `M${x0},${y0}`,
    `L${x1},${y0}`,
    `C${middle},${y0} ${middle},${y1} ${x2},${y1}`,
    `L${x3},${y1}`,
    `L${x3},${y1 + thickness}`,
    `L${x2},${y1 + thickness}`,
    `C${middle},${y1 + thickness} ${middle},${y0 + thickness} ${x1},${y0 + thickness}`,
    `L${x0},${y0 + thickness}`,
    "Z",
  ].join(" ");
}

function flowRows(thicknesses, narrow) {
  let top = 0;
  return thicknesses.map((thickness) => {
    if (narrow) {
      const row = { exit: top, center: 0 };
      top += thickness > 0 ? thickness + GAP : 0;
      return row;
    }
    const height = Math.max(thickness, FLOW_MIN_ROW) + FLOW_ROW_PADDING;
    const row = { exit: top + (height - thickness) / 2, center: top + height / 2 };
    top += height;
    return row;
  });
}

// The hero of the overview: all traffic enters on the left, the allowed share runs straight on, and
// everything blocked peels away into its own ditch.
export function drawFlow(container, branches, total) {
  clear(container);
  const width = Math.max(container.clientWidth, 320);
  const narrow = width < 620;
  const channelEnd = narrow ? width : width - FLOW_LABEL_WIDTH - 20;
  const stops = {
    x0: 0,
    x1: channelEnd * 0.22,
    x2: channelEnd * 0.8,
    x3: channelEnd,
  };

  const thicknesses = bandThicknesses(
    branches.map((branch) => branch.value),
    total,
    FLOW_TRUNK_HEIGHT,
  );
  const rows = flowRows(thicknesses, narrow);
  const last = rows.length - 1;
  const rowsBottom = narrow
    ? FLOW_TRUNK_HEIGHT
    : rows[last].center + Math.max(thicknesses[last], FLOW_MIN_ROW) / 2 + FLOW_ROW_PADDING / 2;
  const height = Math.max(rowsBottom, rows[0].exit + FLOW_TRUNK_HEIGHT);

  const chart = svg("svg", {
    class: "flow-chart",
    viewBox: `0 0 ${width} ${height}`,
    role: "img",
    "aria-label": branches
      .map((branch) => `${branch.name}: ${count(branch.value)}`)
      .join(", "),
  });

  let trunkY = rows[0].exit;
  branches.forEach((branch, index) => {
    const thickness = thicknesses[index];
    if (thickness > 0) {
      chart.append(
        svg(
          "path",
          {
            class: "flow-band",
            d: bandPath(stops, trunkY, rows[index].exit, thickness),
            fill: ACTION_COLORS[branch.key],
          },
          svg("title", {}, `${branch.name}: ${count(branch.value)} (${percent(branch.value, total)})`),
        ),
      );
      trunkY += thickness + GAP;
    }
    if (!narrow) {
      const { center } = rows[index];
      chart.append(
        svg("text", { x: channelEnd + 14, y: center - 2, class: "flow-value" }, count(branch.value)),
        svg(
          "text",
          { x: channelEnd + 14, y: center + 18, class: "flow-name" },
          `${branch.name}, ${percent(branch.value, total)}`,
        ),
      );
    }
  });
  container.append(chart);

  if (narrow) {
    container.append(
      el(
        "dl.flow-list",
        branches.map((branch) => {
          const swatch = el("span.flow-key");
          swatch.style.background = ACTION_COLORS[branch.key];
          return el(
            "div",
            el("dt", swatch, branch.name),
            el("dd", `${count(branch.value)} (${percent(branch.value, total)})`),
          );
        }),
      ),
    );
  }
}

function niceTop(value) {
  if (value <= 0) return 1;
  const magnitude = 10 ** Math.floor(Math.log10(value));
  const step = [1, 2, 2.5, 5, 10].find((candidate) => candidate * magnitude >= value);
  return step * magnitude;
}

const CHART_HEIGHT = 200;
const MARGIN = { top: 12, right: 14, bottom: 26, left: 52 };

// One tooltip reads every series at the hovered time, and the arrow keys walk it for keyboard users.
export function drawLines(container, { times, series, unit, long = false, seconds = false }) {
  clear(container);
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

  for (const tick of [0, 0.5, 1]) {
    const value = top * tick;
    chart.append(
      svg("line", {
        class: "grid-line",
        x1: MARGIN.left,
        x2: width - MARGIN.right,
        y1: y(value),
        y2: y(value),
      }),
      svg(
        "text",
        { class: "axis-text", x: MARGIN.left - 8, y: y(value) + 4, "text-anchor": "end" },
        axisNumber(value, top),
      ),
    );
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

  for (const line of series) {
    const path = line.values
      .map((value, index) => `${index === 0 ? "M" : "L"}${x(index).toFixed(1)},${y(value).toFixed(1)}`)
      .join(" ");
    chart.append(svg("path", { class: "line", d: path, stroke: line.color }));
    const last = line.values.length - 1;
    if (last >= 0) {
      chart.append(
        svg("circle", { class: "end-dot", cx: x(last), cy: y(line.values[last]), r: 4, fill: line.color }),
      );
    }
  }

  const crosshair = svg("line", {
    class: "crosshair",
    y1: MARGIN.top,
    y2: MARGIN.top + plotHeight,
    visibility: "hidden",
  });
  chart.append(crosshair);

  const tooltip = el("div.chart-tip", { hidden: true });
  container.append(chart, tooltip);

  let active = null;
  const show = (index) => {
    active = Math.min(Math.max(index, 0), times.length - 1);
    const position = x(active);
    crosshair.setAttribute("x1", position);
    crosshair.setAttribute("x2", position);
    crosshair.setAttribute("visibility", "visible");
    tooltip.replaceChildren(
      el("div.chart-tip-time", long ? dateTime(times[active]) : clock(times[active])),
      ...series.map((line) =>
        el(
          "div.chart-tip-row",
          el("span.chart-tip-key"),
          el("strong", rate(line.values[active])),
          el("span", line.name),
        ),
      ),
    );
    [...tooltip.querySelectorAll(".chart-tip-key")].forEach((key, row) => {
      key.style.background = series[row].color;
    });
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

  chart.addEventListener("pointermove", (event) => {
    const box = chart.getBoundingClientRect();
    const scale = width / box.width;
    const offset = (event.clientX - box.left) * scale - MARGIN.left;
    show(Math.round((offset / plotWidth) * (times.length - 1)));
  });
  chart.addEventListener("pointerleave", hide);
  chart.addEventListener("blur", hide);
  chart.addEventListener("keydown", (event) => {
    if (event.key !== "ArrowLeft" && event.key !== "ArrowRight") return;
    event.preventDefault();
    const step = event.key === "ArrowLeft" ? -1 : 1;
    show(active === null ? times.length - 1 : active + step);
  });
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
  return svg(
    "svg",
    { class: "spark", viewBox: `0 0 ${width} ${height}`, preserveAspectRatio: "none", role: "img", "aria-label": label },
    svg("title", {}, label),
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
          entry.stopped > 0 && el("span.bar-share", t("{share} stopped", { share: percent(entry.stopped, entry.count) })),
        ),
        el("span.bar-track", { "aria-hidden": "true" }, entry.stopped > 0 && stoppedBar, passed > 0 && passedBar),
      );
    }),
    ),
  );
}
