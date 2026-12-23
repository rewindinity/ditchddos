// What the statistics pages share: long ranges, comparison with the range before, the
// encryption mix with its post-quantum share, and the tables per domain and per node.
import { bars, sparkline } from "./charts.js";
import { el } from "./dom.js";
import { bytes, compact, percent } from "./format.js";
import { table } from "./ui.js";
import { t } from "./i18n.js";

export const LONG_RANGES = [
  ["1", t("1 hour")],
  ["24", t("24 hours")],
  ["168", t("7 days")],
  ["720", t("30 days")],
  ["2160", t("90 days")],
  ["8760", t("1 year")],
];

export const ENCRYPTION_COLORS = {
  plaintext: "#8A8F98",
  tls: "#27A0C4",
  pq: "#2FB67C",
};

const KEY_EXCHANGES = {
  x25519mlkem768: t("X25519MLKEM768 (post-quantum)"),
  x25519: "X25519",
  secp256r1: "P-256",
  secp384r1: "P-384",
  other: t("Other"),
};

export const keyExchangeName = (key) => KEY_EXCHANGES[key] ?? key;

// `notes` is one line under the number, or a list of them; `line` is its trend over the range.
export function metric(label, value, notes, line) {
  return el(
    "div.metric",
    line,
    el("span.metric-label", label),
    el("span.metric-value", value),
    [notes].flat().filter(Boolean).map((note) => el("span.metric-note", note)),
  );
}

// The points of a series without the first and the last while they cover only part of their time:
// drawn as whole ones, they look like traffic breaking down.
export function wholeBuckets(analytics, hours) {
  const series = analytics?.series ?? [];
  const now = Date.now() / 1000;
  const whole = series.filter((point) => point.t >= now - hours * 3600 && point.t + analytics.bucket_secs <= now);
  return whole.length > 1 ? whole : series;
}

// The course of one number over the range, to stand in its tile.
export function trend(series, value, color) {
  return series?.length > 2 ? sparkline(series.map(value), color, "") : null;
}

// "+12% against the previous 7 days", or nothing when there is nothing to compare with.
export function change(current, previous) {
  if (!previous) return current ? t("nothing in the range before") : null;
  const share = Math.round(((current - previous) / previous) * 100);
  if (share === 0) return t("same as the range before");
  return share > 0 ? t("+{share}% against the range before", { share }) : t("{share}% against the range before", { share });
}

// The post-quantum share of every request, and of the encrypted ones.
export function pqMetric(summary, previous) {
  if (!summary) return metric(t("Post-quantum TLS"), "–");
  const notes = [t("{share} of encrypted requests", { share: percent(summary.pq, summary.tls) })];
  if (previous?.total) {
    notes.push(t("{share} in the range before", { share: percent(previous.pq, previous.total) }));
  }
  return metric(t("Post-quantum TLS"), percent(summary.pq, summary.total), notes);
}

// Three lines per bucket: plaintext, TLS with a classic key exchange, and post-quantum TLS.
export function encryptionLines(series) {
  return [
    { name: t("Post-quantum TLS"), color: ENCRYPTION_COLORS.pq, values: series.map((point) => point.pq) },
    { name: t("Classic TLS"), color: ENCRYPTION_COLORS.tls, values: series.map((point) => point.tls - point.pq) },
    {
      name: t("Plaintext HTTP"),
      color: ENCRYPTION_COLORS.plaintext,
      values: series.map((point) => Math.max(point.allowed + point.blocked + point.challenged - point.tls, 0)),
    },
  ];
}

// A bar per kind of connection, for ranges too short for a chart.
export function encryptionBars(summary) {
  if (!summary?.total) return el("p.hint", t("Nothing recorded in this range."));
  return bars([
    { key: t("Post-quantum TLS"), count: summary.pq, stopped: 0 },
    { key: t("Classic TLS"), count: summary.tls - summary.pq, stopped: 0 },
    { key: t("Plaintext HTTP"), count: Math.max(summary.total - summary.tls, 0), stopped: 0 },
  ]);
}

const stopped = (row) => row.blocked + row.challenged;

// Every domain of the range, busiest first; each links to its own statistics.
export function domainTable(rows, href) {
  if (!rows.length) return el("p.hint", t("Nothing recorded in this range."));
  return table(
    [
      { title: t("Domain"), cell: (row) => el("a.row-link", { href: href(row.domain) }, row.domain) },
      { title: t("Requests"), cell: (row) => compact(row.total) },
      { title: t("Stopped"), cell: (row) => `${compact(stopped(row))} (${percent(stopped(row), row.total)})` },
      { title: t("Bandwidth"), cell: (row) => bytes(row.bytes) },
      { title: t("Encrypted"), cell: (row) => percent(row.tls, row.total) },
      { title: t("Post-quantum"), cell: (row) => percent(row.pq, row.total) },
    ],
    rows,
    { rowKey: (row) => row.domain },
  );
}

export function nodeTable(rows) {
  if (!rows.length) return el("p.hint", t("Nothing recorded in this range."));
  return table(
    [
      { title: t("Node"), cell: (row) => el("span.mono", row.node_id) },
      { title: t("Requests"), cell: (row) => compact(row.total) },
      { title: t("Stopped"), cell: (row) => percent(row.drop + row.fulldrop + row.challenge, row.total) },
      { title: t("Bandwidth"), cell: (row) => bytes(row.bytes) },
      { title: t("Post-quantum"), cell: (row) => percent(row.pq, row.total) },
    ],
    rows,
    { rowKey: (row) => row.node_id },
  );
}

// Said once on a long range, so a coarser chart does not look like missing data.
export function sourceHint(source) {
  return source === "hourly"
    ? el("p.hint", t("Read from hourly totals: this range goes back further than the 10-second windows are kept."))
    : "";
}
