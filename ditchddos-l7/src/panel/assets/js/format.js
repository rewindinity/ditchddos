import { language, numberLocale, t, timeLocale, tn } from "./i18n.js";

const whole = new Intl.NumberFormat(numberLocale);
const short = new Intl.NumberFormat(numberLocale, { notation: "compact", maximumFractionDigits: 1 });
const fraction = new Intl.NumberFormat(numberLocale, { maximumFractionDigits: 1 });

export const count = (value) => whole.format(value);
export const compact = (value) => short.format(value);
export const decimal = (value) => fraction.format(value);

export function axisNumber(value, top) {
  return top >= 10_000 ? compact(value) : whole.format(value);
}

export function rate(value) {
  if (value >= 100) return whole.format(Math.round(value));
  return fraction.format(value);
}

export function percent(part, total) {
  if (!total) return "0%";
  const share = (part / total) * 100;
  if (share > 0 && share < 0.1) return t("under 0.1%");
  return `${fraction.format(share)}%`;
}

export function bytes(value) {
  const units = ["B", "KB", "MB", "GB", "TB", "PB"];
  let size = value;
  let unit = 0;
  while (size >= 1024 && unit < units.length - 1) {
    size /= 1024;
    unit += 1;
  }
  const digits = unit === 0 || size >= 100 ? 0 : 1;
  return `${size.toLocaleString(numberLocale, { minimumFractionDigits: digits, maximumFractionDigits: digits })} ${units[unit]}`;
}

export function duration(seconds) {
  if (seconds === null || seconds === undefined) return t("permanent");
  if (seconds < 60) return `${seconds}s`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m ${seconds % 60}s`;
  if (seconds < 86_400) return `${Math.floor(seconds / 3600)}h ${Math.floor((seconds % 3600) / 60)}m`;
  return `${Math.floor(seconds / 86_400)}d ${Math.floor((seconds % 86_400) / 3600)}h`;
}

export function clock(unixSeconds) {
  return new Date(unixSeconds * 1000).toLocaleTimeString(timeLocale);
}

export const dayName = (date) => date.toLocaleDateString(timeLocale, { weekday: "short", day: "numeric" });

export const hourName = (hour) => `${String(hour).padStart(2, "0")}:00`;

const regions = new Intl.DisplayNames([language], { type: "region" });
export function countryName(code) {
  try {
    return regions.of(code);
  } catch {
    return code;
  }
}

export function dateTime(unixSeconds) {
  const date = new Date(unixSeconds * 1000);
  // The year shows only when it is not this one, so an expiry a year ahead does not read as past.
  const year = date.getFullYear() === new Date().getFullYear() ? undefined : "numeric";
  const day = date.toLocaleDateString(timeLocale, { day: "2-digit", month: "short", year });
  return `${day} ${date.toLocaleTimeString(timeLocale)}`;
}

export function ago(unixSeconds) {
  if (!unixSeconds) return t("never");
  const seconds = Math.max(0, Math.round(Date.now() / 1000 - unixSeconds));
  return seconds < 2 ? t("just now") : t("{duration} ago", { duration: duration(seconds) });
}

// The range as a label of its own, such as a chart's.
export function rangeName(hours) {
  if (hours % 24 === 0 && hours > 24) return tn(hours / 24, "last day", "last {n} days");
  return tn(hours, "last hour", "last {n} hours");
}

// The range inside a sentence: "No requests {range}."
export function inRange(hours) {
  if (hours % 24 === 0 && hours > 24) return tn(hours / 24, "in the last day", "in the last {n} days");
  return tn(hours, "in the last hour", "in the last {n} hours");
}

// The detector names layers in English.
const LAYERS = {
  bans: t("bans"),
  "rate limiting": t("rate limiting"),
  "GeoIP rules": t("GeoIP rules"),
  "network lists": t("network lists"),
  "anti-bot": t("anti-bot"),
  "path rules": t("path rules"),
  challenges: t("challenges"),
  "Under Attack": t("Under Attack"),
  "adaptive protection": t("adaptive protection"),
  "protocol checks": t("protocol checks"),
  "WAF rules": t("WAF rules"),
  "none: requests reached the backend": t("none: requests reached the backend"),
  "none: packets passed the filter": t("none: packets passed the filter"),
};

export const layerName = (layer) => LAYERS[layer] ?? layer;
