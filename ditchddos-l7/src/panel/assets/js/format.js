const whole = new Intl.NumberFormat("en-US");
const short = new Intl.NumberFormat("en-US", { notation: "compact", maximumFractionDigits: 1 });

export const count = (value) => whole.format(value);
export const compact = (value) => short.format(value);

export function axisNumber(value, top) {
  return top >= 10_000 ? compact(value) : whole.format(value);
}

export function rate(value) {
  if (value >= 100) return whole.format(Math.round(value));
  return value.toLocaleString("en-US", { maximumFractionDigits: 1 });
}

export function percent(part, total) {
  if (!total) return "0%";
  const share = (part / total) * 100;
  if (share > 0 && share < 0.1) return "under 0.1%";
  return `${share.toLocaleString("en-US", { maximumFractionDigits: 1 })}%`;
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
  return `${size.toFixed(digits)} ${units[unit]}`;
}

export function duration(seconds) {
  if (seconds === null || seconds === undefined) return "permanent";
  if (seconds < 60) return `${seconds}s`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m ${seconds % 60}s`;
  if (seconds < 86_400) return `${Math.floor(seconds / 3600)}h ${Math.floor((seconds % 3600) / 60)}m`;
  return `${Math.floor(seconds / 86_400)}d ${Math.floor((seconds % 86_400) / 3600)}h`;
}

export function clock(unixSeconds) {
  return new Date(unixSeconds * 1000).toLocaleTimeString("en-GB");
}

export function dateTime(unixSeconds) {
  const date = new Date(unixSeconds * 1000);
  const day = date.toLocaleDateString("en-GB", { day: "2-digit", month: "short" });
  return `${day} ${date.toLocaleTimeString("en-GB")}`;
}

export function ago(unixSeconds) {
  if (!unixSeconds) return "never";
  const seconds = Math.max(0, Math.round(Date.now() / 1000 - unixSeconds));
  return seconds < 2 ? "just now" : `${duration(seconds)} ago`;
}

export function rangeName(hours) {
  if (hours % 24 === 0 && hours > 24) return `${hours / 24} days`;
  return hours === 1 ? "hour" : `${hours} hours`;
}
