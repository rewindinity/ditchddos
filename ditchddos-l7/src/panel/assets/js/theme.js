import { api } from "./api.js";

export const THEMES = [
  ["dark", "Dark"],
  ["light", "Light"],
];
export const ACCENTS = [
  ["orange", "Orange"],
  ["red", "Red"],
  ["blue", "Blue"],
  ["green", "Green"],
  ["purple", "Purple"],
  ["yellow", "Yellow"],
];
export const WIDTHS = [
  ["centered", "Centered"],
  ["full", "Full width"],
];

const root = document.documentElement;

function store(key, value) {
  try {
    localStorage.setItem(`ditch.${key}`, value);
  } catch {
    // Private windows refuse storage; the account still remembers the choice.
  }
}

export function current() {
  return {
    theme: root.dataset.theme ?? "dark",
    accent: root.dataset.accent ?? "orange",
    width: root.dataset.width ?? "centered",
  };
}

function apply({ theme, accent, width }) {
  if (theme && THEMES.some(([value]) => value === theme)) {
    root.dataset.theme = theme;
    store("theme", theme);
  }
  if (accent && ACCENTS.some(([value]) => value === accent)) {
    root.dataset.accent = accent;
    store("accent", accent);
  }
  if (width && WIDTHS.some(([value]) => value === width)) {
    root.dataset.width = width;
    store("width", width);
  }
  window.dispatchEvent(new CustomEvent("appearance-changed", { detail: current() }));
}

// The account's choice wins on sign-in, so a new browser looks like the last one.
export function adopt(appearance) {
  if (appearance) apply({ theme: appearance.theme, accent: appearance.accent });
}

// Width is a per-screen convenience and stays in this browser only.
export async function choose(change) {
  const before = current();
  apply(change);
  if (!("theme" in change) && !("accent" in change)) return;
  const { theme, accent } = current();
  try {
    await api.saveAppearance({ theme, accent });
  } catch (err) {
    apply(before);
    throw err;
  }
}
