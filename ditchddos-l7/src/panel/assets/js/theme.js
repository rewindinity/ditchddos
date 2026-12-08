import { api } from "./api.js";
import { chosenLanguage, language, LANGUAGES, rememberLanguage, t } from "./i18n.js";

export const THEMES = [
  ["dark", t("Dark")],
  ["oled", t("Dark OLED")],
  ["light", t("Light")],
];
export const ACCENTS = [
  ["orange", t("Orange")],
  ["red", t("Red")],
  ["blue", t("Blue")],
  ["green", t("Green")],
  ["purple", t("Purple")],
  ["yellow", t("Yellow")],
];
export const WIDTHS = [
  ["centered", t("Centered")],
  ["full", t("Full width")],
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

// Which dark theme the light/dark switch in the top bar returns to.
export function darkVariant() {
  try {
    return localStorage.getItem("ditch.dark") === "oled" ? "oled" : "dark";
  } catch {
    return root.dataset.theme === "oled" ? "oled" : "dark";
  }
}

function apply({ theme, accent, width }) {
  if (theme && THEMES.some(([value]) => value === theme)) {
    root.dataset.theme = theme;
    store("theme", theme);
    if (theme !== "light") store("dark", theme);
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
  if (!appearance) return;
  apply({ theme: appearance.theme, accent: appearance.accent });
  const code = appearance.language;
  if (code && code !== language && LANGUAGES.some((entry) => entry.code === code)) {
    rememberLanguage(code);
    // Without storage the reload would negotiate the same language again, forever.
    if (chosenLanguage() === code) location.reload();
  }
}

// The saved appearance is the admin's; a panel user's choices stay in their own browser.
let browserOnly = false;

export function keepInBrowser() {
  browserOnly = true;
}

// Every label is drawn in the language loaded at start, so a new one needs a reload.
export async function chooseLanguage(code, { save = true } = {}) {
  if (code === language) return;
  rememberLanguage(code);
  if (save && !browserOnly) {
    const { theme, accent } = current();
    await api.saveAppearance({ theme, accent, language: code });
  }
  location.reload();
}

// Width is a per-screen convenience and stays in this browser only.
export async function choose(change) {
  const before = current();
  apply(change);
  if (browserOnly || (!("theme" in change) && !("accent" in change))) return;
  const { theme, accent } = current();
  try {
    await api.saveAppearance({ theme, accent, language: chosenLanguage() ?? undefined });
  } catch (err) {
    apply(before);
    throw err;
  }
}
