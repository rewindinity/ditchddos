// Every module imports this one, so the catalog is loaded before any of them builds a label.
const STORE_KEY = "ditch.language";
const SOURCE = "en";

function stored() {
  try {
    return localStorage.getItem(STORE_KEY);
  } catch {
    return null;
  }
}

async function load(path) {
  const response = await fetch(path, { credentials: "same-origin" });
  if (!response.ok) throw new Error(`${path}: ${response.status}`);
  return response.json();
}

let available = [{ code: SOURCE, name: "English" }];
try {
  available = await load("/locales/index.json");
} catch {
  // English needs no catalog.
}

function negotiate(wanted) {
  const codes = available.map(({ code }) => code);
  for (const tag of wanted) {
    const lower = String(tag).toLowerCase();
    if (codes.includes(lower)) return lower;
    const primary = lower.split("-")[0];
    if (codes.includes(primary)) return primary;
  }
  return SOURCE;
}

export const LANGUAGES = available;
export const language = negotiate([stored(), ...(navigator.languages ?? [])].filter(Boolean));

let catalog = {};
if (language !== SOURCE) {
  try {
    catalog = (await load(`/locales/${language}.json`)).panel ?? {};
  } catch {
    catalog = {};
  }
}

document.documentElement.lang = language;

// English keeps the formats the panel always had.
export const numberLocale = language === SOURCE ? "en-US" : language;
export const timeLocale = language === SOURCE ? "en-GB" : language;

const plurals = new Intl.PluralRules(language);
const numbers = new Intl.NumberFormat(numberLocale);

function fill(text, params) {
  if (!params) return text;
  return text.replace(/\{(\w+)\}/g, (whole, name) => (name in params ? String(params[name]) : whole));
}

export function t(text, params) {
  const entry = catalog[text];
  return fill(typeof entry === "string" ? entry : text, params);
}

// `other` is the catalog key; a translation lists one form per plural category of its language.
export function tn(count, one, other, params) {
  const entry = catalog[other];
  let text;
  if (entry && typeof entry === "object") text = entry[plurals.select(count)] ?? entry.other ?? other;
  else if (typeof entry === "string") text = entry;
  else text = count === 1 ? one : other;
  return fill(text, { n: numbers.format(count), ...params });
}

// The choice made in this browser, as opposed to one negotiated from its settings.
export function chosenLanguage() {
  const code = stored();
  return available.some((entry) => entry.code === code) ? code : null;
}

export function rememberLanguage(code) {
  try {
    localStorage.setItem(STORE_KEY, code);
  } catch {
    // Private windows refuse storage; the account still remembers the choice.
  }
}
