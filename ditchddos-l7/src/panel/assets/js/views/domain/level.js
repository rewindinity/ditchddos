import { el, icon } from "../../dom.js";
import { actionOf, pill } from "../../ui.js";
import { domainHref } from "./common.js";
import { t } from "../../i18n.js";

// What each level sets. Medium is what a new domain starts with.
const LEVELS = {
  low: {
    bots: { crawlers_action: "pass", unverified_crawler_action: "pass", scanners_action: "drop", seo_action: "pass", ai_scrapers_action: "pass", cli_tools_action: "pass", ja4_mismatch_action: "challenge" },
    rate: { enabled: true, window_secs: 10, soft_limit_requests: 300, soft_limit_action: "challenge", hard_limit_requests: 1000 },
  },
  medium: {
    bots: { crawlers_action: "pass", unverified_crawler_action: "pass", scanners_action: "full-drop", seo_action: "drop", ai_scrapers_action: "drop", cli_tools_action: "challenge", ja4_mismatch_action: "drop" },
    rate: { enabled: true, window_secs: 10, soft_limit_requests: 100, soft_limit_action: "challenge", hard_limit_requests: 300 },
  },
  high: {
    bots: { crawlers_action: "pass", unverified_crawler_action: "challenge", scanners_action: "full-drop", seo_action: "drop", ai_scrapers_action: "drop", cli_tools_action: "drop", ja4_mismatch_action: "full-drop" },
    rate: { enabled: true, window_secs: 10, soft_limit_requests: 50, soft_limit_action: "challenge", hard_limit_requests: 150 },
  },
};

const ADAPTIVE = { low: "observe", high: "enforce" };

const plain = (rule, wanted) => {
  const { action, ban_secs: banSecs, challenge } = actionOf(rule ?? "pass");
  return action === wanted && !banSecs && !challenge;
};

export function currentLevel(waf) {
  const bots = waf.anti_bot;
  const rate = waf.rate_limit;
  for (const [name, level] of Object.entries(LEVELS)) {
    const botsMatch = Object.entries(level.bots).every(([key, value]) => plain(bots[key], value));
    const rateMatch = Object.entries(level.rate).every(([key, value]) =>
      key === "soft_limit_action" ? plain(rate[key], value) : rate[key] === value);
    if (botsMatch && rateMatch) return name;
  }
  return "custom";
}

export const LEVEL_CHOICES = [["low", t("Low")], ["medium", t("Medium")], ["high", t("High")]];
export const levelName = (level) => LEVEL_CHOICES.find(([value]) => value === level)?.[1] ?? t("Custom");

export function applyLevel(waf, name) {
  Object.assign(waf.anti_bot, LEVELS[name].bots);
  Object.assign(waf.rate_limit, LEVELS[name].rate);
  // Medium follows the global setting, and none of this decides which level is shown.
  for (const guard of ["adaptive", "pentest_guard"]) {
    waf[guard] ??= {};
    if (ADAPTIVE[name]) waf[guard].mode = ADAPTIVE[name];
    else delete waf[guard].mode;
  }
}

// One choice for how strict the domain is, in place of a dozen rules; changing a rule afterwards
// shows the level as Custom.
export function securityLevel(domain, touch, context) {
  const { waf } = domain;
  const current = currentLevel(waf);
  const custom = pill("idle", t("Custom"));
  custom.hidden = current !== "custom";
  const choices = [
    ["low", t("Low"), t("Blocks only known attack tools and floods. For a site behind another filter, or when visitors are being stopped by mistake."), "bx-shield"],
    ["medium", t("Medium"), t("Blocks scanners, SEO and AI scrapers, challenges command-line tools and clients that send many requests."), "bx-shield-quarter"],
    ["high", t("High"), t("Challenges more and bans sooner. For a site that is being probed or scraped."), "bx-shield-alt-2"],
  ];
  // A rule changed on a tab moves the level to Custom, or back to one it matches, right away.
  const follow = () => {
    const level = currentLevel(waf);
    custom.hidden = level !== "custom";
    for (const option of card.querySelectorAll(".level-option")) {
      option.setAttribute("aria-checked", option.dataset.level === level ? "true" : "false");
    }
  };
  window.addEventListener("dirty", follow);
  context.onLeave(() => window.removeEventListener("dirty", follow));
  const card = el(
    "section.level-card",
    el(
      "div.level-head",
      el("div", el("h2", t("Security level")), el("p.hint", t("One choice for how bots and busy clients are treated. Each rule can still be changed on the tabs below; the level then shows as Custom."))),
      custom,
    ),
    el(
      "div.level-options",
      { role: "radiogroup", "aria-label": t("Security level") },
      choices.map(([value, label, hint, glyph]) =>
        el(
          "button.level-option",
          {
            type: "button",
            role: "radio",
            "data-level": value,
            "aria-checked": value === current ? "true" : "false",
            onclick: () => {
              applyLevel(waf, value);
              touch();
              context.redraw();
            },
          },
          el("span.level-title", icon(glyph), label, value === "medium" ? el("span.level-badge", t("Recommended")) : null),
          el("span.hint", hint),
        ),
      ),
    ),
    el(
      "p.hint.level-attack",
      t("Under attack right now? Turn on Under Attack mode on the overview: every visitor gets a challenge first."),
      " ",
      el("a", { href: domainHref(domain.domain, "overview") }, t("Open overview")),
    ),
  );
  return card;
}
