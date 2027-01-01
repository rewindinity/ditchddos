import { el } from "./dom.js";
import { t } from "./i18n.js";

// What stopped a request, in words, and the domain page that holds the setting. The first prefix
// that matches a rule's id decides, so the exact ids stand before the general ones.
const RULES = [
  ["bot:cli-tool", t("Command-line tool or script"), "waf/bots"],
  ["bot:scanner", t("Vulnerability scanner"), "waf/bots"],
  ["bot:ai-scraper", t("AI crawler"), "waf/bots"],
  ["bot:seo", t("SEO crawler"), "waf/bots"],
  ["bot:unverified-crawler", t("Fake search crawler"), "waf/bots"],
  ["bot:crawler", t("Search crawler"), "waf/bots"],
  ["bot:tool-stack", t("Script posing as a browser"), "waf/bots"],
  ["bot:no-agent", t("Client that sent no name"), "waf/bots"],
  ["bot:", t("Bot rule"), "waf/bots"],
  ["ua:", t("Your User-Agent rule"), "waf/bots"],
  ["rate-limit", t("Too many requests"), "waf/rate"],
  ["adaptive:backend", t("Backend overloaded"), "waf/rate"],
  ["adaptive:cost", t("Used too much backend time"), "waf/rate"],
  ["adaptive:behaviour", t("Behaved like a bot"), "waf/rate"],
  ["pentest:agent", t("Automated penetration test tool"), "waf/attacks"],
  ["pentest:bait-secret", t("Used a password from a decoy file"), "waf/attacks"],
  ["pentest:", t("Behaved like an automated penetration test"), "waf/attacks"],
  ["login:", t("Too many sign-in attempts"), "waf/rate"],
  ["scan", t("Searched for files that do not exist"), "waf/rate"],
  ["path:sensitive-file", t("Looked for secret files"), "waf/attacks"],
  ["path:", t("Malicious address"), "waf/attacks"],
  ["lfi", t("Tried to read server files"), "waf/attacks"],
  ["sqli", t("SQL injection"), "waf/attacks"],
  ["xss", t("Script injection (XSS)"), "waf/attacks"],
  ["crs:", t("Known attack pattern"), "waf/attacks"],
  ["path-", t("Your path rule"), "waf/attacks"],
  ["ip-whitelist", t("On your allow list"), "waf/access"],
  ["ip:whitelist", t("On your allow list"), "waf/access"],
  ["ip-blacklist", t("On your block list"), "waf/access"],
  ["geoip", t("Country rule"), "waf/access"],
  ["asn:", t("Network operator rule"), "waf/access"],
  ["malicious:", t("Listed bad network"), "waf/access"],
  ["ipset:", t("Listed bad network"), "waf/access"],
  ["expr:", t("Your expression rule"), "waf/access"],
  ["ban:", t("Banned address"), null],
  ["under-attack", t("Under Attack mode"), "overview"],
  ["challenge", t("Challenge"), "challenge"],
  ["api-", t("API protection"), "api"],
  ["graphql:", t("GraphQL query over the limits"), "api"],
  ["grpc:", t("gRPC call refused"), "api"],
  ["access:", t("Access gate"), "access"],
  ["uptime-monitor", t("Uptime monitor"), "cache"],
];

const find = (id) => RULES.find(([prefix]) => id.startsWith(prefix));

export const ruleName = (id) => find(id)?.[1] ?? id;

// Where in a domain the rule is set, or null when it is not a setting of the domain.
export const rulePage = (id) => find(id)?.[2] ?? null;

export function ruleCell(id) {
  if (!id) return "";
  const name = ruleName(id);
  return name === id
    ? el("span.mono", id)
    : el("div.rule-cell", el("span", name), el("span.hint.mono", id));
}
