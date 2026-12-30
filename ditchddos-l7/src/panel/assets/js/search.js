import { addBanDialog } from "./bans.js";
import { el, icon } from "./dom.js";
import { t } from "./i18n.js";

const LIMIT = 9;
const ADDRESS = /^(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9a-f]*:[0-9a-f:.]*:[0-9a-f:.]*)(?:\/\d{1,3})?$/i;

// Things people come to do, by the words they use for them. The third entry holds words to match
// besides the title, which is found in the panel's language and in English.
const TASKS = [
  ["Block an IP address", t("Block an IP address"), "ban deny blacklist drop", "bx-block", "xdp/bans"],
  ["See or lift bans", t("See or lift bans"), "unban unblock blocked", "bx-lock-open", "xdp/bans"],
  ["Add a domain", t("Add a domain"), "site website host new reverse proxy", "bx-plus", "domains/new"],
  ["See who was blocked and why", t("See who was blocked and why"), "logs requests 403 false positive", "bx-list-ul", "analytics"],
  ["Test what the rules do with a request", t("Test what the rules do with a request"), "simulate check why blocked rule tester dry run waf replay recent traffic sample saved tests", "bx-test-tube", "check"],
  ["Open or close server ports", t("Open or close server ports"), "firewall ssh iptables ufw nftables", "bx-door-open", "xdp/firewall"],
  ["Ask my provider to block an attack", t("Ask my provider to block an attack"), "bgp rtbh flowspec blackhole upstream scrubbing carpet link bandwidth escalation", "bx-shield-alt-2", "defense"],
  ["Get alerts about attacks", t("Get alerts about attacks"), "discord ntfy email slack matrix webhook smtp notification", "bx-bell", "notifications"],
  ["Notice about many blocked requests", t("Notice about many blocked requests"), "alert percent threshold share overview", "bx-error", "notifications/blocked"],
  ["Make or restore a backup", t("Make or restore a backup"), "export import restore point archive", "bx-archive", "backup"],
  ["Change my password", t("Change my password"), "account login user", "bx-key", "account"],
  ["Turn on two-factor sign-in", t("Turn on two-factor sign-in"), "2fa totp passkey authenticator mfa", "bx-shield-quarter", "account"],
  ["Create an API token", t("Create an API token"), "api key script automation", "bx-code-alt", "account"],
  ["Change the panel's look or language", t("Change the panel's look or language"), "theme dark light oled accent color", "bx-palette", "settings/general"],
  ["Limit who may open the panel", t("Limit who may open the panel"), "allowed networks access admin", "bx-lock-alt", "settings/node"],
  ["Connect the statistics database", t("Connect the statistics database"), "postgres postgresql telemetry", "bx-data", "settings/statistics"],
  ["Protect a game server, SSH or another service", t("Protect a game server, SSH or another service"), "tcp udp stream port forward minecraft", "bx-transfer", "streams"],
  ["Block lists that update themselves", t("Block lists that update themselves"), "feed firehol spamhaus threat ip set", "bx-network-chart", "ipsets/feeds"],
  ["Add another server", t("Add another server"), "cluster node worker join sync", "bx-sitemap", "clusters"],
];
const DOMAIN_TASKS = [
  ["Allow or block a visitor", t("Allow or block a visitor"), "ip whitelist blacklist allow deny asn", "bx-user-check", "waf/access"],
  ["Allow or block countries", t("Allow or block countries"), "geoip geo country region", "bx-globe", "waf/access"],
  ["Change the security level", t("Change the security level"), "low medium high strict", "bx-shield-quarter", "waf"],
  ["Turn on Under Attack mode", t("Turn on Under Attack mode"), "ddos flood emergency", "bx-error", "overview"],
  ["Block bots and AI crawlers", t("Block bots and AI crawlers"), "gptbot scraper curl user-agent seo", "bx-bot", "waf/bots"],
  ["Limit requests per visitor", t("Limit requests per visitor"), "rate limit throttle brute force login", "bx-tachometer", "waf/rate"],
  ["Protect the backend from overload", t("Protect the backend from overload"), "adaptive slow expensive cache busting layer 7 ddos", "bx-pulse", "waf/rate"],
  ["Stop SQL injection and XSS", t("Stop SQL injection and XSS"), "waf owasp crs lfi exploit", "bx-bug", "waf/attacks"],
  ["Stop automated penetration tests", t("Stop automated penetration tests"), "pentest artex ai agent hexstrike scanner decoy bait", "bx-target-lock", "waf/attacks"],
  ["Limit a GraphQL or gRPC API", t("Limit a GraphQL or gRPC API"), "graphql grpc query depth cost introspection protobuf http2 trailers", "bx-code-curly", "api"],
  ["Change the backend address", t("Change the backend address"), "origin upstream server port proxy", "bx-server", "endpoint/origin"],
  ["Redirect a path or domain", t("Redirect a path or domain"), "301 302 www", "bx-redo", "endpoint/routing"],
  ["Change the upload size or timeouts", t("Change the upload size or timeouts"), "limit body 413 504 websocket", "bx-upload", "endpoint/protocols"],
  ["Get or upload a certificate", t("Get or upload a certificate"), "ssl tls https acme letsencrypt", "bx-lock-alt", "ssl"],
  ["Turn on or clear the cache", t("Turn on or clear the cache"), "purge caching gzip brotli speed", "bx-layer", "cache"],
  ["Let only signed-in people in", t("Let only signed-in people in"), "access gate oidc sso authentik keycloak login mtls", "bx-id-card", "access"],
  ["Change what a challenged visitor sees", t("Change what a challenged visitor sees"), "captcha turnstile proof of work pow", "bx-key", "challenge"],
  ["Pause, rename or delete the domain", t("Pause, rename or delete the domain"), "remove disable protection off", "bx-cog", "settings"],
];

const plain = (text) => text.toLowerCase().normalize("NFD").replace(/\p{M}/gu, "");

function score(words, entry) {
  const title = plain(entry.title);
  const rest = plain(entry.words);
  let sum = 0;
  for (const word of words) {
    if (title.startsWith(word)) sum += 6;
    else if (title.split(/[^\p{L}\p{N}.]+/u).some((part) => part.startsWith(word))) sum += 4;
    else if (rest.split(/[^\p{L}\p{N}.-]+/u).some((part) => part.startsWith(word))) sum += 3;
    else if (word.length > 2 && (title.includes(word) || rest.includes(word))) sum += 1;
    else return 0;
  }
  return sum;
}

// `scope` answers with the pages this user may open: { domain, domains, global, own }, where
// `global` and `own` are [key, label, icon] of the global pages and of a domain's.
export function openSearch(scope) {
  const { domain, domains, global, own } = scope;
  const allows = (pages, href) => pages.some(([key]) => key === href.split("/")[0]);
  const inDomain = (path) => `#/d/${encodeURIComponent(domain)}/${path}`;
  const entries = [
    ...TASKS.filter(([, , , , href]) => allows(global, href))
      .map(([english, title, words, glyph, href]) => ({ title, words: `${english} ${words}`, glyph, href: `#/${href}`, note: "" })),
    ...(domain ? DOMAIN_TASKS.filter(([, , , , href]) => allows(own, href)) : [])
      .map(([english, title, words, glyph, href]) => ({ title, words: `${english} ${words}`, glyph, href: inDomain(href), note: domain })),
    ...domains.map((name) => ({ title: name, words: "", glyph: "bx-globe", href: `#/d/${encodeURIComponent(name)}/overview`, note: t("Domain") })),
    ...global.map(([key, title, glyph]) => ({ title, words: key, glyph, href: `#/${key}`, note: t("Page") })),
    ...(domain ? own : []).map(([key, title, glyph]) => ({ title, words: key, glyph, href: inDomain(key), note: domain })),
  ];

  let shown = [];
  let active = 0;
  const list = el("ul.search-results", { id: "search-results", role: "listbox", "aria-label": t("Results") });
  const box = el("input.input", {
    type: "text",
    role: "combobox",
    autocomplete: "off",
    spellcheck: "false",
    placeholder: t("What do you want to do? Type a task, a domain or an IP address"),
    "aria-label": t("Search the panel"),
    "aria-controls": "search-results",
    "aria-expanded": "true",
  });

  const close = () => {
    dialog.close();
    dialog.remove();
  };
  const run = (entry) => {
    close();
    if (entry.run) entry.run();
    else location.hash = entry.href;
  };

  function find(text) {
    const typed = text.trim();
    if (ADDRESS.test(typed)) {
      const path = encodeURIComponent(typed);
      return [
        allows(global, "xdp") && { title: t("Block {ip} on every domain", { ip: typed }), glyph: "bx-block", note: "", run: () => addBanDialog({ target: typed }) },
        allows(global, "analytics") && { title: t("Show requests from {ip}", { ip: typed }), glyph: "bx-list-ul", href: `#/analytics/ip/${path}`, note: "" },
        ...(allows(own, "waf") ? [...new Set([domain, ...domains])].filter(Boolean).slice(0, 5) : []).map((name) => ({
          title: t("Allow or block {ip} on {domain}", { ip: typed, domain: name }),
          glyph: "bx-user-check",
          href: `#/d/${encodeURIComponent(name)}/waf/access/${path}`,
          note: name,
        })),
      ].filter(Boolean);
    }
    const words = plain(typed).split(/\s+/).filter(Boolean);
    if (words.length === 0) return entries.slice(0, LIMIT);
    return entries
      .map((entry) => [score(words, entry), entry])
      .filter(([points]) => points > 0)
      .sort((a, b) => b[0] - a[0])
      .slice(0, LIMIT)
      .map(([, entry]) => entry);
  }

  function mark() {
    list.querySelectorAll("[role=option]").forEach((option, index) => {
      option.setAttribute("aria-selected", String(index === active));
      if (index === active) {
        box.setAttribute("aria-activedescendant", option.id);
        option.scrollIntoView({ block: "nearest" });
      }
    });
  }

  function draw() {
    shown = find(box.value);
    active = 0;
    list.replaceChildren(
      ...(shown.length === 0
        ? [el("li.search-none", t("Nothing found. Try a shorter word."))]
        : shown.map((entry, index) => el(
            "li.search-result",
            { id: `search-result-${index}`, role: "option", "aria-selected": "false", onclick: () => run(entry) },
            icon(entry.glyph),
            el("span", entry.title),
            entry.note && el("span.hint", entry.note),
          ))),
    );
    mark();
  }

  box.addEventListener("input", draw);
  box.addEventListener("keydown", (event) => {
    if (event.key === "ArrowDown" || event.key === "ArrowUp") {
      event.preventDefault();
      if (shown.length === 0) return;
      active = (active + (event.key === "ArrowDown" ? 1 : shown.length - 1)) % shown.length;
      mark();
    } else if (event.key === "Enter") {
      event.preventDefault();
      if (shown[active]) run(shown[active]);
    }
  });

  const dialog = el(
    "dialog.dialog.search-dialog",
    {
      oncancel: () => dialog.remove(),
      onclick: (event) => {
        if (event.target === dialog) close();
      },
    },
    el("div.search-box", icon("bx-search"), box),
    list,
  );
  document.body.append(dialog);
  dialog.showModal();
  draw();
  box.focus();
}
